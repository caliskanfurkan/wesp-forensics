#!/usr/bin/env python3
"""
wesp_forensics.py - Windows Endpoint Security Platform (WESP) forensics extractor.

Modes
  inventory   Read-only. Driver/service/minifilter state, espclient.dll exports,
              registered + connected WESP clients (EspEnumerate*Clients / EspQueryClientDescriptor).
  snapshot    Registers a TEMPORARY client (random GUID, CLIENT_SESSION only), queries
              process + token properties for every live PID and file metadata for given paths,
              then disconnects and unregisters it (EspUnregisterClient deletes all its state).

Output: JSON on stdout (or --out file).
"""
import argparse, ctypes, ctypes.wintypes as wt, datetime, hashlib, json, os, struct, subprocess, sys, uuid

# ---------------------------------------------------------------- basic types
class GUID(ctypes.Structure):
    _fields_ = [("Data1", wt.DWORD), ("Data2", wt.WORD), ("Data3", wt.WORD), ("Data4", ctypes.c_ubyte * 8)]
    @classmethod
    def from_uuid(cls, u):
        g = cls(); ctypes.memmove(ctypes.byref(g), u.bytes_le, 16); return g
    def __str__(self):
        return str(uuid.UUID(bytes_le=bytes(self)))

class ESP_CLIENT_DESCRIPTOR(ctypes.Structure):
    _fields_ = [("ClientId", GUID), ("ClientName", wt.LPCWSTR), ("Altitude", wt.LPCWSTR)]

class ESP_UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", ctypes.c_uint16), ("Buffer", ctypes.c_void_p)]   # Length in bytes
    def text(self):
        return ctypes.wstring_at(self.Buffer, self.Length // 2) if self.Buffer and self.Length else ""

class ESP_BUFFER(ctypes.Structure):
    _fields_ = [("DataSize", ctypes.c_uint32), ("Data", ctypes.c_void_p)]

class ESP_STRING_LIST(ctypes.Structure):
    _fields_ = [("StringsCount", ctypes.c_uint32), ("Strings", ctypes.POINTER(ESP_UNICODE_STRING))]

class ESP_PATH(ctypes.Structure):
    _fields_ = [("Format", ctypes.c_int), ("Path", ESP_UNICODE_STRING)]
ESP_PATH_FORMAT_DOS = 1

class ESP_PROPERTY(ctypes.Structure):
    _fields_ = [("PropertyId", ctypes.c_uint32), ("Type", ctypes.c_int), ("Value", ctypes.c_uint64)]

# ESP_VARIANT_TYPE, in documented order (ERROR = 0)
VT = ["ERROR", "CONTEXT_KEY_INFO", "BOOL", "UINT8", "UINT16", "UINT32", "UINT64", "INT32", "UNICODE_STRING",
      "NTSTATUS", "FILETIME", "MEMORY_ADDRESS_BASIC", "FILE_ID_128", "USN", "SIGNING_LEVEL", "EA_LIST",
      "SECURITY_DESCRIPTOR", "BUFFER", "STRING_LIST", "GUID", "ACL", "SID", "IMPERSONATION_LEVEL",
      "TOKEN_PRIVILEGES", "TOKEN_GROUPS", "TOKEN_TYPE", "TOKEN_ELEVATION_TYPE", "TRANSACTION_OUTCOME",
      "TRANSACTION_STATE", "STORAGE_BUS_TYPE", "DEVICE_TYPE", "SUBSYSTEM_INFORMATION_TYPE", "FO_TARGET_OBJECT_TYPE"]

# Property ID enums (implicit sequential after _NONE = 0)
PROCESS_PROPS = ["NONE", "COMMAND_LINE", "CREATE_TIME", "IS_SYSTEM_PROCESS", "IS_CRITICAL", "IS_DEBUGGED", "PID",
                 "PROTECTION_LEVEL", "PROTECTION_TYPE", "PROTECTION_SIGNER", "ARCHITECTURE", "IS_WOW64",
                 "SUBSYSTEM_TYPE", "SESSION_ID", "SIGNATURE_LEVEL", "SECTION_SIGNATURE_LEVEL", "EXTENDED_INFO_FLAGS",
                 "START_KEY", "PACKAGE_FAMILY_NAME", "EXIT_STATUS", "IMAGE_FILE_NT_PATH", "IMAGE_FILE_DOS_PATH",
                 "IS_WESP_CLIENT", "IS_WESP_CLIENT_SELF"]
TOKEN_PROPS = ["NONE", "DEFAULT_DACL", "IS_IMPERSONATING", "IMPERSONATION_LEVEL", "GROUPS", "OWNER", "PRIMARY_GROUP",
               "PRIVILEGES", "SESSION_ID", "TOKEN_TYPE", "USER_SID", "INTEGRITY_LEVEL", "ELEVATION_TYPE"]
FILE_PROPS = ["NONE", "FILE_ID_128", "ATTRIBUTES", "CREATION_TIME", "LAST_ACCESS_TIME", "LAST_WRITE_TIME", "CHANGE_TIME",
              "EA_LIST", "IS_REPARSE_POINT", "IS_SYMLINK", "IS_DIRECTORY", "IS_DIRECTORY_CASE_SENSITIVE",
              "SECURITY_DESCRIPTOR", "NUMBER_OF_LINKS", "REPARSE_TAG", "REPARSE_BUFFER", "CACHED_SIGNING_LEVEL",
              "ADS_NAMES", "USN"]
STREAM_PROPS = ["NONE", "NAME", "SIZE", "ALLOCATION_SIZE", "IS_ADS"]

# Which properties we ask for (skip noisy/blob ones)
WANT_PROCESS = [n for n in PROCESS_PROPS[1:]]
WANT_TOKEN = ["IS_IMPERSONATING", "OWNER", "SESSION_ID", "TOKEN_TYPE", "USER_SID", "INTEGRITY_LEVEL", "ELEVATION_TYPE"]
WANT_FILE = ["FILE_ID_128", "ATTRIBUTES", "CREATION_TIME", "LAST_ACCESS_TIME", "LAST_WRITE_TIME", "CHANGE_TIME",
             "IS_REPARSE_POINT", "IS_SYMLINK", "IS_DIRECTORY", "NUMBER_OF_LINKS", "REPARSE_TAG",
             "CACHED_SIGNING_LEVEL", "ADS_NAMES", "USN"]

# ---------------------------------------------------------------- helpers
def filetime(v):
    if not v: return None
    try:
        return (datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
                + datetime.timedelta(microseconds=v // 10)).isoformat()
    except OverflowError:
        return hex(v)

advapi = ctypes.WinDLL("advapi32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
kernel32.LocalFree.argtypes = [ctypes.c_void_p]

def sid_str(p):
    if not p: return None
    s = wt.LPWSTR()
    if advapi.ConvertSidToStringSidW(p, ctypes.byref(s)):
        r = s.value; kernel32.LocalFree(s); return r
    return None

INTEGRITY = {0x0: "Untrusted", 0x1000: "Low", 0x2000: "Medium", 0x2100: "MediumPlus", 0x3000: "High",
             0x4000: "System", 0x5000: "Protected"}

def decode(prop):
    t = VT[prop.Type] if 0 <= prop.Type < len(VT) else f"type{prop.Type}"
    v = prop.Value
    lo32 = v & 0xFFFFFFFF
    if t == "ERROR":           return {"error": f"0x{lo32:08X}"}
    if t == "BOOL":            return bool(lo32)
    if t in ("UINT8",):        return v & 0xFF
    if t in ("UINT16",):       return v & 0xFFFF
    if t in ("UINT32", "SIGNING_LEVEL", "IMPERSONATION_LEVEL", "TOKEN_TYPE", "TOKEN_ELEVATION_TYPE",
             "SUBSYSTEM_INFORMATION_TYPE", "FO_TARGET_OBJECT_TYPE", "DEVICE_TYPE", "STORAGE_BUS_TYPE"):
        return lo32
    if t == "INT32":           return ctypes.c_int32(lo32).value
    if t == "NTSTATUS":        return f"0x{lo32:08X}"
    if t in ("UINT64", "USN"): return v
    if t == "FILETIME":        return filetime(v)
    if t == "UNICODE_STRING":  return ESP_UNICODE_STRING.from_address(v).text() if v else None
    if t == "SID":             return sid_str(v)
    if t == "GUID":            return str(GUID.from_address(v)) if v else None
    if t == "FILE_ID_128":     return ctypes.string_at(v, 16)[::-1].hex() if v else None
    if t == "BUFFER":
        if not v: return None
        b = ESP_BUFFER.from_address(v); return ctypes.string_at(b.Data, b.DataSize).hex() if b.Data else ""
    if t == "STRING_LIST":
        if not v: return []
        sl = ESP_STRING_LIST.from_address(v); return [sl.Strings[i].text() for i in range(sl.StringsCount)]
    return {"type": t, "raw": hex(v)}

def hres(hr): return f"0x{hr & 0xFFFFFFFF:08X}"

# ---------------------------------------------------------------- espclient binding
class Esp:
    def __init__(self, path=r"C:\Windows\System32\espclient.dll"):
        self.dll = ctypes.WinDLL(path)
        H, P, U32, VP = ctypes.c_long, ctypes.POINTER, ctypes.c_uint32, ctypes.c_void_p
        def f(name, args, res=H):
            fn = getattr(self.dll, name); fn.argtypes = args; fn.restype = res; setattr(self, name, fn)
        f("EspFreeMemory", [VP], None)
        f("EspEnumerateRegisteredClients", [P(U32), P(P(GUID))])
        f("EspEnumerateConnectedClients", [P(U32), P(P(GUID))])
        f("EspQueryClientDescriptor", [P(GUID), P(P(ESP_CLIENT_DESCRIPTOR))])
        f("EspRegisterClient", [P(ESP_CLIENT_DESCRIPTOR)])
        f("EspUnregisterClient", [P(GUID)])
        f("EspConnectClient", [P(GUID), P(VP)])
        f("EspDisconnectClient", [VP])
        f("EspCreateProcessReference", [VP, U32, P(VP)])
        f("EspCreateProcessTokenReference", [VP, U32, P(VP)])
        f("EspCreateFileReferenceByPath", [VP, P(ESP_PATH), P(VP)])
        f("EspCreateFileStreamReferenceByPath", [VP, P(ESP_PATH), P(VP)])
        f("EspGetEventObjectFromReference", [VP, P(VP)])
        f("EspGetEventObjectId", [VP, P(ctypes.c_uint64)])
        f("EspCloseEventObjectReference", [VP])
        for q in ("Process", "Token", "File", "FileStream"):
            f(f"EspQuery{q}Properties", [VP, U32, P(U32), P(P(ESP_PROPERTY))])

    def guid_list(self, fn):
        n = ctypes.c_uint32(); arr = ctypes.POINTER(GUID)()
        hr = fn(ctypes.byref(n), ctypes.byref(arr))
        if hr < 0: return hr, []
        out = [GUID.from_buffer_copy(arr[i]) for i in range(n.value)]
        if arr: self.EspFreeMemory(arr)
        return hr, out

    def descriptor(self, g):
        p = ctypes.POINTER(ESP_CLIENT_DESCRIPTOR)()
        hr = self.EspQueryClientDescriptor(ctypes.byref(g), ctypes.byref(p))
        if hr < 0: return {"error": hres(hr)}
        d = p.contents; r = {"name": d.ClientName, "altitude": d.Altitude}
        self.EspFreeMemory(p); return r

    def query(self, kind, obj, names, table):
        ids = (ctypes.c_uint32 * len(names))(*[table.index(n) for n in names])
        props = ctypes.POINTER(ESP_PROPERTY)()
        hr = getattr(self, f"EspQuery{kind}Properties")(obj, len(names), ids, ctypes.byref(props))
        if hr < 0: return {"_error": hres(hr)}
        out = {}
        for i, n in enumerate(names):
            pr = props[i]
            out[n.lower()] = decode(pr)
        self.EspFreeMemory(props)
        return out

    def with_ref(self, create, *args):
        """create a reference, yield (object, object_id), close it."""
        ref = ctypes.c_void_p()
        hr = create(*args, ctypes.byref(ref))
        if hr < 0: return hr, None, None
        obj = ctypes.c_void_p(); oid = ctypes.c_uint64()
        hr2 = self.EspGetEventObjectFromReference(ref, ctypes.byref(obj))
        if hr2 >= 0: self.EspGetEventObjectId(obj, ctypes.byref(oid))
        return hr2, ref, (obj, oid.value)

# ---------------------------------------------------------------- inventory (read-only)
def sha256(p):
    try:
        h = hashlib.sha256(); h.update(open(p, "rb").read()); return h.hexdigest()
    except OSError as e:
        return f"unreadable: {e.strerror}"

def file_version(p):
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command",
                              f"(Get-Item '{p}').VersionInfo.FileVersion"], capture_output=True, text=True, timeout=20)
        return out.stdout.strip() or None
    except Exception:
        return None

def reg_values(key):
    import winreg
    out = {}
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            i = 0
            while True:
                try: n, v, t = winreg.EnumValue(k, i)
                except OSError: break
                out[n] = v.hex() if isinstance(v, bytes) else v; i += 1
    except OSError as e:
        out["_error"] = e.strerror
    return out

def inventory(esp):
    sysroot = os.environ.get("SystemRoot", r"C:\Windows")
    comps = {}
    for name, path in [("wesp.sys", rf"{sysroot}\System32\drivers\wesp.sys"),
                       ("wesp_elam.sys", rf"{sysroot}\System32\drivers\wesp_elam.sys"),
                       ("espclient.dll", rf"{sysroot}\System32\espclient.dll")]:
        st = os.stat(path) if os.path.exists(path) else None
        comps[name] = {"path": path, "present": bool(st), "size": st.st_size if st else None,
                       "mtime_utc": datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat() if st else None,
                       "sha256": sha256(path) if st else None, "version": file_version(path) if st else None}
    services = {s: reg_values(rf"SYSTEM\CurrentControlSet\Services\{s}") for s in ("wesp", "wespelam")}
    services["wesp"]["Instances"] = reg_values(r"SYSTEM\CurrentControlSet\Services\wesp\Instances\wesp Instance")
    for s in services.values(): s.pop("Security", None)
    try:
        fl = subprocess.run(["fltmc", "filters"], capture_output=True, text=True, timeout=20)
        fltmc = [l for l in fl.stdout.splitlines() if "wesp" in l.lower()] or fl.stdout.strip()[:300]
    except Exception as e:
        fltmc = str(e)

    clients = {}
    hr_r, reg = esp.guid_list(esp.EspEnumerateRegisteredClients)
    hr_c, con = esp.guid_list(esp.EspEnumerateConnectedClients)
    conset = {str(g) for g in con}
    for g in reg:
        clients[str(g)] = {**esp.descriptor(g), "registered": True, "connected": str(g) in conset}
    for g in con:
        clients.setdefault(str(g), {**esp.descriptor(g), "registered": False, "connected": True})
    return {"components": comps, "services": services, "fltmc": fltmc,
            "clients": {"enumerate_registered_hr": hres(hr_r), "enumerate_connected_hr": hres(hr_c),
                        "items": clients}}

# ---------------------------------------------------------------- snapshot (temporary client)
def list_pids():
    class PE(ctypes.Structure):
        _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                    ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
                    ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", wt.LONG), ("dwFlags", wt.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]
    kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    h = kernel32.CreateToolhelp32Snapshot(2, 0)
    e = PE(); e.dwSize = ctypes.sizeof(PE); out = []
    ok = kernel32.Process32FirstW(h, ctypes.byref(e))
    while ok:
        out.append((e.th32ProcessID, e.th32ParentProcessID, e.szExeFile))
        ok = kernel32.Process32NextW(h, ctypes.byref(e))
    kernel32.CloseHandle(h); return out

def snapshot(esp, paths):
    cid = uuid.uuid4(); g = GUID.from_uuid(cid)
    # Unique altitude in a high, unlikely-used range; WESP altitude is independent of FltMgr altitude.
    alt = f"999{cid.int % 1000000:06d}"
    desc = ESP_CLIENT_DESCRIPTOR(g, "wesp_forensics (temporary)", alt)
    result = {"temp_client": {"id": str(cid), "altitude": alt}}
    hr = esp.EspRegisterClient(ctypes.byref(desc))
    result["temp_client"]["register_hr"] = hres(hr)
    if hr < 0:
        result["_error"] = "EspRegisterClient failed (admin and/or a WESP-capable signed client may be required)"
        return result
    client = ctypes.c_void_p()
    try:
        hr = esp.EspConnectClient(ctypes.byref(g), ctypes.byref(client))
        result["temp_client"]["connect_hr"] = hres(hr)
        if hr < 0: return result
        procs = []
        for pid, ppid, exe in list_pids():
            rec = {"pid": pid, "toolhelp_ppid": ppid, "toolhelp_exe": exe}
            hr2, ref, obj = esp.with_ref(esp.EspCreateProcessReference, client, pid)
            if obj:
                rec["wesp_object_id"] = obj[1]
                rec["process"] = esp.query("Process", obj[0], WANT_PROCESS, PROCESS_PROPS)
            else:
                rec["process"] = {"_error": hres(hr2)}
            if ref: esp.EspCloseEventObjectReference(ref)
            hr3, tref, tobj = esp.with_ref(esp.EspCreateProcessTokenReference, client, pid)
            if tobj:
                t = esp.query("Token", tobj[0], WANT_TOKEN, TOKEN_PROPS)
                il = t.get("integrity_level")
                if isinstance(il, int): t["integrity_name"] = INTEGRITY.get(il, hex(il))
                rec["token"] = t
            else:
                rec["token"] = {"_error": hres(hr3)}
            if tref: esp.EspCloseEventObjectReference(tref)
            procs.append(rec)
        result["processes"] = procs

        files = []
        for p in paths:
            p = os.path.abspath(p)
            buf = ctypes.create_unicode_buffer(p)
            ep = ESP_PATH(ESP_PATH_FORMAT_DOS, ESP_UNICODE_STRING(len(p) * 2, ctypes.cast(buf, ctypes.c_void_p)))
            rec = {"path": p}
            hr4, ref, obj = esp.with_ref(esp.EspCreateFileReferenceByPath, client, ctypes.byref(ep))
            rec["file"] = esp.query("File", obj[0], WANT_FILE, FILE_PROPS) if obj else {"_error": hres(hr4)}
            if ref: esp.EspCloseEventObjectReference(ref)
            hr5, sref, sobj = esp.with_ref(esp.EspCreateFileStreamReferenceByPath, client, ctypes.byref(ep))
            rec["stream"] = esp.query("FileStream", sobj[0], STREAM_PROPS[1:], STREAM_PROPS) if sobj else {"_error": hres(hr5)}
            if sref: esp.EspCloseEventObjectReference(sref)
            files.append(rec)
        result["files"] = files
    finally:
        if client.value: result["temp_client"]["disconnect_hr"] = hres(esp.EspDisconnectClient(client))
        result["temp_client"]["unregister_hr"] = hres(esp.EspUnregisterClient(ctypes.byref(g)))
    return result

# ---------------------------------------------------------------- main
def default_artifact_paths():
    r = os.environ.get("SystemRoot", r"C:\Windows")
    cands = [rf"{r}\Prefetch", rf"{r}\appcompat\Programs\Amcache.hve", rf"{r}\System32\config\SYSTEM",
             rf"{r}\System32\sru\SRUDB.dat"]
    pf = rf"{r}\Prefetch"
    try:
        cands += sorted((os.path.join(pf, f) for f in os.listdir(pf) if f.lower().endswith(".pf")),
                        key=os.path.getmtime, reverse=True)[:20]
    except OSError:
        pass
    return cands

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["inventory", "snapshot", "all"])
    ap.add_argument("--path", action="append", default=[], help="file to query via WESP (repeatable)")
    ap.add_argument("--no-default-paths", action="store_true", help="don't add Prefetch/Amcache/SYSTEM/SRUM paths")
    ap.add_argument("--out", help="write JSON here instead of stdout")
    a = ap.parse_args()
    esp = Esp()
    rep = {"tool": "wesp_forensics", "collected_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "host": os.environ.get("COMPUTERNAME"), "is_admin": bool(ctypes.windll.shell32.IsUserAnAdmin())}
    if a.mode in ("inventory", "all"): rep["inventory"] = inventory(esp)
    if a.mode in ("snapshot", "all"):
        paths = a.path + ([] if a.no_default_paths else default_artifact_paths())
        rep["snapshot"] = snapshot(esp, paths)
    s = json.dumps(rep, indent=2, ensure_ascii=False, default=str)
    if a.out: open(a.out, "w", encoding="utf-8").write(s); print(f"written: {a.out}")
    else: print(s)

if __name__ == "__main__":
    main()
