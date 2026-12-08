# wesp_forensics

A small, dependency-free Python tool that pulls forensic data out of the **Windows Endpoint Security Platform (WESP)**. It uses only the WESP core:

| Component | Role |
|---|---|
| `wesp.sys` | Kernel driver and file system minifilter ("FSFilter Anti-Virus" group, altitude 329500, boot start). Raises process, thread, image, registry, handle, file and volume events. |
| `wesp_elam.sys` | Early-launch driver. Watches boot-start drivers as they load. |
| `espclient.dll` | User-mode client API (`espclient.h` / `esptypes.h`). |

The tool never connects as, reads the configuration of, or changes any third-party WESP client.

> **Status:** experimental. The WESP build this was written against is a preview (`0.1.0.158348131`). Only the file, service and driver part of `inventory` has been tested, and only without admin rights. The WESP API calls (client enumeration, `snapshot`) have not been tested yet, because the API returns `E_ACCESSDENIED` to non-admin callers. See [Limitations](#limitations).

---

## Requirements

- Windows with WESP installed (`C:\Windows\System32\espclient.dll`)
- Python 3.8+ (standard library only)
- **An elevated (Administrator) shell** for all WESP API calls. Without one you get only the file, service and driver inventory.

## Usage

```text
python wesp_forensics.py {inventory|snapshot|all} [--path FILE]... [--no-default-paths] [--out report.json]
```

| Mode | Changes system state? | What it collects |
|---|---|---|
| `inventory` | **No** | SHA-256, version and modification time of the WESP binaries; `wesp` / `wespelam` service and minifilter registry settings; `fltmc` output; registered and connected WESP clients (GUID, name, altitude). |
| `snapshot` | **Yes, temporarily** | Registers a temporary client, queries process, token and file properties through WESP, then disconnects and unregisters it. |
| `all` | Yes (because of `snapshot`) | Both. |

Options:

- `--path FILE`: add a file for WESP to query. You can repeat it.
- `--no-default-paths`: don't add the default artifact paths (see below).
- `--out FILE`: write the JSON to a file instead of stdout.

### Examples

```powershell
# Read-only triage. Safe on an evidence system.
python -I wesp_forensics.py inventory --out inventory.json

# Full collection on a lab or live-response host
python -I wesp_forensics.py all --out report.json

# Query only specific files
python -I wesp_forensics.py snapshot --no-default-paths --path C:\Users\Public\evil.exe
```

## What gets collected

### Processes (`snapshot`)
For every live PID (via `EspCreateProcessReference` → `EspQueryProcessProperties`):
command line, create time, image NT/DOS path, PID, session, architecture, WOW64, subsystem (Win32/WSL), signature level, section signature level, PPL protection level/type/signer, critical, debugged, package family name, start key, exit status, and whether the process is itself a WESP client.

### Tokens (`snapshot`)
For each process token (via `EspCreateProcessTokenReference` → `EspQueryTokenProperties`): user SID, owner SID, integrity level (with a readable name), elevation type, token type, session, impersonation state.

### Files (`snapshot`)
For each path (via `EspCreateFileReferenceByPath` / `EspCreateFileStreamReferenceByPath`): 128-bit file ID, attributes, creation, last access, last write and change times, USN, hard link count, reparse point/tag, symlink, alternate data stream names (for example `Zone.Identifier`), cached signing level, and stream size.

Unless `--no-default-paths` is given, the tool queries these forensic artifact locations:

- `C:\Windows\Prefetch` and the 20 most recently modified `*.pf` files
- `C:\Windows\appcompat\Programs\Amcache.hve`
- `C:\Windows\System32\config\SYSTEM` (holds ShimCache, BAM, Services, USBSTOR)
- `C:\Windows\System32\sru\SRUDB.dat`

## How WESP maps to classic artifacts

WESP is a **live event and policy pipeline**, not an artifact store. It does not parse Prefetch or ShimCache. Instead it gives you the same facts as they happen, or it watches the artifacts being written or tampered with. The table shows which WESP events a full event-collection client could use. This tool takes only a point-in-time snapshot.

| Artifact / question | WESP event types | Notes |
|---|---|---|
| Prefetch (execution) | `PROCESS_CREATE`, `PROCESS_LOAD_IMAGE`, `FO_WRITE` / `FS_SET_FILE_INFORMATION` on `*.pf` | Richer than Prefetch: command line, parent chain, token, signature level. Also catches `.pf` deletion. |
| ShimCache / AppCompatCache | `REG_SET_VALUE_KEY` with `OldData` / `NewData` | The blob is flushed at shutdown, so you see the flush and any tampering. |
| Amcache | `REG_LOAD_KEY`, `REG_SET_VALUE_KEY`, file events on `Amcache.hve` | |
| BAM/DAM, UserAssist, RunMRU, ShellBags | `REG_SET_VALUE_KEY` | Records the writer process and the time. |
| Persistence (Run keys, services, tasks) | `REG_CREATE_KEY`, `REG_SET_VALUE_KEY`, `FO_CREATE` / `FO_WRITE` | |
| Driver loads | `BOOT_LOAD_DRIVER` | **The only source of hashes in WESP:** Authenticode image hash, signer certificate thumbprint, publisher, issuer. |
| $MFT / $UsnJrnl / timestomping | `FO_*`, `FS_SET_FILE_INFORMATION`, file properties `USN`, `FILE_ID_128`, timestamps | |
| Hive dumping (`reg save SAM`) | `REG_SAVE_KEY`, `REG_RESTORE_KEY`, `REG_REPLACE_KEY` | |
| LSASS access | `OB_CREATE_HANDLE`, `OB_DUPLICATE_HANDLE` | |
| Named pipes / C2 | `PIPE_CREATE`, `MAILSLOT_CREATE` | |
| USB devices | `VOLUME_MOUNT` and disk properties (serial number, vendor, product, bus type, removable) | |
| Lateral movement over SMB | `FO_CREATE` → `ESP_REMOTE_CLIENT` (share, SID, IP, port) | |
| Code injection | `THREAD_CREATE` with the file mapped at the start address | |
| Process doppelgänging | `KTM_TRANSACTION_COMMIT` / `ROLLBACK` | |

**Not provided by WESP:** network connection events, file and process hashes (only boot drivers have hashes), event logs, SRUM contents, memory contents. `EventId` is a sequence number. Timestamps come from the `EVENT_TIME` property.

**WESP as an artifact in itself:** the list of registered clients shows which security products subscribe to the platform. A WESP client with `BLOCK` or `MODIFY` capabilities can hide or change events. An unexpected registered client is therefore an anti-forensics indicator, and `inventory` reports it.

## Output

The output is one JSON document:

```json
{
  "tool": "wesp_forensics",
  "collected_utc": "...",
  "host": "...",
  "is_admin": true,
  "inventory": { "components": {}, "services": {}, "fltmc": [], "clients": {} },
  "snapshot":  { "temp_client": {}, "processes": [], "files": [] }
}
```

When a call fails, the result shows the HRESULT, as `"_error": "0x80070005"` or `"register_hr"`. The tool does not stop on a single failure.

## Forensic soundness

- `inventory` is read-only.
- `snapshot` calls `EspRegisterClient` with a random GUID and a high WESP altitude. It uses only client-session lifetime objects and calls `EspDisconnectClient` and `EspUnregisterClient` in a `finally` block. `EspUnregisterClient` deletes all persisted state of that client. The registration can still leave traces (driver state, telemetry from other WESP clients). **Don't run `snapshot` on an evidence system** unless that is acceptable. Use `inventory` instead.
- Run Python with `-I` (isolated mode) so modules in the current directory are not loaded.

## Limitations

- **Admin is required.** All WESP API calls return `0x80070005` without elevation.
- **Capabilities may depend on the client's certificate** (according to the WESP docs). An unsigned script might be refused even with admin rights.
- **Property ID numbers are derived** from the documented enum order (`_NONE = 0`, then sequential), not from headers. Check the first elevated run against expectations.
- **No live event capture.** Subscribing to events needs `ESP_RULE_CONFIG` / `ESP_FILTER` layouts, which can only be bound safely with the SDK headers (`espclient.h`, `esptypes.h`). The headers were not available when this was written.
- WESP is a preview. The API and the docs may change.

## References

- WESP API reference: <https://learn.microsoft.com/en-us/windows/win32/wesp/wesp-api-reference>
- Clients: `wesp-clients` · Event queues: `wesp-event-queue-management`, `wesp-event-queue-delivery`
- Objects and properties: `wesp-execution-objects`, `wesp-file-objects`, `wesp-property-queries`, `wesp-execution-property-ids`, `wesp-file-property-ids`
- Events: `wesp-process-events`, `wesp-registry-events`, `wesp-file-object-events`, `wesp-boot-driver-events`

(All pages are under `https://learn.microsoft.com/en-us/windows/win32/wesp/`.)
