# Security Policy

> **Defensive Tooling Statement:** Win-Tripwire is strictly a defensive blue-team canary deception and host self-protection tool. Its synthetic decoys are completely inert, non-executable placeholder artifacts, and included verification scripts (`dev/`) run strictly local self-tests against the user's own host or sandbox VM.

## Supported Versions

| Version | Supported | Security Updates |
| ------- | --------- | ---------------- |
| `v0.1.x` | Yes | Active fixes & advisories on `main` |
| `< v0.1.0` | No | Pre-release snapshots; upgrade to `v0.1.0+` |

## Reporting a Vulnerability

Please report suspected vulnerabilities privately rather than opening a public GitHub issue:

- **Channel:** GitHub Private Vulnerability Reporting on `dotadragon/Win-Tripwire` (**Security → Advisories → Report a vulnerability**).
- **Include:** Affected component (`agent`, `app/src-tauri`, `ui`, `bin`, or `nsis`), reproduction steps, Windows version/architecture, and proof-of-concept details.

### Response SLA
- **Initial acknowledgment:** Within **48 hours** of report receipt.
- **Triage & severity assessment:** Within **7 days**.
- **Coordinated disclosure & patch target:** Critical/High issues targeted within **14–30 days** before public advisory publication.

## Security Architecture & Boundaries

Win-Tripwire uses a split privilege model across Session 0 and Session 1:

1. **Elevated Windows Service (`tripwire-agent.exe` / `WinTripwire`)** running as `NT AUTHORITY\SYSTEM`:
   - Plants non-destructive canary files and arms native **NTFS Oplocks (`FSCTL_REQUEST_OPLOCK`)** plus live **SACL Security Event 4663 / Event 4719** `EvtSubscribe` sensors.
   - Enforces a hardened service DACL (full control restricted to `LocalSystem` and `BUILTIN\Administrators`; read-only status query for `Authenticated Users`).
   - Enforces SID-restricted Named Pipe DACLs (`\\.\pipe\win-tripwire-ipc`) plus per-session CSPRNG bearer authentication (`ipc.token` / `user-ipc.token`).
   - Verifies process attribution (`PID + CreateTime`, full image path, SHA-256 hash, `WinVerifyTrust` Authenticode verification) and refuses to terminate or block protected OS system PIDs/paths (`ntoskrnl`, `smss`, `csrss`, `wininit`, `lsass`, `services`).
   - Enforces strict SHA-256 + signer pinning on Trust rules and blocks blind allowlisting of Windows scripting hosts / LOLBins (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `python.exe`, `pythonw.exe`, `node.exe`).
   - Scopes **Windows Filtering Platform (WFP)** outbound isolation filters (`ALE_AUTH_CONNECT` V4/V6) strictly per offending executable path, with fail-safe removal via `wtw release` or `node .\bin\cli.js release`.

2. **Interactive Desktop Shell (`Win-Tripwire.exe`, Tauri v2 / WebView2)** running as the interactive user:
   - Locks WebView2 CSP to `default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'` (zero inline script execution, zero remote origins).
   - Renders untrusted process telemetry (`command_line`, paths, extracted IOCs) exclusively with `textContent` and explicit DOM element construction (no `innerHTML` interpolation).
   - Restricts `tripwire_ipc` commands from the UI layer to an explicit read/write operation allowlist.

## Scope & Known Threat-Model Limits

Win-Tripwire is a **user-mode** deception layer and does not defend against:
- **Raw volume / MFT / disk-sector reads** (`\\.\PhysicalDrive*`, raw NTFS parsing) or Volume Shadow Copy extraction bypassing Win32 file handles.
- **Malicious kernel drivers (BYOVD) / rootkits** operating below user mode.
- **Process injection into already-allowlisted signed binaries** (unless caught by downstream behavioral rules).
- **Pre-existing `NT AUTHORITY\SYSTEM` compromise** disabling the service or audit policies before decoy access (mitigated against non-SYSTEM audit policy tampering via Security Event 4719 auto-rearm).
