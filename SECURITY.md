# Security Policy

## Supported Versions

Security fixes are applied to the active default branch of `dotadragon/Win-Tripwire`.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately rather than opening a public issue:
- Use GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on `dotadragon/Win-Tripwire`.
- Include the affected component (`agent`, `app/src-tauri`, `ui`, or `bin/cli.js`), reproduction steps, Windows build/edition, and proof-of-concept details.

## Security Architecture & Boundaries

Win-Tripwire runs a dual-component architecture:
1. **Elevated Windows Service (`tripwire-agent.exe` / `WinTripwire`)** running under `LocalSystem`:
   - Plants non-destructive decoy files and arms native **NTFS Oplocks (`FSCTL_REQUEST_OPLOCK`)** plus **SACL Security Event 4663 / Event 4719** subscriptions.
   - Authenticates write IPC operations over SID-restricted Named Pipes (`\\.\pipe\win-tripwire-ipc`) using per-session random bearer tokens (`ipc.token` / `user-ipc.token`).
   - Enforces process attribution (`PID + CreateTime` + SHA-256 + `WinVerifyTrust` Authenticode check) and suspends/terminates verified process trees only after checking protected OS PIDs and paths.
   - Enforces SHA-256 + signer pinning on trusted rules and blocks trust registration for scripting hosts and LOLBins (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `python.exe`, `pythonw.exe`, `node.exe`).
2. **Desktop Shell (`Win-Tripwire.exe`, WebView2 / Tauri v2)** running in the interactive user session:
   - Enforces a strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`) and renders untrusted process telemetry (`command_line`, paths, extracted indicators) exclusively via `textContent` and explicit DOM construction (no HTML interpolation).
   - Restricts `tripwire_ipc` commands to an explicit read/write op allowlist.

## Known Threat-Model Limits

Win-Tripwire operates purely in **user mode** (`LocalSystem` service + Windows Event Log / NTFS Oplock handles). It is designed as an early-warning deception layer and cannot catch:
- Raw volume / MFT / disk-sector reads (`\\.\PhysicalDrive*`, raw NTFS parsing) or Volume Shadow Copy snapshots bypassing file-handle open semantics.
- Direct syscalls or kernel drivers (BYOVD) that evade standard Win32 user-mode containment or kill the service from kernel space.
- Arbitrary code injected into an already-allowlisted system binary (e.g., compromised AV/indexer process) unless caught by heuristic rules.
- Physical or `SYSTEM`-level attackers who strip SACLs or uninstall the service prior to accessing targets (mitigated against non-system audit-policy tampering via Security Event 4719 auto-heal).
