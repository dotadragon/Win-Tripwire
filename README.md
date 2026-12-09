# Win-Tripwire

Win-Tripwire is an open-source, lightweight Windows deception and active-response tool powered by a **user-mode Rust Windows Service + Native NTFS Oplock (`FSCTL_REQUEST_OPLOCK`) & Event 4663 / Event 4719 SACL** monitoring architecture, paired with a compact Tauri v2 / WebView2 Command Deck UI.

Instead of competing as a full kernel EDR or virus scanner, Win-Tripwire plants **non-destructive canary decoys** in common target directories (browser profiles, crypto wallets, developer `.env` / `.ssh` / cloud credentials, and chat/game session paths) and watches them with dual user-mode sensors so unauthorized reads trigger fast process attribution and optional containment.

---

## Architecture

1. **Elevated Windows Service (`tripwire-agent.exe` -> `WinTripwire`)**
   - **Primary Sensor (< 20 ms):** Native NTFS **Oplock (`FSCTL_REQUEST_OPLOCK`)** completion port (`CreateIoCompletionPort` / `GetQueuedCompletionStatus`) combined with `NtQueryInformationFile(FileProcessIdsUsingFileInformation)` for immediate reader PID attribution.
   - **Backup & Tamper Sensor:** Live Windows Security Log **`EvtSubscribe`** for **Event 4663** (NTFS read audit SACLs) and **Event 4719** (System audit policy modification tamper detection with automatic policy re-arm).
   - **Auto-Heal Watchdog (30s):** Re-arms dropped Oplock handles and resubscribes `EvtSubscribe` automatically if interrupted.
   - **PID + CreateTime Attribution:** Verifies `QueryFullProcessImageNameW`, process `CreateTime` (`GetProcessTimes`), `NtQueryInformationProcess(ProcessBasicInformation)` parent PID, SHA-256 binary digest (`BCrypt`), PE command-line & IOC extraction, and Authenticode signature verification (`WinVerifyTrust`).
   - **Containment Actions:** Suspends/resumes/terminates verified process trees (`NtSuspendProcess` / `NtResumeProcess` / `TerminateProcess`) with `PID + CreateTime` verification and protected-OS-process guards, plus optional per-executable outbound blocking via **Windows Filtering Platform (WFP)**.
   - **4-Tier Alert Cascade:**
     1. Direct Named Pipe push (`\\.\pipe\win-tripwire-alerts`) with 500 ms ACK to running `Win-Tripwire.exe`.
     2. Session 0 -> Session 1 auto-spawn (`WTSGetActiveConsoleSessionId` -> `WTSQueryUserToken` -> `CreateProcessAsUserW`) when the tray/UI app is closed.
     3. Interactive Session 1 fallback dialog (`WTSSendMessageW`).
     4. Durable unacknowledged incident queue (`pending_incidents.json`).

2. **Desktop Command Deck (`Win-Tripwire.exe`)**
   - Tauri v2 + WebView2 UI with Three.js orbital sensor view, incident timeline, one-click containment modal (**Kill Process**, **Keep Frozen**, **Cut / Release Network**, **Allow Once / Trust**), and tray idle memory trimming (`< 12 MB` private working set when minimized/idle).
   - Strict CSP (`script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`) and DOM-safe `textContent` rendering for all untrusted process telemetry.

3. **CLI & Lifecycle Manager (`bin/cli.js`)**
   - Handles initialization (`init`), live health status (`status`), WFP failsafe cleanup (`release`), and clean decoy/service removal (`uninstall`).

---

## Non-Destructive Decoy Paths

Win-Tripwire **never overwrites, truncates, re-permissions, or attaches SACLs to pre-existing user files**.
- During `init`, if a target path (such as an existing Chrome profile, Discord database, Exodus wallet, `.ssh` key, or `.env.backup`) already exists on disk and is not already tracked as a Win-Tripwire canary (`created: true` in `C:\ProgramData\win-tripwire\manifest.json`), Win-Tripwire relocates its decoy to a non-colliding sibling canary name (`<stem>.tripwire-canary<ext>`) in the same folder.
- Existing personal files remain untouched and untracked; `uninstall` removes only decoys and empty directories created by Win-Tripwire.

---

## Security & Trust Model

- **Hardened Named Pipe & Bearer Auth:** Write IPC operations over `\\.\pipe\win-tripwire-ipc` require Administrator (`LocalSystem` / `BUILTIN\Administrators`) SID or a per-session random bearer token (`ipc.token` / `user-ipc.token`).
- **Cryptographic Trust Pinning:** Trusting an application records its normalized path, **SHA-256 hash**, and **`WinVerifyTrust` signer status**. Modifying a trusted binary on disk invalidates trust automatically. Scripting hosts and Windows LOLBins (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `python.exe`, `pythonw.exe`, `node.exe`) cannot be blindly trusted.
- **Hardened Service DACL:** `WinTripwire` grants `Full Control` only to `LocalSystem` and `BUILTIN\Administrators` and `Read-Only` status query access to `Authenticated Users`.

---

## Threat Model & Limitations (What It Cannot Catch)

Win-Tripwire runs entirely in **user mode** (`LocalSystem` service + Windows Event Log + NTFS Oplock handles). It is an early-warning deception layer and **cannot catch**:
- **Raw volume / MFT / disk-sector reads:** Tools or malware opening `\\.\PhysicalDrive*` or parsing raw NTFS/Volume Shadow Copy snapshots bypass user-mode file-handle open semantics, Oplock breaks, and Event 4663 SACLs.
- **Kernel-mode drivers / direct syscalls (BYOVD):** A kernel driver or privileged rootkit can suppress ETW/EventLog delivery, detach Oplocks, or terminate user-mode services directly.
- **Process injection into already-allowlisted system binaries:** Code injected into trusted OS processes (e.g., an already running AV/indexer process) may evade path/hash allowlists unless caught by behavioral heuristics.
- **`SYSTEM`-level attackers:** An attacker who already holds `NT AUTHORITY\SYSTEM` privileges can stop services, strip SACLs, or alter security policies before accessing real credentials.

---

## Quick Start (Administrator PowerShell)

```powershell
# Install dependencies and build UI + Rust binaries
npm install
npm run build:ui
cargo build --release --manifest-path agent/Cargo.toml
npm run build:app

# Initialize decoys, audit policies, and the WinTripwire service
node .\bin\cli.js init

# Check live telemetry status
node .\bin\cli.js status

# Release all WFP network isolation rules if needed
node .\bin\cli.js release

# Remove decoys and stop/remove service cleanly
node .\bin\cli.js uninstall
```

---

## License

Licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for vulnerability disclosure details and architectural boundaries.
