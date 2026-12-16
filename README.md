# Win-Tripwire

Win-Tripwire is an open-source, lightweight Windows deception and containment tool powered by a **user-mode Rust Windows Service (`tripwire-agent.exe`) + Native NTFS Oplock (`FSCTL_REQUEST_OPLOCK`) & Event 4663 / Event 4719 SACL** sensors, paired with a native **Tauri v2 / WebView2** desktop Command Deck (`Win-Tripwire.exe`) and standalone Rust terminal CLI (`wtw.exe`).

Instead of competing as a full kernel EDR or signature scanner, Win-Tripwire plants **non-destructive canary decoys** in common infostealer target locations (browser profiles, Discord LevelDB, crypto wallets, SSH keys, cloud credentials, and developer `.env` files). When an unverified process opens a bait file, a kernel NTFS Oplock break triggers instant PID attribution and optional containment before bytes are exfiltrated.

---

## Quick Start (One-Click Windows Installer)

End users **do not need Node.js, Rust, or developer tools**:

1. Download **`Win-Tripwire-Setup.exe`** (and verify against `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/dotadragon/Win-Tripwire/releases).
2. Run **`Win-Tripwire-Setup.exe`** and accept the Windows Administrator prompt:
   - Automatically downloads Microsoft Edge WebView2 Runtime if missing.
   - Installs `Win-Tripwire.exe`, `bin\tripwire-agent.exe`, and `bin\wtw.exe` into `C:\Program Files\Win-Tripwire\`.
   - Arms non-destructive decoys for the active interactive user, enables NTFS File System read auditing, starts the hardened `WinTripwire` service, registers `bin\` in `PATH`, and creates Start Menu shortcuts (`Win-Tripwire` & `WTW`).
   - Launches **Win-Tripwire** into the interactive 6-step **Welcome Tour** and lets you run a live `<100 ms` safe probe immediately.

To cleanly remove everything later, run **Uninstall Win-Tripwire** from Windows Installed Apps (runs `wtw.exe uninstall --silent` automatically).

---

## `wtw` Terminal CLI (Zero Node.js Dependency)

The standalone Rust CLI (`wtw.exe`) works in PowerShell, Windows Terminal, and Command Prompt:

```powershell
# Everyday checks
wtw status              # Service PID, SACLs/Oplocks, mode, caught count, RAM
wtw test                # Live <100 ms isolated Oplock + Event 4663 safe probe
wtw alerts --limit 10   # Recent caught processes & latencies
wtw doctor --fix        # Verify & repair service, auditing, SACLs, Oplocks & PATH
wtw ui                  # Launch Win-Tripwire Command Deck GUI

# Incident response
wtw kill <id|latest>    # Terminate offending process tree
wtw resume <id|latest>  # Resume frozen process tree & lift WFP block
wtw release [id]        # Release active WFP outbound isolation filters
wtw trust <id|latest>   # Trust binary by SHA-256 + Authenticode signer
wtw report <id|latest>  # Print forensic timeline & IOC summary

# Lifecycle & traps
wtw mode [alert|balanced|strict]
wtw clipboard [on|off]
wtw miner [on|off]
wtw baits [--rearm]
wtw install             # Arm decoys, SACLs & WinTripwire Windows Service
wtw uninstall           # Stop/delete service, release WFP, clean decoys & shortcuts
```

---

## Architecture & Stealth Service Design

1. **Stealth Desktop GUI (`Win-Tripwire.exe`):**
   - Closing the window exits `Win-Tripwire.exe` cleanly (zero persistent tray icon or background WebView2 RAM overhead).
   - Protection continues 24/7 inside the `WinTripwire` Windows Service (~3–5 MB RAM).
   - On detection, the agent fires a **Windows 11 Toast Notification** and uses Session 0 -> Session 1 `CreateProcessAsUserW` to bring `Win-Tripwire.exe --incident <id>` to the foreground with the 1-click containment modal (**Kill Process Tree**, **Keep Frozen**, **Cut / Release Network**, **Allow Once**, **Trust App**, **View Full Report**).

2. **Sensors & Containment (`tripwire-agent.exe`):**
   - **Primary Sensor (< 20 ms):** `FSCTL_REQUEST_OPLOCK` (`CreateIoCompletionPort` / `GetQueuedCompletionStatus`) with pre-ACK PID resolution (`NtQueryInformationFile`) and process-tree suspension (`NtSuspendProcess`).
   - **Backup & Tamper Sensor:** Live Windows Security Log `EvtSubscribe` for Event 4663 (NTFS read SACLs) and Event 4719 (audit policy tamper auto-rearm), plus a 30s auto-heal watchdog.
   - **Additional Detectors:** Clipboard crypto-hijack watcher (`BTC`/`ETH`/`SOL`/`TRX`/`XMR`), loopback Stratum Miner Trap, 256-slot Flight Recorder, and optional **Windows Filtering Platform (WFP)** per-executable outbound blocks (`Strict` mode applies process-tree freeze + automatic WFP outbound block).

---

## Non-Destructive Decoy Paths

Win-Tripwire **never overwrites, truncates, re-permissions, or attaches SACLs to pre-existing user files**.
- Exact-filename decoys (e.g., browser `Login Data` / `Cookies`, Discord `*.ldb`, Exodus `seed.seco`, Electrum `default_wallet`) are placed in non-colliding sibling/profile directories (`Profile 0` or next free profile / numbered `.ldb`).
- Uninstalling removes only decoys and empty folders recorded with `created: true` in `C:\ProgramData\win-tripwire\manifest.json`.

---

## Security & Trust Model

- **Hardened Named Pipe & Bearer Auth:** Write IPC commands on `\\.\pipe\win-tripwire-ipc` require Administrator (`LocalSystem` / `BUILTIN\Administrators`) SID or a per-session bearer token.
- **Cryptographic Trust Pinning:** `Trust App` pins normalized path, **SHA-256 hash**, and **`WinVerifyTrust` signer**. Scripting hosts and LOLBins (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `python.exe`, `pythonw.exe`, `node.exe`) are rejected from blind allowlisting.
- **Hardened Service DACL:** `WinTripwire` grants `Full Control` only to `LocalSystem` and `BUILTIN\Administrators`, and `Read-Only` status access to `Authenticated Users`.

---

## Threat Model & Limitations (What It Cannot Catch)

Win-Tripwire operates in **user mode** (`LocalSystem` service + NTFS Oplocks + Windows Event Log). As an early-warning deception layer, it **cannot catch**:
- **Raw volume / MFT / disk-sector reads:** Parsing `\\.\PhysicalDrive*` or Volume Shadow Copies bypasses Win32 file handles, Oplocks, and Event 4663 SACLs.
- **Kernel-mode drivers / rootkits (BYOVD):** Privileged kernel code can suppress ETW/EventLog delivery, close Oplock handles, or terminate user-mode services.
- **Injection into allowlisted binaries:** Payloads injected inside trusted signed applications can inherit their identity unless caught by behavioral heuristics.
- **`SYSTEM`-level compromise:** An attacker who already owns `NT AUTHORITY\SYSTEM` can disable services or modify audit policy before touching credentials.

---

## Developer Build (Windows)

```powershell
# Prerequisites: Rust (x86_64-pc-windows-gnu or x86_64-pc-windows-msvc) + Node.js >= 18
npm install
cargo clippy --manifest-path agent/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path agent/Cargo.toml
npm run build:release    # Produces dist/Win-Tripwire-Setup.exe + dist/Win-Tripwire.exe + dist/SHA256SUMS.txt
```

Dev CLI helper (`bin/cli.js`): `node .\bin\cli.js init`, `node .\bin\cli.js status`, `node .\bin\cli.js release`, `node .\bin\cli.js uninstall`.

---

## License

Licensed under the [MIT License](LICENSE). See [SECURITY.md](SECURITY.md) for vulnerability reporting and architectural boundaries.
