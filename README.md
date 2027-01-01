# Win-Tripwire — Open-Source Windows Anti-Infostealer Canary Tripwire

[![CI](https://github.com/dotadragon/Win-Tripwire/actions/workflows/ci.yml/badge.svg)](https://github.com/dotadragon/Win-Tripwire/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/dotadragon/Win-Tripwire)](https://github.com/dotadragon/Win-Tripwire/releases)
[![npm](https://img.shields.io/npm/v/win-tripwire.svg)](https://www.npmjs.com/package/win-tripwire)
[![License: MIT](https://img.shields.io/badge/License-MIT-FFB020.svg)](LICENSE)
![Platform: Windows 10/11 x64](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0C0C0E)
![Stack: Rust + Tauri v2](https://img.shields.io/badge/Built%20with-Rust%20%2B%20Tauri%20v2-FCEE0A)

Lightweight Windows infostealer detection and canary deception service (`tripwire-agent.exe`), Rust CLI (`wtw.exe`), and Tauri v2 System Tray console (`Win-Tripwire.exe`).

Instead of competing as a kernel EDR or signature antivirus, Win-Tripwire plants **100% inert canary decoys** in high-value credential locations (browser profiles, chat stores, crypto wallets, SSH keys, cloud credentials, and developer `.env` files). When an unverified process opens a bait file, a native **NTFS Oplock break (`FSCTL_REQUEST_OPLOCK`)** triggers instant `PID + CreateTime` attribution, optional `NtSuspendProcess` freeze, and **Windows Filtering Platform (WFP)** outbound isolation before stolen data leaves your PC.

---

## Feature & Threat-Model Matrix

| Capability | Mechanism | What It Catches / Prevents | Scope / Limitation |
| --- | --- | --- | --- |
| **Oplock Trap** | `FSCTL_REQUEST_OPLOCK` + IOCP (`NtQueryInformationFile`) | Infostealers opening browser/wallet/SSH/.env baits (`< 20 ms` break) | User-mode Win32 file opens only; does not intercept raw `\\.\PhysicalDrive*` disk reads |
| **Read Auditing & Auto-Rearm** | Security Log `EvtSubscribe` (Event `4663` + Event `4719`) | Decoy read attribution + automatic re-arming on non-SYSTEM audit policy changes | Requires File System Success auditing enabled (configured automatically on install) |
| **Active Containment** | `NtSuspendProcess` + WFP `ALE_AUTH_CONNECT` V4/V6 | Pauses process trees (`Balanced` / `Strict`) and cuts outbound C2/exfil connections | Does not block kernel rootkits/BYOVD drivers or injection inside already-trusted signed binaries |
| **Clipboard & Miner Traps** | Session 1 Clipboard Listener + loopback Stratum socket | BTC/ETH/SOL/TRX/XMR clipboard-hijack swaps and unauthorized local cryptominer probes | Clipboard guard operates in interactive Session 1 (`Win-Tripwire.exe`) |
| **Verified Tree Kill & Respawn Watch** | `NtSuspendProcess` + bottom-up termination + `GetExitCodeProcess` + 4s relaunch watcher | Proves parent + children actually exited (`PID + CreateTime`) and flags fast-exit or watchdog respawns | User-mode termination only; kernel-level or PPL-protected processes are detected/notified rather than killed |
| **Discord & HTTPS Webhooks** | Native WinHTTP worker with HTTP `2xx` verification + live UI Test button | Sends color-coded Discord embeds (or raw JSON for custom HTTPS endpoints) with verified kill telemetry | Requires outbound HTTPS access; decoy file contents are never read or transmitted |
| **Dual-Mode Console & CLI** | Tauri v2 (`Normal` Obsidian & `Cyberdeck` Neon HUD) + `wtw.exe` | Visual 3D bait perimeter map, live Safe Test proof, 1-click incident triage, terminal automation | Windows 10/11 x64 desktop & server endpoints |

---

## Quick Start (Windows x64)

### Option A: Direct Installer (No Node.js or Rust Required)

1. Download **`Win-Tripwire.exe`** and **`SHA256SUMS.txt`** from [GitHub Releases](https://github.com/dotadragon/Win-Tripwire/releases).
2. Verify checksums & CI provenance (see section below).
3. Run **`Win-Tripwire.exe`** and accept the Windows Administrator UAC prompt:
   - Cleanly stops any prior `WinTripwire` service / GUI instance before upgrading files.
   - Installs the unified `Win-Tripwire.exe` runtime into `C:\Program Files\Win-Tripwire\`.
   - Arms non-destructive inert decoys for the active interactive user, enables NTFS File System read auditing, starts the hardened `WinTripwire` service, and creates Start Menu shortcuts.
   - Launches **Win-Tripwire** into the interactive **Welcome Tour** and `< 100 ms` live Safe Test.

### Option B: npm / npx Launcher (Always Fetches Latest)

```powershell
npx win-tripwire
# Or install globally once:
npm i -g win-tripwire && win-tripwire install
```

> The npm package has **no** `postinstall` hook - it verifies the bundled `Win-Tripwire.exe` SHA-256 checksum and launches the installer with standard Windows UAC only when you run it.

---

## Verification, SmartScreen & Cryptographic Attestation

Because indie open-source builds do not carry an EV Authenticode certificate, **Windows SmartScreen** may show *"Windows protected your PC"* until releases build download reputation.

**Every official release binary is built cleanly in GitHub Actions and published with cryptographic Build Provenance Attestations + an SPDX 2.3 SBOM (`win-tripwire.spdx.json`):**

```powershell
# 1. Verify exact SHA-256 checksums against SHA256SUMS.txt
Get-FileHash .\Win-Tripwire.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt

# 2. Verify GitHub Actions Build Provenance Attestations (GitHub CLI `gh`)
gh attestation verify .\Win-Tripwire.exe --repo dotadragon/Win-Tripwire
```

Or compile everything directly from source (`Build from Source` below).

---

## `wtw` Terminal CLI

```powershell
# Diagnostics & verification
wtw status              # Service PID, SACLs/Oplocks, posture, caught count, Private Bytes RAM
wtw test                # Isolated < 100 ms Oplock + Event 4663 safe probe
wtw alerts --limit 10   # Recent caught processes & detection latencies
wtw doctor --fix        # Verify & repair service, auditing, SACLs, Oplocks & PATH
wtw ui                  # Launch Win-Tripwire Command Deck GUI

# Incident response
wtw kill <id|latest>    # Terminate offending process tree
wtw resume <id|latest>  # Resume suspended process tree & lift WFP block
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

## Frequently Asked Questions (FAQ)

- **Does Win-Tripwire touch or overwrite my real browser profiles, crypto wallets, or `.ssh` keys?**
  No. Decoys are planted strictly in isolated new directories/files (such as an unused Chromium `Profile <N>` slot or `.backup` decoy names) using non-destructive `create_new` checks (`verify_no_reparse_in_chain` validated) filled with 100% synthetic placeholder strings (`AKIADECOY7TRAP0001AA`, `ghp_InertTripwireCanary...`).
- **How much CPU and RAM does it use?**
  The background `WinTripwire` service stays idle on Win32 kernel waits (IOCP Oplocks + `EvtSubscribe`), and closing the GUI window destroys the WebView2 surface down to the lightweight System Tray daemon.
- **How do I test detection without triggering false alarms?**
  Run `wtw test` or click **Run safe test** in the dashboard. It creates a temporary isolated bait file (`safe-test-bait.tmp`), triggers a real `FSCTL_REQUEST_OPLOCK` break + Event 4663 trace, and verifies containment cleanly.

---

## Build from Source (Windows)

```powershell
# Prerequisites: Rust stable (x86_64-pc-windows-gnu or x86_64-pc-windows-msvc) + Node.js >= 22
git clone https://github.com/dotadragon/Win-Tripwire.git
cd Win-Tripwire
npm ci

cargo clippy --manifest-path agent/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path agent/Cargo.toml
cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings

npm run build:release    # Produces dist/Win-Tripwire.exe & dist/SHA256SUMS.txt
```

Dev CLI helper (`bin/cli.js`): `node .\bin\cli.js init`, `node .\bin\cli.js status`, `node .\bin\cli.js release`, `node .\bin\cli.js uninstall`.

---

## Uninstall

- Open Windows **Settings -> Apps -> Installed apps -> Win-Tripwire -> Uninstall** (automatically runs `wtw.exe uninstall --silent`), **or**
- Run `wtw uninstall` in an Administrator PowerShell prompt.

Uninstalling clears any active WFP filters, stops and deletes the `WinTripwire` service, removes `bin\` from `PATH`, removes Start Menu shortcuts and the System Tray scheduled task, and deletes only Win-Tripwire's recorded canary files.

---

## Trademarks Disclaimer

All product names, software titles, and brands referenced solely to describe common credential decoy locations — including **Windows**, **Chrome**, **Edge**, **Brave**, **Opera**, **Discord**, **Steam**, **Telegram**, **Roblox**, **Exodus**, **Electrum**, and **AWS** — are the property of their respective trademark owners. Mention of these names is strictly descriptive to document decoy path coverage and does not imply affiliation, sponsorship, or endorsement.

---

## Project Policies & Links

- [Security Policy & Vulnerability Reporting](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Accessibility Statement (WCAG 2.2 AA)](ACCESSIBILITY.md)
- [MIT License](LICENSE)
