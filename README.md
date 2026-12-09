<p align="center">
  <img src="assets/hero-3d.svg" alt="Win-Tripwire 3D Kernel Deception Shield" width="100%" />
</p>

<h1 align="center">Win-Tripwire</h1>

<p align="center">
  <strong>Kernel-assisted credential deception &amp; active process containment for Windows.</strong><br/>
  Plants realistic, inert credential decoys across high-value infostealer targets, detects unauthorized reads via NTFS SACL &amp; Oplocks, freezes the offending process before exfiltration, and opens a full forensic report.
</p>

---

## How Win-Tripwire Catches Infostealers

<p align="center">
  <img src="assets/catch-flow-3d.svg?v=2" alt="Win-Tripwire 3D Detection & Containment Flowchart" width="100%" />
</p>

### 4-Stage Real-Time Defense Pipeline
1. **Realistic Inert Baits (18 Armed Decoys):** Places realistic synthetic decoys across paths targeted by Lumma, RedLine, Vidar, and custom infostealers—including **Discord** (`Local Storage\leveldb`), **Steam** (`loginusers.vdf`, `config.vdf`), **Epic Games**, **Instagram &amp; Social Passwords**, **Telegram** (`tdata`), **Roblox** (`.ROBLOSECURITY`), **Chrome &amp; Edge Profile 23**, **Exodus / Electrum wallets**, **AWS**, **SSH**, and **`.env.backup`**.
2. **Dual Kernel Sensors:** Combines Windows Security **Event 4663 (`SACL` Read Audit)** with **NTFS `FSCTL_REQUEST_OPLOCK`** break handles—no risky kernel drivers or user-mode API hooks required.
3. **Race-Proof Attribution:** Locks onto the exact `PID + CreateTime` pair, extracts the parent process chain, full command line, digital signature status, embedded URLs/IPs, and streaming `BCrypt` SHA-256 hash.
4. **Active Containment &amp; Forensic Report:** Suspends (`NtSuspendProcess`) or terminates (`TerminateProcess`) the process, optionally isolates its network access via **Windows Filtering Platform (WFP)**, and brings `Win-Tripwire.exe` straight to the foreground with a complete forensic report and 1-click **Kill**, **Let go once**, **Trust**, or **Release network** controls.

---

## Architecture

| Component | Technology | Role |
| :--- | :--- | :--- |
| **`tripwire-agent.exe`** | Rust (`Win32` / `ntdll` / `WFP`) | Elevated Windows Service (`AUTO_START`) managing SACLs, Oplocks, Event 4663 telemetry, process suspension, and WFP network rules over a SID-authenticated named pipe. |
| **`Win-Tripwire.exe`** | Tauri v2 + Three.js + WebView2 | Lightweight native desktop app (`~10.6 MB`) with interactive 3D command deck, segmented protection modes (`Alert only` / `Balanced` / `Strict`), and ABA-grade forensic incident reports. Minimizes to a `<15 MB` Rust tray process on close. |
| **`bin/cli.js`** | Node.js CLI | Unified installer &amp; service manager (`init`, `status`, `release`, `uninstall`) registering the `WinTripwire` service and `ONLOGON` tray watcher. |

---

## Quick Start (Administrator PowerShell)

```powershell
# 1. Install dependencies & build UI
npm install
npm run build:ui

# 2. Build Rust background agent & Tauri desktop app
cargo build --release --manifest-path agent/Cargo.toml
Copy-Item .\agent\target\release\tripwire-agent.exe .\bin\tripwire-agent.exe -Force
npm run build:app

# 3. Plant decoys, arm NTFS read SACLs, and start the Windows Service
node .\bin\cli.js init

# 4. Launch the native desktop app
.\Win-Tripwire.exe
```

### Emergency Failsafe
If a process is isolated via WFP network rules, restore connectivity anytime from the UI or CLI:

```powershell
node .\bin\cli.js release
```

---

## Repository Structure

```text
├── agent/          # Rust Windows Service (SACL, Oplocks, Event 4663, WFP, NtSuspendProcess)
├── app/            # Tauri v2 native desktop shell & COFF resource/manifest builder
├── assets/         # Animated 3D isometric architecture & detection flow SVGs
├── bin/            # CLI entrypoint & compiled service binary target
├── dev/            # Live trigger & multi-viewport verification scripts
└── ui/             # Three.js 3D command deck & forensic report frontend
```


