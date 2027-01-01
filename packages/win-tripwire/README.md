# win-tripwire

Official Windows installer launcher for **[Win-Tripwire](https://github.com/dotadragon/Win-Tripwire)** (`win32` / `x64`) - an open-source Windows anti-infostealer canary deception service and desktop console.

> This package does **not** run anything during `npm install` (no `preinstall`, `install`, or `postinstall` hooks). The Windows installer only launches when you explicitly run the CLI.

## Quick Start (Always Installs Latest)

No version tag needed - `npx` and `npm` automatically resolve the latest release:

```powershell
# Launch the latest Windows installer directly
npx win-tripwire

# Or install the CLI globally once, then run it
npm i -g win-tripwire
win-tripwire install
```

### Other Commands

```powershell
win-tripwire status      # Check installed Win-Tripwire service & CLI status
win-tripwire --version   # Show bundled release version
win-tripwire --help      # Show usage
```

## What Win-Tripwire Does

- **Inert Canary Decoys (`FSCTL_REQUEST_OPLOCK`):** Plants 100% inert bait files across common credential locations (browser profiles, crypto wallets, SSH keys, cloud credentials, `.env` files) with `< 20 ms` break detection.
- **Verified Process-Tree Containment:** Suspends the offending root process before snapshotting children, terminates bottom-up, verifies exit codes and PID absence (`PID + CreateTime`), and runs a 4-second post-kill respawn watcher.
- **WFP Outbound Isolation:** Cuts outbound network access via Windows Filtering Platform (`ALE_AUTH_CONNECT` V4/V6) and only releases rules when zero target processes survive.
- **Discord & HTTPS Webhook Alerts:** Auto-formats rich Discord embeds with kill verification telemetry and includes a live **Test Discord / Webhook** button in **Settings -> Alerts**.
- **Clipboard & Cryptominer Traps:** Detects BTC/ETH/SOL/TRX/XMR clipboard hijackers and unauthorized local Stratum miner probes.

## Integrity & Authenticity Notice

This package bundles `artifacts/Win-Tripwire.exe`, `artifacts/Win-Tripwire.exe.sig`, and `artifacts/SHA256SUMS.txt` so the launcher verifies SHA-256 integrity before launching the installer with standard Windows UAC preserved.

**Important:** A local SHA-256 checksum checks integrity against corruption, **not** independent publisher authenticity. Windows SmartScreen warnings are expected on indie open-source builds without an EV Authenticode certificate. You can independently verify official GitHub Actions provenance attestations and the SPDX 2.3 SBOM on [GitHub Releases](https://github.com/dotadragon/Win-Tripwire/releases).
