# win-tripwire

Explicit Windows installer launcher for **Win-Tripwire** (`win32` / `x64`).

> This package does **not** install anything during `npm install` (no `preinstall`, `install`, or `postinstall` hooks). Installation only runs when you explicitly invoke the CLI.

## Usage

```powershell
npx win-tripwire
npx win-tripwire install
npx win-tripwire status
npx win-tripwire --version
npx win-tripwire --help
```

## Integrity & Authenticity Notice

This package bundles `artifacts/Win-Tripwire-Setup.exe` and `artifacts/SHA256SUMS.txt` so the launcher can verify file integrity before execution.

**Important:** A SHA-256 checksum shipped beside an installer checks integrity against accidental corruption, **not** independent publisher authenticity. Production releases should additionally carry a trusted Windows Authenticode signature verified by Windows UAC / SmartScreen.
