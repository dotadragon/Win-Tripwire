# WinGet & Distribution Readiness

Supported installation channels for Win-Tripwire:

1. **Direct Windows Installer** (`Win-Tripwire-Setup.exe`, NSIS `perMachine`, x64, `downloadBootstrapper` for WebView2 — requires internet only if WebView2 Runtime is missing).
2. **Explicit npm/npx Launcher** (`packages/win-tripwire/` — zero install lifecycle hooks; verifies SHA-256 before launching the bundled installer with normal UAC).
3. **WinGet (Future)** — Template in `WinTripwire.template.yaml`. **Not submitted**; requires an Authenticode-signed public release URL and final SHA-256 before submitting to `microsoft/winget-pkgs`.
4. **Optional Offline Installer** — Can be built separately using Tauri's `offlineInstaller` `webviewInstallMode` without replacing the lightweight default installer.
