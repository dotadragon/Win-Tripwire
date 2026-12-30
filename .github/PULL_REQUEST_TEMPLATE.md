## Summary
<!-- Describe the fix, detector hardening, or UI change and why it is needed. -->

## Component Checklist
- [ ] Rust Agent / WTW CLI (`agent/`)
- [ ] Tauri v2 Desktop / NSIS (`app/src-tauri/`)
- [ ] Frontend Console (`ui/src/`)
- [ ] CI / Docs / Community Health

## Verification Completed
- [ ] `cargo clippy --manifest-path agent/Cargo.toml --all-targets -- -D warnings`
- [ ] `cargo test --manifest-path agent/Cargo.toml`
- [ ] `cargo clippy --manifest-path app/src-tauri/Cargo.toml --all-targets -- -D warnings`
- [ ] `npm run build:ui` + `node -c bin/cli.js` + `node -c ui/server.js`
- [ ] Confirmed zero hardcoded personal paths, real secrets, or compiled binaries tracked in git

## Screenshots (if UI changed)
<!-- Attach Normal and Cyberdeck mode screenshots if visual changes were made. -->
