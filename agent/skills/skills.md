---
name: win-tripwire-master
description: Mandatory engineering, UI design, anti-slop, token-saving (Ponytail), and security ruleset for every run in the Win-tripwire repository.
---

# Win-Tripwire Master Agent Ruleset

## 0. Mandatory Session Protocol (Run Every Time)
1. **Context-First Token Gate:** Read `CONTEXT.md` FIRST. Do NOT scan, glob, or read the full codebase. Only open the exact file(s) listed in `CONTEXT.md` that you are actively editing.
2. **Reasoning & Design Checkpoints (VibeWise Style):**
   - Before writing code for non-trivial changes, state assumptions, surface ambiguity/tradeoffs, and propose a brief plan.
   - Wait for confirmation before implementing unless the user explicitly says to proceed directly or skip checkpoints.
   - For quick/obvious fixes or when told "skip checkpoints / surgical fix only", implement directly without extra back-and-forth.
3. **Simplicity & Surgical Edits (Karpathy Style) & Ponytail Discipline (`DietrichGebert/ponytail`):**
   - Keep changes minimal, direct, and scoped strictly to the requested task—no speculative features, wrapper layers, or over-abstraction.
   - Touch only lines and files needed for the task; do not modify unrelated code, formatting, or comments.
   - Clean up only unused symbols/imports created by your own edits unless asked otherwise.
   - Prefer native OS/std primitives over extra crates or npm packages.
   - **Mandatory Self-Review:** Before finishing ANY task, run a Ponytail review pass over your diff: delete dead code, unused imports, redundant allocations, and `// TODO` stubs. Every function must be wired and working.
   - End every completed run with a 1-line `What I skipped:` note listing over-engineering you intentionally avoided.
4. **Verification & Context Sync:**
   - Run relevant tests, linters/typechecks, or targeted checks after edits and report actual results.
   - Before finishing ANY run, update `CONTEXT.md` (File Index, Status, Measured RAM/Metrics, and Last Run Log) so the next agent session never has to re-read files.

---

## 1. Backend Senior Engineering (`coding-skill`)
- **RAM & CPU Budget (Hard Gate):**
  - Headless Rust daemon (`tripwire-agent.exe`): **< 15 MB private RAM**, **~0% idle CPU**, **0 Mbps idle network** (must beat ABA's 54.1 MB baseline).
  - UI process: strictly **on-demand** over local IPC (named pipe or loopback). Closing the UI window MUST terminate the UI process completely (0 MB resident).
- **Correct Windows Primitives:**
  - NEVER use `notify` crate or Node `fs.watch()` for file-read detection.
  - Primary path: NTFS SACL (`S:(AU;SA;0x1;;;WD)`) + `auditpol` File System Success + `EvtSubscribe` for Security Event 4663.
  - Secondary fast path (only after 4663 passes false-positive tests): `FSCTL_REQUEST_OPLOCK` with deterministic thread-wait attribution.
- **Safety & Audit Invariants (Learned from `a-better-antivirus` Audit):**
  - **PID-Reuse Safety:** Validate both `PID` and process `CreateTime` before freezing/acting.
  - **Natural Decoys:** Atomic `create_new(true)`, 3 distinct backdated timestamps via `SetFileTime`, user ownership (not `Administrators`), and isolated decoy browser profiles absent from `Local State`.
  - **Safe Uninstall:** Track `created: true` and `top_missing_dir` in `%LOCALAPPDATA%\win-tripwire\manifest.json`. Never delete pre-existing user directories.
  - **Collision-Free Alert IDs:** Use UUIDv7 or timestamp + monotonic counter / 64-bit random (never 2-byte random suffixes).
  - **Concurrency:** Zero `static mut`. Use `OnceLock`, `AtomicBool`, `Arc`.
- **Anti-Defender False-Positive Rules:**
  - ZERO `npm postinstall` hooks (`tripwire init` handles elevation via one explicit UAC prompt).
  - ZERO DPAPI / `CryptUnprotectData` / `os_crypt` imports.
  - ZERO UPX packing, string obfuscation, or hidden/encoded PowerShell (`-enc`, `-w hidden`, `irm | iex`).
  - Embed clean Windows `.rc` PE version metadata.
  - **Test Isolation Rule:** NEVER hash or read another installed security tool's baits (e.g., ABA's `Exodus\exodus.wallet\seed.seco`) during tests. Use isolated temp fixtures inside the workspace.

---

## 2. Frontend Designer & Anti-Slop UI (`heydamir/unslop`)
Build an original, purposeful dark security interface inspired by the target feature set—NOT a generic AI-slop clone.
- **Visual Direction:**
  - Obsidian/deep-charcoal canvas (`#080B0A` / `#0E1311`), restrained emerald signal accent (`#34D399` / `#10B981`) for armed states, crimson (`#EF4444`) strictly for active freezes/threats, amber (`#F59E0B`) for warnings, crisp 1px hairlines, zero neon rainbow gradients, zero gratuitous glassmorphism blur spam.
  - Typography: clean geometric sans for headings + tabular monospace for timestamps, PIDs, hashes, and RAM telemetry.
- **Required Feature Views (Original Layout, Real Wiring Only—No Fake Buttons):**
  1. **Baits View:** Interactive node/topology canvas of planted decoys + "+ Add bait" action + right-hand Inspector drawer (Armed status verified live, Last checked, Never touched/Hit state, file count, planted date, `Replant`, `Remove`) + bottom live Health Strip (Audit Policy, Event Subscription, Baits count, `Refresh`).
  2. **Settings View:** Sub-nav (`Protection`, `Traps`, `Alerts`, `Upkeep`), 3-tier Protection selector (`Alert only` default, `Balanced`, `Strict`), Custom Response Matrix (`Suspicious` vs `Likely stealer` x `Freeze` / `Cut internet` / `Kill`), `Learning mode` countdown widget, and `Run safe test` trigger (runs harmless local reader against an isolated test bait).
  3. **History View:** 12-week activity heatmap grid (Caught / Trusted / Notice / Harmless touch), top summary counters (`caught`, `trusted`, `noted quietly`), and chronological event feed with expandable harmless-touch groups and full forensic drawer.
- **Mandatory `heydamir/unslop` 9-Pass Polish:**
  Before marking any UI screen done, audit and fix in strict order: `Spacing → Color → Icons → Copy → Typography → Layout → Details → Visuals → Motion`. Eliminate every dead button, placeholder label, or generic card shadow.

---

## 3. Truthfulness & Verification (`unslop-info`)
- **No Fluff, No Fake Status:** `tripwire status` and the UI Health Strip MUST query live OS state (`auditpol` + SACL presence + active `EvtSubscribe` handle). Never hardcode `"Armed"` or `true`.
- **Evidence First:** Never claim a build, fix, or RAM target succeeded without running the actual command and pasting real measured output into `CONTEXT.md`. Label anything untested as `Unverified`.

---

## 4. Skill Discovery (`find-skill`)
- Before building custom audit/lint/CI tooling, run `npx skills find <query>`.
- Only install skills from official/verified orgs with 1K+ installs (e.g., `cloudflare/security-audit-skill`, `trailofbits`, `heydamir/unslop`). Always read `SKILL.md` before granting shell execution.