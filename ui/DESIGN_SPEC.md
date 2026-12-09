# Win-Tripwire Design Specification

## 1. Research, Subject Story & Layout Principles
Win-Tripwire is a lightweight, local-first Windows anti-infostealer perimeter (`~1.5 MB` resident service RAM) using NTFS SACLs, Event 4663 read auditing, and instant `FSCTL_REQUEST_OPLOCK` detection to trap commodity stealer sweeps before credentials leave the host.

Six core layout principles guide every screen:
1. **Desktop Security Console:** Dark obsidian instrumentation surfaces with crisp hairline structure and tabular monospace paths/PIDs — engineered as a daily security utility rather than a marketing site.
2. **True 3D Telemetry Hub:** Perspective camera (`FOV 40`, elevated isometric-3D tilt) framing a compact Cyberdeck workstation connected to surrounding orbital decoy nodes via depth-sorted 3D beams.
3. **Tactile Rotary Dial:** A genuine 3-detent rotary protection dial (`Alert only`, `Balanced`, `Strict`) with SVG tick detents, physical pointer needle rotation, and `ArrowLeft`/`ArrowRight` keyboard control.
4. **Continuous Scrollspy Settings:** All settings subsections rendered in a single Lenis smooth-scroll flow under a sticky header nav driven by real-time `IntersectionObserver` scrollspy.
5. **Bait Folder Inspector:** Full Windows directory and file paths (`C:\Users\<user>\...`) paired with live SACL verification and read-only inspection of realistic inert honeypot templates inside native `<dialog>`.
6. **Incident Timeline:** Plain-English attribution explaining who touched which decoy, verified PID/CreateTime identity, heuristic TTP score, and event-to-telemetry latency steps.

## 2. Core User Task
A security-conscious Windows developer or power user opens `tripwire ui` on demand to confirm that decoy honeypots and kernel-level file auditing are actively guarding sensitive credential directories, inspect where each bait lives on disk, and verify detection without harming real files. First, they see the clear armed or setup-needed state alongside the scaled 3D workstation hub and orbital baits; the single easiest action is flipping protection posture via the 3-detent rotary dial, toggling traps, or clicking **Run safe test** to confirm live Event 4663 / telemetry roundtrip.

## 3. Rules: Typography, Spacing, Color Tokens & Hierarchy
- **Type Scale:** Minimum readable UI text `12px` (`0.75rem`); base body `14px` (`0.875rem`); card headers `15px` (`0.9375rem`); page `h1` `28px` (`1.75rem`) with tight `-0.02em` tracking; tabular monospace (`Cascadia Mono`, `Consolas`, `monospace`) for paths, PIDs, byte counts, and metrics.
- **8px Spacing Grid:** Control padding `8px` / `12px`, panel padding `16px` / `24px`, grid gaps `16px`, stage gutters `24px`–`32px`.
- **Two User-Toggleable Themes (persisted in `localStorage`):**
  - **Normal (default clean security console):** Obsidian background `#080B0A`, card `#0E1311`, surface `#141C19`, border `rgba(255,255,255,0.11)`, emerald signal `#10B981` / `#22C55E`, high-contrast text `#EDF4F1`, muted `#9AB0A6`, danger `#EF4444`.
  - **Cyberpunk (Edgerunners):** Night City `#07070C`, card `#0D0E1A`, cyber yellow `#FCEE0A`, electric cyan `#00F0FF`, neon magenta `#FF003C`, subtle RGB chromatic split on monitor/HUD accents.
- **Button Hierarchy:** Primary solid CTA (`#10B981` Normal / `#FCEE0A` Cyberpunk), Secondary bordered button (`--surface-2`), Destructive outlined crimson (`--danger`). Focus-visible ring in active `--accent` on every control.
- **Zero Decorative Badges:** No pulsing ornamental dots, no stacked pill bloat, no placeholder marketing copy.

## 4. Real Content
- Live Windows host identity (`USER // <username> @ <hostname>`), actual planted Windows folder paths (`dir_path`) and filenames (`file_path`) from `manifest.json` (or exact default `%USERPROFILE%` / `%APPDATA%` target folders when uninitialized, paired with `node bin/cli.js init` Admin instruction).
- Realistic 100% inert decoy file previews (`OpenSSH` private key multi-line block, fake `.env` variables & local test portal URIs, 12-word BIP-39 style inert mnemonic + JSON metadata, SQLite `Profile 23` shell absent from browser `Local State`).

## 5. Layout Structure Comparison (3 Options)
1. **3-Column Equal Bento Grid:** Keeps controls symmetrical, *but* compresses the central 3D workstation topology and creates repetitive boxy cards.
2. **Left Slim Icon Rail + Centered Full-Bleed 3D Stage + Right Control Stack + Continuous Scrollspy Settings (Chosen):** Gives the 3D Cyberdeck workstation spatial clarity around orbital bait nodes while keeping rotary posture controls and safe testing immediately actionable.
3. **Full-Screen Split Table + Floating Toolbar:** Maximizes log row count, *but* hides peripheral bait placement and forces modal switching for posture changes.

## 6. Subtraction Pass
- Removed static decorative corner pills and redundant version pills where not needed; kept only live WebSocket connection status, actionable KPI counters, real file paths, and status lines tied to live OS checks.
- Consolidated Settings' 8 sub-tabs from hidden panels into one continuous Lenis scroll flow with sticky scrollspy navigation.

## 7. Multi-Viewport Verification Plan
Verify via headless Edge Playwright across `375×812`, `768×1024`, `1280×800`, `1440×900`, and `1920×1080`:
- Zero console errors, zero HTTP `>= 400`, zero horizontal overflow, zero pill-to-pill or pill-to-card overlaps.
- Interactive checks for Normal <-> Cyberpunk toggle + persistence, 3D parallax + `< 30` WebGL draw calls, 3-detent rotary dial (click + Arrow keys), Bait card `dir_path` + realistic `<dialog>` preview, and Settings sticky scrollspy + Lenis `scrollTo(...)`.
