import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SHOTS_DIR = Path(__file__).resolve().parent / "shots"
URL_RE = re.compile(r"(http://127\.0\.0\.1:(\d+)/\?token=([a-f0-9]+))")

DOM_AUDIT_JS = r"""
() => {
  const issues = [];
  const docEl = document.documentElement;
  if (docEl.scrollWidth > docEl.clientWidth) {
    issues.push(`Horizontal overflow: scrollWidth=${docEl.scrollWidth} > clientWidth=${docEl.clientWidth}`);
  }

  const isVisible = (el) => {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      const style = window.getComputedStyle(cur);
      if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
        return false;
      }
      cur = cur.parentElement;
    }
    return true;
  };

  for (const btn of document.querySelectorAll("button")) {
    if (!isVisible(btn)) continue;
    const r = btn.getBoundingClientRect();
    if (r.width <= 0 || r.height <= 0) {
      issues.push(`Zero-size visible button: ${btn.id || btn.textContent.trim().slice(0, 32)} (${r.width}x${r.height})`);
    }
  }

  const containers = document.querySelectorAll(
    ".rail-nav, .dial-stops, .tier-grid, .prot-left, .prot-right, .traps-grid, .themes-grid, .subnav-pills, .health-items, .drawer-actions, .allowlist-grid"
  );
  for (const parent of containers) {
    if (!isVisible(parent)) continue;
    const children = Array.from(parent.children).filter((c) => {
      if (!isVisible(c)) return false;
      const r = c.getBoundingClientRect();
      return r.width > 1 && r.height > 1 && c.textContent.trim().length > 0;
    });
    for (let i = 0; i < children.length; i += 1) {
      const a = children[i].getBoundingClientRect();
      for (let j = i + 1; j < children.length; j += 1) {
        const b = children[j].getBoundingClientRect();
        const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (ox > 2 && oy > 2) {
          issues.push(
            `Overlapping siblings in ${parent.className}: "${children[i].textContent.trim().slice(0, 24)}" & "${children[j].textContent.trim().slice(0, 24)}"`
          );
        }
      }
    }
  }

  // Zero pill-to-pill, pill-to-HUD, or pill-to-card overlap when Home is active
  const layer = document.getElementById("baitPillsLayer");
  if (layer && !layer.classList.contains("hidden") && !layer.classList.contains("compact-hidden")) {
    const items = Array.from(layer.querySelectorAll(".bait-pill, #workstationHud")).filter(isVisible);
    const rects = items.map((el) => ({
      name: el.id || el.textContent.trim(),
      r: el.getBoundingClientRect(),
    }));
    for (let i = 0; i < rects.length; i += 1) {
      const a = rects[i].r;
      for (let j = i + 1; j < rects.length; j += 1) {
        const b = rects[j].r;
        const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (ox > 0 && oy > 0) {
          issues.push(
            `Overlapping floating HUD/pill: "${rects[i].name}" (${Math.round(a.left)},${Math.round(a.top)}) & "${rects[j].name}" (${Math.round(b.left)},${Math.round(b.top)})`
          );
        }
      }
    }

    const blockers = [".hero-copy", ".home-right-col", ".sparkline-card"]
      .map((s) => ({ sel: s, el: document.querySelector(s) }))
      .filter((x) => x.el && isVisible(x.el))
      .map((x) => ({ sel: x.sel, r: x.el.getBoundingClientRect() }));

    const hudEl = document.getElementById("workstationHud");
    if (hudEl && isVisible(hudEl)) {
      const hr = hudEl.getBoundingClientRect();
      const stageMidY = window.innerHeight * 0.5;
      if (hr.bottom >= stageMidY - 20) {
        issues.push(`#workstationHud bottom (${Math.round(hr.bottom)}) overlaps workstation center (${Math.round(stageMidY)})`);
      }
    }

    for (const item of rects) {
      const a = item.r;
      for (const blk of blockers) {
        const b = blk.r;
        const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (ox > 0 && oy > 0) {
          issues.push(`Floating item "${item.name}" overlaps HUD container ${blk.sel}`);
        }
      }
    }
  }

  return issues;
}
"""


def wait_for_server_url(proc: subprocess.Popen) -> tuple[str, str, str]:
    deadline = time.monotonic() + 10.0
    assert proc.stdout is not None
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if not line:
            if proc.poll() is not None:
                break
            continue
        m = URL_RE.search(line)
        if m:
            return m.group(1), m.group(2), m.group(3)
    raise RuntimeError("Timed out waiting for win-tripwire UI URL")


def check_webgl(page, view_name: str, errors: list[str]) -> None:
    box = page.eval_on_selector(
        "#webglCanvas",
        "c => { const r = c.getBoundingClientRect(); return { w: c.width, h: c.height, rw: r.width, rh: r.height }; }",
    )
    if not box or box["w"] <= 0 or box["h"] <= 0 or box["rw"] < 1400 or box["rh"] < 850:
        errors.append(f"[{view_name}] Invalid full-bleed WebGL canvas box: {box}")

    stats = page.evaluate("() => window.__tripwireSceneCheck ? window.__tripwireSceneCheck() : null")
    if not stats:
        errors.append(f"[{view_name}] Missing __tripwireSceneCheck telemetry")
        return
    if stats["contextLost"]:
        errors.append(f"[{view_name}] WebGL context lost")
    if stats["drawCalls"] <= 0 or stats["drawCalls"] >= 30:
        errors.append(f"[{view_name}] Unexpected draw call count: {stats['drawCalls']} (expected 1..29)")
    if stats["litPixels"] <= 0:
        errors.append(f"[{view_name}] WebGL canvas appears blank (0 lit pixels in center sample)")

    renderer_info = page.evaluate(
        """() => {
            const r = window.__TRIPWIRE_RENDERER__;
            const l = window.__TRIPWIRE_LENIS__;
            if (!r) return null;
            const mem = performance.memory ? Math.round((performance.memory.usedJSHeapSize / 1048576) * 100) / 100 : null;
            return {
                geometries: r.info.memory.geometries,
                textures: r.info.memory.textures,
                calls: r.info.render.calls,
                jsHeapMb: mem,
                wsState: document.getElementById('sidebarWsState')?.textContent || '',
                lenisActive: Boolean(l && typeof l.raf === 'function'),
            };
        }"""
    )
    if not renderer_info:
        errors.append(f"[{view_name}] Missing window.__TRIPWIRE_RENDERER__")
    elif renderer_info["geometries"] <= 0 or renderer_info["calls"] >= 30:
        errors.append(f"[{view_name}] Invalid renderer metrics: {renderer_info}")
    elif renderer_info["jsHeapMb"] is not None and renderer_info["jsHeapMb"] >= 50:
        errors.append(f"[{view_name}] JSHeapMB exceeded 50MB budget: {renderer_info['jsHeapMb']}")
    elif not renderer_info["lenisActive"]:
        errors.append(f"[{view_name}] Lenis smooth scroll not initialized")
    elif view_name == "home":
        if renderer_info["wsState"] != "Live WS":
            errors.append(f"[{view_name}] Expected WebSocket Live WS, got '{renderer_info['wsState']}'")
        print(f"RENDERER[{view_name}]: {renderer_info}")


def main() -> int:
    SHOTS_DIR.mkdir(parents=True, exist_ok=True)
    proc = subprocess.Popen(
        ["node", "bin/cli.js", "ui", "--browser", "--no-open"],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    errors: list[str] = []
    try:
        _tokenized_url, port, token = wait_for_server_url(proc)
        bare_url = f"http://127.0.0.1:{port}/"
        expected_user = os.environ.get("USERNAME", "")
        expected_host = socket.gethostname()

        with sync_playwright() as p:
            browser = p.chromium.launch(channel="msedge", headless=True)

            # Multi-viewport responsive & zero-overlap sweep (375, 768, 1280, 1920)
            for vw, vh, shot_label in [
                (375, 812, "mobile_375.png"),
                (768, 1024, None),
                (960, 680, "laptop_960.png"),
                (1024, 680, "laptop_1024.png"),
                (1200, 760, "laptop_1200.png"),
                (1280, 800, "laptop_1280.png"),
                (1440, 900, None),
                (1920, 1080, "desktop_1920.png"),
            ]:
                vp_ctx = browser.new_context(viewport={"width": vw, "height": vh}, device_scale_factor=1)
                vp_page = vp_ctx.new_page()
                vp_page.on("console", lambda msg: errors.append(f"[{vw}] console.error: {msg.text}") if msg.type == "error" else None)
                vp_page.on("pageerror", lambda exc: errors.append(f"[{vw}] pageerror: {exc}"))
                vp_page.on(
                    "response",
                    lambda resp: errors.append(f"[{vw}] http.{resp.status}: {resp.url}") if resp.status >= 400 else None,
                )
                vp_page.goto(bare_url, wait_until="domcontentloaded")
                vp_page.wait_for_selector("#workstationHudText", state="attached", timeout=5000)
                vp_page.wait_for_selector(".bait-pill", state="attached", timeout=5000)
                vp_page.wait_for_timeout(350)
                vp_issues = vp_page.evaluate(DOM_AUDIT_JS)
                errors.extend(f"[{vw}x{vh}] {i}" for i in vp_issues)
                # Ensure no visible static element escapes right viewport edge (<= innerWidth - 12 for right sidebar panels)
                offenders = vp_page.evaluate(
                    f"""() => {{
                        const out = [];
                        for (const el of document.querySelectorAll('.home-right-col, .home-right-col .glass-card, .home-right-col button, .dial-stop-btn, .mini-trap-btn, .safe-test-card')) {{
                            const st = getComputedStyle(el);
                            if (st.display === 'none' || st.visibility === 'hidden') continue;
                            const r = el.getBoundingClientRect();
                            if (r.width > 0 && (r.left < -1 || r.right > {vw} - 12)) {{
                                out.push((el.id || el.className) + ':' + Math.round(r.left) + '..' + Math.round(r.right) + ' (limit ' + ({vw} - 12) + ')');
                            }}
                        }}
                        for (const el of document.querySelectorAll('.rail-sidebar, .rail-nav, .stage, .home-grid, .hero-copy, .bait-pill, #workstationHud')) {{
                            const st = getComputedStyle(el);
                            if (st.display === 'none' || st.visibility === 'hidden') continue;
                            const r = el.getBoundingClientRect();
                            if (r.width > 0 && (r.left < -1 || r.right > {vw} + 1)) {{
                                out.push((el.id || el.className) + ':' + Math.round(r.left) + '..' + Math.round(r.right));
                            }}
                        }}
                        return out;
                    }}"""
                )
                if offenders:
                    errors.append(f"[{vw}x{vh}] Right-edge overflow elements: {offenders}")
                else:
                    min_margin = vp_page.evaluate(
                        f"() => Math.min(...Array.from(document.querySelectorAll('.home-right-col .glass-card, .home-right-col button')).map(el => {vw} - el.getBoundingClientRect().right))"
                    )
                    print(f"VIEWPORT[{vw}x{vh}]: right_margin_min={min_margin:.1f}px")
                if shot_label:
                    vp_page.screenshot(path=str(SHOTS_DIR / shot_label), full_page=True)
                vp_ctx.close()

            # Primary 1440x900 deep E2E interactive verification
            context = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page = context.new_page()
            page.on("console", lambda msg: errors.append(f"console.error: {msg.text}") if msg.type == "error" else None)
            page.on("pageerror", lambda exc: errors.append(f"pageerror: {exc}"))
            page.on(
                "response",
                lambda resp: errors.append(f"http.{resp.status}: {resp.url}") if resp.status >= 400 else None,
            )

            page.goto(bare_url, wait_until="domcontentloaded")
            page.wait_for_selector(".bait-pill", timeout=5000)
            page.wait_for_function(
                "() => { const el = document.getElementById('workstationHudText'); return Boolean(el && !el.textContent.includes('WORKSTATION')); }",
                timeout=5000,
            )
            page.wait_for_timeout(250)

            toast_text = (page.text_content("#toastBanner") or "").strip()
            if "Unauthorized" in toast_text:
                errors.append(f"Unauthorized banner shown on bare URL: {toast_text}")

            hud_text = (page.text_content("#workstationHudText") or "").strip()
            if expected_user and expected_user.lower() not in hud_text.lower():
                errors.append(f"Expected username '{expected_user}' in HUD, got '{hud_text}'")
            if expected_host and expected_host.lower() not in hud_text.lower():
                errors.append(f"Expected hostname '{expected_host}' in HUD, got '{hud_text}'")
            if "SYSTEM" in hud_text.upper() or "OPERATOR @ WORKSTATION" in hud_text.upper() or "CYBERDECK" in hud_text.upper():
                errors.append(f"Forbidden placeholder/SYSTEM string in HUD: '{hud_text}'")
            print(f"HUD: {hud_text}")

            page.click("#modeNormalBtn")
            page.wait_for_timeout(120)
            normal_tokens = page.evaluate(
                """() => {
                    const cs = getComputedStyle(document.documentElement);
                    const bodyBg = getComputedStyle(document.body).backgroundColor;
                    const cardBg = getComputedStyle(document.querySelector('.home-right-col .glass-card')).backgroundColor;
                    const chipBg = getComputedStyle(document.querySelector('.metric-chip')).backgroundColor;
                    const pillBg = getComputedStyle(document.querySelector('.bait-pill:not(.selected)') || document.querySelector('.bait-pill')).backgroundColor;
                    const themeDesc = document.querySelector('button[data-theme-card="normal"] span:last-child')?.textContent?.trim() || '';
                    const stops = Array.from(document.querySelectorAll('#homeTierControl .seg-btn')).map(b => b.textContent.trim());
                    return {
                        accent: cs.getPropertyValue('--accent').trim().toUpperCase(),
                        bodyBg,
                        cardBg,
                        chipBg,
                        pillBg,
                        themeDesc,
                        stops,
                    };
                }"""
            )
            if normal_tokens["accent"] != "#FFB020":
                errors.append(f"Expected Normal mode --accent=#FFB020, got '{normal_tokens['accent']}'")
            if "12, 12, 14" not in normal_tokens["bodyBg"]:
                errors.append(f"Expected Normal canvas bg #0C0C0E (rgb(12, 12, 14)), got '{normal_tokens['bodyBg']}'")
            if normal_tokens["cardBg"] != "rgb(21, 21, 24)":
                errors.append(f"Expected Normal card bg #151518 (rgb(21, 21, 24)), got '{normal_tokens['cardBg']}'")
            if normal_tokens["chipBg"] != "rgb(24, 24, 27)" or normal_tokens["pillBg"] != "rgb(24, 24, 27)":
                errors.append(f"Expected neutral graphite pills #18181B (rgb(24, 24, 27)), got chip={normal_tokens['chipBg']} pill={normal_tokens['pillBg']}")
            if "blue" in normal_tokens["themeDesc"].lower():
                errors.append(f"Stale blue theme description found: '{normal_tokens['themeDesc']}'")
            if normal_tokens["stops"] != ["Alert only", "Balanced", "Strict"]:
                errors.append(f"Expected segmented bar Alert only | Balanced | Strict, got {normal_tokens['stops']}")

            page.click("#modeCyberBtn")
            page.wait_for_timeout(180)
            cyber_accent = page.evaluate(
                "() => getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()"
            )
            if cyber_accent.upper() != "#FCEE0A":
                errors.append(f"Expected Cyberpunk mode --accent=#FCEE0A, got '{cyber_accent}'")
            page.screenshot(path=str(SHOTS_DIR / "home_cyberpunk.png"))

            persisted_mode = page.evaluate("() => localStorage.getItem('tripwire_theme_mode')")
            if persisted_mode != "cyberpunk":
                errors.append(f"Expected localStorage tripwire_theme_mode='cyberpunk', got '{persisted_mode}'")

            page.click("#modeNormalBtn")
            page.wait_for_timeout(140)

            camera_drag_ok = page.evaluate(
                """() => {
                    const c = document.getElementById('webglCanvas');
                    return Boolean(c);
                }"""
            )
            if not camera_drag_ok:
                errors.append("Missing WebGL canvas for camera parallax check")

            views = [
                ("home", "home.png", 350),
                ("baits", "baits.png", 500),
                ("history", "history.png", 450),
                ("trusted", "trusted.png", 350),
                ("settings", "settings.png", 450),
            ]
            for view_name, shot_name, settle_ms in views:
                if view_name != "home":
                    page.click(f'button.rail-btn[data-view="{view_name}"]')
                    page.wait_for_selector(f"#view-{view_name}.active", timeout=3000)
                    page.wait_for_timeout(settle_ms)
                check_webgl(page, view_name, errors)
                issues = page.evaluate(DOM_AUDIT_JS)
                errors.extend(f"[{view_name}] {i}" for i in issues)
                page.screenshot(path=str(SHOTS_DIR / shot_name), full_page=True)

            # Hash URL routing + browser Back button verification
            page.click('button.rail-btn[data-view="home"]')
            page.wait_for_selector("#view-home.active", timeout=3000)
            page.click('button.rail-btn[data-view="history"]')
            page.wait_for_selector("#view-history.active", timeout=3000)
            if not page.url.endswith("#history"):
                errors.append(f"Expected hash #history in URL, got {page.url}")
            page.go_back()
            page.wait_for_selector("#view-home.active", timeout=3000)

            page.click('button.rail-btn[data-view="home"]')
            page.wait_for_selector("#view-home.active", timeout=3000)
            page.wait_for_timeout(400)
            idle_stats = page.evaluate(
                """() => new Promise(resolve => {
                    let domRebuilds = 0;
                    let animRestarts = 0;
                    const stage = document.getElementById('mainStage');
                    const obs = new MutationObserver((records) => {
                        for (const rec of records) {
                            if (rec.type === 'childList') domRebuilds += 1;
                        }
                    });
                    if (stage) obs.observe(stage, { childList: true, subtree: true });
                    const onAnimStart = () => { animRestarts += 1; };
                    document.addEventListener('animationstart', onAnimStart, true);
                    setTimeout(() => {
                        obs.disconnect();
                        document.removeEventListener('animationstart', onAnimStart, true);
                        resolve({ domRebuilds, animRestarts });
                    }, 5000);
                })"""
            )
            print(f"IDLE_5S: {idle_stats}")
            if idle_stats["domRebuilds"] > 0 or idle_stats["animRestarts"] > 0:
                errors.append(f"Idle UI flicker detected over 5s: {idle_stats}")

            # 3-second per-frame orbital pill motion & visibility audit (zero vanish, max frame delta < 15px)
            pill_motion = page.evaluate(
                """() => new Promise(resolve => {
                    const prev = new Map();
                    let vanished = 0;
                    let maxDeltaPx = 0;
                    let frames = 0;
                    let pillCount = 0;
                    const tEnd = performance.now() + 3000;
                    function step(now) {
                        const pills = Array.from(document.querySelectorAll('#baitPillsLayer .bait-pill'));
                        pillCount = pills.length;
                        for (let i = 0; i < pills.length; i += 1) {
                            const el = pills[i];
                            const st = getComputedStyle(el);
                            if (st.display === 'none' || parseFloat(st.opacity) <= 0) {
                                vanished += 1;
                            }
                            const r = el.getBoundingClientRect();
                            if (prev.has(i)) {
                                const p = prev.get(i);
                                const d = Math.hypot(r.left - p.left, r.top - p.top);
                                if (d > maxDeltaPx) maxDeltaPx = d;
                            }
                            prev.set(i, { left: r.left, top: r.top });
                        }
                        frames += 1;
                        if (now < tEnd) requestAnimationFrame(step);
                        else resolve({ frames, pillCount, vanished, maxDeltaPx: Math.round(maxDeltaPx * 100) / 100 });
                    }
                    requestAnimationFrame(step);
                })"""
            )
            print(f"PILL_ORBIT_3S: {pill_motion}")
            if pill_motion["pillCount"] == 0 or pill_motion["vanished"] > 0:
                errors.append(f"Orbital pills vanished or missing during 3s orbit: {pill_motion}")
            if pill_motion["maxDeltaPx"] >= 2.0:
                errors.append(f"Orbital pill jump/jitter detected (maxDeltaPx >= 2): {pill_motion}")

            for tier_val in ("balanced", "strict", "alert_only"):
                page.click(f'#view-home .dial-stop-btn[data-tier="{tier_val}"]')
                page.wait_for_timeout(120)
            page.focus('#view-home .dial-stop-btn[data-tier="alert_only"]')
            page.keyboard.press("ArrowRight")
            page.wait_for_timeout(150)
            dial_label = (page.text_content("#homeTierBadge") or "").strip()
            seg_idx = page.eval_on_selector("#homeTierControl", "el => getComputedStyle(el).getPropertyValue('--seg-idx').trim()")
            if dial_label != "Balanced" or seg_idx != "1":
                errors.append(f"Expected ArrowRight on segmented control to move to Balanced (idx=1), got '{dial_label}' (idx={seg_idx})")
            page.click('#view-home .dial-stop-btn[data-tier="alert_only"]')
            page.wait_for_timeout(100)
            page.click("#homeClipToggle")
            page.wait_for_timeout(120)
            page.click("#homeMinerToggle")
            page.wait_for_timeout(120)
            page.click("#homeSafeTestBtn")
            page.wait_for_function(
                "() => { const t = document.getElementById('homeSafeTestResult')?.textContent || ''; return t && t !== 'Ready' && !t.includes('Testing') && !t.includes('Probing'); }",
                timeout=4000,
            )
            safe_res = (page.text_content("#homeSafeTestResult") or "").strip()
            print(f"SAFE_TEST_UI: {safe_res}")
            if not safe_res or safe_res == "Ready":
                errors.append(f"Expected Run safe test status update in #homeSafeTestResult, got '{safe_res}'")
            m_ms = re.search(r"Confirmed in (\d+) ms", safe_res)
            if m_ms and int(m_ms.group(1)) >= 100:
                errors.append(f"Safe test exceeded 100ms budget in DOM: '{safe_res}'")
            # Allow 2.2s Attack -> Intercept -> Catch animation sequence to finish cleanly with zero errors
            page.wait_for_timeout(2400)

            # History heatmap check
            page.click('button.rail-btn[data-view="history"]')
            page.wait_for_selector("#view-history.active", timeout=3000)
            heat_count = page.locator("#heatmapGrid .heat-cell").count()
            if heat_count != 84:
                errors.append(f"[history] Expected 84 heatmap cells, got {heat_count}")

            page.click('button.rail-btn[data-view="trusted"]')
            page.wait_for_selector("#view-trusted.active", timeout=3000)
            page.click("#trustedLearningBtn")
            page.wait_for_selector("#view-settings.active", timeout=3000)
            page.wait_for_timeout(200)

            sticky_pos = page.evaluate(
                "() => getComputedStyle(document.querySelector('.settings-sticky-bar')).position"
            )
            if sticky_pos != "sticky":
                errors.append(f"[settings] Expected sticky settings nav bar, got '{sticky_pos}'")

            visible_sections = page.locator("#view-settings .settings-section").count()
            if visible_sections != 8:
                errors.append(f"[settings] Expected 8 continuous settings sections, got {visible_sections}")

            for sub_name in ("traps", "netshield", "urls", "alerts", "updates", "upkeep", "display"):
                page.click(f'button.subnav-btn[data-sub="{sub_name}"]')
                page.wait_for_selector(f'button.subnav-btn[data-sub="{sub_name}"].active', timeout=2500)
                page.wait_for_timeout(850)
                issues = page.evaluate(DOM_AUDIT_JS)
                errors.extend(f"[{sub_name}] {i}" for i in issues)
                if sub_name == "traps":
                    scrolled_y = page.evaluate("() => (document.getElementById('mainScroll')?.scrollTop || window.scrollY || 0)")
                    if scrolled_y <= 50:
                        errors.append(f"[settings] Expected Lenis scrollTop > 50 after clicking Traps, got {scrolled_y}")
                    page.screenshot(path=str(SHOTS_DIR / "traps.png"))

            # Verify sticky left sidebar & Native IPC footer remain pinned inside viewport after 600px Lenis scroll
            page.evaluate("() => window.__TRIPWIRE_LENIS__?.scrollTo(600, { immediate: true })")
            page.wait_for_timeout(150)
            sticky_rail = page.evaluate(
                """() => {
                    const ih = window.innerHeight;
                    const scrollTop = document.getElementById('mainScroll')?.scrollTop || window.scrollY || 0;
                    const btns = Array.from(document.querySelectorAll('.rail-sidebar .rail-btn')).map(b => {
                        const r = b.getBoundingClientRect();
                        return { name: b.dataset.view, top: r.top, bottom: r.bottom, inView: r.top >= 0 && r.bottom <= ih };
                    });
                    const wsEl = document.getElementById('sidebarWsState');
                    const wsRect = wsEl ? wsEl.getBoundingClientRect() : null;
                    return {
                        innerHeight: ih,
                        scrollTop,
                        btns,
                        wsOk: Boolean(wsRect && wsRect.top >= 0 && wsRect.bottom <= ih),
                        wsBottom: wsRect ? Math.round(wsRect.bottom) : null,
                    };
                }"""
            )
            print(f"STICKY_RAIL_SCROLLED: scrollTop={sticky_rail['scrollTop']} ih={sticky_rail['innerHeight']} wsBottom={sticky_rail['wsBottom']} wsOk={sticky_rail['wsOk']}")
            if any(not b["inView"] for b in sticky_rail["btns"]) or not sticky_rail["wsOk"]:
                errors.append(f"[settings] Sticky sidebar clipped/scrolled out of view: {sticky_rail}")
            page.screenshot(path=str(SHOTS_DIR / "settings_scrolled.png"))

            page.click('button[data-theme-card="edgerunners"]')
            page.wait_for_timeout(180)
            edge_accent = page.evaluate("() => getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()")
            if edge_accent.upper() != "#FCEE0A":
                errors.append(f"[display] Expected live --accent=#FCEE0A after click, got '{edge_accent}'")
            page.click('button[data-theme-card="normal"]')
            page.wait_for_timeout(180)
            norm_accent = page.evaluate("() => getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()")
            if norm_accent.upper() != "#FFB020":
                errors.append(f"[display] Expected live --accent=#FFB020 after click, got '{norm_accent}'")
            if not page.locator("#upkeepServiceState").count() or not page.locator("#testAlertSoundBtn").count():
                errors.append("[settings] Missing auto-start upkeep fields or #testAlertSoundBtn")
            issues = page.evaluate(DOM_AUDIT_JS)
            errors.extend(f"[display] {i}" for i in issues)
            page.screenshot(path=str(SHOTS_DIR / "display.png"))

            page.click('button.rail-btn[data-view="baits"]')
            page.wait_for_selector("#view-baits.active", timeout=3000)
            dir_text = (page.text_content("#inspectorDir") or "").strip()
            if "\\" not in dir_text:
                errors.append(f"[baits] Expected Windows folder path in #inspectorDir, got '{dir_text}'")
            scroll_before_modal = page.evaluate("() => window.scrollY")
            page.click("#seeInsideBtn")
            page.wait_for_selector("dialog#previewModal[open]", timeout=4500)
            if not page.evaluate("() => document.body.classList.contains('modal-open')"):
                errors.append("Expected body.modal-open lock while previewModal is open")
            preview_text = (page.text_content("#previewModalCode") or "")
            if len(preview_text) < 80:
                errors.append(f"Safe preview modal content too short ({len(preview_text)} chars)")
            page.keyboard.press("Escape")
            page.wait_for_timeout(150)
            is_open_after_esc = page.eval_on_selector("#previewModal", "el => el.open")
            if is_open_after_esc:
                errors.append("Native <dialog id='previewModal'> did not close on Escape")
            scroll_after_modal = page.evaluate("() => window.scrollY")
            if abs(scroll_after_modal - scroll_before_modal) > 2:
                errors.append(f"Scroll jump after modal close: {scroll_before_modal} -> {scroll_after_modal}")
            active_id = page.evaluate("() => document.activeElement?.id || ''")
            if active_id != "seeInsideBtn":
                errors.append(f"Expected focus return to seeInsideBtn after Escape, got '{active_id}'")

            page.evaluate("""() => {
                window.location.hash = '#incident';
            }""")
            page.wait_for_selector("#view-incident.active", timeout=3000)
            page.wait_for_selector("#incidentActionBar, .incident-action-bar", timeout=3000)
            page.wait_for_timeout(200)
            issues = page.evaluate(DOM_AUDIT_JS)
            errors.extend(f"[incident] {i}" for i in issues)
            page.screenshot(path=str(SHOTS_DIR / "incident.png"), full_page=True)

            # Playwright XSS regression + interactive #incidentActionModal verification in isolated WebSocket-free context
            xss_ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            xss_ctx.add_init_script(
                "window.WebSocket = function() { return { close(){}, send(){}, addEventListener(){} }; };"
            )
            xss_page = xss_ctx.new_page()
            xss_page.on("console", lambda msg: errors.append(f"[xss] console.error: {msg.text}") if msg.type == "error" else None)
            xss_page.on("pageerror", lambda exc: errors.append(f"[xss] pageerror: {exc}"))

            def handle_xss_snapshot(route):
                if "/api/snapshot" in route.request.url:
                    xss_str = '<img src=x onerror="window.__xss=1">'
                    xss_alert = {
                        "alert_id": "xss-test-0001",
                        "timestamp_utc": "2026-12-09T20:00:00.000Z",
                        "event_id": 4663,
                        "decoy_path": f"C:\\Users\\test\\.ssh\\{xss_str}",
                        "category": "ssh-key",
                        "access_mask": 1,
                        "pid_identity_confirmed": True,
                        "verdict": "frozen",
                        "network_cut": False,
                        "summary": f"Stealer {xss_str} touched SSH key",
                        "touched_files": [f"C:\\Users\\test\\.ssh\\{xss_str}"],
                        "watched_surfaces": ["NTFS Oplock"],
                        "timeline": [{"offset_ms": 0, "label": f"Trigger {xss_str}"}],
                        "process": {
                            "pid": 4242,
                            "event_process_name": f"evil-{xss_str}.exe",
                            "verified_exe_path": f"C:\\Users\\test\\Temp\\{xss_str}.exe",
                            "command_line": f"powershell -enc {xss_str}",
                            "signature_status": "Unsigned",
                            "parent_name": f"parent-{xss_str}",
                            "extracted_indicators": [f"https://bad.invalid/{xss_str}"],
                        },
                        "threat": {"risk_score": 95, "severity": "critical", "matched_ttps": [xss_str], "recommended_action": "Kill"},
                    }
                    payload = {
                        "service_offline": False,
                        "status": {"overall": "ARMED", "active_watch_count": 38, "decoy_count": 19},
                        "config": {"protection_tier": "strict", "display_theme": "normal"},
                        "metrics": {"catches_total": 1, "last_alert_id": "xss-test-0001"},
                        "decoys": [],
                        "trusted_touches": [],
                        "alerts": [xss_alert],
                        "pending_incidents": [xss_alert],
                    }
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(payload))
                else:
                    route.continue_()

            xss_page.route("**/api/snapshot*", handle_xss_snapshot)
            xss_page.goto(bare_url, wait_until="domcontentloaded")
            xss_page.wait_for_selector("dialog#incidentActionModal[open]", timeout=5000)
            xss_check = xss_page.evaluate("""() => ({
                xssTriggered: window.__xss !== undefined,
                injectedImgCount: document.querySelectorAll('#incidentActionModal img, #view-incident img').length,
                modalButtons: [
                    '#modalKillProcessBtn',
                    '#modalKeepFrozenBtn',
                    '#modalToggleNetworkBtn',
                    '#modalAllowOnceBtn',
                    '#modalTrustProcBtn',
                    '#modalInspectFullBtn',
                ].map(sel => {
                    const el = document.querySelector(sel);
                    const r = el ? el.getBoundingClientRect() : null;
                    return { sel, ok: Boolean(el && r && r.width > 0 && r.height > 0) };
                }),
                literalEscaped: (document.getElementById('incidentActionModal')?.textContent || '').includes('<img src=x'),
            })""")
            print(f"XSS_AND_MODAL: {xss_check}")
            if xss_check["xssTriggered"] or xss_check["injectedImgCount"] > 0 or not xss_check["literalEscaped"]:
                errors.append(f"XSS sanitization check failed: {xss_check}")
            for b in xss_check["modalButtons"]:
                if not b["ok"]:
                    errors.append(f"Missing or invisible modal action button: {b['sel']}")
            xss_page.click("#incidentModalCloseBtn")
            xss_page.wait_for_timeout(150)
            xss_ctx.close()

            shut_resp = page.request.post(
                f"http://127.0.0.1:{port}/api/shutdown",
                headers={"X-Tripwire-Token": token},
            )
            if shut_resp.status != 200:
                errors.append(f"Shutdown HTTP status {shut_resp.status}")

            context.close()
            browser.close()

        exit_code = proc.wait(timeout=5)
        if exit_code != 0:
            errors.append(f"UI server exited with non-zero code {exit_code}")
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)

    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1

    print(f"PASS: All 5 viewports (375..1920), hash Back nav, native <dialog>, Lenis & WebGL passed -> {SHOTS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
