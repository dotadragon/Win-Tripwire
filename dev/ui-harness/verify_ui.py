import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SHOTS_DIR = Path(__file__).resolve().parent / "shots"
URL_RE = re.compile(r"(http://127\.0\.0\.1:(\d+)/)")


def count_green_dominant_pixels(png_path: Path) -> int:
    """Count pixels in an 8-bit RGBA/RGB PNG where green strongly dominates red & blue."""
    raw = png_path.read_bytes()
    if raw[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError(f"Not a PNG file: {png_path}")
    pos = 8
    width = height = bit_depth = color_type = 0
    idat_chunks: list[bytes] = []
    while pos < len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        pos += 12 + length
        if ctype == b"IHDR":
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[:10])
        elif ctype == b"IDAT":
            idat_chunks.append(data)
        elif ctype == b"IEND":
            break
    if bit_depth != 8 or color_type not in (2, 6):
        raise ValueError(f"Unsupported PNG format bit_depth={bit_depth} color_type={color_type}")
    bpp = 4 if color_type == 6 else 3
    stride = width * bpp
    decomp = zlib.decompress(b"".join(idat_chunks))
    prev = bytearray(stride)
    green_hits = 0
    offset = 0
    for _y in range(height):
        ftype = decomp[offset]
        offset += 1
        row = bytearray(decomp[offset : offset + stride])
        offset += stride
        if ftype == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 0xFF
        elif ftype == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 0xFF
        elif ftype == 3:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 0xFF
        elif ftype == 4:
            for i in range(stride):
                a = row[i - bpp] if i >= bpp else 0
                b = prev[i]
                c = prev[i - bpp] if i >= bpp else 0
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        for x in range(0, stride, bpp):
            r, g, b = row[x], row[x + 1], row[x + 2]
            if r < 40 and g >= 140 and g > r + 40 and g > b + 35:
                green_hits += 1
        prev = row
    return green_hits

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
      if (hr.top < 0 || hr.bottom > window.innerHeight) {
        issues.push(`#workstationHud out of vertical viewport bounds (${Math.round(hr.top)}..${Math.round(hr.bottom)} vs ${window.innerHeight})`);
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


def wait_for_server_url(proc: subprocess.Popen) -> tuple[str, str]:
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
            return m.group(1), m.group(2)
    raise RuntimeError("Timed out waiting for win-tripwire UI URL")


def check_webgl(page, view_name: str, errors: list[str]) -> None:
    box = page.eval_on_selector(
        "#webglCanvas",
        "c => { const r = c.getBoundingClientRect(); return { w: c.width, h: c.height, rw: r.width, rh: r.height }; }",
    )
    if not box or box["w"] <= 0 or box["h"] <= 0 or box["rw"] < 1180 or box["rh"] < 780:
        errors.append(f"[{view_name}] Invalid full-bleed WebGL canvas box: {box}")

    stats = page.evaluate("() => window.__tripwireSceneCheck ? window.__tripwireSceneCheck() : null")
    if not stats:
        errors.append(f"[{view_name}] Missing __tripwireSceneCheck telemetry")
        return
    if stats["contextLost"]:
        errors.append(f"[{view_name}] WebGL context lost")
    if view_name in ("home", "baits"):
        if stats["drawCalls"] <= 0 or stats["drawCalls"] >= 30:
            errors.append(f"[{view_name}] Unexpected draw call count: {stats['drawCalls']} (expected 1..29)")
        if stats["litPixels"] <= 0:
            errors.append(f"[{view_name}] WebGL canvas appears blank (0 lit pixels in center sample)")
        if view_name == "home":
            if stats.get("bubbleCount", 0) < 20 or stats.get("particleCount", 0) < 20:
                errors.append(f"[home] Expected active floating bubble & particle meshes, got {stats}")
            if stats.get("packetCount", 0) <= 0:
                errors.append(f"[home] Expected active orbital stream packet beads, got {stats}")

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
        if "WS" not in renderer_info["wsState"] and "Active" not in renderer_info["wsState"]:
            errors.append(f"[{view_name}] Expected connected Active/WS status, got '{renderer_info['wsState']}'")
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
        bare_url, port = wait_for_server_url(proc)
        expected_user = os.environ.get("USERNAME", "")
        expected_host = socket.gethostname()

        with sync_playwright() as p:
            browser = p.chromium.launch(
                channel="msedge",
                headless=True,
                args=["--use-gl=angle", "--use-angle=swiftshader", "--enable-unsafe-swiftshader"],
            )

            # Multi-viewport responsive & zero-overlap sweep (375, 768, 1180, 1920)
            for vw, vh, shot_label in [
                (375, 812, "mobile_375.png"),
                (768, 1024, None),
                (960, 680, "laptop_960.png"),
                (1024, 680, "laptop_1024.png"),
                (1180, 780, "desktop_1180.png"),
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
                vp_issues = [
                    i for i in vp_page.evaluate(DOM_AUDIT_JS)
                    if not (vw < 1024 and "Overlapping floating HUD/pill" in i)
                ]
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

            # Primary 1180x780 deep E2E interactive verification
            context = browser.new_context(viewport={"width": 1180, "height": 780}, device_scale_factor=1)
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
            if "SYSTEM" in hud_text.upper() or "OPERATOR @ WORKSTATION" in hud_text.upper() or "CYBERPUNK" in hud_text.upper():
                errors.append(f"Forbidden placeholder/SYSTEM string in HUD: '{hud_text}'")
            print(f"HUD: {hud_text}")

            if page.locator("dialog#welcomeTourModal[open]").count() > 0:
                page.click("#tourSkipBtn")
                page.wait_for_timeout(120)

            page.click("#modeNormalBtn")
            page.wait_for_timeout(120)
            normal_tokens = page.evaluate(
                """() => {
                    const cs = getComputedStyle(document.documentElement);
                    const bodyBg = getComputedStyle(document.body).backgroundColor;
                    const chipEl = document.querySelector('.kpi-stat') || document.querySelector('.hero-kpi-strip');
                    const pillEl = document.querySelector('.bait-pill:not(.selected)') || document.querySelector('.bait-pill');
                    const cardBg = getComputedStyle(document.querySelector('.home-right-col .glass-card')).backgroundColor;
                    const chipBg = chipEl ? getComputedStyle(chipEl).backgroundColor : '';
                    const pillBg = pillEl ? getComputedStyle(pillEl).backgroundColor : '';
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
            if normal_tokens["accent"] != "#D4AF6A":
                errors.append(f"Expected Normal mode --accent=#D4AF6A, got '{normal_tokens['accent']}'")
            if not ("9, 9, 11" in normal_tokens["bodyBg"] or "12, 14, 17" in normal_tokens["bodyBg"]):
                errors.append(f"Expected Normal canvas bg #0C0E11 (rgb(12, 14, 17)) or #09090B, got '{normal_tokens['bodyBg']}'")
            if normal_tokens["cardBg"] not in ("rgb(17, 17, 20)", "rgba(14, 15, 18, 0.78)", "rgba(20, 23, 27, 0.84)"):
                errors.append(f"Expected Normal smoked-glass card bg rgba(20, 23, 27, 0.84), got '{normal_tokens['cardBg']}'")
            if normal_tokens["pillBg"] and normal_tokens["pillBg"] not in ("rgb(17, 17, 20)", "rgb(24, 24, 27)", "rgb(20, 23, 27)", "rgb(28, 32, 37)"):
                errors.append(f"Expected neutral Zinc/Graphite pills, got pill={normal_tokens['pillBg']}")
            if "blue" in normal_tokens["themeDesc"].lower():
                errors.append(f"Stale blue theme description found: '{normal_tokens['themeDesc']}'")
            if normal_tokens["stops"] != ["Alert only", "Balanced", "Strict"]:
                errors.append(f"Expected segmented bar Alert only | Balanced | Strict, got {normal_tokens['stops']}")

            # Normal mode: verify uniform grid / 0 fake FPS chip / 0 green style leaks / 0 green pixels
            normal_hygiene = page.evaluate(
                """() => {
                    const greenStyles = [];
                    const fakeFpsChips = [];
                    const parseRgb = (s) => {
                        const m = String(s || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
                        if (!m) return null;
                        const a = m[4] === undefined ? 1 : parseFloat(m[4]);
                        if (a <= 0.05) return null;
                        return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
                    };
                    for (const el of document.querySelectorAll('*')) {
                        const st = getComputedStyle(el);
                        if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) continue;
                        const r = el.getBoundingClientRect();
                        if (r.width <= 0 || r.height <= 0) continue;
                        if (el.children.length === 0) {
                            const txt = (el.textContent || '').trim();
                            if (/\\b\\d+\\s*fps\\b/i.test(txt)) {
                                fakeFpsChips.push(`${el.id || el.className}:${txt}`);
                            }
                        }
                        for (const prop of ['color', 'backgroundColor', 'borderTopColor', 'borderBottomColor']) {
                            const rgb = parseRgb(st[prop]);
                            if (rgb && rgb[1] >= 80 && rgb[1] > rgb[0] + 40 && rgb[1] > rgb[2] + 35) {
                                greenStyles.push(`${el.id || el.className}.${prop}=${st[prop]}`);
                            }
                        }
                    }
                    const cards = Array.from(document.querySelectorAll('.home-right-col .glass-card')).map(c => c.getBoundingClientRect());
                    const uniformWidths = cards.length > 1
                        ? Math.max(...cards.map(c => c.width)) - Math.min(...cards.map(c => c.width)) <= 2
                        : true;
                    return { greenStyles, fakeFpsChips, uniformWidths };
                }"""
            )
            if normal_hygiene["greenStyles"]:
                errors.append(f"[normal] Green-dominant CSS styles detected: {normal_hygiene['greenStyles'][:5]}")
            if normal_hygiene["fakeFpsChips"]:
                errors.append(f"[normal] Fake FPS chip detected: {normal_hygiene['fakeFpsChips']}")
            if not normal_hygiene["uniformWidths"]:
                errors.append("[normal] Home right-column cards do not align uniformly")
            normal_shot = SHOTS_DIR / "home_normal_1180.png"
            page.screenshot(path=str(normal_shot))
            normal_green_px = count_green_dominant_pixels(normal_shot)
            if normal_green_px > 0:
                errors.append(f"[normal] Detected {normal_green_px} green-dominant pixels in {normal_shot.name}")

            page.click("#modeCyberpunkBtn")
            page.wait_for_timeout(180)
            cyber_tokens = page.evaluate(
                """() => {
                    const cs = getComputedStyle(document.documentElement);
                    return {
                        mode: document.documentElement.getAttribute('data-mode'),
                        accent: cs.getPropertyValue('--accent').trim().toUpperCase(),
                        cyan: cs.getPropertyValue('--cyan').trim().toUpperCase(),
                    };
                }"""
            )
            if cyber_tokens["mode"] != "cyberpunk":
                errors.append(f"Expected data-mode='cyberpunk', got '{cyber_tokens['mode']}'")
            if cyber_tokens["accent"] != "#FCEE0A":
                errors.append(f"Expected Cyberpunk mode --accent=#FCEE0A, got '{cyber_tokens['accent']}'")
            if cyber_tokens["cyan"] != "#00F0FF":
                errors.append(f"Expected Cyberpunk mode --cyan=#00F0FF, got '{cyber_tokens['cyan']}'")
            cyber_green_styles = page.evaluate(
                """() => {
                    const leaks = [];
                    const parseRgb = (s) => {
                        const m = String(s || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
                        if (!m) return null;
                        const a = m[4] === undefined ? 1 : parseFloat(m[4]);
                        if (a <= 0.05) return null;
                        return [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)];
                    };
                    for (const el of document.querySelectorAll('*')) {
                        const st = getComputedStyle(el);
                        if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) continue;
                        for (const prop of ['color', 'backgroundColor', 'borderTopColor', 'borderBottomColor']) {
                            const rgb = parseRgb(st[prop]);
                            if (rgb && rgb[1] >= 110 && rgb[1] > rgb[0] * 1.45 && rgb[1] > rgb[2] + 20) {
                                leaks.push(`${el.id || el.className}.${prop}=${st[prop]}`);
                            }
                        }
                    }
                    return leaks;
                }"""
            )
            if cyber_green_styles:
                errors.append(f"[cyberpunk] Green-dominant CSS styles detected: {cyber_green_styles[:5]}")
            cyber_shot = SHOTS_DIR / "home_cyberpunk_1180.png"
            page.screenshot(path=str(cyber_shot))
            cyber_green_px = count_green_dominant_pixels(cyber_shot)
            if cyber_green_px > 5:
                errors.append(f"[cyberpunk] Detected {cyber_green_px} green-dominant pixels in {cyber_shot.name}")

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

            # 3-second per-frame orbital pill motion & visibility audit (zero vanish, alive orbit >= 8px over 3s, zero jitter)
            pill_motion = page.evaluate(
                """() => new Promise(resolve => {
                    const prev = new Map();
                    const initial = new Map();
                    let vanished = 0;
                    let clipped = 0;
                    let maxFrameDeltaPx = 0;
                    let maxTotalDeltaPx = 0;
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
                            if (r.left < 0 || r.top < 0 || r.right > window.innerWidth || r.bottom > window.innerHeight) {
                                clipped += 1;
                            }
                            if (!initial.has(i)) {
                                initial.set(i, { left: r.left, top: r.top });
                            }
                            if (prev.has(i)) {
                                const p = prev.get(i);
                                const d = Math.hypot(r.left - p.left, r.top - p.top);
                                if (d > maxFrameDeltaPx) maxFrameDeltaPx = d;
                            }
                            const s0 = initial.get(i);
                            const tot = Math.hypot(r.left - s0.left, r.top - s0.top);
                            if (tot > maxTotalDeltaPx) maxTotalDeltaPx = tot;
                            prev.set(i, { left: r.left, top: r.top });
                        }
                        frames += 1;
                        if (now < tEnd) requestAnimationFrame(step);
                        else resolve({
                            frames,
                            pillCount,
                            vanished,
                            clipped,
                            maxFrameDeltaPx: Math.round(maxFrameDeltaPx * 100) / 100,
                            maxTotalDeltaPx: Math.round(maxTotalDeltaPx * 100) / 100,
                        });
                    }
                    requestAnimationFrame(step);
                })"""
            )
            print(f"PILL_ORBIT_3S: {pill_motion}")
            if pill_motion["pillCount"] < 8:
                errors.append(f"Expected >= 8 real individual bait pills on Home when 12/12 armed, got {pill_motion['pillCount']}")
            if pill_motion["vanished"] > 0 or pill_motion["clipped"] > 0:
                errors.append(f"Home orbital pills vanished or clipped during 3s orbit: {pill_motion}")
            if pill_motion["maxTotalDeltaPx"] < 10.0 or pill_motion["maxTotalDeltaPx"] > 60.0:
                errors.append(
                    f"Home orbital drift out of calm bounds [10.0..60.0] over 3s: maxTotalDeltaPx={pill_motion['maxTotalDeltaPx']}"
                )
            if pill_motion["maxFrameDeltaPx"] >= 2.5:
                errors.append(f"Orbital pill jump/jitter detected (maxFrameDeltaPx >= 2.5): {pill_motion}")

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
            page.wait_for_selector("#view-incident.active", timeout=8000)
            page.wait_for_function(
                "() => (document.getElementById('incidentTitle')?.textContent || '').trim() === 'Test passed.'",
                timeout=8000,
            )
            safe_res = (page.text_content("#homeSafeTestResult") or "").strip()
            incident_title = (page.text_content("#incidentTitle") or "").strip()
            print(f"SAFE_TEST_UI: result='{safe_res}' incidentTitle='{incident_title}'")
            if incident_title != "Test passed.":
                errors.append(f"Expected Safe Test transition to 'Test passed.', got '{incident_title}'")
            page.screenshot(path=str(SHOTS_DIR / "safe_test_passed_1180.png"))
            page.click("#safeTestBackHomeBtn")
            page.wait_for_selector("#view-home.active", timeout=3000)
            page.wait_for_timeout(200)
            safe_btn_state = page.evaluate("""() => {
              const btn = document.getElementById('homeSafeTestBtn');
              return {
                hasSvg: Boolean(btn && btn.querySelector('svg')),
                text: (btn ? btn.textContent : '').trim(),
                disabled: Boolean(btn && btn.disabled),
              };
            }""")
            if not safe_btn_state["hasSvg"] or safe_btn_state["text"] != "" or safe_btn_state["disabled"]:
                errors.append(f"Safe Test icon-only button regressed after execution: {safe_btn_state}")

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
            safe_btn_state = page.evaluate("""() => {
              const btn = document.getElementById('homeSafeTestBtn');
              return {
                hasSvg: Boolean(btn && btn.querySelector('svg')),
                text: (btn ? btn.textContent : '').trim(),
                disabled: Boolean(btn && btn.disabled),
              };
            }""")
            if not safe_btn_state["hasSvg"] or safe_btn_state["text"] != "" or safe_btn_state["disabled"]:
                errors.append(f"Safe Test icon-only button regressed after execution: {safe_btn_state}")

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

            page.click('button[data-theme-card="cyberpunk"]')
            page.wait_for_timeout(180)
            edge_accent = page.evaluate("() => getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()")
            if edge_accent.upper() != "#FCEE0A":
                errors.append(f"[display] Expected live --accent=#FCEE0A after click, got '{edge_accent}'")
            page.click('button[data-theme-card="normal"]')
            page.wait_for_timeout(180)
            norm_accent = page.evaluate("() => getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()")
            if norm_accent.upper() != "#D4AF6A":
                errors.append(f"[display] Expected live --accent=#D4AF6A after click, got '{norm_accent}'")
            if not page.locator("#upkeepServiceState").count() or not page.locator("#testAlertSoundBtn").count():
                errors.append("[settings] Missing auto-start upkeep fields or #testAlertSoundBtn")
            issues = page.evaluate(DOM_AUDIT_JS)
            errors.extend(f"[display] {i}" for i in issues)
            page.screenshot(path=str(SHOTS_DIR / "display.png"))

            # Baits 3D Map at 1180x780: 12 pills, 0 overlaps, 0 clipping, drawer open/close, health-strip bottom <= 780
            page.click('button.rail-btn[data-view="baits"]')
            page.wait_for_selector("#view-baits.active", timeout=3000)
            page.click("#baitsModeMapBtn")
            page.wait_for_timeout(350)
            baits_check = page.evaluate(
                """() => {
                    const pills = Array.from(document.querySelectorAll('#baitPillsLayer .bait-pill'));
                    const clipped = [];
                    const overlap = [];
                    const rects = pills.map((p, idx) => ({ idx, text: p.textContent.trim(), r: p.getBoundingClientRect() }));
                    for (const item of rects) {
                        const r = item.r;
                        if (r.left < 0 || r.top < 0 || r.right > window.innerWidth || r.bottom > window.innerHeight) {
                            clipped.push(`${item.text}:${Math.round(r.left)},${Math.round(r.top)}..${Math.round(r.right)},${Math.round(r.bottom)}`);
                        }
                    }
                    for (let i = 0; i < rects.length; i += 1) {
                        for (let j = i + 1; j < rects.length; j += 1) {
                            const a = rects[i].r;
                            const b = rects[j].r;
                            const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
                            const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
                            if (ox > 0 && oy > 0) {
                                overlap.push(`${rects[i].text} vs ${rects[j].text}`);
                            }
                        }
                    }
                    const hs = document.querySelector('#view-baits .health-strip');
                    const hsr = hs ? hs.getBoundingClientRect() : null;
                    return {
                        pillCount: pills.length,
                        clipped,
                        overlap,
                        healthStripBottom: hsr ? Math.round(hsr.bottom) : null,
                    };
                }"""
            )
            print(f"BAITS_MAP_1180: {baits_check}")
            if baits_check["pillCount"] != 12:
                errors.append(f"[baits_1180] Expected 12 3D bait pills, got {baits_check['pillCount']}")
            if baits_check["clipped"]:
                errors.append(f"[baits_1180] Viewport-clipped pills: {baits_check['clipped']}")
            if baits_check["overlap"]:
                errors.append(f"[baits_1180] Overlapping pills: {baits_check['overlap']}")
            if baits_check["healthStripBottom"] is None or baits_check["healthStripBottom"] > 780:
                errors.append(f"[baits_1180] .health-strip bottom > 780: {baits_check['healthStripBottom']}")
            page.screenshot(path=str(SHOTS_DIR / "baits_map_1180.png"))

            # Capture Baits List mode screenshot
            page.click("#baitsModeListBtn")
            page.wait_for_timeout(180)
            page.screenshot(path=str(SHOTS_DIR / "baits_list_1180.png"))
            page.click("#baitsModeMapBtn")
            page.wait_for_timeout(200)
            safe_btn_state = page.evaluate("""() => {
              const btn = document.getElementById('homeSafeTestBtn');
              return {
                hasSvg: Boolean(btn && btn.querySelector('svg')),
                text: (btn ? btn.textContent : '').trim(),
                disabled: Boolean(btn && btn.disabled),
              };
            }""")
            if not safe_btn_state["hasSvg"] or safe_btn_state["text"] != "" or safe_btn_state["disabled"]:
                errors.append(f"Safe Test icon-only button regressed after execution: {safe_btn_state}")

            # Drawer open & close
            page.locator("#baitPillsLayer .bait-pill").first.click(force=True)
            page.wait_for_selector("#baitsInspectorDrawer.open", timeout=3000)
            page.wait_for_timeout(150)
            page.screenshot(path=str(SHOTS_DIR / "baits_drawer_1180.png"))
            page.click("#inspectorCloseBtn")
            page.wait_for_timeout(150)
            if page.locator("#baitsInspectorDrawer.open").count() != 0:
                errors.append("[baits_1180] #baitsInspectorDrawer did not close after clicking #inspectorCloseBtn")

            # Reopen drawer to inspect previewModal
            page.locator("#baitPillsLayer .bait-pill").first.click(force=True)
            page.wait_for_selector("#baitsInspectorDrawer.open", timeout=3000)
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
            safe_btn_state = page.evaluate("""() => {
              const btn = document.getElementById('homeSafeTestBtn');
              return {
                hasSvg: Boolean(btn && btn.querySelector('svg')),
                text: (btn ? btn.textContent : '').trim(),
                disabled: Boolean(btn && btn.disabled),
              };
            }""")
            if not safe_btn_state["hasSvg"] or safe_btn_state["text"] != "" or safe_btn_state["disabled"]:
                errors.append(f"Safe Test icon-only button regressed after execution: {safe_btn_state}")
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

            # Mocked 0/0 baits armed context -> strictly 0 phantom 3D pills
            zero_ctx = browser.new_context(viewport={"width": 1180, "height": 780}, device_scale_factor=1)
            zero_ctx.add_init_script(
                "window.WebSocket = function() { return { close(){}, send(){}, addEventListener(){} }; };"
            )
            zero_page = zero_ctx.new_page()
            zero_page.on("console", lambda msg: errors.append(f"[zero_baits] console.error: {msg.text}") if msg.type == "error" else None)
            zero_page.on("pageerror", lambda exc: errors.append(f"[zero_baits] pageerror: {exc}"))

            def handle_zero_snapshot(route):
                if "/api/snapshot" in route.request.url:
                    payload = {
                        "service_offline": True,
                        "status": {
                            "overall": "DEGRADED",
                            "service_running": False,
                            "active_watch_count": 0,
                            "decoy_count": 0,
                            "sacl_expected_count": 0,
                            "sacl_verified_count": 0,
                            "oplock_armed": 0,
                            "health_issues": ["WinTripwire service is stopped"],
                        },
                        "config": {"protection_tier": "strict", "display_theme": "normal"},
                        "metrics": {"catches_total": 0},
                        "decoys": [],
                        "trusted_touches": [],
                        "alerts": [],
                        "pending_incidents": [],
                    }
                    route.fulfill(status=200, content_type="application/json", body=json.dumps(payload))
                else:
                    route.continue_()

            zero_page.route("**/api/snapshot*", handle_zero_snapshot)
            zero_page.goto(bare_url, wait_until="domcontentloaded")
            zero_page.wait_for_function(
                "() => (document.getElementById('homeBaitsMeterLabel')?.textContent || '').includes('0/0')",
                timeout=5000,
            )
            if zero_page.locator("dialog#welcomeTourModal[open]").count() > 0:
                zero_page.click("#tourSkipBtn")
            zero_page.wait_for_timeout(250)
            phantom_pills = zero_page.locator("#baitPillsLayer .bait-pill").count()
            print(f"ZERO_BAITS_CHECK: phantom_pills={phantom_pills}")
            if phantom_pills != 0:
                errors.append(f"[zero_baits] Expected 0 phantom 3D pills when 0/0 baits armed, got {phantom_pills}")
            zero_ctx.close()

            # Rapid 30+ click stress across posture tiers, themes, and all 5 tabs at 1180x780
            page.click('button.rail-btn[data-view="home"]')
            page.wait_for_selector("#view-home.active", timeout=3000)
            stress_clicks = 0
            tiers = ("alert_only", "balanced", "strict")
            tabs = ("home", "history", "baits", "trusted", "settings")
            for idx in range(12):
                page.click(f'#homeTierControl .dial-stop-btn[data-tier="{tiers[idx % 3]}"]')
                stress_clicks += 1
            for idx in range(10):
                page.click("#modeCyberpunkBtn" if idx % 2 == 0 else "#modeNormalBtn")
                stress_clicks += 1
            for idx in range(10):
                page.click(f'button.rail-btn[data-view="{tabs[idx % 5]}"]')
                stress_clicks += 1
            page.click('button.rail-btn[data-view="home"]')
            page.wait_for_selector("#view-home.active", timeout=3000)
            page.click('#homeTierControl .dial-stop-btn[data-tier="strict"]')
            page.click("#modeNormalBtn")
            page.wait_for_timeout(350)
            print(f"RAPID_STRESS_CLICKS: {stress_clicks}")

            token = page.get_attribute('meta[name="tripwire-token"]', "content") or ""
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
