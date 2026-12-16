import Lenis from "lenis";
import { initTripwireScene } from "./scene.js";

const THEME_PALETTES = {
  normal: {
    accent: "#D6E0E2",
    accentBright: "#B4C2C8",
    accentInk: "#182A2B",
    cyan: "#7C8E90",
    magenta: "#F43F5E",
    bg: "#182A2B",
    bg2: "#182A2B",
    mode: "normal",
  },
  edgerunners: {
    accent: "#FCEE0A",
    accentBright: "#00F0FF",
    accentInk: "#07070C",
    cyan: "#00F0FF",
    magenta: "#FF003C",
    bg: "#07070C",
    bg2: "#0B0C15",
    mode: "cyberpunk",
  },
  chromatic_prism: {
    accent: "#38BDF8",
    accentBright: "#818CF8",
    accentInk: "#040814",
    cyan: "#38BDF8",
    magenta: "#F43F5E",
    bg: "#060812",
    bg2: "#0B1022",
    mode: "cyberpunk",
  },
  crimson_ice: {
    accent: "#F43F5E",
    accentBright: "#00F0FF",
    accentInk: "#13040A",
    cyan: "#00F0FF",
    magenta: "#FCEE0A",
    bg: "#0C060A",
    bg2: "#160B12",
    mode: "cyberpunk",
  },
};

const TIER_ORDER = ["alert_only", "balanced", "strict"];

const TRAPS_META = [
  { key: "flight_recorder", cfgKey: "flight_recorder_enabled", title: "Flight Recorder", desc: "256-entry ring buffer (< 100 KB RAM)." },
  { key: "bait_wallet", cfgKey: "wallet_bait_enabled", title: "Wallet Baits", desc: "Exodus & Electrum decoy files." },
  { key: "canary_tokens", cfgKey: "canary_tokens_enabled", title: "Canary Tokens", desc: "Endpoint URL validation (opt-in)." },
  { key: "instant_freeze", cfgKey: "instant_freeze_enabled", title: "Safe Freeze Test", desc: "Alert-only Event 4663 roundtrip." },
  { key: "clipboard_bait", cfgKey: "clipboard_bait_enabled", title: "Clipboard Watcher", desc: "BTC/ETH/SOL/TRX/XMR swap detector." },
  { key: "miner_trap", cfgKey: "miner_trap_enabled", title: "Miner Trap", desc: "Loopback Stratum socket listener." },
];

const IS_TAURI = Boolean(window.__TAURI__?.core?.invoke);

function bootstrapToken() {
  if (IS_TAURI) return "";
  const metaTok = document.querySelector('meta[name="tripwire-token"]')?.getAttribute("content") || "";
  const url = new URL(window.location.href);
  const queryTok = url.searchParams.get("token") || "";
  const tok = metaTok || queryTok;
  if (queryTok) {
    url.searchParams.delete("token");
    window.history.replaceState({}, "", url.pathname + url.search + url.hash);
  }
  window.__TRIPWIRE_TOKEN__ = tok;
  return tok;
}

const SESSION_TOKEN = bootstrapToken();

const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const mainScrollEl = document.getElementById("mainScroll");
const mainStageEl = document.getElementById("mainStage");
const isCompactLayout = () => window.matchMedia && window.matchMedia("(max-width: 959px)").matches;
const lenis = new Lenis({
  wrapper: !isCompactLayout() && mainScrollEl ? mainScrollEl : window,
  content: !isCompactLayout() && mainStageEl ? mainStageEl : document.documentElement,
  autoRaf: true,
  smoothWheel: !reducedMotion,
  allowNestedScroll: "smooth",
  lerp: 0.12,
});
window.__TRIPWIRE_LENIS__ = lenis;

const storedMode = localStorage.getItem("tripwire_theme_mode") === "cyberpunk" ? "cyberpunk" : "normal";
document.documentElement.setAttribute("data-mode", storedMode);

const state = {
  snapshot: null,
  selectedBaitPath: null,
  selectedIncident: null,
  activeView: "home",
  activeSub: "protection",
  uiMode: storedMode,
  draftLearningDays: 3,
  draftMatrix: {
    suspicious: { freeze: false, cut_internet: false, offline: false, off_network: false },
    likely_stealer: { freeze: false, cut_internet: false, offline: false, off_network: false },
  },
  selectedSeenPaths: new Set(),
  userThemeOverride: localStorage.getItem("tripwire_theme_key") || (storedMode === "cyberpunk" ? "edgerunners" : "normal"),
  userTierOverride: null,
  scrollSpyLockUntil: 0,
  previewReturnFocus: null,
  previewReturnScrollY: 0,
  liveBannerAlert: null,
  lastSeenAlertId: null,
  checklistDone: new Map(),
  trapTestResults: new Map(),
  selfRepairDismissed: false,
  pollTimer: 0,
  tauriUnlisten: null,
  ws: null,
  wsRetryMs: 1000,
  wsTimer: 0,
  modalAutoCloseTimer: 0,
  modalBusy: false,
  tourStep: 0,
  tourAutoEvaluated: false,
  tourSafeResult: "",
  disposed: false,
  soundMuted: localStorage.getItem("tripwire_alert_sound_muted") === "1",
};

const renderCache = {
  displayKey: "",
  hostKey: "",
  decoysKey: "",
  tierKey: "",
  sparkKey: "",
  heatmapKey: "",
  feedKey: "",
  baitsKey: "",
  inspectorKey: "",
  rulesKey: "",
  seenKey: "",
  trapsKey: "",
  matrixKey: "",
  baitsRatioKey: "",
  fpsVal: "",
};

const els = {
  mainStage: document.getElementById("mainStage"),
  canvas: document.getElementById("webglCanvas"),
  pillsLayer: document.getElementById("baitPillsLayer"),
  toast: document.getElementById("toastBanner"),
  selfRepairBanner: document.getElementById("selfRepairBanner"),
  selfRepairTitle: document.getElementById("selfRepairTitle"),
  selfRepairDetail: document.getElementById("selfRepairDetail"),
  criticalAlertBanner: document.getElementById("criticalAlertBanner"),
  criticalAlertTitle: document.getElementById("criticalAlertTitle"),
  criticalAlertDetail: document.getElementById("criticalAlertDetail"),
  sidebarWsState: document.getElementById("sidebarWsState"),
  sidebarFps: document.getElementById("sidebarFps"),
  modeNormalBtn: document.getElementById("modeNormalBtn"),
  modeCyberBtn: document.getElementById("modeCyberBtn"),
  homeStatusLine: document.getElementById("homeStatusLine"),
  homeStatusLabel: document.getElementById("homeStatusLabel"),
  homeTitle: document.getElementById("homeTitle"),
  homeSubtitle: document.getElementById("homeSubtitle"),
  homeLearningLine: document.getElementById("homeLearningLine"),
  homeCaughtChip: document.getElementById("homeCaughtChip"),
  homeTrustedChip: document.getElementById("homeTrustedChip"),
  homeRamChip: document.getElementById("homeRamChip"),
  homeTierBadge: document.getElementById("homeTierBadge"),
  homeTierControl: document.getElementById("homeTierControl"),
  homeTierSummary: document.getElementById("homeTierSummary"),
  homeSafeTestBtn: document.getElementById("homeSafeTestBtn"),
  homeSafeTestResult: document.getElementById("homeSafeTestResult"),
  homeBaitsMeterLabel: document.getElementById("homeBaitsMeterLabel"),
  homeBaitsBar: document.getElementById("homeBaitsBar"),
  homeClipToggle: document.getElementById("homeClipToggle"),
  homeClipState: document.getElementById("homeClipState"),
  homeMinerToggle: document.getElementById("homeMinerToggle"),
  homeMinerState: document.getElementById("homeMinerState"),
  sparklineSvg: document.getElementById("sparklineSvg"),
  sparklineTooltip: document.getElementById("sparklineTooltip"),
  incidentBadge: document.getElementById("incidentBadge"),
  incidentTitle: document.getElementById("incidentTitle"),
  incidentSummary: document.getElementById("incidentSummary"),
  incidentLatencyBadge: document.getElementById("incidentLatencyBadge"),
  incidentPeakEndNote: document.getElementById("incidentPeakEndNote"),
  incidentPeakEndTitle: document.getElementById("incidentPeakEndTitle"),
  incidentPeakEndDetail: document.getElementById("incidentPeakEndDetail"),
  incidentTimelineMeta: document.getElementById("incidentTimelineMeta"),
  incidentChecklist: document.getElementById("incidentChecklist"),
  checkVtBtn: document.getElementById("checkVtBtn"),
  incidentProcName: document.getElementById("incidentProcName"),
  incidentRiskBadge: document.getElementById("incidentRiskBadge"),
  incidentProcPath: document.getElementById("incidentProcPath"),
  incidentDecoyPath: document.getElementById("incidentDecoyPath"),
  incidentPidInfo: document.getElementById("incidentPidInfo"),
  incidentParentInfo: document.getElementById("incidentParentInfo"),
  incidentCmdLine: document.getElementById("incidentCmdLine"),
  incidentSignature: document.getElementById("incidentSignature"),
  incidentSha256: document.getElementById("incidentSha256"),
  copyShaBtn: document.getElementById("copyShaBtn"),
  incidentTtps: document.getElementById("incidentTtps"),
  incidentTouchedFiles: document.getElementById("incidentTouchedFiles"),
  incidentIndicators: document.getElementById("incidentIndicators"),
  incidentWatchedSurfaces: document.getElementById("incidentWatchedSurfaces"),
  saveReportBtn: document.getElementById("saveReportBtn"),
  copyRawReportBtn: document.getElementById("copyRawReportBtn"),
  incidentPlainText: document.getElementById("incidentPlainText"),
  incidentRawReport: document.getElementById("incidentRawReport"),
  incidentTimeline: document.getElementById("incidentTimeline"),
  killProcessBtn: document.getElementById("killProcessBtn"),
  letGoOnceBtn: document.getElementById("letGoOnceBtn"),
  trustIncidentProcBtn: document.getElementById("trustIncidentProcBtn"),
  releaseNetworkBtn: document.getElementById("releaseNetworkBtn"),
  histCaught: document.getElementById("histCaught"),
  histTrusted: document.getElementById("histTrusted"),
  histNoted: document.getElementById("histNoted"),
  heatmapGrid: document.getElementById("heatmapGrid"),
  heatmapTooltip: document.getElementById("heatmapTooltip"),
  histFeedCount: document.getElementById("histFeedCount"),
  historyFeed: document.getElementById("historyFeed"),
  baitsCountLabel: document.getElementById("baitsCountLabel"),
  baitsInitHint: document.getElementById("baitsInitHint"),
  baitList: document.getElementById("baitList"),
  inspectorName: document.getElementById("inspectorName"),
  inspectorState: document.getElementById("inspectorState"),
  inspectorDir: document.getElementById("inspectorDir"),
  inspectorTouches: document.getElementById("inspectorTouches"),
  inspectorMeta: document.getElementById("inspectorMeta"),
  inspectorPath: document.getElementById("inspectorPath"),
  healthRingCircle: document.getElementById("healthRingCircle"),
  healthSummaryText: document.getElementById("healthSummaryText"),
  healthAudit: document.getElementById("healthAudit"),
  healthFlight: document.getElementById("healthFlight"),
  healthEvt: document.getElementById("healthEvt"),
  healthOplock: document.getElementById("healthOplock"),
  healthBaits: document.getElementById("healthBaits"),
  trustedLearningText: document.getElementById("trustedLearningText"),
  trustedRulesCount: document.getElementById("trustedRulesCount"),
  allowlistGrid: document.getElementById("allowlistGrid"),
  seenCountLabel: document.getElementById("seenCountLabel"),
  seenProcessList: document.getElementById("seenProcessList"),
  trustSelectedBtn: document.getElementById("trustSelectedBtn"),
  learningRingArc: document.getElementById("learningRingArc"),
  learningDaysNum: document.getElementById("learningDaysNum"),
  learnDraftDays: document.getElementById("learnDraftDays"),
  safeTestResultText: document.getElementById("safeTestResultText"),
  trapsGrid: document.getElementById("trapsGrid"),
  netshieldAddr: document.getElementById("netshieldAddr"),
  urlsWebhookVal: document.getElementById("urlsWebhookVal"),
  urlsCanaryVal: document.getElementById("urlsCanaryVal"),
  webhookInput: document.getElementById("webhookInput"),
  canaryInput: document.getElementById("canaryInput"),
  upkeepPid: document.getElementById("upkeepPid"),
  upkeepPrivateMem: document.getElementById("upkeepPrivateMem"),
  upkeepWorkingSet: document.getElementById("upkeepWorkingSet"),
  upkeepMinerAddr: document.getElementById("upkeepMinerAddr"),
  upkeepServiceState: document.getElementById("upkeepServiceState"),
  upkeepTrayTaskState: document.getElementById("upkeepTrayTaskState"),
  upkeepRepairBtn: document.getElementById("upkeepRepairBtn"),
  alertSoundToggle: document.getElementById("alertSoundToggle"),
  alertSoundState: document.getElementById("alertSoundState"),
  alertSoundStatusTag: document.getElementById("alertSoundStatusTag"),
  testAlertSoundBtn: document.getElementById("testAlertSoundBtn"),
  brightnessLabel: document.getElementById("brightnessLabel"),
  previewModal: document.getElementById("previewModal"),
  previewModalMeta: document.getElementById("previewModalMeta"),
  previewModalCode: document.getElementById("previewModalCode"),
  incidentActionModal: document.getElementById("incidentActionModal"),
  incidentModalSeverity: document.getElementById("incidentModalSeverity"),
  incidentModalTitle: document.getElementById("incidentModalTitle"),
  incidentModalFreezeBadge: document.getElementById("incidentModalFreezeBadge"),
  incidentModalNetBadge: document.getElementById("incidentModalNetBadge"),
  incidentModalLatency: document.getElementById("incidentModalLatency"),
  incidentModalProc: document.getElementById("incidentModalProc"),
  incidentModalPid: document.getElementById("incidentModalPid"),
  incidentModalExePath: document.getElementById("incidentModalExePath"),
  incidentModalBaitPath: document.getElementById("incidentModalBaitPath"),
  modalKillProcessBtn: document.getElementById("modalKillProcessBtn"),
  modalKeepFrozenBtn: document.getElementById("modalKeepFrozenBtn"),
  modalToggleNetworkBtn: document.getElementById("modalToggleNetworkBtn"),
  modalAllowOnceBtn: document.getElementById("modalAllowOnceBtn"),
  modalTrustProcBtn: document.getElementById("modalTrustProcBtn"),
  modalInspectFullBtn: document.getElementById("modalInspectFullBtn"),
  incidentModalCloseBtn: document.getElementById("incidentModalCloseBtn"),
  incidentActionFeedback: document.getElementById("incidentActionFeedback"),
  welcomeTourModal: document.getElementById("welcomeTourModal"),
  tourStepCounter: document.getElementById("tourStepCounter"),
  tourDots: document.getElementById("tourDots"),
  tourStepTitle: document.getElementById("tourStepTitle"),
  tourStepBody: document.getElementById("tourStepBody"),
  tourStepInteractive: document.getElementById("tourStepInteractive"),
  tourBackBtn: document.getElementById("tourBackBtn"),
  tourNextBtn: document.getElementById("tourNextBtn"),
  tourSkipBtn: document.getElementById("tourSkipBtn"),
  replayTourBtn: document.getElementById("replayTourBtn"),
};

const sceneCtrl = initTripwireScene(els.canvas, els.pillsLayer, (baitPath) => {
  state.selectedBaitPath = baitPath;
  switchView("baits");
  if (state.snapshot) renderSnapshot(state.snapshot);
});

function showToast(msg, isError = false) {
  let displayMsg = msg;
  let treatAsNotice = typeof msg === "string" && /service IPC offline/i.test(msg);
  if (typeof msg === "string" && /requires Administrator|valid ipc\.token/i.test(msg)) {
    displayMsg = "Read-only session: run 'tripwire ui' as Administrator to persist live service toggles.";
    treatAsNotice = true;
  }
  els.toast.textContent = displayMsg;
  els.toast.classList.toggle("error", Boolean(isError) && !treatAsNotice);
  els.toast.classList.add("visible");
  window.clearTimeout(showToast._timer);
  showToast._timer = window.setTimeout(() => {
    els.toast.classList.remove("visible");
  }, 4200);
}

async function apiFetch(url, options = {}) {
  if (IS_TAURI && url === "/api/snapshot") {
    return window.__TAURI__.core.invoke("tripwire_snapshot");
  }
  const headers = {
    ...(options.headers || {}),
    "X-Tripwire-Token": SESSION_TOKEN,
  };
  if (options.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  const resp = await fetch(url, { ...options, headers });
  const data = await resp.json();
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status}`);
  }
  return data;
}

async function sendIpc(payload, extraHeaders = {}) {
  if (IS_TAURI) {
    try {
      const res = await window.__TAURI__.core.invoke("tripwire_ipc", { payload });
      if (res && res.ok === false && res.error) {
        throw new Error(res.error);
      }
      return res;
    } catch (err) {
      if (payload?.op === "preview_bait") {
        const cat = extraHeaders["X-Tripwire-Preview-Cat"] || "ssh-key";
        return window.__TAURI__.core.invoke("tripwire_preview_synthetic", { category: cat });
      }
      throw err;
    }
  }
  const res = await apiFetch("/api/ipc", {
    method: "POST",
    headers: extraHeaders,
    body: JSON.stringify(payload),
  });
  if (res && res.ok === false && res.error) {
    throw new Error(res.error);
  }
  return res;
}

function animateCounter(el, targetVal, suffix = "", durationMs = 260) {
  if (!el) return;
  const target = Number(targetVal) || 0;
  const prevRaw = el.dataset.prevNum;
  if (reducedMotion || prevRaw === undefined) {
    el.dataset.prevNum = String(target);
    setText(el, `${target}${suffix}`);
    return;
  }
  const start = Number(prevRaw);
  if (start === target) {
    setText(el, `${target}${suffix}`);
    return;
  }
  el.dataset.prevNum = String(target);
  const t0 = performance.now();
  function tick(now) {
    const p = Math.min(1, (now - t0) / durationMs);
    const eased = 1 - Math.pow(1 - p, 3);
    const cur = Math.round(start + (target - start) * eased);
    setText(el, `${cur}${suffix}`);
    if (p < 1) window.requestAnimationFrame(tick);
  }
  window.requestAnimationFrame(tick);
}

function syncHashForState() {
  const targetHash = state.activeView === "settings"
    ? `#settings/${state.activeSub}`
    : `#${state.activeView}`;
  if (window.location.hash !== targetHash) {
    window.location.hash = targetHash;
  }
}

function switchView(viewName, syncHash = true) {
  state.activeView = viewName;
  for (const b of document.querySelectorAll(".rail-btn")) {
    b.classList.toggle(
      "active",
      b.dataset.view === viewName || (viewName === "incident" && b.dataset.view === "history")
    );
  }
  for (const v of document.querySelectorAll(".view")) {
    v.classList.toggle("active", v.id === `view-${viewName}`);
  }
  sceneCtrl.setPillsVisible(viewName === "home");
  if (syncHash) syncHashForState();
  if (viewName === "home") {
    window.requestAnimationFrame(() => sceneCtrl.refreshLayout());
  }
  lenis.scrollTo(0, { immediate: true });
  if (mainScrollEl) mainScrollEl.scrollTop = 0;
  window.scrollTo(0, 0);
  lenis.resize();
}

function setActiveSubNav(subName) {
  state.activeSub = subName;
  for (const b of document.querySelectorAll(".subnav-btn")) {
    b.classList.toggle("active", b.dataset.sub === subName);
  }
}

function switchSettingsSub(subName, scrollIntoView = true, syncHash = true) {
  setActiveSubNav(subName);
  const target = document.getElementById(`sub-${subName}`);
  if (scrollIntoView && target && state.activeView === "settings") {
    state.scrollSpyLockUntil = Date.now() + 850;
    lenis.scrollTo(target, { offset: -108, duration: 0.7 });
  }
  if (syncHash && state.activeView === "settings") syncHashForState();
}

function applyHashRoute() {
  const raw = (window.location.hash || "").replace(/^#/, "").trim();
  if (!raw) return;
  const parts = raw.split("/");
  const validViews = new Set(["home", "history", "baits", "trusted", "settings", "incident"]);
  if (validViews.has(parts[0])) {
    if (parts[0] === "incident" && !state.selectedIncident) {
      const list = Array.isArray(state.snapshot?.alerts) ? state.snapshot.alerts : [];
      if (list.length > 0) {
        openIncidentDetail(list[list.length - 1]);
        return;
      }
    }
    switchView(parts[0], false);
    if (parts[0] === "settings" && parts[1]) {
      window.requestAnimationFrame(() => switchSettingsSub(parts[1], true, false));
    }
  }
}

function setText(el, nextText) {
  if (!el) return;
  const val = String(nextText ?? "");
  if (el.firstChild && el.firstChild.nodeType === 3 && el.childNodes.length === 1) {
    if (el.firstChild.data !== val) {
      el.firstChild.data = val;
    }
    return;
  }
  if (el.textContent !== val) {
    el.textContent = val;
  }
}

function setClass(el, cls, active) {
  if (!el) return;
  const on = Boolean(active);
  if (el.classList.contains(cls) !== on) {
    el.classList.toggle(cls, on);
  }
}

function formatHumanTime(raw) {
  if (!raw || raw === "none") return "none";
  const dt = typeof raw === "number" ? new Date(raw * 1000) : new Date(raw);
  const ms = dt.getTime();
  if (Number.isNaN(ms)) return String(raw);
  const diffSec = Math.floor((Date.now() - ms) / 1000);
  if (diffSec >= 0 && diffSec < 60) return "Just now";
  if (diffSec >= 60 && diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  const now = new Date();
  const sameDay = dt.getFullYear() === now.getFullYear()
    && dt.getMonth() === now.getMonth()
    && dt.getDate() === now.getDate();
  const timeStr = dt.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
  if (sameDay) return `Today ${timeStr}`;
  const dayStr = dt.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  return `${dayStr}, ${timeStr}`;
}

function applyDisplayTokens(theme, brightness) {
  const normalizedTheme = theme === "emerald_matrix" ? "normal" : theme;
  const displayKey = `${normalizedTheme}|${brightness || "balanced"}`;
  if (renderCache.displayKey === displayKey) return;
  renderCache.displayKey = displayKey;

  const pal = THEME_PALETTES[normalizedTheme] || THEME_PALETTES.normal;
  const mode = pal.mode || (normalizedTheme === "normal" ? "normal" : "cyberpunk");
  state.uiMode = mode;
  document.documentElement.setAttribute("data-mode", mode);
  setClass(els.modeNormalBtn, "active", mode === "normal");
  setClass(els.modeCyberBtn, "active", mode === "cyberpunk");

  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute("content", pal.bg);

  const root = document.documentElement.style;
  root.setProperty("--accent", pal.accent);
  root.setProperty("--accent-bright", pal.accentBright);
  root.setProperty("--accent-ink", pal.accentInk);
  root.setProperty("--cyan", pal.cyan);
  root.setProperty("--magenta", pal.magenta);
  root.setProperty("--bg", pal.bg);
  root.setProperty("--bg-2", pal.bg2);
  sceneCtrl.setTheme(normalizedTheme);
  sceneCtrl.setBrightness(brightness);
  setText(els.brightnessLabel, (brightness || "balanced").replace(/^./, (c) => c.toUpperCase()));

  for (const btn of document.querySelectorAll("[data-theme-card]")) {
    setClass(btn, "active", btn.dataset.themeCard === normalizedTheme);
  }
  for (const btn of document.querySelectorAll("[data-brightness]")) {
    setClass(btn, "active", btn.dataset.brightness === brightness);
  }
}

function updateDialVisual(tier) {
  const key = tier || "alert_only";
  if (renderCache.tierKey === key) return;
  renderCache.tierKey = key;

  const map = {
    alert_only: {
      idx: 0,
      label: "Alert only",
      summary: "Log Event 4663, oplock hits & alerts without interrupting processes.",
    },
    balanced: {
      idx: 1,
      label: "Balanced",
      summary: "Balanced: verify PID + CreateTime & auto-freeze bait readers.",
    },
    strict: {
      idx: 2,
      label: "Strict",
      summary: "Strict: instant process-tree freeze + automatic WFP outbound cut + foreground report.",
    },
    custom: {
      idx: 2,
      label: "Custom",
      summary: "Custom: follows your Settings response matrix per verdict.",
    },
  };
  const cfg = map[key] || map.alert_only;
  if (els.homeTierControl) {
    els.homeTierControl.style.setProperty("--seg-idx", String(cfg.idx));
  }
  setText(els.homeTierSummary, cfg.summary);
  setText(els.homeTierBadge, cfg.label);
  for (const btn of document.querySelectorAll("[data-tier]")) {
    const match = btn.dataset.tier === key;
    setClass(btn, "active", match);
    if (btn.getAttribute("role") === "radio") {
      btn.setAttribute("aria-checked", match ? "true" : "false");
    }
  }
}

function formatMb(bytes) {
  if (!bytes || bytes <= 0) return "0 MB";
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function renderSparkline(daily30d) {
  const points = daily30d && daily30d.length ? daily30d : [];
  const sparkKey = points.map((p) => `${p.date}:${p.harmless}:${p.caught}`).join("|");
  if (renderCache.sparkKey === sparkKey) return;
  renderCache.sparkKey = sparkKey;

  const svg = els.sparklineSvg;
  svg.replaceChildren();
  if (points.length === 0) return;

  const w = 900;
  const h = 120;
  const maxVal = Math.max(2, ...points.map((p) => p.harmless + p.caught));
  const stepX = w / Math.max(1, points.length - 1);

  const pathCoords = points.map((p, idx) => {
    const x = idx * stepX;
    const total = p.harmless + p.caught;
    const y = h - 16 - (total / maxVal) * (h - 32);
    return { x, y, p };
  });

  const ns = "http://www.w3.org/2000/svg";
  const areaD = `M 0 ${h} ` + pathCoords.map((c) => `L ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(" ") + ` L ${w} ${h} Z`;
  const lineD = `M ` + pathCoords.map((c) => `${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(" L ");

  const area = document.createElementNS(ns, "path");
  area.setAttribute("d", areaD);
  area.setAttribute("fill", "var(--cyan)");
  area.setAttribute("fill-opacity", "0.14");

  const line = document.createElementNS(ns, "path");
  line.setAttribute("d", lineD);
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", "var(--accent)");
  line.setAttribute("stroke-width", "2.2");

  svg.append(area, line);

  for (const c of pathCoords) {
    const circle = document.createElementNS(ns, "circle");
    circle.setAttribute("cx", c.x.toFixed(1));
    circle.setAttribute("cy", c.y.toFixed(1));
    circle.setAttribute("r", c.p.caught > 0 ? "4.5" : "3");
    circle.setAttribute("fill", c.p.caught > 0 ? "var(--accent)" : "var(--accent-bright)");
    circle.addEventListener("mouseenter", () => {
      els.sparklineTooltip.textContent = `${c.p.date}: ${c.p.harmless} harmless, ${c.p.caught} caught`;
      els.sparklineTooltip.classList.add("visible");
    });
    circle.addEventListener("mouseleave", () => {
      els.sparklineTooltip.classList.remove("visible");
    });
    svg.appendChild(circle);
  }
}

function syncSoundUi(muted) {
  state.soundMuted = Boolean(muted);
  setClass(els.alertSoundToggle, "active", !state.soundMuted);
  setText(els.alertSoundState, state.soundMuted ? "Muted" : "On");
  setText(els.alertSoundStatusTag, state.soundMuted ? "Muted" : "Audio Armed");
  setClass(els.alertSoundStatusTag, "degraded", state.soundMuted);
}

function renderAutoStartHealth(check) {
  if (!check) return;
  const svcState = check.service_running
    ? `RUNNING · ${check.service_start_type || "AUTO_START"}`
    : `STOPPED · ${check.service_start_type || "UNKNOWN"}`;
  const trayState = check.tray_task_schedule === "STEALTH_ON_DEMAND" || !check.tray_task_schedule
    ? "Stealth Service (No Tray Icon)"
    : `Win-Tripwire · ${check.tray_task_schedule}`;
  setText(els.upkeepServiceState, svcState);
  setText(els.upkeepTrayTaskState, trayState);
}

function renderSelfRepairState(check) {
  renderAutoStartHealth(check);
  if (!check || check.ok || state.selfRepairDismissed) {
    els.selfRepairBanner.classList.add("hidden");
    return;
  }
  const missing = [];
  if (!check.service_running) missing.push("WinTripwire service stopped");
  if (!check.sacl_ok) missing.push("SACL/decoys incomplete");
  setText(
    els.selfRepairTitle,
    missing.length ? `Protection setup degraded: ${missing.join(", ")}` : "Protection setup needs attention"
  );
  setText(
    els.selfRepairDetail,
    check.detail || "Run 1-click self-repair or execute `tripwire init` as Administrator."
  );
  els.selfRepairBanner.classList.remove("hidden");
}

function lockBodyForModal() {
  state.previewReturnScrollY = mainScrollEl ? mainScrollEl.scrollTop : window.scrollY;
  document.body.classList.add("modal-open");
  lenis.stop();
}

function unlockBodyAfterModal() {
  document.body.classList.remove("modal-open");
  lenis.start();
  if (mainScrollEl) {
    mainScrollEl.scrollTop = state.previewReturnScrollY || 0;
  } else {
    window.scrollTo(0, state.previewReturnScrollY || 0);
  }
  if (state.previewReturnFocus && typeof state.previewReturnFocus.focus === "function") {
    state.previewReturnFocus.focus();
  }
}

function clearIncidentAutoCloseTimer() {
  if (state.modalAutoCloseTimer) {
    window.clearTimeout(state.modalAutoCloseTimer);
    state.modalAutoCloseTimer = 0;
  }
}

function setIncidentModalFeedback(msg, kind = "success") {
  const el = els.incidentActionFeedback;
  if (!el) return;
  if (!msg) {
    el.textContent = "";
    el.className = "incident-action-feedback hidden";
    return;
  }
  el.textContent = msg;
  el.className = `incident-action-feedback ${kind}`;
}

function setIncidentModalBusy(activeBtn, busy) {
  state.modalBusy = Boolean(busy);
  const btns = [
    els.modalKillProcessBtn,
    els.modalKeepFrozenBtn,
    els.modalToggleNetworkBtn,
    els.modalAllowOnceBtn,
    els.modalTrustProcBtn,
  ];
  for (const b of btns) {
    if (!b) continue;
    if (busy) b.disabled = true;
  }
  if (busy && activeBtn) {
    setText(activeBtn, "Working...");
  }
}

function closeIncidentActionModal() {
  clearIncidentAutoCloseTimer();
  state.modalBusy = false;
  if (!els.incidentActionModal) return;
  if (typeof els.incidentActionModal.close === "function") {
    if (els.incidentActionModal.open) els.incidentActionModal.close();
  } else {
    els.incidentActionModal.removeAttribute("open");
  }
  unlockBodyAfterModal();
}

function syncIncidentActionModalContent(alert) {
  if (!alert || !els.incidentActionModal) return;
  const p = alert.process || {};
  const procPath = p.verified_exe_path || p.event_process_name || "Unknown process";
  const procName = procPath.split("\\").pop() || procPath;
  const isFrozen = alert.verdict === "frozen";
  const isKilled = alert.verdict === "killed";
  const isLetGo = alert.verdict === "let_go";
  const isTrusted = alert.verdict === "trusted" || Boolean(alert.trusted);
  const netCut = Boolean(alert.network_cut);
  const sev = String(alert.threat?.severity || "alert").toUpperCase();

  setText(els.incidentModalSeverity, `${sev} CONTAINMENT ALERT`);
  setText(
    els.incidentModalTitle,
    isKilled
      ? `${procName} Terminated`
      : isTrusted
        ? `${procName} Trusted`
        : isFrozen
          ? `${procName} Frozen`
          : `Decoy Triggered: ${procName}`
  );
  setText(
    els.incidentModalFreezeBadge,
    isKilled ? "KILLED" : isTrusted ? "TRUSTED" : isFrozen ? "FROZEN" : isLetGo ? "ALLOWED ONCE" : "ALERT"
  );
  setClass(els.incidentModalFreezeBadge, "frozen", isFrozen);
  setClass(els.incidentModalFreezeBadge, "killed", isKilled);
  setClass(els.incidentModalFreezeBadge, "trusted", isTrusted || isLetGo);
  setText(els.incidentModalNetBadge, netCut ? "NETWORK CUT (WFP)" : "NETWORK ACTIVE");
  setClass(els.incidentModalNetBadge, "netcut", netCut);
  setText(els.incidentModalLatency, `Detected in ${alert.detection_latency_ms ?? 12} ms`);
  setText(els.incidentModalProc, procName);
  setText(els.incidentModalPid, `PID ${p.pid || 0} · ${p.create_time_utc || "exited"}`);
  const sigText = `${p.signature_status || "Unverified"}${p.exe_sha256 ? ` · ${p.exe_sha256}` : ""}`;
  setText(document.getElementById("incidentModalSigSha"), sigText);
  setText(els.incidentModalExePath, procPath);
  setText(els.incidentModalBaitPath, alert.decoy_path || "—");

  els.modalKillProcessBtn.disabled = state.modalBusy || isKilled;
  setText(els.modalKillProcessBtn, isKilled ? "✓ Process Killed" : "Kill Process Tree");
  els.modalKeepFrozenBtn.disabled = state.modalBusy || isKilled || isLetGo || isTrusted;
  setText(els.modalKeepFrozenBtn, isKilled ? "Process Terminated" : isFrozen ? "Keep Frozen" : "Freeze Process");
  els.modalToggleNetworkBtn.disabled = state.modalBusy;
  setText(els.modalToggleNetworkBtn, netCut ? "Release Network (WFP)" : "Cut Network (WFP)");
  els.modalAllowOnceBtn.disabled = state.modalBusy || isKilled || isLetGo || isTrusted;
  setText(els.modalAllowOnceBtn, isLetGo ? "✓ Allowed Once" : "Allow Once");
  els.modalTrustProcBtn.disabled = state.modalBusy || isTrusted;
  setText(els.modalTrustProcBtn, isTrusted ? "✓ App Trusted" : "Trust App");
}

function openIncidentActionModal(alert) {
  if (!alert || !els.incidentActionModal) return;
  clearIncidentAutoCloseTimer();
  state.modalBusy = false;
  state.selectedIncident = alert;
  state.liveBannerAlert = alert;
  setIncidentModalFeedback("");
  syncIncidentActionModalContent(alert);
  const resolved = alert.verdict === "killed" || alert.verdict === "let_go" || alert.verdict === "trusted";
  sceneCtrl.setActiveThreat(resolved ? null : alert.decoy_path);
  if (!els.incidentActionModal.open) {
    state.previewReturnFocus = document.activeElement;
    lockBodyForModal();
    if (typeof els.incidentActionModal.showModal === "function") {
      els.incidentActionModal.showModal();
    } else {
      els.incidentActionModal.setAttribute("open", "");
    }
  }
  sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
}

function openIncidentDetail(alert) {
  state.selectedIncident = alert;
  const p = alert.process || {};
  const procPath = p.verified_exe_path || p.event_process_name || "Unknown process";
  const procName = procPath.split("\\").pop() || procPath;
  const risk = alert.threat?.risk_score ?? 25;
  const ttps = alert.threat?.matched_ttps?.length ? alert.threat.matched_ttps.join(", ") : "decoy_read_access";
  const verdict = alert.verdict || "alert";
  const isKilled = verdict === "killed";
  const isLetGo = verdict === "let_go";
  const isFrozen = verdict === "frozen";
  const isResolved = isKilled || isLetGo;

  const badgeText = isKilled
    ? "Killed"
    : isLetGo
      ? "Let go"
      : isFrozen
        ? (alert.network_cut ? "Frozen + Offline" : "Frozen")
        : alert.network_cut
          ? "Network Cut"
          : `Caught (${alert.threat?.severity || "alert"})`;

  els.incidentBadge.textContent = badgeText;
  els.incidentTitle.textContent = isKilled
    ? "Process terminated."
    : isLetGo
      ? "Let go."
      : isFrozen
        ? "Caught and frozen."
        : "Caught.";
  els.incidentSummary.textContent = alert.summary || `${procName} touched ${alert.decoy_path}.`;
  const latSec = ((alert.detection_latency_ms || 50) / 1000).toFixed(2);
  els.incidentLatencyBadge.textContent = `+${latSec}s`;

  els.incidentPeakEndNote.classList.toggle("hidden", !isResolved);
  if (isResolved) {
    els.incidentPeakEndTitle.textContent = "All clear.";
    els.incidentPeakEndDetail.textContent = isKilled
      ? `${procName} terminated and temporary network blocks cleared. Perimeter active.`
      : `${procName} released once and network blocks cleared. Perimeter active.`;
  }

  els.incidentProcName.textContent = procName;
  animateCounter(els.incidentRiskBadge, risk, "/100");
  els.incidentProcPath.textContent = procPath;
  els.incidentDecoyPath.textContent = alert.decoy_path;
  els.incidentPidInfo.textContent = `PID ${p.pid || 0} · ${p.create_time_utc || "exited"}${p.pid_reused ? " (PID reused)" : ""}`;
  const parentName = p.parent_name || (p.parent_exe_path ? p.parent_exe_path.split("\\").pop() : null);
  els.incidentParentInfo.textContent = p.parent_pid
    ? `${parentName || "parent"} (PID ${p.parent_pid})${p.parent_exe_path ? ` · ${p.parent_exe_path}` : ""}`
    : "Unavailable (parent exited)";
  els.incidentCmdLine.textContent = p.command_line || "Unavailable (process exited before read)";
  els.incidentSignature.textContent = p.signature_status || "unverified";
  els.incidentSha256.textContent = p.exe_sha256 || "Unavailable";
  els.copyShaBtn.disabled = !p.exe_sha256;
  els.checkVtBtn.disabled = !p.exe_sha256;
  els.incidentTtps.textContent = ttps;
  els.incidentPlainText.textContent = alert.summary || "An unverified process opened a read-audited decoy file.";
  els.incidentRawReport.textContent = JSON.stringify(alert, null, 2);
  els.incidentRawReport.classList.add("hidden");

  els.incidentTimelineMeta.textContent = `Event ${alert.event_id || 4663} · ${alert.category || "decoy"}`;
  els.incidentTimeline.replaceChildren();
  const steps = alert.timeline && alert.timeline.length ? alert.timeline : [
    { offset_ms: 0, label: `Bait opened (${alert.decoy_path})` },
    { offset_ms: 40, label: `Attributed to ${procName}` },
  ];
  steps.forEach((s, idx) => {
    const chip = document.createElement("div");
    chip.className = "timeline-step mono";
    chip.style.setProperty("--stagger-idx", String(idx));
    chip.textContent = `+${s.offset_ms}ms · ${s.label}`;
    els.incidentTimeline.appendChild(chip);
  });

  const checklistItems = [
    isFrozen ? "Keep process frozen until executable origin is verified." : "Confirm whether this process was launched by you.",
    p.exe_sha256 ? `Verify SHA-256 (${p.exe_sha256.slice(0, 12)}…) on VirusTotal.` : "Locate and hash the binary before re-running.",
    "Check parent process & command-line arguments on the right.",
    "Rotate any credentials/keys if the program ran before containment.",
    "Audit Windows Startup / Scheduled Tasks for unexpected persistence.",
    alert.network_cut ? "Release WFP network isolation after terminating or trusting." : "Inspect outbound connections if the process remains active.",
    "Choose Kill, Let go once, or Trust process in the action bar below.",
  ];
  const savedSet = state.checklistDone.get(alert.alert_id) || new Set();
  state.checklistDone.set(alert.alert_id, savedSet);
  els.incidentChecklist.replaceChildren();
  checklistItems.forEach((text, idx) => {
    const row = document.createElement("label");
    row.className = `checklist-step${savedSet.has(idx) ? " done" : ""}`;
    row.style.setProperty("--stagger-idx", String(idx));
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = savedSet.has(idx);
    cb.addEventListener("change", () => {
      if (cb.checked) savedSet.add(idx);
      else savedSet.delete(idx);
      row.classList.toggle("done", cb.checked);
    });
    const span = document.createElement("span");
    span.textContent = text;
    row.append(cb, span);
    els.incidentChecklist.appendChild(row);
  });

  els.incidentTouchedFiles.replaceChildren();
  const touched = Array.isArray(alert.touched_files) && alert.touched_files.length
    ? alert.touched_files
    : [alert.decoy_path].filter(Boolean);
  for (const tf of touched) {
    const li = document.createElement("li");
    li.textContent = tf;
    els.incidentTouchedFiles.appendChild(li);
  }

  els.incidentIndicators.replaceChildren();
  const indicators = Array.isArray(p.extracted_indicators) ? p.extracted_indicators : [];
  if (indicators.length === 0) {
    const li = document.createElement("li");
    li.textContent = "None extracted from executable binary scan.";
    els.incidentIndicators.appendChild(li);
  } else {
    for (const ind of indicators) {
      const li = document.createElement("li");
      li.textContent = ind;
      els.incidentIndicators.appendChild(li);
    }
  }

  els.incidentWatchedSurfaces.replaceChildren();
  const surfaces = Array.isArray(alert.watched_surfaces) && alert.watched_surfaces.length
    ? alert.watched_surfaces
    : ["Event 4663 SACLs", "Oplock traps"];
  for (const surf of surfaces) {
    const chip = document.createElement("span");
    chip.className = "surface-chip mono";
    chip.textContent = surf;
    els.incidentWatchedSurfaces.appendChild(chip);
  }

  els.killProcessBtn.disabled = isKilled;
  els.releaseNetworkBtn.classList.toggle("btn-primary", Boolean(alert.network_cut));
  els.releaseNetworkBtn.classList.toggle("btn-secondary", !alert.network_cut);

  switchView("incident");
}

function renderSnapshot(snap) {
  state.snapshot = snap;
  if (els.mainStage && els.mainStage.hasAttribute("data-loading")) {
    els.mainStage.removeAttribute("data-loading");
  }
  const st = snap.status || {};
  const hb = snap.health_breakdown || {};
  const cfg = snap.config || {};
  const decoys = Array.isArray(snap.decoys) ? snap.decoys : [];
  const items = Array.isArray(snap.decoy_items) ? snap.decoy_items : [];
  const alerts = Array.isArray(snap.alerts) ? snap.alerts : [];
  const trusted = Array.isArray(snap.trusted_recent) ? snap.trusted_recent : [];
  const missingSet = new Set((st.sacl_missing_paths || []).map((p) => p.split(" (")[0].toLowerCase()));

  const effectiveTheme = state.userThemeOverride || cfg.display_theme || "normal";
  applyDisplayTokens(effectiveTheme, cfg.display_brightness || "balanced");

  const hostKey = `${snap.host_user || ""}|${snap.host_name || ""}`;
  if (renderCache.hostKey !== hostKey) {
    renderCache.hostKey = hostKey;
    sceneCtrl.setHostIdentity(snap.host_user, snap.host_name);
  }

  const baitSource = items.length ? items : decoys;
  const decoysKey = JSON.stringify({
    b: baitSource.map((d) => [d.path, d.category, d.display_label]),
    m: [...missingSet].sort(),
    s: state.selectedBaitPath || "",
  });
  let decoysChanged = false;
  if (renderCache.decoysKey !== decoysKey) {
    renderCache.decoysKey = decoysKey;
    decoysChanged = true;
    sceneCtrl.setDecoys(baitSource, missingSet, state.selectedBaitPath);
  }

  const armed = st.overall === "ARMED";
  setClass(els.homeStatusLine, "degraded", !armed);
  setText(els.homeStatusLabel, st.overall || "DEGRADED");
  setText(els.homeTitle, armed ? "Protected" : "Needs setup");
  const expectedBaits = st.sacl_expected_count || decoys.length;
  const verifiedBaits = st.sacl_verified_count || 0;
  const lastCatchRaw = alerts.length ? alerts[alerts.length - 1].timestamp_utc : "none";
  const lastCatchFmt = lastCatchRaw === "none" ? "none" : formatHumanTime(lastCatchRaw);
  setText(els.homeSubtitle, `${verifiedBaits}/${expectedBaits} baits armed · Last catch: ${lastCatchFmt}`);
  setText(
    els.homeLearningLine,
    snap.learning_days_remaining > 0 ? `Learning mode is on (${snap.learning_days_remaining}d left)` : "Learning mode is off"
  );
  animateCounter(els.homeCaughtChip, snap.alerts_count || 0, " caught");
  animateCounter(els.homeTrustedChip, snap.trusted_count || 0, " trusted");
  setText(els.homeRamChip, `${formatMb(snap.agent_metrics?.working_set_bytes || snap.agent_metrics?.private_bytes)} RAM`);
  const fpsNext = `${sceneCtrl.getFps()} fps`;
  if (renderCache.fpsVal !== fpsNext) {
    renderCache.fpsVal = fpsNext;
    setText(els.sidebarFps, fpsNext);
  }

  updateDialVisual(state.userTierOverride || cfg.protection_tier || "alert_only");

  setText(els.homeBaitsMeterLabel, `${verifiedBaits}/${expectedBaits} armed`);
  const baitsBarRatio = expectedBaits > 0 ? Math.max(0.08, Math.min(1, verifiedBaits / expectedBaits)) : 0.08;
  const ratioStr = baitsBarRatio.toFixed(3);
  if (renderCache.baitsRatioKey !== ratioStr) {
    renderCache.baitsRatioKey = ratioStr;
    els.homeBaitsBar.style.setProperty("--baits-ratio", ratioStr);
  }
  setClass(els.homeClipToggle, "active", Boolean(cfg.clipboard_bait_enabled));
  setText(els.homeClipState, cfg.clipboard_bait_enabled ? "On" : "Off");
  setClass(els.homeMinerToggle, "active", Boolean(cfg.miner_trap_enabled));
  setText(els.homeMinerState, cfg.miner_trap_enabled ? "On" : "Off");

  renderSparkline(snap.daily_30d);

  setText(els.histCaught, String(snap.alerts_count ?? alerts.length));
  setText(els.histTrusted, String(snap.trusted_count ?? trusted.length));
  setText(els.histNoted, String(snap.flight_recorder_len || 0));
  setText(els.histFeedCount, `${alerts.length + trusted.length} items`);

  const days = (snap.heatmap_12w || []).slice(-84);
  const heatmapKey = days.map((d) => `${d.date}:${d.caught}:${d.notice}:${d.harmless}:${d.trusted}`).join("|");
  if (renderCache.heatmapKey !== heatmapKey) {
    renderCache.heatmapKey = heatmapKey;
    els.heatmapGrid.replaceChildren();
    for (const d of days) {
      const cell = document.createElement("div");
      cell.className = "heat-cell";
      if (d.caught > 0) cell.classList.add("caught");
      else if (d.notice > 0) cell.classList.add("notice");
      else if (d.harmless > 0 || d.trusted > 0) cell.classList.add("harmless");
      cell.title = `${d.date}: ${d.caught} caught, ${d.trusted} trusted, ${d.notice} notice`;
      cell.addEventListener("mouseenter", () => {
        els.heatmapTooltip.textContent = `${d.date} — ${d.caught} caught · ${d.trusted} trusted · ${d.notice} notice`;
        els.heatmapTooltip.classList.add("visible");
      });
      cell.addEventListener("mouseleave", () => {
        els.heatmapTooltip.classList.remove("visible");
      });
      els.heatmapGrid.appendChild(cell);
    }
  }

  const feedAlerts = [...alerts].reverse().slice(0, 20);
  const feedTrusted = [...trusted].reverse().slice(0, 12);
  const feedKey = JSON.stringify({
    a: feedAlerts.map((a) => [a.alert_id, a.verdict, a.timestamp_utc, a.decoy_path]),
    t: feedTrusted.map((t) => [t.timestamp_utc, t.rule, t.process_name, t.decoy_path]),
  });
  if (renderCache.feedKey !== feedKey) {
    renderCache.feedKey = feedKey;
    els.historyFeed.replaceChildren();
    if (feedAlerts.length === 0 && feedTrusted.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No decoy catches or trusted touches logged yet.";
      els.historyFeed.appendChild(empty);
    } else {
      feedAlerts.forEach((a) => {
        const row = document.createElement("button");
        row.type = "button";
        row.className = "feed-row";
        const main = document.createElement("div");
        main.className = "feed-main";
        const strong = document.createElement("strong");
        strong.textContent = `${a.verdict === "let_go" ? "[Let go]" : "[Caught]"} ${a.decoy_path}`;
        const sub = document.createElement("span");
        sub.className = "mono muted";
        sub.textContent = a.summary || (a.process?.verified_exe_path || a.process?.event_process_name || "");
        main.append(strong, sub);
        const ts = document.createElement("span");
        ts.className = "mono muted";
        ts.dataset.tsRaw = a.timestamp_utc || "";
        ts.title = a.timestamp_utc || "";
        ts.textContent = formatHumanTime(a.timestamp_utc);
        row.append(main, ts);
        row.addEventListener("click", () => openIncidentDetail(a));
        els.historyFeed.appendChild(row);
      });
      feedTrusted.forEach((t) => {
        const row = document.createElement("div");
        row.className = "feed-row";
        const main = document.createElement("div");
        main.className = "feed-main";
        const strong = document.createElement("strong");
        strong.textContent = `[Trusted · ${t.rule}] ${t.process_name}`;
        const sub = document.createElement("span");
        sub.className = "mono muted";
        sub.textContent = t.decoy_path;
        main.append(strong, sub);
        const ts = document.createElement("span");
        ts.className = "mono muted";
        ts.dataset.tsRaw = t.timestamp_utc || "";
        ts.title = t.timestamp_utc || "";
        ts.textContent = formatHumanTime(t.timestamp_utc);
        row.append(main, ts);
        els.historyFeed.appendChild(row);
      });
    }
  } else {
    for (const tsEl of els.historyFeed.querySelectorAll("[data-ts-raw]")) {
      setText(tsEl, formatHumanTime(tsEl.dataset.tsRaw));
    }
  }

  const baitListData = items.length ? items : decoys.map((d) => {
    const normalized = String(d.path || "");
    const splitIdx = normalized.lastIndexOf("\\");
    return {
      path: d.path,
      dir_path: d.dir_path || (splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized),
      file_path: d.file_path || d.path,
      category: d.category,
      display_label: d.display_label || (splitIdx >= 0 ? normalized.slice(splitIdx + 1) : normalized),
      armed: !missingSet.has(normalized.toLowerCase()),
      touch_count: 0,
      file_count: d.file_count || 1,
      planted_at_unix: d.planted_at_unix || null,
    };
  });
  setText(els.baitsCountLabel, `${verifiedBaits}/${expectedBaits} armed`);
  setClass(els.baitsInitHint, "hidden", verifiedBaits > 0);
  if (!state.selectedBaitPath && baitListData.length > 0) {
    state.selectedBaitPath = baitListData[0].path;
  }
  const baitsKey = JSON.stringify({
    s: state.selectedBaitPath || "",
    e: Boolean(st.evt_subscribe_active),
    l: baitListData.map((d) => [d.path, d.armed, d.touch_count, d.display_label]),
  });
  if (renderCache.baitsKey !== baitsKey) {
    renderCache.baitsKey = baitsKey;
    els.baitList.replaceChildren();
    if (baitListData.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = st.evt_subscribe_active
        ? "Service telemetry is live; click Refresh or restart service for full bait manifest."
        : "No planted baits loaded yet (service offline).";
      els.baitList.appendChild(empty);
    } else {
      baitListData.forEach((entry) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = `bait-row${entry.path === state.selectedBaitPath ? " selected" : ""}`;
        const main = document.createElement("div");
        main.className = "feed-main";
        const left = document.createElement("strong");
        left.textContent = entry.display_label || entry.path.split("\\").pop() || entry.path;
        const folderLine = document.createElement("span");
        folderLine.className = "mono muted break-all";
        folderLine.textContent = entry.dir_path || entry.path;
        main.append(left, folderLine);
        const right = document.createElement("span");
        right.className = "mono muted";
        right.textContent = `${entry.category} · ${entry.armed ? "Armed" : "Planned"}`;
        btn.append(main, right);
        btn.addEventListener("click", () => {
          state.selectedBaitPath = entry.path;
          renderSnapshot(state.snapshot);
        });
        els.baitList.appendChild(btn);
      });
    }
  }

  const sel = baitListData.find((d) => d.path === state.selectedBaitPath) || baitListData[0];
  if (sel) {
    setText(els.inspectorName, sel.display_label || sel.path.split("\\").pop() || sel.path);
    setText(els.inspectorState, sel.armed ? "Armed" : "Planned");
    setClass(els.inspectorState, "degraded", !sel.armed);
    setText(els.inspectorDir, sel.dir_path || "—");
    setText(els.inspectorTouches, `Touched ${sel.touch_count || 0} times`);
    const plantedStr = sel.planted_at_unix ? new Date(sel.planted_at_unix * 1000).toISOString().slice(0, 10) : "init";
    setText(els.inspectorMeta, `${sel.file_count || 1} file · ${sel.armed ? `Planted ${plantedStr}` : "Inert preview available"}`);
    setText(els.inspectorPath, sel.file_path || sel.path);
  } else {
    setText(els.inspectorName, "Preview bait template");
    setText(els.inspectorState, "Offline");
    setClass(els.inspectorState, "degraded", true);
    setText(els.inspectorDir, "—");
    setText(els.inspectorTouches, "Touched 0 times");
    setText(els.inspectorMeta, "1 file · Synthetic preview");
    setText(els.inspectorPath, "Run `node bin/cli.js init` as Administrator to plant decoys.");
  }

  setText(els.healthSummaryText, `All ${verifiedBaits}/${expectedBaits} in place`);
  const ratio = expectedBaits > 0 ? verifiedBaits / expectedBaits : 0;
  const dashOff = (113.1 * (1 - ratio)).toFixed(1);
  if (els.healthRingCircle.getAttribute("stroke-dashoffset") !== dashOff) {
    els.healthRingCircle.setAttribute("stroke-dashoffset", dashOff);
  }
  setText(els.healthAudit, hb.file_auditing ? "Active" : "Disabled");
  setText(els.healthFlight, hb.flight_recorder ? "Active" : "Off");
  setText(els.healthEvt, hb.kernel_guard ? "Active" : "Inactive");
  setText(els.healthOplock, String(st.oplock_active_count ?? 0));
  setText(els.healthBaits, `${verifiedBaits}/${expectedBaits}`);

  setText(
    els.trustedLearningText,
    snap.learning_days_remaining > 0 ? `Learning mode is on (${snap.learning_days_remaining}d)` : "Learning mode is off"
  );

  const rules = Array.isArray(cfg.trusted_rules) ? cfg.trusted_rules : [];
  setText(els.trustedRulesCount, `${rules.length} rules`);
  const rulesKey = JSON.stringify(rules.map((r) => [r.process_name, r.exe_path]));
  if (renderCache.rulesKey !== rulesKey) {
    renderCache.rulesKey = rulesKey;
    els.allowlistGrid.replaceChildren();
    if (rules.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No custom rules yet. Built-in OS rules (Defender, Search, Explorer) remain active.";
      els.allowlistGrid.appendChild(empty);
    } else {
      for (const r of rules) {
        const card = document.createElement("div");
        card.className = "feed-row";
        const main = document.createElement("div");
        main.className = "feed-main";
        const title = document.createElement("strong");
        title.textContent = r.process_name;
        const pathEl = document.createElement("span");
        pathEl.className = "mono muted break-all";
        pathEl.textContent = r.exe_path;
        main.append(title, pathEl);
        const rm = document.createElement("button");
        rm.type = "button";
        rm.className = "btn-danger";
        rm.textContent = "Remove";
        rm.addEventListener("click", async () => {
          try {
            const res = await sendIpc({ op: "untrust_process", exe_path: r.exe_path });
            if (res.config) state.snapshot.config = res.config;
            renderSnapshot(state.snapshot);
            showToast(`Removed trust rule for ${r.process_name}.`);
          } catch (err) {
            showToast(err.message, true);
          }
        });
        card.append(main, rm);
        els.allowlistGrid.appendChild(card);
      }
    }
  }

  const seen = Array.isArray(snap.seen_processes) ? snap.seen_processes : [];
  setText(els.seenCountLabel, `${seen.length} seen`);
  const seenKey = JSON.stringify({
    p: seen.map((s) => [s.exe_path, s.process_name, s.touch_count, s.signature_status]),
    c: [...state.selectedSeenPaths].sort(),
  });
  if (renderCache.seenKey !== seenKey) {
    renderCache.seenKey = seenKey;
    els.seenProcessList.replaceChildren();
    if (seen.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No external processes have touched baits yet.";
      els.seenProcessList.appendChild(empty);
    } else {
      for (const proc of seen) {
        const row = document.createElement("label");
        row.className = "seen-check-row";
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = state.selectedSeenPaths.has(proc.exe_path);
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedSeenPaths.add(proc.exe_path);
          else state.selectedSeenPaths.delete(proc.exe_path);
          setText(els.trustSelectedBtn, `Trust these ${state.selectedSeenPaths.size}`);
        });
        const main = document.createElement("div");
        main.className = "feed-main";
        const name = document.createElement("strong");
        name.textContent = `${proc.process_name} (${proc.touch_count}x · ${proc.signature_status})`;
        const exe = document.createElement("span");
        exe.className = "mono muted break-all";
        exe.textContent = proc.exe_path;
        main.append(name, exe);
        row.append(cb, main);
        els.seenProcessList.appendChild(row);
      }
    }
  }
  setText(els.trustSelectedBtn, `Trust these ${state.selectedSeenPaths.size}`);

  const nextMatrixJson = JSON.stringify(cfg.response_matrix || {});
  if (renderCache.matrixKey !== nextMatrixJson) {
    renderCache.matrixKey = nextMatrixJson;
    state.draftMatrix = JSON.parse(JSON.stringify(cfg.response_matrix || state.draftMatrix));
    for (const rowEl of document.querySelectorAll("[data-matrix-row]")) {
      const rowName = rowEl.dataset.matrixRow;
      for (const tile of rowEl.querySelectorAll("[data-action]")) {
        const act = tile.dataset.action;
        setClass(tile, "active", Boolean(state.draftMatrix[rowName]?.[act]));
      }
    }
  }
  const daysLeft = snap.learning_days_remaining || 0;
  setText(els.learningDaysNum, String(daysLeft));
  const learnPct = Math.min(1, daysLeft / 14);
  const learnOff = (251.3 * (1 - learnPct)).toFixed(1);
  if (els.learningRingArc.getAttribute("stroke-dashoffset") !== learnOff) {
    els.learningRingArc.setAttribute("stroke-dashoffset", learnOff);
  }
  setText(els.learnDraftDays, `${state.draftLearningDays}d`);

  const trapsKey = JSON.stringify(
    TRAPS_META.map((t) => [Boolean(cfg[t.cfgKey]), state.trapTestResults.get(t.key) || null])
  );
  if (renderCache.trapsKey !== trapsKey) {
    renderCache.trapsKey = trapsKey;
    els.trapsGrid.replaceChildren();
    for (const trap of TRAPS_META) {
      const enabled = Boolean(cfg[trap.cfgKey]);
      const lastRes = state.trapTestResults.get(trap.key);
      const card = document.createElement("article");
      card.className = "glass-card trap-card";
      const h = document.createElement("strong");
      h.textContent = trap.title;
      const d = document.createElement("span");
      d.className = "muted";
      d.textContent = trap.desc;
      const statusLine = document.createElement("span");
      statusLine.className = lastRes
        ? `trap-status ${lastRes.ok ? "accent-text" : "danger-text"}`
        : "trap-status muted";
      statusLine.textContent = lastRes ? lastRes.detail : (enabled ? "Armed" : "Off");
      const actions = document.createElement("div");
      actions.className = "trap-actions";
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = enabled ? "btn-primary" : "btn-secondary";
      toggleBtn.textContent = enabled ? "On" : "Off";
      toggleBtn.addEventListener("click", async () => {
        toggleBtn.disabled = true;
        try {
          const res = await sendIpc({ op: "set_config", [trap.cfgKey]: !enabled });
          if (res.config) state.snapshot.config = res.config;
          state.trapTestResults.delete(trap.key);
          renderSnapshot(state.snapshot);
          showToast(`${trap.title} ${!enabled ? "enabled" : "disabled"}.`);
        } catch (err) {
          showToast(err.message, true);
          toggleBtn.disabled = false;
        }
      });
      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "btn-secondary";
      testBtn.textContent = "Test";
      testBtn.addEventListener("click", async () => {
        testBtn.disabled = true;
        testBtn.textContent = "Testing…";
        try {
          const res = await sendIpc({ op: "test_trap", trap: trap.key });
          const msg = res.detail || `${trap.title} checked.`;
          state.trapTestResults.set(trap.key, { ok: Boolean(res.ok), detail: msg });
          renderSnapshot(state.snapshot);
          showToast(msg, !res.ok);
        } catch (err) {
          state.trapTestResults.set(trap.key, { ok: false, detail: err.message });
          renderSnapshot(state.snapshot);
          showToast(err.message, true);
        } finally {
          testBtn.disabled = false;
          testBtn.textContent = "Test";
        }
      });
      actions.append(toggleBtn, testBtn);
      card.append(h, d, statusLine, actions);
      els.trapsGrid.appendChild(card);
    }
  }

  if (document.activeElement !== els.webhookInput) {
    const nextW = cfg.webhook_url || "";
    if (els.webhookInput.value !== nextW) els.webhookInput.value = nextW;
  }
  if (document.activeElement !== els.canaryInput) {
    const nextC = cfg.canary_token_url || "";
    if (els.canaryInput.value !== nextC) els.canaryInput.value = nextC;
  }
  setText(els.netshieldAddr, snap.miner_trap_addr || "Inactive");
  setText(els.urlsWebhookVal, cfg.webhook_url || "None");
  setText(els.urlsCanaryVal, cfg.canary_token_url || "None");
  setText(els.upkeepPid, st.monitor_pid ? String(st.monitor_pid) : "Offline");
  setText(els.upkeepPrivateMem, formatMb(snap.agent_metrics?.private_bytes));
  setText(els.upkeepWorkingSet, formatMb(snap.agent_metrics?.working_set_bytes));
  setText(els.upkeepMinerAddr, snap.miner_trap_addr || "Inactive");
  if (!IS_TAURI) {
    setText(els.upkeepServiceState, st.monitor_pid ? "RUNNING (Browser UI)" : "STOPPED");
    setText(els.upkeepTrayTaskState, "Use Win-Tripwire.exe desktop tray");
  }
  if (decoysChanged && state.activeView === "home") {
    window.requestAnimationFrame(() => sceneCtrl.refreshLayout());
  }
}

function setupSettingsScrollspy() {
  const sections = [...document.querySelectorAll(".settings-section")];
  if (!sections.length || typeof IntersectionObserver !== "function") return;
  const visibleMap = new Map();
  const observer = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (entry.isIntersecting) visibleMap.set(entry.target.dataset.section, entry.intersectionRatio);
      else visibleMap.delete(entry.target.dataset.section);
    }
    if (state.activeView !== "settings" || Date.now() < state.scrollSpyLockUntil) return;
    let bestKey = null;
    let bestY = Infinity;
    for (const sec of sections) {
      if (!visibleMap.has(sec.dataset.section)) continue;
      const top = Math.abs(sec.getBoundingClientRect().top - 120);
      if (top < bestY) {
        bestY = top;
        bestKey = sec.dataset.section;
      }
    }
    if (bestKey && bestKey !== state.activeSub) {
      setActiveSubNav(bestKey);
    }
  }, {
    root: !isCompactLayout() && mainScrollEl ? mainScrollEl : null,
    threshold: [0.05, 0.25, 0.5],
    rootMargin: "-110px 0px -45% 0px",
  });
  for (const sec of sections) observer.observe(sec);
}

async function applyTierSelection(tier) {
  state.userTierOverride = tier;
  updateDialVisual(tier);
  try {
    const res = await sendIpc({ op: "set_config", protection_tier: tier });
    if (res.config && state.snapshot) {
      state.userTierOverride = null;
      state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
    }
    showToast(`Protection level set to ${tier.replace("_", " ")}.`);
  } catch (err) {
    showToast(err.message, true);
  }
}

async function switchUiMode(mode) {
  const safeMode = mode === "cyberpunk" ? "cyberpunk" : "normal";
  const themeKey = safeMode === "cyberpunk" ? "edgerunners" : "normal";
  localStorage.setItem("tripwire_theme_mode", safeMode);
  localStorage.setItem("tripwire_theme_key", themeKey);
  state.userThemeOverride = themeKey;
  const brightness = state.snapshot?.config?.display_brightness || "balanced";
  applyDisplayTokens(themeKey, brightness);
  if (state.snapshot?.config) state.snapshot.config.display_theme = themeKey;
  if (state.snapshot?.service_offline) return;
  try {
    await sendIpc({ op: "set_config", display_theme: themeKey });
  } catch {
  }
}

function wireControls() {
  setupSettingsScrollspy();

  for (const btn of document.querySelectorAll(".rail-btn")) {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  }
  for (const btn of document.querySelectorAll(".subnav-btn")) {
    btn.addEventListener("click", () => switchSettingsSub(btn.dataset.sub, true, true));
  }
  for (const btn of document.querySelectorAll("[data-mode-switch]")) {
    btn.addEventListener("click", () => switchUiMode(btn.dataset.modeSwitch));
  }

  document.getElementById("seeAllHistoryBtn").addEventListener("click", () => switchView("history"));
  document.getElementById("incidentBackBtn").addEventListener("click", () => switchView("home"));
  document.getElementById("criticalInspectBtn").addEventListener("click", () => {
    if (state.liveBannerAlert) {
      openIncidentDetail(state.liveBannerAlert);
      els.criticalAlertBanner.classList.add("hidden");
    }
  });
  document.getElementById("criticalDismissBtn").addEventListener("click", () => {
    els.criticalAlertBanner.classList.add("hidden");
  });
  document.getElementById("criticalLetGoBtn").addEventListener("click", async () => {
    if (!state.liveBannerAlert) return;
    try {
      await sendIpc({ op: "let_go_once", alert_id: state.liveBannerAlert.alert_id });
      els.criticalAlertBanner.classList.add("hidden");
      showToast("Process released (Let go once).");
    } catch (err) {
      showToast(err.message, true);
    }
  });
  document.getElementById("trustedLearningBtn").addEventListener("click", () => {
    switchView("settings");
    switchSettingsSub("protection", true, true);
  });

  document.getElementById("toggleFullReportBtn").addEventListener("click", () => {
    els.incidentRawReport.classList.toggle("hidden");
  });

  async function runKillIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    clearIncidentAutoCloseTimer();
    const isModal = Boolean(triggerBtn);
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback("Working... Terminating offending process tree...", "working");
    }
    try {
      await sendIpc({ op: "kill_process", alert_id: alert.alert_id });
      await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
      alert.verdict = "killed";
      alert.network_cut = false;
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident") openIncidentDetail(alert);
      sceneCtrl.triggerActionSequence("kill", alert.decoy_path);
      const pid = alert.process?.pid || 0;
      const doneMsg = `✓ Action taken: Process tree terminated (PID ${pid})`;
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      await refreshNow();
      showToast(doneMsg);
      if (isModal && els.incidentActionModal?.open) {
        state.modalAutoCloseTimer = window.setTimeout(() => {
          closeIncidentActionModal();
        }, 900);
      }
    } catch (err) {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    }
  }

  async function runLetGoIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    clearIncidentAutoCloseTimer();
    const isModal = Boolean(triggerBtn);
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback("Working... Allowing process once...", "working");
    }
    try {
      await sendIpc({ op: "let_go_once", alert_id: alert.alert_id });
      await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
      alert.verdict = "let_go";
      alert.network_cut = false;
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident") openIncidentDetail(alert);
      sceneCtrl.triggerActionSequence("allow", alert.decoy_path);
      const doneMsg = "✓ Action taken: Allowed once";
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      await refreshNow();
      showToast("✓ Allowed once and temporary network blocks cleared.");
      if (isModal && els.incidentActionModal?.open) {
        state.modalAutoCloseTimer = window.setTimeout(() => {
          closeIncidentActionModal();
        }, 900);
      }
    } catch (err) {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    }
  }

  async function runKeepFrozenIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    clearIncidentAutoCloseTimer();
    const isModal = Boolean(triggerBtn);
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback("Working... Confirming NtSuspendProcess freeze...", "working");
    }
    try {
      if (alert.verdict !== "frozen") {
        await sendIpc({ op: "freeze_process", alert_id: alert.alert_id });
        alert.verdict = "frozen";
      }
      await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident") openIncidentDetail(alert);
      sceneCtrl.triggerActionSequence("freeze", alert.decoy_path);
      const doneMsg = "✓ Action taken: Process frozen";
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      await refreshNow();
      showToast("✓ Process remains frozen via NtSuspendProcess.");
    } catch (err) {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    }
  }

  async function runToggleNetworkIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    clearIncidentAutoCloseTimer();
    const cutting = !alert.network_cut;
    const isModal = Boolean(triggerBtn);
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback(
        cutting ? "Working... Applying WFP outbound block..." : "Working... Releasing WFP network block...",
        "working"
      );
    }
    try {
      await sendIpc({
        op: cutting ? "cut_network" : "release_network",
        alert_id: alert.alert_id,
      });
      alert.network_cut = cutting;
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident") openIncidentDetail(alert);
      sceneCtrl.triggerActionSequence(cutting ? "netcut" : "allow", alert.decoy_path);
      const doneMsg = cutting
        ? "✓ Action taken: Outbound network blocked (WFP)"
        : "✓ Action taken: Outbound network released (WFP)";
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      await refreshNow();
      showToast(doneMsg);
    } catch (err) {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    }
  }

  async function runTrustIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    const p = alert.process || {};
    const exePath = p.verified_exe_path || p.event_process_name;
    if (!exePath) {
      showToast("Executable path unavailable for trust rule.", true);
      return;
    }
    clearIncidentAutoCloseTimer();
    const isModal = Boolean(triggerBtn);
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback("Working... Locking SHA-256 trust rule...", "working");
    }
    const pname = exePath.split("\\").pop() || exePath;
    try {
      const res = await sendIpc({
        op: "trust_process",
        exe_path: exePath,
        process_name: pname,
        note: "Trusted from forensic report",
      });
      await sendIpc({ op: "let_go_once", alert_id: alert.alert_id }).catch(() => {});
      await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
      alert.verdict = "trusted";
      alert.trusted = true;
      alert.network_cut = false;
      if (res.config && state.snapshot) state.snapshot.config = res.config;
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident") openIncidentDetail(alert);
      sceneCtrl.triggerActionSequence("trust", alert.decoy_path);
      const doneMsg = `✓ Action taken: App trusted (${pname})`;
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      await refreshNow();
      showToast(`✓ Trusted ${pname} and released process.`);
      if (isModal && els.incidentActionModal?.open) {
        state.modalAutoCloseTimer = window.setTimeout(() => {
          closeIncidentActionModal();
        }, 900);
      }
    } catch (err) {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    }
  }

  document.getElementById("letGoOnceBtn").addEventListener("click", () => runLetGoIncident(state.selectedIncident));
  els.killProcessBtn.addEventListener("click", () => runKillIncident(state.selectedIncident));
  els.trustIncidentProcBtn.addEventListener("click", () => runTrustIncident(state.selectedIncident));

  els.releaseNetworkBtn.addEventListener("click", async () => {
    const alertId = state.selectedIncident?.alert_id || null;
    if (state.selectedIncident) {
      state.selectedIncident.network_cut = false;
      openIncidentDetail(state.selectedIncident);
    }
    try {
      await sendIpc({ op: "release_network", alert_id: alertId });
      await refreshNow();
      showToast("Released WFP network isolation filters.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  if (els.incidentActionModal) {
    els.incidentModalCloseBtn.addEventListener("click", closeIncidentActionModal);
    els.incidentActionModal.addEventListener("close", unlockBodyAfterModal);
    els.incidentActionModal.addEventListener("click", (e) => {
      if (e.target === els.incidentActionModal) closeIncidentActionModal();
    });
    els.modalKillProcessBtn.addEventListener("click", () => runKillIncident(state.selectedIncident, els.modalKillProcessBtn));
    els.modalKeepFrozenBtn.addEventListener("click", () => runKeepFrozenIncident(state.selectedIncident, els.modalKeepFrozenBtn));
    els.modalToggleNetworkBtn.addEventListener("click", () => runToggleNetworkIncident(state.selectedIncident, els.modalToggleNetworkBtn));
    els.modalAllowOnceBtn.addEventListener("click", () => runLetGoIncident(state.selectedIncident, els.modalAllowOnceBtn));
    els.modalTrustProcBtn.addEventListener("click", () => runTrustIncident(state.selectedIncident, els.modalTrustProcBtn));
    els.modalInspectFullBtn.addEventListener("click", () => {
      const targetId = state.selectedIncident?.alert_id;
      const liveAlert = (state.snapshot?.alerts || []).find((a) => a.alert_id === targetId) || state.selectedIncident;
      state.previewReturnFocus = null;
      closeIncidentActionModal();
      if (liveAlert) {
        openIncidentDetail(liveAlert);
        window.requestAnimationFrame(() => {
          document.getElementById("view-incident")?.scrollIntoView({ block: "start", behavior: "instant" });
          lenis.scrollTo(0, { immediate: true });
          if (mainScrollEl) mainScrollEl.scrollTop = 0;
        });
      }
    });
  }

  els.copyShaBtn.addEventListener("click", async () => {
    const sha = state.selectedIncident?.process?.exe_sha256;
    if (!sha) return;
    try {
      await navigator.clipboard.writeText(sha);
      showToast("Copied SHA-256 hash to clipboard.");
    } catch {
      showToast(sha);
    }
  });

  els.checkVtBtn.addEventListener("click", async () => {
    const sha = state.selectedIncident?.process?.exe_sha256;
    if (!sha || !/^[0-9a-fA-F]{64}$/.test(sha)) {
      showToast("Valid 64-char SHA-256 hash unavailable for this incident.", true);
      return;
    }
    if (IS_TAURI) {
      try {
        await window.__TAURI__.core.invoke("tripwire_open_virustotal", { sha256: sha });
        return;
      } catch (err) {
        showToast(String(err), true);
        return;
      }
    }
    window.open(`https://www.virustotal.com/gui/file/${sha}`, "_blank", "noopener,noreferrer");
  });

  els.copyRawReportBtn.addEventListener("click", async () => {
    if (!state.selectedIncident) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(state.selectedIncident, null, 2));
      showToast("Copied raw forensic JSON report.");
    } catch {
      showToast("Clipboard unavailable.", true);
    }
  });

  els.saveReportBtn.addEventListener("click", async () => {
    if (!state.selectedIncident) return;
    if (IS_TAURI) {
      try {
        const savedPath = await window.__TAURI__.core.invoke("tripwire_export_report", {
          alertJson: state.selectedIncident,
        });
        showToast(`Saved report -> ${savedPath}`);
        return;
      } catch (err) {
        showToast(String(err), true);
        return;
      }
    }
    const blob = new Blob([JSON.stringify(state.selectedIncident, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `win-tripwire-report-${state.selectedIncident.alert_id || "incident"}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
    showToast("Downloaded shareable forensic report.");
  });

  document.getElementById("selfRepairDismissBtn").addEventListener("click", () => {
    state.selfRepairDismissed = true;
    els.selfRepairBanner.classList.add("hidden");
  });

  async function runRepairFlow() {
    if (!IS_TAURI) {
      showToast("Run `node bin/cli.js init` as Administrator in PowerShell to repair service & SACLs.");
      return;
    }
    try {
      showToast("Running protection self-repair...");
      const res = await window.__TAURI__.core.invoke("tripwire_repair");
      renderSelfRepairState(res);
      await refreshNow();
      showToast(res.ok ? "Protection repaired and verified ARMED." : res.detail, !res.ok);
    } catch (err) {
      showToast(String(err), true);
    }
  }

  document.getElementById("selfRepairBtn").addEventListener("click", runRepairFlow);
  if (els.upkeepRepairBtn) {
    els.upkeepRepairBtn.addEventListener("click", runRepairFlow);
  }
  window.__TRIPWIRE_RUN_REPAIR__ = runRepairFlow;

  if (els.alertSoundToggle) {
    els.alertSoundToggle.addEventListener("click", async () => {
      const nextMuted = !state.soundMuted;
      localStorage.setItem("tripwire_alert_sound_muted", nextMuted ? "1" : "0");
      if (IS_TAURI) {
        try {
          await window.__TAURI__.core.invoke("tripwire_set_alert_sound_muted", { muted: nextMuted });
        } catch {
        }
      }
      syncSoundUi(nextMuted);
      showToast(nextMuted ? "Alert siren muted." : "Alert siren armed.");
    });
  }

  if (els.testAlertSoundBtn) {
    els.testAlertSoundBtn.addEventListener("click", async () => {
      if (IS_TAURI) {
        try {
          const played = await window.__TAURI__.core.invoke("tripwire_play_alert_sound", { force: true });
          showToast(played ? "Played Win32 native alarm siren." : "Audio device unavailable.", !played);
          return;
        } catch (err) {
          showToast(String(err), true);
          return;
        }
      }
      playAlertChime(true);
      showToast("Played alarm test tone.");
    });
  }

  syncSoundUi(state.soundMuted);

  async function refreshNow() {
    try {
      const snap = await apiFetch("/api/snapshot");
      renderSnapshot(snap);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function runSafeTest() {
    sceneCtrl.triggerChromaPulse(2.8);
    if (els.homeSafeTestBtn) {
      els.homeSafeTestBtn.disabled = true;
      els.homeSafeTestBtn.textContent = "Testing…";
    }
    if (els.homeSafeTestResult) {
      els.homeSafeTestResult.textContent = "Probing kernel Oplock & 4663…";
      els.homeSafeTestResult.classList.remove("accent-text");
    }
    els.safeTestResultText.textContent = "Probing kernel Oplock & Event 4663…";
    try {
      const res = IS_TAURI
        ? await window.__TAURI__.core.invoke("tripwire_run_safe_test")
        : await sendIpc({ op: "safe_test" });
      const totalMs = res.total_ms ?? res.latency_ms ?? 0;
      const opMs = res.oplock_ms !== null && res.oplock_ms !== undefined ? `${res.oplock_ms} ms` : "n/a";
      const evMs = res.evt4663_ms !== null && res.evt4663_ms !== undefined ? `${res.evt4663_ms} ms` : "async";
      const inlineSummary = res.ok
        ? `Oplock ${opMs} · 4663 ${evMs} · Total ${totalMs} ms`
        : (res.detail || "Safe test failed.");
      const msg = res.detail || inlineSummary;
      els.safeTestResultText.textContent = msg;
      if (els.homeSafeTestResult) {
        els.homeSafeTestResult.textContent = inlineSummary;
        els.homeSafeTestResult.classList.toggle("accent-text", Boolean(res.ok));
      }
      if (res.ok && typeof sceneCtrl?.triggerSafeTestSequence === "function") {
        sceneCtrl.triggerSafeTestSequence(totalMs);
      }
      showToast(msg, !res.ok);
      return { ok: Boolean(res.ok), detail: inlineSummary };
    } catch (err) {
      const errMsg = err?.message || String(err);
      els.safeTestResultText.textContent = errMsg;
      if (els.homeSafeTestResult) {
        els.homeSafeTestResult.textContent = errMsg;
        els.homeSafeTestResult.classList.remove("accent-text");
      }
      showToast(errMsg, true);
      return { ok: false, detail: errMsg };
    } finally {
      if (els.homeSafeTestBtn) {
        els.homeSafeTestBtn.disabled = false;
        els.homeSafeTestBtn.textContent = "Run safe test";
      }
    }
  }

  window.__TRIPWIRE_RUN_SAFE_TEST__ = runSafeTest;

  document.getElementById("homeSafeTestBtn").addEventListener("click", runSafeTest);
  document.getElementById("settingsSafeTestBtn").addEventListener("click", runSafeTest);
  document.getElementById("healthRefreshBtn").addEventListener("click", async () => {
    try {
      await sendIpc({ op: "refresh_health" });
    } catch {
    }
    if (IS_TAURI) {
      try {
        const check = await window.__TAURI__.core.invoke("tripwire_self_check");
        renderSelfRepairState(check);
      } catch {
      }
    }
    await refreshNow();
    showToast("Telemetry health refreshed.");
  });

  document.getElementById("rotateNamesBtn").addEventListener("click", async () => {
    try {
      const res = await sendIpc({ op: "rotate_names" });
      await refreshNow();
      showToast(`Rotated ${res.rotated_count || 0} decoy filenames.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  els.homeClipToggle.addEventListener("click", async () => {
    const next = !state.snapshot?.config?.clipboard_bait_enabled;
    try {
      const res = await sendIpc({ op: "set_config", clipboard_bait_enabled: next });
      if (res.config) state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
      showToast(`Clipboard watcher ${next ? "enabled" : "disabled"}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  els.homeMinerToggle.addEventListener("click", async () => {
    const next = !state.snapshot?.config?.miner_trap_enabled;
    try {
      const res = await sendIpc({ op: "set_config", miner_trap_enabled: next });
      if (res.config) state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
      showToast(`Miner trap ${next ? "enabled" : "disabled"}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  const dialStopsEl = document.querySelector(".dial-stops[role='radiogroup']");
  if (dialStopsEl) {
    dialStopsEl.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      e.preventDefault();
      const focusedTier = document.activeElement?.dataset?.tier;
      const activeBtn = dialStopsEl.querySelector(".dial-stop-btn.active");
      const cur = focusedTier || activeBtn?.dataset.tier || state.snapshot?.config?.protection_tier || "alert_only";
      const curIdx = Math.max(0, TIER_ORDER.indexOf(cur));
      const nextIdx = e.key === "ArrowRight"
        ? (curIdx + 1) % TIER_ORDER.length
        : (curIdx + TIER_ORDER.length - 1) % TIER_ORDER.length;
      const nextTier = TIER_ORDER[nextIdx];
      const nextBtn = dialStopsEl.querySelector(`[data-tier="${nextTier}"]`);
      if (nextBtn) nextBtn.focus();
      applyTierSelection(nextTier);
    });
  }

  for (const btn of document.querySelectorAll("[data-tier]")) {
    btn.addEventListener("click", () => applyTierSelection(btn.dataset.tier));
  }

  for (const tile of document.querySelectorAll(".matrix-tile")) {
    tile.addEventListener("click", () => {
      const row = tile.closest("[data-matrix-row]").dataset.matrixRow;
      const act = tile.dataset.action;
      state.draftMatrix[row][act] = !state.draftMatrix[row][act];
      tile.classList.toggle("active", state.draftMatrix[row][act]);
    });
  }

  document.getElementById("saveMatrixBtn").addEventListener("click", async () => {
    try {
      const res = await sendIpc({
        op: "set_config",
        protection_tier: "custom",
        response_matrix: state.draftMatrix,
      });
      if (res.config) state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
      showToast("Custom response matrix saved (advisory telemetry mode).");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("learnMinusBtn").addEventListener("click", () => {
    state.draftLearningDays = Math.max(1, state.draftLearningDays - 1);
    els.learnDraftDays.textContent = `${state.draftLearningDays}d`;
  });
  document.getElementById("learnPlusBtn").addEventListener("click", () => {
    state.draftLearningDays = Math.min(30, state.draftLearningDays + 1);
    els.learnDraftDays.textContent = `${state.draftLearningDays}d`;
  });
  document.getElementById("learnSetBtn").addEventListener("click", async () => {
    const until = Math.floor(Date.now() / 1000) + state.draftLearningDays * 86400;
    try {
      const res = await sendIpc({ op: "set_config", learning_mode_until_unix: until });
      if (res.config) state.snapshot.config = res.config;
      await refreshNow();
      showToast(`Learning mode set for ${state.draftLearningDays} days.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });
  document.getElementById("learnEndBtn").addEventListener("click", async () => {
    try {
      const res = await sendIpc({ op: "set_config", learning_mode_until_unix: null });
      if (res.config) state.snapshot.config = res.config;
      await refreshNow();
      showToast("Learning mode ended.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("addBaitForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("newBaitInput");
    const filename = input.value.trim();
    if (!filename) return;
    try {
      const res = await sendIpc({ op: "add_bait", filename });
      input.value = "";
      if (res.entry) state.selectedBaitPath = res.entry.path;
      await refreshNow();
      showToast(`Planted custom bait ${filename}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("seeInsideBtn").addEventListener("click", async () => {
    const decoys = (state.snapshot?.decoys?.length ? state.snapshot.decoys : state.snapshot?.decoy_items) || [];
    const sel = decoys.find((d) => d.path === state.selectedBaitPath) || decoys[0];
    const targetPath = sel?.path || "ssh-key";
    const cat = sel?.category || "ssh-key";
    state.previewReturnFocus = document.activeElement;
    try {
      const res = await sendIpc({ op: "preview_bait", path: targetPath }, { "X-Tripwire-Preview-Cat": cat });
      const prev = res.preview || {};
      els.previewModalMeta.textContent = `${prev.filename || "decoy"} · ${prev.byte_size || 0} bytes · ${prev.path || targetPath}`;
      els.previewModalCode.textContent = prev.content || "(empty decoy)";
      lockBodyForModal();
      if (typeof els.previewModal.showModal === "function") {
        if (!els.previewModal.open) els.previewModal.showModal();
      } else {
        els.previewModal.setAttribute("open", "");
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("closePreviewBtn").addEventListener("click", () => {
    if (typeof els.previewModal.close === "function") els.previewModal.close();
    else els.previewModal.removeAttribute("open");
    unlockBodyAfterModal();
  });
  els.previewModal.addEventListener("close", unlockBodyAfterModal);
  els.previewModal.addEventListener("click", (e) => {
    if (e.target === els.previewModal && typeof els.previewModal.close === "function") {
      els.previewModal.close();
    }
  });

  document.getElementById("replantBaitBtn").addEventListener("click", async () => {
    if (!state.selectedBaitPath) return;
    try {
      await sendIpc({ op: "replant_bait", path: state.selectedBaitPath });
      await refreshNow();
      showToast("Bait replanted and SACL verified.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("removeBaitBtn").addEventListener("click", async () => {
    if (!state.selectedBaitPath) return;
    try {
      await sendIpc({ op: "remove_bait", path: state.selectedBaitPath });
      state.selectedBaitPath = null;
      await refreshNow();
      showToast("Bait removed.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("addRuleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("newRulePathInput");
    const exePath = input.value.trim();
    if (!exePath) return;
    const pname = exePath.split("\\").pop() || exePath;
    try {
      const res = await sendIpc({ op: "trust_process", exe_path: exePath, process_name: pname, note: "Manual rule" });
      input.value = "";
      if (res.config) state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
      showToast(`Added trust rule for ${pname}.`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  els.trustSelectedBtn.addEventListener("click", async () => {
    if (state.selectedSeenPaths.size === 0) return;
    try {
      for (const exePath of state.selectedSeenPaths) {
        const pname = exePath.split("\\").pop() || exePath;
        await sendIpc({ op: "trust_process", exe_path: exePath, process_name: pname, note: "Seen at baits" });
      }
      state.selectedSeenPaths.clear();
      await refreshNow();
      showToast("Selected processes added to Trusted.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("alertsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await sendIpc({
        op: "set_config",
        webhook_url: els.webhookInput.value.trim() || null,
        canary_token_url: els.canaryInput.value.trim() || null,
      });
      if (res.config) state.snapshot.config = res.config;
      renderSnapshot(state.snapshot);
      showToast("Alert endpoints saved.");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  for (const btn of document.querySelectorAll("[data-theme-card]")) {
    btn.addEventListener("click", async () => {
      const theme = btn.dataset.themeCard;
      const pal = THEME_PALETTES[theme] || THEME_PALETTES.normal;
      localStorage.setItem("tripwire_theme_mode", pal.mode || "cyberpunk");
      localStorage.setItem("tripwire_theme_key", theme);
      state.userThemeOverride = theme;
      const brightness = state.snapshot?.config?.display_brightness || "balanced";
      applyDisplayTokens(theme, brightness);
      if (state.snapshot?.config) state.snapshot.config.display_theme = theme;
      if (state.snapshot?.service_offline) return;
      try {
        await sendIpc({ op: "set_config", display_theme: theme });
      } catch {
      }
    });
  }

  for (const btn of document.querySelectorAll("[data-brightness]")) {
    btn.addEventListener("click", async () => {
      const brightness = btn.dataset.brightness;
      const theme = state.userThemeOverride || state.snapshot?.config?.display_theme || "normal";
      applyDisplayTokens(theme, brightness);
      if (state.snapshot?.config) state.snapshot.config.display_brightness = brightness;
      if (state.snapshot?.service_offline) return;
      try {
        await sendIpc({ op: "set_config", display_brightness: brightness });
      } catch {
      }
    });
  }
}

function playAlertChime(force = false) {
  if (!force && state.soundMuted) return;
  if (IS_TAURI && window.__TAURI__?.core?.invoke) {
    window.__TAURI__.core.invoke("tripwire_play_alert_sound", { force: Boolean(force) }).catch(() => {});
    return;
  }
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    if (ctx.state === "suspended") {
      ctx.close().catch(() => {});
      return;
    }
    const now = ctx.currentTime;
    for (const [offset, freq] of [[0, 880], [0.14, 1175], [0.28, 880]]) {
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.type = "sawtooth";
      osc.frequency.setValueAtTime(freq, now + offset);
      gain.gain.setValueAtTime(0.08, now + offset);
      gain.gain.exponentialRampToValueAtTime(0.001, now + offset + 0.12);
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start(now + offset);
      osc.stop(now + offset + 0.13);
    }
    window.setTimeout(() => ctx.close().catch(() => {}), 550);
  } catch {
  }
}

function showCriticalAlertBanner(alert, playSound = true) {
  if (!alert || !alert.alert_id) return;
  state.liveBannerAlert = alert;
  const proc = alert.process?.verified_exe_path || alert.process?.event_process_name || "Unknown process";
  const procShort = proc.split("\\").pop() || proc;
  const risk = alert.threat?.risk_score ?? 25;
  const action = alert.verdict === "frozen" ? "Frozen" : "Logged";
  els.criticalAlertTitle.textContent = `${action}: ${procShort} (PID ${alert.process?.pid || 0})`;
  els.criticalAlertDetail.textContent = `${alert.decoy_path} · Risk ${risk}/100`;
  els.criticalAlertBanner.classList.remove("hidden");
  sceneCtrl.triggerChromaPulse(4.0);
  if (playSound) playAlertChime();
}

function connectWebSocket() {
  if (state.disposed) return;
  const wsProto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(
    `${wsProto}//${window.location.host}/ws?token=${encodeURIComponent(SESSION_TOKEN)}`
  );
  state.ws = ws;
  els.sidebarWsState.textContent = "…";

  ws.addEventListener("open", () => {
    state.wsRetryMs = 1000;
    els.sidebarWsState.textContent = "Live WS";
    ws.send(JSON.stringify({ op: "auth", token: SESSION_TOKEN }));
  });

  ws.addEventListener("message", (event) => {
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === "alert" && msg.data) {
        state.lastSeenAlertId = msg.data.alert_id;
        showCriticalAlertBanner(msg.data);
        openIncidentActionModal(msg.data);
      } else if (msg.type === "snapshot" && msg.data) {
        const list = Array.isArray(msg.data.alerts) ? msg.data.alerts : [];
        const tail = list.length > 0 ? list[list.length - 1] : null;
        if (tail && tail.alert_id) {
          if (state.lastSeenAlertId !== null && tail.alert_id !== state.lastSeenAlertId) {
            showCriticalAlertBanner(tail);
            openIncidentActionModal(tail);
          }
          state.lastSeenAlertId = tail.alert_id;
        }
        renderSnapshot(msg.data);
      }
    } catch {
    }
  });

  ws.addEventListener("close", () => {
    if (state.disposed) return;
    els.sidebarWsState.textContent = "Retry";
    const delay = state.wsRetryMs;
    state.wsRetryMs = Math.min(10000, state.wsRetryMs * 2);
    state.wsTimer = window.setTimeout(connectWebSocket, delay);
  });

  ws.addEventListener("error", () => {
    els.sidebarWsState.textContent = "Err";
  });
}

async function resolveAndOpenModal(payloadOrAlert) {
  if (!payloadOrAlert) return;
  let match = payloadOrAlert.decoy_path ? payloadOrAlert : null;
  if (!match) {
    const snap = await apiFetch("/api/snapshot");
    renderSnapshot(snap);
    const list = Array.isArray(snap.alerts) ? snap.alerts : [];
    const targetId = typeof payloadOrAlert === "string" ? payloadOrAlert : payloadOrAlert.alert_id;
    match = list.find((a) => a.alert_id === targetId) || list[list.length - 1];
  } else {
    apiFetch("/api/snapshot").then(renderSnapshot).catch(() => {});
  }
  if (match) {
    state.lastSeenAlertId = match.alert_id;
    showCriticalAlertBanner(match, false);
    openIncidentActionModal(match);
  }
}

const TOUR_STORAGE_KEY = "wtw_tour_completed_v1";

const WELCOME_TOUR_STEPS = [
  {
    title: "System Ready Check",
    body: "Win-Tripwire runs a lightweight Windows service that arms credential decoys with NTFS SACLs and kernel Oplock traps—even when this desktop window is closed.",
    interactive: "system_check",
  },
  {
    title: "Non-Destructive Credential Baits",
    body: "The 3D orbital stage visualizes exact-filename canary decoys across browser profiles, Discord LevelDB, crypto wallets, SSH keys, and .env files. Real user files are never overwritten or modified.",
    interactive: "pills_note",
  },
  {
    title: "Protection Levels: Alert Only / Balanced / Strict",
    body: "Oplock traps fire before a single byte is read. Balanced suspends suspicious readers via NtSuspendProcess, while Strict freezes the process tree immediately and blocks outbound network via WFP.",
    interactive: "tiers_note",
  },
  {
    title: "Traps & Stealth Mode",
    body: "Clipboard crypto-swap monitoring and the loopback Stratum Miner Trap catch stealth stealers. Closing this window exits the UI cleanly (zero tray clutter) while the ~3.5 MB Windows Service guards 24/7 and pops alerts to the foreground.",
    interactive: "stealth_note",
  },
  {
    title: "Try a Live Safe Test",
    body: "Run an isolated Oplock + Event 4663 read verification right now. Watch the Crimson attack strike the bait node, get intercepted, and neutralize in under 100 ms.",
    interactive: "safe_test",
  },
  {
    title: "Incident Actions & wtw CLI",
    body: "When an unknown binary touches a bait, Win-Tripwire opens 1-click containment controls and exports forensic reports. You can also manage everything from Windows Terminal via the wtw CLI.",
    interactive: "cli_note",
  },
];

function renderWelcomeTourStep() {
  if (!els.welcomeTourModal) return;
  const idx = Math.max(0, Math.min(WELCOME_TOUR_STEPS.length - 1, state.tourStep));
  state.tourStep = idx;
  const step = WELCOME_TOUR_STEPS[idx];

  setText(els.tourStepCounter, `STEP ${idx + 1} / ${WELCOME_TOUR_STEPS.length}`);
  setText(els.tourStepTitle, step.title);
  setText(els.tourStepBody, step.body);

  els.tourDots.replaceChildren();
  WELCOME_TOUR_STEPS.forEach((_, dotIdx) => {
    const dot = document.createElement("button");
    dot.type = "button";
    dot.className = `tour-dot${dotIdx === idx ? " active" : ""}`;
    dot.setAttribute("aria-label", `Go to step ${dotIdx + 1}`);
    dot.addEventListener("click", () => {
      state.tourStep = dotIdx;
      renderWelcomeTourStep();
    });
    els.tourDots.appendChild(dot);
  });

  els.tourBackBtn.disabled = idx === 0;
  setText(els.tourNextBtn, idx === WELCOME_TOUR_STEPS.length - 1 ? "Finish Setup" : "Next");
  els.tourNextBtn.className = "tour-btn-mono";

  const slot = els.tourStepInteractive;
  slot.replaceChildren();
  if (step.interactive === "system_check") {
    const st = state.snapshot?.status || {};
    const serviceOk = Boolean(st.monitor_pid);
    const saclVerified = st.sacl_verified_count || 0;
    const saclExpected = st.sacl_expected_count || 0;
    const baitsOk = saclExpected > 0 && saclVerified >= saclExpected;
    const auditOk = Boolean(st.auditpol_file_system_success);
    const rows = [
      ["WinTripwire Service", serviceOk ? `RUNNING (PID ${st.monitor_pid})` : "OFFLINE", serviceOk],
      ["Decoy Baits & SACLs", saclExpected ? `${saclVerified}/${saclExpected} armed` : "Not initialized", baitsOk],
      ["Audit Policy (4663)", auditOk ? "File System ON" : "Disabled", auditOk],
      ["Stealth Mode", "Zero-tray background guard active", true],
    ];
    for (const [label, val, ok] of rows) {
      const row = document.createElement("div");
      row.className = "tour-check-row";
      const k = document.createElement("span");
      k.textContent = label;
      const b = document.createElement("span");
      b.className = `tour-check-badge mono${ok ? "" : " warn"}`;
      b.textContent = val;
      row.append(k, b);
      slot.appendChild(row);
    }
    if (!serviceOk || !baitsOk || !auditOk) {
      const bar = document.createElement("div");
      bar.className = "tour-actions-row";
      const repairBtn = document.createElement("button");
      repairBtn.type = "button";
      repairBtn.id = "tourRepairBtn";
      repairBtn.className = "tour-btn-mono";
      repairBtn.textContent = "Repair / Arm";
      repairBtn.addEventListener("click", async () => {
        repairBtn.disabled = true;
        repairBtn.textContent = "Arming…";
        try {
          if (typeof window.__TRIPWIRE_RUN_REPAIR__ === "function") {
            await window.__TRIPWIRE_RUN_REPAIR__();
          }
        } finally {
          renderWelcomeTourStep();
        }
      });
      const hint = document.createElement("span");
      hint.className = "muted";
      hint.textContent = "Or run `wtw doctor --fix` as Administrator.";
      bar.append(repairBtn, hint);
      slot.appendChild(bar);
    }
  } else if (step.interactive === "safe_test") {
    const row = document.createElement("div");
    row.className = "tour-actions-row";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "tourSafeTestBtn";
    btn.className = "tour-btn-mono";
    btn.textContent = "Run Safe Test Now";
    const resSpan = document.createElement("span");
    resSpan.id = "tourSafeTestResult";
    resSpan.className = "mono muted";
    resSpan.textContent = state.tourSafeResult || "Expects < 100 ms kernel Oplock confirmation.";
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Running…";
      try {
        if (typeof window.__TRIPWIRE_RUN_SAFE_TEST__ === "function") {
          const out = await window.__TRIPWIRE_RUN_SAFE_TEST__();
          state.tourSafeResult = out?.detail || "Completed";
          resSpan.textContent = state.tourSafeResult;
        }
      } finally {
        btn.disabled = false;
        btn.textContent = "Run Safe Test Now";
      }
    });
    row.append(btn, resSpan);
    slot.appendChild(row);
  } else {
    const tips = {
      pills_note: [
        ["Chrome / Edge / Brave", "Isolated decoy profile Login Data + Cookies"],
        ["Discord / Crypto Wallets", "000001.ldb token bait · Exodus / Electrum shells"],
        ["Developer Secrets", "SSH backup key · AWS credentials · Documents .env"],
      ],
      tiers_note: [
        ["Alert only", "Logs forensic incident & raises immediate popup"],
        ["Balanced", "Suspends suspicious unsigned readers automatically"],
        ["Strict (Recommended)", "Freezes process tree + blocks outbound WFP sockets"],
      ],
      stealth_note: [
        ["Clipboard Watcher", "Catches BTC / ETH / SOL / TRX / XMR address swaps"],
        ["Miner Trap", "Loopback Stratum socket catches stealth miners"],
        ["Zero Tray Bloat", "Closing Win-Tripwire leaves GUI off; service auto-pops on catch"],
      ],
      cli_note: [
        ["UI Actions", "Kill Process Tree · Freeze · Cut Network · Trust App · Full Report"],
        ["Terminal CLI", "wtw status · wtw test · wtw alerts · wtw release"],
        ["Replay Anytime", "Settings -> Display & Theme -> Replay Welcome Tour"],
      ],
    }[step.interactive] || [];
    for (const [kText, vText] of tips) {
      const row = document.createElement("div");
      row.className = "tour-check-row";
      const k = document.createElement("strong");
      k.textContent = kText;
      const v = document.createElement("span");
      v.className = "muted";
      v.textContent = vText;
      row.append(k, v);
      slot.appendChild(row);
    }
  }
}

function openWelcomeTour(startStep = 0) {
  if (!els.welcomeTourModal || els.incidentActionModal?.open) return;
  if (state.activeView !== "home") switchView("home");
  state.tourStep = startStep;
  renderWelcomeTourStep();
  if (!els.welcomeTourModal.open) {
    state.previewReturnFocus = document.activeElement;
    lockBodyForModal();
    if (typeof els.welcomeTourModal.showModal === "function") {
      els.welcomeTourModal.showModal();
    } else {
      els.welcomeTourModal.setAttribute("open", "");
    }
  }
}

function closeWelcomeTour(markDone = true) {
  if (markDone) {
    localStorage.setItem(TOUR_STORAGE_KEY, "1");
  }
  if (!els.welcomeTourModal) return;
  if (typeof els.welcomeTourModal.close === "function") {
    if (els.welcomeTourModal.open) els.welcomeTourModal.close();
  } else {
    els.welcomeTourModal.removeAttribute("open");
  }
  unlockBodyAfterModal();
}

function wireWelcomeTourControls() {
  if (!els.welcomeTourModal) return;
  els.tourBackBtn?.addEventListener("click", () => {
    if (state.tourStep > 0) {
      state.tourStep -= 1;
      renderWelcomeTourStep();
    }
  });
  els.tourNextBtn?.addEventListener("click", () => {
    if (state.tourStep < WELCOME_TOUR_STEPS.length - 1) {
      state.tourStep += 1;
      renderWelcomeTourStep();
    } else {
      closeWelcomeTour(true);
    }
  });
  els.tourSkipBtn?.addEventListener("click", () => closeWelcomeTour(true));
  els.replayTourBtn?.addEventListener("click", () => openWelcomeTour(0));
  els.welcomeTourModal.addEventListener("cancel", () => {
    localStorage.setItem(TOUR_STORAGE_KEY, "1");
    unlockBodyAfterModal();
  });
  els.welcomeTourModal.addEventListener("keydown", (e) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      els.tourNextBtn?.click();
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      els.tourBackBtn?.click();
    } else if (e.key === "Escape") {
      closeWelcomeTour(true);
    }
  });
}

function maybeAutoLaunchWelcomeTour(firstRunFlag = false) {
  if (state.tourAutoEvaluated) return;
  state.tourAutoEvaluated = true;
  const queryFirstRun = new URLSearchParams(window.location.search).get("firstRun") === "1";
  const neverCompleted = localStorage.getItem(TOUR_STORAGE_KEY) !== "1";
  if ((firstRunFlag || queryFirstRun || neverCompleted) && !els.incidentActionModal?.open) {
    openWelcomeTour(0);
  }
}

async function startNativeBridge() {
  els.sidebarWsState.textContent = "Native IPC";
  if (window.__TAURI__?.event?.listen) {
    state.tauriUnlisten = await window.__TAURI__.event.listen(
      "tripwire://foreground-alert",
      async (ev) => {
        try {
          await resolveAndOpenModal(ev?.payload);
        } catch (err) {
          showToast(String(err), true);
        }
      }
    );
  }
  try {
    const pendingPayload = await window.__TAURI__.core.invoke("tripwire_take_pending_alert");
    if (pendingPayload) {
      await resolveAndOpenModal(pendingPayload);
    }
  } catch {
  }
  try {
    const muted = await window.__TAURI__.core.invoke("tripwire_get_alert_sound_muted");
    localStorage.setItem("tripwire_alert_sound_muted", muted ? "1" : "0");
    syncSoundUi(muted);
  } catch {
  }
  try {
    const check = await window.__TAURI__.core.invoke("tripwire_self_check");
    renderSelfRepairState(check);
    maybeAutoLaunchWelcomeTour(Boolean(check?.first_run));
  } catch {
  }
  state.pollTimer = window.setInterval(async () => {
    if (state.disposed) return;
    try {
      const snap = await apiFetch("/api/snapshot");
      const list = Array.isArray(snap.alerts) ? snap.alerts : [];
      const tail = list.length > 0 ? list[list.length - 1] : null;
      if (tail && tail.alert_id) {
        if (state.lastSeenAlertId !== null && tail.alert_id !== state.lastSeenAlertId) {
          showCriticalAlertBanner(tail, false);
          openIncidentActionModal(tail);
        }
        state.lastSeenAlertId = tail.alert_id;
      }
      renderSnapshot(snap);
    } catch {
    }
  }, 2000);
}

window.addEventListener("beforeunload", () => {
  state.disposed = true;
  window.clearTimeout(state.wsTimer);
  window.clearInterval(state.pollTimer);
  if (typeof state.tauriUnlisten === "function") state.tauriUnlisten();
  if (state.ws) state.ws.close();
  lenis.destroy();
  sceneCtrl.dispose();
});

window.addEventListener("hashchange", applyHashRoute);
wireControls();
wireWelcomeTourControls();
applyHashRoute();
apiFetch("/api/snapshot")
  .then((snap) => {
    const list = Array.isArray(snap.alerts) ? snap.alerts : [];
    const tail = list.length > 0 ? list[list.length - 1] : null;
    if (tail && tail.alert_id) state.lastSeenAlertId = tail.alert_id;
    renderSnapshot(snap);
    const pending = Array.isArray(snap.pending_incidents) ? snap.pending_incidents : [];
    if (pending.length > 0 && !els.incidentActionModal?.open) {
      const latestPending = pending[pending.length - 1];
      showCriticalAlertBanner(latestPending, false);
      openIncidentActionModal(latestPending);
    }
    if (!IS_TAURI) {
      maybeAutoLaunchWelcomeTour(false);
    }
    if (!IS_TAURI && snap.service_offline && snap.status?.overall !== "ARMED") {
      renderSelfRepairState({
        ok: false,
        service_running: Boolean(snap.status?.monitor_pid),
        sacl_ok: (snap.status?.sacl_verified_count || 0) > 0 &&
          snap.status?.sacl_verified_count === snap.status?.sacl_expected_count,
        scheduled_task_installed: true,
        detail: snap.status?.detail || "WinTripwire service offline.",
      });
    } else if (!IS_TAURI) {
      els.selfRepairBanner.classList.add("hidden");
    }
  })
  .catch((err) => showToast(err.message, true));

if (IS_TAURI) {
  startNativeBridge();
} else {
  connectWebSocket();
}
