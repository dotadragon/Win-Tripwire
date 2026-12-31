import Lenis from "lenis";
import { initTripwireScene } from "./scene.js";

const THEME_PALETTES = {
  normal: {
    bg: "#0C0E11",
    bg2: "#08090B",
    rail: "#101215",
    surface: "#14171B",
    surfaceRaised: "#1C2025",
    surfaceElevated: "#1C2025",
    border: "#2A2F37",
    borderSubtle: "#1E2228",
    borderStrong: "#3F3F46",
    text: "#F4F4F5",
    textMuted: "#ABB1BA",
    textFaint: "#9098A3",
    accent: "#D4AF6A",
    accentHover: "#EAC887",
    accentSoft: "rgba(212, 175, 106, 0.14)",
    accentSecondary: "#14B8A6",
    accentSecondaryBright: "#2DD4BF",
    onAccent: "#09090B",
    frost: "#7DD3FC",
    frostSurface: "#0F1B29",
    accentBright: "#2DD4BF",
    accentInk: "#09090B",
    cyan: "#14B8A6",
    magenta: "#FF5D73",
    btnPrimaryBg: "#D4AF6A",
    btnPrimaryFg: "#09090B",
    btnPrimaryHover: "#EAC887",
    warn: "#E7AD57",
    danger: "#FF5D73",
    dangerSoft: "rgba(255, 93, 115, 0.14)",
    mode: "normal",
  },
  cyberpunk: {
    bg: "#05060A",
    bg2: "#0B0D14",
    surface: "#0B0D14",
    surfaceRaised: "#121624",
    surfaceElevated: "#121624",
    border: "rgba(0, 240, 255, 0.54)",
    borderSubtle: "rgba(0, 240, 255, 0.28)",
    borderStrong: "rgba(252, 238, 10, 0.78)",
    text: "#F4F4F5",
    textMuted: "#B8C4DA",
    textFaint: "#7D8CA8",
    accent: "#FCEE0A",
    accentHover: "#FFF44F",
    accentSoft: "rgba(252, 238, 10, 0.14)",
    onAccent: "#05060A",
    accentBright: "#00F0FF",
    accentInk: "#05060A",
    cyan: "#00F0FF",
    magenta: "#FF003C",
    btnPrimaryBg: "#FCEE0A",
    btnPrimaryFg: "#05060A",
    btnPrimaryHover: "#FFF44F",
    warn: "#FCEE0A",
    danger: "#FF003C",
    dangerSoft: "rgba(255, 0, 60, 0.16)",
    mode: "cyberpunk",
  },
  chromatic_prism: {
    bg: "#060812",
    bg2: "#0B1022",
    surface: "#0D1324",
    surfaceRaised: "#141C33",
    surfaceElevated: "#141C33",
    border: "rgba(56, 189, 248, 0.48)",
    borderSubtle: "rgba(56, 189, 248, 0.24)",
    borderStrong: "rgba(129, 140, 248, 0.72)",
    text: "#F4F4F5",
    textMuted: "#B6C2D9",
    textFaint: "#7E8CA8",
    accent: "#38BDF8",
    accentHover: "#7DD3FC",
    accentSoft: "rgba(56, 189, 248, 0.12)",
    onAccent: "#040814",
    accentBright: "#818CF8",
    accentInk: "#040814",
    cyan: "#38BDF8",
    magenta: "#FF5D73",
    btnPrimaryBg: "#38BDF8",
    btnPrimaryFg: "#040814",
    btnPrimaryHover: "#7DD3FC",
    warn: "#38BDF8",
    danger: "#FF5D73",
    dangerSoft: "rgba(255, 93, 115, 0.14)",
    mode: "cyberpunk",
  },
  crimson_ice: {
    bg: "#0C060A",
    bg2: "#160B12",
    surface: "#150B12",
    surfaceRaised: "#1F111B",
    surfaceElevated: "#1F111B",
    border: "rgba(0, 240, 255, 0.46)",
    borderSubtle: "rgba(244, 63, 94, 0.26)",
    borderStrong: "rgba(0, 240, 255, 0.72)",
    text: "#F4F4F5",
    textMuted: "#C2B0BE",
    textFaint: "#8E7A8A",
    accent: "#F43F5E",
    accentHover: "#FB7185",
    accentSoft: "rgba(244, 63, 94, 0.14)",
    onAccent: "#13040A",
    accentBright: "#00F0FF",
    accentInk: "#13040A",
    cyan: "#00F0FF",
    magenta: "#FCEE0A",
    btnPrimaryBg: "#F43F5E",
    btnPrimaryFg: "#F4F4F5",
    btnPrimaryHover: "#FB7185",
    warn: "#F43F5E",
    danger: "#F43F5E",
    dangerSoft: "rgba(244, 63, 94, 0.16)",
    mode: "cyberpunk",
  },
};

const TIER_ORDER = ["alert_only", "balanced", "strict"];

const TRAPS_META = [
  { key: "flight_recorder", cfgKey: "flight_recorder_enabled", title: "Flight Recorder", desc: "256-entry ring buffer (< 100 KB RAM)." },
  { key: "bait_wallet", cfgKey: "wallet_bait_enabled", title: "Wallet Baits", desc: "Exodus & Electrum decoy files." },
  { key: "canary_tokens", cfgKey: "canary_tokens_enabled", title: "Canary Tokens", desc: "Opt-in test-only URL probe (manual test)." },
  { key: "instant_freeze", cfgKey: "instant_freeze_enabled", title: "Instant Pre-ACK Freeze", desc: "Enforces pre-ACK Oplock suspension." },
  { key: "clipboard_bait", cfgKey: "clipboard_bait_enabled", title: "Clipboard Watcher", desc: "Session 1 BTC/ETH/SOL/TRX/XMR swap detector." },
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

const rawStoredMode = localStorage.getItem("tripwire_theme_mode");
const storedMode = rawStoredMode === "cyberpunk" ? "cyberpunk" : "normal";
document.documentElement.setAttribute("data-mode", storedMode);
document.documentElement.setAttribute("data-theme", storedMode);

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
  userThemeOverride: localStorage.getItem("tripwire_theme_key") || (storedMode === "cyberpunk" ? "cyberpunk" : "normal"),
  userTierOverride: null,
  windowActive: true,
  pollInFlight: false,
  tierIpcInFlight: false,
  tierPendingVal: null,
  tierDebounceTimer: 0,
  themeIpcInFlight: false,
  themePendingVal: null,
  themeDebounceTimer: 0,
  scrollSpyLockUntil: 0,
  previewReturnFocus: null,
  previewReturnScrollY: 0,
  liveBannerAlert: null,
  lastSeenAlertId: null,
  checklistDone: new Map(),
  trapTestResults: new Map(),
  selfRepairDismissed: false,
  pollTimer: 0,
  tauriUnlistens: [],
  ws: null,
  wsRetryMs: 1000,
  wsTimer: 0,
  modalAutoCloseTimer: 0,
  modalBusy: false,
  safeTestRunning: false,
  safeTestUiTimers: [],
  safeTestUiResolve: null,
  cancelSafeTestUi: null,
  latestCombinedItems: null,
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
  modeNormalBtn: document.getElementById("modeNormalBtn"),
  modeCyberpunkBtn: document.getElementById("modeCyberpunkBtn"),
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
  homeBaitsTileCount: document.getElementById("homeBaitsTileCount"),
  homeBaitsBar: document.getElementById("homeBaitsBar"),
  homeClipToggle: document.getElementById("homeClipToggle"),
  homeClipState: document.getElementById("homeClipState"),
  homeMinerToggle: document.getElementById("homeMinerToggle"),
  homeMinerState: document.getElementById("homeMinerState"),
  sparklineSvg: document.getElementById("sparklineSvg"),
  sparklineWrap: document.getElementById("sparklineWrap"),
  sparklineSummary: document.getElementById("sparklineSummary"),
  sparklineTooltip: document.getElementById("sparklineTooltip"),
  homeSparklinePanel: document.getElementById("homeSparklinePanel"),
  safeTestProgressPanel: document.getElementById("safeTestProgressPanel"),
  safeTestLiveTimer: document.getElementById("safeTestLiveTimer"),
  safeStep1: document.getElementById("safeStep1"),
  safeStep2: document.getElementById("safeStep2"),
  safeStep3: document.getElementById("safeStep3"),
  safeStep4: document.getElementById("safeStep4"),
  safeStep1Text: document.getElementById("safeStep1Text"),
  safeStep2Text: document.getElementById("safeStep2Text"),
  safeStep3Text: document.getElementById("safeStep3Text"),
  safeStep4Text: document.getElementById("safeStep4Text"),
  viewIncident: document.getElementById("view-incident"),
  safeTestTimelineWrap: document.getElementById("safeTestTimelineWrap"),
  safeTimelineMidLabel: document.getElementById("safeTimelineMidLabel"),
  safeTimelineEndLabel: document.getElementById("safeTimelineEndLabel"),
  safeTimelineFill: document.getElementById("safeTimelineFill"),
  realIncidentActionGroup: document.getElementById("realIncidentActionGroup"),
  safeTestActionGroup: document.getElementById("safeTestActionGroup"),
  safeTestSeeReportBtn: document.getElementById("safeTestSeeReportBtn"),
  safeTestBackHomeBtn: document.getElementById("safeTestBackHomeBtn"),
  baitsMapStage: document.getElementById("baitsMapStage"),
  baitsListPanel: document.getElementById("baitsListPanel"),
  baitsModeMapBtn: document.getElementById("baitsModeMapBtn"),
  baitsModeListBtn: document.getElementById("baitsModeListBtn"),
  incidentBadge: document.getElementById("incidentBadge"),
  incidentTitle: document.getElementById("incidentTitle"),
  incidentSummary: document.getElementById("incidentSummary"),
  incidentLatencyBadge: document.getElementById("incidentLatencyBadge"),
  incidentPeakEndNote: document.getElementById("incidentPeakEndNote"),
  incidentPeakEndTitle: document.getElementById("incidentPeakEndTitle"),
  incidentPeakEndDetail: document.getElementById("incidentPeakEndDetail"),
  incidentTimelineMeta: document.getElementById("incidentTimelineMeta"),
  incidentChecklistTitle: document.getElementById("incidentChecklistTitle"),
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
  histSearchInput: document.getElementById("histSearchInput"),
  histFilterChips: document.getElementById("histFilterChips"),
  histClearFiltersBtn: document.getElementById("histClearFiltersBtn"),
  historyLayout: document.getElementById("historyLayout"),
  historyInspector: document.getElementById("historyInspector"),
  histInspectorCloseBtn: document.getElementById("histInspectorCloseBtn"),
  histInspEventId: document.getElementById("histInspEventId"),
  histInspTitle: document.getElementById("histInspTitle"),
  histInspOutcome: document.getElementById("histInspOutcome"),
  histInspSummary: document.getElementById("histInspSummary"),
  histInspApp: document.getElementById("histInspApp"),
  histInspPid: document.getElementById("histInspPid"),
  histInspSig: document.getElementById("histInspSig"),
  histInspTime: document.getElementById("histInspTime"),
  histInspExePath: document.getElementById("histInspExePath"),
  histInspBaitPath: document.getElementById("histInspBaitPath"),
  histOpenFullBtn: document.getElementById("histOpenFullBtn"),
  histCopyPathBtn: document.getElementById("histCopyPathBtn"),
  histCopyExeBtn: document.getElementById("histCopyExeBtn"),
  histCopyShaBtn: document.getElementById("histCopyShaBtn"),
  histTrusted: document.getElementById("histTrusted"),
  histNoted: document.getElementById("histNoted"),
  heatmapGrid: document.getElementById("heatmapGrid"),
  heatmapTooltip: document.getElementById("heatmapTooltip"),
  histFeedCount: document.getElementById("histFeedCount"),
  historyFeed: document.getElementById("historyFeed"),
  histActiveDays: document.getElementById("histActiveDays"),
  histPeakDay: document.getElementById("histPeakDay"),
  histTopTarget: document.getElementById("histTopTarget"),
  histLatestVerdict: document.getElementById("histLatestVerdict"),
  baitsLayout: document.getElementById("baitsLayout"),
  baitsInspectorDrawer: document.getElementById("baitsInspectorDrawer"),
  inspectorCloseBtn: document.getElementById("inspectorCloseBtn"),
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
  if (typeof baitPath !== "string" || !baitPath.trim()) return;

  state.selectedBaitPath = baitPath;

  const enteringBaits = state.activeView !== "baits";

  state.pendingBaitOpen = enteringBaits;

  if (enteringBaits) {
    switchView("baits");
  } else {
    state.pendingBaitOpen = false;
  }

  els.baitsInspectorDrawer?.classList.add("open");

  if (state.snapshot) {
    renderSnapshot(state.snapshot);
  }

  window.requestAnimationFrame(() => {
    if (
      state.activeView !== "baits" ||
      state.selectedBaitPath !== baitPath
    ) return;

    sceneCtrl.refreshLayout();
  });
});

  window.__TRIPWIRE_SCENE_CTRL__ = sceneCtrl;

function showToast(msg, isError = false) {
  let displayMsg = msg;
  let treatAsNotice = typeof msg === "string" && /service IPC offline/i.test(msg);
  if (typeof msg === "string" && /requires Administrator|valid ipc\.token/i.test(msg)) {
    displayMsg = "Read-only session: run 'wtw install' or elevated self-repair as Administrator to persist live service toggles.";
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
      if (res && res.ok === false) {
        const ipcErr = new Error(res.error || res.detail || "Service rejected the request.");
        ipcErr.code = res.code || null;
        ipcErr.offline = Boolean(res.offline);
        ipcErr.hint = res.hint || null;
        ipcErr.payload = res;
        throw ipcErr;
      }
      return res;
    } catch (err) {
      if (payload?.op === "preview_bait") {
        const cat = extraHeaders["X-Tripwire-Preview-Cat"] || "ssh-key";
        const preview = await window.__TAURI__.core.invoke("tripwire_preview_synthetic", { category: cat });
        return preview ? { ...preview, synthetic_preview: true } : preview;
      }
      throw err;
    }
  }
  const res = await apiFetch("/api/ipc", {
    method: "POST",
    headers: extraHeaders,
    body: JSON.stringify(payload),
  });
  if (res && res.ok === false) {
    const ipcErr = new Error(res.error || res.detail || "Service rejected the request.");
    ipcErr.code = res.code || null;
    ipcErr.offline = Boolean(res.offline);
    ipcErr.hint = res.hint || null;
    ipcErr.payload = res;
    throw ipcErr;
  }
  return res;
}

function formatLatencyMs(ms) {
  const n = typeof ms === "number" ? ms : ms !== null && ms !== undefined && ms !== "" ? Number(ms) : NaN;
  return Number.isFinite(n) && n >= 0 ? `${Math.round(n)} ms` : "Not recorded";
}

function formatLatencySec(ms) {
  const n = typeof ms === "number" ? ms : ms !== null && ms !== undefined && ms !== "" ? Number(ms) : NaN;
  return Number.isFinite(n) && n >= 0 ? `+${(n / 1000).toFixed(2)}s` : "Not recorded";
}

function formatRiskScore(score) {
  const n = typeof score === "number" ? score : score !== null && score !== undefined && score !== "" ? Number(score) : NaN;
  return Number.isFinite(n) && n >= 0 ? `${Math.round(n)}/100` : "Not recorded";
}

function normalizeVerdict(verdict) {
  const raw = String(verdict || "").trim().toLowerCase();
  const isFrozen = raw === "frozen";
  const isKilled = raw === "killed" || raw === "terminated" || raw === "verified_terminated";
  const isExitedBeforeKill = raw === "exited_before_kill";
  const isPartialKill = raw === "partial_kill";
  const isKillFailed = raw === "kill_failed";
  const isRespawnDetected = raw === "respawn_detected";
  const isLetGo = raw === "let_go" || raw === "allowed" || raw === "allowed_once";
  const isTrusted = raw === "trusted";
  const isAlert = raw === "alert" || raw === "logged" || raw === "detected";
  const isWarningOutcome = isPartialKill || isKillFailed || isRespawnDetected;
  const label = isFrozen
    ? "Frozen"
    : isKilled
      ? "Verified Killed"
      : isExitedBeforeKill
        ? "Exited Before Kill"
        : isPartialKill
          ? "Partial Kill"
          : isKillFailed
            ? "Kill Failed"
            : isRespawnDetected
              ? "Respawn Detected"
              : isLetGo
                ? "Let go"
                : isTrusted
                  ? "Trusted"
                  : isAlert
                    ? "Logged"
                    : "Unknown";
  const key = isFrozen
    ? "frozen"
    : isKilled
      ? "killed"
      : isExitedBeforeKill
        ? "exited_before_kill"
        : isPartialKill
          ? "partial_kill"
          : isKillFailed
            ? "kill_failed"
            : isRespawnDetected
              ? "respawn_detected"
              : isLetGo
                ? "let_go"
                : isTrusted
                  ? "trusted"
                  : isAlert
                    ? "alert"
                    : "unknown";
  return {
    key,
    label,
    isFrozen,
    isKilled,
    isExitedBeforeKill,
    isPartialKill,
    isKillFailed,
    isRespawnDetected,
    isWarningOutcome,
    isLetGo,
    isTrusted,
    isResolved: isKilled || isExitedBeforeKill || isLetGo || isTrusted,
  };
}

function formatKillReportDetail(report) {
  if (!report || typeof report !== "object") return "";
  const st = String(report.state || "").toLowerCase();
  const killed = Number(report.killed_count ?? 0);
  const total = Number(report.total_targets ?? 0);
  const surviving = Number(report.surviving_count ?? 0);
  const exitText = report.root_exit_code !== null && report.root_exit_code !== undefined
    ? `exit ${report.root_exit_code}`
    : "exit n/a";
  const latencyText = `${Number(report.kill_latency_ms ?? 0)}ms`;
  const firstErr = Array.isArray(report.entries)
    ? (report.entries.find((e) => e && e.error)?.error || "")
    : "";
  if (st === "verified_terminated") {
    return `Verified dead (${killed}/${total} killed · ${exitText} · ${latencyText})`;
  }
  if (st === "exited_before_kill") {
    return `Exited before kill (${exitText})`;
  }
  if (st === "partial_kill") {
    return `Partial kill (${killed}/${total} killed, ${surviving} surviving${firstErr ? ` · ${firstErr}` : ""})`;
  }
  if (st === "kill_failed") {
    return `Kill failed (${surviving} surviving${firstErr ? ` · ${firstErr}` : ""})`;
  }
  if (st === "respawn_detected") {
    const rPid = report.respawn_pid ?? "?";
    const rMs = Number(report.respawn_latency_ms ?? 0);
    return `Respawn detected: PID ${rPid} relaunched after ${rMs}ms`;
  }
  return "";
}

function animateCounter(el, targetVal, suffix = "", durationMs = 260) {
  if (!el) return;
  if (el._animRaf) {
    window.cancelAnimationFrame(el._animRaf);
    el._animRaf = 0;
  }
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
    if (p < 1) {
      el._animRaf = window.requestAnimationFrame(tick);
    } else {
      el._animRaf = 0;
    }
  }
  el._animRaf = window.requestAnimationFrame(tick);
}

function syncHashForState() {
  const targetHash = state.activeView === "settings"
    ? `#settings/${state.activeSub}`
    : `#${state.activeView}`;
  if (window.location.hash !== targetHash) {
    window.location.hash = targetHash;
  }
}

function triggerShake(el) {
  if (!el || reducedMotion) return;
  el.classList.remove("shake-invalid");
  void el.offsetWidth;
  el.classList.add("shake-invalid");
}

function triggerPeakEndPulse(el) {
  if (!el || reducedMotion) return;
  el.classList.remove("peak-end-pulse");
  void el.offsetWidth;
  el.classList.add("peak-end-pulse");
}

async function withBusyButton(btn, busyText, fn) {
  if (!btn) return fn();
  if (btn.disabled) return undefined;
  const orig = btn.textContent;
  btn.disabled = true;
  if (busyText) btn.textContent = busyText;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    if (busyText) btn.textContent = orig;
  }
}

let activeViewTransition = null;
let c1ViewRevision = 0;

function switchView(viewName, syncHash = true) {
  const c1Revision = ++c1ViewRevision;

  if (viewName !== "baits") {
    state.pendingBaitOpen = false;
  }
  if (viewName !== "home") {
    state.cancelSafeTestUi?.();
  }

  const sameView = state.activeView === viewName;
  state.activeView = viewName;
  const applyDom = () => {
    if (
      c1Revision !== c1ViewRevision ||
      state.activeView !== viewName
    ) return;


    for (const b of document.querySelectorAll(".rail-btn")) {
      b.classList.toggle(
        "active",
        b.dataset.view === viewName || (viewName === "incident" && b.dataset.view === "history")
      );
    }
    for (const v of document.querySelectorAll(".view")) {
      v.classList.toggle("active", v.id === `view-${viewName}`);
    }
    document.body.dataset.view = viewName;
    if (viewName !== "home" && els.safeTestProgressPanel && els.homeSparklinePanel) {
      els.safeTestProgressPanel.classList.add("hidden");
      els.homeSparklinePanel.classList.remove("hidden");
    }
    if (viewName === "baits" && !sameView) {
      if (state.pendingBaitOpen) {
        els.baitsInspectorDrawer?.classList.add("open");
        state.pendingBaitOpen = false;
      } else {
        els.baitsInspectorDrawer?.classList.remove("open");
      }
    } else if (viewName === "baits" && state.pendingBaitOpen) {
      els.baitsInspectorDrawer?.classList.add("open");
      state.pendingBaitOpen = false;
    }
    sceneCtrl.setViewMode(viewName);
    if (syncHash) syncHashForState();
    if (viewName === "home" || viewName === "baits") {
      window.requestAnimationFrame(() => sceneCtrl.refreshLayout());
    }
    lenis.scrollTo(0, { immediate: true });
    if (mainScrollEl) mainScrollEl.scrollTop = 0;
    window.scrollTo(0, 0);
    lenis.resize();
  };

  if (!sameView && !reducedMotion && typeof document.startViewTransition === "function") {
    try {
      if (activeViewTransition && typeof activeViewTransition.skipTransition === "function") {
        activeViewTransition.skipTransition();
      }
      const vt = document.startViewTransition(applyDom);
      activeViewTransition = vt;
      vt.updateCallbackDone?.catch(() => {});
      vt.ready?.catch(() => {});
      vt.finished?.catch(() => {}).finally(() => {
        if (activeViewTransition === vt) activeViewTransition = null;
      });
      return;
    } catch {
      // Fallback to immediate DOM switch
    }
  }
  applyDom();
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
    if (parts[0] === "incident") {
      if (els.viewIncident?.dataset.safeTest === "true" && state.activeView === "incident") {
        return;
      }
      if (!state.selectedIncident) {
        const list = Array.isArray(state.snapshot?.alerts) ? state.snapshot.alerts : [];
        if (list.length > 0) {
          openIncidentDetail(list[list.length - 1]);
          return;
        }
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

function formatBaitTitle(entry, labelCounts) {
  const rawPath = String(entry?.file_path || entry?.path || "");
  const fileName = rawPath.split(/[\\/]/).pop() || "";
  const baseLabel = String(entry?.display_label || "").trim();
  const cat = String(entry?.category || "").toLowerCase();
  if (cat.startsWith("browser-") || baseLabel.toLowerCase().endsWith(" profile")) {
    const brand = baseLabel
      ? baseLabel.replace(/\s+profile$/i, "")
      : cat.replace(/^browser-/, "").replace(/^./, (c) => c.toUpperCase());
    return fileName ? `${brand} — ${fileName}` : baseLabel || "Browser bait";
  }
  if (
    baseLabel
    && fileName
    && labelCounts
    && (labelCounts.get(baseLabel) || 0) > 1
    && !baseLabel.toLowerCase().includes(fileName.toLowerCase())
  ) {
    return `${baseLabel} — ${fileName}`;
  }
  return baseLabel || fileName || rawPath;
}

function renderBreakablePath(el, pathStr) {
  if (!el) return;
  const str = String(pathStr ?? "—");
  if (el.dataset.pathVal === str) return;
  el.dataset.pathVal = str;
  const parts = str.split("\\");
  if (parts.length <= 1) {
    el.textContent = str;
    return;
  }
  const frag = document.createDocumentFragment();
  parts.forEach((seg, idx) => {
    if (idx > 0) {
      frag.appendChild(document.createTextNode("\\"));
      frag.appendChild(document.createElement("wbr"));
    }
    if (seg) frag.appendChild(document.createTextNode(seg));
  });
  el.replaceChildren(frag);
}

function updateTrustSelectedButton() {
  const count = state.selectedSeenPaths.size;
  setText(els.trustSelectedBtn, `Trust these ${count}`);
  if (els.trustSelectedBtn) {
    els.trustSelectedBtn.disabled = count === 0;
  }
}

function getProcessSha256(proc) {
  if (!proc || typeof proc !== "object") return "";
  const sha = proc.exe_sha256 || proc.sha256 || "";
  return typeof sha === "string" ? sha : String(sha || "");
}

function shortEventId(rawId) {
  const clean = String(rawId || "").replace(/-/g, "");
  return clean.length > 12 ? clean.slice(-12) : clean;
}

function formatDayKey(rawTs) {
  if (rawTs === null || rawTs === undefined || rawTs === "") return "Recent";
  const ms = typeof rawTs === "number" ? rawTs * 1000 : new Date(rawTs).getTime();
  if (!Number.isFinite(ms)) return "Recent";
  const d = new Date(ms);
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${mm}-${dd}`;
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
  document.documentElement.setAttribute("data-theme", mode);
  setClass(els.modeNormalBtn, "active", mode === "normal");
  setClass(els.modeCyberpunkBtn, "active", mode === "cyberpunk");

  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute("content", pal.bg);

  const root = document.documentElement.style;
  root.setProperty("--bg", pal.bg);
  root.setProperty("--bg-2", pal.bg2);
  root.setProperty("--rail", pal.rail || "#0B0B0E");
  root.setProperty("--surface", pal.surface);
  root.setProperty("--surface-raised", pal.surfaceRaised || pal.surfaceElevated);
  root.setProperty("--surface-elevated", pal.surfaceElevated);
  root.setProperty("--border", pal.border);
  root.setProperty("--border-subtle", pal.borderSubtle);
  root.setProperty("--border-strong", pal.borderStrong);
  root.setProperty("--text", pal.text);
  root.setProperty("--text-muted", pal.textMuted);
  root.setProperty("--text-faint", pal.textFaint || "#71717A");
  root.setProperty("--accent", pal.accent);
  root.setProperty("--accent-hover", pal.accentHover || pal.btnPrimaryHover);
  root.setProperty("--accent-soft", pal.accentSoft || "rgba(212, 175, 106, 0.14)");
  root.setProperty("--accent-secondary", pal.accentSecondary || pal.cyan);
  root.setProperty("--accent-secondary-bright", pal.accentSecondaryBright || pal.accentBright || pal.cyan);
  root.setProperty("--on-accent", pal.onAccent || pal.accentInk);
  root.setProperty("--frost", pal.frost || "#7DD3FC");
  root.setProperty("--frost-surface", pal.frostSurface || "#0F1B29");
  root.setProperty("--accent-bright", pal.accentBright);
  root.setProperty("--accent-ink", pal.accentInk);
  root.setProperty("--cyan", pal.cyan);
  root.setProperty("--magenta", pal.magenta);
  root.setProperty("--btn-primary-bg", pal.btnPrimaryBg);
  root.setProperty("--btn-primary-fg", pal.btnPrimaryFg);
  root.setProperty("--btn-primary-hover", pal.btnPrimaryHover);
  root.setProperty("--warn", pal.warn);
  root.setProperty("--danger", pal.danger);
  root.setProperty("--danger-soft", pal.dangerSoft || "rgba(255, 93, 115, 0.14)");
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
      summary: "Checks app identity before automatically freezing bait readers.",
    },
    strict: {
      idx: 2,
      label: "Strict",
      summary: "Freezes the process tree, cuts outbound network, and raises a foreground report.",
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
els.homeTierControl.classList.toggle("custom-tier", key === "custom");
  }
  setText(els.homeTierSummary, cfg.summary);
  setText(els.homeTierBadge, key === "custom" ? "Custom" : cfg.label);
  els.homeTierBadge?.classList.toggle("hidden", key !== "custom");
  els.homeTierControl?.setAttribute("aria-label", `Protection level: ${cfg.label}`);
  for (const btn of document.querySelectorAll("[data-tier]")) {
    const match = btn.dataset.tier === key;
    setClass(btn, "active", match);
    if (btn.getAttribute("role") === "radio") {
      btn.setAttribute("aria-checked", match ? "true" : "false");
    }
  }
}

function formatMb(bytes) {
  if (!bytes || bytes <= 0) return "—";
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

let lastDaily30d = [];
let sparkResizeTimer = null;
let sparkResizeObserver = null;

function ensureSparklineResizeObserver() {
  if (sparkResizeObserver || typeof ResizeObserver === "undefined") return;
  const wrap = els.sparklineWrap || els.sparklineSvg?.parentElement;
  if (!wrap) return;
  sparkResizeObserver = new ResizeObserver(() => {
    if (sparkResizeTimer) clearTimeout(sparkResizeTimer);
    sparkResizeTimer = setTimeout(() => {
      sparkResizeTimer = null;
      if (lastDaily30d.length > 0) {
        renderSparkline(lastDaily30d);
      }
    }, 80);
  });
  sparkResizeObserver.observe(wrap);
}

function renderSparkline(daily30d) {
  const points = daily30d && daily30d.length ? daily30d : [];
  lastDaily30d = points;
  ensureSparklineResizeObserver();

  const svg = els.sparklineSvg;
  const wrap = els.sparklineWrap || svg.parentElement;
  const rawW = (wrap && wrap.clientWidth) || svg.clientWidth || 960;
  const rawH = (wrap && wrap.clientHeight) || svg.clientHeight || 72;
  const w = Math.max(120, Math.round(rawW));
  const h = Math.max(48, Math.round(rawH));

  const sparkKey = `${w}x${h}|` + points.map((p) => `${p.date}:${p.harmless}:${p.caught}`).join("|");
  if (renderCache.sparkKey === sparkKey) return;
  renderCache.sparkKey = sparkKey;

  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.replaceChildren();

  const totalTouches = points.reduce((acc, p) => acc + p.harmless + p.caught, 0);
  const peakVal = points.reduce((mx, p) => Math.max(mx, p.harmless + p.caught), 0);
  if (els.sparklineSummary) {
    els.sparklineSummary.textContent = `${totalTouches} ${totalTouches === 1 ? "touch" : "touches"} · Peak ${peakVal}`;
  }

  if (points.length === 0) return;

  const padX = 8;
  const padTop = 8;
  const padBottom = 8;
  const baseY = h - padBottom;
  const chartH = Math.max(12, baseY - padTop);
  const maxVal = Math.max(2, peakVal);
  const stepX = (w - padX * 2) / Math.max(1, points.length - 1);

  const pathCoords = points.map((p, idx) => {
    const x = padX + idx * stepX;
    const total = p.harmless + p.caught;
    const y = baseY - (total / maxVal) * chartH;
    return { x, y, total, p };
  });

  const ns = "http://www.w3.org/2000/svg";
  // Smooth monotone cubic-bezier spline (no overshoot below zero baseline)
  let lineD = `M ${pathCoords[0].x.toFixed(1)} ${pathCoords[0].y.toFixed(1)}`;
  if (pathCoords.length === 2) {
    lineD += ` L ${pathCoords[1].x.toFixed(1)} ${pathCoords[1].y.toFixed(1)}`;
  } else if (pathCoords.length > 2) {
    const n = pathCoords.length;
    const d = new Array(n - 1);
    const m = new Array(n);
    for (let i = 0; i < n - 1; i += 1) {
      const dx = Math.max(0.001, pathCoords[i + 1].x - pathCoords[i].x);
      d[i] = (pathCoords[i + 1].y - pathCoords[i].y) / dx;
    }
    m[0] = d[0];
    m[n - 1] = d[n - 2];
    for (let i = 1; i < n - 1; i += 1) {
      m[i] = d[i - 1] * d[i] <= 0 ? 0 : (d[i - 1] + d[i]) * 0.5;
    }
    for (let i = 0; i < n - 1; i += 1) {
      if (Math.abs(d[i]) < 1e-6) {
        m[i] = 0;
        m[i + 1] = 0;
      } else {
        const a = m[i] / d[i];
        const b = m[i + 1] / d[i];
        const s = a * a + b * b;
        if (s > 9) {
          const t = 3 / Math.sqrt(s);
          m[i] = t * a * d[i];
          m[i + 1] = t * b * d[i];
        }
      }
      const dx = pathCoords[i + 1].x - pathCoords[i].x;
      const c1x = pathCoords[i].x + dx / 3;
      const c1y = Math.max(padTop, Math.min(baseY, pathCoords[i].y + (m[i] * dx) / 3));
      const c2x = pathCoords[i + 1].x - dx / 3;
      const c2y = Math.max(padTop, Math.min(baseY, pathCoords[i + 1].y - (m[i + 1] * dx) / 3));
      lineD += ` C ${c1x.toFixed(1)} ${c1y.toFixed(1)}, ${c2x.toFixed(1)} ${c2y.toFixed(1)}, ${pathCoords[i + 1].x.toFixed(1)} ${pathCoords[i + 1].y.toFixed(1)}`;
    }
  }
  const areaD = `${lineD} L ${(w - padX)} ${baseY} L ${padX} ${baseY} Z`;

  const defs = document.createElementNS(ns, "defs");
  const grad = document.createElementNS(ns, "linearGradient");
  grad.setAttribute("id", "sparklineAreaGrad");
  grad.setAttribute("x1", "0");
  grad.setAttribute("y1", "0");
  grad.setAttribute("x2", "0");
  grad.setAttribute("y2", "1");
  const stopTop = document.createElementNS(ns, "stop");
  stopTop.setAttribute("offset", "0%");
  stopTop.setAttribute("stop-color", "var(--accent)");
  stopTop.setAttribute("stop-opacity", "0.14");
  const stopBot = document.createElementNS(ns, "stop");
  stopBot.setAttribute("offset", "100%");
  stopBot.setAttribute("stop-color", "var(--accent)");
  stopBot.setAttribute("stop-opacity", "0");
  grad.append(stopTop, stopBot);
  defs.appendChild(grad);

  const gridGroup = document.createElementNS(ns, "g");
  gridGroup.setAttribute("aria-hidden", "true");
  for (const frac of [0, 0.5]) {
    const gy = Math.round(padTop + frac * chartH) + 0.5;
    const gl = document.createElementNS(ns, "line");
    gl.setAttribute("x1", String(padX));
    gl.setAttribute("x2", String(w - padX));
    gl.setAttribute("y1", String(gy));
    gl.setAttribute("y2", String(gy));
    gl.setAttribute("stroke", "var(--border)");
    gl.setAttribute("stroke-opacity", "0.55");
    gl.setAttribute("stroke-width", "1");
    gl.setAttribute("stroke-dasharray", "3 5");
    gridGroup.appendChild(gl);
  }

  const area = document.createElementNS(ns, "path");
  area.setAttribute("d", areaD);
  area.setAttribute("fill", "url(#sparklineAreaGrad)");

  const line = document.createElementNS(ns, "path");
  line.setAttribute("d", lineD);
  line.setAttribute("fill", "none");
  line.setAttribute("stroke", "var(--accent)");
  line.setAttribute("stroke-width", "1.5");
  line.setAttribute("stroke-linejoin", "round");
  line.setAttribute("stroke-linecap", "round");
  line.setAttribute("shape-rendering", "geometricPrecision");

  svg.append(defs, gridGroup, area, line);

  // Only draw visible circular markers on non-zero days; keep full 30-day hover hit targets.
  for (const c of pathCoords) {
    if (c.total > 0) {
      const circle = document.createElementNS(ns, "circle");
      circle.setAttribute("cx", c.x.toFixed(1));
      circle.setAttribute("cy", c.y.toFixed(1));
      circle.setAttribute("r", c.p.caught > 0 ? "3.5" : "3.2");
      circle.setAttribute("fill", c.p.caught > 0 ? "var(--danger)" : "var(--accent)");
      circle.setAttribute("pointer-events", "none");
      svg.appendChild(circle);
    }

    const hitW = Math.max(8, stepX);
    const hit = document.createElementNS(ns, "rect");
    hit.setAttribute("x", Math.max(0, c.x - hitW * 0.5).toFixed(1));
    hit.setAttribute("y", "0");
    hit.setAttribute("width", hitW.toFixed(1));
    hit.setAttribute("height", String(h));
    hit.setAttribute("fill", "transparent");
    hit.addEventListener("mouseenter", () => {
      els.sparklineTooltip.textContent = `${c.p.date}: ${c.p.harmless} harmless, ${c.p.caught} caught`;
      els.sparklineTooltip.classList.add("visible");
    });
    hit.addEventListener("mouseleave", () => {
      els.sparklineTooltip.classList.remove("visible");
    });
    svg.appendChild(hit);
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
  const trayState = check.scheduled_task_installed
    ? `ONLOGON (${check.tray_task_schedule || "--tray"})`
    : "Not scheduled — run Self-repair";
  setText(els.upkeepServiceState, svcState);
  setText(els.upkeepTrayTaskState, trayState);
}

function renderSelfRepairState(check) {
  state.lastSelfCheck = check || null;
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
    check.detail || "Run 1-click self-repair or execute `wtw install` as Administrator."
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
  const vInfo = normalizeVerdict(alert.verdict);
  const isFrozen = vInfo.isFrozen;
  const isKilled = vInfo.isKilled;
  const isExitedBeforeKill = vInfo.isExitedBeforeKill;
  const isWarningOutcome = vInfo.isWarningOutcome;
  const isLetGo = vInfo.isLetGo;
  const isTrusted = vInfo.isTrusted || Boolean(alert.trusted);
  const netCut = Boolean(alert.network_cut);
  const sev = String(alert.threat?.severity || "alert").toUpperCase();
  const killDetail = formatKillReportDetail(alert.kill_report);

  setText(els.incidentModalSeverity, `${sev} CONTAINMENT ALERT`);
  setText(
    els.incidentModalTitle,
    isKilled
      ? `${procName} Verified Terminated`
      : isExitedBeforeKill
        ? `${procName} Exited Before Kill`
        : vInfo.isRespawnDetected
          ? `${procName} Respawned`
          : vInfo.isPartialKill
            ? `${procName} Partial Kill`
            : vInfo.isKillFailed
              ? `${procName} Kill Failed`
              : isTrusted
                ? `${procName} Trusted`
                : isFrozen
                  ? `${procName} Frozen`
                  : `Decoy Triggered: ${procName}`
  );
  setText(
    els.incidentModalFreezeBadge,
    isKilled
      ? "VERIFIED KILLED"
      : isExitedBeforeKill
        ? "EXITED BEFORE KILL"
        : vInfo.isRespawnDetected
          ? "RESPAWN DETECTED"
          : vInfo.isPartialKill
            ? "PARTIAL KILL"
            : vInfo.isKillFailed
              ? "KILL FAILED"
              : isTrusted
                ? "TRUSTED"
                : isFrozen
                  ? "FROZEN"
                  : isLetGo
                    ? "ALLOWED ONCE"
                    : "ALERT"
  );
  setClass(els.incidentModalFreezeBadge, "frozen", isFrozen);
  setClass(els.incidentModalFreezeBadge, "killed", isKilled);
  setClass(els.incidentModalFreezeBadge, "trusted", isTrusted || isLetGo);
  setClass(els.incidentModalFreezeBadge, "warn-outcome", isWarningOutcome || isExitedBeforeKill);
  setText(els.incidentModalNetBadge, alert.network_cut === true ? "NETWORK CUT (WFP)" : alert.network_cut === false ? "NO BLOCK REPORTED" : "NETWORK UNKNOWN");
  setClass(els.incidentModalNetBadge, "netcut", netCut);
  setText(
    els.incidentModalLatency,
    killDetail
      ? `Detected in ${formatLatencyMs(alert.detection_latency_ms)} · ${killDetail}`
      : `Detected in ${formatLatencyMs(alert.detection_latency_ms)}`
  );
  setText(els.incidentModalProc, procName);
  setText(els.incidentModalPid, `PID ${p.pid || 0} · ${p.create_time_utc || "Start time not recorded"}`);
  const incidentModalSha = getProcessSha256(p);
  const sigText = `${p.signature_status || "Unverified"}${incidentModalSha ? ` · ${incidentModalSha}` : ""}`;
  setText(document.getElementById("incidentModalSigSha"), sigText);
  setText(els.incidentModalExePath, procPath);
  setText(els.incidentModalBaitPath, alert.decoy_path || "—");

  els.modalKillProcessBtn.disabled = state.modalBusy || isKilled || isExitedBeforeKill;
  setText(
    els.modalKillProcessBtn,
    isKilled
      ? "✓ Verified Terminated"
      : isExitedBeforeKill
        ? "Already Exited"
        : isWarningOutcome
          ? "Retry Kill Process Tree"
          : "Kill Process Tree"
  );
  els.modalKeepFrozenBtn.disabled = state.modalBusy || isKilled || isExitedBeforeKill || isLetGo || isTrusted;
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
  if (els.viewIncident) delete els.viewIncident.dataset.safeTest;
  setText(els.incidentChecklistTitle, "Do these now");
  els.realIncidentActionGroup?.classList.remove("hidden");
  els.safeTestActionGroup?.classList.add("hidden");
  els.safeTestTimelineWrap?.classList.add("hidden");
  const p = alert.process || {};
  const procPath = p.verified_exe_path || p.event_process_name || "Unknown process";
  const procName = procPath.split("\\").pop() || procPath;
  const riskLabel = formatRiskScore(alert.threat?.risk_score);
  const ttps = alert.threat?.matched_ttps?.length ? alert.threat.matched_ttps.join(", ") : "Not recorded";
  const vInfo = normalizeVerdict(alert.verdict);
  const isKilled = vInfo.isKilled;
  const isLetGo = vInfo.isLetGo;
  const isFrozen = vInfo.isFrozen;
  const isResolved = vInfo.isResolved;
  const killDetail = formatKillReportDetail(alert.kill_report);

  const badgeText = isKilled
    ? "Verified Killed"
    : vInfo.isExitedBeforeKill
      ? "Exited Before Kill"
      : vInfo.isRespawnDetected
        ? "Respawn Detected"
        : vInfo.isPartialKill
          ? "Partial Kill"
          : vInfo.isKillFailed
            ? "Kill Failed"
            : isLetGo
              ? "Let go"
              : vInfo.isTrusted
                ? "Trusted"
                : isFrozen
                  ? (alert.network_cut ? "Frozen + Offline" : "Frozen")
                  : alert.network_cut
                    ? "Network Cut"
                    : alert.threat?.severity
                      ? `${vInfo.label} (${alert.threat.severity})`
                      : vInfo.label;

  els.incidentBadge.textContent = badgeText;
  els.incidentTitle.textContent = isKilled
    ? "Process verified terminated."
    : vInfo.isExitedBeforeKill
      ? "Exited before kill."
      : vInfo.isRespawnDetected
        ? "Respawn detected after kill."
        : vInfo.isPartialKill
          ? "Partial kill — process still active."
          : vInfo.isKillFailed
            ? "Kill failed — process still active."
            : isLetGo
              ? "Let go."
              : vInfo.isTrusted
                ? "Trusted."
                : isFrozen
                  ? "Caught and frozen."
                  : "Logged.";
  els.incidentSummary.textContent = alert.summary || `${procName} touched ${alert.decoy_path}.`;
  els.incidentLatencyBadge.textContent = formatLatencySec(alert.detection_latency_ms);

  const showOutcomeNote = isResolved || vInfo.isWarningOutcome || Boolean(killDetail);
  els.incidentPeakEndNote.classList.toggle("hidden", !showOutcomeNote);

  if (showOutcomeNote) {
    els.incidentPeakEndTitle.textContent = vInfo.isWarningOutcome ? "Action required — live verification" : "Verified outcome";

    const networkState = alert.network_cut === true
      ? "Network isolation is still active."
      : alert.network_cut === false
        ? "No network isolation active in this record."
        : "Network isolation status not recorded.";

    els.incidentPeakEndDetail.textContent = killDetail
      ? `${procName}: ${killDetail}. ${networkState}`
      : `${procName}: ${vInfo.label}. ${networkState}`;
  }

els.incidentProcName.textContent = procName;
  if (riskLabel === "Not recorded") {
    setText(els.incidentRiskBadge, "Not recorded");
  } else {
    animateCounter(els.incidentRiskBadge, alert.threat.risk_score, "/100");
  }
  els.incidentProcPath.textContent = procPath;
  els.incidentDecoyPath.textContent = alert.decoy_path;
  els.incidentPidInfo.textContent = `PID ${p.pid || 0} · ${p.create_time_utc || "Start time not recorded"}${p.pid_reused ? " (PID reused)" : ""}`;
  const parentName = p.parent_name || (p.parent_exe_path ? p.parent_exe_path.split("\\").pop() : null);
  els.incidentParentInfo.textContent = p.parent_pid
    ? `${parentName || "parent"} (PID ${p.parent_pid})${p.parent_exe_path ? ` · ${p.parent_exe_path}` : ""}`
    : "Not recorded";
  els.incidentCmdLine.textContent = p.command_line || "Not recorded";
  els.incidentSignature.textContent = p.signature_status || "unverified";
  const incidentSha256 = getProcessSha256(p);
  els.incidentSha256.textContent = incidentSha256 || "Unavailable";
  els.copyShaBtn.disabled = !incidentSha256;
  els.checkVtBtn.disabled = !incidentSha256;
  els.incidentTtps.textContent = ttps;
  els.incidentPlainText.textContent = alert.summary || "No additional incident summary was recorded.";
  els.incidentRawReport.textContent = JSON.stringify(alert, null, 2);
  els.incidentRawReport.classList.add("hidden");

  els.incidentTimelineMeta.textContent =
  alert.event_id != null
    ? `Event ${alert.event_id} · ${alert.category || "Category not recorded"}`
    : (alert.category || "Event ID not recorded");

els.incidentTimeline.replaceChildren();

const steps = Array.isArray(alert.timeline)
  ? alert.timeline
  : [];

if (steps.length === 0) {
  const empty = document.createElement("span");
  empty.className = "muted";
  empty.textContent = "Timeline not recorded.";
  els.incidentTimeline.appendChild(empty);
}

steps.forEach((s, idx) => {
    const chip = document.createElement("div");
    chip.className = "timeline-step mono";
    chip.style.setProperty("--stagger-idx", String(idx));
    chip.textContent = Number.isFinite(s.offset_ms) ? `+${s.offset_ms} ms · ${s.label || "Recorded event"}` : (s.label || "Recorded event");
    els.incidentTimeline.appendChild(chip);
  });

  const checklistItems = [
    isFrozen ? "Keep process frozen until executable origin is verified." : "Confirm whether this process was launched by you.",
    incidentSha256 ? `Verify SHA-256 (${incidentSha256.slice(0, 12)}…) on VirusTotal.` : "Locate and hash the binary before re-running.",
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
    li.textContent = "No indicators recorded.";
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
    : [];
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

  const expectedBaits = st.sacl_expected_count ?? decoys.length;
  const verifiedBaits = st.sacl_verified_count ?? 0;
  const hasRealBaits = expectedBaits > 0 && (decoys.length > 0 || items.some((d) => d.planted && d.armed));
  const baitSource = hasRealBaits ? (items.length ? items : decoys) : [];
  const decoysKey = JSON.stringify({
    b: baitSource.map((d) => [d.path, d.category, d.display_label]),
    m: Array.from(missingSet).toSorted(),
    s: state.selectedBaitPath || "",
  });
  let decoysChanged = false;
  if (renderCache.decoysKey !== decoysKey) {
    renderCache.decoysKey = decoysKey;
    decoysChanged = true;
    sceneCtrl.setDecoys(baitSource, missingSet, state.selectedBaitPath);
  }

  const serviceOffline = snap.service_offline === true;
const serviceEvidence =
  Number(st.monitor_pid) > 0 || st.service_running === true;

const serviceKnown =
  !serviceOffline && serviceEvidence;

const armed =
  serviceKnown && st.overall === "ARMED";

const serviceText = serviceOffline
  ? "Offline"
  : serviceKnown
    ? "Active"
    : "Checking";

setText(els.sidebarWsState, serviceText);

els.sidebarWsState.title = serviceOffline
  ? "Monitoring service is unavailable"
  : serviceKnown
    ? "Monitoring service reported by snapshot"
    : "Waiting for monitoring service evidence";

setClass(els.sidebarWsState, "offline", serviceOffline);
setClass(els.homeStatusLine, "degraded", serviceOffline || (serviceKnown && !armed));

setText(
  els.homeStatusLabel,
  serviceOffline
    ? "OFFLINE"
    : serviceKnown
      ? (st.overall || "CHECKING")
      : "CHECKING"
);

setText(
  els.homeTitle,
  serviceOffline
    ? "Service offline"
    : !serviceKnown
      ? "Checking protection"
      : armed
        ? (cfg.protection_tier === "alert_only" ? "Monitoring" : "Protected")
        : "Needs attention"
);

const lastCatchRaw = alerts.length ? alerts[alerts.length - 1].timestamp_utc : "none";
  const lastCatchFmt = lastCatchRaw === "none" ? "none" : formatHumanTime(lastCatchRaw);
  setText(els.homeSubtitle, `${verifiedBaits}/${expectedBaits} baits armed · Last catch: ${lastCatchFmt}`);
  setText(
    els.homeLearningLine,
    snap.learning_days_remaining > 0 ? `${snap.learning_days_remaining}d left` : "Off"
  );
  animateCounter(els.homeCaughtChip, snap.alerts_count || 0, "");
  animateCounter(els.homeTrustedChip, snap.trusted_count || 0, "");
  setText(els.homeRamChip, formatMb(snap.agent_metrics?.private_bytes));

  updateDialVisual(state.userTierOverride || cfg.protection_tier || "alert_only");

  setText(els.homeBaitsMeterLabel, `${verifiedBaits}/${expectedBaits} armed`);
  if (els.homeBaitsTileCount) {
    setText(els.homeBaitsTileCount, `${verifiedBaits} armed`);
  }
  const baitsBarRatio = expectedBaits > 0 ? Math.max(0, Math.min(1, verifiedBaits / expectedBaits)) : 0;
  const ratioStr = baitsBarRatio.toFixed(3);
  if (renderCache.baitsRatioKey !== ratioStr) {
    renderCache.baitsRatioKey = ratioStr;
    els.homeBaitsBar.style.setProperty("--baits-ratio", ratioStr);
  }
  const clipOn = Boolean(cfg.clipboard_bait_enabled);
  setClass(els.homeClipToggle, "active", clipOn);
  els.homeClipToggle?.setAttribute("aria-pressed", clipOn ? "true" : "false");
  const serviceReachable = serviceKnown;
  setText(els.homeClipState, serviceOffline ? "Offline" : !serviceReachable ? "Checking" : clipOn ? "Enabled" : "Off");
  const minerOn = Boolean(cfg.miner_trap_enabled);
  setClass(els.homeMinerToggle, "active", minerOn);
  els.homeMinerToggle?.setAttribute("aria-pressed", minerOn ? "true" : "false");
  const minerListening = Boolean(snap.miner_trap_addr);
  setText(
    els.homeMinerState,
    !serviceReachable
      ? "Offline"
      : !minerOn
        ? "Off"
        : minerListening
          ? "Active"
          : "Unavailable"
  );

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
    const svgNs = "http://www.w3.org/2000/svg";
    for (const d of days) {
      const cell = document.createElement("div");
      cell.className = "heat-cell";
      if (d.caught > 0) {
        cell.classList.add("caught", "ice-tile");
        const ico = document.createElementNS(svgNs, "svg");
        ico.setAttribute("class", "heat-ice-svg");
        ico.setAttribute("viewBox", "0 0 16 16");
        ico.setAttribute("aria-hidden", "true");
        const path = document.createElementNS(svgNs, "path");
        path.setAttribute("d", "M8 1.8v12.4M2.6 5l10.8 6M13.4 5L2.6 11M6.4 3.2L8 4.8l1.6-1.6M6.4 12.8L8 11.2l1.6 1.6");
        ico.appendChild(path);
        cell.appendChild(ico);
      } else if (d.notice > 0) {
        cell.classList.add("notice");
      } else if (d.harmless > 0 || d.trusted > 0) {
        cell.classList.add("harmless");
      }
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

  const activeDaysCount = days.filter((d) => (d.caught + d.notice + d.harmless + d.trusted) > 0).length;
  setText(els.histActiveDays, `${activeDaysCount} / ${days.length || 84}`);
  let peakDay = null;
  let peakTotal = 0;
  for (const d of days) {
    const tot = (d.caught || 0) + (d.notice || 0) + (d.harmless || 0) + (d.trusted || 0);
    if (tot > peakTotal) {
      peakTotal = tot;
      peakDay = d;
    }
  }
  setText(els.histPeakDay, peakDay ? `${peakDay.date} (${peakTotal})` : "None");
  const targetCounts = new Map();
  for (const a of alerts) {
    const key = a.category || (String(a.decoy_path || "").split(/[\\/]/).pop()) || "decoy";
    targetCounts.set(key, (targetCounts.get(key) || 0) + 1);
  }
  let topTarget = "None";
  let topTargetCount = 0;
  for (const [k, cnt] of targetCounts.entries()) {
    if (cnt > topTargetCount) {
      topTargetCount = cnt;
      topTarget = `${k} (${cnt})`;
    }
  }
  setText(els.histTopTarget, topTarget);
  const latestAlert = alerts.length > 0 ? alerts[alerts.length - 1] : null;
  if (latestAlert) {
    const verdictLabel = latestAlert.verdict === "let_go"
      ? "Let go"
      : (latestAlert.verdict ? String(latestAlert.verdict).replace(/^./, (c) => c.toUpperCase()) : "Caught");
    setText(els.histLatestVerdict, `${verdictLabel} · ${formatHumanTime(latestAlert.timestamp_utc)}`);
  } else {
    setText(els.histLatestVerdict, "All quiet");
  }

  const feedAlerts = alerts.toReversed();
  const feedTrusted = trusted.toReversed();
  const histQuery = (state.histSearch || "").trim().toLowerCase();
  const histFilter = state.histFilter || "all";

  const matchesQuery = (text) => !histQuery || String(text || "").toLowerCase().includes(histQuery);
  const filteredAlerts = feedAlerts.filter((a) => {
    const verdict = a.verdict === "let_go" ? "let_go" : "caught";
    if (histFilter !== "all" && histFilter !== verdict) return false;
    return matchesQuery(`${a.decoy_path} ${a.summary || ""} ${a.process?.verified_exe_path || ""} ${a.process?.event_process_name || ""} ${a.category || ""}`);
  });
  const filteredTrusted = feedTrusted.filter((t) => {
    if (histFilter !== "all" && histFilter !== "trusted") return false;
    return matchesQuery(`${t.process_name} ${t.decoy_path} ${t.rule || ""}`);
  });
  setText(els.histFeedCount, `${filteredAlerts.length + filteredTrusted.length} items`);
  if (els.histClearFiltersBtn) {
    setClass(els.histClearFiltersBtn, "hidden", !histQuery && histFilter === "all");
  }

  const combinedItems = [
    ...filteredAlerts.map((a) => ({ kind: "alert", ts: a.timestamp_utc || "", id: a.alert_id || `${a.decoy_path || "decoy"}:${a.timestamp_utc || "unknown-time"}`, data: a })),
    ...filteredTrusted.map((t) => ({ kind: "trusted", ts: t.timestamp_utc || "", id: `${t.timestamp_utc}:${t.process_name}`, data: t })),
  ].sort((x, y) => String(y.ts).localeCompare(String(x.ts)));
  state.latestCombinedItems = combinedItems;

  const feedKey = JSON.stringify({
    q: histQuery,
    f: histFilter,
    sel: state.histSelectedId || "",
    items: combinedItems.map((i) => [i.kind, i.id, i.ts, i.data.verdict, i.data.network_cut, i.data.category, i.data.decoy_path, i.data.summary, i.data.process_name, i.data.rule, i.data.process?.pid, i.data.process?.verified_exe_path, i.data.process?.event_process_name, i.data.process?.signature_status, getProcessSha256(i.data.process)]),
  });
  if (renderCache.feedKey !== feedKey) {
    renderCache.feedKey = feedKey;
    els.historyFeed.replaceChildren();
    if (combinedItems.length === 0) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = (histQuery || histFilter !== "all")
        ? "No events match your current search or filter."
        : "No decoy catches or trusted touches logged yet.";
      els.historyFeed.appendChild(empty);
    } else {
      let lastDateLabel = "";
      for (const entry of combinedItems) {
        const dayKey = formatDayKey(entry.ts);
        if (dayKey !== lastDateLabel) {
          lastDateLabel = dayKey;
          const lbl = document.createElement("div");
          lbl.className = "hist-date-group-label mono";
          lbl.textContent = dayKey;
          els.historyFeed.appendChild(lbl);
        }
        const shortBase = (p) => String(p || "").split(/[\\/]/).filter(Boolean).pop() || "";
        const shortParent = (p) => {
          const parts = String(p || "").split(/[\\/]/).filter(Boolean);
          if (parts.length <= 2) return parts.join(" / ");
          return parts.slice(Math.max(0, parts.length - 4), -1).join(" / ");
        };
        const friendlyBaitLabel = (rawPath, cat) => {
          const low = String(rawPath || "").toLowerCase();
          if (cat === "cloud-creds" || low.includes("aws")) return "AWS credentials";
          if (cat === "env-secrets" || low.includes(".env")) return "Production .env";
          if (cat === "ssh-key" || low.includes("id_ed25519") || low.includes("id_rsa")) return "SSH private key";
          if (cat === "wallet-notes" || low.includes("wallet")) return "Wallet recovery";
          if (cat === "browser-chrome" && low.includes("login data")) return "Chrome · Login Data";
          if (cat === "browser-chrome" && low.includes("cookies")) return "Chrome · Cookies";
          if (cat === "browser-chrome" && low.includes("web data")) return "Chrome · Web Data";
          if (cat === "browser-edge" && low.includes("login data")) return "Edge · Login Data";
          if (cat === "browser-edge" && low.includes("cookies")) return "Edge · Cookies";
          if (cat === "browser-edge" && low.includes("web data")) return "Edge · Web Data";
          if (cat === "discord-token") return "Social logins";
          return shortBase(rawPath) || "Bait file";
        };
        const makeRowIcon = (isFrost) => {
          const well = document.createElement("span");
          well.className = `hist-row-icon ${isFrost ? "is-frost" : "is-gold"}`;
          well.setAttribute("aria-hidden", "true");
          const ns = "http://www.w3.org/2000/svg";
          const svg = document.createElementNS(ns, "svg");
          svg.setAttribute("viewBox", "0 0 16 16");
          svg.setAttribute("width", "15");
          svg.setAttribute("height", "15");
          svg.setAttribute("fill", "none");
          svg.setAttribute("stroke", "currentColor");
          svg.setAttribute("stroke-width", "1.5");
          const path = document.createElementNS(ns, "path");
          path.setAttribute(
            "d",
            isFrost
              ? "M8 1.75v12.5M2.5 4.8l11 6.4M13.5 4.8l-11 6.4"
              : "M8 2.2L3.2 4.2v3.6c0 3 2 5.7 4.8 6.5 2.8-.8 4.8-3.5 4.8-6.5V4.2L8 2.2Z"
          );
          path.setAttribute("stroke-linecap", "round");
          path.setAttribute("stroke-linejoin", "round");
          svg.appendChild(path);
          well.appendChild(svg);
          return well;
        };
        const makeChevron = () => {
          const ns = "http://www.w3.org/2000/svg";
          const svg = document.createElementNS(ns, "svg");
          svg.setAttribute("viewBox", "0 0 16 16");
          svg.setAttribute("width", "14");
          svg.setAttribute("height", "14");
          svg.setAttribute("fill", "none");
          svg.setAttribute("stroke", "currentColor");
          svg.setAttribute("stroke-width", "1.5");
          svg.setAttribute("class", "hist-row-chev");
          svg.setAttribute("aria-hidden", "true");
          const path = document.createElementNS(ns, "path");
          path.setAttribute("d", "M6 4l4 4-4 4");
          path.setAttribute("stroke-linecap", "round");
          path.setAttribute("stroke-linejoin", "round");
          svg.appendChild(path);
          return svg;
        };

        const isAlert = entry.kind === "alert";
        const d = entry.data;
        const row = document.createElement("button");
        row.type = "button";
        row.className = "feed-row hist-event-row";
        if (state.histSelectedId === entry.id) row.classList.add("hist-selected");

        const vInfo = isAlert ? normalizeVerdict(d.verdict) : { label: "Trusted", isFrozen: false };
        const isFrozen = isAlert && vInfo.isFrozen;
        const left = document.createElement("div");
        left.className = "hist-row-left";
        const iconWell = makeRowIcon(isFrozen);

        const main = document.createElement("div");
        main.className = "hist-row-copy";
        const titleLine = document.createElement("div");
        titleLine.className = "hist-row-title-line";
        const titleEl = document.createElement("span");
        titleEl.className = "hist-row-title";
        titleEl.textContent = friendlyBaitLabel(d.decoy_path, d.category);
        const appEl = document.createElement("span");
        appEl.className = "mono hist-row-app";
        appEl.textContent = isAlert
          ? (shortBase(d.process?.verified_exe_path) || shortBase(d.process?.event_process_name) || "Unknown app")
          : (shortBase(d.process_name) || "Trusted app");
        titleLine.append(titleEl, appEl);

        const metaEl = document.createElement("span");
        metaEl.className = "hist-row-loc";
        const loc = shortParent(d.decoy_path);
        const shortId = isAlert && d.alert_id
          ? ` · #${shortEventId(d.alert_id)}`
          : "";
        metaEl.textContent = `${loc || "Decoy location"}${shortId}`;
        main.append(titleLine, metaEl);
        left.append(iconWell, main);

        const right = document.createElement("div");
        right.className = "hist-row-right";
        const badge = document.createElement("span");
        const pillClass = isAlert && vInfo.isWarningOutcome ? "is-danger" : (isFrozen ? "is-frost" : "is-gold");
        badge.className = `hist-outcome-pill ${pillClass}`;
        badge.textContent = vInfo.label;
        const ts = document.createElement("span");
        ts.className = "mono hist-row-ts";
        ts.dataset.tsRaw = d.timestamp_utc || "";
        ts.title = d.timestamp_utc || "";
        ts.textContent = formatHumanTime(d.timestamp_utc);
        right.append(badge, ts, makeChevron());

        row.append(left, right);
        row.addEventListener("click", () => openHistoryInspector(entry, row));
        els.historyFeed.appendChild(row);
      }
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
  const labelCounts = new Map();
  for (const entry of baitListData) {
    const lbl = String(entry.display_label || "").trim();
    if (lbl) labelCounts.set(lbl, (labelCounts.get(lbl) || 0) + 1);
  }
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
        btn.title = entry.file_path || entry.path;
        const main = document.createElement("div");
        main.className = "feed-main";
        const left = document.createElement("strong");
        left.className = "bait-row-title";
        left.textContent = formatBaitTitle(entry, labelCounts);
        const folderLine = document.createElement("span");
        folderLine.className = "mono muted bait-row-path";
        folderLine.textContent = entry.dir_path || entry.path;
        folderLine.title = entry.file_path || entry.path;
        main.append(left, folderLine);
        const right = document.createElement("span");
        right.className = "mono muted bait-row-meta";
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
    setText(els.inspectorName, formatBaitTitle(sel, labelCounts));
    setText(els.inspectorState, sel.armed ? "Armed" : "Planned");
    setClass(els.inspectorState, "degraded", !sel.armed);
    renderBreakablePath(els.inspectorDir, sel.dir_path || "—");
    setText(els.inspectorTouches, `Touched ${sel.touch_count || 0} times`);
    const plantedStr = sel.planted_at_unix ? new Date(sel.planted_at_unix * 1000).toISOString().slice(0, 10) : "init";
    setText(els.inspectorMeta, `${sel.file_count || 1} file · ${sel.armed ? `Planted ${plantedStr}` : "Inert preview available"}`);
    renderBreakablePath(els.inspectorPath, sel.file_path || sel.path);
  } else {
    setText(els.inspectorName, "Preview bait template");
    setText(els.inspectorState, "Offline");
    setClass(els.inspectorState, "degraded", true);
    renderBreakablePath(els.inspectorDir, "—");
    setText(els.inspectorTouches, "Touched 0 times");
    setText(els.inspectorMeta, "1 file · Synthetic preview");
    renderBreakablePath(els.inspectorPath, "Run `wtw install` as Administrator to plant decoys.");
  }

  setText(
    els.healthSummaryText,
    expectedBaits === 0
      ? "No baits configured"
      : verifiedBaits === expectedBaits
        ? `All ${verifiedBaits}/${expectedBaits} in place`
        : `${verifiedBaits}/${expectedBaits} verified`
  );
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
    c: Array.from(state.selectedSeenPaths).toSorted(),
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
        row.title = proc.exe_path;
        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.checked = state.selectedSeenPaths.has(proc.exe_path);
        cb.addEventListener("change", () => {
          if (cb.checked) state.selectedSeenPaths.add(proc.exe_path);
          else state.selectedSeenPaths.delete(proc.exe_path);
          updateTrustSelectedButton();
        });
        const main = document.createElement("div");
        main.className = "feed-main";
        const name = document.createElement("strong");
        name.className = "seen-proc-name";
        name.textContent = `${proc.process_name} (${proc.touch_count}x · ${proc.signature_status})`;
        const exe = document.createElement("span");
        exe.className = "mono muted seen-exe-path";
        exe.textContent = proc.exe_path;
        exe.title = proc.exe_path;
        main.append(name, exe);
        row.append(cb, main);
        els.seenProcessList.appendChild(row);
      }
    }
  }
  updateTrustSelectedButton();

  const nextMatrixJson = JSON.stringify(cfg.response_matrix || {});
  if (renderCache.matrixKey !== nextMatrixJson) {
    renderCache.matrixKey = nextMatrixJson;
    state.draftMatrix = structuredClone(cfg.response_matrix || state.draftMatrix);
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
    TRAPS_META.map((t) => [Boolean(cfg[t.cfgKey]), serviceKnown, serviceOffline, Boolean(snap.miner_trap_addr), state.trapTestResults.get(t.key) || null])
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
      const runtimeLabel = serviceOffline
  ? "Offline"
  : !serviceKnown
    ? "Checking"
    : !enabled
      ? "Off"
      : trap.key === "miner_trap"
        ? (snap.miner_trap_addr ? "Active" : "Unavailable")
        : "Enabled";

statusLine.textContent = lastRes
  ? `${runtimeLabel} · Last test: ${lastRes.detail}`
  : runtimeLabel;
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
    setText(els.upkeepTrayTaskState, "Session 1 tray requires Win-Tripwire.exe");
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

async function flushTierSelection() {
  if (state.tierIpcInFlight) return;
  while (state.tierPendingVal !== null) {
    const tier = state.tierPendingVal;
    const prevConfirmedTier = state.confirmedTier || state.snapshot?.config?.protection_tier || "alert_only";
    state.tierPendingVal = null;
    state.tierIpcInFlight = true;
    try {
      const res = await sendIpc({ op: "set_config", protection_tier: tier });
      if (state.tierPendingVal === null) {
        if (res.config && state.snapshot) {
          state.confirmedTier = res.config.protection_tier;
          state.userTierOverride = null;
          state.snapshot.config = res.config;
          renderSnapshot(state.snapshot);
        }
        showToast(`Protection level set to ${tier.replace("_", " ")}.`);
      }
    } catch (err) {
      if (state.tierPendingVal === null) {
        state.userTierOverride = null;
        if (state.snapshot?.config) state.snapshot.config.protection_tier = prevConfirmedTier;
        updateDialVisual(prevConfirmedTier);
        showToast(err.message, true);
      }
    } finally {
      state.tierIpcInFlight = false;
    }
  }
}

function applyTierSelection(tier) {
  if (!state.confirmedTier && state.snapshot?.config?.protection_tier) {
    state.confirmedTier = state.snapshot.config.protection_tier;
  }
  state.userTierOverride = tier;
  updateDialVisual(tier);
  state.tierPendingVal = tier;
  window.clearTimeout(state.tierDebounceTimer);
  state.tierDebounceTimer = window.setTimeout(() => {
    flushTierSelection();
  }, 80);
}

async function flushThemeSelection() {
  if (state.themeIpcInFlight || state.snapshot?.service_offline) return;
  while (state.themePendingVal !== null) {
    const themeKey = state.themePendingVal;
    state.themePendingVal = null;
    state.themeIpcInFlight = true;
    try {
      await sendIpc({ op: "set_config", display_theme: themeKey });
    } catch {
    } finally {
      state.themeIpcInFlight = false;
    }
  }
}

function scheduleThemePersist(themeKey) {
  if (state.snapshot?.service_offline) return;
  state.themePendingVal = themeKey;
  window.clearTimeout(state.themeDebounceTimer);
  state.themeDebounceTimer = window.setTimeout(() => {
    flushThemeSelection();
  }, 80);
}

function switchUiMode(mode) {
  const safeMode = mode === "cyberpunk" ? "cyberpunk" : "normal";
  const themeKey = safeMode === "cyberpunk" ? "cyberpunk" : "normal";
  localStorage.setItem("tripwire_theme_mode", safeMode);
  localStorage.setItem("tripwire_theme_key", themeKey);
  state.userThemeOverride = themeKey;
  const brightness = state.snapshot?.config?.display_brightness || "balanced";
  applyDisplayTokens(themeKey, brightness);
  if (state.snapshot?.config) state.snapshot.config.display_theme = themeKey;
  scheduleThemePersist(themeKey);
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
  els.safeTestSeeReportBtn?.addEventListener("click", () => {
    const opening = els.incidentRawReport.classList.contains("hidden");
    els.incidentRawReport.classList.toggle("hidden");
    if (opening) {
      window.requestAnimationFrame(() => els.incidentRawReport.scrollIntoView({ behavior: "smooth", block: "nearest" }));
    }
  });
  els.safeTestBackHomeBtn?.addEventListener("click", () => {
    switchView("home");
  });
  els.baitsModeMapBtn?.addEventListener("click", () => {
    els.baitsModeMapBtn.classList.add("active");
    els.baitsModeListBtn?.classList.remove("active");
    if (els.baitsLayout) els.baitsLayout.dataset.baitsMode = "map";
    els.baitsMapStage?.classList.remove("hidden");
    els.baitsListPanel?.classList.add("hidden");
    els.baitsInspectorDrawer?.classList.remove("open");
    sceneCtrl.setBaitsMapMode(true);
    window.requestAnimationFrame(() => sceneCtrl.refreshLayout());
  });
  els.baitsModeListBtn?.addEventListener("click", () => {
    els.baitsModeListBtn.classList.add("active");
    els.baitsModeMapBtn?.classList.remove("active");
    if (els.baitsLayout) els.baitsLayout.dataset.baitsMode = "list";
    els.baitsMapStage?.classList.add("hidden");
    els.baitsListPanel?.classList.remove("hidden");
    sceneCtrl.setBaitsMapMode(false);
  });
  els.inspectorCloseBtn?.addEventListener("click", () => {
    els.baitsInspectorDrawer?.classList.remove("open");
  });
  document.addEventListener("keydown", (e) => {
    if (
      e.key === "Escape"
      && state.activeView === "baits"
      && els.baitsLayout?.dataset.baitsMode === "map"
      && els.baitsInspectorDrawer?.classList.contains("open")
      && !document.querySelector("dialog[open]")
    ) {
      els.baitsInspectorDrawer.classList.remove("open");
    }
  });

  async function executeIncidentMutation(alert, triggerBtn, {
    workingMsg,
    run,
    seqKind,
    doneMsg,
    toastMsg,
    autoClose = false,
  }) {
    if (!alert || !alert.alert_id || state.modalBusy) {
      if (alert && !alert.alert_id) showToast("Cannot act on an incident without a confirmed alert ID.", true);
      return;
    }
    clearIncidentAutoCloseTimer();
    const isModal = Boolean(triggerBtn);
    state.modalBusy = true;
    if (isModal) {
      setIncidentModalBusy(triggerBtn, true);
      setIncidentModalFeedback(workingMsg, "working");
    }
    let refreshOk = false;
    try {
      await run();
      syncIncidentActionModalContent(alert);
      if (state.activeView === "incident" && state.selectedIncident?.alert_id === alert.alert_id) {
        openIncidentDetail(alert);
      }
      sceneCtrl.triggerActionSequence(seqKind, alert.decoy_path);
      if (isModal) setIncidentModalFeedback(doneMsg, "success");
      refreshOk = await refreshNow();
      if (refreshOk) showToast(toastMsg || doneMsg);
      if (autoClose && isModal && refreshOk && els.incidentActionModal?.open) {
        const closingAlertId = alert.alert_id;
        state.modalAutoCloseTimer = window.setTimeout(() => {
          state.modalAutoCloseTimer = 0;
          if (state.selectedIncident?.alert_id === closingAlertId) {
            closeIncidentActionModal();
          }
        }, 900);
      }
    } catch (err) {
      syncIncidentActionModalContent(alert);
      if (isModal) setIncidentModalFeedback(`✗ Action failed: ${err.message}`, "error");
      showToast(err.message, true);
    } finally {
      state.modalBusy = false;
      syncIncidentActionModalContent(alert);
    }
  }

  function runKillIncident(alert, triggerBtn = null) {
    const pid = alert?.process?.pid || 0;
    const doneMsg = `✓ Action taken: Process tree terminated (PID ${pid})`;
    return executeIncidentMutation(alert, triggerBtn, {
      workingMsg: "Working... Terminating offending process tree...",
      seqKind: "kill",
      doneMsg,
      autoClose: true,
      run: async () => {
        await sendIpc({ op: "kill_process", alert_id: alert.alert_id });
        await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
        alert.verdict = "killed";
      // Preserve network state until confirmed by service evidence.
      },
    });
  }

  function runLetGoIncident(alert, triggerBtn = null) {
    return executeIncidentMutation(alert, triggerBtn, {
      workingMsg: "Working... Allowing process once...",
      seqKind: "allow",
      doneMsg: "✓ Action taken: Allowed once",
      toastMsg: "✓ Allowed once. Review network isolation separately.",
      autoClose: true,
      run: async () => {
        await sendIpc({ op: "let_go_once", alert_id: alert.alert_id });
        await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
        alert.verdict = "let_go";
      // Preserve network state until confirmed by service evidence.
      },
    });
  }

  function runKeepFrozenIncident(alert, triggerBtn = null) {
    return executeIncidentMutation(alert, triggerBtn, {
      workingMsg: "Working... Confirming NtSuspendProcess freeze...",
      seqKind: "freeze",
      doneMsg: "✓ Action taken: Process frozen",
      toastMsg: "✓ Process remains frozen via NtSuspendProcess.",
      run: async () => {
        if (alert.verdict !== "frozen") {
          await sendIpc({ op: "freeze_process", alert_id: alert.alert_id });
          alert.verdict = "frozen";
        }
        await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
      },
    });
  }

  function runToggleNetworkIncident(alert, triggerBtn = null) {
    const cutting = !alert?.network_cut;
    const doneMsg = cutting
      ? "✓ Action taken: Outbound network blocked (WFP)"
      : "✓ Action taken: Outbound network released (WFP)";
    return executeIncidentMutation(alert, triggerBtn, {
      workingMsg: cutting ? "Working... Applying WFP outbound block..." : "Working... Releasing WFP network block...",
      seqKind: cutting ? "netcut" : "allow",
      doneMsg,
      run: async () => {
        await sendIpc({
          op: cutting ? "cut_network" : "release_network",
          alert_id: alert.alert_id,
        });
        alert.network_cut = cutting;
      },
    });
  }

  function runTrustIncident(alert, triggerBtn = null) {
    if (!alert || state.modalBusy) return;
    const p = alert.process || {};
    const exePath = p.verified_exe_path || p.event_process_name;
    if (!exePath) {
      showToast("Executable path unavailable for trust rule.", true);
      return;
    }
    const pname = exePath.split("\\").pop() || exePath;
    return executeIncidentMutation(alert, triggerBtn, {
      workingMsg: "Working... Locking SHA-256 trust rule...",
      seqKind: "trust",
      doneMsg: `✓ Action taken: App trusted (${pname})`,
      toastMsg: `✓ Trusted ${pname} and released process.`,
      autoClose: true,
      run: async () => {
        const res = await sendIpc({
          op: "trust_process",
          exe_path: exePath,
          process_name: pname,
          note: "Trusted from forensic report",
        });
        try {
  await sendIpc({ op: "let_go_once", alert_id: alert.alert_id });
} catch (releaseError) {
  await refreshNow();
  throw new Error(
    "Trust rule saved, but process release was not confirmed. " +
    (releaseError?.message || String(releaseError))
  );
}
        await sendIpc({ op: "ack_incident", alert_id: alert.alert_id }).catch(() => {});
        alert.verdict = "trusted";
        alert.trusted = true;
      // Preserve network state until confirmed by service evidence.
        if (res.config && state.snapshot) state.snapshot.config = res.config;
      },
    });
  }

  document.getElementById("letGoOnceBtn").addEventListener("click", (e) => {
    withBusyButton(e.currentTarget, "Allowing...", () => runLetGoIncident(state.selectedIncident));
  });
  els.killProcessBtn.addEventListener("click", (e) => {
    withBusyButton(e.currentTarget, "Killing...", () => runKillIncident(state.selectedIncident));
  });
  els.trustIncidentProcBtn.addEventListener("click", (e) => {
    withBusyButton(e.currentTarget, "Trusting...", () => runTrustIncident(state.selectedIncident));
  });

  els.releaseNetworkBtn.addEventListener("click", async (e) => {
    await withBusyButton(e.currentTarget, "Releasing...", async () => {
      const target = state.selectedIncident;
      const alertId = target?.alert_id || null;
      if (!alertId || state.modalBusy) return;
      state.modalBusy = true;
      try {
        await sendIpc({ op: "release_network", alert_id: alertId });
        if (target && state.selectedIncident?.alert_id === alertId) {
          target.network_cut = false;
          openIncidentDetail(target);
        }
        await refreshNow();
        triggerPeakEndPulse(els.incidentPeakEndNote);
        showToast("Released WFP network isolation filters.");
      } catch (err) {
        triggerShake(els.releaseNetworkBtn);
        showToast(err.message, true);
      } finally {
        state.modalBusy = false;
      }
    });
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
    const sha = getProcessSha256(state.selectedIncident?.process);
    if (!sha) return;
    try {
      await navigator.clipboard.writeText(sha);
      showToast("Copied SHA-256 hash to clipboard.");
    } catch {
      showToast(sha);
    }
  });

  els.checkVtBtn.addEventListener("click", async () => {
    const sha = getProcessSha256(state.selectedIncident?.process);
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
      showToast("Run `wtw install` as Administrator in PowerShell to repair service, tray & SACLs.");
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
      if (state.histSelectedId && Array.isArray(state.latestCombinedItems)) {
        const match = state.latestCombinedItems.find((entry) => entry.id === state.histSelectedId);
        if (match) {
          const selRow = els.historyFeed ? els.historyFeed.querySelector(".hist-event-row.hist-selected") : null;
          openHistoryInspector(match, selRow);
        }
      }
      return true;
    } catch (err) {
      showToast(err.message, true);
      return false;
    }
  }

  function setSafeStepState(stepEl, stateName) {
    if (!stepEl) return;
    stepEl.classList.remove("active", "done");
    if (stateName === "active") stepEl.classList.add("active");
    else if (stateName === "done") stepEl.classList.add("done");
  }

  function showSafeProgressCard(baitName) {
    if (!els.safeTestProgressPanel || !els.homeSparklinePanel) return;
    els.homeSparklinePanel.classList.add("hidden");
    els.safeTestProgressPanel.classList.remove("hidden");
    setText(els.safeTestLiveTimer, "0 ms");
    setText(els.safeStep1Text, `Spawning harmless fake stealer targeting ${baitName}…`);
    setText(els.safeStep2Text, "Waiting for Kernel Oplock + Event 4663…");
    setText(els.safeStep3Text, "Caught and frozen in — ms.");
    setText(els.safeStep4Text, "Caught. Win-Tripwire works.");
    setSafeStepState(els.safeStep1, "active");
    setSafeStepState(els.safeStep2, "");
    setSafeStepState(els.safeStep3, "");
    setSafeStepState(els.safeStep4, "");
  }

  function hideSafeProgressCard() {
    els.safeTestProgressPanel?.classList.add("hidden");
    els.homeSparklinePanel?.classList.remove("hidden");
  }

  state.cancelSafeTestUi = () => {
    const timers = Array.isArray(state.safeTestUiTimers) ? state.safeTestUiTimers : [];
    state.safeTestUiTimers = [];
    for (const id of timers) window.clearTimeout(id);
    const resolve = state.safeTestUiResolve;
    state.safeTestUiResolve = null;
    if (typeof resolve === "function") resolve();
    if (state.activeView !== "home") hideSafeProgressCard();
  };

  function openSafeTestResultView(res, baitLabel) {
    state.selectedIncident = { is_safe_test: true, ...res };
    const totalMs = res.total_ms ?? res.latency_ms ?? 0;
    const opMs = res.oplock_ms !== null && res.oplock_ms !== undefined ? `${res.oplock_ms} ms` : "n/a";
    const evMs = res.evt4663_ms !== null && res.evt4663_ms !== undefined ? `${res.evt4663_ms} ms` : "async";
    const targetName = baitLabel || "safe-test-bait.tmp";
    const latSec = (Math.max(1, totalMs) / 1000).toFixed(3);

    if (els.viewIncident) els.viewIncident.dataset.safeTest = "true";
    els.realIncidentActionGroup?.classList.add("hidden");
    els.safeTestActionGroup?.classList.remove("hidden");
    els.safeTestTimelineWrap?.classList.remove("hidden");

    els.incidentBadge.textContent = "Stopped";
    els.incidentTitle.textContent = "Test passed.";
    els.incidentSummary.textContent =
      `Win-Tripwire caught the fake stealer the way it would a real one, ${totalMs} ms after it opened the bait.`;
    els.incidentLatencyBadge.textContent = `+${totalMs} ms`;

    els.incidentPeakEndNote.classList.remove("hidden");
    els.incidentPeakEndTitle.textContent = "Simulated test finished.";
    els.incidentPeakEndDetail.textContent =
      "Review the measured detection results below.";

    els.incidentProcName.textContent = "Win-Tripwire Safe Test Probe";
    els.incidentRiskBadge.textContent = "Verified";
    els.incidentProcPath.textContent = "tripwire-agent.exe (isolated self-test)";
    els.incidentDecoyPath.textContent = targetName;
    els.incidentPidInfo.textContent = `Oplock ${opMs} · 4663 ${evMs}`;
    els.incidentParentInfo.textContent = "Win-Tripwire Console / Local IPC";
    els.incidentCmdLine.textContent = "safe_test (isolated read-audit roundtrip)";
    els.incidentSignature.textContent = "Signature not recorded";
    els.incidentSha256.textContent = "In-memory isolated verification";
    els.copyShaBtn.disabled = true;
    els.checkVtBtn.disabled = true;
    els.incidentTtps.textContent = "FSCTL_REQUEST_OPLOCK · Security Event 4663";
    els.incidentPlainText.textContent = res.detail || `Caught & frozen in ${totalMs} ms (${latSec}s).`;
    els.incidentRawReport.textContent = JSON.stringify({ ...res, target: targetName }, null, 2);
    els.incidentRawReport.classList.add("hidden");

    els.incidentTimelineMeta.textContent = `Oplock ${opMs} · 4663 ${evMs}`;
    els.incidentTimeline.replaceChildren();
    [
      { offset_ms: 0, label: `Bait opened (${targetName})` },
      { offset_ms: res.oplock_ms ?? 0, label: "Kernel Oplock break triggered" },
      { offset_ms: totalMs, label: "Detection test completed" },
    ].forEach((s, idx) => {
      const chip = document.createElement("div");
      chip.className = "timeline-step mono";
      chip.style.setProperty("--stagger-idx", String(idx));
      chip.textContent = Number.isFinite(s.offset_ms) ? `+${s.offset_ms} ms · ${s.label || "Recorded event"}` : (s.label || "Recorded event");
      els.incidentTimeline.appendChild(chip);
    });

    setText(els.incidentChecklistTitle, "What Win-Tripwire verified");
    els.incidentChecklist.replaceChildren();
    [
      `Kernel Oplock intercepted the probe in ${opMs}.`,
      `Event 4663 read auditing (${evMs}).`,
      "Test ran against an isolated temporary decoy — real profiles were not modified.",
    ].forEach((text, idx) => {
      const row = document.createElement("div");
      row.className = "checklist-step verified";
      row.style.setProperty("--stagger-idx", String(idx));
      const tick = document.createElement("span");
      tick.className = "verified-tick mono";
      tick.textContent = "✓";
      const span = document.createElement("span");
      span.textContent = text;
      row.append(tick, span);
      els.incidentChecklist.appendChild(row);
    });

    els.incidentTouchedFiles.replaceChildren();
    const liFile = document.createElement("li");
    liFile.textContent = `${targetName} (test target)`;
    els.incidentTouchedFiles.appendChild(liFile);

    els.incidentIndicators.replaceChildren();
    const liInd = document.createElement("li");
    liInd.textContent = "Network activity was not measured by this result.";
    els.incidentIndicators.appendChild(liInd);

    els.incidentWatchedSurfaces.replaceChildren();
    ["NTFS Oplock", "Event 4663 SACL", "Isolated Decoy"].forEach((surf) => {
      const chip = document.createElement("span");
      chip.className = "surface-chip mono";
      chip.textContent = surf;
      els.incidentWatchedSurfaces.appendChild(chip);
    });

    setText(els.safeTimelineMidLabel, `Oplock ${opMs} · 4663 ${evMs}`);
    setText(els.safeTimelineEndLabel, `+${totalMs} ms · Test completed`);
    if (els.safeTimelineFill) {
      els.safeTimelineFill.classList.remove("animate-draw");
      void els.safeTimelineFill.offsetWidth;
      els.safeTimelineFill.classList.add("animate-draw");
    }

    switchView("incident");
  }

  function setSafeTestButtonsBusy(busy) {
    const ids = ["homeSafeTestBtn", "settingsSafeTestBtn", "tourSafeTestBtn"];
    for (const id of ids) {
      const btn = document.getElementById(id);
      if (!btn) continue;
      btn.disabled = Boolean(busy);
      btn.classList.toggle("is-busy", Boolean(busy));
      if (busy) btn.setAttribute("aria-busy", "true");
      else btn.removeAttribute("aria-busy");
    }
  }

  async function runSafeTest(opts = {}) {
    const fromTour = Boolean(opts && typeof opts === "object" && opts.fromTour);
    if (state.safeTestRunning) {
      return { ok: false, detail: "Protection test already running." };
    }
    state.safeTestRunning = true;
    state.cancelSafeTestUi?.();
    const onHome = state.activeView === "home";
    const targetBaitName = "Isolated test decoy";
    sceneCtrl.triggerChromaPulse(2.8);
    setSafeTestButtonsBusy(true);
    if (els.homeSafeTestResult) {
      els.homeSafeTestResult.textContent = "Probing kernel Oplock & 4663…";
      els.homeSafeTestResult.classList.remove("accent-text");
    }
    els.safeTestResultText.textContent = "Probing kernel Oplock & Event 4663…";

    if (onHome && !fromTour) {
      showSafeProgressCard(targetBaitName);
    }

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
        setText(els.safeTestLiveTimer, `${totalMs} ms`);
        setSafeStepState(els.safeStep1, "done");
        setSafeStepState(els.safeStep2, "active");
        triggerPeakEndPulse(els.homeSafeTestBtn?.closest(".glass-card") || els.homeSafeTestBtn);

        await new Promise((resolve) => {
          let settled = false;
          const finish = () => {
            if (settled) return;
            settled = true;
            state.safeTestUiResolve = null;
            resolve();
          };
          state.safeTestUiResolve = finish;
          // Safety timer in case tab is backgrounded / RAF throttled
          const safetyId = window.setTimeout(finish, reducedMotion ? 100 : 3700);
          state.safeTestUiTimers.push(safetyId);
          sceneCtrl.triggerSafeTestSequence({
            duration: 3.4,
            processLabel: "tripwire-agent.exe",
            onPhase: (phase, _el, baitLbl) => {
              if (phase === "frozen") {
                setSafeStepState(els.safeStep2, "done");
                setText(els.safeStep2Text, `Oplock: ${opMs} · Event 4663: ${evMs}`);
                setText(els.safeStep3Text, `Detection test completed in ${totalMs} ms.`);
                setSafeStepState(els.safeStep3, "done");
                setSafeStepState(els.safeStep4, "active");
              } else if (phase === "done") {
                setSafeStepState(els.safeStep4, "done");
              }
              if (baitLbl) {
                setText(els.safeStep1Text, `Showing a simulated approach to a decoy…`);
              }
            },
            onComplete: () => {
              window.clearTimeout(safetyId);
              setSafeStepState(els.safeStep2, "done");
              setSafeStepState(els.safeStep3, "done");
              setSafeStepState(els.safeStep4, "done");
              const finishId = window.setTimeout(finish, reducedMotion ? 0 : 180);
              state.safeTestUiTimers.push(finishId);
            },
          });
        });

        if (!fromTour && onHome && state.activeView === "home") {
          hideSafeProgressCard();
          openSafeTestResultView(res, targetBaitName);
        }
      } else if (!res.ok) {
        hideSafeProgressCard();
        triggerShake(els.homeSafeTestBtn);
      }
      if (!res.ok) {
        showToast(msg, true);
      }
      return { ok: Boolean(res.ok), detail: inlineSummary, res };
    } catch (err) {
      const errMsg = err?.message || String(err);
      hideSafeProgressCard();
      els.safeTestResultText.textContent = errMsg;
      if (els.homeSafeTestResult) {
        els.homeSafeTestResult.textContent = errMsg;
        els.homeSafeTestResult.classList.remove("accent-text");
      }
      triggerShake(els.homeSafeTestBtn);
      showToast(errMsg, true);
      return { ok: false, detail: errMsg };
    } finally {
      state.safeTestRunning = false;
      state.cancelSafeTestUi?.();
      setSafeTestButtonsBusy(false);
    }
  }

  window.__TRIPWIRE_RUN_SAFE_TEST__ = runSafeTest;

  document.getElementById("homeSafeTestBtn").addEventListener("click", () => runSafeTest({ fromTour: false }));
  document.getElementById("settingsSafeTestBtn").addEventListener("click", () => runSafeTest({ fromTour: false }));
  document.getElementById("healthRefreshBtn").addEventListener("click", async (e) => {
    await withBusyButton(e.currentTarget, "Refreshing…", async () => {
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
  });

  document.getElementById("rotateNamesBtn").addEventListener("click", async (e) => {
    await withBusyButton(e.currentTarget, "Rotating…", async () => {
      try {
        const res = await sendIpc({ op: "rotate_names" });
        await refreshNow();
        showToast(`Rotated ${res.rotated_count || 0} decoy filenames.`);
      } catch (err) {
        triggerShake(e.currentTarget);
        showToast(err.message, true);
      }
    });
  });

  els.homeClipToggle.addEventListener("click", async () => {
    const next = !state.snapshot?.config?.clipboard_bait_enabled;
    await withBusyButton(els.homeClipToggle, null, async () => {
      try {
        const res = await sendIpc({ op: "set_config", clipboard_bait_enabled: next });
        if (res.config) state.snapshot.config = res.config;
        renderSnapshot(state.snapshot);
        showToast(`Clipboard watcher ${next ? "enabled" : "disabled"}.`);
      } catch (err) {
        triggerShake(els.homeClipToggle);
        showToast(err.message, true);
      }
    });
  });

  els.homeMinerToggle.addEventListener("click", async () => {
    const next = !state.snapshot?.config?.miner_trap_enabled;
    await withBusyButton(els.homeMinerToggle, null, async () => {
      try {
        const res = await sendIpc({ op: "set_config", miner_trap_enabled: next });
        if (res.config) state.snapshot.config = res.config;
        renderSnapshot(state.snapshot);
        showToast(`Miner trap ${next ? "enabled" : "disabled"}.`);
      } catch (err) {
        triggerShake(els.homeMinerToggle);
        showToast(err.message, true);
      }
    });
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
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    els.previewModal.addEventListener("click", (e) => {
      if (e.target === els.previewModal && typeof els.previewModal.close === "function") {
        els.previewModal.close();
      }
    });
  }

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

  updateTrustSelectedButton();
  els.trustSelectedBtn.addEventListener("click", async () => {
    if (state.selectedSeenPaths.size === 0) return;
    try {
      for (const exePath of state.selectedSeenPaths) {
        const pname = exePath.split("\\").pop() || exePath;
        await sendIpc({ op: "trust_process", exe_path: exePath, process_name: pname, note: "Seen at baits" });
      }
      state.selectedSeenPaths.clear();
      updateTrustSelectedButton();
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

  const testWebhookBtn = document.getElementById("testWebhookBtn");
  const testWebhookStatus = document.getElementById("testWebhookStatus");
  if (testWebhookBtn) {
    testWebhookBtn.addEventListener("click", async () => {
      const urlVal = els.webhookInput.value.trim();
      testWebhookBtn.disabled = true;
      setText(testWebhookStatus, "Sending test webhook…");
      try {
        const res = await sendIpc({
          op: "test_webhook",
          url: urlVal || null,
        });
        const msg = res.detail || (res.ok ? "Test webhook delivered." : "Test webhook failed.");
        setText(testWebhookStatus, msg);
        showToast(msg, !res.ok);
      } catch (err) {
        const msg = err?.message || "Test webhook failed.";
        setText(testWebhookStatus, msg);
        showToast(msg, true);
      } finally {
        testWebhookBtn.disabled = false;
      }
    });
  }

  for (const btn of document.querySelectorAll("[data-theme-card]")) {
    btn.addEventListener("click", () => {
      const theme = btn.dataset.themeCard;
      const pal = THEME_PALETTES[theme] || THEME_PALETTES.normal;
      localStorage.setItem("tripwire_theme_mode", pal.mode || "cyberpunk");
      localStorage.setItem("tripwire_theme_key", theme);
      state.userThemeOverride = theme;
      const brightness = state.snapshot?.config?.display_brightness || "balanced";
      applyDisplayTokens(theme, brightness);
      if (state.snapshot?.config) state.snapshot.config.display_theme = theme;
      scheduleThemePersist(theme);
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
  const riskLabel = formatRiskScore(alert.threat?.risk_score);
  const vInfo = normalizeVerdict(alert.verdict);
  els.criticalAlertTitle.textContent = `${vInfo.label}: ${procShort} (PID ${alert.process?.pid || 0})`;
  els.criticalAlertDetail.textContent = `${alert.decoy_path || "Unknown decoy"} · Risk ${riskLabel}`;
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
  els.sidebarWsState.textContent = "IPC";
  els.sidebarWsState.title = "Connecting to UI bridge";

  ws.addEventListener("open", () => {
    state.wsRetryMs = 1000;
    els.sidebarWsState.textContent = state.snapshot?.service_offline === true ? "Offline" : state.snapshot?.status?.monitor_pid ? "Active" : "Checking";
    els.sidebarWsState.title = "UI bridge connected; service health comes from snapshots";
    els.sidebarWsState.classList.remove("offline");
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
    } catch (err) {
      console.warn("[tripwire-ws] message handling failed", err);
      if (els.sidebarWsState) {
        els.sidebarWsState.title = "Live update handling failed; waiting for the next snapshot.";
      }
    }
  });

  ws.addEventListener("close", () => {
    if (state.disposed) return;
    els.sidebarWsState.textContent = "Retry";
    els.sidebarWsState.title = "Reconnecting IPC";
    els.sidebarWsState.classList.add("offline");
    const delay = state.wsRetryMs;
    state.wsRetryMs = Math.min(10000, state.wsRetryMs * 2);
    state.wsTimer = window.setTimeout(connectWebSocket, delay);
  });

  ws.addEventListener("error", () => {
    els.sidebarWsState.textContent = "Err";
    els.sidebarWsState.title = "IPC disconnected";
    els.sidebarWsState.classList.add("offline");
  });
}

async function resolveAndOpenModal(payloadOrAlert) {
  if (!payloadOrAlert) return;
  let match = payloadOrAlert.alert_id && payloadOrAlert.decoy_path ? payloadOrAlert : null;
  if (!match) {
    const snap = await apiFetch("/api/snapshot");
    renderSnapshot(snap);
    const list = Array.isArray(snap.alerts) ? snap.alerts : [];
    const targetId = typeof payloadOrAlert === "string" ? payloadOrAlert : payloadOrAlert.alert_id;
    if (!targetId) {
      showToast("Alert notification was missing a valid incident ID.", true);
      return;
    }
    match = list.find((a) => a.alert_id === targetId) || null;
    if (!match) {
      showToast(`Incident ${targetId} could not be found in current history.`, true);
      return;
    }
  } else {
    apiFetch("/api/snapshot").then(renderSnapshot).catch(() => {});
  }
  state.lastSeenAlertId = match.alert_id;
  showCriticalAlertBanner(match, false);
  openIncidentActionModal(match);
}

const TOUR_STORAGE_KEY = "wtw_tour_completed_v1";

const WELCOME_TOUR_STEPS = [
  {
    title: "System Readiness",
    body: "Win-Tripwire runs a lightweight background service on Windows to monitor decoy files even when this window is closed. The service monitors the decoys configured on this PC.",
    interactive: "system_check",
  },
  {
    title: "How Decoys Work",
    body: "The map shows planted decoy files placed alongside common credential locations such as browser profiles, wallets, SSH keys, and project configs.",
    interactive: "pills_note",
  },
  {
    title: "Protection Levels",
    body: "Choose how Win-Tripwire responds when an unexpected program accesses a decoy: Alert only logs the event, Balanced suspends suspicious processes, and Strict isolates them immediately.",
    interactive: "tiers_note",
  },
  {
    title: "Clipboard & Miner Trap",
    body: "Enable or disable the optional Clipboard Watcher (detects crypto address swaps) and local Miner Trap listener directly from Home or Settings at any time.",
    interactive: "tray_note",
  },
  {
    title: "Optional Safe Test",
    body: "Run a quick check against an isolated temporary decoy to verify detection is working and preview the containment animation. You can skip this and run it later.",
    interactive: "safe_test",
  },
  {
    title: "Setup Summary",
    body: "When an unknown process touches a decoy, Win-Tripwire opens incident controls and records the evidence in History. You can replay this tour anytime from Settings.",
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
      ["Protection service", serviceOk ? "Running" : "Offline", serviceOk],
      ["Decoy baits", saclExpected ? `${saclVerified} of ${saclExpected} armed` : "Not initialized", baitsOk],
      ["Read-audit logging", auditOk ? "On" : "Off", auditOk],
      [
        "System Tray Task",
        state.lastSelfCheck?.scheduled_task_installed === true
          ? "Installed (--tray)"
          : state.lastSelfCheck?.scheduled_task_installed === false
            ? "Not scheduled"
            : "Unknown",
        state.lastSelfCheck?.scheduled_task_installed === true,
      ],
    ];
    for (const [label, val, ok] of rows) {
      const row = document.createElement("div");
      row.className = "tour-check-row";
      const k = document.createElement("span");
      k.textContent = label;
      const b = document.createElement("span");
      b.className = `tour-check-badge mono${val === "Unknown" ? " unknown" : ok ? "" : " warn"}`;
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
    btn.textContent = "Run protection test";
    const resSpan = document.createElement("span");
    resSpan.id = "tourSafeTestResult";
    resSpan.className = "mono muted";
    resSpan.textContent = state.tourSafeResult || "Detection timings will be shown after the test.";
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Watching live 3D…";
      els.welcomeTourModal?.classList.add("tour-docked-live");
      document.body.classList.add("tour-live-preview");
      resSpan.textContent = "Watching crimson attacker -> Ice-Cube freeze on 3D web…";
      try {
        if (typeof window.__TRIPWIRE_RUN_SAFE_TEST__ === "function") {
          const out = await window.__TRIPWIRE_RUN_SAFE_TEST__({ fromTour: true });
          state.tourSafeResult = out?.detail || "Completed";
          resSpan.textContent = state.tourSafeResult;
          resSpan.classList.toggle("tour-check-badge", Boolean(out?.ok));
        }
      } finally {
        els.welcomeTourModal?.classList.remove("tour-docked-live");
        document.body.classList.remove("tour-live-preview");
        btn.disabled = false;
        btn.textContent = "Run protection test";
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
      tray_note: [
        ["Session 1 Clipboard", "Tray watches BTC / ETH / SOL / TRX / XMR clipboard swaps"],
        ["Miner Trap", "Loopback Stratum socket pops foreground modal + Toast"],
        ["Low-RAM Tray", "Closing window frees WebView2; Quit Tray leaves service active"],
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
  els.welcomeTourModal?.classList.remove("tour-docked-live");
  document.body.classList.remove("tour-live-preview");
  state.cancelSafeTestUi?.();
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
  els.sidebarWsState.textContent = "Checking";
  els.sidebarWsState.title = "Checking native monitoring service status";
  els.sidebarWsState.classList.remove("offline");
  if (window.__TAURI__?.event?.listen) {
    const unlistenAlert = await window.__TAURI__.event.listen(
      "tripwire://foreground-alert",
      async (ev) => {
        try {
          await resolveAndOpenModal(ev?.payload);
        } catch (err) {
          showToast(String(err), true);
        }
      }
    );
    const unlistenWin = await window.__TAURI__.event.listen(
      "tripwire://window-active",
      (ev) => {
        const active = Boolean(ev?.payload);
        state.windowActive = active;
        sceneCtrl.setWindowFocused(active);
      }
    );
    state.tauriUnlistens.push(unlistenAlert, unlistenWin);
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
    if (state.disposed || document.hidden || !state.windowActive || state.pollInFlight) return;
    state.pollInFlight = true;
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
    } finally {
      state.pollInFlight = false;
    }
  }, 2000);
}

window.addEventListener("beforeunload", () => {
  state.disposed = true;
  window.clearTimeout(state.wsTimer);
  window.clearTimeout(state.tierDebounceTimer);
  window.clearTimeout(state.themeDebounceTimer);
  window.clearInterval(state.pollTimer);
  for (const fn of state.tauriUnlistens) {
    if (typeof fn === "function") fn();
  }
  state.tauriUnlistens = [];
  if (state.ws) state.ws.close();
  lenis.destroy();
  sceneCtrl.dispose();
});

function wireAppUpdates() {
  const verEl = document.getElementById("appCurrentVersion");
  const lastEl = document.getElementById("appLastChecked");
  const pillEl = document.getElementById("appUpdateStatusPill");
  const msgEl = document.getElementById("appUpdateMessage");
  const btnEl = document.getElementById("appUpdateActionBtn");
  const wrapEl = document.getElementById("appUpdateProgressWrap");
  const fillEl = document.getElementById("appUpdateProgressFill");
  const pctEl = document.getElementById("appUpdatePercent");
  const speedEl = document.getElementById("appUpdateSpeed");
  const autoToggle = document.getElementById("appAutoCheckToggle");
  const autoState = document.getElementById("appAutoCheckState");
  if (!btnEl || !pillEl) return;

  const AUTO_KEY = "tripwire_auto_update_check";
  const LAST_KEY = "tripwire_last_update_check";
  let availableVersion = null;
  let busy = false;

  const syncAutoUi = (enabled) => {
    setClass(autoToggle, "active", enabled);
    if (autoToggle) autoToggle.setAttribute("aria-pressed", String(enabled));
    setText(autoState, enabled ? "On" : "Off");
  };

  let autoEnabled = localStorage.getItem(AUTO_KEY) !== "false";
  syncAutoUi(autoEnabled);
  const savedLast = localStorage.getItem(LAST_KEY);
  if (savedLast) setText(lastEl, savedLast);

  if (autoToggle) {
    autoToggle.addEventListener("click", () => {
      autoEnabled = !autoEnabled;
      localStorage.setItem(AUTO_KEY, String(autoEnabled));
      syncAutoUi(autoEnabled);
    });
  }

  const stampNow = () => {
    const label = new Date().toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
    localStorage.setItem(LAST_KEY, label);
    setText(lastEl, label);
  };

  const runCheck = async (silent) => {
    if (busy) return;
    busy = true;
    btnEl.disabled = true;
    if (!silent) {
      setText(pillEl, "Checking…");
      setText(msgEl, "Checking GitHub Releases for signed updates…");
    }
    try {
      if (!IS_TAURI || !window.__TAURI__?.core?.invoke) {
        if (!silent) {
          setText(pillEl, "Desktop only");
          setText(msgEl, "In-app signed updates are available in the Windows desktop app.");
        }
        return;
      }
      const res = await window.__TAURI__.core.invoke("check_for_update");
      stampNow();
      if (res?.currentVersion) setText(verEl, `v${res.currentVersion}`);
      if (res?.available && res?.latestVersion) {
        availableVersion = res.latestVersion;
        setText(pillEl, `Update available`);
        setClass(pillEl, "degraded", false);
        setText(msgEl, res.message || `Version v${res.latestVersion} is ready to install.`);
        setText(btnEl, `Download & Install v${res.latestVersion}`);
      } else {
        availableVersion = null;
        const updStatus = res && typeof res === "object" && typeof res.status === "string" ? res.status : "";
        if (!res || typeof res !== "object") {
          setText(pillEl, "Check failed");
          setClass(pillEl, "degraded", true);
          setText(msgEl, "Update check returned no response.");
        } else if (updStatus === "offline") {
          setText(pillEl, "Offline");
          setClass(pillEl, "degraded", true);
          setText(msgEl, res.message || "Update server unreachable. Check your connection.");
        } else if (res.ok === false || updStatus === "error" || updStatus === "rate_limited" || updStatus === "failed") {
          setText(pillEl, "Check failed");
          setClass(pillEl, "degraded", true);
          setText(msgEl, res.message || "Could not check for updates.");
        } else {
          setText(pillEl, "Up to date");
          setClass(pillEl, "degraded", false);
          setText(msgEl, res.message || "You are running the latest version.");
        }
        setText(btnEl, "Check for updates");
      }
    } catch (err) {
      if (!silent) {
        setText(pillEl, "Check failed");
        setClass(pillEl, "degraded", true);
        setText(msgEl, err?.message || "Could not check for updates.");
      }
    } finally {
      busy = false;
      btnEl.disabled = false;
    }
  };

  const runInstall = async () => {
    if (busy || !IS_TAURI || !window.__TAURI__?.core?.invoke) return;
    busy = true;
    btnEl.disabled = true;
    setText(pillEl, "Downloading…");
    setText(msgEl, `Downloading signed v${availableVersion || ""} installer…`);
    if (wrapEl) wrapEl.classList.remove("hidden");
    if (fillEl) fillEl.style.transform = "scaleX(0)";
    setText(pctEl, "0%");
    setText(speedEl, "0.0 MB/s");

    let unlisten = null;
    try {
      if (window.__TAURI__?.event?.listen) {
        unlisten = await window.__TAURI__.event.listen("update-progress", (evt) => {
          const p = evt?.payload || {};
          const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
          const spd = Number(p.speedMbps) || 0;
          if (fillEl) fillEl.style.transform = `scaleX(${(pct / 100).toFixed(4)})`;
          setText(pctEl, `${pct.toFixed(0)}%`);
          setText(speedEl, `${spd.toFixed(1)} MB/s`);
        });
      }
      await window.__TAURI__.core.invoke("download_and_install_update");
    } catch (err) {
      setText(pillEl, "Install failed");
      setText(msgEl, err?.message || "Update download or signature check failed.");
      btnEl.disabled = false;
      busy = false;
    } finally {
      if (typeof unlisten === "function") unlisten();
    }
  };

  btnEl.addEventListener("click", () => {
    if (availableVersion) runInstall();
    else runCheck(false);
  });

  if (autoEnabled && IS_TAURI) {
    window.setTimeout(() => runCheck(true), 1500);
  }
}

let histReturnFocusEl = null;
let histSelectedEntry = null;

function openHistoryInspector(entry, sourceEl) {
  if (!entry || !els.historyInspector) return;
  histSelectedEntry = entry;
  histReturnFocusEl = sourceEl || document.activeElement;
  state.histSelectedId = entry.id;
  for (const el of els.historyFeed.querySelectorAll(".hist-selected")) {
    el.classList.remove("hist-selected");
  }
  if (sourceEl) sourceEl.classList.add("hist-selected");

  const isAlert = entry.kind === "alert";
  const d = entry.data || {};
  const baitName = String(d.decoy_path || "").split(/[\\/]/).pop() || "Decoy";
  const exeFull = isAlert ? (d.process?.verified_exe_path || "") : "";
  const exeBase = String(exeFull || (isAlert ? d.process?.event_process_name : d.process_name) || "")
    .split(/[\\/]/)
    .filter(Boolean)
    .pop() || "Not recorded";
  const vInfo = isAlert ? normalizeVerdict(d.verdict) : { label: "Trusted", isFrozen: false };
  const outcomeLabel = vInfo.label;
  const shortId = isAlert && d.alert_id
    ? `#${shortEventId(d.alert_id)}`
    : "Trusted";
  const dayDate = d.timestamp_utc ? formatDayKey(d.timestamp_utc) : "";

  setText(els.histInspEventId, dayDate ? `${shortId} · ${dayDate}` : shortId);
  setText(els.histInspTitle, baitName);
  const histKillDetail = isAlert ? formatKillReportDetail(d.kill_report) : "";
  setText(els.histInspOutcome, outcomeLabel);
  setClass(els.histInspOutcome, "is-frost", isAlert && vInfo.isFrozen);
  setClass(els.histInspOutcome, "is-danger", isAlert && vInfo.isWarningOutcome);
  setText(
    els.histInspSummary,
    isAlert
      ? (histKillDetail ? `Recorded decoy access. ${histKillDetail}.` : "Recorded decoy access. Outcome reflects the latest verified state.")
      : `Recorded access exempted by trusted rule (${d.rule || "allowlist"}).`
  );
  setText(els.histInspApp, exeBase);
  setText(els.histInspPid, isAlert && d.process?.pid ? String(d.process.pid) : "Not recorded");
  const sigStatus = isAlert ? (d.process?.signature_status || d.process?.signer_status || "") : "";
  setText(els.histInspSig, sigStatus ? String(sigStatus) : "Not recorded");
  setText(els.histInspTime, formatHumanTime(d.timestamp_utc) || d.timestamp_utc || "—");
  setText(els.histInspExePath, exeFull || "Not recorded");
  setText(els.histInspBaitPath, d.decoy_path || "—");
  setClass(els.histCopyExeBtn, "hidden", !exeFull);

  const shaVal = isAlert ? (d.process?.exe_sha256 || d.process?.sha256 || "") : "";
  setClass(els.histOpenFullBtn, "hidden", !isAlert);
  setClass(els.histCopyShaBtn, "hidden", !shaVal);

  els.historyInspector.classList.remove("hidden");
  if (els.historyLayout) els.historyLayout.classList.add("inspector-open");
  if (els.histInspectorCloseBtn) els.histInspectorCloseBtn.focus({ preventScroll: true });
}

function closeHistoryInspector() {
  if (!els.historyInspector || els.historyInspector.classList.contains("hidden")) return;
  els.historyInspector.classList.add("hidden");
  if (els.historyLayout) els.historyLayout.classList.remove("inspector-open");
  state.histSelectedId = "";
  histSelectedEntry = null;
  for (const el of els.historyFeed.querySelectorAll(".hist-selected")) {
    el.classList.remove("hist-selected");
  }
  if (histReturnFocusEl && typeof histReturnFocusEl.focus === "function") {
    histReturnFocusEl.focus({ preventScroll: true });
  }
  histReturnFocusEl = null;
}

function wireHistoryControls() {
  if (els.histSearchInput) {
    els.histSearchInput.addEventListener("input", () => {
      state.histSearch = els.histSearchInput.value;
      renderCache.feedKey = "";
      if (state.snapshot) renderSnapshot(state.snapshot);
    });
  }
  if (els.histFilterChips) {
    for (const btn of els.histFilterChips.querySelectorAll("[data-hist-filter]")) {
      btn.addEventListener("click", () => {
        state.histFilter = btn.dataset.histFilter || "all";
        for (const b of els.histFilterChips.querySelectorAll("[data-hist-filter]")) {
          setClass(b, "active", b === btn);
        }
        renderCache.feedKey = "";
        if (state.snapshot) renderSnapshot(state.snapshot);
      });
    }
  }
  if (els.histClearFiltersBtn) {
    els.histClearFiltersBtn.addEventListener("click", () => {
      state.histSearch = "";
      state.histFilter = "all";
      if (els.histSearchInput) els.histSearchInput.value = "";
      if (els.histFilterChips) {
        for (const b of els.histFilterChips.querySelectorAll("[data-hist-filter]")) {
          setClass(b, "active", b.dataset.histFilter === "all");
        }
      }
      renderCache.feedKey = "";
      if (state.snapshot) renderSnapshot(state.snapshot);
    });
  }
  if (els.histInspectorCloseBtn) {
    els.histInspectorCloseBtn.addEventListener("click", closeHistoryInspector);
  }
  if (els.histOpenFullBtn) {
    els.histOpenFullBtn.addEventListener("click", () => {
      if (histSelectedEntry && histSelectedEntry.kind === "alert") {
        openIncidentDetail(histSelectedEntry.data);
      }
    });
  }
  if (els.histCopyPathBtn) {
    els.histCopyPathBtn.addEventListener("click", () => {
      const p = histSelectedEntry?.data?.decoy_path || "";
      if (p && navigator.clipboard) {
        navigator.clipboard.writeText(p).then(() => showToast("Bait path copied.")).catch(() => {});
      }
    });
  }
  if (els.histCopyExeBtn) {
    els.histCopyExeBtn.addEventListener("click", () => {
      const p = histSelectedEntry?.data?.process?.verified_exe_path || "";
      if (p && navigator.clipboard) {
        navigator.clipboard.writeText(p).then(() => showToast("Executable path copied.")).catch(() => {});
      }
    });
  }
  if (els.histCopyShaBtn) {
    els.histCopyShaBtn.addEventListener("click", () => {
      const sha = histSelectedEntry?.data?.process?.exe_sha256 || histSelectedEntry?.data?.process?.sha256 || "";
      if (sha && navigator.clipboard) {
        navigator.clipboard.writeText(sha).then(() => showToast("SHA-256 copied.")).catch(() => {});
      }
    });
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.activeView === "history" && els.historyInspector && !els.historyInspector.classList.contains("hidden")) {
      closeHistoryInspector();
    }
  });
}

window.addEventListener("hashchange", applyHashRoute);
wireControls();
wireHistoryControls();
wireAppUpdates();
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
        scheduled_task_installed: Boolean(snap.status?.scheduled_task_installed),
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
