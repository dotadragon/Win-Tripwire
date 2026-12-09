use crate::attribution::ProcessAttribution;
use crate::heuristics::ThreatAssessment;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::env;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use windows::core::{w, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, HANDLE};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteByKey0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmProviderAdd0, FwpmSubLayerAdd0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_FILTER_ENUM_TEMPLATE0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_PROVIDER0,
    FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_MATCH_EQUAL,
};
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpCrackUrl, WinHttpOpen, WinHttpOpenRequest,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts, URL_COMPONENTS,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_INTERNET_SCHEME_HTTPS,
};
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
};

#[link(name = "ntdll")]
extern "system" {
    fn NtSuspendProcess(process_handle: HANDLE) -> i32;
    fn NtResumeProcess(process_handle: HANDLE) -> i32;
}

pub const ALERTS_MAX_BYTES: u64 = 1_048_576;
pub const ALERTS_MAX_ARCHIVES: usize = 3;
pub const TRUSTED_MAX_BYTES: u64 = 262_144;
pub const TRUSTED_MAX_ARCHIVES: usize = 1;
pub const FLIGHT_RECORDER_CAP: usize = 256;

static UUIDV7_LAST_MS_SEQ: AtomicU64 = AtomicU64::new(0);
static JSONL_IO_LOCK: Mutex<()> = Mutex::new(());
static DEBUG_LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn append_debug_log(data_dir: &Path, line: &str) {
    let _guard = DEBUG_LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let log_path = data_dir.join("debug.log");
    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.len() > 524_288 {
            let bak = data_dir.join("debug.log.1");
            let _ = fs::remove_file(&bak);
            let _ = fs::rename(&log_path, &bak);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = writeln!(f, "[{}] {}", now_utc_iso(), line);
    }
}

fn default_true() -> bool {
    true
}

fn default_display_theme() -> String {
    "edgerunners".to_string()
}

fn default_display_brightness() -> String {
    "balanced".to_string()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionTier {
    #[default]
    AlertOnly,
    Balanced,
    Strict,
    Custom,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResponseActions {
    #[serde(default)]
    pub freeze: bool,
    #[serde(default)]
    pub cut_internet: bool,
    #[serde(default)]
    pub offline: bool,
    #[serde(default)]
    pub off_network: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResponseMatrix {
    #[serde(default)]
    pub suspicious: ResponseActions,
    #[serde(default)]
    pub likely_stealer: ResponseActions,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedProcessRule {
    pub id: String,
    pub process_name: String,
    pub exe_path: String,
    pub trusted_at_unix: u64,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeenProcessEntry {
    pub exe_path: String,
    pub process_name: String,
    pub signature_status: String,
    pub touch_count: u64,
    pub last_seen_utc: String,
    pub last_seen_unix: u64,
    pub trusted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineStep {
    pub offset_ms: u64,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyTouchPoint {
    pub date: String,
    pub harmless: u64,
    pub caught: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeatmapDay {
    pub date: String,
    pub caught: u64,
    pub trusted: u64,
    pub notice: u64,
    pub harmless: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthBreakdown {
    pub file_auditing: bool,
    pub flight_recorder: bool,
    pub kernel_guard: bool,
    pub baits: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub protection_tier: ProtectionTier,
    pub webhook_url: Option<String>,
    pub learning_mode_until_unix: Option<u64>,
    #[serde(default = "default_display_theme")]
    pub display_theme: String,
    #[serde(default = "default_display_brightness")]
    pub display_brightness: String,
    #[serde(default = "default_true")]
    pub flight_recorder_enabled: bool,
    #[serde(default = "default_true")]
    pub wallet_bait_enabled: bool,
    #[serde(default)]
    pub canary_tokens_enabled: bool,
    #[serde(default)]
    pub canary_token_url: Option<String>,
    #[serde(default)]
    pub instant_freeze_enabled: bool,
    #[serde(default)]
    pub clipboard_bait_enabled: bool,
    #[serde(default)]
    pub miner_trap_enabled: bool,
    #[serde(default)]
    pub response_matrix: ResponseMatrix,
    #[serde(default)]
    pub trusted_rules: Vec<TrustedProcessRule>,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            protection_tier: ProtectionTier::AlertOnly,
            webhook_url: None,
            learning_mode_until_unix: None,
            display_theme: default_display_theme(),
            display_brightness: default_display_brightness(),
            flight_recorder_enabled: true,
            wallet_bait_enabled: true,
            canary_tokens_enabled: false,
            canary_token_url: None,
            instant_freeze_enabled: false,
            clipboard_bait_enabled: false,
            miner_trap_enabled: false,
            response_matrix: ResponseMatrix::default(),
            trusted_rules: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlightEntry {
    pub timestamp_utc: String,
    pub kind: String,
    pub pid: u32,
    pub actor: String,
    pub detail: String,
}

/// Bounded 256-entry in-RAM ring buffer (< 100 KB) recording context right before hits.
pub struct FlightRecorder {
    entries: VecDeque<FlightEntry>,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self {
            entries: VecDeque::with_capacity(FLIGHT_RECORDER_CAP),
        }
    }
}

impl FlightRecorder {
    pub fn record(&mut self, kind: &str, pid: u32, actor: impl Into<String>, detail: impl Into<String>) {
        if self.entries.len() == FLIGHT_RECORDER_CAP {
            self.entries.pop_front();
        }
        let ts = now_utc_iso();
        self.entries.push_back(FlightEntry {
            timestamp_utc: ts,
            kind: kind.to_string(),
            pid,
            actor: actor.into(),
            detail: detail.into(),
        });
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn recent(&self, limit: usize) -> Vec<FlightEntry> {
        let skip = self.entries.len().saturating_sub(limit);
        self.entries.iter().skip(skip).cloned().collect()
    }
}

pub fn now_utc_iso() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    unix_ms_to_iso8601(ms)
}

pub fn unix_ms_to_iso8601(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let rem_ms = ms % 1000;
    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = sec_of_day / 3600;
    let mm = (sec_of_day % 3600) / 60;
    let ss = sec_of_day % 60;
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{rem_ms:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
pub fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

pub fn date_ymd_from_timestamp(ts: &str) -> Option<String> {
    if let Some(rest) = ts.strip_prefix("unix_ms:") {
        let ms = rest.trim().parse::<u64>().ok()?;
        let iso = unix_ms_to_iso8601(ms);
        return Some(iso[..10].to_string());
    }
    if ts.len() >= 10 && ts.as_bytes()[4] == b'-' && ts.as_bytes()[7] == b'-' {
        return Some(ts[..10].to_string());
    }
    None
}

fn is_base58(s: &str) -> bool {
    s.bytes().all(|b| {
        matches!(
            b,
            b'1'..=b'9'
                | b'A'..=b'H'
                | b'J'..=b'N'
                | b'P'..=b'Z'
                | b'a'..=b'k'
                | b'm'..=b'z'
        )
    })
}

/// Fast O(n) zero-regex crypto wallet address classifier for clipboard swap detection.
pub fn detect_crypto_address(candidate: &str) -> Option<&'static str> {
    let s = candidate.trim();
    if s.is_empty() || s.len() > 110 || s.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if (s.starts_with("bc1") || s.starts_with("tb1"))
        && (26..=62).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Some("BTC-Bech32");
    }
    if (s.starts_with('1') || s.starts_with('3'))
        && (26..=35).contains(&s.len())
        && is_base58(s)
    {
        return Some("BTC-Base58");
    }
    if (s.starts_with("0x") || s.starts_with("0X"))
        && s.len() == 42
        && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Some("ETH-ERC20");
    }
    if s.starts_with('T') && s.len() == 34 && is_base58(s) {
        return Some("TRX-Tron");
    }
    if s.starts_with('4') && s.len() == 95 && is_base58(s) {
        return Some("XMR-Monero");
    }
    if (32..=44).contains(&s.len())
        && is_base58(s)
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_uppercase())
        && s.bytes().any(|b| b.is_ascii_lowercase())
    {
        return Some("SOL-Solana");
    }
    None
}

pub fn detect_clipboard_swap(before: &str, after: &str) -> Option<(&'static str, &'static str)> {
    let b_kind = detect_crypto_address(before)?;
    let a_kind = detect_crypto_address(after)?;
    (before.trim() != after.trim()).then_some((b_kind, a_kind))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertRecord {
    pub alert_id: String,
    pub timestamp_utc: String,
    pub event_id: u32,
    pub decoy_path: String,
    pub category: String,
    pub access_mask: u32,
    pub process: ProcessAttribution,
    pub pid_identity_confirmed: bool,
    pub verdict: String,
    #[serde(default)]
    pub threat: Option<ThreatAssessment>,
    #[serde(default)]
    pub timeline: Vec<TimelineStep>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub touched_files: Vec<String>,
    #[serde(default)]
    pub watched_surfaces: Vec<String>,
    #[serde(default)]
    pub detection_latency_ms: u64,
    #[serde(default)]
    pub network_cut: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedTouchRecord {
    pub touch_id: String,
    pub timestamp_utc: String,
    pub decoy_path: String,
    pub process_name: String,
    pub pid: u32,
    pub rule: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMetrics {
    pub pid: u32,
    pub private_bytes: usize,
    pub working_set_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReaderVerdict {
    BenignSystem { rule: &'static str },
    Alert,
}

/// Generates a monotonic, collision-free RFC 9562 UUIDv7 identifier.
pub fn next_alert_id_uuidv7() -> String {
    let mut now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
        & 0xFFFF_FFFF_FFFF;

    // Pack (ms << 12) | seq into AtomicU64 for lock-free intra-millisecond monotonicity.
    let (ts_ms, seq) = loop {
        let prev = UUIDV7_LAST_MS_SEQ.load(Ordering::Acquire);
        let prev_ms = prev >> 12;
        let prev_seq = prev & 0x0FFF;

        let (next_ms, next_seq) = if now_ms > prev_ms {
            (now_ms, 0)
        } else if prev_seq < 0x0FFF {
            (prev_ms, prev_seq + 1)
        } else {
            now_ms = prev_ms.saturating_add(1);
            (now_ms, 0)
        };

        let packed = (next_ms << 12) | next_seq;
        if UUIDV7_LAST_MS_SEQ
            .compare_exchange_weak(prev, packed, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            break (next_ms, next_seq);
        }
    };

    let mut rand_bytes = [0u8; 8];
    fill_csprng(&mut rand_bytes);

    let mut b = [0u8; 16];
    b[0] = ((ts_ms >> 40) & 0xFF) as u8;
    b[1] = ((ts_ms >> 32) & 0xFF) as u8;
    b[2] = ((ts_ms >> 24) & 0xFF) as u8;
    b[3] = ((ts_ms >> 16) & 0xFF) as u8;
    b[4] = ((ts_ms >> 8) & 0xFF) as u8;
    b[5] = (ts_ms & 0xFF) as u8;
    // Version 7 (0111) + high 4 bits of 12-bit monotonic seq
    b[6] = 0x70 | (((seq >> 8) & 0x0F) as u8);
    b[7] = (seq & 0xFF) as u8;
    // Variant 10xx + 62 bits of CSPRNG entropy
    b[8] = (rand_bytes[0] & 0x3F) | 0x80;
    b[9..16].copy_from_slice(&rand_bytes[1..8]);

    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

pub fn generate_ipc_token_hex() -> String {
    let mut bytes = [0u8; 32];
    fill_csprng(&mut bytes);
    let mut out = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn fill_csprng(buf: &mut [u8]) {
    let status = unsafe {
        BCryptGenRandom(
            BCRYPT_ALG_HANDLE::default(),
            buf,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status.0 != 0 {
        // Fallback entropy only if BCryptGenRandom unexpectedly fails.
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ (std::process::id() as u64);
        for (idx, chunk) in buf.chunks_mut(8).enumerate() {
            let mixed = base.wrapping_add((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let bytes = mixed.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

#[derive(Debug, Clone)]
pub struct SystemPrefixes {
    pub windows_dir: String,
    pub program_files: String,
    pub program_data: String,
}

impl SystemPrefixes {
    pub fn from_env() -> Self {
        let windows_dir = env::var("SystemRoot")
            .or_else(|_| env::var("WINDIR"))
            .unwrap_or_else(|_| r"C:\Windows".to_string())
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let program_files = env::var("ProgramFiles")
            .unwrap_or_else(|_| r"C:\Program Files".to_string())
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let program_data = env::var("ProgramData")
            .unwrap_or_else(|_| r"C:\ProgramData".to_string())
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        Self {
            windows_dir,
            program_files,
            program_data,
        }
    }
}

/// Filters verified benign system readers and user-trusted processes by full OS path.
pub fn classify_reader_for_category(
    attr: &ProcessAttribution,
    sys: &SystemPrefixes,
    category: &str,
    trusted_rules: &[TrustedProcessRule],
) -> ReaderVerdict {
    if attr.pid_reused {
        return ReaderVerdict::Alert;
    }

    // Prefer live QueryFullProcessImageNameW; allow event_process_name only if process exited fast.
    let candidate = match attr.verified_exe_path.as_deref() {
        Some(p) if !p.is_empty() => p,
        _ if attr.process_exited && !attr.event_process_name.is_empty() => &attr.event_process_name,
        _ => return ReaderVerdict::Alert,
    };

    let norm_cand = crate::audit::normalize_win_path(candidate);
    if !norm_cand.is_empty()
        && trusted_rules.iter().any(|r| {
            let rp = crate::audit::normalize_win_path(&r.exe_path);
            !rp.is_empty() && rp == norm_cand
        })
    {
        return ReaderVerdict::BenignSystem {
            rule: "user_trusted_rule",
        };
    }

    let verdict = classify_exe_path(candidate, sys);
    if matches!(
        verdict,
        ReaderVerdict::BenignSystem {
            rule: "windows_shell_surrogate"
        }
    ) && crate::heuristics::is_high_value_decoy_category(category)
    {
        return ReaderVerdict::Alert;
    }
    verdict
}

pub fn classify_exe_path(exe_path: &str, sys: &SystemPrefixes) -> ReaderVerdict {
    let norm = exe_path
        .trim()
        .strip_prefix(r"\\?\")
        .unwrap_or(exe_path.trim())
        .to_ascii_lowercase();

    if norm.contains("..") || norm.is_empty() {
        return ReaderVerdict::Alert;
    }

    // 1. Windows Defender (Platform\<single-version>\<exe> or Program Files\Windows Defender\<exe>)
    let defender_bins = ["msmpeng.exe", "mpcmdrun.exe", "nissrv.exe"];
    let platform_prefix = format!(r"{}\microsoft\windows defender\platform\", sys.program_data);
    if let Some(rest) = norm.strip_prefix(&platform_prefix) {
        if let Some((ver_dir, file)) = rest.split_once('\\') {
            if !ver_dir.is_empty() && !file.contains('\\') && defender_bins.contains(&file) {
                return ReaderVerdict::BenignSystem {
                    rule: "windows_defender",
                };
            }
        }
    }
    let pf_def_prefix = format!(r"{}\windows defender\", sys.program_files);
    if let Some(file) = norm.strip_prefix(&pf_def_prefix) {
        if !file.contains('\\') && defender_bins.contains(&file) {
            return ReaderVerdict::BenignSystem {
                rule: "windows_defender",
            };
        }
    }

    // 2. Windows Search Indexer
    let sys32_prefix = format!(r"{}\system32\", sys.windows_dir);
    if let Some(file) = norm.strip_prefix(&sys32_prefix) {
        if matches!(
            file,
            "searchprotocolhost.exe" | "searchindexer.exe" | "searchfilterhost.exe"
        ) {
            return ReaderVerdict::BenignSystem {
                rule: "windows_search_indexer",
            };
        }
        if file == "dllhost.exe" {
            return ReaderVerdict::BenignSystem {
                rule: "windows_shell_surrogate",
            };
        }
    }

    // 3. Windows Explorer
    if norm == format!(r"{}\explorer.exe", sys.windows_dir) {
        return ReaderVerdict::BenignSystem {
            rule: "windows_explorer",
        };
    }

    ReaderVerdict::Alert
}

pub fn append_rotating_jsonl(
    path: &Path,
    line: &str,
    max_bytes: u64,
    max_archives: usize,
) -> std::io::Result<()> {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    if let Ok(meta) = fs::metadata(path) {
        if meta.len().saturating_add(line.len() as u64 + 1) > max_bytes && max_archives > 0 {
            // If rotation hits a transient sharing violation, fall through and still append the alert.
            let _ = rotate_files(path, max_archives);
        }
    }

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{line}")
}

fn rotate_files(base: &Path, max_archives: usize) -> std::io::Result<()> {
    let base_str = base.to_string_lossy();
    let oldest = PathBuf::from(format!("{base_str}.{max_archives}"));
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for idx in (1..max_archives).rev() {
        let src = PathBuf::from(format!("{base_str}.{idx}"));
        let dst = PathBuf::from(format!("{base_str}.{}", idx + 1));
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let first = PathBuf::from(format!("{base_str}.1"));
    if base.exists() {
        fs::rename(base, first)?;
    }
    Ok(())
}

fn jsonl_paths_oldest_first(base: &Path, max_archives: usize) -> Vec<PathBuf> {
    let base_str = base.to_string_lossy();
    let mut paths = Vec::with_capacity(max_archives + 1);
    for idx in (1..=max_archives).rev() {
        let archive = PathBuf::from(format!("{base_str}.{idx}"));
        if archive.exists() {
            paths.push(archive);
        }
    }
    if base.exists() {
        paths.push(base.to_path_buf());
    }
    paths
}

pub fn build_daily_series_and_heatmap(
    alerts: &[AlertRecord],
    trusted: &[TrustedTouchRecord],
    now_unix_secs: u64,
) -> (Vec<DailyTouchPoint>, Vec<HeatmapDay>) {
    use std::collections::HashMap;
    let mut caught_by_day: HashMap<String, u64> = HashMap::new();
    let mut notice_by_day: HashMap<String, u64> = HashMap::new();
    let mut trusted_by_day: HashMap<String, u64> = HashMap::new();
    let mut harmless_by_day: HashMap<String, u64> = HashMap::new();

    for a in alerts {
        if let Some(d) = date_ymd_from_timestamp(&a.timestamp_utc) {
            if a.verdict == "let_go" {
                *notice_by_day.entry(d).or_insert(0) += 1;
            } else {
                *caught_by_day.entry(d).or_insert(0) += 1;
            }
        }
    }
    for t in trusted {
        if let Some(d) = date_ymd_from_timestamp(&t.timestamp_utc) {
            if t.rule == "learning_mode" {
                *notice_by_day.entry(d.clone()).or_insert(0) += 1;
            } else {
                *trusted_by_day.entry(d.clone()).or_insert(0) += 1;
            }
            *harmless_by_day.entry(d).or_insert(0) += 1;
        }
    }

    let today_days = (now_unix_secs / 86_400) as i64;
    let mut series_30d = Vec::with_capacity(30);
    for offset in (0..30).rev() {
        let (y, m, d) = civil_from_days(today_days - offset);
        let key = format!("{y:04}-{m:02}-{d:02}");
        series_30d.push(DailyTouchPoint {
            harmless: harmless_by_day.get(&key).copied().unwrap_or(0),
            caught: caught_by_day.get(&key).copied().unwrap_or(0),
            date: key,
        });
    }

    let mut heatmap_12w = Vec::with_capacity(84);
    for offset in (0..84).rev() {
        let (y, m, d) = civil_from_days(today_days - offset);
        let key = format!("{y:04}-{m:02}-{d:02}");
        heatmap_12w.push(HeatmapDay {
            caught: caught_by_day.get(&key).copied().unwrap_or(0),
            trusted: trusted_by_day.get(&key).copied().unwrap_or(0),
            notice: notice_by_day.get(&key).copied().unwrap_or(0),
            harmless: harmless_by_day.get(&key).copied().unwrap_or(0),
            date: key,
        });
    }

    (series_30d, heatmap_12w)
}

pub fn update_alert_in_jsonl<F>(
    path: &Path,
    max_archives: usize,
    alert_id: &str,
    mut mutator: F,
) -> Result<bool, String>
where
    F: FnMut(&mut AlertRecord),
{
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut found = false;
    for file_path in jsonl_paths_oldest_first(path, max_archives) {
        let Ok(raw) = fs::read_to_string(&file_path) else {
            continue;
        };
        let mut modified = false;
        let mut out_lines = Vec::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(mut rec) = serde_json::from_str::<AlertRecord>(line) {
                if rec.alert_id == alert_id {
                    mutator(&mut rec);
                    found = true;
                    modified = true;
                }
                if let Ok(ser) = serde_json::to_string(&rec) {
                    out_lines.push(ser);
                    continue;
                }
            }
            out_lines.push(line.to_string());
        }
        if modified {
            let content = if out_lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", out_lines.join("\n"))
            };
            let tmp = file_path.with_extension("jsonl.tmp");
            fs::write(&tmp, content.as_bytes())
                .map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
            fs::rename(&tmp, &file_path)
                .map_err(|e| format!("Failed committing {}: {e}", file_path.display()))?;
        }
    }
    Ok(found)
}

pub fn backup_state_files(data_dir: &Path) -> Result<Option<PathBuf>, String> {
    let files = ["manifest.json", "config.json", "alerts.jsonl", "trusted.jsonl"];
    let any_exists = files.iter().any(|name| data_dir.join(name).exists());
    if !any_exists {
        return Ok(None);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let backups_root = data_dir.join("backups");
    let snap_dir = backups_root.join(format!("backup-{stamp}"));
    fs::create_dir_all(&snap_dir)
        .map_err(|e| format!("Failed creating backup dir {}: {e}", snap_dir.display()))?;
    for name in files {
        let src = data_dir.join(name);
        if src.exists() {
            let dst = snap_dir.join(name);
            fs::copy(&src, &dst)
                .map_err(|e| format!("Failed backing up {}: {e}", src.display()))?;
        }
    }
    if let Ok(entries) = fs::read_dir(&backups_root) {
        let mut dirs: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        while dirs.len() > 5 {
            let oldest = dirs.remove(0);
            let _ = fs::remove_dir_all(oldest);
        }
    }
    Ok(Some(snap_dir))
}

pub fn find_alert_by_id(path: &Path, max_archives: usize, alert_id: &str) -> Option<AlertRecord> {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for file_path in jsonl_paths_oldest_first(path, max_archives) {
        let Ok(file) = File::open(&file_path) else {
            continue;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(rec) = serde_json::from_str::<AlertRecord>(&line) {
                if rec.alert_id == alert_id {
                    return Some(rec);
                }
            }
        }
    }
    None
}

pub fn read_recent_jsonl<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_items: usize,
    max_archives: usize,
) -> Vec<T> {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ring: VecDeque<T> = VecDeque::with_capacity(max_items.min(128));
    for file_path in jsonl_paths_oldest_first(path, max_archives) {
        let Ok(file) = File::open(&file_path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(item) = serde_json::from_str::<T>(&line) {
                if ring.len() == max_items {
                    ring.pop_front();
                }
                ring.push_back(item);
            }
        }
    }
    ring.into_iter().collect()
}

pub fn count_jsonl_lines(path: &Path, max_archives: usize) -> u64 {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut total = 0u64;
    for file_path in jsonl_paths_oldest_first(path, max_archives) {
        let Ok(file) = File::open(&file_path) else {
            continue;
        };
        total += BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter(|l| !l.trim().is_empty())
            .count() as u64;
    }
    total
}

pub fn validate_webhook_url(url: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Webhook URL cannot be empty".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_https = lower.starts_with("https://");
    let is_local_http =
        lower.starts_with("http://127.0.0.1:") || lower.starts_with("http://localhost:");
    if !is_https && !is_local_http {
        return Err(
            "Webhook URL must use https:// (or http://127.0.0.1:<port> / http://localhost:<port>)"
                .to_string(),
        );
    }
    if let Some(host_part) = lower
        .strip_prefix("https://")
        .map(|s| s.split(['/', ':', '?']).next().unwrap_or(""))
    {
        if host_part.starts_with("169.254.") || host_part == "metadata.google.internal" {
            return Err("Webhook URL cannot target cloud metadata / link-local endpoints".to_string());
        }
    }
    Ok(trimmed.to_string())
}

pub fn config_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("config.json")
}

pub fn load_config(data_dir: &Path) -> AgentConfig {
    let path = config_file_path(data_dir);
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AgentConfig>(&raw).ok())
        .unwrap_or_default()
}

pub fn validate_display_theme(theme: &str) -> String {
    match theme {
        "normal" | "chromatic_prism" | "edgerunners" | "crimson_ice" | "emerald_matrix" => {
            theme.to_string()
        }
        _ => default_display_theme(),
    }
}

pub fn validate_display_brightness(level: &str) -> String {
    match level {
        "low" | "balanced" | "vivid" => level.to_string(),
        _ => default_display_brightness(),
    }
}

pub fn save_config(data_dir: &Path, cfg: &AgentConfig) -> Result<(), String> {
    if let Some(ref url) = cfg.webhook_url {
        validate_webhook_url(url)?;
    }
    if let Some(ref url) = cfg.canary_token_url {
        validate_webhook_url(url)?;
    }
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("Failed creating {}: {e}", data_dir.display()))?;
    let path = config_file_path(data_dir);
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed serializing config: {e}"))?;
    fs::write(&tmp, json.as_bytes()).map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Failed committing {}: {e}", path.display()))
}

pub fn current_agent_metrics() -> AgentMetrics {
    let mut mem = PROCESS_MEMORY_COUNTERS_EX {
        cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&mut mem as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            mem.cb,
        )
        .is_ok()
    };
    AgentMetrics {
        pid: std::process::id(),
        private_bytes: if ok { mem.PrivateUsage } else { 0 },
        working_set_bytes: if ok { mem.WorkingSetSize } else { 0 },
    }
}

pub struct WebhookWorker {
    tx: Option<SyncSender<(String, String)>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl WebhookWorker {
    /// Spawns a passive background sender that stays blocked in kernel recv() unless an alert fires.
    pub fn spawn(flight_recorder: Arc<Mutex<FlightRecorder>>) -> Self {
        let (tx, rx) = mpsc::sync_channel::<(String, String)>(32);
        let handle = thread::spawn(move || {
            while let Ok((url, payload_json)) = rx.recv() {
                if let Err(err) = post_webhook_winhttp(&url, &payload_json) {
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("webhook_error", std::process::id(), &url, err);
                    }
                }
            }
        });
        Self {
            tx: Some(tx),
            handle: Some(handle),
        }
    }

    pub fn try_send(&self, url: &str, alert: &AlertRecord) {
        // Metadata only — never read or transmit decoy file contents.
        if let Some(ref tx) = self.tx {
            if let Ok(json) = serde_json::to_string(alert) {
                let _ = tx.try_send((url.to_string(), json));
            }
        }
    }
}

impl Drop for WebhookWorker {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn post_webhook_winhttp(url: &str, body_json: &str) -> Result<(), String> {
    let wide_url: Vec<u16> = url.encode_utf16().collect();
    let mut host_buf = vec![0u16; 256];
    let mut path_buf = vec![0u16; 1024];
    let mut comps = URL_COMPONENTS {
        dwStructSize: std::mem::size_of::<URL_COMPONENTS>() as u32,
        lpszHostName: PWSTR(host_buf.as_mut_ptr()),
        dwHostNameLength: host_buf.len() as u32,
        lpszUrlPath: PWSTR(path_buf.as_mut_ptr()),
        dwUrlPathLength: path_buf.len() as u32,
        ..Default::default()
    };

    unsafe {
        WinHttpCrackUrl(&wide_url, 0, &mut comps)
            .map_err(|e| format!("WinHttpCrackUrl failed: {e}"))?;
    }

    let host_cap = host_buf.len() - 1;
    let host_len = (comps.dwHostNameLength as usize).min(host_cap);
    host_buf[host_len] = 0;
    let path_cap = path_buf.len() - 1;
    let path_len = (comps.dwUrlPathLength as usize).min(path_cap);
    let url_path = if path_len == 0 {
        vec![b'/' as u16, 0]
    } else {
        path_buf[path_len] = 0;
        path_buf[..=path_len].to_vec()
    };

    let session = unsafe {
        WinHttpOpen(
            w!("win-tripwire/0.1"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        )
    };
    if session.is_null() {
        return Err("WinHttpOpen failed".to_string());
    }
    unsafe {
        let _ = WinHttpSetTimeouts(session, 3000, 3000, 3000, 5000);
    }

    let res = (|| -> Result<(), String> {
        let connect = unsafe {
            WinHttpConnect(session, PCWSTR(host_buf.as_ptr()), comps.nPort, 0)
        };
        if connect.is_null() {
            return Err("WinHttpConnect failed".to_string());
        }

        let flags = if comps.nScheme == WINHTTP_INTERNET_SCHEME_HTTPS {
            WINHTTP_FLAG_SECURE
        } else {
            Default::default()
        };
        let req = unsafe {
            WinHttpOpenRequest(
                connect,
                w!("POST"),
                PCWSTR(url_path.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                flags,
            )
        };
        if req.is_null() {
            unsafe {
                let _ = WinHttpCloseHandle(connect);
            }
            return Err("WinHttpOpenRequest failed".to_string());
        }

        let headers: Vec<u16> = "Content-Type: application/json\r\n"
            .encode_utf16()
            .collect();
        let bytes = body_json.as_bytes();
        let send_res = unsafe {
            WinHttpSendRequest(
                req,
                Some(&headers),
                Some(bytes.as_ptr().cast::<c_void>()),
                bytes.len() as u32,
                bytes.len() as u32,
                0,
            )
            .and_then(|()| WinHttpReceiveResponse(req, std::ptr::null_mut()))
            .map_err(|e| format!("WinHttpSendRequest/ReceiveResponse failed: {e}"))
        };

        unsafe {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(connect);
        }
        send_res
    })();

    unsafe {
        let _ = WinHttpCloseHandle(session);
    }
    res
}

const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "explorer.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskmgr.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "dashost.exe",
    "wmiprvse.exe",
    "msmpeng.exe",
    "mpcmdrun.exe",
    "nissrv.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "securityhealthservice.exe",
    "sgrmbroker.exe",
    "tripwire-agent.exe",
    "win-tripwire.exe",
];

const WIN_TRIPWIRE_WFP_PROVIDER: GUID = GUID::from_u128(0x9f7c4a12_3b8e_4d61_9e42_71c3a5002f10);
const WIN_TRIPWIRE_WFP_SUBLAYER: GUID = GUID::from_u128(0x9f7c4a12_3b8e_4d61_9e42_71c3a5002f11);

pub fn is_protected_process(pid: u32, exe_path: Option<&str>, current_pid: u32) -> bool {
    if pid <= 4 || pid == current_pid {
        return true;
    }
    let Some(raw) = exe_path else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let file_name = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    PROTECTED_PROCESS_NAMES.contains(&file_name.as_str())
}

pub fn should_freeze_for_config(
    cfg: &AgentConfig,
    pid_identity_confirmed: bool,
    pid: u32,
    exe_path: Option<&str>,
    current_pid: u32,
    risk_score: u8,
) -> bool {
    if !pid_identity_confirmed || is_protected_process(pid, exe_path, current_pid) {
        return false;
    }
    match cfg.protection_tier {
        ProtectionTier::AlertOnly => false,
        ProtectionTier::Balanced | ProtectionTier::Strict => true,
        ProtectionTier::Custom => {
            if risk_score >= 60 {
                cfg.response_matrix.likely_stealer.freeze
            } else {
                cfg.response_matrix.suspicious.freeze
            }
        }
    }
}

pub fn should_cut_network_for_config(
    cfg: &AgentConfig,
    pid_identity_confirmed: bool,
    exe_path: Option<&str>,
    risk_score: u8,
) -> bool {
    if !pid_identity_confirmed || !is_safe_wfp_target(exe_path) {
        return false;
    }
    match cfg.protection_tier {
        ProtectionTier::AlertOnly | ProtectionTier::Balanced | ProtectionTier::Strict => false,
        ProtectionTier::Custom => {
            if risk_score >= 60 {
                cfg.response_matrix.likely_stealer.cut_internet
                    || cfg.response_matrix.likely_stealer.offline
            } else {
                cfg.response_matrix.suspicious.cut_internet
                    || cfg.response_matrix.suspicious.offline
            }
        }
    }
}

pub fn is_safe_wfp_target(exe_path: Option<&str>) -> bool {
    let Some(raw) = exe_path else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_protected_process(999_999, Some(trimmed), 0) {
        return false;
    }
    let norm = crate::audit::normalize_win_path(trimmed);
    !norm.contains("..") && Path::new(trimmed).is_absolute()
}

pub fn watched_surfaces_summary(cfg: &AgentConfig) -> Vec<String> {
    let mut surfaces = vec![
        "AWS Credentials".to_string(),
        "Chrome Profile 23".to_string(),
        "Edge Profile 23".to_string(),
        "SSH Backup Keys".to_string(),
        "Documents .env".to_string(),
        "Wallet Recovery Note".to_string(),
    ];
    if cfg.wallet_bait_enabled {
        surfaces.push("Exodus & Electrum Wallets".to_string());
    }
    if cfg.clipboard_bait_enabled {
        surfaces.push("Clipboard Crypto Hijack".to_string());
    }
    if cfg.miner_trap_enabled {
        surfaces.push("Loopback Miner Trap".to_string());
    }
    surfaces
}

pub fn suspend_verified_process(pid: u32, expected_create_ticks: u64) -> Result<(), String> {
    if pid <= 4 || pid == std::process::id() {
        return Err(format!("Refusing to suspend protected PID {pid}"));
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| format!("OpenProcess(PID {pid}) failed: {e}"))?;

    let actual_ct = crate::attribution::query_handle_create_time(handle);
    if actual_ct != Some(expected_create_ticks) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "PID {pid} CreateTime mismatch before suspend (expected {expected_create_ticks}, got {actual_ct:?})"
        ));
    }

    let status = unsafe { NtSuspendProcess(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status >= 0 {
        Ok(())
    } else {
        Err(format!(
            "NtSuspendProcess(PID {pid}) failed: NTSTATUS 0x{:08X}",
            status as u32
        ))
    }
}

pub fn resume_verified_process(pid: u32, expected_create_ticks: Option<u64>) -> Result<bool, String> {
    if pid <= 4 || pid == std::process::id() {
        return Ok(false);
    }
    let handle = match unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            if e.code() == ERROR_INVALID_PARAMETER.to_hresult() {
                return Ok(false);
            }
            return Err(format!("OpenProcess(PID {pid}) for resume failed: {e}"));
        }
    };

    if let Some(expected) = expected_create_ticks {
        let actual_ct = crate::attribution::query_handle_create_time(handle);
        if actual_ct != Some(expected) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "PID {pid} CreateTime mismatch before resume (expected {expected}, got {actual_ct:?})"
            ));
        }
    }

    let status = unsafe { NtResumeProcess(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status >= 0 {
        Ok(true)
    } else {
        Err(format!(
            "NtResumeProcess(PID {pid}) failed: NTSTATUS 0x{:08X}",
            status as u32
        ))
    }
}

pub fn terminate_verified_process(
    pid: u32,
    expected_create_ticks: Option<u64>,
    exe_path: Option<&str>,
) -> Result<bool, String> {
    if is_protected_process(pid, exe_path, std::process::id()) {
        return Err(format!("Refusing to terminate protected PID {pid}"));
    }
    let handle = match unsafe {
        OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            if e.code() == ERROR_INVALID_PARAMETER.to_hresult() {
                return Ok(false);
            }
            return Err(format!("OpenProcess(PID {pid}) for kill failed: {e}"));
        }
    };

    if let Some(expected) = expected_create_ticks {
        let actual_ct = crate::attribution::query_handle_create_time(handle);
        if actual_ct != Some(expected) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "PID {pid} CreateTime mismatch before terminate (expected {expected}, got {actual_ct:?})"
            ));
        }
    }

    let res = unsafe { TerminateProcess(handle, 1) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    match res {
        Ok(()) => Ok(true),
        Err(e) => Err(format!("TerminateProcess(PID {pid}) failed: {e}")),
    }
}

pub fn cut_app_network_wfp(exe_path: &str) -> Result<usize, String> {
    if cfg!(test) {
        return Ok(2);
    }
    if !is_safe_wfp_target(Some(exe_path)) {
        return Err(format!("Refusing WFP network cut on protected/invalid path: {exe_path}"));
    }
    let mut wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut app_id_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let app_res = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_mut_ptr()), &mut app_id_ptr) };
    if app_res != 0 || app_id_ptr.is_null() {
        return Err(format!("FwpmGetAppIdFromFileName0 failed (0x{app_res:08X})"));
    }

    let mut engine = HANDLE::default();
    let open_res = unsafe { FwpmEngineOpen0(PCWSTR::null(), 10, None, None, &mut engine) };
    if open_res != 0 {
        let mut p_void = app_id_ptr.cast::<c_void>();
        unsafe {
            FwpmFreeMemory0(&mut p_void);
        }
        return Err(format!("FwpmEngineOpen0 failed (0x{open_res:08X})"));
    }

    let res = (|| -> Result<usize, String> {
        let mut prov_name: Vec<u16> = "Win-Tripwire Guard\0".encode_utf16().collect();
        let provider = FWPM_PROVIDER0 {
            providerKey: WIN_TRIPWIRE_WFP_PROVIDER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(prov_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            ..Default::default()
        };
        let _ = unsafe { FwpmProviderAdd0(engine, &provider, None) };

        let mut sub_name: Vec<u16> = "Win-Tripwire Isolation Sublayer\0".encode_utf16().collect();
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: WIN_TRIPWIRE_WFP_SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sub_name.as_mut_ptr()),
                description: PWSTR::null(),
            },
            providerKey: &WIN_TRIPWIRE_WFP_PROVIDER as *const GUID as *mut GUID,
            weight: 0xFFFF,
            ..Default::default()
        };
        let _ = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };

        let mut added = 0usize;
        for (idx, layer) in [FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6]
            .iter()
            .enumerate()
        {
            let mut filter_name: Vec<u16> =
                format!("Win-Tripwire Block Outbound #{idx}\0").encode_utf16().collect();
            let cond = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                        byteBlob: app_id_ptr,
                    },
                },
            };
            let mut filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(filter_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                providerKey: &WIN_TRIPWIRE_WFP_PROVIDER as *const GUID as *mut GUID,
                layerKey: *layer,
                subLayerKey: WIN_TRIPWIRE_WFP_SUBLAYER,
                numFilterConditions: 1,
                filterCondition: &cond as *const FWPM_FILTER_CONDITION0 as *mut FWPM_FILTER_CONDITION0,
                ..Default::default()
            };
            filter.action.r#type = FWP_ACTION_BLOCK;
            let mut filter_id = 0u64;
            let add_res = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id)) };
            if add_res == 0 {
                added += 1;
            }
        }
        if added == 0 {
            return Err("FwpmFilterAdd0 failed for IPv4/IPv6 layers".to_string());
        }
        Ok(added)
    })();

    let mut p_void = app_id_ptr.cast::<c_void>();
    unsafe {
        FwpmFreeMemory0(&mut p_void);
        let _ = FwpmEngineClose0(engine);
    }
    res
}

pub fn release_all_wfp_filters() -> Result<usize, String> {
    if cfg!(test) {
        return Ok(0);
    }
    let mut engine = HANDLE::default();
    let open_res = unsafe { FwpmEngineOpen0(PCWSTR::null(), 10, None, None, &mut engine) };
    if open_res != 0 {
        return Err(format!("FwpmEngineOpen0 failed (0x{open_res:08X})"));
    }

    let res = (|| -> Result<usize, String> {
        let tpl = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &WIN_TRIPWIRE_WFP_PROVIDER as *const GUID as *mut GUID,
            ..Default::default()
        };
        let mut enum_handle = HANDLE::default();
        let enum_res = unsafe { FwpmFilterCreateEnumHandle0(engine, Some(&tpl), &mut enum_handle) };
        if enum_res != 0 {
            return Ok(0);
        }

        let mut removed = 0usize;
        loop {
            let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
            let mut count = 0u32;
            let next_res = unsafe { FwpmFilterEnum0(engine, enum_handle, 64, &mut entries, &mut count) };
            if next_res != 0 || count == 0 || entries.is_null() {
                break;
            }
            let slice = unsafe { std::slice::from_raw_parts(entries, count as usize) };
            for &fptr in slice {
                if !fptr.is_null() {
                    let key = unsafe { (*fptr).filterKey };
                    if unsafe { FwpmFilterDeleteByKey0(engine, &key) } == 0 {
                        removed += 1;
                    }
                }
            }
            let mut p_entries = entries.cast::<c_void>();
            unsafe {
                FwpmFreeMemory0(&mut p_entries);
            }
        }
        unsafe {
            let _ = FwpmFilterDestroyEnumHandle0(engine, enum_handle);
        }
        Ok(removed)
    })();

    unsafe {
        let _ = FwpmEngineClose0(engine);
    }
    res
}

pub fn apply_active_response(
    alert: &mut AlertRecord,
    cfg: &AgentConfig,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    webhook: &WebhookWorker,
    debug_dir: Option<&Path>,
) {
    apply_active_response_with(
        alert,
        cfg,
        flight_recorder,
        Some(webhook),
        debug_dir,
        suspend_verified_process,
        cut_app_network_wfp,
    );
}

fn apply_active_response_with<F, N>(
    alert: &mut AlertRecord,
    cfg: &AgentConfig,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    webhook: Option<&WebhookWorker>,
    debug_dir: Option<&Path>,
    suspend_fn: F,
    cut_net_fn: N,
) where
    F: FnOnce(u32, u64) -> Result<(), String>,
    N: FnOnce(&str) -> Result<usize, String>,
{
    if alert.watched_surfaces.is_empty() {
        alert.watched_surfaces = watched_surfaces_summary(cfg);
    }
    if alert.touched_files.is_empty() && !alert.decoy_path.is_empty() {
        alert.touched_files.push(alert.decoy_path.clone());
    }

    let risk = alert.threat.as_ref().map(|t| t.risk_score).unwrap_or(20);
    let exe = alert.process.verified_exe_path.as_deref();
    if should_freeze_for_config(
        cfg,
        alert.pid_identity_confirmed,
        alert.process.pid,
        exe,
        std::process::id(),
        risk,
    ) {
        if let Some(ct) = alert.process.create_time_ticks {
            match suspend_fn(alert.process.pid, ct) {
                Ok(()) => {
                    alert.verdict = "frozen".to_string();
                    alert.timeline.push(TimelineStep {
                        offset_ms: 60,
                        label: format!(
                            "Process PID {} suspended via NtSuspendProcess (PID+CreateTime verified)",
                            alert.process.pid
                        ),
                    });
                    if !alert.summary.contains("Frozen") {
                        alert.summary = format!("{} Action: Frozen.", alert.summary.trim_end_matches('.'));
                    }
                    if let Some(dd) = debug_dir {
                        append_debug_log(
                            dd,
                            &format!(
                                "freeze_ok pid={} exe={} decoy={}",
                                alert.process.pid,
                                exe.unwrap_or(&alert.process.event_process_name),
                                alert.decoy_path
                            ),
                        );
                    }
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record(
                            "process_frozen",
                            alert.process.pid,
                            exe.unwrap_or(&alert.process.event_process_name),
                            &alert.decoy_path,
                        );
                    }
                }
                Err(err) => {
                    alert.timeline.push(TimelineStep {
                        offset_ms: 60,
                        label: format!("Freeze skipped: {err}"),
                    });
                    if let Some(dd) = debug_dir {
                        append_debug_log(
                            dd,
                            &format!(
                                "freeze_failed pid={} exe={} err={err}",
                                alert.process.pid,
                                exe.unwrap_or(&alert.process.event_process_name),
                            ),
                        );
                    }
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record(
                            "freeze_failed",
                            alert.process.pid,
                            exe.unwrap_or(&alert.process.event_process_name),
                            err,
                        );
                    }
                }
            }
        } else if let Some(dd) = debug_dir {
            append_debug_log(
                dd,
                &format!("freeze_skipped reason=missing_create_time pid={}", alert.process.pid),
            );
        }
    }

    if should_cut_network_for_config(cfg, alert.pid_identity_confirmed, exe, risk) {
        if let Some(exe_str) = exe {
            match cut_net_fn(exe_str) {
                Ok(cnt) => {
                    alert.network_cut = true;
                    alert.timeline.push(TimelineStep {
                        offset_ms: 85,
                        label: format!("Outbound network isolated via WFP ({cnt} filters applied)"),
                    });
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("network_cut", alert.process.pid, exe_str, format!("{cnt} WFP filters"));
                    }
                }
                Err(err) => {
                    alert.timeline.push(TimelineStep {
                        offset_ms: 85,
                        label: format!("Network cut skipped: {err}"),
                    });
                }
            }
        }
    }

    if let (Some(wh), Some(ref url)) = (webhook, &cfg.webhook_url) {
        wh.try_send(url, alert);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn generates_unique_monotonic_uuidv7_ids() {
        let mut seen = HashSet::new();
        let mut prev = String::new();
        for _ in 0..500 {
            let id = next_alert_id_uuidv7();
            assert_eq!(id.len(), 36);
            assert_eq!(&id[14..15], "7");
            assert!(seen.insert(id.clone()));
            assert!(id > prev);
            prev = id;
        }
    }

    #[test]
    fn filters_only_legitimate_system_paths() {
        let sys = SystemPrefixes {
            windows_dir: r"c:\windows".to_string(),
            program_files: r"c:\program files".to_string(),
            program_data: r"c:\programdata".to_string(),
        };

        assert_eq!(
            classify_exe_path(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe",
                &sys
            ),
            ReaderVerdict::BenignSystem {
                rule: "windows_defender"
            }
        );
        assert_eq!(
            classify_exe_path(r"C:\Windows\System32\SearchProtocolHost.exe", &sys),
            ReaderVerdict::BenignSystem {
                rule: "windows_search_indexer"
            }
        );
        assert_eq!(
            classify_exe_path(r"C:\Windows\explorer.exe", &sys),
            ReaderVerdict::BenignSystem {
                rule: "windows_explorer"
            }
        );
        // Spoofed filename in temp or user folder must NEVER be whitelisted
        assert_eq!(
            classify_exe_path(r"C:\Users\alice\AppData\Local\Temp\MsMpEng.exe", &sys),
            ReaderVerdict::Alert
        );
        assert_eq!(
            classify_exe_path(r"C:\Users\alice\AppData\Local\Temp\explorer.exe", &sys),
            ReaderVerdict::Alert
        );
        assert_eq!(
            classify_exe_path(
                r"C:\ProgramData\Microsoft\Windows Defender\Platform\a\b\MsMpEng.exe",
                &sys
            ),
            ReaderVerdict::Alert
        );
    }

    #[test]
    fn rotates_jsonl_within_bounded_size() {
        let mut dir = env::temp_dir();
        dir.push(format!("win_tripwire_rot_{}", next_alert_id_uuidv7()));
        fs::create_dir(&dir).unwrap();
        let log = dir.join("alerts.jsonl");

        for i in 0..20 {
            append_rotating_jsonl(&log, &format!("{{\"seq\":{i},\"pad\":\"0123456789abcdef\"}}"), 120, 2)
                .unwrap();
        }
        assert!(log.exists());
        assert!(dir.join("alerts.jsonl.1").exists());
        assert!(dir.join("alerts.jsonl.2").exists());
        assert!(!dir.join("alerts.jsonl.3").exists());
        let count = count_jsonl_lines(&log, 2);
        assert!(count > 3 && count <= 12);
        let recent: Vec<serde_json::Value> = read_recent_jsonl(&log, 25, 2);
        assert_eq!(recent.len() as u64, count);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flight_recorder_caps_at_256_and_detects_clipboard_swap() {
        let mut fr = FlightRecorder::default();
        for i in 0..300 {
            fr.record("file_touch", i, "proc.exe", "detail");
        }
        assert_eq!(fr.len(), FLIGHT_RECORDER_CAP);
        assert_eq!(fr.recent(5).len(), 5);

        let swap = detect_clipboard_swap(
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        );
        assert_eq!(swap, Some(("BTC-Bech32", "ETH-ERC20")));
        assert_eq!(
            detect_clipboard_swap(
                "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
                "TN3W4H6rK2ce4vX9YnFQHwKENnHjoxb3m9",
            ),
            Some(("XMR-Monero", "TRX-Tron"))
        );
        assert_eq!(
            detect_crypto_address("7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU"),
            Some("SOL-Solana")
        );
        // Zero false positives on normal text, URLs, and Windows paths
        assert_eq!(detect_crypto_address("https://example.com/wallet/recovery"), None);
        assert_eq!(detect_crypto_address(r"C:\Users\Alice\Documents\notes.txt"), None);
        assert_eq!(detect_crypto_address("QuarterlyFinancialReportSummaryFor2026"), None);
        assert_eq!(
            detect_clipboard_swap("hello world", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
            None
        );
    }

    #[test]
    fn fill_csprng_handles_arbitrary_lengths_and_dllhost_wallet_alerts() {
        for len in [0usize, 1, 7, 8, 15, 32, 65] {
            let mut buf = vec![0u8; len];
            fill_csprng(&mut buf);
        }

        let sys = SystemPrefixes {
            windows_dir: r"c:\windows".to_string(),
            program_files: r"c:\program files".to_string(),
            program_data: r"c:\programdata".to_string(),
        };
        let attr = ProcessAttribution {
            pid: 900,
            event_process_name: r"C:\Windows\System32\dllhost.exe".to_string(),
            verified_exe_path: Some(r"C:\Windows\System32\dllhost.exe".to_string()),
            create_time_ticks: Some(100),
            ..Default::default()
        };
        // dllhost touching browser thumbnails may be benign, but touching wallet/env decoys must alert
        assert_eq!(
            classify_reader_for_category(&attr, &sys, "wallet-exodus", &[]),
            ReaderVerdict::Alert
        );
        assert_eq!(
            classify_reader_for_category(&attr, &sys, "browser-chrome", &[]),
            ReaderVerdict::BenignSystem {
                rule: "windows_shell_surrogate"
            }
        );
    }

    #[test]
    fn concurrent_jsonl_rotation_preserves_valid_records_and_builds_charts() {
        let mut dir = env::temp_dir();
        dir.push(format!("win_tripwire_conc_{}", next_alert_id_uuidv7()));
        fs::create_dir(&dir).unwrap();
        let log = dir.join("alerts.jsonl");
        let log_arc = Arc::new(log.clone());

        let mut handles = Vec::new();
        for tid in 0..4 {
            let p = log_arc.clone();
            handles.push(std::thread::spawn(move || {
                for seq in 0..15 {
                    let line = format!("{{\"tid\":{tid},\"seq\":{seq},\"ts\":\"{}\"}}", now_utc_iso());
                    append_rotating_jsonl(&p, &line, 512, 3).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let total = count_jsonl_lines(&log, 3);
        assert!(total > 0);
        let parsed: Vec<serde_json::Value> = read_recent_jsonl(&log, 100, 3);
        assert_eq!(parsed.len() as u64, total);

        let (series_30d, heatmap_12w) = build_daily_series_and_heatmap(&[], &[], 1_765_000_000);
        assert_eq!(series_30d.len(), 30);
        assert_eq!(heatmap_12w.len(), 84);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_response_policy_gates_tiers_and_protects_os_processes() {
        assert!(is_protected_process(0, None, 9000));
        assert!(is_protected_process(4, Some("System"), 9000));
        assert!(is_protected_process(9000, Some(r"C:\Tools\python.exe"), 9000));
        assert!(is_protected_process(1111, Some(r"C:\Windows\System32\lsass.exe"), 9000));
        assert!(is_protected_process(1112, Some(r"C:\Windows\System32\csrss.exe"), 9000));
        assert!(is_protected_process(1113, Some(r"C:\Program Files\win-tripwire\tripwire-agent.exe"), 9000));
        assert!(!is_protected_process(2222, Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe"), 9000));
        assert!(!is_protected_process(2223, Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"), 9000));

        let mut cfg = AgentConfig::default();
        assert!(!should_freeze_for_config(
            &cfg,
            true,
            2222,
            Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe"),
            9000,
            90
        ));

        cfg.protection_tier = ProtectionTier::Balanced;
        assert!(should_freeze_for_config(
            &cfg,
            true,
            2222,
            Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe"),
            9000,
            40
        ));
        assert!(!should_freeze_for_config(
            &cfg,
            false,
            2222,
            Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe"),
            9000,
            95
        ));
        assert!(!should_freeze_for_config(
            &cfg,
            true,
            1111,
            Some(r"C:\Windows\System32\lsass.exe"),
            9000,
            95
        ));

        cfg.protection_tier = ProtectionTier::Strict;
        assert!(should_freeze_for_config(
            &cfg,
            true,
            2223,
            Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            9000,
            80
        ));

        let fr = Arc::new(Mutex::new(FlightRecorder::default()));
        let mut alert = AlertRecord {
            alert_id: "01J00000000000000000000001".to_string(),
            timestamp_utc: "2026-12-09T00:00:00.000Z".to_string(),
            event_id: 4663,
            decoy_path: r"C:\Users\demo\.ssh\id_ed25519".to_string(),
            category: "ssh-key".to_string(),
            access_mask: 1,
            process: ProcessAttribution {
                pid: 4444,
                event_process_name: "stealer.exe".to_string(),
                verified_exe_path: Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe".to_string()),
                create_time_ticks: Some(123456),
                ..Default::default()
            },
            pid_identity_confirmed: true,
            verdict: "alert".to_string(),
            threat: Some(ThreatAssessment {
                risk_score: 85,
                severity: crate::heuristics::ThreatSeverity::Critical,
                matched_ttps: vec!["suspicious_execution_path".to_string()],
                recommended_action: "Freeze immediately".to_string(),
            }),
            timeline: Vec::new(),
            summary: "stealer.exe opened id_ed25519.".to_string(),
            ..Default::default()
        };

        let mut alert_only = alert.clone();
        let cfg_alert_only = AgentConfig::default();
        apply_active_response_with(
            &mut alert_only,
            &cfg_alert_only,
            &fr,
            None,
            None,
            |_, _| panic!("AlertOnly must never call suspend"),
            |_| panic!("AlertOnly must never cut network"),
        );
        assert_eq!(alert_only.verdict, "alert");

        let mut frozen_pid = 0u32;
        apply_active_response_with(
            &mut alert,
            &cfg,
            &fr,
            None,
            None,
            |pid, ct| {
                assert_eq!(ct, 123456);
                frozen_pid = pid;
                Ok(())
            },
            |_| panic!("Balanced tier must not cut network unless Custom cut_internet set"),
        );
        assert_eq!(frozen_pid, 4444);
        assert_eq!(alert.verdict, "frozen");
        assert!(suspend_verified_process(999_999_999, 1).is_err());
        assert_eq!(terminate_verified_process(999_999_999, Some(1), None), Ok(false));
        assert!(terminate_verified_process(4, None, Some("System")).is_err());
        assert!(terminate_verified_process(std::process::id(), None, None).is_err());
        assert!(is_safe_wfp_target(Some(r"C:\Users\demo\Temp\evil.exe")));
        assert!(!is_safe_wfp_target(Some(r"C:\Windows\System32\svchost.exe")));
    }
}
