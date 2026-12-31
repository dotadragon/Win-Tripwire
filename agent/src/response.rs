use crate::attribution::ProcessAttribution;
use crate::heuristics::ThreatAssessment;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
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
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, HANDLE, WAIT_OBJECT_0,
};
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
    WinHttpQueryHeaders, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetTimeouts,
    URL_COMPONENTS, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_INTERNET_SCHEME_HTTPS, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_ALG_HANDLE, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows::Win32::System::RemoteDesktop::{
    WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcess, TerminateProcess,
    WaitForSingleObject, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE, STARTUPINFOW,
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
    "cyberdeck".to_string()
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
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub signer_status: Option<String>,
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
    /// Opt-in test-only canary URL (reachable probe via `test_trap`, never auto-posted on alert).
    #[serde(default)]
    pub canary_tokens_enabled: bool,
    #[serde(default)]
    pub canary_token_url: Option<String>,
    /// Forces instant pre-ACK process suspension even under AlertOnly/Custom matrix.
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
            clipboard_bait_enabled: true,
            miner_trap_enabled: true,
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

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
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
    #[serde(default)]
    pub wfp_filter_keys: Vec<String>,
    #[serde(default)]
    pub wfp_target_exe: Option<String>,
    #[serde(default)]
    pub network_cut_partial: bool,
    #[serde(default)]
    pub network_cut_error: Option<String>,
    #[serde(default)]
    pub frozen_pids: Vec<u32>,
    #[serde(default)]
    pub kill_report: Option<KillVerificationReport>,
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

fn exe_basename_lower(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed)
}

pub fn is_blocked_trust_lolbin(exe_path: &str, process_name: &str) -> bool {
    let exe_base = exe_basename_lower(exe_path).to_ascii_lowercase();
    let proc_base = exe_basename_lower(process_name).to_ascii_lowercase();
    crate::heuristics::is_lolbin_exe(&exe_base) || crate::heuristics::is_lolbin_exe(&proc_base)
}

/// Builds a cryptographic SHA-256 + Authenticode signer-pinned trust rule, refusing script hosts and LOLBins.
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn create_trusted_process_rule(
    exe_path: &str,
    process_name: &str,
    note: String,
) -> Result<TrustedProcessRule, String> {
    let norm = crate::audit::normalize_win_path(exe_path);
    if norm.is_empty() {
        return Err("exe_path cannot be empty".to_string());
    }
    if is_blocked_trust_lolbin(exe_path, process_name) {
        return Err(format!(
            "Refusing to trust scripting interpreter / Windows LOLBin ({}): trust requires a dedicated non-interpreter executable.",
            exe_basename_lower(exe_path)
        ));
    }
    let sha256 = crate::attribution::compute_file_sha256(Path::new(exe_path)).ok_or_else(|| {
        format!("Cannot compute SHA-256 for executable before trusting: {exe_path}")
    })?;
    let signer_status = crate::attribution::infer_signature_status(Some(exe_path));
    Ok(TrustedProcessRule {
        id: next_alert_id_uuidv7(),
        process_name: process_name.to_string(),
        exe_path: exe_path.to_string(),
        trusted_at_unix: now_unix_secs(),
        note,
        sha256: Some(sha256),
        signer_status: Some(signer_status),
    })
}

/// Filters verified benign system readers and SHA-256 + signer-pinned trusted processes.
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
    if !norm_cand.is_empty() && !is_blocked_trust_lolbin(candidate, &attr.event_process_name) {
        let path_matches: Vec<&TrustedProcessRule> = trusted_rules
            .iter()
            .filter(|r| {
                let rp = crate::audit::normalize_win_path(&r.exe_path);
                !rp.is_empty() && rp == norm_cand
            })
            .collect();
        if !path_matches.is_empty() {
            let mut computed_sha: Option<String> = None;
            let cand_sha = attr.exe_sha256.as_deref().or_else(|| {
                computed_sha = crate::attribution::compute_file_sha256(Path::new(candidate));
                computed_sha.as_deref()
            });
            let computed_signer: Option<String>;
            let cand_signer = if !attr.signature_status.is_empty() {
                attr.signature_status.as_str()
            } else {
                computed_signer =
                    Some(crate::attribution::infer_signature_status(Some(candidate)));
                computed_signer.as_deref().unwrap_or("")
            };
            if let Some(sha) = cand_sha {
                if !cand_signer.is_empty()
                    && path_matches.iter().any(|r| {
                        let rule_sha_ok = r
                            .sha256
                            .as_deref()
                            .is_some_and(|rs| !rs.is_empty() && rs.eq_ignore_ascii_case(sha));
                        let rule_signer_ok = r
                            .signer_status
                            .as_deref()
                            .is_some_and(|rs| !rs.is_empty() && rs == cand_signer);
                        rule_sha_ok && rule_signer_ok
                    })
                {
                    return ReaderVerdict::BenignSystem {
                        rule: "user_trusted_rule",
                    };
                }
            }
        }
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
        if matches!(file, "wbengine.exe" | "vssvc.exe") {
            return ReaderVerdict::BenignSystem {
                rule: "windows_backup_service",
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

pub fn read_recent_and_count_jsonl<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_items: usize,
    max_archives: usize,
) -> (Vec<T>, u64) {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut ring: VecDeque<T> = VecDeque::with_capacity(max_items.min(128));
    let mut total = 0u64;
    for file_path in jsonl_paths_oldest_first(path, max_archives) {
        let Ok(file) = File::open(&file_path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line in reader.lines().map_while(Result::ok) {
            if line.trim().is_empty() {
                continue;
            }
            total += 1;
            if let Ok(item) = serde_json::from_str::<T>(&line) {
                if ring.len() == max_items {
                    ring.pop_front();
                }
                ring.push_back(item);
            }
        }
    }
    (ring.into_iter().collect(), total)
}

pub fn read_recent_jsonl<T: for<'de> Deserialize<'de>>(
    path: &Path,
    max_items: usize,
    max_archives: usize,
) -> Vec<T> {
    read_recent_and_count_jsonl(path, max_items, max_archives).0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingIncidentEntry {
    alert: AlertRecord,
    queued_at_unix: u64,
}

fn pending_incidents_path(data_dir: &Path) -> PathBuf {
    data_dir.join("pending_incidents.json")
}

fn read_pending_entries_unlocked(path: &Path) -> Vec<PendingIncidentEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<PendingIncidentEntry>>(&raw).unwrap_or_default()
}

fn write_pending_entries_unlocked(path: &Path, entries: &[PendingIncidentEntry]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(entries)
        .map_err(|e| format!("Failed serializing pending_incidents.json: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json.as_bytes())
        .map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("Failed committing {}: {e}", path.display()))
}

pub fn enqueue_pending_incident(data_dir: &Path, alert: &AlertRecord) {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = pending_incidents_path(data_dir);
    let mut entries = read_pending_entries_unlocked(&path);
    entries.retain(|e| e.alert.alert_id != alert.alert_id);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    entries.push(PendingIncidentEntry {
        alert: alert.clone(),
        queued_at_unix: now,
    });
    if entries.len() > 32 {
        let excess = entries.len() - 32;
        entries.drain(..excess);
    }
    let _ = write_pending_entries_unlocked(&path, &entries);
}

pub fn ack_pending_incident(data_dir: &Path, alert_id: &str) -> bool {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = pending_incidents_path(data_dir);
    let mut entries = read_pending_entries_unlocked(&path);
    let before = entries.len();
    entries.retain(|e| e.alert.alert_id != alert_id);
    if entries.len() != before {
        let _ = write_pending_entries_unlocked(&path, &entries);
        true
    } else {
        false
    }
}

pub fn load_pending_incidents(data_dir: &Path) -> Vec<AlertRecord> {
    let _guard = JSONL_IO_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = pending_incidents_path(data_dir);
    read_pending_entries_unlocked(&path)
        .into_iter()
        .map(|e| e.alert)
        .collect()
}

pub fn locate_tray_app_exe() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let candidates = [
        exe_dir.join("Win-TripWire.exe"),
        exe_dir.parent().map(|p| p.join("Win-TripWire.exe")).unwrap_or_default(),
        exe_dir.join("dist").join("Win-TripWire.exe"),
        exe_dir
            .parent()
            .map(|p| p.join("dist").join("Win-TripWire.exe"))
            .unwrap_or_default(),
    ];
    candidates.into_iter().find(|p| !p.as_os_str().is_empty() && p.is_file())
}

/// Tier 2: Spawns `Win-Tripwire.exe --incident <alert_id>` from Session 0 into the active user desktop session.
fn spawn_user_process_in_active_session(exe_path: &Path, cmd_line: &str) -> Result<u32, String> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == 0xFFFF_FFFF {
        return Err("No active console user session (WTSGetActiveConsoleSessionId)".to_string());
    }
    let mut user_token = HANDLE::default();
    unsafe { WTSQueryUserToken(session_id, &mut user_token) }
        .map_err(|e| format!("WTSQueryUserToken(session={session_id}) failed: {e}"))?;

    let mut env_block: *mut c_void = std::ptr::null_mut();
    let env_ok = unsafe { CreateEnvironmentBlock(&mut env_block, user_token, false) }.is_ok();

    let mut desktop_wide: Vec<u16> = "winsta0\\default\0".encode_utf16().collect();
    let mut cmd_wide: Vec<u16> = cmd_line
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let exe_wide: Vec<u16> = exe_path
        .as_os_str()
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let work_dir_wide: Option<Vec<u16>> = exe_path.parent().map(|p| {
        p.as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect()
    });

    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        lpDesktop: PWSTR(desktop_wide.as_mut_ptr()),
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    let flags = if env_ok {
        CREATE_UNICODE_ENVIRONMENT
    } else {
        Default::default()
    };

    let res = unsafe {
        CreateProcessAsUserW(
            user_token,
            PCWSTR(exe_wide.as_ptr()),
            PWSTR(cmd_wide.as_mut_ptr()),
            None,
            None,
            false,
            flags,
            env_ok.then_some(env_block as *const c_void),
            work_dir_wide
                .as_ref()
                .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr())),
            &si,
            &mut pi,
        )
    };

    if env_ok && !env_block.is_null() {
        unsafe {
            let _ = DestroyEnvironmentBlock(env_block);
        }
    }
    unsafe {
        let _ = CloseHandle(user_token);
    }

    match res {
        Ok(()) => {
            let pid = pi.dwProcessId;
            unsafe {
                let _ = CloseHandle(pi.hThread);
                let _ = CloseHandle(pi.hProcess);
            }
            Ok(pid)
        }
        Err(e) => Err(format!("CreateProcessAsUserW failed: {e}")),
    }
}

pub fn spawn_desktop_app_in_active_session(exe_path: &Path, alert_id: &str) -> Result<u32, String> {
    let cmd = format!("\"{}\" --incident {}", exe_path.display(), alert_id);
    spawn_user_process_in_active_session(exe_path, &cmd)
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
        "normal" | "chromatic_prism" | "cyberdeck" | "crimson_ice" | "emerald_matrix" => {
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
        if let Some(ref tx) = self.tx {
            if let Ok(json) = build_webhook_payload_json(url, alert) {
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

pub fn is_discord_webhook_url(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://discord.com/api/webhooks/")
        || lower.starts_with("https://discordapp.com/api/webhooks/")
        || lower.starts_with("https://ptb.discord.com/api/webhooks/")
        || lower.starts_with("https://canary.discord.com/api/webhooks/")
}

pub fn build_webhook_payload_json(url: &str, alert: &AlertRecord) -> Result<String, String> {
    if !is_discord_webhook_url(url) {
        return serde_json::to_string(alert).map_err(|e| e.to_string());
    }
    let proc_name = alert
        .process
        .verified_exe_path
        .as_deref()
        .unwrap_or(&alert.process.event_process_name);
    let color: u32 = match alert.verdict.as_str() {
        "killed" => 0x22C55Eu32,
        "frozen" | "exited_before_kill" => 0xF59E0Bu32,
        _ => 0xEF4444u32,
    };
    let mut fields = vec![
        serde_json::json!({ "name": "Process", "value": proc_name, "inline": true }),
        serde_json::json!({ "name": "PID", "value": alert.process.pid.to_string(), "inline": true }),
        serde_json::json!({ "name": "Verdict", "value": alert.verdict, "inline": true }),
        serde_json::json!({ "name": "Decoy", "value": alert.decoy_path, "inline": false }),
        serde_json::json!({
            "name": "Network Cut",
            "value": if alert.network_cut { "Active (WFP)" } else { "No" },
            "inline": true
        }),
    ];
    if let Some(ref kr) = alert.kill_report {
        fields.push(serde_json::json!({
            "name": "Kill Verification",
            "value": format!(
                "{:?} ({}/{} killed, {} surviving, exit={:?}, {}ms)",
                kr.state,
                kr.killed_count,
                kr.total_targets,
                kr.surviving_count,
                kr.root_exit_code,
                kr.kill_latency_ms
            ),
            "inline": false
        }));
    }
    let payload = serde_json::json!({
        "username": "Win-Tripwire",
        "embeds": [{
            "title": format!("Win-Tripwire Alert: {}", alert.verdict),
            "description": alert.summary,
            "color": color,
            "fields": fields,
            "footer": { "text": format!("Win-Tripwire v{}", env!("CARGO_PKG_VERSION")) },
            "timestamp": alert.timestamp_utc
        }]
    });
    serde_json::to_string(&payload).map_err(|e| e.to_string())
}

pub fn build_test_webhook_payload_json(url: &str) -> String {
    if is_discord_webhook_url(url) {
        serde_json::json!({
            "username": "Win-Tripwire",
            "embeds": [{
                "title": "Win-Tripwire Webhook Connected",
                "description": "Live test notification from Win-Tripwire. Decoy triggers, containment actions, and verified kill outcomes will be delivered to this channel.",
                "color": 0x22C55Eu32,
                "fields": [
                    { "name": "Version", "value": format!("v{}", env!("CARGO_PKG_VERSION")), "inline": true },
                    { "name": "Status", "value": "Verified", "inline": true },
                    { "name": "Payload Mode", "value": "Discord Embed", "inline": true }
                ]
            }]
        })
        .to_string()
    } else {
        serde_json::json!({
            "event": "tripwire_webhook_test",
            "version": env!("CARGO_PKG_VERSION"),
            "status": "ok",
            "message": "Win-Tripwire webhook test notification"
        })
        .to_string()
    }
}

fn with_winhttp_request<T, F>(
    url: &str,
    method: PCWSTR,
    headers: Option<&[u16]>,
    body: Option<&[u8]>,
    timeouts: (i32, i32, i32, i32),
    handle_response: F,
) -> Result<T, String>
where
    F: FnOnce(*mut c_void) -> Result<T, String>,
{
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

    let host_len = (comps.dwHostNameLength as usize).min(host_buf.len() - 1);
    host_buf[host_len] = 0;
    let path_len = (comps.dwUrlPathLength as usize).min(path_buf.len() - 1);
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
        let _ = WinHttpSetTimeouts(session, timeouts.0, timeouts.1, timeouts.2, timeouts.3);
    }

    let res = (|| -> Result<T, String> {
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
                method,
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

        let opt_ptr = body.map(|b| b.as_ptr().cast::<c_void>());
        let opt_len = body.map_or(0u32, |b| b.len() as u32);
        let op_res = unsafe {
            WinHttpSendRequest(req, headers, opt_ptr, opt_len, opt_len, 0)
                .and_then(|()| WinHttpReceiveResponse(req, std::ptr::null_mut()))
                .map_err(|e| format!("WinHttpSendRequest/ReceiveResponse failed: {e}"))
        }
        .and_then(|()| handle_response(req));

        unsafe {
            let _ = WinHttpCloseHandle(req);
            let _ = WinHttpCloseHandle(connect);
        }
        op_res
    })();

    unsafe {
        let _ = WinHttpCloseHandle(session);
    }
    res
}

fn post_webhook_winhttp(url: &str, body_json: &str) -> Result<u32, String> {
    let headers: Vec<u16> = "Content-Type: application/json\r\n"
        .encode_utf16()
        .collect();
    let code = with_winhttp_request(
        url,
        w!("POST"),
        Some(&headers),
        Some(body_json.as_bytes()),
        (3000, 3000, 3000, 5000),
        |req| {
            let mut status_code: u32 = 0;
            let mut size = std::mem::size_of::<u32>() as u32;
            unsafe {
                WinHttpQueryHeaders(
                    req,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    PCWSTR::null(),
                    Some((&mut status_code as *mut u32).cast::<c_void>()),
                    &mut size,
                    std::ptr::null_mut(),
                )
                .map_err(|e| format!("Webhook HTTP status query failed: {e}"))?;
            }
            Ok(status_code)
        },
    )?;
    if (200..300).contains(&code) {
        Ok(code)
    } else {
        Err(format!("Webhook endpoint returned HTTP {code}"))
    }
}

pub fn send_test_webhook(raw_url: &str) -> Result<(u32, u64, bool), String> {
    let url = validate_webhook_url(raw_url)?;
    let is_discord = is_discord_webhook_url(&url);
    let body = build_test_webhook_payload_json(&url);
    let t0 = std::time::Instant::now();
    let code = post_webhook_winhttp(&url, &body)?;
    Ok((code, t0.elapsed().as_millis() as u64, is_discord))
}

pub fn probe_canary_url_get(raw: &str) -> Result<(u32, u64), String> {
    let url = validate_webhook_url(raw)?;
    let t0 = std::time::Instant::now();
    let code = with_winhttp_request(
        &url,
        w!("HEAD"),
        None,
        None,
        (2500, 2500, 2500, 3500),
        |req| {
            let mut code: u32 = 0;
            let mut size = std::mem::size_of::<u32>() as u32;
            unsafe {
                WinHttpQueryHeaders(
                    req,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    PCWSTR::null(),
                    Some((&mut code as *mut u32).cast::<c_void>()),
                    &mut size,
                    std::ptr::null_mut(),
                )
                .map_err(|e| format!("HTTP HEAD probe failed: {e}"))?;
            }
            Ok(code)
        },
    )?;
    Ok((code, t0.elapsed().as_millis() as u64))
}

const WIN_TRIPWIRE_WFP_PROVIDER: GUID = GUID::from_u128(0x9f7c4a12_3b8e_4d61_9e42_71c3a5002f10);
const WIN_TRIPWIRE_WFP_SUBLAYER: GUID = GUID::from_u128(0x9f7c4a12_3b8e_4d61_9e42_71c3a5002f11);
const FWP_E_ALREADY_EXISTS_CODE: u32 = 0x8032_0009;
const WFP_STATE_VERSION: u32 = 1;
const FREEZE_STATE_VERSION: u32 = 1;

const SYSTEM32_PROTECTED_NAMES: &[&str] = &[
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
    "sihost.exe",
    "ctfmon.exe",
    "taskmgr.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "dashost.exe",
    "wmiprvse.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "securityhealthservice.exe",
    "sgrmbroker.exe",
];

const DEFENDER_PROTECTED_NAMES: &[&str] = &["msmpeng.exe", "mpcmdrun.exe", "nissrv.exe"];

fn normalize_exe_for_protection(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    let norm = stripped.replace('/', "\\").to_ascii_lowercase();
    if norm.contains("..") || norm.contains('\0') {
        return None;
    }
    Some(norm)
}

fn is_genuine_self_binary(norm_path: &str, sys: &SystemPrefixes) -> bool {
    let Some(file) = norm_path.rsplit('\\').next() else {
        return false;
    };
    if !matches!(file, "tripwire-agent.exe" | "win-tripwire.exe") {
        return false;
    }
    // Trust only the installed Program Files directory or the exact directory of the running binary.
    let pf_prefix = format!(r"{}\win-tripwire\", sys.program_files);
    if let Some(rest) = norm_path.strip_prefix(&pf_prefix) {
        if rest == file || rest == format!(r"bin\{file}") {
            return true;
        }
    }
    if let Ok(cur_exe) = env::current_exe() {
        if let Some(cur_dir) = cur_exe.parent() {
            if let Some(norm_dir) = normalize_exe_for_protection(&cur_dir.to_string_lossy()) {
                let dir_prefix = format!(r"{}\", norm_dir.trim_end_matches('\\'));
                if norm_path.strip_prefix(&dir_prefix) == Some(file) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks whether a process is a genuine protected OS or Win-Tripwire binary using canonical
/// full-path verification (never bare basename matching).
pub fn is_protected_process_with_prefixes(
    pid: u32,
    exe_path: Option<&str>,
    current_pid: u32,
    sys: &SystemPrefixes,
) -> bool {
    if pid <= 4 || pid == current_pid {
        return true;
    }
    let Some(raw) = exe_path else {
        return false;
    };
    let Some(norm) = normalize_exe_for_protection(raw) else {
        return false;
    };

    // Windows Explorer at exact %SystemRoot%\explorer.exe
    if norm == format!(r"{}\explorer.exe", sys.windows_dir) {
        return true;
    }

    // Core Windows system hosts under %SystemRoot%\System32\ or %SystemRoot%\SysWOW64\
    for sub in ["system32", "syswow64"] {
        let prefix = format!(r"{}\{sub}\", sys.windows_dir);
        if let Some(file) = norm.strip_prefix(&prefix) {
            if !file.contains('\\') && SYSTEM32_PROTECTED_NAMES.contains(&file) {
                return true;
            }
        }
    }

    // Windows Defender platform or Program Files directory (single version folder depth only).
    let def_platform = format!(r"{}\microsoft\windows defender\platform\", sys.program_data);
    if let Some(rest) = norm.strip_prefix(&def_platform) {
        if let Some((ver_dir, file)) = rest.split_once('\\') {
            if !ver_dir.is_empty() && !file.contains('\\') && DEFENDER_PROTECTED_NAMES.contains(&file) {
                return true;
            }
        }
    }
    let def_pf = format!(r"{}\windows defender\", sys.program_files);
    if let Some(file) = norm.strip_prefix(&def_pf) {
        if !file.contains('\\') && DEFENDER_PROTECTED_NAMES.contains(&file) {
            return true;
        }
    }

    is_genuine_self_binary(&norm, sys)
}

pub fn is_protected_process(pid: u32, exe_path: Option<&str>, current_pid: u32) -> bool {
    is_protected_process_with_prefixes(pid, exe_path, current_pid, &SystemPrefixes::from_env())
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
    if cfg.instant_freeze_enabled {
        return true;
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
        ProtectionTier::AlertOnly | ProtectionTier::Balanced => false,
        ProtectionTier::Strict => true,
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
        "Chrome & Brave Profiles".to_string(),
        "Edge Profiles".to_string(),
        "SSH Private Keys".to_string(),
        "Documents .env".to_string(),
        "Wallet Recovery Note".to_string(),
    ];
    if cfg.wallet_bait_enabled {
        surfaces.push("Exodus, Electrum & Atomic Wallets".to_string());
    }
    if cfg.clipboard_bait_enabled {
        surfaces.push("Clipboard Crypto Hijack".to_string());
    }
    if cfg.miner_trap_enabled {
        surfaces.push("Loopback Miner Trap".to_string());
    }
    surfaces
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEdge {
    pub pid: u32,
    pub ppid: u32,
}

/// Computes `[root_pid, ...descendants]` in BFS order using O(V + E) parent->children adjacency.
pub fn collect_descendant_pids_from_edges(root_pid: u32, edges: &[ProcEdge]) -> Vec<u32> {
    if root_pid <= 4 {
        return Vec::new();
    }
    let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    for edge in edges {
        if edge.pid > 4 && edge.ppid != edge.pid {
            children_by_parent.entry(edge.ppid).or_default().push(edge.pid);
        }
    }
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let mut ordered = Vec::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);
    ordered.push(root_pid);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_by_parent.get(&cur) {
            for &kid in kids {
                if visited.insert(kid) {
                    ordered.push(kid);
                    queue.push_back(kid);
                }
            }
        }
    }
    ordered
}

fn snapshot_process_tree_pids(root_pid: u32) -> Vec<u32> {
    if root_pid <= 4 {
        return Vec::new();
    }
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return vec![root_pid];
    };
    let mut edges = Vec::new();
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut pe) }.is_ok() {
        loop {
            edges.push(ProcEdge {
                pid: pe.th32ProcessID,
                ppid: pe.th32ParentProcessID,
            });
            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    collect_descendant_pids_from_edges(root_pid, &edges)
}

pub fn suspend_verified_process(pid: u32, expected_create_ticks: u64) -> Result<(), String> {
    suspend_verified_process_tree(pid, expected_create_ticks).map(|_| ())
}

/// Suspends `root_pid` (PID+CreateTime verified) and all verified non-protected descendants.
pub fn suspend_verified_process_tree(
    root_pid: u32,
    expected_create_ticks: u64,
) -> Result<Vec<u32>, String> {
    let detailed = suspend_verified_process_tree_detailed(root_pid, expected_create_ticks, None)?;
    let mut pids = vec![detailed.root.pid];
    for d in detailed.descendants {
        pids.push(d.pid);
    }
    Ok(pids)
}

/// Detailed process-tree suspension returning per-process outcomes for durable freeze state.
pub fn suspend_verified_process_tree_detailed(
    root_pid: u32,
    expected_create_ticks: u64,
    root_exe_hint: Option<&str>,
) -> Result<ProcessTreeSuspendResult, String> {
    if root_pid <= 4 || root_pid == std::process::id() {
        return Err(format!("Refusing to suspend protected PID {root_pid}"));
    }
    let handle = unsafe {
        OpenProcess(
            PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            root_pid,
        )
    }
    .map_err(|e| format!("OpenProcess(PID {root_pid}) failed: {e}"))?;

    let actual_ct = crate::attribution::query_handle_create_time(handle);
    if actual_ct != Some(expected_create_ticks) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "PID {root_pid} CreateTime mismatch before suspend (expected {expected_create_ticks}, got {actual_ct:?})"
        ));
    }
    let root_exe = crate::attribution::query_handle_exe_path(handle)
        .or_else(|| root_exe_hint.map(ToOwned::to_owned));
    let status = unsafe { NtSuspendProcess(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status < 0 {
        return Err(format!(
            "NtSuspendProcess(PID {root_pid}) failed: NTSTATUS 0x{:08X}",
            status as u32
        ));
    }

    let root_id = FrozenProcessIdentity {
        pid: root_pid,
        create_time_ticks: expected_create_ticks,
        exe_path: root_exe.clone(),
        is_root: true,
    };
    let mut outcomes = vec![FrozenProcessOutcome {
        pid: root_pid,
        create_time_ticks: expected_create_ticks,
        exe_path: root_exe,
        is_root: true,
        state: "suspended".to_string(),
        error: None,
    }];
    let mut descendants = Vec::new();
    let mut partial = false;
    let current_pid = std::process::id();
    for child_pid in snapshot_process_tree_pids(root_pid).into_iter().skip(1) {
        let ch = match unsafe {
            OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                child_pid,
            )
        } {
            Ok(h) => h,
            Err(e) => {
                partial = true;
                outcomes.push(FrozenProcessOutcome {
                    pid: child_pid,
                    create_time_ticks: 0,
                    exe_path: None,
                    is_root: false,
                    state: "failed".to_string(),
                    error: Some(format!("OpenProcess failed: {e}")),
                });
                continue;
            }
        };
        let child_exe = crate::attribution::query_handle_exe_path(ch);
        let child_ct = crate::attribution::query_handle_create_time(ch);
        if is_protected_process(child_pid, child_exe.as_deref(), current_pid) {
            outcomes.push(FrozenProcessOutcome {
                pid: child_pid,
                create_time_ticks: child_ct.unwrap_or(0),
                exe_path: child_exe,
                is_root: false,
                state: "skipped_protected".to_string(),
                error: None,
            });
        } else if let Some(ct) = child_ct.filter(|&c| c >= expected_create_ticks) {
            let st = unsafe { NtSuspendProcess(ch) };
            if st >= 0 {
                descendants.push(FrozenProcessIdentity {
                    pid: child_pid,
                    create_time_ticks: ct,
                    exe_path: child_exe.clone(),
                    is_root: false,
                });
                outcomes.push(FrozenProcessOutcome {
                    pid: child_pid,
                    create_time_ticks: ct,
                    exe_path: child_exe,
                    is_root: false,
                    state: "suspended".to_string(),
                    error: None,
                });
            } else {
                partial = true;
                outcomes.push(FrozenProcessOutcome {
                    pid: child_pid,
                    create_time_ticks: ct,
                    exe_path: child_exe,
                    is_root: false,
                    state: "failed".to_string(),
                    error: Some(format!("NtSuspendProcess NTSTATUS 0x{:08X}", st as u32)),
                });
            }
        } else {
            outcomes.push(FrozenProcessOutcome {
                pid: child_pid,
                create_time_ticks: child_ct.unwrap_or(0),
                exe_path: child_exe,
                is_root: false,
                state: "identity_mismatch".to_string(),
                error: Some("descendant CreateTime missing or earlier than root".to_string()),
            });
        }
        unsafe {
            let _ = CloseHandle(ch);
        }
    }
    Ok(ProcessTreeSuspendResult {
        root: root_id,
        descendants,
        outcomes,
        partial,
    })
}

/// Resumes ONLY the single specified process after verifying exact (PID + CreateTime) identity.
/// Does NOT walk or guess descendant processes by creation-time ordering.
pub fn resume_single_verified_process(pid: u32, expected_create_ticks: u64) -> Result<bool, String> {
    if pid <= 4 || pid == std::process::id() {
        return Ok(false);
    }
    if expected_create_ticks == 0 {
        return Err(format!(
            "Refusing to resume PID {pid} without verified CreateTime identity"
        ));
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

    let actual_ct = crate::attribution::query_handle_create_time(handle);
    if actual_ct != Some(expected_create_ticks) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!(
            "PID {pid} CreateTime mismatch before resume (expected {expected_create_ticks}, got {actual_ct:?})"
        ));
    }

    let status = unsafe { NtResumeProcess(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status < 0 {
        return Err(format!(
            "NtResumeProcess(PID {pid}) failed: NTSTATUS 0x{:08X}",
            status as u32
        ));
    }
    Ok(true)
}

pub fn resume_verified_process(pid: u32, expected_create_ticks: Option<u64>) -> Result<bool, String> {
    if pid <= 4 || pid == std::process::id() {
        return Ok(false);
    }
    let tree = snapshot_process_tree_pids(pid);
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

    let root_ct = crate::attribution::query_handle_create_time(handle);
    if let Some(expected) = expected_create_ticks {
        if root_ct != Some(expected) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "PID {pid} CreateTime mismatch before resume (expected {expected}, got {root_ct:?})"
            ));
        }
    }

    let status = unsafe { NtResumeProcess(handle) };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status < 0 {
        return Err(format!(
            "NtResumeProcess(PID {pid}) failed: NTSTATUS 0x{:08X}",
            status as u32
        ));
    }

    let min_ct = expected_create_ticks.or(root_ct).unwrap_or(0);
    let current_pid = std::process::id();
    for child_pid in tree.into_iter().skip(1) {
        if let Ok(ch) = unsafe {
            OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                child_pid,
            )
        } {
            let child_exe = crate::attribution::query_handle_exe_path(ch);
            let child_ct = crate::attribution::query_handle_create_time(ch);
            if !is_protected_process(child_pid, child_exe.as_deref(), current_pid)
                && child_ct.is_some_and(|ct| ct >= min_ct)
            {
                let _ = unsafe { NtResumeProcess(ch) };
            }
            unsafe {
                let _ = CloseHandle(ch);
            }
        }
    }
    Ok(true)
}

const PROCESS_STILL_ACTIVE: u32 = 259;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KillOutcomeState {
    VerifiedTerminated,
    PartialKill,
    ExitedBeforeKill,
    KillFailed,
    RespawnDetected,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessKillEntry {
    pub pid: u32,
    pub create_time_ticks: Option<u64>,
    pub exe_path: Option<String>,
    pub is_root: bool,
    pub state: String,
    pub exit_code: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KillVerificationReport {
    pub state: KillOutcomeState,
    pub root_pid: u32,
    pub root_create_time_ticks: Option<u64>,
    pub root_exe_path: Option<String>,
    pub root_exit_code: Option<u32>,
    pub kill_latency_ms: u64,
    pub total_targets: usize,
    pub killed_count: usize,
    pub surviving_count: usize,
    pub entries: Vec<ProcessKillEntry>,
    pub respawn_pid: Option<u32>,
    pub respawn_latency_ms: Option<u64>,
    pub verified_at_unix: u64,
}

fn query_handle_exit_code(handle: HANDLE, wait_ms: u32) -> Option<u32> {
    let mut exit_code = PROCESS_STILL_ACTIVE;
    if unsafe { GetExitCodeProcess(handle, &mut exit_code) }.is_ok()
        && exit_code != PROCESS_STILL_ACTIVE
    {
        return Some(exit_code);
    }
    if wait_ms > 0 {
        let wait = unsafe { WaitForSingleObject(handle, wait_ms) };
        let mut after_wait = PROCESS_STILL_ACTIVE;
        if unsafe { GetExitCodeProcess(handle, &mut after_wait) }.is_ok()
            && after_wait != PROCESS_STILL_ACTIVE
        {
            return Some(after_wait);
        }
        if wait == WAIT_OBJECT_0 {
            return Some(0);
        }
    }
    None
}

#[allow(dead_code)]
fn is_handle_terminated_or_exiting(handle: HANDLE, wait_ms: u32) -> bool {
    query_handle_exit_code(handle, wait_ms).is_some()
}

pub fn verify_pid_absent(pid: u32, expected_ct: Option<u64>) -> bool {
    let Ok(h) = (unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            false,
            pid,
        )
    }) else {
        return true;
    };
    let ct = crate::attribution::query_handle_create_time(h);
    let exited = query_handle_exit_code(h, 0).is_some();
    unsafe {
        let _ = CloseHandle(h);
    }
    exited || expected_ct.is_some_and(|exp| ct != Some(exp))
}

pub fn classify_kill_outcome(
    root_dead: bool,
    root_exited_before: bool,
    killed_count: usize,
    surviving_count: usize,
) -> KillOutcomeState {
    if root_exited_before && surviving_count == 0 && killed_count == 0 {
        KillOutcomeState::ExitedBeforeKill
    } else if root_dead && surviving_count == 0 {
        KillOutcomeState::VerifiedTerminated
    } else if (root_dead || killed_count > 0) && surviving_count > 0 {
        KillOutcomeState::PartialKill
    } else {
        KillOutcomeState::KillFailed
    }
}

fn open_process_best_effort(pid: u32) -> Result<Option<(HANDLE, bool)>, String> {
    let _ = crate::audit::enable_debug_privilege();
    let full_mask = PROCESS_TERMINATE
        | PROCESS_QUERY_LIMITED_INFORMATION
        | PROCESS_SYNCHRONIZE
        | PROCESS_SUSPEND_RESUME;
    if let Ok(h) = unsafe { OpenProcess(full_mask, false, pid) } {
        return Ok(Some((h, true)));
    }
    let term_mask = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    match unsafe { OpenProcess(term_mask, false, pid) } {
        Ok(h) => Ok(Some((h, false))),
        Err(e) => {
            if e.code() == ERROR_INVALID_PARAMETER.to_hresult() {
                return Ok(None);
            }
            if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                if let Ok(probe) = unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                        false,
                        pid,
                    )
                } {
                    let exiting = query_handle_exit_code(probe, 500).is_some();
                    unsafe {
                        let _ = CloseHandle(probe);
                    }
                    if exiting {
                        return Ok(None);
                    }
                }
            }
            Err(format!("OpenProcess(PID {pid}) for kill failed: {e}"))
        }
    }
}

pub fn terminate_verified_process_detailed(
    pid: u32,
    expected_create_ticks: Option<u64>,
    exe_path: Option<&str>,
) -> Result<KillVerificationReport, String> {
    let started = std::time::Instant::now();
    if is_protected_process(pid, exe_path, std::process::id()) {
        return Err(format!("Refusing to terminate protected PID {pid}"));
    }
    let Some((handle, can_resume)) = open_process_best_effort(pid)? else {
        return Ok(KillVerificationReport {
            state: KillOutcomeState::ExitedBeforeKill,
            root_pid: pid,
            root_create_time_ticks: expected_create_ticks,
            root_exe_path: exe_path.map(str::to_string),
            root_exit_code: None,
            kill_latency_ms: started.elapsed().as_millis() as u64,
            total_targets: 1,
            killed_count: 0,
            surviving_count: 0,
            entries: vec![ProcessKillEntry {
                pid,
                create_time_ticks: expected_create_ticks,
                exe_path: exe_path.map(str::to_string),
                is_root: true,
                state: "exited_before_kill".to_string(),
                exit_code: None,
                error: None,
            }],
            respawn_pid: None,
            respawn_latency_ms: None,
            verified_at_unix: now_unix_secs(),
        });
    };

    let root_ct = crate::attribution::query_handle_create_time(handle);
    let root_exe =
        crate::attribution::query_handle_exe_path(handle).or_else(|| exe_path.map(str::to_string));
    if let Some(expected) = expected_create_ticks {
        if root_ct != Some(expected) {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Err(format!(
                "PID {pid} CreateTime mismatch before terminate (expected {expected}, got {root_ct:?})"
            ));
        }
    }

    if let Some(code) = query_handle_exit_code(handle, 0) {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Ok(KillVerificationReport {
            state: KillOutcomeState::ExitedBeforeKill,
            root_pid: pid,
            root_create_time_ticks: root_ct,
            root_exe_path: root_exe.clone(),
            root_exit_code: Some(code),
            kill_latency_ms: started.elapsed().as_millis() as u64,
            total_targets: 1,
            killed_count: 0,
            surviving_count: 0,
            entries: vec![ProcessKillEntry {
                pid,
                create_time_ticks: root_ct,
                exe_path: root_exe,
                is_root: true,
                state: "exited_before_kill".to_string(),
                exit_code: Some(code),
                error: None,
            }],
            respawn_pid: None,
            respawn_latency_ms: None,
            verified_at_unix: now_unix_secs(),
        });
    }

    if can_resume {
        let _ = unsafe { NtSuspendProcess(handle) };
    }

    let tree = snapshot_process_tree_pids(pid);
    let min_ct = expected_create_ticks.or(root_ct);
    let current_pid = std::process::id();
    let mut entries = Vec::new();
    let mut killed_count = 0usize;
    let mut surviving_count = 0usize;

    for child_pid in tree.into_iter().skip(1).rev() {
        match open_process_best_effort(child_pid) {
            Err(e) => {
                surviving_count += 1;
                entries.push(ProcessKillEntry {
                    pid: child_pid,
                    create_time_ticks: None,
                    exe_path: None,
                    is_root: false,
                    state: "failed".to_string(),
                    exit_code: None,
                    error: Some(e),
                });
            }
            Ok(None) => {
                entries.push(ProcessKillEntry {
                    pid: child_pid,
                    create_time_ticks: None,
                    exe_path: None,
                    is_root: false,
                    state: "exited_before_kill".to_string(),
                    exit_code: None,
                    error: None,
                });
            }
            Ok(Some((ch, child_can_resume))) => {
                let child_exe = crate::attribution::query_handle_exe_path(ch);
                let child_ct = crate::attribution::query_handle_create_time(ch);
                let safe_ct = match min_ct {
                    Some(m) => child_ct.is_some_and(|ct| ct >= m),
                    None => child_ct.is_some(),
                };
                if !safe_ct {
                    unsafe {
                        let _ = CloseHandle(ch);
                    }
                    entries.push(ProcessKillEntry {
                        pid: child_pid,
                        create_time_ticks: child_ct,
                        exe_path: child_exe,
                        is_root: false,
                        state: "identity_mismatch".to_string(),
                        exit_code: None,
                        error: None,
                    });
                } else if is_protected_process(child_pid, child_exe.as_deref(), current_pid) {
                    unsafe {
                        let _ = CloseHandle(ch);
                    }
                    entries.push(ProcessKillEntry {
                        pid: child_pid,
                        create_time_ticks: child_ct,
                        exe_path: child_exe,
                        is_root: false,
                        state: "skipped_protected".to_string(),
                        exit_code: None,
                        error: None,
                    });
                } else {
                    match unsafe { TerminateProcess(ch, 1) } {
                        Ok(()) => {
                            if child_can_resume {
                                let _ = unsafe { NtResumeProcess(ch) };
                            }
                            let exit_code = query_handle_exit_code(ch, 1500);
                            unsafe {
                                let _ = CloseHandle(ch);
                            }
                            let absent = verify_pid_absent(child_pid, child_ct);
                            if exit_code.is_some() && absent {
                                killed_count += 1;
                                entries.push(ProcessKillEntry {
                                    pid: child_pid,
                                    create_time_ticks: child_ct,
                                    exe_path: child_exe,
                                    is_root: false,
                                    state: "verified_terminated".to_string(),
                                    exit_code,
                                    error: None,
                                });
                            } else {
                                surviving_count += 1;
                                entries.push(ProcessKillEntry {
                                    pid: child_pid,
                                    create_time_ticks: child_ct,
                                    exe_path: child_exe,
                                    is_root: false,
                                    state: "still_active".to_string(),
                                    exit_code,
                                    error: Some("child still active after 1500ms wait".to_string()),
                                });
                            }
                        }
                        Err(e) => {
                            if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                                if let Some(c) = query_handle_exit_code(ch, 500) {
                                    unsafe {
                                        let _ = CloseHandle(ch);
                                    }
                                    entries.push(ProcessKillEntry {
                                        pid: child_pid,
                                        create_time_ticks: child_ct,
                                        exe_path: child_exe,
                                        is_root: false,
                                        state: "exited_before_kill".to_string(),
                                        exit_code: Some(c),
                                        error: None,
                                    });
                                    continue;
                                }
                            }
                            unsafe {
                                let _ = CloseHandle(ch);
                            }
                            surviving_count += 1;
                            entries.push(ProcessKillEntry {
                                pid: child_pid,
                                create_time_ticks: child_ct,
                                exe_path: child_exe,
                                is_root: false,
                                state: "failed".to_string(),
                                exit_code: None,
                                error: Some(format!("TerminateProcess(child PID {child_pid}) failed: {e}")),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut root_dead = false;
    let mut root_exited_before = false;
    let mut root_exit_code = None;

    match unsafe { TerminateProcess(handle, 1) } {
        Ok(()) => {
            if can_resume {
                let _ = unsafe { NtResumeProcess(handle) };
            }
            let exit_code = query_handle_exit_code(handle, 1500);
            unsafe {
                let _ = CloseHandle(handle);
            }
            let absent = verify_pid_absent(pid, root_ct);
            if exit_code.is_some() && absent {
                root_dead = true;
                root_exit_code = exit_code;
                killed_count += 1;
                entries.push(ProcessKillEntry {
                    pid,
                    create_time_ticks: root_ct,
                    exe_path: root_exe.clone(),
                    is_root: true,
                    state: "verified_terminated".to_string(),
                    exit_code,
                    error: None,
                });
            } else {
                surviving_count += 1;
                entries.push(ProcessKillEntry {
                    pid,
                    create_time_ticks: root_ct,
                    exe_path: root_exe.clone(),
                    is_root: true,
                    state: "still_active".to_string(),
                    exit_code,
                    error: Some("root process still active after 1500ms wait".to_string()),
                });
            }
        }
        Err(e) => {
            if e.code() == ERROR_ACCESS_DENIED.to_hresult() {
                if let Some(c) = query_handle_exit_code(handle, 500) {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    root_dead = true;
                    root_exited_before = true;
                    root_exit_code = Some(c);
                    entries.push(ProcessKillEntry {
                        pid,
                        create_time_ticks: root_ct,
                        exe_path: root_exe.clone(),
                        is_root: true,
                        state: "exited_before_kill".to_string(),
                        exit_code: Some(c),
                        error: None,
                    });
                } else {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    surviving_count += 1;
                    entries.push(ProcessKillEntry {
                        pid,
                        create_time_ticks: root_ct,
                        exe_path: root_exe.clone(),
                        is_root: true,
                        state: "failed".to_string(),
                        exit_code: None,
                        error: Some(format!("TerminateProcess(PID {pid}) failed: {e}")),
                    });
                }
            } else {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                surviving_count += 1;
                entries.push(ProcessKillEntry {
                    pid,
                    create_time_ticks: root_ct,
                    exe_path: root_exe.clone(),
                    is_root: true,
                    state: "failed".to_string(),
                    exit_code: None,
                    error: Some(format!("TerminateProcess(PID {pid}) failed: {e}")),
                });
            }
        }
    }

    let state = classify_kill_outcome(root_dead, root_exited_before, killed_count, surviving_count);
    let total_targets = entries.len();
    Ok(KillVerificationReport {
        state,
        root_pid: pid,
        root_create_time_ticks: root_ct,
        root_exe_path: root_exe,
        root_exit_code,
        kill_latency_ms: started.elapsed().as_millis() as u64,
        total_targets,
        killed_count,
        surviving_count,
        entries,
        respawn_pid: None,
        respawn_latency_ms: None,
        verified_at_unix: now_unix_secs(),
    })
}

pub fn terminate_verified_process(
    pid: u32,
    expected_create_ticks: Option<u64>,
    exe_path: Option<&str>,
) -> Result<bool, String> {
    let report = terminate_verified_process_detailed(pid, expected_create_ticks, exe_path)?;
    match report.state {
        KillOutcomeState::VerifiedTerminated => Ok(true),
        KillOutcomeState::ExitedBeforeKill => Ok(false),
        _ => {
            let first_err = report
                .entries
                .iter()
                .find_map(|e| e.error.as_deref())
                .unwrap_or("none");
            Err(format!(
                "Kill incomplete (state={:?}, killed={}, surviving={}, first_error={first_err})",
                report.state, report.killed_count, report.surviving_count
            ))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WfpFilterLayer {
    Ipv4,
    Ipv6,
}

impl WfpFilterLayer {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpOwnershipRecord {
    pub target_exe_norm: String,
    pub target_exe: String,
    #[serde(default)]
    pub incident_ids: Vec<String>,
    #[serde(default)]
    pub filter_keys: Vec<String>,
    #[serde(default)]
    pub filter_ids: Vec<u64>,
    #[serde(default)]
    pub created_at_unix: u64,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub failed_layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct WfpOwnershipStore {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub records: Vec<WfpOwnershipRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpCutResult {
    pub target_exe: String,
    pub filter_keys: Vec<String>,
    pub filter_ids: Vec<u64>,
    pub reused_existing: bool,
    pub layers_applied: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpCutFailure {
    pub target_exe: String,
    pub succeeded_layers: Vec<String>,
    pub failed_layers: Vec<String>,
    pub rolled_back_keys: Vec<String>,
    pub rollback_errors: Vec<String>,
    pub message: String,
}

impl std::fmt::Display for WfpCutFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpReleaseResult {
    pub incident_id: String,
    pub deleted_filter_keys: Vec<String>,
    pub kept_shared_for_incidents: Vec<String>,
    pub not_found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WfpReconcileSummary {
    pub merged_duplicates: usize,
    pub pruned_empty_records: usize,
    pub remaining_records: usize,
}

fn wfp_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("wfp_state.json")
}

fn freeze_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("frozen_state.json")
}

fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating state dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(val)
        .map_err(|e| format!("Failed serializing {}: {e}", path.display()))?;
    fs::write(&tmp, body.as_bytes())
        .map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path)
        .map_err(|e| format!("Failed replacing {}: {e}", path.display()))
}

pub fn load_wfp_state_checked(data_dir: &Path) -> Result<WfpOwnershipStore, String> {
    let p = wfp_state_path(data_dir);
    let raw = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WfpOwnershipStore {
                version: WFP_STATE_VERSION,
                records: Vec::new(),
            });
        }
        Err(e) => return Err(format!("Failed reading {}: {e}", p.display())),
    };
    serde_json::from_str(&raw)
        .map_err(|e| format!("Corrupt WFP state {}: {e}", p.display()))
}

pub fn load_wfp_state(data_dir: &Path) -> WfpOwnershipStore {
    load_wfp_state_checked(data_dir).unwrap_or(WfpOwnershipStore {
        version: WFP_STATE_VERSION,
        records: Vec::new(),
    })
}

pub fn save_wfp_state(data_dir: &Path, store: &WfpOwnershipStore) -> Result<(), String> {
    write_json_atomic(&wfp_state_path(data_dir), store)
}

impl WfpOwnershipStore {
    /// Reconciles duplicate target records and removes orphaned entries without incident owners.
    pub fn reconcile(&mut self) -> WfpReconcileSummary {
        let mut by_target: HashMap<String, usize> = HashMap::new();
        let mut merged: Vec<WfpOwnershipRecord> = Vec::new();
        let mut merged_duplicates = 0usize;
        let mut pruned_empty_records = 0usize;

        for mut rec in self.records.drain(..) {
            rec.incident_ids.sort();
            rec.incident_ids.dedup();
            if rec.incident_ids.is_empty() && rec.filter_keys.is_empty() {
                pruned_empty_records += 1;
                continue;
            }
            let key = if rec.target_exe_norm.is_empty() {
                crate::audit::normalize_win_path(&rec.target_exe)
            } else {
                rec.target_exe_norm.clone()
            };
            if let Some(&idx) = by_target.get(&key) {
                merged_duplicates += 1;
                let dst = &mut merged[idx];
                for id in rec.incident_ids {
                    if !dst.incident_ids.contains(&id) {
                        dst.incident_ids.push(id);
                    }
                }
                for fk in rec.filter_keys {
                    if !dst.filter_keys.contains(&fk) {
                        dst.filter_keys.push(fk);
                    }
                }
                for fid in rec.filter_ids {
                    if !dst.filter_ids.contains(&fid) {
                        dst.filter_ids.push(fid);
                    }
                }
                dst.partial |= rec.partial;
                for fl in rec.failed_layers {
                    if !dst.failed_layers.contains(&fl) {
                        dst.failed_layers.push(fl);
                    }
                }
            } else {
                rec.target_exe_norm = key.clone();
                by_target.insert(key, merged.len());
                merged.push(rec);
            }
        }
        self.version = WFP_STATE_VERSION;
        let remaining_records = merged.len();
        self.records = merged;
        WfpReconcileSummary {
            merged_duplicates,
            pruned_empty_records,
            remaining_records,
        }
    }

    /// Applies WFP isolation for `(incident_id, exe_path)` using the provided filter add/delete callbacks.
    /// Deduplicates shared targets, rejects partial IPv4/IPv6 success, and rolls back any layer added
    /// when the companion layer fails.
    #[allow(clippy::result_large_err)]
    pub fn cut_incident<A, D>(
        &mut self,
        incident_id: &str,
        exe_path: &str,
        mut add_filter: A,
        mut delete_filter_by_key: D,
    ) -> Result<WfpCutResult, WfpCutFailure>
    where
        A: FnMut(WfpFilterLayer, &str, &str) -> Result<u64, String>,
        D: FnMut(&str) -> Result<(), String>,
    {
        let norm = crate::audit::normalize_win_path(exe_path);
        if let Some(existing) = self.records.iter_mut().find(|r| r.target_exe_norm == norm && !r.partial) {
            if !existing.incident_ids.iter().any(|id| id == incident_id) {
                existing.incident_ids.push(incident_id.to_string());
            }
            return Ok(WfpCutResult {
                target_exe: existing.target_exe.clone(),
                filter_keys: existing.filter_keys.clone(),
                filter_ids: existing.filter_ids.clone(),
                reused_existing: true,
                layers_applied: existing.filter_keys.len(),
            });
        }

        let mut succeeded_layers = Vec::new();
        let mut failed_layers = Vec::new();
        let mut added_keys = Vec::new();
        let mut added_ids = Vec::new();
        let mut errors = Vec::new();

        for layer in [WfpFilterLayer::Ipv4, WfpFilterLayer::Ipv6] {
            let key_str = next_alert_id_uuidv7();
            match add_filter(layer, exe_path, &key_str) {
                Ok(fid) => {
                    succeeded_layers.push(layer.as_str().to_string());
                    added_keys.push(key_str);
                    added_ids.push(fid);
                }
                Err(err) => {
                    failed_layers.push(layer.as_str().to_string());
                    errors.push(format!("{}: {err}", layer.as_str()));
                }
            }
        }

        if !failed_layers.is_empty() {
            let mut rolled_back_keys = Vec::new();
            let mut rollback_errors = Vec::new();
            for key in &added_keys {
                match delete_filter_by_key(key) {
                    Ok(()) => rolled_back_keys.push(key.clone()),
                    Err(e) => rollback_errors.push(format!("{key}: {e}")),
                }
            }
            let message = format!(
                "Incomplete WFP isolation for {exe_path}: failed [{}], succeeded [{}], rolled_back={}/{} ({})",
                failed_layers.join(","),
                succeeded_layers.join(","),
                rolled_back_keys.len(),
                added_keys.len(),
                errors.join("; ")
            );
            // Only persist if rollback failed to remove a live filter so admin cleanup can track it.
            if !rollback_errors.is_empty() {
                let unremoved: Vec<String> = added_keys
                    .iter()
                    .filter(|k| !rolled_back_keys.contains(k))
                    .cloned()
                    .collect();
                self.records.push(WfpOwnershipRecord {
                    target_exe_norm: norm,
                    target_exe: exe_path.to_string(),
                    incident_ids: vec![incident_id.to_string()],
                    filter_keys: unremoved,
                    filter_ids: Vec::new(),
                    created_at_unix: now_unix_secs(),
                    partial: true,
                    failed_layers: failed_layers.clone(),
                });
            }
            return Err(WfpCutFailure {
                target_exe: exe_path.to_string(),
                succeeded_layers,
                failed_layers,
                rolled_back_keys,
                rollback_errors,
                message,
            });
        }

        self.version = WFP_STATE_VERSION;
        self.records.push(WfpOwnershipRecord {
            target_exe_norm: norm,
            target_exe: exe_path.to_string(),
            incident_ids: vec![incident_id.to_string()],
            filter_keys: added_keys.clone(),
            filter_ids: added_ids.clone(),
            created_at_unix: now_unix_secs(),
            partial: false,
            failed_layers: Vec::new(),
        });

        Ok(WfpCutResult {
            target_exe: exe_path.to_string(),
            filter_keys: added_keys,
            filter_ids: added_ids,
            reused_existing: false,
            layers_applied: 2,
        })
    }

    /// Releases only the filters owned exclusively by `incident_id`.
    /// Shared target filters stay active while any other incident still references them.
    pub fn release_incident<D>(
        &mut self,
        incident_id: &str,
        mut delete_filter_by_key: D,
    ) -> Result<WfpReleaseResult, String>
    where
        D: FnMut(&str) -> Result<(), String>,
    {
        let mut deleted_filter_keys = Vec::new();
        let mut kept_shared_for_incidents = Vec::new();
        let mut delete_errors = Vec::new();
        let mut matched = false;

        let mut i = 0;
        while i < self.records.len() {
            if self.records[i].incident_ids.iter().any(|id| id == incident_id) {
                matched = true;
                self.records[i].incident_ids.retain(|id| id != incident_id);
                if self.records[i].incident_ids.is_empty() {
                    let rec = self.records.remove(i);
                    let mut remaining_keys = Vec::new();
                    for key in rec.filter_keys {
                        match delete_filter_by_key(&key) {
                            Ok(()) => deleted_filter_keys.push(key),
                            Err(e) => {
                                delete_errors.push(format!("{key}: {e}"));
                                remaining_keys.push(key);
                            }
                        }
                    }
                    if !remaining_keys.is_empty() {
                        self.records.insert(
                            i,
                            WfpOwnershipRecord {
                                filter_keys: remaining_keys,
                                ..rec
                            },
                        );
                        i += 1;
                    }
                    continue;
                } else {
                    for other in &self.records[i].incident_ids {
                        if !kept_shared_for_incidents.contains(other) {
                            kept_shared_for_incidents.push(other.clone());
                        }
                    }
                }
            }
            i += 1;
        }

        if !delete_errors.is_empty() {
            return Err(format!(
                "Failed deleting WFP filter key(s) for incident {incident_id}: {}",
                delete_errors.join("; ")
            ));
        }

        Ok(WfpReleaseResult {
            incident_id: incident_id.to_string(),
            deleted_filter_keys,
            kept_shared_for_incidents,
            not_found: !matched,
        })
    }
}

fn parse_guid_key(key: &str) -> Result<GUID, String> {
    let hex: String = key.chars().filter(|c| *c != '-' && *c != '{' && *c != '}').collect();
    if hex.len() != 32 {
        return Err(format!("Invalid WFP filter GUID key: {key}"));
    }
    let val = u128::from_str_radix(&hex, 16)
        .map_err(|_| format!("Non-hex WFP filter GUID key: {key}"))?;
    Ok(GUID::from_u128(val))
}

fn ensure_wfp_provider_and_sublayer(engine: HANDLE) -> Result<(), String> {
    let mut prov_name: Vec<u16> = "Win-Tripwire Guard\0".encode_utf16().collect();
    let provider = FWPM_PROVIDER0 {
        providerKey: WIN_TRIPWIRE_WFP_PROVIDER,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(prov_name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        ..Default::default()
    };
    let prov_res = unsafe { FwpmProviderAdd0(engine, &provider, None) };
    if prov_res != 0 && prov_res != FWP_E_ALREADY_EXISTS_CODE {
        return Err(format!("FwpmProviderAdd0 failed (0x{prov_res:08X})"));
    }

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
    let sub_res = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    if sub_res != 0 && sub_res != FWP_E_ALREADY_EXISTS_CODE {
        return Err(format!("FwpmSubLayerAdd0 failed (0x{sub_res:08X})"));
    }
    Ok(())
}

fn wfp_add_layer_filter(
    engine: HANDLE,
    app_id_ptr: *mut FWP_BYTE_BLOB,
    layer: WfpFilterLayer,
    key_str: &str,
) -> Result<u64, String> {
    let filter_key = parse_guid_key(key_str)?;
    let layer_guid = match layer {
        WfpFilterLayer::Ipv4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        WfpFilterLayer::Ipv6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    };
    let mut filter_name: Vec<u16> = format!("Win-Tripwire Block Outbound ({})\0", layer.as_str())
        .encode_utf16()
        .collect();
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
        filterKey: filter_key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(filter_name.as_mut_ptr()),
            description: PWSTR::null(),
        },
        providerKey: &WIN_TRIPWIRE_WFP_PROVIDER as *const GUID as *mut GUID,
        layerKey: layer_guid,
        subLayerKey: WIN_TRIPWIRE_WFP_SUBLAYER,
        numFilterConditions: 1,
        filterCondition: &cond as *const FWPM_FILTER_CONDITION0 as *mut FWPM_FILTER_CONDITION0,
        ..Default::default()
    };
    filter.action.r#type = FWP_ACTION_BLOCK;
    let mut filter_id = 0u64;
    let add_res = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id)) };
    if add_res != 0 {
        return Err(format!("FwpmFilterAdd0({}) failed (0x{add_res:08X})", layer.as_str()));
    }
    Ok(filter_id)
}

fn wfp_delete_filter_by_key_str(engine: HANDLE, key_str: &str) -> Result<(), String> {
    let filter_key = parse_guid_key(key_str)?;
    let del_res = unsafe { FwpmFilterDeleteByKey0(engine, &filter_key) };
    // FWP_E_FILTER_NOT_FOUND (0x80320003) means the filter is already gone.
    if del_res != 0 && del_res != 0x8032_0003 {
        return Err(format!("FwpmFilterDeleteByKey0({key_str}) failed (0x{del_res:08X})"));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
pub fn cut_app_network_wfp_for_incident(
    data_dir: &Path,
    incident_id: &str,
    exe_path: &str,
) -> Result<WfpCutResult, WfpCutFailure> {
    if !is_safe_wfp_target(Some(exe_path)) {
        return Err(WfpCutFailure {
            target_exe: exe_path.to_string(),
            succeeded_layers: Vec::new(),
            failed_layers: vec!["ipv4".into(), "ipv6".into()],
            rolled_back_keys: Vec::new(),
            rollback_errors: Vec::new(),
            message: format!("Refusing WFP network cut on protected/invalid path: {exe_path}"),
        });
    }
    let mut store = load_wfp_state(data_dir);
    let _ = store.reconcile();

    if cfg!(test) {
        let res = store.cut_incident(incident_id, exe_path, |_layer, _exe, _key| Ok(1), |_key| Ok(()));
        let _ = save_wfp_state(data_dir, &store);
        return res;
    }

    let mut wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut app_id_ptr: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
    let app_res = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide.as_mut_ptr()), &mut app_id_ptr) };
    if app_res != 0 || app_id_ptr.is_null() {
        return Err(WfpCutFailure {
            target_exe: exe_path.to_string(),
            succeeded_layers: Vec::new(),
            failed_layers: vec!["ipv4".into(), "ipv6".into()],
            rolled_back_keys: Vec::new(),
            rollback_errors: Vec::new(),
            message: format!("FwpmGetAppIdFromFileName0 failed (0x{app_res:08X})"),
        });
    }

    let mut engine = HANDLE::default();
    let open_res = unsafe { FwpmEngineOpen0(PCWSTR::null(), 10, None, None, &mut engine) };
    if open_res != 0 {
        let mut p_void = app_id_ptr.cast::<c_void>();
        unsafe {
            FwpmFreeMemory0(&mut p_void);
        }
        return Err(WfpCutFailure {
            target_exe: exe_path.to_string(),
            succeeded_layers: Vec::new(),
            failed_layers: vec!["ipv4".into(), "ipv6".into()],
            rolled_back_keys: Vec::new(),
            rollback_errors: Vec::new(),
            message: format!("FwpmEngineOpen0 failed (0x{open_res:08X})"),
        });
    }

    let outcome = match ensure_wfp_provider_and_sublayer(engine) {
        Ok(()) => store.cut_incident(
            incident_id,
            exe_path,
            |layer, _exe, key| wfp_add_layer_filter(engine, app_id_ptr, layer, key),
            |key| wfp_delete_filter_by_key_str(engine, key),
        ),
        Err(msg) => Err(WfpCutFailure {
            target_exe: exe_path.to_string(),
            succeeded_layers: Vec::new(),
            failed_layers: vec!["ipv4".into(), "ipv6".into()],
            rolled_back_keys: Vec::new(),
            rollback_errors: Vec::new(),
            message: msg,
        }),
    };

    let mut p_void = app_id_ptr.cast::<c_void>();
    unsafe {
        FwpmFreeMemory0(&mut p_void);
        let _ = FwpmEngineClose0(engine);
    }
    let _ = save_wfp_state(data_dir, &store);
    outcome
}

pub fn release_wfp_for_incident(data_dir: &Path, incident_id: &str) -> Result<WfpReleaseResult, String> {
    let mut store = load_wfp_state(data_dir);
    let _ = store.reconcile();

    if cfg!(test) {
        let res = store.release_incident(incident_id, |_key| Ok(()))?;
        save_wfp_state(data_dir, &store)?;
        return Ok(res);
    }

    let mut engine = HANDLE::default();
    let open_res = unsafe { FwpmEngineOpen0(PCWSTR::null(), 10, None, None, &mut engine) };
    if open_res != 0 {
        return Err(format!("FwpmEngineOpen0 failed (0x{open_res:08X})"));
    }

    let res = store.release_incident(incident_id, |key| wfp_delete_filter_by_key_str(engine, key));
    unsafe {
        let _ = FwpmEngineClose0(engine);
    }
    let release = res?;
    save_wfp_state(data_dir, &store)?;
    Ok(release)
}

pub fn cut_app_network_wfp(exe_path: &str) -> Result<usize, String> {
    let data_dir = crate::decoys::system_data_dir();
    let synthetic_id = format!("direct-{}", next_alert_id_uuidv7());
    cut_app_network_wfp_for_incident(&data_dir, &synthetic_id, exe_path)
        .map(|r| r.layers_applied)
        .map_err(|e| e.message)
}

/// Administrative cleanup only: removes ALL filters under the Win-Tripwire WFP provider.
/// Never call this for single-incident release/kill/resume actions.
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
            return Err(format!("FwpmFilterCreateEnumHandle0 failed (0x{enum_res:08X})"));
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

// --- Frozen-process lifecycle & startup reconciliation ---

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrozenProcessIdentity {
    pub pid: u32,
    pub create_time_ticks: u64,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub is_root: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrozenProcessOutcome {
    pub pid: u32,
    pub create_time_ticks: u64,
    #[serde(default)]
    pub exe_path: Option<String>,
    #[serde(default)]
    pub is_root: bool,
    /// One of: "pending", "suspended", "failed", "skipped_protected", "exited", "identity_mismatch", "released", "killed".
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProcessTreeSuspendResult {
    pub root: FrozenProcessIdentity,
    pub descendants: Vec<FrozenProcessIdentity>,
    pub outcomes: Vec<FrozenProcessOutcome>,
    pub partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrozenIncidentRecord {
    #[serde(default)]
    pub operation_id: String,
    pub alert_id: String,
    /// One of: "pre_ack_auto", "post_ack_auto", "manual_ipc".
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub provisional: bool,
    pub root: FrozenProcessIdentity,
    #[serde(default)]
    pub descendants: Vec<FrozenProcessIdentity>,
    #[serde(default)]
    pub outcomes: Vec<FrozenProcessOutcome>,
    #[serde(default)]
    pub frozen_at_unix: u64,
    /// One of: "provisional", "active", "partial", "exited", "identity_mismatch", "released", "killed", "failed".
    #[serde(default)]
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FreezeStateStore {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub records: Vec<FrozenIncidentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct FreezeReconciliationReport {
    pub retained_frozen: usize,
    pub promoted_provisionals: usize,
    pub pruned_exited: usize,
    pub identity_mismatches: Vec<String>,
    pub corrupt_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ContainmentReleaseReport {
    pub resumed_pids: Vec<u32>,
    pub skipped_exited_pids: Vec<u32>,
    pub refused_mismatch_pids: Vec<u32>,
    pub resume_errors: Vec<String>,
    pub deleted_wfp_filter_keys: Vec<String>,
    pub wfp_errors: Vec<String>,
    pub corrupt_state_errors: Vec<String>,
}

pub fn load_freeze_state_checked(data_dir: &Path) -> Result<FreezeStateStore, String> {
    let p = freeze_state_path(data_dir);
    let raw = match fs::read_to_string(&p) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FreezeStateStore {
                version: FREEZE_STATE_VERSION,
                records: Vec::new(),
            });
        }
        Err(e) => return Err(format!("Failed reading {}: {e}", p.display())),
    };
    serde_json::from_str(&raw)
        .map_err(|e| format!("Corrupt freeze state {}: {e}", p.display()))
}

pub fn load_freeze_state(data_dir: &Path) -> FreezeStateStore {
    load_freeze_state_checked(data_dir).unwrap_or(FreezeStateStore {
        version: FREEZE_STATE_VERSION,
        records: Vec::new(),
    })
}

pub fn check_persisted_state_health(data_dir: &Path) -> Vec<String> {
    let mut errs = Vec::new();
    if let Err(e) = load_freeze_state_checked(data_dir) {
        errs.push(e);
    }
    if let Err(e) = load_wfp_state_checked(data_dir) {
        errs.push(e);
    }
    errs
}

pub fn save_freeze_state(data_dir: &Path, store: &FreezeStateStore) -> Result<(), String> {
    write_json_atomic(&freeze_state_path(data_dir), store)
}

impl FreezeStateStore {
    pub fn record_frozen(&mut self, mut record: FrozenIncidentRecord) {
        self.version = FREEZE_STATE_VERSION;
        if record.operation_id.is_empty() {
            record.operation_id = next_alert_id_uuidv7();
        }
        // Prevent duplicate records for the same live (pid, create_time_ticks) identity.
        if let Some(existing) = self.records.iter_mut().find(|r| {
            (!record.alert_id.is_empty() && r.alert_id == record.alert_id)
                || (r.root.pid == record.root.pid
                    && r.root.create_time_ticks == record.root.create_time_ticks
                    && matches!(r.state.as_str(), "provisional" | "active" | "partial"))
        }) {
            if !record.alert_id.is_empty() {
                existing.alert_id = record.alert_id;
            }
            existing.provisional = record.provisional;
            if !record.source.is_empty() {
                existing.source = record.source;
            }
            if record.root.exe_path.is_some() {
                existing.root.exe_path = record.root.exe_path;
            }
            if !record.descendants.is_empty() {
                existing.descendants = record.descendants;
            }
            if !record.outcomes.is_empty() {
                existing.outcomes = record.outcomes;
            }
            existing.state = record.state;
            return;
        }
        self.records.push(record);
    }

    /// Creates a durable provisional freeze operation BEFORE NtSuspendProcess runs.
    /// Returns the operation_id (reusing an existing active/provisional record for the same PID+CreateTime).
    pub fn begin_provisional(
        &mut self,
        source: &str,
        alert_id: Option<&str>,
        pid: u32,
        create_time_ticks: u64,
        exe_path: Option<&str>,
    ) -> String {
        self.version = FREEZE_STATE_VERSION;
        if let Some(existing) = self.records.iter_mut().find(|r| {
            r.root.pid == pid
                && r.root.create_time_ticks == create_time_ticks
                && matches!(r.state.as_str(), "provisional" | "active" | "partial")
        }) {
            if existing.operation_id.is_empty() {
                existing.operation_id = next_alert_id_uuidv7();
            }
            if let Some(aid) = alert_id.filter(|s| !s.is_empty()) {
                existing.alert_id = aid.to_string();
                existing.provisional = false;
            }
            return existing.operation_id.clone();
        }
        let op_id = next_alert_id_uuidv7();
        self.records.push(FrozenIncidentRecord {
            operation_id: op_id.clone(),
            alert_id: alert_id.unwrap_or("").to_string(),
            source: source.to_string(),
            provisional: alert_id.is_none_or(|s| s.is_empty()),
            root: FrozenProcessIdentity {
                pid,
                create_time_ticks,
                exe_path: exe_path.map(ToOwned::to_owned),
                is_root: true,
            },
            descendants: Vec::new(),
            outcomes: vec![FrozenProcessOutcome {
                pid,
                create_time_ticks,
                exe_path: exe_path.map(ToOwned::to_owned),
                is_root: true,
                state: "pending".to_string(),
                error: None,
            }],
            frozen_at_unix: now_unix_secs(),
            state: "provisional".to_string(),
        });
        op_id
    }

    pub fn finalize_operation(
        &mut self,
        operation_id: &str,
        alert_id: Option<&str>,
        descendants: Vec<FrozenProcessIdentity>,
        outcomes: Vec<FrozenProcessOutcome>,
        final_state: &str,
    ) -> bool {
        if let Some(rec) = self
            .records
            .iter_mut()
            .find(|r| r.operation_id == operation_id)
        {
            if let Some(aid) = alert_id.filter(|s| !s.is_empty()) {
                rec.alert_id = aid.to_string();
                rec.provisional = false;
            }
            rec.descendants = descendants;
            rec.outcomes = outcomes;
            rec.state = final_state.to_string();
            return true;
        }
        false
    }

    /// Correlates a pre-ACK provisional record with a later AlertRecord strictly by (PID + CreateTime).
    pub fn correlate_alert(&mut self, pid: u32, create_time_ticks: u64, alert_id: &str) -> bool {
        if let Some(rec) = self.records.iter_mut().find(|r| {
            r.root.pid == pid
                && r.root.create_time_ticks == create_time_ticks
                && matches!(r.state.as_str(), "provisional" | "active" | "partial")
        }) {
            rec.alert_id = alert_id.to_string();
            rec.provisional = false;
            return true;
        }
        false
    }

    pub fn mark_state(&mut self, alert_id: &str, new_state: &str) {
        if let Some(rec) = self.records.iter_mut().find(|r| r.alert_id == alert_id) {
            rec.state = new_state.to_string();
        }
    }

    /// Safe crash-recovery policy: NEVER blindly auto-resume suspected malware or reused PIDs.
    /// - Matching (PID + CreateTime): keep frozen and report as `retained_frozen`.
    /// - Provisional orphan matching live (PID + CreateTime): promote to `"active"` and retain.
    /// - Exited process: mark `"exited"` and count in `pruned_exited`.
    /// - CreateTime mismatch (PID reused): mark `"identity_mismatch"`, never touch it, report it.
    pub fn reconcile_with<F>(&mut self, mut query_create_time: F) -> FreezeReconciliationReport
    where
        F: FnMut(u32) -> Option<u64>,
    {
        let mut report = FreezeReconciliationReport::default();
        for rec in &mut self.records {
            let was_provisional = rec.state == "provisional" || rec.provisional;
            if !matches!(rec.state.as_str(), "active" | "partial" | "provisional" | "") {
                continue;
            }
            match query_create_time(rec.root.pid) {
                Some(ct) if ct == rec.root.create_time_ticks => {
                    if was_provisional {
                        rec.state = if rec.outcomes.iter().any(|o| o.state == "failed") {
                            "partial".to_string()
                        } else {
                            "active".to_string()
                        };
                        report.promoted_provisionals += 1;
                    }
                    report.retained_frozen += 1;
                }
                Some(ct) => {
                    rec.state = "identity_mismatch".to_string();
                    report.identity_mismatches.push(format!(
                        "op={} alert={} pid={} expected_ct={} actual_ct={}",
                        rec.operation_id, rec.alert_id, rec.root.pid, rec.root.create_time_ticks, ct
                    ));
                }
                None => {
                    rec.state = "exited".to_string();
                    report.pruned_exited += 1;
                }
            }
        }
        self.version = FREEZE_STATE_VERSION;
        report
    }
}

pub fn begin_provisional_freeze(
    data_dir: &Path,
    source: &str,
    alert_id: Option<&str>,
    pid: u32,
    create_time_ticks: u64,
    exe_path: Option<&str>,
) -> Result<String, String> {
    let mut store = load_freeze_state_checked(data_dir)?;
    let op_id = store.begin_provisional(source, alert_id, pid, create_time_ticks, exe_path);
    save_freeze_state(data_dir, &store)?;
    Ok(op_id)
}

pub fn finalize_freeze_operation(
    data_dir: &Path,
    operation_id: &str,
    alert_id: Option<&str>,
    descendants: Vec<FrozenProcessIdentity>,
    outcomes: Vec<FrozenProcessOutcome>,
    final_state: &str,
) -> Result<(), String> {
    let mut store = load_freeze_state_checked(data_dir)?;
    store.finalize_operation(operation_id, alert_id, descendants, outcomes, final_state);
    save_freeze_state(data_dir, &store)
}

pub fn correlate_provisional_freeze_with_alert(
    data_dir: &Path,
    pid: u32,
    create_time_ticks: u64,
    alert_id: &str,
) -> bool {
    let Ok(mut store) = load_freeze_state_checked(data_dir) else {
        return false;
    };
    if store.correlate_alert(pid, create_time_ticks, alert_id) {
        let _ = save_freeze_state(data_dir, &store);
        return true;
    }
    false
}

pub fn reconcile_frozen_state_on_startup(data_dir: &Path) -> FreezeReconciliationReport {
    let mut store = match load_freeze_state_checked(data_dir) {
        Ok(s) => s,
        Err(e) => {
            return FreezeReconciliationReport {
                corrupt_error: Some(e),
                ..Default::default()
            };
        }
    };
    let report = store.reconcile_with(|pid| {
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let ct = crate::attribution::query_handle_create_time(h);
        unsafe {
            let _ = CloseHandle(h);
        }
        ct
    });
    let _ = save_freeze_state(data_dir, &store);
    report
}

/// Releases ONLY Win-Tripwire-owned containment (identity-verified frozen processes + owned WFP filter keys).
/// Used on clean administrator stop and by elevated `wtw recovery --release`.
/// Never calls unrestricted `release_all_wfp_filters()` and never touches mismatched/reused PIDs.
pub fn release_owned_containment_with<R, D>(
    data_dir: &Path,
    mut resume_fn: R,
    mut delete_wfp_key_fn: D,
) -> ContainmentReleaseReport
where
    R: FnMut(u32, u64) -> Result<bool, String>,
    D: FnMut(&str) -> Result<(), String>,
{
    let mut report = ContainmentReleaseReport::default();

    match load_freeze_state_checked(data_dir) {
        Ok(mut fstore) => {
            for rec in &mut fstore.records {
                if !matches!(rec.state.as_str(), "active" | "partial" | "provisional" | "") {
                    continue;
                }
                if rec.root.pid <= 4 || rec.root.create_time_ticks == 0 {
                    report.resume_errors.push(format!(
                        "Ambiguous freeze record op={} alert={} pid={}: missing verified root CreateTime; preserving containment",
                        rec.operation_id, rec.alert_id, rec.root.pid
                    ));
                    continue;
                }

                let mut rec_had_error = false;
                let mut rec_had_mismatch = false;

                match resume_fn(rec.root.pid, rec.root.create_time_ticks) {
                    Ok(true) => {
                        report.resumed_pids.push(rec.root.pid);
                        for o in &mut rec.outcomes {
                            if o.is_root && o.pid == rec.root.pid {
                                o.state = "released".to_string();
                            }
                        }
                    }
                    Ok(false) => {
                        report.skipped_exited_pids.push(rec.root.pid);
                        for o in &mut rec.outcomes {
                            if o.is_root && o.pid == rec.root.pid {
                                o.state = "exited".to_string();
                            }
                        }
                    }
                    Err(e) if e.contains("CreateTime mismatch") => {
                        rec_had_mismatch = true;
                        rec_had_error = true;
                        report.refused_mismatch_pids.push(rec.root.pid);
                        report.resume_errors.push(e);
                    }
                    Err(e) => {
                        rec_had_error = true;
                        report.resume_errors.push(e);
                    }
                }

                // Collect ONLY explicitly persisted, suspended descendant identities.
                // Never guess or enumerate children by creation-time ordering.
                let mut owned_desc: Vec<(u32, u64)> = Vec::new();
                for d in &rec.descendants {
                    let pair = (d.pid, d.create_time_ticks);
                    if !owned_desc.contains(&pair) {
                        owned_desc.push(pair);
                    }
                }
                for o in &rec.outcomes {
                    if !o.is_root && o.state == "suspended" {
                        let pair = (o.pid, o.create_time_ticks);
                        if !owned_desc.contains(&pair) {
                            owned_desc.push(pair);
                        }
                    }
                }

                for (dpid, dct) in owned_desc {
                    if dpid <= 4 || dct == 0 {
                        rec_had_error = true;
                        report.resume_errors.push(format!(
                            "Ambiguous descendant identity op={} alert={} pid={dpid}: missing CreateTime; preserving containment",
                            rec.operation_id, rec.alert_id
                        ));
                        continue;
                    }
                    match resume_fn(dpid, dct) {
                        Ok(true) => {
                            report.resumed_pids.push(dpid);
                            for o in &mut rec.outcomes {
                                if !o.is_root && o.pid == dpid && o.create_time_ticks == dct {
                                    o.state = "released".to_string();
                                }
                            }
                        }
                        Ok(false) => {
                            report.skipped_exited_pids.push(dpid);
                            for o in &mut rec.outcomes {
                                if !o.is_root && o.pid == dpid && o.create_time_ticks == dct {
                                    o.state = "exited".to_string();
                                }
                            }
                        }
                        Err(e) if e.contains("CreateTime mismatch") => {
                            rec_had_mismatch = true;
                            rec_had_error = true;
                            report.refused_mismatch_pids.push(dpid);
                            report.resume_errors.push(e);
                            for o in &mut rec.outcomes {
                                if !o.is_root && o.pid == dpid && o.create_time_ticks == dct {
                                    o.state = "identity_mismatch".to_string();
                                }
                            }
                        }
                        Err(e) => {
                            rec_had_error = true;
                            report.resume_errors.push(e);
                        }
                    }
                }

                if rec_had_mismatch {
                    rec.state = "identity_mismatch".to_string();
                } else if rec_had_error {
                    rec.state = "partial".to_string();
                } else if report.resumed_pids.contains(&rec.root.pid) {
                    rec.state = "released".to_string();
                } else {
                    rec.state = "exited".to_string();
                }
            }
            if let Err(e) = save_freeze_state(data_dir, &fstore) {
                report.resume_errors.push(e);
            }
        }
        Err(e) => report.corrupt_state_errors.push(e),
    }

    match load_wfp_state_checked(data_dir) {
        Ok(mut wstore) => {
            let mut remaining = Vec::new();
            for rec in wstore.records.drain(..) {
                let mut kept_keys = Vec::new();
                for key in rec.filter_keys {
                    match delete_wfp_key_fn(&key) {
                        Ok(()) => report.deleted_wfp_filter_keys.push(key),
                        Err(e) => {
                            report.wfp_errors.push(format!("{key}: {e}"));
                            kept_keys.push(key);
                        }
                    }
                }
                if !kept_keys.is_empty() {
                    remaining.push(WfpOwnershipRecord {
                        filter_keys: kept_keys,
                        ..rec
                    });
                }
            }
            wstore.records = remaining;
            if let Err(e) = save_wfp_state(data_dir, &wstore) {
                report.wfp_errors.push(e);
            }
        }
        Err(e) => report.corrupt_state_errors.push(e),
    }

    report
}

pub fn release_owned_containment(data_dir: &Path) -> ContainmentReleaseReport {
    if cfg!(test) {
        return release_owned_containment_with(data_dir, |_pid, _ct| Ok(false), |_key| Ok(()));
    }
    let mut engine = HANDLE::default();
    let engine_opened = unsafe { FwpmEngineOpen0(PCWSTR::null(), 10, None, None, &mut engine) } == 0;
    let report = release_owned_containment_with(
        data_dir,
        resume_single_verified_process,
        |key| {
            if !engine_opened {
                return Err("FwpmEngineOpen0 failed during owned WFP release".to_string());
            }
            wfp_delete_filter_by_key_str(engine, key)
        },
    );
    if engine_opened {
        unsafe {
            let _ = FwpmEngineClose0(engine);
        }
    }
    report
}

pub fn apply_active_response(
    alert: &mut AlertRecord,
    cfg: &AgentConfig,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    webhook: &WebhookWorker,
    debug_dir: Option<&Path>,
) {
    apply_active_response_with_state(alert, cfg, flight_recorder, webhook, debug_dir, false);
}

pub fn apply_active_response_with_state(
    alert: &mut AlertRecord,
    cfg: &AgentConfig,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    webhook: &WebhookWorker,
    debug_dir: Option<&Path>,
    already_frozen: bool,
) {
    apply_active_response_with(
        alert,
        cfg,
        flight_recorder,
        Some(webhook),
        debug_dir,
        already_frozen,
        suspend_verified_process,
        cut_app_network_wfp,
    );
}

fn record_freeze_outcome(
    alert: &mut AlertRecord,
    offset_ms: u64,
    step_label: String,
    debug_dir: Option<&Path>,
    log_prefix: &str,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
) {
    alert.verdict = "frozen".to_string();
    alert.timeline.push(TimelineStep { offset_ms, label: step_label });
    if !alert.summary.contains("Frozen") {
        alert.summary = format!("{} Action: Frozen.", alert.summary.trim_end_matches('.'));
    }
    let exe_label = alert
        .process
        .verified_exe_path
        .as_deref()
        .unwrap_or(&alert.process.event_process_name);
    if let Some(dd) = debug_dir {
        append_debug_log(
            dd,
            &format!("{log_prefix} pid={} exe={exe_label} decoy={}", alert.process.pid, alert.decoy_path),
        );
    }
    if let Ok(mut fr) = flight_recorder.lock() {
        fr.record("process_frozen", alert.process.pid, exe_label, &alert.decoy_path);
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_active_response_with<F, N>(
    alert: &mut AlertRecord,
    cfg: &AgentConfig,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    webhook: Option<&WebhookWorker>,
    debug_dir: Option<&Path>,
    already_frozen: bool,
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
    let should_freeze = {
        let exe = alert.process.verified_exe_path.as_deref();
        should_freeze_for_config(
            cfg,
            alert.pid_identity_confirmed,
            alert.process.pid,
            exe,
            std::process::id(),
            risk,
        )
    };
    if should_freeze {
        if already_frozen {
            if let (Some(dd), Some(ct)) = (debug_dir, alert.process.create_time_ticks) {
                let _ = correlate_provisional_freeze_with_alert(
                    dd,
                    alert.process.pid,
                    ct,
                    &alert.alert_id,
                );
            }
            record_freeze_outcome(
                alert,
                8,
                format!(
                    "Process tree PID {} frozen pre-ACK on Oplock break (before first read)",
                    alert.process.pid
                ),
                debug_dir,
                "freeze_ok pre_ack=true",
                flight_recorder,
            );
        } else if let Some(ct) = alert.process.create_time_ticks {
            let op_id = if let Some(dd) = debug_dir {
                match begin_provisional_freeze(
                    dd,
                    "post_ack_auto",
                    Some(&alert.alert_id),
                    alert.process.pid,
                    ct,
                    alert.process.verified_exe_path.as_deref(),
                ) {
                    Ok(id) => Some(id),
                    Err(err) => {
                        let msg = format!(
                            "Freeze aborted: durable ownership state could not be persisted ({err})"
                        );
                        alert.timeline.push(TimelineStep {
                            offset_ms: 60,
                            label: msg.clone(),
                        });
                        let exe_label = alert
                            .process
                            .verified_exe_path
                            .as_deref()
                            .unwrap_or(&alert.process.event_process_name);
                        append_debug_log(
                            dd,
                            &format!(
                                "freeze_aborted_no_durable_state pid={} exe={exe_label} err={err}",
                                alert.process.pid,
                            ),
                        );
                        if let Ok(mut fr) = flight_recorder.lock() {
                            fr.record("freeze_failed", alert.process.pid, exe_label, msg);
                        }
                        return;
                    }
                }
            } else {
                None
            };
            match suspend_fn(alert.process.pid, ct) {
                Ok(()) => {
                    if let (Some(dd), Some(oid)) = (debug_dir, op_id.as_deref()) {
                        if let Err(fe) = finalize_freeze_operation(
                            dd,
                            oid,
                            Some(&alert.alert_id),
                            Vec::new(),
                            vec![FrozenProcessOutcome {
                                pid: alert.process.pid,
                                create_time_ticks: ct,
                                exe_path: alert.process.verified_exe_path.clone(),
                                is_root: true,
                                state: "suspended".to_string(),
                                error: None,
                            }],
                            "active",
                        ) {
                            append_debug_log(
                                dd,
                                &format!(
                                    "freeze_finalize_failed_provisional_retained pid={} op={oid} err={fe}",
                                    alert.process.pid
                                ),
                            );
                        }
                    }
                    record_freeze_outcome(
                        alert,
                        60,
                        format!(
                            "Process PID {} suspended via NtSuspendProcess (PID+CreateTime verified)",
                            alert.process.pid
                        ),
                        debug_dir,
                        "freeze_ok",
                        flight_recorder,
                    );
                }
                Err(err) => {
                    if let (Some(dd), Some(oid)) = (debug_dir, op_id.as_deref()) {
                        let _ = finalize_freeze_operation(
                            dd,
                            oid,
                            Some(&alert.alert_id),
                            Vec::new(),
                            vec![FrozenProcessOutcome {
                                pid: alert.process.pid,
                                create_time_ticks: ct,
                                exe_path: alert.process.verified_exe_path.clone(),
                                is_root: true,
                                state: "failed".to_string(),
                                error: Some(err.clone()),
                            }],
                            "failed",
                        );
                    }
                    alert.timeline.push(TimelineStep {
                        offset_ms: 60,
                        label: format!("Freeze skipped: {err}"),
                    });
                    let exe_label = alert
                        .process
                        .verified_exe_path
                        .as_deref()
                        .unwrap_or(&alert.process.event_process_name);
                    if let Some(dd) = debug_dir {
                        append_debug_log(
                            dd,
                            &format!(
                                "freeze_failed pid={} exe={exe_label} err={err}",
                                alert.process.pid,
                            ),
                        );
                    }
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("freeze_failed", alert.process.pid, exe_label, err);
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

    let exe = alert.process.verified_exe_path.as_deref();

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
            classify_exe_path(r"C:\Windows\System32\wbengine.exe", &sys),
            ReaderVerdict::BenignSystem {
                rule: "windows_backup_service"
            }
        );
        // LOLBins even under System32 must NEVER be implicitly benign
        assert_eq!(
            classify_exe_path(r"C:\Windows\System32\cmd.exe", &sys),
            ReaderVerdict::Alert
        );
        assert_eq!(
            classify_exe_path(r"C:\Windows\System32\rundll32.exe", &sys),
            ReaderVerdict::Alert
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
        let (recent, count): (Vec<serde_json::Value>, u64) = read_recent_and_count_jsonl(&log, 25, 2);
        assert!(count > 3 && count <= 12);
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
        let (parsed, total): (Vec<serde_json::Value>, u64) = read_recent_and_count_jsonl(&log, 100, 3);
        assert!(total > 0);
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
        let cfg_instant = AgentConfig {
            instant_freeze_enabled: true,
            ..Default::default()
        };
        assert!(should_freeze_for_config(
            &cfg_instant,
            true,
            2222,
            Some(r"C:\Users\demo\AppData\Local\Temp\stealer.exe"),
            9000,
            20
        ));
        let cfg_alert_only = AgentConfig::default();
        apply_active_response_with(
            &mut alert_only,
            &cfg_alert_only,
            &fr,
            None,
            None,
            false,
            |_, _| panic!("AlertOnly must never call suspend"),
            |_| panic!("AlertOnly must never cut network"),
        );
        assert_eq!(alert_only.verdict, "alert");
        assert!(!alert_only.network_cut);

        let mut balanced_alert = alert.clone();
        let mut cfg_balanced = cfg.clone();
        cfg_balanced.protection_tier = ProtectionTier::Balanced;
        let mut frozen_pid = 0u32;
        apply_active_response_with(
            &mut balanced_alert,
            &cfg_balanced,
            &fr,
            None,
            None,
            false,
            |pid, ct| {
                assert_eq!(ct, 123456);
                frozen_pid = pid;
                Ok(())
            },
            |_| panic!("Balanced tier must not cut network unless Custom cut_internet set"),
        );
        assert_eq!(frozen_pid, 4444);
        assert_eq!(balanced_alert.verdict, "frozen");
        assert!(!balanced_alert.network_cut);

        // Strict tier must BOTH freeze AND automatically apply WFP outbound isolation
        let mut wfp_exe = String::new();
        apply_active_response_with(
            &mut alert,
            &cfg,
            &fr,
            None,
            None,
            true,
            |_, _| panic!("already_frozen pre-ACK must not double-suspend process"),
            |exe| {
                wfp_exe = exe.to_string();
                Ok(2)
            },
        );
        assert_eq!(alert.verdict, "frozen");
        assert!(alert.network_cut);
        assert!(wfp_exe.ends_with("stealer.exe"));
        assert!(suspend_verified_process(999_999_999, 1).is_err());
        assert_eq!(terminate_verified_process(999_999_999, Some(1), None), Ok(false));
        assert!(terminate_verified_process(4, None, Some("System")).is_err());
        assert!(terminate_verified_process(std::process::id(), None, None).is_err());
        assert!(is_safe_wfp_target(Some(r"C:\Users\demo\Temp\evil.exe")));
        assert!(!is_safe_wfp_target(Some(r"C:\Windows\System32\svchost.exe")));
    }

    #[test]
    fn rejects_lolbin_trust_and_enforces_sha256_plus_signer_verification() {
        for lolbin in [
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\wscript.exe",
            r"C:\Windows\System32\cscript.exe",
            r"C:\Windows\System32\mshta.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\regsvr32.exe",
            r"C:\Windows\System32\certutil.exe",
            r"C:\Windows\System32\bitsadmin.exe",
            r"C:\Python312\python.exe",
            r"C:\Program Files\nodejs\node.exe",
        ] {
            assert!(
                create_trusted_process_rule(lolbin, "lolbin", "should reject".to_string()).is_err(),
                "LOLBin trust should be blocked: {lolbin}"
            );
        }

        let dir = env::temp_dir().join(format!("win_tripwire_trust_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("custom_backup_agent.exe");
        fs::write(&tool, b"MZ-original-binary-v1").unwrap();
        let tool_str = tool.to_string_lossy().into_owned();

        let rule = create_trusted_process_rule(&tool_str, "custom_backup_agent.exe", "ok".to_string())
            .expect("non-LOLBin binary should trust cleanly");
        assert!(rule.sha256.as_ref().is_some_and(|h| h.len() == 64));
        assert!(rule.signer_status.is_some());

        let sys = SystemPrefixes::from_env();
        let attr = ProcessAttribution {
            pid: 5555,
            event_process_name: "custom_backup_agent.exe".to_string(),
            verified_exe_path: Some(tool_str.clone()),
            ..Default::default()
        };
        assert_eq!(
            classify_reader_for_category(&attr, &sys, "wallet-exodus", std::slice::from_ref(&rule)),
            ReaderVerdict::BenignSystem {
                rule: "user_trusted_rule"
            }
        );

        // Legacy path-only rule without SHA-256 must NOT trust anything.
        let path_only_rule = TrustedProcessRule {
            id: "legacy".to_string(),
            process_name: "custom_backup_agent.exe".to_string(),
            exe_path: tool_str.clone(),
            trusted_at_unix: 1,
            note: String::new(),
            sha256: None,
            signer_status: None,
        };
        assert_eq!(
            classify_reader_for_category(&attr, &sys, "wallet-exodus", &[path_only_rule]),
            ReaderVerdict::Alert
        );

        // Modifying 1 byte of the executable on disk must immediately invalidate trust.
        fs::write(&tool, b"MZ-tampered-binary-v2").unwrap();
        assert_eq!(
            classify_reader_for_category(&attr, &sys, "wallet-exodus", &[rule]),
            ReaderVerdict::Alert
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collects_process_tree_descendants_safely() {
        let edges = vec![
            ProcEdge { pid: 100, ppid: 50 },
            ProcEdge { pid: 200, ppid: 100 },
            ProcEdge { pid: 201, ppid: 100 },
            ProcEdge { pid: 300, ppid: 200 },
            ProcEdge { pid: 4, ppid: 100 },     // protected system PID filtered out
            ProcEdge { pid: 999, ppid: 888 },   // unrelated branch
        ];
        assert_eq!(
            collect_descendant_pids_from_edges(100, &edges),
            vec![100, 200, 201, 300]
        );
        assert!(collect_descendant_pids_from_edges(4, &edges).is_empty());
        assert!(suspend_verified_process_tree(4, 1).is_err());
    }

    #[test]
    fn terminates_suspended_and_already_exited_child_cleanly_without_access_denied() {
        use std::os::windows::process::CommandExt;
        use std::process::Command;

        let mut child = Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .creation_flags(0x0800_0000)
            .spawn()
            .expect("spawn temporary cmd child");
        let pid = child.id();
        let attr = crate::attribution::attribute_process(pid, "cmd.exe", None);
        let ctime = attr.create_time_ticks.expect("spawned child has CreateTime");

        // Freeze child first via NtSuspendProcess, then terminate via terminate_verified_process.
        let frozen = suspend_verified_process_tree(pid, ctime).expect("suspend child tree");
        assert!(!frozen.is_empty());

        let killed = terminate_verified_process(pid, Some(ctime), attr.verified_exe_path.as_deref())
            .expect("terminating suspended child must not return Access is denied");
        assert!(killed);
        let _ = child.wait();

        // Re-terminating an already-exited PID must return Ok(false), never an Access denied error.
        let after_exit = terminate_verified_process(pid, Some(ctime), None)
            .expect("already-exited PID must return Ok(false)");
        assert!(!after_exit);
    }

    #[test]
    fn fresh_install_defaults_and_legacy_migration_preserve_trap_preferences() {
        let tmp = std::env::temp_dir().join(format!(
            "wtw_cfg_defaults_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create isolated temp dir");

        // 1. Fresh install (missing config file) enables clipboard + miner without enabling instant freeze.
        let fresh = load_config(&tmp);
        assert!(fresh.clipboard_bait_enabled);
        assert!(fresh.miner_trap_enabled);
        assert!(!fresh.instant_freeze_enabled);
        assert!(!fresh.canary_tokens_enabled);

        // 2. Explicit false values survive save & reload.
        let mut disabled = fresh.clone();
        disabled.clipboard_bait_enabled = false;
        disabled.miner_trap_enabled = false;
        save_config(&tmp, &disabled).expect("save disabled config");
        let reloaded_off = load_config(&tmp);
        assert!(!reloaded_off.clipboard_bait_enabled);
        assert!(!reloaded_off.miner_trap_enabled);

        // 3. Explicit true values survive save & reload.
        let mut enabled = reloaded_off.clone();
        enabled.clipboard_bait_enabled = true;
        enabled.miner_trap_enabled = true;
        save_config(&tmp, &enabled).expect("save enabled config");
        let reloaded_on = load_config(&tmp);
        assert!(reloaded_on.clipboard_bait_enabled);
        assert!(reloaded_on.miner_trap_enabled);

        // 4. Legacy config missing both fields keeps them false (never silently flips ON).
        let legacy_json = r#"{"protection_tier":"alert_only","instant_freeze_enabled":false}"#;
        fs::write(config_file_path(&tmp), legacy_json).expect("write legacy config");
        let legacy_loaded = load_config(&tmp);
        assert!(!legacy_loaded.clipboard_bait_enabled);
        assert!(!legacy_loaded.miner_trap_enabled);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wfp_two_incidents_isolated_release_a_leaves_b_active() {
        use std::cell::RefCell;
        let mut store = WfpOwnershipStore::default();
        let active_keys: RefCell<HashSet<String>> = RefCell::new(HashSet::new());

        let cut_a = store
            .cut_incident(
                "inc-a",
                r"C:\Temp\evil_a.exe",
                |_layer, _exe, key| {
                    active_keys.borrow_mut().insert(key.to_string());
                    Ok(1)
                },
                |key| {
                    active_keys.borrow_mut().remove(key);
                    Ok(())
                },
            )
            .expect("cut A");
        let cut_b = store
            .cut_incident(
                "inc-b",
                r"C:\Temp\evil_b.exe",
                |_layer, _exe, key| {
                    active_keys.borrow_mut().insert(key.to_string());
                    Ok(2)
                },
                |key| {
                    active_keys.borrow_mut().remove(key);
                    Ok(())
                },
            )
            .expect("cut B");

        assert_eq!(cut_a.filter_keys.len(), 2);
        assert_eq!(cut_b.filter_keys.len(), 2);
        assert_eq!(active_keys.borrow().len(), 4);

        let rel_a = store
            .release_incident("inc-a", |key| {
                active_keys.borrow_mut().remove(key);
                Ok(())
            })
            .expect("release A");
        assert_eq!(rel_a.deleted_filter_keys.len(), 2);
        assert!(rel_a.kept_shared_for_incidents.is_empty());
        // B's filters MUST still be active.
        for key in &cut_b.filter_keys {
            assert!(active_keys.borrow().contains(key));
        }
        assert_eq!(store.records.len(), 1);
        assert_eq!(store.records[0].incident_ids, vec!["inc-b"]);
    }

    #[test]
    fn wfp_same_target_deduplication_prevents_premature_release() {
        use std::cell::RefCell;
        let mut store = WfpOwnershipStore::default();
        let active_keys: RefCell<HashSet<String>> = RefCell::new(HashSet::new());

        let cut_a = store
            .cut_incident(
                "inc-a",
                r"C:\Temp\shared.exe",
                |_layer, _exe, key| {
                    active_keys.borrow_mut().insert(key.to_string());
                    Ok(10)
                },
                |key| {
                    active_keys.borrow_mut().remove(key);
                    Ok(())
                },
            )
            .expect("cut A");
        let cut_b = store
            .cut_incident(
                "inc-b",
                r"c:\temp\shared.exe",
                |_layer, _exe, _key| panic!("should reuse existing target filters"),
                |_key| Ok(()),
            )
            .expect("cut B");

        assert!(cut_b.reused_existing);
        assert_eq!(cut_a.filter_keys, cut_b.filter_keys);
        assert_eq!(active_keys.borrow().len(), 2);

        let rel_a = store
            .release_incident("inc-a", |key| {
                active_keys.borrow_mut().remove(key);
                Ok(())
            })
            .expect("release A");
        assert!(rel_a.deleted_filter_keys.is_empty());
        assert_eq!(rel_a.kept_shared_for_incidents, vec!["inc-b"]);
        assert_eq!(active_keys.borrow().len(), 2);

        let rel_b = store
            .release_incident("inc-b", |key| {
                active_keys.borrow_mut().remove(key);
                Ok(())
            })
            .expect("release B");
        assert_eq!(rel_b.deleted_filter_keys.len(), 2);
        assert!(active_keys.borrow().is_empty());
    }

    #[test]
    fn wfp_partial_layer_failure_rolls_back_and_errors() {
        use std::cell::RefCell;
        for fail_layer in [WfpFilterLayer::Ipv4, WfpFilterLayer::Ipv6] {
            let mut store = WfpOwnershipStore::default();
            let active_keys: RefCell<HashSet<String>> = RefCell::new(HashSet::new());
            let res = store.cut_incident(
                "inc-partial",
                r"C:\Temp\partial.exe",
                |layer, _exe, key| {
                    if layer == fail_layer {
                        Err("simulated layer error".to_string())
                    } else {
                        active_keys.borrow_mut().insert(key.to_string());
                        Ok(99)
                    }
                },
                |key| {
                    active_keys.borrow_mut().remove(key);
                    Ok(())
                },
            );
            assert!(res.is_err(), "partial failure must not report full success");
            let err = res.unwrap_err();
            assert_eq!(err.failed_layers, vec![fail_layer.as_str()]);
            assert_eq!(err.rolled_back_keys.len(), 1);
            assert!(active_keys.borrow().is_empty(), "companion layer must be rolled back");
            assert!(store.records.is_empty());
        }
    }

    #[test]
    fn wfp_restart_reconciliation_merges_duplicates_without_orphans() {
        let mut store = WfpOwnershipStore {
            version: 0,
            records: vec![
                WfpOwnershipRecord {
                    target_exe_norm: r"c:\temp\dup.exe".into(),
                    target_exe: r"C:\Temp\dup.exe".into(),
                    incident_ids: vec!["inc-1".into()],
                    filter_keys: vec!["k1".into(), "k2".into()],
                    filter_ids: vec![1, 2],
                    created_at_unix: 1,
                    partial: false,
                    failed_layers: vec![],
                },
                WfpOwnershipRecord {
                    target_exe_norm: r"c:\temp\dup.exe".into(),
                    target_exe: r"C:\Temp\dup.exe".into(),
                    incident_ids: vec!["inc-1".into(), "inc-2".into()],
                    filter_keys: vec!["k2".into(), "k3".into()],
                    filter_ids: vec![2, 3],
                    created_at_unix: 2,
                    partial: false,
                    failed_layers: vec![],
                },
                WfpOwnershipRecord {
                    target_exe_norm: r"c:\temp\empty.exe".into(),
                    target_exe: r"C:\Temp\empty.exe".into(),
                    incident_ids: vec![],
                    filter_keys: vec![],
                    filter_ids: vec![],
                    created_at_unix: 3,
                    partial: false,
                    failed_layers: vec![],
                },
            ],
        };
        let summary = store.reconcile();
        assert_eq!(summary.merged_duplicates, 1);
        assert_eq!(summary.pruned_empty_records, 1);
        assert_eq!(summary.remaining_records, 1);
        assert_eq!(store.records[0].incident_ids, vec!["inc-1", "inc-2"]);
        assert_eq!(store.records[0].filter_keys, vec!["k1", "k2", "k3"]);
    }

    #[test]
    fn protected_process_verifies_canonical_full_path_not_basename() {
        let sys = SystemPrefixes {
            windows_dir: r"c:\windows".to_string(),
            program_files: r"c:\program files".to_string(),
            program_data: r"c:\programdata".to_string(),
        };
        // Genuine protected OS binaries remain protected.
        assert!(is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Windows\System32\svchost.exe"),
            9999,
            &sys
        ));
        assert!(is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Windows\explorer.exe"),
            9999,
            &sys
        ));
        assert!(is_protected_process_with_prefixes(
            1234,
            Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"),
            9999,
            &sys
        ));
        // PID <= 4 and self-PID safeguards remain active.
        assert!(is_protected_process_with_prefixes(4, None, 9999, &sys));
        assert!(is_protected_process_with_prefixes(9999, Some(r"C:\Temp\evil.exe"), 9999, &sys));
        // Spoofed same-named binaries in user-writable folders MUST NOT inherit protection.
        assert!(!is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Users\alice\AppData\Local\Temp\explorer.exe"),
            9999,
            &sys
        ));
        assert!(!is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Users\alice\Downloads\svchost.exe"),
            9999,
            &sys
        ));
        assert!(!is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Temp\msmpeng.exe"),
            9999,
            &sys
        ));
        assert!(!is_protected_process_with_prefixes(
            1234,
            Some(r"C:\Users\alice\Temp\tripwire-agent.exe"),
            9999,
            &sys
        ));
    }

    #[test]
    fn freeze_state_reconciliation_never_blindly_resumes_reused_pids() {
        let mut store = FreezeStateStore::default();
        store.record_frozen(FrozenIncidentRecord {
            operation_id: "op-1001".into(),
            alert_id: "still-frozen".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 1001,
                create_time_ticks: 500,
                exe_path: Some(r"C:\Temp\a.exe".into()),
                is_root: true,
            },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 10,
            state: "active".into(),
        });
        store.record_frozen(FrozenIncidentRecord {
            operation_id: "op-1002".into(),
            alert_id: "exited".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 1002,
                create_time_ticks: 600,
                exe_path: None,
                is_root: true,
            },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 10,
            state: "active".into(),
        });
        store.record_frozen(FrozenIncidentRecord {
            operation_id: "op-1003".into(),
            alert_id: "reused-pid".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 1003,
                create_time_ticks: 700,
                exe_path: None,
                is_root: true,
            },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 10,
            state: "active".into(),
        });

        let report = store.reconcile_with(|pid| match pid {
            1001 => Some(500),
            1002 => None,
            1003 => Some(999),
            _ => None,
        });
        assert_eq!(report.retained_frozen, 1);
        assert_eq!(report.pruned_exited, 1);
        assert_eq!(report.identity_mismatches.len(), 1);
        assert_eq!(store.records[0].state, "active");
        assert_eq!(store.records[1].state, "exited");
        assert_eq!(store.records[2].state, "identity_mismatch");
    }

    #[test]
    fn freeze_pre_ack_orphan_provisional_reconciles_conservatively() {
        let mut store = FreezeStateStore::default();
        let op_id = store.begin_provisional("pre_ack_auto", None, 2001, 777, Some(r"C:\Temp\x.exe"));
        assert!(!op_id.is_empty());
        assert_eq!(store.records[0].state, "provisional");
        assert!(store.records[0].provisional);

        let report = store.reconcile_with(|pid| if pid == 2001 { Some(777) } else { None });
        assert_eq!(report.promoted_provisionals, 1);
        assert_eq!(report.retained_frozen, 1);
        assert_eq!(store.records[0].state, "active");
    }

    #[test]
    fn freeze_correlates_provisional_with_later_alert_by_pid_and_createtime() {
        let mut store = FreezeStateStore::default();
        store.begin_provisional("pre_ack_auto", None, 3001, 888, Some(r"C:\Temp\y.exe"));
        // Wrong CreateTime MUST NOT correlate even if PID matches.
        assert!(!store.correlate_alert(3001, 999, "alert-wrong"));
        assert!(store.records[0].alert_id.is_empty());
        // Matching (PID + CreateTime) correlates cleanly without duplicating records.
        assert!(store.correlate_alert(3001, 888, "alert-exact"));
        assert_eq!(store.records.len(), 1);
        assert_eq!(store.records[0].alert_id, "alert-exact");
        assert!(!store.records[0].provisional);
    }

    #[test]
    fn freeze_ordinary_auto_response_persists_once_without_duplicating_pre_ack() {
        let tmp = env::temp_dir().join(format!("wtw_fix2_auto_freeze_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&tmp).unwrap();
        let fr = Arc::new(Mutex::new(FlightRecorder::default()));
        let cfg = AgentConfig {
            protection_tier: ProtectionTier::Balanced,
            ..Default::default()
        };

        let mut alert = AlertRecord {
            alert_id: "alert-auto-1".into(),
            decoy_path: r"C:\Users\a\bait.txt".into(),
            pid_identity_confirmed: true,
            process: ProcessAttribution {
                pid: 4001,
                create_time_ticks: Some(1234),
                verified_exe_path: Some(r"C:\Temp\stealer.exe".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        // 1. Ordinary post-ACK auto freeze persists one durable record.
        apply_active_response_with(
            &mut alert,
            &cfg,
            &fr,
            None,
            Some(&tmp),
            false,
            |_p, _ct| Ok(()),
            |_exe| Ok(2),
        );
        let store1 = load_freeze_state_checked(&tmp).expect("valid freeze state");
        assert_eq!(store1.records.len(), 1);
        assert_eq!(store1.records[0].alert_id, "alert-auto-1");
        assert_eq!(store1.records[0].state, "active");

        // 2. If pre-ACK already froze the same PID+CreateTime, post-ACK correlates without duplicating.
        let mut alert2 = alert.clone();
        alert2.alert_id = "alert-auto-2".into();
        apply_active_response_with(
            &mut alert2,
            &cfg,
            &fr,
            None,
            Some(&tmp),
            true,
            |_p, _ct| panic!("must not re-suspend when already_frozen=true"),
            |_exe| Ok(2),
        );
        let store2 = load_freeze_state_checked(&tmp).expect("valid freeze state");
        assert_eq!(store2.records.len(), 1);
        assert_eq!(store2.records[0].alert_id, "alert-auto-2");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn clean_stop_releases_only_owned_matching_containment() {
        let tmp = env::temp_dir().join(format!("wtw_fix2_clean_stop_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&tmp).unwrap();

        let mut fstore = FreezeStateStore::default();
        fstore.record_frozen(FrozenIncidentRecord {
            operation_id: "op-1".into(),
            alert_id: "a1".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity { pid: 5001, create_time_ticks: 100, exe_path: None, is_root: true },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 1,
            state: "active".into(),
        });
        fstore.record_frozen(FrozenIncidentRecord {
            operation_id: "op-2".into(),
            alert_id: "a2".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity { pid: 5002, create_time_ticks: 200, exe_path: None, is_root: true },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 1,
            state: "active".into(),
        });
        save_freeze_state(&tmp, &fstore).unwrap();

        let mut wstore = WfpOwnershipStore::default();
        wstore.records.push(WfpOwnershipRecord {
            target_exe_norm: r"c:\temp\evil.exe".into(),
            target_exe: r"C:\Temp\evil.exe".into(),
            incident_ids: vec!["a1".into()],
            filter_keys: vec!["k1".into(), "k2".into()],
            filter_ids: vec![1, 2],
            created_at_unix: 1,
            partial: false,
            failed_layers: vec![],
        });
        save_wfp_state(&tmp, &wstore).unwrap();

        let report = release_owned_containment_with(
            &tmp,
            |pid, ct| match (pid, ct) {
                (5001, 100) => Ok(true),
                (5002, 200) => Err("PID 5002 CreateTime mismatch before resume".into()),
                _ => Ok(false),
            },
            |_key| Ok(()),
        );
        assert_eq!(report.resumed_pids, vec![5001]);
        assert_eq!(report.refused_mismatch_pids, vec![5002]);
        assert_eq!(report.deleted_wfp_filter_keys, vec!["k1", "k2"]);

        let after_f = load_freeze_state_checked(&tmp).unwrap();
        assert_eq!(after_f.records[0].state, "released");
        assert_eq!(after_f.records[1].state, "identity_mismatch");
        let after_w = load_wfp_state_checked(&tmp).unwrap();
        assert!(after_w.records.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn corrupt_persisted_state_surfaces_health_errors() {
        let tmp = env::temp_dir().join(format!("wtw_fix2_corrupt_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("frozen_state.json"), b"{not valid json").unwrap();
        fs::write(tmp.join("wfp_state.json"), b"[broken").unwrap();

        let errs = check_persisted_state_health(&tmp);
        assert_eq!(errs.len(), 2);
        assert!(errs.iter().any(|e| e.contains("Corrupt freeze state")));
        assert!(errs.iter().any(|e| e.contains("Corrupt WFP state")));

        let rec = reconcile_frozen_state_on_startup(&tmp);
        assert!(rec.corrupt_error.is_some());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn post_ack_auto_freeze_fails_closed_when_provisional_persistence_fails() {
        let tmp = env::temp_dir().join(format!("wtw_fix2b_failclosed_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&tmp).unwrap();
        // Inject corrupt freeze state so begin_provisional_freeze MUST fail.
        fs::write(tmp.join("frozen_state.json"), b"{corrupt json").unwrap();

        let fr = Arc::new(Mutex::new(FlightRecorder::default()));
        let cfg = AgentConfig {
            protection_tier: ProtectionTier::Balanced,
            ..Default::default()
        };
        let mut alert = AlertRecord {
            alert_id: "alert-fail-closed".into(),
            decoy_path: r"C:\Users\a\bait.txt".into(),
            pid_identity_confirmed: true,
            process: ProcessAttribution {
                pid: 6001,
                create_time_ticks: Some(4321),
                verified_exe_path: Some(r"C:\Temp\suspect.exe".into()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut suspend_invoked = false;
        apply_active_response_with(
            &mut alert,
            &cfg,
            &fr,
            None,
            Some(&tmp),
            false,
            |_p, _ct| {
                suspend_invoked = true;
                Ok(())
            },
            |_exe| Ok(1),
        );
        assert!(!suspend_invoked, "suspend_fn MUST NOT run when provisional persistence fails");
        assert!(alert.timeline.iter().any(|t| t.label.contains("Freeze aborted")));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn release_owned_containment_descendant_ownership_and_idempotency() {
        let tmp = env::temp_dir().join(format!("wtw_fix2b_desc_own_{}", next_alert_id_uuidv7()));
        fs::create_dir_all(&tmp).unwrap();

        let mut fstore = FreezeStateStore::default();
        // Incident 1: root + matching suspended descendant + never-suspended child outcome + reused descendant PID.
        fstore.record_frozen(FrozenIncidentRecord {
            operation_id: "op-inc1".into(),
            alert_id: "inc-1".into(),
            source: "pre_ack_auto".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 7001,
                create_time_ticks: 100,
                exe_path: None,
                is_root: true,
            },
            descendants: vec![
                FrozenProcessIdentity {
                    pid: 7002,
                    create_time_ticks: 110,
                    exe_path: None,
                    is_root: false,
                },
                FrozenProcessIdentity {
                    pid: 7004,
                    create_time_ticks: 120,
                    exe_path: None,
                    is_root: false,
                },
            ],
            outcomes: vec![
                FrozenProcessOutcome {
                    pid: 7001,
                    create_time_ticks: 100,
                    exe_path: None,
                    is_root: true,
                    state: "suspended".into(),
                    error: None,
                },
                FrozenProcessOutcome {
                    pid: 7002,
                    create_time_ticks: 110,
                    exe_path: None,
                    is_root: false,
                    state: "suspended".into(),
                    error: None,
                },
                FrozenProcessOutcome {
                    pid: 7003,
                    create_time_ticks: 115,
                    exe_path: None,
                    is_root: false,
                    state: "skipped_protected".into(),
                    error: None,
                },
                FrozenProcessOutcome {
                    pid: 7004,
                    create_time_ticks: 120,
                    exe_path: None,
                    is_root: false,
                    state: "suspended".into(),
                    error: None,
                },
            ],
            frozen_at_unix: 10,
            state: "active".into(),
        });
        // Incident 2: ambiguous legacy record with missing root CreateTime (0).
        fstore.record_frozen(FrozenIncidentRecord {
            operation_id: "op-ambig".into(),
            alert_id: "inc-ambig".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 8001,
                create_time_ticks: 0,
                exe_path: None,
                is_root: true,
            },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 10,
            state: "active".into(),
        });
        // Incident 3: already-released record (must remain untouched / idempotent).
        fstore.record_frozen(FrozenIncidentRecord {
            operation_id: "op-other-done".into(),
            alert_id: "inc-other-done".into(),
            source: "manual_ipc".into(),
            provisional: false,
            root: FrozenProcessIdentity {
                pid: 9001,
                create_time_ticks: 900,
                exe_path: None,
                is_root: true,
            },
            descendants: vec![],
            outcomes: vec![],
            frozen_at_unix: 10,
            state: "released".into(),
        });
        save_freeze_state(&tmp, &fstore).unwrap();

        let mut wstore = WfpOwnershipStore::default();
        wstore.records.push(WfpOwnershipRecord {
            target_exe_norm: r"c:\temp\a.exe".into(),
            target_exe: r"C:\Temp\a.exe".into(),
            incident_ids: vec!["inc-1".into()],
            filter_keys: vec!["k-inc1".into()],
            filter_ids: vec![10],
            created_at_unix: 10,
            partial: false,
            failed_layers: vec![],
        });
        wstore.records.push(WfpOwnershipRecord {
            target_exe_norm: r"c:\temp\b.exe".into(),
            target_exe: r"C:\Temp\b.exe".into(),
            incident_ids: vec!["inc-2".into()],
            filter_keys: vec!["k-inc2".into()],
            filter_ids: vec![20],
            created_at_unix: 10,
            partial: false,
            failed_layers: vec![],
        });
        save_wfp_state(&tmp, &wstore).unwrap();

        let mut touched_pids = Vec::new();
        let report1 = release_owned_containment_with(
            &tmp,
            |pid, ct| {
                touched_pids.push((pid, ct));
                match (pid, ct) {
                    (7001, 100) => Ok(true),
                    (7002, 110) => Ok(true),
                    (7004, 120) => Err("PID 7004 CreateTime mismatch before resume".into()),
                    _ => Ok(false),
                }
            },
            |key| {
                if key == "k-inc2" {
                    Err("owned by active inc-2".into())
                } else {
                    Ok(())
                }
            },
        );
        // Recorded matching root & descendant resumed.
        assert_eq!(report1.resumed_pids, vec![7001, 7002]);
        // Reused descendant PID refused.
        assert_eq!(report1.refused_mismatch_pids, vec![7004]);
        // Non-owned/skipped child 7003 and already-released 9001 and ambiguous 8001 were NEVER passed to resume_fn.
        assert!(!touched_pids.iter().any(|(p, _)| *p == 7003 || *p == 8001 || *p == 9001));
        // Ambiguous record reported.
        assert!(report1.resume_errors.iter().any(|e| e.contains("Ambiguous freeze record")));
        // Inc-1 WFP key deleted; inc-2 WFP key preserved.
        assert_eq!(report1.deleted_wfp_filter_keys, vec!["k-inc1"]);
        assert_eq!(report1.wfp_errors.len(), 1);

        let after1 = load_freeze_state_checked(&tmp).unwrap();
        assert_eq!(after1.records[0].state, "identity_mismatch");
        assert_eq!(after1.records[1].state, "active"); // ambiguous preserved
        assert_eq!(after1.records[2].state, "released");
        let after_w1 = load_wfp_state_checked(&tmp).unwrap();
        assert_eq!(after_w1.records.len(), 1);
        assert_eq!(after_w1.records[0].filter_keys, vec!["k-inc2"]);

        // Repeated recovery is idempotent: inc-1 (identity_mismatch) is not retried.
        let mut touched2 = Vec::new();
        let report2 = release_owned_containment_with(
            &tmp,
            |pid, ct| {
                touched2.push((pid, ct));
                Ok(true)
            },
            |_key| Err("still active".into()),
        );
        assert!(touched2.is_empty());
        assert!(report2.resumed_pids.is_empty());
        assert!(report2.resume_errors.iter().any(|e| e.contains("Ambiguous freeze record")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn classify_kill_outcome_covers_all_truthful_states() {
        assert_eq!(
            classify_kill_outcome(true, true, 0, 0),
            KillOutcomeState::ExitedBeforeKill
        );
        assert_eq!(
            classify_kill_outcome(true, false, 1, 0),
            KillOutcomeState::VerifiedTerminated
        );
        assert_eq!(
            classify_kill_outcome(true, false, 2, 0),
            KillOutcomeState::VerifiedTerminated
        );
        assert_eq!(
            classify_kill_outcome(true, false, 1, 1),
            KillOutcomeState::PartialKill
        );
        assert_eq!(
            classify_kill_outcome(false, false, 1, 1),
            KillOutcomeState::PartialKill
        );
        assert_eq!(
            classify_kill_outcome(false, false, 0, 1),
            KillOutcomeState::KillFailed
        );
        assert_eq!(
            classify_kill_outcome(false, false, 0, 0),
            KillOutcomeState::KillFailed
        );
    }

    #[test]
    fn terminate_verified_process_detailed_confirms_exit_code_and_absence() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn benign cmd.exe child");
        let pid = child.id();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let ct = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                .ok()
                .and_then(|h| {
                    let t = crate::attribution::query_handle_create_time(h);
                    let _ = CloseHandle(h);
                    t
                })
        };

        let report = terminate_verified_process_detailed(pid, ct, None)
            .expect("terminate_verified_process_detailed should succeed");
        let _ = child.wait();

        assert_eq!(report.state, KillOutcomeState::VerifiedTerminated);
        assert_eq!(report.root_pid, pid);
        assert!(report.root_exit_code.is_some());
        assert!(report.killed_count >= 1);
        assert_eq!(report.surviving_count, 0);
        assert!(verify_pid_absent(pid, ct));
    }

    #[test]
    fn terminate_verified_process_detailed_reports_exited_before_kill() {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/C", "exit 0"])
            .spawn()
            .expect("spawn short-lived cmd.exe child");
        let pid = child.id();
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let report = terminate_verified_process_detailed(pid, None, None)
            .expect("terminate_verified_process_detailed should succeed on exited pid");

        assert_eq!(report.state, KillOutcomeState::ExitedBeforeKill);
        assert_eq!(report.root_pid, pid);
        assert_eq!(report.killed_count, 0);
        assert_eq!(report.surviving_count, 0);
    }

    #[test]
    fn adversarial_terminate_verified_process_tree_kills_parent_and_children() {
        use std::os::windows::process::CommandExt;
        let mut child = std::process::Command::new("cmd.exe")
            .raw_arg(r#"/C start "" /B ping -n 30 127.0.0.1 >nul & start "" /B ping -n 30 127.0.0.1 >nul & ping -n 30 127.0.0.1 >nul"#)
            .spawn()
            .expect("spawn parent cmd.exe with 2 child pings");
        let parent_pid = child.id();

        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(2000);
        let mut tree_pids = Vec::new();
        while std::time::Instant::now() < deadline {
            tree_pids = snapshot_process_tree_pids(parent_pid);
            if tree_pids.len() >= 3 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let parent_ct = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_pid)
                .ok()
                .and_then(|h| {
                    let t = crate::attribution::query_handle_create_time(h);
                    let _ = CloseHandle(h);
                    t
                })
        };

        let result = terminate_verified_process_detailed(parent_pid, parent_ct, None);
        let _ = child.wait();

        for &p in &tree_pids {
            if !verify_pid_absent(p, None) {
                if let Ok(h) = unsafe { OpenProcess(PROCESS_TERMINATE, false, p) } {
                    let _ = unsafe { TerminateProcess(h, 1) };
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                }
            }
        }

        assert!(
            tree_pids.len() >= 3,
            "expected >=3 PIDs in process tree snapshot, got {:?}",
            tree_pids
        );
        let report = result.expect("terminate_verified_process_detailed should succeed");
        assert_eq!(report.state, KillOutcomeState::VerifiedTerminated);
        assert!(
            report.killed_count >= 3,
            "expected >=3 killed in tree, got {}",
            report.killed_count
        );
        assert_eq!(report.surviving_count, 0);
        assert!(report.root_exit_code.is_some());
        for p in tree_pids {
            assert!(
                verify_pid_absent(p, None),
                "expected tree PID {p} to be absent after kill"
            );
        }
    }

    #[test]
    fn discord_webhook_detection_and_embed_payload_format() {
        assert!(is_discord_webhook_url("https://discord.com/api/webhooks/123/abc"));
        assert!(is_discord_webhook_url("https://discordapp.com/api/webhooks/123/abc"));
        assert!(is_discord_webhook_url("https://canary.discord.com/api/webhooks/123/abc"));
        assert!(!is_discord_webhook_url("https://example.com/hook"));

        let alert = AlertRecord {
            alert_id: "wh-test-1".to_string(),
            timestamp_utc: "2026-12-31T00:00:00Z".to_string(),
            decoy_path: r"C:\Users\a\seed.txt".to_string(),
            verdict: "killed".to_string(),
            summary: "Test alert".to_string(),
            ..Default::default()
        };
        let d_json = build_webhook_payload_json("https://discord.com/api/webhooks/1/x", &alert)
            .expect("discord payload");
        let d_val: serde_json::Value = serde_json::from_str(&d_json).expect("valid json");
        assert_eq!(d_val["username"], "Win-Tripwire");
        assert!(d_val["embeds"].is_array());

        let r_json = build_webhook_payload_json("https://example.com/hook", &alert)
            .expect("raw payload");
        let r_val: serde_json::Value = serde_json::from_str(&r_json).expect("valid json");
        assert_eq!(r_val["alert_id"], "wh-test-1");

        let t_json = build_test_webhook_payload_json("https://discord.com/api/webhooks/1/x");
        let t_val: serde_json::Value = serde_json::from_str(&t_json).expect("valid json");
        assert!(t_val["embeds"].is_array());
    }

    #[test]
    fn send_test_webhook_verifies_http_status_against_loopback_server() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener_ok = TcpListener::bind("127.0.0.1:0").expect("bind ok listener");
        let addr_ok = listener_ok.local_addr().expect("ok addr");
        let th_ok = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_ok.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let ok_res = send_test_webhook(&format!("http://{addr_ok}/hook"));
        let _ = th_ok.join();
        assert_eq!(ok_res.map(|(c, _, d)| (c, d)), Ok((204, false)));

        let listener_err = TcpListener::bind("127.0.0.1:0").expect("bind err listener");
        let addr_err = listener_err.local_addr().expect("err addr");
        let th_err = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener_err.accept() {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let err_res = send_test_webhook(&format!("http://{addr_err}/hook"));
        let _ = th_err.join();
        let err_msg = err_res.expect_err("expected HTTP 400 failure");
        assert!(err_msg.contains("HTTP 400"), "unexpected error: {err_msg}");
    }
}
