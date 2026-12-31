use crate::attribution;
use crate::audit;
use crate::decoys;
use crate::heuristics::{self, HeuristicInput, HeuristicTracker};
use crate::response::{
    self, now_unix_secs, AgentConfig, AgentMetrics, AlertRecord, DailyTouchPoint, FlightEntry,
    FlightRecorder, HealthBreakdown, HeatmapDay, SeenProcessEntry, TimelineStep,
    TrustedTouchRecord,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, BOOL, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND,
    ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_PIPE_BUSY,
    ERROR_PIPE_CONNECTED, ERROR_SERVICE_DOES_NOT_EXIST, HANDLE, HLOCAL, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    CheckTokenMembership, CreateWellKnownSid, RevertToSelf, WinBuiltinAdministratorsSid,
    WinLocalSystemSid, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, DELETE, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, WRITE_DAC,
};
use windows::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    WaitNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
    QueryServiceStatus, RegisterServiceCtrlHandlerExW, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW, QUERY_SERVICE_CONFIGW, SC_ACTION,
    SC_ACTION_NONE, SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, OpenThreadToken, ResetEvent, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject, INFINITE,
};

const SERVICE_NAME_STR: &str = "WinTripwire";
const SERVICE_NAME: PCWSTR = w!("WinTripwire");
const SERVICE_DISPLAY_NAME: PCWSTR = w!("Win-Tripwire Decoy Monitor");
const STATUS_PIPE_STR: &str = r"\\.\pipe\win-tripwire-status";
const IPC_PIPE_STR: &str = r"\\.\pipe\win-tripwire-ipc";
const STATUS_PIPE_NAME: PCWSTR = w!(r"\\.\pipe\win-tripwire-status");
const IPC_PIPE_NAME: PCWSTR = w!(r"\\.\pipe\win-tripwire-ipc");
const ALERTS_PIPE_NAME: PCWSTR = w!(r"\\.\pipe\win-tripwire-alerts");
const STATUS_PIPE_SDDL: PCWSTR = w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)");

static SERVICE_DATA_DIR: OnceLock<PathBuf> = OnceLock::new();
static SERVICE_CTRL_STATE: OnceLock<Arc<ServiceControlState>> = OnceLock::new();
static WATCH_STOP_EVENT: OnceLock<AtomicIsize> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum ServiceStopReason {
    Unknown = 0,
    CleanStop = 1,
    Shutdown = 2,
}

static STOP_REASON: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

fn current_stop_reason() -> ServiceStopReason {
    match STOP_REASON.load(Ordering::Acquire) {
        1 => ServiceStopReason::CleanStop,
        2 => ServiceStopReason::Shutdown,
        _ => ServiceStopReason::Unknown,
    }
}

fn should_release_owned_containment_on_exit(reason: ServiceStopReason) -> bool {
    matches!(reason, ServiceStopReason::CleanStop)
}

fn stop_reason_for_console_ctrl(ctrl_type: u32) -> ServiceStopReason {
    match ctrl_type {
        CTRL_C_EVENT => ServiceStopReason::CleanStop,
        CTRL_SHUTDOWN_EVENT => ServiceStopReason::Shutdown,
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_BREAK_EVENT => ServiceStopReason::Unknown,
        _ => ServiceStopReason::Unknown,
    }
}

type LatestAlertState = Arc<Mutex<(Option<String>, u64)>>;

struct ServiceControlState {
    status_handle: AtomicIsize,
    stop_event: AtomicIsize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveStatus {
    pub overall: String,
    #[serde(default)]
    pub service_running: bool,
    #[serde(default)]
    pub audit_filesystem_enabled: bool,
    pub auditpol_file_system_success: bool,
    #[serde(default)]
    pub manifest_present: bool,
    #[serde(default)]
    pub sacls_verified: usize,
    #[serde(default)]
    pub sacls_total: usize,
    pub sacl_verified_count: usize,
    pub sacl_expected_count: usize,
    pub sacl_missing_paths: Vec<String>,
    pub evt_subscribe_active: bool,
    #[serde(default)]
    pub oplock_armed: usize,
    #[serde(default)]
    pub oplock_active_count: usize,
    #[serde(default)]
    pub oplock_expected_count: usize,
    #[serde(default)]
    pub oplock_missing_paths: Vec<String>,
    #[serde(default)]
    pub active_watch_count: usize,
    pub monitor_pid: Option<u32>,
    pub detail: String,
    #[serde(default)]
    pub health_issues: Vec<String>,
    #[serde(default)]
    pub latest_alert_id: Option<String>,
    #[serde(default)]
    pub latest_alert_at_unix: u64,
    #[serde(default)]
    pub dropped_events_count: usize,
}

fn deserialize_opt_patch<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    Ok(Some(Option::<T>::deserialize(deserializer)?))
}

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum IpcRequest {
    Snapshot,
    GetStatus {
        #[serde(default)]
        auth_token: Option<String>,
    },
    SetConfig {
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default)]
        protection_tier: Option<response::ProtectionTier>,
        #[serde(default, deserialize_with = "deserialize_opt_patch")]
        webhook_url: Option<Option<String>>,
        #[serde(default, deserialize_with = "deserialize_opt_patch")]
        learning_mode_until_unix: Option<Option<u64>>,
        #[serde(default)]
        display_theme: Option<String>,
        #[serde(default)]
        display_brightness: Option<String>,
        #[serde(default)]
        flight_recorder_enabled: Option<bool>,
        #[serde(default)]
        wallet_bait_enabled: Option<bool>,
        #[serde(default)]
        canary_tokens_enabled: Option<bool>,
        #[serde(default, deserialize_with = "deserialize_opt_patch")]
        canary_token_url: Option<Option<String>>,
        #[serde(default)]
        instant_freeze_enabled: Option<bool>,
        #[serde(default)]
        clipboard_bait_enabled: Option<bool>,
        #[serde(default)]
        miner_trap_enabled: Option<bool>,
        #[serde(default)]
        response_matrix: Option<response::ResponseMatrix>,
    },
    SafeTest,
    TestTrap {
        trap: String,
    },
    AddBait {
        #[serde(default)]
        auth_token: Option<String>,
        filename: String,
    },
    ReplantBait {
        #[serde(default)]
        auth_token: Option<String>,
        path: String,
    },
    RemoveBait {
        #[serde(default)]
        auth_token: Option<String>,
        path: String,
    },
    PreviewBait {
        path: String,
    },
    RotateNames {
        #[serde(default)]
        auth_token: Option<String>,
    },
    RefreshHealth,
    TrustProcess {
        #[serde(default)]
        auth_token: Option<String>,
        exe_path: String,
        process_name: String,
        #[serde(default)]
        note: String,
    },
    UntrustProcess {
        #[serde(default)]
        auth_token: Option<String>,
        exe_path: String,
    },
    LetGoOnce {
        #[serde(default)]
        auth_token: Option<String>,
        alert_id: String,
    },
    KillProcess {
        #[serde(default)]
        auth_token: Option<String>,
        alert_id: String,
    },
    ReleaseNetwork {
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default)]
        alert_id: Option<String>,
    },
    FreezeProcess {
        #[serde(default)]
        auth_token: Option<String>,
        alert_id: String,
    },
    CutNetwork {
        #[serde(default)]
        auth_token: Option<String>,
        alert_id: String,
    },
    AckIncident {
        #[serde(default)]
        auth_token: Option<String>,
        alert_id: String,
    },
    ReportClipboardSwap {
        #[serde(default)]
        auth_token: Option<String>,
        owner_pid: u32,
        from_kind: String,
        to_kind: String,
    },
    TestWebhook {
        #[serde(default)]
        auth_token: Option<String>,
        #[serde(default)]
        url: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DecoyStatusItem {
    pub path: String,
    pub dir_path: String,
    pub file_path: String,
    pub category: String,
    pub display_label: String,
    pub armed: bool,
    pub checked_at_unix: u64,
    pub touch_count: u64,
    pub last_touched_by: Option<String>,
    pub planted_at_unix: Option<u64>,
    pub file_count: u32,
}

#[derive(Debug, Serialize)]
pub struct UiSnapshot {
    pub status: LiveStatus,
    pub health_breakdown: HealthBreakdown,
    pub agent_metrics: AgentMetrics,
    pub config: AgentConfig,
    pub decoys: Vec<decoys::DecoyEntry>,
    pub decoy_items: Vec<DecoyStatusItem>,
    pub alerts: Vec<AlertRecord>,
    pub trusted_recent: Vec<TrustedTouchRecord>,
    pub alerts_count: u64,
    pub trusted_count: u64,
    pub flight_recorder_len: usize,
    pub flight_recorder_recent: Vec<FlightEntry>,
    pub miner_trap_addr: Option<String>,
    pub daily_30d: Vec<DailyTouchPoint>,
    pub heatmap_12w: Vec<HeatmapDay>,
    pub seen_processes: Vec<SeenProcessEntry>,
    pub learning_days_remaining: u64,
    pub enforcement_mode: String,
    pub host_user: String,
    pub host_name: String,
    pub pending_incidents: Vec<AlertRecord>,
}

#[derive(Debug, Serialize)]
pub struct SafeTestResult {
    pub ok: bool,
    pub oplock_confirmed: bool,
    pub event_4663_confirmed: bool,
    pub oplock_ms: Option<u64>,
    pub evt4663_ms: Option<u64>,
    pub total_ms: u64,
    pub latency_ms: u64,
    pub detail: String,
}

impl SafeTestResult {
    fn simple(ok: bool, event_4663_confirmed: bool, total_ms: u64, detail: String) -> Self {
        Self {
            ok,
            oplock_confirmed: false,
            event_4663_confirmed,
            oplock_ms: None,
            evt4663_ms: None,
            total_ms,
            latency_ms: total_ms,
            detail,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum IpcResponse {
    Snapshot(Box<UiSnapshot>),
    ConfigUpdated { ok: bool, config: AgentConfig },
    SafeTest(SafeTestResult),
    BaitUpdated { ok: bool, entry: Option<decoys::DecoyEntry> },
    BaitPreview { ok: bool, preview: decoys::BaitPreview },
    NamesRotated { ok: bool, rotated_count: usize },
    GetStatus {
        ok: bool,
        #[serde(flatten)]
        status: LiveStatus,
        health_breakdown: HealthBreakdown,
    },
    Health { ok: bool, status: LiveStatus, health_breakdown: HealthBreakdown },
    Error { ok: bool, error: String },
}

static LIVE_STATUS_CACHE: OnceLock<Mutex<Option<(Instant, LiveStatus)>>> = OnceLock::new();
static LIVE_STATUS_REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

fn invalidate_live_status_cache() {
    if let Some(lock) = LIVE_STATUS_CACHE.get() {
        if let Ok(mut g) = lock.lock() {
            *g = None;
        }
    }
}

fn spawn_background_live_status_refresh(
    data_dir: PathBuf,
    evt_subscribe_active: bool,
    oplock_active_count: usize,
    oplock_missing_paths: Vec<String>,
    monitor_pid: Option<u32>,
) {
    if LIVE_STATUS_REFRESH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    thread::spawn(move || {
        let fresh = compute_live_status_with_oplock_errors(
            &data_dir,
            evt_subscribe_active,
            oplock_active_count,
            oplock_missing_paths,
            monitor_pid,
        );
        let lock = LIVE_STATUS_CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = lock.lock() {
            *guard = Some((Instant::now(), fresh));
        }
        LIVE_STATUS_REFRESH_IN_FLIGHT.store(false, Ordering::Release);
    });
}

#[cfg(test)]
fn compute_live_status_cached(
    data_dir: &Path,
    evt_subscribe_active: bool,
    oplock_active_count: usize,
    monitor_pid: Option<u32>,
    force_refresh: bool,
) -> LiveStatus {
    compute_live_status_cached_with_errors(
        data_dir,
        evt_subscribe_active,
        oplock_active_count,
        Vec::new(),
        monitor_pid,
        force_refresh,
    )
}

fn compute_live_status_cached_with_errors(
    data_dir: &Path,
    evt_subscribe_active: bool,
    oplock_active_count: usize,
    oplock_missing_paths: Vec<String>,
    monitor_pid: Option<u32>,
    force_refresh: bool,
) -> LiveStatus {
    let lock = LIVE_STATUS_CACHE.get_or_init(|| Mutex::new(None));
    if !force_refresh {
        if let Ok(guard) = lock.lock() {
            if let Some((cached_at, cached)) = guard.as_ref() {
                if cached.evt_subscribe_active == evt_subscribe_active
                    && cached.oplock_active_count == oplock_active_count
                    && cached.oplock_missing_paths == oplock_missing_paths
                    && cached.monitor_pid == monitor_pid
                {
                    if cached_at.elapsed() >= Duration::from_secs(15) {
                        spawn_background_live_status_refresh(
                            data_dir.to_path_buf(),
                            evt_subscribe_active,
                            oplock_active_count,
                            oplock_missing_paths,
                            monitor_pid,
                        );
                    }
                    return cached.clone();
                }
            }
        }
    }
    let fresh = compute_live_status_with_oplock_errors(
        data_dir,
        evt_subscribe_active,
        oplock_active_count,
        oplock_missing_paths,
        monitor_pid,
    );
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), fresh.clone()));
    }
    fresh
}

fn read_oplock_snapshot(oplock_mon: &Arc<Mutex<Option<audit::OplockMonitor>>>) -> (usize, Vec<String>) {
    oplock_mon
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|om| (om.active_count(), om.failed_paths())))
        .unwrap_or_else(|| (0, Vec::new()))
}

/// Inputs collected by the `SYSTEM` service (or synthetic unit tests) to build an authoritative `LiveStatus`.
pub struct HealthProbeInput {
    pub service_running: bool,
    pub audit_filesystem_result: Result<bool, String>,
    pub manifest_present: bool,
    pub manifest_error: Option<String>,
    pub sacls_verified: usize,
    pub sacls_total: usize,
    pub sacl_missing_paths: Vec<String>,
    pub oplock_armed: usize,
    pub oplock_missing_paths: Vec<String>,
    pub state_errors: Vec<String>,
    pub evt_subscribe_active: bool,
    pub monitor_pid: Option<u32>,
    pub dropped_events_count: usize,
}

impl HealthProbeInput {
    #[cfg(test)]
    pub fn complete_for_test() -> Self {
        Self {
            service_running: true,
            audit_filesystem_result: Ok(true),
            manifest_present: true,
            manifest_error: None,
            sacls_verified: 12,
            sacls_total: 12,
            sacl_missing_paths: Vec::new(),
            oplock_armed: 12,
            oplock_missing_paths: Vec::new(),
            state_errors: Vec::new(),
            evt_subscribe_active: true,
            monitor_pid: Some(4242),
            dropped_events_count: 0,
        }
    }
}

/// Computes an authoritative `LiveStatus` and non-empty `health_issues` from collected telemetry probes.
pub fn compute_live_status_from_probe(input: HealthProbeInput) -> LiveStatus {
    let mut health_issues = Vec::new();
    if !input.service_running {
        health_issues.push("WinTripwire service is stopped".to_string());
    }

    let audit_filesystem_enabled = match &input.audit_filesystem_result {
        Ok(true) => true,
        Ok(false) => {
            health_issues.push("Audit File System (Success) is disabled".to_string());
            false
        }
        Err(e) => {
            health_issues.push(format!("auditpol check unavailable: {e}"));
            false
        }
    };

    if let Some(ref err) = input.manifest_error {
        health_issues.push(format!("manifest read failed: {err}"));
    } else if !input.manifest_present {
        health_issues.push("manifest.json not found (run `wtw install`)".to_string());
    } else if input.sacls_total == 0 {
        health_issues.push("No planted decoys found in manifest.json".to_string());
    } else if !input.sacl_missing_paths.is_empty() || input.sacls_verified < input.sacls_total {
        let missing_count = input
            .sacl_missing_paths
            .len()
            .max(input.sacls_total.saturating_sub(input.sacls_verified));
        health_issues.push(format!(
            "{missing_count} decoy(s) missing file or read-audit SACL"
        ));
    }

    if input.sacls_total > 0 && input.oplock_armed == 0 {
        health_issues.push("Oplock monitors are not armed".to_string());
    } else if input.sacls_total > 0 && input.oplock_armed < input.sacls_total {
        health_issues.push(format!(
            "Oplock monitors incomplete ({}/{})",
            input.oplock_armed, input.sacls_total
        ));
    }

    if !input.oplock_missing_paths.is_empty() {
        health_issues.push(format!(
            "{} oplock bait(s) failed to arm",
            input.oplock_missing_paths.len()
        ));
    }

    for err in &input.state_errors {
        health_issues.push(err.clone());
    }

    if !input.evt_subscribe_active {
        health_issues.push("EvtSubscribe monitor is not active".to_string());
    }

    if input.dropped_events_count > 0 {
        health_issues.push(format!(
            "Telemetry queue dropped {} event(s); coverage degraded",
            input.dropped_events_count
        ));
    }

    let active_watch_count = if input.evt_subscribe_active {
        input.sacls_verified
    } else {
        0
    } + input.oplock_armed;

    let oplocks_complete = if input.sacls_total > 0 {
        input.oplock_armed >= input.sacls_total && input.oplock_missing_paths.is_empty()
    } else {
        false
    };

    let armed = input.service_running
        && active_watch_count > 0
        && audit_filesystem_enabled
        && input.manifest_present
        && input.evt_subscribe_active
        && input.sacls_total > 0
        && input.sacls_verified >= input.sacls_total
        && oplocks_complete
        && input.state_errors.is_empty()
        && input.dropped_events_count == 0
        && health_issues.is_empty();

    let detail = if armed {
        format!(
            "All telemetry layers verified live ({} SACL + {} oplock watches).",
            input.sacls_verified, input.oplock_armed
        )
    } else {
        health_issues.join("; ")
    };

    LiveStatus {
        overall: if armed { "ARMED" } else { "DEGRADED" }.to_string(),
        service_running: input.service_running,
        audit_filesystem_enabled,
        auditpol_file_system_success: audit_filesystem_enabled,
        manifest_present: input.manifest_present,
        sacls_verified: input.sacls_verified,
        sacls_total: input.sacls_total,
        sacl_verified_count: input.sacls_verified,
        sacl_expected_count: input.sacls_total,
        sacl_missing_paths: input.sacl_missing_paths,
        evt_subscribe_active: input.evt_subscribe_active,
        oplock_armed: input.oplock_armed,
        oplock_active_count: input.oplock_armed,
        oplock_expected_count: input.sacls_total,
        oplock_missing_paths: input.oplock_missing_paths,
        active_watch_count,
        monitor_pid: input.monitor_pid,
        detail,
        health_issues,
        latest_alert_id: None,
        latest_alert_at_unix: 0,
        dropped_events_count: input.dropped_events_count,
    }
}

pub fn compute_live_status(
    data_dir: &Path,
    evt_subscribe_active: bool,
    oplock_active_count: usize,
    monitor_pid: Option<u32>,
) -> LiveStatus {
    compute_live_status_with_oplock_errors(
        data_dir,
        evt_subscribe_active,
        oplock_active_count,
        Vec::new(),
        monitor_pid,
    )
}

pub fn compute_live_status_with_oplock_errors(
    data_dir: &Path,
    evt_subscribe_active: bool,
    oplock_active_count: usize,
    oplock_missing_paths: Vec<String>,
    monitor_pid: Option<u32>,
) -> LiveStatus {
    let audit_filesystem_result = audit::is_file_system_audit_enabled();

    let mut expected_count = 0usize;
    let mut verified_count = 0usize;
    let mut missing_paths = Vec::new();
    let mut manifest_present = false;
    let mut manifest_error = None;

    match decoys::load_manifest_from_dir(data_dir) {
        Ok(Some(manifest)) => {
            manifest_present = true;
            for entry in &manifest.entries {
                expected_count += 1;
                let p = Path::new(&entry.path);
                if !p.exists() {
                    missing_paths.push(format!("{} (file missing)", entry.path));
                    continue;
                }
                match audit::verify_read_sacl(p) {
                    Ok(true) => verified_count += 1,
                    Ok(false) => missing_paths.push(format!("{} (SACL missing)", entry.path)),
                    Err(e) => missing_paths.push(format!("{} ({e})", entry.path)),
                }
            }
        }
        Ok(None) => {}
        Err(e) => {
            manifest_error = Some(e);
        }
    }

    let state_errors = response::check_persisted_state_health(data_dir);

    compute_live_status_from_probe(HealthProbeInput {
        service_running: monitor_pid.is_some(),
        audit_filesystem_result,
        manifest_present,
        manifest_error,
        sacls_verified: verified_count,
        sacls_total: expected_count,
        sacl_missing_paths: missing_paths,
        oplock_armed: oplock_active_count,
        oplock_missing_paths,
        state_errors,
        evt_subscribe_active,
        monitor_pid,
        dropped_events_count: audit::total_dropped_events(),
    })
}

pub fn read_best_ipc_token(data_dir: &Path) -> Option<String> {
    for name in ["ipc.token", "user-ipc.token"] {
        if let Ok(raw) = fs::read_to_string(data_dir.join(name)) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn remaining_timeout_ms(deadline: Instant) -> Option<u32> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let ms = deadline.saturating_duration_since(now).as_millis();
    Some(u32::try_from(ms).unwrap_or(u32::MAX).max(1))
}

fn cancel_overlapped_safely(pipe: HANDLE, ov: &OVERLAPPED) {
    unsafe {
        let _ = CancelIoEx(pipe, Some(ov));
        let mut dummy = 0u32;
        let _ = GetOverlappedResult(pipe, ov, &mut dummy, true);
    }
}

fn read_write_pipe_overlapped_client(
    pipe_name: PCWSTR,
    pipe_label: &str,
    req_wire: Option<&[u8]>,
    timeout_ms: u32,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
    let desired_access = if req_wire.is_some() {
        FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0
    } else {
        FILE_GENERIC_READ.0
    };

    let pipe = loop {
        match unsafe {
            CreateFileW(
                pipe_name,
                desired_access,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        } {
            Ok(h) => break h,
            Err(e) => {
                let code = e.code().0 as u32 & 0xFFFF;
                if let Some(rem) = remaining_timeout_ms(deadline) {
                    if code == ERROR_PIPE_BUSY.0 {
                        unsafe {
                            let _ = WaitNamedPipeW(pipe_name, rem.clamp(1, 200));
                        }
                        continue;
                    }
                    if code == ERROR_FILE_NOT_FOUND.0 {
                        thread::sleep(Duration::from_millis(25));
                        continue;
                    }
                }
                return Err(format!(
                    "Failed opening IPC pipe {pipe_label} (win32 error {code}): {e}"
                ));
            }
        }
    };

    let Ok(io_event) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
        unsafe {
            let _ = CloseHandle(pipe);
        }
        return Err("CreateEventW failed for pipe I/O".to_string());
    };

    let res = (|| -> Result<Vec<u8>, String> {
        if let Some(wire) = req_wire {
            let mut offset = 0usize;
            while offset < wire.len() {
                let Some(rem) = remaining_timeout_ms(deadline) else {
                    return Err(format!("Timed out writing to {pipe_label}"));
                };
                unsafe {
                    let _ = ResetEvent(io_event);
                }
                let mut ov = OVERLAPPED {
                    hEvent: io_event,
                    ..Default::default()
                };
                let mut written = 0u32;
                let wres = unsafe {
                    WriteFile(pipe, Some(&wire[offset..]), Some(&mut written), Some(&mut ov))
                };
                let sent = match wres {
                    Ok(()) => written as usize,
                    Err(err) => {
                        let code = err.code().0 as u32 & 0xFFFF;
                        if code != ERROR_IO_PENDING.0 {
                            return Err(format!(
                                "Failed writing to IPC pipe (win32 error {code}): {err}"
                            ));
                        }
                        let wait = unsafe { WaitForSingleObject(io_event, rem) };
                        if wait != WAIT_OBJECT_0 {
                            cancel_overlapped_safely(pipe, &ov);
                            return Err(format!("Timed out writing to {pipe_label}"));
                        }
                        let mut transferred = 0u32;
                        unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) }
                            .map_err(|e| {
                                let c = e.code().0 as u32 & 0xFFFF;
                                format!("Write GetOverlappedResult failed (win32 error {c}): {e}")
                            })?;
                        transferred as usize
                    }
                };
                if sent == 0 {
                    return Err("Zero-byte write to IPC pipe".to_string());
                }
                offset += sent;
            }
        }

        let mut out = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        loop {
            let Some(rem) = remaining_timeout_ms(deadline) else {
                return Err(format!("Timed out reading from {pipe_label}"));
            };
            unsafe {
                let _ = ResetEvent(io_event);
            }
            let mut ov = OVERLAPPED {
                hEvent: io_event,
                ..Default::default()
            };
            let mut got_now = 0u32;
            let rres = unsafe { ReadFile(pipe, Some(&mut chunk), Some(&mut got_now), Some(&mut ov)) };
            let got = match rres {
                Ok(()) => got_now as usize,
                Err(err) => {
                    let code = err.code().0 as u32 & 0xFFFF;
                    if code == ERROR_IO_PENDING.0 {
                        let wait = unsafe { WaitForSingleObject(io_event, rem) };
                        if wait != WAIT_OBJECT_0 {
                            cancel_overlapped_safely(pipe, &ov);
                            return Err(format!("Timed out reading from {pipe_label}"));
                        }
                        let mut transferred = 0u32;
                        match unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) } {
                            Ok(()) => transferred as usize,
                            Err(e) => {
                                let c = e.code().0 as u32 & 0xFFFF;
                                if c == ERROR_BROKEN_PIPE.0 {
                                    break;
                                }
                                if c == ERROR_MORE_DATA.0 {
                                    transferred as usize
                                } else {
                                    return Err(format!(
                                        "Read GetOverlappedResult failed (win32 error {c}): {e}"
                                    ));
                                }
                            }
                        }
                    } else if code == ERROR_BROKEN_PIPE.0 {
                        break;
                    } else if code == ERROR_MORE_DATA.0 {
                        got_now as usize
                    } else {
                        return Err(format!(
                            "Failed reading IPC response (win32 error {code}): {err}"
                        ));
                    }
                }
            };
            if got == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..got]);
            if req_wire.is_some() {
                if let Some(nl) = out.iter().position(|&b| b == b'\n') {
                    out.truncate(nl);
                    break;
                }
            }
        }
        Ok(out)
    })();

    unsafe {
        let _ = CloseHandle(io_event);
        let _ = CloseHandle(pipe);
    }
    res
}

pub fn send_ipc_json(req: &serde_json::Value) -> Result<serde_json::Value, String> {
    let mut wire = serde_json::to_vec(req)
        .map_err(|e| format!("Failed serializing IPC request: {e}"))?;
    wire.push(b'\n');
    let raw = read_write_pipe_overlapped_client(IPC_PIPE_NAME, IPC_PIPE_STR, Some(&wire), 2500)?;
    if raw.is_empty() {
        return Err("Empty IPC response from WinTripwire service".to_string());
    }
    let text = String::from_utf8_lossy(&raw);
    let val = serde_json::from_str::<serde_json::Value>(text.trim())
        .map_err(|e| format!("Invalid IPC JSON: {e}"))?;
    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
            return Err(err.to_string());
        }
    }
    Ok(val)
}

/// Read-only SCM service metadata for `WinTripwire`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScmServiceInfo {
    pub installed: bool,
    pub running: bool,
    pub binary_path: Option<String>,
    pub executable_path: Option<PathBuf>,
}

/// Extracts the executable path from a Windows service `lpBinaryPathName` command string.
pub fn extract_exe_path_from_service_cmd(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let inner = rest[..end].trim();
        return (!inner.is_empty()).then(|| PathBuf::from(inner));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        let end = idx + 4;
        if trimmed.len() == end
            || trimmed
                .as_bytes()
                .get(end)
                .is_some_and(|b| b.is_ascii_whitespace())
        {
            return Some(PathBuf::from(trimmed[..end].trim()));
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

/// Queries the `WinTripwire` service using least-privilege read-only SCM access (`SC_MANAGER_CONNECT`, `SERVICE_QUERY_STATUS`, `SERVICE_QUERY_CONFIG`).
pub fn query_scm_service_info() -> ScmServiceInfo {
    let Ok(scm) = (unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }) else {
        return ScmServiceInfo::default();
    };

    let (svc, can_query_config) = match unsafe {
        OpenServiceW(scm, SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
    } {
        Ok(h) => (h, true),
        Err(_) => match unsafe { OpenServiceW(scm, SERVICE_NAME, SERVICE_QUERY_STATUS) } {
            Ok(h) => (h, false),
            Err(_) => {
                unsafe {
                    let _ = CloseServiceHandle(scm);
                }
                return ScmServiceInfo::default();
            }
        },
    };

    let mut status = SERVICE_STATUS::default();
    let running = unsafe { QueryServiceStatus(svc, &mut status).is_ok() }
        && status.dwCurrentState == SERVICE_RUNNING;

    let mut binary_path = None;
    if can_query_config {
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
        if needed >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>() as u32 {
            let word_len = (needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; word_len];
            let cap = (word_len * std::mem::size_of::<u64>()) as u32;
            if unsafe {
                QueryServiceConfigW(
                    svc,
                    Some(buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>()),
                    cap,
                    &mut needed,
                )
                .is_ok()
            } {
                let cfg = unsafe { &*(buf.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
                if !cfg.lpBinaryPathName.is_null() {
                    if let Ok(raw) = unsafe { cfg.lpBinaryPathName.to_string() } {
                        let trimmed = raw.trim().to_string();
                        if !trimmed.is_empty() {
                            binary_path = Some(trimmed);
                        }
                    }
                }
            }
        }
    }

    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }

    let executable_path = binary_path
        .as_deref()
        .and_then(extract_exe_path_from_service_cmd);

    ScmServiceInfo {
        installed: true,
        running,
        binary_path,
        executable_path,
    }
}

/// Queries authoritative health status over the overlapped `IPC_PIPE` using `GetStatus` and the best available IPC token.
pub fn query_ipc_get_status(data_dir: &Path) -> Result<LiveStatus, String> {
    let mut payload = serde_json::json!({ "op": "get_status" });
    if let Some(tok) = read_best_ipc_token(data_dir) {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("auth_token".to_string(), serde_json::Value::String(tok));
        }
    }
    let val = send_ipc_json(&payload)?;
    serde_json::from_value::<LiveStatus>(val)
        .map_err(|e| format!("Invalid GetStatus payload from WinTripwire service: {e}"))
}

/// Fallback for querying status from an older installed service binary that supports `snapshot` but not `get_status`.
pub fn query_ipc_snapshot_status() -> Result<LiveStatus, String> {
    let val = send_ipc_json(&serde_json::json!({ "op": "snapshot" }))?;
    let status_val = val
        .get("status")
        .ok_or_else(|| "IPC snapshot response missing status field".to_string())?;
    let mut st = serde_json::from_value::<LiveStatus>(status_val.clone())
        .map_err(|e| format!("Invalid snapshot status payload: {e}"))?;
    st.service_running = st.monitor_pid.is_some() || st.overall == "ARMED";
    st.audit_filesystem_enabled = st.auditpol_file_system_success;
    st.sacls_verified = st.sacl_verified_count;
    st.sacls_total = st.sacl_expected_count;
    st.manifest_present = st.sacls_total > 0;
    st.oplock_armed = st.oplock_active_count;
    if st.overall != "ARMED" && st.health_issues.is_empty() && !st.detail.is_empty() {
        st.health_issues.push(st.detail.clone());
    }
    Ok(st)
}

pub fn query_live_status(data_dir: &Path) -> LiveStatus {
    if let Ok(status) = query_ipc_get_status(data_dir) {
        return status;
    }
    if let Some(status) = try_query_pipe_status() {
        return status;
    }
    let scm = query_scm_service_info();
    let msg = if !scm.installed {
        "WinTripwire service is not installed (run `wtw install` as Administrator)".to_string()
    } else if scm.running {
        "WinTripwire service is running, but IPC pipe is unreachable".to_string()
    } else {
        "WinTripwire service is stopped".to_string()
    };
    LiveStatus {
        overall: "DEGRADED".to_string(),
        service_running: scm.running,
        audit_filesystem_enabled: false,
        auditpol_file_system_success: false,
        manifest_present: false,
        sacls_verified: 0,
        sacls_total: 0,
        sacl_verified_count: 0,
        sacl_expected_count: 0,
        sacl_missing_paths: Vec::new(),
        evt_subscribe_active: false,
        oplock_armed: 0,
        oplock_active_count: 0,
        oplock_expected_count: 0,
        oplock_missing_paths: Vec::new(),
        active_watch_count: 0,
        monitor_pid: None,
        detail: msg.clone(),
        health_issues: vec![msg],
        latest_alert_id: None,
        latest_alert_at_unix: 0,
        dropped_events_count: 0,
    }
}

fn try_query_pipe_status() -> Option<LiveStatus> {
    let raw = read_write_pipe_overlapped_client(STATUS_PIPE_NAME, STATUS_PIPE_STR, None, 1200).ok()?;
    serde_json::from_slice::<LiveStatus>(&raw).ok()
}

pub fn install_and_start_service(data_dir: &Path) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed resolving current executable path: {e}"))?;
    install_and_start_service_for(&exe_path, data_dir)
}

pub fn format_service_binary_path(service_exe: &Path, data_dir: &Path) -> String {
    format!(
        "\"{}\" service --data-dir \"{}\"",
        service_exe.display(),
        data_dir.display()
    )
}

pub fn install_and_start_service_for(service_exe: &Path, data_dir: &Path) -> Result<(), String> {
    let bin_cmd = format_service_binary_path(service_exe, data_dir);
    let bin_wide = to_wide_nul_str(&bin_cmd);

    let scm = unsafe {
        OpenSCManagerW(
            PCWSTR::null(),
            PCWSTR::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        )
        .map_err(|e| format!("OpenSCManagerW failed: {e}"))?
    };

    let service_res = (|| -> Result<(), String> {
        let open_access = SERVICE_QUERY_STATUS
            | SERVICE_STOP
            | SERVICE_CHANGE_CONFIG
            | SERVICE_START
            | WRITE_DAC.0;
        let svc = match unsafe { OpenServiceW(scm, SERVICE_NAME, open_access) } {
            Ok(existing) => {
                let _ = stop_service_handle(existing);
                unsafe {
                    ChangeServiceConfigW(
                        existing,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        PCWSTR(bin_wide.as_ptr()),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        SERVICE_DISPLAY_NAME,
                    )
                    .map_err(|e| format!("ChangeServiceConfigW failed: {e}"))?;
                }
                existing
            }
            Err(_) => unsafe {
                CreateServiceW(
                    scm,
                    SERVICE_NAME,
                    SERVICE_DISPLAY_NAME,
                    SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG | SERVICE_START | WRITE_DAC.0,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    PCWSTR(bin_wide.as_ptr()),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
                .map_err(|e| format!("CreateServiceW failed: {e}"))?
            },
        };

        // Configure SCM crash-recovery actions: restart after 5s, restart after 15s, then STOP
        // (SC_ACTION_NONE) to prevent infinite crash loops; reset failure count after 24 hours.
        let mut recovery_actions = build_scm_failure_actions();
        let failure_cfg = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: PWSTR::null(),
            lpCommand: PWSTR::null(),
            cActions: recovery_actions.len() as u32,
            lpsaActions: recovery_actions.as_mut_ptr(),
        };
        if let Err(e) = unsafe {
            ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_FAILURE_ACTIONS,
                Some((&failure_cfg as *const SERVICE_FAILURE_ACTIONSW).cast()),
            )
        } {
            response::append_debug_log(
                data_dir,
                &format!("service_recovery_warn ChangeServiceConfig2W failed: {e}"),
            );
        }

        // Harden service DACL: Full Control for LocalSystem + Administrators, Read-Only for Authenticated Users.
        let mut svc_sd = PSECURITY_DESCRIPTOR::default();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)"),
                SDDL_REVISION_1,
                &mut svc_sd,
                None,
            )
        }
        .is_ok()
        {
            if let Err(e) =
                unsafe { SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, svc_sd) }
            {
                response::append_debug_log(
                    data_dir,
                    &format!("service_dacl_warn SetServiceObjectSecurity failed: {e}"),
                );
            }
            unsafe {
                let _ = LocalFree(HLOCAL(svc_sd.0));
            }
        }

        let start_res = unsafe { StartServiceW(svc, None) };
        if let Err(e) = start_res {
            unsafe {
                let _ = CloseServiceHandle(svc);
            }
            return Err(format!("StartServiceW failed: {e}"));
        }

        let wait_res = wait_for_service_state(svc, SERVICE_RUNNING, Duration::from_secs(10));
        unsafe {
            let _ = CloseServiceHandle(svc);
        }
        wait_res
    })();

    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    service_res
}

pub fn stop_and_delete_service() -> Result<(), String> {
    let scm = unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW failed: {e}"))?
    };

    let delete_access = SERVICE_QUERY_STATUS | SERVICE_STOP | DELETE.0;
    let svc = match unsafe { OpenServiceW(scm, SERVICE_NAME, delete_access) } {
        Ok(h) => h,
        Err(err) => {
            unsafe {
                let _ = CloseServiceHandle(scm);
            }
            if err == windows::core::Error::from(ERROR_SERVICE_DOES_NOT_EXIST) {
                return Ok(());
            }
            return Err(format!("OpenServiceW failed: {err}"));
        }
    };

    let _ = stop_service_handle(svc);
    let del_res = unsafe { DeleteService(svc) };
    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    del_res.map_err(|e| format!("DeleteService failed: {e}"))
}

fn build_scm_failure_actions() -> [SC_ACTION; 3] {
    [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 15_000,
        },
        SC_ACTION {
            Type: SC_ACTION_NONE,
            Delay: 0,
        },
    ]
}

fn stop_service_handle(svc: SC_HANDLE) -> Result<(), String> {
    let mut status = SERVICE_STATUS::default();
    unsafe {
        QueryServiceStatus(svc, &mut status)
            .map_err(|e| format!("QueryServiceStatus failed: {e}"))?;
    }
    if status.dwCurrentState == SERVICE_STOPPED {
        return Ok(());
    }
    let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };
    wait_for_service_state(svc, SERVICE_STOPPED, Duration::from_secs(10))
}

fn wait_for_service_state(
    svc: SC_HANDLE,
    desired: SERVICE_STATUS_CURRENT_STATE,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut status = SERVICE_STATUS::default();
        unsafe {
            QueryServiceStatus(svc, &mut status)
                .map_err(|e| format!("QueryServiceStatus failed: {e}"))?;
        }
        if status.dwCurrentState == desired {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for service state {:?} (current: {:?})",
                desired.0, status.dwCurrentState.0
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
}

pub fn run_watch_foreground(data_dir: PathBuf) -> Result<(), String> {
    let stop_event = unsafe {
        CreateEventW(None, true, false, PCWSTR::null())
            .map_err(|e| format!("CreateEventW(stop) failed: {e}"))?
    };
    let _ = WATCH_STOP_EVENT.set(AtomicIsize::new(stop_event.0 as isize));
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), true);
    }

    let res = run_monitor_loop(&data_dir, stop_event, true);
    unsafe {
        let _ = CloseHandle(stop_event);
    }
    res
}

pub fn run_service_dispatcher(data_dir: PathBuf) -> Result<(), String> {
    let _ = SERVICE_DATA_DIR.set(data_dir);
    let mut name_buf = to_wide_nul_str(SERVICE_NAME_STR);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name_buf.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr())
            .map_err(|e| format!("StartServiceCtrlDispatcherW failed: {e}"))
    }
}

unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> BOOL {
    let reason = stop_reason_for_console_ctrl(ctrl_type);
    STOP_REASON.store(reason as u8, Ordering::Release);
    if let Some(raw) = WATCH_STOP_EVENT.get() {
        let h = HANDLE(raw.load(Ordering::Acquire) as *mut core::ffi::c_void);
        if !h.is_invalid() {
            let _ = SetEvent(h);
        }
    }
    BOOL(1)
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let Ok(stop_event) = CreateEventW(None, true, false, PCWSTR::null()) else {
        return;
    };
    let state = Arc::new(ServiceControlState {
        status_handle: AtomicIsize::new(0),
        stop_event: AtomicIsize::new(stop_event.0 as isize),
    });
    let _ = SERVICE_CTRL_STATE.set(state.clone());

    let Ok(status_handle) =
        RegisterServiceCtrlHandlerExW(SERVICE_NAME, Some(service_ctrl_handler), None)
    else {
        let _ = CloseHandle(stop_event);
        return;
    };
    state
        .status_handle
        .store(status_handle.0 as isize, Ordering::Release);

    report_service_status(status_handle, SERVICE_START_PENDING, 0, 2000);

    let Some(data_dir) = SERVICE_DATA_DIR.get().cloned() else {
        report_service_status(status_handle, SERVICE_STOPPED, 1, 0);
        let _ = CloseHandle(stop_event);
        return;
    };

    report_service_status(status_handle, SERVICE_RUNNING, 0, 0);
    let exit_code = match run_monitor_loop(&data_dir, stop_event, false) {
        Ok(()) => 0,
        Err(_) => 1,
    };
    report_service_status(status_handle, SERVICE_STOPPED, exit_code, 0);
    let _ = CloseHandle(stop_event);
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        let reason = if control == SERVICE_CONTROL_STOP {
            ServiceStopReason::CleanStop
        } else {
            ServiceStopReason::Shutdown
        };
        STOP_REASON.store(reason as u8, Ordering::Release);
        if let Some(state) = SERVICE_CTRL_STATE.get() {
            let sh = SERVICE_STATUS_HANDLE(
                state.status_handle.load(Ordering::Acquire) as *mut core::ffi::c_void,
            );
            if !sh.is_invalid() {
                report_service_status(sh, SERVICE_STOP_PENDING, 0, 3000);
            }
            let ev = HANDLE(state.stop_event.load(Ordering::Acquire) as *mut core::ffi::c_void);
            if !ev.is_invalid() {
                let _ = SetEvent(ev);
            }
        }
    }
    0
}

fn report_service_status(
    handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    exit_code: u32,
    wait_hint: u32,
) {
    let controls = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

fn build_pipe_security_descriptor(owner_sid: Option<&str>, read_only_au: bool) -> PSECURITY_DESCRIPTOR {
    let sddl = if read_only_au {
        "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;AU)".to_string()
    } else {
        match owner_sid {
            Some(sid) if sid.starts_with("S-1-") => {
                format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})")
            }
            _ => "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)".to_string(),
        }
    };
    let sddl_wide = to_wide_nul_str(&sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
    };
    if ok {
        sd
    } else {
        PSECURITY_DESCRIPTOR::default()
    }
}

struct AlertPushHub {
    client_connected: AtomicBool,
    client_notify: (Mutex<bool>, Condvar),
    push_event_raw: AtomicIsize,
    outgoing: Mutex<VecDeque<AlertRecord>>,
    acked: (Mutex<HashSet<String>>, Condvar),
}

impl AlertPushHub {
    fn new() -> Result<Arc<Self>, String> {
        let ev = unsafe {
            CreateEventW(None, false, false, PCWSTR::null())
                .map_err(|e| format!("CreateEventW(alert_push) failed: {e}"))?
        };
        Ok(Arc::new(Self {
            client_connected: AtomicBool::new(false),
            client_notify: (Mutex::new(false), Condvar::new()),
            push_event_raw: AtomicIsize::new(ev.0 as isize),
            outgoing: Mutex::new(VecDeque::new()),
            acked: (Mutex::new(HashSet::new()), Condvar::new()),
        }))
    }

    fn set_client_connected(&self, connected: bool) {
        self.client_connected.store(connected, Ordering::Release);
        let (lock, cv) = &self.client_notify;
        if let Ok(mut guard) = lock.lock() {
            *guard = connected;
            cv.notify_all();
        }
    }

    fn wait_for_client_and_push(&self, alert: &AlertRecord, timeout_ms: u64) -> bool {
        if !self.client_connected.load(Ordering::Acquire) {
            let (lock, cv) = &self.client_notify;
            let deadline = Instant::now() + Duration::from_millis(timeout_ms);
            let Ok(mut guard) = lock.lock() else {
                return false;
            };
            while !*guard {
                let now = Instant::now();
                if now >= deadline {
                    return false;
                }
                let (next_g, _) = cv
                    .wait_timeout(guard, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|p| p.into_inner());
                guard = next_g;
            }
        }
        self.push_alert_and_await_ack(alert, timeout_ms)
    }

    fn mark_acked(&self, alert_id: &str) {
        let (lock, cv) = &self.acked;
        if let Ok(mut set) = lock.lock() {
            if set.len() > 256 {
                set.clear();
            }
            set.insert(alert_id.to_string());
            cv.notify_all();
        }
    }

    fn wait_for_ack(&self, alert_id: &str, timeout_ms: u64) -> bool {
        let (lock, cv) = &self.acked;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let Ok(mut guard) = lock.lock() else {
            return false;
        };
        while !guard.remove(alert_id) {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (next_g, _) = cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|p| p.into_inner());
            guard = next_g;
        }
        true
    }

    fn push_alert_and_await_ack(&self, alert: &AlertRecord, timeout_ms: u64) -> bool {
        if !self.client_connected.load(Ordering::Acquire) {
            return false;
        }
        if let Ok(mut out) = self.outgoing.lock() {
            if out.len() >= 32 {
                out.pop_front();
            }
            out.push_back(alert.clone());
        } else {
            return false;
        }
        let ev = HANDLE(self.push_event_raw.load(Ordering::Acquire) as *mut core::ffi::c_void);
        if !ev.is_invalid() {
            unsafe {
                let _ = SetEvent(ev);
            }
        }
        self.wait_for_ack(&alert.alert_id, timeout_ms)
    }

    fn close_event(&self) {
        let raw = self.push_event_raw.swap(0, Ordering::AcqRel);
        if raw != 0 {
            unsafe {
                let _ = CloseHandle(HANDLE(raw as *mut core::ffi::c_void));
            }
        }
    }
}

#[derive(Deserialize)]
struct AlertPipeAck {
    ack: String,
}

fn run_alert_push_server(
    owner_sid: Option<String>,
    hub: Arc<AlertPushHub>,
    stop: Arc<AtomicBool>,
    stop_event: HANDLE,
) {
    let sd = build_pipe_security_descriptor(owner_sid.as_deref(), false);
    let sa = (!sd.0.is_null()).then_some(SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    });

    let pipe = unsafe {
        CreateNamedPipeW(
            ALERTS_PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            32768,
            4096,
            0,
            sa.as_ref().map(|s| s as *const SECURITY_ATTRIBUTES),
        )
    };
    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
    }
    if pipe.is_invalid() {
        return;
    }

    let Ok(io_event) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
        unsafe {
            let _ = CloseHandle(pipe);
        }
        return;
    };

    let push_ev = HANDLE(hub.push_event_raw.load(Ordering::Acquire) as *mut core::ffi::c_void);
    while !stop.load(Ordering::Acquire) {
        if !overlapped_connect(pipe, io_event, stop_event, &stop) {
            break;
        }
        hub.set_client_connected(true);

        while !stop.load(Ordering::Acquire) {
            let pending = hub.outgoing.lock().ok().and_then(|mut g| g.pop_front());
            let Some(alert) = pending else {
                let handles = [stop_event, push_ev];
                let wait = unsafe { WaitForMultipleObjects(&handles, false, 2000) };
                if wait == WAIT_OBJECT_0 || stop.load(Ordering::Acquire) {
                    break;
                }
                continue;
            };

            let Ok(mut wire) = serde_json::to_vec(&alert) else {
                continue;
            };
            wire.push(b'\n');
            if !write_pipe_overlapped(pipe, io_event, stop_event, &wire) {
                break;
            }
            unsafe {
                let _ = FlushFileBuffers(pipe);
            }
            match read_pipe_overlapped_with_timeout(pipe, io_event, stop_event, 480) {
                Ok(reply) => {
                    if let Ok(ack_msg) = serde_json::from_slice::<AlertPipeAck>(&reply) {
                        hub.mark_acked(&ack_msg.ack);
                    }
                }
                Err(_) => break,
            }
        }

        hub.set_client_connected(false);
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }

    unsafe {
        let _ = CloseHandle(io_event);
        let _ = CloseHandle(pipe);
    }
}

fn spawn_alert_cascade_worker(
    data_dir: PathBuf,
    hub: Arc<AlertPushHub>,
) -> (SyncSender<AlertRecord>, thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<AlertRecord>(32);
    let handle = thread::spawn(move || {
        let mut last_tier2_spawn: Option<Instant> = None;
        while let Ok(alert) = rx.recv() {
            // Tier 4: Durable queue immediately on disk before in-app delivery attempts.
            response::enqueue_pending_incident(&data_dir, &alert);

            // Tier 1: Direct Named Pipe push to running Win-Tripwire.exe with 500 ms ACK gate.
            if hub.push_alert_and_await_ack(&alert, 500) {
                let _ = response::ack_pending_incident(&data_dir, &alert.alert_id);
                response::append_debug_log(
                    &data_dir,
                    &format!("alert_cascade tier=1 status=acked id={}", alert.alert_id),
                );
                continue;
            }

            // If Tier 2 already launched Win-Tripwire.exe within the last 4s, wait briefly for its pipe handshake
            // instead of spawning a duplicate desktop process during burst alerts.
            if last_tier2_spawn.is_some_and(|t| t.elapsed() < Duration::from_secs(4))
                && hub.wait_for_client_and_push(&alert, 1400)
            {
                let _ = response::ack_pending_incident(&data_dir, &alert.alert_id);
                response::append_debug_log(
                    &data_dir,
                    &format!("alert_cascade tier=1_coalesced status=acked id={}", alert.alert_id),
                );
                continue;
            }

            // Tier 2: Session 0 -> Session 1 auto-spawn of Win-Tripwire.exe --incident <id>.
            if let Some(exe) = response::locate_tray_app_exe() {
                last_tier2_spawn = Some(Instant::now());
                match response::spawn_desktop_app_in_active_session(&exe, &alert.alert_id) {
                    Ok(pid) => {
                        response::append_debug_log(
                            &data_dir,
                            &format!(
                                "alert_cascade tier=2 spawned_pid={pid} id={}",
                                alert.alert_id
                            ),
                        );
                        if hub.wait_for_ack(&alert.alert_id, 1500) {
                            let _ = response::ack_pending_incident(&data_dir, &alert.alert_id);
                            response::append_debug_log(
                                &data_dir,
                                &format!("alert_cascade tier=2 status=acked id={}", alert.alert_id),
                            );
                        }
                    }
                    Err(err) => {
                        response::append_debug_log(
                            &data_dir,
                            &format!("alert_cascade tier=2 spawn_err={err} id={}", alert.alert_id),
                        );
                    }
                }
            } else {
                response::append_debug_log(
                    &data_dir,
                    &format!("alert_cascade tier=2 missing_exe id={}", alert.alert_id),
                );
            }
        }
    });
    (tx, handle)
}

#[allow(clippy::too_many_arguments)]
fn process_bait_hit(
    data_dir: &Path,
    console_log: bool,
    norm: String,
    object_name: String,
    pid: u32,
    process_name: String,
    event_time_ticks: Option<u64>,
    access_mask: u32,
    event_id: u32,
    sensor_label: &str,
    oplock_mon: &Arc<Mutex<Option<audit::OplockMonitor>>>,
    decoy_categories: &Arc<RwLock<HashMap<String, String>>>,
    shared_config: &Arc<RwLock<AgentConfig>>,
    flight_recorder: &Arc<Mutex<FlightRecorder>>,
    heuristics: &Arc<Mutex<HeuristicTracker>>,
    seen_processes: &Arc<Mutex<HashMap<String, SeenProcessEntry>>>,
    sys_prefixes: &response::SystemPrefixes,
    webhook: &Arc<response::WebhookWorker>,
    latest_alert_info: &LatestAlertState,
    alert_cascade_tx: &SyncSender<AlertRecord>,
    alerts_path: &Path,
    trusted_path: &Path,
    recent_alert_dedup: &mut HashMap<(u32, u64, String), Instant>,
    touched_by_proc: &mut HashMap<(u32, u64), Vec<String>>,
    pre_frozen: bool,
) {
    let category = decoy_categories
        .read()
        .ok()
        .and_then(|m| m.get(&norm).cloned())
        .unwrap_or_else(|| "unknown".to_string());
    let mut attr = attribution::attribute_process_fast(pid, &process_name, event_time_ticks);
    let pid_confirmed = attr.create_time_ticks.is_some() && !attr.pid_reused;
    let ts_utc = event_time_ticks
        .and_then(attribution::filetime_ticks_to_iso8601)
        .unwrap_or_else(response::now_utc_iso);

    let cfg_snapshot = shared_config
        .read()
        .map(|c| c.clone())
        .unwrap_or_default();

    if cfg_snapshot.flight_recorder_enabled {
        if let Ok(mut fr) = flight_recorder.lock() {
            fr.record(
                "file_touch",
                attr.pid,
                attr.verified_exe_path
                    .as_deref()
                    .unwrap_or(&attr.event_process_name),
                &object_name,
            );
        }
    }

    match response::classify_reader_for_category(
        &attr,
        sys_prefixes,
        &category,
        &cfg_snapshot.trusted_rules,
    ) {
        response::ReaderVerdict::BenignSystem { rule } => {
            let proc_exe = attr
                .verified_exe_path
                .clone()
                .unwrap_or_else(|| attr.event_process_name.clone());
            response::append_debug_log(
                data_dir,
                &format!(
                    "{sensor_label}_benign_skip rule={rule} pid={} proc={} obj={object_name}",
                    attr.pid, proc_exe
                ),
            );
            record_seen_process(seen_processes, &proc_exe, &ts_utc, true);
            let touch = TrustedTouchRecord {
                touch_id: response::next_alert_id_uuidv7(),
                timestamp_utc: ts_utc,
                decoy_path: object_name,
                process_name: proc_exe,
                pid: attr.pid,
                rule: rule.to_string(),
            };
            if let Ok(line) = serde_json::to_string(&touch) {
                let _ = response::append_rotating_jsonl(
                    trusted_path,
                    &line,
                    response::TRUSTED_MAX_BYTES,
                    response::TRUSTED_MAX_ARCHIVES,
                );
            }
        }
        response::ReaderVerdict::Alert => {
            let dedup_key = (
                attr.pid,
                attr.create_time_ticks.unwrap_or(0),
                norm.clone(),
            );
            let now_inst = Instant::now();
            if recent_alert_dedup.len() > 256 {
                recent_alert_dedup.retain(|_, ts| now_inst.duration_since(*ts).as_secs() < 30);
            }
            if recent_alert_dedup
                .get(&dedup_key)
                .is_some_and(|prev| now_inst.duration_since(*prev).as_millis() < 1500)
            {
                return;
            }
            recent_alert_dedup.insert(dedup_key, now_inst);

            attribution::enrich_process_forensics(&mut attr);
            let proc_exe = attr
                .verified_exe_path
                .clone()
                .unwrap_or_else(|| attr.event_process_name.clone());
            record_seen_process(seen_processes, &proc_exe, &ts_utc, false);

            if category.starts_with("wallet-") && !cfg_snapshot.wallet_bait_enabled {
                response::append_debug_log(
                    data_dir,
                    &format!("{sensor_label}_drop reason=wallet_bait_disabled pid={} obj={object_name}", attr.pid),
                );
                if cfg_snapshot.flight_recorder_enabled {
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("wallet_bait_disabled", attr.pid, &proc_exe, &object_name);
                    }
                }
                return;
            }

            let in_learning_mode = cfg_snapshot
                .learning_mode_until_unix
                .is_some_and(|until| now_unix_secs() < until);
            if in_learning_mode {
                response::append_debug_log(
                    data_dir,
                    &format!("{sensor_label}_suppressed reason=learning_mode pid={} proc={} obj={object_name}", attr.pid, proc_exe),
                );
                if cfg_snapshot.flight_recorder_enabled {
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("learning_notice", attr.pid, &proc_exe, &object_name);
                    }
                }
                let touch = TrustedTouchRecord {
                    touch_id: response::next_alert_id_uuidv7(),
                    timestamp_utc: ts_utc,
                    decoy_path: object_name,
                    process_name: proc_exe,
                    pid: attr.pid,
                    rule: "learning_mode".to_string(),
                };
                if let Ok(line) = serde_json::to_string(&touch) {
                    let _ = response::append_rotating_jsonl(
                        trusted_path,
                        &line,
                        response::TRUSTED_MAX_BYTES,
                        response::TRUSTED_MAX_ARCHIVES,
                    );
                }
                return;
            }

            let ghost_open = if sensor_label == "oplock" {
                false
            } else {
                let (oplock_watched, oplock_brk) = oplock_mon
                    .lock()
                    .ok()
                    .and_then(|g| {
                        g.as_ref().map(|om| {
                            (om.is_watched(&norm), om.consume_recent_break(&norm, 1500))
                        })
                    })
                    .unwrap_or((false, None));
                oplock_watched
                    && oplock_brk
                        .as_ref()
                        .map(|b| !b.ack_required && b.new_level == 0)
                        .unwrap_or(false)
            };
            if ghost_open && cfg_snapshot.flight_recorder_enabled {
                if let Ok(mut fr) = flight_recorder.lock() {
                    fr.record("ghost_open", attr.pid, &proc_exe, &object_name);
                }
            }

            let proc_key = (attr.pid, attr.create_time_ticks.unwrap_or(0));
            let touched_list = {
                if touched_by_proc.len() > 128 {
                    touched_by_proc.clear();
                }
                let entry = touched_by_proc.entry(proc_key).or_default();
                if !entry.iter().any(|p| p.eq_ignore_ascii_case(&object_name)) && entry.len() < 20 {
                    entry.push(object_name.clone());
                }
                entry.clone()
            };
            let watched_surfaces = response::watched_surfaces_summary(&cfg_snapshot);

            let assessment = heuristics.lock().ok().map(|mut h| {
                h.assess(HeuristicInput {
                    exe_path: &proc_exe,
                    category: &category,
                    pid: attr.pid,
                    pid_reused: attr.pid_reused,
                    ghost_open,
                    timestamp_unix: now_unix_secs(),
                })
            });
            let fname = Path::new(&object_name)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| object_name.clone());
            let proc_short = Path::new(&proc_exe)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| proc_exe.clone());
            let risk_num = assessment.as_ref().map(|a| a.risk_score).unwrap_or(20);
            let summary = format!(
                "{proc_short} opened {fname} ({category}, risk {risk_num}/100)."
            );
            let det_ms = if sensor_label == "oplock" { 12 } else { 45 };
            let timeline = vec![
                TimelineStep {
                    offset_ms: 0,
                    label: format!("Bait opened: {fname}"),
                },
                TimelineStep {
                    offset_ms: det_ms,
                    label: format!(
                        "{} attributed to {proc_short} (PID {})",
                        if sensor_label == "oplock" { "Oplock break" } else { "Event 4663" },
                        attr.pid
                    ),
                },
                TimelineStep {
                    offset_ms: det_ms + 5,
                    label: format!("Heuristic risk {risk_num}/100 — alert recorded"),
                },
            ];

            let mut alert = AlertRecord {
                alert_id: response::next_alert_id_uuidv7(),
                timestamp_utc: ts_utc,
                event_id,
                decoy_path: object_name,
                category,
                access_mask,
                process: attr,
                pid_identity_confirmed: pid_confirmed,
                verdict: "alert".to_string(),
                threat: assessment,
                timeline,
                summary,
                touched_files: touched_list,
                watched_surfaces,
                detection_latency_ms: det_ms + 5,
                network_cut: false,
                ..Default::default()
            };
            response::apply_active_response_with_state(
                &mut alert,
                &cfg_snapshot,
                flight_recorder,
                webhook,
                Some(data_dir),
                pre_frozen,
            );
            response::append_debug_log(
                data_dir,
                &format!(
                    "{sensor_label}_alert id={} verdict={} net_cut={} pid={} confirmed={} reused={} exited={} exe={} obj={}",
                    alert.alert_id,
                    alert.verdict,
                    alert.network_cut,
                    alert.process.pid,
                    alert.pid_identity_confirmed,
                    alert.process.pid_reused,
                    alert.process.process_exited,
                    alert.process.verified_exe_path.as_deref().unwrap_or(&alert.process.event_process_name),
                    alert.decoy_path
                ),
            );
            if let Ok(line) = serde_json::to_string(&alert) {
                if console_log {
                    println!("ALERT: {line}");
                }
                let _ = response::append_rotating_jsonl(
                    alerts_path,
                    &line,
                    response::ALERTS_MAX_BYTES,
                    response::ALERTS_MAX_ARCHIVES,
                );
            }
            if let Ok(mut guard) = latest_alert_info.lock() {
                *guard = (Some(alert.alert_id.clone()), now_unix_secs());
            }
            let _ = alert_cascade_tx.try_send(alert);
        }
    }
}

fn run_pre_ack_durable_freeze_with<B, S, F>(
    begin_fn: B,
    suspend_fn: S,
    finalize_fn: F,
) -> Result<(String, response::ProcessTreeSuspendResult), String>
where
    B: FnOnce() -> Result<String, String>,
    S: FnOnce() -> Result<response::ProcessTreeSuspendResult, String>,
    F: FnOnce(&str, Result<&response::ProcessTreeSuspendResult, &str>) -> Result<(), String>,
{
    let op_id = begin_fn()?;
    match suspend_fn() {
        Ok(tree_res) => {
            let _ = finalize_fn(&op_id, Ok(&tree_res));
            Ok((op_id, tree_res))
        }
        Err(err) => {
            let _ = finalize_fn(&op_id, Err(&err));
            Err(err)
        }
    }
}

fn make_pre_ack_freeze_cb(
    data_dir: PathBuf,
    shared_config: Arc<RwLock<AgentConfig>>,
    decoy_categories: Arc<RwLock<HashMap<String, String>>>,
    sys_prefixes: Arc<response::SystemPrefixes>,
) -> audit::PreAckFreezeFn {
    Arc::new(move |raw_path: &str, opener_pids: &[u32], deadline: Instant| {
        if Instant::now() >= deadline {
            return Vec::new();
        }
        let Ok(cfg) = shared_config.read().map(|g| g.clone()) else {
            return Vec::new();
        };
        if cfg
            .learning_mode_until_unix
            .is_some_and(|until| now_unix_secs() < until)
        {
            return Vec::new();
        }
        if matches!(cfg.protection_tier, response::ProtectionTier::AlertOnly)
            && !cfg.instant_freeze_enabled
        {
            return Vec::new();
        }
        let norm = audit::normalize_win_path(raw_path);
        let category = decoy_categories
            .read()
            .ok()
            .and_then(|m| m.get(&norm).cloned())
            .unwrap_or_default();
        if category.starts_with("wallet-") && !cfg.wallet_bait_enabled {
            return Vec::new();
        }
        let self_pid = std::process::id();
        let mut frozen = Vec::new();
        for &pid in opener_pids {
            if Instant::now() >= deadline {
                break;
            }
            let attr = attribution::attribute_process_fast(pid, "", None);
            let confirmed = attr.create_time_ticks.is_some() && !attr.pid_reused;
            if !matches!(
                response::classify_reader_for_category(
                    &attr,
                    &sys_prefixes,
                    &category,
                    &cfg.trusted_rules,
                ),
                response::ReaderVerdict::Alert
            ) {
                continue;
            }
            let Some(ct) = attr.create_time_ticks else {
                continue;
            };
            let exe = attr.verified_exe_path.as_deref();
            if !response::should_freeze_for_config(&cfg, confirmed, pid, exe, self_pid, 60) {
                continue;
            }
            let mut aborted_no_state = false;
            let freeze_res = run_pre_ack_durable_freeze_with(
                || {
                    response::begin_provisional_freeze(
                        &data_dir,
                        "pre_ack_auto",
                        None,
                        pid,
                        ct,
                        exe,
                    )
                    .inspect_err(|_e| {
                        aborted_no_state = true;
                    })
                },
                || response::suspend_verified_process_tree_detailed(pid, ct, exe),
                |op_id, res| match res {
                    Ok(tree_res) => {
                        let final_state = if tree_res.partial { "partial" } else { "active" };
                        let r = response::finalize_freeze_operation(
                            &data_dir,
                            op_id,
                            None,
                            tree_res.descendants.clone(),
                            tree_res.outcomes.clone(),
                            final_state,
                        );
                        if let Err(ref fe) = r {
                            response::append_debug_log(
                                &data_dir,
                                &format!(
                                    "oplock_pre_ack_finalize_failed_provisional_retained pid={pid} op={op_id} err={fe}"
                                ),
                            );
                        }
                        r
                    }
                    Err(err) => {
                        let r = response::finalize_freeze_operation(
                            &data_dir,
                            op_id,
                            None,
                            Vec::new(),
                            vec![response::FrozenProcessOutcome {
                                pid,
                                create_time_ticks: ct,
                                exe_path: exe.map(ToOwned::to_owned),
                                is_root: true,
                                state: "failed".to_string(),
                                error: Some(err.to_string()),
                            }],
                            "failed",
                        );
                        if let Err(ref fe) = r {
                            response::append_debug_log(
                                &data_dir,
                                &format!(
                                    "oplock_pre_ack_finalize_failed_provisional_retained pid={pid} op={op_id} err={fe}"
                                ),
                            );
                        }
                        r
                    }
                },
            );
            match freeze_res {
                Ok((_op_id, tree_res)) => {
                    let final_state = if tree_res.partial { "partial" } else { "active" };
                    frozen.push(pid);
                    for d in &tree_res.descendants {
                        if !frozen.contains(&d.pid) {
                            frozen.push(d.pid);
                        }
                    }
                    response::append_debug_log(
                        &data_dir,
                        &format!(
                            "oplock_pre_ack_freeze pid={} state={final_state} desc={} path={raw_path}",
                            pid,
                            tree_res.descendants.len()
                        ),
                    );
                }
                Err(err) if aborted_no_state => {
                    response::append_debug_log(
                        &data_dir,
                        &format!(
                            "oplock_pre_ack_freeze_aborted_no_durable_state pid={pid} path={raw_path} err={err}"
                        ),
                    );
                }
                Err(err) => {
                    response::append_debug_log(
                        &data_dir,
                        &format!("oplock_pre_ack_freeze_skip pid={pid} err={err}"),
                    );
                }
            }
        }
        frozen
    })
}

fn heal_telemetry_sensors(
    data_dir: &Path,
    oplock_mon: &Arc<Mutex<Option<audit::OplockMonitor>>>,
    oplock_queue: &Arc<Mutex<VecDeque<audit::OplockBreakEvent>>>,
    record_signal: HANDLE,
    pre_ack_cb: &audit::PreAckFreezeFn,
) {
    let _ = audit::enable_security_privilege();
    if !audit::is_file_system_audit_enabled().unwrap_or(true) {
        let _ = audit::enable_file_system_audit_policy();
        response::append_debug_log(data_dir, "watchdog_heal reenabled_auditpol");
    }
    let Ok(dm) = load_decoy_map(data_dir) else {
        return;
    };

    let any_missing = dm.raw_paths.iter().any(|raw| !Path::new(raw).exists());
    let mut replanted_any = false;
    if any_missing {
        // Release oplock handles first so delete-pending handles do not trigger win32 error 5 on recreate.
        release_oplock_monitor(oplock_mon);
        for raw in &dm.raw_paths {
            let p = Path::new(raw);
            if !p.exists() {
                match decoys::replant_bait(data_dir, raw) {
                    Ok(_) => {
                        replanted_any = true;
                        let _ = audit::attach_read_sacl(p);
                        response::append_debug_log(
                            data_dir,
                            &format!("watchdog_heal replanted_bait path={raw}"),
                        );
                    }
                    Err(e) => {
                        response::append_debug_log(
                            data_dir,
                            &format!("watchdog_heal replant_err path={raw} err={e}"),
                        );
                    }
                }
            }
        }
    }

    let mut existing_paths = Vec::new();
    for raw in &dm.raw_paths {
        let p = Path::new(raw);
        if decoys::verify_no_reparse_in_chain(p, None).is_ok() && p.exists() {
            existing_paths.push(raw.clone());
            if !audit::verify_read_sacl(p).unwrap_or(false) && audit::attach_read_sacl(p).is_ok() {
                response::append_debug_log(data_dir, &format!("watchdog_heal reattached_sacl path={raw}"));
            }
        }
    }
    let active_oplocks = oplock_mon
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|om| om.active_count()))
        .unwrap_or(0);
    if !existing_paths.is_empty() && (replanted_any || active_oplocks < existing_paths.len()) {
        // Release existing oplock handles first so our RWH handles do not self-contend on NTFS.
        release_oplock_monitor(oplock_mon);
        let fresh = audit::OplockMonitor::start_with_pre_ack(
            &existing_paths,
            Some(oplock_queue.clone()),
            record_signal.0 as isize,
            Some(pre_ack_cb.clone()),
        );
        let new_cnt = fresh.active_count();
        if let Ok(mut g) = oplock_mon.lock() {
            *g = Some(fresh);
        }
        response::append_debug_log(
            data_dir,
            &format!("watchdog_heal rearmed_oplocks prev={active_oplocks} now={new_cnt}"),
        );
    }
}

fn run_monitor_loop(
    data_dir: &Path,
    stop_event: HANDLE,
    console_log: bool,
) -> Result<(), String> {
    let _ = audit::enable_security_privilege();
    decoys::ensure_protected_data_dir(data_dir)?;
    let decoy_map = load_decoy_map(data_dir)?;
    let decoy_categories_map = decoy_map.categories;
    let owner_sid = decoy_map.owner_sid;
    let oplock_raw_paths = decoy_map.raw_paths;
    let decoy_count = decoy_categories_map.len();
    let decoy_categories = Arc::new(RwLock::new(decoy_categories_map));
    let safe_test_path = audit::canonicalize_win_path(&data_dir.join("safe-test-bait.tmp"));
    let safe_test_notify = Arc::new((Mutex::new(0u64), Condvar::new()));

    let ipc_token = response::generate_ipc_token_hex();
    let token_path = data_dir.join("ipc.token");
    if let Err(e) = fs::write(&token_path, ipc_token.as_bytes()) {
        return Err(format!("Failed writing {}: {e}", token_path.display()));
    }
    let user_ipc_token = response::generate_ipc_token_hex();
    let user_token_path = data_dir.join("user-ipc.token");
    if let Err(e) = fs::write(&user_token_path, user_ipc_token.as_bytes()) {
        return Err(format!("Failed writing {}: {e}", user_token_path.display()));
    }
    if let Err(e) = audit::set_owner_read_file_dacl(&user_token_path, owner_sid.as_deref()) {
        response::append_debug_log(
            data_dir,
            &format!("user_token_dacl_warn path={} err={e}", user_token_path.display()),
        );
    }

    let record_signal = unsafe {
        CreateEventW(None, false, false, PCWSTR::null())
            .map_err(|e| format!("CreateEventW(record_signal) failed: {e}"))?
    };

    let shared_config = Arc::new(RwLock::new(response::load_config(data_dir)));
    let sys_prefixes = Arc::new(response::SystemPrefixes::from_env());
    let pre_ack_cb = make_pre_ack_freeze_cb(
        data_dir.to_path_buf(),
        shared_config.clone(),
        decoy_categories.clone(),
        sys_prefixes.clone(),
    );

    let startup_freeze_reconcile = response::reconcile_frozen_state_on_startup(data_dir);
    let mut wfp_state = response::load_wfp_state(data_dir);
    let startup_wfp_reconcile = wfp_state.reconcile();
    let _ = response::save_wfp_state(data_dir, &wfp_state);
    response::append_debug_log(
        data_dir,
        &format!(
            "startup_reconcile frozen_retained={} frozen_exited={} frozen_mismatches={} wfp_merged={} wfp_pruned={} wfp_active={}",
            startup_freeze_reconcile.retained_frozen,
            startup_freeze_reconcile.pruned_exited,
            startup_freeze_reconcile.identity_mismatches.len(),
            startup_wfp_reconcile.merged_duplicates,
            startup_wfp_reconcile.pruned_empty_records,
            startup_wfp_reconcile.remaining_records
        ),
    );
    let oplock_queue = Arc::new(Mutex::new(VecDeque::new()));
    let oplock_mon = Arc::new(Mutex::new(Some(audit::OplockMonitor::start_with_pre_ack(
        &oplock_raw_paths,
        Some(oplock_queue.clone()),
        record_signal.0 as isize,
        Some(pre_ack_cb.clone()),
    ))));

    let queue = Arc::new(Mutex::new(VecDeque::new()));
    let tamper_queue = Arc::new(Mutex::new(VecDeque::new()));
    let diag_queue = Arc::new(Mutex::new(VecDeque::new()));
    let sub_healthy = Arc::new(AtomicBool::new(false));
    let self_preview_path = Arc::new(RwLock::new(None));
    let sub = match audit::Event4663Subscription::subscribe(
        decoy_categories.clone(),
        safe_test_path.clone(),
        safe_test_notify.clone(),
        self_preview_path.clone(),
        queue.clone(),
        tamper_queue.clone(),
        diag_queue.clone(),
        record_signal,
        sub_healthy.clone(),
    ) {
        Ok(s) => s,
        Err(e) => {
            response::append_debug_log(data_dir, &format!("startup_error EvtSubscribe failed: {e}"));
            unsafe {
                let _ = CloseHandle(record_signal);
            }
            return Err(e);
        }
    };

    let flight_recorder = Arc::new(Mutex::new(FlightRecorder::default()));
    let heuristics = Arc::new(Mutex::new(HeuristicTracker::default()));
    let seen_processes = Arc::new(Mutex::new(HashMap::<String, SeenProcessEntry>::new()));
    let webhook = Arc::new(response::WebhookWorker::spawn(flight_recorder.clone()));
    let alert_hub = AlertPushHub::new()?;
    let (alert_cascade_tx, alert_cascade_thread) =
        spawn_alert_cascade_worker(data_dir.to_path_buf(), alert_hub.clone());

    let (startup_oplock_cnt, startup_oplock_missing) = read_oplock_snapshot(&oplock_mon);
    let startup_status = compute_live_status_cached_with_errors(
        data_dir,
        sub_healthy.load(Ordering::Acquire),
        startup_oplock_cnt,
        startup_oplock_missing,
        Some(std::process::id()),
        true,
    );
    response::append_debug_log(
        data_dir,
        &format!(
            "monitor_start pid={} overall={} decoys={} sacl={}/{} oplocks={} auditpol={} evt_sub={} detail={}",
            std::process::id(),
            startup_status.overall,
            decoy_count,
            startup_status.sacl_verified_count,
            startup_status.sacl_expected_count,
            startup_oplock_cnt,
            startup_status.auditpol_file_system_success,
            startup_status.evt_subscribe_active,
            startup_status.detail
        ),
    );
    let alerts_path = data_dir.join("alerts.jsonl");
    let trusted_path = data_dir.join("trusted.jsonl");
    let latest_alert_info: LatestAlertState = {
        let existing = response::read_recent_jsonl::<AlertRecord>(
            &alerts_path,
            1,
            response::ALERTS_MAX_ARCHIVES,
        );
        let seed_id = existing.into_iter().last().map(|a| a.alert_id);
        Arc::new(Mutex::new((seed_id, 0)))
    };

    seed_seen_processes(&seen_processes, &alerts_path, &trusted_path, &shared_config);

    let miner_trap = Arc::new(Mutex::new(MinerTrapHost::default()));
    if shared_config.read().map(|c| c.miner_trap_enabled).unwrap_or(false) {
        if let Ok(mut guard) = miner_trap.lock() {
            if let Err(err) = guard.start(
                &flight_recorder,
                Some(alerts_path.clone()),
                Some(shared_config.clone()),
                Some(webhook.clone()),
                Some(latest_alert_info.clone()),
                Some(heuristics.clone()),
                Some(alert_cascade_tx.clone()),
            ) {
                eprintln!("[WARN] miner_trap failed to start: {err}");
            }
        }
    }

    let pipe_stop = Arc::new(AtomicBool::new(false));
    let stop_raw = stop_event.0 as isize;
    let status_pipe_thread = {
        let dd = data_dir.to_path_buf();
        let healthy = sub_healthy.clone();
        let stop = pipe_stop.clone();
        let om = oplock_mon.clone();
        let latest_ai = latest_alert_info.clone();
        thread::spawn(move || {
            let stop_ev = HANDLE(stop_raw as *mut core::ffi::c_void);
            run_status_pipe_server(&dd, healthy, om, latest_ai, stop, stop_ev);
        })
    };

    let alert_push_thread = {
        let osid = owner_sid.clone();
        let hub = alert_hub.clone();
        let stop = pipe_stop.clone();
        thread::spawn(move || {
            let stop_ev = HANDLE(stop_raw as *mut core::ffi::c_void);
            run_alert_push_server(osid, hub, stop, stop_ev);
        })
    };

    let ipc_pipe_thread = {
        let ctx = IpcContext {
            data_dir: data_dir.to_path_buf(),
            owner_sid: owner_sid.clone(),
            ipc_token: ipc_token.clone(),
            user_ipc_token: user_ipc_token.clone(),
            sub_healthy: sub_healthy.clone(),
            oplock_mon: oplock_mon.clone(),
            oplock_queue: oplock_queue.clone(),
            pre_ack_cb: pre_ack_cb.clone(),
            record_signal_raw: record_signal.0 as isize,
            shared_config: shared_config.clone(),
            decoy_categories: decoy_categories.clone(),
            safe_test_notify: safe_test_notify.clone(),
            self_preview_path: self_preview_path.clone(),
            flight_recorder: flight_recorder.clone(),
            heuristics: heuristics.clone(),
            seen_processes: seen_processes.clone(),
            miner_trap: miner_trap.clone(),
            webhook: webhook.clone(),
            latest_alert_info: latest_alert_info.clone(),
            alert_hub: alert_hub.clone(),
            alert_cascade_tx: alert_cascade_tx.clone(),
            stop: pipe_stop.clone(),
            stop_event_raw: stop_raw,
        };
        thread::spawn(move || run_ipc_pipe_server(Arc::new(ctx)))
    };

    if console_log {
        println!(
            "win-tripwire watching {} decoy(s) via Oplock IOCP + Event 4663 (PID {}). Press Ctrl+C to stop.",
            decoy_count,
            std::process::id()
        );
    }

    let handles = [stop_event, record_signal];
    let mut sub = Some(sub);
    let mut recent_alert_dedup: HashMap<(u32, u64, String), Instant> = HashMap::new();
    let mut touched_by_proc: HashMap<(u32, u64), Vec<String>> = HashMap::new();
    let mut last_watchdog = Instant::now();

    loop {
        let wait = unsafe { WaitForMultipleObjects(&handles, false, 30_000) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
        if wait.0 == WAIT_OBJECT_0.0 + 1 {
            loop {
                let diag = diag_queue.lock().ok().and_then(|mut dq| dq.pop_front());
                let Some(line) = diag else {
                    break;
                };
                response::append_debug_log(data_dir, &line);
            }
            loop {
                let tamper = tamper_queue.lock().ok().and_then(|mut tq| tq.pop_front());
                let Some(ev4719) = tamper else {
                    break;
                };
                let removed = ev4719.audit_policy_changes.contains("%%8448")
                    || matches!(audit::is_file_system_audit_enabled(), Ok(false));
                if removed {
                    let healed = audit::enable_file_system_audit_policy();
                    let heal_note = match &healed {
                        Ok(()) => "File System Success auditing re-enabled automatically.",
                        Err(e) => {
                            response::append_debug_log(data_dir, &format!("audit_tamper_heal_err={e}"));
                            "Automatic re-enable failed; check elevated service privileges."
                        }
                    };
                    let actor = if ev4719.subject_domain.is_empty() {
                        ev4719.subject_user.clone()
                    } else {
                        format!("{}\\{}", ev4719.subject_domain, ev4719.subject_user)
                    };
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record(
                            "audit_tamper_4719",
                            0,
                            &actor,
                            format!(
                                "Event 4719 File System audit policy modified ({})",
                                ev4719.audit_policy_changes
                            ),
                        );
                    }
                    response::append_debug_log(
                        data_dir,
                        &format!(
                            "audit_tamper_4719 actor={actor} changes={} healed={}",
                            ev4719.audit_policy_changes,
                            healed.is_ok()
                        ),
                    );
                    let alert = AlertRecord {
                        alert_id: response::next_alert_id_uuidv7(),
                        timestamp_utc: response::now_utc_iso(),
                        event_id: 4719,
                        decoy_path: "Security\\AuditPolicy\\FileSystem".to_string(),
                        category: "audit_tamper".to_string(),
                        access_mask: 0,
                        process: crate::attribution::ProcessAttribution {
                            pid: 0,
                            event_process_name: actor.clone(),
                            ..Default::default()
                        },
                        pid_identity_confirmed: true,
                        verdict: "tamper_alert".to_string(),
                        threat: Some(crate::heuristics::ThreatAssessment {
                            risk_score: 95,
                            severity: heuristics::ThreatSeverity::Critical,
                            matched_ttps: vec![
                                "event_4719_audit_policy_tamper".to_string(),
                                format!("changes:{}", ev4719.audit_policy_changes),
                            ],
                            recommended_action: "Inspect administrative activity and verify File System Success auditing remains armed.".to_string(),
                        }),
                        timeline: vec![
                            TimelineStep {
                                offset_ms: 0,
                                label: format!("Event 4719: Audit policy changed by {actor}"),
                            },
                            TimelineStep {
                                offset_ms: 10,
                                label: heal_note.to_string(),
                            },
                        ],
                        summary: format!("Security Event 4719: File System audit policy disabled by {actor}. {heal_note}"),
                        ..Default::default()
                    };
                    if let Ok(mut guard) = latest_alert_info.lock() {
                        *guard = (Some(alert.alert_id.clone()), response::now_unix_secs());
                    }
                    if let Ok(line) = serde_json::to_string(&alert) {
                        let _ = response::append_rotating_jsonl(
                            &alerts_path,
                            &line,
                            response::ALERTS_MAX_BYTES,
                            response::ALERTS_MAX_ARCHIVES,
                        );
                    }
                    let _ = alert_cascade_tx.try_send(alert);
                }
            }
            loop {
                let next_op = oplock_queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some(ev) = next_op else {
                    break;
                };
                for pid in ev.opener_pids {
                    let pre_frozen = ev.pre_frozen_pids.contains(&pid);
                    process_bait_hit(
                        data_dir,
                        console_log,
                        ev.norm_path.clone(),
                        ev.raw_path.clone(),
                        pid,
                        String::new(),
                        None,
                        0x0000_0001,
                        0,
                        "oplock",
                        &oplock_mon,
                        &decoy_categories,
                        &shared_config,
                        &flight_recorder,
                        &heuristics,
                        &seen_processes,
                        &sys_prefixes,
                        &webhook,
                        &latest_alert_info,
                        &alert_cascade_tx,
                        &alerts_path,
                        &trusted_path,
                        &mut recent_alert_dedup,
                        &mut touched_by_proc,
                        pre_frozen,
                    );
                }
            }
            loop {
                let next_rec = queue.lock().ok().and_then(|mut q| q.pop_front());
                let Some(rec) = next_rec else {
                    break;
                };
                let norm = audit::normalize_win_path(&rec.object_name);
                process_bait_hit(
                    data_dir,
                    console_log,
                    norm,
                    rec.object_name,
                    rec.process_id,
                    rec.process_name,
                    rec.event_time_ticks,
                    rec.access_mask,
                    4663,
                    "4663",
                    &oplock_mon,
                    &decoy_categories,
                    &shared_config,
                    &flight_recorder,
                    &heuristics,
                    &seen_processes,
                    &sys_prefixes,
                    &webhook,
                    &latest_alert_info,
                    &alert_cascade_tx,
                    &alerts_path,
                    &trusted_path,
                    &mut recent_alert_dedup,
                    &mut touched_by_proc,
                    false,
                );
            }
        } else if wait.0 != WAIT_TIMEOUT.0 {
            sub_healthy.store(false, Ordering::Release);
            break;
        }

        if !sub_healthy.load(Ordering::Acquire) {
            drop(sub.take());
            let stop_wait = unsafe { WaitForMultipleObjects(&[stop_event], false, 500) };
            if stop_wait == WAIT_OBJECT_0 {
                break;
            }
            if let Ok(mut fr) = flight_recorder.lock() {
                fr.record(
                    "evt_resubscribe",
                    std::process::id(),
                    "WinTripwire",
                    "Re-subscribing Event 4663 after EvtSubscribeActionError",
                );
            }
            if let Ok(new_sub) = audit::Event4663Subscription::subscribe(
                decoy_categories.clone(),
                safe_test_path.clone(),
                safe_test_notify.clone(),
                self_preview_path.clone(),
                queue.clone(),
                tamper_queue.clone(),
                diag_queue.clone(),
                record_signal,
                sub_healthy.clone(),
            ) {
                sub = Some(new_sub);
            }
        }

        if wait.0 == WAIT_TIMEOUT.0 || last_watchdog.elapsed() >= Duration::from_secs(30) {
            last_watchdog = Instant::now();
            heal_telemetry_sensors(
                data_dir,
                &oplock_mon,
                &oplock_queue,
                record_signal,
                &pre_ack_cb,
            );
            let (watchdog_oplocks, watchdog_missing) = read_oplock_snapshot(&oplock_mon);
            let _ = compute_live_status_cached_with_errors(
                data_dir,
                sub_healthy.load(Ordering::Acquire),
                watchdog_oplocks,
                watchdog_missing,
                Some(std::process::id()),
                true,
            );
        }
    }

    sub_healthy.store(false, Ordering::Release);
    pipe_stop.store(true, Ordering::Release);
    unsafe {
        let _ = SetEvent(stop_event);
    }
    if let Ok(mut guard) = miner_trap.lock() {
        guard.stop();
    }
    if let Ok(mut guard) = oplock_mon.lock() {
        guard.take();
    }
    drop(alert_cascade_tx);
    let _ = alert_cascade_thread.join();
    let _ = alert_push_thread.join();
    let _ = status_pipe_thread.join();
    let _ = ipc_pipe_thread.join();
    alert_hub.close_event();
    let _ = fs::remove_file(&token_path);
    let _ = fs::remove_file(&user_token_path);
    let stop_reason = current_stop_reason();
    if should_release_owned_containment_on_exit(stop_reason) {
        // Explicit clean administrator stop: release ONLY Win-Tripwire-owned containment
        // (identity-verified frozen processes + owned WFP filter keys). Never calls release_all_wfp_filters().
        let rel = response::release_owned_containment(data_dir);
        response::append_debug_log(
            data_dir,
            &format!(
                "monitor_clean_stop resumed={} skipped_exited={} refused_mismatch={} wfp_deleted={} wfp_err={} corrupt_err={}",
                rel.resumed_pids.len(),
                rel.skipped_exited_pids.len(),
                rel.refused_mismatch_pids.len(),
                rel.deleted_wfp_filter_keys.len(),
                rel.wfp_errors.len(),
                rel.corrupt_state_errors.len()
            ),
        );
    } else {
        // Shutdown / crash / unknown exit: preserve containment state for startup reconciliation.
        response::append_debug_log(
            data_dir,
            &format!("monitor_stop reason={stop_reason:?} preserving_active_wfp_and_frozen_state=true"),
        );
    }

    // Explicitly close EvtSubscribe and drain callbacks before closing record_signal.
    drop(sub.take());
    unsafe {
        let _ = CloseHandle(record_signal);
    }
    Ok(())
}

struct DecoyMapData {
    categories: HashMap<String, String>,
    owner_sid: Option<String>,
    raw_paths: Vec<String>,
}

fn load_decoy_map(data_dir: &Path) -> Result<DecoyMapData, String> {
    let manifest = decoys::load_manifest_from_dir(data_dir)?
        .ok_or_else(|| "manifest.json not found; run `wtw install` first".to_string())?;
    let allowed_roots = decoys::allowed_decoy_roots(&manifest);
    let mut categories = HashMap::new();
    let mut raw_paths = Vec::new();
    let mut owner_sid = None;
    for entry in manifest.entries {
        let p = Path::new(&entry.path);
        if decoys::validate_managed_decoy_path(p, &allowed_roots).is_err() {
            continue;
        }
        if owner_sid.is_none() || owner_sid.as_deref() == Some("S-1-5-32-544") {
            let candidate = entry
                .owner_sid
                .clone()
                .filter(|s| s != "S-1-5-32-544")
                .or_else(|| decoys::query_path_owner_sid_string(p).filter(|s| s != "S-1-5-32-544"));
            if candidate.is_some() {
                owner_sid = candidate;
            }
        }
        let norm_raw = audit::normalize_win_path(&entry.path);
        let canon = audit::canonicalize_win_path(p);
        categories.insert(norm_raw, entry.category.clone());
        categories.insert(canon, entry.category);
        raw_paths.push(entry.path);
    }
    Ok(DecoyMapData {
        categories,
        owner_sid,
        raw_paths,
    })
}

fn run_status_pipe_server(
    data_dir: &Path,
    sub_healthy: Arc<AtomicBool>,
    oplock_mon: Arc<Mutex<Option<audit::OplockMonitor>>>,
    latest_alert_info: LatestAlertState,
    stop: Arc<AtomicBool>,
    stop_event: HANDLE,
) {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    let sd_ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            STATUS_PIPE_SDDL,
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
    };
    let sa = sd_ok.then_some(SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    });

    let pipe = unsafe {
        CreateNamedPipeW(
            STATUS_PIPE_NAME,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            4096,
            64,
            0,
            sa.as_ref().map(|s| s as *const SECURITY_ATTRIBUTES),
        )
    };
    if sd_ok && !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
    }
    if pipe.is_invalid() {
        return;
    }

    let Ok(io_event) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
        unsafe {
            let _ = CloseHandle(pipe);
        }
        return;
    };

    while !stop.load(Ordering::Acquire) {
        if !overlapped_connect(pipe, io_event, stop_event, &stop) {
            break;
        }
        if !stop.load(Ordering::Acquire) {
            let (oplock_count, oplock_missing) = read_oplock_snapshot(&oplock_mon);
            let mut status = compute_live_status_cached_with_errors(
                data_dir,
                sub_healthy.load(Ordering::Acquire),
                oplock_count,
                oplock_missing,
                Some(std::process::id()),
                false,
            );
            if let Ok(guard) = latest_alert_info.lock() {
                status.latest_alert_id = guard.0.clone();
                status.latest_alert_at_unix = guard.1;
            }
            if let Ok(json) = serde_json::to_string(&status) {
                if write_pipe_overlapped(pipe, io_event, stop_event, json.as_bytes()) {
                    wait_for_client_drain_or_disconnect(pipe, io_event, stop_event, 250);
                }
            }
        }
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }

    unsafe {
        let _ = CloseHandle(io_event);
        let _ = CloseHandle(pipe);
    }
}

struct IpcContext {
    data_dir: PathBuf,
    owner_sid: Option<String>,
    ipc_token: String,
    user_ipc_token: String,
    sub_healthy: Arc<AtomicBool>,
    oplock_mon: Arc<Mutex<Option<audit::OplockMonitor>>>,
    oplock_queue: Arc<Mutex<VecDeque<audit::OplockBreakEvent>>>,
    pre_ack_cb: audit::PreAckFreezeFn,
    record_signal_raw: isize,
    shared_config: Arc<RwLock<AgentConfig>>,
    decoy_categories: Arc<RwLock<HashMap<String, String>>>,
    safe_test_notify: Arc<(Mutex<u64>, Condvar)>,
    self_preview_path: Arc<RwLock<Option<String>>>,
    flight_recorder: Arc<Mutex<FlightRecorder>>,
    heuristics: Arc<Mutex<HeuristicTracker>>,
    seen_processes: Arc<Mutex<HashMap<String, SeenProcessEntry>>>,
    miner_trap: Arc<Mutex<MinerTrapHost>>,
    webhook: Arc<response::WebhookWorker>,
    latest_alert_info: LatestAlertState,
    alert_hub: Arc<AlertPushHub>,
    alert_cascade_tx: SyncSender<AlertRecord>,
    stop: Arc<AtomicBool>,
    stop_event_raw: isize,
}

const IPC_PIPE_INSTANCES: u32 = 16;

fn run_ipc_pipe_server(ctx: Arc<IpcContext>) {
    let sd = build_pipe_security_descriptor(ctx.owner_sid.as_deref(), false);
    let sa = (!sd.0.is_null()).then_some(SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    });

    let mut handles = Vec::with_capacity(IPC_PIPE_INSTANCES as usize);
    for idx in 0..IPC_PIPE_INSTANCES {
        let flags = if idx == 0 {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE
        } else {
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED
        };
        let pipe = unsafe {
            CreateNamedPipeW(
                IPC_PIPE_NAME,
                flags,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                IPC_PIPE_INSTANCES,
                65536,
                65536,
                0,
                sa.as_ref().map(|s| s as *const SECURITY_ATTRIBUTES),
            )
        };
        if !pipe.is_invalid() {
            handles.push(pipe.0 as isize);
        } else if idx == 0 {
            break;
        }
    }
    if !sd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
    }
    if handles.is_empty() {
        return;
    }

    let workers: Vec<thread::JoinHandle<()>> = handles
        .into_iter()
        .map(|pipe_raw| {
            let c = ctx.clone();
            thread::spawn(move || {
                let pipe = HANDLE(pipe_raw as *mut core::ffi::c_void);
                let Ok(io_event) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
                    unsafe {
                        let _ = CloseHandle(pipe);
                    }
                    return;
                };
                let stop_event = HANDLE(c.stop_event_raw as *mut core::ffi::c_void);

                while !c.stop.load(Ordering::Acquire) {
                    if !overlapped_connect(pipe, io_event, stop_event, &c.stop) {
                        break;
                    }
                    if !c.stop.load(Ordering::Acquire) {
                        let req_res = read_ipc_request_overlapped(pipe, io_event, stop_event);
                        let should_reply = req_res.is_ok();
                        let resp = match req_res {
                            Ok(raw) => match serde_json::from_slice::<IpcRequest>(&raw) {
                                Ok(req) => {
                                    let cfg_snap = c
                                        .shared_config
                                        .read()
                                        .map(|g| g.clone())
                                        .unwrap_or_default();
                                    if let Err(auth_err) = authorize_ipc_request(
                                        pipe,
                                        &req,
                                        &cfg_snap,
                                        &c.ipc_token,
                                        &c.user_ipc_token,
                                    ) {
                                        IpcResponse::Error {
                                            ok: false,
                                            error: auth_err,
                                        }
                                    } else {
                                        handle_ipc_request(req, &c)
                                    }
                                }
                                Err(e) => IpcResponse::Error {
                                    ok: false,
                                    error: format!("Invalid IPC JSON request: {e}"),
                                },
                            },
                            Err(e) => IpcResponse::Error {
                                ok: false,
                                error: e,
                            },
                        };
                        if should_reply {
                            if let Ok(mut json) = serde_json::to_vec(&resp) {
                                json.push(b'\n');
                                if write_pipe_overlapped(pipe, io_event, stop_event, &json) {
                                    wait_for_client_drain_or_disconnect(
                                        pipe,
                                        io_event,
                                        stop_event,
                                        250,
                                    );
                                }
                            }
                        }
                    }

                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }
                }

                unsafe {
                    let _ = CloseHandle(io_event);
                    let _ = CloseHandle(pipe);
                }
            })
        })
        .collect();

    for w in workers {
        let _ = w.join();
    }
}

fn overlapped_connect(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    stop: &AtomicBool,
) -> bool {
    while !stop.load(Ordering::Acquire) {
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let res = unsafe { ConnectNamedPipe(pipe, Some(&mut ov)) };
        match res {
            Ok(()) => return !stop.load(Ordering::Acquire),
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code == ERROR_PIPE_CONNECTED.0 {
                    return !stop.load(Ordering::Acquire);
                }
                if code != ERROR_IO_PENDING.0 {
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
            }
        }

        let handles = [stop_event, io_event];
        let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if wait == WAIT_OBJECT_0 || stop.load(Ordering::Acquire) {
            cancel_overlapped_safely(pipe, &ov);
            return false;
        }
        let mut transferred = 0u32;
        if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) }.is_ok() {
            return !stop.load(Ordering::Acquire);
        }
        // Client aborted before handshake finished: reset pipe instance and keep worker alive.
        unsafe {
            let _ = DisconnectNamedPipe(pipe);
        }
    }
    false
}

fn read_ipc_request_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
) -> Result<Vec<u8>, String> {
    read_pipe_overlapped_with_timeout(pipe, io_event, stop_event, 500)
}

fn read_pipe_overlapped_with_timeout(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    timeout_ms: u32,
) -> Result<Vec<u8>, String> {
    const MAX_IPC_REQ_BYTES: usize = 65536;
    let mut out = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];

    loop {
        if out.len() >= MAX_IPC_REQ_BYTES {
            return Err("IPC request exceeded 64 KB limit".to_string());
        }
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let mut read_len = 0u32;
        let read_res = unsafe { ReadFile(pipe, Some(&mut chunk), Some(&mut read_len), Some(&mut ov)) };
        let got = match read_res {
            Ok(()) => read_len as usize,
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code == ERROR_IO_PENDING.0 {
                    let handles = [stop_event, io_event];
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
                    if wait == WAIT_OBJECT_0 {
                        cancel_overlapped_safely(pipe, &ov);
                        return Err("IPC read cancelled on shutdown".to_string());
                    }
                    if wait.0 == WAIT_TIMEOUT.0 {
                        cancel_overlapped_safely(pipe, &ov);
                        return Err("IPC read timed out".to_string());
                    }
                    let mut transferred = 0u32;
                    match unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) } {
                        Ok(()) => transferred as usize,
                        Err(e) => {
                            let c = e.code().0 as u32 & 0xFFFF;
                            if c == ERROR_BROKEN_PIPE.0 {
                                break;
                            }
                            if c == ERROR_MORE_DATA.0 {
                                transferred as usize
                            } else {
                                return Err(format!("IPC GetOverlappedResult(read) failed: {e}"));
                            }
                        }
                    }
                } else if code == ERROR_BROKEN_PIPE.0 {
                    break;
                } else if code == ERROR_MORE_DATA.0 {
                    read_len as usize
                } else {
                    return Err(format!("IPC ReadFile failed: {err}"));
                }
            }
        };

        if got == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..got]);
        if let Some(nl) = out.iter().position(|&b| b == b'\n') {
            out.truncate(nl);
            break;
        }
        if serde_json::from_slice::<IpcRequest>(&out).is_ok() {
            break;
        }
    }

    if out.is_empty() {
        return Err("Empty IPC request".to_string());
    }
    Ok(out)
}

fn wait_for_client_drain_or_disconnect(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    timeout_ms: u32,
) {
    unsafe {
        let _ = ResetEvent(io_event);
    }
    let mut ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };
    let mut scratch = [0u8; 64];
    let mut read_len = 0u32;
    let rres = unsafe { ReadFile(pipe, Some(&mut scratch), Some(&mut read_len), Some(&mut ov)) };
    if let Err(err) = rres {
        let code = err.code().0 as u32 & 0xFFFF;
        if code == ERROR_IO_PENDING.0 {
            let handles = [stop_event, io_event];
            let wait = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
            if wait == WAIT_OBJECT_0 || wait.0 == WAIT_TIMEOUT.0 {
                cancel_overlapped_safely(pipe, &ov);
            } else {
                let mut transferred = 0u32;
                let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) };
            }
        }
    }
}

fn write_pipe_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    bytes: &[u8],
) -> bool {
    let mut offset = 0usize;
    while offset < bytes.len() {
        unsafe {
            let _ = ResetEvent(io_event);
        }
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let mut written = 0u32;
        let res = unsafe {
            WriteFile(pipe, Some(&bytes[offset..]), Some(&mut written), Some(&mut ov))
        };
        let sent = match res {
            Ok(()) => written as usize,
            Err(err) => {
                let code = err.code().0 as u32 & 0xFFFF;
                if code != ERROR_IO_PENDING.0 {
                    return false;
                }
                let handles = [stop_event, io_event];
                let wait = unsafe { WaitForMultipleObjects(&handles, false, 2000) };
                if wait == WAIT_OBJECT_0 || wait.0 == WAIT_TIMEOUT.0 {
                    cancel_overlapped_safely(pipe, &ov);
                    return false;
                }
                let mut transferred = 0u32;
                if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) }.is_err() {
                    return false;
                }
                transferred as usize
            }
        };
        if sent == 0 {
            return false;
        }
        offset += sent;
    }
    true
}

fn tier_rank(tier: &response::ProtectionTier) -> u8 {
    match tier {
        response::ProtectionTier::AlertOnly => 0,
        response::ProtectionTier::Custom => 1,
        response::ProtectionTier::Balanced => 2,
        response::ProtectionTier::Strict => 3,
    }
}

fn is_config_downgrade(prev: &AgentConfig, req: &IpcRequest) -> bool {
    let IpcRequest::SetConfig {
        protection_tier,
        learning_mode_until_unix,
        flight_recorder_enabled,
        wallet_bait_enabled,
        instant_freeze_enabled,
        clipboard_bait_enabled,
        miner_trap_enabled,
        response_matrix,
        ..
    } = req
    else {
        return false;
    };

    if let Some(next_tier) = protection_tier {
        if tier_rank(next_tier) < tier_rank(&prev.protection_tier) {
            return true;
        }
    }
    if let Some(Some(until)) = learning_mode_until_unix {
        if !prev.learning_mode_until_unix.is_some_and(|p| *until <= p) {
            return true;
        }
    }
    if flight_recorder_enabled == &Some(false) && prev.flight_recorder_enabled {
        return true;
    }
    if wallet_bait_enabled == &Some(false) && prev.wallet_bait_enabled {
        return true;
    }
    if instant_freeze_enabled == &Some(false) && prev.instant_freeze_enabled {
        return true;
    }
    if clipboard_bait_enabled == &Some(false) && prev.clipboard_bait_enabled {
        return true;
    }
    if miner_trap_enabled == &Some(false) && prev.miner_trap_enabled {
        return true;
    }
    if let Some(m) = response_matrix {
        if (prev.response_matrix.suspicious.freeze && !m.suspicious.freeze)
            || (prev.response_matrix.suspicious.cut_internet && !m.suspicious.cut_internet)
            || (prev.response_matrix.suspicious.offline && !m.suspicious.offline)
            || (prev.response_matrix.suspicious.off_network && !m.suspicious.off_network)
            || (prev.response_matrix.likely_stealer.freeze && !m.likely_stealer.freeze)
            || (prev.response_matrix.likely_stealer.cut_internet && !m.likely_stealer.cut_internet)
            || (prev.response_matrix.likely_stealer.offline && !m.likely_stealer.offline)
            || (prev.response_matrix.likely_stealer.off_network && !m.likely_stealer.off_network)
        {
            return true;
        }
    }
    false
}

fn authorize_ipc_request(
    pipe: HANDLE,
    req: &IpcRequest,
    current_cfg: &AgentConfig,
    admin_token: &str,
    user_token: &str,
) -> Result<(), String> {
    let req_token = match req {
        IpcRequest::SetConfig { auth_token, .. }
        | IpcRequest::AddBait { auth_token, .. }
        | IpcRequest::ReplantBait { auth_token, .. }
        | IpcRequest::RemoveBait { auth_token, .. }
        | IpcRequest::RotateNames { auth_token }
        | IpcRequest::TrustProcess { auth_token, .. }
        | IpcRequest::UntrustProcess { auth_token, .. }
        | IpcRequest::LetGoOnce { auth_token, .. }
        | IpcRequest::KillProcess { auth_token, .. }
        | IpcRequest::ReleaseNetwork { auth_token, .. }
        | IpcRequest::FreezeProcess { auth_token, .. }
        | IpcRequest::CutNetwork { auth_token, .. }
        | IpcRequest::AckIncident { auth_token, .. }
        | IpcRequest::ReportClipboardSwap { auth_token, .. }
        | IpcRequest::TestWebhook { auth_token, .. } => auth_token.as_deref(),
        IpcRequest::GetStatus { auth_token } => {
            if is_pipe_client_sy_or_ba(pipe) {
                return Ok(());
            }
            if let Some(tok) = auth_token.as_deref().filter(|t| !t.is_empty()) {
                let valid_user = !user_token.is_empty()
                    && constant_time_eq(tok.as_bytes(), user_token.as_bytes());
                let valid_admin = !admin_token.is_empty()
                    && constant_time_eq(tok.as_bytes(), admin_token.as_bytes());
                if valid_user || valid_admin {
                    return Ok(());
                }
            }
            return Err(
                "Unauthorized: get_status requires valid user-ipc.token, ipc.token, or Administrator (SY/BA)"
                    .to_string(),
            );
        }
        IpcRequest::Snapshot
        | IpcRequest::SafeTest
        | IpcRequest::TestTrap { .. }
        | IpcRequest::PreviewBait { .. }
        | IpcRequest::RefreshHealth => return Ok(()),
    };

    let has_admin_token = !admin_token.is_empty()
        && req_token.is_some_and(|t| constant_time_eq(t.as_bytes(), admin_token.as_bytes()));
    if has_admin_token || is_pipe_client_sy_or_ba(pipe) {
        return Ok(());
    }

    let has_user_token = !user_token.is_empty()
        && req_token.is_some_and(|t| constant_time_eq(t.as_bytes(), user_token.as_bytes()));
    if !has_user_token {
        return Err(
            "Unauthorized: write/control IPC requires Administrator (SY/BA) or valid ipc.token"
                .to_string(),
        );
    }

    let requires_elevation = match req {
        IpcRequest::TrustProcess { .. }
        | IpcRequest::RemoveBait { .. }
        | IpcRequest::ReleaseNetwork { .. } => true,
        IpcRequest::SetConfig { .. } => is_config_downgrade(current_cfg, req),
        IpcRequest::TestWebhook { .. } => false,
        _ => false,
    };

    if requires_elevation {
        return Err(
            "ELEVATION_REQUIRED: Administrator approval is required to lower protection or trust/remove baits."
                .to_string(),
        );
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() || a.is_empty() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_pipe_client_sy_or_ba(pipe: HANDLE) -> bool {
    if unsafe { ImpersonateNamedPipeClient(pipe) }.is_err() {
        return false;
    }
    let mut token = HANDLE::default();
    let tok_res = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
    let authorized = if tok_res.is_ok() {
        let ok = check_token_well_known_sid(token, WinBuiltinAdministratorsSid)
            || check_token_well_known_sid(token, WinLocalSystemSid);
        unsafe {
            let _ = CloseHandle(token);
        }
        ok
    } else {
        false
    };
    unsafe {
        let _ = RevertToSelf();
    }
    authorized
}

fn check_token_well_known_sid(
    token: HANDLE,
    well_known: windows::Win32::Security::WELL_KNOWN_SID_TYPE,
) -> bool {
    let mut sid_buf = [0u64; 12];
    let mut sid_size = std::mem::size_of_val(&sid_buf) as u32;
    let psid = PSID(sid_buf.as_mut_ptr().cast());
    if unsafe { CreateWellKnownSid(well_known, PSID::default(), psid, &mut sid_size) }.is_err() {
        return false;
    }
    let mut is_member = BOOL(0);
    unsafe { CheckTokenMembership(token, psid, &mut is_member) }.is_ok() && is_member.as_bool()
}

fn build_live_status(
    data_dir: &Path,
    oplock_mon: &Arc<Mutex<Option<audit::OplockMonitor>>>,
    sub_healthy: &Arc<AtomicBool>,
    latest_alert_info: &Arc<Mutex<(Option<String>, u64)>>,
    force_refresh: bool,
) -> LiveStatus {
    let (oplock_count, oplock_missing) = read_oplock_snapshot(oplock_mon);
    let mut status = compute_live_status_cached_with_errors(
        data_dir,
        sub_healthy.load(Ordering::Acquire),
        oplock_count,
        oplock_missing,
        Some(std::process::id()),
        force_refresh,
    );
    if let Ok(guard) = latest_alert_info.lock() {
        status.latest_alert_id = guard.0.clone();
        status.latest_alert_at_unix = guard.1;
    }
    status
}

fn lookup_alert_for_ipc(data_dir: &Path, alert_id: &str) -> Result<(PathBuf, AlertRecord), String> {
    let alerts_path = data_dir.join("alerts.jsonl");
    let rec = response::find_alert_by_id(&alerts_path, response::ALERTS_MAX_ARCHIVES, alert_id)
        .ok_or_else(|| format!("Alert not found: {alert_id}"))?;
    Ok((alerts_path, rec))
}

fn apply_trusted_rule_update(
    shared_config: &Arc<RwLock<AgentConfig>>,
    seen_processes: &Arc<Mutex<HashMap<String, SeenProcessEntry>>>,
    data_dir: &Path,
    exe_path: &str,
    rule_to_insert: Option<response::TrustedProcessRule>,
) -> IpcResponse {
    let prev = shared_config
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| response::load_config(data_dir));
    let mut next = prev.clone();
    let norm = audit::normalize_win_path(exe_path);
    next.trusted_rules
        .retain(|r| audit::normalize_win_path(&r.exe_path) != norm);
    let trusted_flag = if let Some(rule) = rule_to_insert {
        next.trusted_rules.push(rule);
        true
    } else {
        false
    };
    match response::save_config(data_dir, &next) {
        Ok(()) => {
            if let Ok(mut guard) = shared_config.write() {
                *guard = next.clone();
            }
            if let Ok(mut seen) = seen_processes.lock() {
                if let Some(s) = seen.get_mut(&norm) {
                    s.trusted = trusted_flag;
                }
            }
            IpcResponse::ConfigUpdated { ok: true, config: next }
        }
        Err(error) => IpcResponse::Error { ok: false, error },
    }
}

fn kill_outcome_metadata(
    report: &response::KillVerificationReport,
) -> (&'static str, &'static str, &'static str, String) {
    match report.state {
        response::KillOutcomeState::VerifiedTerminated => (
            "killed",
            "killed",
            "process_killed",
            format!(
                "Verified termination ({}/{} killed, exit={:?}, {}ms)",
                report.killed_count,
                report.total_targets,
                report.root_exit_code,
                report.kill_latency_ms
            ),
        ),
        response::KillOutcomeState::ExitedBeforeKill => (
            "exited_before_kill",
            "exited",
            "process_already_exited",
            format!(
                "Process already exited before kill (exit={:?})",
                report.root_exit_code
            ),
        ),
        response::KillOutcomeState::PartialKill => (
            "partial_kill",
            "partial",
            "kill_partial",
            format!(
                "Partial kill: {}/{} terminated, {} surviving",
                report.killed_count, report.total_targets, report.surviving_count
            ),
        ),
        response::KillOutcomeState::KillFailed => (
            "kill_failed",
            "failed",
            "kill_failed",
            format!(
                "Kill failed ({} surviving): {}",
                report.surviving_count,
                report
                    .entries
                    .iter()
                    .find_map(|e| e.error.as_deref())
                    .unwrap_or("unknown error")
            ),
        ),
        response::KillOutcomeState::RespawnDetected => (
            "respawn_detected",
            "active",
            "respawn_detected",
            "Process respawn detected after kill".to_string(),
        ),
    }
}

fn snapshot_all_pids() -> std::collections::HashSet<u32> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut pids = std::collections::HashSet::new();
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return pids;
    };
    let mut pe = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snap, &mut pe) }.is_ok() {
        loop {
            pids.insert(pe.th32ProcessID);
            if unsafe { Process32NextW(snap, &mut pe) }.is_err() {
                break;
            }
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }
    pids
}

fn find_respawned_pid_by_exe(
    target_exe_norm: &str,
    exclude_pids: &std::collections::HashSet<u32>,
) -> Option<u32> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    let self_pid = std::process::id();
    for pid in snapshot_all_pids() {
        if pid <= 4 || pid == self_pid || exclude_pids.contains(&pid) {
            continue;
        }
        let Ok(h) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            continue;
        };
        let exe = attribution::query_handle_exe_path(h);
        unsafe {
            let _ = CloseHandle(h);
        }
        if exe.is_some_and(|p| p.trim().to_ascii_lowercase() == target_exe_norm) {
            return Some(pid);
        }
    }
    None
}

fn spawn_post_kill_respawn_watcher(
    alerts_path: PathBuf,
    data_dir: PathBuf,
    alert_id: String,
    killed_pid: u32,
    killed_exe: String,
    baseline_pids: std::collections::HashSet<u32>,
    flight_recorder: Arc<Mutex<FlightRecorder>>,
) {
    if !killed_exe.contains('\\') && !killed_exe.contains('/') {
        return;
    }
    let target_norm = killed_exe.trim().to_ascii_lowercase();
    let _ = thread::spawn(move || {
        let started = Instant::now();
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(400));
            if let Some(new_pid) = find_respawned_pid_by_exe(&target_norm, &baseline_pids) {
                let elapsed_ms = started.elapsed().as_millis() as u64;
                response::append_debug_log(
                    &data_dir,
                    &format!(
                        "respawn_detected alert_id={alert_id} killed_pid={killed_pid} respawn_pid={new_pid} latency_ms={elapsed_ms} exe={killed_exe}"
                    ),
                );
                if let Ok(mut fr) = flight_recorder.lock() {
                    fr.record("respawn_detected", new_pid, &killed_exe, &alert_id);
                }
                let _ = response::update_alert_in_jsonl(
                    &alerts_path,
                    response::ALERTS_MAX_ARCHIVES,
                    &alert_id,
                    |r| {
                        r.verdict = "respawn_detected".to_string();
                        if let Some(ref mut rep) = r.kill_report {
                            rep.state = response::KillOutcomeState::RespawnDetected;
                            rep.respawn_pid = Some(new_pid);
                            rep.respawn_latency_ms = Some(elapsed_ms);
                        }
                        r.timeline.push(TimelineStep {
                            offset_ms: elapsed_ms,
                            label: format!(
                                "Respawn detected: PID {new_pid} relaunched after {elapsed_ms}ms"
                            ),
                        });
                    },
                );
                break;
            }
        }
    });
}

fn handle_ipc_request(req: IpcRequest, ctx: &IpcContext) -> IpcResponse {
    let data_dir = &ctx.data_dir;
    let sub_healthy = &ctx.sub_healthy;
    let oplock_mon = &ctx.oplock_mon;
    let shared_config = &ctx.shared_config;
    let decoy_categories = &ctx.decoy_categories;
    let safe_test_notify = &ctx.safe_test_notify;
    let self_preview_path = &ctx.self_preview_path;
    let flight_recorder = &ctx.flight_recorder;
    let heuristics = &ctx.heuristics;
    let seen_processes = &ctx.seen_processes;
    let miner_trap = &ctx.miner_trap;
    let webhook = &ctx.webhook;
    let latest_alert_info = &ctx.latest_alert_info;
    match req {
        IpcRequest::Snapshot => {
            let status = build_live_status(
                data_dir,
                oplock_mon,
                sub_healthy,
                latest_alert_info,
                false,
            );
            let decoys = decoys::load_manifest_from_dir(data_dir)
                .ok()
                .flatten()
                .map(|m| m.entries)
                .unwrap_or_default();
            let alerts_path = data_dir.join("alerts.jsonl");
            let trusted_path = data_dir.join("trusted.jsonl");
            let config = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let (flight_recorder_len, flight_recorder_recent) = flight_recorder
                .lock()
                .map(|fr| (fr.len(), fr.recent(16)))
                .unwrap_or((0, Vec::new()));
            let miner_trap_addr = miner_trap.lock().ok().and_then(|m| m.addr.clone());

            let (all_alerts, alerts_count): (Vec<AlertRecord>, u64) =
                response::read_recent_and_count_jsonl(
                    &alerts_path,
                    500,
                    response::ALERTS_MAX_ARCHIVES,
                );
            let (all_trusted, trusted_count): (Vec<TrustedTouchRecord>, u64) =
                response::read_recent_and_count_jsonl(
                    &trusted_path,
                    500,
                    response::TRUSTED_MAX_ARCHIVES,
                );
            let now_secs = now_unix_secs();
            let (daily_30d, heatmap_12w) =
                response::build_daily_series_and_heatmap(&all_alerts, &all_trusted, now_secs);

            let missing_set: std::collections::HashSet<String> = status
                .sacl_missing_paths
                .iter()
                .filter_map(|p| p.split(" (").next())
                .map(audit::normalize_win_path)
                .collect();

            let mut touch_stats: HashMap<String, (u64, Option<String>)> =
                HashMap::with_capacity(all_alerts.len() + all_trusted.len());
            for a in &all_alerts {
                let entry = touch_stats
                    .entry(audit::normalize_win_path(&a.decoy_path))
                    .or_insert((0, None));
                entry.0 += 1;
                entry.1 = a
                    .process
                    .verified_exe_path
                    .clone()
                    .or_else(|| Some(a.process.event_process_name.clone()));
            }
            for t in &all_trusted {
                let entry = touch_stats
                    .entry(audit::normalize_win_path(&t.decoy_path))
                    .or_insert((0, None));
                entry.0 += 1;
                entry.1 = Some(t.process_name.clone());
            }

            let decoy_items: Vec<DecoyStatusItem> = decoys
                .iter()
                .map(|d| {
                    let norm_d = audit::normalize_win_path(&d.path);
                    let (touches, last_by) = touch_stats
                        .get(&norm_d)
                        .cloned()
                        .unwrap_or((0, None));
                    let (dir_path, file_path) = decoys::split_dir_and_file(&d.path);
                    DecoyStatusItem {
                        path: d.path.clone(),
                        dir_path,
                        file_path,
                        category: d.category.clone(),
                        display_label: d
                            .display_label
                            .clone()
                            .unwrap_or_else(|| decoys::default_display_label(&d.category).to_string()),
                        armed: !missing_set.contains(&norm_d),
                        checked_at_unix: now_secs,
                        touch_count: touches,
                        last_touched_by: last_by,
                        planted_at_unix: d.planted_at_unix,
                        file_count: d.file_count,
                    }
                })
                .collect();

            let health_breakdown = HealthBreakdown {
                file_auditing: status.auditpol_file_system_success,
                flight_recorder: config.flight_recorder_enabled,
                kernel_guard: status.evt_subscribe_active,
                baits: status.sacl_expected_count > 0
                    && status.sacl_verified_count == status.sacl_expected_count,
            };

            let learning_days_remaining = config
                .learning_mode_until_unix
                .filter(|&u| u > now_secs)
                .map(|u| (u - now_secs).div_ceil(86_400))
                .unwrap_or(0);

            let mut seen_list: Vec<SeenProcessEntry> = seen_processes
                .lock()
                .map(|m| m.values().cloned().collect())
                .unwrap_or_default();
            seen_list.sort_by_key(|a| std::cmp::Reverse(a.last_seen_unix));

            let alerts_tail = all_alerts.into_iter().rev().take(100).rev().collect();
            let trusted_tail = all_trusted.into_iter().rev().take(50).rev().collect();
            let enforcement_mode = match config.protection_tier {
                response::ProtectionTier::Balanced | response::ProtectionTier::Strict => {
                    "active_freeze".to_string()
                }
                response::ProtectionTier::Custom
                    if config.response_matrix.suspicious.freeze
                        || config.response_matrix.likely_stealer.freeze =>
                {
                    "custom_freeze".to_string()
                }
                _ => "alert_only_telemetry".to_string(),
            };

            IpcResponse::Snapshot(Box::new(UiSnapshot {
                status,
                health_breakdown,
                agent_metrics: response::current_agent_metrics(),
                config,
                decoys,
                decoy_items,
                alerts: alerts_tail,
                trusted_recent: trusted_tail,
                alerts_count,
                trusted_count,
                flight_recorder_len,
                flight_recorder_recent,
                miner_trap_addr,
                daily_30d,
                heatmap_12w,
                seen_processes: seen_list,
                learning_days_remaining,
                enforcement_mode,
                host_user: resolve_interactive_identity(data_dir).0,
                host_name: resolve_interactive_identity(data_dir).1,
                pending_incidents: response::load_pending_incidents(data_dir),
            }))
        }
        IpcRequest::SetConfig {
            auth_token: _,
            protection_tier,
            webhook_url,
            learning_mode_until_unix,
            display_theme,
            display_brightness,
            flight_recorder_enabled,
            wallet_bait_enabled,
            canary_tokens_enabled,
            canary_token_url,
            instant_freeze_enabled,
            clipboard_bait_enabled,
            miner_trap_enabled,
            response_matrix,
        } => {
            let prev = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let next = merge_config_patch(
                &prev,
                ConfigPatch {
                    protection_tier,
                    webhook_url,
                    learning_mode_until_unix,
                    display_theme,
                    display_brightness,
                    flight_recorder_enabled,
                    wallet_bait_enabled,
                    canary_tokens_enabled,
                    canary_token_url,
                    instant_freeze_enabled,
                    clipboard_bait_enabled,
                    miner_trap_enabled,
                    response_matrix,
                },
            );
            match response::save_config(data_dir, &next) {
                Ok(()) => {
                    let alerts_path = data_dir.join("alerts.jsonl");
                    if let Ok(mut mt) = miner_trap.lock() {
                        if next.miner_trap_enabled {
                            if let Err(err) = mt.start(
                                flight_recorder,
                                Some(alerts_path.clone()),
                                Some(shared_config.clone()),
                                Some(webhook.clone()),
                                Some(latest_alert_info.clone()),
                                Some(heuristics.clone()),
                                Some(ctx.alert_cascade_tx.clone()),
                            ) {
                                eprintln!("[WARN] miner_trap failed to start on config update: {err}");
                            }
                        } else {
                            mt.stop();
                        }
                    }
                    if let Ok(mut guard) = shared_config.write() {
                        *guard = next.clone();
                    }
                    IpcResponse::ConfigUpdated {
                        ok: true,
                        config: next,
                    }
                }
                Err(e) => IpcResponse::Error { ok: false, error: e },
            }
        }
        IpcRequest::SafeTest => {
            IpcResponse::SafeTest(run_safe_test_roundtrip(data_dir, safe_test_notify))
        }
        IpcRequest::TestTrap { trap } => IpcResponse::SafeTest(run_trap_test(&trap, ctx)),
        IpcRequest::PreviewBait { path } => {
            let norm = audit::normalize_win_path(&path);
            if let Ok(mut guard) = self_preview_path.write() {
                *guard = Some(norm);
            }
            let res = decoys::preview_bait_content(data_dir, &path);
            if let Ok(mut guard) = self_preview_path.write() {
                *guard = None;
            }
            match res {
                Ok(preview) => IpcResponse::BaitPreview { ok: true, preview },
                Err(error) => IpcResponse::Error { ok: false, error },
            }
        }
        IpcRequest::RotateNames { auth_token: _ } => {
            release_oplock_monitor(oplock_mon);
            let res = decoys::rotate_decoy_names(data_dir);
            let resp = match res {
                Ok(entries) => {
                    for e in &entries {
                        let _ = audit::attach_read_sacl(Path::new(&e.path));
                    }
                    if let Ok(dm) = load_decoy_map(data_dir) {
                        if let Ok(mut guard) = decoy_categories.write() {
                            *guard = dm.categories;
                        }
                    }
                    IpcResponse::NamesRotated {
                        ok: true,
                        rotated_count: entries.len(),
                    }
                }
                Err(error) => IpcResponse::Error { ok: false, error },
            };
            invalidate_live_status_cache();
            rearm_oplock_monitor(ctx);
            resp
        }
        IpcRequest::GetStatus { auth_token: _ } => {
            let status = build_live_status(
                data_dir,
                oplock_mon,
                sub_healthy,
                latest_alert_info,
                false,
            );
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let health_breakdown = HealthBreakdown {
                file_auditing: status.audit_filesystem_enabled,
                flight_recorder: cfg.flight_recorder_enabled,
                kernel_guard: status.evt_subscribe_active,
                baits: status.sacls_total > 0 && status.sacls_verified == status.sacls_total,
            };
            IpcResponse::GetStatus {
                ok: true,
                status,
                health_breakdown,
            }
        }
        IpcRequest::TestWebhook {
            auth_token: _,
            url,
        } => {
            let target = url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    shared_config
                        .read()
                        .ok()
                        .and_then(|g| g.webhook_url.clone())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });
            match target {
                None => IpcResponse::SafeTest(SafeTestResult::simple(
                    false,
                    false,
                    0,
                    "No webhook URL provided. Paste a Discord or HTTPS webhook URL first."
                        .to_string(),
                )),
                Some(target_url) => match response::send_test_webhook(&target_url) {
                    Ok((code, ms, is_discord)) => {
                        if let Ok(mut fr) = flight_recorder.lock() {
                            fr.record(
                                "webhook_test_ok",
                                std::process::id(),
                                &target_url,
                                format!("HTTP {code} in {ms}ms"),
                            );
                        }
                        IpcResponse::SafeTest(SafeTestResult::simple(
                            true,
                            false,
                            ms,
                            format!(
                                "{} webhook test delivered: HTTP {code} in {ms} ms.",
                                if is_discord { "Discord" } else { "HTTPS" }
                            ),
                        ))
                    }
                    Err(err) => {
                        if let Ok(mut fr) = flight_recorder.lock() {
                            fr.record(
                                "webhook_test_err",
                                std::process::id(),
                                &target_url,
                                &err,
                            );
                        }
                        IpcResponse::SafeTest(SafeTestResult::simple(
                            false,
                            false,
                            0,
                            format!("Webhook test failed: {err}"),
                        ))
                    }
                },
            }
        }
        IpcRequest::RefreshHealth => {
            let status = build_live_status(
                data_dir,
                oplock_mon,
                sub_healthy,
                latest_alert_info,
                true,
            );
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let health_breakdown = HealthBreakdown {
                file_auditing: status.auditpol_file_system_success,
                flight_recorder: cfg.flight_recorder_enabled,
                kernel_guard: status.evt_subscribe_active,
                baits: status.sacl_expected_count > 0
                    && status.sacl_verified_count == status.sacl_expected_count,
            };
            IpcResponse::Health {
                ok: true,
                status,
                health_breakdown,
            }
        }
        IpcRequest::TrustProcess {
            auth_token: _,
            exe_path,
            process_name,
            note,
        } => {
            let rule = match response::create_trusted_process_rule(&exe_path, &process_name, note) {
                Ok(r) => r,
                Err(error) => return IpcResponse::Error { ok: false, error },
            };
            apply_trusted_rule_update(shared_config, seen_processes, data_dir, &exe_path, Some(rule))
        }
        IpcRequest::UntrustProcess {
            auth_token: _,
            exe_path,
        } => apply_trusted_rule_update(shared_config, seen_processes, data_dir, &exe_path, None),
        IpcRequest::LetGoOnce {
            auth_token: _,
            alert_id,
        } => {
            let alerts_path = data_dir.join("alerts.jsonl");
            let mut released_network = false;
            if let Some(rec) = response::find_alert_by_id(
                &alerts_path,
                response::ALERTS_MAX_ARCHIVES,
                &alert_id,
            ) {
                if rec.verdict == "frozen" && rec.process.pid > 0 {
                    match response::resume_verified_process(
                        rec.process.pid,
                        rec.process.create_time_ticks,
                    ) {
                        Ok(resumed) => {
                            response::append_debug_log(
                                data_dir,
                                &format!(
                                    "let_go_once alert_id={alert_id} pid={} resumed={resumed}",
                                    rec.process.pid
                                ),
                            );
                            if let Ok(mut fr) = flight_recorder.lock() {
                                fr.record(
                                    if resumed {
                                        "process_resumed"
                                    } else {
                                        "process_already_exited"
                                    },
                                    rec.process.pid,
                                    rec.process
                                        .verified_exe_path
                                        .as_deref()
                                        .unwrap_or(&rec.process.event_process_name),
                                    &alert_id,
                                );
                            }
                        }
                        Err(error) => {
                            if let Ok(mut fr) = flight_recorder.lock() {
                                fr.record(
                                    "resume_failed",
                                    rec.process.pid,
                                    &alert_id,
                                    &error,
                                );
                            }
                            return IpcResponse::Error { ok: false, error };
                        }
                    }
                }
                if rec.network_cut {
                    match response::release_wfp_for_incident(data_dir, &alert_id) {
                        Ok(rel) => {
                            released_network = rel.kept_shared_for_incidents.is_empty();
                            response::append_debug_log(
                                data_dir,
                                &format!(
                                    "let_go_release_wfp alert_id={alert_id} deleted={} shared_kept={:?}",
                                    rel.deleted_filter_keys.len(),
                                    rel.kept_shared_for_incidents
                                ),
                            );
                        }
                        Err(e) => {
                            response::append_debug_log(
                                data_dir,
                                &format!("let_go_release_wfp_err alert_id={alert_id} err={e}"),
                            );
                        }
                    }
                }
                let mut fstore = response::load_freeze_state(data_dir);
                fstore.mark_state(&alert_id, "released");
                let _ = response::save_freeze_state(data_dir, &fstore);
            }
            match response::update_alert_in_jsonl(
                &alerts_path,
                response::ALERTS_MAX_ARCHIVES,
                &alert_id,
                |r| {
                    if r.verdict != "let_go" {
                        r.verdict = "let_go".to_string();
                        r.timeline.push(TimelineStep {
                            offset_ms: 0,
                            label: "Operator chose Let go once".to_string(),
                        });
                    }
                    if released_network && r.network_cut {
                        r.network_cut = false;
                        r.timeline.push(TimelineStep {
                            offset_ms: 0,
                            label: "WFP network isolation released".to_string(),
                        });
                    }
                },
            ) {
                Ok(true) => IpcResponse::BaitUpdated {
                    ok: true,
                    entry: None,
                },
                Ok(false) => IpcResponse::Error {
                    ok: false,
                    error: format!("Alert not found: {alert_id}"),
                },
                Err(error) => IpcResponse::Error { ok: false, error },
            }
        }
        IpcRequest::KillProcess {
            auth_token: _,
            alert_id,
        } => {
            let (alerts_path, rec) = match lookup_alert_for_ipc(data_dir, &alert_id) {
                Ok(v) => v,
                Err(error) => return IpcResponse::Error { ok: false, error },
            };
            if rec.verdict == "killed" || rec.verdict == "exited_before_kill" {
                return IpcResponse::BaitUpdated {
                    ok: true,
                    entry: None,
                };
            }
            let proc_exe = rec
                .process
                .verified_exe_path
                .as_deref()
                .unwrap_or(&rec.process.event_process_name);
            let kill_res = if rec.process.pid > 0 {
                response::terminate_verified_process_detailed(
                    rec.process.pid,
                    rec.process.create_time_ticks,
                    rec.process.verified_exe_path.as_deref(),
                )
            } else {
                Ok(response::KillVerificationReport {
                    state: response::KillOutcomeState::ExitedBeforeKill,
                    root_pid: 0,
                    root_create_time_ticks: None,
                    root_exe_path: rec.process.verified_exe_path.clone(),
                    root_exit_code: None,
                    kill_latency_ms: 0,
                    total_targets: 0,
                    killed_count: 0,
                    surviving_count: 0,
                    entries: Vec::new(),
                    respawn_pid: None,
                    respawn_latency_ms: None,
                    verified_at_unix: now_unix_secs(),
                })
            };
            match kill_res {
                Ok(report) => {
                    let (new_verdict, freeze_state, flight_event, timeline_label) =
                        kill_outcome_metadata(&report);
                    let (removed, wfp_released_ok) = if rec.network_cut
                        && report.surviving_count == 0
                        && matches!(
                            report.state,
                            response::KillOutcomeState::VerifiedTerminated
                                | response::KillOutcomeState::ExitedBeforeKill
                        ) {
                        match response::release_wfp_for_incident(data_dir, &alert_id) {
                            Ok(rel) => (rel.deleted_filter_keys.len(), true),
                            Err(e) => {
                                response::append_debug_log(
                                    data_dir,
                                    &format!("kill_release_wfp_err alert_id={alert_id} err={e}"),
                                );
                                (0, false)
                            }
                        }
                    } else {
                        (0, false)
                    };
                    let mut fstore = response::load_freeze_state(data_dir);
                    fstore.mark_state(&alert_id, freeze_state);
                    let _ = response::save_freeze_state(data_dir, &fstore);
                    response::append_debug_log(
                        data_dir,
                        &format!(
                            "kill_process alert_id={alert_id} pid={} state={:?} killed={} total={} surviving={} exit={:?} latency_ms={} wfp_removed={removed} wfp_released={wfp_released_ok}",
                            rec.process.pid,
                            report.state,
                            report.killed_count,
                            report.total_targets,
                            report.surviving_count,
                            report.root_exit_code,
                            report.kill_latency_ms
                        ),
                    );
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record(flight_event, rec.process.pid, proc_exe, &alert_id);
                    }
                    let update_res = response::update_alert_in_jsonl(
                        &alerts_path,
                        response::ALERTS_MAX_ARCHIVES,
                        &alert_id,
                        |r| {
                            r.verdict = new_verdict.to_string();
                            r.kill_report = Some(report.clone());
                            if wfp_released_ok {
                                r.network_cut = false;
                                r.wfp_filter_keys.clear();
                            }
                            r.timeline.push(TimelineStep {
                                offset_ms: report.kill_latency_ms,
                                label: timeline_label.clone(),
                            });
                        },
                    );
                    if let Err(error) = update_res {
                        return IpcResponse::Error { ok: false, error };
                    }
                    if report.state == response::KillOutcomeState::VerifiedTerminated {
                        let mut baseline_pids = snapshot_all_pids();
                        baseline_pids.insert(rec.process.pid);
                        if let Some(watch_exe) = report
                            .root_exe_path
                            .clone()
                            .or_else(|| rec.process.verified_exe_path.clone())
                        {
                            spawn_post_kill_respawn_watcher(
                                alerts_path,
                                data_dir.to_path_buf(),
                                alert_id,
                                rec.process.pid,
                                watch_exe,
                                baseline_pids,
                                flight_recorder.clone(),
                            );
                        }
                    }
                    match report.state {
                        response::KillOutcomeState::VerifiedTerminated
                        | response::KillOutcomeState::ExitedBeforeKill => IpcResponse::BaitUpdated {
                            ok: true,
                            entry: None,
                        },
                        response::KillOutcomeState::PartialKill
                        | response::KillOutcomeState::KillFailed
                        | response::KillOutcomeState::RespawnDetected => IpcResponse::Error {
                            ok: false,
                            error: format!(
                                "Kill incomplete (state={:?}, killed={}/{}, surviving={})",
                                report.state,
                                report.killed_count,
                                report.total_targets,
                                report.surviving_count
                            ),
                        },
                    }
                }
                Err(error) => {
                    if let Ok(mut fr) = flight_recorder.lock() {
                        fr.record("kill_failed", rec.process.pid, proc_exe, &error);
                    }
                    response::append_debug_log(
                        data_dir,
                        &format!(
                            "kill_process_error alert_id={alert_id} pid={} error={error}",
                            rec.process.pid
                        ),
                    );
                    let fail_report = response::KillVerificationReport {
                        state: response::KillOutcomeState::KillFailed,
                        root_pid: rec.process.pid,
                        root_create_time_ticks: rec.process.create_time_ticks,
                        root_exe_path: rec.process.verified_exe_path.clone(),
                        root_exit_code: None,
                        kill_latency_ms: 0,
                        total_targets: 1,
                        killed_count: 0,
                        surviving_count: 1,
                        entries: vec![response::ProcessKillEntry {
                            pid: rec.process.pid,
                            create_time_ticks: rec.process.create_time_ticks,
                            exe_path: rec.process.verified_exe_path.clone(),
                            is_root: true,
                            state: "failed".to_string(),
                            exit_code: None,
                            error: Some(error.clone()),
                        }],
                        respawn_pid: None,
                        respawn_latency_ms: None,
                        verified_at_unix: now_unix_secs(),
                    };
                    let _ = response::update_alert_in_jsonl(
                        &alerts_path,
                        response::ALERTS_MAX_ARCHIVES,
                        &alert_id,
                        |r| {
                            if r.verdict != "frozen" {
                                r.verdict = "kill_failed".to_string();
                            }
                            r.kill_report = Some(fail_report.clone());
                            r.timeline.push(TimelineStep {
                                offset_ms: 0,
                                label: format!("Kill failed: {error}"),
                            });
                        },
                    );
                    IpcResponse::Error { ok: false, error }
                }
            }
        }
        IpcRequest::ReleaseNetwork {
            auth_token: _,
            alert_id,
        } => {
            let alerts_path = data_dir.join("alerts.jsonl");
            if let Some(ref id) = alert_id {
                match response::release_wfp_for_incident(data_dir, id) {
                    Ok(rel) => {
                        let deleted_n = rel.deleted_filter_keys.len();
                        let kept_shared = !rel.kept_shared_for_incidents.is_empty();
                        response::append_debug_log(
                            data_dir,
                            &format!(
                                "release_network alert_id={id} deleted={deleted_n} shared_kept={:?}",
                                rel.kept_shared_for_incidents
                            ),
                        );
                        if let Ok(mut fr) = flight_recorder.lock() {
                            fr.record(
                                "wfp_released",
                                0,
                                "WinTripwire",
                                format!("alert={id} deleted={deleted_n} shared_kept={kept_shared}"),
                            );
                        }
                        let _ = response::update_alert_in_jsonl(
                            &alerts_path,
                            response::ALERTS_MAX_ARCHIVES,
                            id,
                            |r| {
                                if r.network_cut {
                                    r.network_cut = false;
                                    r.wfp_filter_keys.clear();
                                    r.timeline.push(TimelineStep {
                                        offset_ms: 0,
                                        label: if kept_shared {
                                            "Incident released from shared WFP isolation (kept active for other incident(s))".to_string()
                                        } else {
                                            "Network isolation released by operator".to_string()
                                        },
                                    });
                                }
                            },
                        );
                        IpcResponse::BaitUpdated {
                            ok: true,
                            entry: None,
                        }
                    }
                    Err(error) => IpcResponse::Error { ok: false, error },
                }
            } else {
                // Explicit administrative release-all operation.
                match response::release_all_wfp_filters() {
                    Ok(removed) => {
                        let mut store = response::load_wfp_state(data_dir);
                        let affected_ids: HashSet<String> = store
                            .records
                            .iter()
                            .flat_map(|r| r.incident_ids.iter().cloned())
                            .collect();
                        store.records.clear();
                        let _ = response::save_wfp_state(data_dir, &store);
                        for aff_id in affected_ids {
                            let _ = response::update_alert_in_jsonl(
                                &alerts_path,
                                response::ALERTS_MAX_ARCHIVES,
                                &aff_id,
                                |r| {
                                    if r.network_cut {
                                        r.network_cut = false;
                                        r.wfp_filter_keys.clear();
                                        r.timeline.push(TimelineStep {
                                            offset_ms: 0,
                                            label: "Administrative release-all lifted WFP isolation".to_string(),
                                        });
                                    }
                                },
                            );
                        }
                        response::append_debug_log(
                            data_dir,
                            &format!("release_network_all removed={removed}"),
                        );
                        if let Ok(mut fr) = flight_recorder.lock() {
                            fr.record("wfp_released_all", 0, "WinTripwire", format!("removed {removed} filter(s)"));
                        }
                        IpcResponse::BaitUpdated {
                            ok: true,
                            entry: None,
                        }
                    }
                    Err(error) => IpcResponse::Error { ok: false, error },
                }
            }
        }
        IpcRequest::FreezeProcess {
            auth_token: _,
            alert_id,
        } => {
            let (alerts_path, rec) = match lookup_alert_for_ipc(data_dir, &alert_id) {
                Ok(v) => v,
                Err(error) => return IpcResponse::Error { ok: false, error },
            };
            if rec.verdict == "frozen" || rec.verdict == "killed" {
                return IpcResponse::BaitUpdated {
                    ok: true,
                    entry: None,
                };
            }
            let Some(ct) = rec.process.create_time_ticks else {
                return IpcResponse::Error {
                    ok: false,
                    error: "Cannot freeze process without verified CreateTime".to_string(),
                };
            };
            let op_id = match response::begin_provisional_freeze(
                data_dir,
                "manual_ipc",
                Some(&alert_id),
                rec.process.pid,
                ct,
                rec.process.verified_exe_path.as_deref(),
            ) {
                Ok(id) => id,
                Err(err) => {
                    let msg = format!(
                        "Refusing to suspend PID {} because durable freeze state could not be persisted: {err}",
                        rec.process.pid
                    );
                    response::append_debug_log(data_dir, &format!("manual_freeze_aborted {msg}"));
                    return IpcResponse::Error {
                        ok: false,
                        error: msg,
                    };
                }
            };
            match response::suspend_verified_process_tree_detailed(
                rec.process.pid,
                ct,
                rec.process.verified_exe_path.as_deref(),
            ) {
                Ok(tree_res) => {
                    let final_state = if tree_res.partial { "partial" } else { "active" };
                    let mut frozen_pids = vec![tree_res.root.pid];
                    for d in &tree_res.descendants {
                        frozen_pids.push(d.pid);
                    }
                    if let Err(fe) = response::finalize_freeze_operation(
                        data_dir,
                        &op_id,
                        Some(&alert_id),
                        tree_res.descendants,
                        tree_res.outcomes,
                        final_state,
                    ) {
                        response::append_debug_log(
                            data_dir,
                            &format!(
                                "manual_freeze_finalize_failed_provisional_retained pid={} op={op_id} err={fe}",
                                rec.process.pid
                            ),
                        );
                    }
                    let _ = response::update_alert_in_jsonl(
                        &alerts_path,
                        response::ALERTS_MAX_ARCHIVES,
                        &alert_id,
                        |r| {
                            r.verdict = "frozen".to_string();
                            r.frozen_pids = frozen_pids.clone();
                            r.timeline.push(TimelineStep {
                                offset_ms: 0,
                                label: format!("Operator froze PID {} (NtSuspendProcess, state={final_state})", r.process.pid),
                            });
                        },
                    );
                    IpcResponse::BaitUpdated {
                        ok: true,
                        entry: None,
                    }
                }
                Err(error) => {
                    if let Err(fe) = response::finalize_freeze_operation(
                        data_dir,
                        &op_id,
                        Some(&alert_id),
                        Vec::new(),
                        vec![response::FrozenProcessOutcome {
                            pid: rec.process.pid,
                            create_time_ticks: ct,
                            exe_path: rec.process.verified_exe_path.clone(),
                            is_root: true,
                            state: "failed".to_string(),
                            error: Some(error.clone()),
                        }],
                        "failed",
                    ) {
                        response::append_debug_log(
                            data_dir,
                            &format!(
                                "manual_freeze_finalize_failed_provisional_retained pid={} op={op_id} err={fe}",
                                rec.process.pid
                            ),
                        );
                    }
                    IpcResponse::Error { ok: false, error }
                }
            }
        }
        IpcRequest::CutNetwork {
            auth_token: _,
            alert_id,
        } => {
            let (alerts_path, rec) = match lookup_alert_for_ipc(data_dir, &alert_id) {
                Ok(v) => v,
                Err(error) => return IpcResponse::Error { ok: false, error },
            };
            let exe_path = rec
                .process
                .verified_exe_path
                .as_deref()
                .unwrap_or(&rec.process.event_process_name);
            match response::cut_app_network_wfp_for_incident(data_dir, &alert_id, exe_path) {
                Ok(res) => {
                    response::append_debug_log(
                        data_dir,
                        &format!(
                            "cut_network alert_id={alert_id} exe={exe_path} layers={} reused={}",
                            res.layers_applied, res.reused_existing
                        ),
                    );
                    let _ = response::update_alert_in_jsonl(
                        &alerts_path,
                        response::ALERTS_MAX_ARCHIVES,
                        &alert_id,
                        |r| {
                            r.network_cut = true;
                            r.network_cut_partial = false;
                            r.network_cut_error = None;
                            r.wfp_target_exe = Some(res.target_exe.clone());
                            r.wfp_filter_keys = res.filter_keys.clone();
                            r.timeline.push(TimelineStep {
                                offset_ms: 0,
                                label: format!(
                                    "Operator isolated outbound network via WFP ({} layer(s){})",
                                    res.layers_applied,
                                    if res.reused_existing { ", shared target" } else { "" }
                                ),
                            });
                        },
                    );
                    IpcResponse::BaitUpdated {
                        ok: true,
                        entry: None,
                    }
                }
                Err(fail) => {
                    let _ = response::update_alert_in_jsonl(
                        &alerts_path,
                        response::ALERTS_MAX_ARCHIVES,
                        &alert_id,
                        |r| {
                            r.network_cut = false;
                            r.network_cut_partial = !fail.rollback_errors.is_empty();
                            r.network_cut_error = Some(fail.message.clone());
                            r.timeline.push(TimelineStep {
                                offset_ms: 0,
                                label: format!("WFP isolation failed/incomplete: {}", fail.message),
                            });
                        },
                    );
                    IpcResponse::Error {
                        ok: false,
                        error: fail.message,
                    }
                }
            }
        }
        IpcRequest::AckIncident {
            auth_token: _,
            alert_id,
        } => {
            ctx.alert_hub.mark_acked(&alert_id);
            let _ = response::ack_pending_incident(data_dir, &alert_id);
            IpcResponse::BaitUpdated {
                ok: true,
                entry: None,
            }
        }
        IpcRequest::ReportClipboardSwap {
            auth_token: _,
            owner_pid,
            from_kind,
            to_kind,
        } => {
            let cfg = shared_config
                .read()
                .map(|c| c.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            if !cfg.clipboard_bait_enabled {
                return IpcResponse::BaitUpdated {
                    ok: true,
                    entry: None,
                };
            }
            let attr = attribution::attribute_process(owner_pid, "", None);
            let pid_confirmed = attr
                .create_time_ticks
                .is_some_and(|ct| attribution::verify_pid_identity(attr.pid, ct));
            if let Ok(mut fr) = flight_recorder.lock() {
                fr.record(
                    "clipboard_swap",
                    owner_pid,
                    attr.verified_exe_path.as_deref().unwrap_or("clipboard"),
                    format!("{from_kind} -> {to_kind}"),
                );
            }
            let exe = attr.verified_exe_path.as_deref().unwrap_or("");
            let assessment = heuristics.lock().ok().map(|mut h| {
                h.assess(HeuristicInput {
                    exe_path: exe,
                    category: "clipboard-hijack",
                    pid: owner_pid,
                    pid_reused: attr.pid_reused,
                    ghost_open: false,
                    timestamp_unix: now_unix_secs(),
                })
            });
            let mut alert = AlertRecord {
                alert_id: response::next_alert_id_uuidv7(),
                timestamp_utc: response::now_utc_iso(),
                event_id: 0,
                decoy_path: "clipboard://crypto-address".to_string(),
                category: "clipboard-hijack".to_string(),
                access_mask: 0,
                process: attr,
                pid_identity_confirmed: pid_confirmed,
                verdict: "alert".to_string(),
                threat: assessment,
                timeline: vec![
                    TimelineStep {
                        offset_ms: 0,
                        label: format!("Clipboard changed ({from_kind})"),
                    },
                    TimelineStep {
                        offset_ms: 15,
                        label: format!("Address swapped to {to_kind}"),
                    },
                ],
                summary: format!("Clipboard crypto hijack detected ({from_kind} -> {to_kind})."),
                watched_surfaces: response::watched_surfaces_summary(&cfg),
                ..Default::default()
            };
            response::apply_active_response(
                &mut alert,
                &cfg,
                flight_recorder,
                webhook,
                Some(data_dir),
            );
            let alerts_path = data_dir.join("alerts.jsonl");
            if let Ok(line) = serde_json::to_string(&alert) {
                let _ = response::append_rotating_jsonl(
                    &alerts_path,
                    &line,
                    response::ALERTS_MAX_BYTES,
                    response::ALERTS_MAX_ARCHIVES,
                );
            }
            if let Ok(mut guard) = latest_alert_info.lock() {
                *guard = (Some(alert.alert_id.clone()), now_unix_secs());
            }
            let _ = ctx.alert_cascade_tx.try_send(alert);
            IpcResponse::BaitUpdated {
                ok: true,
                entry: None,
            }
        }
        IpcRequest::AddBait {
            auth_token: _,
            filename,
        } => {
            match decoys::add_custom_bait(data_dir, &filename) {
                Ok(entry) => {
                    if let Err(e) = audit::attach_read_sacl(Path::new(&entry.path)) {
                        let _ = decoys::remove_bait(data_dir, &entry.path);
                        return IpcResponse::Error { ok: false, error: e };
                    }
                    if let Ok(mut map) = decoy_categories.write() {
                        map.insert(
                            audit::normalize_win_path(&entry.path),
                            entry.category.clone(),
                        );
                    }
                    invalidate_live_status_cache();
                    rearm_oplock_monitor(ctx);
                    IpcResponse::BaitUpdated {
                        ok: true,
                        entry: Some(entry),
                    }
                }
                Err(error) => IpcResponse::Error { ok: false, error },
            }
        }
        IpcRequest::ReplantBait {
            auth_token: _,
            path,
        } => {
            release_oplock_monitor(oplock_mon);
            let resp = match decoys::replant_bait(data_dir, &path) {
                Ok(entry) => {
                    if let Err(e) = audit::attach_read_sacl(Path::new(&entry.path)) {
                        rearm_oplock_monitor(ctx);
                        return IpcResponse::Error { ok: false, error: e };
                    }
                    IpcResponse::BaitUpdated {
                        ok: true,
                        entry: Some(entry),
                    }
                }
                Err(error) => IpcResponse::Error { ok: false, error },
            };
            invalidate_live_status_cache();
            rearm_oplock_monitor(ctx);
            resp
        }
        IpcRequest::RemoveBait {
            auth_token: _,
            path,
        } => {
            release_oplock_monitor(oplock_mon);
            let resp = match decoys::remove_bait(data_dir, &path) {
                Ok(()) => {
                    if let Ok(mut map) = decoy_categories.write() {
                        map.remove(&audit::normalize_win_path(&path));
                    }
                    IpcResponse::BaitUpdated {
                        ok: true,
                        entry: None,
                    }
                }
                Err(error) => IpcResponse::Error { ok: false, error },
            };
            invalidate_live_status_cache();
            rearm_oplock_monitor(ctx);
            resp
        }
    }
}

fn release_oplock_monitor(oplock_mon: &Arc<Mutex<Option<audit::OplockMonitor>>>) {
    if let Ok(mut g) = oplock_mon.lock() {
        g.take();
    }
}

fn rearm_oplock_monitor(ctx: &IpcContext) {
    release_oplock_monitor(&ctx.oplock_mon);
    if let Ok(dm) = load_decoy_map(&ctx.data_dir) {
        let fresh = audit::OplockMonitor::start_with_pre_ack(
            &dm.raw_paths,
            Some(ctx.oplock_queue.clone()),
            ctx.record_signal_raw,
            Some(ctx.pre_ack_cb.clone()),
        );
        if let Ok(mut g) = ctx.oplock_mon.lock() {
            *g = Some(fresh);
        }
    }
}

fn run_safe_test_roundtrip(
    data_dir: &Path,
    safe_test_notify: &(Mutex<u64>, Condvar),
) -> SafeTestResult {
    if !audit::is_file_system_audit_enabled().unwrap_or(false) {
        return SafeTestResult::simple(
            false,
            false,
            0,
            "Audit File System (Success) is disabled in Windows policy (run `wtw install` as Administrator).".to_string(),
        );
    }
    let bait = data_dir.join("safe-test-bait.tmp");
    if let Err(e) = decoys::verify_no_reparse_in_chain(&bait, Some(data_dir)) {
        return SafeTestResult::simple(false, false, 0, e);
    }
    let _ = fs::remove_file(&bait);
    if let Err(e) = decoys::open_no_reparse_create_new(&bait)
        .and_then(|mut f| f.write_all(b"win-tripwire-safe-test"))
    {
        return SafeTestResult::simple(
            false,
            false,
            0,
            format!("Failed creating safe test bait: {e}"),
        );
    }

    if let Err(e) = audit::attach_read_sacl(&bait) {
        let _ = fs::remove_file(&bait);
        return SafeTestResult::simple(false, false, 0, e);
    }

    let (lock, cv) = safe_test_notify;
    let before = lock.lock().map(|g| *g).unwrap_or(0);
    let t0 = Instant::now();

    // Primary sub-20ms confirmation: real kernel NTFS FSCTL_REQUEST_OPLOCK break.
    let oplock_res = audit::probe_safe_test_oplock(&bait);
    let (oplock_confirmed, oplock_ms) = match oplock_res {
        Ok(ms) => (true, Some(ms)),
        Err(_) => (false, None),
    };

    // Short non-blocking correlation window (<= 30ms) for async Event 4663 arrival without stalling on EventLog flush.
    let mut evt4663_confirmed = false;
    let mut evt4663_ms = None;
    if let Ok(guard) = lock.lock() {
        if *guard > before {
            evt4663_confirmed = true;
            evt4663_ms = Some(t0.elapsed().as_millis() as u64);
        } else {
            let remaining = Duration::from_millis(30).saturating_sub(t0.elapsed());
            if !remaining.is_zero() {
                let (g1, _) = cv
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|p| p.into_inner());
                if *g1 > before {
                    evt4663_confirmed = true;
                    evt4663_ms = Some(t0.elapsed().as_millis() as u64);
                }
            }
        }
    }

    let total_ms = t0.elapsed().as_millis() as u64;
    let _ = fs::remove_file(&bait);
    let ok = oplock_confirmed || evt4663_confirmed;
    response::append_debug_log(
        data_dir,
        &format!(
            "safe_test ok={ok} oplock={oplock_confirmed} oplock_ms={oplock_ms:?} evt4663={evt4663_confirmed} evt4663_ms={evt4663_ms:?} total_ms={total_ms}"
        ),
    );

    let detail = match (oplock_ms, evt4663_ms) {
        (Some(op), Some(ev)) => format!(
            "Kernel Oplock confirmed in {op} ms; Event 4663 correlated in {ev} ms (total {total_ms} ms)."
        ),
        (Some(op), None) => format!(
            "Kernel Oplock confirmed in {op} ms (Event 4663 asynchronous; total {total_ms} ms)."
        ),
        (None, Some(ev)) => format!(
            "Event 4663 confirmed in {ev} ms (Oplock unavailable; total {total_ms} ms)."
        ),
        (None, None) => "Safe-test failed: neither FSCTL_REQUEST_OPLOCK nor Event 4663 fired.".to_string(),
    };

    SafeTestResult {
        ok,
        oplock_confirmed,
        event_4663_confirmed: evt4663_confirmed,
        oplock_ms,
        evt4663_ms,
        total_ms,
        latency_ms: total_ms,
        detail,
    }
}

struct ConfigPatch {
    protection_tier: Option<response::ProtectionTier>,
    webhook_url: Option<Option<String>>,
    learning_mode_until_unix: Option<Option<u64>>,
    display_theme: Option<String>,
    display_brightness: Option<String>,
    flight_recorder_enabled: Option<bool>,
    wallet_bait_enabled: Option<bool>,
    canary_tokens_enabled: Option<bool>,
    canary_token_url: Option<Option<String>>,
    instant_freeze_enabled: Option<bool>,
    clipboard_bait_enabled: Option<bool>,
    miner_trap_enabled: Option<bool>,
    response_matrix: Option<response::ResponseMatrix>,
}

fn clean_opt_url(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim().to_string();
        (!t.is_empty()).then_some(t)
    })
}

fn merge_config_patch(prev: &AgentConfig, patch: ConfigPatch) -> AgentConfig {
    AgentConfig {
        protection_tier: patch
            .protection_tier
            .unwrap_or_else(|| prev.protection_tier.clone()),
        webhook_url: match patch.webhook_url {
            Some(opt) => clean_opt_url(opt),
            None => prev.webhook_url.clone(),
        },
        learning_mode_until_unix: patch
            .learning_mode_until_unix
            .unwrap_or(prev.learning_mode_until_unix),
        display_theme: patch
            .display_theme
            .as_deref()
            .map(response::validate_display_theme)
            .unwrap_or_else(|| prev.display_theme.clone()),
        display_brightness: patch
            .display_brightness
            .as_deref()
            .map(response::validate_display_brightness)
            .unwrap_or_else(|| prev.display_brightness.clone()),
        flight_recorder_enabled: patch
            .flight_recorder_enabled
            .unwrap_or(prev.flight_recorder_enabled),
        wallet_bait_enabled: patch.wallet_bait_enabled.unwrap_or(prev.wallet_bait_enabled),
        canary_tokens_enabled: patch
            .canary_tokens_enabled
            .unwrap_or(prev.canary_tokens_enabled),
        canary_token_url: match patch.canary_token_url {
            Some(opt) => clean_opt_url(opt),
            None => prev.canary_token_url.clone(),
        },
        instant_freeze_enabled: patch
            .instant_freeze_enabled
            .unwrap_or(prev.instant_freeze_enabled),
        clipboard_bait_enabled: patch
            .clipboard_bait_enabled
            .unwrap_or(prev.clipboard_bait_enabled),
        miner_trap_enabled: patch.miner_trap_enabled.unwrap_or(prev.miner_trap_enabled),
        response_matrix: patch
            .response_matrix
            .unwrap_or_else(|| prev.response_matrix.clone()),
        trusted_rules: prev.trusted_rules.clone(),
    }
}

fn record_seen_process(
    seen: &Arc<Mutex<HashMap<String, SeenProcessEntry>>>,
    exe_path: &str,
    ts_utc: &str,
    trusted: bool,
) {
    let norm = audit::normalize_win_path(exe_path);
    if norm.is_empty() {
        return;
    }
    let pname = Path::new(exe_path)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| exe_path.to_string());
    let sig_status = if norm.contains(r"\windows\system32\") || norm.contains(r"\windows defender\") {
        "System / Microsoft".to_string()
    } else if heuristics::is_suspicious_exec_path(&norm) {
        "Unverified (Temp/User path)".to_string()
    } else {
        "Unchecked / Local binary".to_string()
    };
    if let Ok(mut guard) = seen.lock() {
        if guard.len() >= 128 && !guard.contains_key(&norm) {
            return;
        }
        let now_u = now_unix_secs();
        let entry = guard.entry(norm).or_insert_with(|| SeenProcessEntry {
            exe_path: exe_path.to_string(),
            process_name: pname,
            signature_status: sig_status,
            touch_count: 0,
            last_seen_utc: ts_utc.to_string(),
            last_seen_unix: now_u,
            trusted,
        });
        entry.touch_count += 1;
        entry.last_seen_utc = ts_utc.to_string();
        entry.last_seen_unix = now_u;
        if trusted {
            entry.trusted = true;
        }
    }
}

fn seed_seen_processes(
    seen: &Arc<Mutex<HashMap<String, SeenProcessEntry>>>,
    alerts_path: &Path,
    trusted_path: &Path,
    shared_config: &RwLock<AgentConfig>,
) {
    let trusted_rules = shared_config
        .read()
        .map(|c| c.trusted_rules.clone())
        .unwrap_or_default();
    let alerts: Vec<AlertRecord> =
        response::read_recent_jsonl(alerts_path, 200, response::ALERTS_MAX_ARCHIVES);
    for a in alerts {
        let p = a
            .process
            .verified_exe_path
            .as_deref()
            .unwrap_or(&a.process.event_process_name);
        let norm = audit::normalize_win_path(p);
        let is_t = trusted_rules
            .iter()
            .any(|r| audit::normalize_win_path(&r.exe_path) == norm);
        record_seen_process(seen, p, &a.timestamp_utc, is_t);
    }
    let trusted: Vec<TrustedTouchRecord> =
        response::read_recent_jsonl(trusted_path, 200, response::TRUSTED_MAX_ARCHIVES);
    for t in trusted {
        record_seen_process(seen, &t.process_name, &t.timestamp_utc, true);
    }
}

#[derive(Default)]
struct MinerTrapHost {
    addr: Option<String>,
    sock_addr: Option<SocketAddr>,
    stop: Option<Arc<AtomicBool>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MinerTrapHost {
    #[allow(clippy::too_many_arguments)]
    fn start(
        &mut self,
        flight_recorder: &Arc<Mutex<FlightRecorder>>,
        alerts_path: Option<PathBuf>,
        shared_config: Option<Arc<RwLock<AgentConfig>>>,
        webhook: Option<Arc<response::WebhookWorker>>,
        latest_alert_info: Option<LatestAlertState>,
        heuristics: Option<Arc<Mutex<HeuristicTracker>>>,
        alert_cascade_tx: Option<SyncSender<AlertRecord>>,
    ) -> Result<String, String> {
        if let Some(ref addr) = self.addr {
            return Ok(addr.clone());
        }
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Failed binding loopback Stratum listener: {e}"))?;
        let local_sa = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        let bound_addr = local_sa.to_string();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let fr = flight_recorder.clone();
        let bound_port = local_sa.port();
        let bound_str = bound_addr.clone();
        let handle = thread::spawn(move || {
            while !stop_clone.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer)) => {
                        if stop_clone.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let peer_pid = resolve_loopback_peer_pid(peer.port(), bound_port);
                        let mut line = String::new();
                        let mut reader = BufReader::new(&stream);
                        let _ = reader.read_line(&mut line);
                        let _ = stream.write_all(
                            br#"{"id":1,"result":[[["mining.notify","win-tripwire"]],"00000000",4],"error":null}"#,
                        );
                        let _ = stream.write_all(b"\n");
                        let recorded_pid = peer_pid.unwrap_or(0);
                        if let Ok(mut guard) = fr.lock() {
                            guard.record(
                                "miner_trap",
                                recorded_pid,
                                peer.to_string(),
                                line.trim(),
                            );
                        }
                        if let Some(pid) = peer_pid {
                            if pid != std::process::id() {
                                if let Some(ref path) = alerts_path {
                                    let attr = attribution::attribute_process(pid, "", None);
                                    let pid_confirmed = attr
                                        .create_time_ticks
                                        .is_some_and(|ct| attribution::verify_pid_identity(pid, ct));
                                    let exe = attr
                                        .verified_exe_path
                                        .as_deref()
                                        .unwrap_or("");
                                    let assessment = heuristics.as_ref().and_then(|h| {
                                        h.lock().ok().map(|mut g| {
                                            g.assess(HeuristicInput {
                                                exe_path: exe,
                                                category: "miner-trap",
                                                pid,
                                                pid_reused: attr.pid_reused,
                                                ghost_open: false,
                                                timestamp_unix: now_unix_secs(),
                                            })
                                        })
                                    });
                                    let mut alert = AlertRecord {
                                        alert_id: response::next_alert_id_uuidv7(),
                                        timestamp_utc: response::now_utc_iso(),
                                        event_id: 0,
                                        decoy_path: format!("stratum://{bound_str}"),
                                        category: "miner-trap".to_string(),
                                        access_mask: 0,
                                        process: attr,
                                        pid_identity_confirmed: pid_confirmed,
                                        verdict: "alert".to_string(),
                                        threat: assessment,
                                        timeline: vec![
                                            TimelineStep {
                                                offset_ms: 0,
                                                label: format!("Loopback Stratum connection from {peer}"),
                                            },
                                            TimelineStep {
                                                offset_ms: 20,
                                                label: format!("Peer attributed to PID {pid}"),
                                            },
                                        ],
                                        summary: format!("Local process PID {pid} connected to Stratum miner trap."),
                                        ..Default::default()
                                    };
                                    if let (Some(ref cfg_lock), Some(ref wh)) =
                                        (&shared_config, &webhook)
                                    {
                                        let cfg = cfg_lock
                                            .read()
                                            .map(|c| c.clone())
                                            .unwrap_or_default();
                                        alert.watched_surfaces = response::watched_surfaces_summary(&cfg);
                                        response::apply_active_response(
                                            &mut alert,
                                            &cfg,
                                            &fr,
                                            wh,
                                            path.parent(),
                                        );
                                    }
                                    if let Ok(json_line) = serde_json::to_string(&alert) {
                                        let _ = response::append_rotating_jsonl(
                                            path,
                                            &json_line,
                                            response::ALERTS_MAX_BYTES,
                                            response::ALERTS_MAX_ARCHIVES,
                                        );
                                    }
                                    if let Some(ref lai) = latest_alert_info {
                                        if let Ok(mut guard) = lai.lock() {
                                            *guard = (Some(alert.alert_id.clone()), now_unix_secs());
                                        }
                                    }
                                    if let Some(ref tx) = alert_cascade_tx {
                                        let _ = tx.try_send(alert);
                                    }
                                }
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        self.addr = Some(bound_addr.clone());
        self.sock_addr = Some(local_sa);
        self.stop = Some(stop);
        self.handle = Some(handle);
        Ok(bound_addr)
    }

    fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.store(true, Ordering::Release);
        }
        if let Some(sa) = self.sock_addr.take() {
            // Wake blocking accept() cleanly with zero polling.
            let _ = TcpStream::connect_timeout(&sa, Duration::from_millis(150));
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.addr = None;
    }
}

fn resolve_loopback_peer_pid(client_port: u16, server_port: u16) -> Option<u32> {
    const _: () = assert!(std::mem::align_of::<MIB_TCPTABLE_OWNER_PID>() <= std::mem::align_of::<u64>());
    let mut size = 0u32;
    let first = unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if first != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
        return None;
    }
    let word_len = (size as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; word_len];
    let mut cap = (word_len * std::mem::size_of::<u64>()) as u32;
    let res = unsafe {
        GetExtendedTcpTable(
            Some(buf.as_mut_ptr().cast()),
            &mut cap,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if res != 0 {
        return None;
    }
    let table_ptr = buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
    let count = unsafe { (*table_ptr).dwNumEntries } as usize;
    let header_bytes = std::mem::size_of::<u32>();
    let row_bytes = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    if (cap as usize) < header_bytes + count.saturating_mul(row_bytes) {
        return None;
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count)
    };
    let loopback_net = u32::from_ne_bytes([127, 0, 0, 1]);
    for row in rows {
        let local_port = u16::from_be((row.dwLocalPort & 0xFFFF) as u16);
        let remote_port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
        if row.dwLocalAddr == loopback_net
            && row.dwRemoteAddr == loopback_net
            && local_port == client_port
            && remote_port == server_port
        {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn run_trap_test(trap: &str, ctx: &IpcContext) -> SafeTestResult {
    let data_dir = &ctx.data_dir;
    let shared_config = &ctx.shared_config;
    let safe_test_notify = &ctx.safe_test_notify;
    let flight_recorder = &ctx.flight_recorder;
    let oplock_mon = &ctx.oplock_mon;
    let miner_trap = &ctx.miner_trap;
    let webhook = &ctx.webhook;
    let heuristics = &ctx.heuristics;
    let latest_alert_info = &ctx.latest_alert_info;
    let t0 = Instant::now();

    match trap {
        "flight_recorder" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let len = if let Ok(mut fr) = flight_recorder.lock() {
                if cfg.flight_recorder_enabled {
                    fr.record("trap_test", std::process::id(), "ui_test", "flight_recorder");
                }
                fr.len()
            } else {
                0
            };
            let kb = (len * 192) as f64 / 1024.0;
            SafeTestResult::simple(
                true,
                false,
                t0.elapsed().as_millis() as u64,
                format!(
                    "{} · {len}/{} entries · {kb:.1} KB ring buffer.",
                    if cfg.flight_recorder_enabled { "Active" } else { "Off" },
                    response::FLIGHT_RECORDER_CAP,
                ),
            )
        }
        "bait_wallet" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let wallet_decoys: Vec<String> = decoys::load_manifest_from_dir(data_dir)
                .ok()
                .flatten()
                .map(|m| {
                    m.entries
                        .into_iter()
                        .filter(|e| e.category.starts_with("wallet-"))
                        .map(|e| e.path)
                        .collect()
                })
                .unwrap_or_default();
            let mut present = 0usize;
            let mut sacl_ok = 0usize;
            let mut oplock_ok = 0usize;
            let om_guard = oplock_mon.lock().ok();
            for p_str in &wallet_decoys {
                let p = Path::new(p_str);
                if p.exists() {
                    present += 1;
                    if audit::verify_read_sacl(p).unwrap_or(false) {
                        sacl_ok += 1;
                    }
                    let norm = audit::normalize_win_path(p_str);
                    if om_guard
                        .as_ref()
                        .and_then(|g| g.as_ref())
                        .is_some_and(|om| om.is_watched(&norm))
                    {
                        oplock_ok += 1;
                    }
                }
            }
            drop(om_guard);
            let total = wallet_decoys.len();
            let ok = total > 0 && present == total && sacl_ok == total && oplock_ok == total;
            let elapsed = t0.elapsed().as_millis() as u64;
            SafeTestResult::simple(
                ok,
                false,
                elapsed,
                format!(
                    "Wallet baits {}: {present}/{total} present, {sacl_ok}/{total} SACL, {oplock_ok}/{total} Oplock ({elapsed} ms).",
                    if cfg.wallet_bait_enabled { "armed" } else { "paused" },
                ),
            )
        }
        "canary_tokens" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            if !cfg.canary_tokens_enabled {
                return SafeTestResult::simple(
                    true,
                    false,
                    t0.elapsed().as_millis() as u64,
                    "Canary endpoint test skipped (Canary Tokens toggle is Off; opt-in URL probe only).".to_string(),
                );
            }
            let detail = match cfg.canary_token_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(url) => match response::probe_canary_url_get(url) {
                    Ok((code, ms)) => {
                        format!("Canary endpoint probe OK (test-only HEAD): HTTP {code} in {ms} ms.")
                    }
                    Err(e) => {
                        return SafeTestResult::simple(
                            false,
                            false,
                            t0.elapsed().as_millis() as u64,
                            format!("Canary check failed: {e}"),
                        )
                    }
                },
                None => "No canary URL configured yet — set Canary Endpoint URL in Alerts below and click Save.".to_string(),
            };
            SafeTestResult::simple(true, false, t0.elapsed().as_millis() as u64, detail)
        }
        "instant_freeze" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let mut res = run_safe_test_roundtrip(data_dir, safe_test_notify);
            if res.ok {
                res.detail = format!(
                    "Safe freeze probe verified in {} ms (Oplock {} ms · 4663 {:?} ms) · Tier: {:?} · Instant Freeze: {}.",
                    res.total_ms,
                    res.oplock_ms.unwrap_or(res.total_ms),
                    res.evt4663_ms,
                    cfg.protection_tier,
                    if cfg.instant_freeze_enabled { "On" } else { "Off" }
                );
            }
            res
        }
        "clipboard_bait" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let probes = [
                (
                    "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                    "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
                ),
                (
                    "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
                    "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV",
                ),
                (
                    "7EcDhSYGxXyscszYEp35KHN8vvw3svAuLKTzXwCFLtV",
                    "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
                ),
                (
                    "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL",
                    "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
                ),
            ];
            let passed = probes
                .iter()
                .filter(|(a, b)| response::detect_clipboard_swap(a, b).is_some())
                .count();
            let ok = passed == probes.len();
            let tray_connected = ctx.alert_hub.client_connected.load(Ordering::Acquire);
            if ok {
                if let Ok(mut fr) = flight_recorder.lock() {
                    fr.record(
                        "clipboard_test",
                        std::process::id(),
                        "synthetic",
                        "5-coin swap check",
                    );
                }
            }
            SafeTestResult::simple(
                ok,
                false,
                t0.elapsed().as_millis() as u64,
                format!(
                    "Verified {passed}/{} swap chains (BTC/ETH/SOL/TRX/XMR) · Session 1 tray listener: {}.",
                    probes.len(),
                    if !cfg.clipboard_bait_enabled {
                        "Off"
                    } else if tray_connected {
                        "Active"
                    } else {
                        "Awaiting Win-Tripwire Tray"
                    }
                ),
            )
        }
        "miner_trap" => {
            let cfg = shared_config
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| response::load_config(data_dir));
            let alerts_path = data_dir.join("alerts.jsonl");
            let addr_res = miner_trap
                .lock()
                .map_err(|_| "Miner trap lock poisoned".to_string())
                .and_then(|mut mt| {
                    mt.start(
                        flight_recorder,
                        Some(alerts_path),
                        Some(shared_config_clone(shared_config)),
                        Some(webhook.clone()),
                        Some(latest_alert_info.clone()),
                        Some(heuristics.clone()),
                        Some(ctx.alert_cascade_tx.clone()),
                    )
                });
            let addr = match addr_res {
                Ok(a) => a,
                Err(e) => {
                    return SafeTestResult::simple(
                        false,
                        false,
                        t0.elapsed().as_millis() as u64,
                        e,
                    )
                }
            };
            let probe_ok = TcpStream::connect(&addr)
                .and_then(|mut s| {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
                    s.write_all(br#"{"id":1,"method":"mining.subscribe","params":[]}"#)?;
                    s.write_all(b"\n")?;
                    let mut reply = String::new();
                    let mut r = BufReader::new(s);
                    let _ = r.read_line(&mut reply);
                    Ok(reply.contains("mining.notify"))
                })
                .unwrap_or(false);
            if !cfg.miner_trap_enabled {
                if let Ok(mut mt) = miner_trap.lock() {
                    mt.stop();
                }
            }
            let ms = t0.elapsed().as_millis() as u64;
            SafeTestResult::simple(
                probe_ok,
                false,
                ms,
                if probe_ok {
                    format!("Stratum loopback trap verified on {addr} in {ms} ms (mining.subscribe -> mining.notify).")
                } else {
                    format!("Stratum loopback probe on {addr} failed.")
                },
            )
        }
        _ => SafeTestResult::simple(false, false, 0, format!("Unknown trap test: {trap}")),
    }
}

fn shared_config_clone(shared: &RwLock<AgentConfig>) -> Arc<RwLock<AgentConfig>> {
    let snap = shared.read().map(|g| g.clone()).unwrap_or_default();
    Arc::new(RwLock::new(snap))
}

fn username_from_users_path(path: &Path) -> Option<String> {
    let mut comps = path.components();
    while let Some(c) = comps.next() {
        if let std::path::Component::Normal(seg) = c {
            if seg.to_string_lossy().eq_ignore_ascii_case("Users") {
                if let Some(std::path::Component::Normal(user_seg)) = comps.next() {
                    let user = user_seg.to_string_lossy().trim().to_string();
                    if decoys::is_usable_interactive_user(&user) {
                        return Some(user);
                    }
                }
            }
        }
    }
    None
}

fn resolve_interactive_identity_with(
    console_user: Option<&str>,
    env_user: Option<&str>,
    user_profile: Option<&str>,
    computer_name: Option<&str>,
    data_dir: &Path,
) -> (String, String) {
    let user = console_user
        .map(str::trim)
        .filter(|u| decoys::is_usable_interactive_user(u))
        .map(str::to_string)
        .or_else(|| {
            env_user
                .map(str::trim)
                .filter(|u| decoys::is_usable_interactive_user(u))
                .map(str::to_string)
        })
        .or_else(|| username_from_users_path(data_dir))
        .or_else(|| {
            decoys::load_manifest_from_dir(data_dir)
                .ok()
                .flatten()
                .and_then(|m| {
                    m.entries
                        .iter()
                        .find_map(|d| username_from_users_path(Path::new(&d.path)))
                })
        })
        .or_else(|| {
            user_profile
                .and_then(|p| Path::new(p).file_name())
                .map(|s| s.to_string_lossy().trim().to_string())
                .filter(|u| decoys::is_usable_interactive_user(u))
        })
        .unwrap_or_else(|| "OPERATOR".to_string());

    let host = computer_name
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "WORKSTATION".to_string());

    (user, host)
}

fn resolve_interactive_identity(data_dir: &Path) -> (String, String) {
    let console = decoys::query_active_console_username();
    let env_user = std::env::var("USERNAME").ok();
    let profile = std::env::var("USERPROFILE").ok();
    let host = std::env::var("COMPUTERNAME").ok();
    resolve_interactive_identity_with(
        console.as_deref(),
        env_user.as_deref(),
        profile.as_deref(),
        host.as_deref(),
        data_dir,
    )
}

fn to_wide_nul_str(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn miner_trap_accepts_stratum_loopback_and_records_flight_entry() {
        let fr = Arc::new(Mutex::new(FlightRecorder::default()));
        let mut host = MinerTrapHost::default();
        let addr = host.start(&fr, None, None, None, None, None, None).unwrap();

        let mut stream = TcpStream::connect(&addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
        stream
            .write_all(b"{\"id\":1,\"method\":\"mining.subscribe\",\"params\":[]}\n")
            .unwrap();
        let mut reply = String::new();
        let mut reader = BufReader::new(stream);
        reader.read_line(&mut reply).unwrap();
        assert!(reply.contains("mining.notify"));

        // Allow accept thread to push the flight entry before stopping
        thread::sleep(Duration::from_millis(80));
        host.stop();
        let entries = fr.lock().unwrap().recent(5);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pid, std::process::id());
    }

    #[test]
    fn partial_set_config_preserves_webhook_and_learning_mode() {
        let req: IpcRequest = serde_json::from_str(
            r#"{"op":"set_config","display_theme":"cyberdeck","miner_trap_enabled":true}"#,
        )
        .unwrap();
        let prev = AgentConfig {
            protection_tier: response::ProtectionTier::Balanced,
            webhook_url: Some("https://example.com/hook".to_string()),
            learning_mode_until_unix: Some(1_900_000_000),
            ..Default::default()
        };
        if let IpcRequest::SetConfig {
            protection_tier,
            webhook_url,
            learning_mode_until_unix,
            display_theme,
            display_brightness,
            flight_recorder_enabled,
            wallet_bait_enabled,
            canary_tokens_enabled,
            canary_token_url,
            instant_freeze_enabled,
            clipboard_bait_enabled,
            miner_trap_enabled,
            response_matrix,
            ..
        } = req
        {
            let next = merge_config_patch(
                &prev,
                ConfigPatch {
                    protection_tier,
                    webhook_url,
                    learning_mode_until_unix,
                    display_theme,
                    display_brightness,
                    flight_recorder_enabled,
                    wallet_bait_enabled,
                    canary_tokens_enabled,
                    canary_token_url,
                    instant_freeze_enabled,
                    clipboard_bait_enabled,
                    miner_trap_enabled,
                    response_matrix,
                },
            );
            assert_eq!(next.protection_tier, response::ProtectionTier::Balanced);
            assert_eq!(next.webhook_url.as_deref(), Some("https://example.com/hook"));
            assert_eq!(next.learning_mode_until_unix, Some(1_900_000_000));
            assert_eq!(next.display_theme, "cyberdeck");
            assert!(next.miner_trap_enabled);
        } else {
            panic!("expected SetConfig");
        }
    }

    #[test]
    fn authorize_ipc_enforces_privilege_split_and_blocks_user_downgrades() {
        let cfg = AgentConfig {
            protection_tier: response::ProtectionTier::Strict,
            clipboard_bait_enabled: true,
            miner_trap_enabled: true,
            instant_freeze_enabled: true,
            ..Default::default()
        };
        let admin_tok = "admin_secret_tok";
        let user_tok = "user_scoped_tok";

        let read_req = IpcRequest::Snapshot;
        assert!(authorize_ipc_request(HANDLE::default(), &read_req, &cfg, admin_tok, user_tok).is_ok());

        let safe_test = IpcRequest::SafeTest;
        assert!(authorize_ipc_request(HANDLE::default(), &safe_test, &cfg, admin_tok, user_tok).is_ok());

        let freeze = IpcRequest::FreezeProcess {
            auth_token: Some(user_tok.to_string()),
            alert_id: "id-1".to_string(),
        };
        assert!(authorize_ipc_request(HANDLE::default(), &freeze, &cfg, admin_tok, user_tok).is_ok());

        let kill = IpcRequest::KillProcess {
            auth_token: Some(user_tok.to_string()),
            alert_id: "id-1".to_string(),
        };
        assert!(authorize_ipc_request(HANDLE::default(), &kill, &cfg, admin_tok, user_tok).is_ok());

        let make_set_config = |tier: Option<response::ProtectionTier>,
                               learn: Option<Option<u64>>,
                               clip: Option<bool>| IpcRequest::SetConfig {
            auth_token: Some(user_tok.to_string()),
            protection_tier: tier,
            webhook_url: None,
            learning_mode_until_unix: learn,
            display_theme: None,
            display_brightness: None,
            flight_recorder_enabled: None,
            wallet_bait_enabled: None,
            canary_tokens_enabled: None,
            canary_token_url: None,
            instant_freeze_enabled: None,
            clipboard_bait_enabled: clip,
            miner_trap_enabled: None,
            response_matrix: None,
        };

        for req in [
            IpcRequest::TrustProcess {
                auth_token: Some(user_tok.to_string()),
                exe_path: r"C:\Temp\stealer.exe".to_string(),
                process_name: "stealer.exe".to_string(),
                note: String::new(),
            },
            IpcRequest::RemoveBait {
                auth_token: Some(user_tok.to_string()),
                path: r"C:\Users\alice\.ssh\id_ed25519_backup".to_string(),
            },
            IpcRequest::ReleaseNetwork {
                auth_token: Some(user_tok.to_string()),
                alert_id: None,
            },
            make_set_config(Some(response::ProtectionTier::AlertOnly), None, None),
            make_set_config(None, Some(Some(9_999_999_999)), Some(false)),
        ] {
            let err = authorize_ipc_request(HANDLE::default(), &req, &cfg, admin_tok, user_tok)
                .expect_err("expected user-ipc.token to be rejected for privileged op");
            assert!(err.starts_with("ELEVATION_REQUIRED:"), "got: {err}");
        }

        let admin_remove = IpcRequest::RemoveBait {
            auth_token: Some(admin_tok.to_string()),
            path: r"C:\Users\alice\.ssh\id_ed25519_backup".to_string(),
        };
        assert!(authorize_ipc_request(HANDLE::default(), &admin_remove, &cfg, admin_tok, user_tok).is_ok());

        let wrong_req = IpcRequest::RemoveBait {
            auth_token: Some("wrong_token".to_string()),
            path: r"C:\Users\alice\.ssh\id_ed25519_backup".to_string(),
        };
        assert!(authorize_ipc_request(HANDLE::default(), &wrong_req, &cfg, admin_tok, user_tok).is_err());

        // Tier upgrade from AlertOnly -> Strict is allowed via user-ipc.token
        let alert_cfg = AgentConfig::default();
        let upgrade_req = make_set_config(Some(response::ProtectionTier::Strict), None, None);
        assert!(authorize_ipc_request(HANDLE::default(), &upgrade_req, &alert_cfg, admin_tok, user_tok).is_ok());
    }

    #[test]
    fn overlapped_pipe_client_timeout_returns_cleanly_without_thread_leak() {
        let pipe_str = format!(r"\\.\pipe\win-tripwire-timeout-test-{}", std::process::id());
        let pipe_wide = to_wide_nul_str(&pipe_str);
        let h_srv = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_wide.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(!h_srv.is_invalid());
        let hold_stop = Arc::new(AtomicBool::new(false));
        let hs_clone = hold_stop.clone();
        let srv_raw = h_srv.0 as isize;
        let srv_thread = thread::spawn(move || {
            let p = HANDLE(srv_raw as *mut core::ffi::c_void);
            let _ = unsafe { ConnectNamedPipe(p, None) };
            while !hs_clone.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(20));
            }
            unsafe {
                let _ = DisconnectNamedPipe(p);
                let _ = CloseHandle(p);
            }
        });
        thread::sleep(Duration::from_millis(30));
        let t0 = Instant::now();
        let res = read_write_pipe_overlapped_client(
            PCWSTR(pipe_wide.as_ptr()),
            &pipe_str,
            Some(b"{\"op\":\"snapshot\"}\n"),
            180,
        );
        let elapsed = t0.elapsed();
        assert!(res.is_err());
        assert!(elapsed < Duration::from_millis(1200), "timeout took {:?}", elapsed);
        hold_stop.store(true, Ordering::Release);
        let _ = srv_thread.join();
    }

    #[test]
    fn degraded_when_active_watches_zero() {
        let missing_dir = std::env::temp_dir().join("win_tripwire_nonexistent_state_dir");
        let st = compute_live_status(&missing_dir, false, 0, None);
        assert_eq!(st.overall, "DEGRADED");
        assert_eq!(st.active_watch_count, 0);
    }

    #[test]
    fn resolve_interactive_identity_never_returns_system_or_hardcodes() {
        let fake_data = Path::new(r"C:\Users\DemoOperator\AppData\Local\WinTripwire");
        let (u1, h1) = resolve_interactive_identity_with(
            None,
            Some("SYSTEM"),
            Some(r"C:\WINDOWS\system32\config\systemprofile"),
            None,
            fake_data,
        );
        assert_eq!(u1, "DemoOperator");
        assert_eq!(h1, "WORKSTATION");
        assert!(!u1.eq_ignore_ascii_case("SYSTEM"));

        let (u2, h2) = resolve_interactive_identity_with(
            Some("ActiveConsoleUser"),
            Some("WORKSTATION$"),
            None,
            Some("CORP-LAPTOP-01"),
            Path::new(r"C:\ProgramData\WinTripwire"),
        );
        assert_eq!(u2, "ActiveConsoleUser");
        assert_eq!(h2, "CORP-LAPTOP-01");

        // Ensure runtime UI/host files never contain hardcoded user/host placeholder strings.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        let checked_files = [
            "ui/src/app.js",
            "ui/src/scene.js",
            "ui/server.js",
            "app/src-tauri/src/lib.rs",
        ];
        for rel in checked_files {
            let body = fs::read_to_string(repo_root.join(rel)).unwrap();
            assert!(
                !body.contains("CYBERDECK"),
                "{rel} must not contain hardcoded CYBERDECK host string"
            );
            assert!(
                !body.contains("USER // SYSTEM"),
                "{rel} must not contain hardcoded SYSTEM user string"
            );
        }
    }

    #[test]
    fn get_status_health_payload_has_empty_issues_when_all_layers_active() {
        let status = compute_live_status_from_probe(HealthProbeInput::complete_for_test());
        assert!(status.health_issues.is_empty(), "expected empty health_issues, got {:?}", status.health_issues);
        assert_eq!(status.overall, "ARMED");
        assert!(status.service_running);
        assert!(status.audit_filesystem_enabled);
        assert!(status.manifest_present);
        assert_eq!(status.sacls_verified, 12);
        assert_eq!(status.sacls_total, 12);
        assert_eq!(status.oplock_armed, 12);
        assert!(status.evt_subscribe_active);

        let resp = IpcResponse::GetStatus {
            ok: true,
            status: status.clone(),
            health_breakdown: HealthBreakdown {
                file_auditing: status.audit_filesystem_enabled,
                flight_recorder: true,
                kernel_guard: status.evt_subscribe_active,
                baits: true,
            },
        };
        let wire = serde_json::to_value(&resp).unwrap();
        assert_eq!(wire.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(wire.get("service_running").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(wire.get("audit_filesystem_enabled").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(wire.get("manifest_present").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(wire.get("sacls_verified").and_then(|v| v.as_u64()), Some(12));
        assert_eq!(wire.get("sacls_total").and_then(|v| v.as_u64()), Some(12));
        assert_eq!(wire.get("oplock_armed").and_then(|v| v.as_u64()), Some(12));
        assert_eq!(wire.get("evt_subscribe_active").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            wire.get("health_issues").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(0)
        );
    }

    #[test]
    fn get_status_requires_token_or_admin_and_extracts_scm_exe_path() {
        let cfg = AgentConfig::default();
        let req_user: IpcRequest = serde_json::from_str(
            r#"{"op":"get_status","auth_token":"user_scoped_tok"}"#,
        )
        .unwrap();
        assert!(authorize_ipc_request(HANDLE::default(), &req_user, &cfg, "admin_tok", "user_scoped_tok").is_ok());

        let req_admin: IpcRequest = serde_json::from_str(
            r#"{"op":"get_status","auth_token":"admin_tok"}"#,
        )
        .unwrap();
        assert!(authorize_ipc_request(HANDLE::default(), &req_admin, &cfg, "admin_tok", "user_scoped_tok").is_ok());

        for bad_json in [
            r#"{"op":"get_status"}"#,
            r#"{"op":"get_status","auth_token":""}"#,
            r#"{"op":"get_status","auth_token":"bogus_tok"}"#,
        ] {
            let req_bad: IpcRequest = serde_json::from_str(bad_json).unwrap();
            assert!(
                authorize_ipc_request(HANDLE::default(), &req_bad, &cfg, "admin_tok", "user_scoped_tok").is_err(),
                "expected rejection for {bad_json}"
            );
        }

        let parsed = extract_exe_path_from_service_cmd(
            r#""C:\Program Files\Win-Tripwire\bin\tripwire-agent.exe" service --data-dir "C:\ProgramData\win-tripwire""#,
        );
        assert_eq!(
            parsed.as_deref(),
            Some(Path::new(r"C:\Program Files\Win-Tripwire\bin\tripwire-agent.exe"))
        );
    }

    #[test]
    fn overlapped_pipe_client_reads_multi_chunk_response_cleanly() {
        let pipe_str = format!(r"\\.\pipe\win-tripwire-chunked-test-{}", std::process::id());
        let pipe_wide = to_wide_nul_str(&pipe_str);
        let h_srv = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_wide.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                None,
            )
        };
        assert!(!h_srv.is_invalid());
        let srv_raw = h_srv.0 as isize;
        let big_detail = "X".repeat(12_000);
        let expected_detail = big_detail.clone();
        let srv_thread = thread::spawn(move || {
            let p = HANDLE(srv_raw as *mut core::ffi::c_void);
            let _ = unsafe { ConnectNamedPipe(p, None) };
            let mut buf = [0u8; 256];
            let mut read_n = 0u32;
            let _ = unsafe { ReadFile(p, Some(&mut buf), Some(&mut read_n), None) };
            let reply = format!(r#"{{"ok":true,"detail":"{big_detail}"}}"#) + "\n";
            let mut written = 0u32;
            let _ = unsafe { WriteFile(p, Some(reply.as_bytes()), Some(&mut written), None) };
            let _ = unsafe { windows::Win32::Storage::FileSystem::FlushFileBuffers(p) };
            unsafe {
                let _ = DisconnectNamedPipe(p);
                let _ = CloseHandle(p);
            }
        });
        thread::sleep(Duration::from_millis(30));
        let raw = read_write_pipe_overlapped_client(
            PCWSTR(pipe_wide.as_ptr()),
            &pipe_str,
            Some(b"{\"op\":\"get_status\"}\n"),
            1500,
        )
        .expect("chunked overlapped pipe response should succeed");
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(parsed.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            parsed.get("detail").and_then(|v| v.as_str()),
            Some(expected_detail.as_str())
        );
        let _ = srv_thread.join();
    }

    #[test]
    fn overlapped_connect_survives_aborted_clients_and_serves_next_request() {
        let pipe_str = format!(r"\\.\pipe\win-tripwire-abort-survive-{}", std::process::id());
        let pipe_wide = to_wide_nul_str(&pipe_str);
        let h_srv = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_wide.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                None,
            )
        };
        assert!(!h_srv.is_invalid());
        let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.unwrap();
        let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv_raw = h_srv.0 as isize;
        let io_raw = io_event.0 as isize;
        let stop_raw = stop_event.0 as isize;

        let srv_thread = thread::spawn(move || {
            let p = HANDLE(srv_raw as *mut core::ffi::c_void);
            let io = HANDLE(io_raw as *mut core::ffi::c_void);
            let st = HANDLE(stop_raw as *mut core::ffi::c_void);
            let mut served = 0u32;
            while overlapped_connect(p, io, st, &stop_srv) {
                if read_ipc_request_overlapped(p, io, st).is_ok() {
                    let _ = write_pipe_overlapped(p, io, st, b"{\"ok\":true}\n");
                    wait_for_client_drain_or_disconnect(p, io, st, 250);
                    served += 1;
                }
                unsafe {
                    let _ = DisconnectNamedPipe(p);
                }
                if served >= 1 {
                    break;
                }
            }
            unsafe {
                let _ = CloseHandle(p);
            }
            served
        });

        thread::sleep(Duration::from_millis(30));
        // Hammer 5 immediate connect-and-drop aborts before a real request.
        for _ in 0..5 {
            if let Ok(h) = unsafe {
                CreateFileW(
                    PCWSTR(pipe_wide.as_ptr()),
                    FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL,
                    None,
                )
            } {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
        let raw = read_write_pipe_overlapped_client(
            PCWSTR(pipe_wide.as_ptr()),
            &pipe_str,
            Some(b"{\"op\":\"get_status\"}\n"),
            1500,
        )
        .expect("pipe worker must stay alive after aborted connections");
        assert!(String::from_utf8_lossy(&raw).contains("\"ok\":true"));
        stop.store(true, Ordering::Release);
        unsafe {
            let _ = SetEvent(stop_event);
        }
        assert_eq!(srv_thread.join().unwrap(), 1);
        unsafe {
            let _ = CloseHandle(io_event);
            let _ = CloseHandle(stop_event);
        }
    }

    static LIVE_STATUS_CACHE_TEST_GUARD: OnceLock<Mutex<()>> = OnceLock::new();

    #[test]
    fn cached_live_status_returns_stale_immediately_without_blocking_ipc() {
        let _cache_guard = LIVE_STATUS_CACHE_TEST_GUARD
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let lock = LIVE_STATUS_CACHE.get_or_init(|| Mutex::new(None));
        let mut stale = compute_live_status_from_probe(HealthProbeInput {
            monitor_pid: Some(std::process::id()),
            ..HealthProbeInput::complete_for_test()
        });
        stale.detail = "cached-marker".to_string();
        if let Ok(mut g) = lock.lock() {
            *g = Some((Instant::now() - Duration::from_secs(60), stale));
        }
        let non_existent = PathBuf::from(format!(r"C:\__wtw_stale_test_{}", std::process::id()));
        let t0 = Instant::now();
        let got = compute_live_status_cached(&non_existent, true, 12, Some(std::process::id()), false);
        let elapsed = t0.elapsed();
        assert_eq!(got.detail, "cached-marker");
        assert!(elapsed < Duration::from_millis(100), "stale hit took {:?}", elapsed);
        thread::sleep(Duration::from_millis(20));
        invalidate_live_status_cache();
    }

    #[test]
    fn health_status_degrades_on_partial_oplock_arming_and_dropped_events() {
        let partial = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 9,
            sacls_total: 9,
            oplock_armed: 5,
            ..HealthProbeInput::complete_for_test()
        });
        assert_eq!(partial.overall, "DEGRADED");
        assert!(partial.health_issues.iter().any(|i| i.contains("incomplete (5/9)")));

        let dropped = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 9,
            sacls_total: 9,
            oplock_armed: 9,
            dropped_events_count: 3,
            ..HealthProbeInput::complete_for_test()
        });
        assert_eq!(dropped.overall, "DEGRADED");
        assert!(dropped.health_issues.iter().any(|i| i.contains("dropped 3 event(s)")));
    }

    #[test]
    fn live_status_exposes_oplock_missing_paths_and_corrupt_state_errors() {
        let missing = vec![r"C:\Users\alice\bait.txt (FSCTL_REQUEST_OPLOCK failed)".to_string()];
        let st = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 9,
            sacls_total: 9,
            oplock_armed: 8,
            oplock_missing_paths: missing.clone(),
            state_errors: vec!["Corrupt freeze state frozen_state.json: EOF".to_string()],
            ..HealthProbeInput::complete_for_test()
        });
        assert_eq!(st.overall, "DEGRADED");
        assert_eq!(st.oplock_expected_count, 9);
        assert_eq!(st.oplock_armed, 8);
        assert_eq!(st.oplock_missing_paths, missing);
        assert!(st.health_issues.iter().any(|i| i.contains("1 oplock bait(s) failed")));
        assert!(st.health_issues.iter().any(|i| i.contains("Corrupt freeze state")));

        // Zero armed baits vs single armed bait on 9-bait setup must both stay DEGRADED.
        let zero = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 9,
            sacls_total: 9,
            oplock_armed: 0,
            ..HealthProbeInput::complete_for_test()
        });
        assert_eq!(zero.overall, "DEGRADED");
        assert!(zero.health_issues.iter().any(|i| i.contains("not armed")));

        let single = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 9,
            sacls_total: 9,
            oplock_armed: 1,
            ..HealthProbeInput::complete_for_test()
        });
        assert_eq!(single.overall, "DEGRADED");
        assert!(single.health_issues.iter().any(|i| i.contains("incomplete (1/9)")));
    }

    #[test]
    fn cached_live_status_preserves_oplock_missing_paths() {
        let _cache_guard = LIVE_STATUS_CACHE_TEST_GUARD
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let missing = vec![r"C:\Users\a\missing.ldb (CreateFileW failed)".to_string()];
        let lock = LIVE_STATUS_CACHE.get_or_init(|| Mutex::new(None));
        let cached_val = compute_live_status_from_probe(HealthProbeInput {
            sacls_verified: 12,
            sacls_total: 12,
            oplock_armed: 11,
            oplock_missing_paths: missing.clone(),
            monitor_pid: Some(std::process::id()),
            ..HealthProbeInput::complete_for_test()
        });
        if let Ok(mut g) = lock.lock() {
            *g = Some((Instant::now(), cached_val));
        }
        let non_existent = PathBuf::from(format!(r"C:\__wtw_oplock_cache_{}", std::process::id()));
        let got = compute_live_status_cached_with_errors(
            &non_existent,
            true,
            11,
            missing.clone(),
            Some(std::process::id()),
            false,
        );
        assert_eq!(got.overall, "DEGRADED");
        assert_eq!(got.oplock_expected_count, 12);
        assert_eq!(got.oplock_armed, 11);
        assert_eq!(got.oplock_missing_paths, missing);
        invalidate_live_status_cache();
    }

    #[test]
    fn stop_reason_clean_vs_shutdown_policy_is_distinct() {
        assert!(should_release_owned_containment_on_exit(ServiceStopReason::CleanStop));
        assert!(!should_release_owned_containment_on_exit(ServiceStopReason::Shutdown));
        assert!(!should_release_owned_containment_on_exit(ServiceStopReason::Unknown));
    }

    #[test]
    fn console_ctrl_event_stop_reason_mapping_is_conservative() {
        assert_eq!(
            stop_reason_for_console_ctrl(CTRL_C_EVENT),
            ServiceStopReason::CleanStop
        );
        assert!(should_release_owned_containment_on_exit(
            stop_reason_for_console_ctrl(CTRL_C_EVENT)
        ));

        for (name, ev, expected) in [
            ("CTRL_SHUTDOWN_EVENT", CTRL_SHUTDOWN_EVENT, ServiceStopReason::Shutdown),
            ("CTRL_CLOSE_EVENT", CTRL_CLOSE_EVENT, ServiceStopReason::Unknown),
            ("CTRL_LOGOFF_EVENT", CTRL_LOGOFF_EVENT, ServiceStopReason::Unknown),
            ("CTRL_BREAK_EVENT", CTRL_BREAK_EVENT, ServiceStopReason::Unknown),
            ("UNKNOWN_EVENT", 0x9999, ServiceStopReason::Unknown),
        ] {
            let reason = stop_reason_for_console_ctrl(ev);
            assert_eq!(reason, expected, "unexpected reason for {name}");
            assert!(
                !should_release_owned_containment_on_exit(reason),
                "{name} must preserve containment"
            );
        }
    }

    #[test]
    fn pre_ack_freeze_fails_closed_when_provisional_persistence_fails() {
        let mut suspend_called = false;
        let mut finalize_called = false;
        let res = run_pre_ack_durable_freeze_with(
            || Err("disk full".to_string()),
            || {
                suspend_called = true;
                panic!("suspend must never run when begin_provisional_freeze fails");
            },
            |_op, _r| {
                finalize_called = true;
                Ok(())
            },
        );
        assert_eq!(res.unwrap_err(), "disk full");
        assert!(!suspend_called);
        assert!(!finalize_called);
    }

    #[test]
    fn service_binary_path_quotes_unified_exe_and_data_dir() {
        let exe = Path::new(r"C:\Program Files\Win-Tripwire\Win-TripWire.exe");
        let dd = Path::new(r"C:\ProgramData\win-tripwire");
        assert_eq!(
            format_service_binary_path(exe, dd),
            r#""C:\Program Files\Win-Tripwire\Win-TripWire.exe" service --data-dir "C:\ProgramData\win-tripwire""#
        );
    }

    #[test]
    fn scm_failure_actions_bound_restarts_against_crash_loops() {
        let actions = build_scm_failure_actions();
        assert_eq!(actions[0].Type, SC_ACTION_RESTART);
        assert_eq!(actions[0].Delay, 5_000);
        assert_eq!(actions[1].Type, SC_ACTION_RESTART);
        assert_eq!(actions[1].Delay, 15_000);
        assert_eq!(actions[2].Type, SC_ACTION_NONE);
    }

    #[test]
    fn kill_outcome_metadata_never_maps_exited_or_partial_to_killed() {
        let mk = |state: response::KillOutcomeState| response::KillVerificationReport {
            state,
            root_pid: 1234,
            root_create_time_ticks: Some(100),
            root_exe_path: Some(r"C:\temp\a.exe".to_string()),
            root_exit_code: Some(1),
            kill_latency_ms: 10,
            total_targets: 2,
            killed_count: 1,
            surviving_count: 1,
            entries: Vec::new(),
            respawn_pid: None,
            respawn_latency_ms: None,
            verified_at_unix: 0,
        };
        assert_eq!(
            kill_outcome_metadata(&mk(response::KillOutcomeState::VerifiedTerminated)).0,
            "killed"
        );
        assert_eq!(
            kill_outcome_metadata(&mk(response::KillOutcomeState::ExitedBeforeKill)).0,
            "exited_before_kill"
        );
        assert_eq!(
            kill_outcome_metadata(&mk(response::KillOutcomeState::PartialKill)).0,
            "partial_kill"
        );
        assert_eq!(
            kill_outcome_metadata(&mk(response::KillOutcomeState::KillFailed)).0,
            "kill_failed"
        );
        assert_eq!(
            kill_outcome_metadata(&mk(response::KillOutcomeState::RespawnDetected)).0,
            "respawn_detected"
        );
    }

    #[test]
    fn find_respawned_pid_by_exe_excludes_baseline_and_self() {
        use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        let my_pid = std::process::id();
        let temp_dir = std::env::temp_dir().join(format!("wtw_p4b_find_respawn_{my_pid}"));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).expect("create temp dir");
        let sim_exe = temp_dir.join(format!("wtw_find_respawn_sim_{my_pid}.exe"));
        fs::copy(r"C:\Windows\System32\cmd.exe", &sim_exe).expect("copy cmd.exe");

        let mut child = std::process::Command::new(&sim_exe)
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn isolated sim child");
        let pid = child.id();
        thread::sleep(Duration::from_millis(100));
        let exe_norm = unsafe {
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
                .ok()
                .and_then(|h| {
                    let p = attribution::query_handle_exe_path(h);
                    let _ = CloseHandle(h);
                    p
                })
        }
        .map(|s| s.trim().to_ascii_lowercase());

        let (found_when_included, found_when_excluded) = if let Some(ref norm) = exe_norm {
            let mut exclude = snapshot_all_pids();
            exclude.remove(&pid);
            let a = find_respawned_pid_by_exe(norm, &exclude);
            exclude.insert(pid);
            let b = find_respawned_pid_by_exe(norm, &exclude);
            (a, b)
        } else {
            (None, None)
        };

        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_dir_all(&temp_dir);

        assert!(exe_norm.is_some(), "failed to query isolated child exe path");
        assert_eq!(found_when_included, Some(pid));
        assert_eq!(found_when_excluded, None);
    }

    #[test]
    fn adversarial_respawn_watcher_updates_jsonl_on_relaunch() {
        let my_pid = std::process::id();
        let temp_dir = std::env::temp_dir().join(format!("wtw_p4_respawn_{my_pid}"));
        let _ = fs::remove_dir_all(&temp_dir);
        fs::create_dir_all(&temp_dir).expect("create temp dir");

        let sim_exe = temp_dir.join(format!("wtw_respawn_sim_{my_pid}.exe"));
        fs::copy(r"C:\Windows\System32\cmd.exe", &sim_exe).expect("copy cmd.exe");
        let sim_exe_str = sim_exe.to_string_lossy().to_string();

        let alerts_path = temp_dir.join("alerts.jsonl");
        let alert = AlertRecord {
            alert_id: "p4-respawn-test-1".to_string(),
            verdict: "killed".to_string(),
            kill_report: Some(response::KillVerificationReport {
                state: response::KillOutcomeState::VerifiedTerminated,
                root_pid: 999991,
                root_create_time_ticks: None,
                root_exe_path: Some(sim_exe_str.clone()),
                root_exit_code: Some(1),
                kill_latency_ms: 15,
                total_targets: 1,
                killed_count: 1,
                surviving_count: 0,
                entries: Vec::new(),
                respawn_pid: None,
                respawn_latency_ms: None,
                verified_at_unix: now_unix_secs(),
            }),
            ..Default::default()
        };
        let line = serde_json::to_string(&alert).expect("serialize alert");
        fs::write(&alerts_path, format!("{line}\n")).expect("write alerts.jsonl");

        let baseline_pids = snapshot_all_pids();
        let fr = Arc::new(Mutex::new(FlightRecorder::default()));
        spawn_post_kill_respawn_watcher(
            alerts_path.clone(),
            temp_dir.clone(),
            "p4-respawn-test-1".to_string(),
            999991,
            sim_exe_str,
            baseline_pids,
            fr,
        );

        thread::sleep(Duration::from_millis(250));
        let mut child = std::process::Command::new(&sim_exe)
            .args(["/C", "ping -n 15 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn simulated respawn exe");
        let respawned_pid = child.id();

        let deadline = Instant::now() + Duration::from_millis(3500);
        let mut updated: Option<AlertRecord> = None;
        while Instant::now() < deadline {
            if let Ok(content) = fs::read_to_string(&alerts_path) {
                if let Some(first_line) = content.lines().find(|l| !l.trim().is_empty()) {
                    if let Ok(parsed) = serde_json::from_str::<AlertRecord>(first_line) {
                        if parsed.verdict == "respawn_detected" {
                            updated = Some(parsed);
                            break;
                        }
                    }
                }
            }
            thread::sleep(Duration::from_millis(150));
        }

        let _ = child.kill();
        let _ = child.wait();
        thread::sleep(Duration::from_millis(50));
        let _ = fs::remove_dir_all(&temp_dir);

        let updated = updated.expect("expected alerts.jsonl verdict to transition to respawn_detected");
        assert_eq!(updated.verdict, "respawn_detected");
        let rep = updated.kill_report.expect("kill_report present");
        assert_eq!(rep.state, response::KillOutcomeState::RespawnDetected);
        assert_eq!(rep.respawn_pid, Some(respawned_pid));
        assert!(rep.respawn_latency_ms.is_some());
    }
}
