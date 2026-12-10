use serde_json::{json, Map, Value};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent, WebviewWindowBuilder, WindowEvent};
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
};
use windows_core::Interface;

struct PendingAlertState(Mutex<Option<Value>>);

static RAM_CACHE: OnceLock<Mutex<(u32, Instant, u64)>> = OnceLock::new();
static ALERT_WAV_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
static PLAY_SOUND_FN: OnceLock<Option<PlaySoundWFn>> = OnceLock::new();
static ALERT_SOUND_MUTED: OnceLock<AtomicBool> = OnceLock::new();

type PlaySoundWFn = unsafe extern "system" fn(*const u8, isize, u32) -> i32;

const IPC_PIPE: &str = r"\\.\pipe\win-tripwire-ipc";
const STATUS_PIPE: &str = r"\\.\pipe\win-tripwire-status";
const ALERTS_PIPE: &str = r"\\.\pipe\win-tripwire-alerts";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn program_data_dir() -> PathBuf {
    let base = env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("win-tripwire")
}

fn system32_exe(name: &str) -> PathBuf {
    let sys_root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let full = sys_root.join("System32").join(name);
    if full.is_file() {
        full
    } else {
        PathBuf::from(name)
    }
}

fn read_ipc_token() -> Option<String> {
    let dir = program_data_dir();
    for name in ["user-ipc.token", "ipc.token"] {
        let p = dir.join(name);
        if let Ok(raw) = fs::read_to_string(&p) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn open_pipe_with_retry(pipe_path: &str, write_access: bool, timeout_ms: u64) -> Result<std::fs::File, String> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let mut opts = OpenOptions::new();
        opts.read(true);
        if write_access {
            opts.write(true);
        }
        match opts.open(pipe_path) {
            Ok(f) => return Ok(f),
            Err(e) => {
                let code = e.raw_os_error().unwrap_or_default();
                if (code == 231 || code == 2) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(25));
                    continue;
                }
                return Err(format!("Failed opening {pipe_path}: {e}"));
            }
        }
    }
}

fn send_pipe_request(pipe_path: &str, payload: Option<&Value>, timeout_ms: u64) -> Result<Value, String> {
    let mut pipe = open_pipe_with_retry(pipe_path, payload.is_some(), timeout_ms)?;
    if let Some(req) = payload {
        let mut wire = serde_json::to_vec(req)
            .map_err(|e| format!("Failed serializing IPC request: {e}"))?;
        wire.push(b'\n');
        pipe.write_all(&wire)
            .and_then(|()| pipe.flush())
            .map_err(|e| format!("Failed writing IPC request: {e}"))?;
        let mut reader = BufReader::new(pipe);
        let mut line = String::new();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|e| format!("Failed reading IPC reply: {e}"))?;
        if bytes == 0 || line.trim().is_empty() {
            return Err("Empty IPC response from WinTripwire service".to_string());
        }
        serde_json::from_str::<Value>(line.trim())
            .map_err(|e| format!("Malformed IPC JSON: {e}"))
    } else {
        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 512];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => raw.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.raw_os_error(), Some(109 | 233)) => break,
                Err(e) => return Err(format!("Status pipe read error: {e}")),
            }
        }
        serde_json::from_slice::<Value>(&raw)
            .map_err(|e| format!("Malformed status JSON: {e}"))
    }
}

fn resolve_agent_exe() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("bin").join("tripwire-agent.exe"));
            candidates.push(dir.join("tripwire-agent.exe"));
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join("bin").join("tripwire-agent.exe"));
                if let Some(gp) = parent.parent() {
                    candidates.push(gp.join("bin").join("tripwire-agent.exe"));
                    if let Some(ggp) = gp.parent() {
                        candidates.push(ggp.join("bin").join("tripwire-agent.exe"));
                    }
                }
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        candidates.push(cwd.join("bin").join("tripwire-agent.exe"));
        candidates.push(cwd.join("agent").join("target").join("release").join("tripwire-agent.exe"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn host_identity() -> (String, String) {
    let profile_user = env::var("USERPROFILE")
        .ok()
        .and_then(|p| Path::new(&p).file_name().map(|n| n.to_string_lossy().into_owned()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("SYSTEM") && !s.ends_with('$'));
    let user = env::var("USERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("SYSTEM") && !s.ends_with('$'))
        .or(profile_user)
        .unwrap_or_else(|| "OPERATOR".to_string());
    let host = env::var("COMPUTERNAME")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "WORKSTATION".to_string());
    (user, host)
}

fn default_target_decoys() -> Vec<Value> {
    let (user, _) = host_identity();
    let profile = env::var("USERPROFILE").unwrap_or_else(|_| format!(r"C:\Users\{user}"));
    let appdata = env::var("APPDATA").unwrap_or_else(|_| format!(r"{profile}\AppData\Roaming"));
    let local_appdata = env::var("LOCALAPPDATA").unwrap_or_else(|_| format!(r"{profile}\AppData\Local"));
    let specs = [
        (format!(r"{local_appdata}\Google\Chrome\User Data\Profile 0\Login Data"), "browser-chrome", "Chrome profile"),
        (format!(r"{local_appdata}\Microsoft\Edge\User Data\Profile 0\Login Data"), "browser-edge", "Edge profile"),
        (format!(r"{local_appdata}\BraveSoftware\Brave-Browser\User Data\Profile 0\Login Data"), "browser-brave", "Brave profile"),
        (format!(r"{appdata}\discord\Local Storage\leveldb\000001.ldb"), "discord-token", "Discord token"),
        (format!(r"{local_appdata}\WinTripwireBaits\Steam\loginusers.vdf"), "steam-session", "Steam session"),
        (format!(r"{local_appdata}\EpicGamesLauncher\Saved\Config\Windows\GameUserSettings.ini"), "epic-session", "Epic Games"),
        (format!(r"{profile}\Documents\Passwords.txt"), "social-passwords", "Social logins"),
        (format!(r"{appdata}\Telegram Desktop\tdata\key_datas"), "telegram-session", "Telegram tdata"),
        (format!(r"{local_appdata}\Roblox\LocalStorage\robloxcookies.dat"), "roblox-cookie", "Roblox session"),
        (format!(r"{profile}\.ssh\id_ed25519"), "ssh-key", "SSH private key"),
        (format!(r"{profile}\.aws\credentials"), "cloud-creds", "AWS credentials"),
        (format!(r"{profile}\Documents\.env.backup"), "env-secrets", "Production .env"),
        (format!(r"{profile}\Documents\wallet-recovery-backup.txt"), "wallet-notes", "Wallet recovery"),
        (format!(r"{appdata}\Exodus\exodus.wallet\seed.seco"), "wallet-exodus", "Exodus wallet"),
        (format!(r"{appdata}\Electrum\wallets\default_wallet"), "wallet-electrum", "Electrum wallet"),
        (format!(r"{appdata}\Atomic\Local Storage\leveldb\000003.ldb"), "wallet-atomic", "Atomic wallet"),
    ];
    specs
        .into_iter()
        .map(|(file_path, category, display_label)| {
            let exists_on_disk = Path::new(&file_path).is_file();
            let dir_path = Path::new(&file_path)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            json!({
                "path": file_path,
                "dir_path": dir_path,
                "file_path": file_path,
                "category": category,
                "display_label": display_label,
                "armed": exists_on_disk,
                "planted": exists_on_disk,
                "touch_count": 0,
                "file_count": 1
            })
        })
        .collect()
}

fn empty_calendar_series() -> (Vec<Value>, Vec<Value>) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut daily_30d = Vec::with_capacity(30);
    for i in (0..30u64).rev() {
        let day = format_utc_date(now_secs.saturating_sub(i * 86_400));
        daily_30d.push(json!({ "date": day, "harmless": 0, "caught": 0 }));
    }
    let mut heatmap_12w = Vec::with_capacity(84);
    for i in (0..84u64).rev() {
        let day = format_utc_date(now_secs.saturating_sub(i * 86_400));
        heatmap_12w.push(json!({ "date": day, "caught": 0, "trusted": 0, "notice": 0, "harmless": 0 }));
    }
    (daily_30d, heatmap_12w)
}

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCounters {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
}

fn query_pid_working_set_bytes(pid: u32) -> u64 {
    if pid == 0 {
        return 0;
    }
    let cache = RAM_CACHE.get_or_init(|| Mutex::new((0, Instant::now() - Duration::from_secs(10), 0)));
    if let Ok(g) = cache.lock() {
        if g.0 == pid && g.1.elapsed() < Duration::from_secs(3) {
            return g.2;
        }
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let hproc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let ws = if hproc != 0 {
        let mut pmc = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            ..Default::default()
        };
        let ok = unsafe { K32GetProcessMemoryInfo(hproc, &mut pmc, pmc.cb) != 0 };
        unsafe {
            let _ = CloseHandle(hproc);
        }
        if ok {
            pmc.working_set_size as u64
        } else {
            0
        }
    } else {
        0
    };
    if ws > 0 {
        if let Ok(mut g) = cache.lock() {
            *g = (pid, Instant::now(), ws);
        }
    }
    ws
}
fn format_utc_date(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

fn offline_status_fallback() -> Value {
    if let Some(exe) = resolve_agent_exe() {
        if let Ok(out) = Command::new(exe)
            .args(["status", "--json"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&out.stdout) {
                return parsed;
            }
        }
    }
    json!({
        "overall": "DEGRADED",
        "auditpol_file_system_success": false,
        "sacl_verified_count": 0,
        "sacl_expected_count": 0,
        "sacl_missing_paths": [],
        "evt_subscribe_active": false,
        "oplock_active_count": 0,
        "active_watch_count": 0,
        "monitor_pid": null,
        "detail": "WinTripwire service is not running (run `tripwire init` as Administrator).",
        "latest_alert_id": null,
        "latest_alert_at_unix": 0
    })
}

fn default_config_value() -> Value {
    let defaults = json!({
        "protection_tier": "alert_only",
        "webhook_url": null,
        "learning_mode_until_unix": null,
        "display_theme": "normal",
        "display_brightness": "balanced",
        "flight_recorder_enabled": true,
        "wallet_bait_enabled": true,
        "canary_tokens_enabled": false,
        "canary_token_url": null,
        "instant_freeze_enabled": false,
        "clipboard_bait_enabled": false,
        "miner_trap_enabled": false,
        "response_matrix": {
            "suspicious": { "freeze": false, "cut_internet": false, "offline": false, "off_network": false },
            "likely_stealer": { "freeze": false, "cut_internet": false, "offline": false, "off_network": false }
        },
        "trusted_rules": []
    });
    let cfg_path = program_data_dir().join("config.json");
    if let Ok(raw) = fs::read_to_string(cfg_path) {
        if let Ok(Value::Object(disk)) = serde_json::from_str::<Value>(&raw) {
            if let Value::Object(mut merged) = defaults {
                for (k, v) in disk {
                    merged.insert(k, v);
                }
                return Value::Object(merged);
            }
        }
    }
    defaults
}

fn enrich_snapshot(raw: Value, offline: bool) -> Value {
    let obj = match raw {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let (fallback_user, fallback_host) = host_identity();
    let host_user = obj
        .get("host_user")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("SYSTEM") && !s.ends_with('$'))
        .map(ToOwned::to_owned)
        .unwrap_or(fallback_user);
    let host_name = obj
        .get("host_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or(fallback_host);
    let status = obj.get("status").cloned().unwrap_or_else(|| json!({}));
    let cfg = obj.get("config").cloned().unwrap_or_else(default_config_value);
    let decoys: Vec<Value> = obj
        .get("decoys")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|d| {
                    let mut m = d.as_object().cloned().unwrap_or_default();
                    let p = m.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if !m.contains_key("dir_path") {
                        let dir = Path::new(&p)
                            .parent()
                            .map(|dp| dp.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        m.insert("dir_path".to_string(), json!(dir));
                    }
                    if !m.contains_key("file_path") {
                        m.insert("file_path".to_string(), json!(p));
                    }
                    Value::Object(m)
                })
                .collect()
        })
        .unwrap_or_default();
    let mut decoy_items: Vec<Value> = obj
        .get("decoy_items")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .map(|d| {
                    let mut m = d.as_object().cloned().unwrap_or_default();
                    let p = m.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    if !m.contains_key("dir_path") {
                        let dir = Path::new(&p)
                            .parent()
                            .map(|dp| dp.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        m.insert("dir_path".to_string(), json!(dir));
                    }
                    if !m.contains_key("file_path") {
                        m.insert("file_path".to_string(), json!(p));
                    }
                    m.insert("planted".to_string(), json!(true));
                    Value::Object(m)
                })
                .collect()
        })
        .unwrap_or_default();
    if decoy_items.is_empty() {
        decoy_items = default_target_decoys();
    }
    let auditpol_ok = status
        .get("auditpol_file_system_success")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let evt_ok = status
        .get("evt_subscribe_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sacl_exp = status
        .get("sacl_expected_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let sacl_ver = status
        .get("sacl_verified_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let fr_enabled = cfg
        .get("flight_recorder_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let health_breakdown = obj.get("health_breakdown").cloned().unwrap_or_else(|| {
        json!({
            "file_auditing": auditpol_ok,
            "flight_recorder": fr_enabled,
            "kernel_guard": evt_ok,
            "baits": sacl_exp > 0 && sacl_ver == sacl_exp
        })
    });
    let (empty_daily, empty_heat) = empty_calendar_series();
    let monitor_pid = status.get("monitor_pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let mut metrics = obj.get("agent_metrics").cloned().unwrap_or_else(|| json!({
        "pid": monitor_pid,
        "private_bytes": 0,
        "working_set_bytes": 0
    }));
    let ws_cur = metrics.get("working_set_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let priv_cur = metrics.get("private_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    if ws_cur == 0 && priv_cur == 0 && monitor_pid > 0 {
        let live_ws = query_pid_working_set_bytes(monitor_pid);
        if live_ws > 0 {
            if let Some(m) = metrics.as_object_mut() {
                m.insert("pid".to_string(), json!(monitor_pid));
                m.insert("working_set_bytes".to_string(), json!(live_ws));
            }
        }
    }
    json!({
        "status": status,
        "health_breakdown": health_breakdown,
        "agent_metrics": metrics,
        "config": cfg,
        "decoys": decoys,
        "decoy_items": decoy_items,
        "alerts": obj.get("alerts").cloned().unwrap_or_else(|| json!([])),
        "trusted_recent": obj.get("trusted_recent").cloned().unwrap_or_else(|| json!([])),
        "alerts_count": obj.get("alerts_count").cloned().unwrap_or(json!(0)),
        "trusted_count": obj.get("trusted_count").cloned().unwrap_or(json!(0)),
        "flight_recorder_len": obj.get("flight_recorder_len").cloned().unwrap_or(json!(0)),
        "flight_recorder_recent": obj.get("flight_recorder_recent").cloned().unwrap_or_else(|| json!([])),
        "miner_trap_addr": obj.get("miner_trap_addr").cloned().unwrap_or(Value::Null),
        "daily_30d": obj.get("daily_30d").cloned().unwrap_or(Value::Array(empty_daily)),
        "heatmap_12w": obj.get("heatmap_12w").cloned().unwrap_or(Value::Array(empty_heat)),
        "seen_processes": obj.get("seen_processes").cloned().unwrap_or_else(|| json!([])),
        "learning_days_remaining": obj.get("learning_days_remaining").cloned().unwrap_or(json!(0)),
        "enforcement_mode": obj.get("enforcement_mode").cloned().unwrap_or_else(|| json!("alert_only_telemetry")),
        "pending_incidents": obj.get("pending_incidents").cloned().unwrap_or_else(|| json!([])),
        "host_user": host_user,
        "host_name": host_name,
        "service_offline": offline
    })
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn query_service_state_and_start_type() -> (bool, String) {
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_CONFIG: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_RUNNING: u32 = 4;
    const SERVICE_AUTO_START: u32 = 2;
    const SERVICE_DEMAND_START: u32 = 3;
    const SERVICE_DISABLED: u32 = 4;

    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        return (false, "UNKNOWN".to_string());
    }
    let name_w = to_wide_nul("WinTripwire");
    let svc = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) };
    if svc == 0 {
        unsafe {
            let _ = CloseServiceHandle(scm);
        }
        return (false, "NOT_INSTALLED".to_string());
    }

    let mut status = ServiceStatusRaw::default();
    let running = unsafe { QueryServiceStatus(svc, &mut status) != 0 } && status.current_state == SERVICE_RUNNING;

    let mut needed = 0u32;
    let _ = unsafe { QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed) };
    let start_type = if needed >= std::mem::size_of::<QueryServiceConfigRaw>() as u32 {
        let mut buf = vec![0u8; needed as usize];
        if unsafe { QueryServiceConfigW(svc, buf.as_mut_ptr(), needed, &mut needed) != 0 } {
            let cfg = unsafe { &*(buf.as_ptr() as *const QueryServiceConfigRaw) };
            match cfg.start_type {
                SERVICE_AUTO_START => "AUTO_START".to_string(),
                SERVICE_DEMAND_START => "DEMAND_START".to_string(),
                SERVICE_DISABLED => "DISABLED".to_string(),
                _ => "CONFIGURED".to_string(),
            }
        } else {
            "CONFIGURED".to_string()
        }
    } else {
        "CONFIGURED".to_string()
    };

    unsafe {
        let _ = CloseServiceHandle(svc);
        let _ = CloseServiceHandle(scm);
    }
    (running, start_type)
}

fn check_tray_task_schedule() -> String {
    let schtasks = system32_exe("schtasks.exe");
    let Ok(out) = Command::new(schtasks)
        .args(["/Query", "/TN", "Win-Tripwire Tray", "/FO", "LIST", "/V"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return "MISSING".to_string();
    };
    if !out.status.success() {
        return "MISSING".to_string();
    }
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    if text.contains("at log on") || text.contains("onlogon") {
        "ONLOGON".to_string()
    } else {
        "CONFIGURED".to_string()
    }
}

fn compute_health_check() -> Value {
    let pipe_status = send_pipe_request(STATUS_PIPE, None, 1000).ok();
    let pipe_reachable = pipe_status.is_some();
    let (svc_running_scm, service_start_type) = query_service_state_and_start_type();
    let service_running = pipe_reachable || svc_running_scm;
    let service_auto_start = service_start_type == "AUTO_START";
    let tray_task_schedule = check_tray_task_schedule();
    let scheduled_task_installed = tray_task_schedule != "MISSING";
    let st = pipe_status.unwrap_or_else(offline_status_fallback);
    let armed = st.get("overall").and_then(|v| v.as_str()) == Some("ARMED");
    let sacl_ok = st.get("sacl_verified_count").and_then(|v| v.as_u64()).unwrap_or(0)
        >= st.get("sacl_expected_count").and_then(|v| v.as_u64()).unwrap_or(1)
        && st.get("sacl_expected_count").and_then(|v| v.as_u64()).unwrap_or(0) > 0;
    let ok = service_running && pipe_reachable && armed && sacl_ok;
    let detail = st
        .get("detail")
        .and_then(|v| v.as_str())
        .unwrap_or("Health check complete.")
        .to_string();
    json!({
        "ok": ok,
        "service_running": service_running,
        "service_start_type": service_start_type,
        "service_auto_start": service_auto_start,
        "pipe_reachable": pipe_reachable,
        "scheduled_task_installed": scheduled_task_installed,
        "tray_task_schedule": tray_task_schedule,
        "armed": armed,
        "sacl_ok": sacl_ok,
        "detail": detail,
        "can_repair": !ok || !scheduled_task_installed || !service_auto_start
    })
}

fn synthetic_preview(category: &str) -> Value {
    match category {
        "browser-chrome" | "browser-edge" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "Login Data",
                "byte_size": 4096,
                "content": "SQLite format 3 (Profile 23 isolated decoy shell)\nINSERT INTO logins VALUES (1,'https://www.instagram.com/accounts/login/','alex.mercer_vault','TripwireInertPass!26');\nINSERT INTO logins VALUES (2,'https://discord.com/login','alex@mercer-ops.local','DiscordInertTrapToken!91');\nINSERT INTO logins VALUES (3,'https://store.steampowered.com/login/','steam_canary_09','ValveInertBait#2026');\nINSERT INTO logins VALUES (4,'https://www.epicgames.com/id/login','epic_decoy_acct','EpicInertTrap#884');\nINSERT INTO logins VALUES (5,'https://accounts.google.com/','alex.backup.dev@example.local','GoogleInertCanary!72');\nINSERT INTO logins VALUES (6,'https://github.com/login','mercer-ops-bot','ghp_InertTripwireCanary0000000000000000');\nINSERT INTO logins VALUES (7,'https://www.roblox.com/login','rbx_decoy_2026','RobloxInertBait!44');"
            }
        }),
        "discord-token" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "000005.ldb",
                "byte_size": 512,
                "content": "LevelDB-Decoy-Header\n{\"token\":\"MTI5ODc2NTQzMjEwOTg3NjU0Mw.GdEfGh.InertTripwireCanaryDiscordToken00000000\",\"user\":\"alex.mercer#0001\",\"note\":\"INERT_HONEYPOT\"}"
            }
        }),
        "steam-session" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "loginusers.vdf",
                "byte_size": 340,
                "content": "\"users\"\n{\n  \"76561198000000999\"\n  {\n    \"AccountName\" \"steam_canary_09\"\n    \"PersonaName\" \"CanaryVault\"\n    \"RememberPassword\" \"1\"\n    \"AllowAutoLogin\" \"1\"\n    \"InertToken\" \"STEAM-INERT-TRAP-00000000\"\n  }\n}"
            }
        }),
        "epic-session" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "GameUserSettings_backup.ini",
                "byte_size": 290,
                "content": "[RememberMe]\nEnable=True\nData=EPIC_INERT_DECOY_SESSION_000000000000000000\nAccountEmail=epic_decoy_acct@example.local\nOfflineToken=InertTripwireCanaryOnly\n"
            }
        }),
        "social-passwords" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "passwords_backup.txt",
                "byte_size": 460,
                "content": "Personal Credential Vault Backup (INERT HONEYPOT)\ninstagram.com | alex.mercer_vault | IgInertCanary!2026\ndiscord.com | alex@mercer-ops.local | DcInertTrap#882\nstore.steampowered.com | steam_canary_09 | ValveInertBait#2026\nepicgames.com | epic_decoy_acct | EpicInertTrap#884\naccounts.google.com | alex.backup.dev@example.local | GglInertCanary!72\ngithub.com | mercer-ops-bot | ghp_InertTripwireCanary0000000000000000\nroblox.com | rbx_decoy_2026 | RbxInertBait!44\n"
            }
        }),
        "telegram-session" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "key_datas_backup",
                "byte_size": 256,
                "content": "TDF$v1-INERT-TELEGRAM-TDATA-CANARY (no real Telegram session keys)"
            }
        }),
        "roblox-cookie" => json!({
            "ok": true,
            "preview": {
                "path": "(synthetic preview — service offline)",
                "category": category,
                "filename": "robloxcookies_backup.dat",
                "byte_size": 310,
                "content": "{\"CookiesData\":\".ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you|INERT_TRIPWIRE_ROBLOX_CANARY_00000000\"}"
            }
        }),
        "ssh-key" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "id_ed25519_backup",
                "byte_size": 432,
                "content": "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\nQyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcnktcHVibGljLWtleQAAAJgpbmVydC1k\nZWNveS1jaGVja3N1bQAAAAtzc2gtZWQyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcn\nktcHVibGljLWtleQAAAEBpbmVydC1ub24tZnVuY3Rpb25hbC10cmlwd2lyZS1ob25leXBv\ndC1rZXktcGFkZGluZy1vbmx5LW5vLXJlYWwtY3J5cHRvAAAAE3RyaXB3aXJlLWluZXJ0QG\nxvY2FsAQI=\n-----END OPENSSH PRIVATE KEY-----"
            }
        }),
        "cloud-creds" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "credentials_backup",
                "byte_size": 274,
                "content": "[default]\naws_access_key_id = AKIADECOY7TRAP0001AA\naws_secret_access_key = InertDecoySecretKeyDoNotUseTripwireCanary01\nregion = us-east-1"
            }
        }),
        "env-secrets" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": ".env.backup",
                "byte_size": 396,
                "content": "NODE_ENV=production\nDATABASE_URL=postgres://svc_ledger:DecoyPass2026_Inert!@127.0.0.1:5432/treasury\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7DECOY99\nSTRIPE_LIVE_KEY=sk_live_decoy_000000000000000000000000"
            }
        }),
        "wallet-notes" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "wallet-recovery-backup.txt",
                "byte_size": 320,
                "content": "Vault Archive Recovery Note (2024)\nDerivation Path: m/44'/60'/0'/0/0\nMnemonic Phrase (BIP-39 12-word canary):\n1. abandon 2. ability 3. able 4. about 5. above 6. absent 7. absorb 8. abstract 9. absurd 10. abuse 11. access 12. canary-inert-decoy"
            }
        }),
        "wallet-exodus" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "seed.seco",
                "byte_size": 256,
                "content": "SECO v1 synthetic 256-byte header (exodus-inert-canary-vault-v1)"
            }
        }),
        "wallet-electrum" => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "default_wallet_backup",
                "byte_size": 214,
                "content": "{\"seed_version\":18,\"use_encryption\":true,\"wallet_type\":\"standard\"}"
            }
        }),
        _ => json!({
            "ok": true,
            "preview": {
                "path": "(not planted yet)",
                "category": category,
                "filename": "decoy-bait.txt",
                "byte_size": 128,
                "content": "Inert Win-Tripwire honeypot bait file."
            }
        }),
    }
}

#[repr(C)]
#[derive(Default)]
struct ServiceStatusRaw {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

#[repr(C)]
struct QueryServiceConfigRaw {
    service_type: u32,
    start_type: u32,
    error_control: u32,
    binary_path_name: *const u16,
    load_order_group: *const u16,
    tag_id: u32,
    dependencies: *const u16,
    service_start_name: *const u16,
    display_name: *const u16,
}

#[link(name = "kernel32")]
extern "system" {
    fn SetProcessWorkingSetSize(hprocess: isize, dwminimumworkingsetsize: usize, dwmaximumworkingsetsize: usize) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
    fn LoadLibraryA(lplibfilename: *const i8) -> isize;
    fn GetProcAddress(hmodule: isize, lpprocname: *const i8) -> isize;
    fn OpenProcess(dwdesiredaccess: u32, binherithandle: i32, dwprocessid: u32) -> isize;
    fn CreateMutexW(lpmutexattributes: *const core::ffi::c_void, binitialowner: i32, lpname: *const u16) -> isize;
    fn CreateEventW(lpeventattributes: *const core::ffi::c_void, bmanualreset: i32, binitialstate: i32, lpname: *const u16) -> isize;
    fn OpenEventW(dwdesiredaccess: u32, binherithandle: i32, lpname: *const u16) -> isize;
    fn SetEvent(hevent: isize) -> i32;
    fn WaitForSingleObject(hhandle: isize, dwmilliseconds: u32) -> u32;
    fn CloseHandle(hobject: isize) -> i32;
    fn K32GetProcessMemoryInfo(hprocess: isize, ppsmemcounters: *mut ProcessMemoryCounters, cb: u32) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(lpmachinename: *const u16, lpdatabasename: *const u16, dwdesiredaccess: u32) -> isize;
    fn OpenServiceW(hscmanager: isize, lpservicename: *const u16, dwdesiredaccess: u32) -> isize;
    fn QueryServiceStatus(hservice: isize, lpservicestatus: *mut ServiceStatusRaw) -> i32;
    fn QueryServiceConfigW(hservice: isize, lpserviceconfig: *mut u8, cbbufsize: u32, pcbbytesneeded: *mut u32) -> i32;
    fn CloseServiceHandle(hscobject: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn AllowSetForegroundWindow(dwprocessid: u32) -> i32;
    fn GetForegroundWindow() -> isize;
    fn GetWindowThreadProcessId(hwnd: isize, lpdwprocessid: *mut u32) -> u32;
    fn AttachThreadInput(idattach: u32, idattachto: u32, fattach: i32) -> i32;
    fn ShowWindow(hwnd: isize, ncmdshow: i32) -> i32;
    fn BringWindowToTop(hwnd: isize) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
    fn SetWindowPos(hwnd: isize, hwndinsertafter: isize, x: i32, y: i32, cx: i32, cy: i32, uflags: u32) -> i32;
}

fn trim_process_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(-1isize, usize::MAX, usize::MAX);
    }
}

fn sound_mute_flag_path() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    base.join("win-tripwire").join("alert-sound.muted")
}

fn alert_sound_muted_state() -> &'static AtomicBool {
    ALERT_SOUND_MUTED.get_or_init(|| {
        let muted = fs::read_to_string(sound_mute_flag_path())
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        AtomicBool::new(muted)
    })
}

fn is_alert_sound_muted() -> bool {
    alert_sound_muted_state().load(Ordering::Acquire)
}

fn build_alert_wav() -> Vec<u8> {
    let sample_rate: u32 = 22050;
    let total_samples: usize = (sample_rate as usize * 72) / 100;
    let data_bytes = (total_samples * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_bytes as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_bytes.to_le_bytes());

    let two_pi = std::f32::consts::TAU;
    for i in 0..total_samples {
        let t = i as f32 / sample_rate as f32;
        let pulse_phase = t / 0.24;
        let slot = (pulse_phase.fract()).clamp(0.0, 1.0);
        let gate = if slot > 0.78 {
            0.0
        } else if slot < 0.04 {
            slot / 0.04
        } else if slot > 0.72 {
            (0.78 - slot) / 0.06
        } else {
            1.0
        };
        let carrier = (two_pi * 880.0 * t).sin() * 0.52
            + (two_pi * 587.0 * t).sin() * 0.30
            + (two_pi * 117.0 * t).sin().signum() * 0.14;
        let sample = (carrier * gate * 16500.0).clamp(-32760.0, 32760.0) as i16;
        wav.extend_from_slice(&sample.to_le_bytes());
    }
    wav
}

fn load_play_sound_fn() -> Option<PlaySoundWFn> {
    *PLAY_SOUND_FN.get_or_init(|| unsafe {
        let dll = c"winmm.dll";
        let sym = c"PlaySoundW";
        let hmod = LoadLibraryA(dll.as_ptr());
        if hmod == 0 {
            return None;
        }
        let proc = GetProcAddress(hmod, sym.as_ptr());
        if proc == 0 {
            return None;
        }
        Some(std::mem::transmute::<isize, PlaySoundWFn>(proc))
    })
}

fn play_alert_wav(force: bool) -> bool {
    if !force && is_alert_sound_muted() {
        return false;
    }
    let Some(play_fn) = load_play_sound_fn() else {
        return false;
    };
    let wav = ALERT_WAV_BYTES.get_or_init(build_alert_wav);
    const SND_ASYNC: u32 = 0x0001;
    const SND_NODEFAULT: u32 = 0x0002;
    const SND_MEMORY: u32 = 0x0004;
    unsafe { play_fn(wav.as_ptr(), 0, SND_MEMORY | SND_ASYNC | SND_NODEFAULT) != 0 }
}

fn force_hwnd_foreground(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    const SW_RESTORE: i32 = 9;
    const HWND_TOPMOST: isize = -1;
    const HWND_NOTOPMOST: isize = -2;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_SHOWWINDOW: u32 = 0x0040;
    unsafe {
        let _ = AllowSetForegroundWindow(u32::MAX);
        let fg = GetForegroundWindow();
        let cur_tid = GetCurrentThreadId();
        let mut fg_pid = 0u32;
        let fg_tid = if fg != 0 {
            GetWindowThreadProcessId(fg, &mut fg_pid)
        } else {
            0
        };
        let attached = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let _ = ShowWindow(hwnd_raw, SW_RESTORE);
        let _ = SetWindowPos(
            hwnd_raw,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
        );
        let _ = BringWindowToTop(hwnd_raw);
        let _ = SetForegroundWindow(hwnd_raw);
        if GetForegroundWindow() == hwnd_raw {
            let _ = SetWindowPos(
                hwnd_raw,
                HWND_NOTOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW,
            );
        } else {
            // Keep TOPMOST briefly if UIPI blocks SetForegroundWindow over an elevated foreground window.
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(1200));
                let _ = SetWindowPos(
                    hwnd_raw,
                    HWND_NOTOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | 0x0010,
                );
            });
        }
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

fn embedded_app_icon() -> tauri::image::Image<'static> {
    tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png")).unwrap_or_else(|_| {
        let px = [0x3Bu8, 0x82, 0xF6, 0xFF].repeat(16 * 16);
        tauri::image::Image::new_owned(px, 16, 16)
    })
}

fn set_webview_memory_level(win: &tauri::WebviewWindow, low: bool) {
    let _ = win.with_webview(move |webview| {
        if let Ok(core) = unsafe { webview.controller().CoreWebView2() } {
            if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                let lvl = if low {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                } else {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                };
                unsafe {
                    let _ = core19.SetMemoryUsageTargetLevel(lvl);
                }
            }
        }
    });
}

fn focus_main_window(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        if let Ok(hwnd) = win.hwnd() {
            force_hwnd_foreground(hwnd.0 as isize);
        }
        let _ = win.set_focus();
        set_webview_memory_level(&win, false);
        return;
    }
    if let Some(cfg) = app.config().app.windows.first() {
        if let Ok(win) = WebviewWindowBuilder::from_config(app, cfg).and_then(|b| b.build()) {
            let _ = win.set_icon(embedded_app_icon());
            if let Ok(hwnd) = win.hwnd() {
                force_hwnd_foreground(hwnd.0 as isize);
            }
            let _ = win.set_focus();
        }
    }
}

#[tauri::command]
fn tripwire_play_alert_sound(force: Option<bool>) -> bool {
    play_alert_wav(force.unwrap_or(false))
}

#[tauri::command]
fn tripwire_get_alert_sound_muted() -> bool {
    is_alert_sound_muted()
}

#[tauri::command]
fn tripwire_set_alert_sound_muted(muted: bool) -> bool {
    alert_sound_muted_state().store(muted, Ordering::Release);
    let path = sound_mute_flag_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&path, if muted { b"1" } else { b"0" });
    muted
}

#[tauri::command]
fn tripwire_take_pending_alert(state: tauri::State<'_, PendingAlertState>) -> Option<Value> {
    state.0.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
fn tripwire_run_safe_test() -> Result<Value, String> {
    match send_pipe_request(IPC_PIPE, Some(&json!({ "op": "safe_test" })), 4500) {
        Ok(resp) => Ok(resp),
        Err(err) => Ok(json!({
            "ok": false,
            "event_4663_confirmed": false,
            "latency_ms": 0,
            "detail": format!("Safe test requires WinTripwire service running ({err}). Run `tripwire init` as Administrator.")
        })),
    }
}

#[tauri::command]
fn tripwire_status() -> Result<Value, String> {
    match send_pipe_request(STATUS_PIPE, None, 1200) {
        Ok(v) => Ok(v),
        Err(_) => Ok(offline_status_fallback()),
    }
}

#[tauri::command]
fn tripwire_snapshot() -> Result<Value, String> {
    match send_pipe_request(IPC_PIPE, Some(&json!({ "op": "snapshot" })), 2500) {
        Ok(v) => Ok(enrich_snapshot(v, false)),
        Err(_) => {
            let st = match send_pipe_request(STATUS_PIPE, None, 1000) {
                Ok(v) => v,
                Err(_) => offline_status_fallback(),
            };
            Ok(enrich_snapshot(json!({ "status": st }), true))
        }
    }
}

#[tauri::command]
fn tripwire_ipc(payload: Value) -> Result<Value, String> {
    let mut obj = payload
        .as_object()
        .cloned()
        .ok_or_else(|| "IPC payload must be a JSON object".to_string())?;
    let op = obj
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let read_ops = [
        "snapshot",
        "safe_test",
        "test_trap",
        "preview_bait",
        "refresh_health",
    ];
    let write_ops = [
        "set_config",
        "add_bait",
        "replant_bait",
        "remove_bait",
        "rotate_names",
        "trust_process",
        "untrust_process",
        "let_go_once",
        "kill_process",
        "release_network",
        "freeze_process",
        "cut_network",
        "ack_incident",
    ];
    if !read_ops.contains(&op.as_str()) && !write_ops.contains(&op.as_str()) {
        return Err(format!("Blocked unknown IPC op: {op}"));
    }
    if write_ops.contains(&op.as_str()) && !obj.contains_key("auth_token") {
        if let Some(tok) = read_ipc_token() {
            obj.insert("auth_token".to_string(), json!(tok));
        }
    }
    let req_val = Value::Object(obj);
    match send_pipe_request(IPC_PIPE, Some(&req_val), 3000) {
        Ok(resp) => Ok(resp),
        Err(err) => {
            if op == "release_network" {
                if let Some(exe) = resolve_agent_exe() {
                    if let Ok(out) = Command::new(exe)
                        .arg("release")
                        .creation_flags(CREATE_NO_WINDOW)
                        .output()
                    {
                        if out.status.success() {
                            return Ok(json!({ "ok": true, "entry": null }));
                        }
                    }
                }
            }
            Err(err)
        }
    }
}

#[tauri::command]
fn tripwire_preview_synthetic(category: String) -> Result<Value, String> {
    Ok(synthetic_preview(&category))
}

#[tauri::command]
fn tripwire_self_check() -> Result<Value, String> {
    Ok(compute_health_check())
}

#[tauri::command]
fn tripwire_repair() -> Result<Value, String> {
    if let Ok(app_exe) = env::current_exe() {
        let schtasks = system32_exe("schtasks.exe");
        let tr_cmd = format!("\"{}\"", app_exe.display());
        let _ = Command::new(schtasks)
            .args([
                "/Create",
                "/TN",
                "Win-Tripwire Tray",
                "/TR",
                &tr_cmd,
                "/SC",
                "ONLOGON",
                "/RL",
                "LIMITED",
                "/F",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    let current = compute_health_check();
    let needs_admin = !current
        .get("ok")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if needs_admin {
        if let Some(exe) = resolve_agent_exe() {
            let ps = system32_exe(r"WindowsPowerShell\v1.0\powershell.exe");
            let user_profile = env::var("USERPROFILE").unwrap_or_default();
            let appdata = env::var("APPDATA").unwrap_or_default();
            let local_appdata = env::var("LOCALAPPDATA").unwrap_or_default();
            let ps_cmd = "$ErrorActionPreference='Stop'; $p=Start-Process -FilePath $env:WT_EXE -ArgumentList @('init','--user-profile',$env:WT_PROF,'--appdata',$env:WT_APP,'--local-appdata',$env:WT_LAPP) -Verb RunAs -Wait -PassThru; exit $p.ExitCode";
            let res = Command::new(ps)
                .args(["-NoProfile", "-Command", ps_cmd])
                .env("WT_EXE", &exe)
                .env("WT_PROF", &user_profile)
                .env("WT_APP", &appdata)
                .env("WT_LAPP", &local_appdata)
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Failed invoking elevated self-repair: {e}"))?;
            if !res.status.success() {
                return Err("Self-repair elevation was cancelled or returned an error.".to_string());
            }
        }
    }
    Ok(compute_health_check())
}

#[tauri::command]
fn tripwire_export_report(alert_json: Value) -> Result<String, String> {
    let downloads = env::var_os("USERPROFILE")
        .map(|p| PathBuf::from(p).join("Downloads"))
        .unwrap_or_else(|| program_data_dir().join("reports"));
    fs::create_dir_all(&downloads)
        .map_err(|e| format!("Failed creating export folder: {e}"))?;
    let raw_id = alert_json
        .get("alert_id")
        .and_then(|v| v.as_str())
        .unwrap_or("incident");
    let safe_id: String = raw_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fname = if safe_id.is_empty() {
        format!("win-tripwire-report-{stamp}.json")
    } else {
        format!("win-tripwire-report-{safe_id}.json")
    };
    let out_path = downloads.join(fname);
    let pretty = serde_json::to_string_pretty(&alert_json)
        .map_err(|e| format!("Failed formatting report JSON: {e}"))?;
    fs::write(&out_path, pretty.as_bytes())
        .map_err(|e| format!("Failed saving report file: {e}"))?;
    Ok(out_path.to_string_lossy().into_owned())
}

#[tauri::command]
fn tripwire_open_virustotal(sha256: String) -> Result<(), String> {
    let trimmed = sha256.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid SHA-256 hash".to_string());
    }
    let url = format!("https://www.virustotal.com/gui/file/{trimmed}");
    let explorer = system32_exe("explorer.exe");
    Command::new(explorer)
        .arg(&url)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Failed opening VirusTotal URL: {e}"))?;
    Ok(())
}

fn parse_cli_incident_arg() -> Option<String> {
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--incident" {
            if let Some(id) = args.next() {
                let trimmed = id.trim().to_string();
                if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            }
        } else if let Some(rest) = arg.strip_prefix("--incident=") {
            let trimmed = rest.trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn dispatch_foreground_alert(handle: &tauri::AppHandle, alert_val: Value) {
    let _ = play_alert_wav(false);
    let main_handle = handle.clone();
    let _ = handle.run_on_main_thread(move || {
        let window_existed = main_handle.get_webview_window("main").is_some();
        if !window_existed {
            if let Ok(mut pending) = main_handle.state::<PendingAlertState>().0.lock() {
                *pending = Some(alert_val.clone());
            }
        }
        focus_main_window(&main_handle);
        if window_existed {
            let _ = main_handle.emit("tripwire://foreground-alert", alert_val);
        }
    });
}

fn spawn_alert_pipe_listener(handle: tauri::AppHandle, stop_watcher: Arc<AtomicBool>) {
    thread::spawn(move || {
        while !stop_watcher.load(Ordering::Acquire) {
            let Ok(pipe) = open_pipe_with_retry(ALERTS_PIPE, true, 1200) else {
                thread::sleep(Duration::from_millis(600));
                continue;
            };
            let Ok(mut writer) = pipe.try_clone() else {
                thread::sleep(Duration::from_millis(400));
                continue;
            };
            let mut reader = BufReader::new(pipe);
            let mut line = String::new();
            while !stop_watcher.load(Ordering::Acquire) {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(alert_val) = serde_json::from_str::<Value>(trimmed) {
                            if let Some(alert_id) = alert_val.get("alert_id").and_then(|v| v.as_str()) {
                                let ack = format!("{{\"ack\":\"{alert_id}\"}}\n");
                                let _ = writer.write_all(ack.as_bytes()).and_then(|()| writer.flush());
                            }
                            dispatch_foreground_alert(&handle, alert_val);
                        }
                    }
                    Err(_) => break,
                }
            }
            thread::sleep(Duration::from_millis(250));
        }
    });
}

fn to_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let cli_incident_id = parse_cli_incident_arg();
    let mutex_name = to_wide_z("Local\\WinTripwireDesktopSingleInstance");
    let instance_mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
    let already_running = instance_mutex != 0 && unsafe { GetLastError() } == 183;
    if already_running {
        if let Some(ref inc_id) = cli_incident_id {
            let _ = tripwire_ipc(json!({ "op": "ack_incident", "alert_id": inc_id }));
        }
        let ev_name = to_wide_z("Local\\WinTripwireFocusMainEvent");
        let ev = unsafe { OpenEventW(0x0002, 0, ev_name.as_ptr()) };
        if ev != 0 {
            unsafe {
                let _ = SetEvent(ev);
                let _ = CloseHandle(ev);
            }
        }
        unsafe {
            let _ = CloseHandle(instance_mutex);
        }
        return;
    }

    let focus_ev_name = to_wide_z("Local\\WinTripwireFocusMainEvent");
    let focus_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, focus_ev_name.as_ptr()) };

    let initial_pending = cli_incident_id
        .as_ref()
        .map(|id| json!({ "alert_id": id }));
    let stop_watcher = Arc::new(AtomicBool::new(false));
    let stop_clone = stop_watcher.clone();
    let stop_for_run = stop_watcher.clone();
    let built = tauri::Builder::default()
        .manage(PendingAlertState(Mutex::new(initial_pending)))
        .setup(move |app| {
            let open_item = MenuItemBuilder::with_id("open", "Open Win-Tripwire").build(app)?;
            let status_item = MenuItemBuilder::with_id("status", "Status: Checking...")
                .enabled(false)
                .build(app)?;
            let release_item =
                MenuItemBuilder::with_id("release", "Release All Network Blocks").build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Quit").build(app)?;
            let menu = MenuBuilder::new(app)
                .items(&[&open_item, &status_item, &release_item, &quit_item])
                .build()?;

            let icon = embedded_app_icon();
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.set_icon(icon.clone());
                if cli_incident_id.is_some() {
                    focus_main_window(app.handle());
                }
            }
            if let Some(ref inc_id) = cli_incident_id {
                let _ = play_alert_wav(false);
                let ack_id = inc_id.clone();
                thread::spawn(move || {
                    let _ = tripwire_ipc(json!({ "op": "ack_incident", "alert_id": ack_id }));
                });
            }

            let tray = TrayIconBuilder::with_id("main-tray")
                .icon(icon)
                .tooltip("Win-Tripwire")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        focus_main_window(tray.app_handle());
                    }
                })
                .on_menu_event({
                    let stop_ref = stop_clone.clone();
                    move |app, event| match event.id().as_ref() {
                        "open" => focus_main_window(app),
                        "release" => {
                            let _ = tripwire_ipc(json!({ "op": "release_network" }));
                        }
                        "quit" => {
                            stop_ref.store(true, Ordering::Release);
                            app.exit(0);
                        }
                        _ => {}
                    }
                })
                .build(app)?;

            spawn_alert_pipe_listener(app.handle().clone(), stop_clone.clone());

            let focus_handle_join = if focus_event != 0 {
                let focus_stop = stop_clone.clone();
                let focus_handle = app.handle().clone();
                let ev_raw = focus_event;
                Some(thread::spawn(move || {
                    while !focus_stop.load(Ordering::Acquire) {
                        let w = unsafe { WaitForSingleObject(ev_raw, 500) };
                        if focus_stop.load(Ordering::Acquire) {
                            break;
                        }
                        if w == 0 {
                            if let Ok(snap) = send_pipe_request(IPC_PIPE, Some(&json!({ "op": "snapshot" })), 1000) {
                                if let Some(alert_val) = snap.get("latest_alert").cloned().filter(|v| !v.is_null()) {
                                    dispatch_foreground_alert(&focus_handle, alert_val);
                                    continue;
                                }
                            }
                            let h = focus_handle.clone();
                            let _ = focus_handle.run_on_main_thread(move || focus_main_window(&h));
                        }
                    }
                }))
            } else {
                None
            };
            let _ = focus_handle_join;

            let watcher_stop = stop_clone.clone();
            let status_menu_item = status_item;
            let tray_handle = tray;
            thread::spawn(move || {
                while !watcher_stop.load(Ordering::Acquire) {
                    if let Ok(st) = send_pipe_request(STATUS_PIPE, None, 800) {
                        let overall = st
                            .get("overall")
                            .and_then(|v| v.as_str())
                            .unwrap_or("DEGRADED");
                        let watches = st
                            .get("active_watch_count")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        let label = format!("Status: {overall} ({watches} watches)");
                        let _ = status_menu_item.set_text(&label);
                        let _ = tray_handle.set_tooltip(Some(&format!("Win-Tripwire — {label}")));
                    } else {
                        let _ = status_menu_item.set_text("Status: Service offline");
                        let _ = tray_handle.set_tooltip(Some("Win-Tripwire — Service offline"));
                    }
                    thread::sleep(Duration::from_millis(3000));
                }
            });
            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Focused(focused) => {
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    let minimized = win.is_minimized().unwrap_or(false);
                    let low = !*focused || minimized;
                    set_webview_memory_level(&win, low);
                    if low {
                        trim_process_working_set();
                    }
                }
            }
            WindowEvent::CloseRequested { .. } => {
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    let _ = win.with_webview(|wv| unsafe {
                        let _ = wv.controller().Close();
                    });
                }
                trim_process_working_set();
            }
            WindowEvent::Destroyed => {
                trim_process_working_set();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            tripwire_status,
            tripwire_snapshot,
            tripwire_ipc,
            tripwire_run_safe_test,
            tripwire_take_pending_alert,
            tripwire_preview_synthetic,
            tripwire_self_check,
            tripwire_repair,
            tripwire_export_report,
            tripwire_open_virustotal,
            tripwire_play_alert_sound,
            tripwire_get_alert_sound_muted,
            tripwire_set_alert_sound_muted
        ])
        .build(tauri::generate_context!());

    match built {
        Ok(app) => {
            app.run(move |_handle, event| {
                if let RunEvent::ExitRequested { api, code, .. } = event {
                    if code.is_none() && !stop_for_run.load(Ordering::Acquire) {
                        api.prevent_exit();
                    }
                }
            });
        }
        Err(err) => {
            eprintln!("Win-Tripwire desktop error: {err}");
        }
    }
    stop_watcher.store(true, Ordering::Release);
    if focus_event != 0 {
        unsafe {
            let _ = SetEvent(focus_event);
        }
        thread::sleep(Duration::from_millis(50));
        unsafe {
            let _ = CloseHandle(focus_event);
        }
    }
    if instance_mutex != 0 {
        unsafe {
            let _ = CloseHandle(instance_mutex);
        }
    }
}
