use serde_json::{json, Map, Value};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_updater::UpdaterExt;
use webview2_com::Microsoft::Web::WebView2::Win32::{
    ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
};
use windows_core::Interface;

struct PendingAlertState(Mutex<Option<Value>>);

static RAM_CACHE: OnceLock<Mutex<(u32, Instant, u64, u64)>> = OnceLock::new();
static OFFLINE_STATUS_CACHE: OnceLock<Mutex<(Instant, Value)>> = OnceLock::new();
static ALERT_WAV_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
static PLAY_SOUND_FN: OnceLock<Option<PlaySoundWFn>> = OnceLock::new();
static ALERT_SOUND_MUTED: OnceLock<AtomicBool> = OnceLock::new();
static FIRST_RUN_FLAG: AtomicBool = AtomicBool::new(false);
static SHOULD_QUIT_TRAY: AtomicBool = AtomicBool::new(false);
static CLIPBOARD_GUARD_ENABLED: AtomicBool = AtomicBool::new(false);
static REPAIR_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static UAC_IPC_SEQ: AtomicU64 = AtomicU64::new(1);

struct InFlightGuard(&'static AtomicBool);

impl InFlightGuard {
    fn acquire(flag: &'static AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(flag))
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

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

fn remaining_timeout_ms(deadline: Instant) -> Option<u32> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let ms = deadline.saturating_duration_since(now).as_millis();
    Some(u32::try_from(ms).unwrap_or(u32::MAX).max(1))
}

fn cancel_overlapped_safely(pipe: isize, ov: &mut OverlappedRaw) {
    unsafe {
        let _ = CancelIoEx(pipe, ov);
        let mut dummy = 0u32;
        let _ = GetOverlappedResult(pipe, ov, &mut dummy, 1);
    }
}

fn send_pipe_request(pipe_path: &str, payload: Option<&Value>, timeout_ms: u64) -> Result<Value, String> {
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
    const INVALID_HANDLE_VALUE: isize = -1;
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_MORE_DATA: u32 = 234;
    const ERROR_IO_PENDING: u32 = 997;
    const WAIT_OBJECT_0: u32 = 0;

    let req_wire = match payload {
        Some(req) => {
            let mut v = serde_json::to_vec(req)
                .map_err(|e| format!("Failed serializing IPC request: {e}"))?;
            v.push(b'\n');
            Some(v)
        }
        None => None,
    };

    let pipe_wide = to_wide_nul(pipe_path);
    let desired_access = if req_wire.is_some() {
        GENERIC_READ | GENERIC_WRITE
    } else {
        GENERIC_READ
    };
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let pipe = loop {
        let h = unsafe {
            CreateFileW(
                pipe_wide.as_ptr(),
                desired_access,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                0,
            )
        };
        if h != INVALID_HANDLE_VALUE && h != 0 {
            break h;
        }
        let err = unsafe { GetLastError() };
        if let Some(rem) = remaining_timeout_ms(deadline) {
            if err == ERROR_PIPE_BUSY {
                unsafe {
                    let _ = WaitNamedPipeW(pipe_wide.as_ptr(), rem.clamp(1, 200));
                }
                continue;
            }
            if err == ERROR_FILE_NOT_FOUND {
                thread::sleep(Duration::from_millis(25));
                continue;
            }
        }
        return Err(format!("Failed opening {pipe_path} (win32 error {err})"));
    };

    let io_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if io_event == 0 {
        unsafe {
            let _ = CloseHandle(pipe);
        }
        return Err("CreateEventW failed for pipe I/O".to_string());
    }

    let result = (|| -> Result<Value, String> {
        if let Some(ref wire) = req_wire {
            let mut offset = 0usize;
            while offset < wire.len() {
                let Some(rem) = remaining_timeout_ms(deadline) else {
                    return Err(format!("IPC write to {pipe_path} timed out after {timeout_ms}ms"));
                };
                unsafe {
                    let _ = ResetEvent(io_event);
                }
                let mut ov = OverlappedRaw {
                    h_event: io_event,
                    ..Default::default()
                };
                let mut written = 0u32;
                let ok = unsafe {
                    WriteFile(
                        pipe,
                        wire[offset..].as_ptr(),
                        (wire.len() - offset) as u32,
                        &mut written,
                        &mut ov,
                    ) != 0
                };
                let sent = if ok {
                    written as usize
                } else {
                    let err = unsafe { GetLastError() };
                    if err != ERROR_IO_PENDING {
                        return Err(format!("Failed writing IPC request (win32 error {err})"));
                    }
                    let wait = unsafe { WaitForSingleObject(io_event, rem) };
                    if wait != WAIT_OBJECT_0 {
                        cancel_overlapped_safely(pipe, &mut ov);
                        return Err(format!("IPC write to {pipe_path} timed out after {timeout_ms}ms"));
                    }
                    let mut transferred = 0u32;
                    if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } == 0 {
                        let e = unsafe { GetLastError() };
                        return Err(format!("Write GetOverlappedResult failed (win32 error {e})"));
                    }
                    transferred as usize
                };
                if sent == 0 {
                    return Err("Zero-byte write to IPC pipe".to_string());
                }
                offset += sent;
            }
        }

        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];
        loop {
            let Some(rem) = remaining_timeout_ms(deadline) else {
                return Err(format!("IPC request to {pipe_path} timed out after {timeout_ms}ms"));
            };
            unsafe {
                let _ = ResetEvent(io_event);
            }
            let mut ov = OverlappedRaw {
                h_event: io_event,
                ..Default::default()
            };
            let mut got_now = 0u32;
            let ok = unsafe {
                ReadFile(
                    pipe,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut got_now,
                    &mut ov,
                ) != 0
            };
            let got = if ok {
                got_now as usize
            } else {
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let wait = unsafe { WaitForSingleObject(io_event, rem) };
                    if wait != WAIT_OBJECT_0 {
                        cancel_overlapped_safely(pipe, &mut ov);
                        return Err(format!("IPC request to {pipe_path} timed out after {timeout_ms}ms"));
                    }
                    let mut transferred = 0u32;
                    if unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, 0) } != 0 {
                        transferred as usize
                    } else {
                        let e = unsafe { GetLastError() };
                        if e == ERROR_BROKEN_PIPE {
                            break;
                        }
                        if e == ERROR_MORE_DATA {
                            transferred as usize
                        } else {
                            return Err(format!("Failed reading IPC reply (win32 error {e})"));
                        }
                    }
                } else if err == ERROR_BROKEN_PIPE {
                    break;
                } else if err == ERROR_MORE_DATA {
                    got_now as usize
                } else {
                    return Err(format!("Failed reading IPC reply (win32 error {err})"));
                }
            };
            if got == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..got]);
            if req_wire.is_some() {
                if let Some(nl) = raw.iter().position(|&b| b == b'\n') {
                    raw.truncate(nl);
                    break;
                }
            }
        }

        if req_wire.is_some() {
            let s = String::from_utf8_lossy(&raw);
            if s.trim().is_empty() {
                return Err("Empty IPC response from WinTripwire service".to_string());
            }
            serde_json::from_str::<Value>(s.trim())
                .map_err(|e| format!("Malformed IPC JSON: {e}"))
        } else {
            serde_json::from_slice::<Value>(&raw)
                .map_err(|e| format!("Malformed status JSON: {e}"))
        }
    })();

    unsafe {
        let _ = CloseHandle(io_event);
        let _ = CloseHandle(pipe);
    }
    result
}

fn resolve_unified_exe() -> Result<PathBuf, String> {
    env::current_exe()
        .map_err(|e| format!("Failed resolving Win-TripWire.exe path: {e}"))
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
        (format!(r"{appdata}\Opera Software\Opera Stable\Default\Login Data"), "browser-opera", "Opera profile"),
        (format!(r"{local_appdata}\EpicGamesLauncher\Saved\Config\Windows\GameUserSettings.ini"), "epic-session", "Epic Games"),
        (format!(r"{profile}\Documents\Passwords.txt"), "social-passwords", "Social logins"),
        (format!(r"{appdata}\Telegram Desktop\tdata\key_datas"), "telegram-session", "Telegram tdata"),
        (format!(r"{local_appdata}\Roblox\LocalStorage\robloxcookies.dat"), "roblox-cookie", "Roblox session"),
        (format!(r"{profile}\.ssh\id_ed25519"), "ssh-key", "SSH private key"),
        (format!(r"{profile}\Documents\aws-backup-credentials.txt"), "cloud-creds", "AWS credentials"),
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
struct ProcessMemoryCountersEx {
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
    private_usage: usize,
}

fn query_pid_memory_bytes(pid: u32) -> (u64, u64) {
    if pid == 0 {
        return (0, 0);
    }
    let cache = RAM_CACHE.get_or_init(|| Mutex::new((0, Instant::now() - Duration::from_secs(10), 0, 0)));
    if let Ok(g) = cache.lock() {
        if g.0 == pid && g.1.elapsed() < Duration::from_secs(3) {
            return (g.2, g.3);
        }
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let hproc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let (priv_bytes, ws_bytes) = if hproc != 0 {
        let mut pmc = ProcessMemoryCountersEx {
            cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        let ok = unsafe { K32GetProcessMemoryInfo(hproc, &mut pmc, pmc.cb) != 0 };
        unsafe {
            let _ = CloseHandle(hproc);
        }
        if ok {
            (pmc.private_usage as u64, pmc.working_set_size as u64)
        } else {
            (0, 0)
        }
    } else {
        (0, 0)
    };
    if priv_bytes > 0 || ws_bytes > 0 {
        if let Ok(mut g) = cache.lock() {
            *g = (pid, Instant::now(), priv_bytes, ws_bytes);
        }
    }
    (priv_bytes, ws_bytes)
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

fn query_service_get_status_ipc(timeout_ms: u64) -> Result<Value, String> {
    let mut payload = json!({ "op": "get_status" });
    if let Some(tok) = read_ipc_token() {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("auth_token".to_string(), json!(tok));
        }
    }
    let resp = send_pipe_request(IPC_PIPE, Some(&payload), timeout_ms)?;
    if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let err = resp
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("GetStatus failed");
        if err.contains("unknown variant") {
            let snap = send_pipe_request(IPC_PIPE, Some(&json!({ "op": "snapshot" })), timeout_ms)?;
            if let Some(st) = snap.get("status").cloned() {
                return Ok(st);
            }
        }
        return Err(err.to_string());
    }
    Ok(resp)
}

fn offline_status_fallback() -> Value {
    let cache = OFFLINE_STATUS_CACHE
        .get_or_init(|| Mutex::new((Instant::now() - Duration::from_secs(10), Value::Null)));
    if let Ok(g) = cache.lock() {
        if !g.1.is_null() && g.0.elapsed() < Duration::from_secs(3) {
            return g.1.clone();
        }
    }
    let (svc_running_scm, _) = query_service_state_and_start_type();
    let detail = if svc_running_scm {
        "WinTripwire service is running, but IPC pipe is unreachable."
    } else {
        "WinTripwire service is stopped"
    };
    let result = json!({
        "overall": "DEGRADED",
        "service_running": svc_running_scm,
        "audit_filesystem_enabled": false,
        "auditpol_file_system_success": false,
        "manifest_present": false,
        "sacls_verified": 0,
        "sacls_total": 0,
        "sacl_verified_count": 0,
        "sacl_expected_count": 0,
        "sacl_missing_paths": [],
        "evt_subscribe_active": false,
        "oplock_armed": 0,
        "oplock_active_count": 0,
        "active_watch_count": 0,
        "monitor_pid": null,
        "detail": detail,
        "health_issues": [detail],
        "latest_alert_id": null,
        "latest_alert_at_unix": 0
    });
    if let Ok(mut g) = cache.lock() {
        *g = (Instant::now(), result.clone());
    }
    result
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
        "clipboard_bait_enabled": true,
        "miner_trap_enabled": true,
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

fn fill_decoy_paths(arr: &[Value], mark_planted: bool) -> Vec<Value> {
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
            if mark_planted {
                m.insert("planted".to_string(), json!(true));
            }
            Value::Object(m)
        })
        .collect()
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
    if let Some(clip_on) = cfg.get("clipboard_bait_enabled").and_then(|v| v.as_bool()) {
        CLIPBOARD_GUARD_ENABLED.store(clip_on, Ordering::Release);
    }
    let decoys: Vec<Value> = obj
        .get("decoys")
        .and_then(|v| v.as_array())
        .map(|arr| fill_decoy_paths(arr, false))
        .unwrap_or_default();
    let mut decoy_items: Vec<Value> = obj
        .get("decoy_items")
        .and_then(|v| v.as_array())
        .map(|arr| fill_decoy_paths(arr, true))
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
    if priv_cur == 0 && monitor_pid > 0 {
        let (live_priv, live_ws) = query_pid_memory_bytes(monitor_pid);
        if live_priv > 0 || live_ws > 0 {
            if let Some(m) = metrics.as_object_mut() {
                m.insert("pid".to_string(), json!(monitor_pid));
                if live_priv > 0 {
                    m.insert("private_bytes".to_string(), json!(live_priv));
                }
                if ws_cur == 0 && live_ws > 0 {
                    m.insert("working_set_bytes".to_string(), json!(live_ws));
                }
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
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm == 0 {
        return (false, "UNKNOWN".to_string());
    }
    let name_w = to_wide_nul("WinTripwire");
    let (svc, can_query_config) = match unsafe {
        OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
    } {
        0 => {
            let status_only = unsafe { OpenServiceW(scm, name_w.as_ptr(), SERVICE_QUERY_STATUS) };
            if status_only == 0 {
                let err = unsafe { GetLastError() };
                unsafe {
                    let _ = CloseServiceHandle(scm);
                }
                let state = if err == ERROR_SERVICE_DOES_NOT_EXIST {
                    "NOT_INSTALLED"
                } else {
                    "UNKNOWN"
                };
                return (false, state.to_string());
            }
            (status_only, false)
        }
        h => (h, true),
    };

    let mut status = ServiceStatusRaw::default();
    let running = unsafe { QueryServiceStatus(svc, &mut status) != 0 } && status.current_state == SERVICE_RUNNING;

    let start_type = if can_query_config {
        const _: () = assert!(std::mem::align_of::<QueryServiceConfigRaw>() <= std::mem::align_of::<u64>());
        let mut needed = 0u32;
        let _ = unsafe { QueryServiceConfigW(svc, std::ptr::null_mut(), 0, &mut needed) };
        if needed >= std::mem::size_of::<QueryServiceConfigRaw>() as u32 {
            let word_len = (needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; word_len];
            let cap = (word_len * std::mem::size_of::<u64>()) as u32;
            if unsafe { QueryServiceConfigW(svc, buf.as_mut_ptr().cast::<u8>(), cap, &mut needed) != 0 } {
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

fn query_tray_task_installed() -> bool {
    let schtasks = system32_exe("schtasks.exe");
    Command::new(schtasks)
        .args(["/Query", "/TN", "Win-Tripwire Tray"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn map_ipc_status_to_self_check(
    ipc_status: &Value,
    service_start_type: &str,
    tray_task_ok: bool,
) -> Value {
    let service_running = ipc_status
        .get("service_running")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let audit_filesystem_enabled = ipc_status
        .get("audit_filesystem_enabled")
        .or_else(|| ipc_status.get("auditpol_file_system_success"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let sacls_verified = ipc_status
        .get("sacls_verified")
        .or_else(|| ipc_status.get("sacl_verified_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let sacls_total = ipc_status
        .get("sacls_total")
        .or_else(|| ipc_status.get("sacl_expected_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let manifest_present = ipc_status
        .get("manifest_present")
        .and_then(|v| v.as_bool())
        .unwrap_or(sacls_total > 0);
    let oplock_armed = ipc_status
        .get("oplock_armed")
        .or_else(|| ipc_status.get("oplock_active_count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let evt_subscribe_active = ipc_status
        .get("evt_subscribe_active")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let mut health_issues: Vec<String> = ipc_status
        .get("health_issues")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let sacl_ok = manifest_present && sacls_total > 0 && sacls_verified >= sacls_total;
    let oplock_expected_count = ipc_status
        .get("oplock_expected_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(sacls_total);
    let oplock_missing_paths: Vec<String> = ipc_status
        .get("oplock_missing_paths")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let dropped_events_count = ipc_status
        .get("dropped_events_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let oplocks_complete = oplock_expected_count > 0
        && oplock_armed >= oplock_expected_count
        && oplock_missing_paths.is_empty();
    if health_issues.is_empty() {
        if !service_running {
            health_issues.push("WinTripwire service is stopped".to_string());
        }
        if !audit_filesystem_enabled {
            health_issues.push("Audit File System (Success) is disabled".to_string());
        }
        if !manifest_present {
            health_issues.push("manifest.json not found (run `wtw install`)".to_string());
        } else if !sacl_ok {
            health_issues.push(format!("SACL/decoys incomplete ({sacls_verified}/{sacls_total})"));
        }
        if oplock_expected_count > 0 && oplock_armed == 0 {
            health_issues.push("Oplock monitors are not armed".to_string());
        } else if oplock_expected_count > 0 && oplock_armed < oplock_expected_count {
            health_issues.push(format!(
                "Oplock monitors incomplete ({oplock_armed}/{oplock_expected_count})"
            ));
        }
        if !oplock_missing_paths.is_empty() {
            health_issues.push(format!(
                "{} oplock bait(s) failed to arm",
                oplock_missing_paths.len()
            ));
        }
        if !evt_subscribe_active {
            health_issues.push("EvtSubscribe monitor is not active".to_string());
        }
        if dropped_events_count > 0 {
            health_issues.push(format!(
                "Telemetry queue dropped {dropped_events_count} event(s); coverage degraded"
            ));
        }
    }

    let ok = service_running
        && audit_filesystem_enabled
        && sacl_ok
        && oplocks_complete
        && evt_subscribe_active
        && dropped_events_count == 0
        && health_issues.is_empty();
    let armed = ok
        && ipc_status
            .get("overall")
            .and_then(|v| v.as_str())
            .map(|s| s == "ARMED")
            .unwrap_or(true);
    let service_auto_start = service_start_type == "AUTO_START";
    let detail = if ok {
        ipc_status
            .get("detail")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Health check complete.")
            .to_string()
    } else if !health_issues.is_empty() {
        health_issues.join("; ")
    } else {
        ipc_status
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("Protection setup degraded.")
            .to_string()
    };

    json!({
        "ok": ok,
        "degraded": !ok,
        "service_running": service_running,
        "service_start_type": service_start_type,
        "service_auto_start": service_auto_start,
        "pipe_reachable": true,
        "scheduled_task_installed": tray_task_ok,
        "tray_task_schedule": if tray_task_ok { "ONLOGON (--tray)" } else { "NOT_INSTALLED" },
        "armed": armed,
        "sacl_ok": sacl_ok,
        "audit_filesystem_enabled": audit_filesystem_enabled,
        "manifest_present": manifest_present,
        "sacls_verified": sacls_verified,
        "sacls_total": sacls_total,
        "oplock_armed": oplock_armed,
        "oplock_expected_count": oplock_expected_count,
        "oplock_missing_paths": oplock_missing_paths,
        "evt_subscribe_active": evt_subscribe_active,
        "health_issues": health_issues,
        "detail": detail,
        "can_repair": !ok || !service_auto_start || !tray_task_ok
    })
}

fn stopped_self_check(
    svc_running_scm: bool,
    service_start_type: &str,
    tray_task_ok: bool,
    ipc_error: Option<&str>,
) -> Value {
    let detail = if svc_running_scm {
        match ipc_error.filter(|s| !s.trim().is_empty()) {
            Some(err) => format!("WinTripwire service is running, but IPC query failed: {err}"),
            None => "WinTripwire service is running, but IPC pipe is unreachable".to_string(),
        }
    } else {
        "WinTripwire service is stopped".to_string()
    };
    let service_auto_start = service_start_type == "AUTO_START";
    json!({
        "ok": false,
        "degraded": true,
        "service_running": svc_running_scm,
        "service_start_type": service_start_type,
        "service_auto_start": service_auto_start,
        "pipe_reachable": false,
        "scheduled_task_installed": tray_task_ok,
        "tray_task_schedule": if tray_task_ok { "ONLOGON (--tray)" } else { "NOT_INSTALLED" },
        "armed": false,
        "sacl_ok": false,
        "audit_filesystem_enabled": false,
        "manifest_present": false,
        "sacls_verified": 0,
        "sacls_total": 0,
        "oplock_armed": 0,
        "evt_subscribe_active": false,
        "health_issues": [detail],
        "detail": detail,
        "can_repair": true
    })
}

fn compute_health_check() -> Value {
    let ipc_res = query_service_get_status_ipc(1500);
    let (svc_running_scm, service_start_type) = query_service_state_and_start_type();
    let tray_task_ok = query_tray_task_installed();
    match ipc_res {
        Ok(ref st) => map_ipc_status_to_self_check(st, &service_start_type, tray_task_ok),
        Err(ref err) => stopped_self_check(
            svc_running_scm,
            &service_start_type,
            tray_task_ok,
            Some(err),
        ),
    }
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

#[repr(C)]
#[derive(Default)]
struct OverlappedRaw {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    h_event: isize,
}

#[repr(C)]
struct ShellExecuteInfoWRaw {
    cb_size: u32,
    f_mask: u32,
    hwnd: isize,
    lp_verb: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    n_show: i32,
    h_inst_app: isize,
    lp_id_list: *const core::ffi::c_void,
    lp_class: *const u16,
    hkey_class: isize,
    dw_hot_key: u32,
    h_icon_or_monitor: isize,
    h_process: isize,
}

#[link(name = "kernel32")]
extern "system" {
    fn SetProcessWorkingSetSize(hprocess: isize, dwminimumworkingsetsize: usize, dwmaximumworkingsetsize: usize) -> i32;
    fn GetCurrentThreadId() -> u32;
    fn GetLastError() -> u32;
    fn LoadLibraryA(lplibfilename: *const i8) -> isize;
    fn GetModuleHandleW(lpmodulename: *const u16) -> isize;
    fn GetProcAddress(hmodule: isize, lpprocname: *const i8) -> isize;
    fn OpenProcess(dwdesiredaccess: u32, binherithandle: i32, dwprocessid: u32) -> isize;
    fn CreateFileW(
        lpfilename: *const u16,
        dwdesiredaccess: u32,
        dwsharemode: u32,
        lpsecurityattributes: *const core::ffi::c_void,
        dwcreationdisposition: u32,
        dwflagsandattributes: u32,
        htemplatefile: isize,
    ) -> isize;
    fn ReadFile(
        hfile: isize,
        lpbuffer: *mut u8,
        nnumberofbytestoread: u32,
        lpnumberofbytesread: *mut u32,
        lpoverlapped: *mut OverlappedRaw,
    ) -> i32;
    fn WriteFile(
        hfile: isize,
        lpbuffer: *const u8,
        nnumberofbytestowrite: u32,
        lpnumberofbyteswritten: *mut u32,
        lpoverlapped: *mut OverlappedRaw,
    ) -> i32;
    fn CancelIoEx(hfile: isize, lpoverlapped: *mut OverlappedRaw) -> i32;
    fn GetOverlappedResult(
        hfile: isize,
        lpoverlapped: *const OverlappedRaw,
        lpnumberofbytestransferred: *mut u32,
        bwait: i32,
    ) -> i32;
    fn WaitNamedPipeW(lpnamedpipename: *const u16, ntimeout: u32) -> i32;
    fn CreateMutexW(lpmutexattributes: *const core::ffi::c_void, binitialowner: i32, lpname: *const u16) -> isize;
    fn CreateEventW(lpeventattributes: *const core::ffi::c_void, bmanualreset: i32, binitialstate: i32, lpname: *const u16) -> isize;
    fn ResetEvent(hevent: isize) -> i32;
    fn OpenEventW(dwdesiredaccess: u32, binherithandle: i32, lpname: *const u16) -> isize;
    fn SetEvent(hevent: isize) -> i32;
    fn WaitForSingleObject(hhandle: isize, dwmilliseconds: u32) -> u32;
    fn GetExitCodeProcess(hprocess: isize, lpexitcode: *mut u32) -> i32;
    fn CloseHandle(hobject: isize) -> i32;
    fn K32GetProcessMemoryInfo(hprocess: isize, ppsmemcounters: *mut ProcessMemoryCountersEx, cb: u32) -> i32;
    fn GlobalLock(hmem: isize) -> *const core::ffi::c_void;
    fn GlobalUnlock(hmem: isize) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn ShellExecuteExW(pexecinfo: *mut ShellExecuteInfoWRaw) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(lpmachinename: *const u16, lpdatabasename: *const u16, dwdesiredaccess: u32) -> isize;
    fn OpenServiceW(hscmanager: isize, lpservicename: *const u16, dwdesiredaccess: u32) -> isize;
    fn QueryServiceStatus(hservice: isize, lpservicestatus: *mut ServiceStatusRaw) -> i32;
    fn QueryServiceConfigW(hservice: isize, lpserviceconfig: *mut u8, cbbufsize: u32, pcbbytesneeded: *mut u32) -> i32;
    fn CloseServiceHandle(hscobject: isize) -> i32;
}

#[repr(C)]
#[derive(Default)]
struct PointRaw {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Default)]
struct MsgRaw {
    hwnd: isize,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: PointRaw,
}

type WndProcFn = unsafe extern "system" fn(isize, u32, usize, isize) -> isize;

#[repr(C)]
struct WndClassWRaw {
    style: u32,
    lpfn_wnd_proc: WndProcFn,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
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
    fn IsWindow(hwnd: isize) -> i32;
    fn LoadImageW(hinst: isize, name: *const u16, img_type: u32, cx: i32, cy: i32, fuload: u32) -> isize;
    fn SendMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
    fn GetSystemMetrics(nindex: i32) -> i32;
    fn RegisterClassW(lpwndclass: *const WndClassWRaw) -> u16;
    fn CreateWindowExW(
        dwexstyle: u32,
        lpclassname: *const u16,
        lpwindowname: *const u16,
        dwstyle: u32,
        x: i32,
        y: i32,
        nwidth: i32,
        nheight: i32,
        hwndparent: isize,
        hmenu: isize,
        hinstance: isize,
        lpparam: *const core::ffi::c_void,
    ) -> isize;
    fn DestroyWindow(hwnd: isize) -> i32;
    fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn GetMessageW(lpmsg: *mut MsgRaw, hwnd: isize, wmsgfiltermin: u32, wmsgfiltermax: u32) -> i32;
    fn TranslateMessage(lpmsg: *const MsgRaw) -> i32;
    fn DispatchMessageW(lpmsg: *const MsgRaw) -> isize;
    fn PostQuitMessage(nexitcode: i32);
    fn SetWindowLongPtrW(hwnd: isize, nindex: i32, dwnewlong: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: isize, nindex: i32) -> isize;
    fn AddClipboardFormatListener(hwnd: isize) -> i32;
    fn RemoveClipboardFormatListener(hwnd: isize) -> i32;
    fn OpenClipboard(hwnd: isize) -> i32;
    fn CloseClipboard() -> i32;
    fn GetClipboardData(uformat: u32) -> isize;
    fn GetClipboardOwner() -> isize;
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

fn apply_win32_icons(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    const IMAGE_ICON: u32 = 1;
    const LR_SHARED: u32 = 0x8000;
    const WM_SETICON: u32 = 0x0080;
    const ICON_SMALL: usize = 0;
    const ICON_BIG: usize = 1;
    const SM_CXICON: i32 = 11;
    const SM_CYICON: i32 = 12;
    const SM_CXSMICON: i32 = 49;
    const SM_CYSMICON: i32 = 50;
    unsafe {
        let hinst = GetModuleHandleW(std::ptr::null());
        if hinst == 0 {
            return;
        }
        let res_id = std::ptr::without_provenance::<u16>(1); // MAKEINTRESOURCEW(1) -> RT_GROUP_ICON ID 1
        let big = LoadImageW(
            hinst,
            res_id,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXICON),
            GetSystemMetrics(SM_CYICON),
            LR_SHARED,
        );
        let small = LoadImageW(
            hinst,
            res_id,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_SHARED,
        );
        if big != 0 {
            let _ = SendMessageW(hwnd_raw, WM_SETICON, ICON_BIG, big);
        }
        if small != 0 {
            let _ = SendMessageW(hwnd_raw, WM_SETICON, ICON_SMALL, small);
        }
    }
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
                const SWP_NOACTIVATE: u32 = 0x0010;
                const SWP_ASYNCWINDOWPOS: u32 = 0x4000;
                if IsWindow(hwnd_raw) != 0 {
                    let _ = SetWindowPos(
                        hwnd_raw,
                        HWND_NOTOPMOST,
                        0,
                        0,
                        0,
                        0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS,
                    );
                }
            });
        }
        if attached {
            let _ = AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

fn embedded_app_icon() -> tauri::image::Image<'static> {
    tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png")).unwrap_or_else(|_| {
        let px = [0xFFu8, 0xB0, 0x20, 0xFF].repeat(16 * 16);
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
            apply_win32_icons(hwnd.0 as isize);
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
                apply_win32_icons(hwnd.0 as isize);
                force_hwnd_foreground(hwnd.0 as isize);
            }
            let _ = win.set_focus();
        }
    }
}

async fn run_blocking<T, F>(label: &'static str, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(work)
        .await
        .map_err(|e| format!("{label} task join failed: {e}"))
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n('\\', backslashes));
            backslashes = 0;
            out.push(ch);
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

fn run_elevated_exe_wait(exe: &Path, args: &[&str], cancelled_msg: &str) -> Result<u32, String> {
    const SEE_MASK_NOCLOSEPROCESS: u32 = 0x0000_0040;
    const SEE_MASK_NO_CONSOLE: u32 = 0x0000_8000;
    const SW_HIDE: i32 = 0;
    const ERROR_CANCELLED: u32 = 1223;
    const INFINITE: u32 = 0xFFFF_FFFF;

    let verb_w = to_wide_nul("runas");
    let file_w = to_wide_nul(&exe.to_string_lossy());
    let params_str = args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");
    let params_w = to_wide_nul(&params_str);
    let dir_w = to_wide_nul(
        &exe.parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| r"C:\Windows\System32".to_string()),
    );
    let mut sei = ShellExecuteInfoWRaw {
        cb_size: std::mem::size_of::<ShellExecuteInfoWRaw>() as u32,
        f_mask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE,
        hwnd: 0,
        lp_verb: verb_w.as_ptr(),
        lp_file: file_w.as_ptr(),
        lp_parameters: params_w.as_ptr(),
        lp_directory: dir_w.as_ptr(),
        n_show: SW_HIDE,
        h_inst_app: 0,
        lp_id_list: std::ptr::null(),
        lp_class: std::ptr::null(),
        hkey_class: 0,
        dw_hot_key: 0,
        h_icon_or_monitor: 0,
        h_process: 0,
    };

    if unsafe { ShellExecuteExW(&mut sei) == 0 } {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(cancelled_msg.to_string());
        }
        return Err(format!("Failed requesting UAC elevation (win32 error {err})"));
    }

    let mut exit_code = 1u32;
    if sei.h_process != 0 {
        unsafe {
            let _ = WaitForSingleObject(sei.h_process, INFINITE);
            let _ = GetExitCodeProcess(sei.h_process, &mut exit_code);
            let _ = CloseHandle(sei.h_process);
        }
    }
    Ok(exit_code)
}

fn broker_elevated_wtw_ipc(req_val: &Value) -> Result<Value, String> {
    let _guard = InFlightGuard::acquire(&REPAIR_IN_FLIGHT)
        .ok_or_else(|| "Another Administrator elevation prompt is already open.".to_string())?;
    let wtw = resolve_unified_exe()?;
    let base_dir = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
        .join("win-tripwire");
    fs::create_dir_all(&base_dir)
        .map_err(|e| format!("Failed creating elevation staging dir: {e}"))?;
    let seq = UAC_IPC_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stage_path = base_dir.join(format!("uac-ipc-{}-{stamp}-{seq}.json", std::process::id()));
    let json_bytes = serde_json::to_vec(req_val)
        .map_err(|e| format!("Failed serializing elevated IPC payload: {e}"))?;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stage_path)
            .map_err(|e| format!("Failed staging elevated IPC payload: {e}"))?;
        f.write_all(&json_bytes)
            .map_err(|e| format!("Failed writing elevated IPC payload: {e}"))?;
    }

    let stage_str = stage_path.to_string_lossy().into_owned();
    let res = run_elevated_exe_wait(
        &wtw,
        &["apply-ipc", "--file", &stage_str],
        "Administrator approval was cancelled.",
    );
    let _ = fs::remove_file(&stage_path);
    let exit_code = res?;
    if exit_code != 0 {
        return Err(format!("Elevated wtw command failed (exit code {exit_code})."));
    }
    if let Ok(snap) = send_pipe_request(IPC_PIPE, Some(&json!({ "op": "snapshot" })), 1800) {
        if let Some(cfg) = snap.get("config").cloned() {
            return Ok(json!({ "ok": true, "config": cfg, "entry": Value::Null }));
        }
    }
    Ok(json!({ "ok": true, "entry": Value::Null }))
}

fn run_safe_test_sync() -> Value {
    match send_pipe_request(IPC_PIPE, Some(&json!({ "op": "safe_test" })), 4500) {
        Ok(resp) => resp,
        Err(err) => json!({
            "ok": false,
            "event_4663_confirmed": false,
            "latency_ms": 0,
            "detail": format!("Safe test requires WinTripwire service running ({err}). Run `wtw install` as Administrator.")
        }),
    }
}

fn execute_ipc_sync(payload: Value) -> Result<Value, String> {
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
        "get_status",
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
        "test_webhook",
    ];
    if !read_ops.contains(&op.as_str()) && !write_ops.contains(&op.as_str()) {
        return Err(format!("Blocked unknown IPC op: {op}"));
    }
    if (write_ops.contains(&op.as_str()) || op == "get_status") && !obj.contains_key("auth_token") {
        if let Some(tok) = read_ipc_token() {
            obj.insert("auth_token".to_string(), json!(tok));
        }
    }
    let timeout_ms = if op == "test_webhook" {
        7000
    } else if op == "safe_test" {
        4500
    } else {
        2000
    };
    let req_val = Value::Object(obj);
    match send_pipe_request(IPC_PIPE, Some(&req_val), timeout_ms) {
        Ok(resp) => {
            if resp.get("ok").and_then(|v| v.as_bool()) == Some(false) {
                let err_msg = resp.get("error").and_then(|v| v.as_str()).unwrap_or("");
                if err_msg.starts_with("ELEVATION_REQUIRED:") {
                    return broker_elevated_wtw_ipc(&req_val);
                }
            }
            if op == "set_config" && resp.get("ok").and_then(|v| v.as_bool()) != Some(false) {
                if let Some(clip_on) = resp
                    .get("config")
                    .and_then(|c| c.get("clipboard_bait_enabled"))
                    .and_then(|v| v.as_bool())
                {
                    CLIPBOARD_GUARD_ENABLED.store(clip_on, Ordering::Release);
                }
            }
            Ok(resp)
        }
        Err(err) => {
            if op == "release_network" {
                if let Ok(exe) = resolve_unified_exe() {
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
async fn tripwire_play_alert_sound(force: Option<bool>) -> bool {
    let f = force.unwrap_or(false);
    run_blocking("alert sound", move || play_alert_wav(f))
        .await
        .unwrap_or(false)
}

#[tauri::command]
fn tripwire_get_alert_sound_muted() -> bool {
    is_alert_sound_muted()
}

#[tauri::command]
async fn tripwire_set_alert_sound_muted(muted: bool) -> bool {
    alert_sound_muted_state().store(muted, Ordering::Release);
    let _ = run_blocking("save mute flag", move || {
        let path = sound_mute_flag_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, if muted { b"1" } else { b"0" });
    })
    .await;
    muted
}

#[tauri::command]
fn tripwire_take_pending_alert(state: tauri::State<'_, PendingAlertState>) -> Option<Value> {
    state.0.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
async fn tripwire_run_safe_test() -> Result<Value, String> {
    run_blocking("safe test", run_safe_test_sync).await
}

#[tauri::command]
async fn tripwire_status() -> Result<Value, String> {
    run_blocking("status", || {
        query_service_get_status_ipc(1200)
            .or_else(|_| send_pipe_request(STATUS_PIPE, None, 1200))
            .unwrap_or_else(|_| offline_status_fallback())
    })
    .await
}

#[tauri::command]
async fn tripwire_snapshot() -> Result<Value, String> {
    run_blocking("snapshot", || {
        match send_pipe_request(IPC_PIPE, Some(&json!({ "op": "snapshot" })), 1600) {
            Ok(v) => enrich_snapshot(v, false),
            Err(_) => {
                let st = match send_pipe_request(STATUS_PIPE, None, 800) {
                    Ok(v) => v,
                    Err(_) => offline_status_fallback(),
                };
                enrich_snapshot(json!({ "status": st }), true)
            }
        }
    })
    .await
}

#[tauri::command]
async fn tripwire_ipc(payload: Value) -> Result<Value, String> {
    run_blocking("ipc", move || execute_ipc_sync(payload)).await?
}

#[tauri::command]
fn tripwire_preview_synthetic(category: String) -> Result<Value, String> {
    Ok(synthetic_preview(&category))
}

#[tauri::command]
async fn tripwire_self_check() -> Result<Value, String> {
    run_blocking("self check", || {
        let mut val = compute_health_check();
        let first_run = FIRST_RUN_FLAG.swap(false, Ordering::AcqRel);
        if let Some(obj) = val.as_object_mut() {
            obj.insert("first_run".to_string(), json!(first_run));
        }
        val
    })
    .await
}

#[tauri::command]
async fn tripwire_repair() -> Result<Value, String> {
    run_blocking("self repair", || {
        let _guard = InFlightGuard::acquire(&REPAIR_IN_FLIGHT)
            .ok_or_else(|| "Self-repair is already in progress.".to_string())?;
        let current = compute_health_check();
        let needs_admin = !current
            .get("ok")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || !current
                .get("scheduled_task_installed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if needs_admin {
            let user_profile = env::var("USERPROFILE").unwrap_or_default();
            let appdata = env::var("APPDATA").unwrap_or_default();
            let local_appdata = env::var("LOCALAPPDATA").unwrap_or_default();
            let (exe, subargs): (PathBuf, Vec<&str>) = (
                resolve_unified_exe()?,
                vec![
                    "install",
                    "--silent",
                    "--user-profile",
                    &user_profile,
                    "--appdata",
                    &appdata,
                    "--local-appdata",
                    &local_appdata,
                ],
            );
            let exit_code = run_elevated_exe_wait(
                &exe,
                &subargs,
                "Self-repair elevation was cancelled by the user.",
            )?;
            if exit_code != 0 {
                return Err(format!(
                    "Elevated self-repair failed (exit code {exit_code}). Run `Win-TripWire.exe install` as Administrator for full diagnostics."
                ));
            }
        }
        Ok(compute_health_check())
    })
    .await?
}

#[tauri::command]
async fn tripwire_export_report(alert_json: Value) -> Result<String, String> {
    run_blocking("export report", move || {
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
        let base_stem = if safe_id.is_empty() {
            format!("win-tripwire-report-{stamp}")
        } else {
            format!("win-tripwire-report-{safe_id}")
        };
        let pretty = serde_json::to_string_pretty(&alert_json)
            .map_err(|e| format!("Failed formatting report JSON: {e}"))?;
        let mut chosen_path = downloads.join(format!("{base_stem}.json"));
        let mut file_res = OpenOptions::new().write(true).create_new(true).open(&chosen_path);
        if file_res.is_err() {
            let seq = UAC_IPC_SEQ.fetch_add(1, Ordering::Relaxed);
            chosen_path = downloads.join(format!("{base_stem}-{stamp}-{seq}.json"));
            file_res = OpenOptions::new().write(true).create_new(true).open(&chosen_path);
        }
        let mut file = file_res.map_err(|e| format!("Failed saving report file: {e}"))?;
        file.write_all(pretty.as_bytes())
            .map_err(|e| format!("Failed writing report file: {e}"))?;
        Ok(chosen_path.to_string_lossy().into_owned())
    })
    .await?
}

#[tauri::command]
async fn tripwire_open_virustotal(sha256: String) -> Result<(), String> {
    let trimmed = sha256.trim().to_string();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid SHA-256 hash".to_string());
    }
    run_blocking("open virustotal", move || {
        let url = format!("https://www.virustotal.com/gui/file/{trimmed}");
        let explorer = system32_exe("explorer.exe");
        Command::new(explorer)
            .arg(&url)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed opening VirusTotal URL: {e}"))?;
        Ok(())
    })
    .await?
}

fn parse_cli_args_from<I, S>(iter: I) -> (Option<String>, bool, bool)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut incident_id = None;
    let mut first_run = false;
    let mut tray_mode = false;
    let mut args = iter.into_iter();
    while let Some(arg_ref) = args.next() {
        let arg = arg_ref.as_ref();
        if arg == "--first-run" {
            first_run = true;
        } else if arg == "--tray" {
            tray_mode = true;
        } else if arg == "--incident" {
            if let Some(id_ref) = args.next() {
                let trimmed = id_ref.as_ref().trim().to_string();
                if !trimmed.is_empty() {
                    incident_id = Some(trimmed);
                }
            }
        } else if let Some(rest) = arg.strip_prefix("--incident=") {
            let trimmed = rest.trim().to_string();
            if !trimmed.is_empty() {
                incident_id = Some(trimmed);
            }
        }
    }
    (incident_id, first_run, tray_mode)
}

fn parse_cli_args() -> (Option<String>, bool, bool) {
    parse_cli_args_from(env::args().skip(1))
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

fn detect_crypto_address(candidate: &str) -> Option<&'static str> {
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
    if (s.starts_with('1') || s.starts_with('3')) && (26..=35).contains(&s.len()) && is_base58(s) {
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

fn detect_clipboard_swap(before: &str, after: &str) -> Option<(&'static str, &'static str)> {
    let b_kind = detect_crypto_address(before)?;
    let a_kind = detect_crypto_address(after)?;
    (before.trim() != after.trim()).then_some((b_kind, a_kind))
}

struct Session1ClipboardCtx {
    hwnd: isize,
    prev_text: String,
}

fn read_clipboard_unicode_text(hwnd: isize) -> Option<String> {
    const CF_UNICODETEXT: u32 = 13;
    if unsafe { OpenClipboard(hwnd) } == 0 {
        return None;
    }
    let text = (|| -> Option<String> {
        let handle = unsafe { GetClipboardData(CF_UNICODETEXT) };
        if handle == 0 {
            return None;
        }
        let ptr = unsafe { GlobalLock(handle) } as *const u16;
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while len < 4096 {
            if unsafe { *ptr.add(len) } == 0 {
                break;
            }
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let s = String::from_utf16_lossy(slice);
        unsafe {
            let _ = GlobalUnlock(handle);
        }
        Some(s)
    })();
    unsafe {
        let _ = CloseClipboard();
    }
    text
}

unsafe extern "system" fn session1_clipboard_wnd_proc(
    hwnd: isize,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    const GWLP_USERDATA: i32 = -21;
    const WM_CLIPBOARDUPDATE: u32 = 0x031D;
    const WM_CLOSE: u32 = 0x0010;
    const WM_DESTROY: u32 = 0x0002;
    if msg == WM_CLIPBOARDUPDATE {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Session1ClipboardCtx;
        if !ptr.is_null() {
            let ctx = &mut *ptr;
            if !CLIPBOARD_GUARD_ENABLED.load(Ordering::Acquire) {
                ctx.prev_text.clear();
                return 0;
            }
            if let Some(cur_text) = read_clipboard_unicode_text(ctx.hwnd) {
                if let Some((from_kind, to_kind)) = detect_clipboard_swap(&ctx.prev_text, &cur_text) {
                        let mut owner_pid = 0u32;
                        let owner_hwnd = GetClipboardOwner();
                        if owner_hwnd != 0 {
                            let _ = GetWindowThreadProcessId(owner_hwnd, &mut owner_pid);
                        }
                        if owner_pid != std::process::id() {
                            let mut payload = json!({
                                "op": "report_clipboard_swap",
                                "owner_pid": owner_pid,
                                "from_kind": from_kind,
                                "to_kind": to_kind,
                            });
                            if let Some(tok) = read_ipc_token() {
                                if let Some(obj) = payload.as_object_mut() {
                                    obj.insert("auth_token".to_string(), json!(tok));
                                }
                            }
                            thread::spawn(move || {
                                let _ = send_pipe_request(IPC_PIPE, Some(&payload), 1500);
                            });
                        }
                    }
                ctx.prev_text = cur_text;
            }
        }
        return 0;
    }
    if msg == WM_CLOSE {
        let _ = DestroyWindow(hwnd);
        return 0;
    }
    if msg == WM_DESTROY {
        PostQuitMessage(0);
        return 0;
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

fn spawn_session1_clipboard_monitor(
    stop_watcher: Arc<AtomicBool>,
) -> (Arc<AtomicIsize>, thread::JoinHandle<()>) {
    let hwnd_slot = Arc::new(AtomicIsize::new(0));
    let hwnd_ref = hwnd_slot.clone();
    let handle = thread::spawn(move || {
        const HWND_MESSAGE: isize = -3;
        const GWLP_USERDATA: i32 = -21;
        let class_name = to_wide_nul("WinTripwireSession1Clipboard");
        let win_name = to_wide_nul("WinTripwireClipboardTray");
        let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
        let wc = WndClassWRaw {
            style: 0,
            lpfn_wnd_proc: session1_clipboard_wnd_proc,
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: hinst,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: std::ptr::null(),
            lpsz_class_name: class_name.as_ptr(),
        };
        unsafe {
            let _ = RegisterClassW(&wc);
        }
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                win_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                0,
                hinst,
                std::ptr::null(),
            )
        };
        if hwnd == 0 || unsafe { AddClipboardFormatListener(hwnd) == 0 } {
            if hwnd != 0 {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            return;
        }
        let mut ctx = Box::new(Session1ClipboardCtx {
            hwnd,
            prev_text: read_clipboard_unicode_text(hwnd).unwrap_or_default(),
        });
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&mut *ctx as *mut Session1ClipboardCtx) as isize);
        }
        hwnd_ref.store(hwnd, Ordering::Release);

        let mut msg = MsgRaw::default();
        while !stop_watcher.load(Ordering::Acquire) {
            let ret = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
            if ret <= 0 {
                break;
            }
            unsafe {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        }

        hwnd_ref.store(0, Ordering::Release);
        unsafe {
            let _ = RemoveClipboardFormatListener(hwnd);
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        drop(ctx);
    });
    (hwnd_slot, handle)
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
                            if let Some(tray) = handle.tray_by_id("main-tray") {
                                let _ = tray.set_tooltip(Some("Win-Tripwire — Alert"));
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

fn update_tray_tooltip_once(handle: &tauri::AppHandle) {
    let st = query_service_get_status_ipc(800)
        .or_else(|_| send_pipe_request(STATUS_PIPE, None, 800))
        .ok();
    let label = match st {
        Some(ref s) => {
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let latest_at = s.get("latest_alert_at_unix").and_then(|v| v.as_u64()).unwrap_or(0);
            let armed = s.get("overall").and_then(|v| v.as_str()) == Some("ARMED");
            if latest_at > 0 && now_secs.saturating_sub(latest_at) <= 60 {
                "Win-Tripwire — Alert"
            } else if armed {
                "Win-Tripwire — Armed"
            } else {
                "Win-Tripwire — Alert"
            }
        }
        None => "Win-Tripwire — Alert",
    };
    if let Some(tray) = handle.tray_by_id("main-tray") {
        let _ = tray.set_tooltip(Some(label));
    }
}

fn spawn_tray_tooltip_updater(handle: tauri::AppHandle, stop_watcher: Arc<AtomicBool>) {
    thread::spawn(move || {
        while !stop_watcher.load(Ordering::Acquire) {
            update_tray_tooltip_once(&handle);
            for _ in 0..20 {
                if stop_watcher.load(Ordering::Acquire) {
                    return;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    });
}

// ponytail: deleted duplicate to_wide_z; callers use to_wide_nul

#[cfg_attr(mobile, tauri::mobile_entry_point)]
#[tauri::command]
async fn check_for_update(app: tauri::AppHandle) -> Result<Value, String> {
    let current_version = app.package_info().version.to_string();
    let updater = match app.updater() {
        Ok(u) => u,
        Err(err) => {
            return Ok(json!({
                "available": false,
                "currentVersion": current_version,
                "latestVersion": Value::Null,
                "notes": Value::Null,
                "date": Value::Null,
                "status": "unavailable",
                "message": format!("Updater unavailable: {err}")
            }));
        }
    };
    match updater.check().await {
        Ok(Some(update)) => Ok(json!({
            "available": true,
            "currentVersion": current_version,
            "latestVersion": update.version,
            "notes": update.body.unwrap_or_default(),
            "date": update.date.map(|d| d.to_string()).unwrap_or_default(),
            "status": "available",
            "message": format!("Version v{} is ready to install.", update.version)
        })),
        Ok(None) => Ok(json!({
            "available": false,
            "currentVersion": current_version,
            "latestVersion": current_version,
            "notes": Value::Null,
            "date": Value::Null,
            "status": "up_to_date",
            "message": "You are running the latest version."
        })),
        Err(err) => Ok(json!({
            "available": false,
            "currentVersion": current_version,
            "latestVersion": Value::Null,
            "notes": Value::Null,
            "date": Value::Null,
            "status": "offline",
            "message": format!("Could not reach GitHub Releases ({err}).")
        })),
    }
}

#[tauri::command]
async fn download_and_install_update(app: tauri::AppHandle) -> Result<Value, String> {
    let updater = app
        .updater()
        .map_err(|err| format!("Updater unavailable: {err}"))?;
    let update = updater
        .check()
        .await
        .map_err(|err| format!("Update check failed: {err}"))?
        .ok_or_else(|| "Already up to date.".to_string())?;

    let app_for_progress = app.clone();
    let downloaded_acc = Arc::new(AtomicU64::new(0));
    let started = Instant::now();

    let downloaded_acc_chunk = downloaded_acc.clone();
    let bytes = update
        .download(
            move |chunk_len, content_len| {
                let done = downloaded_acc_chunk.fetch_add(chunk_len as u64, Ordering::Relaxed)
                    + chunk_len as u64;
                let total = content_len.unwrap_or(0);
                let elapsed_s = started.elapsed().as_secs_f64().max(0.001);
                let speed_mbps = (done as f64 / (1024.0 * 1024.0)) / elapsed_s;
                let percent = if total > 0 {
                    ((done as f64 / total as f64) * 100.0).min(100.0)
                } else {
                    0.0
                };
                let _ = app_for_progress.emit(
                    "update-progress",
                    json!({
                        "downloadedBytes": done,
                        "totalBytes": total,
                        "percent": (percent * 10.0).round() / 10.0,
                        "speedMbps": (speed_mbps * 100.0).round() / 100.0
                    }),
                );
            },
            || {},
        )
        .await
        .map_err(|err| format!("Download failed: {err}"))?;

    update
        .install(bytes)
        .map_err(|err| format!("Install failed: {err}"))?;

    app.restart();
}

pub fn run() {
    let (cli_incident_id, first_run, tray_mode) = parse_cli_args();
    FIRST_RUN_FLAG.store(first_run, Ordering::Release);
    let mutex_name = to_wide_nul("Local\\WinTripwireDesktopSingleInstance");
    let instance_mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
    let already_running = instance_mutex != 0 && unsafe { GetLastError() } == 183;
    if already_running {
        if let Some(ref inc_id) = cli_incident_id {
            let _ = execute_ipc_sync(json!({ "op": "ack_incident", "alert_id": inc_id }));
        }
        if !tray_mode || cli_incident_id.is_some() {
            let ev_name = to_wide_nul("Local\\WinTripwireFocusMainEvent");
            let ev = unsafe { OpenEventW(0x0002, 0, ev_name.as_ptr()) };
            if ev != 0 {
                unsafe {
                    let _ = SetEvent(ev);
                    let _ = CloseHandle(ev);
                }
            }
        }
        unsafe {
            let _ = CloseHandle(instance_mutex);
        }
        return;
    }

    let focus_ev_name = to_wide_nul("Local\\WinTripwireFocusMainEvent");
    let focus_event = unsafe { CreateEventW(std::ptr::null(), 0, 0, focus_ev_name.as_ptr()) };

    let initial_pending = cli_incident_id
        .as_ref()
        .map(|id| json!({ "alert_id": id }));
    let stop_watcher = Arc::new(AtomicBool::new(false));
    let stop_clone = stop_watcher.clone();
    let stop_quit = stop_watcher.clone();
    let built = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(PendingAlertState(Mutex::new(initial_pending)))
        .setup(move |app| {
            let open_item = MenuItem::with_id(app, "open_dashboard", "Open Dashboard", true, None::<&str>)?;
            let safe_test_item = MenuItem::with_id(app, "run_safe_test", "Run Safe Test", true, None::<&str>)?;
            let status_item = MenuItem::with_id(app, "tray_status", "Status", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit_tray", "Quit Tray", true, None::<&str>)?;
            let tray_menu = Menu::with_items(app, &[&open_item, &safe_test_item, &status_item, &quit_item])?;

            let quit_flag = stop_quit.clone();
            TrayIconBuilder::with_id("main-tray")
                .icon(embedded_app_icon())
                .tooltip("Win-Tripwire — Armed")
                .menu(&tray_menu)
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
                .on_menu_event(move |app_handle, event| match event.id.as_ref() {
                    "open_dashboard" => {
                        focus_main_window(app_handle);
                    }
                    "run_safe_test" => {
                        let ah = app_handle.clone();
                        thread::spawn(move || {
                            let _ = run_safe_test_sync();
                            update_tray_tooltip_once(&ah);
                        });
                    }
                    "tray_status" => {
                        let ah = app_handle.clone();
                        thread::spawn(move || update_tray_tooltip_once(&ah));
                        focus_main_window(app_handle);
                    }
                    "quit_tray" => {
                        SHOULD_QUIT_TRAY.store(true, Ordering::Release);
                        quit_flag.store(true, Ordering::Release);
                        app_handle.exit(0);
                    }
                    _ => {}
                })
                .build(app)?;

            if !tray_mode || cli_incident_id.is_some() {
                focus_main_window(app.handle());
            } else {
                trim_process_working_set();
            }

            if let Some(ref inc_id) = cli_incident_id {
                let _ = play_alert_wav(false);
                let ack_id = inc_id.clone();
                thread::spawn(move || {
                    let _ = execute_ipc_sync(json!({ "op": "ack_incident", "alert_id": ack_id }));
                });
            }

            spawn_alert_pipe_listener(app.handle().clone(), stop_clone.clone());
            spawn_tray_tooltip_updater(app.handle().clone(), stop_clone.clone());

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
                                let has_pending = snap
                                    .get("pending_incidents")
                                    .and_then(|v| v.as_array())
                                    .is_some_and(|p| !p.is_empty());
                                if has_pending {
                                    if let Some(alert_val) = snap
                                        .get("alerts")
                                        .and_then(|a| a.as_array())
                                        .and_then(|a| a.last())
                                        .cloned()
                                        .filter(|v| !v.is_null())
                                    {
                                        dispatch_foreground_alert(&focus_handle, alert_val);
                                        continue;
                                    }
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
            Ok(())
        })
        .on_window_event(move |window, event| match event {
            WindowEvent::Focused(focused) => {
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    let minimized = win.is_minimized().unwrap_or(false);
                    let active = *focused && !minimized;
                    let _ = win.emit("tripwire://window-active", active);
                    set_webview_memory_level(&win, !active);
                    if !active {
                        trim_process_working_set();
                    }
                }
            }
            WindowEvent::Resized(_) => {
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    if win.is_minimized().unwrap_or(false) {
                        let _ = win.emit("tripwire://window-active", false);
                        set_webview_memory_level(&win, true);
                        trim_process_working_set();
                    }
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                if let Some(win) = window.app_handle().get_webview_window(window.label()) {
                    let _ = win.emit("tripwire://window-active", false);
                    let _ = win.destroy();
                }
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
            tripwire_set_alert_sound_muted,
            check_for_update,
            download_and_install_update
        ])
        .build(tauri::generate_context!());

    let (clip_hwnd, clip_handle) = spawn_session1_clipboard_monitor(stop_watcher.clone());

    match built {
        Ok(app) => {
            app.run(|_handle, event| {
                if let tauri::RunEvent::ExitRequested { api, .. } = event {
                    if !SHOULD_QUIT_TRAY.load(Ordering::Acquire) {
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
    let hwnd_raw = clip_hwnd.load(Ordering::Acquire);
    if hwnd_raw != 0 {
        unsafe {
            let _ = PostMessageW(hwnd_raw, 0x0010, 0, 0);
        }
    }
    let _ = clip_handle.join();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tray_first_run_and_incident_cli_flags() {
        assert_eq!(
            parse_cli_args_from(["--tray"]),
            (None, false, true)
        );
        assert_eq!(
            parse_cli_args_from(["--first-run", "--incident", "abc-123"]),
            (Some("abc-123".to_string()), true, false)
        );
    }

    #[test]
    fn detects_crypto_clipboard_swaps_without_false_positives() {
        assert_eq!(
            detect_clipboard_swap(
                "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"
            ),
            Some(("BTC-Bech32", "ETH-ERC20"))
        );
        assert_eq!(detect_clipboard_swap("hello world", "0x71C7656EC7ab88b098defB751B7401B5f6d8976F"), None);
    }

    #[test]
    fn send_pipe_request_times_out_overlapped_without_leaking_threads() {
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateNamedPipeW(
                lpname: *const u16,
                dwopenmode: u32,
                dwpipemode: u32,
                nmaxinstances: u32,
                noutbuffersize: u32,
                ninbuffersize: u32,
                ndefaulttimeout: u32,
                lpsecurityattributes: *const core::ffi::c_void,
            ) -> isize;
            fn ConnectNamedPipe(hnamedpipe: isize, lpoverlapped: *mut OverlappedRaw) -> i32;
            fn DisconnectNamedPipe(hnamedpipe: isize) -> i32;
        }
        let pipe_str = format!(r"\\.\pipe\wtw-tauri-timeout-test-{}", std::process::id());
        let pipe_w = to_wide_nul(&pipe_str);
        let h = unsafe {
            CreateNamedPipeW(
                pipe_w.as_ptr(),
                0x0000_0003 | 0x4000_0000 | 0x0008_0000,
                0,
                1,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(h, -1);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = stop.clone();
        let srv = thread::spawn(move || {
            let _ = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) };
            while !stop_c.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(20));
            }
            unsafe {
                let _ = DisconnectNamedPipe(h);
                let _ = CloseHandle(h);
            }
        });
        thread::sleep(Duration::from_millis(30));
        let t0 = Instant::now();
        let err = send_pipe_request(&pipe_str, Some(&json!({ "op": "snapshot" })), 180)
            .expect_err("stalled pipe should time out cleanly");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(t0.elapsed() < Duration::from_millis(1200));
        stop.store(true, Ordering::Release);
        let _ = srv.join();
    }

    #[test]
    fn self_check_mapping_from_ipc_get_status_returns_not_degraded_without_local_probes() {
        let ipc_payload = json!({
            "ok": true,
            "overall": "ARMED",
            "service_running": true,
            "audit_filesystem_enabled": true,
            "auditpol_file_system_success": true,
            "manifest_present": true,
            "sacls_verified": 12,
            "sacls_total": 12,
            "sacl_verified_count": 12,
            "sacl_expected_count": 12,
            "oplock_armed": 12,
            "oplock_active_count": 12,
            "evt_subscribe_active": true,
            "health_issues": [],
            "detail": "All telemetry layers verified live (12 SACL + 12 oplock watches)."
        });

        let check = map_ipc_status_to_self_check(&ipc_payload, "AUTO_START", true);
        assert_eq!(check.get("degraded").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(check.get("ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(check.get("service_running").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(check.get("sacl_ok").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(check.get("armed").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            check.get("health_issues").and_then(|v| v.as_array()).map(|a| a.len()),
            Some(0)
        );
    }

    #[test]
    fn stopped_self_check_reports_service_stopped_without_privilege_or_manifest_noise() {
        let stopped = stopped_self_check(false, "AUTO_START", true, None);
        assert_eq!(stopped.get("degraded").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(stopped.get("ok").and_then(|v| v.as_bool()), Some(false));
        assert_eq!(
            stopped.get("detail").and_then(|v| v.as_str()),
            Some("WinTripwire service is stopped")
        );

        let running_err = stopped_self_check(
            true,
            "AUTO_START",
            true,
            Some("Failed opening \\\\.\\pipe\\win-tripwire-ipc (win32 error 5)"),
        );
        assert!(running_err
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("win32 error 5"));
    }
}
