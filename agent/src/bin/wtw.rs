use serde_json::{json, Value};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};
use tripwire_core::{audit, decoys, monitor, response};
use windows::core::w;
use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleMode, SetConsoleOutputCP, CONSOLE_MODE,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy)]
struct Ansi {
    enabled: bool,
}

impl Ansi {
    fn init(no_color_flag: bool) -> Self {
        unsafe {
            let _ = SetConsoleOutputCP(65001);
        }
        if no_color_flag || env::var_os("NO_COLOR").is_some() {
            return Self { enabled: false };
        }
        let enabled = unsafe {
            match GetStdHandle(STD_OUTPUT_HANDLE) {
                Ok(h) if !h.is_invalid() => {
                    let mut mode = CONSOLE_MODE::default();
                    if GetConsoleMode(h, &mut mode).is_ok() {
                        let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            }
        };
        Self { enabled }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn yellow(&self, s: &str) -> String {
        self.paint("38;2;252;238;10", s)
    }

    fn cyan(&self, s: &str) -> String {
        self.paint("38;2;0;240;255", s)
    }

    fn magenta(&self, s: &str) -> String {
        self.paint("38;2;255;42;133", s)
    }

    fn white(&self, s: &str) -> String {
        self.paint("1;38;2;250;250;250", s)
    }

    fn muted(&self, s: &str) -> String {
        self.paint("38;2;161;161;170", s)
    }
}

fn print_banner(c: Ansi) {
    let lines = [
        "██╗    ██╗████████╗██╗    ██╗",
        "██║    ██║╚══██╔══╝██║    ██║",
        "██║ █╗ ██║   ██║   ██║ █╗ ██║",
        "██║███╗██║   ██║   ██║███╗██║",
        "╚███╔███╔╝   ██║   ╚███╔███╔╝",
        " ╚══╝╚══╝    ╚═╝    ╚══╝╚══╝ ",
    ];
    for l in lines {
        println!("{}", c.yellow(l));
    }
    println!(
        "{} {}",
        c.white(&format!("Win-Tripwire CLI v{VERSION}")),
        c.muted("— Native Rust Sensor & Containment Control")
    );
    println!();
}

fn print_cmd_row(c: Ansi, sig: &str, desc: &str) {
    println!("  {}  {desc}", c.cyan(&format!("{sig:<28}")));
}

fn print_global_help(c: Ansi) {
    print_banner(c);
    println!("{}", c.yellow("USAGE"));
    println!("  wtw [COMMAND] [OPTIONS]");
    println!();
    println!("{}", c.yellow("Everyday"));
    print_cmd_row(c, "status [--json]", "Show live service, sensor & containment status");
    print_cmd_row(c, "ui", "Open Win-Tripwire Command Deck GUI");
    print_cmd_row(c, "alerts [--limit N]", "List caught incidents & offending processes");
    print_cmd_row(c, "test", "Run kernel Oplock + Event 4663 safe probe (<100ms)");
    print_cmd_row(c, "doctor [--fix]", "Diagnose auditing, SACLs, Oplocks, PATH & binaries");
    println!();
    println!("{}", c.yellow("When something trips"));
    print_cmd_row(c, "trust <id>", "Trust process by SHA-256 + Authenticode signer");
    print_cmd_row(c, "kill <id>", "Terminate offending process tree immediately");
    print_cmd_row(c, "resume <id>", "Resume frozen process tree & release its WFP block");
    print_cmd_row(c, "release [id]", "Release active WFP outbound isolation filters");
    print_cmd_row(c, "report <id>", "Print full forensic report for incident <id>");
    print_cmd_row(c, "reports", "List incidents and exported JSON reports");
    println!();
    println!("{}", c.yellow("Setup"));
    print_cmd_row(c, "install", "Plant decoys, attach SACLs & start WinTripwire service");
    print_cmd_row(c, "baits [--rearm]", "Inspect decoys or re-arm missing decoy files/SACLs");
    print_cmd_row(c, "mode [alert|balanced|strict]", "Inspect or switch protection response tier");
    print_cmd_row(c, "clipboard [on|off]", "Enable/disable crypto clipboard hijack guard");
    print_cmd_row(c, "miner [on|off]", "Enable/disable Stratum loopback miner trap");
    print_cmd_row(c, "uninstall", "Stop service, release WFP filters & remove decoys");
    println!();
    println!("{}", c.muted("Global options: --help | --version | --no-color | --json"));
    println!("{}", c.muted("Run `wtw <command> --help` for command usage."));
}

fn print_cmd_help(c: Ansi, cmd: &str) -> bool {
    let msg = match cmd {
        "status" => "wtw status [--json] — Query live WinTripwire service status, active watches, SACLs & telemetry.",
        "ui" => "wtw ui — Launch Win-Tripwire.exe desktop console.",
        "alerts" => "wtw alerts [--limit N] [--json] — Display caught incidents (default limit 15).",
        "test" => "wtw test [--json] — Trigger isolated kernel Oplock & Event 4663 safe verification.",
        "doctor" => "wtw doctor [--fix] — Audit service, AuditPol, SACLs, Oplocks, PATH & app icon; --fix repairs missing items.",
        "trust" => "wtw trust <id> — Add verified SHA-256 + signer rule for incident <id> (UUID, prefix, index, or 'latest').",
        "kill" => "wtw kill <id> — Terminate offending process tree for incident <id> (UUID, prefix, index, or 'latest').",
        "resume" => "wtw resume <id> — Resume frozen process tree once (LetGoOnce) and lift its WFP block.",
        "release" => "wtw release [id] — Release WFP outbound isolation filters for <id> or all Win-Tripwire filters.",
        "report" => "wtw report <id> [--json] — Print detailed process forensics, timeline, and hashes for <id>.",
        "reports" => "wtw reports — List caught alerts and exported incident report files.",
        "install" => "wtw install [--silent] — Install service, arm decoys/SACLs/Oplocks, register PATH & Start Menu shortcuts.",
        "baits" => "wtw baits [--rearm] [--json] — List armed decoys; --rearm replants any missing bait.",
        "mode" => "wtw mode [alert|balanced|strict] — Show or set protection tier over IPC.",
        "clipboard" => "wtw clipboard [on|off] — Show or toggle crypto clipboard hijack monitor.",
        "miner" => "wtw miner [on|off] — Show or toggle Stratum loopback miner trap.",
        "uninstall" => "wtw uninstall [--silent] — Release WFP filters, remove service, decoys, PATH & Start Menu shortcuts.",
        _ => return false,
    };
    println!("{}", c.white(msg));
    true
}

fn locate_sibling_exe(name: &str) -> Option<PathBuf> {
    let exe_dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let mut candidates = vec![exe_dir.join(name)];
    if let Some(parent) = exe_dir.parent() {
        candidates.push(parent.join(name));
        candidates.push(parent.join("dist").join(name));
        candidates.push(parent.join("bin").join(name));
        candidates.push(parent.join("agent").join("target").join("release").join(name));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn ipc_call_with_token(data_dir: &Path, mut payload: Value) -> Result<Value, String> {
    if let Some(tok) = monitor::read_best_ipc_token(data_dir) {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("auth_token".to_string(), Value::String(tok));
        }
    }
    monitor::send_ipc_json(&payload)
}

fn fetch_snapshot() -> Result<Value, String> {
    let res = monitor::send_ipc_json(&json!({ "op": "snapshot" }))?;
    if let Some(inner) = res.get("snapshot") {
        return Ok(inner.clone());
    }
    if res.get("status").is_some() || res.get("config").is_some() {
        return Ok(res);
    }
    Err("IPC snapshot response missing status/config payload".to_string())
}

fn short_id(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

fn resolve_alert<'a>(alerts: &'a [Value], query: &str) -> Result<&'a Value, String> {
    if alerts.is_empty() {
        return Err("No recorded alerts yet.".to_string());
    }
    if query.eq_ignore_ascii_case("latest") {
        return Ok(&alerts[alerts.len() - 1]);
    }
    if let Ok(idx) = query.parse::<usize>() {
        if idx >= 1 && idx <= alerts.len() {
            // 1 = most recent (matches `wtw alerts` order)
            return Ok(&alerts[alerts.len() - idx]);
        }
    }
    let ql = query.to_ascii_lowercase();
    if let Some(exact) = alerts.iter().find(|a| {
        a.get("alert_id")
            .and_then(|v| v.as_str())
            .is_some_and(|id| id.eq_ignore_ascii_case(&ql))
    }) {
        return Ok(exact);
    }
    let matches: Vec<&Value> = alerts
        .iter()
        .filter(|a| {
            a.get("alert_id")
                .and_then(|v| v.as_str())
                .is_some_and(|id| id.to_ascii_lowercase().starts_with(&ql))
        })
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("No alert matches ID '{query}'. Run `wtw alerts` to inspect IDs.")),
        n => Err(format!("Ambiguous prefix '{query}' matched {n} alerts; provide more characters.")),
    }
}

fn cmd_status(c: Ansi, data_dir: &Path, as_json: bool) -> Result<i32, String> {
    let status = monitor::query_live_status(data_dir);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
        );
        return Ok(if status.overall == "ARMED" { 0 } else { 3 });
    }
    print_banner(c);
    let badge = if status.overall == "ARMED" {
        c.cyan("[ARMED]")
    } else {
        c.magenta(&format!("[{}]", status.overall))
    };
    println!("  {:<18} {badge}", c.muted("State"));
    println!(
        "  {:<18} {}",
        c.muted("Service PID"),
        status
            .monitor_pid
            .map(|p| p.to_string())
            .unwrap_or_else(|| "offline".into())
    );
    println!(
        "  {:<18} {}/{} SACL verified · {} Oplock active",
        c.muted("Sensors"),
        status.sacl_verified_count,
        status.sacl_expected_count,
        status.oplock_active_count
    );
    println!(
        "  {:<18} {}",
        c.muted("Audit Policy"),
        if status.auditpol_file_system_success {
            "File System (Success) ON"
        } else {
            "Disabled"
        }
    );
    if let Ok(snap) = fetch_snapshot() {
        let tier = snap
            .pointer("/config/protection_tier")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let clip = snap
            .pointer("/config/clipboard_bait_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let miner = snap
            .pointer("/config/miner_trap_enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let catches = snap
            .get("alerts_count")
            .and_then(|v| v.as_u64())
            .unwrap_or_else(|| {
                snap.get("alerts")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len() as u64)
                    .unwrap_or(0)
            });
        let priv_bytes = snap
            .pointer("/agent_metrics/private_bytes")
            .and_then(|v| v.as_u64())
            .filter(|&b| b > 0)
            .or_else(|| snap.pointer("/agent_metrics/working_set_bytes").and_then(|v| v.as_u64()))
            .unwrap_or(0);
        let priv_mb = priv_bytes as f64 / 1_048_576.0;
        let user = snap.get("host_user").and_then(|v| v.as_str()).unwrap_or("-");
        let host = snap.get("host_name").and_then(|v| v.as_str()).unwrap_or("-");
        let tier_colored = if tier.eq_ignore_ascii_case("strict") {
            c.magenta(tier)
        } else {
            c.cyan(tier)
        };
        println!("  {:<18} {}", c.muted("Identity"), c.white(&format!("{user} @ {host}")));
        println!(
            "  {:<18} {} (Clipboard: {}, Miner trap: {})",
            c.muted("Tier & Traps"),
            tier_colored,
            if clip { c.cyan("on") } else { c.muted("off") },
            if miner { c.cyan("on") } else { c.muted("off") }
        );
        println!(
            "  {:<18} {} caught · {:.2} MB RAM",
            c.muted("Telemetry"),
            if catches > 0 { c.magenta(&catches.to_string()) } else { c.white("0") },
            priv_mb
        );
    }
    println!("  {:<18} {}", c.muted("Detail"), status.detail);
    Ok(if status.overall == "ARMED" { 0 } else { 3 })
}

fn cmd_ui() -> Result<(), String> {
    let exe = locate_sibling_exe("Win-Tripwire.exe")
        .ok_or_else(|| "Win-Tripwire.exe not found next to bin\\wtw.exe or repo root.".to_string())?;
    Command::new(&exe)
        .spawn()
        .map_err(|e| format!("Failed launching {}: {e}", exe.display()))?;
    println!("Launched {}", exe.display());
    Ok(())
}

fn cmd_alerts(c: Ansi, args: &[String]) -> Result<(), String> {
    let as_json = args.iter().any(|a| a == "--json");
    let mut limit = 15usize;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--limit" {
            if let Some(n) = args.get(i + 1).and_then(|s| s.parse::<usize>().ok()) {
                limit = n.max(1);
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    let snap = fetch_snapshot()?;
    let alerts = snap
        .get("alerts")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if as_json {
        let tail: Vec<Value> = alerts.iter().rev().take(limit).cloned().collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&tail).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    if alerts.is_empty() {
        println!("{}", c.muted("No bait incidents recorded."));
        return Ok(());
    }
    println!(
        "{}",
        c.yellow(&format!(
            "{:<4} {:<10} {:<10} {:<20} {:<7} {:<10} {}",
            "#", "ID", "VERDICT", "PROCESS", "PID", "MS", "BAIT"
        ))
    );
    for (idx, a) in alerts.iter().rev().take(limit).enumerate() {
        let id = a.get("alert_id").and_then(|v| v.as_str()).unwrap_or("-");
        let verdict = a.get("verdict").and_then(|v| v.as_str()).unwrap_or("-");
        let net = a.get("network_cut").and_then(|v| v.as_bool()).unwrap_or(false);
        let verdict_disp = if net {
            format!("{verdict}+wfp")
        } else {
            verdict.to_string()
        };
        let raw_proc = a
            .pointer("/process/verified_exe_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                a.pointer("/process/event_process_name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("unknown");
        let proc_name = raw_proc.rsplit(['\\', '/']).next().unwrap_or(raw_proc);
        let pid = a.pointer("/process/pid").and_then(|v| v.as_u64()).unwrap_or(0);
        let ms = a.get("detection_latency_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        let bait = a
            .get("decoy_path")
            .and_then(|v| v.as_str())
            .and_then(|p| Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "-".into());
        println!(
            "{:<4} {:<10} {:<10} {:<20} {:<7} {:<10} {}",
            idx + 1,
            short_id(id),
            verdict_disp,
            proc_name.chars().take(19).collect::<String>(),
            pid,
            format!("{ms}ms"),
            bait
        );
    }
    Ok(())
}

fn cmd_test(c: Ansi, as_json: bool) -> Result<i32, String> {
    let res = monitor::send_ipc_json(&json!({ "op": "safe_test" }))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
    } else {
        let ok = res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        let op_ms = res
            .get("oplock_ms")
            .and_then(|v| v.as_u64())
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "n/a".into());
        let ev_ms = res
            .get("evt4663_ms")
            .and_then(|v| v.as_u64())
            .map(|v| format!("{v} ms"))
            .unwrap_or_else(|| "async".into());
        let total = res.get("total_ms").and_then(|v| v.as_u64()).unwrap_or(0);
        let detail = res.get("detail").and_then(|v| v.as_str()).unwrap_or("");
        if ok {
            println!(
                "{} Oplock {} | Event 4663 {} | Total {} ms",
                c.cyan("[PASS]"),
                op_ms,
                ev_ms,
                total
            );
            if !detail.is_empty() {
                println!("  {}", c.muted(detail));
            }
            return Ok(0);
        } else {
            println!("{} {detail}", c.magenta("[FAIL]"));
            return Ok(2);
        }
    }
    Ok(if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) { 0 } else { 2 })
}

fn query_reg_path_contains(reg_key: &str, target_lower: &str) -> bool {
    let out = Command::new("reg.exe")
        .args(["query", reg_key, "/v", "Path"])
        .output();
    if let Ok(o) = out {
        let text = String::from_utf8_lossy(&o.stdout);
        return text
            .split(';')
            .any(|seg| seg.trim().trim_end_matches('\\').to_ascii_lowercase() == target_lower);
    }
    false
}

fn check_bin_in_user_path(bin_dir: &Path) -> bool {
    let target = bin_dir
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    query_reg_path_contains(r"HKCU\Environment", &target)
        || query_reg_path_contains(
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            &target,
        )
}

fn broadcast_env_change() {
    let wide = w!("Environment");
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            WPARAM(0),
            LPARAM(wide.as_ptr() as isize),
            SMTO_ABORTIFHUNG,
            1500,
            None,
        );
    }
}

fn update_registry_path(bin_dir: &Path, add: bool, machine_scope: bool) -> Result<bool, String> {
    let target = bin_dir.to_string_lossy().trim_end_matches('\\').to_string();
    let target_lower = target.to_ascii_lowercase();
    let reg_key = if machine_scope {
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    } else {
        r"HKCU\Environment"
    };
    let already = query_reg_path_contains(reg_key, &target_lower);
    if add && already {
        return Ok(false);
    }
    if !add && !already {
        return Ok(false);
    }
    let scope = if machine_scope { "Machine" } else { "User" };
    let ps_script = if add {
        "$d=$env:WTW_BIN_DIR; $s=$env:WTW_SCOPE; $cur=[Environment]::GetEnvironmentVariable('Path',$s); \
         $parts=@(); if($cur){$parts=$cur -split ';' | Where-Object {$_ -and ($_.TrimEnd('\\') -ine $d.TrimEnd('\\'))}}; \
         $next=(@($parts)+@($d)) -join ';'; [Environment]::SetEnvironmentVariable('Path',$next,$s)"
    } else {
        "$d=$env:WTW_BIN_DIR; $s=$env:WTW_SCOPE; $cur=[Environment]::GetEnvironmentVariable('Path',$s); \
         $parts=@(); if($cur){$parts=$cur -split ';' | Where-Object {$_ -and ($_.TrimEnd('\\') -ine $d.TrimEnd('\\'))}}; \
         $next=$parts -join ';'; [Environment]::SetEnvironmentVariable('Path',$next,$s)"
    };
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_script])
        .env("WTW_BIN_DIR", &target)
        .env("WTW_SCOPE", scope)
        .output()
        .map_err(|e| format!("Failed updating {scope} PATH: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    broadcast_env_change();
    Ok(true)
}

fn add_bin_to_user_path(bin_dir: &Path) -> Result<bool, String> {
    let machine_ok = update_registry_path(bin_dir, true, true).unwrap_or(false);
    let user_ok = if env::var("USERNAME")
        .map(|u| decoys::is_usable_interactive_user(&u))
        .unwrap_or(false)
    {
        update_registry_path(bin_dir, true, false).unwrap_or(false)
    } else {
        false
    };
    Ok(machine_ok || user_ok)
}

fn cmd_doctor(c: Ansi, data_dir: &Path, fix: bool) -> Result<i32, String> {
    print_banner(c);
    let status = monitor::query_live_status(data_dir);
    let ipc_ok = monitor::send_ipc_json(&json!({ "op": "snapshot" })).is_ok();
    let app_exe = locate_sibling_exe("Win-Tripwire.exe");
    let agent_exe = locate_sibling_exe("tripwire-agent.exe");
    let bin_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let mut in_path = bin_dir.as_deref().is_some_and(check_bin_in_user_path);

    if fix {
        if let Some(ref b) = bin_dir {
            if let Ok(true) = add_bin_to_user_path(b) {
                in_path = true;
                println!("  {} Added {} to User PATH", c.cyan("[FIX]"), b.display());
            }
        }
        if ipc_ok {
            let _ = ipc_call_with_token(data_dir, json!({ "op": "refresh_health" }));
            for path in &status.sacl_missing_paths {
                let _ = ipc_call_with_token(data_dir, json!({ "op": "replant_bait", "path": path }));
            }
        }
    }

    let status_after = if fix {
        monitor::query_live_status(data_dir)
    } else {
        status
    };

    let checks = [
        ("WinTripwire Service", status_after.monitor_pid.is_some(), status_after.monitor_pid.map(|p| format!("PID {p}")).unwrap_or_else(|| "stopped".into())),
        ("IPC Named Pipe", ipc_ok, if ipc_ok { r"\\.\pipe\win-tripwire-ipc reachable".into() } else { "unreachable".into() }),
        ("Audit File System", status_after.auditpol_file_system_success, if status_after.auditpol_file_system_success { "Success auditing active".into() } else { "disabled".into() }),
        ("Decoy SACLs", status_after.sacl_verified_count >= status_after.sacl_expected_count && status_after.sacl_expected_count > 0, format!("{}/{} verified", status_after.sacl_verified_count, status_after.sacl_expected_count)),
        ("Oplock Monitors", status_after.oplock_active_count > 0, format!("{} armed", status_after.oplock_active_count)),
        ("Win-Tripwire GUI", app_exe.is_some(), app_exe.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "missing".into())),
        ("Agent Binary", agent_exe.is_some(), agent_exe.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "missing".into())),
        ("User PATH", in_path, if in_path { "registered in HKCU\\Environment".into() } else { "run `wtw doctor --fix`".into() }),
    ];

    let mut all_ok = true;
    for (label, ok, detail) in checks {
        if !ok {
            all_ok = false;
        }
        let mark = if ok { c.cyan("[OK]  ") } else { c.magenta("[WARN]") };
        println!("  {mark} {:<20} {}", c.white(label), c.muted(&detail));
    }
    let _ = audit::is_file_system_audit_enabled();
    Ok(if all_ok { 0 } else { 1 })
}

fn cmd_incident_action(c: Ansi, data_dir: &Path, action: &str, id_arg: Option<&str>) -> Result<(), String> {
    if action == "release" && id_arg.is_none() {
        if let Ok(res) = ipc_call_with_token(data_dir, json!({ "op": "release_network" })) {
            let _ = res;
        }
        match response::release_all_wfp_filters() {
            Ok(n) => println!("{} Released {n} WFP outbound filter(s).", c.cyan("[OK]")),
            Err(e) => println!("{} IPC release sent (local WFP API check: {e})", c.cyan("[OK]")),
        }
        return Ok(());
    }

    let query = id_arg.ok_or_else(|| format!("Usage: wtw {action} <alert_id|prefix|index|latest>"))?;
    let snap = fetch_snapshot()?;
    let alerts = snap
        .get("alerts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Snapshot missing alerts array".to_string())?;
    let alert = resolve_alert(alerts, query)?;
    let alert_id = alert
        .get("alert_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Alert missing alert_id".to_string())?;

    match action {
        "kill" => {
            ipc_call_with_token(data_dir, json!({ "op": "kill_process", "alert_id": alert_id }))?;
            println!("{} Terminated process tree for incident {}", c.cyan("[OK]"), short_id(alert_id));
        }
        "resume" => {
            ipc_call_with_token(data_dir, json!({ "op": "let_go_once", "alert_id": alert_id }))?;
            println!("{} Resumed process (LetGoOnce) for incident {}", c.cyan("[OK]"), short_id(alert_id));
        }
        "release" => {
            ipc_call_with_token(data_dir, json!({ "op": "release_network", "alert_id": alert_id }))?;
            println!("{} Released WFP network block for incident {}", c.cyan("[OK]"), short_id(alert_id));
        }
        "trust" => {
            let exe_path = alert
                .pointer("/process/verified_exe_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Cannot trust alert without verified_exe_path".to_string())?;
            let proc_name = alert
                .pointer("/process/event_process_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    Path::new(exe_path)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("trusted.exe")
                });
            ipc_call_with_token(
                data_dir,
                json!({
                    "op": "trust_process",
                    "exe_path": exe_path,
                    "process_name": proc_name,
                    "note": format!("Trusted via wtw trust {}", short_id(alert_id)),
                }),
            )?;
            println!("{} Trusted {} (SHA-256 + signer locked)", c.cyan("[OK]"), exe_path);
        }
        _ => return Err(format!("Unsupported action: {action}")),
    }
    Ok(())
}

fn cmd_report(c: Ansi, id_arg: &str, as_json: bool) -> Result<(), String> {
    let snap = fetch_snapshot()?;
    let alerts = snap
        .get("alerts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Snapshot missing alerts".to_string())?;
    let alert = resolve_alert(alerts, id_arg)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(alert).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let id = alert.get("alert_id").and_then(|v| v.as_str()).unwrap_or("-");
    println!("{} {}", c.yellow("Incident Report"), c.white(id));
    println!("  {:<18} {}", c.muted("Timestamp"), alert.get("timestamp_utc").and_then(|v| v.as_str()).unwrap_or("-"));
    println!("  {:<18} {} (WFP cut: {})", c.muted("Verdict"), alert.get("verdict").and_then(|v| v.as_str()).unwrap_or("-"), alert.get("network_cut").and_then(|v| v.as_bool()).unwrap_or(false));
    println!("  {:<18} {} ms", c.muted("Latency"), alert.get("detection_latency_ms").and_then(|v| v.as_u64()).unwrap_or(0));
    println!("  {:<18} {}", c.muted("Process"), alert.pointer("/process/verified_exe_path").and_then(|v| v.as_str()).or_else(|| alert.pointer("/process/event_process_name").and_then(|v| v.as_str())).unwrap_or("-"));
    println!("  {:<18} PID {} · {}", c.muted("PID / Signer"), alert.pointer("/process/pid").and_then(|v| v.as_u64()).unwrap_or(0), alert.pointer("/process/signature_status").and_then(|v| v.as_str()).unwrap_or("Unverified"));
    println!("  {:<18} {}", c.muted("SHA-256"), alert.pointer("/process/exe_sha256").and_then(|v| v.as_str()).unwrap_or("-"));
    println!("  {:<18} {}", c.muted("Command Line"), alert.pointer("/process/command_line").and_then(|v| v.as_str()).unwrap_or("-"));
    println!("  {:<18} {}", c.muted("Bait Touched"), alert.get("decoy_path").and_then(|v| v.as_str()).unwrap_or("-"));
    if let Some(steps) = alert.get("timeline").and_then(|v| v.as_array()) {
        println!("  {}", c.yellow("Timeline"));
        for s in steps {
            let off = s.get("offset_ms").and_then(|v| v.as_u64()).unwrap_or(0);
            let lbl = s.get("label").and_then(|v| v.as_str()).unwrap_or("");
            println!("    +{off:<4}ms {lbl}");
        }
    }
    Ok(())
}

fn cmd_reports(c: Ansi, data_dir: &Path) -> Result<(), String> {
    cmd_alerts(c, &["--limit".into(), "10".into()])?;
    let rep_dir = data_dir.join("reports");
    if rep_dir.is_dir() {
        let mut files: Vec<String> = fs::read_dir(&rep_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path().display().to_string())
            .collect();
        files.sort();
        if !files.is_empty() {
            println!("\n{}", c.yellow("Exported Report Files"));
            for f in files.iter().rev().take(10) {
                println!("  {f}");
            }
        }
    }
    Ok(())
}

fn cmd_baits(c: Ansi, data_dir: &Path, args: &[String]) -> Result<(), String> {
    let rearm = args.iter().any(|a| a == "--rearm");
    let as_json = args.iter().any(|a| a == "--json");
    let mut snap = fetch_snapshot()?;
    if rearm {
        let items = snap
            .get("decoy_items")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut rearmed = 0usize;
        for item in items {
            let armed = item.get("armed").and_then(|v| v.as_bool()).unwrap_or(false);
            if !armed {
                if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                    if ipc_call_with_token(data_dir, json!({ "op": "replant_bait", "path": path })).is_ok() {
                        rearmed += 1;
                    }
                }
            }
        }
        let _ = ipc_call_with_token(data_dir, json!({ "op": "refresh_health" }));
        snap = fetch_snapshot()?;
        if !as_json {
            println!("{} Re-armed {rearmed} missing decoy file(s).", c.cyan("[OK]"));
        }
    }
    let items = snap
        .get("decoy_items")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("{}", c.yellow(&format!("{:<8} {:<18} {}", "STATE", "CATEGORY", "PATH")));
    for item in items {
        let armed = item.get("armed").and_then(|v| v.as_bool()).unwrap_or(false);
        let cat = item.get("category").and_then(|v| v.as_str()).unwrap_or("-");
        let p = item.get("path").and_then(|v| v.as_str()).unwrap_or("-");
        let st = if armed { c.cyan("ARMED") } else { c.magenta("MISSING") };
        println!("{:<17} {:<18} {}", st, cat, p);
    }
    Ok(())
}

fn cmd_set_toggle_or_mode(c: Ansi, data_dir: &Path, sub: &str, arg: Option<&str>) -> Result<(), String> {
    let snap = fetch_snapshot()?;
    let cfg = snap.get("config").ok_or_else(|| "Missing config in snapshot".to_string())?;
    match (sub, arg) {
        ("mode", None) => {
            let tier = cfg.get("protection_tier").and_then(|v| v.as_str()).unwrap_or("unknown");
            let painted = if tier.eq_ignore_ascii_case("strict") { c.magenta(tier) } else { c.cyan(tier) };
            println!("Protection mode: {painted}");
        }
        ("mode", Some(val)) => {
            let tier = match val.to_ascii_lowercase().as_str() {
                "alert" | "alert_only" | "alert-only" => "alert_only",
                "balanced" => "balanced",
                "strict" => "strict",
                _ => return Err("Expected one of: alert | balanced | strict".to_string()),
            };
            ipc_call_with_token(data_dir, json!({ "op": "set_config", "protection_tier": tier }))?;
            println!("{} Protection mode set to {}", c.cyan("[OK]"), if tier == "strict" { c.magenta(tier) } else { c.cyan(tier) });
        }
        ("clipboard", None) => {
            let on = cfg.get("clipboard_bait_enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("Clipboard guard: {}", if on { c.cyan("on") } else { c.muted("off") });
        }
        ("clipboard", Some(val)) => {
            let on = parse_on_off(val)?;
            ipc_call_with_token(data_dir, json!({ "op": "set_config", "clipboard_bait_enabled": on }))?;
            println!("{} Clipboard guard turned {}", c.cyan("[OK]"), if on { c.cyan("on") } else { c.muted("off") });
        }
        ("miner", None) => {
            let on = cfg.get("miner_trap_enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            println!("Miner trap: {}", if on { c.cyan("on") } else { c.muted("off") });
        }
        ("miner", Some(val)) => {
            let on = parse_on_off(val)?;
            ipc_call_with_token(data_dir, json!({ "op": "set_config", "miner_trap_enabled": on }))?;
            println!("{} Miner trap turned {}", c.cyan("[OK]"), if on { c.cyan("on") } else { c.muted("off") });
        }
        _ => {}
    }
    Ok(())
}

fn parse_on_off(val: &str) -> Result<bool, String> {
    match val.to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" => Ok(true),
        "off" | "false" | "0" | "disable" => Ok(false),
        _ => Err("Expected 'on' or 'off'".to_string()),
    }
}

fn create_start_menu_shortcuts(user_appdata: &Path) {
    let Some(ui_exe) = locate_sibling_exe("Win-Tripwire.exe") else {
        return;
    };
    let ui_str = ui_exe.display().to_string();
    let user_progs = user_appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs");
    let _ = fs::create_dir_all(&user_progs);
    let ps = "$ws = New-Object -ComObject WScript.Shell; \
        $ui = $env:WTW_UI_EXE; $dir = $env:WTW_PROGS_DIR; \
        foreach ($name in @('Win-Tripwire.lnk', 'WTW.lnk')) { \
          $s = $ws.CreateShortcut((Join-Path $dir $name)); \
          $s.TargetPath = $ui; $s.WorkingDirectory = (Split-Path $ui); $s.IconLocation = \"$ui,0\"; $s.Save() \
        }";
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps])
        .env("WTW_UI_EXE", &ui_str)
        .env("WTW_PROGS_DIR", user_progs)
        .output();
}

fn remove_start_menu_shortcuts() {
    let mut roots = Vec::new();
    if let Ok(paths) = decoys::UserPaths::from_env() {
        roots.push(paths.appdata.join("Microsoft").join("Windows").join("Start Menu").join("Programs"));
    }
    if let Ok(appdata) = env::var("APPDATA") {
        roots.push(PathBuf::from(appdata).join("Microsoft").join("Windows").join("Start Menu").join("Programs"));
    }
    if let Ok(pdata) = env::var("ProgramData") {
        roots.push(PathBuf::from(pdata).join("Microsoft").join("Windows").join("Start Menu").join("Programs"));
    }
    for root in roots {
        for name in ["Win-Tripwire.lnk", "WTW.lnk"] {
            let _ = fs::remove_file(root.join(name));
        }
    }
}

fn cmd_install(c: Ansi, data_dir: &Path, args: &[String]) -> Result<i32, String> {
    let silent = args.iter().any(|a| a == "--silent");
    let agent = locate_sibling_exe("tripwire-agent.exe")
        .ok_or_else(|| "tripwire-agent.exe not found next to wtw.exe.".to_string())?;
    let paths = decoys::UserPaths::from_args_or_env(args)?;
    decoys::ensure_protected_data_dir(data_dir)?;
    let _ = response::backup_state_files(data_dir);

    let report = decoys::init_decoys_in_dir(&paths, data_dir)?;
    audit::enable_file_system_audit_policy()?;
    let mut sacl_count = 0usize;
    if let Some(manifest) = decoys::load_manifest_from_dir(data_dir)? {
        for entry in &manifest.entries {
            audit::attach_read_sacl(Path::new(&entry.path))?;
            sacl_count += 1;
        }
    }

    monitor::install_and_start_service_for(&agent, data_dir)?;
    if let Some(bin_dir) = env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let _ = add_bin_to_user_path(&bin_dir);
    }
    create_start_menu_shortcuts(&paths.appdata);

    if !silent {
        println!(
            "{} Installed WinTripwire service ({}), armed {sacl_count} SACLs ({} new, {} existing), registered PATH & shortcuts.",
            c.cyan("[OK]"),
            agent.display(),
            report.planted,
            report.skipped_existing
        );
    }
    Ok(0)
}

fn cmd_uninstall(c: Ansi, data_dir: &Path, args: &[String]) -> Result<i32, String> {
    let silent = args.iter().any(|a| a == "--silent");
    let _ = response::release_all_wfp_filters();
    monitor::stop_and_delete_service()?;

    let sys_root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let schtasks = sys_root.join("System32").join("schtasks.exe");
    if schtasks.is_file() {
        let _ = Command::new(schtasks)
            .args(["/Delete", "/TN", "Win-Tripwire Tray", "/F"])
            .output();
    }

    let report = decoys::uninstall_decoys_in_dir(data_dir)?;
    if let Some(bin_dir) = env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let _ = update_registry_path(&bin_dir, false, true);
        let _ = update_registry_path(&bin_dir, false, false);
    }
    remove_start_menu_shortcuts();

    if !silent {
        println!(
            "{} Uninstalled WinTripwire service, removed {} decoy file(s) & {} folder(s), cleaned PATH & shortcuts.",
            c.cyan("[OK]"),
            report.removed_files,
            report.removed_dirs
        );
    }
    Ok(0)
}

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let no_color = raw_args.iter().any(|a| a == "--no-color");
    let c = Ansi::init(no_color);
    let args: Vec<String> = raw_args.into_iter().filter(|a| a != "--no-color").collect();
    let as_json = args.iter().any(|a| a == "--json");
    let data_dir = decoys::system_data_dir();

    if args.is_empty() {
        match cmd_status(c, &data_dir, false) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{e}");
                process::exit(1);
            }
        }
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        if let Some(sub) = rest.first() {
            if print_cmd_help(c, sub) {
                process::exit(0);
            }
        }
        print_global_help(c);
        process::exit(0);
    }
    if cmd == "--version" || cmd == "-V" || cmd == "version" {
        println!("wtw {VERSION}");
        process::exit(0);
    }
    if rest.iter().any(|a| a == "--help" || a == "-h") && print_cmd_help(c, cmd) {
        process::exit(0);
    }

    let result: Result<i32, String> = match cmd {
        "status" => cmd_status(c, &data_dir, as_json),
        "ui" => cmd_ui().map(|()| 0),
        "alerts" => cmd_alerts(c, rest).map(|()| 0),
        "test" => cmd_test(c, as_json),
        "doctor" => cmd_doctor(c, &data_dir, rest.iter().any(|a| a == "--fix")),
        "trust" => cmd_incident_action(c, &data_dir, "trust", rest.first().map(String::as_str)).map(|()| 0),
        "kill" => cmd_incident_action(c, &data_dir, "kill", rest.first().map(String::as_str)).map(|()| 0),
        "resume" => cmd_incident_action(c, &data_dir, "resume", rest.first().map(String::as_str)).map(|()| 0),
        "release" => cmd_incident_action(c, &data_dir, "release", rest.first().map(String::as_str)).map(|()| 0),
        "report" => match rest.first() {
            Some(id) => cmd_report(c, id, as_json).map(|()| 0),
            None => Err("Usage: wtw report <alert_id|prefix|index|latest>".to_string()),
        },
        "reports" => cmd_reports(c, &data_dir).map(|()| 0),
        "install" => cmd_install(c, &data_dir, rest),
        "uninstall" => cmd_uninstall(c, &data_dir, rest),
        "baits" => cmd_baits(c, &data_dir, rest).map(|()| 0),
        "mode" | "clipboard" | "miner" => {
            cmd_set_toggle_or_mode(c, &data_dir, cmd, rest.first().map(String::as_str)).map(|()| 0)
        }
        other => Err(format!("Unknown command '{other}'. Run `wtw --help`.")),
    };

    match result {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("{} {err}", c.magenta("error:"));
            process::exit(1);
        }
    }
}
