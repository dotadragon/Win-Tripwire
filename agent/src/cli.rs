use serde_json::{json, Value};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use crate::{audit, decoys, monitor, response};
use windows::core::w;
use windows::Win32::Foundation::{CloseHandle, HANDLE, LPARAM, WPARAM};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Console::{
    AttachConsole, GetConsoleMode, GetStdHandle, SetConsoleMode, SetConsoleOutputCP,
    ATTACH_PARENT_PROCESS, CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, STD_OUTPUT_HANDLE,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Explicit top-level entry mode for the unified Win-TripWire.exe executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchMode {
    /// Interactive desktop GUI (no console window, no admin required).
    Gui,
    /// Windows SCM service mode (`service [--data-dir <path>]`). Must never touch Tauri/WebView2.
    Service(PathBuf),
    /// Foreground monitor mode (`watch [--data-dir <path>]`).
    Watch(PathBuf),
    /// Administrative / diagnostic CLI command.
    Cli,
    /// Unrecognized command or flag. Must NOT fall back to GUI or service.
    Unknown(String),
}

/// Known CLI subcommands and global flags accepted by Win-TripWire.exe.
const CLI_COMMANDS: &[&str] = &[
    "--help",
    "-h",
    "help",
    "--version",
    "-V",
    "version",
    "status",
    "ui",
    "alerts",
    "test",
    "doctor",
    "trust",
    "kill",
    "resume",
    "release",
    "recovery",
    "report",
    "reports",
    "install",
    "uninstall",
    "baits",
    "mode",
    "clipboard",
    "miner",
    "apply-ipc",
    "init",
];

/// GUI-only launch flags recognized by the Tauri desktop shell.
const GUI_FLAGS: &[&str] = &["--tray", "--first-run", "--incident", "--smoke-test"];

pub fn parse_data_dir_arg(args: &[String]) -> Result<PathBuf, String> {
    parse_strict_data_dir_args("command", args)
}

/// Strictly accepts zero arguments or a single `--data-dir <nonempty-path>` pair.
/// Rejects duplicate, missing, empty, unknown, or extra arguments.
fn parse_strict_data_dir_args(mode_name: &str, args: &[String]) -> Result<PathBuf, String> {
    let mut data_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--data-dir" {
            if data_dir.is_some() {
                return Err(format!("{mode_name}: duplicate --data-dir option"));
            }
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("{mode_name}: --data-dir requires a nonempty path argument"))?;
            if val.trim().is_empty() || val.starts_with('-') {
                return Err(format!("{mode_name}: --data-dir requires a valid path value, got '{val}'"));
            }
            let pb = PathBuf::from(val);
            let resolved = if pb.is_absolute() {
                pb
            } else {
                env::current_dir().map(|cwd| cwd.join(&pb)).unwrap_or(pb)
            };
            data_dir = Some(resolved);
            i += 2;
        } else {
            return Err(format!(
                "{mode_name}: unexpected argument '{a}'. Usage: Win-TripWire.exe {mode_name} [--data-dir <path>]"
            ));
        }
    }
    Ok(data_dir.unwrap_or_else(decoys::system_data_dir))
}

fn validate_gui_args(args: &[String]) -> Result<LaunchMode, String> {
    match args[0].as_str() {
        flag @ ("--tray" | "--first-run" | "--smoke-test") => {
            if args.len() > 1 {
                return Err(format!(
                    "{flag} does not accept trailing arguments (got '{}')",
                    args[1]
                ));
            }
            Ok(LaunchMode::Gui)
        }
        "--incident" => {
            if args.len() != 2 {
                return Err(
                    "--incident requires exactly one nonempty incident id argument".to_string(),
                );
            }
            let id = args[1].trim();
            if id.is_empty() || id.starts_with('-') {
                return Err(format!(
                    "--incident requires a valid nonempty incident id, got '{}'",
                    args[1]
                ));
            }
            Ok(LaunchMode::Gui)
        }
        other => Err(format!("Unknown GUI flag '{other}'")),
    }
}

/// Pure launch-mode classifier run before any Tauri/WebView2 or console initialization.
pub fn classify_launch_args(raw_args: &[String]) -> Result<LaunchMode, String> {
    if raw_args.is_empty() {
        return Ok(LaunchMode::Gui);
    }
    let first = raw_args[0].as_str();
    if first == "service" {
        let dd = parse_strict_data_dir_args("service", &raw_args[1..])?;
        return Ok(LaunchMode::Service(dd));
    }
    if first == "watch" {
        let dd = parse_strict_data_dir_args("watch", &raw_args[1..])?;
        return Ok(LaunchMode::Watch(dd));
    }
    if GUI_FLAGS.contains(&first) {
        return validate_gui_args(raw_args);
    }
    // Strip leading global formatting flags (--no-color / --json) consistently.
    let mut idx = 0;
    while idx < raw_args.len() && (raw_args[idx] == "--no-color" || raw_args[idx] == "--json") {
        idx += 1;
    }
    let Some(effective) = raw_args.get(idx).map(String::as_str) else {
        return Err(
            "Missing command after global option(s). Run `Win-TripWire.exe --help`.".to_string(),
        );
    };
    if effective == "service" || effective == "watch" {
        return Err(format!(
            "Global options (--json/--no-color) are not valid before '{effective}' mode."
        ));
    }
    if GUI_FLAGS.contains(&effective) {
        return Err(format!(
            "Global options (--json/--no-color) are not valid before GUI flag '{effective}'."
        ));
    }
    if CLI_COMMANDS.contains(&effective) {
        return Ok(LaunchMode::Cli);
    }
    Ok(LaunchMode::Unknown(effective.to_string()))
}

/// Attaches to the parent console when a GUI-subsystem executable is invoked from a terminal.
/// Safe no-op when no parent console exists or when stdout/stderr are already redirected.
pub fn attach_parent_console_if_present() {
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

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
    println!("  Win-TripWire.exe [COMMAND] [OPTIONS]");
    println!("  Win-TripWire.exe                        Launch desktop Command Deck GUI");
    println!("  Win-TripWire.exe service --data-dir <p> Run Windows SCM service mode");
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
    print_cmd_row(c, "recovery [--release]", "Inspect or safely release persisted containment while stopped");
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
    println!("{}", c.muted("Run `Win-TripWire.exe <command> --help` for command usage."));
}

fn print_cmd_help(c: Ansi, cmd: &str) -> bool {
    let msg = match cmd {
        "status" => "Win-TripWire.exe status [--json] — Query live WinTripwire service status, active watches, SACLs & telemetry.",
        "ui" => "Win-TripWire.exe ui — Launch Win-TripWire.exe desktop console.",
        "alerts" => "Win-TripWire.exe alerts [--limit N] [--json] — Display caught incidents (default limit 15).",
        "test" => "Win-TripWire.exe test [--json] — Trigger isolated kernel Oplock & Event 4663 safe verification.",
        "doctor" => "Win-TripWire.exe doctor [--fix] — Audit service, AuditPol, SACLs, Oplocks, PATH & app icon; --fix repairs missing items.",
        "trust" => "Win-TripWire.exe trust <id> — Add verified SHA-256 + signer rule for incident <id> (UUID, prefix, index, or 'latest').",
        "kill" => "Win-TripWire.exe kill <id> — Terminate offending process tree for incident <id> (UUID, prefix, index, or 'latest').",
        "resume" => "Win-TripWire.exe resume <id> — Resume frozen process tree once (LetGoOnce) and lift its WFP block.",
        "release" => "Win-TripWire.exe release [id] — Release WFP outbound isolation filters for <id> or all Win-Tripwire filters.",
        "recovery" => "Win-TripWire.exe recovery [--release] [--json] — Inspect or safely release Win-Tripwire-owned persisted containment while the service is stopped (requires elevated Administrator token).",
        "report" => "Win-TripWire.exe report <id> [--json] — Print detailed process forensics, timeline, and hashes for <id>.",
        "reports" => "Win-TripWire.exe reports — List caught alerts and exported incident report files.",
        "install" => "Win-TripWire.exe install [--silent] — Install service, arm decoys/SACLs/Oplocks, register PATH & Start Menu shortcuts.",
        "init" => "Win-TripWire.exe init — Alias for `install`.",
        "baits" => "Win-TripWire.exe baits [--rearm] [--json] — List armed decoys; --rearm replants any missing bait.",
        "mode" => "Win-TripWire.exe mode [alert|balanced|strict] — Show or set protection tier over IPC.",
        "clipboard" => "Win-TripWire.exe clipboard [on|off] — Show or toggle crypto clipboard hijack monitor.",
        "miner" => "Win-TripWire.exe miner [on|off] — Show or toggle Stratum loopback miner trap.",
        "uninstall" => "Win-TripWire.exe uninstall [--silent] — Release WFP filters, remove service, decoys, PATH & Start Menu shortcuts.",
        _ => return false,
    };
    println!("{}", c.white(msg));
    true
}

fn current_unified_exe() -> Result<PathBuf, String> {
    env::current_exe().map_err(|e| format!("Failed resolving Win-TripWire.exe path: {e}"))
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
    let exe = current_unified_exe()?;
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

fn check_bin_in_path_hives(bin_dir: &Path) -> Option<&'static str> {
    let target = bin_dir
        .to_string_lossy()
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let in_hkcu = query_reg_path_contains(r"HKCU\Environment", &target);
    let in_hklm = query_reg_path_contains(
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        &target,
    );
    match (in_hkcu, in_hklm) {
        (true, true) => Some(r"registered in HKCU & HKLM Environment"),
        (false, true) => Some(r"registered in HKLM\...\Environment"),
        (true, false) => Some(r"registered in HKCU\Environment"),
        (false, false) => None,
    }
}

fn system32_schtasks() -> PathBuf {
    let sys_root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("schtasks.exe")
}

fn query_tray_autostart_installed() -> bool {
    let schtasks = system32_schtasks();
    if !schtasks.is_file() {
        return false;
    }
    Command::new(schtasks)
        .args(["/Query", "/TN", "Win-Tripwire Tray"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn register_tray_autostart_task() -> Option<String> {
    let ui_exe = current_unified_exe().ok()?;
    let schtasks = system32_schtasks();
    if !schtasks.is_file() {
        return None;
    }
    let tr_cmd = format!("\"{}\" --tray", ui_exe.display());
    let output = Command::new(schtasks)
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
        .output()
        .ok()?;
    output.status.success().then(|| ui_exe.display().to_string())
}

fn unregister_tray_autostart_task() {
    let schtasks = system32_schtasks();
    if schtasks.is_file() {
        let _ = Command::new(schtasks)
            .args(["/Delete", "/TN", "Win-Tripwire Tray", "/F"])
            .output();
    }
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

#[derive(Debug, Clone)]
struct DoctorCheckRow {
    label: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Debug)]
struct DoctorHealthSummary {
    degraded: bool,
    ipc_ok: bool,
    rows: Vec<DoctorCheckRow>,
}

fn normalize_dir_for_compare(p: &Path) -> String {
    let canon = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = canon.to_string_lossy();
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn format_shadow_binary_note(
    current_exe: Option<&Path>,
    service_exe: Option<&Path>,
) -> Option<String> {
    let cur = current_exe?;
    let svc = service_exe?;
    let cur_dir = cur.parent()?;
    let svc_dir = svc.parent()?;
    if normalize_dir_for_compare(cur_dir) != normalize_dir_for_compare(svc_dir) {
        Some(format!(
            "Active Win-TripWire.exe ({}) is running from a different directory than installed service ({})",
            cur.display(),
            svc.display()
        ))
    } else {
        None
    }
}

struct DoctorIpcProbe {
    status: Option<monitor::LiveStatus>,
    ipc_error: Option<String>,
    legacy_snapshot_fallback: bool,
}

fn probe_doctor_ipc(data_dir: &Path) -> DoctorIpcProbe {
    match monitor::query_ipc_get_status(data_dir) {
        Ok(st) => DoctorIpcProbe {
            status: Some(st),
            ipc_error: None,
            legacy_snapshot_fallback: false,
        },
        Err(err) if err.contains("unknown variant") => match monitor::query_ipc_snapshot_status() {
            Ok(st) => DoctorIpcProbe {
                status: Some(st),
                ipc_error: Some(err),
                legacy_snapshot_fallback: true,
            },
            Err(snap_err) => DoctorIpcProbe {
                status: None,
                ipc_error: Some(format!("get_status: {err}; snapshot fallback: {snap_err}")),
                legacy_snapshot_fallback: false,
            },
        },
        Err(err) => DoctorIpcProbe {
            status: None,
            ipc_error: Some(err),
            legacy_snapshot_fallback: false,
        },
    }
}

fn evaluate_doctor_health(
    scm: &monitor::ScmServiceInfo,
    ipc_status: Option<&monitor::LiveStatus>,
    ipc_error: Option<&str>,
    legacy_snapshot_fallback: bool,
) -> DoctorHealthSummary {
    let ipc_ok = ipc_status.is_some();
    let service_running = scm.running || ipc_status.is_some_and(|s| s.service_running);
    let svc_detail = if service_running {
        match ipc_status.and_then(|s| s.monitor_pid) {
            Some(pid) => format!("running (PID {pid})"),
            None => "running".to_string(),
        }
    } else if !scm.installed {
        "not installed".to_string()
    } else {
        "stopped".to_string()
    };

    let (audit_ok, audit_detail, sacls_ok, sacls_detail, oplocks_ok, oplocks_detail, evt_ok, issues_empty) =
        if let Some(st) = ipc_status {
            let audit_ok = st.audit_filesystem_enabled;
            let sacls_ok =
                st.manifest_present && st.sacls_total > 0 && st.sacls_verified >= st.sacls_total;
            let oplocks_ok = if st.sacls_total > 0 {
                st.oplock_armed >= st.sacls_total && st.oplock_missing_paths.is_empty()
            } else {
                false
            };
            let oplocks_detail = if st.oplock_missing_paths.is_empty() {
                format!("{}/{} armed", st.oplock_armed, st.sacls_total)
            } else {
                format!(
                    "{}/{} armed ({} failed)",
                    st.oplock_armed,
                    st.sacls_total,
                    st.oplock_missing_paths.len()
                )
            };
            (
                audit_ok,
                if audit_ok {
                    "Success auditing active".to_string()
                } else {
                    "disabled".to_string()
                },
                sacls_ok,
                format!("{}/{} verified", st.sacls_verified, st.sacls_total),
                oplocks_ok,
                oplocks_detail,
                st.evt_subscribe_active,
                st.dropped_events_count == 0 && st.health_issues.is_empty(),
            )
        } else {
            let reason = if service_running {
                "IPC query failed (see IPC Named Pipe)"
            } else {
                "unavailable (service stopped)"
            };
            (
                false,
                reason.to_string(),
                false,
                if service_running {
                    "IPC query failed".to_string()
                } else {
                    "0/0 verified (service stopped)".to_string()
                },
                false,
                if service_running {
                    "IPC query failed".to_string()
                } else {
                    "0 armed (service stopped)".to_string()
                },
                false,
                false,
            )
        };

    let service_bin_ok = scm.executable_path.is_some() || scm.binary_path.is_some();
    let service_bin_detail = scm
        .executable_path
        .as_ref()
        .map(|p| p.display().to_string())
        .or_else(|| scm.binary_path.clone())
        .unwrap_or_else(|| {
            if scm.installed {
                "unavailable".to_string()
            } else {
                "not registered".to_string()
            }
        });

    let ipc_detail = if ipc_ok {
        if legacy_snapshot_fallback {
            r"\\.\pipe\win-tripwire-ipc reachable (legacy snapshot fallback; service predates GetStatus)".to_string()
        } else {
            r"\\.\pipe\win-tripwire-ipc reachable".to_string()
        }
    } else {
        ipc_error
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("unreachable")
            .to_string()
    };

    let degraded = !(service_running
        && ipc_ok
        && audit_ok
        && sacls_ok
        && oplocks_ok
        && evt_ok
        && issues_empty);

    DoctorHealthSummary {
        degraded,
        ipc_ok,
        rows: vec![
            DoctorCheckRow {
                label: "WinTripwire Service",
                ok: service_running,
                detail: svc_detail,
            },
            DoctorCheckRow {
                label: "IPC Named Pipe",
                ok: ipc_ok,
                detail: ipc_detail,
            },
            DoctorCheckRow {
                label: "Audit File System",
                ok: audit_ok,
                detail: audit_detail,
            },
            DoctorCheckRow {
                label: "Decoy SACLs",
                ok: sacls_ok,
                detail: sacls_detail,
            },
            DoctorCheckRow {
                label: "Oplock Monitors",
                ok: oplocks_ok,
                detail: oplocks_detail,
            },
            DoctorCheckRow {
                label: "Service Binary",
                ok: service_bin_ok,
                detail: service_bin_detail,
            },
        ],
    }
}

fn cmd_doctor(c: Ansi, data_dir: &Path, fix: bool) -> Result<i32, String> {
    print_banner(c);
    let scm = monitor::query_scm_service_info();
    let mut ipc_probe = probe_doctor_ipc(data_dir);
    let current_exe = env::current_exe().ok();
    let app_exe = current_exe.clone();
    let agent_exe = current_exe.clone();
    let bin_dir = current_exe
        .as_deref()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let mut path_hive = bin_dir.as_deref().and_then(check_bin_in_path_hives);
    let mut tray_task_ok = query_tray_autostart_installed();

    if fix {
        if let Some(ref b) = bin_dir {
            if let Ok(true) = add_bin_to_user_path(b) {
                path_hive = check_bin_in_path_hives(b).or(Some("registered in PATH"));
                println!("  {} Added {} to PATH", c.cyan("[FIX]"), b.display());
            }
        }
        if !tray_task_ok && register_tray_autostart_task().is_some() {
            tray_task_ok = true;
            println!("  {} Registered ONLOGON task 'Win-Tripwire Tray'", c.cyan("[FIX]"));
        }
        if let Some(ref st) = ipc_probe.status {
            let _ = ipc_call_with_token(data_dir, json!({ "op": "refresh_health" }));
            for path in &st.sacl_missing_paths {
                let raw_path = path.split(" (").next().unwrap_or(path);
                let _ = ipc_call_with_token(data_dir, json!({ "op": "replant_bait", "path": raw_path }));
            }
            ipc_probe = probe_doctor_ipc(data_dir);
        }
    }

    let summary = evaluate_doctor_health(
        &scm,
        ipc_probe.status.as_ref(),
        ipc_probe.ipc_error.as_deref(),
        ipc_probe.legacy_snapshot_fallback,
    );
    let mut rows = summary.rows;
    rows.push(DoctorCheckRow {
        label: "Win-Tripwire GUI",
        ok: app_exe.is_some(),
        detail: app_exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".into()),
    });
    rows.push(DoctorCheckRow {
        label: "Tray Autostart",
        ok: tray_task_ok,
        detail: if tray_task_ok {
            "Win-Tripwire Tray (ONLOGON --tray)".into()
        } else {
            "not scheduled — run `wtw doctor --fix`".into()
        },
    });
    rows.push(DoctorCheckRow {
        label: "Agent Binary",
        ok: agent_exe.is_some(),
        detail: agent_exe
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "missing".into()),
    });
    rows.push(DoctorCheckRow {
        label: "CLI PATH",
        ok: path_hive.is_some(),
        detail: path_hive
            .map(str::to_string)
            .unwrap_or_else(|| "run `wtw doctor --fix`".into()),
    });

    let mut all_ok = !summary.degraded;
    for row in rows {
        if !row.ok {
            all_ok = false;
        }
        let mark = if row.ok { c.cyan("[OK]  ") } else { c.magenta("[WARN]") };
        println!("  {mark} {:<20} {}", c.white(row.label), c.muted(&row.detail));
    }
    if ipc_probe.legacy_snapshot_fallback {
        println!(
            "  {} {}",
            c.cyan("[INFO]"),
            c.muted("Installed WinTripwire service binary predates `get_status`; update/restart the service (`wtw install` as Administrator or run the updated installer) to enable authoritative GetStatus telemetry.")
        );
    }
    if let Some(note) = format_shadow_binary_note(
        current_exe.as_deref(),
        scm.executable_path.as_deref(),
    ) {
        println!("  {} {}", c.cyan("[INFO]"), c.muted(&note));
    }
    let _ = summary.ipc_ok;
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
        let st_padded = format!("{:<8}", if armed { "ARMED" } else { "MISSING" });
        let st = if armed { c.cyan(&st_padded) } else { c.magenta(&st_padded) };
        println!("{st} {:<18} {p}", cat);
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
    let Ok(ui_exe) = current_unified_exe() else {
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
    let agent = current_unified_exe()?;
    let paths = decoys::UserPaths::from_args_or_env(args)?;
    decoys::ensure_protected_data_dir(data_dir)?;
    let _ = response::backup_state_files(data_dir);

    let report = decoys::init_decoys_in_dir(&paths, data_dir)?;
    let _audit_snap = audit::snapshot_and_enable_file_system_audit(data_dir)?;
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
    let tray_note = register_tray_autostart_task();

    if !silent {
        println!(
            "{} Installed WinTripwire service ({}), armed {sacl_count} SACLs ({} new, {} existing), registered PATH, shortcuts{}.",
            c.cyan("[OK]"),
            agent.display(),
            report.planted,
            report.skipped_existing,
            if tray_note.is_some() { " & Win-Tripwire Tray (--tray)" } else { "" }
        );
    }
    Ok(0)
}

fn decide_uninstall_containment_gate(
    rel: &response::ContainmentReleaseReport,
) -> Result<(), String> {
    let mut errs = Vec::new();
    errs.extend(rel.corrupt_state_errors.iter().cloned());
    errs.extend(rel.resume_errors.iter().cloned());
    errs.extend(rel.wfp_errors.iter().cloned());
    if !errs.is_empty() {
        return Err(format!(
            "Uninstall aborted before removing state/decoys because owned containment could not be cleanly verified/released: {}",
            errs.join("; ")
        ));
    }
    Ok(())
}

fn cmd_uninstall(c: Ansi, data_dir: &Path, args: &[String]) -> Result<i32, String> {
    let silent = args.iter().any(|a| a == "--silent");
    // 1. Stop and remove service first so SCM CleanStop runs release_owned_containment cleanly.
    monitor::stop_and_delete_service()?;
    // 2. Verify/release any remaining persisted Win-Tripwire-owned containment with identity checks.
    let rel = response::release_owned_containment(data_dir);
    decide_uninstall_containment_gate(&rel)?;
    // 3. Final explicit administrator uninstall sweep for any provider-scoped WFP leftovers.
    let _ = response::release_all_wfp_filters();
    let mut wfp_store = response::load_wfp_state(data_dir);
    wfp_store.records.clear();
    let _ = response::save_wfp_state(data_dir, &wfp_store);
    unregister_tray_autostart_task();

    let audit_note = match audit::restore_file_system_audit_policy(data_dir) {
        Ok(audit::AuditRestoreOutcome::Restored { success, failure }) => {
            format!("restored auditpol (success={success}, failure={failure})")
        }
        Ok(audit::AuditRestoreOutcome::SkippedNoSnapshot) => {
            "auditpol left unchanged (legacy install has no prior snapshot)".to_string()
        }
        Ok(audit::AuditRestoreOutcome::SkippedExternalChange { .. }) => {
            "auditpol left unchanged (external administrator/policy change detected)".to_string()
        }
        Ok(audit::AuditRestoreOutcome::NoChangeNeeded) => {
            "auditpol unchanged (already matched prior state)".to_string()
        }
        Err(e) => format!("auditpol restore warning: {e}"),
    };

    let report = decoys::uninstall_decoys_in_dir(data_dir)?;
    if let Some(bin_dir) = env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)) {
        let _ = update_registry_path(&bin_dir, false, true);
        let _ = update_registry_path(&bin_dir, false, false);
    }
    remove_start_menu_shortcuts();

    if !silent {
        println!(
            "{} Uninstalled WinTripwire service, removed {} decoy file(s) & {} folder(s), cleaned PATH & shortcuts ({audit_note}).",
            c.cyan("[OK]"),
            report.removed_files,
            report.removed_dirs
        );
    }
    Ok(0)
}

fn is_current_process_elevated() -> Result<bool, String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    res.map_err(|e| format!("GetTokenInformation(TokenElevation) failed: {e}"))?;
    Ok(elevation.TokenIsElevated != 0)
}

fn cmd_recovery_with<E, R>(
    c: Ansi,
    data_dir: &Path,
    args: &[String],
    as_json: bool,
    check_elevated: E,
    release_fn: R,
) -> Result<i32, String>
where
    E: FnOnce() -> Result<bool, String>,
    R: FnOnce(&Path) -> response::ContainmentReleaseReport,
{
    match check_elevated() {
        Ok(true) => {}
        Ok(false) => {
            return Err(
                "ACCESS_DENIED: `Win-TripWire.exe recovery` requires an elevated Administrator token (TokenElevation). Re-run from an elevated Administrator prompt."
                    .to_string(),
            );
        }
        Err(e) => {
            return Err(format!(
                "ACCESS_DENIED: Unable to verify process token elevation for `wtw recovery`: {e}"
            ));
        }
    }

    let do_release = args.iter().any(|a| a == "--release");
    let state_errors = response::check_persisted_state_health(data_dir);
    let frozen_res = response::load_freeze_state_checked(data_dir);
    let wfp_res = response::load_wfp_state_checked(data_dir);

    if do_release {
        let rel = release_fn(data_dir);
        if as_json {
            println!("{}", serde_json::to_string_pretty(&rel).map_err(|e| e.to_string())?);
        } else {
            println!(
                "{} Released owned containment: resumed={:?}, skipped_exited={:?}, refused_mismatch={:?}, deleted_wfp_keys={}",
                c.cyan("[OK]"),
                rel.resumed_pids,
                rel.skipped_exited_pids,
                rel.refused_mismatch_pids,
                rel.deleted_wfp_filter_keys.len()
            );
            for err in rel.corrupt_state_errors.iter().chain(rel.resume_errors.iter()).chain(rel.wfp_errors.iter()) {
                println!("  {} {err}", c.magenta("[WARN]"));
            }
        }
        let has_err = !rel.corrupt_state_errors.is_empty()
            || !rel.resume_errors.is_empty()
            || !rel.wfp_errors.is_empty();
        return Ok(if has_err { 2 } else { 0 });
    }

    let frozen_active: Vec<_> = frozen_res
        .as_ref()
        .map(|s| {
            s.records
                .iter()
                .filter(|r| matches!(r.state.as_str(), "provisional" | "active" | "partial"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let wfp_records = wfp_res.as_ref().map(|s| s.records.clone()).unwrap_or_default();

    if as_json {
        let payload = json!({
            "ok": state_errors.is_empty(),
            "frozen_active": frozen_active,
            "wfp_records": wfp_records,
            "state_errors": state_errors,
        });
        println!("{}", serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?);
    } else {
        println!("{}", c.yellow("Persisted Containment Recovery State"));
        println!("  Frozen active/provisional : {}", frozen_active.len());
        for r in &frozen_active {
            println!(
                "    - op={} alert={} pid={} ct={} state={} source={}",
                r.operation_id, r.alert_id, r.root.pid, r.root.create_time_ticks, r.state, r.source
            );
        }
        println!("  WFP owned target records  : {}", wfp_records.len());
        for w in &wfp_records {
            println!(
                "    - exe={} incidents={:?} keys={}",
                w.target_exe,
                w.incident_ids,
                w.filter_keys.len()
            );
        }
        for e in &state_errors {
            println!("  {} {e}", c.magenta("[CORRUPT]"));
        }
        if !frozen_active.is_empty() || !wfp_records.is_empty() {
            println!("  Run `Win-TripWire.exe recovery --release` (elevated) to safely release verified owned containment.");
        }
    }
    Ok(if state_errors.is_empty() { 0 } else { 2 })
}

fn cmd_recovery(c: Ansi, data_dir: &Path, args: &[String], as_json: bool) -> Result<i32, String> {
    cmd_recovery_with(
        c,
        data_dir,
        args,
        as_json,
        is_current_process_elevated,
        response::release_owned_containment,
    )
}

fn cmd_apply_ipc(data_dir: &Path, args: &[String]) -> Result<i32, String> {
    let mut file_path: Option<PathBuf> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--file" && i + 1 < args.len() {
            file_path = Some(PathBuf::from(&args[i + 1]));
            break;
        }
        i += 1;
    }
    let path = file_path.ok_or_else(|| "Usage: Win-TripWire.exe apply-ipc --file <json_path>".to_string())?;
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let mut payload: Value = serde_json::from_str(&raw)
        .map_err(|e| format!("Invalid IPC JSON in {}: {e}", path.display()))?;
    let op = payload
        .get("op")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !matches!(op, "set_config" | "trust_process" | "remove_bait" | "release_network") {
        return Err(format!("Unsupported elevated IPC op: {op}"));
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.remove("auth_token");
    }
    let res = ipc_call_with_token(data_dir, payload)?;
    println!(
        "{}",
        serde_json::to_string(&res).map_err(|e| e.to_string())?
    );
    Ok(0)
}

pub fn run_cli(raw_args: &[String]) -> i32 {
    let no_color = raw_args.iter().any(|a| a == "--no-color");
    let c = Ansi::init(no_color);
    let as_json = raw_args.iter().any(|a| a == "--json");
    // Skip leading global formatting flags so `--json status` and `status --json` behave identically.
    let mut start_idx = 0;
    while start_idx < raw_args.len()
        && (raw_args[start_idx] == "--no-color" || raw_args[start_idx] == "--json")
    {
        start_idx += 1;
    }
    let args: Vec<String> = raw_args[start_idx..]
        .iter()
        .filter(|a| a.as_str() != "--no-color")
        .cloned()
        .collect();
    let data_dir = decoys::system_data_dir();

    if args.is_empty() {
        eprintln!(
            "{} Missing command after global option(s). Run `Win-TripWire.exe --help`.",
            c.magenta("error:")
        );
        return 1;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    if cmd == "--help" || cmd == "-h" || cmd == "help" {
        if let Some(sub) = rest.first() {
            if print_cmd_help(c, sub) {
                return 0;
            }
        }
        print_global_help(c);
        return 0;
    }
    if cmd == "--version" || cmd == "-V" || cmd == "version" {
        println!("Win-TripWire {VERSION}");
        return 0;
    }
    if rest.iter().any(|a| a == "--help" || a == "-h") && print_cmd_help(c, cmd) {
        return 0;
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
        "recovery" => cmd_recovery(c, &data_dir, rest, as_json),
        "report" => match rest.first() {
            Some(id) => cmd_report(c, id, as_json).map(|()| 0),
            None => Err("Usage: Win-TripWire.exe report <alert_id|prefix|index|latest>".to_string()),
        },
        "reports" => cmd_reports(c, &data_dir).map(|()| 0),
        "install" | "init" => cmd_install(c, &data_dir, rest),
        "uninstall" => cmd_uninstall(c, &data_dir, rest),
        "baits" => cmd_baits(c, &data_dir, rest).map(|()| 0),
        "mode" | "clipboard" | "miner" => {
            cmd_set_toggle_or_mode(c, &data_dir, cmd, rest.first().map(String::as_str)).map(|()| 0)
        }
        "apply-ipc" => cmd_apply_ipc(&data_dir, rest),
        other => Err(format!("Unknown command '{other}'. Run `Win-TripWire.exe --help`.")),
    };

    match result {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{} {err}", c.magenta("error:"));
            1
        }
    }
}

/// Dispatches unified executable launch arguments via injected mode runners.
/// Guarantees service mode never invokes GUI/WebView2 and unknown arguments never fall back to GUI/service.
pub fn dispatch_launch_with<G, S, W, C>(
    raw_args: &[String],
    gui_fn: G,
    service_fn: S,
    watch_fn: W,
    cli_fn: C,
) -> i32
where
    G: FnOnce(),
    S: FnOnce(PathBuf) -> Result<(), String>,
    W: FnOnce(PathBuf) -> Result<(), String>,
    C: FnOnce(&[String]) -> i32,
{
    match classify_launch_args(raw_args) {
        Ok(LaunchMode::Gui) => {
            gui_fn();
            0
        }
        Ok(LaunchMode::Service(data_dir)) => match service_fn(data_dir) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("service failed: {err}");
                1
            }
        },
        Ok(LaunchMode::Watch(data_dir)) => match watch_fn(data_dir) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("watch failed: {err}");
                1
            }
        },
        Ok(LaunchMode::Cli) => cli_fn(raw_args),
        Ok(LaunchMode::Unknown(arg)) => {
            eprintln!("error: Unknown command or option '{arg}'. Run `Win-TripWire.exe --help`.");
            1
        }
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    }
}

/// Production top-level entry point called by Win-TripWire.exe's `main()`.
pub fn dispatch_launch<G>(raw_args: &[String], gui_fn: G) -> i32
where
    G: FnOnce(),
{
    if let Ok(mode) = classify_launch_args(raw_args) {
        if matches!(mode, LaunchMode::Cli | LaunchMode::Watch(_) | LaunchMode::Unknown(_)) {
            attach_parent_console_if_present();
        }
    } else {
        attach_parent_console_if_present();
    }
    dispatch_launch_with(
        raw_args,
        gui_fn,
        monitor::run_service_dispatcher,
        monitor::run_watch_foreground,
        run_cli,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctor_health_mapping_from_ipc_get_status_returns_not_degraded() {
        let scm = monitor::ScmServiceInfo {
            installed: true,
            running: true,
            binary_path: Some(r#""C:\Program Files\Win-Tripwire\Win-TripWire.exe" service --data-dir "C:\ProgramData\win-tripwire""#.to_string()),
            executable_path: Some(PathBuf::from(r"C:\Program Files\Win-Tripwire\Win-TripWire.exe")),
        };
        let ipc_status = monitor::compute_live_status_from_probe(monitor::HealthProbeInput {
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
            monitor_pid: Some(777),
            dropped_events_count: 0,
        });

        let summary = evaluate_doctor_health(&scm, Some(&ipc_status), None, false);
        assert!(!summary.degraded);
        assert!(summary.ipc_ok);
        assert!(summary.rows.iter().all(|r| r.ok), "expected all rows ok: {:?}", summary.rows);
        assert_eq!(
            summary.rows.iter().find(|r| r.label == "Decoy SACLs").map(|r| r.detail.as_str()),
            Some("12/12 verified")
        );
        assert_eq!(
            summary.rows.iter().find(|r| r.label == "Oplock Monitors").map(|r| r.detail.as_str()),
            Some("12/12 armed")
        );

        let partial_ipc = monitor::compute_live_status_from_probe(monitor::HealthProbeInput {
            service_running: true,
            audit_filesystem_result: Ok(true),
            manifest_present: true,
            manifest_error: None,
            sacls_verified: 12,
            sacls_total: 12,
            sacl_missing_paths: Vec::new(),
            oplock_armed: 9,
            oplock_missing_paths: vec![
                r"C:\Users\a\bait1.txt (CreateFileW failed)".into(),
                r"C:\Users\a\bait2.txt (CreateFileW failed)".into(),
                r"C:\Users\a\bait3.txt (CreateFileW failed)".into(),
            ],
            state_errors: Vec::new(),
            evt_subscribe_active: true,
            monitor_pid: Some(777),
            dropped_events_count: 0,
        });
        let partial_summary = evaluate_doctor_health(&scm, Some(&partial_ipc), None, false);
        assert!(partial_summary.degraded, "partial oplock arming must mark doctor degraded");
        assert_eq!(
            partial_summary.rows.iter().find(|r| r.label == "Oplock Monitors").map(|r| r.ok),
            Some(false)
        );
        assert_eq!(
            partial_summary.rows.iter().find(|r| r.label == "Oplock Monitors").map(|r| r.detail.as_str()),
            Some("9/12 armed (3 failed)")
        );

        let err_summary = evaluate_doctor_health(
            &scm,
            None,
            Some("Failed opening IPC pipe \\\\.\\pipe\\win-tripwire-ipc (win32 error 5): Access is denied"),
            false,
        );
        assert!(err_summary.degraded);
        assert!(!err_summary.ipc_ok);
        let pipe_detail = err_summary
            .rows
            .iter()
            .find(|r| r.label == "IPC Named Pipe")
            .map(|r| r.detail.as_str())
            .unwrap();
        assert!(pipe_detail.contains("win32 error 5"), "got: {pipe_detail}");
    }

    #[test]
    fn doctor_detects_shadowed_wtw_binary_directory() {
        let note = format_shadow_binary_note(
            Some(Path::new(r"C:\Users\dev\repo\app\src-tauri\target\release\Win-TripWire.exe")),
            Some(Path::new(r"C:\Program Files\Win-Tripwire\Win-TripWire.exe")),
        );
        assert!(note.is_some());
        assert!(note.unwrap().contains("different directory"));

        let same_dir = format_shadow_binary_note(
            Some(Path::new(r"C:\Program Files\Win-Tripwire\Win-TripWire.exe")),
            Some(Path::new(r"C:\Program Files\Win-Tripwire\Win-TripWire.exe")),
        );
        assert!(same_dir.is_none());
    }

    #[test]
    fn unified_dispatch_routes_gui_service_cli_and_rejects_unknown() {
        let s = |xs: &[&str]| xs.iter().map(|v| v.to_string()).collect::<Vec<_>>();

        // 1. No args -> GUI only.
        let (mut g, mut sv, mut w, mut cl) = (false, false, false, false);
        let rc = dispatch_launch_with(
            &s(&[]),
            || g = true,
            |_| { sv = true; Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 0 },
        );
        assert_eq!((rc, g, sv, w, cl), (0, true, false, false, false));

        // 2. Service mode -> Service only with parsed data-dir; never GUI.
        let (mut g, mut sv, mut w, mut cl) = (false, None, false, false);
        let rc = dispatch_launch_with(
            &s(&["service", "--data-dir", r"C:\ProgramData\win-tripwire"]),
            || g = true,
            |dd| { sv = Some(dd); Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 0 },
        );
        assert_eq!(rc, 0);
        assert!(!g && !w && !cl);
        assert_eq!(sv, Some(PathBuf::from(r"C:\ProgramData\win-tripwire")));

        // 3. CLI command -> CLI only and propagates exact exit code.
        let (mut g, mut sv, mut w, mut cl) = (false, false, false, false);
        let rc = dispatch_launch_with(
            &s(&["recovery", "--release", "--json"]),
            || g = true,
            |_| { sv = true; Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 42 },
        );
        assert_eq!((rc, g, sv, w, cl), (42, false, false, false, true));

        // 4. Unknown arg -> error exit 1; never GUI, service, watch, or CLI.
        let (mut g, mut sv, mut w, mut cl) = (false, false, false, false);
        let rc = dispatch_launch_with(
            &s(&["--nonexistent-option"]),
            || g = true,
            |_| { sv = true; Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 0 },
        );
        assert_eq!((rc, g, sv, w, cl), (1, false, false, false, false));

        // 5. Missing --data-dir value -> error exit 1; never GUI or service.
        let (mut g, mut sv, mut w, mut cl) = (false, false, false, false);
        let rc = dispatch_launch_with(
            &s(&["service", "--data-dir"]),
            || g = true,
            |_| { sv = true; Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 0 },
        );
        assert_eq!((rc, g, sv, w, cl), (1, false, false, false, false));

        // 6. GUI flags -> GUI only.
        let (mut g, mut sv, mut w, mut cl) = (false, false, false, false);
        let rc = dispatch_launch_with(
            &s(&["--tray"]),
            || g = true,
            |_| { sv = true; Ok(()) },
            |_| { w = true; Ok(()) },
            |_| { cl = true; 0 },
        );
        assert_eq!((rc, g, sv, w, cl), (0, true, false, false, false));
    }

    #[test]
    fn strict_arg_parsing_rejects_extra_duplicate_misplaced_and_bad_arity() {
        let s = |xs: &[&str]| xs.iter().map(|v| v.to_string()).collect::<Vec<_>>();

        // service / watch accept only optional single --data-dir <nonempty>
        assert!(classify_launch_args(&s(&["service"])).is_ok());
        assert!(classify_launch_args(&s(&["watch"])).is_ok());
        assert!(classify_launch_args(&s(&["service", "--data-dir", r"C:\ProgramData\win-tripwire"])).is_ok());
        assert!(classify_launch_args(&s(&["watch", "--data-dir", r"C:\ProgramData\win-tripwire"])).is_ok());
        assert!(classify_launch_args(&s(&["service", "--extra"])).is_err());
        assert!(classify_launch_args(&s(&["watch", "positional"])).is_err());
        assert!(classify_launch_args(&s(&["service", "--data-dir", r"C:\a", "--data-dir", r"C:\b"])).is_err());
        assert!(classify_launch_args(&s(&["service", "--data-dir", ""])).is_err());
        assert!(classify_launch_args(&s(&["service", "--data-dir", "--bad"])).is_err());

        // GUI flags enforce strict arity
        assert_eq!(classify_launch_args(&s(&["--tray"])), Ok(LaunchMode::Gui));
        assert_eq!(classify_launch_args(&s(&["--first-run"])), Ok(LaunchMode::Gui));
        assert_eq!(classify_launch_args(&s(&["--smoke-test"])), Ok(LaunchMode::Gui));
        assert_eq!(classify_launch_args(&s(&["--incident", "abc-123"])), Ok(LaunchMode::Gui));
        assert!(classify_launch_args(&s(&["--tray", "extra"])).is_err());
        assert!(classify_launch_args(&s(&["--first-run", "--extra"])).is_err());
        assert!(classify_launch_args(&s(&["--smoke-test", "extra"])).is_err());
        assert!(classify_launch_args(&s(&["--incident"])).is_err());
        assert!(classify_launch_args(&s(&["--incident", "   "])).is_err());
        assert!(classify_launch_args(&s(&["--incident", "a", "b"])).is_err());

        // Global --json / --no-color placement
        assert_eq!(classify_launch_args(&s(&["--json", "status"])), Ok(LaunchMode::Cli));
        assert_eq!(classify_launch_args(&s(&["--no-color", "--json", "status"])), Ok(LaunchMode::Cli));
        assert_eq!(classify_launch_args(&s(&["status", "--json"])), Ok(LaunchMode::Cli));
        assert!(classify_launch_args(&s(&["--json"])).is_err());
        assert!(classify_launch_args(&s(&["--no-color"])).is_err());
        assert!(classify_launch_args(&s(&["--json", "service"])).is_err());
        assert!(classify_launch_args(&s(&["--json", "--tray"])).is_err());
    }

    #[test]
    fn uninstall_containment_gate_blocks_destructive_cleanup_on_errors() {
        let clean = response::ContainmentReleaseReport::default();
        assert!(decide_uninstall_containment_gate(&clean).is_ok());

        let corrupt = response::ContainmentReleaseReport {
            corrupt_state_errors: vec!["Corrupt freeze state".into()],
            ..Default::default()
        };
        assert!(decide_uninstall_containment_gate(&corrupt).is_err());

        let ambig = response::ContainmentReleaseReport {
            resume_errors: vec!["Ambiguous freeze record".into()],
            ..Default::default()
        };
        assert!(decide_uninstall_containment_gate(&ambig).is_err());

        let wfp = response::ContainmentReleaseReport {
            wfp_errors: vec!["k1: access denied".into()],
            ..Default::default()
        };
        assert!(decide_uninstall_containment_gate(&wfp).is_err());
    }

    #[test]
    fn recovery_rejects_unelevated_before_state_or_release() {
        let c = Ansi { enabled: false };
        let bogus_dir = PathBuf::from(format!(
            r"C:\__wtw_unelevated_recovery_{}",
            std::process::id()
        ));
        let mut release_called = false;

        let err_inspect = cmd_recovery_with(
            c,
            &bogus_dir,
            &[],
            false,
            || Ok(false),
            |_dd| {
                release_called = true;
                response::ContainmentReleaseReport::default()
            },
        )
        .expect_err("unelevated inspection must be rejected");
        assert!(err_inspect.contains("ACCESS_DENIED"));
        assert!(!release_called);

        let args_rel = vec!["--release".to_string()];
        let err_release = cmd_recovery_with(
            c,
            &bogus_dir,
            &args_rel,
            false,
            || Ok(false),
            |_dd| {
                release_called = true;
                response::ContainmentReleaseReport::default()
            },
        )
        .expect_err("unelevated --release must be rejected");
        assert!(err_release.contains("ACCESS_DENIED"));
        assert!(!release_called);

        let err_token = cmd_recovery_with(
            c,
            &bogus_dir,
            &args_rel,
            false,
            || Err("token query failed".to_string()),
            |_dd| {
                release_called = true;
                response::ContainmentReleaseReport::default()
            },
        )
        .expect_err("token-elevation query failure must fail closed");
        assert!(err_token.contains("ACCESS_DENIED"));
        assert!(!release_called);
    }
}
