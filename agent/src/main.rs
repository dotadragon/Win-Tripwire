mod attribution;
mod audit;
mod decoys;
mod heuristics;
mod monitor;
mod response;

use std::env;
use std::path::{Path, PathBuf};
use std::process;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_usage() {
    println!(
        "win-tripwire {VERSION} — Windows-native anti-infostealer decoy tripwire\n\
         \n\
         USAGE:\n\
           tripwire <COMMAND> [OPTIONS]\n\
         \n\
         COMMANDS:\n\
           init       Plant decoy files, configure Event 4663 auditing, and start monitor\n\
           status     Verify live auditpol, SACL, and EvtSubscribe monitor status (--json)\n\
           release    Release any active Win-Tripwire WFP network isolation filters\n\
           uninstall  Stop monitor and remove planted decoys\n\
           watch      Run Event 4663 monitor in the foreground\n\
           --version  Print version information\n\
           --help     Print help information"
    );
}

fn default_data_dir() -> Result<PathBuf, String> {
    Ok(decoys::system_data_dir())
}

fn parse_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let val = args
                .get(i + 1)
                .ok_or_else(|| format!("{flag} requires an argument"))?;
            return Ok(Some(val.clone()));
        }
        i += 1;
    }
    Ok(None)
}

fn parse_data_dir_arg(args: &[String]) -> Result<PathBuf, String> {
    match parse_flag_value(args, "--data-dir")? {
        Some(p) => {
            let pb = PathBuf::from(p);
            if pb.is_absolute() {
                Ok(pb)
            } else {
                Ok(env::current_dir()
                    .map(|cwd| cwd.join(&pb))
                    .unwrap_or(pb))
            }
        }
        None => default_data_dir(),
    }
}

fn system32_schtasks() -> PathBuf {
    let sys_root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root.join("System32").join("schtasks.exe")
}

fn locate_tray_app_exe() -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let candidates = [
        exe_dir.join("Win-Tripwire.exe"),
        exe_dir.parent().map(|p| p.join("Win-Tripwire.exe")).unwrap_or_default(),
        exe_dir.join("dist").join("Win-Tripwire.exe"),
        exe_dir
            .parent()
            .map(|p| p.join("dist").join("Win-Tripwire.exe"))
            .unwrap_or_default(),
    ];
    candidates.into_iter().find(|p| !p.as_os_str().is_empty() && p.is_file())
}

fn register_tray_autostart_task() -> Option<String> {
    let app_exe = locate_tray_app_exe()?;
    let schtasks = system32_schtasks();
    if !schtasks.is_file() {
        return None;
    }
    let tr_cmd = format!("\"{}\"", app_exe.display());
    let output = process::Command::new(schtasks)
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
    if output.status.success() {
        Some(format!("Registered ONLOGON tray task -> {}", app_exe.display()))
    } else {
        None
    }
}

fn unregister_tray_autostart_task() {
    let schtasks = system32_schtasks();
    if schtasks.is_file() {
        let _ = process::Command::new(schtasks)
            .args(["/Delete", "/TN", "Win-Tripwire Tray", "/F"])
            .output();
    }
}

fn run_init(args: &[String]) -> Result<(), String> {
    let paths = decoys::UserPaths::from_args_or_env(args)?;
    let data_dir = parse_data_dir_arg(args)?;
    decoys::ensure_protected_data_dir(&data_dir)?;
    let _ = response::backup_state_files(&data_dir);

    if let Some(webhook) = parse_flag_value(args, "--webhook")? {
        let mut cfg = response::load_config(&data_dir);
        cfg.webhook_url = Some(response::validate_webhook_url(&webhook)?);
        response::save_config(&data_dir, &cfg)?;
    }

    let report = decoys::init_decoys_in_dir(&paths, &data_dir)?;
    audit::enable_file_system_audit_policy()?;

    let mut sacl_count = 0usize;
    if let Some(manifest) = decoys::load_manifest_from_dir(&data_dir)? {
        for entry in &manifest.entries {
            audit::attach_read_sacl(Path::new(&entry.path))?;
            sacl_count += 1;
        }
    }

    monitor::install_and_start_service(&data_dir)?;
    let tray_note = register_tray_autostart_task()
        .map(|s| format!("\n{s}"))
        .unwrap_or_default();

    println!(
        "Planted {} decoy file(s) ({} existing registered & audited), attached {} read-audit SACL(s), enabled Audit File System (Success), and started WinTripwire service.\nManifest: {}{}",
        report.planted,
        report.skipped_existing,
        sacl_count,
        report.manifest_path.display(),
        tray_note
    );
    Ok(())
}

fn run_uninstall(args: &[String]) -> Result<(), String> {
    let _ = response::release_all_wfp_filters();
    monitor::stop_and_delete_service()?;
    unregister_tray_autostart_task();
    let data_dir = parse_data_dir_arg(args)?;
    let report = decoys::uninstall_decoys_in_dir(&data_dir)?;
    println!(
        "Stopped WinTripwire service, removed {} decoy file(s) and {} newly created directory(ies) ({} already missing).",
        report.removed_files, report.removed_dirs, report.skipped_missing
    );
    Ok(())
}

fn run_status(args: &[String]) -> Result<i32, String> {
    let data_dir = parse_data_dir_arg(args)?;
    let as_json = args.iter().any(|a| a == "--json");
    let status = monitor::query_live_status(&data_dir);

    if as_json {
        let json = serde_json::to_string_pretty(&status)
            .map_err(|e| format!("Failed serializing status: {e}"))?;
        println!("{json}");
    } else {
        println!("Status                 : {}", status.overall);
        println!(
            "Audit File System      : {}",
            if status.auditpol_file_system_success {
                "Enabled (Success)"
            } else {
                "Disabled / Unverified"
            }
        );
        println!(
            "Decoy Read SACLs       : {}/{} verified",
            status.sacl_verified_count, status.sacl_expected_count
        );
        println!(
            "EvtSubscribe (4663)    : {}",
            if status.evt_subscribe_active {
                format!(
                    "Active (PID {})",
                    status
                        .monitor_pid
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".into())
                )
            } else {
                "Inactive".to_string()
            }
        );
        println!("Detail                 : {}", status.detail);
        if !status.sacl_missing_paths.is_empty() {
            println!("Missing/Unverified SACLs:");
            for p in &status.sacl_missing_paths {
                println!("  - {p}");
            }
        }
    }

    if status.overall == "ARMED" {
        Ok(0)
    } else {
        Ok(3)
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        process::exit(0);
    }

    match args[0].as_str() {
        "--version" | "-V" | "version" => {
            println!("win-tripwire {VERSION}");
        }
        "--help" | "-h" | "help" => {
            print_usage();
        }
        "init" => {
            if let Err(err) = run_init(&args[1..]) {
                eprintln!("init failed: {err}");
                process::exit(1);
            }
        }
        "uninstall" => {
            if let Err(err) = run_uninstall(&args[1..]) {
                eprintln!("uninstall failed: {err}");
                process::exit(1);
            }
        }
        "status" => match run_status(&args[1..]) {
            Ok(code) => process::exit(code),
            Err(err) => {
                eprintln!("status failed: {err}");
                process::exit(1);
            }
        },
        "release" => match response::release_all_wfp_filters() {
            Ok(removed) => {
                println!("Released {removed} Win-Tripwire WFP network isolation filter(s).");
            }
            Err(err) => {
                eprintln!("release failed: {err}");
                process::exit(1);
            }
        },
        "watch" => {
            let res = parse_data_dir_arg(&args[1..]).and_then(monitor::run_watch_foreground);
            if let Err(err) = res {
                eprintln!("watch failed: {err}");
                process::exit(1);
            }
        }
        "service" => {
            let res = parse_data_dir_arg(&args[1..]).and_then(monitor::run_service_dispatcher);
            if let Err(err) = res {
                eprintln!("service failed: {err}");
                process::exit(1);
            }
        }
        other => {
            eprintln!("Unknown command: {other}");
            print_usage();
            process::exit(1);
        }
    }
}
