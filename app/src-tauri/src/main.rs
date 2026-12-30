#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = tripwire_core::cli::dispatch_launch(&args, win_tripwire_desktop_lib::run);
    if code != 0 {
        std::process::exit(code);
    }
}
