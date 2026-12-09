use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut def_path = String::new();
    let mut dll_name = String::new();
    let mut out_lib = String::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-d" && i + 1 < args.len() {
            def_path = args[i + 1].clone();
            i += 2;
        } else if args[i] == "-D" && i + 1 < args.len() {
            dll_name = args[i + 1].clone();
            i += 2;
        } else if args[i] == "-l" && i + 1 < args.len() {
            out_lib = args[i + 1].clone();
            i += 2;
        } else {
            i += 1;
        }
    }
    if def_path.is_empty() || out_lib.is_empty() {
        exit(1);
    }
    if dll_name.is_empty() {
        dll_name = Path::new(&out_lib)
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_suffix("_imports.lib"))
            .unwrap_or("kernel32.dll")
            .to_string();
    }
    let sys_out = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .expect("rustc sysroot");
    let sysroot = String::from_utf8_lossy(&sys_out.stdout).trim().to_string();
    let lld = PathBuf::from(sysroot)
        .join("lib")
        .join("rustlib")
        .join("x86_64-pc-windows-gnu")
        .join("bin")
        .join("gcc-ld")
        .join("lld-link.exe");
    let parent = Path::new(&out_lib)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let clean_name = Path::new(&dll_name)
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "out.dll".into());
    let tmp_dll = parent.join(clean_name);
    let tmp_dll_str = tmp_dll.to_string_lossy().into_owned();
    let status = Command::new(lld)
        .args([
            &format!("/def:{def_path}"),
            "/machine:x64",
            "/noentry",
            "/dll",
            &format!("/implib:{out_lib}"),
            &format!("/out:{tmp_dll_str}"),
        ])
        .status()
        .expect("lld-link failed");
    let _ = fs::remove_file(&tmp_dll);
    exit(status.code().unwrap_or(1));
}
