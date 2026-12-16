use std::env;
use std::fs;
use std::process::exit;

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Emits an empty x86_64 COFF object so `tauri-winres` succeeds without emitting a
/// duplicate `.rsrc` section that would override `tripwire_desktop_rsrc.o` from `build.rs`.
fn build_empty_coff_object() -> Vec<u8> {
    let mut coff = Vec::with_capacity(64);
    push_u16(&mut coff, 0x8664); // AMD64
    push_u16(&mut coff, 1); // 1 empty section
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0);
    push_u16(&mut coff, 0);
    coff.extend_from_slice(b".rdata\0\0");
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0);
    push_u16(&mut coff, 0);
    push_u32(&mut coff, 0x4000_0040);
    coff
}

fn wrap_ar_archive(member_name: &str, obj: &[u8]) -> Vec<u8> {
    let mut ar = b"!<arch>\n".to_vec();
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        member_name, "0", "0", "0", "100644", obj.len()
    );
    ar.extend_from_slice(header.as_bytes());
    ar.extend_from_slice(obj);
    if ar.len() % 2 != 0 {
        ar.push(b'\n');
    }
    ar
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut output = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-V" | "--version" => {
                println!("GNU windres shim 0.2");
                exit(0);
            }
            "--output" if i + 1 < args.len() => {
                output = args[i + 1].clone();
                i += 2;
            }
            _ => i += 1,
        }
    }
    if output.is_empty() {
        exit(0);
    }
    let coff = build_empty_coff_object();
    let out_bytes = if output.ends_with(".a") || output.ends_with(".lib") {
        wrap_ar_archive("resource.o/", &coff)
    } else {
        coff
    };
    if fs::write(&output, out_bytes).is_err() {
        exit(1);
    }
}
