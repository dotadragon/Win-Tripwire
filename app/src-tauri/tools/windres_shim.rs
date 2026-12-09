use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_utf16_nul(buf: &mut Vec<u8>, s: &str) {
    for u in s.encode_utf16() {
        push_u16(buf, u);
    }
    push_u16(buf, 0);
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn build_ver_block(key: &str, val_len: u16, val_type: u16, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut b = Vec::new();
    push_u16(&mut b, 0);
    push_u16(&mut b, val_len);
    push_u16(&mut b, val_type);
    push_utf16_nul(&mut b, key);
    pad4(&mut b);
    if !value.is_empty() {
        b.extend_from_slice(value);
        pad4(&mut b);
    }
    for ch in children {
        b.extend_from_slice(ch);
        pad4(&mut b);
    }
    let len = b.len() as u16;
    b[0..2].copy_from_slice(&len.to_le_bytes());
    b
}

fn build_ver_string(key: &str, val: &str) -> Vec<u8> {
    let mut val_bytes = Vec::new();
    push_utf16_nul(&mut val_bytes, val);
    build_ver_block(key, (val.encode_utf16().count() + 1) as u16, 1, &val_bytes, &[])
}

fn build_minimal_version_info() -> Vec<u8> {
    let mut fixed = Vec::with_capacity(52);
    push_u32(&mut fixed, 0xFEEF_04BD);
    push_u32(&mut fixed, 0x0001_0000);
    push_u32(&mut fixed, 0x0000_0001);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0000_0001);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0000_003F);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0004_0004);
    push_u32(&mut fixed, 1);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);

    let pairs = vec![
        build_ver_string("FileDescription", "Win-Tripwire Native Security Console"),
        build_ver_string("FileVersion", "0.1.0"),
        build_ver_string("InternalName", "Win-Tripwire"),
        build_ver_string("OriginalFilename", "Win-Tripwire.exe"),
        build_ver_string("ProductName", "Win-Tripwire"),
        build_ver_string("ProductVersion", "0.1.0"),
    ];
    let st = build_ver_block("040904b0", 0, 1, &[], &pairs);
    let sfi = build_ver_block("StringFileInfo", 0, 1, &[], &[st]);
    let vfi = build_ver_block("VarFileInfo", 0, 1, &[], &[build_ver_block("Translation", 4, 0, &[0x09, 0x04, 0xB0, 0x04], &[])]);
    build_ver_block("VS_VERSION_INFO", fixed.len() as u16, 0, &fixed, &[sfi, vfi])
}

fn push_res_dir(buf: &mut Vec<u8>, count: u16) {
    push_u32(buf, 0);
    push_u32(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, count);
}

fn push_dir_ent(buf: &mut Vec<u8>, id: u32, off: u32, sub: bool) {
    push_u32(buf, id);
    push_u32(buf, if sub { off | 0x8000_0000 } else { off });
}

fn build_coff_rsrc(version_bytes: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
    let type16_name_off = 0x20u32;
    let type24_name_off = 0x38u32;
    let type16_lang_off = 0x50u32;
    let type24_lang_off = 0x68u32;
    let data16_off = 0x80u32;
    let data24_off = 0x90u32;
    let payload16_off = 0xA0u32;

    let mut rsrc = Vec::new();
    push_res_dir(&mut rsrc, 2);
    push_dir_ent(&mut rsrc, 16, type16_name_off, true);
    push_dir_ent(&mut rsrc, 24, type24_name_off, true);
    push_res_dir(&mut rsrc, 1);
    push_dir_ent(&mut rsrc, 1, type16_lang_off, true);
    push_res_dir(&mut rsrc, 1);
    push_dir_ent(&mut rsrc, 1, type24_lang_off, true);
    push_res_dir(&mut rsrc, 1);
    push_dir_ent(&mut rsrc, 0x0409, data16_off, false);
    push_res_dir(&mut rsrc, 1);
    push_dir_ent(&mut rsrc, 0x0409, data24_off, false);

    let mut p16 = version_bytes.to_vec();
    pad4(&mut p16);
    let p24_off = payload16_off + (p16.len() as u32);

    push_u32(&mut rsrc, payload16_off);
    push_u32(&mut rsrc, version_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    push_u32(&mut rsrc, p24_off);
    push_u32(&mut rsrc, manifest_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    rsrc.extend_from_slice(&p16);
    rsrc.extend_from_slice(manifest_bytes);
    pad4(&mut rsrc);

    let raw_ptr = 20u32 + 40u32;
    let reloc_ptr = raw_ptr + (rsrc.len() as u32);
    let symtab_ptr = reloc_ptr + 20u32;

    let mut coff = Vec::new();
    push_u16(&mut coff, 0x8664);
    push_u16(&mut coff, 1);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, symtab_ptr);
    push_u32(&mut coff, 1);
    push_u16(&mut coff, 0);
    push_u16(&mut coff, 0);

    coff.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut coff, 0);
    push_u32(&mut coff, 0);
    push_u32(&mut coff, rsrc.len() as u32);
    push_u32(&mut coff, raw_ptr);
    push_u32(&mut coff, reloc_ptr);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 2);
    push_u16(&mut coff, 0);
    push_u32(&mut coff, 0x4000_0040);

    coff.extend_from_slice(&rsrc);

    push_u32(&mut coff, data16_off);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0x0003);

    push_u32(&mut coff, data24_off);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0x0003);

    coff.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 1);
    push_u16(&mut coff, 0);
    coff.push(3);
    coff.push(0);
    push_u32(&mut coff, 4);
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

fn find_manifest_bytes(rc_path: &Path, include_dir: Option<&Path>) -> Vec<u8> {
    if let Ok(rc_text) = fs::read_to_string(rc_path) {
        for line in rc_text.lines() {
            if line.contains("24") || line.to_ascii_lowercase().contains("manifest") {
                if let Some(start) = line.find('"') {
                    if let Some(end) = line[start + 1..].find('"') {
                        let rel = &line[start + 1..start + 1 + end];
                        let candidate = rc_path.parent().unwrap_or_else(|| Path::new(".")).join(rel);
                        if let Ok(b) = fs::read(&candidate) {
                            return b;
                        }
                        if let Some(inc) = include_dir {
                            if let Ok(b) = fs::read(inc.join(rel)) {
                                return b;
                            }
                        }
                    }
                }
            }
        }
    }
    br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*" />
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#.to_vec()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        exit(0);
    }
    let mut input = String::new();
    let mut output = String::new();
    let mut include_dir = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" if i + 1 < args.len() => {
                input = args[i + 1].clone();
                i += 2;
            }
            "--output" if i + 1 < args.len() => {
                output = args[i + 1].clone();
                i += 2;
            }
            "--include-dir" if i + 1 < args.len() => {
                include_dir = args[i + 1].clone();
                i += 2;
            }
            "-V" | "--version" => {
                println!("GNU windres shim 0.1");
                exit(0);
            }
            _ => i += 1,
        }
    }
    if input.is_empty() || output.is_empty() {
        exit(0);
    }
    let inc = (!include_dir.is_empty()).then(|| PathBuf::from(&include_dir));
    let manifest = find_manifest_bytes(Path::new(&input), inc.as_deref());
    let ver = build_minimal_version_info();
    let coff = build_coff_rsrc(&ver, &manifest);
    let out_bytes = if output.ends_with(".a") || output.ends_with(".lib") {
        wrap_ar_archive("resource.o/", &coff)
    } else {
        coff
    };
    if fs::write(&output, out_bytes).is_err() {
        exit(1);
    }
}
