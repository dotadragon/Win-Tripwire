use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rc_path = manifest_dir.join("app.rc");
    let manifest_path = manifest_dir.join("app.manifest");
    let target = env::var("TARGET").unwrap_or_default();

    if target.contains("windows-gnu") {
        if let Some(obj) = try_windres(&rc_path, &out_dir) {
            println!("cargo:rustc-link-arg={}", obj.display());
            return;
        }
    } else if target.contains("windows-msvc") {
        if let Some(res) = try_msvc_rc(&rc_path, &out_dir) {
            println!("cargo:rustc-link-arg={}", res.display());
            return;
        }
    }

    let rc_src = fs::read_to_string(&rc_path).expect("failed to read app.rc");
    let manifest_bytes = fs::read(&manifest_path).expect("failed to read app.manifest");
    let version_bytes = build_version_info_from_rc(&rc_src);
    let coff_bytes = build_coff_rsrc_object(&version_bytes, &manifest_bytes);

    let obj_path = out_dir.join("tripwire_rsrc.o");
    fs::write(&obj_path, coff_bytes).expect("failed to write tripwire_rsrc.o");
    println!("cargo:rustc-link-arg={}", obj_path.display());
}

fn try_windres(rc_path: &Path, out_dir: &Path) -> Option<PathBuf> {
    let out_obj = out_dir.join("app_rc.o");
    for tool in ["x86_64-w64-mingw32-windres", "windres"] {
        if let Ok(status) = Command::new(tool)
            .args([
                "-O",
                "coff",
                "-i",
                &rc_path.to_string_lossy(),
                "-o",
                &out_obj.to_string_lossy(),
            ])
            .status()
        {
            if status.success() && out_obj.exists() {
                return Some(out_obj);
            }
        }
    }
    None
}

fn try_msvc_rc(rc_path: &Path, out_dir: &Path) -> Option<PathBuf> {
    let out_res = out_dir.join("app.res");
    if let Ok(status) = Command::new("rc.exe")
        .args(["/fo", &out_res.to_string_lossy(), &rc_path.to_string_lossy()])
        .status()
    {
        if status.success() && out_res.exists() {
            return Some(out_res);
        }
    }
    None
}

fn parse_version_quad(line: &str) -> [u16; 4] {
    let nums: Vec<u16> = line
        .split_whitespace()
        .nth(1)
        .unwrap_or("0,1,0,0")
        .split(',')
        .filter_map(|part| part.trim().parse::<u16>().ok())
        .collect();
    [
        *nums.first().unwrap_or(&0),
        *nums.get(1).unwrap_or(&1),
        *nums.get(2).unwrap_or(&0),
        *nums.get(3).unwrap_or(&0),
    ]
}

fn parse_quoted_pair(line: &str) -> Option<(String, String)> {
    let mut parts = Vec::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch == '"' {
            let mut val = String::new();
            for inner in chars.by_ref() {
                if inner == '"' {
                    break;
                }
                val.push(inner);
            }
            parts.push(val);
        }
    }
    if parts.len() >= 2 {
        Some((parts[0].clone(), parts[1].clone()))
    } else {
        None
    }
}

fn to_utf16_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn build_version_node(
    key: &str,
    value_len_field: u16,
    value_type: u16,
    value_bytes: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = Vec::new();
    push_u16(&mut out, 0);
    push_u16(&mut out, value_len_field);
    push_u16(&mut out, value_type);
    for unit in to_utf16_nul(key) {
        push_u16(&mut out, unit);
    }
    pad4(&mut out);
    out.extend_from_slice(value_bytes);
    if !children.is_empty() {
        for child in children {
            pad4(&mut out);
            out.extend_from_slice(child);
        }
    }
    let total_len = u16::try_from(out.len()).expect("VS_VERSION_INFO exceeds u16");
    out[0..2].copy_from_slice(&total_len.to_le_bytes());
    out
}

fn build_version_info_from_rc(rc_src: &str) -> Vec<u8> {
    let mut file_ver = [0u16, 1, 0, 0];
    let mut prod_ver = [0u16, 1, 0, 0];
    let mut strings: Vec<(String, String)> = Vec::new();

    for raw in rc_src.lines() {
        let line = raw.trim();
        if line.starts_with("FILEVERSION ") {
            file_ver = parse_version_quad(line);
        } else if line.starts_with("PRODUCTVERSION ") {
            prod_ver = parse_version_quad(line);
        } else if line.starts_with("VALUE ") && !line.contains("Translation") {
            if let Some(pair) = parse_quoted_pair(line) {
                strings.push(pair);
            }
        }
    }

    let mut fixed = Vec::with_capacity(52);
    push_u32(&mut fixed, 0xFEEF_04BD);
    push_u32(&mut fixed, 0x0001_0000);
    push_u32(&mut fixed, ((file_ver[0] as u32) << 16) | (file_ver[1] as u32));
    push_u32(&mut fixed, ((file_ver[2] as u32) << 16) | (file_ver[3] as u32));
    push_u32(&mut fixed, ((prod_ver[0] as u32) << 16) | (prod_ver[1] as u32));
    push_u32(&mut fixed, ((prod_ver[2] as u32) << 16) | (prod_ver[3] as u32));
    push_u32(&mut fixed, 0x0000_003F);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0004_0004);
    push_u32(&mut fixed, 0x0000_0001);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);

    let string_nodes: Vec<Vec<u8>> = strings
        .iter()
        .map(|(k, v)| {
            let utf16 = to_utf16_nul(v);
            let mut val_bytes = Vec::with_capacity(utf16.len() * 2);
            for unit in &utf16 {
                push_u16(&mut val_bytes, *unit);
            }
            build_version_node(k, utf16.len() as u16, 1, &val_bytes, &[])
        })
        .collect();

    let string_table = build_version_node("040904b0", 0, 1, &[], &string_nodes);
    let string_file_info = build_version_node("StringFileInfo", 0, 1, &[], &[string_table]);

    let translation_bytes = [0x09u8, 0x04, 0xB0, 0x04];
    let var_node = build_version_node("Translation", 4, 0, &translation_bytes, &[]);
    let var_file_info = build_version_node("VarFileInfo", 0, 1, &[], &[var_node]);

    build_version_node(
        "VS_VERSION_INFO",
        fixed.len() as u16,
        0,
        &fixed,
        &[string_file_info, var_file_info],
    )
}

fn push_resource_dir(buf: &mut Vec<u8>, num_id_entries: u16) {
    push_u32(buf, 0);
    push_u32(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, 0);
    push_u16(buf, num_id_entries);
}

fn push_dir_entry(buf: &mut Vec<u8>, id: u32, offset: u32, is_subdir: bool) {
    push_u32(buf, id);
    let val = if is_subdir {
        offset | 0x8000_0000
    } else {
        offset
    };
    push_u32(buf, val);
}

fn build_coff_rsrc_object(version_bytes: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
    // Resource tree layout (IDs sorted ascending: RT_VERSION=16, RT_MANIFEST=24):
    //   0x00: Root dir (16 + 2*8 = 32 bytes)
    //   0x20: Type 16 Name dir (16 + 8 = 24 bytes)
    //   0x38: Type 24 Name dir (16 + 8 = 24 bytes)
    //   0x50: Type 16 Lang dir (16 + 8 = 24 bytes)
    //   0x68: Type 24 Lang dir (16 + 8 = 24 bytes)
    //   0x80: DataEntry 16 (16 bytes) -> OffsetToData field at 0x80
    //   0x90: DataEntry 24 (16 bytes) -> OffsetToData field at 0x90
    //   0xA0: Version payload (padded to 4)
    //   ...:  Manifest payload (padded to 4)
    let type16_name_off = 0x20u32;
    let type24_name_off = 0x38u32;
    let type16_lang_off = 0x50u32;
    let type24_lang_off = 0x68u32;
    let data16_entry_off = 0x80u32;
    let data24_entry_off = 0x90u32;
    let payload16_off = 0xA0u32;

    let mut rsrc = Vec::new();
    push_resource_dir(&mut rsrc, 2);
    push_dir_entry(&mut rsrc, 16, type16_name_off, true);
    push_dir_entry(&mut rsrc, 24, type24_name_off, true);

    push_resource_dir(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, 1, type16_lang_off, true);

    push_resource_dir(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, 1, type24_lang_off, true);

    push_resource_dir(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, 0x0409, data16_entry_off, false);

    push_resource_dir(&mut rsrc, 1);
    push_dir_entry(&mut rsrc, 0x0409, data24_entry_off, false);

    let mut payload16 = version_bytes.to_vec();
    pad4(&mut payload16);
    let payload24_off = payload16_off + (payload16.len() as u32);

    // DataEntry 16
    push_u32(&mut rsrc, payload16_off);
    push_u32(&mut rsrc, version_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    // DataEntry 24
    push_u32(&mut rsrc, payload24_off);
    push_u32(&mut rsrc, manifest_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    debug_assert_eq!(rsrc.len(), payload16_off as usize);
    rsrc.extend_from_slice(&payload16);
    rsrc.extend_from_slice(manifest_bytes);
    pad4(&mut rsrc);

    let raw_data_ptr = 20u32 + 40u32;
    let reloc_ptr = raw_data_ptr + (rsrc.len() as u32);
    let symtab_ptr = reloc_ptr + 2 * 10u32;

    let mut coff = Vec::new();
    // COFF File Header (20 bytes)
    push_u16(&mut coff, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    push_u16(&mut coff, 1); // NumberOfSections
    push_u32(&mut coff, 0); // TimeDateStamp
    push_u32(&mut coff, symtab_ptr);
    push_u32(&mut coff, 1); // NumberOfSymbols
    push_u16(&mut coff, 0); // SizeOfOptionalHeader
    push_u16(&mut coff, 0); // Characteristics

    // Section Header ".rsrc" (40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut coff, 0); // VirtualSize
    push_u32(&mut coff, 0); // VirtualAddress
    push_u32(&mut coff, rsrc.len() as u32); // SizeOfRawData
    push_u32(&mut coff, raw_data_ptr); // PointerToRawData
    push_u32(&mut coff, reloc_ptr); // PointerToRelocations
    push_u32(&mut coff, 0); // PointerToLinenumbers
    push_u16(&mut coff, 2); // NumberOfRelocations
    push_u16(&mut coff, 0); // NumberOfLinenumbers
    push_u32(&mut coff, 0x4000_0040); // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

    coff.extend_from_slice(&rsrc);

    // COFF Relocations (10 bytes each): IMAGE_REL_AMD64_ADDR32NB (0x0003)
    push_u32(&mut coff, data16_entry_off);
    push_u32(&mut coff, 0); // SymbolTableIndex 0 (.rsrc)
    push_u16(&mut coff, 0x0003);

    push_u32(&mut coff, data24_entry_off);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0x0003);

    // Symbol table (18 bytes): ".rsrc" static section symbol
    coff.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut coff, 0); // Value
    push_u16(&mut coff, 1); // SectionNumber (1-based)
    push_u16(&mut coff, 0); // Type
    coff.push(3); // IMAGE_SYM_CLASS_STATIC
    coff.push(0); // NumberOfAuxSymbols

    // String table length (4 bytes, minimal empty string table)
    push_u32(&mut coff, 4);

    coff
}
