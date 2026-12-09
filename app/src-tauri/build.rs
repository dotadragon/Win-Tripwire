use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    tauri_build::build();
    println!("cargo:rerun-if-changed=app.manifest");

    let target = env::var("TARGET").unwrap_or_default();
    if !target.contains("windows-gnu") {
        return;
    }

    let Ok(out_dir_raw) = env::var("OUT_DIR") else {
        return;
    };
    let Ok(manifest_dir_raw) = env::var("CARGO_MANIFEST_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir_raw);
    let manifest_path = PathBuf::from(manifest_dir_raw).join("app.manifest");
    let Ok(manifest_bytes) = fs::read(&manifest_path) else {
        return;
    };

    let version_bytes = build_version_info();
    let coff_bytes = build_coff_rsrc_object(&version_bytes, &manifest_bytes);
    let obj_path = out_dir.join("tripwire_desktop_rsrc.o");
    if fs::write(&obj_path, coff_bytes).is_ok() {
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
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
    for child in children {
        pad4(&mut out);
        out.extend_from_slice(child);
    }
    let total_len = out.len() as u16;
    out[0..2].copy_from_slice(&total_len.to_le_bytes());
    out
}

fn build_version_info() -> Vec<u8> {
    let mut fixed = Vec::with_capacity(52);
    push_u32(&mut fixed, 0xFEEF_04BD);
    push_u32(&mut fixed, 0x0001_0000);
    push_u32(&mut fixed, 1);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 1);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0000_003F);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0x0004_0004);
    push_u32(&mut fixed, 1);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);
    push_u32(&mut fixed, 0);

    let pairs = [
        ("CompanyName", "wintripwire"),
        ("FileDescription", "Win-Tripwire Native Security Console"),
        ("FileVersion", "0.1.0"),
        ("InternalName", "Win-Tripwire"),
        ("OriginalFilename", "Win-Tripwire.exe"),
        ("ProductName", "Win-Tripwire"),
        ("ProductVersion", "0.1.0"),
    ];
    let string_nodes: Vec<Vec<u8>> = pairs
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
    let val = if is_subdir { offset | 0x8000_0000 } else { offset };
    push_u32(buf, val);
}

fn build_coff_rsrc_object(version_bytes: &[u8], manifest_bytes: &[u8]) -> Vec<u8> {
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

    push_u32(&mut rsrc, payload16_off);
    push_u32(&mut rsrc, version_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    push_u32(&mut rsrc, payload24_off);
    push_u32(&mut rsrc, manifest_bytes.len() as u32);
    push_u32(&mut rsrc, 0);
    push_u32(&mut rsrc, 0);

    rsrc.extend_from_slice(&payload16);
    rsrc.extend_from_slice(manifest_bytes);
    pad4(&mut rsrc);

    let raw_data_ptr = 20u32 + 40u32;
    let reloc_ptr = raw_data_ptr + (rsrc.len() as u32);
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
    push_u32(&mut coff, raw_data_ptr);
    push_u32(&mut coff, reloc_ptr);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 2);
    push_u16(&mut coff, 0);
    push_u32(&mut coff, 0x4000_0040);

    coff.extend_from_slice(&rsrc);

    push_u32(&mut coff, data16_entry_off);
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 0x0003);

    push_u32(&mut coff, data24_entry_off);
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
