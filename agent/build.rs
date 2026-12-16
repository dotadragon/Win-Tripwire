use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=../app/src-tauri/icons/icon.ico");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let rc_path = manifest_dir.join("app.rc");
    let manifest_path = manifest_dir.join("app.manifest");
    let ico_path = manifest_dir.join("..").join("app").join("src-tauri").join("icons").join("icon.ico");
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
    let mut items: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    if let Ok(ico_bytes) = fs::read(&ico_path) {
        if let Some(parsed) = parse_ico_resources(&ico_bytes) {
            for (id, bytes) in parsed.images {
                items.push((3, id as u32, bytes)); // RT_ICON
            }
            items.push((14, 1, parsed.group)); // RT_GROUP_ICON ID 1
        }
    }
    items.push((16, 1, version_bytes)); // RT_VERSION
    items.push((24, 1, manifest_bytes)); // RT_MANIFEST
    let coff_bytes = build_coff_rsrc_object(&items);

    let obj_path = out_dir.join("tripwire_rsrc.o");
    fs::write(&obj_path, coff_bytes).expect("failed to write tripwire_rsrc.o");
    println!("cargo:rustc-link-arg={}", obj_path.display());
}

struct ParsedIco {
    images: Vec<(u16, Vec<u8>)>,
    group: Vec<u8>,
}

fn parse_ico_resources(ico: &[u8]) -> Option<ParsedIco> {
    if ico.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let res_type = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]);
    if reserved != 0 || res_type != 1 || count == 0 {
        return None;
    }
    let dir_end = 6usize + (count as usize) * 16;
    if ico.len() < dir_end {
        return None;
    }

    let mut group = Vec::with_capacity(6 + (count as usize) * 14);
    group.extend_from_slice(&ico[0..6]);

    let mut images = Vec::with_capacity(count as usize);
    for idx in 0..(count as usize) {
        let entry = &ico[6 + idx * 16..6 + (idx + 1) * 16];
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_off = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        if image_off.checked_add(bytes_in_res).is_none_or(|end| end > ico.len()) {
            return None;
        }
        let res_id = (idx + 1) as u16;
        group.extend_from_slice(&entry[0..12]);
        group.extend_from_slice(&res_id.to_le_bytes());
        images.push((res_id, ico[image_off..image_off + bytes_in_res].to_vec()));
    }
    Some(ParsedIco { images, group })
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

type ResGroup<'a> = (u32, Vec<(u32, &'a [u8])>);

fn build_coff_rsrc_object(raw_items: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
    let mut items: Vec<(u32, u32, &[u8])> = raw_items
        .iter()
        .map(|(t, id, b)| (*t, *id, b.as_slice()))
        .collect();
    items.sort_by_key(|(t, id, _)| (*t, *id));

    let mut groups: Vec<ResGroup<'_>> = Vec::new();
    for (t, id, data) in items {
        if let Some(last) = groups.last_mut().filter(|(gt, _)| *gt == t) {
            last.1.push((id, data));
        } else {
            groups.push((t, vec![(id, data)]));
        }
    }

    let total_items: usize = groups.iter().map(|(_, list)| list.len()).sum();
    let root_size = 16 + groups.len() * 8;
    let name_dirs_size: usize = groups.iter().map(|(_, list)| 16 + list.len() * 8).sum();
    let lang_dirs_size = total_items * (16 + 8);
    let data_entries_size = total_items * 16;
    let payloads_start = root_size + name_dirs_size + lang_dirs_size + data_entries_size;

    let mut rsrc = Vec::with_capacity(payloads_start + 65536);

    push_resource_dir(&mut rsrc, groups.len() as u16);
    let mut cursor = root_size;
    for (typ, list) in &groups {
        push_dir_entry(&mut rsrc, *typ, cursor as u32, true);
        cursor += 16 + list.len() * 8;
    }

    let mut lang_cursor = root_size + name_dirs_size;
    for (_, list) in &groups {
        push_resource_dir(&mut rsrc, list.len() as u16);
        for (id, _) in list {
            push_dir_entry(&mut rsrc, *id, lang_cursor as u32, true);
            lang_cursor += 24;
        }
    }

    let mut data_entry_cursor = root_size + name_dirs_size + lang_dirs_size;
    for (_, list) in &groups {
        for _ in list {
            push_resource_dir(&mut rsrc, 1);
            push_dir_entry(&mut rsrc, 0x0409, data_entry_cursor as u32, false);
            data_entry_cursor += 16;
        }
    }

    let mut reloc_offsets = Vec::with_capacity(total_items);
    let mut payload_off = payloads_start;
    for (_, list) in &groups {
        for (_, data) in list {
            let entry_off = rsrc.len() as u32;
            reloc_offsets.push(entry_off);
            push_u32(&mut rsrc, payload_off as u32);
            push_u32(&mut rsrc, data.len() as u32);
            push_u32(&mut rsrc, 0);
            push_u32(&mut rsrc, 0);
            payload_off += (data.len() + 3) & !3;
        }
    }

    for (_, list) in &groups {
        for (_, data) in list {
            rsrc.extend_from_slice(data);
            pad4(&mut rsrc);
        }
    }

    let raw_data_ptr = 20u32 + 40u32;
    let reloc_ptr = raw_data_ptr + (rsrc.len() as u32);
    let symtab_ptr = reloc_ptr + (reloc_offsets.len() as u32) * 10;

    let mut coff = Vec::with_capacity(symtab_ptr as usize + 32);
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
    push_u16(&mut coff, reloc_offsets.len() as u16);
    push_u16(&mut coff, 0);
    push_u32(&mut coff, 0x4000_0040);

    coff.extend_from_slice(&rsrc);

    for off in reloc_offsets {
        push_u32(&mut coff, off);
        push_u32(&mut coff, 0);
        push_u16(&mut coff, 0x0003);
    }

    coff.extend_from_slice(b".rsrc\0\0\0");
    push_u32(&mut coff, 0);
    push_u16(&mut coff, 1);
    push_u16(&mut coff, 0);
    coff.push(3);
    coff.push(0);
    push_u32(&mut coff, 4);

    coff
}
