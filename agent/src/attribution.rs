use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, SYSTEMTIME};
use windows::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
    BCRYPT_SHA256_ALGORITHM,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::Time::FileTimeToSystemTime;

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: HANDLE,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcessAttribution {
    pub pid: u32,
    pub event_process_name: String,
    pub verified_exe_path: Option<String>,
    pub create_time_ticks: Option<u64>,
    pub create_time_utc: Option<String>,
    pub pid_reused: bool,
    pub process_exited: bool,
    #[serde(default)]
    pub parent_pid: Option<u32>,
    #[serde(default)]
    pub parent_name: Option<String>,
    #[serde(default)]
    pub parent_exe_path: Option<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub exe_sha256: Option<String>,
    #[serde(default)]
    pub signature_status: String,
    #[serde(default)]
    pub extracted_indicators: Vec<String>,
}

pub fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

pub fn filetime_ticks_to_iso8601(ticks: u64) -> Option<String> {
    let ft = FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut st = SYSTEMTIME::default();
    unsafe { FileTimeToSystemTime(&ft, &mut st).ok()? };
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    ))
}

pub fn attribute_process(
    pid: u32,
    event_process_name: &str,
    event_time_ticks: Option<u64>,
) -> ProcessAttribution {
    if pid == 0 {
        return ProcessAttribution {
            pid,
            event_process_name: event_process_name.to_string(),
            process_exited: true,
            signature_status: "Unknown".to_string(),
            ..Default::default()
        };
    }

    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => h,
        Err(_) => {
            let fallback_path = (!event_process_name.is_empty()).then_some(event_process_name);
            let sig = infer_signature_status(fallback_path);
            return ProcessAttribution {
                pid,
                event_process_name: event_process_name.to_string(),
                process_exited: true,
                signature_status: sig,
                ..Default::default()
            };
        }
    };

    let create_time_ticks = query_handle_create_time(handle);
    let verified_exe_path = query_handle_exe_path(handle);
    let command_line = query_process_command_line(handle);

    unsafe {
        let _ = CloseHandle(handle);
    }

    let create_time_utc = create_time_ticks.and_then(filetime_ticks_to_iso8601);
    let pid_reused = is_pid_reused(
        create_time_ticks,
        event_time_ticks,
        event_process_name,
        verified_exe_path.as_deref(),
    );

    let (parent_pid, parent_name, parent_exe_path) = query_parent_process(pid);
    let inspect_path = verified_exe_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .or((!event_process_name.is_empty()).then_some(event_process_name));
    let exe_sha256 = inspect_path.and_then(|p| compute_file_sha256(Path::new(p)));
    let signature_status = infer_signature_status(inspect_path);
    let extracted_indicators = inspect_path
        .map(|p| extract_binary_indicators(Path::new(p)))
        .unwrap_or_default();

    ProcessAttribution {
        pid,
        event_process_name: event_process_name.to_string(),
        verified_exe_path,
        create_time_ticks,
        create_time_utc,
        pid_reused,
        process_exited: false,
        parent_pid,
        parent_name,
        parent_exe_path,
        command_line,
        exe_sha256,
        signature_status,
        extracted_indicators,
    }
}

fn query_handle_exe_path(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok()
    };
    ok.then(|| String::from_utf16_lossy(&buf[..size as usize]))
}

fn query_process_command_line(handle: HANDLE) -> Option<String> {
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    let mut buf = vec![0u64; 1024];
    let byte_len = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            byte_len,
            &mut ret_len,
        )
    };
    if status < 0 {
        return None;
    }
    let us = unsafe { &*(buf.as_ptr().cast::<UnicodeString>()) };
    if us.buffer.is_null() || us.length == 0 {
        return None;
    }
    let base_addr = buf.as_ptr() as usize;
    let end_addr = base_addr + byte_len as usize;
    let ptr_addr = us.buffer as usize;
    let u16_len = (us.length as usize) / 2;
    if ptr_addr < base_addr || ptr_addr + (u16_len * 2) > end_addr {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(us.buffer, u16_len) };
    let text = String::from_utf16_lossy(slice).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn query_parent_process(pid: u32) -> (Option<u32>, Option<String>, Option<String>) {
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return (None, None, None);
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut ppid = None;
    let mut ok = unsafe { Process32FirstW(snap, &mut entry).is_ok() };
    while ok {
        if entry.th32ProcessID == pid {
            ppid = Some(entry.th32ParentProcessID);
            break;
        }
        ok = unsafe { Process32NextW(snap, &mut entry).is_ok() };
    }

    let Some(parent_id) = ppid else {
        unsafe {
            let _ = CloseHandle(snap);
        }
        return (None, None, None);
    };

    let mut parent_name = None;
    if parent_id > 0 {
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok2 = unsafe { Process32FirstW(snap, &mut entry).is_ok() };
        while ok2 {
            if entry.th32ProcessID == parent_id {
                let nul = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
                if !name.is_empty() {
                    parent_name = Some(name);
                }
                break;
            }
            ok2 = unsafe { Process32NextW(snap, &mut entry).is_ok() };
        }
    }
    unsafe {
        let _ = CloseHandle(snap);
    }

    let parent_exe_path = if parent_id > 4 {
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_id) }
            .ok()
            .and_then(|ph| {
                let p = query_handle_exe_path(ph);
                unsafe {
                    let _ = CloseHandle(ph);
                }
                p
            })
    } else {
        None
    };

    (Some(parent_id), parent_name, parent_exe_path)
}

pub fn compute_file_sha256(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut alg = BCRYPT_ALG_HANDLE::default();
    if unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, None, Default::default()) }.is_err() {
        return None;
    }
    let mut hash = BCRYPT_HASH_HANDLE::default();
    let res = (|| -> Option<String> {
        if unsafe { BCryptCreateHash(alg, &mut hash, None, None, 0) }.is_err() {
            return None;
        }
        let mut buf = [0u8; 65536];
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            if unsafe { BCryptHashData(hash, &buf[..n], 0) }.is_err() {
                return None;
            }
        }
        let mut digest = [0u8; 32];
        if unsafe { BCryptFinishHash(hash, &mut digest, 0) }.is_err() {
            return None;
        }
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Some(hex)
    })();
    if !hash.is_invalid() {
        unsafe {
            let _ = BCryptDestroyHash(hash);
        }
    }
    unsafe {
        let _ = BCryptCloseAlgorithmProvider(alg, 0);
    }
    res
}

fn has_pe_authenticode_dir(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = vec![0u8; 4096];
    let Ok(n) = f.read(&mut hdr) else {
        return false;
    };
    let data = &hdr[..n];
    if data.len() < 64 || &data[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return false;
    }
    let opt_off = pe_off + 24;
    if opt_off + 2 > data.len() {
        return false;
    }
    let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
    let sec_dir_off = match magic {
        0x010b => opt_off + 96 + 4 * 8,
        0x020b => opt_off + 112 + 4 * 8,
        _ => return false,
    };
    if sec_dir_off + 8 > data.len() {
        return false;
    }
    let cert_va = u32::from_le_bytes([
        data[sec_dir_off],
        data[sec_dir_off + 1],
        data[sec_dir_off + 2],
        data[sec_dir_off + 3],
    ]);
    let cert_sz = u32::from_le_bytes([
        data[sec_dir_off + 4],
        data[sec_dir_off + 5],
        data[sec_dir_off + 6],
        data[sec_dir_off + 7],
    ]);
    cert_va > 0 && cert_sz > 0
}

pub fn infer_signature_status(exe_path: Option<&str>) -> String {
    let Some(raw) = exe_path else {
        return "Unknown / Exited".to_string();
    };
    let norm = crate::audit::normalize_win_path(raw);
    if norm.is_empty() {
        return "Unknown / Exited".to_string();
    }
    let has_cert = has_pe_authenticode_dir(Path::new(raw));
    let in_windows = norm.contains(r"\windows\system32\")
        || norm.contains(r"\windows\syswow64\")
        || norm.contains(r"\program files\windowsapps\");
    let in_suspect = norm.contains(r"\appdata\local\temp\")
        || norm.contains(r"\downloads\")
        || norm.contains(r"\users\public\");
    if in_windows {
        return "Signed (Windows / System Catalog)".to_string();
    }
    if has_cert {
        return "Signed (PE Authenticode Present)".to_string();
    }
    if in_suspect {
        return "Unsigned (Suspect User Drop Location)".to_string();
    }
    "Unsigned / Unverified".to_string()
}

pub fn extract_binary_indicators(path: &Path) -> Vec<String> {
    let Ok(mut f) = File::open(path) else {
        return Vec::new();
    };
    let mut buf = vec![0u8; 512 * 1024];
    let Ok(n) = f.read(&mut buf) else {
        return Vec::new();
    };
    scan_indicators_slice(&buf[..n])
}

pub fn scan_indicators_slice(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut run = Vec::new();

    for &b in data.iter().chain(std::iter::once(&0u8)) {
        if (0x21..=0x7E).contains(&b) {
            if run.len() < 180 {
                run.push(b);
            }
        } else if run.len() >= 7 {
            if let Ok(s) = std::str::from_utf8(&run) {
                let lower = s.to_ascii_lowercase();
                let interesting = lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("stratum+tcp://")
                    || lower.starts_with("wss://")
                    || lower.contains("discord.com/api")
                    || lower.contains("api.telegram.org")
                    || lower.contains(".onion")
                    || is_candidate_public_ipv4(s);
                if interesting && seen.insert(s.to_string()) {
                    out.push(s.to_string());
                    if out.len() >= 20 {
                        return out;
                    }
                }
            }
            run.clear();
        } else {
            run.clear();
        }
    }
    out
}

fn is_candidate_public_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let mut octets = [0u8; 4];
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 3 {
            return false;
        }
        let Ok(v) = part.parse::<u8>() else {
            return false;
        };
        octets[idx] = v;
    }
    !(octets[0] == 0 || octets[0] == 127 || (octets[0] == 10 && octets[1] == 0 && octets[2] == 0))
}

pub fn is_pid_reused(
    live_create_ticks: Option<u64>,
    event_time_ticks: Option<u64>,
    event_process_name: &str,
    live_exe_path: Option<&str>,
) -> bool {
    if let (Some(created), Some(event_ts)) = (live_create_ticks, event_time_ticks) {
        if created > event_ts.saturating_add(1_000_000) {
            return true;
        }
    }
    if let Some(live) = live_exe_path {
        let ev_norm = crate::audit::normalize_win_path(event_process_name);
        let live_norm = crate::audit::normalize_win_path(live);
        if !ev_norm.is_empty() && ev_norm != live_norm {
            return true;
        }
    }
    false
}

pub fn verify_pid_identity(pid: u32, expected_create_time_ticks: u64) -> bool {
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return false;
    };
    let create_time = query_handle_create_time(handle);
    unsafe {
        let _ = CloseHandle(handle);
    }
    create_time == Some(expected_create_time_ticks)
}

pub fn query_handle_create_time(handle: HANDLE) -> Option<u64> {
    let mut create_ft = FILETIME::default();
    let mut exit_ft = FILETIME::default();
    let mut kernel_ft = FILETIME::default();
    let mut user_ft = FILETIME::default();
    let ok = unsafe {
        GetProcessTimes(
            handle,
            &mut create_ft,
            &mut exit_ft,
            &mut kernel_ft,
            &mut user_ft,
        )
        .is_ok()
    };
    ok.then(|| filetime_to_u64(create_ft))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pid_reuse_by_create_time_and_path() {
        assert!(is_pid_reused(
            Some(200_000_000),
            Some(100_000_000),
            r"C:\Windows\System32\notepad.exe",
            Some(r"C:\Windows\System32\notepad.exe"),
        ));
        assert!(is_pid_reused(
            Some(90_000_000),
            Some(100_000_000),
            r"C:\Windows\System32\notepad.exe",
            Some(r"C:\Windows\System32\cmd.exe"),
        ));
        assert!(!is_pid_reused(
            Some(90_000_000),
            Some(100_000_000),
            r"C:\Windows\System32\notepad.exe",
            Some(r"\\?\c:/windows/system32/NOTEPAD.EXE"),
        ));
    }

    #[test]
    fn verifies_current_process_pid_and_createtime_and_forensics() {
        let pid = std::process::id();
        let attr = attribute_process(pid, "", None);
        assert!(!attr.process_exited);
        assert!(!attr.pid_reused);
        let ctime = attr.create_time_ticks.expect("current process has CreateTime");
        assert!(attr.create_time_utc.is_some());
        assert!(attr.exe_sha256.as_ref().is_some_and(|h| h.len() == 64));
        assert!(verify_pid_identity(pid, ctime));
        assert!(!verify_pid_identity(pid, ctime + 1));

        let indicators = scan_indicators_slice(
            b"\x00https://api.telegram.org/bot123/sendMessage\x00185.220.101.4\x00stratum+tcp://pool.example:3333\x00",
        );
        assert_eq!(indicators.len(), 3);
    }
}
