use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows::core::{GUID, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, SYSTEMTIME};
use windows::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash,
    BCryptHashData, BCryptOpenAlgorithmProvider, CertCloseStore, CertFindCertificateInStore,
    CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam,
    CryptQueryObject, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALGORITHM, CERT_INFO,
    CERT_FIND_SUBJECT_CERT, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_CONTENT_TYPE,
    CERT_QUERY_CONTENT_TYPE_FLAGS, CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_FORMAT_TYPE, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM,
    HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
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

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(lplibfilename: *const i8) -> isize;
    fn GetProcAddress(hmodule: isize, lpprocname: *const i8) -> isize;
}

type WinVerifyTrustFn =
    unsafe extern "system" fn(isize, *const GUID, *mut core::ffi::c_void) -> i32;
type CryptCATAdminAcquireContext2Fn = unsafe extern "system" fn(
    *mut isize,
    *const GUID,
    *const u16,
    *const core::ffi::c_void,
    u32,
) -> i32;
type CryptCATAdminAcquireContextFn =
    unsafe extern "system" fn(*mut isize, *const GUID, u32) -> i32;
type CryptCATAdminReleaseContextFn = unsafe extern "system" fn(isize, u32) -> i32;
type CryptCATAdminCalcHashFromFileHandle2Fn =
    unsafe extern "system" fn(isize, isize, *mut u32, *mut u8, u32) -> i32;
type CryptCATAdminEnumCatalogFromHashFn =
    unsafe extern "system" fn(isize, *const u8, u32, u32, *mut isize) -> isize;
type CryptCATCatalogInfoFromContextFn =
    unsafe extern "system" fn(isize, *mut CatalogInfo, u32) -> i32;
type CryptCATAdminReleaseCatalogContextFn =
    unsafe extern "system" fn(isize, isize, u32) -> i32;

struct WinTrustApis {
    win_verify_trust: WinVerifyTrustFn,
    cat_acquire_context2: Option<CryptCATAdminAcquireContext2Fn>,
    cat_acquire_context: Option<CryptCATAdminAcquireContextFn>,
    cat_release_context: Option<CryptCATAdminReleaseContextFn>,
    cat_calc_hash2: Option<CryptCATAdminCalcHashFromFileHandle2Fn>,
    cat_enum_from_hash: Option<CryptCATAdminEnumCatalogFromHashFn>,
    cat_info_from_context: Option<CryptCATCatalogInfoFromContextFn>,
    cat_release_cat_context: Option<CryptCATAdminReleaseCatalogContextFn>,
}

#[repr(C)]
struct WinTrustFileInfo {
    cb_struct: u32,
    pcwsz_file_path: *const u16,
    h_file: isize,
    pg_known_subject: *const core::ffi::c_void,
}

#[repr(C)]
struct WinTrustCatalogInfo {
    cb_struct: u32,
    dw_catalog_version: u32,
    pcwsz_catalog_file_path: *const u16,
    pcwsz_member_tag: *const u16,
    pcwsz_member_file_path: *const u16,
    h_member_file: isize,
    pb_calculated_file_hash: *const u8,
    cb_calculated_file_hash: u32,
    pc_catalog_context: *const core::ffi::c_void,
    h_cat_admin: isize,
}

#[repr(C)]
struct CatalogInfo {
    cb_struct: u32,
    wsz_catalog_file: [u16; 260],
}

#[repr(C)]
struct WinTrustData {
    cb_struct: u32,
    p_policy_callback_data: *mut core::ffi::c_void,
    p_sip_client_data: *mut core::ffi::c_void,
    dw_ui_choice: u32,
    fdw_revocation_checks: u32,
    dw_union_choice: u32,
    p_union: *mut core::ffi::c_void,
    dw_state_action: u32,
    h_wvt_state_data: isize,
    pwsz_url_reference: *const u16,
    dw_prov_flags: u32,
    dw_ui_context: u32,
    p_signature_settings: *mut core::ffi::c_void,
}

const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID =
    GUID::from_u128(0x00aac56b_cd44_11d0_8cc2_00c04fc295ee);
const DRIVER_ACTION_VERIFY_GUID: GUID =
    GUID::from_u128(0xf750e6c3_38ee_11d1_85e5_00c04fc295ee);

fn load_proc(hmod: isize, name: &std::ffi::CStr) -> isize {
    unsafe { GetProcAddress(hmod, name.as_ptr()) }
}

fn get_wintrust_apis() -> Option<&'static WinTrustApis> {
    static APIS: OnceLock<Option<WinTrustApis>> = OnceLock::new();
    APIS.get_or_init(|| unsafe {
        let hmod = LoadLibraryA(c"wintrust.dll".as_ptr());
        if hmod == 0 {
            return None;
        }
        let wvt_addr = load_proc(hmod, c"WinVerifyTrust");
        if wvt_addr == 0 {
            return None;
        }
        Some(WinTrustApis {
            win_verify_trust: std::mem::transmute::<isize, WinVerifyTrustFn>(wvt_addr),
            cat_acquire_context2: {
                let p = load_proc(hmod, c"CryptCATAdminAcquireContext2");
                (p != 0).then(|| std::mem::transmute::<isize, CryptCATAdminAcquireContext2Fn>(p))
            },
            cat_acquire_context: {
                let p = load_proc(hmod, c"CryptCATAdminAcquireContext");
                (p != 0).then(|| std::mem::transmute::<isize, CryptCATAdminAcquireContextFn>(p))
            },
            cat_release_context: {
                let p = load_proc(hmod, c"CryptCATAdminReleaseContext");
                (p != 0).then(|| std::mem::transmute::<isize, CryptCATAdminReleaseContextFn>(p))
            },
            cat_calc_hash2: {
                let p = load_proc(hmod, c"CryptCATAdminCalcHashFromFileHandle2");
                (p != 0).then(|| {
                    std::mem::transmute::<isize, CryptCATAdminCalcHashFromFileHandle2Fn>(p)
                })
            },
            cat_enum_from_hash: {
                let p = load_proc(hmod, c"CryptCATAdminEnumCatalogFromHash");
                (p != 0)
                    .then(|| std::mem::transmute::<isize, CryptCATAdminEnumCatalogFromHashFn>(p))
            },
            cat_info_from_context: {
                let p = load_proc(hmod, c"CryptCATCatalogInfoFromContext");
                (p != 0).then(|| std::mem::transmute::<isize, CryptCATCatalogInfoFromContextFn>(p))
            },
            cat_release_cat_context: {
                let p = load_proc(hmod, c"CryptCATAdminReleaseCatalogContext");
                (p != 0).then(|| {
                    std::mem::transmute::<isize, CryptCATAdminReleaseCatalogContextFn>(p)
                })
            },
        })
    })
    .as_ref()
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
#[derive(Default)]
struct ProcessBasicInformation {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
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
    let mut attr = attribute_process_fast(pid, event_process_name, event_time_ticks);
    enrich_process_forensics(&mut attr);
    attr
}

/// Fast-path attribution (no disk SHA-256 or 512 KB indicator scan) for benign-reader filtering.
pub fn attribute_process_fast(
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
    let fast_ppid = query_handle_parent_pid(handle);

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

    let (parent_pid, parent_name, parent_exe_path) = match fast_ppid {
        Some(ppid) => resolve_parent_details(ppid),
        None => query_parent_process(pid),
    };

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
        exe_sha256: None,
        signature_status: String::new(),
        extracted_indicators: Vec::new(),
    }
}

/// Computes SHA-256, Authenticode status, and embedded network indicators only for confirmed alerts.
pub fn enrich_process_forensics(attr: &mut ProcessAttribution) {
    let inspect_path = attr
        .verified_exe_path
        .as_deref()
        .filter(|s| !s.is_empty())
        .or((!attr.event_process_name.is_empty()).then_some(attr.event_process_name.as_str()));
    if attr.signature_status.is_empty() {
        attr.signature_status = infer_signature_status(inspect_path);
    }
    if !attr.process_exited {
        if let Some(p) = inspect_path {
            let path = Path::new(p);
            if attr.exe_sha256.is_none() {
                attr.exe_sha256 = compute_file_sha256(path);
            }
            if attr.extracted_indicators.is_empty() {
                attr.extracted_indicators = extract_binary_indicators(path);
            }
        }
    }
}

pub fn query_handle_exe_path(handle: HANDLE) -> Option<String> {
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

fn query_handle_parent_pid(handle: HANDLE) -> Option<u32> {
    const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
    let mut pbi = ProcessBasicInformation::default();
    let mut ret_len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&mut pbi as *mut ProcessBasicInformation).cast(),
            std::mem::size_of::<ProcessBasicInformation>() as u32,
            &mut ret_len,
        )
    };
    (status >= 0 && pbi.inherited_from_unique_process_id > 0)
        .then_some(pbi.inherited_from_unique_process_id as u32)
}

fn resolve_parent_details(parent_id: u32) -> (Option<u32>, Option<String>, Option<String>) {
    if parent_id <= 4 {
        return (Some(parent_id), None, None);
    }
    if let Ok(ph) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_id) } {
        let p = query_handle_exe_path(ph);
        unsafe {
            let _ = CloseHandle(ph);
        }
        let name = p
            .as_deref()
            .and_then(|s| s.rsplit('\\').next())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        return (Some(parent_id), name, p);
    }
    (Some(parent_id), None, None)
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
    if !meta.is_file() || meta.len() > 512 * 1024 * 1024 {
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

fn verify_embedded_authenticode(apis: &WinTrustApis, path: &Path) -> bool {
    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WinTrustFileInfo {
        cb_struct: std::mem::size_of::<WinTrustFileInfo>() as u32,
        pcwsz_file_path: wide_path.as_ptr(),
        h_file: 0,
        pg_known_subject: std::ptr::null(),
    };
    let mut trust_data = WinTrustData {
        cb_struct: std::mem::size_of::<WinTrustData>() as u32,
        p_policy_callback_data: std::ptr::null_mut(),
        p_sip_client_data: std::ptr::null_mut(),
        dw_ui_choice: 2,          // WTD_UI_NONE
        fdw_revocation_checks: 0, // WTD_REVOKE_NONE
        dw_union_choice: 1,       // WTD_CHOICE_FILE
        p_union: (&mut file_info as *mut WinTrustFileInfo).cast(),
        dw_state_action: 1, // WTD_STATEACTION_VERIFY
        h_wvt_state_data: 0,
        pwsz_url_reference: std::ptr::null(),
        dw_prov_flags: 0x1010, // WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
        dw_ui_context: 0,
        p_signature_settings: std::ptr::null_mut(),
    };
    let action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        (apis.win_verify_trust)(
            -1isize,
            &action,
            (&mut trust_data as *mut WinTrustData).cast(),
        )
    };
    trust_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
    unsafe {
        let _ = (apis.win_verify_trust)(
            -1isize,
            &action,
            (&mut trust_data as *mut WinTrustData).cast(),
        );
    }
    status == 0
}

fn verify_catalog_authenticode(apis: &WinTrustApis, path: &Path) -> Option<PathBuf> {
    let release_ctx = apis.cat_release_context?;
    let calc_hash2 = apis.cat_calc_hash2?;
    let enum_cat = apis.cat_enum_from_hash?;
    let cat_info_fn = apis.cat_info_from_context?;
    let release_cat = apis.cat_release_cat_context?;

    let sha256_wide: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let file = File::open(path).ok()?;
    let h_file = file.as_raw_handle() as isize;
    let wide_member_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    for subsystem in [Some(&DRIVER_ACTION_VERIFY_GUID), None] {
        let mut h_cat_admin = 0isize;
        let sub_ptr = subsystem.map_or(std::ptr::null(), |g| g as *const GUID);
        let acquired = if let Some(acq2) = apis.cat_acquire_context2 {
            unsafe { acq2(&mut h_cat_admin, sub_ptr, sha256_wide.as_ptr(), std::ptr::null(), 0) != 0 }
        } else if let Some(acq1) = apis.cat_acquire_context {
            unsafe { acq1(&mut h_cat_admin, sub_ptr, 0) != 0 }
        } else {
            false
        };
        if !acquired || h_cat_admin == 0 {
            continue;
        }

        let mut cb_hash = 0u32;
        let _ = unsafe { calc_hash2(h_cat_admin, h_file, &mut cb_hash, std::ptr::null_mut(), 0) };
        if cb_hash == 0 {
            unsafe {
                let _ = release_ctx(h_cat_admin, 0);
            }
            continue;
        }
        let mut hash = vec![0u8; cb_hash as usize];
        if unsafe { calc_hash2(h_cat_admin, h_file, &mut cb_hash, hash.as_mut_ptr(), 0) } == 0 {
            unsafe {
                let _ = release_ctx(h_cat_admin, 0);
            }
            continue;
        }
        hash.truncate(cb_hash as usize);

        let mut member_tag_str = String::with_capacity(hash.len() * 2);
        for b in &hash {
            member_tag_str.push_str(&format!("{b:02X}"));
        }
        let member_tag_wide: Vec<u16> = member_tag_str
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let mut verified_cat: Option<PathBuf> = None;
        let mut h_cat_info = unsafe {
            enum_cat(
                h_cat_admin,
                hash.as_ptr(),
                hash.len() as u32,
                0,
                std::ptr::null_mut(),
            )
        };
        while h_cat_info != 0 {
            let mut info = CatalogInfo {
                cb_struct: std::mem::size_of::<CatalogInfo>() as u32,
                wsz_catalog_file: [0u16; 260],
            };
            if unsafe { cat_info_fn(h_cat_info, &mut info, 0) } != 0 {
                let mut cat_info = WinTrustCatalogInfo {
                    cb_struct: std::mem::size_of::<WinTrustCatalogInfo>() as u32,
                    dw_catalog_version: 0,
                    pcwsz_catalog_file_path: info.wsz_catalog_file.as_ptr(),
                    pcwsz_member_tag: member_tag_wide.as_ptr(),
                    pcwsz_member_file_path: wide_member_path.as_ptr(),
                    h_member_file: h_file,
                    pb_calculated_file_hash: hash.as_ptr(),
                    cb_calculated_file_hash: hash.len() as u32,
                    pc_catalog_context: std::ptr::null(),
                    h_cat_admin,
                };
                let mut trust_data = WinTrustData {
                    cb_struct: std::mem::size_of::<WinTrustData>() as u32,
                    p_policy_callback_data: std::ptr::null_mut(),
                    p_sip_client_data: std::ptr::null_mut(),
                    dw_ui_choice: 2,          // WTD_UI_NONE
                    fdw_revocation_checks: 0, // WTD_REVOKE_NONE
                    dw_union_choice: 2,       // WTD_CHOICE_CATALOG
                    p_union: (&mut cat_info as *mut WinTrustCatalogInfo).cast(),
                    dw_state_action: 1, // WTD_STATEACTION_VERIFY
                    h_wvt_state_data: 0,
                    pwsz_url_reference: std::ptr::null(),
                    dw_prov_flags: 0x1010, // WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE
                    dw_ui_context: 0,
                    p_signature_settings: std::ptr::null_mut(),
                };
                let action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                let status = unsafe {
                    (apis.win_verify_trust)(
                        -1isize,
                        &action,
                        (&mut trust_data as *mut WinTrustData).cast(),
                    )
                };
                trust_data.dw_state_action = 2; // WTD_STATEACTION_CLOSE
                unsafe {
                    let _ = (apis.win_verify_trust)(
                        -1isize,
                        &action,
                        (&mut trust_data as *mut WinTrustData).cast(),
                    );
                }
                if status == 0 {
                    let end = info
                        .wsz_catalog_file
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(info.wsz_catalog_file.len());
                    verified_cat =
                        Some(PathBuf::from(String::from_utf16_lossy(&info.wsz_catalog_file[..end])));
                    unsafe {
                        let _ = release_cat(h_cat_admin, h_cat_info, 0);
                    }
                    break;
                }
            }
            let prev = h_cat_info;
            h_cat_info = unsafe {
                enum_cat(
                    h_cat_admin,
                    hash.as_ptr(),
                    hash.len() as u32,
                    0,
                    &mut { prev },
                )
            };
        }

        unsafe {
            let _ = release_ctx(h_cat_admin, 0);
        }
        if verified_cat.is_some() {
            return verified_cat;
        }
    }
    None
}

fn extract_verified_signer_cn(signed_file: &Path) -> Option<String> {
    let wide: Vec<u16> = signed_file
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut store = HCERTSTORE::default();
    let mut msg: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut encoding = CERT_QUERY_ENCODING_TYPE::default();
    let mut content_type = CERT_QUERY_CONTENT_TYPE::default();
    let mut format_type = CERT_QUERY_FORMAT_TYPE::default();

    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide.as_ptr().cast(),
            CERT_QUERY_CONTENT_TYPE_FLAGS(
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED.0 | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED.0,
            ),
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            Some(&mut encoding),
            Some(&mut content_type),
            Some(&mut format_type),
            Some(&mut store),
            Some(&mut msg),
            None,
        )
    };
    if ok.is_err() {
        return None;
    }

    let mut signer_cn = None;
    let mut cb_signer = 0u32;
    if !msg.is_null()
        && unsafe { CryptMsgGetParam(msg, CMSG_SIGNER_INFO_PARAM, 0, None, &mut cb_signer) }.is_ok()
        && cb_signer > 0
    {
        let mut buf = vec![0u8; cb_signer as usize];
        if unsafe {
            CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                Some(buf.as_mut_ptr().cast()),
                &mut cb_signer,
            )
        }
        .is_ok()
            && !store.is_invalid()
            && (buf.as_ptr() as usize).is_multiple_of(std::mem::align_of::<CMSG_SIGNER_INFO>())
        {
            let signer_info = unsafe { &*(buf.as_ptr() as *const CMSG_SIGNER_INFO) };
            let cert_lookup = CERT_INFO {
                Issuer: signer_info.Issuer,
                SerialNumber: signer_info.SerialNumber,
                ..Default::default()
            };
            let ctx = unsafe {
                CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    Some((&cert_lookup as *const CERT_INFO).cast()),
                    None,
                )
            };
            if !ctx.is_null() {
                let mut name_buf = [0u16; 256];
                let len = unsafe {
                    CertGetNameStringW(
                        ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        None,
                        Some(&mut name_buf),
                    )
                };
                if len > 1 {
                    let s = String::from_utf16_lossy(&name_buf[..(len as usize - 1)]);
                    if !s.trim().is_empty() {
                        signer_cn = Some(s.trim().to_string());
                    }
                }
                unsafe {
                    let _ = CertFreeCertificateContext(Some(ctx));
                }
            }
        }
    }

    if !msg.is_null() {
        let _ = unsafe { CryptMsgClose(Some(msg)) };
    }
    if !store.is_invalid() {
        let _ = unsafe { CertCloseStore(store, 0) };
    }
    signer_cn
}

/// Verifies Authenticode signature chain / Windows catalog membership via `WinVerifyTrust`.
pub fn verify_authenticode_signature(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let Some(apis) = get_wintrust_apis() else {
        return false;
    };
    verify_embedded_authenticode(apis, path) || verify_catalog_authenticode(apis, path).is_some()
}

pub fn infer_signature_status(exe_path: Option<&str>) -> String {
    let Some(raw) = exe_path else {
        return "Unknown / Exited".to_string();
    };
    let norm = crate::audit::normalize_win_path(raw);
    if norm.is_empty() {
        return "Unknown / Exited".to_string();
    }
    let path = Path::new(raw);
    if path.is_file() {
        if let Some(apis) = get_wintrust_apis() {
            if verify_embedded_authenticode(apis, path) {
                return match extract_verified_signer_cn(path) {
                    Some(cn) => format!("Signed (Verified · {cn})"),
                    None => "Signed (Verified Authenticode)".to_string(),
                };
            }
            if let Some(cat_path) = verify_catalog_authenticode(apis, path) {
                return match extract_verified_signer_cn(&cat_path) {
                    Some(cn) => format!("Signed (Verified Catalog · {cn})"),
                    None => "Signed (Verified Windows Catalog)".to_string(),
                };
            }
        }
    }
    let has_cert = has_pe_authenticode_dir(path);
    let in_suspect = norm.contains(r"\appdata\local\temp\")
        || norm.contains(r"\downloads\")
        || norm.contains(r"\users\public\");
    if has_cert {
        return "Signed (Unverified / Untrusted Cert)".to_string();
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
    let mut parts = s.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let Some(part) = parts.next() else {
            return false;
        };
        if part.is_empty() || part.len() > 3 {
            return false;
        }
        let Ok(v) = part.parse::<u8>() else {
            return false;
        };
        *slot = v;
    }
    if parts.next().is_some() {
        return false;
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

    #[test]
    fn verifies_authenticode_signature_on_windows_system_binary_and_rejects_unsigned() {
        let sys_bin = Path::new(r"C:\Windows\System32\kernel32.dll");
        if sys_bin.is_file() {
            assert!(verify_authenticode_signature(sys_bin));
        }
        let cmd_bin = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd_bin.is_file() {
            assert!(
                verify_authenticode_signature(cmd_bin),
                "catalog-signed cmd.exe must verify as signed"
            );
            let status = infer_signature_status(cmd_bin.to_str());
            assert!(
                status.contains("Microsoft"),
                "expected Microsoft signer for cmd.exe, got '{status}'"
            );
        }
        let temp_unsigned = std::env::temp_dir().join(format!(
            "win_tripwire_unsigned_{}.exe",
            std::process::id()
        ));
        std::fs::write(&temp_unsigned, b"MZ-unsigned-fixture").unwrap();
        assert!(!verify_authenticode_signature(&temp_unsigned));
        let _ = std::fs::remove_file(&temp_unsigned);
    }
}
