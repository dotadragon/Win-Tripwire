use std::collections::{HashMap, HashSet, VecDeque};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use windows::core::{w, GUID, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING,
    ERROR_NOT_ALL_ASSIGNED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LUID, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AUDIT_POLICY_INFORMATION,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AclSizeInformation, AdjustTokenPrivileges, CreateWellKnownSid, EqualSid, GetAce,
    GetAclInformation, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl, IsValidSid,
    LookupPrivilegeValueW, WinWorldSid, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SACL_SECURITY_INFORMATION, SE_DEBUG_NAME, SE_PRIVILEGE_ENABLED, SE_RESTORE_NAME,
    SE_SECURITY_NAME,
    SYSTEM_AUDIT_ACE, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::EventLog::{
    EvtClose, EvtCreateRenderContext, EvtRender, EvtRenderContextValues, EvtRenderEventValues,
    EvtSubscribe, EvtSubscribeActionDeliver, EvtSubscribeActionError, EvtSubscribeToFutureEvents,
    EvtVarTypeFileTime, EvtVarTypeHexInt32, EvtVarTypeHexInt64, EvtVarTypeNull, EvtVarTypeSizeT,
    EvtVarTypeString, EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64, EVT_HANDLE,
    EVT_SUBSCRIBE_NOTIFY_ACTION, EVT_VARIANT,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING, VOLUME_NAME_DOS,
};
use windows::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, DeviceIoControl, GetOverlappedResult,
    GetQueuedCompletionStatus, PostQueuedCompletionStatus, OVERLAPPED,
};
use windows::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ,
    OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER,
    REQUEST_OPLOCK_INPUT_FLAG_ACK, REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
    REQUEST_OPLOCK_OUTPUT_BUFFER, REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED,
};
use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, SetEvent, WaitForSingleObject, INFINITE,
};

/// Locale-independent AuditPol subcategory GUID for "File System" ({0CCE921D-69AE-11D9-BED3-505054503030}).
const FILE_SYSTEM_SUBCATEGORY_GUID: GUID = GUID::from_u128(0x0cce921d_69ae_11d9_bed3_505054503030);
const FILE_SYSTEM_SUBCATEGORY_STR: &str = "{0CCE921D-69AE-11D9-BED3-505054503030}";
const POLICY_AUDIT_EVENT_SUCCESS: u32 = 0x0000_0001;
const POLICY_AUDIT_EVENT_FAILURE: u32 = 0x0000_0002;
const AUDIT_SNAPSHOT_VERSION: u32 = 1;
const AUDIT_SNAPSHOT_FILE: &str = "audit_policy_snapshot.json";
const SYSTEM_AUDIT_ACE_TYPE: u8 = 2;
const SUCCESSFUL_ACCESS_ACE_FLAG_U8: u8 = 0x40;
const FILE_READ_DATA_MASK: u32 = 0x0000_0001;
const DECOY_SACL_SDDL: PCWSTR = w!("S:(AU;SA;0x1;;;WD)");
const MAX_QUEUED_EVENTS: usize = 1024;
const RECENT_BREAKS_MAX: usize = 256;
const READ_CONTROL_MASK: u32 = 0x0002_0000;
const WRITE_DAC_MASK: u32 = 0x0004_0000;
const WRITE_OWNER_MASK: u32 = 0x0008_0000;
const ACCESS_SYSTEM_SECURITY_MASK: u32 = 0x0100_0000;
static DROPPED_EVENTS_TOTAL: AtomicUsize = AtomicUsize::new(0);

pub fn total_dropped_events() -> usize {
    DROPPED_EVENTS_TOTAL.load(Ordering::Acquire)
}

#[derive(Debug, Clone)]
pub struct Event4663Record {
    pub object_name: String,
    pub process_id: u32,
    pub process_name: String,
    pub access_mask: u32,
    pub event_time_ticks: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct Event4719Record {
    pub subject_user: String,
    pub subject_domain: String,
    pub subcategory_guid: String,
    pub audit_policy_changes: String,
}

fn system_auditpol_path() -> PathBuf {
    let mut buf = [0u16; 260];
    let len = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if len > 0 && len < buf.len() {
        let sys_dir = String::from_utf16_lossy(&buf[..len]);
        return PathBuf::from(sys_dir).join("auditpol.exe");
    }
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("auditpol.exe")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditPolicyState {
    pub success: bool,
    pub failure: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditPolicySnapshot {
    #[serde(default)]
    pub version: u32,
    pub subcategory_guid: String,
    pub prior_success: bool,
    pub prior_failure: bool,
    pub applied_success: bool,
    pub applied_failure: bool,
    #[serde(default)]
    pub captured_at_unix: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditRestoreOutcome {
    Restored {
        success: bool,
        failure: bool,
    },
    SkippedNoSnapshot,
    SkippedExternalChange {
        current_success: bool,
        current_failure: bool,
        applied_success: bool,
        applied_failure: bool,
    },
    NoChangeNeeded,
}

pub fn query_file_system_audit_state() -> Result<AuditPolicyState, String> {
    let _ = enable_security_privilege();
    let guids = [FILE_SYSTEM_SUBCATEGORY_GUID];
    let mut policy_ptr: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
    let ok = unsafe { AuditQuerySystemPolicy(&guids, &mut policy_ptr) };
    if !ok.as_bool() {
        let err = unsafe { GetLastError() };
        return Err(format!(
            "AuditQuerySystemPolicy failed (win32 error {})",
            err.0
        ));
    }
    if policy_ptr.is_null() {
        return Err("AuditQuerySystemPolicy returned null policy pointer".to_string());
    }
    let info = unsafe { *policy_ptr };
    unsafe { AuditFree(policy_ptr.cast()) };
    Ok(AuditPolicyState {
        success: (info.AuditingInformation & POLICY_AUDIT_EVENT_SUCCESS) != 0,
        failure: (info.AuditingInformation & POLICY_AUDIT_EVENT_FAILURE) != 0,
    })
}

pub fn set_file_system_audit_state(success: bool, failure: bool) -> Result<(), String> {
    let auditpol = system_auditpol_path();
    let success_arg = if success { "/success:enable" } else { "/success:disable" };
    let failure_arg = if failure { "/failure:enable" } else { "/failure:disable" };
    let output = Command::new(&auditpol)
        .args([
            "/set",
            &format!("/subcategory:{FILE_SYSTEM_SUBCATEGORY_STR}"),
            success_arg,
            failure_arg,
        ])
        .output()
        .map_err(|e| format!("Failed executing {}: {e}", auditpol.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "auditpol /set failed (exit {:?}): {} {}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

pub fn audit_snapshot_path(data_dir: &Path) -> PathBuf {
    data_dir.join(AUDIT_SNAPSHOT_FILE)
}

/// Captures prior File System Success/Failure audit state (preserving any existing snapshot on upgrade)
/// before enabling Success auditing. Preserves existing Failure setting.
pub fn snapshot_and_enable_file_system_audit_with<Q, S>(
    data_dir: &Path,
    mut query_fn: Q,
    mut set_fn: S,
) -> Result<AuditPolicySnapshot, String>
where
    Q: FnMut() -> Result<AuditPolicyState, String>,
    S: FnMut(bool, bool) -> Result<(), String>,
{
    let snap_path = audit_snapshot_path(data_dir);
    let current = query_fn()?;
    let snapshot = if let Ok(raw) = std::fs::read_to_string(&snap_path) {
        if let Ok(mut existing) = serde_json::from_str::<AuditPolicySnapshot>(&raw) {
            existing.source = "preserved_on_upgrade".to_string();
            existing.applied_success = true;
            existing.applied_failure = current.failure;
            existing
        } else {
            AuditPolicySnapshot {
                version: AUDIT_SNAPSHOT_VERSION,
                subcategory_guid: FILE_SYSTEM_SUBCATEGORY_STR.to_string(),
                prior_success: current.success,
                prior_failure: current.failure,
                applied_success: true,
                applied_failure: current.failure,
                captured_at_unix: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                source: "captured_on_install".to_string(),
            }
        }
    } else {
        AuditPolicySnapshot {
            version: AUDIT_SNAPSHOT_VERSION,
            subcategory_guid: FILE_SYSTEM_SUBCATEGORY_STR.to_string(),
            prior_success: current.success,
            prior_failure: current.failure,
            applied_success: true,
            applied_failure: current.failure,
            captured_at_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            source: "captured_on_install".to_string(),
        }
    };

    if let Some(parent) = snap_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating {}: {e}", parent.display()))?;
    }
    let tmp = snap_path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| format!("Failed serializing audit snapshot: {e}"))?;
    std::fs::write(&tmp, body.as_bytes())
        .map_err(|e| format!("Failed writing {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &snap_path)
        .map_err(|e| format!("Failed replacing {}: {e}", snap_path.display()))?;

    if !current.success {
        set_fn(true, current.failure)?;
    }
    Ok(snapshot)
}

pub fn snapshot_and_enable_file_system_audit(data_dir: &Path) -> Result<AuditPolicySnapshot, String> {
    snapshot_and_enable_file_system_audit_with(
        data_dir,
        query_file_system_audit_state,
        set_file_system_audit_state,
    )
}

/// Restores prior File System audit policy on uninstall ONLY when a valid snapshot exists
/// AND the current system policy still matches what Win-Tripwire applied (never overwriting
/// an external administrator or GPO change).
pub fn restore_file_system_audit_policy_with<Q, S>(
    data_dir: &Path,
    mut query_fn: Q,
    mut set_fn: S,
) -> Result<AuditRestoreOutcome, String>
where
    Q: FnMut() -> Result<AuditPolicyState, String>,
    S: FnMut(bool, bool) -> Result<(), String>,
{
    let snap_path = audit_snapshot_path(data_dir);
    let Ok(raw) = std::fs::read_to_string(&snap_path) else {
        return Ok(AuditRestoreOutcome::SkippedNoSnapshot);
    };
    let snap: AuditPolicySnapshot = serde_json::from_str(&raw)
        .map_err(|e| format!("Failed parsing {}: {e}", snap_path.display()))?;

    if snap.prior_success == snap.applied_success && snap.prior_failure == snap.applied_failure {
        let _ = std::fs::remove_file(&snap_path);
        return Ok(AuditRestoreOutcome::NoChangeNeeded);
    }

    let current = query_fn()?;
    if current.success != snap.applied_success || current.failure != snap.applied_failure {
        let _ = std::fs::remove_file(&snap_path);
        return Ok(AuditRestoreOutcome::SkippedExternalChange {
            current_success: current.success,
            current_failure: current.failure,
            applied_success: snap.applied_success,
            applied_failure: snap.applied_failure,
        });
    }

    set_fn(snap.prior_success, snap.prior_failure)?;
    let _ = std::fs::remove_file(&snap_path);
    Ok(AuditRestoreOutcome::Restored {
        success: snap.prior_success,
        failure: snap.prior_failure,
    })
}

pub fn restore_file_system_audit_policy(data_dir: &Path) -> Result<AuditRestoreOutcome, String> {
    restore_file_system_audit_policy_with(
        data_dir,
        query_file_system_audit_state,
        set_file_system_audit_state,
    )
}

pub fn enable_file_system_audit_policy() -> Result<(), String> {
    let auditpol = system_auditpol_path();
    let output = Command::new(&auditpol)
        .args([
            "/set",
            &format!("/subcategory:{FILE_SYSTEM_SUBCATEGORY_STR}"),
            "/success:enable",
        ])
        .output()
        .map_err(|e| format!("Failed executing {}: {e}", auditpol.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "auditpol /set failed (exit {:?}): {} {}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

pub fn is_file_system_audit_enabled() -> Result<bool, String> {
    query_file_system_audit_state().map(|s| s.success)
}

static SE_SECURITY_PRIV_OK: AtomicBool = AtomicBool::new(false);

pub fn enable_security_privilege() -> Result<(), String> {
    if SE_SECURITY_PRIV_OK.load(Ordering::Acquire) {
        return Ok(());
    }
    enable_privilege(SE_SECURITY_NAME, "SeSecurityPrivilege")?;
    SE_SECURITY_PRIV_OK.store(true, Ordering::Release);
    Ok(())
}

pub fn enable_restore_privilege() -> Result<(), String> {
    enable_privilege(SE_RESTORE_NAME, "SeRestorePrivilege")
}

static SE_DEBUG_PRIV_OK: AtomicBool = AtomicBool::new(false);

pub fn enable_debug_privilege() -> Result<(), String> {
    if SE_DEBUG_PRIV_OK.load(Ordering::Acquire) {
        return Ok(());
    }
    enable_privilege(SE_DEBUG_NAME, "SeDebugPrivilege")?;
    SE_DEBUG_PRIV_OK.store(true, Ordering::Release);
    Ok(())
}

fn enable_privilege(priv_name: PCWSTR, label: &str) -> Result<(), String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
    }

    let mut luid = LUID::default();
    let lookup_res = unsafe { LookupPrivilegeValueW(PCWSTR::null(), priv_name, &mut luid) };
    if let Err(e) = lookup_res {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(token);
        }
        return Err(format!("LookupPrivilegeValueW({label}) failed: {e}"));
    }

    let mut tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    let adj_res = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) };
    let last_err = unsafe { GetLastError() };
    unsafe {
        let _ = windows::Win32::Foundation::CloseHandle(token);
    }
    adj_res.map_err(|e| format!("AdjustTokenPrivileges failed: {e}"))?;
    if last_err == ERROR_NOT_ALL_ASSIGNED {
        return Err(format!(
            "{label} is not held by this token (run elevated as Administrator)"
        ));
    }
    Ok(())
}

/// Opens an existing file or directory without traversing NTFS reparse points/symlinks.
/// Verifies every ancestor component is reparse-free, checks handle attributes, and confirms
/// `GetFinalPathNameByHandleW` matches the canonicalized path before returning the pinned handle.
pub fn open_pinned_no_reparse_handle(path: &Path, desired_access: u32) -> Result<HANDLE, String> {
    crate::decoys::verify_no_reparse_in_chain(path, None)?;
    let wide = to_wide_nul(path);
    let fh = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .map_err(|e| format!("CreateFileW(no-reparse) failed for {}: {e}", path.display()))?;

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let info_ok = unsafe { GetFileInformationByHandle(fh, &mut info).is_ok() };
    if !info_ok || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
        unsafe {
            let _ = CloseHandle(fh);
        }
        return Err(format!(
            "Refusing NTFS reparse point / symlink handle at {}",
            path.display()
        ));
    }

    let mut path_buf = vec![0u16; 1024];
    let len = unsafe { GetFinalPathNameByHandleW(fh, &mut path_buf, VOLUME_NAME_DOS) } as usize;
    if len == 0 || len >= path_buf.len() {
        unsafe {
            let _ = CloseHandle(fh);
        }
        return Err(format!(
            "GetFinalPathNameByHandleW failed verifying {}",
            path.display()
        ));
    }
    let final_str = String::from_utf16_lossy(&path_buf[..len]);
    let final_norm = normalize_win_path(&final_str);
    let expected_norm = canonicalize_win_path(path);
    let expected_fallback = normalize_win_path(&path.to_string_lossy());
    if final_norm != expected_norm && final_norm != expected_fallback {
        unsafe {
            let _ = CloseHandle(fh);
        }
        return Err(format!(
            "Handle final path mismatch ({final_norm} != {expected_norm}) for {}",
            path.display()
        ));
    }
    Ok(fh)
}

pub fn open_pinned_no_reparse_file(path: &Path, desired_access: u32) -> Result<std::fs::File, String> {
    use std::os::windows::io::{FromRawHandle, RawHandle};
    let h = open_pinned_no_reparse_handle(path, desired_access)?;
    Ok(unsafe { std::fs::File::from_raw_handle(h.0 as RawHandle) })
}

fn set_security_info_on_pinned_handle(
    path: &Path,
    desired_access: u32,
    security_info: windows::Win32::Security::OBJECT_SECURITY_INFORMATION,
    owner: Option<PSID>,
    dacl: Option<*const ACL>,
    sacl: Option<*const ACL>,
    label: &str,
) -> Result<(), String> {
    let fh = open_pinned_no_reparse_handle(path, desired_access)?;
    let set_err = unsafe {
        SetSecurityInfo(
            fh,
            SE_FILE_OBJECT,
            security_info,
            owner.unwrap_or_default(),
            None,
            dacl,
            sacl,
        )
    };
    unsafe {
        let _ = CloseHandle(fh);
    }
    if set_err.0 != 0 {
        return Err(format!(
            "SetSecurityInfo {label} failed for {} (win32 error {})",
            path.display(),
            set_err.0
        ));
    }
    Ok(())
}

pub fn set_owner_to_sid_pinned(path: &Path, sid: PSID) -> Result<(), String> {
    set_security_info_on_pinned_handle(
        path,
        READ_CONTROL_MASK | WRITE_OWNER_MASK,
        OWNER_SECURITY_INFORMATION,
        Some(sid),
        None,
        None,
        "owner",
    )
}

pub fn apply_sddl_dacl(path: &Path, sddl: &str) -> Result<(), String> {
    let sddl_wide = to_wide_nul(Path::new(sddl));
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW(DACL) failed: {e}"))?;
    }

    let mut dacl_present = windows::Win32::Foundation::BOOL(0);
    let mut dacl_defaulted = windows::Win32::Foundation::BOOL(0);
    let mut pdacl: *mut ACL = std::ptr::null_mut();
    let dacl_res = unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted)
    };
    if let Err(e) = dacl_res {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
        return Err(format!("GetSecurityDescriptorDacl failed: {e}"));
    }

    // SetSecurityInfo with PROTECTED_DACL_SECURITY_INFORMATION requires READ_CONTROL + WRITE_DAC.
    let res = set_security_info_on_pinned_handle(
        path,
        READ_CONTROL_MASK | WRITE_DAC_MASK,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        None,
        Some(pdacl.cast_const()),
        None,
        "DACL",
    );
    unsafe {
        let _ = LocalFree(HLOCAL(sd.0));
    }
    res
}

pub fn set_protected_dir_dacl(dir: &Path) -> Result<(), String> {
    apply_sddl_dacl(dir, "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)")
}

pub fn set_owner_read_file_dacl(file: &Path, owner_sid: Option<&str>) -> Result<(), String> {
    let sddl = match owner_sid {
        Some(sid) if sid.starts_with("S-1-") => {
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;FR;;;{sid})")
        }
        _ => "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;FR;;;AU)".to_string(),
    };
    apply_sddl_dacl(file, &sddl)
}

pub fn attach_read_sacl(path: &Path) -> Result<(), String> {
    enable_security_privilege()?;

    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            DECOY_SACL_SDDL,
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;
    }

    let mut sacl_present = windows::Win32::Foundation::BOOL(0);
    let mut sacl_defaulted = windows::Win32::Foundation::BOOL(0);
    let mut psacl: *mut ACL = std::ptr::null_mut();

    let sacl_res = unsafe {
        GetSecurityDescriptorSacl(sd, &mut sacl_present, &mut psacl, &mut sacl_defaulted)
    };
    if let Err(e) = sacl_res {
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }
        return Err(format!("GetSecurityDescriptorSacl failed: {e}"));
    }

    let res = set_security_info_on_pinned_handle(
        path,
        READ_CONTROL_MASK | ACCESS_SYSTEM_SECURITY_MASK,
        SACL_SECURITY_INFORMATION,
        None,
        None,
        Some(psacl.cast_const()),
        "SACL",
    );
    unsafe {
        let _ = LocalFree(HLOCAL(sd.0));
    }
    res
}

pub fn verify_read_sacl(path: &Path) -> Result<bool, String> {
    enable_security_privilege()?;

    let fh = open_pinned_no_reparse_handle(path, READ_CONTROL_MASK | ACCESS_SYSTEM_SECURITY_MASK)?;
    let mut psacl: *mut ACL = std::ptr::null_mut();
    let mut psd = PSECURITY_DESCRIPTOR::default();

    let err = unsafe {
        GetSecurityInfo(
            fh,
            SE_FILE_OBJECT,
            SACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            Some(&mut psacl),
            Some(&mut psd),
        )
    };
    unsafe {
        let _ = CloseHandle(fh);
    }
    if err.0 != 0 {
        return Err(format!(
            "GetSecurityInfo SACL failed for {} (win32 error {})",
            path.display(),
            err.0
        ));
    }

    let mut world_sid_buf = [0u64; 12];
    let mut world_sid_size = std::mem::size_of_val(&world_sid_buf) as u32;
    let world_sid_ok = unsafe {
        CreateWellKnownSid(
            WinWorldSid,
            PSID::default(),
            PSID(world_sid_buf.as_mut_ptr().cast()),
            &mut world_sid_size,
        )
        .is_ok()
    };
    let world_psid = PSID(world_sid_buf.as_mut_ptr().cast());

    let mut has_read_audit = false;
    if !psacl.is_null() {
        let mut size_info = ACL_SIZE_INFORMATION::default();
        let ok = unsafe {
            GetAclInformation(
                psacl,
                (&mut size_info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        if ok.is_ok() {
            for idx in 0..size_info.AceCount {
                let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                if unsafe { GetAce(psacl, idx, &mut ace_ptr) }.is_ok()
                    && !ace_ptr.is_null()
                    && (ace_ptr as usize).is_multiple_of(std::mem::align_of::<SYSTEM_AUDIT_ACE>())
                {
                    let hdr = unsafe { &*(ace_ptr as *const windows::Win32::Security::ACE_HEADER) };
                    if hdr.AceType == SYSTEM_AUDIT_ACE_TYPE
                        && (hdr.AceSize as usize) >= std::mem::size_of::<SYSTEM_AUDIT_ACE>()
                    {
                        let ace = unsafe { &*(ace_ptr as *const SYSTEM_AUDIT_ACE) };
                        let ace_sid = PSID((&ace.SidStart as *const u32 as *mut u32).cast());
                        let sid_matches = if world_sid_ok {
                            unsafe { IsValidSid(ace_sid).as_bool() && EqualSid(ace_sid, world_psid).is_ok() }
                        } else {
                            false
                        };
                        if sid_matches
                            && (ace.Header.AceFlags & SUCCESSFUL_ACCESS_ACE_FLAG_U8) != 0
                            && (ace.Mask & FILE_READ_DATA_MASK) != 0
                        {
                            has_read_audit = true;
                            break;
                        }
                    }
                }
            }
        }
    }

    if !psd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(psd.0));
        }
    }
    Ok(has_read_audit)
}

struct SubscriptionContext {
    event_id_ctx: EVT_HANDLE,
    render_ctx: EVT_HANDLE,
    render_ctx_4719: EVT_HANDLE,
    decoy_categories: Arc<RwLock<HashMap<String, String>>>,
    safe_test_path: String,
    safe_test_notify: Arc<(Mutex<u64>, Condvar)>,
    self_preview_path: Arc<RwLock<Option<String>>>,
    queue: Arc<Mutex<VecDeque<Event4663Record>>>,
    tamper_queue: Arc<Mutex<VecDeque<Event4719Record>>>,
    diag_queue: Arc<Mutex<VecDeque<String>>>,
    signal_raw: isize,
    healthy: Arc<AtomicBool>,
}

pub struct Event4663Subscription {
    sub_handle: EVT_HANDLE,
    ctx_ptr: *mut SubscriptionContext,
}

impl Event4663Subscription {
    #[allow(clippy::too_many_arguments)]
    pub fn subscribe(
        decoy_categories: Arc<RwLock<HashMap<String, String>>>,
        safe_test_path: String,
        safe_test_notify: Arc<(Mutex<u64>, Condvar)>,
        self_preview_path: Arc<RwLock<Option<String>>>,
        queue: Arc<Mutex<VecDeque<Event4663Record>>>,
        tamper_queue: Arc<Mutex<VecDeque<Event4719Record>>>,
        diag_queue: Arc<Mutex<VecDeque<String>>>,
        record_signal: HANDLE,
        healthy: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let id_paths = [w!("Event/System/EventID")];
        let event_id_ctx = unsafe {
            EvtCreateRenderContext(Some(&id_paths), EvtRenderContextValues.0)
                .map_err(|e| format!("EvtCreateRenderContext(EventID) failed: {e}"))?
        };
        let paths = [
            w!("Event/System/TimeCreated/@SystemTime"),
            w!("Event/EventData/Data[@Name='ObjectName']"),
            w!("Event/EventData/Data[@Name='ProcessId']"),
            w!("Event/EventData/Data[@Name='ProcessName']"),
            w!("Event/EventData/Data[@Name='AccessMask']"),
        ];
        let render_ctx = unsafe {
            EvtCreateRenderContext(Some(&paths), EvtRenderContextValues.0).map_err(|e| {
                let _ = EvtClose(event_id_ctx);
                format!("EvtCreateRenderContext(4663) failed: {e}")
            })?
        };
        let paths_4719 = [
            w!("Event/EventData/Data[@Name='SubjectUserName']"),
            w!("Event/EventData/Data[@Name='SubjectDomainName']"),
            w!("Event/EventData/Data[@Name='SubcategoryGuid']"),
            w!("Event/EventData/Data[@Name='AuditPolicyChanges']"),
        ];
        let render_ctx_4719 = unsafe {
            EvtCreateRenderContext(Some(&paths_4719), EvtRenderContextValues.0).map_err(|e| {
                let _ = EvtClose(render_ctx);
                let _ = EvtClose(event_id_ctx);
                format!("EvtCreateRenderContext(4719) failed: {e}")
            })?
        };

        let ctx_ptr = Box::into_raw(Box::new(SubscriptionContext {
            event_id_ctx,
            render_ctx,
            render_ctx_4719,
            decoy_categories,
            safe_test_path,
            safe_test_notify,
            self_preview_path,
            queue,
            tamper_queue,
            diag_queue,
            signal_raw: record_signal.0 as isize,
            healthy: healthy.clone(),
        }));

        let sub_handle = unsafe {
            EvtSubscribe(
                EVT_HANDLE::default(),
                HANDLE::default(),
                w!("Security"),
                w!("*[System[(EventID=4663 or EventID=4719)]]"),
                EVT_HANDLE::default(),
                Some(ctx_ptr.cast()),
                Some(evt_subscribe_callback),
                EvtSubscribeToFutureEvents.0,
            )
        };

        match sub_handle {
            Ok(h) => {
                healthy.store(!h.is_invalid(), Ordering::Release);
                Ok(Self {
                    sub_handle: h,
                    ctx_ptr,
                })
            }
            Err(e) => {
                unsafe {
                    let boxed = Box::from_raw(ctx_ptr);
                    let _ = EvtClose(boxed.event_id_ctx);
                    let _ = EvtClose(boxed.render_ctx);
                    let _ = EvtClose(boxed.render_ctx_4719);
                }
                Err(format!("EvtSubscribe(Security, EventID=4663/4719) failed: {e}"))
            }
        }
    }
}

impl Drop for Event4663Subscription {
    fn drop(&mut self) {
        unsafe {
            // EvtClose waits for any in-flight callback to finish before returning.
            if !self.sub_handle.is_invalid() {
                let _ = EvtClose(self.sub_handle);
            }
            if !self.ctx_ptr.is_null() {
                let boxed = Box::from_raw(self.ctx_ptr);
                if !boxed.event_id_ctx.is_invalid() {
                    let _ = EvtClose(boxed.event_id_ctx);
                }
                if !boxed.render_ctx.is_invalid() {
                    let _ = EvtClose(boxed.render_ctx);
                }
                if !boxed.render_ctx_4719.is_invalid() {
                    let _ = EvtClose(boxed.render_ctx_4719);
                }
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }
}

unsafe extern "system" fn evt_subscribe_callback(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    user_context: *const core::ffi::c_void,
    event: EVT_HANDLE,
) -> u32 {
    if user_context.is_null() {
        return 0;
    }
    let ctx = &*(user_context as *const SubscriptionContext);

    if action == EvtSubscribeActionError {
        ctx.healthy.store(false, Ordering::Release);
        let sig = HANDLE(ctx.signal_raw as *mut core::ffi::c_void);
        if !sig.is_invalid() {
            let _ = SetEvent(sig);
        }
        return 0;
    }
    if action != EvtSubscribeActionDeliver || event.is_invalid() {
        return 0;
    }

    if render_event_id(ctx.event_id_ctx, event) == Some(4719) {
        if let Ok(tamper) = render_event_4719(ctx.render_ctx_4719, event) {
            if tamper
                .subcategory_guid
                .eq_ignore_ascii_case(FILE_SYSTEM_SUBCATEGORY_STR)
                || tamper.audit_policy_changes.contains("%%8448")
            {
                if let Ok(mut q) = ctx.tamper_queue.lock() {
                    if q.len() >= 32 {
                        q.pop_front();
                    }
                    q.push_back(tamper);
                }
                let sig = HANDLE(ctx.signal_raw as *mut core::ffi::c_void);
                if !sig.is_invalid() {
                    let _ = SetEvent(sig);
                }
            }
        }
        return 0;
    }

    match render_event_4663(ctx.render_ctx, event) {
        Ok(rec) => {
            let norm = normalize_win_path(&rec.object_name);
            if norm == ctx.safe_test_path || norm.ends_with(r"\safe-test-bait.tmp") {
                let (lock, cv) = &*ctx.safe_test_notify;
                if let Ok(mut guard) = lock.lock() {
                    *guard = guard.saturating_add(1);
                    cv.notify_all();
                }
                return 0;
            }
            if rec.process_id == std::process::id() {
                let previewing = ctx
                    .self_preview_path
                    .read()
                    .ok()
                    .and_then(|g| g.as_ref().map(|p| p == &norm))
                    .unwrap_or(false);
                if previewing {
                    push_diag(
                        &ctx.diag_queue,
                        ctx.signal_raw,
                        format!("4663_drop reason=self_preview norm={norm}"),
                    );
                }
                return 0;
            }
            let is_decoy = ctx
                .decoy_categories
                .read()
                .map(|m| m.contains_key(&norm))
                .unwrap_or(false);
            if is_decoy {
                if let Ok(mut q) = ctx.queue.lock() {
                    if q.len() >= MAX_QUEUED_EVENTS {
                        q.pop_front();
                        DROPPED_EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);
                    }
                    q.push_back(rec);
                }
                let sig = HANDLE(ctx.signal_raw as *mut core::ffi::c_void);
                if !sig.is_invalid() {
                    let _ = SetEvent(sig);
                }
            }
        }
        Err(err) => {
            push_diag(
                &ctx.diag_queue,
                ctx.signal_raw,
                format!("4663_drop reason=render_err err={err}"),
            );
        }
    }
    0
}

fn push_diag(diag_queue: &Arc<Mutex<VecDeque<String>>>, signal_raw: isize, msg: String) {
    let mut pushed = false;
    if let Ok(mut dq) = diag_queue.lock() {
        if dq.len() < 64 {
            dq.push_back(msg);
            pushed = true;
        }
    }
    if pushed {
        let sig = HANDLE(signal_raw as *mut core::ffi::c_void);
        if !sig.is_invalid() {
            unsafe {
                let _ = SetEvent(sig);
            }
        }
    }
}

fn render_event_id(render_ctx: EVT_HANDLE, event: EVT_HANDLE) -> Option<u32> {
    let mut buf = [0u64; 8];
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let res = unsafe {
        EvtRender(
            render_ctx,
            event,
            EvtRenderEventValues.0,
            std::mem::size_of_val(&buf) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut prop_count,
        )
    };
    if res.is_err() || prop_count < 1 || (used as usize) < std::mem::size_of::<EVT_VARIANT>() {
        return None;
    }
    let variants = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<EVT_VARIANT>(), 1) };
    variant_to_u32(&variants[0])
}

fn render_event_4719(render_ctx: EVT_HANDLE, event: EVT_HANDLE) -> Result<Event4719Record, String> {
    let mut stack_buf = [0u64; 128];
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let byte_len = std::mem::size_of_val(&stack_buf) as u32;
    unsafe {
        EvtRender(
            render_ctx,
            event,
            EvtRenderEventValues.0,
            byte_len,
            Some(stack_buf.as_mut_ptr().cast()),
            &mut used,
            &mut prop_count,
        )
        .map_err(|e| format!("EvtRender(4719) failed: {e}"))?;
    }
    if prop_count < 4 || (used as usize) < (prop_count as usize) * std::mem::size_of::<EVT_VARIANT>() {
        return Err("EvtRender(4719) insufficient properties".to_string());
    }
    let variants = unsafe {
        std::slice::from_raw_parts(stack_buf.as_ptr().cast::<EVT_VARIANT>(), prop_count as usize)
    };
    Ok(Event4719Record {
        subject_user: variant_to_string(&variants[0]).unwrap_or_default(),
        subject_domain: variant_to_string(&variants[1]).unwrap_or_default(),
        subcategory_guid: variant_to_string(&variants[2]).unwrap_or_default(),
        audit_policy_changes: variant_to_string(&variants[3]).unwrap_or_default(),
    })
}

fn render_event_4663(render_ctx: EVT_HANDLE, event: EVT_HANDLE) -> Result<Event4663Record, String> {
    const _: () = assert!(std::mem::align_of::<EVT_VARIANT>() <= std::mem::align_of::<u64>());

    // Use u64 buffers so Win32 EvtRender and slice::from_raw_parts::<EVT_VARIANT> stay 8-byte aligned.
    let mut stack_buf = [0u64; 256];
    let mut heap_buf: Vec<u64>;
    let stack_byte_len = std::mem::size_of_val(&stack_buf);
    let mut used = 0u32;
    let mut prop_count = 0u32;

    let first = unsafe {
        EvtRender(
            render_ctx,
            event,
            EvtRenderEventValues.0,
            stack_byte_len as u32,
            Some(stack_buf.as_mut_ptr().cast()),
            &mut used,
            &mut prop_count,
        )
    };

    let (buf_ptr, buf_byte_len): (*const u8, usize) = match first {
        Ok(()) => {
            let used_bytes = used as usize;
            if used_bytes > stack_byte_len {
                return Err("EvtRender reported size larger than stack buffer".to_string());
            }
            (stack_buf.as_ptr().cast(), used_bytes)
        }
        Err(err)
            if err == windows::core::Error::from(ERROR_INSUFFICIENT_BUFFER)
                && used as usize > stack_byte_len =>
        {
            let word_len = (used as usize).div_ceil(std::mem::size_of::<u64>());
            heap_buf = vec![0u64; word_len];
            let heap_byte_len = word_len * std::mem::size_of::<u64>();
            unsafe {
                EvtRender(
                    render_ctx,
                    event,
                    EvtRenderEventValues.0,
                    heap_byte_len as u32,
                    Some(heap_buf.as_mut_ptr().cast()),
                    &mut used,
                    &mut prop_count,
                )
                .map_err(|e| format!("EvtRender retry failed: {e}"))?;
            }
            let used_bytes = used as usize;
            if used_bytes > heap_byte_len {
                return Err("EvtRender retry reported size larger than heap buffer".to_string());
            }
            (heap_buf.as_ptr().cast(), used_bytes)
        }
        Err(err) => return Err(format!("EvtRender failed: {err}")),
    };

    if prop_count < 5 {
        return Err("EvtRender returned fewer than 5 properties".to_string());
    }
    let required_bytes = (prop_count as usize)
        .checked_mul(std::mem::size_of::<EVT_VARIANT>())
        .ok_or_else(|| "EvtRender property count overflow".to_string())?;
    if buf_byte_len < required_bytes {
        return Err("EvtRender buffer smaller than reported property count".to_string());
    }
    let variants = unsafe {
        std::slice::from_raw_parts(buf_ptr.cast::<EVT_VARIANT>(), prop_count as usize)
    };

    let event_time_ticks = variant_to_filetime(&variants[0]);
    let object_name = variant_to_string(&variants[1]).unwrap_or_default();
    let process_id = variant_to_u32(&variants[2]).unwrap_or(0);
    let process_name = variant_to_string(&variants[3]).unwrap_or_default();
    let access_mask = variant_to_u32(&variants[4]).unwrap_or(0);

    Ok(Event4663Record {
        object_name,
        process_id,
        process_name,
        access_mask,
        event_time_ticks,
    })
}

fn variant_to_filetime(v: &EVT_VARIANT) -> Option<u64> {
    if v.Type == EvtVarTypeFileTime.0 as u32 {
        Some(unsafe { v.Anonymous.FileTimeVal })
    } else {
        None
    }
}

fn variant_to_string(v: &EVT_VARIANT) -> Option<String> {
    if v.Type == EvtVarTypeNull.0 as u32 {
        return None;
    }
    if v.Type == EvtVarTypeString.0 as u32 {
        let p = unsafe { v.Anonymous.StringVal };
        if !p.is_null() {
            return unsafe { p.to_string().ok() };
        }
    }
    None
}

fn variant_to_u32(v: &EVT_VARIANT) -> Option<u32> {
    let t = v.Type;
    if t == EvtVarTypeUInt16.0 as u32 {
        return Some(u32::from(unsafe { v.Anonymous.UInt16Val }));
    }
    if t == EvtVarTypeUInt32.0 as u32 || t == EvtVarTypeHexInt32.0 as u32 {
        return Some(unsafe { v.Anonymous.UInt32Val });
    }
    if t == EvtVarTypeUInt64.0 as u32 || t == EvtVarTypeHexInt64.0 as u32 {
        return u32::try_from(unsafe { v.Anonymous.UInt64Val }).ok();
    }
    if t == EvtVarTypeSizeT.0 as u32 {
        return u32::try_from(unsafe { v.Anonymous.SizeTVal }).ok();
    }
    if t == EvtVarTypeString.0 as u32 {
        let s = variant_to_string(v)?;
        return parse_hex_or_dec_u32(&s);
    }
    None
}

pub fn parse_hex_or_dec_u32(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

pub fn normalize_win_path(raw: &str) -> String {
    let trimmed = raw.trim();
    let no_prefix = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix(r"\??\"))
        .unwrap_or(trimmed);
    let mut s = no_prefix.replace('/', "\\").to_ascii_lowercase();
    if s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

pub fn canonicalize_win_path(path: &Path) -> String {
    match std::fs::canonicalize(path) {
        Ok(canon) => normalize_win_path(&canon.to_string_lossy()),
        Err(_) => normalize_win_path(&path.to_string_lossy()),
    }
}

fn to_wide_nul(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationFile(
        file_handle: HANDLE,
        io_status_block: *mut IoStatusBlock,
        file_information: *mut core::ffi::c_void,
        length: u32,
        file_information_class: u32,
    ) -> i32;
}

#[repr(C)]
#[derive(Default)]
struct IoStatusBlock {
    status: isize,
    information: usize,
}

#[repr(C)]
struct FileProcessIdsUsingFileInformation {
    number_of_process_ids_in_list: u32,
    process_id_list: [usize; 1],
}

fn query_pids_using_file(fh: HANDLE) -> Vec<u32> {
    const FILE_PROCESS_IDS_USING_FILE_INFORMATION: u32 = 47;
    let mut buf = [0u64; 64];
    let mut iosb = IoStatusBlock::default();
    let status = unsafe {
        NtQueryInformationFile(
            fh,
            &mut iosb,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            FILE_PROCESS_IDS_USING_FILE_INFORMATION,
        )
    };
    if status < 0 {
        return Vec::new();
    }
    let info = unsafe { &*(buf.as_ptr().cast::<FileProcessIdsUsingFileInformation>()) };
    let count = info.number_of_process_ids_in_list as usize;
    let max_entries = (std::mem::size_of_val(&buf) - std::mem::size_of::<usize>())
        / std::mem::size_of::<usize>();
    let safe_count = count.min(max_entries);
    let self_pid = std::process::id();
    let mut out = Vec::new();
    let ptr = info.process_id_list.as_ptr();
    for i in 0..safe_count {
        let pid = unsafe { *ptr.add(i) } as u32;
        if pid > 4 && pid != self_pid && !out.contains(&pid) {
            out.push(pid);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct OplockBreakInfo {
    pub broke_at_ms: u64,
    pub ack_required: bool,
    pub new_level: u32,
}

#[derive(Debug, Clone)]
pub struct OplockBreakEvent {
    pub raw_path: String,
    pub norm_path: String,
    pub opener_pids: Vec<u32>,
    pub pre_frozen_pids: Vec<u32>,
}

/// Callback invoked on an oplock break BEFORE sending `REQUEST_OPLOCK_INPUT_FLAG_ACK`.
/// Must honor the supplied `Instant` deadline (<= 150 ms) and return any PIDs already frozen.
pub type PreAckFreezeFn = Arc<dyn Fn(&str, &[u32], Instant) -> Vec<u32> + Send + Sync>;

struct OplockSlot {
    raw_path: String,
    norm_path: String,
    file_raw: isize,
    overlapped: Box<OVERLAPPED>,
    in_buf: Box<REQUEST_OPLOCK_INPUT_BUFFER>,
    out_buf: Box<REQUEST_OPLOCK_OUTPUT_BUFFER>,
}

pub struct OplockMonitor {
    active_count: Arc<AtomicUsize>,
    watched_paths: Arc<RwLock<HashSet<String>>>,
    failed_paths: Arc<RwLock<Vec<String>>>,
    recent_breaks: Arc<Mutex<HashMap<String, OplockBreakInfo>>>,
    iocp_raw: isize,
    stopping: Arc<AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl OplockMonitor {
    #[cfg(test)]
    pub fn start(paths: &[String]) -> Self {
        Self::start_with_pre_ack(paths, None, 0, None)
    }

    pub fn start_with_pre_ack(
        paths: &[String],
        event_queue: Option<Arc<Mutex<VecDeque<OplockBreakEvent>>>>,
        signal_raw: isize,
        pre_ack_cb: Option<PreAckFreezeFn>,
    ) -> Self {
        let active_count = Arc::new(AtomicUsize::new(0));
        let watched_paths = Arc::new(RwLock::new(HashSet::new()));
        let failed_paths = Arc::new(RwLock::new(Vec::new()));
        let recent_breaks = Arc::new(Mutex::new(HashMap::new()));
        let stopping = Arc::new(AtomicBool::new(false));

        if paths.is_empty() {
            return Self {
                active_count,
                watched_paths,
                failed_paths,
                recent_breaks,
                iocp_raw: 0,
                stopping,
                worker: None,
            };
        }

        let iocp = match unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, HANDLE::default(), 0, 1) } {
            Ok(h) if !h.is_invalid() => h,
            _ => {
                if let Ok(mut fp) = failed_paths.write() {
                    for raw in paths {
                        fp.push(format!("{raw} (CreateIoCompletionPort failed)"));
                    }
                }
                return Self {
                    active_count,
                    watched_paths,
                    failed_paths,
                    recent_breaks,
                    iocp_raw: 0,
                    stopping,
                    worker: None,
                };
            }
        };

        let iocp_raw = iocp.0 as isize;
        let owned_paths: Vec<String> = paths.to_vec();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<usize>(1);
        let ac = active_count.clone();
        let wp = watched_paths.clone();
        let fp = failed_paths.clone();
        let rb = recent_breaks.clone();
        let stop_flag = stopping.clone();

        let worker = std::thread::spawn(move || {
            let mut slots: Vec<Option<OplockSlot>> = Vec::with_capacity(owned_paths.len());
            let mut watched = HashSet::new();
            let mut failed = Vec::new();
            let iocp_h = HANDLE(iocp_raw as *mut core::ffi::c_void);

            for raw in owned_paths {
                let p = Path::new(&raw);
                if let Err(err) = crate::decoys::verify_no_reparse_in_chain(p, None) {
                    failed.push(format!("{raw} (reparse check failed: {err})"));
                    continue;
                }
                let wide = to_wide_nul(p);
                let fh = unsafe {
                    CreateFileW(
                        PCWSTR(wide.as_ptr()),
                        FILE_GENERIC_READ.0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        None,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
                        None,
                    )
                };
                let Ok(file_handle) = fh else {
                    failed.push(format!("{raw} (CreateFileW failed)"));
                    continue;
                };
                let slot_idx = slots.len();
                let bound = unsafe { CreateIoCompletionPort(file_handle, iocp_h, slot_idx, 1) };
                if bound.is_err() {
                    failed.push(format!("{raw} (IOCP bind failed)"));
                    unsafe {
                        let _ = CloseHandle(file_handle);
                    }
                    continue;
                }
                let mut slot = OplockSlot {
                    norm_path: normalize_win_path(&raw),
                    raw_path: raw,
                    file_raw: file_handle.0 as isize,
                    overlapped: Box::new(OVERLAPPED::default()),
                    in_buf: Box::new(REQUEST_OPLOCK_INPUT_BUFFER {
                        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
                        StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
                        RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ
                            | OPLOCK_LEVEL_CACHE_HANDLE
                            | OPLOCK_LEVEL_CACHE_WRITE,
                        Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
                    }),
                    out_buf: Box::new(REQUEST_OPLOCK_OUTPUT_BUFFER::default()),
                };
                if arm_oplock_slot(&mut slot) {
                    watched.insert(slot.norm_path.clone());
                    slots.push(Some(slot));
                } else {
                    failed.push(format!("{} (FSCTL_REQUEST_OPLOCK failed)", slot.raw_path));
                    unsafe {
                        let _ = CloseHandle(file_handle);
                    }
                }
            }

            let armed_len = watched.len();
            if let Ok(mut guard) = wp.write() {
                *guard = watched;
            }
            if let Ok(mut guard) = fp.write() {
                *guard = failed;
            }
            ac.store(armed_len, Ordering::Release);
            let _ = ready_tx.send(armed_len);
            if armed_len > 0 {
                run_oplock_iocp_loop(
                    iocp_raw,
                    slots,
                    ac,
                    wp,
                    rb,
                    event_queue,
                    signal_raw,
                    pre_ack_cb,
                    stop_flag,
                );
            }
        });

        let count = ready_rx.recv().unwrap_or(0);
        if count == 0 {
            let _ = worker.join();
            unsafe {
                let _ = CloseHandle(iocp);
            }
            return Self {
                active_count,
                watched_paths,
                failed_paths,
                recent_breaks,
                iocp_raw: 0,
                stopping,
                worker: None,
            };
        }

        Self {
            active_count,
            watched_paths,
            failed_paths,
            recent_breaks,
            iocp_raw,
            stopping,
            worker: Some(worker),
        }
    }

    pub fn failed_paths(&self) -> Vec<String> {
        self.failed_paths
            .read()
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    pub fn is_watched(&self, norm_path: &str) -> bool {
        self.watched_paths
            .read()
            .map(|s| s.contains(norm_path))
            .unwrap_or(false)
    }

    pub fn consume_recent_break(&self, norm_path: &str, max_age_ms: u64) -> Option<OplockBreakInfo> {
        let now = now_millis();
        self.recent_breaks.lock().ok().and_then(|mut map| {
            let found = map.remove(norm_path)?;
            if now.saturating_sub(found.broke_at_ms) <= max_age_ms {
                Some(found)
            } else {
                None
            }
        })
    }
}

impl Drop for OplockMonitor {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if self.iocp_raw != 0 {
            let iocp_h = HANDLE(self.iocp_raw as *mut core::ffi::c_void);
            unsafe {
                let _ = PostQueuedCompletionStatus(iocp_h, 0, usize::MAX, None);
            }
        }
        if let Some(j) = self.worker.take() {
            let _ = j.join();
        }
        if self.iocp_raw != 0 {
            let iocp_h = HANDLE(self.iocp_raw as *mut core::ffi::c_void);
            unsafe {
                let _ = CloseHandle(iocp_h);
            }
            self.iocp_raw = 0;
        }
    }
}

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn arm_oplock_slot(slot: &mut OplockSlot) -> bool {
    let fh = HANDLE(slot.file_raw as *mut core::ffi::c_void);
    *slot.overlapped = OVERLAPPED::default();
    let ok = unsafe {
        DeviceIoControl(
            fh,
            FSCTL_REQUEST_OPLOCK,
            Some((slot.in_buf.as_ref() as *const REQUEST_OPLOCK_INPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
            Some((slot.out_buf.as_mut() as *mut REQUEST_OPLOCK_OUTPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
            None,
            Some(slot.overlapped.as_mut()),
        )
    };
    match ok {
        Ok(()) => true,
        Err(_) => unsafe { GetLastError() == ERROR_IO_PENDING },
    }
}

fn ack_oplock_break_handle(fh: HANDLE) {
    let ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.ok();
    let mut ack_in = REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: 0,
        Flags: REQUEST_OPLOCK_INPUT_FLAG_ACK,
    };
    let mut ack_out = REQUEST_OPLOCK_OUTPUT_BUFFER::default();
    let mut ov = OVERLAPPED::default();
    if let Some(ev_h) = ev {
        // Set bit 0 on hEvent so Windows does not post a spurious completion packet to the IOCP port.
        ov.hEvent = HANDLE(((ev_h.0 as usize) | 1) as *mut core::ffi::c_void);
    }
    let mut bytes = 0u32;
    let res = unsafe {
        DeviceIoControl(
            fh,
            FSCTL_REQUEST_OPLOCK,
            Some((&mut ack_in as *mut REQUEST_OPLOCK_INPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
            Some((&mut ack_out as *mut REQUEST_OPLOCK_OUTPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
            Some(&mut bytes),
            Some(&mut ov),
        )
    };
    if res.is_err() && unsafe { GetLastError() } == ERROR_IO_PENDING {
        let mut transferred = 0u32;
        let _ = unsafe { GetOverlappedResult(fh, &ov, &mut transferred, true) };
    }
    if let Some(ev_h) = ev {
        unsafe {
            let _ = CloseHandle(ev_h);
        }
    }
}

fn ack_oplock_break_and_probe_pids(fh: HANDLE, ack_ev: HANDLE) -> Vec<u32> {
    let mut ack_in = REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: 0,
        Flags: REQUEST_OPLOCK_INPUT_FLAG_ACK,
    };
    let mut ack_out = REQUEST_OPLOCK_OUTPUT_BUFFER::default();
    let _ = unsafe { windows::Win32::System::Threading::ResetEvent(ack_ev) };
    let mut ov = OVERLAPPED {
        // Set bit 0 on hEvent so IOCP does not receive a completion packet for the ACK itself.
        hEvent: HANDLE(((ack_ev.0 as usize) | 1) as *mut core::ffi::c_void),
        ..Default::default()
    };
    let mut bytes = 0u32;
    let res = unsafe {
        DeviceIoControl(
            fh,
            FSCTL_REQUEST_OPLOCK,
            Some((&mut ack_in as *mut REQUEST_OPLOCK_INPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
            Some((&mut ack_out as *mut REQUEST_OPLOCK_OUTPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
            Some(&mut bytes),
            Some(&mut ov),
        )
    };
    let pending = res.is_err() && unsafe { GetLastError() } == ERROR_IO_PENDING;

    // Poll FileProcessIdsUsingFileInformation in a tight microsecond loop right after releasing the oplock
    // so short-lived ReadAllBytes/CreateFile+CloseHandle readers are captured before they close the handle.
    let mut pids = Vec::new();
    let spin_deadline = Instant::now() + std::time::Duration::from_millis(2);
    while Instant::now() < spin_deadline {
        pids = query_pids_using_file(fh);
        if !pids.is_empty() {
            break;
        }
        std::hint::spin_loop();
    }

    if pending {
        let mut transferred = 0u32;
        let _ = unsafe { GetOverlappedResult(fh, &ov, &mut transferred, true) };
    }
    if pids.is_empty() {
        pids = query_pids_using_file(fh);
    }
    pids
}

fn record_recent_break_locked(
    rb: &mut HashMap<String, OplockBreakInfo>,
    norm_path: &str,
    broke_at_ms: u64,
    ack_required: bool,
    new_level: u32,
) {
    let coalesced_ack = rb
        .get(norm_path)
        .filter(|prev| broke_at_ms.saturating_sub(prev.broke_at_ms) <= 1500)
        .is_some_and(|prev| prev.ack_required)
        || ack_required;

    if !rb.contains_key(norm_path) && rb.len() >= RECENT_BREAKS_MAX {
        rb.retain(|_, v| broke_at_ms.saturating_sub(v.broke_at_ms) < 15_000);
        if rb.len() >= RECENT_BREAKS_MAX {
            if let Some(oldest_key) = rb
                .iter()
                .min_by_key(|(_, v)| v.broke_at_ms)
                .map(|(k, _)| k.clone())
            {
                rb.remove(&oldest_key);
            }
        }
    }

    rb.insert(
        norm_path.to_string(),
        OplockBreakInfo {
            broke_at_ms,
            ack_required: coalesced_ack,
            new_level,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn run_oplock_iocp_loop(
    iocp_raw: isize,
    mut slots: Vec<Option<OplockSlot>>,
    active_count: Arc<AtomicUsize>,
    watched_paths: Arc<RwLock<HashSet<String>>>,
    recent_breaks: Arc<Mutex<HashMap<String, OplockBreakInfo>>>,
    event_queue: Option<Arc<Mutex<VecDeque<OplockBreakEvent>>>>,
    signal_raw: isize,
    pre_ack_cb: Option<PreAckFreezeFn>,
    stopping: Arc<AtomicBool>,
) {
    let iocp_h = HANDLE(iocp_raw as *mut core::ffi::c_void);
    let ack_ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.ok();
    let mut remaining = slots.iter().filter(|s| s.is_some()).count();
    let mut pending_rearm: Vec<(usize, Instant, u8)> = Vec::new();

    while (remaining > 0 || !pending_rearm.is_empty()) && !stopping.load(Ordering::Acquire) {
        let now = Instant::now();
        let mut idx = 0;
        while idx < pending_rearm.len() {
            let (slot_idx, due, tries) = pending_rearm[idx];
            if now >= due {
                if let Some(Some(slot)) = slots.get_mut(slot_idx) {
                    if arm_oplock_slot(slot) {
                        pending_rearm.swap_remove(idx);
                        continue;
                    } else if tries + 1 < 12 {
                        pending_rearm[idx] = (slot_idx, now + std::time::Duration::from_millis(300), tries + 1);
                        idx += 1;
                        continue;
                    } else if let Some(removed) = slots[slot_idx].take() {
                        remaining = remaining.saturating_sub(1);
                        if let Ok(mut wp) = watched_paths.write() {
                            wp.remove(&removed.norm_path);
                        }
                        unsafe {
                            let _ = CancelIoEx(HANDLE(removed.file_raw as *mut core::ffi::c_void), None);
                            let _ = CloseHandle(HANDLE(removed.file_raw as *mut core::ffi::c_void));
                        }
                        active_count.store(remaining, Ordering::Release);
                    }
                }
                pending_rearm.swap_remove(idx);
                continue;
            }
            idx += 1;
        }
        if remaining == 0 {
            break;
        }
        let timeout_ms = if pending_rearm.is_empty() { INFINITE } else { 300 };

        let mut bytes = 0u32;
        let mut key: usize = 0;
        let mut ov_ptr: *mut OVERLAPPED = std::ptr::null_mut();
        let res = unsafe { GetQueuedCompletionStatus(iocp_h, &mut bytes, &mut key, &mut ov_ptr, timeout_ms) };
        if stopping.load(Ordering::Acquire) || key == usize::MAX {
            break;
        }
        if res.is_err() && ov_ptr.is_null() {
            // Normal 300ms timeout while retrying pending_rearm slots; keep running.
            if !pending_rearm.is_empty() {
                continue;
            }
            break;
        }
        let Some(Some(slot)) = slots.get_mut(key) else {
            continue;
        };

        let fh = HANDLE(slot.file_raw as *mut core::ffi::c_void);
        if res.is_ok() {
            let ack_req = (slot.out_buf.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED) != 0;
            let new_level = slot.out_buf.NewOplockLevel;
            let broke_at_ms = now_millis();

            let mut opener_pids = query_pids_using_file(fh);
            let mut pre_frozen_pids = Vec::new();
            if ack_req {
                if let Some(ref cb) = pre_ack_cb {
                    if !opener_pids.is_empty() {
                        let deadline = Instant::now() + std::time::Duration::from_millis(150);
                        pre_frozen_pids = cb(&slot.raw_path, &opener_pids, deadline);
                    }
                }
                let post_ack_pids = match ack_ev {
                    Some(ev) => ack_oplock_break_and_probe_pids(fh, ev),
                    None => {
                        ack_oplock_break_handle(fh);
                        query_pids_using_file(fh)
                    }
                };
                if opener_pids.is_empty() {
                    opener_pids = post_ack_pids;
                    if let Some(ref cb) = pre_ack_cb {
                        if !opener_pids.is_empty() {
                            let deadline = Instant::now() + std::time::Duration::from_millis(150);
                            pre_frozen_pids = cb(&slot.raw_path, &opener_pids, deadline);
                        }
                    }
                }
            }

            if let Ok(mut rb) = recent_breaks.lock() {
                record_recent_break_locked(&mut rb, &slot.norm_path, broke_at_ms, ack_req, new_level);
            }

            if !opener_pids.is_empty() {
                if let Some(ref q) = event_queue {
                    if let Ok(mut guard) = q.lock() {
                        if guard.len() >= MAX_QUEUED_EVENTS {
                            guard.pop_front();
                            DROPPED_EVENTS_TOTAL.fetch_add(1, Ordering::Relaxed);
                        }
                        guard.push_back(OplockBreakEvent {
                            raw_path: slot.raw_path.clone(),
                            norm_path: slot.norm_path.clone(),
                            opener_pids,
                            pre_frozen_pids,
                        });
                    }
                    if signal_raw != 0 {
                        let sig = HANDLE(signal_raw as *mut core::ffi::c_void);
                        unsafe {
                            let _ = SetEvent(sig);
                        }
                    }
                }
            }
        }

        if !arm_oplock_slot(slot) && !pending_rearm.iter().any(|(k, _, _)| *k == key) {
            pending_rearm.push((key, Instant::now() + std::time::Duration::from_millis(250), 0));
        }
    }

    for slot in slots.into_iter().flatten() {
        unsafe {
            let _ = CancelIoEx(HANDLE(slot.file_raw as *mut core::ffi::c_void), None);
            let _ = CloseHandle(HANDLE(slot.file_raw as *mut core::ffi::c_void));
        }
    }
    if let Some(ev) = ack_ev {
        unsafe {
            let _ = CloseHandle(ev);
        }
    }
    active_count.store(0, Ordering::Release);
}

/// Runs an isolated, sub-20ms kernel NTFS Oplock break roundtrip (`FSCTL_REQUEST_OPLOCK`) on `path`.
pub fn probe_safe_test_oplock(path: &Path) -> Result<u64, String> {
    let wide = to_wide_nul(path);
    let fh = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            FILE_GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|e| format!("CreateFileW(safe-test oplock) failed: {e}"))?;

    let ev = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
        Ok(h) => h,
        Err(e) => {
            unsafe {
                let _ = CloseHandle(fh);
            }
            return Err(format!("CreateEventW(safe-test oplock) failed: {e}"));
        }
    };

    let in_buf = REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: OPLOCK_LEVEL_CACHE_READ
            | OPLOCK_LEVEL_CACHE_HANDLE
            | OPLOCK_LEVEL_CACHE_WRITE,
        Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
    };
    let mut out_buf = REQUEST_OPLOCK_OUTPUT_BUFFER::default();
    let mut ov = OVERLAPPED {
        hEvent: ev,
        ..Default::default()
    };

    let arm_res = unsafe {
        DeviceIoControl(
            fh,
            FSCTL_REQUEST_OPLOCK,
            Some((&in_buf as *const REQUEST_OPLOCK_INPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
            Some((&mut out_buf as *mut REQUEST_OPLOCK_OUTPUT_BUFFER).cast()),
            std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
            None,
            Some(&mut ov),
        )
    };
    let armed = match arm_res {
        Ok(()) => true,
        Err(_) => unsafe { GetLastError() == ERROR_IO_PENDING },
    };
    if !armed {
        let err = unsafe { GetLastError() };
        unsafe {
            let _ = CloseHandle(fh);
            let _ = CloseHandle(ev);
        }
        return Err(format!("FSCTL_REQUEST_OPLOCK arm failed: {err:?}"));
    }

    let path_owned = path.to_path_buf();
    let t0 = Instant::now();
    let reader = std::thread::spawn(move || {
        let _ = std::fs::read(&path_owned);
    });

    let wait = unsafe { WaitForSingleObject(ev, 500) };
    let oplock_ms = t0.elapsed().as_millis() as u64;

    let mut bytes = 0u32;
    let completed = wait == WAIT_OBJECT_0
        && unsafe { GetOverlappedResult(fh, &ov, &mut bytes, false) }.is_ok();
    if completed && (out_buf.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED) != 0 {
        ack_oplock_break_handle(fh);
    } else if !completed {
        unsafe {
            let _ = CancelIoEx(fh, Some(&ov));
        }
    }

    let _ = reader.join();
    unsafe {
        let _ = CloseHandle(fh);
        let _ = CloseHandle(ev);
    }

    if completed {
        Ok(oplock_ms)
    } else {
        Err("Safe-test FSCTL_REQUEST_OPLOCK break timed out after 500 ms".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn parses_event_4663_hex_and_decimal_ids() {
        assert_eq!(parse_hex_or_dec_u32("0x1a2b"), Some(0x1a2b));
        assert_eq!(parse_hex_or_dec_u32("0X1"), Some(1));
        assert_eq!(parse_hex_or_dec_u32("4242"), Some(4242));
        assert_eq!(parse_hex_or_dec_u32(""), None);
    }

    #[test]
    fn normalizes_windows_paths_case_insensitively() {
        assert_eq!(
            normalize_win_path(r"\\?\C:\Users\Alice\.ssh\id_ed25519_backup"),
            r"c:\users\alice\.ssh\id_ed25519_backup"
        );
    }

    #[test]
    fn oplock_monitor_detects_concurrent_read_break_on_temp_file() {
        let mut p = std::env::temp_dir();
        p.push(format!("win_tripwire_oplock_test_{}.tmp", std::process::id()));
        fs::write(&p, b"inert-oplock-probe").unwrap();
        let path_str = p.to_string_lossy().into_owned();
        let norm = normalize_win_path(&path_str);

        let mon = OplockMonitor::start(&[path_str]);
        assert_eq!(mon.active_count(), 1);
        assert!(mon.is_watched(&norm));

        let _reader = fs::File::open(&p).unwrap();
        let mut found = None;
        for _ in 0..20 {
            if let Some(brk) = mon.consume_recent_break(&norm, 2000) {
                found = Some(brk);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(found.is_some(), "expected FSCTL_REQUEST_OPLOCK break on read open");

        drop(_reader);
        drop(mon);
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn oplock_monitor_arms_multiple_files_and_rearms_cleanly_after_drop() {
        let dir = std::env::temp_dir().join(format!("wtw_multi_oplock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut paths = Vec::new();
        for i in 0..12 {
            let p = dir.join(format!("decoy_{i}.dat"));
            fs::write(&p, format!("inert-{i}")).unwrap();
            paths.push(p.to_string_lossy().into_owned());
        }

        let mon1 = OplockMonitor::start(&paths);
        assert_eq!(mon1.active_count(), 12);
        drop(mon1);

        let mon2 = OplockMonitor::start(&paths);
        assert_eq!(mon2.active_count(), 12);
        drop(mon2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recent_breaks_preserves_ack_required_and_enforces_hard_cap() {
        let mut rb = HashMap::new();
        record_recent_break_locked(&mut rb, r"c:\decoy\a.txt", 10_000, true, 0);
        record_recent_break_locked(&mut rb, r"c:\decoy\a.txt", 10_200, false, 0);
        assert!(rb[r"c:\decoy\a.txt"].ack_required);

        for i in 0..320u64 {
            let key = format!(r"c:\decoy\flood_{i}.txt");
            record_recent_break_locked(&mut rb, &key, 10_500 + i, false, 0);
        }
        assert!(rb.len() <= RECENT_BREAKS_MAX);
        assert!(!rb.contains_key(r"c:\decoy\a.txt"));
        assert!(rb.contains_key(r"c:\decoy\flood_319.txt"));
    }

    #[test]
    fn reparse_point_check_rejects_junction_before_acl_or_times() {
        let root = std::env::temp_dir().join(format!("wtw_junction_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let target_dir = root.join("real_target");
        let junction_dir = root.join("junction_trap");
        fs::create_dir_all(&target_dir).unwrap();
        let target_file = target_dir.join("victim.txt");
        fs::write(&target_file, b"keep-safe").unwrap();

        let status = Command::new(r"C:\Windows\System32\cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                &junction_dir.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output()
            .unwrap();
        assert!(status.status.success(), "mklink /J failed in temp dir");

        let through_junction = junction_dir.join("victim.txt");
        assert!(open_pinned_no_reparse_handle(&junction_dir, READ_CONTROL_MASK).is_err());
        assert!(open_pinned_no_reparse_handle(&through_junction, READ_CONTROL_MASK).is_err());
        assert!(apply_sddl_dacl(&through_junction, "D:P(A;;GA;;;SY)").is_err());
        assert!(open_pinned_no_reparse_file(&junction_dir, 0x0100).is_err());

        let _ = fs::remove_dir(&junction_dir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_sddl_dacl_succeeds_with_read_control_and_accepts_verbatim_path() {
        let root = std::env::temp_dir().join(format!("wtw_dacl_verbatim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("DataDir");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("decoy.txt");
        fs::write(&file, b"bait").unwrap();

        // Grant Builtin Users / Authenticated Users read+full to current user cleanly without locking temp removal.
        apply_sddl_dacl(&sub, "D:P(A;OICI;GA;;;AU)").expect("apply_sddl_dacl must succeed with READ_CONTROL | WRITE_DAC");
        set_owner_read_file_dacl(&file, None).ok();

        let verbatim = PathBuf::from(format!(r"\\?\{}", sub.canonicalize().unwrap().to_string_lossy().trim_start_matches(r"\\?\")));
        let fh = open_pinned_no_reparse_handle(&verbatim, READ_CONTROL_MASK)
            .expect("open_pinned_no_reparse_handle must accept \\\\?\\ verbatim path");
        unsafe {
            let _ = CloseHandle(fh);
        }

        // Restore inherited permissive DACL so standard cleanup works cleanly.
        let _ = apply_sddl_dacl(&file, "D:(A;;GA;;;AU)");
        let _ = apply_sddl_dacl(&sub, "D:(A;OICI;GA;;;AU)");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn audit_policy_snapshot_restore_handles_fresh_upgrade_legacy_and_external_change() {
        let root = std::env::temp_dir().join(format!("wtw_audit_snap_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // 1. Fresh install: prior=(false, false) -> enables (true, false), saves snapshot.
        let mut applied: Option<(bool, bool)> = None;
        let snap = snapshot_and_enable_file_system_audit_with(
            &root,
            || Ok(AuditPolicyState { success: false, failure: false }),
            |s, f| {
                applied = Some((s, f));
                Ok(())
            },
        )
        .expect("fresh snapshot");
        assert_eq!(applied, Some((true, false)));
        assert!(!snap.prior_success);
        assert_eq!(snap.source, "captured_on_install");

        // 2. Upgrade: existing snapshot MUST be preserved (prior_success stays false).
        let snap_upg = snapshot_and_enable_file_system_audit_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: false }),
            |_s, _f| panic!("already enabled on upgrade"),
        )
        .expect("upgrade snapshot");
        assert!(!snap_upg.prior_success);
        assert_eq!(snap_upg.source, "preserved_on_upgrade");

        // 3. Uninstall when policy matches applied -> restores (false, false).
        let mut restored: Option<(bool, bool)> = None;
        let outcome = restore_file_system_audit_policy_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: false }),
            |s, f| {
                restored = Some((s, f));
                Ok(())
            },
        )
        .expect("restore");
        assert_eq!(outcome, AuditRestoreOutcome::Restored { success: false, failure: false });
        assert_eq!(restored, Some((false, false)));

        // 4. Legacy install with no snapshot -> SkippedNoSnapshot (never blindly disables).
        let legacy = restore_file_system_audit_policy_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: false }),
            |_s, _f| panic!("must not modify policy without snapshot"),
        )
        .expect("legacy restore");
        assert_eq!(legacy, AuditRestoreOutcome::SkippedNoSnapshot);

        // 5. External admin change after install -> SkippedExternalChange (never overwrites).
        snapshot_and_enable_file_system_audit_with(
            &root,
            || Ok(AuditPolicyState { success: false, failure: false }),
            |_s, _f| Ok(()),
        )
        .expect("re-snapshot");
        let ext = restore_file_system_audit_policy_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: true }),
            |_s, _f| panic!("must not overwrite external GPO/admin change"),
        )
        .expect("external change restore");
        assert!(matches!(ext, AuditRestoreOutcome::SkippedExternalChange { .. }));

        // 6. Prior already enabled -> NoChangeNeeded.
        snapshot_and_enable_file_system_audit_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: true }),
            |_s, _f| Ok(()),
        )
        .expect("already-enabled snapshot");
        let noop = restore_file_system_audit_policy_with(
            &root,
            || Ok(AuditPolicyState { success: true, failure: true }),
            |_s, _f| panic!("must not disable pre-existing auditing"),
        )
        .expect("noop restore");
        assert_eq!(noop, AuditRestoreOutcome::NoChangeNeeded);

        let _ = fs::remove_dir_all(&root);
    }
}
