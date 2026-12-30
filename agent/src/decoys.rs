use crate::response::now_unix_secs;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    SetFileTime, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
};
use windows::Win32::System::RemoteDesktop::{
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
    WTS_CURRENT_SERVER_HANDLE,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const MANIFEST_VERSION: u32 = 1;
const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;
const SECS_PER_DAY: u64 = 86_400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyEntry {
    pub path: String,
    #[serde(default)]
    pub dir_path: Option<String>,
    #[serde(default)]
    pub file_path: Option<String>,
    pub category: String,
    pub created: bool,
    pub top_missing_dir: Option<String>,
    pub owner_sid: Option<String>,
    #[serde(default)]
    pub planted_at_unix: Option<u64>,
    #[serde(default = "default_file_count")]
    pub file_count: u32,
    #[serde(default)]
    pub display_label: Option<String>,
}

pub fn split_dir_and_file(path: &str) -> (String, String) {
    let p = Path::new(path);
    let dir = p
        .parent()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    (dir, path.to_string())
}

fn default_file_count() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize)]
pub struct BaitPreview {
    pub path: String,
    pub filename: String,
    pub category: String,
    pub byte_size: u64,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyManifest {
    pub version: u32,
    #[serde(default)]
    pub user_profile: Option<String>,
    #[serde(default)]
    pub appdata: Option<String>,
    #[serde(default)]
    pub local_appdata: Option<String>,
    pub entries: Vec<DecoyEntry>,
}

#[derive(Debug, Clone)]
pub struct UserPaths {
    pub user_profile: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
}

pub fn is_usable_interactive_user(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    !upper.ends_with('$')
        && upper != "SYSTEM"
        && upper != "LOCAL SERVICE"
        && upper != "NETWORK SERVICE"
        && upper != "DWM-1"
        && upper != "UMFD-0"
        && upper != "UMFD-1"
        && upper != "PUBLIC"
        && upper != "DEFAULT"
        && upper != "DEFAULT USER"
        && upper != "ALL USERS"
}

pub fn query_active_console_username() -> Option<String> {
    let session_id = unsafe { WTSGetActiveConsoleSessionId() };
    if session_id == u32::MAX {
        return None;
    }
    let mut buf = PWSTR::null();
    let mut bytes = 0u32;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSUserName,
            &mut buf,
            &mut bytes,
        )
    };
    if ok.is_err() || buf.is_null() {
        return None;
    }
    let user = unsafe {
        let len = (bytes as usize) / std::mem::size_of::<u16>();
        let slice = std::slice::from_raw_parts(buf.0, len);
        let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let name = String::from_utf16_lossy(&slice[..nul]);
        WTSFreeMemory(buf.0 as *mut _);
        name
    };
    is_usable_interactive_user(&user).then(|| user.trim().to_string())
}

fn is_non_system_profile_dir(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    if lower.contains("\\system32\\config\\") || lower.contains("\\serviceprofiles\\") {
        return false;
    }
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_usable_interactive_user)
}

fn users_root_dir() -> PathBuf {
    let sys_drive = env::var_os("SystemDrive")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:"));
    sys_drive.join("Users")
}

fn query_active_console_profile_dir() -> Option<PathBuf> {
    let user = query_active_console_username()?;
    let cand = users_root_dir().join(&user);
    cand.is_dir().then_some(cand)
}

fn scan_users_dir_fallback() -> Option<PathBuf> {
    if let Ok(rd) = fs::read_dir(users_root_dir()) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() && is_non_system_profile_dir(&p) && p.join("AppData").is_dir() {
                return Some(p);
            }
        }
    }
    None
}

fn resolve_user_profile_dir_with(
    explicit_profile: Option<PathBuf>,
    console_profile: Option<PathBuf>,
    env_profile: Option<PathBuf>,
    scan_fallback: Option<PathBuf>,
) -> Option<PathBuf> {
    // Prefer explicit CLI flag, then the active Session 1 console user (prevents UAC cross-account admin mismatch),
    // then process USERPROFILE, then directory scan.
    explicit_profile
        .or(console_profile)
        .or(env_profile)
        .or(scan_fallback)
}

impl UserPaths {
    pub fn from_env() -> Result<Self, String> {
        Self::from_args_or_env(&[])
    }

    pub fn from_args_or_env(args: &[String]) -> Result<Self, String> {
        let explicit_profile = arg_value(args, "--user-profile").filter(|p| is_non_system_profile_dir(p));
        let console_profile = query_active_console_profile_dir().filter(|p| is_non_system_profile_dir(p));
        let env_profile = env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .filter(|p| is_non_system_profile_dir(p));

        let user_profile = resolve_user_profile_dir_with(
            explicit_profile,
            console_profile,
            env_profile,
            scan_users_dir_fallback(),
        )
        .ok_or_else(|| "Active interactive user profile directory could not be resolved".to_string())?;

        let appdata = resolve_user_sub_dir(args, "--appdata", "APPDATA", &user_profile, "Roaming");
        let local_appdata = resolve_user_sub_dir(args, "--local-appdata", "LOCALAPPDATA", &user_profile, "Local");

        Ok(Self {
            user_profile,
            appdata,
            local_appdata,
        })
    }
}

fn resolve_user_sub_dir(
    args: &[String],
    flag: &str,
    env_key: &str,
    user_profile: &Path,
    appdata_sub: &str,
) -> PathBuf {
    arg_value(args, flag)
        .filter(|p| is_non_system_profile_dir(p) || p.starts_with(user_profile))
        .or_else(|| {
            env::var_os(env_key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| p.starts_with(user_profile))
        })
        .unwrap_or_else(|| user_profile.join("AppData").join(appdata_sub))
}

fn arg_value(args: &[String], flag: &str) -> Option<PathBuf> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            return args.get(i + 1).filter(|v| !v.is_empty()).map(PathBuf::from);
        }
        i += 1;
    }
    None
}

pub fn system_data_dir() -> PathBuf {
    let base = env::var_os("ProgramData")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("win-tripwire")
}

pub fn ensure_protected_data_dir(data_dir: &Path) -> Result<(), String> {
    if !data_dir.exists() {
        fs::create_dir_all(data_dir)
            .map_err(|e| format!("Failed creating data dir {}: {e}", data_dir.display()))?;
    }
    verify_no_reparse_in_chain(data_dir, None)?;
    crate::audit::set_protected_dir_dacl(data_dir)
}

pub fn verify_no_reparse_in_chain(path: &Path, stop_at: Option<&Path>) -> Result<(), String> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Err(format!(
                    "Refusing NTFS reparse point / symlink at {}",
                    p.display()
                ));
            }
        }
        if stop_at.is_some_and(|s| p == s) {
            break;
        }
        cur = p.parent();
    }
    Ok(())
}

fn create_dirs_no_reparse(dir: &Path) -> Result<(), String> {
    let mut acc = PathBuf::new();
    for comp in dir.components() {
        acc.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        if acc.exists() {
            verify_no_reparse_in_chain(&acc, None)?;
        } else {
            fs::create_dir(&acc)
                .map_err(|e| format!("Failed creating directory {}: {e}", acc.display()))?;
            verify_no_reparse_in_chain(&acc, None)?;
        }
    }
    Ok(())
}
pub fn open_no_reparse_create_new(path: &Path) -> Result<File, std::io::Error> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(path)
}

pub fn allowed_decoy_roots(manifest: &DecoyManifest) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    for raw in [&manifest.user_profile, &manifest.appdata, &manifest.local_appdata]
        .into_iter()
        .flatten()
    {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            roots.push(p);
        }
    }
    if roots.is_empty() {
        if let Ok(env_paths) = UserPaths::from_env() {
            roots.push(env_paths.user_profile);
            roots.push(env_paths.appdata);
            roots.push(env_paths.local_appdata);
        }
    }
    roots
}

pub fn validate_managed_decoy_path(path: &Path, allowed_roots: &[PathBuf]) -> Result<(), String> {
    if !path.is_absolute() {
        return Err(format!("Decoy path must be absolute: {}", path.display()));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(format!("Decoy path cannot contain '..': {}", path.display()));
            }
            Component::Prefix(p) => match p.kind() {
                Prefix::UNC(_, _) | Prefix::DeviceNS(_) => {
                    return Err(format!("UNC/device paths are disallowed: {}", path.display()));
                }
                _ => {}
            },
            _ => {}
        }
    }
    verify_no_reparse_in_chain(path, None)?;
    if allowed_roots.is_empty() {
        return Err("No allowed decoy roots configured".to_string());
    }

    let norm_target = crate::audit::normalize_win_path(&path.to_string_lossy());
    let in_root = allowed_roots.iter().any(|root| {
        let nr = crate::audit::normalize_win_path(&root.to_string_lossy());
        !nr.is_empty()
            && (norm_target == nr
                || norm_target
                    .strip_prefix(&nr)
                    .is_some_and(|rest| rest.starts_with('\\')))
    });
    if !in_root {
        return Err(format!(
            "Decoy path {} is outside allowed user roots",
            path.display()
        ));
    }

    // Also verify canonical parent stays inside canonicalized allowed root when parent exists.
    if let Some(parent) = path.parent() {
        if parent.exists() {
            let canon_parent = fs::canonicalize(parent)
                .map_err(|e| format!("Failed canonicalizing {}: {e}", parent.display()))?;
            let canon_norm = crate::audit::normalize_win_path(&canon_parent.to_string_lossy());
            let canon_ok = allowed_roots.iter().any(|root| {
                let nr = crate::audit::canonicalize_win_path(root);
                !nr.is_empty()
                    && (canon_norm == nr
                        || canon_norm
                            .strip_prefix(&nr)
                            .is_some_and(|rest| rest.starts_with('\\')))
            });
            if !canon_ok {
                return Err(format!(
                    "Canonicalized parent {} escapes allowed user roots",
                    canon_parent.display()
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug)]
struct DecoySpec {
    preferred_path: PathBuf,
    fallback_dir: Option<PathBuf>,
    category: &'static str,
    content: Vec<u8>,
}

#[derive(Debug)]
pub struct InitReport {
    pub planted: usize,
    pub skipped_existing: usize,
    pub manifest_path: PathBuf,
}

#[derive(Debug)]
pub struct UninstallReport {
    pub removed_files: usize,
    pub removed_dirs: usize,
    pub skipped_missing: usize,
}

pub fn init_decoys_in_dir(paths: &UserPaths, data_dir: &Path) -> Result<InitReport, String> {
    let manifest_path = data_dir.join("manifest.json");
    init_decoys_with_manifest(paths, &manifest_path)
}

/// Picks the earliest unused Chromium `Profile N` directory (`Profile 15`..`Profile 29`)
/// so stealers enumerating profiles hit exact `Login Data`/`Cookies` traps without touching `Default`.
pub fn select_non_colliding_chromium_profile(
    user_data_dir: &Path,
    existing_created: &HashSet<String>,
) -> PathBuf {
    for idx in 15..30u8 {
        let candidate = user_data_dir.join(format!("Profile {idx}"));
        let prefix = format!("{}\\", candidate.to_string_lossy().to_ascii_lowercase());
        let owned_by_manifest = existing_created.iter().any(|p| p.starts_with(&prefix));
        if !candidate.exists() || owned_by_manifest {
            return candidate;
        }
    }
    user_data_dir.join("Profile 29")
}

/// Picks the lowest non-colliding LevelDB segment filename (`000001.ldb`..`000099.ldb`)
/// preserving the exact `.ldb` naming pattern infostealers glob for.
pub fn select_non_colliding_ldb_path(
    leveldb_dir: &Path,
    preferred_idx: u32,
    existing_created: &HashSet<String>,
) -> PathBuf {
    for offset in 0..100u32 {
        let idx = preferred_idx.saturating_add(offset);
        let candidate = leveldb_dir.join(format!("{idx:06}.ldb"));
        let norm = candidate.to_string_lossy().to_ascii_lowercase();
        if !candidate.exists() || existing_created.contains(&norm) {
            return candidate;
        }
    }
    leveldb_dir.join(format!("{preferred_idx:06}.ldb"))
}

/// Resolves a safe decoy path that preserves the exact infostealer-targeted filename.
/// If `preferred` exists on disk and is not already tracked as a Win-Tripwire-created decoy,
/// relocates into `fallback_dir/<exact_filename>` (or `fallback_dir/vault-N/<exact_filename>`)
/// instead of appending synthetic extensions.
pub fn resolve_non_colliding_exact_decoy(
    preferred: &Path,
    fallback_dir: &Path,
    existing_created: &HashSet<String>,
) -> Option<PathBuf> {
    let pref_norm = preferred.to_string_lossy().to_ascii_lowercase();
    if !preferred.exists() || existing_created.contains(&pref_norm) {
        return Some(preferred.to_path_buf());
    }
    let file_name = preferred.file_name()?;
    let direct_fallback = fallback_dir.join(file_name);
    let direct_norm = direct_fallback.to_string_lossy().to_ascii_lowercase();
    if !direct_fallback.exists() || existing_created.contains(&direct_norm) {
        return Some(direct_fallback);
    }
    for idx in 1..10u8 {
        let candidate = fallback_dir.join(format!("vault-{idx}")).join(file_name);
        let norm = candidate.to_string_lossy().to_ascii_lowercase();
        if !candidate.exists() || existing_created.contains(&norm) {
            return Some(candidate);
        }
    }
    None
}

pub fn init_decoys_with_manifest(paths: &UserPaths, manifest_path: &Path) -> Result<InitReport, String> {
    let mut manifest = load_or_empty_manifest(manifest_path)?;
    // Never retain, replant, or attach SACLs to pre-existing non-decoy user files.
    manifest.entries.retain(|e| e.created);
    let existing_created: HashSet<String> = manifest
        .entries
        .iter()
        .filter(|e| e.created)
        .map(|e| e.path.to_ascii_lowercase())
        .collect();
    manifest.user_profile = Some(paths.user_profile.to_string_lossy().into_owned());
    manifest.appdata = Some(paths.appdata.to_string_lossy().into_owned());
    manifest.local_appdata = Some(paths.local_appdata.to_string_lossy().into_owned());

    let user_sid_guard = TokenUserSid::current()?;
    let owner_sid_str = user_sid_guard
        .sid_string()
        .filter(|s| s.starts_with("S-1-5-21-"))
        .or_else(|| {
            query_path_owner_sid_string(&paths.user_profile)
                .filter(|s| s.starts_with("S-1-5-21-"))
        })
        .or_else(|| user_sid_guard.sid_string())
        .or_else(|| query_path_owner_sid_string(&paths.user_profile));

    let specs = build_decoy_specs(paths, &existing_created);
    let now_ticks = current_filetime_ticks();

    let mut planted = 0usize;
    let mut skipped_existing = 0usize;

    for (idx, spec) in specs.into_iter().enumerate() {
        let target = match spec.fallback_dir.as_deref() {
            Some(fb) => {
                let Some(resolved) = resolve_non_colliding_exact_decoy(
                    &spec.preferred_path,
                    fb,
                    &existing_created,
                ) else {
                    skipped_existing += 1;
                    continue;
                };
                resolved
            }
            None => {
                let pref_norm = spec.preferred_path.to_string_lossy().to_ascii_lowercase();
                if spec.preferred_path.exists() && !existing_created.contains(&pref_norm) {
                    skipped_existing += 1;
                    continue;
                }
                spec.preferred_path
            }
        };
        let target_str = target.to_string_lossy().into_owned();
        if target.exists() {
            verify_no_reparse_in_chain(&target, None)?;
            let (dir_path, file_path) = split_dir_and_file(&target_str);
            if let Some(existing) = manifest
                .entries
                .iter_mut()
                .find(|e| e.created && e.path.eq_ignore_ascii_case(&target_str))
            {
                if existing.dir_path.is_none() {
                    existing.dir_path = Some(dir_path);
                }
                if existing.file_path.is_none() {
                    existing.file_path = Some(file_path);
                }
                if existing.owner_sid.is_none()
                    || existing.owner_sid.as_deref() == Some("S-1-5-32-544")
                {
                    existing.owner_sid = owner_sid_str.clone();
                }
                if existing.display_label.is_none() {
                    existing.display_label = Some(default_display_label(spec.category).to_string());
                }
            }
            skipped_existing += 1;
            continue;
        }
        verify_no_reparse_in_chain(&target, None)?;

        let parent = target
            .parent()
            .ok_or_else(|| format!("Invalid decoy path without parent: {}", target.display()))?;
        let top_missing = find_top_missing_dir(parent);
        if let Some(ref top) = top_missing {
            create_dirs_no_reparse(parent)?;
            apply_ownership_and_times_for_tree_sid(
                top,
                parent,
                owner_sid_str.as_deref(),
                user_sid_guard.as_psid(),
                now_ticks,
                idx as u64,
            )?;
        }

        let file = match open_no_reparse_create_new(&target) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Race with an external file write: never overwrite or claim non-decoy user files.
                skipped_existing += 1;
                continue;
            }
            Err(e) => {
                return Err(format!(
                    "Failed creating decoy file {}: {e}",
                    target.display()
                ));
            }
        };

        let write_res = (|| -> Result<(), String> {
            let mut writer = file;
            writer
                .write_all(&spec.content)
                .and_then(|_| writer.sync_all())
                .map_err(|e| format!("Failed writing decoy {}: {e}", target.display()))?;

            if let Some(ref sid_s) = owner_sid_str {
                let _ = apply_sid_string_owner(&target, Some(sid_s))
                    .or_else(|_| set_owner_to_sid(&target, user_sid_guard.as_psid()));
            } else {
                set_owner_to_sid(&target, user_sid_guard.as_psid())?;
            }
            let (ctime, mtime, atime) = historical_filetimes(now_ticks, idx as u64);
            set_handle_times(&writer, ctime, atime, mtime)
                .map_err(|e| format!("Failed setting FileTime on {}: {e}", target.display()))?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&target);
            if let Some(ref top) = top_missing {
                remove_empty_dirs_up_to(parent, top);
            }
            return Err(err);
        }

        let target_str = target.to_string_lossy().into_owned();
        let (dir_path, file_path) = split_dir_and_file(&target_str);
        if !manifest.entries.iter().any(|e| e.path.eq_ignore_ascii_case(&target_str)) {
            manifest.entries.push(DecoyEntry {
                path: target_str,
                dir_path: Some(dir_path),
                file_path: Some(file_path),
                category: spec.category.to_string(),
                created: true,
                top_missing_dir: top_missing.map(|p| p.to_string_lossy().into_owned()),
                owner_sid: owner_sid_str.clone(),
                planted_at_unix: Some(now_unix_secs()),
                file_count: 1,
                display_label: Some(default_display_label(spec.category).to_string()),
            });
        }
        planted += 1;
    }

    save_manifest(manifest_path, &manifest)?;

    Ok(InitReport {
        planted,
        skipped_existing,
        manifest_path: manifest_path.to_path_buf(),
    })
}

pub fn uninstall_decoys_in_dir(data_dir: &Path) -> Result<UninstallReport, String> {
    let manifest_path = data_dir.join("manifest.json");
    uninstall_decoys_from_manifest(&manifest_path)
}

fn uninstall_decoys_from_manifest(manifest_path: &Path) -> Result<UninstallReport, String> {
    if !manifest_path.exists() {
        return Ok(UninstallReport {
            removed_files: 0,
            removed_dirs: 0,
            skipped_missing: 0,
        });
    }

    let manifest = read_manifest_file(manifest_path)?;
    let allowed_roots = allowed_decoy_roots(&manifest);

    let mut removed_files = 0usize;
    let mut removed_dirs = 0usize;
    let mut skipped_missing = 0usize;

    for entry in &manifest.entries {
        if !entry.created {
            continue;
        }
        let file_path = PathBuf::from(&entry.path);
        validate_managed_decoy_path(&file_path, &allowed_roots)?;
        if file_path.exists() {
            match fs::remove_file(&file_path) {
                Ok(()) => removed_files += 1,
                Err(e) if e.raw_os_error() == Some(32) || e.kind() == std::io::ErrorKind::NotFound => {
                    skipped_missing += 1;
                }
                Err(e) => {
                    return Err(format!("Failed removing decoy {}: {e}", file_path.display()));
                }
            }
        } else {
            skipped_missing += 1;
        }
    }

    // Remove newly created directories after all planted files are gone, deepest-first.
    for entry in manifest.entries.iter().rev() {
        if !entry.created {
            continue;
        }
        let file_path = PathBuf::from(&entry.path);
        if let (Some(parent), Some(top_str)) = (file_path.parent(), entry.top_missing_dir.as_deref())
        {
            if verify_no_reparse_in_chain(parent, Some(Path::new(top_str))).is_ok() {
                removed_dirs += remove_empty_dirs_up_to(parent, Path::new(top_str));
            }
        }
    }

    if let Err(e) = fs::remove_file(manifest_path) {
        return Err(format!("Failed removing {}: {e}", manifest_path.display()));
    }
    if let Some(state_dir) = manifest_path.parent() {
        let _ = fs::remove_dir(state_dir);
    }

    Ok(UninstallReport {
        removed_files,
        removed_dirs,
        skipped_missing,
    })
}

fn read_manifest_file(manifest_path: &Path) -> Result<DecoyManifest, String> {
    let raw = fs::read_to_string(manifest_path)
        .map_err(|e| format!("Failed reading {}: {e}", manifest_path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed parsing {}: {e}", manifest_path.display()))
}

pub fn load_manifest_from_dir(data_dir: &Path) -> Result<Option<DecoyManifest>, String> {
    let manifest_path = data_dir.join("manifest.json");
    if !manifest_path.exists() {
        return Ok(None);
    }
    read_manifest_file(&manifest_path).map(Some)
}

fn validate_custom_bait_name(name: &str) -> Result<&str, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err("Bait filename must be 1-64 characters".to_string());
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err("Invalid bait filename".to_string());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("Bait filename may only contain ASCII letters, digits, '.', '_', '-'".into());
    }
    Ok(trimmed)
}

fn apply_sid_string_owner(path: &Path, sid_str: Option<&str>) -> Result<(), String> {
    let Some(s) = sid_str else {
        return Ok(());
    };
    // Setting NTFS owner to another user's SID from LocalSystem requires SeRestorePrivilege.
    crate::audit::enable_restore_privilege()?;
    let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
    let mut psid = PSID::default();
    unsafe {
        ConvertStringSidToSidW(PCWSTR(wide.as_ptr()), &mut psid)
            .map_err(|e| format!("ConvertStringSidToSidW failed: {e}"))?;
    }
    let res = set_owner_to_sid(path, psid);
    unsafe {
        let _ = LocalFree(HLOCAL(psid.0));
    }
    res
}

fn write_custom_bait_file(
    target: &Path,
    content: &[u8],
    owner_sid: Option<&str>,
    seed: u64,
) -> Result<(), String> {
    verify_no_reparse_in_chain(target, None)?;
    let mut file = open_no_reparse_create_new(target)
        .map_err(|e| format!("Failed creating {}: {e}", target.display()))?;
    file.write_all(content)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Failed writing {}: {e}", target.display()))?;
    apply_sid_string_owner(target, owner_sid)?;
    let (ctime, mtime, atime) = historical_filetimes(current_filetime_ticks(), seed);
    set_handle_times(&file, ctime, atime, mtime)
        .map_err(|e| format!("Failed setting FileTime on {}: {e}", target.display()))
}

pub fn add_custom_bait(data_dir: &Path, filename: &str) -> Result<DecoyEntry, String> {
    let clean_name = validate_custom_bait_name(filename)?;
    let manifest_path = data_dir.join("manifest.json");
    let mut manifest = load_or_empty_manifest(&manifest_path)?;
    let allowed_roots = allowed_decoy_roots(&manifest);

    let docs_dir = manifest
        .user_profile
        .as_deref()
        .map(|u| PathBuf::from(u).join("Documents"))
        .or_else(|| {
            manifest
                .entries
                .iter()
                .find(|e| e.category == "env-secrets" || e.category == "wallet-notes")
                .and_then(|e| Path::new(&e.path).parent().map(Path::to_path_buf))
        })
        .or_else(|| UserPaths::from_env().ok().map(|p| p.user_profile.join("Documents")))
        .ok_or_else(|| "Cannot resolve user Documents folder from manifest.json".to_string())?;
    let owner_sid = manifest.entries.iter().find_map(|e| e.owner_sid.clone());
    let target = docs_dir.join(clean_name);
    validate_managed_decoy_path(&target, &allowed_roots)?;

    if target.exists() {
        return Err(format!("Refusing to overwrite existing file: {}", target.display()));
    }
    let top_missing = find_top_missing_dir(&docs_dir);
    let now_ticks = current_filetime_ticks();
    if let Some(ref top) = top_missing {
        fs::create_dir_all(&docs_dir)
            .map_err(|e| format!("Failed creating {}: {e}", docs_dir.display()))?;
        let user_sid_guard = TokenUserSid::current()?;
        apply_ownership_and_times_for_tree_sid(
            top,
            &docs_dir,
            owner_sid.as_deref(),
            user_sid_guard.as_psid(),
            now_ticks,
            manifest.entries.len() as u64 + 7,
        )?;
    }

    let content = build_synthetic_wallet_note();
    if let Err(e) = write_custom_bait_file(
        &target,
        &content,
        owner_sid.as_deref(),
        manifest.entries.len() as u64 + 7,
    ) {
        let _ = fs::remove_file(&target);
        if let Some(ref top) = top_missing {
            remove_empty_dirs_up_to(&docs_dir, top);
        }
        return Err(e);
    }

    let target_str = target.to_string_lossy().into_owned();
    let (dir_path, file_path) = split_dir_and_file(&target_str);
    let entry = DecoyEntry {
        path: target_str,
        dir_path: Some(dir_path),
        file_path: Some(file_path),
        category: "custom-bait".to_string(),
        created: true,
        top_missing_dir: top_missing.map(|p| p.to_string_lossy().into_owned()),
        owner_sid,
        planted_at_unix: Some(now_unix_secs()),
        file_count: 1,
        display_label: Some(clean_name.to_string()),
    };
    manifest.entries.push(entry.clone());
    save_manifest(&manifest_path, &manifest)?;
    Ok(entry)
}

fn load_validated_decoy_entry(
    data_dir: &Path,
    target_path: &str,
) -> Result<(DecoyManifest, usize), String> {
    let manifest = load_manifest_from_dir(data_dir)?
        .ok_or_else(|| "manifest.json not found".to_string())?;
    let allowed_roots = allowed_decoy_roots(&manifest);
    let idx = manifest
        .entries
        .iter()
        .position(|e| e.created && e.path.eq_ignore_ascii_case(target_path))
        .ok_or_else(|| format!("Decoy not found or not managed by Win-Tripwire: {target_path}"))?;
    validate_managed_decoy_path(Path::new(&manifest.entries[idx].path), &allowed_roots)?;
    Ok((manifest, idx))
}

pub fn replant_bait(data_dir: &Path, target_path: &str) -> Result<DecoyEntry, String> {
    let (manifest, idx) = load_validated_decoy_entry(data_dir, target_path)?;
    let entry = manifest.entries[idx].clone();

    let target = Path::new(&entry.path);
    if !target.exists() {
        if let Some(parent) = target.parent() {
            let top_missing = find_top_missing_dir(parent);
            if let Some(ref top) = top_missing {
                create_dirs_no_reparse(parent)?;
                let user_sid_guard = TokenUserSid::current()?;
                apply_ownership_and_times_for_tree_sid(
                    top,
                    parent,
                    entry.owner_sid.as_deref(),
                    user_sid_guard.as_psid(),
                    current_filetime_ticks(),
                    19,
                )?;
            }
        }
        let payload = if entry.category.starts_with("browser-") {
            build_sqlite_header_payload("logins")
        } else {
            build_synthetic_wallet_note()
        };
        write_custom_bait_file(target, &payload, entry.owner_sid.as_deref(), 19)?;
    }
    Ok(entry)
}

pub fn remove_bait(data_dir: &Path, target_path: &str) -> Result<(), String> {
    let manifest_path = data_dir.join("manifest.json");
    let mut manifest = load_manifest_from_dir(data_dir)?
        .ok_or_else(|| "manifest.json not found".to_string())?;
    let allowed_roots = allowed_decoy_roots(&manifest);
    let idx = manifest
        .entries
        .iter()
        .position(|e| e.created && e.path.eq_ignore_ascii_case(target_path))
        .ok_or_else(|| format!("Decoy not found in manifest: {target_path}"))?;

    let file_path = PathBuf::from(&manifest.entries[idx].path);
    validate_managed_decoy_path(&file_path, &allowed_roots)?;

    let entry = manifest.entries.remove(idx);
    if file_path.exists() {
        let fh = crate::audit::open_pinned_no_reparse_handle(&file_path, 0x0002_0000)?;
        unsafe {
            let _ = CloseHandle(fh);
        }
        fs::remove_file(&file_path)
            .map_err(|e| format!("Failed removing {}: {e}", file_path.display()))?;
    }
    if let (Some(parent), Some(top_str)) = (file_path.parent(), entry.top_missing_dir.as_deref()) {
        if verify_no_reparse_in_chain(parent, Some(Path::new(top_str))).is_ok() {
            let _ = remove_empty_dirs_up_to(parent, Path::new(top_str));
        }
    }
    save_manifest(&manifest_path, &manifest)
}

pub fn preview_bait_content(data_dir: &Path, target_path: &str) -> Result<BaitPreview, String> {
    use std::io::Read;
    let (manifest, idx) = load_validated_decoy_entry(data_dir, target_path)?;
    let entry = manifest.entries[idx].clone();

    let target = Path::new(&entry.path);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(target)
        .map_err(|e| format!("Failed opening {}: {e}", target.display()))?;
    let byte_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let mut buf = Vec::with_capacity(4096);
    file.take(4096)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed reading {}: {e}", target.display()))?;

    let content = match String::from_utf8(buf.clone()) {
        Ok(text) => text,
        Err(_) => format_binary_preview(&buf),
    };
    let filename = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| entry.path.clone());

    Ok(BaitPreview {
        path: entry.path,
        filename,
        category: entry.category,
        byte_size,
        content,
    })
}

pub fn rotate_decoy_names(data_dir: &Path) -> Result<Vec<DecoyEntry>, String> {
    let manifest_path = data_dir.join("manifest.json");
    let mut manifest = load_manifest_from_dir(data_dir)?
        .ok_or_else(|| "manifest.json not found".to_string())?;
    let allowed_roots = allowed_decoy_roots(&manifest);
    let now_ticks = current_filetime_ticks();

    let mut rotated = Vec::new();
    for (idx, entry) in manifest.entries.iter_mut().enumerate() {
        if !entry.created {
            continue;
        }
        let next_name = match entry.category.as_str() {
            "env-secrets" => toggle_name(entry.path.as_str(), ".env.backup", ".env.prod.backup"),
            "wallet-notes" => toggle_name(
                entry.path.as_str(),
                "wallet-recovery-backup.txt",
                "cold-vault-recovery-2024.txt",
            ),
            "ssh-key" => toggle_name(entry.path.as_str(), "id_ed25519", "id_ed25519_prod")
                .or_else(|| toggle_name(entry.path.as_str(), "id_ed25519_backup", "id_ed25519_prod")),
            "cloud-creds" => toggle_name(entry.path.as_str(), "credentials", "credentials_archive")
                .or_else(|| toggle_name(entry.path.as_str(), "credentials_backup", "credentials_archive")),
            _ => None,
        };
        let Some(new_filename) = next_name else {
            continue;
        };
        let old_path = PathBuf::from(&entry.path);
        let Some(parent) = old_path.parent() else {
            continue;
        };
        let new_path = parent.join(new_filename);
        if new_path.exists()
            || validate_managed_decoy_path(&old_path, &allowed_roots).is_err()
            || validate_managed_decoy_path(&new_path, &allowed_roots).is_err()
        {
            continue;
        }
        if old_path.exists() && fs::rename(&old_path, &new_path).is_ok() {
            let (ctime, mtime, atime) = historical_filetimes(now_ticks, idx as u64 + 3);
            if let Ok(f) = OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
                .open(&new_path)
            {
                let _ = set_handle_times(&f, ctime, atime, mtime);
            }
            entry.path = new_path.to_string_lossy().into_owned();
            rotated.push(entry.clone());
        }
    }

    save_manifest(&manifest_path, &manifest)?;
    Ok(rotated)
}

fn toggle_name(full_path: &str, a: &str, b: &str) -> Option<&'static str> {
    let fname = Path::new(full_path).file_name()?.to_str()?;
    if fname.eq_ignore_ascii_case(a) {
        Some(match b {
            ".env.prod.backup" => ".env.prod.backup",
            "cold-vault-recovery-2024.txt" => "cold-vault-recovery-2024.txt",
            "id_ed25519_prod" => "id_ed25519_prod",
            "credentials_archive" => "credentials_archive",
            _ => return None,
        })
    } else if fname.eq_ignore_ascii_case(b) {
        Some(match a {
            ".env.backup" => ".env.backup",
            "wallet-recovery-backup.txt" => "wallet-recovery-backup.txt",
            "id_ed25519" => "id_ed25519",
            "id_ed25519_backup" => "id_ed25519_backup",
            "credentials" => "credentials",
            "credentials_backup" => "credentials_backup",
            _ => return None,
        })
    } else {
        None
    }
}

fn format_binary_preview(bytes: &[u8]) -> String {
    let ascii: String = bytes
        .iter()
        .take(256)
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
        .collect();
    let hex: String = bytes
        .iter()
        .take(64)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("Binary header ({} bytes read):\nASCII: {ascii}\nHEX:   {hex}", bytes.len())
}

pub fn default_display_label(category: &str) -> &'static str {
    match category {
        "browser-chrome" => "Chrome profile",
        "browser-edge" => "Edge profile",
        "browser-brave" => "Brave profile",
        "browser-opera" => "Opera profile",
        "browser-vivaldi" => "Vivaldi profile",
        "browser-yandex" => "Yandex profile",
        "wallet-metamask" => "MetaMask vault",
        "ftp-filezilla" => "FileZilla servers",
        "git-creds" => "Git credentials",
        "keepass-db" => "KeePass vault",
        "backup-codes" => "2FA backup codes",
        "desktop-passwords" => "Desktop passwords",
        "discord-token" => "Discord token",
        "steam-session" => "Steam session",
        "epic-session" => "Epic Games",
        "social-passwords" => "Social logins",
        "telegram-session" => "Telegram tdata",
        "roblox-cookie" => "Roblox session",
        "ssh-key" => "SSH private key",
        "cloud-creds" => "AWS credentials",
        "env-secrets" => "Production .env",
        "wallet-notes" => "Wallet recovery",
        "wallet-exodus" => "Exodus wallet",
        "wallet-electrum" => "Electrum wallet",
        "wallet-atomic" => "Atomic wallet",
        _ => "Custom bait",
    }
}

fn load_or_empty_manifest(path: &Path) -> Result<DecoyManifest, String> {
    if !path.exists() {
        return Ok(DecoyManifest {
            version: MANIFEST_VERSION,
            user_profile: None,
            appdata: None,
            local_appdata: None,
            entries: Vec::new(),
        });
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("Failed parsing {}: {e}", path.display()))
}

fn save_manifest(path: &Path, manifest: &DecoyManifest) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating state dir {}: {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(manifest)
        .map_err(|e| format!("Failed serializing manifest: {e}"))?;
    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, json.as_bytes())
        .map_err(|e| format!("Failed writing {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed committing {}: {e}", path.display()))?;
    Ok(())
}

fn find_top_missing_dir(target_dir: &Path) -> Option<PathBuf> {
    if target_dir.exists() {
        return None;
    }
    let mut cur = target_dir.to_path_buf();
    while let Some(parent) = cur.parent() {
        if parent.exists() {
            return Some(cur);
        }
        cur = parent.to_path_buf();
    }
    Some(cur)
}

fn remove_empty_dirs_up_to(leaf_dir: &Path, top_missing_dir: &Path) -> usize {
    let mut removed = 0usize;
    let mut cur = leaf_dir.to_path_buf();
    loop {
        if fs::remove_dir(&cur).is_ok() {
            removed += 1;
        } else {
            break;
        }
        if cur == top_missing_dir {
            break;
        }
        match cur.parent() {
            Some(p) => cur = p.to_path_buf(),
            None => break,
        }
    }
    removed
}

fn apply_ownership_and_times_for_tree_sid(
    top: &Path,
    leaf: &Path,
    owner_sid_str: Option<&str>,
    fallback_sid: PSID,
    now_ticks: u64,
    seed: u64,
) -> Result<(), String> {
    let mut dirs = Vec::new();
    let mut cur = leaf.to_path_buf();
    loop {
        dirs.push(cur.clone());
        if cur == top {
            break;
        }
        match cur.parent() {
            Some(p) => cur = p.to_path_buf(),
            None => break,
        }
    }
    // Apply from shallowest to deepest so parent mtimes aren't perturbed by child creation afterward.
    dirs.reverse();
    for (offset, dir) in dirs.iter().enumerate() {
        if let Some(sid_s) = owner_sid_str {
            let _ = apply_sid_string_owner(dir, Some(sid_s))
                .or_else(|_| set_owner_to_sid(dir, fallback_sid));
        } else {
            set_owner_to_sid(dir, fallback_sid)?;
        }
        let (ctime, mtime, atime) = historical_filetimes(now_ticks, seed + 100 + offset as u64);
        if let Ok(handle) = open_dir_for_times(dir) {
            let _ = set_handle_times(&handle, ctime, atime, mtime);
        }
    }
    Ok(())
}

pub(crate) fn query_path_owner_sid_string(path: &Path) -> Option<String> {
    const READ_CONTROL_MASK: u32 = 0x0002_0000;
    let fh = crate::audit::open_pinned_no_reparse_handle(path, READ_CONTROL_MASK).ok()?;
    let mut owner_psid = PSID::default();
    let mut psd = PSECURITY_DESCRIPTOR::default();
    let err = unsafe {
        GetSecurityInfo(
            fh,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner_psid),
            None,
            None,
            None,
            Some(&mut psd),
        )
    };
    unsafe {
        let _ = CloseHandle(fh);
    }
    if err.0 != 0 || owner_psid.0.is_null() {
        if !psd.0.is_null() {
            unsafe {
                let _ = LocalFree(HLOCAL(psd.0));
            }
        }
        return None;
    }
    let mut wide_ptr = PWSTR::null();
    let ok = unsafe { ConvertSidToStringSidW(owner_psid, &mut wide_ptr) };
    let sid_str = if ok.is_ok() && !wide_ptr.is_null() {
        let s = unsafe { wide_ptr.to_string().ok() };
        unsafe {
            let _ = LocalFree(HLOCAL(wide_ptr.0.cast()));
        }
        s
    } else {
        None
    };
    if !psd.0.is_null() {
        unsafe {
            let _ = LocalFree(HLOCAL(psd.0));
        }
    }
    sid_str
}

fn open_dir_for_times(dir: &Path) -> Result<File, String> {
    crate::audit::open_pinned_no_reparse_file(dir, FILE_WRITE_ATTRIBUTES.0)
}

fn current_filetime_ticks() -> u64 {
    unsafe {
        let ft = GetSystemTimeAsFileTime();
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }
}

fn ticks_to_filetime(ticks: u64) -> FILETIME {
    FILETIME {
        dwLowDateTime: (ticks & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    }
}

fn historical_filetimes(now_ticks: u64, seed: u64) -> (FILETIME, FILETIME, FILETIME) {
    let jitter_secs = (seed % 37) * 3_733 + 1_117;
    let creation_ticks = now_ticks.saturating_sub((412 * SECS_PER_DAY + jitter_secs) * FILETIME_TICKS_PER_SEC);
    let write_ticks = now_ticks.saturating_sub((197 * SECS_PER_DAY + jitter_secs / 2) * FILETIME_TICKS_PER_SEC);
    let access_ticks = now_ticks.saturating_sub((43 * SECS_PER_DAY + (seed % 19) * 911) * FILETIME_TICKS_PER_SEC);
    (
        ticks_to_filetime(creation_ticks),
        ticks_to_filetime(write_ticks),
        ticks_to_filetime(access_ticks),
    )
}

fn set_handle_times(
    file: &File,
    creation: FILETIME,
    last_access: FILETIME,
    last_write: FILETIME,
) -> Result<(), String> {
    let handle = HANDLE(file.as_raw_handle());
    unsafe {
        SetFileTime(
            handle,
            Some(&creation),
            Some(&last_access),
            Some(&last_write),
        )
        .map_err(|e| format!("SetFileTime failed: {e}"))
    }
}

fn set_owner_to_sid(path: &Path, sid: PSID) -> Result<(), String> {
    crate::audit::set_owner_to_sid_pinned(path, sid)
}

struct TokenUserSid {
    buffer: Vec<u64>,
}

impl TokenUserSid {
    fn current() -> Result<Self, String> {
        const _: () = assert!(std::mem::align_of::<TOKEN_USER>() <= std::mem::align_of::<u64>());
        let mut token = HANDLE::default();
        unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
                .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
        }
        let mut needed = 0u32;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            unsafe {
                let _ = CloseHandle(token);
            }
            return Err("GetTokenInformation returned zero size for TokenUser".to_string());
        }
        let word_len = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut buffer = vec![0u64; word_len];
        let byte_cap = (word_len * std::mem::size_of::<u64>()) as u32;
        let res = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(buffer.as_mut_ptr().cast()),
                byte_cap,
                &mut needed,
            )
        };
        unsafe {
            let _ = CloseHandle(token);
        }
        res.map_err(|e| format!("GetTokenInformation(TokenUser) failed: {e}"))?;
        Ok(Self { buffer })
    }

    fn as_psid(&self) -> PSID {
        let tu = unsafe { &*(self.buffer.as_ptr().cast::<TOKEN_USER>()) };
        tu.User.Sid
    }

    fn sid_string(&self) -> Option<String> {
        let mut wide_ptr = PWSTR::null();
        let ok = unsafe { ConvertSidToStringSidW(self.as_psid(), &mut wide_ptr) };
        if ok.is_err() || wide_ptr.is_null() {
            return None;
        }
        let s = unsafe { wide_ptr.to_string().ok() };
        unsafe {
            let _ = LocalFree(HLOCAL(wide_ptr.0.cast()));
        }
        s
    }
}

fn dir_owned_by_tripwire(dir: &Path, existing_created: &HashSet<String>) -> bool {
    let prefix = format!("{}\\", dir.to_string_lossy().to_ascii_lowercase());
    existing_created.iter().any(|p| p.starts_with(&prefix))
}

fn is_unoccupied_app_dir(dir: &Path, existing_created: &HashSet<String>) -> bool {
    !dir.exists() || dir_owned_by_tripwire(dir, existing_created)
}

fn build_decoy_specs(paths: &UserPaths, existing_created: &HashSet<String>) -> Vec<DecoySpec> {
    let docs = paths.user_profile.join("Documents");
    let docs_vault = docs.join("OpsBackupVault");
    let mut specs = Vec::with_capacity(32);

    // 1. Installed Chromium browsers: unused high-index Profile 15..29 (zero collision with real user profiles)
    let chrome_user_data = paths.local_appdata.join("Google").join("Chrome").join("User Data");
    let chrome_profile = select_non_colliding_chromium_profile(&chrome_user_data, existing_created);
    specs.push(DecoySpec {
        preferred_path: chrome_profile.join("Login Data"),
        fallback_dir: None,
        category: "browser-chrome",
        content: build_sqlite_header_payload("logins"),
    });
    specs.push(DecoySpec {
        preferred_path: chrome_profile.join("Web Data"),
        fallback_dir: None,
        category: "browser-chrome",
        content: build_sqlite_header_payload("autofill"),
    });
    specs.push(DecoySpec {
        preferred_path: chrome_profile.join("Network").join("Cookies"),
        fallback_dir: None,
        category: "browser-chrome",
        content: build_sqlite_header_payload("cookies"),
    });
    if is_unoccupied_app_dir(&chrome_user_data, existing_created) {
        specs.push(DecoySpec {
            preferred_path: chrome_user_data.join("Local State"),
            fallback_dir: None,
            category: "browser-chrome",
            content: build_synthetic_local_state(),
        });
    }

    let edge_user_data = paths.local_appdata.join("Microsoft").join("Edge").join("User Data");
    let edge_profile = select_non_colliding_chromium_profile(&edge_user_data, existing_created);
    specs.push(DecoySpec {
        preferred_path: edge_profile.join("Login Data"),
        fallback_dir: None,
        category: "browser-edge",
        content: build_sqlite_header_payload("logins"),
    });
    specs.push(DecoySpec {
        preferred_path: edge_profile.join("Web Data"),
        fallback_dir: None,
        category: "browser-edge",
        content: build_sqlite_header_payload("autofill"),
    });
    specs.push(DecoySpec {
        preferred_path: edge_profile.join("Network").join("Cookies"),
        fallback_dir: None,
        category: "browser-edge",
        content: build_sqlite_header_payload("cookies"),
    });

    let brave_user_data = paths
        .local_appdata
        .join("BraveSoftware")
        .join("Brave-Browser")
        .join("User Data");
    let brave_profile = select_non_colliding_chromium_profile(&brave_user_data, existing_created);
    specs.push(DecoySpec {
        preferred_path: brave_profile.join("Login Data"),
        fallback_dir: None,
        category: "browser-brave",
        content: build_sqlite_header_payload("logins"),
    });
    specs.push(DecoySpec {
        preferred_path: brave_profile.join("Network").join("Cookies"),
        fallback_dir: None,
        category: "browser-brave",
        content: build_sqlite_header_payload("cookies"),
    });

    // 2. Uninstalled browsers & MetaMask extension at EXACT real stealer paths
    let opera_dir = paths.appdata.join("Opera Software").join("Opera Stable");
    if is_unoccupied_app_dir(&opera_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: opera_dir.join("Local State"),
            fallback_dir: None,
            category: "browser-opera",
            content: build_synthetic_local_state(),
        });
        specs.push(DecoySpec {
            preferred_path: opera_dir.join("Default").join("Login Data"),
            fallback_dir: None,
            category: "browser-opera",
            content: build_sqlite_header_payload("logins"),
        });
        specs.push(DecoySpec {
            preferred_path: opera_dir.join("Default").join("Network").join("Cookies"),
            fallback_dir: None,
            category: "browser-opera",
            content: build_sqlite_header_payload("cookies"),
        });
    }

    let vivaldi_dir = paths.local_appdata.join("Vivaldi").join("User Data");
    if is_unoccupied_app_dir(&vivaldi_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: vivaldi_dir.join("Local State"),
            fallback_dir: None,
            category: "browser-vivaldi",
            content: build_synthetic_local_state(),
        });
        specs.push(DecoySpec {
            preferred_path: vivaldi_dir.join("Default").join("Login Data"),
            fallback_dir: None,
            category: "browser-vivaldi",
            content: build_sqlite_header_payload("logins"),
        });
        specs.push(DecoySpec {
            preferred_path: vivaldi_dir
                .join("Default")
                .join("Local Extension Settings")
                .join("nkbihfbeogaeaoehlefnkodbefgpgknn")
                .join("000047.log"),
            fallback_dir: None,
            category: "wallet-metamask",
            content: build_synthetic_atomic_ldb(),
        });
    }

    let yandex_dir = paths
        .local_appdata
        .join("Yandex")
        .join("YandexBrowser")
        .join("User Data");
    if is_unoccupied_app_dir(&yandex_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: yandex_dir.join("Default").join("Ya Passman Data"),
            fallback_dir: None,
            category: "browser-yandex",
            content: build_sqlite_header_payload("logins"),
        });
    }

    // 3. Crypto wallets & apps at EXACT real stealer paths (skipped automatically if app/folder already exists)
    let exodus_dir = paths.appdata.join("Exodus");
    if is_unoccupied_app_dir(&exodus_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: exodus_dir.join("exodus.wallet").join("seed.seco"),
            fallback_dir: None,
            category: "wallet-exodus",
            content: build_synthetic_seco_decoy(),
        });
        specs.push(DecoySpec {
            preferred_path: exodus_dir.join("exodus.wallet").join("passphrase.json"),
            fallback_dir: None,
            category: "wallet-exodus",
            content: b"{\"passphrase\":\"canary-inert-exodus-vault\",\"status\":\"INERT_HONEYPOT\"}\n".to_vec(),
        });
    }

    let electrum_dir = paths.appdata.join("Electrum");
    if is_unoccupied_app_dir(&electrum_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: electrum_dir.join("wallets").join("default_wallet"),
            fallback_dir: None,
            category: "wallet-electrum",
            content: build_synthetic_electrum_decoy(),
        });
    }

    let atomic_dir = paths.appdata.join("atomic");
    if is_unoccupied_app_dir(&atomic_dir, existing_created) {
        let atomic_ldb = select_non_colliding_ldb_path(
            &atomic_dir.join("Local Storage").join("leveldb"),
            63,
            existing_created,
        );
        specs.push(DecoySpec {
            preferred_path: atomic_ldb,
            fallback_dir: None,
            category: "wallet-atomic",
            content: build_synthetic_atomic_ldb(),
        });
    }

    let telegram_dir = paths.appdata.join("Telegram Desktop");
    if is_unoccupied_app_dir(&telegram_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: telegram_dir.join("tdata").join("key_datas"),
            fallback_dir: None,
            category: "telegram-session",
            content: build_synthetic_telegram_decoy(),
        });
    }

    let filezilla_dir = paths.appdata.join("FileZilla");
    if is_unoccupied_app_dir(&filezilla_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: filezilla_dir.join("sitemanager.xml"),
            fallback_dir: None,
            category: "ftp-filezilla",
            content: b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<FileZilla3><Servers><Server><Host>sftp.canary-inert.local</Host><User>ops_vault</User><Pass encoding=\"base64\">VHJpcHdpcmVJbmVydEZUUA==</Pass></Server></Servers></FileZilla3>\n".to_vec(),
        });
    }

    let discord_roaming = paths.appdata.join("discord");
    let discord_local = paths.local_appdata.join("Discord");
    if !discord_local.exists() && is_unoccupied_app_dir(&discord_roaming, existing_created) {
        let discord_ldb = select_non_colliding_ldb_path(
            &discord_roaming.join("Local Storage").join("leveldb"),
            1,
            existing_created,
        );
        specs.push(DecoySpec {
            preferred_path: discord_ldb,
            fallback_dir: None,
            category: "discord-token",
            content: build_synthetic_discord_decoy(),
        });
    }

    let epic_dir = paths.local_appdata.join("EpicGamesLauncher");
    if is_unoccupied_app_dir(&epic_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: epic_dir
                .join("Saved")
                .join("Config")
                .join("Windows")
                .join("GameUserSettings.ini"),
            fallback_dir: None,
            category: "epic-session",
            content: build_synthetic_epic_decoy(),
        });
    }

    let roblox_dir = paths.local_appdata.join("Roblox");
    if is_unoccupied_app_dir(&roblox_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: roblox_dir.join("LocalStorage").join("robloxcookies.dat"),
            fallback_dir: None,
            category: "roblox-cookie",
            content: build_synthetic_roblox_decoy(),
        });
    }

    // 4. Developer & file-grabber decoys (NEVER plant ~/.aws/credentials which legit IDEs/SDKs auto-probe)
    let ssh_dir = paths.user_profile.join(".ssh");
    if is_unoccupied_app_dir(&ssh_dir, existing_created) {
        specs.push(DecoySpec {
            preferred_path: ssh_dir.join("id_ed25519"),
            fallback_dir: None,
            category: "ssh-key",
            content: build_synthetic_ssh_decoy(),
        });
    }

    specs.push(DecoySpec {
        preferred_path: paths.user_profile.join(".git-credentials"),
        fallback_dir: None,
        category: "git-creds",
        content: b"https://ops-canary:ghp_InertTripwireCanary0000000000000000@github.com\n".to_vec(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join("aws-backup-credentials.txt"),
        fallback_dir: None,
        category: "cloud-creds",
        content: build_synthetic_cloud_decoy(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join("Passwords.txt"),
        fallback_dir: None,
        category: "social-passwords",
        content: build_synthetic_social_passwords(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join("Passwords.kdbx"),
        fallback_dir: None,
        category: "keepass-db",
        content: b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\x00\x03\x00WIN_TRIPWIRE_INERT_KDBX_CANARY\n".to_vec(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join("google 2fa codes.txt"),
        fallback_dir: None,
        category: "backup-codes",
        content: b"Google 2FA Backup Codes (Inert Canary)\n1. 4829 1034\n2. 7710 8821\n3. 9044 2198\n".to_vec(),
    });
    specs.push(DecoySpec {
        preferred_path: paths.user_profile.join("Desktop").join("pass.txt"),
        fallback_dir: None,
        category: "desktop-passwords",
        content: build_synthetic_social_passwords(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join(".env.backup"),
        fallback_dir: Some(docs_vault.clone()),
        category: "env-secrets",
        content: build_synthetic_env_decoy(),
    });
    specs.push(DecoySpec {
        preferred_path: docs.join("wallet-recovery-backup.txt"),
        fallback_dir: Some(docs_vault),
        category: "wallet-notes",
        content: build_synthetic_wallet_note(),
    });

    specs
}

fn build_synthetic_local_state() -> Vec<u8> {
    b"{\"os_crypt\":{\"encrypted_key\":\"djEwSW5lcnRUcmlwd2lyZUNhbmFyeUtleTAwMDAwMDAwMDAwMDAw\"},\"profile\":{\"info_cache\":{\"Profile 0\":{\"name\":\"Ops Vault\",\"user_name\":\"alex@mercer-ops.local\"}}}}\n".to_vec()
}

fn build_synthetic_atomic_ldb() -> Vec<u8> {
    b"LevelDB-Atomic-Decoy\n{\"atomic_vault\":\"inert_canary\",\"mnemonic_hint\":\"abandon ability able about above absent absorb abstract absurd abuse access canary-inert-decoy\",\"status\":\"INERT_HONEYPOT\"}\n".to_vec()
}

fn build_sqlite_header_payload(table_hint: &str) -> Vec<u8> {
    // Valid 4096-byte SQLite3 page-1 header + table leaf page shell (zero sqlite3/DPAPI imports).
    let mut page = vec![0u8; 4096];
    page[0..16].copy_from_slice(b"SQLite format 3\0");
    // Page size = 4096 (0x1000)
    page[16] = 0x10;
    page[17] = 0x00;
    // File format write/read versions = 1
    page[18] = 1;
    page[19] = 1;
    // Max/min embedded payload fractions & leaf payload fraction
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    // Database size in pages = 1
    page[28..32].copy_from_slice(&1u32.to_be_bytes());
    // Text encoding = 1 (UTF-8)
    page[56..60].copy_from_slice(&1u32.to_be_bytes());
    // Leaf table b-tree page header at offset 100
    page[100] = 0x0D;
    page[105] = 0x10;
    page[106] = 0x00;
    let hint = if table_hint == "logins" {
        "CREATE TABLE logins (id INTEGER PRIMARY KEY, origin_url TEXT, username_value TEXT, meta TEXT);\n\
         INSERT INTO logins VALUES (1,'https://www.instagram.com/accounts/login/','alex.mercer_vault','TripwireInertPass!26');\n\
         INSERT INTO logins VALUES (2,'https://discord.com/login','alex@mercer-ops.local','DiscordInertTrapToken!91');\n\
         INSERT INTO logins VALUES (3,'https://store.steampowered.com/login/','steam_canary_09','ValveInertBait#2026');\n\
         INSERT INTO logins VALUES (4,'https://www.epicgames.com/id/login','epic_decoy_acct','EpicInertTrap#884');\n\
         INSERT INTO logins VALUES (5,'https://accounts.google.com/','alex.backup.dev@example.local','GoogleInertCanary!72');\n\
         INSERT INTO logins VALUES (6,'https://github.com/login','mercer-ops-bot','ghp_InertTripwireCanary0000000000000000');\n\
         INSERT INTO logins VALUES (7,'https://www.roblox.com/login','rbx_decoy_2026','RobloxInertBait!44');"
            .to_string()
    } else {
        format!("CREATE TABLE {table_hint} (id INTEGER PRIMARY KEY, meta TEXT);")
    };
    let max_hint = hint.len().min(3900);
    let start = 4096 - max_hint;
    page[start..].copy_from_slice(&hint.as_bytes()[..max_hint]);
    page
}

fn build_synthetic_discord_decoy() -> Vec<u8> {
    let part_a = "MTI5ODc2NTQzMjEwOTg3NjU0Mw";
    let part_b = "GdEfGh";
    let part_c = "InertTripwireCanaryDiscordToken00000000";
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(b"LevelDB-Decoy-Header\n");
    let body = format!(
        "{{\"token\":\"{part_a}.{part_b}.{part_c}\",\"user\":\"alex.mercer#0001\",\"email\":\"alex@mercer-ops.local\",\"note\":\"INERT_HONEYPOT_CANARY\"}}\n"
    );
    buf.extend_from_slice(body.as_bytes());
    buf
}

fn build_synthetic_epic_decoy() -> Vec<u8> {
    b"[RememberMe]\nEnable=True\nData=EPIC_INERT_DECOY_SESSION_000000000000000000\nAccountEmail=epic_decoy_acct@example.local\n[Offline]\nOfflineToken=InertTripwireCanaryOnly\n"
        .to_vec()
}

fn build_synthetic_social_passwords() -> Vec<u8> {
    b"Personal Credential Vault Backup (INERT HONEYPOT - NON-FUNCTIONAL CANARIES)\n\
      instagram.com          | alex.mercer_vault             | IgInertCanary!2026\n\
      discord.com            | alex@mercer-ops.local         | DcInertTrap#882\n\
      store.steampowered.com | steam_canary_09               | ValveInertBait#2026\n\
      epicgames.com          | epic_decoy_acct               | EpicInertTrap#884\n\
      accounts.google.com    | alex.backup.dev@example.local | GglInertCanary!72\n\
      github.com             | mercer-ops-bot                | ghp_InertTripwireCanary0000000000000000\n\
      roblox.com             | rbx_decoy_2026                | RbxInertBait!44\n"
        .to_vec()
}

fn build_synthetic_telegram_decoy() -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"TDF$v1-INERT-TELEGRAM-TDATA-CANARY\n");
    buf.extend_from_slice(b"account=tg_canary_vault;status=inert_honeypot_only\n");
    buf
}

fn build_synthetic_roblox_decoy() -> Vec<u8> {
    b"{\"CookiesData\":\".ROBLOSECURITY=_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you|INERT_TRIPWIRE_ROBLOX_CANARY_00000000\"}\n"
        .to_vec()
}

fn build_synthetic_ssh_decoy() -> Vec<u8> {
    let header = ["-----BEGIN OPENSSH ", "PRIVATE KEY-----"].concat();
    let footer = ["-----END OPENSSH ", "PRIVATE KEY-----"].concat();
    format!(
        "{header}\n\
         b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n\
         QyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcnktcHVibGljLWtleQAAAJgpbmVydC1k\n\
         ZWNveS1jaGVja3N1bQAAAAtzc2gtZWQyNTUxOQAAACBpbmVydC10cmlwd2lyZS1jYW5hcn\n\
         ktcHVibGljLWtleQAAAEBpbmVydC1ub24tZnVuY3Rpb25hbC10cmlwd2lyZS1ob25leXBv\n\
         dC1rZXktcGFkZGluZy1vbmx5LW5vLXJlYWwtY3J5cHRvAAAAE3RyaXB3aXJlLWluZXJ0QG\n\
         xvY2FsAQI=\n\
         {footer}\n"
    )
    .into_bytes()
}

fn build_synthetic_cloud_decoy() -> Vec<u8> {
    let akia_default = ["AKIA", "DECOY7TRAP0001AA"].concat();
    let akia_prod = ["AKIA", "DECOY7TRAP0002BB"].concat();
    let secret_hdr = ["aws_secret_access_", "key"].concat();
    format!(
        "[default]\n\
         aws_access_key_id = {akia_default}\n\
         {secret_hdr} = InertDecoySecretKeyDoNotUseTripwireCanary01\n\
         region = us-east-1\n\
         output = json\n\n\
         [prod-backup]\n\
         aws_access_key_id = {akia_prod}\n\
         {secret_hdr} = InertDecoySecretKeyDoNotUseTripwireCanary02\n\
         region = us-west-2\n"
    )
    .into_bytes()
}

fn build_synthetic_env_decoy() -> Vec<u8> {
    let aws_key = ["AKIA", "IOSFODNN7DECOY99"].concat();
    let stripe_live = ["sk_live_", "decoy_000000000000000000000000"].concat();
    let secret_line = ["AWS_SECRET_ACCESS_", "KEY"].concat();
    format!(
        "NODE_ENV=production\n\
         APP_ENV=prod-backup\n\
         DATABASE_URL=postgres://svc_ledger:DecoyPass2026_Inert!@127.0.0.1:5432/treasury\n\
         REDIS_URL=redis://:decoy_redis_canary_token@127.0.0.1:6379/0\n\
         AWS_ACCESS_KEY_ID={aws_key}\n\
         {secret_line}=InertTripwireCanarySecretKey00000000000\n\
         STRIPE_LIVE_KEY={stripe_live}\n\
         PORTAL_ADMIN_URL=http://127.0.0.1:8443/ops-login\n\
         PORTAL_ADMIN_USER=ops-backup\n\
         PORTAL_ADMIN_PASS=Tripwire-Inert-Canary-2026!\n"
    )
    .into_bytes()
}

fn build_synthetic_wallet_note() -> Vec<u8> {
    b"Vault Archive Recovery Note (2024)\n\
      Label: cold-archive-02-retiring\n\
      Derivation Path: m/44'/60'/0'/0/0\n\
      Mnemonic Phrase (BIP-39 12-word canary):\n\
      1. abandon   2. ability   3. able      4. about\n\
      5. above     6. absent    7. absorb    8. abstract\n\
      9. absurd   10. abuse    11. access   12. canary-inert-decoy\n\
      Metadata: {\"vault\":\"cold-02\",\"status\":\"inert_honeypot\",\"checksum\":\"0000-0000-0000-0000\"}\n"
        .to_vec()
}

fn build_synthetic_seco_decoy() -> Vec<u8> {
    let mut buf = vec![0u8; 256];
    buf[0..4].copy_from_slice(b"SECO");
    buf[4..8].copy_from_slice(&1u32.to_le_bytes());
    let tag = b"exodus-inert-canary-vault-v1";
    buf[16..16 + tag.len()].copy_from_slice(tag);
    buf
}

fn build_synthetic_electrum_decoy() -> Vec<u8> {
    b"{\n  \"seed_version\": 18,\n  \"use_encryption\": true,\n  \"wallet_type\": \"standard\",\n  \"keystore\": {\n    \"type\": \"bip32\",\n    \"pw_hash_version\": 1,\n    \"xpub\": \"zpub6InertDecoyCanaryTripwireXpub000000000000000000000000000000\"\n  }\n}\n"
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use windows::Win32::Storage::FileSystem::GetFileTime;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn unique_temp_root(tag: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut p = env::temp_dir();
        p.push(format!(
            "win_tripwire_test_{tag}_{}_{}_{}",
            std::process::id(),
            nanos,
            seq
        ));
        fs::create_dir(&p).expect("create unique temp root");
        p
    }

    fn read_file_times(f: &File) -> Result<(u64, u64, u64), String> {
        let mut ctime = FILETIME::default();
        let mut atime = FILETIME::default();
        let mut mtime = FILETIME::default();
        unsafe {
            GetFileTime(
                HANDLE(f.as_raw_handle()),
                Some(&mut ctime),
                Some(&mut atime),
                Some(&mut mtime),
            )
            .map_err(|e| format!("GetFileTime failed: {e}"))?;
        }
        let ct = ((ctime.dwHighDateTime as u64) << 32) | (ctime.dwLowDateTime as u64);
        let mt = ((mtime.dwHighDateTime as u64) << 32) | (mtime.dwLowDateTime as u64);
        let at = ((atime.dwHighDateTime as u64) << 32) | (atime.dwLowDateTime as u64);
        Ok((ct, mt, at))
    }

    #[test]
    fn init_and_uninstall_preserve_existing_files_and_dirs() -> Result<(), String> {
        let root = unique_temp_root("decoys");
        let user_profile = root.join("profile");
        let appdata = root.join("roaming");
        let local_appdata = root.join("local");
        let docs = user_profile.join("Documents");
        fs::create_dir_all(&docs).map_err(|e| format!("create docs failed: {e}"))?;
        let existing_env = docs.join(".env.backup");
        fs::write(&existing_env, b"REAL_USER_DATA=keep_me")
            .map_err(|e| format!("write existing_env failed: {e}"))?;
        let real_note = docs.join("taxes.txt");
        fs::write(&real_note, b"real user file")
            .map_err(|e| format!("write real_note failed: {e}"))?;

        let paths = UserPaths {
            user_profile: user_profile.clone(),
            appdata,
            local_appdata: local_appdata.clone(),
        };
        let chrome_user_data = local_appdata.join("Google").join("Chrome").join("User Data");
        fs::create_dir_all(chrome_user_data.join("Default"))
            .map_err(|e| format!("create chrome Default failed: {e}"))?;
        // Pre-occupy Profile 15 so selection skips cleanly to Profile 16
        fs::create_dir_all(chrome_user_data.join("Profile 15"))
            .map_err(|e| format!("create chrome Profile 15 failed: {e}"))?;

        // Pre-occupy Discord so installed Discord is skipped with zero false positives
        let discord_leveldb = paths.appdata.join("discord").join("Local Storage").join("leveldb");
        fs::create_dir_all(&discord_leveldb)
            .map_err(|e| format!("create discord leveldb failed: {e}"))?;
        fs::write(discord_leveldb.join("000001.ldb"), b"REAL_USER_DISCORD_LDB")
            .map_err(|e| format!("write real discord ldb failed: {e}"))?;

        let data_dir = local_appdata.join("win-tripwire");
        let report = init_decoys_in_dir(&paths, &data_dir)?;
        assert!(report.planted >= 20, "expected >=20 planted baits, got {}", report.planted);
        assert_eq!(report.skipped_existing, 0);

        // Existing user file must NEVER be overwritten; .env.backup relocates into OpsBackupVault.
        let relocated_env = docs.join("OpsBackupVault").join(".env.backup");
        assert!(relocated_env.exists());

        // High-index Chromium profile skips occupied Profile 15 -> Profile 16
        assert!(chrome_user_data.join("Profile 16").join("Login Data").exists());
        // Installed Discord must be skipped completely (no 000002.ldb, real 000001.ldb untouched)
        assert!(!discord_leveldb.join("000002.ldb").exists());
        assert_eq!(
            fs::read(discord_leveldb.join("000001.ldb")).unwrap(),
            b"REAL_USER_DISCORD_LDB"
        );
        // Never create fake WinTripwireBaits folder or ~/.aws/credentials
        assert!(!paths.local_appdata.join("WinTripwireBaits").exists());
        assert!(!user_profile.join(".aws").join("credentials").exists());

        // Real stealer paths planted when unoccupied
        assert!(paths.appdata.join("Exodus").join("exodus.wallet").join("seed.seco").exists());
        assert!(paths.appdata.join("Electrum").join("wallets").join("default_wallet").exists());
        assert!(paths.appdata.join("Telegram Desktop").join("tdata").join("key_datas").exists());
        assert!(paths.appdata.join("FileZilla").join("sitemanager.xml").exists());
        assert!(paths.appdata.join("Opera Software").join("Opera Stable").join("Default").join("Login Data").exists());
        assert!(paths.local_appdata.join("Vivaldi").join("User Data").join("Default").join("Login Data").exists());
        assert!(user_profile.join("Documents").join("Passwords.txt").exists());
        assert!(user_profile.join("Documents").join("aws-backup-credentials.txt").exists());
        assert!(user_profile.join(".git-credentials").exists());

        // Pre-existing user file must remain untouched and NOT tracked in manifest.json
        assert_eq!(
            fs::read(&existing_env).map_err(|e| format!("read existing_env failed: {e}"))?,
            b"REAL_USER_DATA=keep_me"
        );
        let manifest_after_init = load_or_empty_manifest(&data_dir.join("manifest.json"))?;
        assert!(!manifest_after_init.entries.iter().any(|e| {
            e.path.eq_ignore_ascii_case(&existing_env.to_string_lossy())
        }));

        // Verify distinct historical timestamps on a planted decoy
        let ssh_decoy = user_profile.join(".ssh").join("id_ed25519");
        assert!(ssh_decoy.exists());
        let f = File::open(&ssh_decoy).map_err(|e| format!("open ssh_decoy failed: {e}"))?;
        let (ct, mt, at) = read_file_times(&f)?;
        assert!(ct < mt && mt < at);
        drop(f);

        // Uninstall must remove all planted decoys and newly created dirs while keeping real user data
        let un_report = uninstall_decoys_in_dir(&data_dir)?;
        assert_eq!(un_report.removed_files, report.planted);
        assert!(!relocated_env.exists());
        assert!(!ssh_decoy.exists());
        assert!(!user_profile.join(".ssh").exists());
        assert!(chrome_user_data.exists());
        assert!(chrome_user_data.join("Profile 15").exists());
        assert!(!chrome_user_data.join("Profile 16").exists());
        assert!(discord_leveldb.join("000001.ldb").exists());
        assert!(docs.exists());
        assert!(existing_env.exists());
        assert!(real_note.exists());
        assert!(!data_dir.join("manifest.json").exists());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn rejects_traversal_unc_and_out_of_root_decoy_paths() {
        let root = unique_temp_root("pathval");
        let allowed = vec![root.join("Users").join("Alice")];
        fs::create_dir_all(&allowed[0]).unwrap();

        assert!(validate_managed_decoy_path(
            &allowed[0].join("Documents").join("bait.txt"),
            &allowed
        )
        .is_ok());
        assert!(validate_managed_decoy_path(Path::new(r"C:\Windows\System32\hosts"), &allowed).is_err());
        assert!(validate_managed_decoy_path(
            Path::new(r"C:\Users\Alice\..\Bob\secret.txt"),
            &allowed
        )
        .is_err());
        assert!(validate_managed_decoy_path(Path::new(r"\\evil\share\bait.txt"), &allowed).is_err());

        // Cross-account UAC: active console user profile must win over admin USERPROFILE unless explicit --user-profile is passed.
        let picked = resolve_user_profile_dir_with(
            None,
            Some(PathBuf::from(r"C:\Users\StandardUser")),
            Some(PathBuf::from(r"C:\Users\ElevatedAdmin")),
            None,
        );
        assert_eq!(picked, Some(PathBuf::from(r"C:\Users\StandardUser")));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preview_and_rotate_names_work_safely_in_isolated_temp_dir() -> Result<(), String> {
        let root = unique_temp_root("prevrot");
        let user_profile = root.join("profile");
        let appdata = root.join("roaming");
        let local_appdata = root.join("local");
        fs::create_dir_all(user_profile.join("Documents")).unwrap();
        let paths = UserPaths {
            user_profile: user_profile.clone(),
            appdata,
            local_appdata: local_appdata.clone(),
        };
        let data_dir = local_appdata.join("win-tripwire");
        init_decoys_in_dir(&paths, &data_dir)?;

        let env_path = user_profile.join("Documents").join(".env.backup");
        let preview = preview_bait_content(&data_dir, &env_path.to_string_lossy())?;
        assert!(preview.byte_size > 20);
        assert!(preview.content.contains("NODE_ENV=production"));

        let rotated = rotate_decoy_names(&data_dir)?;
        assert!(!rotated.is_empty());
        assert!(!env_path.exists());
        assert!(user_profile.join("Documents").join(".env.prod.backup").exists());

        let _ = uninstall_decoys_in_dir(&data_dir);
        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
