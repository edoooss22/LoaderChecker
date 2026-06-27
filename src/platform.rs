//! Platform helpers: drive enumeration and Authenticode signature verification.
//!
//! On Windows these use `GetLogicalDrives`/`GetDriveTypeW` and `WinVerifyTrust`.
//! On other platforms they degrade to harmless stubs so the project still builds.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct DriveInfo {
    pub root: PathBuf,
    pub label: String,
    pub default_selected: bool,
}

// ---------------------------------------------------------------------------
// Drive enumeration
// ---------------------------------------------------------------------------

#[cfg(windows)]
pub fn list_drives() -> Vec<DriveInfo> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter = (b'A' + i as u8) as char;
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let dtype = unsafe { GetDriveTypeW(PCWSTR(wide.as_ptr())) };
        // DRIVE_REMOVABLE=2, DRIVE_FIXED=3, DRIVE_REMOTE=4, DRIVE_CDROM=5, DRIVE_RAMDISK=6
        let (kind, default_selected) = match dtype {
            2 => ("Removable", true),
            3 => ("Fixed", true),
            4 => ("Network", false),
            5 => ("CD-ROM", false),
            6 => ("RAM disk", true),
            _ => ("Unknown", false),
        };
        out.push(DriveInfo {
            root: PathBuf::from(&root),
            label: format!("{root}   ·  {kind}"),
            default_selected,
        });
    }
    out
}

#[cfg(not(windows))]
pub fn list_drives() -> Vec<DriveInfo> {
    vec![DriveInfo {
        root: PathBuf::from("/"),
        label: "/   ·  root".to_string(),
        default_selected: true,
    }]
}

// ---------------------------------------------------------------------------
// Authenticode signature verification
// ---------------------------------------------------------------------------

/// Returns `true` if `path` carries a valid, trusted Authenticode signature
/// (embedded PE signature or catalog). Revocation/network checks are disabled
/// for speed, so this answers "is this a trusted, unmodified signed binary?".
#[cfg(windows)]
pub fn is_trusted(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::{GUID, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Security::WinTrust::*;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut file_info: WINTRUST_FILE_INFO = std::mem::zeroed();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = PCWSTR(wide.as_ptr());

        let mut data: WINTRUST_DATA = std::mem::zeroed();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info as *mut WINTRUST_FILE_INFO;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        data.dwProvFlags = WINTRUST_DATA_PROVIDER_FLAGS(
            WTD_SAFER_FLAG.0 | WTD_REVOCATION_CHECK_NONE.0 | WTD_CACHE_ONLY_URL_RETRIEVAL.0,
        );
        data.dwUIContext = WTD_UICONTEXT_EXECUTE;

        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

        let status = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut core::ffi::c_void,
        );

        // Free the state allocated by the VERIFY call.
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        let _ = WinVerifyTrust(
            HWND::default(),
            &mut action,
            &mut data as *mut _ as *mut core::ffi::c_void,
        );

        // ERROR_SUCCESS (0) => signature present and trusted.
        status == 0
    }
}

#[cfg(not(windows))]
pub fn is_trusted(_path: &Path) -> bool {
    false
}
