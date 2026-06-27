//! Fast NTFS file enumeration via the Master File Table (`FSCTL_ENUM_USN_DATA`).
//!
//! This is the technique tools like *Everything* use: read all file records from
//! the volume's MFT in bulk, then reconstruct full paths from each record's
//! parent reference. It finds files far faster than walking directories — but it
//! only enumerates *names*; file **contents** are still read by the scanner
//! workers, which is the real cost of a YARA scan.
//!
//! Requires administrator rights and an NTFS volume. The caller falls back to a
//! normal directory walk if [`enumerate_volume`] returns an error.

#![cfg(windows)]

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::IO::DeviceIoControl;

// CTL_CODE(FILE_DEVICE_FILE_SYSTEM=9, 44, METHOD_NEITHER=3, FILE_ANY_ACCESS=0)
const FSCTL_ENUM_USN_DATA: u32 = 0x0009_00B3;
const GENERIC_READ: u32 = 0x8000_0000;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const ROOT_FRN: u64 = 5; // NTFS root directory reference number
const FIRST_USER_FRN: u64 = 16; // 0..15 are reserved metafiles ($MFT, …)

struct Dir {
    parent: u64,
    name: String,
}

/// Enumerate files on the NTFS volume that contains `drive_root` (e.g. `C:\`).
///
/// For every file whose extension passes `want_ext` (empty = all), calls
/// `emit(path)`. If `emit` returns `false`, enumeration stops early. Returns the
/// number of files emitted, or an `Err` (then the caller should fall back to a
/// directory walk).
pub fn enumerate_volume(
    drive_root: &Path,
    want_ext: &HashSet<String>,
    cancel: &AtomicBool,
    emit: &mut dyn FnMut(std::path::PathBuf) -> bool,
) -> Result<u64, String> {
    let root_str = drive_root.to_string_lossy();
    let letter = root_str
        .chars()
        .next()
        .filter(|c| c.is_ascii_alphabetic())
        .ok_or("not a drive root")?
        .to_ascii_uppercase();

    let device = format!(r"\\.\{letter}:");
    let root_label = format!("{letter}:"); // path prefix; root resolves to "C:"
    let wide: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();

    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            HANDLE::default(),
        )
    }
    .map_err(|e| format!("open {device}: {e}"))?;

    let result = enumerate_inner(handle, want_ext, cancel, &root_label, emit);
    unsafe {
        let _ = CloseHandle(handle);
    }
    result
}

fn enumerate_inner(
    handle: HANDLE,
    want_ext: &HashSet<String>,
    cancel: &AtomicBool,
    root_label: &str,
    emit: &mut dyn FnMut(std::path::PathBuf) -> bool,
) -> Result<u64, String> {
    let mut dirs: HashMap<u64, Dir> = HashMap::new();
    let mut files: Vec<(u64, String)> = Vec::new(); // (parent FRN, file name)

    // MFT_ENUM_DATA_V0: StartFileReferenceNumber(8) LowUsn(8) HighUsn(8)
    let mut input = [0u8; 24];
    input[16..24].copy_from_slice(&i64::MAX.to_le_bytes());
    let mut out = vec![0u8; 1 << 16];

    let mut got_data = false;
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut returned: u32 = 0;
        let res = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_ENUM_USN_DATA,
                Some(input.as_ptr() as *const _),
                input.len() as u32,
                Some(out.as_mut_ptr() as *mut _),
                out.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        if res.is_err() {
            // First-call failure => not NTFS / no access: report so caller falls back.
            if !got_data {
                return Err("FSCTL_ENUM_USN_DATA unsupported (not NTFS or access denied)".into());
            }
            break; // ERROR_HANDLE_EOF: enumeration complete
        }
        if returned <= 8 {
            break;
        }
        got_data = true;

        // First 8 bytes are the next start reference number.
        input[0..8].copy_from_slice(&out[0..8]);

        let end = returned as usize;
        let mut off = 8usize;
        while off + 60 <= end {
            let rec = &out[off..end];
            let rlen = u32::from_le_bytes(rec[0..4].try_into().unwrap()) as usize;
            if rlen < 60 || off + rlen > end {
                break;
            }
            let major = u16::from_le_bytes(rec[4..6].try_into().unwrap());
            if major == 2 {
                let frn = u64::from_le_bytes(rec[8..16].try_into().unwrap());
                let parent = u64::from_le_bytes(rec[16..24].try_into().unwrap());
                let attrs = u32::from_le_bytes(rec[52..56].try_into().unwrap());
                let name_len = u16::from_le_bytes(rec[56..58].try_into().unwrap()) as usize;
                let name_off = u16::from_le_bytes(rec[58..60].try_into().unwrap()) as usize;

                if name_len >= 2 && name_off + name_len <= rlen {
                    let name = utf16_name(&rec[name_off..name_off + name_len]);
                    if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
                        dirs.insert(frn, Dir { parent, name });
                    } else if frn >= FIRST_USER_FRN
                        && (want_ext.is_empty() || ext_matches(&name, want_ext))
                    {
                        files.push((parent, name));
                    }
                }
            }
            off += rlen;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Ok(0);
    }

    // Pass 2: reconstruct full paths and emit. Directory paths are memoised.
    let mut cache: HashMap<u64, String> = HashMap::new();
    let mut emitted: u64 = 0;
    for (parent, name) in &files {
        if let Some(dir) = resolve_dir(*parent, &dirs, root_label, &mut cache) {
            let mut path = String::with_capacity(dir.len() + 1 + name.len());
            path.push_str(&dir);
            path.push('\\');
            path.push_str(name);
            emitted += 1;
            if !emit(std::path::PathBuf::from(path)) {
                break;
            }
        }
        if emitted % 8192 == 0 && cancel.load(Ordering::Relaxed) {
            break;
        }
    }

    Ok(emitted)
}

/// Build the absolute path of directory `frn` by walking parent references,
/// caching each level. Returns `None` if the chain is broken or cyclic.
fn resolve_dir(
    frn: u64,
    dirs: &HashMap<u64, Dir>,
    root_label: &str,
    cache: &mut HashMap<u64, String>,
) -> Option<String> {
    if frn == ROOT_FRN {
        return Some(root_label.to_string());
    }
    if let Some(c) = cache.get(&frn) {
        return Some(c.clone());
    }

    // Walk up until we hit the root or a cached/known ancestor.
    let mut chain: Vec<(u64, &str)> = Vec::new();
    let mut cur = frn;
    let base = loop {
        if cur == ROOT_FRN {
            break root_label.to_string();
        }
        if let Some(c) = cache.get(&cur) {
            break c.clone();
        }
        match dirs.get(&cur) {
            Some(d) => {
                chain.push((cur, d.name.as_str()));
                cur = d.parent;
            }
            None => return None, // broken chain
        }
        if chain.len() > 4096 {
            return None; // pathological / cycle guard
        }
    };

    let mut path = base;
    for (frn_i, name) in chain.iter().rev() {
        path.push('\\');
        path.push_str(name);
        cache.insert(*frn_i, path.clone());
    }
    Some(path)
}

fn utf16_name(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn ext_matches(name: &str, want: &HashSet<String>) -> bool {
    match name.rfind('.') {
        Some(i) if i + 1 < name.len() => want.contains(&name[i + 1..].to_ascii_lowercase()),
        _ => false,
    }
}
