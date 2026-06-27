//! Optional Windows Defender process exclusion.
//!
//! With real-time protection on, `MsMpEng.exe` scans every file our scanner
//! opens — that work dominates CPU and slows scanning dramatically. Adding a
//! *process* exclusion for our own executable tells Defender not to scan files
//! opened by us (it does **not** disable protection for the rest of the system).
//! Requires administrator rights. The exclusion is added when a scan starts and
//! removed when it ends or the app closes.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

pub enum Cmd {
    Exclude(PathBuf),
    Unexclude(PathBuf),
}

/// Add or remove a Defender process exclusion for `exe`. Blocking (spawns
/// PowerShell); call from a background thread.
#[cfg(windows)]
pub fn set_process_exclusion(exe: &Path, add: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let verb = if add { "Add-MpPreference" } else { "Remove-MpPreference" };
    let escaped = exe.display().to_string().replace('\'', "''");
    let script = format!("{verb} -ExclusionProcess '{escaped}' -ErrorAction Stop");

    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("powershell launch failed: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        let err = err.trim();
        Err(if err.is_empty() {
            "command failed (administrator rights required)".to_string()
        } else {
            err.to_string()
        })
    }
}

#[cfg(not(windows))]
pub fn set_process_exclusion(_exe: &Path, _add: bool) -> Result<(), String> {
    Err("Defender exclusions are only supported on Windows".to_string())
}

/// Serialises add/remove commands on a single thread so an `Exclude` always
/// finishes before its matching `Unexclude` (no add/remove race).
pub fn run_manager(rx: Receiver<Cmd>, note: Arc<Mutex<String>>) {
    while let Ok(cmd) = rx.recv() {
        match cmd {
            Cmd::Exclude(p) => {
                let msg = match set_process_exclusion(&p, true) {
                    Ok(()) => "Windows Defender: scanner exclusion active (faster).".to_string(),
                    Err(e) => format!("Windows Defender: could not add exclusion — {e}"),
                };
                if let Ok(mut n) = note.lock() {
                    *n = msg;
                }
            }
            Cmd::Unexclude(p) => {
                let _ = set_process_exclusion(&p, false);
                if let Ok(mut n) = note.lock() {
                    n.clear();
                }
            }
        }
    }
}
