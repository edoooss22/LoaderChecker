//! Parallel scanning engine.
//!
//! Architecture (producer / consumer):
//!   * one *discovery* thread walks every selected root with `jwalk`, applies the
//!     cheap path/extension filter, and pushes candidate paths into a bounded
//!     channel (back-pressure keeps memory bounded);
//!   * `threads` *worker* threads pull paths, apply the size filter, optionally
//!     skip validly signed PE files, memory-map the file and scan it with a
//!     per-thread `yara_x::Scanner` (the compiled `Rules` are shared read-only);
//!   * a *coordinator* thread joins everyone and flips `finished`.
//!
//! Progress is reported through lock-free atomics; detections are streamed back
//! over a channel so the GUI never blocks the scan.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, unbounded, Receiver, SendTimeoutError, Sender};
use jwalk::{Parallelism, WalkDir};
use memmap2::Mmap;
use yara_x::{Rules, Scanner};

use crate::platform;

/// Files at or below this size are read into a reusable buffer; memory-mapping
/// has more per-file syscall overhead, which adds up over millions of tiny files.
const SMALL_FILE_BYTES: u64 = 1024 * 1024;

/// Authenticode verification only pays off on larger files: for a small PE,
/// scanning it is cheaper than building/verifying its certificate chain. Below
/// this size we just scan instead of checking the signature.
const SIGN_CHECK_MIN_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Clone)]
pub struct Detection {
    pub path: PathBuf,
    pub rule: String,
    pub namespace: String,
    pub matched_strings: usize,
    pub total_matches: usize,
    pub file_size: u64,
}

#[derive(Default)]
pub struct Progress {
    pub discovered: AtomicU64,
    pub processed: AtomicU64,
    pub scanned: AtomicU64,
    pub skipped_size: AtomicU64,
    pub skipped_signed: AtomicU64,
    pub errors: AtomicU64,
    pub bytes_scanned: AtomicU64,
    pub matches: AtomicU64,
    pub discovery_done: AtomicBool,
    pub finished: AtomicBool,
    pub status: Mutex<String>,
}

pub struct ScanConfig {
    pub roots: Vec<PathBuf>,
    /// Lowercase extensions without the dot; empty means "any extension".
    pub extensions: HashSet<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub skip_signed: bool,
    /// Use NTFS MFT enumeration for whole-drive roots (falls back to a walk).
    pub fast_enum: bool,
    pub threads: usize,
    /// Rule identifiers whose matches should be reported.
    pub enabled_rules: HashSet<String>,
    pub rules: Arc<Rules>,
}

pub struct ScanHandle {
    pub progress: Arc<Progress>,
    pub detections: Receiver<Detection>,
    pub start: Instant,
    cancel: Arc<AtomicBool>,
    _coordinator: JoinHandle<()>,
}

impl ScanHandle {
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
    pub fn is_finished(&self) -> bool {
        self.progress.finished.load(Ordering::Relaxed)
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

pub fn start_scan(config: ScanConfig) -> ScanHandle {
    let progress = Arc::new(Progress::default());
    let cancel = Arc::new(AtomicBool::new(false));
    let config = Arc::new(config);

    let (work_tx, work_rx) = bounded::<PathBuf>(16_384);
    let (det_tx, det_rx) = unbounded::<Detection>();

    // --- discovery -------------------------------------------------------
    let discovery = {
        let cfg = Arc::clone(&config);
        let progress = Arc::clone(&progress);
        let cancel = Arc::clone(&cancel);
        std::thread::Builder::new()
            .name("discovery".into())
            .spawn(move || discover(cfg, work_tx, cancel, progress))
            .expect("spawn discovery")
    };

    // --- workers ---------------------------------------------------------
    let mut workers = Vec::with_capacity(config.threads.max(1));
    for n in 0..config.threads.max(1) {
        let cfg = Arc::clone(&config);
        let progress = Arc::clone(&progress);
        let cancel = Arc::clone(&cancel);
        let rx = work_rx.clone();
        let tx = det_tx.clone();
        workers.push(
            std::thread::Builder::new()
                .name(format!("scan-{n}"))
                .spawn(move || worker(cfg, rx, tx, cancel, progress))
                .expect("spawn worker"),
        );
    }
    drop(work_rx);
    drop(det_tx);

    // --- coordinator -----------------------------------------------------
    let coordinator = {
        let progress = Arc::clone(&progress);
        std::thread::Builder::new()
            .name("coordinator".into())
            .spawn(move || {
                let _ = discovery.join();
                for w in workers {
                    let _ = w.join();
                }
                progress.finished.store(true, Ordering::Relaxed);
            })
            .expect("spawn coordinator")
    };

    ScanHandle {
        progress,
        detections: det_rx,
        start: Instant::now(),
        cancel,
        _coordinator: coordinator,
    }
}

fn ext_of(name: &OsStr) -> Option<String> {
    Path::new(name)
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
}

fn discover(
    cfg: Arc<ScanConfig>,
    work_tx: Sender<PathBuf>,
    cancel: Arc<AtomicBool>,
    progress: Arc<Progress>,
) {
    // Parallel directory enumeration; leave headroom for the scanning workers.
    let walk_threads = cfg.threads.clamp(2, 8);

    // Emit one candidate path: count it and send it (cancel-aware, so Stop stays
    // responsive even when the bounded channel is full). Returns false when
    // discovery should stop (cancelled, or the workers are gone).
    let mut emit = |path: PathBuf| -> bool {
        progress.discovered.fetch_add(1, Ordering::Relaxed);
        let mut item = path;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            match work_tx.send_timeout(item, Duration::from_millis(100)) {
                Ok(()) => return true,
                Err(SendTimeoutError::Timeout(p)) => item = p,
                Err(SendTimeoutError::Disconnected(_)) => return false,
            }
        }
    };

    for root in &cfg.roots {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        // Fast path: read the NTFS MFT directly for whole-drive roots.
        #[allow(unused_mut)]
        let mut used_fast = false;
        #[cfg(windows)]
        {
            if cfg.fast_enum && is_drive_root(root) {
                set_status(&progress, format!("Reading MFT of {}…", root.display()));
                match crate::mft::enumerate_volume(root, &cfg.extensions, &cancel, &mut emit) {
                    Ok(_) => used_fast = true,
                    Err(e) => set_status(
                        &progress,
                        format!("MFT unavailable ({e}); walking {}…", root.display()),
                    ),
                }
            }
        }
        if used_fast {
            continue;
        }

        // Fallback: parallel directory walk.
        set_status(&progress, format!("Enumerating {}…", root.display()));
        let walker = WalkDir::new(root)
            .skip_hidden(false)
            .follow_links(false)
            .parallelism(Parallelism::RayonNewPool(walk_threads));

        let mut stop = false;
        for entry in walker {
            if cancel.load(Ordering::Relaxed) {
                stop = true;
                break;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => continue, // permission denied / vanished entry
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if !cfg.extensions.is_empty() {
                match ext_of(entry.file_name()) {
                    Some(e) if cfg.extensions.contains(&e) => {}
                    _ => continue,
                }
            }
            if !emit(entry.path()) {
                stop = true;
                break;
            }
        }
        if stop {
            break;
        }
    }

    progress.discovery_done.store(true, Ordering::Relaxed);
    set_status(&progress, "Scanning…".to_string());
    // `work_tx` is dropped here, signalling workers to finish once drained.
}

/// True for paths like `C:\` (a volume root we can enumerate via the MFT).
#[cfg(windows)]
fn is_drive_root(p: &Path) -> bool {
    let s = p.as_os_str().to_string_lossy();
    let b = s.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn worker(
    cfg: Arc<ScanConfig>,
    rx: Receiver<PathBuf>,
    det_tx: Sender<Detection>,
    cancel: Arc<AtomicBool>,
    progress: Arc<Progress>,
) {
    // One scanner per thread; the compiled rules are shared read-only.
    let mut scanner = Scanner::new(&cfg.rules);
    // Reused across files so small-file reads don't allocate per file.
    let mut buf: Vec<u8> = Vec::with_capacity(128 * 1024);

    while let Ok(path) = rx.recv() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        process_one(&mut scanner, &cfg, &path, &mut buf, &det_tx, &progress);
        progress.processed.fetch_add(1, Ordering::Relaxed);
    }
}

fn process_one(
    scanner: &mut Scanner,
    cfg: &ScanConfig,
    path: &Path,
    buf: &mut Vec<u8>,
    det_tx: &Sender<Detection>,
    progress: &Progress,
) {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => {
            progress.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let len = match file.metadata() {
        Ok(m) if m.is_file() => m.len(),
        Ok(_) => return,
        Err(_) => {
            progress.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    if let Some(min) = cfg.min_size {
        if len < min {
            progress.skipped_size.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    if let Some(max) = cfg.max_size {
        if len > max {
            progress.skipped_size.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }

    if len == 0 {
        // Nothing to read; still run the engine so condition-only rules work.
        scan_data(scanner, cfg, path, &[], 0, det_tx, progress);
        return;
    }

    // Small files: plain buffered read (avoids mmap syscall overhead). These are
    // below the signature-check threshold, so no Authenticode check applies.
    if len <= SMALL_FILE_BYTES {
        buf.clear();
        if file.read_to_end(buf).is_err() {
            progress.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
        scan_data(scanner, cfg, path, buf.as_slice(), len, det_tx, progress);
        return;
    }

    // Larger files: memory-map to avoid a big copy.
    let mmap = match unsafe { Mmap::map(&file) } {
        Ok(m) => m,
        Err(_) => {
            progress.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };
    let data: &[u8] = &mmap;

    // Skip trusted, signed PE files (only worth verifying for larger files).
    if cfg.skip_signed
        && len >= SIGN_CHECK_MIN_BYTES
        && data.len() >= 2
        && &data[0..2] == b"MZ"
        && platform::is_trusted(path)
    {
        progress.skipped_signed.fetch_add(1, Ordering::Relaxed);
        return;
    }

    scan_data(scanner, cfg, path, data, len, det_tx, progress);
}

fn scan_data(
    scanner: &mut Scanner,
    cfg: &ScanConfig,
    path: &Path,
    data: &[u8],
    len: u64,
    det_tx: &Sender<Detection>,
    progress: &Progress,
) {
    let results = match scanner.scan(data) {
        Ok(r) => r,
        Err(_) => {
            progress.errors.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    for rule in results.matching_rules() {
        let id = rule.identifier();
        // Empty `enabled_rules` means "report everything".
        if !cfg.enabled_rules.is_empty() && !cfg.enabled_rules.contains(id) {
            continue;
        }

        let mut matched_strings = 0usize;
        let mut total_matches = 0usize;
        for p in rule.patterns() {
            let n = p.matches().len();
            if n > 0 {
                matched_strings += 1;
                total_matches += n;
            }
        }

        let _ = det_tx.send(Detection {
            path: path.to_path_buf(),
            rule: id.to_string(),
            namespace: rule.namespace().to_string(),
            matched_strings,
            total_matches,
            file_size: len,
        });
        progress.matches.fetch_add(1, Ordering::Relaxed);
    }

    progress.scanned.fetch_add(1, Ordering::Relaxed);
    progress.bytes_scanned.fetch_add(len, Ordering::Relaxed);
}

fn set_status(progress: &Progress, msg: String) {
    if let Ok(mut s) = progress.status.lock() {
        *s = msg;
    }
}
