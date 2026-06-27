// Hide the console window in release GUI builds; keep it in debug and in CLI mode.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod defender;
#[cfg(windows)]
mod mft;
mod platform;
mod rules;
mod scanner;

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();

    // Headless modes (no GUI). Useful for automation and for verifying the engine.
    if args.iter().any(|a| a == "--selftest") {
        std::process::exit(run_selftest());
    }
    if let Some(pos) = args.iter().position(|a| a == "--verify-sig") {
        match args.get(pos + 1) {
            Some(p) => {
                let trusted = platform::is_trusted(std::path::Path::new(p));
                println!("trusted={trusted}  {p}");
                std::process::exit(i32::from(!trusted));
            }
            None => {
                eprintln!("--verify-sig requires a file path");
                std::process::exit(2);
            }
        }
    }
    #[cfg(windows)]
    if let Some(pos) = args.iter().position(|a| a == "--mft") {
        let drive = args.get(pos + 1).cloned().unwrap_or_else(|| "C:\\".to_string());
        std::process::exit(run_mft(&drive));
    }
    if let Some(pos) = args.iter().position(|a| a == "--cli" || a == "--scan") {
        let target = args.get(pos + 1).cloned();
        let skip_signed = args.iter().any(|a| a == "--skip-signed");
        std::process::exit(run_cli(target, skip_signed));
    }
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 780.0])
            .with_min_inner_size([960.0, 600.0])
            .with_title("Loader Scanner"),
        ..Default::default()
    };

    eframe::run_native(
        "Loader Scanner",
        options,
        Box::new(|cc| Ok(Box::new(app::ScannerApp::new(cc)))),
    )
}

fn print_help() {
    println!(
        "Loader Scanner\n\n\
         Usage:\n  \
         anticheat_scanner                 launch the GUI\n  \
         anticheat_scanner --scan <path>   headless scan of <path> (or all drives)\n  \
         anticheat_scanner --selftest      verify the engine against a generated sample\n  \
         anticheat_scanner --help          this message\n\n\
         Rules are loaded from the ./rules folder (next to the exe or cwd)."
    );
}

fn load_rules() -> Result<rules::CompileOutcome, String> {
    let mut files = Vec::new();
    let mut seen = HashSet::new();
    for dir in [
        std::env::current_dir().ok().map(|d| d.join("rules")),
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|p| p.join("rules"))),
    ]
    .into_iter()
    .flatten()
    {
        if !dir.exists() {
            continue;
        }
        for e in jwalk::WalkDir::new(&dir).into_iter().flatten() {
            if !e.file_type().is_file() {
                continue;
            }
            let p = e.path();
            let is_yar = p
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| {
                    let l = x.to_ascii_lowercase();
                    l == "yar" || l == "yara"
                })
                .unwrap_or(false);
            if is_yar && seen.insert(p.clone()) {
                files.push(p);
            }
        }
    }
    files.sort();
    rules::compile_files(&files)
}

/// Build a `ScanConfig` for headless runs and drive it to completion, printing progress.
fn run_cli(target: Option<String>, skip_signed: bool) -> i32 {
    let outcome = match load_rules() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Failed to compile rules:\n{e}");
            return 2;
        }
    };
    println!("Compiled {} rule(s).", outcome.rule_names.len());

    let roots: Vec<PathBuf> = match target {
        Some(t) => vec![PathBuf::from(t)],
        None => platform::list_drives()
            .into_iter()
            .filter(|d| d.default_selected)
            .map(|d| d.root)
            .collect(),
    };
    println!(
        "Scanning: {}",
        roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let cfg = scanner::ScanConfig {
        roots,
        extensions: HashSet::new(),
        min_size: None,
        max_size: None,
        skip_signed,
        fast_enum: true,
        threads: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4),
        enabled_rules: HashSet::new(), // empty = report all
        rules: outcome.rules,
    };

    drive_to_completion(cfg)
}

fn run_selftest() -> i32 {
    use std::io::Write;

    let outcome = match load_rules() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Failed to compile rules:\n{e}");
            return 2;
        }
    };
    println!("Compiled {} rule(s).", outcome.rule_names.len());

    // Create a temp folder with a marker file (positive) and a clean file (negative).
    let dir = std::env::temp_dir().join(format!("ac_selftest_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let hit = dir.join("infected.bin");
    let clean = dir.join("clean.bin");
    {
        let mut f = std::fs::File::create(&hit).unwrap();
        let _ = f.write_all(b"....padding....ANTICHEAT_SELFTEST_MARKER_7F3A....padding....");
        let mut g = std::fs::File::create(&clean).unwrap();
        let _ = g.write_all(b"nothing to see here, just a clean file");
    }

    let cfg = scanner::ScanConfig {
        roots: vec![dir.clone()],
        extensions: HashSet::new(),
        min_size: None,
        max_size: None,
        skip_signed: false,
        fast_enum: false,
        threads: 4,
        enabled_rules: HashSet::new(),
        rules: outcome.rules,
    };

    let code = drive_to_completion(cfg);
    let _ = std::fs::remove_dir_all(&dir);
    code
}

fn drive_to_completion(cfg: scanner::ScanConfig) -> i32 {
    let handle = scanner::start_scan(cfg);
    let mut detections = Vec::new();
    let start = Instant::now();

    loop {
        while let Ok(d) = handle.detections.try_recv() {
            println!(
                "  [DETECT] {}  ->  {}  ({} strings)",
                d.path.display(),
                d.rule,
                d.matched_strings
            );
            detections.push(d);
        }
        if handle.is_finished() {
            // Final drain.
            while let Ok(d) = handle.detections.try_recv() {
                println!(
                    "  [DETECT] {}  ->  {}  ({} strings)",
                    d.path.display(),
                    d.rule,
                    d.matched_strings
                );
                detections.push(d);
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let p = &handle.progress;
    println!(
        "Done in {:.2}s — processed {}, scanned {}, skipped(size) {}, skipped(signed) {}, errors {}, detections {}",
        start.elapsed().as_secs_f64(),
        p.processed.load(Ordering::Relaxed),
        p.scanned.load(Ordering::Relaxed),
        p.skipped_size.load(Ordering::Relaxed),
        p.skipped_signed.load(Ordering::Relaxed),
        p.errors.load(Ordering::Relaxed),
        detections.len(),
    );

    i32::from(detections.is_empty() && std::env::args().any(|a| a == "--selftest"))
}

/// Verify NTFS MFT enumeration: enumerate a drive, time it, and confirm a sample
/// of the produced paths actually exist on disk (catches path-reconstruction bugs).
#[cfg(windows)]
fn run_mft(drive: &str) -> i32 {
    use std::sync::atomic::AtomicBool;

    let letter = drive.chars().next().unwrap_or('C');
    let root = PathBuf::from(format!("{}:\\", letter.to_ascii_uppercase()));
    let want: HashSet<String> = HashSet::new();
    let cancel = AtomicBool::new(false);

    let mut count: u64 = 0;
    let mut samples: Vec<PathBuf> = Vec::new();
    let start = Instant::now();
    let mut cb = |p: PathBuf| {
        if samples.len() < 14 {
            samples.push(p);
        }
        count += 1;
        true
    };
    let res = mft::enumerate_volume(&root, &want, &cancel, &mut cb);
    let secs = start.elapsed().as_secs_f64();

    match res {
        Ok(n) => {
            println!(
                "MFT enumerate {}: {} files in {:.2}s ({:.0} files/s)",
                root.display(),
                n,
                secs,
                n as f64 / secs.max(1e-6)
            );
            let mut ok = 0;
            for p in &samples {
                let exists = p.exists();
                if exists {
                    ok += 1;
                }
                println!("  [{}] {}", if exists { "ok" } else { "??" }, p.display());
            }
            println!("sample paths that exist: {}/{}", ok, samples.len());
            i32::from(count == 0)
        }
        Err(e) => {
            eprintln!("MFT enumeration failed: {e}");
            eprintln!("(needs administrator + NTFS; the scanner falls back to a directory walk)");
            2
        }
    }
}
