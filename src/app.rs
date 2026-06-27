//! egui front-end.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText};
use egui_extras::{Column, TableBuilder};

use crate::defender;
use crate::platform::{self, DriveInfo};
use crate::rules::compile_files;
use crate::scanner::{start_scan, Detection, ScanConfig, ScanHandle};

struct RuleFile {
    path: PathBuf,
    enabled: bool,
}

struct RuleEntry {
    namespace: String,
    name: String,
    enabled: bool,
}

struct DriveSel {
    info: DriveInfo,
    selected: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum SizeUnit {
    B,
    KB,
    MB,
    GB,
}

impl SizeUnit {
    fn factor(self) -> u64 {
        match self {
            SizeUnit::B => 1,
            SizeUnit::KB => 1024,
            SizeUnit::MB => 1024 * 1024,
            SizeUnit::GB => 1024 * 1024 * 1024,
        }
    }
    fn label(self) -> &'static str {
        match self {
            SizeUnit::B => "B",
            SizeUnit::KB => "KB",
            SizeUnit::MB => "MB",
            SizeUnit::GB => "GB",
        }
    }
}

#[derive(Default)]
struct UiActions {
    start: bool,
    stop: bool,
    recompile: bool,
    add_rule_files: bool,
    add_rule_folder: bool,
    remove_rule_file: Option<usize>,
    add_folder: bool,
    remove_folder: Option<usize>,
    clear_results: bool,
    export: bool,
}

pub struct ScannerApp {
    // Rules
    rule_files: Vec<RuleFile>,
    compiled: Option<Arc<yara_x::Rules>>,
    rule_entries: Vec<RuleEntry>,
    compile_msg: Option<(bool, String)>, // (is_error, text)

    // Targets
    drives: Vec<DriveSel>,
    extra_folders: Vec<PathBuf>,

    // Filters
    ext_input: String,
    min_size: String,
    max_size: String,
    size_unit: SizeUnit,
    skip_signed: bool,
    fast_enum: bool,
    threads: usize,
    max_threads: usize,

    // Windows Defender exclusion
    defender_exclude: bool,
    defender_active: bool,
    defender_exe: Option<PathBuf>,
    defender_tx: Option<Sender<defender::Cmd>>,
    defender_thread: Option<JoinHandle<()>>,
    defender_note: Arc<Mutex<String>>,

    // Scan state
    handle: Option<ScanHandle>,
    detections: Vec<Detection>,
    result_filter: String,
    frozen_elapsed: Option<Duration>,
    notice: Option<(bool, String)>, // (is_error, text)
}

impl ScannerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        // Light visual polish (egui 0.35 is theme-aware: mutate every style).
        cc.egui_ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 8.0);
            style.spacing.button_padding = egui::vec2(10.0, 6.0);
            style.visuals.panel_fill = Color32::from_rgb(0x15, 0x18, 0x1d);
        });

        let drives = platform::list_drives()
            .into_iter()
            .map(|d| DriveSel {
                selected: d.default_selected,
                info: d,
            })
            .collect();

        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);

        // Auto-load ./rules/*.yar(a) next to the executable / cwd if present.
        let mut rule_files = Vec::new();
        for dir in candidate_rule_dirs() {
            for p in collect_yar(&dir) {
                if !rule_files.iter().any(|r: &RuleFile| r.path == p) {
                    rule_files.push(RuleFile {
                        path: p,
                        enabled: true,
                    });
                }
            }
        }

        // Background worker that serialises Defender exclusion add/remove calls.
        let defender_note = Arc::new(Mutex::new(String::new()));
        let (def_tx, def_rx) = std::sync::mpsc::channel::<defender::Cmd>();
        let note_for_mgr = Arc::clone(&defender_note);
        let defender_thread = std::thread::Builder::new()
            .name("defender".into())
            .spawn(move || defender::run_manager(def_rx, note_for_mgr))
            .ok();

        let mut app = Self {
            rule_files,
            compiled: None,
            rule_entries: Vec::new(),
            compile_msg: None,
            drives,
            extra_folders: Vec::new(),
            ext_input: String::new(),
            min_size: String::new(),
            max_size: String::new(),
            size_unit: SizeUnit::MB,
            skip_signed: true,
            fast_enum: true,
            threads: cores,
            max_threads: (cores * 4).max(8),
            defender_exclude: true,
            defender_active: false,
            defender_exe: None,
            defender_tx: Some(def_tx),
            defender_thread,
            defender_note,
            handle: None,
            detections: Vec::new(),
            result_filter: String::new(),
            frozen_elapsed: None,
            notice: None,
        };
        if !app.rule_files.is_empty() {
            app.recompile();
        }
        app
    }

    // --- state transitions ----------------------------------------------

    fn recompile(&mut self) {
        let files: Vec<PathBuf> = self
            .rule_files
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.path.clone())
            .collect();

        if files.is_empty() {
            self.compiled = None;
            self.rule_entries.clear();
            self.compile_msg = Some((true, "No rule files enabled.".to_string()));
            return;
        }

        match compile_files(&files) {
            Ok(out) => {
                // Preserve per-rule enabled flags across recompiles.
                let prev: HashMap<(String, String), bool> = self
                    .rule_entries
                    .iter()
                    .map(|e| ((e.namespace.clone(), e.name.clone()), e.enabled))
                    .collect();
                self.rule_entries = out
                    .rule_names
                    .iter()
                    .map(|(ns, n)| RuleEntry {
                        enabled: *prev.get(&(ns.clone(), n.clone())).unwrap_or(&true),
                        namespace: ns.clone(),
                        name: n.clone(),
                    })
                    .collect();
                let count = self.rule_entries.len();
                self.compiled = Some(out.rules);
                self.compile_msg = Some((
                    false,
                    format!("Compiled {count} rule(s) from {} file(s).", files.len()),
                ));
            }
            Err(e) => {
                self.compiled = None;
                self.rule_entries.clear();
                self.compile_msg = Some((true, e));
            }
        }
    }

    fn build_config(&self) -> Result<ScanConfig, String> {
        let rules = self
            .compiled
            .clone()
            .ok_or("Rules are not compiled — add and fix your rule files first.")?;

        let enabled_rules: HashSet<String> = self
            .rule_entries
            .iter()
            .filter(|e| e.enabled)
            .map(|e| e.name.clone())
            .collect();
        if enabled_rules.is_empty() {
            return Err("Enable at least one rule to scan with.".to_string());
        }

        let mut roots: Vec<PathBuf> = self
            .drives
            .iter()
            .filter(|d| d.selected)
            .map(|d| d.info.root.clone())
            .collect();
        roots.extend(self.extra_folders.iter().cloned());
        if roots.is_empty() {
            return Err("Select at least one drive or folder to scan.".to_string());
        }

        let extensions: HashSet<String> = self
            .ext_input
            .split(|c| c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\t')
            .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let parse_size = |s: &str| -> Result<Option<u64>, String> {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            let v: f64 = s
                .parse()
                .map_err(|_| format!("'{s}' is not a valid number."))?;
            if v < 0.0 {
                return Err("Size must be ≥ 0.".to_string());
            }
            Ok(Some((v * self.size_unit.factor() as f64) as u64))
        };
        let min_size = parse_size(&self.min_size)?;
        let max_size = parse_size(&self.max_size)?;
        if let (Some(a), Some(b)) = (min_size, max_size) {
            if a > b {
                return Err("Minimum size is larger than maximum size.".to_string());
            }
        }

        Ok(ScanConfig {
            roots,
            extensions,
            min_size,
            max_size,
            skip_signed: self.skip_signed,
            fast_enum: self.fast_enum,
            threads: self.threads.max(1),
            enabled_rules,
            rules,
        })
    }

    fn start(&mut self) {
        match self.build_config() {
            Ok(cfg) => {
                self.detections.clear();
                self.frozen_elapsed = None;
                self.notice = None;
                self.request_defender_exclusion();
                self.handle = Some(start_scan(cfg));
            }
            Err(e) => self.notice = Some((true, e)),
        }
    }

    fn stop(&mut self) {
        if let Some(h) = &self.handle {
            h.stop();
        }
        // The exclusion is also removed when poll() observes completion; doing it
        // here too makes Stop feel immediate.
        self.clear_defender_exclusion();
    }

    fn request_defender_exclusion(&mut self) {
        if !self.defender_exclude || self.defender_active {
            return;
        }
        if let (Some(tx), Ok(exe)) = (&self.defender_tx, std::env::current_exe()) {
            if tx.send(defender::Cmd::Exclude(exe.clone())).is_ok() {
                self.defender_active = true;
                self.defender_exe = Some(exe);
            }
        }
    }

    fn clear_defender_exclusion(&mut self) {
        if !self.defender_active {
            return;
        }
        self.defender_active = false;
        if let (Some(tx), Some(exe)) = (&self.defender_tx, self.defender_exe.take()) {
            let _ = tx.send(defender::Cmd::Unexclude(exe));
        }
    }

    fn poll(&mut self) {
        let mut new = Vec::new();
        let mut finished = false;
        let mut elapsed = None;
        if let Some(h) = &self.handle {
            finished = h.is_finished();
            // While scanning, cap per-frame draining to stay responsive on a
            // detection flood; once finished, drain everything so nothing is lost.
            let cap = if finished { usize::MAX } else { 50_000 };
            let mut drained = 0;
            while let Ok(d) = h.detections.try_recv() {
                new.push(d);
                drained += 1;
                if drained >= cap {
                    break;
                }
            }
            if finished {
                elapsed = Some(h.start.elapsed());
            }
        }
        self.detections.extend(new);
        if finished && self.frozen_elapsed.is_none() {
            self.frozen_elapsed = elapsed;
            self.clear_defender_exclusion();
        }
    }

    fn running(&self) -> bool {
        self.handle
            .as_ref()
            .map(|h| !h.is_finished())
            .unwrap_or(false)
    }

    fn export_csv(&mut self) {
        if self.detections.is_empty() {
            self.notice = Some((true, "Nothing to export yet.".to_string()));
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Export detections")
            .add_filter("CSV", &["csv"])
            .set_file_name("detections.csv")
            .save_file()
        {
            let mut out = String::from("rule,namespace,matched_strings,total_matches,size_bytes,path\n");
            for d in &self.detections {
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    csv_escape(&d.rule),
                    csv_escape(&d.namespace),
                    d.matched_strings,
                    d.total_matches,
                    d.file_size,
                    csv_escape(&d.path.to_string_lossy()),
                ));
            }
            match std::fs::write(&path, out) {
                Ok(_) => self.notice = Some((false, format!("Exported {} detection(s).", self.detections.len()))),
                Err(e) => self.notice = Some((true, format!("Export failed: {e}"))),
            }
        }
    }
}

impl Drop for ScannerApp {
    fn drop(&mut self) {
        // Stop the manager taking new work and let any in-flight add finish,
        // then ensure the exclusion is gone before the process exits.
        self.defender_tx = None;
        if let Some(h) = self.defender_thread.take() {
            let _ = h.join();
        }
        if self.defender_active {
            if let Some(exe) = self.defender_exe.take() {
                let _ = defender::set_process_exclusion(&exe, false);
            }
        }
    }
}

impl eframe::App for ScannerApp {
    // egui 0.35: the app is handed a root `Ui`; panels are shown inside it.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();

        let mut actions = UiActions::default();

        egui::Panel::top("title").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.heading(RichText::new("Loader Scanner").strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new("legitimate · consent-based · local")
                            .small()
                            .color(Color32::from_gray(140)),
                    );
                });
            });
            ui.add_space(6.0);
        });

        egui::Panel::left("config")
            .resizable(true)
            .default_size(470.0)
            .min_size(420.0)
            .max_size(680.0)
            .show(ui, |ui| {
                self.draw_config(ui, &mut actions);
            });

        egui::CentralPanel::default().show(ui, |ui| {
            self.draw_results(ui, &mut actions);
        });

        self.apply_actions(actions);

        // Keep repainting until completion has been *recorded* (frozen_elapsed set
        // by poll on the finished frame). This runs after apply_actions, so a scan
        // started this frame schedules its first repaint, and it closes the race
        // where the scan finishes between poll() and this check.
        if self.handle.is_some() && self.frozen_elapsed.is_none() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
    }
}

impl ScannerApp {
    fn apply_actions(&mut self, a: UiActions) {
        if a.add_rule_files {
            if let Some(files) = rfd::FileDialog::new()
                .set_title("Add YARA rule files")
                .add_filter("YARA rules", &["yar", "yara"])
                .pick_files()
            {
                for p in files {
                    if !self.rule_files.iter().any(|r| r.path == p) {
                        self.rule_files.push(RuleFile {
                            path: p,
                            enabled: true,
                        });
                    }
                }
                self.recompile();
            }
        }
        if a.add_rule_folder {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title("Add a folder of YARA rules")
                .pick_folder()
            {
                for p in collect_yar(&dir) {
                    if !self.rule_files.iter().any(|r| r.path == p) {
                        self.rule_files.push(RuleFile {
                            path: p,
                            enabled: true,
                        });
                    }
                }
                self.recompile();
            }
        }
        if let Some(i) = a.remove_rule_file {
            if i < self.rule_files.len() {
                self.rule_files.remove(i);
                self.recompile();
            }
        }
        if a.add_folder {
            if let Some(dir) = rfd::FileDialog::new()
                .set_title("Add a folder to scan")
                .pick_folder()
            {
                if !self.extra_folders.contains(&dir) {
                    self.extra_folders.push(dir);
                }
            }
        }
        if let Some(i) = a.remove_folder {
            if i < self.extra_folders.len() {
                self.extra_folders.remove(i);
            }
        }
        if a.recompile {
            self.recompile();
        }
        if a.clear_results {
            self.detections.clear();
        }
        if a.export {
            self.export_csv();
        }
        if a.stop {
            self.stop();
        }
        if a.start {
            self.start();
        }
    }

    fn draw_config(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        let running = self.running();

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                // ----- Rules ------------------------------------------------
                section(ui, "1 · YARA rules", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("➕ Add files…").clicked() {
                            actions.add_rule_files = true;
                        }
                        if ui.button("📁 Add folder…").clicked() {
                            actions.add_rule_folder = true;
                        }
                        if ui.button("🔄 Recompile").clicked() {
                            actions.recompile = true;
                        }
                    });

                    if self.rule_files.is_empty() {
                        ui.label(
                            RichText::new("No rule files loaded. Add a .yar/.yara file or a folder.")
                                .italics()
                                .color(Color32::from_gray(150)),
                        );
                    } else {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("rule_files")
                                .max_height(110.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    let mut toggled = false;
                                    for i in 0..self.rule_files.len() {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .checkbox(&mut self.rule_files[i].enabled, "")
                                                .changed()
                                            {
                                                toggled = true;
                                            }
                                            if ui
                                                .small_button("🗑")
                                                .on_hover_text("Remove")
                                                .clicked()
                                            {
                                                actions.remove_rule_file = Some(i);
                                            }
                                            let name = self.rule_files[i]
                                                .path
                                                .file_name()
                                                .map(|s| s.to_string_lossy().into_owned())
                                                .unwrap_or_default();
                                            ui.label(name).on_hover_text(
                                                self.rule_files[i].path.to_string_lossy().to_string(),
                                            );
                                        });
                                    }
                                    if toggled {
                                        actions.recompile = true;
                                    }
                                });
                        });
                    }

                    if let Some((is_err, msg)) = &self.compile_msg {
                        let color = if *is_err {
                            Color32::from_rgb(0xff, 0x6b, 0x6b)
                        } else {
                            Color32::from_rgb(0x7c, 0xd9, 0x92)
                        };
                        ui.label(RichText::new(msg).color(color).monospace());
                    }

                    // Per-rule selection.
                    if !self.rule_entries.is_empty() {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("Rules ({})", self.rule_entries.len()))
                                    .strong(),
                            );
                            if ui.small_button("all").clicked() {
                                for e in &mut self.rule_entries {
                                    e.enabled = true;
                                }
                            }
                            if ui.small_button("none").clicked() {
                                for e in &mut self.rule_entries {
                                    e.enabled = false;
                                }
                            }
                        });
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .id_salt("rule_names")
                                .max_height(140.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    for e in &mut self.rule_entries {
                                        ui.checkbox(&mut e.enabled, &e.name);
                                    }
                                });
                        });
                    }
                });

                // ----- Targets ---------------------------------------------
                section(ui, "2 · Scan targets", |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Drives:");
                        if ui.small_button("all").clicked() {
                            for d in &mut self.drives {
                                d.selected = true;
                            }
                        }
                        if ui.small_button("none").clicked() {
                            for d in &mut self.drives {
                                d.selected = false;
                            }
                        }
                    });
                    for d in &mut self.drives {
                        ui.checkbox(&mut d.selected, &d.info.label);
                    }

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Extra folders:");
                        if ui.small_button("➕ add…").clicked() {
                            actions.add_folder = true;
                        }
                    });
                    for i in 0..self.extra_folders.len() {
                        ui.horizontal(|ui| {
                            if ui.small_button("🗑").clicked() {
                                actions.remove_folder = Some(i);
                            }
                            ui.label(self.extra_folders[i].to_string_lossy().to_string());
                        });
                    }
                });

                // ----- Filters ---------------------------------------------
                section(ui, "3 · Filters & performance", |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Extensions:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.ext_input)
                                .hint_text("exe, dll, jar … (empty = all)")
                                .desired_width(260.0),
                        );
                    });

                    ui.horizontal(|ui| {
                        ui.label("Size:");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.min_size)
                                .hint_text("min")
                                .desired_width(70.0),
                        );
                        ui.label("→");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.max_size)
                                .hint_text("max")
                                .desired_width(70.0),
                        );
                        egui::ComboBox::from_id_salt("size_unit")
                            .selected_text(self.size_unit.label())
                            .width(56.0)
                            .show_ui(ui, |ui| {
                                for u in [SizeUnit::B, SizeUnit::KB, SizeUnit::MB, SizeUnit::GB] {
                                    ui.selectable_value(&mut self.size_unit, u, u.label());
                                }
                            });
                        ui.label(
                            RichText::new("(both optional)")
                                .small()
                                .color(Color32::from_gray(140)),
                        );
                    });

                    ui.checkbox(
                        &mut self.skip_signed,
                        "Skip validly signed executables (faster)",
                    )
                    .on_hover_text(
                        "Large PE files (≥2 MB) with a trusted Authenticode signature are not scanned.",
                    );

                    ui.checkbox(
                        &mut self.defender_exclude,
                        "Bypass Windows Defender for the scanner (much faster · needs admin)",
                    )
                    .on_hover_text(
                        "Temporarily excludes THIS scanner process from Defender so MsMpEng \
                         doesn't re-scan every file you read. Added when a scan starts and \
                         removed automatically when it ends or the app closes.",
                    );

                    ui.checkbox(
                        &mut self.fast_enum,
                        "Fast NTFS file finding via MFT (Everything-style · needs admin)",
                    )
                    .on_hover_text(
                        "Reads the NTFS Master File Table directly to list files on whole-drive \
                         targets almost instantly, instead of walking folders. Falls back to a \
                         normal directory walk on non-NTFS drives or without admin.",
                    );

                    ui.horizontal(|ui| {
                        ui.label("Threads:");
                        ui.add(egui::Slider::new(&mut self.threads, 1..=self.max_threads));
                        ui.label(
                            RichText::new("100% CPU")
                                .small()
                                .color(Color32::from_gray(140)),
                        );
                    });
                });

                ui.add_space(10.0);

                // ----- Controls --------------------------------------------
                ui.horizontal(|ui| {
                    let can_start = !running && self.compiled.is_some();
                    let start = egui::Button::new(
                        RichText::new("▶  START SCAN").strong().size(16.0),
                    )
                    .fill(Color32::from_rgb(0x2e, 0x7d, 0x32))
                    .min_size(egui::vec2(180.0, 38.0));
                    if ui.add_enabled(can_start, start).clicked() {
                        actions.start = true;
                    }

                    let stop = egui::Button::new(RichText::new("■  STOP").strong().size(16.0))
                        .fill(Color32::from_rgb(0x9c, 0x27, 0x2f))
                        .min_size(egui::vec2(110.0, 38.0));
                    if ui.add_enabled(running, stop).clicked() {
                        actions.stop = true;
                    }
                });

                if let Some((is_err, msg)) = &self.notice {
                    let color = if *is_err {
                        Color32::from_rgb(0xff, 0x6b, 0x6b)
                    } else {
                        Color32::from_rgb(0x7c, 0xd9, 0x92)
                    };
                    ui.add_space(4.0);
                    ui.label(RichText::new(msg).color(color));
                }

                let dnote = self
                    .defender_note
                    .lock()
                    .map(|s| s.clone())
                    .unwrap_or_default();
                if !dnote.is_empty() {
                    let color = if dnote.contains("could not") {
                        Color32::from_rgb(0xff, 0xb3, 0x4d)
                    } else {
                        Color32::from_rgb(0x7c, 0xd9, 0x92)
                    };
                    ui.label(RichText::new(dnote).color(color).small());
                }

                ui.add_space(8.0);
            });
    }

    fn draw_results(&mut self, ui: &mut egui::Ui, actions: &mut UiActions) {
        // ----- progress + stats -------------------------------------------
        let (discovered, processed, scanned, skip_sz, skip_sig, errors, bytes, matches, disc_done) =
            if let Some(h) = &self.handle {
                let p = &h.progress;
                (
                    p.discovered.load(Ordering::Relaxed),
                    p.processed.load(Ordering::Relaxed),
                    p.scanned.load(Ordering::Relaxed),
                    p.skipped_size.load(Ordering::Relaxed),
                    p.skipped_signed.load(Ordering::Relaxed),
                    p.errors.load(Ordering::Relaxed),
                    p.bytes_scanned.load(Ordering::Relaxed),
                    p.matches.load(Ordering::Relaxed),
                    p.discovery_done.load(Ordering::Relaxed),
                )
            } else {
                (0, 0, 0, 0, 0, 0, 0, 0, false)
            };

        let elapsed = self
            .frozen_elapsed
            .or_else(|| self.handle.as_ref().map(|h| h.start.elapsed()))
            .unwrap_or_default();
        let secs = elapsed.as_secs_f64().max(1e-6);

        let running = self.running();
        let frac = if discovered > 0 {
            (processed as f32 / discovered as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };

        let status_text = if let Some(h) = &self.handle {
            if running {
                h.progress
                    .status
                    .lock()
                    .map(|s| s.clone())
                    .unwrap_or_default()
            } else if h.cancelled() {
                "Stopped".to_string()
            } else {
                "Completed".to_string()
            }
        } else {
            "Idle — configure on the left and press START".to_string()
        };

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.heading("Progress");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(&status_text).color(Color32::from_gray(170)));
            });
        });

        let bar_text = if discovery_pending(running, disc_done) {
            format!(
                "{} scanned / {} found (still enumerating…)",
                fmt_num(processed),
                fmt_num(discovered)
            )
        } else {
            format!("{} / {}", fmt_num(processed), fmt_num(discovered))
        };
        ui.add(
            egui::ProgressBar::new(frac)
                .text(bar_text)
                .fill(Color32::from_rgb(0x33, 0x88, 0xdd))
                .animate(running),
        );

        ui.add_space(6.0);
        egui::Grid::new("stats")
            .num_columns(4)
            .spacing([18.0, 4.0])
            .show(ui, |ui| {
                stat(ui, "Detections", &fmt_num(matches), matches > 0);
                stat(ui, "Scanned", &fmt_num(scanned), false);
                stat(ui, "Skipped (size)", &fmt_num(skip_sz), false);
                stat(ui, "Skipped (signed)", &fmt_num(skip_sig), false);
                ui.end_row();
                stat(ui, "Errors", &fmt_num(errors), false);
                stat(ui, "Data scanned", &fmt_bytes(bytes), false);
                stat(
                    ui,
                    "Throughput",
                    &format!("{}/s", fmt_num((processed as f64 / secs) as u64)),
                    false,
                );
                stat(ui, "Elapsed", &fmt_duration(elapsed), false);
                ui.end_row();
            });

        ui.separator();

        // ----- results header / controls ----------------------------------
        ui.horizontal(|ui| {
            ui.heading(RichText::new(format!("Detections ({})", self.detections.len())).color(
                if self.detections.is_empty() {
                    Color32::from_gray(200)
                } else {
                    Color32::from_rgb(0xff, 0x8a, 0x65)
                },
            ));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Export CSV").clicked() {
                    actions.export = true;
                }
                if ui.button("Clear").clicked() {
                    actions.clear_results = true;
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.result_filter)
                        .hint_text("filter…")
                        .desired_width(160.0),
                );
            });
        });

        // ----- results table ----------------------------------------------
        let filter = self.result_filter.to_ascii_lowercase();
        let filtered: Vec<&Detection> = self
            .detections
            .iter()
            .filter(|d| {
                filter.is_empty()
                    || d.rule.to_ascii_lowercase().contains(&filter)
                    || d.path.to_string_lossy().to_ascii_lowercase().contains(&filter)
            })
            .collect();

        if filtered.is_empty() {
            ui.add_space(20.0);
            ui.vertical_centered(|ui| {
                let msg = if self.detections.is_empty() {
                    "No detections."
                } else {
                    "No detections match the filter."
                };
                ui.label(
                    RichText::new(msg)
                        .color(Color32::from_gray(140))
                        .size(15.0),
                );
            });
            return;
        }

        let text_height = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::auto().at_least(120.0)) // rule
            .column(Column::auto().at_least(48.0)) // strings
            .column(Column::auto().at_least(70.0)) // size
            .column(Column::remainder().at_least(220.0)) // path
            .header(20.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Rule");
                });
                header.col(|ui| {
                    ui.strong("Hits");
                });
                header.col(|ui| {
                    ui.strong("Size");
                });
                header.col(|ui| {
                    ui.strong("Path");
                });
            })
            .body(|body| {
                body.rows(text_height, filtered.len(), |mut row| {
                    let d = filtered[row.index()];
                    row.col(|ui| {
                        ui.label(
                            RichText::new(&d.rule)
                                .color(Color32::from_rgb(0xff, 0x8a, 0x65))
                                .strong(),
                        )
                        .on_hover_text(format!("namespace: {}", d.namespace));
                    });
                    row.col(|ui| {
                        ui.label(format!("{} ({})", d.matched_strings, d.total_matches))
                            .on_hover_text("matched strings (total matches)");
                    });
                    row.col(|ui| {
                        ui.label(fmt_bytes(d.file_size));
                    });
                    row.col(|ui| {
                        let s = d.path.to_string_lossy();
                        if ui
                            .add(
                                egui::Label::new(s.as_ref())
                                    .sense(egui::Sense::click())
                                    .truncate(),
                            )
                            .on_hover_text("click to copy path")
                            .clicked()
                        {
                            ui.ctx().copy_text(s.to_string());
                        }
                    });
                });
            });
    }
}

// ---------------------------------------------------------------------------
// small UI + formatting helpers
// ---------------------------------------------------------------------------

fn section(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    ui.add_space(6.0);
    ui.label(RichText::new(title).strong().size(15.0).color(Color32::from_rgb(0x8a, 0xb4, 0xf8)));
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
}

fn stat(ui: &mut egui::Ui, label: &str, value: &str, alert: bool) {
    ui.vertical(|ui| {
        ui.label(
            RichText::new(label)
                .small()
                .color(Color32::from_gray(140)),
        );
        let mut t = RichText::new(value).strong().size(16.0);
        if alert {
            t = t.color(Color32::from_rgb(0xff, 0x6b, 0x6b));
        }
        ui.label(t);
    });
}

fn discovery_pending(running: bool, discovery_done: bool) -> bool {
    running && !discovery_done
}

fn candidate_rule_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("rules"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.join("rules"));
        }
    }
    dirs
}

fn collect_yar(folder: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !folder.exists() {
        return out;
    }
    for entry in jwalk::WalkDir::new(folder)
        .skip_hidden(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file() {
            let p = entry.path();
            if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                let e = ext.to_ascii_lowercase();
                if e == "yar" || e == "yara" {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + len / 3);
    for (i, b) in bytes.iter().enumerate() {
        if i != 0 && (len - i) % 3 == 0 {
            out.push(' ');
        }
        out.push(*b as char);
    }
    out
}

fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    let (h, m, sec) = (s / 3600, (s % 3600) / 60, s % 60);
    if h > 0 {
        format!("{h}:{m:02}:{sec:02}")
    } else {
        format!("{m:02}:{sec:02}")
    }
}
