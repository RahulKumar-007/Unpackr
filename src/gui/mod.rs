use anyhow::Result;
use std::path::PathBuf;

#[cfg(feature = "gui")]
mod icons;
#[cfg(feature = "gui")]
mod theme;
#[cfg(feature = "gui")]
mod views_browser;
#[cfg(feature = "gui")]
mod views_library;
#[cfg(feature = "gui")]
mod views_live;
#[cfg(feature = "gui")]
mod views_plan;
#[cfg(feature = "gui")]
mod widgets;

#[cfg(not(feature = "gui"))]
pub fn run_gui(_initial_archive: Option<PathBuf>) -> Result<()> {
    anyhow::bail!("GUI support requires compiling with `--features gui`");
}

#[cfg(feature = "gui")]
pub fn run_gui(initial_archive: Option<PathBuf>) -> Result<()> {
    gui_impl::launch(initial_archive)
}

#[cfg(feature = "gui")]
mod gui_impl {
    use std::collections::{HashSet, VecDeque};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    use anyhow::Result;
    use eframe::egui::{
        self, Align, Color32, CursorIcon, Frame, Key, Layout, Margin, RichText, Rounding,
        ScrollArea, Sense, Stroke, Vec2,
    };
    use serde::{Deserialize, Serialize};

    use crate::archive::{detect_archive_format, ArchiveInspection, ArchiveInspector};
    use crate::cli::bench::{compute_benchmark_report, BenchmarkReport};
    use crate::cli::parse_byte_size;
    use crate::cli::plan::{
        compute_extraction_plan_with_password, compute_quick_check_with_password, ExtractionPlan,
    };
    use crate::extraction::{
        CollisionPolicy, EntryOrder, ExtractionEngine, ExtractionOptions, ExtractionProgress,
        ExtractionSummary, ResumeOptions, DEFAULT_MAX_ENTRIES,
    };
    use crate::reclamation::{
        get_process_rss_bytes, get_volume_info, list_volumes, user_downloads_dir, ReclaimMode,
        VolumeInfo,
    };
    use crate::state::job::global_jobs_dir;
    use crate::state::manifest::ExtractionManifest;
    use crate::state::tracker::{StateTracker, VerificationFailure};

    use super::icons;
    use super::theme::{
        apply_theme, format_bytes_compact, format_bytes_tooltip, format_display_path,
        install_fonts, mix_color, strip_verbatim_prefix, Theme, ThemeMode, FS_11, FS_12, FS_14,
        PATHBAR_HEIGHT, PLAN_DRAWER_BREAKPOINT, PLAN_PANEL_WIDTH, RADIUS_BTN, RADIUS_CARD_LG,
        SIDEBAR_WIDTH, SIDEBAR_WIDTH_COMPACT, SP_12, SP_16, SP_4, SP_8, TOOLBAR_HEIGHT,
    };
    use super::views_browser::{
        archive_stem, build_archive_rows, build_include_patterns, format_badge_label,
        is_archive_drop_extension, list_directory_items, render_archive_icon_view,
        render_archive_list_view, render_fs_browser, toggle_row_selection, DisplayRow,
        FsBrowserItem, SortCol, ViewMode, ARCHIVE_DIALOG_EXTENSIONS,
    };
    use super::views_library::{
        render_history_view, render_queue_view, render_settings_modal, JobRecord,
    };
    use super::views_live::render_live_view;
    use super::views_plan::{
        render_password_modal, render_plan_panel, render_quick_check_modal,
        render_reclaim_confirm_modal, render_resume_banner, QuickCheckModalAction,
    };
    use super::widgets;

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct UiSettings {
        #[serde(default)]
        theme_mode: ThemeMode,
        #[serde(default = "default_min_free")]
        min_free_space: String,
        #[serde(default)]
        max_disk_overhead: String,
        #[serde(default = "default_max_ratio")]
        max_ratio: f64,
        #[serde(default)]
        collision_policy: CollisionPolicy,
        #[serde(default = "default_io_mb")]
        io_buffer_mb: u64,
        #[serde(default = "default_stream_mb")]
        stream_interval_mb: u64,
        #[serde(default)]
        entry_order: EntryOrder,
        #[serde(default = "default_true")]
        enable_sparse: bool,
        #[serde(default)]
        allow_sleep: bool,
        #[serde(default = "default_true")]
        default_dest_subdir: bool,
        #[serde(default)]
        auto_open_dest: bool,
        #[serde(default)]
        notify_on_complete: bool,
    }

    fn default_min_free() -> String {
        "5GiB".to_string()
    }
    fn default_max_ratio() -> f64 {
        100.0
    }
    fn default_io_mb() -> u64 {
        4
    }
    fn default_stream_mb() -> u64 {
        32
    }
    fn default_true() -> bool {
        true
    }

    impl Default for UiSettings {
        fn default() -> Self {
            Self {
                theme_mode: ThemeMode::System,
                min_free_space: default_min_free(),
                max_disk_overhead: String::new(),
                max_ratio: default_max_ratio(),
                collision_policy: CollisionPolicy::Fail,
                io_buffer_mb: default_io_mb(),
                stream_interval_mb: default_stream_mb(),
                entry_order: EntryOrder::Offset,
                enable_sparse: true,
                allow_sleep: false,
                default_dest_subdir: true,
                auto_open_dest: false,
                notify_on_complete: false,
            }
        }
    }

    fn is_password_error(msg: &str) -> bool {
        let lower = msg.to_ascii_lowercase();
        lower.contains("password")
            || lower.contains("encrypted header")
            || lower.contains("encrypted (header")
            || lower.contains("is encrypted")
            || lower.contains("decryption")
    }

    fn settings_path() -> Option<PathBuf> {
        crate::state::job::unpackr_home_dir().map(|h| h.join(".unpackr").join("ui_settings.json"))
    }

    fn load_settings() -> UiSettings {
        settings_path()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_settings(s: &UiSettings) {
        if let Some(path) = settings_path() {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(s) {
                let _ = fs::write(path, json);
            }
        }
    }

    fn recent_archives_path() -> Option<PathBuf> {
        crate::state::job::unpackr_home_dir().map(|h| h.join(".unpackr").join("recent.json"))
    }

    fn load_recent_archives() -> Vec<PathBuf> {
        recent_archives_path()
            .and_then(|p| fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Vec<PathBuf>>(&s).ok())
            .map(|v| v.into_iter().filter(|p| p.is_file()).take(10).collect())
            .unwrap_or_default()
    }

    fn save_recent_archives(list: &[PathBuf]) {
        if let Some(path) = recent_archives_path() {
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string_pretty(list) {
                let _ = fs::write(path, json);
            }
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum NavTarget {
        Archives,
        Queue,
        History,
        Location(PathBuf),
        ArchiveFolder(String),
    }

    #[derive(Debug, Clone)]
    enum BreadcrumbTarget {
        FsPath(PathBuf),
        ArchivePrefix(String),
        None,
    }

    #[derive(Debug, Clone)]
    enum PasswordPurpose {
        Inspect(PathBuf),
        QuickCheck(PathBuf),
        Extract,
        Resume {
            target: String,
            reclaim: bool,
            stream_reclaim: bool,
        },
    }

    impl PasswordPurpose {
        fn display_name(&self, current_archive: Option<&Path>) -> String {
            match self {
                PasswordPurpose::Inspect(p) | PasswordPurpose::QuickCheck(p) => p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.display().to_string()),
                PasswordPurpose::Extract | PasswordPurpose::Resume { .. } => current_archive
                    .and_then(|p| p.file_name())
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "archive".to_string()),
            }
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ActiveTask {
        Extract,
        Verify,
        Benchmark,
    }

    enum WorkerMsg {
        Progress(ExtractionProgress),
        ExtractDone {
            result: Result<ExtractionSummary, String>,
            was_cancelled: bool,
        },
        VerifyDone {
            job_id: String,
            failures: Vec<VerificationFailure>,
        },
        BenchmarkDone(Result<BenchmarkReport, String>),
    }

    enum BgMetaMsg {
        Inspect {
            generation: u64,
            path: PathBuf,
            password: Option<String>,
            result: Result<ArchiveInspection, String>,
        },
        Plan {
            generation: u64,
            result: Box<Result<ExtractionPlan, String>>,
        },
        QuickCheck {
            generation: u64,
            path: PathBuf,
            password: Option<String>,
            result: Result<crate::cli::plan::QuickCheckResult, String>,
        },
    }

    pub struct UnpackrApp {
        settings: UiSettings,
        applied_dark: Option<bool>,
        settings_open: bool,
        plan_drawer_open: bool,

        // Navigation
        nav: NavTarget,
        back_stack: Vec<NavTarget>,
        forward_stack: Vec<NavTarget>,
        view_mode: ViewMode,
        search_query: String,
        focus_search: bool,

        // Loaded archive & plan
        archive_path: Option<PathBuf>,
        dest_path: String,
        inspection: Option<ArchiveInspection>,
        inspection_error: Option<String>,
        plan: Option<ExtractionPlan>,
        existing_manifest: Option<ExtractionManifest>,
        dismissed_resume_banner: bool,

        // Reclaim option (strictly OFF by default!)
        reclaim_archive: bool,
        stream_reclaim: bool,
        reclaim_mode: ReclaimMode,
        active_job_reclaim: bool,
        confirm_reclaim_modal: bool,
        confirm_delete_skeleton: bool,
        quick_check_result: Option<crate::cli::plan::QuickCheckResult>,

        // In-memory-only password state (NEVER persisted to disk or logs!)
        session_password: Option<String>,
        password_modal: Option<PasswordPurpose>,
        password_input: String,
        password_error: Option<String>,
        password_focus: bool,
        last_extract_purpose: Option<PasswordPurpose>,

        // Browser state + caches (avoid per-frame fs crawl / sorting)
        expanded_folders: HashSet<String>,
        expanded_version: u64,
        selected_archive_entry: Option<String>,
        selected_include_paths: HashSet<String>,
        selected_fs_entry: Option<PathBuf>,
        sort_col: SortCol,
        sort_asc: bool,

        cached_fs_key: Option<(PathBuf, String)>,
        cached_fs_items: Vec<FsBrowserItem>,
        last_fs_refresh: Instant,

        cached_rows_key: Option<(PathBuf, String, String, SortCol, bool, u64)>,
        cached_rows: Vec<DisplayRow>,

        // Live extraction worker (mpsc channel; never blocks UI thread)
        worker_rx: Option<Receiver<WorkerMsg>>,
        // Background metadata worker (inspect / plan / quick-check; never stalls UI frame loop)
        bg_meta_tx: std::sync::mpsc::Sender<BgMetaMsg>,
        bg_meta_rx: Receiver<BgMetaMsg>,
        inspect_gen: u64,
        inspect_in_flight: bool,
        plan_gen: u64,
        plan_in_flight: bool,
        quick_check_gen: u64,
        quick_check_in_flight: bool,
        active_task: Option<ActiveTask>,
        cancel_token: Option<Arc<AtomicBool>>,
        pause_token: Option<Arc<AtomicBool>>,
        is_paused: bool,
        is_stopping: bool,
        show_live_view: bool,
        live_progress: Option<ExtractionProgress>,
        last_summary: Option<ExtractionSummary>,
        last_crc_failures: usize,
        free_space_samples: VecDeque<(f64, u64)>,
        cached_rss_bytes: Option<u64>,
        last_rss_poll: Instant,

        // Library & locations
        recent_archives: Vec<PathBuf>,
        jobs: Vec<JobRecord>,
        last_verification: Option<(String, Vec<VerificationFailure>)>,
        last_bench_report: Option<BenchmarkReport>,
        volumes: Vec<VolumeInfo>,
        last_vol_poll: Instant,
        status_toast: Option<(String, bool, Instant)>,
        last_window_title: String,
    }

    impl UnpackrApp {
        pub fn new(cc: &eframe::CreationContext<'_>, initial_archive: Option<PathBuf>) -> Self {
            install_fonts(&cc.egui_ctx);
            let settings = load_settings();
            let initial_theme =
                Theme::resolve(settings.theme_mode, cc.integration_info.system_theme);
            apply_theme(&cc.egui_ctx, &initial_theme);

            let initial_nav = user_downloads_dir()
                .map(NavTarget::Location)
                .unwrap_or(NavTarget::Archives);

            let (bg_meta_tx, bg_meta_rx) = std::sync::mpsc::channel();
            let mut app = Self {
                settings,
                applied_dark: Some(initial_theme.is_dark),
                settings_open: false,
                plan_drawer_open: false,
                nav: initial_nav,
                back_stack: Vec::new(),
                forward_stack: Vec::new(),
                view_mode: ViewMode::List,
                search_query: String::new(),
                focus_search: false,
                archive_path: None,
                dest_path: String::new(),
                inspection: None,
                inspection_error: None,
                plan: None,
                existing_manifest: None,
                dismissed_resume_banner: false,
                reclaim_archive: false,
                stream_reclaim: false,
                reclaim_mode: ReclaimMode::Auto,
                active_job_reclaim: false,
                confirm_reclaim_modal: false,
                confirm_delete_skeleton: false,
                quick_check_result: None,
                session_password: None,
                password_modal: None,
                password_input: String::new(),
                password_error: None,
                password_focus: false,
                last_extract_purpose: None,
                expanded_folders: HashSet::new(),
                expanded_version: 0,
                selected_archive_entry: None,
                selected_include_paths: HashSet::new(),
                selected_fs_entry: None,
                sort_col: SortCol::Name,
                sort_asc: true,
                cached_fs_key: None,
                cached_fs_items: Vec::new(),
                last_fs_refresh: Instant::now(),
                cached_rows_key: None,
                cached_rows: Vec::new(),
                worker_rx: None,
                bg_meta_tx,
                bg_meta_rx,
                inspect_gen: 0,
                inspect_in_flight: false,
                plan_gen: 0,
                plan_in_flight: false,
                quick_check_gen: 0,
                quick_check_in_flight: false,
                active_task: None,
                cancel_token: None,
                pause_token: None,
                is_paused: false,
                is_stopping: false,
                show_live_view: false,
                live_progress: None,
                last_summary: None,
                last_crc_failures: 0,
                free_space_samples: VecDeque::with_capacity(600),
                cached_rss_bytes: get_process_rss_bytes(),
                last_rss_poll: Instant::now(),
                recent_archives: load_recent_archives(),
                jobs: Vec::new(),
                last_verification: None,
                last_bench_report: None,
                volumes: list_volumes(),
                last_vol_poll: Instant::now(),
                status_toast: None,
                last_window_title: "Unpackr".to_string(),
            };

            app.refresh_jobs();
            if let Some(path) = initial_archive {
                app.open_archive(path);
            }
            app
        }

        fn has_modal_open(&self) -> bool {
            self.confirm_reclaim_modal
                || self.confirm_delete_skeleton
                || self.settings_open
                || self.quick_check_result.is_some()
                || self.password_modal.is_some()
        }

        fn clear_passwords(&mut self) {
            self.session_password = None;
            self.password_input.clear();
            self.password_error = None;
            self.password_focus = false;
        }

        fn prompt_password(&mut self, purpose: PasswordPurpose, error_note: Option<String>) {
            self.password_input.clear();
            self.password_error = error_note;
            self.password_focus = true;
            self.password_modal = Some(purpose);
        }

        fn active_task_label(&self) -> Option<&'static str> {
            match self.active_task {
                Some(ActiveTask::Extract) => Some("Extracting…"),
                Some(ActiveTask::Verify) => Some("Verifying…"),
                Some(ActiveTask::Benchmark) => Some("Benchmarking…"),
                None => None,
            }
        }

        fn set_toast(&mut self, msg: impl Into<String>, is_error: bool) {
            self.status_toast = Some((msg.into(), is_error, Instant::now()));
        }

        fn navigate_to(&mut self, target: NavTarget) {
            if self.nav != target {
                self.back_stack.push(self.nav.clone());
                self.forward_stack.clear();
                self.nav = target;
            }
            self.show_live_view = false;
        }

        fn go_back(&mut self) {
            if let Some(prev) = self.back_stack.pop() {
                self.forward_stack.push(self.nav.clone());
                self.nav = prev;
                self.show_live_view = false;
            }
        }

        fn go_forward(&mut self) {
            if let Some(next) = self.forward_stack.pop() {
                self.back_stack.push(self.nav.clone());
                self.nav = next;
                self.show_live_view = false;
            }
        }

        fn get_cached_fs_items(&mut self, dir: &Path) -> &[FsBrowserItem] {
            let key = (dir.to_path_buf(), self.search_query.clone());
            let stale = self.last_fs_refresh.elapsed() >= Duration::from_secs(5);
            if self.cached_fs_key.as_ref() != Some(&key) || stale {
                self.cached_fs_items = list_directory_items(dir, &self.search_query);
                self.cached_fs_key = Some(key);
                self.last_fs_refresh = Instant::now();
            }
            &self.cached_fs_items
        }

        fn get_cached_archive_rows(&mut self, prefix: &str) -> &[DisplayRow] {
            let Some(ref ap) = self.archive_path else {
                self.cached_rows.clear();
                return &self.cached_rows;
            };
            let Some(ref insp) = self.inspection else {
                self.cached_rows.clear();
                return &self.cached_rows;
            };
            let key = (
                ap.clone(),
                prefix.to_string(),
                self.search_query.clone(),
                self.sort_col,
                self.sort_asc,
                self.expanded_version,
            );
            if self.cached_rows_key.as_ref() != Some(&key) {
                self.cached_rows = build_archive_rows(
                    insp,
                    prefix,
                    &self.expanded_folders,
                    &self.search_query,
                    self.sort_col,
                    self.sort_asc,
                );
                self.cached_rows_key = Some(key);
            }
            &self.cached_rows
        }

        fn parse_optional_size(raw: &str) -> Result<Option<u64>, String> {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                parse_byte_size(trimmed).map(Some)
            }
        }

        fn open_archive(&mut self, path: PathBuf) {
            self.clear_passwords();
            self.open_archive_with_password(path, None);
        }

        fn open_archive_with_password(&mut self, path: PathBuf, password: Option<String>) {
            if !path.is_file() {
                self.set_toast(format!("File not found: {}", path.display()), true);
                return;
            }
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let default_dest = if self.settings.default_dest_subdir {
                parent.join(archive_stem(&path))
            } else {
                parent.to_path_buf()
            };

            self.archive_path = Some(path.clone());
            self.dest_path = default_dest.display().to_string();
            self.expanded_folders.clear();
            self.expanded_version = self.expanded_version.wrapping_add(1);
            self.cached_rows_key = None;
            self.selected_archive_entry = None;
            self.selected_include_paths.clear();
            self.search_query.clear();
            self.dismissed_resume_banner = false;
            self.reclaim_archive = false;
            self.stream_reclaim = false;
            self.reclaim_mode = ReclaimMode::Auto;
            self.last_summary = None;
            self.show_live_view = false;

            let path_key = format_display_path(&path);
            self.recent_archives
                .retain(|p| format_display_path(p) != path_key);
            self.recent_archives.insert(0, path.clone());
            self.recent_archives.truncate(10);
            save_recent_archives(&self.recent_archives);

            self.inspect_gen = self.inspect_gen.wrapping_add(1);
            let gen = self.inspect_gen;
            self.inspect_in_flight = true;
            self.inspection = None;
            self.inspection_error = None;
            self.plan = None;
            self.plan_gen = self.plan_gen.wrapping_add(1);
            self.plan_in_flight = false;
            self.navigate_to(NavTarget::ArchiveFolder(String::new()));

            let tx = self.bg_meta_tx.clone();
            let path_bg = path.clone();
            let pw_bg = password.clone();
            let _ = std::thread::Builder::new()
                .name("unpackr-inspect".to_string())
                .spawn(move || {
                    let pw_bytes = pw_bg.as_deref().map(|s| s.as_bytes());
                    let result = ArchiveInspector::inspect_with_password(&path_bg, pw_bytes)
                        .map_err(|e| e.to_string());
                    let _ = tx.send(BgMetaMsg::Inspect {
                        generation: gen,
                        path: path_bg,
                        password: pw_bg,
                        result,
                    });
                });
        }

        fn pick_archive_dialog(&mut self) {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Archives (ZIP, RAR, TAR, 7z)", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("All files", &["*"])
                .pick_file()
            {
                self.open_archive(path);
            }
        }

        fn run_quick_check(&mut self, path: PathBuf) {
            self.run_quick_check_with_password(path, None);
        }

        fn run_quick_check_with_password(&mut self, path: PathBuf, password: Option<String>) {
            let dest = path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."));
            self.quick_check_gen = self.quick_check_gen.wrapping_add(1);
            let gen = self.quick_check_gen;
            self.quick_check_in_flight = true;
            let tx = self.bg_meta_tx.clone();
            let path_bg = path.clone();
            let pw_bg = password.clone();
            let _ = std::thread::Builder::new()
                .name("unpackr-quickcheck".to_string())
                .spawn(move || {
                    let pw_bytes = pw_bg.as_deref().map(|s| s.as_bytes());
                    let result =
                        compute_quick_check_with_password(&path_bg, &dest, Some(0), pw_bytes)
                            .map_err(|e| e.to_string());
                    let _ = tx.send(BgMetaMsg::QuickCheck {
                        generation: gen,
                        path: path_bg,
                        password: pw_bg,
                        result,
                    });
                });
        }

        fn quick_check_dialog(&mut self) {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Archives (ZIP, RAR, TAR, 7z)", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("All files", &["*"])
                .pick_file()
            {
                self.run_quick_check(path);
            }
        }

        fn pick_benchmark_archive_dialog(&mut self) {
            if let Some(path) = rfd::FileDialog::new()
                .add_filter("Archives (ZIP, RAR, TAR, 7z)", ARCHIVE_DIALOG_EXTENSIONS)
                .add_filter("All files", &["*"])
                .pick_file()
            {
                self.start_benchmark_for(Some(path));
            }
        }

        fn pick_dest_dialog(&mut self) {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                self.dest_path = dir.display().to_string();
                self.dismissed_resume_banner = false;
                self.recompute_plan();
                self.check_existing_manifest();
            }
        }

        fn recompute_plan(&mut self) {
            self.plan_gen = self.plan_gen.wrapping_add(1);
            let gen = self.plan_gen;
            let Some(ref arch) = self.archive_path else {
                self.plan = None;
                self.plan_in_flight = false;
                return;
            };
            if self.inspection.is_none() {
                self.plan = None;
                self.plan_in_flight = false;
                return;
            }
            let dest = if self.dest_path.trim().is_empty() {
                PathBuf::from(".")
            } else {
                PathBuf::from(self.dest_path.trim())
            };
            let min_free = Self::parse_optional_size(&self.settings.min_free_space)
                .ok()
                .flatten();
            let arch_bg = arch.clone();
            let pw_bg = self.session_password.clone();
            let tx = self.bg_meta_tx.clone();
            self.plan_in_flight = true;
            let _ = std::thread::Builder::new()
                .name("unpackr-plan".to_string())
                .spawn(move || {
                    let pw_bytes = pw_bg.as_deref().map(|s| s.as_bytes());
                    let result =
                        compute_extraction_plan_with_password(&arch_bg, &dest, min_free, pw_bytes)
                            .map_err(|e| e.to_string());
                    let _ = tx.send(BgMetaMsg::Plan {
                        generation: gen,
                        result: Box::new(result),
                    });
                });
        }

        fn poll_bg_meta(&mut self, ctx: &egui::Context) {
            let mut msgs = Vec::new();
            while let Ok(msg) = self.bg_meta_rx.try_recv() {
                msgs.push(msg);
            }
            for msg in msgs {
                match msg {
                    BgMetaMsg::Inspect {
                        generation,
                        path,
                        password,
                        result,
                    } => {
                        if generation != self.inspect_gen {
                            continue;
                        }
                        self.inspect_in_flight = false;
                        match result {
                            Ok(insp) => {
                                self.session_password = password;
                                self.password_modal = None;
                                self.password_input.clear();
                                self.password_error = None;
                                self.inspection = Some(insp);
                                self.inspection_error = None;
                                self.recompute_plan();
                                self.check_existing_manifest();
                            }
                            Err(msg) => {
                                if is_password_error(&msg) {
                                    let note = if password.is_some() {
                                        Some(
                                            "Incorrect password or encrypted headers. Please try again."
                                                .to_string(),
                                        )
                                    } else {
                                        None
                                    };
                                    self.session_password = None;
                                    self.inspection = None;
                                    self.plan = None;
                                    self.inspection_error = Some(msg);
                                    self.prompt_password(PasswordPurpose::Inspect(path), note);
                                } else {
                                    self.clear_passwords();
                                    self.inspection = None;
                                    self.plan = None;
                                    self.inspection_error = Some(msg.clone());
                                    self.set_toast(
                                        format!("Failed to inspect archive: {}", msg),
                                        true,
                                    );
                                }
                            }
                        }
                    }
                    BgMetaMsg::Plan { generation, result } => {
                        if generation != self.plan_gen {
                            continue;
                        }
                        self.plan_in_flight = false;
                        if let Ok(plan) = *result {
                            self.plan = Some(plan);
                        }
                    }
                    BgMetaMsg::QuickCheck {
                        generation,
                        path,
                        password,
                        result,
                    } => {
                        if generation != self.quick_check_gen {
                            continue;
                        }
                        self.quick_check_in_flight = false;
                        match result {
                            Ok(res) => {
                                self.password_modal = None;
                                self.password_input.clear();
                                self.password_error = None;
                                self.quick_check_result = Some(res);
                            }
                            Err(msg) => {
                                if is_password_error(&msg) {
                                    let note = if password.is_some() {
                                        Some("Incorrect password. Please try again.".to_string())
                                    } else {
                                        None
                                    };
                                    self.prompt_password(PasswordPurpose::QuickCheck(path), note);
                                } else {
                                    self.password_input.clear();
                                    self.password_error = None;
                                    self.set_toast(format!("Quick check failed: {}", msg), true);
                                }
                            }
                        }
                    }
                }
            }
            if self.inspect_in_flight || self.plan_in_flight || self.quick_check_in_flight {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }

        fn check_existing_manifest(&mut self) {
            let dest = PathBuf::from(self.dest_path.trim());
            let mp = dest.join(".unpackr").join("manifest.json");
            if mp.is_file() {
                if let Ok(m) = ExtractionManifest::load(&mp) {
                    if m.pending_count() > 0 || m.failed_count() > 0 || m.extracting_count() > 0 {
                        self.existing_manifest = Some(m);
                        return;
                    }
                }
            }
            self.existing_manifest = None;
        }

        fn refresh_jobs(&mut self) {
            let mut discovered = Vec::new();
            let mut seen = HashSet::new();

            if !self.dest_path.trim().is_empty() {
                let mp = PathBuf::from(self.dest_path.trim())
                    .join(".unpackr")
                    .join("manifest.json");
                if mp.is_file() {
                    if let Ok(m) = ExtractionManifest::load(&mp) {
                        seen.insert(m.job_id.clone());
                        discovered.push(JobRecord {
                            manifest_path: mp,
                            manifest: m,
                        });
                    }
                }
            }

            if let Some(global_dir) = global_jobs_dir() {
                if let Ok(rd) = fs::read_dir(global_dir) {
                    for entry in rd.flatten() {
                        let gmp = entry.path().join("manifest.json");
                        if !gmp.is_file() {
                            continue;
                        }
                        if let Ok(gm) = ExtractionManifest::load(&gmp) {
                            let dmp = gm.destination.join(".unpackr").join("manifest.json");
                            if !dmp.is_file() {
                                continue;
                            }
                            if seen.contains(&gm.job_id) {
                                continue;
                            }
                            if let Ok(auth) = ExtractionManifest::load(&dmp) {
                                seen.insert(auth.job_id.clone());
                                discovered.push(JobRecord {
                                    manifest_path: dmp,
                                    manifest: auth,
                                });
                            }
                        }
                    }
                }
            }

            discovered.sort_by_key(|a| std::cmp::Reverse(a.manifest.updated_at_unix));
            self.jobs = discovered;
        }

        fn active_drive_info(&self) -> Option<VolumeInfo> {
            let target_path = if !self.dest_path.trim().is_empty() {
                PathBuf::from(self.dest_path.trim())
            } else if let Some(ref a) = self.archive_path {
                a.clone()
            } else if let NavTarget::Location(ref p) = self.nav {
                p.clone()
            } else {
                PathBuf::from(".")
            };
            get_volume_info(&target_path).or_else(|| self.volumes.first().cloned())
        }

        fn start_extraction(&mut self) {
            if self.worker_rx.is_some() {
                return;
            }
            let Some(archive_path) = self.archive_path.clone() else {
                return;
            };
            let destination = PathBuf::from(self.dest_path.trim());
            let min_free_bytes = match Self::parse_optional_size(&self.settings.min_free_space) {
                Ok(v) => v,
                Err(e) => {
                    self.set_toast(format!("Invalid Min Free Space: {}", e), true);
                    return;
                }
            };
            let max_disk_overhead =
                match Self::parse_optional_size(&self.settings.max_disk_overhead) {
                    Ok(v) => v,
                    Err(e) => {
                        self.set_toast(format!("Invalid Max Overhead: {}", e), true);
                        return;
                    }
                };

            let has_encrypted = self
                .inspection
                .as_ref()
                .map(|i| i.entries.iter().any(|e| e.is_encrypted()))
                .unwrap_or(false);
            if has_encrypted && self.session_password.is_none() {
                self.prompt_password(PasswordPurpose::Extract, None);
                return;
            }

            let has_subset = !self.selected_include_paths.is_empty();
            let include_patterns = if has_subset {
                build_include_patterns(&self.selected_include_paths)
            } else {
                Vec::new()
            };
            let reclaim_allowed = !has_subset
                && self
                    .inspection
                    .as_ref()
                    .map(|i| i.reclaim_supported)
                    .unwrap_or(false);
            let stream_allowed = !has_subset
                && self
                    .inspection
                    .as_ref()
                    .map(|i| i.reclaim_supported && i.stream_reclaim_supported)
                    .unwrap_or(false);
            let tail_truncate_allowed = !has_subset
                && self
                    .inspection
                    .as_ref()
                    .map(|i| i.tail_truncate_supported())
                    .unwrap_or(false);
            let is_solid = self
                .inspection
                .as_ref()
                .map(|i| i.is_solid)
                .unwrap_or(false);
            let effective_reclaim = self.reclaim_archive && reclaim_allowed;
            let effective_stream = effective_reclaim && self.stream_reclaim && stream_allowed;
            let effective_mode = if !effective_reclaim
                || (!tail_truncate_allowed && self.reclaim_mode == ReclaimMode::TailTruncate)
            {
                ReclaimMode::Auto
            } else {
                self.reclaim_mode
            };
            let effective_order = if is_solid {
                EntryOrder::Offset
            } else {
                self.settings.entry_order
            };
            if !reclaim_allowed {
                self.reclaim_archive = false;
                self.stream_reclaim = false;
                self.reclaim_mode = ReclaimMode::Auto;
            } else {
                if !stream_allowed {
                    self.stream_reclaim = false;
                }
                if !tail_truncate_allowed && self.reclaim_mode == ReclaimMode::TailTruncate {
                    self.reclaim_mode = ReclaimMode::Auto;
                }
            }

            let options = ExtractionOptions {
                destination,
                collision_policy: self.settings.collision_policy,
                enable_sparse: self.settings.enable_sparse,
                max_compression_ratio: self.settings.max_ratio.max(1.0),
                reclaim_archive: effective_reclaim,
                state_dir: None,
                verbose: false,
                quiet: true,
                max_total_size: None,
                max_file_size: None,
                max_entries: Some(DEFAULT_MAX_ENTRIES),
                stream_reclaim: effective_stream,
                min_free_bytes,
                max_disk_overhead,
                stream_reclaim_interval_bytes: self.settings.stream_interval_mb.max(1)
                    * 1024
                    * 1024,
                io_buffer_bytes: (self.settings.io_buffer_mb.clamp(1, 64) as usize) * 1024 * 1024,
                allow_sleep: self.settings.allow_sleep,
                delete_archive_after_verify: false,
                entry_order: effective_order,
                password: self.session_password.clone(),
                reclaim_mode: effective_mode,
                include_patterns,
                exclude_patterns: Vec::new(),
                dry_run: false,
                fast_verify: false,
            };

            self.last_extract_purpose = Some(PasswordPurpose::Extract);

            let (tx, rx) = mpsc::channel::<WorkerMsg>();
            let cancel = Arc::new(AtomicBool::new(false));
            let pause = Arc::new(AtomicBool::new(false));
            let cancel_c = Arc::clone(&cancel);
            let pause_c = Arc::clone(&pause);
            let cancel_check = Arc::clone(&cancel);

            self.worker_rx = Some(rx);
            self.active_task = Some(ActiveTask::Extract);
            self.cancel_token = Some(cancel);
            self.pause_token = Some(pause);
            self.active_job_reclaim = effective_reclaim;
            self.is_paused = false;
            self.is_stopping = false;
            self.show_live_view = true;
            self.live_progress = None;
            self.last_summary = None;
            self.last_crc_failures = 0;
            self.free_space_samples.clear();

            thread::spawn(move || {
                let tx_prog = tx.clone();
                let res = ExtractionEngine::extract_with_progress_and_control(
                    &archive_path,
                    &options,
                    move |prog| {
                        let _ = tx_prog.send(WorkerMsg::Progress(prog));
                    },
                    Some(cancel_c),
                    Some(pause_c),
                );
                let was_cancelled = cancel_check.load(Ordering::Relaxed);
                let _ = tx.send(WorkerMsg::ExtractDone {
                    result: res.map_err(|e| e.to_string()),
                    was_cancelled,
                });
            });
        }

        fn start_resume(&mut self, target: String, reclaim: bool, stream_reclaim: bool) {
            if self.worker_rx.is_some() {
                return;
            }
            let min_free_bytes = Self::parse_optional_size(&self.settings.min_free_space)
                .ok()
                .flatten();
            let max_disk_overhead = Self::parse_optional_size(&self.settings.max_disk_overhead)
                .ok()
                .flatten();
            let options = ResumeOptions {
                destination_override: None,
                archive_override: None,
                retry_failed: true,
                verify_existing: false,
                collision_policy: Some(self.settings.collision_policy),
                enable_sparse: self.settings.enable_sparse,
                max_compression_ratio: self.settings.max_ratio.max(1.0),
                reclaim_archive: reclaim,
                verbose: false,
                quiet: true,
                max_total_size: None,
                max_file_size: None,
                max_entries: Some(DEFAULT_MAX_ENTRIES),
                stream_reclaim: reclaim && stream_reclaim,
                min_free_bytes,
                max_disk_overhead,
                stream_reclaim_interval_bytes: self.settings.stream_interval_mb.max(1)
                    * 1024
                    * 1024,
                io_buffer_bytes: (self.settings.io_buffer_mb.clamp(1, 64) as usize) * 1024 * 1024,
                allow_sleep: self.settings.allow_sleep,
                delete_archive_after_verify: false,
                entry_order: self.settings.entry_order,
                password: self.session_password.clone(),
                reclaim_mode: self.reclaim_mode,
                include_patterns: Vec::new(),
                exclude_patterns: Vec::new(),
                dry_run: false,
            };

            self.last_extract_purpose = Some(PasswordPurpose::Resume {
                target: target.clone(),
                reclaim,
                stream_reclaim,
            });

            let (tx, rx) = mpsc::channel::<WorkerMsg>();
            let cancel = Arc::new(AtomicBool::new(false));
            let pause = Arc::new(AtomicBool::new(false));
            let cancel_c = Arc::clone(&cancel);
            let pause_c = Arc::clone(&pause);
            let cancel_check = Arc::clone(&cancel);

            self.worker_rx = Some(rx);
            self.active_task = Some(ActiveTask::Extract);
            self.cancel_token = Some(cancel);
            self.pause_token = Some(pause);
            self.active_job_reclaim = reclaim;
            self.is_paused = false;
            self.is_stopping = false;
            self.show_live_view = true;
            self.live_progress = None;
            self.last_summary = None;
            self.last_crc_failures = 0;
            self.free_space_samples.clear();

            thread::spawn(move || {
                let tx_prog = tx.clone();
                let res = ExtractionEngine::resume_with_progress_and_control(
                    &target,
                    &options,
                    move |prog| {
                        let _ = tx_prog.send(WorkerMsg::Progress(prog));
                    },
                    Some(cancel_c),
                    Some(pause_c),
                );
                let was_cancelled = cancel_check.load(Ordering::Relaxed);
                let _ = tx.send(WorkerMsg::ExtractDone {
                    result: res.map_err(|e| e.to_string()),
                    was_cancelled,
                });
            });
        }

        fn start_verify(&mut self, manifest_path: PathBuf, job_id: String) {
            if self.worker_rx.is_some() {
                return;
            }
            let (tx, rx) = mpsc::channel::<WorkerMsg>();
            self.worker_rx = Some(rx);
            self.active_task = Some(ActiveTask::Verify);
            thread::spawn(move || {
                let failures = match StateTracker::load_from_file(&manifest_path) {
                    Ok(tracker) => tracker.verify_extracted_output(),
                    Err(e) => vec![VerificationFailure {
                        entry_name: "manifest.json".to_string(),
                        path: manifest_path,
                        reason: format!("Failed to load manifest: {}", e),
                    }],
                };
                let _ = tx.send(WorkerMsg::VerifyDone { job_id, failures });
            });
        }

        fn start_benchmark_for(&mut self, archive: Option<PathBuf>) {
            if self.worker_rx.is_some() {
                return;
            }
            let (tx, rx) = mpsc::channel::<WorkerMsg>();
            self.worker_rx = Some(rx);
            self.active_task = Some(ActiveTask::Benchmark);
            thread::spawn(move || {
                let res = compute_benchmark_report(archive, 6, 3, true, false);
                let _ = tx.send(WorkerMsg::BenchmarkDone(res.map_err(|e| e.to_string())));
            });
        }

        fn toggle_pause(&mut self) {
            if let Some(ref p) = self.pause_token {
                let next = !p.load(Ordering::Relaxed);
                p.store(next, Ordering::Relaxed);
                self.is_paused = next;
            }
        }

        fn request_stop_safely(&mut self) {
            if let Some(ref c) = self.cancel_token {
                c.store(true, Ordering::Relaxed);
                self.is_stopping = true;
                if let Some(ref p) = self.pause_token {
                    p.store(false, Ordering::Relaxed);
                }
            }
        }

        fn poll_worker(&mut self, ctx: &egui::Context) {
            let mut msgs = Vec::new();
            if let Some(ref rx) = self.worker_rx {
                while let Ok(msg) = rx.try_recv() {
                    msgs.push(msg);
                }
            }
            let mut finished = false;
            for msg in msgs {
                match msg {
                    WorkerMsg::Progress(prog) => {
                        if let Some(fb) = prog.free_bytes {
                            let should_push = self
                                .free_space_samples
                                .back()
                                .map(|(ts, _)| prog.elapsed_secs - *ts >= 0.5)
                                .unwrap_or(true);
                            if should_push {
                                self.free_space_samples.push_back((prog.elapsed_secs, fb));
                                while let Some((oldest, _)) = self.free_space_samples.front() {
                                    if prog.elapsed_secs - *oldest > 600.0 {
                                        self.free_space_samples.pop_front();
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                        self.last_crc_failures = self.last_crc_failures.max(prog.crc_failures);
                        // Only accept worker's is_paused if it matches requested pause_token (no flicker)
                        if let Some(ref pt) = self.pause_token {
                            if prog.is_paused == pt.load(Ordering::Relaxed) {
                                self.is_paused = prog.is_paused;
                            }
                        }
                        self.live_progress = Some(prog);
                    }
                    WorkerMsg::ExtractDone {
                        result,
                        was_cancelled,
                    } => {
                        finished = true;
                        self.active_task = None;
                        self.is_paused = false;
                        self.is_stopping = false;
                        self.cancel_token = None;
                        self.pause_token = None;
                        match result {
                            Ok(sum) => {
                                self.clear_passwords();
                                self.last_extract_purpose = None;
                                self.last_summary = Some(sum.clone());
                                let summary_msg = format!(
                                    "Extraction complete: {} files verified ({:.0} MiB/s)",
                                    sum.extracted_files, sum.throughput_mb_per_sec
                                );
                                self.set_toast(summary_msg.clone(), false);
                                if self.settings.notify_on_complete {
                                    send_os_notification("Unpackr — Complete", &summary_msg);
                                }
                                if self.settings.auto_open_dest && !self.dest_path.trim().is_empty()
                                {
                                    open_in_file_manager(Path::new(self.dest_path.trim()));
                                }
                            }
                            Err(err) => {
                                if was_cancelled {
                                    self.clear_passwords();
                                    self.last_extract_purpose = None;
                                    self.set_toast(
                                        "Stopped safely. Manifest saved for resume.",
                                        false,
                                    );
                                } else if is_password_error(&err) {
                                    let had_pw = self.session_password.is_some();
                                    self.clear_passwords();
                                    if let Some(purpose) = self.last_extract_purpose.take() {
                                        let note = if had_pw {
                                            Some("Incorrect password or decryption failed. Please try again.".to_string())
                                        } else {
                                            None
                                        };
                                        self.prompt_password(purpose, note);
                                    } else {
                                        self.set_toast(format!("Extraction error: {}", err), true);
                                    }
                                } else {
                                    self.clear_passwords();
                                    self.last_extract_purpose = None;
                                    if err.to_lowercase().contains("crc") {
                                        self.last_crc_failures = self.last_crc_failures.max(1);
                                    }
                                    let err_msg = format!("Extraction error: {}", err);
                                    self.set_toast(err_msg.clone(), true);
                                    if self.settings.notify_on_complete {
                                        send_os_notification("Unpackr — Failed", &err_msg);
                                    }
                                }
                            }
                        }
                        self.refresh_jobs();
                        self.check_existing_manifest();
                        self.volumes = list_volumes();
                    }
                    WorkerMsg::VerifyDone { job_id, failures } => {
                        finished = true;
                        self.active_task = None;
                        if failures.is_empty() {
                            self.set_toast(
                                format!("Verified {}: 0 integrity failures.", job_id),
                                false,
                            );
                        } else {
                            self.set_toast(
                                format!("Verification FAILED ({} entries).", failures.len()),
                                true,
                            );
                        }
                        self.last_verification = Some((job_id, failures));
                    }
                    WorkerMsg::BenchmarkDone(res) => {
                        finished = true;
                        self.active_task = None;
                        match res {
                            Ok(r) => {
                                self.set_toast(
                                    format!(
                                        "Benchmark saved {:.1}% peak disk space.",
                                        r.peak_space_saved_percent
                                    ),
                                    false,
                                );
                                self.last_bench_report = Some(r);
                            }
                            Err(e) => self.set_toast(format!("Benchmark error: {}", e), true),
                        }
                    }
                }
            }
            if finished {
                self.worker_rx = None;
            }
            if self.worker_rx.is_some() {
                // ~10 Hz repaint while worker is active
                ctx.request_repaint_after(Duration::from_millis(100));
                if self.last_rss_poll.elapsed() >= Duration::from_millis(500) {
                    self.cached_rss_bytes = get_process_rss_bytes();
                    self.last_rss_poll = Instant::now();
                }
            }
            if self.last_vol_poll.elapsed() >= Duration::from_secs(4) {
                self.volumes = list_volumes();
                self.last_vol_poll = Instant::now();
            }

            // Dynamic window title during live extraction
            let desired_title = if self.active_task == Some(ActiveTask::Extract) {
                let pct = self
                    .live_progress
                    .as_ref()
                    .map(|p| {
                        let tot = p.total_uncompressed_bytes.max(1);
                        ((p.bytes_extracted as f64 / tot as f64) * 100.0).clamp(0.0, 100.0)
                    })
                    .unwrap_or(0.0);
                let name = self
                    .archive_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "archive".into());
                format!("Unpackr — {} ({:.0}%)", name, pct)
            } else {
                "Unpackr".to_string()
            };
            if desired_title != self.last_window_title {
                ctx.send_viewport_cmd(egui::ViewportCommand::Title(desired_title.clone()));
                self.last_window_title = desired_title;
            }
        }

        fn handle_shortcuts(&mut self, ctx: &egui::Context) {
            if self.has_modal_open() {
                return;
            }
            let text_edit_focused = ctx.wants_keyboard_input();
            let any_focused = ctx.memory(|m| m.focused().is_some());
            let (open_pressed, search_pressed, settings_pressed, space_pressed, esc_pressed) = ctx
                .input(|i| {
                    let cmd = if cfg!(target_os = "macos") {
                        i.modifiers.command
                    } else {
                        i.modifiers.command || i.modifiers.ctrl
                    };
                    (
                        cmd && i.key_pressed(Key::O),
                        cmd && i.key_pressed(Key::F),
                        cmd && i.key_pressed(Key::Comma),
                        !text_edit_focused && !any_focused && i.key_pressed(Key::Space),
                        i.key_pressed(Key::Escape),
                    )
                });
            if open_pressed {
                self.pick_archive_dialog();
            }
            if search_pressed {
                self.focus_search = true;
            }
            if settings_pressed {
                self.settings_open = true;
            }
            if space_pressed && self.active_task == Some(ActiveTask::Extract) && !self.is_stopping {
                self.toggle_pause();
            }
            if esc_pressed && !self.plan_drawer_open && !self.search_query.is_empty() {
                self.search_query.clear();
            }
        }

        fn handle_drag_and_drop(&mut self, ctx: &egui::Context) {
            let (dropped, shift_held): (Vec<PathBuf>, bool) = ctx.input(|i| {
                (
                    i.raw
                        .dropped_files
                        .iter()
                        .filter_map(|f| f.path.clone())
                        .collect(),
                    i.modifiers.shift,
                )
            });
            for p in dropped {
                if p.is_file() {
                    let has_known_ext = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(is_archive_drop_extension)
                        .unwrap_or(false);
                    if has_known_ext || detect_archive_format(&p).is_ok() {
                        if shift_held {
                            self.run_quick_check(p);
                        } else {
                            self.open_archive(p);
                        }
                    } else {
                        self.set_toast(
                            "Unsupported file. Drop a ZIP, RAR, TAR, or 7z archive.",
                            true,
                        );
                    }
                    break;
                }
            }
        }

        fn toolbar_title(&self) -> String {
            if self.show_live_view {
                return self
                    .archive_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Extracting".into());
            }
            match &self.nav {
                NavTarget::ArchiveFolder(_) => self
                    .archive_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "Archives".into()),
                NavTarget::Archives => "Archives".into(),
                NavTarget::Queue => "Queue".into(),
                NavTarget::History => "History".into(),
                NavTarget::Location(p) => p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.display().to_string()),
            }
        }

        fn build_breadcrumbs(&mut self) -> (Vec<(String, BreadcrumbTarget)>, String) {
            if let Some(ref insp) = self.inspection {
                if self.show_live_view || matches!(self.nav, NavTarget::ArchiveFolder(_)) {
                    let mut crumbs = Vec::new();
                    if let Some(ref ap) = self.archive_path {
                        let mut acc = PathBuf::new();
                        for comp in ap.components() {
                            acc.push(comp.as_os_str());
                            let raw = strip_verbatim_prefix(&comp.as_os_str().to_string_lossy());
                            let label = raw.trim_end_matches('\\').to_string();
                            if label.is_empty() || label == "\\" {
                                continue;
                            }
                            let is_archive = acc == *ap;
                            if is_archive {
                                crumbs
                                    .push((label, BreadcrumbTarget::ArchivePrefix(String::new())));
                            } else {
                                crumbs.push((label, BreadcrumbTarget::FsPath(acc.clone())));
                            }
                        }
                    }
                    // Append internal archive folder segments so users can navigate back up!
                    if let NavTarget::ArchiveFolder(ref prefix) = self.nav {
                        let mut pacc = String::new();
                        for seg in prefix.split('/').filter(|s| !s.is_empty()) {
                            pacc.push_str(seg);
                            pacc.push('/');
                            crumbs.push((
                                seg.to_string(),
                                BreadcrumbTarget::ArchivePrefix(pacc.clone()),
                            ));
                        }
                    }
                    let mut meta = format!(
                        "{} entries · {} · {}",
                        insp.total_entries,
                        format_bytes_compact(insp.file_size),
                        format_badge_label(insp),
                    );
                    if insp.is_multi_volume {
                        if insp.volumes.len() > 1 {
                            meta.push_str(&format!(" · {} volumes", insp.volumes.len()));
                        } else {
                            meta.push_str(" · multi-volume");
                        }
                    }
                    if insp.is_solid {
                        meta.push_str(" · solid");
                    }
                    if insp.has_encrypted_headers {
                        meta.push_str(" · encrypted headers");
                    }
                    return (crumbs, meta);
                }
            }
            if let NavTarget::Location(ref dir) = self.nav.clone() {
                let mut crumbs = Vec::new();
                let mut acc = PathBuf::new();
                for comp in dir.components() {
                    acc.push(comp.as_os_str());
                    let raw = strip_verbatim_prefix(&comp.as_os_str().to_string_lossy());
                    let label = raw.trim_end_matches('\\').to_string();
                    if !label.is_empty() && label != "\\" {
                        crumbs.push((label, BreadcrumbTarget::FsPath(acc.clone())));
                    }
                }
                let items = self.get_cached_fs_items(dir);
                let archives = items.iter().filter(|i| i.is_archive).count();
                let dirs = items.iter().filter(|i| i.is_dir).count();
                let dir_word = if dirs == 1 { "folder" } else { "folders" };
                let arch_word = if archives == 1 { "archive" } else { "archives" };
                return (
                    crumbs,
                    format!("{} {} · {} {}", dirs, dir_word, archives, arch_word),
                );
            }
            (
                vec![(self.toolbar_title(), BreadcrumbTarget::None)],
                String::new(),
            )
        }
    }

    impl eframe::App for UnpackrApp {
        fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
            let t = Theme::resolve(self.settings.theme_mode, frame.info().system_theme);
            if self.applied_dark != Some(t.is_dark) {
                apply_theme(ctx, &t);
                self.applied_dark = Some(t.is_dark);
            }

            self.poll_worker(ctx);
            self.poll_bg_meta(ctx);
            self.handle_shortcuts(ctx);
            self.handle_drag_and_drop(ctx);

            if let Some((_, _, at)) = self.status_toast {
                if at.elapsed() > Duration::from_secs(6) {
                    self.status_toast = None;
                }
            }

            let screen_rect = ctx.screen_rect();
            let screen_w = screen_rect.width();
            let is_plan_screen = !self.show_live_view
                && matches!(self.nav, NavTarget::ArchiveFolder(_))
                && self.inspection.is_some();
            let compact_layout = screen_w < PLAN_DRAWER_BREAKPOINT;
            if !is_plan_screen || !compact_layout {
                self.plan_drawer_open = false;
            }
            let sidebar_w = if screen_w < 920.0 {
                SIDEBAR_WIDTH_COMPACT
            } else {
                SIDEBAR_WIDTH
            };

            // 1. LEFT SIDEBAR — Scrollable Library/Locations + pinned Settings/Drive meter
            // NOTE: In egui 0.27.2, `SidePanel::exact_width` sets the INNER width inside `Frame::inner_margin`.
            // Keep the panel Frame zero-margin and apply padding inside so the outer rect matches `sidebar_w` exactly.
            let left_resp = egui::SidePanel::left("left_sidebar")
                .exact_width(sidebar_w)
                .min_width(sidebar_w)
                .max_width(sidebar_w)
                .resizable(false)
                .frame(Frame::none().fill(t.sidebar).stroke(Stroke::NONE))
                .show(ctx, |ui| {
                    let panel_rect = ui.max_rect();
                    ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
                    Frame::none()
                        .inner_margin(Margin::symmetric(SP_12, SP_12))
                        .show(ui, |ui| {
                            let inner_w = (panel_rect.width() - SP_12 * 2.0).max(100.0);
                            ui.set_min_width(inner_w);
                            ui.set_max_width(inner_w);

                            // Brand header
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = SP_8;
                                let (mr, _) =
                                    ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                                icons::paint_brand_mark(ui.painter(), mr.center(), 15.0, t.green);
                                ui.label(
                                    RichText::new("Unpackr")
                                        .font(Theme::ui_bold(FS_14))
                                        .color(t.text),
                                );
                            });

                            ui.add_space(SP_12);

                            // Pin Settings + Drive meter to bottom with exact Layout::bottom_up math
                            ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                                ui.set_width(inner_w);
                                ui.spacing_mut().item_spacing.y = 0.0;

                                if let Some(ref vol) = self.active_drive_info() {
                                    let floor =
                                        Self::parse_optional_size(&self.settings.min_free_space)
                                            .ok()
                                            .flatten();
                                    widgets::drive_meter(ui, &t, vol, floor);
                                    ui.add_space(SP_8);
                                }

                                if sidebar_item(
                                    ui,
                                    &t,
                                    "Settings",
                                    self.settings_open,
                                    |p, c, s| {
                                        icons::paint_settings_icon(p, c, s, t.muted);
                                    },
                                ) {
                                    self.settings_open = true;
                                }
                                ui.add_space(SP_8);
                                let div_y = ui.available_rect_before_wrap().bottom();
                                ui.painter().hline(
                                    (panel_rect.left() + SP_12)..=(panel_rect.right() - SP_12),
                                    div_y,
                                    Stroke::new(1.0_f32, t.line),
                                );
                                ui.add_space(SP_8);

                                let scroll_rect = ui.available_rect_before_wrap();
                                ui.allocate_ui_at_rect(scroll_rect, |ui| {
                                    ui.set_clip_rect(scroll_rect.intersect(ui.clip_rect()));
                                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                        ui.spacing_mut().item_spacing.y = SP_4;
                                        ScrollArea::vertical()
                                            .id_source("sidebar_scroll")
                                            .auto_shrink([false, false])
                                            .show(ui, |ui| {
                                                ui.set_width(scroll_rect.width());
                                                sidebar_section_label(ui, &t, "LIBRARY");

                                                let arch_active = self.show_live_view
                                                    || matches!(
                                                        self.nav,
                                                        NavTarget::Archives
                                                            | NavTarget::ArchiveFolder(_)
                                                    );
                                                if sidebar_item(
                                                    ui,
                                                    &t,
                                                    "Archives",
                                                    arch_active,
                                                    |p, c, s| {
                                                        icons::paint_archive_icon(
                                                            p,
                                                            c,
                                                            s,
                                                            if arch_active {
                                                                t.text
                                                            } else {
                                                                t.muted
                                                            },
                                                        );
                                                    },
                                                ) {
                                                    if self.inspection.is_some() {
                                                        self.navigate_to(NavTarget::ArchiveFolder(
                                                            String::new(),
                                                        ));
                                                    } else {
                                                        self.navigate_to(NavTarget::Archives);
                                                    }
                                                }

                                                let q_active = !self.show_live_view
                                                    && matches!(self.nav, NavTarget::Queue);
                                                if sidebar_item(
                                                    ui,
                                                    &t,
                                                    "Queue",
                                                    q_active,
                                                    |p, c, s| {
                                                        icons::paint_queue_icon(
                                                            p,
                                                            c,
                                                            s,
                                                            if q_active { t.text } else { t.muted },
                                                        );
                                                    },
                                                ) {
                                                    self.refresh_jobs();
                                                    self.navigate_to(NavTarget::Queue);
                                                }

                                                let h_active = !self.show_live_view
                                                    && matches!(self.nav, NavTarget::History);
                                                if sidebar_item(
                                                    ui,
                                                    &t,
                                                    "History",
                                                    h_active,
                                                    |p, c, s| {
                                                        icons::paint_history_icon(
                                                            p,
                                                            c,
                                                            s,
                                                            if h_active { t.text } else { t.muted },
                                                        );
                                                    },
                                                ) {
                                                    self.refresh_jobs();
                                                    self.navigate_to(NavTarget::History);
                                                }

                                                ui.add_space(SP_12);
                                                sidebar_section_label(ui, &t, "LOCATIONS");

                                                if let Some(dl) = user_downloads_dir() {
                                                    let active = !self.show_live_view
                                                        && self.nav
                                                            == NavTarget::Location(dl.clone());
                                                    if sidebar_item(
                                                        ui,
                                                        &t,
                                                        "Downloads",
                                                        active,
                                                        |p, c, s| {
                                                            icons::paint_downloads_icon(
                                                                p,
                                                                c,
                                                                s,
                                                                if active {
                                                                    t.text
                                                                } else {
                                                                    t.muted
                                                                },
                                                            );
                                                        },
                                                    ) {
                                                        self.navigate_to(NavTarget::Location(dl));
                                                    }
                                                }

                                                let vols = self.volumes.clone();
                                                for vol in &vols {
                                                    let active = !self.show_live_view
                                                        && self.nav
                                                            == NavTarget::Location(
                                                                vol.root.clone(),
                                                            );
                                                    let label = vol.display_name.clone();
                                                    if sidebar_item(
                                                        ui,
                                                        &t,
                                                        &label,
                                                        active,
                                                        |p, c, s| {
                                                            icons::paint_drive_icon(
                                                                p,
                                                                c,
                                                                s,
                                                                if active {
                                                                    t.text
                                                                } else {
                                                                    t.muted
                                                                },
                                                            );
                                                        },
                                                    ) {
                                                        self.navigate_to(NavTarget::Location(
                                                            vol.root.clone(),
                                                        ));
                                                    }
                                                }
                                            });
                                    });
                                });
                            });
                        });
                });

            // Paint right edge divider on the panel's own layer so it never floats above modal scrims.
            let sr = left_resp.response.rect;
            ctx.layer_painter(egui::LayerId::new(
                egui::Order::Background,
                egui::Id::new("div_left"),
            ))
            .vline(sr.right() - 0.5, sr.y_range(), Stroke::new(1.0_f32, t.line));

            // 2. BOTTOM PATH BAR (30px)
            let bot_resp = egui::TopBottomPanel::bottom("path_bar")
                .exact_height(PATHBAR_HEIGHT)
                .frame(Frame::none().fill(t.surface).stroke(Stroke::NONE))
                .show(ctx, |ui| {
                    let panel_rect = ui.max_rect();
                    ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
                    Frame::none()
                        .inner_margin(Margin::symmetric(SP_16, 0.0))
                        .show(ui, |ui| {
                            let (crumbs, meta) = self.build_breadcrumbs();
                            if let Some(target) = widgets::path_bar(ui, &t, &crumbs, &meta) {
                                match target {
                                    BreadcrumbTarget::FsPath(p) => {
                                        if p.is_dir() {
                                            self.navigate_to(NavTarget::Location(p));
                                        }
                                    }
                                    BreadcrumbTarget::ArchivePrefix(prefix) => {
                                        self.navigate_to(NavTarget::ArchiveFolder(prefix));
                                    }
                                    BreadcrumbTarget::None => {}
                                }
                            }
                        });
                });
            let br = bot_resp.response.rect;
            ctx.layer_painter(egui::LayerId::new(
                egui::Order::Background,
                egui::Id::new("div_bot"),
            ))
            .hline(br.x_range(), br.top() + 0.5, Stroke::new(1.0_f32, t.line));

            // 2b. Non-overlapping status notification strip directly above the path bar.
            // Never covers cards, archive map, charts, or action buttons at any window width.
            let mut content_bot_y = br.top();
            if let Some((ref msg, is_err, _)) = self.status_toast.clone() {
                let accent = if is_err { t.red } else { t.green };
                let bar_fill = mix_color(t.surface, accent, if t.is_dark { 0.14 } else { 0.10 });
                let mut dismiss = false;
                let toast_resp = egui::TopBottomPanel::bottom("toast_bar")
                    .exact_height(32.0)
                    .frame(Frame::none().fill(bar_fill).stroke(Stroke::NONE))
                    .show(ctx, |ui| {
                        let panel_rect = ui.max_rect();
                        ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
                        ui.painter().hline(
                            panel_rect.x_range(),
                            panel_rect.top() + 0.5,
                            Stroke::new(1.0_f32, accent.gamma_multiply(0.55)),
                        );
                        let inner_rect = panel_rect.shrink2(Vec2::new(SP_16, 0.0));
                        let close_size = Vec2::splat(22.0);
                        let close_rect = egui::Rect::from_center_size(
                            egui::pos2(
                                inner_rect.right() - close_size.x * 0.5,
                                inner_rect.center().y,
                            ),
                            close_size,
                        );
                        let dot_x = inner_rect.left() + 4.0;
                        ui.painter().circle_filled(
                            egui::pos2(dot_x, inner_rect.center().y),
                            3.5,
                            accent,
                        );
                        let msg_rect = egui::Rect::from_min_max(
                            egui::pos2(dot_x + 12.0, inner_rect.top()),
                            egui::pos2(
                                (close_rect.left() - SP_8).max(dot_x + 12.0),
                                inner_rect.bottom(),
                            ),
                        );
                        if msg_rect.width() > 8.0 {
                            ui.allocate_ui_at_rect(msg_rect, |ui| {
                                ui.set_clip_rect(msg_rect.intersect(inner_rect));
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(msg)
                                                .font(Theme::ui_medium(FS_12))
                                                .color(accent),
                                        )
                                        .truncate(true),
                                    )
                                    .on_hover_text(msg);
                                });
                            });
                        }
                        let cresp = ui
                            .interact(close_rect, egui::Id::new("toast_close"), Sense::click())
                            .on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text("Dismiss");
                        if cresp.hovered() {
                            ui.painter().rect_filled(
                                close_rect,
                                Rounding::same(6.0),
                                accent.gamma_multiply(0.18),
                            );
                        }
                        if cresp.has_focus() {
                            icons::paint_focus_ring(ui.painter(), close_rect, 6.0, accent);
                        }
                        ui.painter().text(
                            close_rect.center(),
                            egui::Align2::CENTER_CENTER,
                            "×",
                            Theme::ui_semibold(FS_14),
                            accent,
                        );
                        if cresp.clicked() {
                            dismiss = true;
                        }
                    });
                content_bot_y = toast_resp.response.rect.top();
                if dismiss {
                    self.status_toast = None;
                }
            }

            // 3. TOP TOOLBAR (56px): back, forward, truncated title, [Plan], list/icon, Open, Search
            let top_resp = egui::TopBottomPanel::top("toolbar")
                .exact_height(TOOLBAR_HEIGHT)
                .frame(Frame::none().fill(t.bg).stroke(Stroke::NONE))
                .show(ctx, |ui| {
                    let panel_rect = ui.max_rect();
                    ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
                    let inner_rect = panel_rect.shrink2(Vec2::new(SP_16, 12.0));
                    let avail_tb = inner_rect.width().max(160.0);
                    let search_w = if avail_tb >= 860.0 {
                        176.0
                    } else if avail_tb >= 660.0 {
                        132.0
                    } else {
                        104.0
                    };
                    let show_plan_toggle = is_plan_screen && compact_layout;
                    let show_view_toggle = is_plan_screen;
                    let ctrl_h = 32.0_f32;
                    let ctrl_top = inner_rect.center().y - ctrl_h * 0.5;
                    let ctrl_bot = ctrl_top + ctrl_h;

                    // Compute exact right-to-left X rects so every control shares the EXACT
                    // same top/bottom baseline (32px tall, centered on `inner_rect.center().y`).
                    let mut rx = inner_rect.right();
                    let search_rect = egui::Rect::from_min_max(
                        egui::pos2(rx - search_w, ctrl_top),
                        egui::pos2(rx, ctrl_bot),
                    );
                    rx = search_rect.left() - SP_8;

                    let open_w = 66.0_f32;
                    let open_rect = egui::Rect::from_min_max(
                        egui::pos2(rx - open_w, ctrl_top),
                        egui::pos2(rx, ctrl_bot),
                    );
                    rx = open_rect.left() - SP_8;

                    let seg_w = 66.0_f32;
                    let seg_rect = if show_view_toggle {
                        let r = egui::Rect::from_min_max(
                            egui::pos2(rx - seg_w, ctrl_top),
                            egui::pos2(rx, ctrl_bot),
                        );
                        rx = r.left() - SP_8;
                        Some(r)
                    } else {
                        None
                    };

                    let plan_w = 62.0_f32;
                    let plan_rect = if show_plan_toggle {
                        let r = egui::Rect::from_min_max(
                            egui::pos2(rx - plan_w, ctrl_top),
                            egui::pos2(rx, ctrl_bot),
                        );
                        rx = r.left() - SP_8;
                        Some(r)
                    } else {
                        None
                    };

                    let controls_left = rx + SP_8;

                    ui.allocate_ui_at_rect(inner_rect, |ui| {
                        ui.set_clip_rect(inner_rect.intersect(ui.clip_rect()));

                        // Back & Forward buttons pinned vertically centered
                        let bk_r = egui::Rect::from_min_size(
                            egui::pos2(inner_rect.left(), ctrl_top),
                            Vec2::splat(ctrl_h),
                        );
                        let can_back = !self.back_stack.is_empty();
                        let bk_resp = ui.interact(
                            bk_r,
                            egui::Id::new("tb_back"),
                            if can_back {
                                Sense::click()
                            } else {
                                Sense::hover()
                            },
                        );
                        if can_back && bk_resp.hovered() {
                            ui.painter()
                                .rect_filled(bk_r, Rounding::same(RADIUS_BTN), t.hover_bg);
                        }
                        if bk_resp.has_focus() {
                            icons::paint_focus_ring(ui.painter(), bk_r, RADIUS_BTN, t.blue);
                        }
                        icons::paint_chevron_left(
                            ui.painter(),
                            bk_r.center(),
                            14.0,
                            if can_back {
                                t.text
                            } else {
                                t.muted.gamma_multiply(0.45)
                            },
                        );
                        let bk_resp = if can_back {
                            bk_resp
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Back")
                        } else {
                            bk_resp
                        };
                        if can_back && bk_resp.clicked() {
                            self.go_back();
                        }

                        let fw_r = egui::Rect::from_min_size(
                            egui::pos2(bk_r.right() + SP_4, ctrl_top),
                            Vec2::splat(ctrl_h),
                        );
                        let can_fwd = !self.forward_stack.is_empty();
                        let fw_resp = ui.interact(
                            fw_r,
                            egui::Id::new("tb_fwd"),
                            if can_fwd {
                                Sense::click()
                            } else {
                                Sense::hover()
                            },
                        );
                        if can_fwd && fw_resp.hovered() {
                            ui.painter()
                                .rect_filled(fw_r, Rounding::same(RADIUS_BTN), t.hover_bg);
                        }
                        if fw_resp.has_focus() {
                            icons::paint_focus_ring(ui.painter(), fw_r, RADIUS_BTN, t.blue);
                        }
                        icons::paint_chevron_right(
                            ui.painter(),
                            fw_r.center(),
                            14.0,
                            if can_fwd {
                                t.text
                            } else {
                                t.muted.gamma_multiply(0.45)
                            },
                        );
                        let fw_resp = if can_fwd {
                            fw_resp
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Forward")
                        } else {
                            fw_resp
                        };
                        if can_fwd && fw_resp.clicked() {
                            self.go_forward();
                        }

                        // Truncated title strictly inside [title_left, controls_left - SP_12]
                        let title_left = fw_r.right() + SP_8;
                        let title = self.toolbar_title();
                        let title_right = (controls_left - SP_12).max(title_left);
                        if title_right > title_left + 16.0 {
                            let title_rect = egui::Rect::from_min_max(
                                egui::pos2(title_left, inner_rect.top()),
                                egui::pos2(title_right, inner_rect.bottom()),
                            );
                            ui.allocate_ui_at_rect(title_rect, |ui| {
                                ui.set_clip_rect(title_rect.intersect(inner_rect));
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&title)
                                                .font(Theme::ui_semibold(FS_14))
                                                .color(t.text),
                                        )
                                        .truncate(true),
                                    )
                                    .on_hover_text(&title);
                                });
                            });
                        }

                        // Plan drawer toggle button (narrow archive view only)
                        if let Some(pr) = plan_rect {
                            let (fill, fg, stroke) = if self.plan_drawer_open {
                                (t.blue, t.on_blue, Some(t.blue))
                            } else {
                                (t.green, t.on_green, None)
                            };
                            ui.allocate_ui_at_rect(pr, |ui| {
                                if widgets::accent_button(
                                    ui,
                                    &t,
                                    "Plan",
                                    FS_12,
                                    fill,
                                    fg,
                                    stroke,
                                    Vec2::new(plan_w, ctrl_h),
                                    true,
                                )
                                .on_hover_text("Show Space Plan & Extract controls")
                                .clicked()
                                {
                                    self.plan_drawer_open = !self.plan_drawer_open;
                                }
                            });
                        }

                        // Segmented List | Icon toggle (painted directly to exact 32px rect)
                        if let Some(sr) = seg_rect {
                            ui.painter().rect(
                                sr,
                                Rounding::same(RADIUS_BTN),
                                t.raised,
                                Stroke::new(1.0_f32, t.line),
                            );
                            let half_w = (sr.width() - 6.0) * 0.5;
                            let list_r = egui::Rect::from_min_size(
                                egui::pos2(sr.left() + 2.0, sr.top() + 2.0),
                                Vec2::new(half_w, sr.height() - 4.0),
                            );
                            let icon_r = egui::Rect::from_min_size(
                                egui::pos2(list_r.right() + 2.0, sr.top() + 2.0),
                                Vec2::new(half_w, sr.height() - 4.0),
                            );

                            let list_on = self.view_mode == ViewMode::List;
                            let lresp =
                                ui.interact(list_r, egui::Id::new("tb_list"), Sense::click());
                            if list_on {
                                ui.painter()
                                    .rect_filled(list_r, Rounding::same(6.0), t.surface);
                            } else if lresp.hovered() {
                                ui.painter()
                                    .rect_filled(list_r, Rounding::same(6.0), t.hover_bg);
                            }
                            if lresp.has_focus() {
                                icons::paint_focus_ring(ui.painter(), list_r, 6.0, t.blue);
                            }
                            icons::paint_list_icon(
                                ui.painter(),
                                list_r.center(),
                                14.0,
                                if list_on { t.text } else { t.muted },
                            );
                            if lresp
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("List view")
                                .clicked()
                            {
                                self.view_mode = ViewMode::List;
                            }

                            let icon_on = self.view_mode == ViewMode::Icon;
                            let iresp =
                                ui.interact(icon_r, egui::Id::new("tb_icon"), Sense::click());
                            if icon_on {
                                ui.painter()
                                    .rect_filled(icon_r, Rounding::same(6.0), t.surface);
                            } else if iresp.hovered() {
                                ui.painter()
                                    .rect_filled(icon_r, Rounding::same(6.0), t.hover_bg);
                            }
                            if iresp.has_focus() {
                                icons::paint_focus_ring(ui.painter(), icon_r, 6.0, t.blue);
                            }
                            icons::paint_grid_icon(
                                ui.painter(),
                                icon_r.center(),
                                14.0,
                                if icon_on { t.text } else { t.muted },
                            );
                            if iresp
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Icon view")
                                .clicked()
                            {
                                self.view_mode = ViewMode::Icon;
                            }
                        }

                        // Open button
                        ui.allocate_ui_at_rect(open_rect, |ui| {
                            if widgets::compact_button(
                                ui,
                                &t,
                                "Open",
                                Vec2::new(open_w, ctrl_h),
                                true,
                            )
                            .on_hover_text("Open archive (Ctrl+O)")
                            .clicked()
                            {
                                self.pick_archive_dialog();
                            }
                        });

                        // Search box with exact 32px border & centered placeholder/text
                        let search_id = egui::Id::new("toolbar_search");
                        let right_pad = if self.search_query.is_empty() {
                            10.0
                        } else {
                            24.0
                        };
                        let search_focused = ctx.memory(|m| m.has_focus(search_id));
                        ui.painter().rect(
                            search_rect,
                            Rounding::same(RADIUS_BTN),
                            t.raised,
                            Stroke::new(1.0_f32, if search_focused { t.blue } else { t.line }),
                        );
                        icons::paint_search_icon(
                            ui.painter(),
                            egui::pos2(search_rect.left() + 13.0, search_rect.center().y),
                            13.0,
                            t.muted,
                        );
                        let text_inner_rect = egui::Rect::from_min_max(
                            egui::pos2(search_rect.left() + 26.0, search_rect.top()),
                            egui::pos2(search_rect.right() - right_pad, search_rect.bottom()),
                        );
                        ui.allocate_ui_at_rect(text_inner_rect, |ui| {
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                let sresp = ui.add_sized(
                                    text_inner_rect.size(),
                                    egui::TextEdit::singleline(&mut self.search_query)
                                        .id(search_id)
                                        .frame(false)
                                        .hint_text("Search")
                                        .font(Theme::ui_font(FS_12))
                                        .margin(Margin::symmetric(0.0, 7.0)),
                                );
                                if self.focus_search {
                                    sresp.request_focus();
                                    self.focus_search = false;
                                }
                            });
                        });
                        if !self.search_query.is_empty() {
                            let clear_rect = egui::Rect::from_center_size(
                                egui::pos2(search_rect.right() - 12.0, search_rect.center().y),
                                Vec2::splat(18.0),
                            );
                            let cresp = ui
                                .interact(
                                    clear_rect,
                                    egui::Id::new("toolbar_search_clear"),
                                    Sense::click(),
                                )
                                .on_hover_cursor(CursorIcon::PointingHand)
                                .on_hover_text("Clear search (Esc)");
                            ui.painter().text(
                                clear_rect.center(),
                                egui::Align2::CENTER_CENTER,
                                "×",
                                Theme::ui_medium(FS_14),
                                if cresp.hovered() { t.text } else { t.muted },
                            );
                            if cresp.clicked() {
                                self.search_query.clear();
                            }
                        }
                    });
                });
            let tr = top_resp.response.rect;
            ctx.layer_painter(egui::LayerId::new(
                egui::Order::Background,
                egui::Id::new("div_top"),
            ))
            .hline(
                tr.x_range(),
                tr.bottom() - 0.5,
                Stroke::new(1.0_f32, t.line),
            );

            // 4. RIGHT SIDEPANEL (300px) — Inline on wide windows; collapsible drawer on narrow windows
            // NOTE: Zero outer Frame margin so `exact_width(PLAN_PANEL_WIDTH)` anchors flush to `screen_rect.right()`.
            if is_plan_screen && !compact_layout {
                let right_resp = egui::SidePanel::right("plan_panel")
                    .exact_width(PLAN_PANEL_WIDTH)
                    .min_width(PLAN_PANEL_WIDTH)
                    .max_width(PLAN_PANEL_WIDTH)
                    .resizable(false)
                    .frame(Frame::none().fill(t.surface).stroke(Stroke::NONE))
                    .show(ctx, |ui| {
                        let panel_rect = ui.max_rect();
                        ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
                        let inner_rect = panel_rect.shrink2(Vec2::new(SP_16, SP_16));
                        ui.allocate_ui_at_rect(inner_rect, |ui| {
                            ui.set_clip_rect(inner_rect.intersect(ui.clip_rect()));
                            let p_act = render_plan_panel(
                                ui,
                                &t,
                                self.inspection.as_ref(),
                                self.plan.as_ref(),
                                &self.dest_path,
                                self.settings.entry_order,
                                &self.settings.min_free_space,
                                &self.settings.max_disk_overhead,
                                &mut self.reclaim_archive,
                                &mut self.stream_reclaim,
                                &mut self.reclaim_mode,
                                self.selected_include_paths.len(),
                                self.existing_manifest.is_some(),
                            );

                            if p_act.choose_dest {
                                self.pick_dest_dialog();
                            }
                            if let Some(new_order) = p_act.change_order {
                                self.settings.entry_order = new_order;
                                save_settings(&self.settings);
                            }
                            if p_act.rerun_plan {
                                self.recompute_plan();
                                self.check_existing_manifest();
                                self.set_toast("Plan refreshed.", false);
                            }
                            if p_act.request_reclaim_confirm {
                                self.confirm_reclaim_modal = true;
                            }
                            if p_act.start_extract {
                                self.start_extraction();
                            }
                        });
                    });
                let rr = right_resp.response.rect;
                ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Background,
                    egui::Id::new("div_right"),
                ))
                .vline(
                    rr.left() + 0.5,
                    rr.y_range(),
                    Stroke::new(1.0_f32, t.line),
                );
            }

            // 5. CENTRAL PANEL
            egui::CentralPanel::default()
                .frame(
                    Frame::none()
                        .fill(t.bg)
                        .inner_margin(Margin::symmetric(SP_16, SP_16)),
                )
                .show(ctx, |ui| {
                    if self.show_live_view {
                        let arch_sz = self.inspection.as_ref().map(|i| i.file_size).unwrap_or(0);
                        let cd_off = self
                            .inspection
                            .as_ref()
                            .map(|i| i.central_directory_offset)
                            .unwrap_or(0);
                        let drive_label = self
                            .active_drive_info()
                            .map(|v| v.display_name)
                            .unwrap_or_else(|| "disk".to_string());
                        let floor = Self::parse_optional_size(&self.settings.min_free_space)
                            .ok()
                            .flatten();
                        let src_exists = self
                            .archive_path
                            .as_ref()
                            .map(|p| p.exists())
                            .unwrap_or(false);

                        let format_label = self
                            .inspection
                            .as_ref()
                            .map(format_badge_label)
                            .unwrap_or("archive");
                        let volume_count = self
                            .inspection
                            .as_ref()
                            .map(|i| {
                                if i.is_multi_volume {
                                    i.volumes.len()
                                } else {
                                    1
                                }
                            })
                            .unwrap_or(1);

                        let l_act = render_live_view(
                            ui,
                            &t,
                            self.live_progress.as_ref(),
                            self.last_summary.as_ref(),
                            self.active_task == Some(ActiveTask::Extract),
                            self.is_paused,
                            self.is_stopping,
                            self.active_job_reclaim,
                            self.cached_rss_bytes,
                            &drive_label,
                            &self.free_space_samples,
                            floor,
                            arch_sz,
                            cd_off,
                            src_exists,
                            self.last_crc_failures,
                            format_label,
                            volume_count,
                        );
                        if l_act.toggle_pause {
                            self.toggle_pause();
                        }
                        if l_act.stop_safely {
                            self.request_stop_safely();
                        }
                        if l_act.back_to_plan {
                            self.show_live_view = false;
                            self.recompute_plan();
                        }
                        if l_act.open_output_folder {
                            open_in_file_manager(Path::new(&self.dest_path));
                        }
                        if l_act.request_delete_skeleton {
                            self.confirm_delete_skeleton = true;
                        }
                        return;
                    }

                    match self.nav.clone() {
                        NavTarget::Queue => {
                            let act = render_queue_view(
                                ui,
                                &t,
                                &self.jobs,
                                self.active_task_label(),
                                self.last_verification.as_ref(),
                            );
                            if act.refresh_jobs {
                                self.refresh_jobs();
                            }
                            if let Some((target, rec, stream)) = act.resume_job {
                                self.start_resume(target, rec, stream);
                            }
                            if let Some((mp, jid)) = act.verify_job {
                                self.start_verify(mp, jid);
                            }
                            if let Some(dir) = act.open_folder {
                                open_in_file_manager(&dir);
                            }
                        }
                        NavTarget::History => {
                            let act = render_history_view(
                                ui,
                                &t,
                                &self.jobs,
                                &self.recent_archives,
                                self.last_bench_report.as_ref(),
                                self.active_task_label(),
                            );
                            if let Some((mp, jid)) = act.verify_job {
                                self.start_verify(mp, jid);
                            }
                            if let Some(dir) = act.open_folder {
                                open_in_file_manager(&dir);
                            }
                            if let Some(rp) = act.open_recent {
                                self.open_archive(rp);
                            }
                            if act.run_benchmark {
                                self.start_benchmark_for(None);
                            }
                            if act.benchmark_archive {
                                self.pick_benchmark_archive_dialog();
                            }
                        }
                        NavTarget::ArchiveFolder(prefix) => {
                            if !self.dismissed_resume_banner {
                                if let Some(ref m) = self.existing_manifest.clone() {
                                    let pct = m.progress_percent();
                                    let rem = m.pending_count() + m.failed_count() + m.extracting_count();
                                    match render_resume_banner(ui, &t, pct, rem) {
                                        Some(true) => {
                                            let mp = PathBuf::from(self.dest_path.trim())
                                                .join(".unpackr")
                                                .join("manifest.json");
                                            let reclaim_allowed = self
                                                .inspection
                                                .as_ref()
                                                .map(|i| i.reclaim_supported)
                                                .unwrap_or(false);
                                            let stream_allowed = self
                                                .inspection
                                                .as_ref()
                                                .map(|i| {
                                                    i.reclaim_supported
                                                        && i.stream_reclaim_supported
                                                })
                                                .unwrap_or(false);
                                            let was_rec = reclaim_allowed
                                                && (m.reclaimed_count() > 0
                                                    || m.entries
                                                        .values()
                                                        .any(|e| e.last_punched_offset.is_some())
                                                    || self.reclaim_archive);
                                            let was_stream = was_rec
                                                && stream_allowed
                                                && m.stream_reclaim.unwrap_or(false);
                                            self.start_resume(mp.display().to_string(), was_rec, was_stream);
                                        }
                                        Some(false) => {
                                            let mp = PathBuf::from(self.dest_path.trim())
                                                .join(".unpackr")
                                                .join("manifest.json");
                                            let _ = fs::remove_file(&mp);
                                            self.existing_manifest = None;
                                            self.dismissed_resume_banner = true;
                                            self.set_toast("Cleared saved manifest. Ready for fresh extraction.", false);
                                        }
                                        None => {}
                                    }
                                    ui.add_space(SP_12);
                                }
                            }

                            if self.inspection.is_some() {
                                let total_uncomp = self
                                    .inspection
                                    .as_ref()
                                    .map(|i| i.total_uncompressed_size)
                                    .unwrap_or(0);
                                let free_bytes_opt =
                                    self.plan.as_ref().and_then(|p| p.dest_free_bytes);
                                let free_val = free_bytes_opt
                                    .map(format_bytes_compact)
                                    .unwrap_or_else(|| "—".into());
                                let free_tip = free_bytes_opt.map(format_bytes_tooltip);
                                let peak_bytes_opt = self.plan.as_ref().map(|p| {
                                    if self.reclaim_archive && self.stream_reclaim {
                                        p.peak_stream_reclaim_overhead_bytes
                                    } else if self.reclaim_archive {
                                        p.peak_entry_reclaim_overhead_bytes
                                    } else {
                                        p.peak_standard_overhead_bytes
                                    }
                                });
                                let peak_val = peak_bytes_opt
                                    .map(format_bytes_compact)
                                    .unwrap_or_else(|| "—".into());
                                let peak_tip = peak_bytes_opt.map(format_bytes_tooltip);
                                let total_tip = format_bytes_tooltip(total_uncomp);
                                let floor = self
                                    .plan
                                    .as_ref()
                                    .map(|p| p.recommended_min_free_bytes)
                                    .unwrap_or(0);
                                let free_color = match free_bytes_opt {
                                    Some(f) if f <= floor.saturating_mul(5) => t.amber,
                                    _ => t.text,
                                };

                                ui.columns(3, |cols| {
                                    widgets::stat_card_with_tooltip(
                                        &mut cols[0],
                                        &t,
                                        "Extracted size",
                                        &format_bytes_compact(total_uncomp),
                                        Some(&total_tip),
                                        t.text,
                                    );
                                    widgets::stat_card_with_tooltip(
                                        &mut cols[1],
                                        &t,
                                        "Free now",
                                        &free_val,
                                        free_tip.as_deref(),
                                        free_color,
                                    );
                                    widgets::stat_card_with_tooltip(
                                        &mut cols[2],
                                        &t,
                                        "Peak extra",
                                        &peak_val,
                                        peak_tip.as_deref(),
                                        t.green,
                                    );
                                });
                                ui.add_space(SP_12);

                                let view_mode = self.view_mode;
                                let sort_col = self.sort_col;
                                let sort_asc = self.sort_asc;
                                let sel_copy = self.selected_archive_entry.clone();
                                let search_copy = self.search_query.clone();
                                let checked_copy = self.selected_include_paths.clone();
                                let entries_copy = self
                                    .inspection
                                    .as_ref()
                                    .map(|i| i.entries.clone())
                                    .unwrap_or_default();

                                let rows = self.get_cached_archive_rows(&prefix);
                                let b_act = match view_mode {
                                    ViewMode::List => render_archive_list_view(
                                        ui,
                                        &t,
                                        rows,
                                        &entries_copy,
                                        sel_copy.as_deref(),
                                        &checked_copy,
                                        sort_col,
                                        sort_asc,
                                        &search_copy,
                                    ),
                                    ViewMode::Icon => render_archive_icon_view(
                                        ui,
                                        &t,
                                        rows,
                                        sel_copy.as_deref(),
                                        &search_copy,
                                    ),
                                };

                                if let Some(col) = b_act.sort_click {
                                    if self.sort_col == col {
                                        self.sort_asc = !self.sort_asc;
                                    } else {
                                        self.sort_col = col;
                                        self.sort_asc = true;
                                    }
                                }
                                if let Some(sel) = b_act.select_path {
                                    self.selected_archive_entry = Some(sel);
                                }
                                if let Some(row) = b_act.toggle_check {
                                    if let Some(ref insp) = self.inspection {
                                        toggle_row_selection(
                                            &row,
                                            &insp.entries,
                                            &mut self.selected_include_paths,
                                        );
                                        if !self.selected_include_paths.is_empty() {
                                            self.reclaim_archive = false;
                                            self.stream_reclaim = false;
                                            self.reclaim_mode = ReclaimMode::Auto;
                                        }
                                    }
                                }
                                if b_act.select_all {
                                    if let Some(ref insp) = self.inspection {
                                        for e in &insp.entries {
                                            if !e.is_dir {
                                                self.selected_include_paths.insert(e.name.clone());
                                            }
                                        }
                                        if !self.selected_include_paths.is_empty() {
                                            self.reclaim_archive = false;
                                            self.stream_reclaim = false;
                                            self.reclaim_mode = ReclaimMode::Auto;
                                        }
                                    }
                                }
                                if b_act.clear_selection {
                                    self.selected_include_paths.clear();
                                }
                                if let Some(exp) = b_act.toggle_expand {
                                    if !self.expanded_folders.remove(&exp) {
                                        self.expanded_folders.insert(exp);
                                    }
                                    self.expanded_version = self.expanded_version.wrapping_add(1);
                                }
                                if let Some(folder) = b_act.open_folder {
                                    self.navigate_to(NavTarget::ArchiveFolder(folder));
                                }
                            } else if self.inspect_in_flight {
                                widgets::card_frame(&t).show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        ui.spinner();
                                        ui.add_space(SP_8);
                                        ui.label(
                                            RichText::new("Inspecting archive…")
                                                .font(Theme::ui_semibold(FS_14))
                                                .color(t.text),
                                        );
                                    });
                                });
                            } else if let Some(ref err) = self.inspection_error {
                                widgets::card_frame(&t).show(ui, |ui| {
                                    ui.label(RichText::new("Failed to open archive").font(Theme::ui_semibold(FS_14)).color(t.red));
                                    ui.add_space(SP_4);
                                    ui.label(RichText::new(err).font(Theme::mono(FS_12)).color(t.muted));
                                });
                            }
                        }
                        NavTarget::Location(dir) => {
                            let recent_copy = self.recent_archives.clone();
                            let items_vec = self.get_cached_fs_items(&dir).to_vec();
                            let act = render_fs_browser(
                                ui,
                                &t,
                                &dir,
                                &items_vec,
                                &recent_copy,
                                &mut self.selected_fs_entry,
                            );
                            if act.browse_dialog {
                                self.pick_archive_dialog();
                            }
                            if act.quick_check_dialog {
                                self.quick_check_dialog();
                            }
                            if let Some(qc_path) = act.quick_check_path {
                                self.run_quick_check(qc_path);
                            }
                            if let Some(sub) = act.open_dir {
                                self.navigate_to(NavTarget::Location(sub));
                            }
                            if let Some(archive_path) = act.open_archive {
                                self.open_archive(archive_path);
                            }
                        }
                        NavTarget::Archives => {
                            let dir = user_downloads_dir().unwrap_or_else(|| PathBuf::from("."));
                            let recent_copy = self.recent_archives.clone();
                            let items_vec = self.get_cached_fs_items(&dir).to_vec();
                            let act = render_fs_browser(
                                ui,
                                &t,
                                &dir,
                                &items_vec,
                                &recent_copy,
                                &mut self.selected_fs_entry,
                            );
                            if act.browse_dialog {
                                self.pick_archive_dialog();
                            }
                            if act.quick_check_dialog {
                                self.quick_check_dialog();
                            }
                            if let Some(qc_path) = act.quick_check_path {
                                self.run_quick_check(qc_path);
                            }
                            if let Some(sub) = act.open_dir {
                                self.navigate_to(NavTarget::Location(sub));
                            }
                            if let Some(archive_path) = act.open_archive {
                                self.open_archive(archive_path);
                            }
                        }
                    }
                });

            // Drag-hover highlight overlay with clear prompt
            if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
                let shift_held = ctx.input(|i| i.modifiers.shift);
                let rect = ctx.screen_rect();
                let painter = ctx.layer_painter(egui::LayerId::new(
                    egui::Order::Foreground,
                    egui::Id::new("drop_overlay"),
                ));
                painter.rect(
                    rect.shrink(SP_8),
                    Rounding::same(RADIUS_CARD_LG),
                    t.blue.gamma_multiply(0.10),
                    Stroke::new(2.0_f32, t.blue),
                );
                let drop_prompt = if shift_held {
                    "Release to Quick Check archive (Shift held)"
                } else {
                    "Drop archive to open  ·  Hold Shift for Quick Check"
                };
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    drop_prompt,
                    Theme::ui_semibold(FS_14),
                    t.text,
                );
            }

            // Translucent modal backdrop scrim blocking background clicks
            if self.has_modal_open() || self.plan_drawer_open {
                let rect = ctx.screen_rect();
                egui::Area::new(egui::Id::new("modal_scrim"))
                    .order(egui::Order::Middle)
                    .fixed_pos(rect.min)
                    .show(ctx, |ui| {
                        let (_, resp) = ui.allocate_exact_size(rect.size(), Sense::click());
                        ui.painter().rect_filled(
                            rect,
                            Rounding::ZERO,
                            Color32::from_rgba_unmultiplied(
                                0,
                                0,
                                0,
                                if t.is_dark { 140 } else { 85 },
                            ),
                        );
                        if resp.clicked() {
                            if self.settings_open {
                                self.settings_open = false;
                            } else if self.plan_drawer_open {
                                self.plan_drawer_open = false;
                            }
                        }
                    });
            }

            // Collapsible Space Plan drawer on narrow windows
            if self.plan_drawer_open && is_plan_screen && compact_layout {
                if ctx.input(|i| i.key_pressed(Key::Escape)) {
                    self.plan_drawer_open = false;
                }
                let drawer_w = (screen_w - 48.0).clamp(260.0, PLAN_PANEL_WIDTH);
                let drawer_top = tr.bottom();
                let drawer_bot = content_bot_y;
                let drawer_h = (drawer_bot - drawer_top).max(240.0);
                let drawer_pos = egui::pos2(screen_rect.right() - drawer_w, drawer_top);
                egui::Area::new(egui::Id::new("plan_drawer_overlay"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(drawer_pos)
                    .show(ctx, |ui| {
                        let outer_rect =
                            egui::Rect::from_min_size(drawer_pos, Vec2::new(drawer_w, drawer_h));
                        ui.painter()
                            .rect_filled(outer_rect, Rounding::ZERO, t.surface);
                        ui.painter().vline(
                            outer_rect.left() + 0.5,
                            outer_rect.y_range(),
                            Stroke::new(1.0_f32, t.line),
                        );
                        let inner_rect = outer_rect.shrink2(Vec2::new(SP_16, SP_16));
                        ui.allocate_ui_at_rect(inner_rect, |ui| {
                            ui.set_clip_rect(inner_rect.intersect(ui.clip_rect()));
                            let p_act = render_plan_panel(
                                ui,
                                &t,
                                self.inspection.as_ref(),
                                self.plan.as_ref(),
                                &self.dest_path,
                                self.settings.entry_order,
                                &self.settings.min_free_space,
                                &self.settings.max_disk_overhead,
                                &mut self.reclaim_archive,
                                &mut self.stream_reclaim,
                                &mut self.reclaim_mode,
                                self.selected_include_paths.len(),
                                self.existing_manifest.is_some(),
                            );
                            if p_act.choose_dest {
                                self.pick_dest_dialog();
                            }
                            if let Some(new_order) = p_act.change_order {
                                self.settings.entry_order = new_order;
                                save_settings(&self.settings);
                            }
                            if p_act.rerun_plan {
                                self.recompute_plan();
                                self.check_existing_manifest();
                                self.set_toast("Plan refreshed.", false);
                            }
                            if p_act.request_reclaim_confirm {
                                self.plan_drawer_open = false;
                                self.confirm_reclaim_modal = true;
                            }
                            if p_act.start_extract {
                                self.plan_drawer_open = false;
                                self.start_extraction();
                            }
                        });
                    });
            }

            // In-memory-only masked password prompt modal
            if let Some(purpose) = self.password_modal.clone() {
                let archive_name = purpose.display_name(self.archive_path.as_deref());
                match render_password_modal(
                    ctx,
                    &t,
                    &archive_name,
                    &mut self.password_input,
                    self.password_error.as_deref(),
                    &mut self.password_focus,
                ) {
                    Some(None) => {
                        self.password_modal = None;
                        self.clear_passwords();
                    }
                    Some(Some(pw)) => {
                        self.password_modal = None;
                        self.password_input.clear();
                        self.password_error = None;
                        match purpose {
                            PasswordPurpose::Inspect(path) => {
                                self.open_archive_with_password(path, Some(pw));
                            }
                            PasswordPurpose::QuickCheck(path) => {
                                self.run_quick_check_with_password(path, Some(pw));
                            }
                            PasswordPurpose::Extract => {
                                self.session_password = Some(pw);
                                self.start_extraction();
                            }
                            PasswordPurpose::Resume {
                                target,
                                reclaim,
                                stream_reclaim,
                            } => {
                                self.session_password = Some(pw);
                                self.start_resume(target, reclaim, stream_reclaim);
                            }
                        }
                    }
                    None => {}
                }
            }

            // Quick Check feasibility result modal
            if let Some(ref res) = self.quick_check_result.clone() {
                match render_quick_check_modal(ctx, &t, res) {
                    QuickCheckModalAction::Close => {
                        self.quick_check_result = None;
                    }
                    QuickCheckModalAction::OpenInPlan(path) => {
                        self.quick_check_result = None;
                        self.open_archive(path);
                    }
                    QuickCheckModalAction::CopiedCommand => {
                        self.set_toast("Command copied to clipboard.", false);
                    }
                    QuickCheckModalAction::None => {}
                }
            }

            // Reclaim confirmation dialog (naming the exact file)
            if self.confirm_reclaim_modal {
                let name = self
                    .archive_path
                    .as_ref()
                    .and_then(|p| p.file_name())
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "archive".to_string());
                let format_label = self
                    .inspection
                    .as_ref()
                    .map(format_badge_label)
                    .unwrap_or("archive");
                match render_reclaim_confirm_modal(
                    ctx,
                    &t,
                    &name,
                    format_label,
                    self.stream_reclaim,
                ) {
                    Some(true) => {
                        self.confirm_reclaim_modal = false;
                        self.start_extraction();
                    }
                    Some(false) => {
                        self.confirm_reclaim_modal = false;
                    }
                    None => {}
                }
            }

            // Source archive deletion confirmation modal (only reachable with 0 integrity failures)
            if self.confirm_delete_skeleton {
                if ctx.input(|i| i.key_pressed(Key::Escape)) {
                    self.confirm_delete_skeleton = false;
                } else if let Some(ref ap) = self.archive_path.clone() {
                    let name = ap
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| ap.display().to_string());
                    let format_label = self
                        .inspection
                        .as_ref()
                        .map(format_badge_label)
                        .unwrap_or("archive");
                    let is_multi_volume = self
                        .inspection
                        .as_ref()
                        .map(|i| i.is_multi_volume)
                        .unwrap_or(false);
                    let volumes: Vec<PathBuf> = self
                        .inspection
                        .as_ref()
                        .map(|i| i.volumes.clone())
                        .unwrap_or_default();
                    let incomplete_vol_list = is_multi_volume && volumes.len() <= 1;
                    let is_skel = self
                        .last_summary
                        .as_ref()
                        .map(|s| s.reclaimed_archive_bytes > 0)
                        .unwrap_or(false);
                    let title = if is_multi_volume && volumes.len() > 1 {
                        format!("Delete all {} {} volumes?", volumes.len(), format_label)
                    } else if is_multi_volume {
                        format!("Cannot safely delete multi-volume {}?", format_label)
                    } else if is_skel {
                        format!("Delete source {} skeleton?", format_label)
                    } else {
                        format!("Delete source {} archive?", format_label)
                    };
                    let body = if is_multi_volume && volumes.len() > 1 {
                        format!(
                            "Permanently remove all {} volumes belonging to \"{}\"? All extracted files were verified with 0 integrity failures.",
                            volumes.len(),
                            name
                        )
                    } else if incomplete_vol_list {
                        format!(
                            "\"{}\" is a multi-volume {} archive, but its complete volume list is unavailable. Remove the volumes manually to avoid leaving stray parts.",
                            name, format_label
                        )
                    } else {
                        format!(
                            "Permanently remove \"{}\"? All extracted files were verified with 0 integrity failures.",
                            name
                        )
                    };
                    let del_btn_label = if is_multi_volume && volumes.len() > 1 {
                        format!("Delete {} volumes", volumes.len())
                    } else {
                        "Delete file".to_string()
                    };
                    let modal_w = (ctx.screen_rect().width() - 32.0).clamp(280.0, 420.0);
                    egui::Window::new(
                        RichText::new(title)
                            .font(Theme::ui_semibold(FS_14))
                            .color(t.amber),
                    )
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .default_width(modal_w)
                    .min_width(modal_w)
                    .max_width(modal_w)
                    .frame(
                        Frame::none()
                            .fill(t.surface)
                            .stroke(Stroke::new(1.0_f32, t.amber))
                            .rounding(Rounding::same(RADIUS_CARD_LG))
                            .inner_margin(Margin::same(SP_16)),
                    )
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new(body)
                                .font(Theme::ui_font(FS_14))
                                .color(t.text),
                        );
                        ui.add_space(SP_16);
                        ui.horizontal(|ui| {
                            if widgets::compact_button(
                                ui,
                                &t,
                                "Cancel",
                                Vec2::new(96.0, 32.0),
                                true,
                            )
                            .clicked()
                            {
                                self.confirm_delete_skeleton = false;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if widgets::accent_button(
                                    ui,
                                    &t,
                                    &del_btn_label,
                                    FS_12,
                                    t.red,
                                    t.on_red,
                                    None,
                                    Vec2::new(132.0, 32.0),
                                    !incomplete_vol_list,
                                )
                                .clicked()
                                {
                                    if is_multi_volume && volumes.len() > 1 {
                                        let mut deleted = 0usize;
                                        let mut errors = Vec::new();
                                        for vp in &volumes {
                                            match fs::remove_file(vp) {
                                                Ok(()) => deleted += 1,
                                                Err(e) => errors.push(format!(
                                                    "{}: {}",
                                                    vp.file_name()
                                                        .and_then(|n| n.to_str())
                                                        .unwrap_or("volume"),
                                                    e
                                                )),
                                            }
                                        }
                                        if errors.is_empty() {
                                            let ap_key = format_display_path(ap);
                                            self.recent_archives
                                                .retain(|p| format_display_path(p) != ap_key);
                                            save_recent_archives(&self.recent_archives);
                                            self.plan = None;
                                            self.volumes = list_volumes();
                                            self.set_toast(
                                                format!("Deleted {} volumes of {}", deleted, name),
                                                false,
                                            );
                                        } else {
                                            self.set_toast(
                                                format!(
                                                    "Deleted {} of {} volumes ({})",
                                                    deleted,
                                                    volumes.len(),
                                                    errors.join("; ")
                                                ),
                                                true,
                                            );
                                        }
                                    } else {
                                        match fs::remove_file(ap) {
                                            Ok(()) => {
                                                let ap_key = format_display_path(ap);
                                                self.recent_archives
                                                    .retain(|p| format_display_path(p) != ap_key);
                                                save_recent_archives(&self.recent_archives);
                                                self.plan = None;
                                                self.volumes = list_volumes();
                                                self.set_toast(format!("Deleted {}", name), false);
                                            }
                                            Err(e) => self
                                                .set_toast(format!("Delete failed: {}", e), true),
                                        }
                                    }
                                    self.confirm_delete_skeleton = false;
                                }
                            });
                        });
                    });
                }
            }

            // Settings modal (Ctrl+,)
            if self.settings_open {
                let changed = render_settings_modal(
                    ctx,
                    &t,
                    &mut self.settings_open,
                    &mut self.settings.theme_mode,
                    &mut self.settings.min_free_space,
                    &mut self.settings.max_disk_overhead,
                    &mut self.settings.max_ratio,
                    &mut self.settings.collision_policy,
                    &mut self.settings.io_buffer_mb,
                    &mut self.settings.stream_interval_mb,
                    &mut self.settings.entry_order,
                    &mut self.settings.enable_sparse,
                    &mut self.settings.allow_sleep,
                    &mut self.settings.default_dest_subdir,
                    &mut self.settings.auto_open_dest,
                    &mut self.settings.notify_on_complete,
                );
                if changed {
                    save_settings(&self.settings);
                    self.recompute_plan();
                }
            }

            if self.inspect_in_flight || self.plan_in_flight || self.quick_check_in_flight {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
    }

    fn sidebar_section_label(ui: &mut egui::Ui, t: &Theme, label: &str) {
        ui.add_space(SP_4);
        ui.label(
            RichText::new(label)
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
    }

    fn sidebar_item(
        ui: &mut egui::Ui,
        t: &Theme,
        label: &str,
        active: bool,
        paint_icon: impl FnOnce(&egui::Painter, egui::Pos2, f32),
    ) -> bool {
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
        if active {
            ui.painter()
                .rect_filled(rect, Rounding::same(RADIUS_BTN), t.active_nav_bg);
        } else if resp.hovered() {
            ui.painter()
                .rect_filled(rect, Rounding::same(RADIUS_BTN), t.hover_bg);
        }
        let icon_center = egui::pos2(rect.left() + 14.0, rect.center().y);
        paint_icon(ui.painter(), icon_center, 15.0);
        let text_rect = egui::Rect::from_min_max(
            egui::pos2(rect.left() + 30.0, rect.top()),
            egui::pos2(rect.right() - SP_8, rect.bottom()),
        );
        ui.painter().with_clip_rect(text_rect).text(
            egui::pos2(text_rect.left(), rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            if active {
                Theme::ui_semibold(FS_12)
            } else {
                Theme::ui_medium(FS_12)
            },
            if active { t.text } else { t.muted },
        );
        if resp.has_focus() {
            icons::paint_focus_ring(ui.painter(), rect, RADIUS_BTN, t.blue);
        }
        resp.on_hover_cursor(CursorIcon::PointingHand).clicked()
    }

    fn open_in_file_manager(path: &Path) {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("xdg-open").arg(path).spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let _ = std::process::Command::new("open").arg(path).spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let _ = std::process::Command::new("explorer").arg(path).spawn();
        }
    }

    fn send_os_notification(title: &str, body: &str) {
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("notify-send")
                .arg("--app-name=Unpackr")
                .arg(title)
                .arg(body)
                .spawn();
        }
        #[cfg(target_os = "macos")]
        {
            let esc = |s: &str| {
                s.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace(['\r', '\n'], " ")
            };
            let script = format!(
                "display notification \"{}\" with title \"{}\"",
                esc(body),
                esc(title)
            );
            let _ = std::process::Command::new("osascript")
                .arg("-e")
                .arg(script)
                .spawn();
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (title, body);
        }
    }

    #[cfg(target_os = "linux")]
    fn ensure_utf8_xkb_locale() {
        for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                let lower = val.to_ascii_lowercase();
                if !val.is_empty() && !lower.contains("utf-8") && !lower.contains("utf8") {
                    let base = val.split('.').next().unwrap_or("en_US");
                    let utf8_val = if base == "C" || base == "POSIX" {
                        "C.UTF-8".to_string()
                    } else {
                        format!("{}.UTF-8", base)
                    };
                    std::env::set_var(var, utf8_val);
                }
            }
        }
    }

    pub fn launch(initial_archive: Option<PathBuf>) -> Result<()> {
        #[cfg(target_os = "linux")]
        ensure_utf8_xkb_locale();

        let icon = egui::IconData {
            rgba: include_bytes!("../../assets/icon-64.rgba").to_vec(),
            width: 64,
            height: 64,
        };

        let native_options = eframe::NativeOptions {
            follow_system_theme: true,
            viewport: egui::ViewportBuilder::default()
                .with_title("Unpackr")
                .with_icon(icon)
                .with_inner_size([1280.0, 800.0])
                .with_min_inner_size([760.0, 520.0])
                .with_decorations(true)
                .with_drag_and_drop(true),
            ..Default::default()
        };

        eframe::run_native(
            "Unpackr",
            native_options,
            Box::new(move |cc| Box::new(UnpackrApp::new(cc, initial_archive))),
        )
        .map_err(|e| anyhow::anyhow!("Failed to launch native GUI: {}", e))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn test_ui_settings_backward_compat_defaults() {
            let parsed: UiSettings = serde_json::from_str("{}").unwrap();
            assert_eq!(parsed.max_ratio, 100.0);
            assert_eq!(parsed.collision_policy, CollisionPolicy::Fail);
            assert_eq!(parsed.io_buffer_mb, 4);
            assert_eq!(parsed.stream_interval_mb, 32);
            assert!(parsed.enable_sparse);
            assert!(!parsed.allow_sleep);
            assert!(parsed.default_dest_subdir);
            assert!(!parsed.auto_open_dest);
            assert!(!parsed.notify_on_complete);
        }

        #[test]
        fn test_is_password_error_detection() {
            assert!(is_password_error(
                "RAR archive has encrypted headers (-hp); supply a password"
            ));
            assert!(is_password_error(
                "7-Zip archive is encrypted (header or data); supply a password"
            ));
            assert!(is_password_error("Invalid password or corrupt data"));
            assert!(is_password_error("Decryption failed: bad HMAC"));
            assert!(!is_password_error("No such file or directory"));
            assert!(!is_password_error("CRC32 mismatch on entry foo.bin"));
        }
    }
}
