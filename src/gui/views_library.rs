use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Rounding, Stroke, Vec2};
use std::path::PathBuf;

use crate::cli::bench::BenchmarkReport;
use crate::cli::inspect::format_bytes;
use crate::extraction::EntryOrder;
use crate::gui::theme::{
    Theme, ThemeMode, FS_11, FS_12, FS_14, FS_22, RADIUS_BTN, RADIUS_CARD, RADIUS_CARD_LG, SP_12,
    SP_16, SP_4, SP_8,
};
use crate::gui::widgets;
use crate::state::manifest::ExtractionManifest;
use crate::state::tracker::VerificationFailure;

#[derive(Debug, Clone)]
pub struct JobRecord {
    pub manifest_path: PathBuf,
    pub manifest: ExtractionManifest,
}

pub struct LibraryAction {
    pub resume_job: Option<(String, bool, bool)>, // (manifest_path, reclaim_hint, stream_hint)
    pub verify_job: Option<(PathBuf, String)>,
    pub open_folder: Option<PathBuf>,
    pub open_recent: Option<PathBuf>,
    pub refresh_jobs: bool,
    pub run_benchmark: bool,
}

pub fn render_queue_view(
    ui: &mut egui::Ui,
    t: &Theme,
    jobs: &[JobRecord],
    active_task_label: Option<&str>,
    last_verification: Option<&(String, Vec<VerificationFailure>)>,
) -> LibraryAction {
    let mut act = LibraryAction {
        resume_job: None,
        verify_job: None,
        open_folder: None,
        open_recent: None,
        refresh_jobs: false,
        run_benchmark: false,
    };
    let is_busy = active_task_label.is_some();

    ui.horizontal(|ui| {
        ui.label(
            RichText::new("Queue & Resumable Jobs")
                .font(Theme::ui_semibold(FS_22))
                .color(t.text),
        );
        if let Some(lbl) = active_task_label {
            ui.add_space(SP_8);
            ui.label(RichText::new(lbl).font(Theme::mono(FS_11)).color(t.blue));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::secondary_button(ui, t, "Refresh", Vec2::new(88.0, 32.0)).clicked() {
                act.refresh_jobs = true;
            }
        });
    });
    ui.add_space(SP_12);

    let active_jobs: Vec<&JobRecord> = jobs
        .iter()
        .filter(|j| {
            j.manifest.pending_count() > 0
                || j.manifest.failed_count() > 0
                || j.manifest.extracting_count() > 0
        })
        .collect();

    if active_jobs.is_empty() {
        widgets::card_frame(t).show(ui, |ui| {
            ui.label(
                RichText::new("No incomplete or queued extraction jobs found.")
                    .font(Theme::ui_font(FS_14))
                    .color(t.text),
            );
            ui.add_space(SP_4);
            ui.label(
                RichText::new("Any paused, stopped, or interrupted extraction with a .unpackr/manifest.json appears here for atomic resume.")
                    .font(Theme::ui_font(FS_12))
                    .color(t.muted),
            );
        });
        return act;
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        for job in active_jobs {
            let m = &job.manifest;
            let pct = m.progress_percent();
            let was_reclaimed = m.reclaimed_count() > 0
                || m.entries.values().any(|e| e.last_punched_offset.is_some());
            let was_stream = m.stream_reclaim.unwrap_or(false);
            let mode_badge = if was_stream {
                ("STREAM RECLAIM", t.amber)
            } else if was_reclaimed {
                ("RECLAIM", t.amber)
            } else {
                ("STANDARD", t.muted)
            };
            let arch_name = m
                .archive
                .path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| m.archive.path.display().to_string());
            widgets::card_frame(t).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&arch_name)
                                    .font(Theme::ui_semibold(FS_14))
                                    .color(t.text),
                            );
                            ui.add_space(SP_8);
                            Frame::none()
                                .fill(t.blue.gamma_multiply(0.14))
                                .stroke(Stroke::new(1.0_f32, t.blue))
                                .rounding(Rounding::same(RADIUS_BTN))
                                .inner_margin(Margin::symmetric(SP_8, 2.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(m.archive.format.display_name())
                                            .font(Theme::mono(FS_11))
                                            .color(t.blue),
                                    );
                                });
                            if m.archive.is_solid {
                                ui.add_space(SP_4);
                                Frame::none()
                                    .fill(t.amber.gamma_multiply(0.14))
                                    .stroke(Stroke::new(1.0_f32, t.amber))
                                    .rounding(Rounding::same(RADIUS_BTN))
                                    .inner_margin(Margin::symmetric(SP_8, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new("SOLID")
                                                .font(Theme::mono(FS_11))
                                                .color(t.amber),
                                        );
                                    });
                            }
                            if m.archive.is_multi_volume {
                                ui.add_space(SP_4);
                                Frame::none()
                                    .fill(t.amber.gamma_multiply(0.14))
                                    .stroke(Stroke::new(1.0_f32, t.amber))
                                    .rounding(Rounding::same(RADIUS_BTN))
                                    .inner_margin(Margin::symmetric(SP_8, 2.0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} VOLS",
                                                m.archive.volumes.len().max(2)
                                            ))
                                            .font(Theme::mono(FS_11))
                                            .color(t.amber),
                                        );
                                    });
                            }
                            ui.add_space(SP_4);
                            Frame::none()
                                .fill(mode_badge.1.gamma_multiply(0.14))
                                .stroke(Stroke::new(1.0_f32, mode_badge.1))
                                .rounding(Rounding::same(RADIUS_BTN))
                                .inner_margin(Margin::symmetric(SP_8, 2.0))
                                .show(ui, |ui| {
                                    ui.label(
                                        RichText::new(mode_badge.0)
                                            .font(Theme::mono(FS_11))
                                            .color(mode_badge.1),
                                    );
                                });
                        });
                        ui.label(
                            RichText::new(format!("{}  ·  {}", m.destination.display(), m.job_id))
                                .font(Theme::mono(FS_11))
                                .color(t.muted),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(
                                    RichText::new("Resume")
                                        .font(Theme::ui_semibold(FS_12))
                                        .color(t.on_green),
                                )
                                .fill(t.green)
                                .stroke(Stroke::NONE)
                                .rounding(Rounding::same(RADIUS_BTN))
                                .min_size(Vec2::new(84.0, 30.0)),
                            )
                            .clicked()
                        {
                            act.resume_job = Some((
                                job.manifest_path.display().to_string(),
                                was_reclaimed || was_stream,
                                was_stream,
                            ));
                        }
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(
                                    RichText::new("Verify")
                                        .font(Theme::ui_medium(FS_12))
                                        .color(t.text),
                                )
                                .fill(t.raised)
                                .stroke(Stroke::new(1.0_f32, t.line))
                                .rounding(Rounding::same(RADIUS_BTN))
                                .min_size(Vec2::new(72.0, 30.0)),
                            )
                            .clicked()
                        {
                            act.verify_job = Some((job.manifest_path.clone(), m.job_id.clone()));
                        }
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Folder")
                                        .font(Theme::ui_medium(FS_12))
                                        .color(t.muted),
                                )
                                .fill(t.raised)
                                .stroke(Stroke::new(1.0_f32, t.line))
                                .rounding(Rounding::same(RADIUS_BTN))
                                .min_size(Vec2::new(68.0, 30.0)),
                            )
                            .clicked()
                        {
                            act.open_folder = Some(m.destination.clone());
                        }
                    });
                });
                ui.add_space(SP_8);
                let (bar_r, _) = ui.allocate_exact_size(
                    Vec2::new(ui.available_width(), 6.0),
                    egui::Sense::hover(),
                );
                ui.painter()
                    .rect_filled(bar_r, Rounding::same(3.0), t.track_bg);
                let fw = (bar_r.width() * (pct as f32 / 100.0)).clamp(0.0, bar_r.width());
                if fw > 0.0 {
                    ui.painter().rect_filled(
                        egui::Rect::from_min_size(bar_r.min, Vec2::new(fw, bar_r.height())),
                        Rounding::same(3.0),
                        t.blue,
                    );
                }
                ui.add_space(SP_4);
                ui.label(
                    RichText::new(format!(
                        "{:.0}% complete  ·  {} verified  ·  {} pending  ·  {} failed",
                        pct,
                        m.verified_count(),
                        m.pending_count(),
                        m.failed_count()
                    ))
                    .font(Theme::mono(FS_11))
                    .color(t.muted),
                );

                if let Some((jid, failures)) = last_verification {
                    if jid == &m.job_id {
                        ui.add_space(SP_4);
                        if failures.is_empty() {
                            ui.label(
                                RichText::new("Integrity verification passed (0 failures).")
                                    .font(Theme::ui_font(FS_12))
                                    .color(t.green),
                            );
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "Verification failed: {} entries.",
                                    failures.len()
                                ))
                                .font(Theme::ui_font(FS_12))
                                .color(t.red),
                            );
                        }
                    }
                }
            });
            ui.add_space(SP_8);
        }
    });

    act
}

pub fn render_history_view(
    ui: &mut egui::Ui,
    t: &Theme,
    jobs: &[JobRecord],
    recent_archives: &[PathBuf],
    last_bench: Option<&BenchmarkReport>,
    active_task_label: Option<&str>,
) -> LibraryAction {
    let mut act = LibraryAction {
        resume_job: None,
        verify_job: None,
        open_folder: None,
        open_recent: None,
        refresh_jobs: false,
        run_benchmark: false,
    };
    let is_busy = active_task_label.is_some();

    ui.horizontal(|ui| {
        ui.label(
            RichText::new("History")
                .font(Theme::ui_semibold(FS_22))
                .color(t.text),
        );
        if let Some(lbl) = active_task_label {
            ui.add_space(SP_8);
            ui.label(RichText::new(lbl).font(Theme::mono(FS_11)).color(t.blue));
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let bench_label = if active_task_label == Some("Benchmarking…") {
                "Benchmarking…"
            } else {
                "Run benchmark"
            };
            if ui
                .add_enabled(
                    !is_busy,
                    egui::Button::new(
                        RichText::new(bench_label)
                            .font(Theme::ui_medium(FS_12))
                            .color(t.text),
                    )
                    .fill(t.raised)
                    .stroke(Stroke::new(1.0_f32, t.line))
                    .rounding(Rounding::same(RADIUS_BTN))
                    .min_size(Vec2::new(124.0, 32.0)),
                )
                .clicked()
            {
                act.run_benchmark = true;
            }
        });
    });
    ui.add_space(SP_12);

    egui::ScrollArea::vertical().show(ui, |ui| {
        if let Some(b) = last_bench {
            widgets::card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("LATEST BENCHMARK")
                        .font(Theme::ui_semibold(FS_11))
                        .color(t.muted),
                );
                ui.add_space(SP_4);
                ui.label(
                    RichText::new(format!(
                        "Peak space saved: {:.1}% ({})  ·  Standard peak {} vs Unpackr peak {}",
                        b.peak_space_saved_percent,
                        format_bytes(b.peak_space_saved_bytes),
                        format_bytes(b.standard_peak_bytes),
                        format_bytes(b.reclaim_peak_bytes),
                    ))
                    .font(Theme::mono(FS_12))
                    .color(t.green),
                );
            });
            ui.add_space(SP_12);
        }

        let completed: Vec<&JobRecord> = jobs
            .iter()
            .filter(|j| {
                j.manifest.pending_count() == 0
                    && j.manifest.failed_count() == 0
                    && j.manifest.extracting_count() == 0
            })
            .collect();

        ui.label(
            RichText::new("COMPLETED JOBS")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_4);
        if completed.is_empty() {
            widgets::card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("No completed jobs recorded yet.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        } else {
            for job in completed {
                let m = &job.manifest;
                let name = m
                    .archive
                    .path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| m.archive.path.display().to_string());
                widgets::card_frame(t).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&name)
                                    .font(Theme::ui_semibold(FS_12))
                                    .color(t.text),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{} entries  ·  {}  ·  {}",
                                    m.entries.len(),
                                    format_bytes(m.total_uncompressed_bytes()),
                                    m.destination.display()
                                ))
                                .font(Theme::mono(FS_11))
                                .color(t.muted),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::secondary_button(
                                ui,
                                t,
                                "Open folder",
                                Vec2::new(96.0, 28.0),
                            )
                            .clicked()
                            {
                                act.open_folder = Some(m.destination.clone());
                            }
                            if ui
                                .add_enabled(
                                    !is_busy,
                                    egui::Button::new(
                                        RichText::new("Verify")
                                            .font(Theme::ui_medium(FS_12))
                                            .color(t.text),
                                    )
                                    .fill(t.raised)
                                    .stroke(Stroke::new(1.0_f32, t.line))
                                    .rounding(Rounding::same(RADIUS_BTN))
                                    .min_size(Vec2::new(70.0, 28.0)),
                                )
                                .clicked()
                            {
                                act.verify_job =
                                    Some((job.manifest_path.clone(), m.job_id.clone()));
                            }
                        });
                    });
                });
                ui.add_space(SP_8);
            }
        }

        ui.add_space(SP_12);
        ui.label(
            RichText::new("RECENT ARCHIVES")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_4);
        if recent_archives.is_empty() {
            widgets::card_frame(t).show(ui, |ui| {
                ui.label(
                    RichText::new("No recently opened archives.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        } else {
            for p in recent_archives {
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.display().to_string());
                let resp = ui.add(
                    egui::Button::new(
                        RichText::new(format!("{}  ·  {}", name, p.display()))
                            .font(Theme::mono(FS_12))
                            .color(t.text),
                    )
                    .fill(t.surface)
                    .stroke(Stroke::new(1.0_f32, t.line))
                    .rounding(Rounding::same(RADIUS_BTN))
                    .min_size(Vec2::new(ui.available_width(), 34.0)),
                );
                if resp.clicked() {
                    act.open_recent = Some(p.clone());
                }
            }
        }
    });

    act
}

#[allow(clippy::too_many_arguments)]
pub fn render_settings_modal(
    ctx: &egui::Context,
    t: &Theme,
    open: &mut bool,
    theme_mode: &mut ThemeMode,
    min_free_input: &mut String,
    max_overhead_input: &mut String,
    io_buffer_mb: &mut u64,
    stream_interval_mb: &mut u64,
    entry_order: &mut EntryOrder,
    enable_sparse: &mut bool,
    allow_sleep: &mut bool,
) -> bool {
    let mut changed = false;
    let mut keep_open = *open;

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
        return false;
    }

    egui::Window::new(
        RichText::new("Settings")
            .font(Theme::ui_semibold(FS_14))
            .color(t.text),
    )
    .open(&mut keep_open)
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
    .default_width(460.0)
    .min_width(460.0)
    .max_width(460.0)
    .frame(
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD_LG))
            .inner_margin(Margin::same(SP_16)),
    )
    .show(ctx, |ui| {
        ui.label(
            RichText::new("APPEARANCE")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_4);
        ui.horizontal(|ui| {
            for mode in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
                let selected = *theme_mode == mode;
                let btn = egui::Button::new(
                    RichText::new(mode.as_str())
                        .font(Theme::ui_medium(FS_12))
                        .color(if selected { t.on_blue } else { t.text }),
                )
                .fill(if selected { t.blue } else { t.raised })
                .stroke(Stroke::new(1.0_f32, if selected { t.blue } else { t.line }))
                .rounding(Rounding::same(RADIUS_BTN))
                .min_size(Vec2::new(92.0, 32.0));
                if ui.add(btn).clicked() && *theme_mode != mode {
                    *theme_mode = mode;
                    changed = true;
                }
            }
        });

        ui.add_space(SP_16);
        ui.label(
            RichText::new("EXTRACTION DEFAULTS")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_8);

        egui::Grid::new("settings_grid")
            .num_columns(2)
            .spacing([SP_16, SP_12])
            .show(ui, |ui| {
                ui.label(RichText::new("Min free space floor").font(Theme::ui_font(FS_12)).color(t.text));
                if ui
                    .add(egui::TextEdit::singleline(min_free_input).desired_width(140.0).font(Theme::mono(FS_12)))
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Max disk overhead").font(Theme::ui_font(FS_12)).color(t.text));
                if ui
                    .add(
                        egui::TextEdit::singleline(max_overhead_input)
                            .desired_width(140.0)
                            .hint_text("optional")
                            .font(Theme::mono(FS_12)),
                    )
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Entry order").font(Theme::ui_font(FS_12)).color(t.text));
                let prev_order = *entry_order;
                egui::ComboBox::from_id_source("settings_order")
                    .width(140.0)
                    .selected_text(RichText::new(crate::gui::views_plan::order_label(*entry_order)).font(Theme::mono(FS_12)))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(entry_order, EntryOrder::Offset, "offset");
                        ui.selectable_value(entry_order, EntryOrder::SmallestFirst, "smallest-first");
                        ui.selectable_value(entry_order, EntryOrder::BestRatio, "best-ratio");
                    });
                if *entry_order != prev_order {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("I/O buffer (MiB)").font(Theme::ui_font(FS_12)).color(t.text));
                if ui.add(egui::Slider::new(io_buffer_mb, 1..=64)).changed() {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Stream interval (MiB)").font(Theme::ui_font(FS_12)).color(t.text));
                if ui.add(egui::Slider::new(stream_interval_mb, 8..=128)).changed() {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Sparse output files").font(Theme::ui_font(FS_12)).color(t.text));
                if widgets::toggle_switch(ui, t, enable_sparse, t.blue, t.on_blue).changed() {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Allow system sleep").font(Theme::ui_font(FS_12)).color(t.text));
                if widgets::toggle_switch(ui, t, allow_sleep, t.blue, t.on_blue).changed() {
                    changed = true;
                }
                ui.end_row();
            });

        ui.add_space(SP_16);
        Frame::none()
            .fill(t.raised)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD))
            .inner_margin(Margin::symmetric(SP_12, SP_8))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("Shortcuts: Ctrl+O open · Ctrl+F search · Space pause/resume · Ctrl+, settings")
                        .font(Theme::mono(FS_11))
                        .color(t.muted),
                );
            });
    });

    *open = keep_open;
    changed
}
