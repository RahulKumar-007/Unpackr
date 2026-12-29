use eframe::egui::{
    self, Align, CursorIcon, Frame, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2,
};
use std::path::PathBuf;

use crate::cli::bench::BenchmarkReport;
use crate::extraction::{CollisionPolicy, EntryOrder};
use crate::gui::theme::{
    format_bytes_compact, format_display_path, Theme, ThemeMode, FS_11, FS_12, FS_14, FS_22,
    RADIUS_BTN, RADIUS_CARD, RADIUS_CARD_LG, SP_12, SP_16, SP_4, SP_8,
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
    pub benchmark_archive: bool,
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
        benchmark_archive: false,
    };
    let is_busy = active_task_label.is_some();

    let header_w = ui.available_width();
    let title_max_w = (header_w - 104.0).max(120.0);
    ui.horizontal(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(title_max_w, 32.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new("Queue & Resumable Jobs")
                            .font(Theme::ui_semibold(FS_22))
                            .color(t.text),
                    )
                    .truncate(true),
                );
                if let Some(lbl) = active_task_label {
                    ui.add_space(SP_8);
                    ui.label(RichText::new(lbl).font(Theme::mono(FS_11)).color(t.blue));
                }
            },
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if widgets::compact_button(ui, t, "Refresh", Vec2::new(88.0, 32.0), true).clicked() {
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
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("No incomplete or queued extraction jobs found.")
                    .font(Theme::ui_font(FS_14))
                    .color(t.text),
            );
            ui.add_space(SP_4);
            ui.add(
                egui::Label::new(
                    RichText::new("Any paused, stopped, or interrupted extraction with a .unpackr/manifest.json appears here for atomic resume.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                )
                .wrap(true),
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
                let draw_job_actions = |ui: &mut egui::Ui, act: &mut LibraryAction| {
                    if widgets::accent_button(
                        ui,
                        t,
                        "Resume",
                        FS_12,
                        t.green,
                        t.on_green,
                        None,
                        Vec2::new(84.0, 30.0),
                        !is_busy,
                    )
                    .clicked()
                    {
                        act.resume_job = Some((
                            job.manifest_path.display().to_string(),
                            was_reclaimed || was_stream,
                            was_stream,
                        ));
                    }
                    ui.add_space(SP_8);
                    if widgets::compact_button(ui, t, "Verify", Vec2::new(72.0, 30.0), !is_busy)
                        .clicked()
                    {
                        act.verify_job = Some((job.manifest_path.clone(), m.job_id.clone()));
                    }
                    ui.add_space(SP_8);
                    if widgets::compact_button(ui, t, "Folder", Vec2::new(68.0, 30.0), true)
                        .clicked()
                    {
                        act.open_folder = Some(m.destination.clone());
                    }
                };

                let dest_display = format_display_path(&m.destination);
                let wide = ui.available_width() >= 600.0;
                if wide {
                    let info_w = (ui.available_width() - 252.0).max(160.0);
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.set_width(info_w);
                            ui.horizontal_wrapped(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&arch_name)
                                            .font(Theme::ui_semibold(FS_14))
                                            .color(t.text),
                                    )
                                    .truncate(true),
                                );
                                ui.add_space(SP_4);
                                render_job_badges(ui, t, m, mode_badge);
                            });
                            ui.add(
                                egui::Label::new(
                                    RichText::new(format!("{}  ·  {}", dest_display, m.job_id))
                                        .font(Theme::mono(FS_11))
                                        .color(t.muted),
                                )
                                .truncate(true),
                            )
                            .on_hover_text(&dest_display);
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            draw_job_actions(ui, &mut act);
                        });
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&arch_name)
                                    .font(Theme::ui_semibold(FS_14))
                                    .color(t.text),
                            )
                            .truncate(true),
                        );
                        render_job_badges(ui, t, m, mode_badge);
                    });
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("{}  ·  {}", dest_display, m.job_id))
                                .font(Theme::mono(FS_11))
                                .color(t.muted),
                        )
                        .truncate(true),
                    )
                    .on_hover_text(&dest_display);
                    ui.add_space(SP_8);
                    ui.horizontal(|ui| {
                        draw_job_actions(ui, &mut act);
                    });
                }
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

fn render_job_badges(
    ui: &mut egui::Ui,
    t: &Theme,
    m: &ExtractionManifest,
    mode_badge: (&str, egui::Color32),
) {
    let pill = |ui: &mut egui::Ui, text: &str, color: egui::Color32| {
        Frame::none()
            .fill(color.gamma_multiply(0.14))
            .stroke(Stroke::new(1.0_f32, color))
            .rounding(Rounding::same(RADIUS_BTN))
            .inner_margin(Margin::symmetric(SP_8, 2.0))
            .show(ui, |ui| {
                ui.label(RichText::new(text).font(Theme::mono(FS_11)).color(color));
            });
    };
    pill(ui, m.archive.format.display_name(), t.blue);
    if m.archive.is_solid {
        pill(ui, "SOLID", t.amber);
    }
    if m.archive.is_multi_volume {
        let vol_label = format!("{} VOLS", m.archive.volumes.len().max(2));
        pill(ui, &vol_label, t.amber);
    }
    pill(ui, mode_badge.0, mode_badge.1);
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
        benchmark_archive: false,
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
            if widgets::compact_button(ui, t, bench_label, Vec2::new(124.0, 32.0), !is_busy)
                .on_hover_text("Run synthetic ZIP benchmark")
                .clicked()
            {
                act.run_benchmark = true;
            }
            ui.add_space(SP_8);
            if widgets::compact_button(
                ui,
                t,
                "Benchmark archive…",
                Vec2::new(142.0, 32.0),
                !is_busy,
            )
            .on_hover_text("Pick any supported archive (.zip, .rar, .tar*, .7z) to benchmark")
            .clicked()
            {
                act.benchmark_archive = true;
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
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "{}  ·  {} files  ·  {}",
                            b.workload,
                            b.total_entries,
                            format_bytes_compact(b.uncompressed_bytes)
                        ))
                        .font(Theme::ui_medium(FS_12))
                        .color(t.text),
                    )
                    .wrap(true),
                );
                ui.add_space(SP_4);
                if b.reclaim_supported {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Peak space saved: {:.1}% ({})  ·  Standard peak {} ({:.1} MB/s) vs Reclaim peak {} ({:.1} MB/s)  ·  Reclaimed {}",
                                b.peak_space_saved_percent,
                                format_bytes_compact(b.peak_space_saved_bytes),
                                format_bytes_compact(b.standard_peak_bytes),
                                b.standard_throughput_mb_s,
                                format_bytes_compact(b.reclaim_peak_bytes),
                                b.reclaim_throughput_mb_s,
                                format_bytes_compact(b.archive_bytes_reclaimed),
                            ))
                            .font(Theme::mono(FS_12))
                            .color(if b.integrity_verified { t.green } else { t.red }),
                        )
                        .wrap(true),
                    );
                } else {
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Standard peak {}  ·  {:.2}s ({:.1} MB/s)  ·  Reclaim skipped: {}",
                                format_bytes_compact(b.standard_peak_bytes),
                                b.standard_duration_secs,
                                b.standard_throughput_mb_s,
                                b.reclaim_skipped_reason
                                    .as_deref()
                                    .unwrap_or("unsupported for this format"),
                            ))
                            .font(Theme::mono(FS_12))
                            .color(t.amber),
                        )
                        .wrap(true),
                    );
                }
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
                ui.set_min_width(ui.available_width());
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
                let dest_display = format_display_path(&m.destination);
                widgets::card_frame(t).show(ui, |ui| {
                    let info_w = (ui.available_width() - 190.0).max(120.0);
                    ui.horizontal(|ui| {
                        ui.allocate_ui(Vec2::new(info_w, 34.0), |ui| {
                            ui.vertical(|ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&name)
                                            .font(Theme::ui_semibold(FS_12))
                                            .color(t.text),
                                    )
                                    .truncate(true),
                                );
                                let entry_count = m.entries.len();
                                let entry_word = if entry_count == 1 { "entry" } else { "entries" };
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(format!(
                                            "{} {}  ·  {}  ·  {}",
                                            entry_count,
                                            entry_word,
                                            format_bytes_compact(m.total_uncompressed_bytes()),
                                            dest_display
                                        ))
                                        .font(Theme::mono(FS_11))
                                        .color(t.muted),
                                    )
                                    .truncate(true),
                                )
                                .on_hover_text(&dest_display);
                            });
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::compact_button(
                                ui,
                                t,
                                "Open folder",
                                Vec2::new(96.0, 28.0),
                                true,
                            )
                            .clicked()
                            {
                                act.open_folder = Some(m.destination.clone());
                            }
                            ui.add_space(SP_8);
                            if widgets::compact_button(
                                ui,
                                t,
                                "Verify",
                                Vec2::new(70.0, 28.0),
                                !is_busy,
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
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("No recently opened archives.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        } else {
            let row_w = ui.available_width();
            for p in recent_archives {
                let name = p
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| p.display().to_string());
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(row_w, 34.0), Sense::click());
                let bg = if resp.hovered() {
                    t.hover_bg
                } else {
                    t.surface
                };
                let border = if resp.hovered() { t.muted } else { t.line };
                ui.painter().rect(
                    rect,
                    Rounding::same(RADIUS_BTN),
                    bg,
                    Stroke::new(1.0_f32, border),
                );
                let text_rect = rect.shrink2(Vec2::new(SP_12, 0.0));
                let path_display = format_display_path(p);
                let row_label = format!("{}  ·  {}", name, path_display);
                ui.allocate_ui_at_rect(text_rect, |ui| {
                    ui.set_clip_rect(text_rect.intersect(ui.clip_rect()));
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&row_label)
                                    .font(Theme::mono(FS_12))
                                    .color(t.text),
                            )
                            .truncate(true),
                        );
                    });
                });
                if resp
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(&path_display)
                    .clicked()
                {
                    act.open_recent = Some(p.clone());
                }
                ui.add_space(SP_4);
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
    max_ratio: &mut f64,
    collision_policy: &mut CollisionPolicy,
    io_buffer_mb: &mut u64,
    stream_interval_mb: &mut u64,
    entry_order: &mut EntryOrder,
    enable_sparse: &mut bool,
    allow_sleep: &mut bool,
    default_dest_subdir: &mut bool,
    auto_open_dest: &mut bool,
    notify_on_complete: &mut bool,
) -> bool {
    let mut changed = false;
    let mut keep_open = *open;

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
        return false;
    }

    let modal_w = (ctx.screen_rect().width() - 32.0).clamp(280.0, 460.0);
    let max_h = (ctx.screen_rect().height() - 64.0).max(240.0);
    egui::Window::new(
        RichText::new("Settings")
            .font(Theme::ui_semibold(FS_14))
            .color(t.text),
    )
    .open(&mut keep_open)
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
    .default_width(modal_w)
    .min_width(modal_w)
    .max_width(modal_w)
    .frame(
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD_LG))
            .inner_margin(Margin::same(SP_16)),
    )
    .show(ctx, |ui| {
        egui::ScrollArea::vertical()
            .max_height(max_h)
            .show(ui, |ui| {
                ui.label(
                    RichText::new("APPEARANCE")
                        .font(Theme::ui_semibold(FS_11))
                        .color(t.muted),
                );
                ui.add_space(SP_4);
                ui.horizontal(|ui| {
                    let btn_w = ((ui.available_width() - SP_8 * 2.0) / 3.0).clamp(72.0, 128.0);
                    for mode in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
                        let selected = *theme_mode == mode;
                        let (fill, fg, stroke) = if selected {
                            (t.blue, t.on_blue, Some(t.blue))
                        } else {
                            (t.raised, t.text, Some(t.line))
                        };
                        if widgets::accent_button(
                            ui,
                            t,
                            mode.as_str(),
                            FS_12,
                            fill,
                            fg,
                            stroke,
                            Vec2::new(btn_w, 32.0),
                            true,
                        )
                        .clicked()
                            && *theme_mode != mode
                        {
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

                ui.label(RichText::new("Max compression ratio").font(Theme::ui_font(FS_12)).color(t.text));
                if ui
                    .add(egui::DragValue::new(max_ratio).clamp_range(1.0..=10_000.0).speed(1.0))
                    .changed()
                {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Collision policy").font(Theme::ui_font(FS_12)).color(t.text));
                let prev_col = *collision_policy;
                egui::ComboBox::from_id_source("settings_collision")
                    .width(140.0)
                    .selected_text(
                        RichText::new(collision_policy_label(*collision_policy))
                            .font(Theme::mono(FS_12)),
                    )
                    .show_ui(ui, |ui| {
                        ui.selectable_value(collision_policy, CollisionPolicy::Fail, "Fail");
                        ui.selectable_value(collision_policy, CollisionPolicy::Skip, "Skip");
                        ui.selectable_value(
                            collision_policy,
                            CollisionPolicy::Overwrite,
                            "Overwrite",
                        );
                        ui.selectable_value(collision_policy, CollisionPolicy::Rename, "Rename");
                    });
                if *collision_policy != prev_col {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("I/O buffer (MiB)").font(Theme::ui_font(FS_12)).color(t.text));
                let prev_io = *io_buffer_mb;
                egui::ComboBox::from_id_source("settings_io_buf")
                    .width(140.0)
                    .selected_text(
                        RichText::new(format!("{} MiB", *io_buffer_mb)).font(Theme::mono(FS_12)),
                    )
                    .show_ui(ui, |ui| {
                        for mb in [1u64, 4, 8, 16] {
                            ui.selectable_value(io_buffer_mb, mb, format!("{} MiB", mb));
                        }
                    });
                if *io_buffer_mb != prev_io {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Stream interval (MiB)").font(Theme::ui_font(FS_12)).color(t.text));
                let prev_stream = *stream_interval_mb;
                egui::ComboBox::from_id_source("settings_stream_int")
                    .width(140.0)
                    .selected_text(
                        RichText::new(format!("{} MiB", *stream_interval_mb))
                            .font(Theme::mono(FS_12)),
                    )
                    .show_ui(ui, |ui| {
                        for mb in [8u64, 16, 32, 64] {
                            ui.selectable_value(stream_interval_mb, mb, format!("{} MiB", mb));
                        }
                    });
                if *stream_interval_mb != prev_stream {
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

                ui.label(RichText::new("Default dest subdir").font(Theme::ui_font(FS_12)).color(t.text))
                    .on_hover_text("Default extraction destination to <archive-dir>/<archive-stem>");
                if widgets::toggle_switch(ui, t, default_dest_subdir, t.blue, t.on_blue).changed() {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("Auto-open destination").font(Theme::ui_font(FS_12)).color(t.text))
                    .on_hover_text("Open output folder automatically when extraction finishes");
                if widgets::toggle_switch(ui, t, auto_open_dest, t.blue, t.on_blue).changed() {
                    changed = true;
                }
                ui.end_row();

                ui.label(RichText::new("OS notifications").font(Theme::ui_font(FS_12)).color(t.text))
                    .on_hover_text("Show desktop notification on completion or failure");
                if widgets::toggle_switch(ui, t, notify_on_complete, t.blue, t.on_blue).changed() {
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
                ui.add(
                    egui::Label::new(
                        RichText::new("Shortcuts: Ctrl+O open · Ctrl+F search · Space pause/resume · Ctrl+, settings")
                            .font(Theme::mono(FS_11))
                            .color(t.muted),
                    )
                    .wrap(true),
                );
            });
            });
    });

    *open = keep_open;
    changed
}

pub fn collision_policy_label(policy: CollisionPolicy) -> &'static str {
    match policy {
        CollisionPolicy::Fail => "Fail",
        CollisionPolicy::Skip => "Skip",
        CollisionPolicy::Overwrite => "Overwrite",
        CollisionPolicy::Rename => "Rename",
    }
}
