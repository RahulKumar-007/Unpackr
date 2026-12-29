use eframe::egui::{self, Align, Layout, Rect, RichText, Rounding, ScrollArea, Sense, Vec2};
use std::collections::VecDeque;

use crate::extraction::{ExtractionProgress, ExtractionSummary};
use crate::gui::theme::{
    format_bytes_compact, format_bytes_tooltip, Theme, FS_12, FS_56, SP_12, SP_16, SP_4, SP_8,
};
use crate::gui::widgets;

pub struct LiveAction {
    pub toggle_pause: bool,
    pub stop_safely: bool,
    pub back_to_plan: bool,
    pub open_output_folder: bool,
    pub request_delete_skeleton: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render_live_view(
    ui: &mut egui::Ui,
    t: &Theme,
    progress: Option<&ExtractionProgress>,
    summary: Option<&ExtractionSummary>,
    is_running: bool,
    is_paused: bool,
    is_stopping: bool,
    reclaim_enabled: bool,
    rss_bytes: Option<u64>,
    drive_label: &str,
    free_samples: &VecDeque<(f64, u64)>,
    safety_floor_bytes: Option<u64>,
    archive_file_size_fallback: u64,
    cd_offset_fallback: u64,
    source_archive_exists: bool,
    crc_failures_total: usize,
    format_label: &str,
    volume_count: usize,
) -> LiveAction {
    let mut act = LiveAction {
        toggle_pause: false,
        stop_safely: false,
        back_to_plan: false,
        open_output_folder: false,
        request_delete_skeleton: false,
    };

    let is_completed = !is_running && summary.is_some();

    let (
        pct,
        written,
        total,
        reclaimed,
        free_now,
        status_line,
        arch_sz,
        cd_off,
        reclaimed_ranges,
        active_range,
        crc_fails,
    ) = if let Some(p) = progress {
        let total = p.total_uncompressed_bytes.max(1);
        let frac = if is_completed {
            1.0
        } else {
            (p.bytes_extracted as f64 / total as f64).clamp(0.0, 1.0)
        };
        let eta = if p.throughput_mb_per_sec > 0.1 && !is_paused && is_running {
            let rem_bytes = total.saturating_sub(p.bytes_extracted) as f64;
            let rem_secs = rem_bytes / (p.throughput_mb_per_sec * 1_048_576.0);
            format_eta(rem_secs)
        } else {
            "—".to_string()
        };
        let line = if is_completed {
            if let Some(s) = summary {
                format!(
                    "Completed {} files in {:.1}s  ·  {:.0} MiB/s avg",
                    s.extracted_files, s.elapsed_secs, s.throughput_mb_per_sec
                )
            } else {
                "Extraction complete".to_string()
            }
        } else if is_stopping {
            "Stopping safely… finishing current checkpoint and saving manifest".to_string()
        } else if is_paused {
            format!("Paused at {} · manifest saved", p.current_entry_name)
        } else {
            format!(
                "Extracting {}  ·  {:.0} MiB/s  ·  about {} left",
                p.current_entry_name, p.throughput_mb_per_sec, eta
            )
        };
        (
            frac,
            p.bytes_extracted,
            p.total_uncompressed_bytes,
            p.reclaimed_archive_bytes,
            if is_completed {
                summary.and_then(|s| s.final_free_bytes).or(p.free_bytes)
            } else {
                p.free_bytes
            },
            line,
            if p.archive_file_size > 0 {
                p.archive_file_size
            } else {
                archive_file_size_fallback
            },
            if p.central_directory_offset > 0 {
                p.central_directory_offset
            } else {
                cd_offset_fallback
            },
            p.reclaimed_ranges.as_slice(),
            if is_completed {
                None
            } else {
                p.active_read_range
            },
            p.crc_failures.max(crc_failures_total),
        )
    } else if let Some(s) = summary {
        let status = format!(
            "Completed {} files in {:.1}s  ·  {:.0} MiB/s avg",
            s.extracted_files, s.elapsed_secs, s.throughput_mb_per_sec
        );
        (
            1.0,
            s.total_uncompressed_bytes,
            s.total_uncompressed_bytes,
            s.reclaimed_archive_bytes,
            s.final_free_bytes,
            status,
            archive_file_size_fallback,
            cd_offset_fallback,
            &[][..],
            None,
            crc_failures_total,
        )
    } else {
        (
            0.0,
            0,
            0,
            0,
            None,
            if is_stopping {
                "Stopping safely…".to_string()
            } else {
                "Preparing extraction…".to_string()
            },
            archive_file_size_fallback,
            cd_offset_fallback,
            &[][..],
            None,
            crc_failures_total,
        )
    };

    ScrollArea::vertical()
        .id_source("live_scroll")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            // Row 1: status line + Pause / Stop safely directly ABOVE the live progress.
            // Reserve button width FIRST so status_line truncates cleanly and NEVER overlaps buttons.
            let btn_reserve = if is_running {
                220.0
            } else if summary.is_some() {
                252.0
            } else {
                128.0
            };
            let row_w = ui.available_width();
            if row_w >= btn_reserve + 160.0 {
                let status_w = (row_w - btn_reserve).max(120.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(status_w, 34.0),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&status_line)
                                        .font(Theme::mono(FS_12))
                                        .color(if is_stopping || is_paused {
                                            t.amber
                                        } else {
                                            t.muted
                                        }),
                                )
                                .truncate(true),
                            )
                            .on_hover_text(&status_line);
                        },
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        render_live_action_buttons(
                            ui,
                            t,
                            is_running,
                            is_paused,
                            is_stopping,
                            summary.is_some(),
                            &mut act,
                        );
                    });
                });
            } else {
                ui.add(
                    egui::Label::new(
                        RichText::new(&status_line)
                            .font(Theme::mono(FS_12))
                            .color(if is_stopping || is_paused {
                                t.amber
                            } else {
                                t.muted
                            }),
                    )
                    .wrap(true),
                );
                ui.add_space(SP_8);
                ui.horizontal(|ui| {
                    render_live_action_buttons(
                        ui,
                        t,
                        is_running,
                        is_paused,
                        is_stopping,
                        summary.is_some(),
                        &mut act,
                    );
                });
            }

            ui.add_space(SP_12);

            // Row 2: 56px hero percentage + horizontal progress bar
            let bar_color = if is_stopping || is_paused {
                t.amber
            } else if is_completed {
                t.green
            } else {
                t.blue
            };

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SP_16;
                ui.label(
                    RichText::new(format!("{:.0}%", pct * 100.0))
                        .font(Theme::ui_semibold(FS_56))
                        .color(t.text),
                );
                ui.vertical(|ui| {
                    ui.add_space(SP_12);
                    let bar_w = ui.available_width().max(160.0);
                    let (bar_rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, 8.0), Sense::hover());
                    ui.painter().rect_filled(bar_rect, Rounding::same(4.0), t.track_bg);
                    if pct > 0.0 {
                        let fw = (bar_rect.width() * pct as f32).clamp(4.0, bar_rect.width());
                        ui.painter().rect_filled(
                            Rect::from_min_size(bar_rect.min, Vec2::new(fw, bar_rect.height())),
                            Rounding::same(4.0),
                            bar_color,
                        );
                    }
                    ui.add_space(SP_4);
                    ui.label(
                        RichText::new(format!(
                            "{} of {} written",
                            format_bytes_compact(written),
                            format_bytes_compact(total)
                        ))
                        .font(Theme::mono(FS_12))
                        .color(t.muted),
                    )
                    .on_hover_text(format!(
                        "{} of {}",
                        format_bytes_tooltip(written),
                        format_bytes_tooltip(total)
                    ));
                });
            });

            ui.add_space(SP_16);

            // Row 3: 4 stat cards (Reclaimed, Free now, RAM, Integrity failures), 2x2 when narrow
            let ram_str = rss_bytes
                .map(format_bytes_compact)
                .unwrap_or_else(|| "—".to_string());
            let ram_tip = rss_bytes.map(format_bytes_tooltip);
            let free_str = free_now
                .map(format_bytes_compact)
                .unwrap_or_else(|| "—".to_string());
            let free_tip = free_now.map(format_bytes_tooltip);
            let rec_str = format_bytes_compact(reclaimed);
            let rec_tip = format_bytes_tooltip(reclaimed);
            let crc_color = if crc_fails == 0 { t.text } else { t.red };
            let free_color = match (free_now, safety_floor_bytes) {
                (Some(f), Some(floor)) if f <= floor.saturating_mul(2) => t.amber,
                _ => t.text,
            };

            if ui.available_width() >= 600.0 {
                ui.columns(4, |cols| {
                    widgets::stat_card_with_tooltip(
                        &mut cols[0],
                        t,
                        "Reclaimed",
                        &rec_str,
                        Some(&rec_tip),
                        t.green,
                    );
                    widgets::stat_card_with_tooltip(
                        &mut cols[1],
                        t,
                        "Free now",
                        &free_str,
                        free_tip.as_deref(),
                        free_color,
                    );
                    widgets::stat_card_with_tooltip(
                        &mut cols[2],
                        t,
                        "RAM",
                        &ram_str,
                        ram_tip.as_deref(),
                        t.text,
                    );
                    widgets::stat_card(
                        &mut cols[3],
                        t,
                        "Integrity failures",
                        &crc_fails.to_string(),
                        crc_color,
                    );
                });
            } else {
                ui.columns(2, |cols| {
                    widgets::stat_card_with_tooltip(
                        &mut cols[0],
                        t,
                        "Reclaimed",
                        &rec_str,
                        Some(&rec_tip),
                        t.green,
                    );
                    widgets::stat_card_with_tooltip(
                        &mut cols[1],
                        t,
                        "Free now",
                        &free_str,
                        free_tip.as_deref(),
                        free_color,
                    );
                });
                ui.add_space(SP_8);
                ui.columns(2, |cols| {
                    widgets::stat_card_with_tooltip(
                        &mut cols[0],
                        t,
                        "RAM",
                        &ram_str,
                        ram_tip.as_deref(),
                        t.text,
                    );
                    widgets::stat_card(
                        &mut cols[1],
                        t,
                        "Integrity failures",
                        &crc_fails.to_string(),
                        crc_color,
                    );
                });
            }

            ui.add_space(SP_16);

            // Row 4: Real 40x6 byte-offset archive map
            widgets::archive_map(
                ui,
                t,
                arch_sz,
                cd_off,
                reclaimed_ranges,
                active_range,
                reclaim_enabled || reclaimed > 0,
                is_paused,
                is_completed,
            );

            ui.add_space(SP_16);

            // Row 5: Real free space history chart (last 10 min) + dashed safety floor
            widgets::free_space_chart(ui, t, drive_label, free_samples, safety_floor_bytes);

            // Offer deletion strictly ONLY after completion with zero CRC failures
            if is_completed {
                if let Some(s) = summary {
                    if crc_fails == 0 && s.skipped_files == 0 && !s.archive_deleted && source_archive_exists {
                        let is_skeleton = s.reclaimed_archive_bytes > 0;
                        let (msg, btn_text) = if volume_count > 1 {
                            (
                                format!(
                                    "All entries extracted and verified with 0 integrity failures. Removing this {} archive will delete all {} volumes.",
                                    format_label, volume_count
                                ),
                                format!("Delete all {} volumes", volume_count),
                            )
                        } else if is_skeleton {
                            (
                                format!(
                                    "All entries extracted and verified with 0 integrity failures. You may safely remove the source {} skeleton.",
                                    format_label
                                ),
                                "Delete source skeleton".to_string(),
                            )
                        } else {
                            (
                                format!(
                                    "All entries extracted and verified with 0 integrity failures. You may remove the source {} archive to free space.",
                                    format_label
                                ),
                                format!("Delete source {}", format_label),
                            )
                        };
                        ui.add_space(SP_12);
                        widgets::card_frame(t).show(ui, |ui| {
                            let avail = ui.available_width();
                            ui.set_min_width(avail);
                            if avail >= 540.0 {
                                let msg_w = (avail - 188.0).max(160.0);
                                ui.horizontal(|ui| {
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(msg_w, 34.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&msg)
                                                        .font(Theme::ui_font(FS_12))
                                                        .color(t.muted),
                                                )
                                                .wrap(true),
                                            );
                                        },
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if widgets::accent_button(
                                            ui,
                                            t,
                                            &btn_text,
                                            FS_12,
                                            t.amber_bg,
                                            t.amber,
                                            Some(t.amber),
                                            Vec2::new(164.0, 32.0),
                                            true,
                                        )
                                        .clicked()
                                        {
                                            act.request_delete_skeleton = true;
                                        }
                                    });
                                });
                            } else {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&msg)
                                            .font(Theme::ui_font(FS_12))
                                            .color(t.muted),
                                    )
                                    .wrap(true),
                                );
                                ui.add_space(SP_8);
                                if widgets::accent_button(
                                    ui,
                                    t,
                                    &btn_text,
                                    FS_12,
                                    t.amber_bg,
                                    t.amber,
                                    Some(t.amber),
                                    Vec2::new(164.0, 32.0),
                                    true,
                                )
                                .clicked()
                                {
                                    act.request_delete_skeleton = true;
                                }
                            }
                        });
                    }
                    if let Some(ref hint) = s.diagnostic_hint {
                        ui.add_space(SP_8);
                        ui.label(RichText::new(hint).font(Theme::ui_font(FS_12)).color(t.amber));
                    }
                }
            }
            ui.add_space(SP_8);
        });

    act
}

fn render_live_action_buttons(
    ui: &mut egui::Ui,
    t: &Theme,
    is_running: bool,
    is_paused: bool,
    is_stopping: bool,
    has_summary: bool,
    act: &mut LiveAction,
) {
    if is_running {
        let stop_label = if is_stopping {
            "Stopping…"
        } else {
            "Stop safely"
        };
        let stop_stroke = if is_stopping { t.amber } else { t.line };
        let stop_fg = if is_stopping { t.amber } else { t.text };
        if widgets::accent_button(
            ui,
            t,
            stop_label,
            FS_12,
            t.raised,
            stop_fg,
            Some(stop_stroke),
            Vec2::new(104.0, 34.0),
            !is_stopping,
        )
        .clicked()
        {
            act.stop_safely = true;
        }

        ui.add_space(SP_8);

        let pause_label = if is_paused { "Resume" } else { "Pause" };
        let pause_stroke = if is_paused { t.blue } else { t.line };
        if widgets::accent_button(
            ui,
            t,
            pause_label,
            FS_12,
            t.raised,
            t.text,
            Some(pause_stroke),
            Vec2::new(82.0, 34.0),
            !is_stopping,
        )
        .clicked()
        {
            act.toggle_pause = true;
        }
    } else {
        if widgets::compact_button(ui, t, "Back to plan", Vec2::new(104.0, 34.0), true).clicked() {
            act.back_to_plan = true;
        }
        if has_summary {
            ui.add_space(SP_8);
            if widgets::accent_button(
                ui,
                t,
                "Open output",
                FS_12,
                t.green,
                t.on_green,
                None,
                Vec2::new(112.0, 34.0),
                true,
            )
            .clicked()
            {
                act.open_output_folder = true;
            }
        }
    }
}

fn format_eta(secs: f64) -> String {
    if !secs.is_finite() || secs < 0.0 {
        return "—".to_string();
    }
    let s = secs.round() as u64;
    if s >= 3600 {
        format!("{} h {} min", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{} min {} s", s / 60, s % 60)
    } else {
        format!("{} s", s)
    }
}
