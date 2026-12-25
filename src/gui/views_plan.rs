use eframe::egui::{self, Align, Frame, Margin, RichText, Rounding, ScrollArea, Stroke, Vec2};
use std::path::PathBuf;

use crate::cli::inspect::format_bytes;
use crate::cli::plan::{ExtractionPlan, PlanVerdict};
use crate::extraction::EntryOrder;
use crate::gui::icons;
use crate::gui::theme::{
    Theme, FS_11, FS_12, FS_14, FS_22, RADIUS_BTN, RADIUS_CARD, RADIUS_CARD_LG, SP_12, SP_16, SP_4,
    SP_8,
};
use crate::gui::widgets;

pub struct PlanPanelAction {
    pub start_extract: bool,
    pub request_reclaim_confirm: bool,
    pub rerun_plan: bool,
    pub choose_dest: bool,
    pub change_order: Option<EntryOrder>,
    pub reclaim_toggled: bool,
}

#[allow(clippy::too_many_arguments)]
pub fn render_plan_panel(
    ui: &mut egui::Ui,
    t: &Theme,
    plan: Option<&ExtractionPlan>,
    dest_path: &str,
    entry_order: EntryOrder,
    min_free_label: &str,
    max_overhead_label: &str,
    reclaim_archive: &mut bool,
    stream_reclaim: &mut bool,
    has_existing_manifest: bool,
) -> PlanPanelAction {
    let mut act = PlanPanelAction {
        start_extract: false,
        request_reclaim_confirm: false,
        rerun_plan: false,
        choose_dest: false,
        change_order: None,
        reclaim_toggled: false,
    };

    let (verdict_title, verdict_note, verdict_color, is_ok, can_extract, needs_stream_highlight) =
        match plan {
            None => (
                "No plan yet".to_string(),
                "Open a ZIP archive to calculate exact disk requirements.".to_string(),
                t.muted,
                false,
                false,
                false,
            ),
            Some(p) => {
                let floor = p.recommended_min_free_bytes;
                let usable = p.dest_free_bytes.map(|f| f.saturating_sub(floor));
                let short_std = usable
                    .map(|u| p.peak_standard_overhead_bytes.saturating_sub(u))
                    .unwrap_or(0);
                let short_entry = usable
                    .map(|u| p.peak_entry_reclaim_overhead_bytes.saturating_sub(u))
                    .unwrap_or(0);
                let short_stream = usable
                    .map(|u| p.peak_stream_reclaim_overhead_bytes.saturating_sub(u))
                    .unwrap_or(0);

                match p.verdict {
                    PlanVerdict::StandardOk => (
                        "It fits".to_string(),
                        format!(
                            "{} free is enough for standard extraction.",
                            p.dest_free_bytes
                                .map(format_bytes)
                                .unwrap_or_else(|| "Available space".into())
                        ),
                        t.green,
                        true,
                        true,
                        false,
                    ),
                    PlanVerdict::EntryReclaimOk => {
                        if *reclaim_archive {
                            (
                                "It fits".to_string(),
                                format!(
                                "With reclaim on, {} free is enough. Without it, you are {} short.",
                                p.dest_free_bytes.map(format_bytes).unwrap_or_default(),
                                format_bytes(short_std),
                            ),
                                t.green,
                                true,
                                true,
                                false,
                            )
                        } else {
                            (
                            "Fits only with reclaim".to_string(),
                            format!(
                                "Standard extraction is {} short. Enable reclaim below to fit in place.",
                                format_bytes(short_std),
                            ),
                            t.green,
                            true,
                            false,
                            false,
                        )
                        }
                    }
                    PlanVerdict::StreamReclaimRequired => {
                        if *reclaim_archive && *stream_reclaim {
                            (
                            "It fits".to_string(),
                            format!(
                                "With mid-entry stream reclaim, {} free is enough. Without reclaim, {} short.",
                                p.dest_free_bytes.map(format_bytes).unwrap_or_default(),
                                format_bytes(short_std),
                            ),
                            t.green,
                            true,
                            true,
                            false,
                        )
                        } else if *reclaim_archive {
                            (
                            "Fits only with reclaim".to_string(),
                            format!(
                                "Entry-level reclaim is {} short. Enable mid-entry streaming below to fit safely.",
                                format_bytes(short_entry),
                            ),
                            t.amber,
                            true,
                            false,
                            true,
                        )
                        } else {
                            (
                            "Fits only with reclaim".to_string(),
                            format!(
                                "Needs reclaim + mid-entry streaming (standard {} short; entry-only {} short).",
                                format_bytes(short_std),
                                format_bytes(short_entry),
                            ),
                            t.green,
                            true,
                            false,
                            true,
                        )
                        }
                    }
                    PlanVerdict::Infeasible => {
                        let note = if short_stream > 0 {
                            format!(
                                "Missing {} even with stream reclaim (safety floor {}).",
                                format_bytes(short_stream),
                                format_bytes(floor),
                            )
                        } else {
                            p.reasons
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "Does not fit on target volume.".to_string())
                        };
                        ("Does not fit".to_string(), note, t.red, false, false, false)
                    }
                    PlanVerdict::Blocked => {
                        let reason =
                            p.reasons.first().cloned().unwrap_or_else(|| {
                                "Archive cannot be extracted safely.".to_string()
                            });
                        ("Blocked".to_string(), reason, t.red, false, false, false)
                    }
                }
            }
        };

    // Pin primary & secondary actions at the bottom with Layout::bottom_up so they never clip at 700px
    let footer_h = 90.0_f32;
    let scroll_h = (ui.available_height() - footer_h - SP_12).max(120.0);

    ScrollArea::vertical()
        .id_source("plan_scroll")
        .max_height(scroll_h)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            ui.add_space(SP_4);
            ui.label(
                RichText::new("SPACE PLAN")
                    .font(Theme::ui_semibold(FS_11))
                    .color(t.muted),
            );
            ui.add_space(SP_8);

            // Verdict heading row with crisp vector check/cross icon
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = SP_8;
                let (icon_rect, _) = ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
                if is_ok {
                    icons::paint_check_icon(ui.painter(), icon_rect.center(), 18.0, verdict_color);
                } else if plan.is_some() {
                    icons::paint_cross_icon(ui.painter(), icon_rect.center(), 16.0, verdict_color);
                }
                ui.label(
                    RichText::new(&verdict_title)
                        .font(Theme::ui_bold(FS_22))
                        .color(verdict_color),
                );
            });
            ui.add_space(SP_4);
            ui.label(RichText::new(verdict_note).font(Theme::ui_font(FS_12)).color(t.muted));

            ui.add_space(SP_16);
            divider(ui, t);
            ui.add_space(SP_8);

            // Options rows
            let dest_short = PathBuf::from(dest_path)
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| dest_path.to_string());
            kv_row_clickable(
                ui,
                t,
                "Destination",
                if dest_short.is_empty() { "Choose…" } else { &dest_short },
                dest_path,
                &mut act.choose_dest,
            );
            divider(ui, t);

            // Entry order selector
            ui.horizontal(|ui| {
                ui.label(RichText::new("Order").font(Theme::ui_medium(FS_12)).color(t.text));
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    let mut order_sel = entry_order;
                    egui::ComboBox::from_id_source("plan_order_cb")
                        .width(124.0)
                        .selected_text(RichText::new(order_label(order_sel)).font(Theme::mono(FS_12)).color(t.muted))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut order_sel, EntryOrder::Offset, "offset");
                            ui.selectable_value(&mut order_sel, EntryOrder::SmallestFirst, "smallest-first");
                            ui.selectable_value(&mut order_sel, EntryOrder::BestRatio, "best-ratio");
                        });
                    if order_sel != entry_order {
                        act.change_order = Some(order_sel);
                    }
                });
            });
            divider(ui, t);

            kv_row(ui, t, "Min free space", if min_free_label.trim().is_empty() { "None" } else { min_free_label });
            divider(ui, t);
            kv_row(ui, t, "Max overhead", if max_overhead_label.trim().is_empty() { "None" } else { max_overhead_label });

            if let Some(p) = plan {
                if let Some(ref peaks) = p.entry_order_peaks {
                    if peaks.best_order != entry_order {
                        let best_val = match peaks.best_order {
                            EntryOrder::Offset => peaks.offset,
                            EntryOrder::SmallestFirst => peaks.smallest_first,
                            EntryOrder::BestRatio => peaks.best_ratio,
                        };
                        let cur_val = match entry_order {
                            EntryOrder::Offset => peaks.offset,
                            EntryOrder::SmallestFirst => peaks.smallest_first,
                            EntryOrder::BestRatio => peaks.best_ratio,
                        };
                        if best_val < cur_val {
                            ui.add_space(SP_8);
                            ui.label(
                                RichText::new(format!(
                                    "Tip: {} lowers peak to {}",
                                    order_label(peaks.best_order),
                                    format_bytes(best_val)
                                ))
                                .font(Theme::ui_font(FS_11))
                                .color(t.blue),
                            );
                        }
                    }
                }
            }

            ui.add_space(SP_16);

            // Reclaim switch box (OFF by default, amber border & warning when ON)
            let box_stroke = if *reclaim_archive {
                Stroke::new(1.0_f32, t.amber)
            } else {
                Stroke::new(1.0_f32, t.line)
            };
            let box_fill = if *reclaim_archive { t.amber_bg } else { t.raised };

            Frame::none()
                .fill(box_fill)
                .stroke(box_stroke)
                .rounding(Rounding::same(RADIUS_CARD))
                .inner_margin(Margin::same(SP_12))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("Reclaim space in place")
                                .font(Theme::ui_semibold(FS_12))
                                .color(t.text),
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if widgets::toggle_switch(ui, t, reclaim_archive, t.blue, t.on_blue).changed() {
                                act.reclaim_toggled = true;
                                if !*reclaim_archive {
                                    *stream_reclaim = false;
                                }
                            }
                        });
                    });
                    ui.add_space(SP_4);
                    if *reclaim_archive {
                        ui.label(
                            RichText::new("Consumes the source ZIP. Its extracted data cannot be read from it again.")
                                .font(Theme::ui_font(FS_11))
                                .color(t.amber),
                        );
                        ui.add_space(SP_8);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if needs_stream_highlight && !*stream_reclaim {
                                    "Mid-entry streaming (required)"
                                } else {
                                    "Mid-entry streaming"
                                })
                                .font(Theme::ui_semibold(FS_11))
                                .color(if needs_stream_highlight && !*stream_reclaim { t.amber } else { t.text }),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                widgets::toggle_switch(ui, t, stream_reclaim, t.amber, t.on_amber);
                            });
                        });
                    } else {
                        ui.label(
                            RichText::new("Off by default. Source ZIP stays untouched.")
                                .font(Theme::ui_font(FS_11))
                                .color(t.muted),
                        );
                    }
                });

            if has_existing_manifest {
                ui.add_space(SP_8);
                ui.label(
                    RichText::new("Saved manifest found in destination. Use Resume banner above.")
                        .font(Theme::ui_font(FS_11))
                        .color(t.blue),
                );
            }
            ui.add_space(SP_8);
        });

    ui.add_space(SP_12);
    let primary_label = if *reclaim_archive {
        "Extract and reclaim"
    } else {
        "Extract"
    };
    if widgets::primary_button(ui, t, primary_label, can_extract).clicked() {
        if *reclaim_archive {
            act.request_reclaim_confirm = true;
        } else {
            act.start_extract = true;
        }
    }
    ui.add_space(SP_8);
    if widgets::secondary_button(
        ui,
        t,
        "Run plan again",
        Vec2::new(ui.available_width(), 36.0),
    )
    .clicked()
    {
        act.rerun_plan = true;
    }

    act
}

pub fn render_reclaim_confirm_modal(
    ctx: &egui::Context,
    t: &Theme,
    archive_name: &str,
    stream_reclaim: bool,
) -> Option<bool> {
    let mut decision = None;
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return Some(false);
    }

    egui::Window::new(
        RichText::new("Confirm destructive reclamation")
            .font(Theme::ui_semibold(FS_14))
            .color(t.amber),
    )
    .collapsible(false)
    .resizable(false)
    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
    .default_width(440.0)
    .min_width(440.0)
    .max_width(440.0)
    .frame(
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.amber))
            .rounding(Rounding::same(RADIUS_CARD_LG))
            .inner_margin(Margin::same(SP_16)),
    )
    .show(ctx, |ui| {
        ui.label(
            RichText::new(format!(
                "Unpackr will reclaim blocks inside \"{}\"{} as each file is verified.",
                archive_name,
                if stream_reclaim { " (mid-entry streaming enabled)" } else { "" }
            ))
            .font(Theme::ui_font(FS_14))
            .color(t.text),
        );
        ui.add_space(SP_8);
        ui.label(
            RichText::new("Extracted payload data in the source archive will be zeroed/hole-punched and cannot be read from this ZIP again. Make sure you have a backup if needed.")
                .font(Theme::ui_font(FS_12))
                .color(t.muted),
        );
        ui.add_space(SP_16);
        ui.horizontal(|ui| {
            if widgets::secondary_button(ui, t, "Cancel", Vec2::new(100.0, 34.0)).clicked() {
                decision = Some(false);
            }
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Yes, extract & reclaim")
                                .font(Theme::ui_semibold(FS_14))
                                .color(t.on_amber),
                        )
                        .fill(t.amber)
                        .stroke(Stroke::NONE)
                        .rounding(Rounding::same(RADIUS_BTN))
                        .min_size(Vec2::new(184.0, 34.0)),
                    )
                    .clicked()
                {
                    decision = Some(true);
                }
            });
        });
    });
    decision
}

pub fn render_resume_banner(
    ui: &mut egui::Ui,
    t: &Theme,
    progress_pct: f64,
    pending_count: usize,
) -> Option<bool> {
    let mut action = None;
    Frame::none()
        .fill(t.blue.gamma_multiply(if t.is_dark { 0.14 } else { 0.08 }))
        .stroke(Stroke::new(1.0_f32, t.blue))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_12, SP_8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Incomplete extraction found (.unpackr/manifest.json) · {:.0}% done · {} entries remaining",
                        progress_pct, pending_count
                    ))
                    .font(Theme::ui_medium(FS_12))
                    .color(t.text),
                );
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Clear & start fresh").font(Theme::ui_font(FS_12)).color(t.muted))
                                .fill(egui::Color32::TRANSPARENT)
                                .stroke(Stroke::NONE),
                        )
                        .clicked()
                    {
                        action = Some(false);
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Resume")
                                    .font(Theme::ui_semibold(FS_12))
                                    .color(t.on_blue),
                            )
                            .fill(t.blue)
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::same(RADIUS_BTN))
                            .min_size(Vec2::new(82.0, 28.0)),
                        )
                        .clicked()
                    {
                        action = Some(true);
                    }
                });
            });
        });
    action
}

fn kv_row(ui: &mut egui::Ui, t: &Theme, key: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(key)
                .font(Theme::ui_medium(FS_12))
                .color(t.text),
        );
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).font(Theme::mono(FS_12)).color(t.muted));
        });
    });
}

fn kv_row_clickable(
    ui: &mut egui::Ui,
    t: &Theme,
    key: &str,
    value: &str,
    tooltip: &str,
    clicked: &mut bool,
) {
    ui.horizontal(|ui| {
        ui.label(
            RichText::new(key)
                .font(Theme::ui_medium(FS_12))
                .color(t.text),
        );
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            let resp = ui
                .add(
                    egui::Button::new(RichText::new(value).font(Theme::mono(FS_12)).color(t.muted))
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                )
                .on_hover_text(format!("{} (click to change)", tooltip));
            if resp.has_focus() {
                icons::paint_focus_ring(ui.painter(), resp.rect, RADIUS_BTN, t.blue);
            }
            if resp.clicked() {
                *clicked = true;
            }
        });
    });
}

fn divider(ui: &mut egui::Ui, t: &Theme) {
    ui.add_space(SP_4);
    ui.painter().hline(
        ui.available_rect_before_wrap().x_range(),
        ui.cursor().top(),
        Stroke::new(1.0_f32, t.line),
    );
    ui.add_space(SP_4);
}

pub fn order_label(order: EntryOrder) -> &'static str {
    match order {
        EntryOrder::Offset => "offset",
        EntryOrder::SmallestFirst => "smallest-first",
        EntryOrder::BestRatio => "best-ratio",
    }
}
