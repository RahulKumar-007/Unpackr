use eframe::egui::{
    self, Align, CursorIcon, Frame, Layout, Margin, RichText, Rounding, ScrollArea, Sense, Stroke,
    Vec2,
};
use std::path::PathBuf;

use crate::archive::{ArchiveFormat, ArchiveInspection};
use crate::cli::plan::{ExtractionPlan, PlanVerdict};
use crate::extraction::EntryOrder;
use crate::gui::icons;
use crate::gui::theme::{
    format_bytes_compact, format_bytes_tooltip, strip_verbatim_prefix, Theme, FS_11, FS_12, FS_14,
    FS_22, RADIUS_BTN, RADIUS_CARD, RADIUS_CARD_LG, SP_12, SP_16, SP_4, SP_8,
};
use crate::gui::views_browser::{format_badge_label, truncate_middle};
use crate::gui::widgets;
use crate::reclamation::ReclaimMode;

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
    inspection: Option<&ArchiveInspection>,
    plan: Option<&ExtractionPlan>,
    dest_path: &str,
    entry_order: EntryOrder,
    min_free_label: &str,
    max_overhead_label: &str,
    reclaim_archive: &mut bool,
    stream_reclaim: &mut bool,
    reclaim_mode: &mut ReclaimMode,
    selected_count: usize,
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

    let format_label = inspection.map(format_badge_label).unwrap_or("archive");
    let subset_selected = selected_count > 0;
    let base_reclaim_allowed = inspection.map(|i| i.reclaim_supported).unwrap_or(false);
    let reclaim_allowed = base_reclaim_allowed && !subset_selected;
    let stream_allowed = !subset_selected
        && inspection
            .map(|i| i.reclaim_supported && i.stream_reclaim_supported)
            .unwrap_or(false);
    let tail_truncate_supported = inspection
        .map(|i| i.tail_truncate_supported())
        .unwrap_or(false);
    let is_rar5_stream = inspection
        .map(|i| i.format == ArchiveFormat::Rar5 && i.stream_reclaim_supported)
        .unwrap_or(false);
    let is_solid = inspection.map(|i| i.is_solid).unwrap_or(false);
    let has_encrypted_entries = inspection
        .map(|i| i.entries.iter().any(|e| e.is_encrypted()))
        .unwrap_or(false);
    let reclaim_blocked_msg = if subset_selected {
        "Disabled while extracting a subset of files"
    } else {
        inspection
            .and_then(|i| i.reclaim_blocked_reason.as_deref())
            .unwrap_or("In-place reclamation is unavailable for this archive.")
    };

    // Fail closed: never allow reclaim toggles to stay enabled when unsupported or subset selected.
    if !reclaim_allowed {
        *reclaim_archive = false;
        *stream_reclaim = false;
        *reclaim_mode = ReclaimMode::Auto;
    } else {
        if !stream_allowed {
            *stream_reclaim = false;
        }
        if !tail_truncate_supported && *reclaim_mode == ReclaimMode::TailTruncate {
            *reclaim_mode = ReclaimMode::Auto;
        }
    }

    let (verdict_title, verdict_note, verdict_color, is_ok, can_extract, needs_stream_highlight) =
        match plan {
            None => match inspection {
                Some(_) => (
                    "No plan yet".to_string(),
                    format!(
                        "Disk space planning is not yet available for this {} archive.",
                        format_label
                    ),
                    t.muted,
                    false,
                    false,
                    false,
                ),
                None => (
                    "No plan yet".to_string(),
                    "Open an archive (ZIP, RAR, TAR, 7z) to calculate exact disk requirements."
                        .to_string(),
                    t.muted,
                    false,
                    false,
                    false,
                ),
            },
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
                                .map(format_bytes_compact)
                                .unwrap_or_else(|| "Available space".into())
                        ),
                        t.green,
                        true,
                        true,
                        false,
                    ),
                    PlanVerdict::EntryReclaimOk => {
                        if !reclaim_allowed {
                            (
                                "Does not fit".to_string(),
                                format!(
                                    "Standard extraction is {} short, and reclamation is blocked: {}",
                                    format_bytes_compact(short_std),
                                    reclaim_blocked_msg,
                                ),
                                t.red,
                                false,
                                false,
                                false,
                            )
                        } else if *reclaim_archive {
                            (
                                "It fits".to_string(),
                                format!(
                                "With reclaim on, {} free is enough. Without it, you are {} short.",
                                p.dest_free_bytes.map(format_bytes_compact).unwrap_or_default(),
                                format_bytes_compact(short_std),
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
                                format_bytes_compact(short_std),
                            ),
                            t.green,
                            true,
                            false,
                            false,
                        )
                        }
                    }
                    PlanVerdict::StreamReclaimRequired => {
                        if !reclaim_allowed {
                            (
                                "Does not fit".to_string(),
                                format!(
                                    "Standard extraction is {} short, and reclamation is blocked: {}",
                                    format_bytes_compact(short_std),
                                    reclaim_blocked_msg,
                                ),
                                t.red,
                                false,
                                false,
                                false,
                            )
                        } else if !stream_allowed {
                            (
                                "Does not fit".to_string(),
                                format!(
                                    "Entry-level reclaim is {} short. Intra-entry streaming reclamation is unavailable for this archive format.",
                                    format_bytes_compact(short_entry),
                                ),
                                t.red,
                                false,
                                false,
                                false,
                            )
                        } else if *reclaim_archive && *stream_reclaim {
                            (
                            "It fits".to_string(),
                            format!(
                                "With mid-entry stream reclaim, {} free is enough. Without reclaim, {} short.",
                                p.dest_free_bytes.map(format_bytes_compact).unwrap_or_default(),
                                format_bytes_compact(short_std),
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
                                format_bytes_compact(short_entry),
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
                                format_bytes_compact(short_std),
                                format_bytes_compact(short_entry),
                            ),
                            t.green,
                            true,
                            false,
                            true,
                        )
                        }
                    }
                    PlanVerdict::Infeasible => {
                        let note = if !reclaim_allowed {
                            format!(
                                "Needs ~{} free ({} short). Reclamation blocked: {}",
                                format_bytes_compact(p.peak_standard_overhead_bytes),
                                format_bytes_compact(short_std),
                                reclaim_blocked_msg,
                            )
                        } else if p.same_volume && usable.is_some_and(|u| p.net_expansion_bytes > u)
                        {
                            let missing = usable
                                .map(|u| p.net_expansion_bytes.saturating_sub(u))
                                .unwrap_or(0);
                            format!(
                                "Impossible even after reclaiming the archive (needs {} uncompressed, short by {}).",
                                format_bytes_compact(p.total_uncompressed_bytes),
                                format_bytes_compact(missing),
                            )
                        } else if stream_allowed && short_stream > 0 {
                            format!(
                                "Missing {} even with stream reclaim (safety floor {}).",
                                format_bytes_compact(short_stream),
                                format_bytes_compact(floor),
                            )
                        } else if !stream_allowed && short_entry > 0 {
                            format!(
                                "Entry-level reclaim is {} short (mid-entry streaming unavailable for {}).",
                                format_bytes_compact(short_entry),
                                format_label,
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

    // Strictly clip and bound inner width so no child widget can ever push right controls off-screen.
    let panel_rect = ui.max_rect();
    ui.set_clip_rect(panel_rect.intersect(ui.clip_rect()));
    let inner_w = ui.available_width().max(120.0);

    // Pin primary & secondary actions at the bottom with exact Layout::bottom_up math
    // so buttons are NEVER clipped at any window height (no fragile hardcoded footer_h).
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        ui.set_width(inner_w);
        ui.spacing_mut().item_spacing.y = 0.0;

        if widgets::secondary_button(ui, t, "Run plan again", Vec2::new(inner_w, 36.0)).clicked() {
            act.rerun_plan = true;
        }
        ui.add_space(SP_8);
        let primary_label = if subset_selected {
            format!("Extract selected ({})", selected_count)
        } else if *reclaim_archive {
            "Extract and reclaim".to_string()
        } else {
            "Extract".to_string()
        };
        if widgets::primary_button(ui, t, &primary_label, can_extract).clicked() {
            if *reclaim_archive {
                act.request_reclaim_confirm = true;
            } else {
                act.start_extract = true;
            }
        }
        ui.add_space(SP_12);
        let div_y = ui.available_rect_before_wrap().bottom();
        ui.painter().hline(
            panel_rect.x_range(),
            div_y,
            Stroke::new(1.0_f32, t.line),
        );
        ui.add_space(SP_8);

        let scroll_rect = ui.available_rect_before_wrap();
        ui.allocate_ui_at_rect(scroll_rect, |ui| {
            ui.set_clip_rect(scroll_rect.intersect(ui.clip_rect()));
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ScrollArea::vertical()
                    .id_source("plan_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Reserve tiny breathing room on right when scrollbar may appear.
                        let content_w = (scroll_rect.width() - 2.0).max(120.0);
                        ui.set_max_width(content_w);
                        ui.set_width(content_w);

                        ui.label(
                            RichText::new("SPACE PLAN")
                                .font(Theme::ui_semibold(FS_11))
                                .color(t.muted),
                        );
                        if let Some(insp) = inspection {
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing = Vec2::new(SP_4, SP_4);
                                format_pill(ui, t, format_label, t.blue);
                                if insp.is_solid {
                                    format_pill(ui, t, "SOLID", t.amber);
                                }
                                if insp.is_multi_volume {
                                    let vol_label = if insp.volumes.len() > 1 {
                                        format!("{} VOLUMES", insp.volumes.len())
                                    } else {
                                        "MULTI-VOLUME".to_string()
                                    };
                                    format_pill(ui, t, &vol_label, t.amber);
                                }
                                if insp.has_encrypted_headers {
                                    format_pill(ui, t, "ENCRYPTED HEADERS", t.amber);
                                } else if has_encrypted_entries {
                                    format_pill(ui, t, "ENCRYPTED", t.amber);
                                }
                                if insp.has_overlapping_entries {
                                    format_pill(ui, t, "OVERLAPPING", t.red);
                                }
                            });
                        }

                        // Verdict heading row with crisp vector check/cross icon
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = SP_8;
                            let (icon_rect, _) =
                                ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                            if is_ok {
                                icons::paint_check_icon(
                                    ui.painter(),
                                    icon_rect.center(),
                                    18.0,
                                    verdict_color,
                                );
                            } else if plan.is_some() {
                                icons::paint_cross_icon(
                                    ui.painter(),
                                    icon_rect.center(),
                                    16.0,
                                    verdict_color,
                                );
                            }
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&verdict_title)
                                        .font(Theme::ui_bold(FS_22))
                                        .color(verdict_color),
                                )
                                .wrap(true),
                            );
                        });
                        ui.add(
                            egui::Label::new(
                                RichText::new(verdict_note)
                                    .font(Theme::ui_font(FS_12))
                                    .color(t.muted),
                            )
                            .wrap(true),
                        );

                        ui.add_space(2.0);
                        divider(ui, t, content_w);

                        // Options rows (all strictly bounded to content_w)
                        let dest_display = strip_verbatim_prefix(dest_path);
                        let dest_short = PathBuf::from(&dest_display)
                            .file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_else(|| dest_display.clone());
                        kv_row_clickable(
                            ui,
                            t,
                            content_w,
                            "Destination",
                            if dest_short.is_empty() {
                                "Choose…"
                            } else {
                                &dest_short
                            },
                            &dest_display,
                            &mut act.choose_dest,
                        );
                        divider(ui, t, content_w);

                        // Entry order selector (locked to offset for solid archives)
                        ui.allocate_ui_with_layout(
                            Vec2::new(content_w, 26.0),
                            Layout::left_to_right(Align::Center),
                            |ui| {
                                ui.set_max_width(content_w);
                                ui.label(
                                    RichText::new("Order")
                                        .font(Theme::ui_medium(FS_12))
                                        .color(t.text),
                                );
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if is_solid {
                                        ui.label(
                                            RichText::new("offset (solid)")
                                                .font(Theme::mono(FS_12))
                                                .color(t.amber),
                                        )
                                        .on_hover_text(
                                            "Solid archives must be extracted sequentially in archive order.",
                                        );
                                    } else {
                                        let mut order_sel = entry_order;
                                        let cb_w = (content_w - 64.0).clamp(100.0, 148.0);
                                        egui::ComboBox::from_id_source("plan_order_cb")
                                            .width(cb_w)
                                            .selected_text(
                                                RichText::new(order_label(order_sel))
                                                    .font(Theme::mono(FS_12))
                                                    .color(t.text),
                                            )
                                            .show_ui(ui, |ui| {
                                                ui.selectable_value(
                                                    &mut order_sel,
                                                    EntryOrder::Offset,
                                                    "offset",
                                                );
                                                ui.selectable_value(
                                                    &mut order_sel,
                                                    EntryOrder::SmallestFirst,
                                                    "smallest-first",
                                                );
                                                ui.selectable_value(
                                                    &mut order_sel,
                                                    EntryOrder::BestRatio,
                                                    "best-ratio",
                                                );
                                            });
                                        if order_sel != entry_order {
                                            act.change_order = Some(order_sel);
                                        }
                                    }
                                });
                            },
                        );
                        divider(ui, t, content_w);

                        kv_row_bounded(
                            ui,
                            t,
                            content_w,
                            "Min free space",
                            if min_free_label.trim().is_empty() {
                                "None"
                            } else {
                                min_free_label
                            },
                            None,
                        );
                        divider(ui, t, content_w);
                        kv_row_bounded(
                            ui,
                            t,
                            content_w,
                            "Max overhead",
                            if max_overhead_label.trim().is_empty() {
                                "None"
                            } else {
                                max_overhead_label
                            },
                            None,
                        );

                        if !is_solid {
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
                                            ui.label(
                                                RichText::new(format!(
                                                    "Tip: {} lowers peak to {}",
                                                    order_label(peaks.best_order),
                                                    format_bytes_compact(best_val)
                                                ))
                                                .font(Theme::ui_font(FS_11))
                                                .color(t.blue),
                                            );
                                        }
                                    }
                                }
                            }
                        }

                        ui.add_space(2.0);

                        // Reclaim switch box (OFF by default, disabled when unsupported, amber border & warning when ON)
                        let box_stroke = if *reclaim_archive {
                            Stroke::new(1.0_f32, t.amber)
                        } else {
                            Stroke::new(1.0_f32, t.line)
                        };
                        let box_fill = if *reclaim_archive {
                            t.amber_bg
                        } else {
                            t.raised
                        };

                        let box_inner_w = (content_w - SP_12 * 2.0).max(80.0);
                        Frame::none()
                            .fill(box_fill)
                            .stroke(box_stroke)
                            .rounding(Rounding::same(RADIUS_CARD))
                            .inner_margin(Margin::same(SP_12))
                            .show(ui, |ui| {
                                ui.set_width(box_inner_w);
                                ui.allocate_ui_with_layout(
                                    Vec2::new(box_inner_w, 24.0),
                                    Layout::left_to_right(Align::Center),
                                    |ui| {
                                        let lbl_w = (box_inner_w - 46.0).max(60.0);
                                        ui.allocate_ui(Vec2::new(lbl_w, 22.0), |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new("Reclaim space in place")
                                                        .font(Theme::ui_semibold(FS_12))
                                                        .color(if reclaim_allowed {
                                                            t.text
                                                        } else {
                                                            t.muted
                                                        }),
                                                )
                                                .truncate(true),
                                            );
                                        });
                                        ui.with_layout(
                                            Layout::right_to_left(Align::Center),
                                            |ui| {
                                                let changed = ui
                                                    .add_enabled_ui(reclaim_allowed, |ui| {
                                                        widgets::toggle_switch(
                                                            ui,
                                                            t,
                                                            reclaim_archive,
                                                            t.blue,
                                                            t.on_blue,
                                                        )
                                                    })
                                                    .inner
                                                    .changed();
                                                if changed && reclaim_allowed {
                                                    act.reclaim_toggled = true;
                                                    if !*reclaim_archive {
                                                        *stream_reclaim = false;
                                                    }
                                                }
                                            },
                                        );
                                    },
                                );
                                ui.add_space(SP_4);
                                if !reclaim_allowed {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(reclaim_blocked_msg)
                                                .font(Theme::ui_font(FS_11))
                                                .color(t.amber),
                                        )
                                        .wrap(true),
                                    );
                                } else if *reclaim_archive {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "Consumes the source {} archive. Its extracted data cannot be read from it again.",
                                                format_label
                                            ))
                                            .font(Theme::ui_font(FS_11))
                                            .color(t.amber),
                                        )
                                        .wrap(true),
                                    );
                                    ui.add_space(SP_8);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(box_inner_w, 24.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            ui.label(
                                                RichText::new("Reclaim mode")
                                                    .font(Theme::ui_semibold(FS_11))
                                                    .color(t.text),
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    let mode_cb_w =
                                                        (box_inner_w - 92.0).clamp(96.0, 140.0);
                                                    egui::ComboBox::from_id_source("plan_reclaim_mode_cb")
                                                        .width(mode_cb_w)
                                                        .selected_text(
                                                            RichText::new(reclaim_mode_label(
                                                                *reclaim_mode,
                                                            ))
                                                            .font(Theme::mono(FS_11))
                                                            .color(t.text),
                                                        )
                                                        .show_ui(ui, |ui| {
                                                            ui.selectable_value(
                                                                reclaim_mode,
                                                                ReclaimMode::Auto,
                                                                "Auto",
                                                            );
                                                            ui.selectable_value(
                                                                reclaim_mode,
                                                                ReclaimMode::HolePunch,
                                                                "Hole-punch",
                                                            );
                                                            let resp = ui.add_enabled(
                                                                tail_truncate_supported,
                                                                egui::SelectableLabel::new(
                                                                    *reclaim_mode
                                                                        == ReclaimMode::TailTruncate,
                                                                    "Tail-truncate",
                                                                ),
                                                            );
                                                            if resp.clicked()
                                                                && tail_truncate_supported
                                                            {
                                                                *reclaim_mode =
                                                                    ReclaimMode::TailTruncate;
                                                            }
                                                            if !tail_truncate_supported {
                                                                resp.on_disabled_hover_text(
                                                                    "Tail-truncation is only supported for single-volume, non-overlapping, unencrypted ZIP archives.",
                                                                );
                                                            }
                                                        });
                                                },
                                            );
                                        },
                                    );
                                    if !tail_truncate_supported {
                                        ui.add_space(SP_4);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("Tail-truncate unavailable (unencrypted single-volume ZIP only).")
                                                    .font(Theme::ui_font(FS_11))
                                                    .color(t.muted),
                                            )
                                            .wrap(true),
                                        );
                                    }
                                    ui.add_space(SP_8);
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(box_inner_w, 24.0),
                                        Layout::left_to_right(Align::Center),
                                        |ui| {
                                            let lbl_w = (box_inner_w - 46.0).max(60.0);
                                            ui.allocate_ui(Vec2::new(lbl_w, 22.0), |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(if !stream_allowed {
                                                            "Mid-entry streaming (N/A)"
                                                        } else if needs_stream_highlight
                                                            && !*stream_reclaim
                                                        {
                                                            "Mid-entry streaming (req.)"
                                                        } else {
                                                            "Mid-entry streaming"
                                                        })
                                                        .font(Theme::ui_semibold(FS_11))
                                                        .color(if !stream_allowed {
                                                            t.muted
                                                        } else if needs_stream_highlight
                                                            && !*stream_reclaim
                                                        {
                                                            t.amber
                                                        } else {
                                                            t.text
                                                        }),
                                                    )
                                                    .truncate(true),
                                                );
                                            });
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.add_enabled_ui(stream_allowed, |ui| {
                                                        widgets::toggle_switch(
                                                            ui,
                                                            t,
                                                            stream_reclaim,
                                                            t.amber,
                                                            t.on_amber,
                                                        )
                                                    });
                                                },
                                            );
                                        },
                                    );
                                    if !stream_allowed {
                                        ui.add_space(SP_4);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("Intra-entry streaming reclamation is unavailable for this archive format.")
                                                    .font(Theme::ui_font(FS_11))
                                                    .color(t.muted),
                                            )
                                            .wrap(true),
                                        );
                                    } else if is_rar5_stream {
                                        ui.add_space(SP_4);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("RAR5 supports per-block mid-entry stream-reclaim.")
                                                    .font(Theme::ui_font(FS_11))
                                                    .color(t.blue),
                                            )
                                            .wrap(true),
                                        );
                                    }
                                } else {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "Off by default. Source {} archive stays untouched.",
                                                format_label
                                            ))
                                            .font(Theme::ui_font(FS_11))
                                            .color(t.muted),
                                        )
                                        .wrap(true),
                                    );
                                    if !stream_allowed {
                                        ui.add_space(SP_4);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("Intra-entry streaming reclamation is unavailable for this archive format.")
                                                    .font(Theme::ui_font(FS_11))
                                                    .color(t.muted),
                                            )
                                            .wrap(true),
                                        );
                                    } else if is_rar5_stream {
                                        ui.add_space(SP_4);
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("RAR5 supports per-block mid-entry stream-reclaim.")
                                                    .font(Theme::ui_font(FS_11))
                                                    .color(t.blue),
                                            )
                                            .wrap(true),
                                        );
                                    }
                                }
                            });

                        if has_existing_manifest {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Saved manifest found in destination. Use Resume banner above.",
                                    )
                                    .font(Theme::ui_font(FS_11))
                                    .color(t.blue),
                                )
                                .wrap(true),
                            );
                        }
                        ui.add_space(SP_8);
                    });
            });
        });
    });

    act
}

pub fn render_reclaim_confirm_modal(
    ctx: &egui::Context,
    t: &Theme,
    archive_name: &str,
    format_label: &str,
    stream_reclaim: bool,
) -> Option<bool> {
    let mut decision = None;
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return Some(false);
    }

    let modal_w = (ctx.screen_rect().width() - 32.0).clamp(280.0, 440.0);
    egui::Window::new(
        RichText::new("Confirm destructive reclamation")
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
            RichText::new(format!(
                "Extracted payload data in the source archive will be zeroed/hole-punched and cannot be read from this {} archive again. Make sure you have a backup if needed.",
                format_label
            ))
            .font(Theme::ui_font(FS_12))
            .color(t.muted),
        );
        ui.add_space(SP_16);
        ui.horizontal(|ui| {
            let content_w = (modal_w - SP_16 * 2.0).max(200.0);
            let cancel_w = 88.0_f32;
            let confirm_w = (content_w - cancel_w - SP_8).clamp(136.0, 192.0);
            if widgets::compact_button(ui, t, "Cancel", Vec2::new(cancel_w, 34.0), true).clicked() {
                decision = Some(false);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if widgets::accent_button(
                    ui,
                    t,
                    "Yes, extract & reclaim",
                    FS_12,
                    t.amber,
                    t.on_amber,
                    None,
                    Vec2::new(confirm_w, 34.0),
                    true,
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

pub enum QuickCheckModalAction {
    None,
    Close,
    OpenInPlan(std::path::PathBuf),
    CopiedCommand,
}

pub fn render_quick_check_modal(
    ctx: &egui::Context,
    t: &Theme,
    res: &crate::cli::plan::QuickCheckResult,
) -> QuickCheckModalAction {
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return QuickCheckModalAction::Close;
    }

    let accent = if res.can_extract { t.green } else { t.red };
    let title = if res.can_extract {
        "Quick Check — Can Extract"
    } else {
        "Quick Check — Cannot Extract"
    };
    let archive_name = res
        .archive_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| res.archive_path.display().to_string());

    let mut action = QuickCheckModalAction::None;

    let modal_w = (ctx.screen_rect().width() - 32.0).clamp(280.0, 480.0);
    egui::Window::new(
        RichText::new(title)
            .font(Theme::ui_semibold(FS_14))
            .color(accent),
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
            .stroke(Stroke::new(1.0_f32, accent))
            .rounding(Rounding::same(RADIUS_CARD_LG))
            .inner_margin(Margin::same(SP_16)),
    )
    .show(ctx, |ui| {
        let content_w = (modal_w - SP_16 * 2.0).max(220.0);
        ui.horizontal(|ui| {
            format_pill(ui, t, &res.format, t.blue);
            ui.add_space(SP_4);
            format_pill(ui, t, if res.can_extract { "YES" } else { "NO" }, accent);
            ui.add_space(SP_8);
            ui.add(
                egui::Label::new(
                    RichText::new(&archive_name)
                        .font(Theme::ui_semibold(FS_14))
                        .color(t.text),
                )
                .truncate(true),
            )
            .on_hover_text(&archive_name);
        });
        ui.add_space(SP_8);
        ui.add(
            egui::Label::new(
                RichText::new(&res.summary)
                    .font(Theme::ui_font(FS_12))
                    .color(accent),
            )
            .wrap(true),
        );
        ui.add_space(SP_12);
        divider(ui, t, content_w);
        kv_row_bounded(
            ui,
            t,
            content_w,
            "Archive size",
            &format_bytes_compact(res.archive_bytes),
            Some(&format_bytes_tooltip(res.archive_bytes)),
        );
        kv_row_bounded(
            ui,
            t,
            content_w,
            "Uncompressed size",
            &format_bytes_compact(res.uncompressed_bytes),
            Some(&format_bytes_tooltip(res.uncompressed_bytes)),
        );
        if let Some(free) = res.free_bytes {
            kv_row_bounded(
                ui,
                t,
                content_w,
                if res.same_volume {
                    "Free space (same volume)"
                } else {
                    "Free space (destination)"
                },
                &format_bytes_compact(free),
                Some(&format_bytes_tooltip(free)),
            );
        }
        if !res.can_extract && res.shortfall_bytes > 0 {
            kv_row_bounded(
                ui,
                t,
                content_w,
                "Short by",
                &format_bytes_compact(res.shortfall_bytes),
                Some(&format_bytes_tooltip(res.shortfall_bytes)),
            );
        }
        kv_row_bounded(ui, t, content_w, "Recommended mode", &res.mode, None);
        if let Some(cmd) = &res.recommended_command {
            ui.add_space(SP_8);
            Frame::none()
                .fill(t.raised)
                .stroke(Stroke::new(1.0_f32, t.line))
                .rounding(Rounding::same(RADIUS_BTN))
                .inner_margin(Margin::symmetric(SP_8, 6.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let cmd_w = (content_w - 92.0).max(80.0);
                        ui.allocate_ui(Vec2::new(cmd_w, 24.0), |ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(cmd).font(Theme::mono(FS_11)).color(t.muted),
                                )
                                .wrap(true),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if widgets::compact_button(ui, t, "Copy", Vec2::new(62.0, 24.0), true)
                                .on_hover_text("Copy CLI command to clipboard")
                                .clicked()
                            {
                                ui.output_mut(|o| o.copied_text = cmd.clone());
                                action = QuickCheckModalAction::CopiedCommand;
                            }
                        });
                    });
                });
        }
        ui.add_space(SP_16);
        ui.horizontal(|ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (fill, fg, stroke) = if res.can_extract {
                    (t.green, t.on_green, None)
                } else {
                    (t.raised, t.text, Some(t.line))
                };
                if widgets::accent_button(
                    ui,
                    t,
                    "Open in Plan",
                    FS_12,
                    fill,
                    fg,
                    stroke,
                    Vec2::new(112.0, 32.0),
                    true,
                )
                .clicked()
                {
                    action = QuickCheckModalAction::OpenInPlan(res.archive_path.clone());
                }
                ui.add_space(SP_8);
                if widgets::compact_button(ui, t, "Close", Vec2::new(84.0, 32.0), true).clicked() {
                    action = QuickCheckModalAction::Close;
                }
            });
        });
    });

    action
}

pub fn render_resume_banner(
    ui: &mut egui::Ui,
    t: &Theme,
    progress_pct: f64,
    pending_count: usize,
) -> Option<bool> {
    let mut action = None;
    let wide = ui.available_width() >= 560.0;
    let msg = format!(
        "Incomplete extraction found (.unpackr/manifest.json) · {:.0}% done · {} remaining",
        progress_pct, pending_count
    );
    Frame::none()
        .fill(t.blue.gamma_multiply(if t.is_dark { 0.14 } else { 0.08 }))
        .stroke(Stroke::new(1.0_f32, t.blue))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_12, SP_8))
        .show(ui, |ui| {
            let draw_actions = |ui: &mut egui::Ui, action: &mut Option<bool>| {
                if widgets::accent_button(
                    ui,
                    t,
                    "Resume",
                    FS_12,
                    t.blue,
                    t.on_blue,
                    None,
                    Vec2::new(82.0, 28.0),
                    true,
                )
                .clicked()
                {
                    *action = Some(true);
                }
                ui.add_space(SP_8);
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("Clear & start fresh")
                                .font(Theme::ui_font(FS_12))
                                .color(t.muted),
                        )
                        .fill(egui::Color32::TRANSPARENT)
                        .stroke(Stroke::NONE),
                    )
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .clicked()
                {
                    *action = Some(false);
                }
            };
            if wide {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&msg)
                                .font(Theme::ui_medium(FS_12))
                                .color(t.text),
                        )
                        .truncate(true),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        draw_actions(ui, &mut action);
                    });
                });
            } else {
                ui.add(
                    egui::Label::new(
                        RichText::new(&msg)
                            .font(Theme::ui_medium(FS_12))
                            .color(t.text),
                    )
                    .wrap(true),
                );
                ui.add_space(SP_8);
                ui.horizontal(|ui| {
                    draw_actions(ui, &mut action);
                });
            }
        });
    action
}

fn kv_row_bounded(
    ui: &mut egui::Ui,
    t: &Theme,
    row_w: f32,
    key: &str,
    value: &str,
    tooltip: Option<&str>,
) {
    ui.allocate_ui_with_layout(
        Vec2::new(row_w, 22.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_max_width(row_w);
            let key_resp = ui.label(
                RichText::new(key)
                    .font(Theme::ui_medium(FS_12))
                    .color(t.text),
            );
            let max_val_w = (row_w - key_resp.rect.width() - SP_8).max(48.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.set_max_width(max_val_w);
                let resp = ui.add(
                    egui::Label::new(RichText::new(value).font(Theme::mono(FS_12)).color(t.muted))
                        .truncate(true),
                );
                if let Some(tip) = tooltip {
                    resp.on_hover_text(tip);
                }
            });
        },
    );
}

fn kv_row_clickable(
    ui: &mut egui::Ui,
    t: &Theme,
    row_w: f32,
    key: &str,
    value: &str,
    tooltip: &str,
    clicked: &mut bool,
) {
    ui.allocate_ui_with_layout(
        Vec2::new(row_w, 24.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_max_width(row_w);
            let key_resp = ui.label(
                RichText::new(key)
                    .font(Theme::ui_medium(FS_12))
                    .color(t.text),
            );
            let max_val_w = (row_w - key_resp.rect.width() - SP_12).max(60.0);
            let max_chars = ((max_val_w / 7.4).floor() as usize).max(10);
            let shown = truncate_middle(value, max_chars);

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.set_max_width(max_val_w);
                let galley = ui
                    .painter()
                    .layout_no_wrap(shown.clone(), Theme::mono(FS_12), t.blue);
                let desired = Vec2::new((galley.size().x + SP_8).min(max_val_w), 22.0);
                let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
                if resp.hovered() {
                    ui.painter()
                        .rect_filled(rect, Rounding::same(6.0), t.hover_bg);
                }
                if resp.has_focus() {
                    icons::paint_focus_ring(ui.painter(), rect, 6.0, t.blue);
                }
                let text_rect = rect.shrink2(Vec2::new(SP_4, 0.0));
                ui.painter().with_clip_rect(text_rect).text(
                    egui::pos2(text_rect.right(), text_rect.center().y),
                    egui::Align2::RIGHT_CENTER,
                    &shown,
                    Theme::mono(FS_12),
                    if resp.hovered() { t.text } else { t.blue },
                );
                let resp = resp
                    .on_hover_cursor(CursorIcon::PointingHand)
                    .on_hover_text(format!("{}\nClick to change destination", tooltip));
                if resp.clicked() {
                    *clicked = true;
                }
            });
        },
    );
}

fn divider(ui: &mut egui::Ui, t: &Theme, width: f32) {
    let y = ui.cursor().top() + 2.0;
    let x0 = ui.cursor().left();
    ui.allocate_exact_size(Vec2::new(width, 5.0), Sense::hover());
    ui.painter()
        .hline(x0..=(x0 + width), y, Stroke::new(1.0_f32, t.line));
}

fn format_pill(ui: &mut egui::Ui, t: &Theme, label: &str, color: egui::Color32) {
    Frame::none()
        .fill(color.gamma_multiply(if t.is_dark { 0.16 } else { 0.10 }))
        .stroke(Stroke::new(1.0_f32, color))
        .rounding(Rounding::same(RADIUS_BTN))
        .inner_margin(Margin::symmetric(SP_8, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).font(Theme::mono(FS_11)).color(color));
        });
}

pub fn order_label(order: EntryOrder) -> &'static str {
    match order {
        EntryOrder::Offset => "offset",
        EntryOrder::SmallestFirst => "smallest-first",
        EntryOrder::BestRatio => "best-ratio",
    }
}

pub fn reclaim_mode_label(mode: ReclaimMode) -> &'static str {
    match mode {
        ReclaimMode::Auto => "Auto",
        ReclaimMode::HolePunch => "Hole-punch",
        ReclaimMode::TailTruncate => "Tail-truncate",
    }
}

/// Renders an in-memory-only masked password prompt modal.
/// Returns `None` while open, `Some(None)` on cancel/Escape, or `Some(Some(password))` on submit/Enter.
pub fn render_password_modal(
    ctx: &egui::Context,
    t: &Theme,
    archive_name: &str,
    password_buf: &mut String,
    error_note: Option<&str>,
    request_focus: &mut bool,
) -> Option<Option<String>> {
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        return Some(None);
    }

    let mut result = None;
    let modal_w = (ctx.screen_rect().width() - 32.0).clamp(280.0, 420.0);
    egui::Window::new(
        RichText::new("Password required")
            .font(Theme::ui_semibold(FS_14))
            .color(t.text),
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
            .stroke(Stroke::new(1.0_f32, t.blue))
            .rounding(Rounding::same(RADIUS_CARD_LG))
            .inner_margin(Margin::same(SP_16)),
    )
    .show(ctx, |ui| {
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "\"{}\" is encrypted. Enter the password to continue (kept strictly in memory — never saved).",
                    archive_name
                ))
                .font(Theme::ui_font(FS_12))
                .color(t.muted),
            )
            .wrap(true),
        );
        if let Some(err) = error_note {
            ui.add_space(SP_8);
            ui.add(
                egui::Label::new(
                    RichText::new(err)
                        .font(Theme::ui_font(FS_12))
                        .color(t.red),
                )
                .wrap(true),
            );
        }
        ui.add_space(SP_12);
        let te_resp = ui.add_sized(
            Vec2::new((modal_w - SP_16 * 2.0).max(200.0), 30.0),
            egui::TextEdit::singleline(password_buf)
                .password(true)
                .hint_text("Archive password")
                .font(Theme::mono(FS_12)),
        );
        if *request_focus {
            te_resp.request_focus();
            *request_focus = false;
        }
        let enter_pressed =
            te_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(SP_16);
        ui.horizontal(|ui| {
            if widgets::compact_button(ui, t, "Cancel", Vec2::new(88.0, 32.0), true).clicked() {
                result = Some(None);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let can_submit = !password_buf.is_empty();
                let btn_clicked = widgets::accent_button(
                    ui,
                    t,
                    "Unlock",
                    FS_12,
                    t.blue,
                    t.on_blue,
                    None,
                    Vec2::new(96.0, 32.0),
                    can_submit,
                )
                .clicked();
                if (btn_clicked || enter_pressed) && can_submit {
                    result = Some(Some(password_buf.clone()));
                }
            });
        });
    });

    result
}
