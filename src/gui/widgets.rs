use eframe::egui::{
    self, Align, Color32, CursorIcon, Frame, Margin, Pos2, Rect, RichText, Rounding, Sense, Stroke,
    Vec2,
};
use std::collections::VecDeque;

use crate::gui::icons;
use crate::gui::theme::{
    format_bytes_compact, format_bytes_tooltip, mix_color, Theme, FS_11, FS_12, FS_14, FS_22,
    RADIUS_BTN, RADIUS_CARD, SP_12, SP_16, SP_4, SP_8,
};
use crate::reclamation::VolumeInfo;

pub const MAP_COLS: usize = 40;
pub const MAP_ROWS: usize = 6;
pub const MAP_CELLS: usize = MAP_COLS * MAP_ROWS;

/// Flat card container: 1px stroke, flat surface fill, zero shadows.
pub fn card_frame(t: &Theme) -> Frame {
    Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, t.line))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_16, SP_12))
}

/// Stat card with uppercase 11px label and single-line 22px JetBrains Mono metric,
/// uniform width, subtle hover border, and click-to-copy feedback.
pub fn stat_card(ui: &mut egui::Ui, t: &Theme, label: &str, value: &str, value_color: Color32) {
    stat_card_with_tooltip(ui, t, label, value, None, value_color);
}

/// Like `stat_card`, with an optional extra detail line (e.g. exact byte count) in the tooltip.
pub fn stat_card_with_tooltip(
    ui: &mut egui::Ui,
    t: &Theme,
    label: &str,
    value: &str,
    detail_tooltip: Option<&str>,
    value_color: Color32,
) {
    let id = ui.make_persistent_id(("stat_copied", label));
    let hovered_id = ui.make_persistent_id(("stat_hovered", label));
    let copied_at: Option<f64> = ui.ctx().data(|d| d.get_temp(id));
    let was_hovered: bool = ui.ctx().data(|d| d.get_temp(hovered_id)).unwrap_or(false);
    let now = ui.input(|i| i.time);
    let just_copied = copied_at.map(|ts| now - ts < 1.2).unwrap_or(false);

    let border_color = if just_copied {
        t.green
    } else if was_hovered {
        t.muted
    } else {
        t.line
    };

    let avail_w = ui.available_width().max(80.0);
    let inner_w = (avail_w - SP_16 * 2.0).max(40.0);
    // Measure exact galley width so single-line metrics fit crisply inside narrow columns.
    let est_w_22 = ui
        .painter()
        .layout_no_wrap(value.to_string(), Theme::mono_medium(FS_22), value_color)
        .size()
        .x;
    let est_w_18 = if est_w_22 > inner_w {
        ui.painter()
            .layout_no_wrap(value.to_string(), Theme::mono_medium(18.0), value_color)
            .size()
            .x
    } else {
        0.0
    };
    let value_fs = if est_w_22 <= inner_w {
        FS_22
    } else if est_w_18 <= inner_w {
        18.0
    } else {
        FS_14
    };

    let resp = Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, border_color))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_16, SP_12))
        .show(ui, |ui| {
            ui.set_width(inner_w);
            ui.set_min_height(46.0);
            ui.horizontal(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(label.to_uppercase())
                            .font(Theme::ui_semibold(FS_11))
                            .color(t.muted),
                    )
                    .truncate(true),
                );
                if just_copied {
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("COPIED")
                                .font(Theme::ui_semibold(FS_11))
                                .color(t.green),
                        );
                    });
                }
            });
            ui.add_space(SP_4);
            ui.add_sized(
                Vec2::new(inner_w, 26.0),
                egui::Label::new(
                    RichText::new(value)
                        .font(Theme::mono_medium(value_fs))
                        .color(value_color),
                )
                .truncate(true),
            );
        })
        .response;

    let tooltip = match detail_tooltip {
        Some(detail) => format!("{}\nClick to copy \"{}\"", detail, value),
        None => format!("Click to copy \"{}\"", value),
    };
    let resp = resp
        .interact(Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand)
        .on_hover_text(tooltip);

    ui.ctx()
        .data_mut(|d| d.insert_temp(hovered_id, resp.hovered()));

    if resp.clicked() {
        ui.output_mut(|o| o.copied_text = value.to_string());
        ui.ctx().data_mut(|d| d.insert_temp(id, now));
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(1250));
    }
    if resp.has_focus() {
        icons::paint_focus_ring(ui.painter(), resp.rect, RADIUS_CARD, t.blue);
    }
}

/// Unified flat button with explicit hover, pressed, disabled, focus-ring, and cursor feedback.
/// Because egui skips widget-visual fill/stroke overrides when `Button::fill` is set, this helper
/// paints proper interactive states for every custom-colored button.
#[allow(clippy::too_many_arguments)]
pub fn accent_button(
    ui: &mut egui::Ui,
    t: &Theme,
    label: &str,
    font_size: f32,
    fill: Color32,
    fg: Color32,
    stroke_color: Option<Color32>,
    min_size: Vec2,
    enabled: bool,
) -> egui::Response {
    let text_galley = ui.painter().layout_no_wrap(
        label.to_string(),
        Theme::ui_semibold(font_size),
        if enabled { fg } else { t.muted },
    );
    let desired = Vec2::new(
        min_size.x.max(text_galley.size().x + SP_12 * 2.0),
        min_size.y.max(text_galley.size().y + SP_8),
    );
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);
    let is_hovered = enabled && resp.hovered();
    let is_pressed = enabled && resp.is_pointer_button_down_on();

    let (bg, border, text_color) = if !enabled {
        (t.raised, Stroke::new(1.0_f32, t.line), t.muted)
    } else {
        let tint_target = if t.is_dark {
            Color32::WHITE
        } else {
            Color32::BLACK
        };
        let bg = if is_pressed {
            mix_color(fill, Color32::BLACK, if t.is_dark { 0.16 } else { 0.14 })
        } else if is_hovered {
            mix_color(
                fill,
                tint_target,
                if fill == t.raised { 0.08 } else { 0.10 },
            )
        } else {
            fill
        };
        let border = match stroke_color {
            Some(sc) => {
                let bc = if is_pressed {
                    t.blue
                } else if is_hovered {
                    mix_color(sc, t.text, 0.35)
                } else {
                    sc
                };
                Stroke::new(1.0_f32, bc)
            }
            None => Stroke::NONE,
        };
        (bg, border, fg)
    };

    let painter = ui.painter();
    painter.rect(rect, Rounding::same(RADIUS_BTN), bg, border);
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        Theme::ui_semibold(font_size),
        text_color,
    );

    if resp.has_focus() {
        icons::paint_focus_ring(painter, rect, RADIUS_BTN, t.blue);
    }
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Flat primary green button matching the spec (exact on_green text contrast).
pub fn primary_button(ui: &mut egui::Ui, t: &Theme, label: &str, enabled: bool) -> egui::Response {
    accent_button(
        ui,
        t,
        label,
        FS_14,
        t.green,
        t.on_green,
        None,
        Vec2::new(ui.available_width(), 38.0),
        enabled,
    )
}

/// Flat secondary button with 1px border.
pub fn secondary_button(
    ui: &mut egui::Ui,
    t: &Theme,
    label: &str,
    min_size: Vec2,
) -> egui::Response {
    accent_button(
        ui,
        t,
        label,
        FS_14,
        t.raised,
        t.text,
        Some(t.line),
        min_size,
        true,
    )
}

/// Compact secondary button (12px font) for toolbars, table rows, and cards.
pub fn compact_button(
    ui: &mut egui::Ui,
    t: &Theme,
    label: &str,
    min_size: Vec2,
    enabled: bool,
) -> egui::Response {
    accent_button(
        ui,
        t,
        label,
        FS_12,
        t.raised,
        t.text,
        Some(t.line),
        min_size,
        enabled,
    )
}

/// Compact pill toggle switch with smooth animated knob and theme-matched contrast.
pub fn toggle_switch(
    ui: &mut egui::Ui,
    t: &Theme,
    on: &mut bool,
    active_color: Color32,
    knob_on_color: Color32,
) -> egui::Response {
    let enabled = ui.is_enabled();
    let desired = Vec2::new(38.0, 22.0);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, mut resp) = ui.allocate_exact_size(desired, sense);
    if enabled && resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let anim = ui.ctx().animate_bool(resp.id, *on);
    let painter = ui.painter();
    let base_track = if *on { active_color } else { t.track_bg };
    let track_fill = if !enabled {
        mix_color(t.raised, t.bg, 0.35)
    } else if resp.hovered() {
        mix_color(
            base_track,
            if t.is_dark {
                Color32::WHITE
            } else {
                Color32::BLACK
            },
            0.08,
        )
    } else {
        base_track
    };
    let border = if *on && enabled {
        Stroke::NONE
    } else if resp.hovered() && enabled {
        Stroke::new(1.0_f32, t.muted)
    } else {
        Stroke::new(1.0_f32, t.line)
    };
    painter.rect(rect, Rounding::same(11.0), track_fill, border);

    let left_x = rect.left() + 11.0;
    let right_x = rect.right() - 11.0;
    let knob_x = left_x + (right_x - left_x) * anim;
    let knob_color = if !enabled {
        t.muted.gamma_multiply(0.5)
    } else if *on {
        knob_on_color
    } else {
        t.muted
    };
    painter.circle_filled(Pos2::new(knob_x, rect.center().y), 7.5, knob_color);
    if resp.has_focus() {
        icons::paint_focus_ring(painter, rect, 11.0, t.blue);
    }
    if enabled {
        resp.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Pinned drive meter at the bottom of the left sidebar.
/// Wraps itself in `Layout::top_down` so label → bar → summary never invert
/// when hosted inside a `Layout::bottom_up` sidebar footer.
pub fn drive_meter(
    ui: &mut egui::Ui,
    t: &Theme,
    vol: &VolumeInfo,
    safety_floor_bytes: Option<u64>,
) {
    let avail_w = ui.available_width().max(80.0);
    ui.allocate_ui_with_layout(
        Vec2::new(avail_w, 48.0),
        egui::Layout::top_down(Align::Min),
        |ui| {
            ui.set_width(avail_w);
            ui.spacing_mut().item_spacing.y = 0.0;

            let used_frac = vol.used_fraction();
            let low_space = safety_floor_bytes
                .map(|f| vol.free_bytes <= f.saturating_mul(2))
                .unwrap_or(used_frac > 0.90);
            let bar_color = if low_space { t.amber } else { t.green };

            let title = if vol.fs_name.is_empty() {
                vol.display_name.to_uppercase()
            } else {
                format!(
                    "{} · {}",
                    vol.display_name.to_uppercase(),
                    vol.fs_name.to_uppercase()
                )
            };

            ui.allocate_ui_with_layout(
                Vec2::new(avail_w, 14.0),
                egui::Layout::left_to_right(Align::Center),
                |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(title)
                                .font(Theme::ui_semibold(FS_11))
                                .color(t.muted),
                        )
                        .truncate(true),
                    );
                },
            );
            ui.add_space(6.0);

            let (bar_rect, bar_resp) =
                ui.allocate_exact_size(Vec2::new(avail_w, 6.0), Sense::hover());
            ui.painter()
                .rect_filled(bar_rect, Rounding::same(3.0), t.track_bg);
            if used_frac > 0.0 {
                let fill_w = (bar_rect.width() * used_frac)
                    .max(4.0)
                    .min(bar_rect.width());
                let fill_rect =
                    Rect::from_min_size(bar_rect.min, Vec2::new(fill_w, bar_rect.height()));
                ui.painter()
                    .rect_filled(fill_rect, Rounding::same(3.0), bar_color);
            }

            ui.add_space(6.0);
            let compact_long = format!(
                "{} free of {}",
                format_bytes_compact(vol.free_bytes),
                format_bytes_compact(vol.total_bytes)
            );
            let compact_w = ui
                .painter()
                .layout_no_wrap(compact_long.clone(), Theme::mono(FS_11), t.muted)
                .size()
                .x;
            let compact_summary = if compact_w <= avail_w {
                compact_long
            } else {
                format!(
                    "{} / {}",
                    format_bytes_compact(vol.free_bytes),
                    format_bytes_compact(vol.total_bytes)
                )
            };
            let exact_tooltip = format!(
                "{} free\nof {} total",
                format_bytes_tooltip(vol.free_bytes),
                format_bytes_tooltip(vol.total_bytes)
            );
            let mut lbl_resp_opt = None;
            ui.allocate_ui_with_layout(
                Vec2::new(avail_w, 14.0),
                egui::Layout::left_to_right(Align::Center),
                |ui| {
                    lbl_resp_opt = Some(
                        ui.add(
                            egui::Label::new(
                                RichText::new(compact_summary)
                                    .font(Theme::mono(FS_11))
                                    .color(t.muted),
                            )
                            .truncate(true),
                        ),
                    );
                },
            );
            bar_resp.on_hover_text(exact_tooltip.clone());
            if let Some(lbl_resp) = lbl_resp_opt {
                lbl_resp.on_hover_text(exact_tooltip);
            }
        },
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellState {
    Unread,
    Active,
    PausedAt,
    Reclaimed,
    PartialReclaimed,
    ReadKept,
    ZipIndex,
    ZipIndexWithPayload,
}

/// Real byte-offset 40x6 archive map drawn with `Painter::rect`.
/// Uses real reclaimed intervals, active streaming read range, and Central Directory offset.
#[allow(clippy::too_many_arguments)]
pub fn archive_map(
    ui: &mut egui::Ui,
    t: &Theme,
    archive_file_size: u64,
    cd_offset: u64,
    reclaimed_ranges: &[(u64, u64)],
    active_read_range: Option<(u64, u64)>,
    reclaim_enabled: bool,
    is_paused: bool,
    is_completed: bool,
) {
    card_frame(t).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let wide = ui.available_width() >= 540.0;
        if wide {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("Source archive map")
                        .font(Theme::ui_semibold(FS_12))
                        .color(t.text),
                );
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    render_map_legend(ui, t, reclaim_enabled, is_paused);
                });
            });
        } else {
            ui.label(
                RichText::new("Source archive map")
                    .font(Theme::ui_semibold(FS_12))
                    .color(t.text),
            );
            ui.add_space(SP_4);
            ui.horizontal_wrapped(|ui| {
                render_map_legend(ui, t, reclaim_enabled, is_paused);
            });
        }
        ui.add_space(SP_12);

        let avail_w = ui.available_width().max(160.0);
        let gap = if avail_w >= 460.0 {
            3.0_f32
        } else if avail_w >= 300.0 {
            2.0_f32
        } else {
            1.0_f32
        };
        let cell_w = ((avail_w - gap * (MAP_COLS as f32 - 1.0)) / MAP_COLS as f32)
            .floor()
            .max(2.0);
        let cell_h = (cell_w * 0.92).clamp(10.0, 22.0);
        let grid_w = cell_w * MAP_COLS as f32 + gap * (MAP_COLS as f32 - 1.0);
        let grid_h = cell_h * MAP_ROWS as f32 + gap * (MAP_ROWS as f32 - 1.0);

        let (grid_rect, grid_resp) =
            ui.allocate_exact_size(Vec2::new(grid_w, grid_h), Sense::hover());
        let painter = ui.painter();

        let total = archive_file_size.max(1);
        let mut hovered_info: Option<(usize, u64, u64, CellState)> = None;
        let pointer = grid_resp.hover_pos();

        for idx in 0..MAP_CELLS {
            let row = idx / MAP_COLS;
            let col = idx % MAP_COLS;
            let x = grid_rect.left() + col as f32 * (cell_w + gap);
            let y = grid_rect.top() + row as f32 * (cell_h + gap);
            let cell_rect = Rect::from_min_size(Pos2::new(x, y), Vec2::new(cell_w, cell_h));

            let c_start = (idx as u128 * total as u128 / MAP_CELLS as u128) as u64;
            let c_end = (((idx + 1) as u128 * total as u128) / MAP_CELLS as u128)
                .max(c_start as u128 + 1) as u64;
            let c_end = c_end.min(total);
            let cell_len = c_end.saturating_sub(c_start).max(1);

            let state = classify_cell(
                c_start,
                c_end,
                cell_len,
                total,
                cd_offset,
                reclaimed_ranges,
                active_read_range,
                reclaim_enabled,
                is_paused,
                is_completed,
            );

            let (fill, stroke) = match state {
                CellState::Reclaimed => (
                    Color32::TRANSPARENT,
                    Stroke::new(1.2_f32, t.reclaimed_outline),
                ),
                CellState::PartialReclaimed => (
                    t.reclaimed_outline.gamma_multiply(0.28),
                    Stroke::new(1.2_f32, t.reclaimed_outline),
                ),
                CellState::ReadKept => (
                    t.green.gamma_multiply(0.22),
                    Stroke::new(1.0_f32, t.reclaimed_outline),
                ),
                CellState::Active => (t.blue, Stroke::NONE),
                CellState::PausedAt => (t.amber, Stroke::NONE),
                CellState::ZipIndex | CellState::ZipIndexWithPayload => (t.amber, Stroke::NONE),
                CellState::Unread => (t.unread, Stroke::NONE),
            };
            painter.rect(cell_rect, Rounding::same(2.0), fill, stroke);

            if let Some(p) = pointer {
                if cell_rect.contains(p) {
                    painter.rect_stroke(
                        cell_rect,
                        Rounding::same(2.0),
                        Stroke::new(1.5_f32, t.text),
                    );
                    hovered_info = Some((idx, c_start, c_end, state));
                }
            }
        }

        if let Some((idx, s, e, st)) = hovered_info {
            let st_label = match st {
                CellState::Reclaimed => "Reclaimed (hole punched)",
                CellState::PartialReclaimed => "Partially reclaimed",
                CellState::ReadKept => "Read & verified (source kept)",
                CellState::Active => "Decompressing (active read)",
                CellState::PausedAt => "Paused at this offset",
                CellState::ZipIndex => "Archive metadata (kept)",
                CellState::ZipIndexWithPayload => "Archive metadata + trailing payload (kept)",
                CellState::Unread => "Unread payload",
            };
            egui::show_tooltip_at_pointer(ui.ctx(), egui::Id::new("archive_map_tip"), |ui| {
                ui.label(
                    RichText::new(format!("Cell {} / {}", idx + 1, MAP_CELLS))
                        .font(Theme::ui_semibold(FS_12))
                        .color(t.text),
                );
                ui.label(
                    RichText::new(format!(
                        "{} – {} (0x{:X} – 0x{:X})",
                        format_bytes_compact(s),
                        format_bytes_compact(e),
                        s,
                        e,
                    ))
                    .font(Theme::mono(FS_11))
                    .color(t.muted),
                );
                ui.label(
                    RichText::new(st_label)
                        .font(Theme::ui_font(FS_12))
                        .color(t.text),
                );
            });
        }
    });
}

fn render_map_legend(ui: &mut egui::Ui, t: &Theme, reclaim_enabled: bool, is_paused: bool) {
    ui.spacing_mut().item_spacing = Vec2::new(SP_12, SP_4);
    let active_label = if is_paused {
        "Paused at"
    } else {
        "Decompressing"
    };
    let active_color = if is_paused { t.amber } else { t.blue };
    let done_label = if reclaim_enabled {
        "Reclaimed"
    } else {
        "Read (kept)"
    };
    // Always keep consistent left-to-right swatch → label order.
    let items = [
        (done_label, t.reclaimed_outline, false),
        (active_label, active_color, true),
        ("Unread", t.unread, true),
        ("Archive metadata (kept)", t.amber, true),
    ];
    if ui.layout().main_dir() == egui::Direction::RightToLeft {
        for (lbl, col, filled) in items.iter().rev() {
            legend_item(ui, t, lbl, *col, *filled);
        }
    } else {
        for (lbl, col, filled) in items {
            legend_item(ui, t, lbl, col, filled);
        }
    }
}

fn legend_item(ui: &mut egui::Ui, t: &Theme, label: &str, color: Color32, filled: bool) {
    let is_rtl = ui.layout().main_dir() == egui::Direction::RightToLeft;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SP_4;
        if is_rtl {
            // In RTL horizontal layout, emit label first so swatch renders on its LEFT.
            ui.label(
                RichText::new(label)
                    .font(Theme::ui_font(FS_11))
                    .color(t.muted),
            );
            let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
            if filled {
                ui.painter().rect_filled(r, Rounding::same(2.0), color);
            } else {
                ui.painter()
                    .rect_stroke(r, Rounding::same(2.0), Stroke::new(1.3_f32, color));
            }
        } else {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
            if filled {
                ui.painter().rect_filled(r, Rounding::same(2.0), color);
            } else {
                ui.painter()
                    .rect_stroke(r, Rounding::same(2.0), Stroke::new(1.3_f32, color));
            }
            ui.label(
                RichText::new(label)
                    .font(Theme::ui_font(FS_11))
                    .color(t.muted),
            );
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn classify_cell(
    c_start: u64,
    c_end: u64,
    cell_len: u64,
    total: u64,
    cd_offset: u64,
    reclaimed_ranges: &[(u64, u64)],
    active_read_range: Option<(u64, u64)>,
    reclaim_enabled: bool,
    is_paused: bool,
    is_completed: bool,
) -> CellState {
    if cd_offset > 0 && cd_offset < total && c_end > cd_offset {
        return if c_start < cd_offset {
            CellState::ZipIndexWithPayload
        } else {
            CellState::ZipIndex
        };
    }

    let mut reclaimed_overlap = 0u64;
    // Use binary search over sorted non-overlapping ranges so massive archives with many
    // reclaimed intervals stay O(log N) per cell instead of O(N).
    let start_idx = reclaimed_ranges.partition_point(|&(_, re)| re <= c_start);
    for &(rs, re) in &reclaimed_ranges[start_idx..] {
        if rs >= c_end {
            break;
        }
        let os = c_start.max(rs);
        let oe = c_end.min(re);
        if oe > os {
            reclaimed_overlap = reclaimed_overlap.saturating_add(oe - os);
        }
    }

    if let Some((as_, ae)) = active_read_range {
        if c_end > as_ && c_start < ae {
            return if is_paused {
                CellState::PausedAt
            } else {
                CellState::Active
            };
        }
    }

    if reclaimed_overlap >= cell_len.saturating_mul(9) / 10 && reclaimed_overlap > 0 {
        CellState::Reclaimed
    } else if reclaimed_overlap > 0 {
        CellState::PartialReclaimed
    } else if is_completed && !reclaim_enabled {
        CellState::ReadKept
    } else {
        CellState::Unread
    }
}

/// Free space line chart for the last 10 minutes with Y-axis labels, interactive hover crosshair,
/// and dashed amber safety floor.
pub fn free_space_chart(
    ui: &mut egui::Ui,
    t: &Theme,
    drive_label: &str,
    samples: &VecDeque<(f64, u64)>, // (elapsed_secs, free_bytes)
    safety_floor_bytes: Option<u64>,
) {
    card_frame(t).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(
            RichText::new(format!(
                "FREE SPACE ON {} · LAST 10 MIN",
                drive_label.to_uppercase()
            ))
            .font(Theme::ui_semibold(FS_11))
            .color(t.muted),
        );
        ui.add_space(SP_8);

        if samples.is_empty() {
            let (rect, _) = ui.allocate_exact_size(
                Vec2::new(ui.available_width().max(200.0), 84.0),
                Sense::hover(),
            );
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "Sampling free space during extraction…",
                Theme::ui_font(FS_12),
                t.muted,
            );
            return;
        }

        let floor = safety_floor_bytes.unwrap_or(0);
        let mut s_min = u64::MAX;
        let mut s_max = 0u64;
        for &(_, v) in samples {
            s_min = s_min.min(v);
            s_max = s_max.max(v);
        }
        let data_span = s_max.saturating_sub(s_min).max(1024 * 1024);
        // Include floor line when reasonably close; otherwise auto-range to data so dips remain readable
        let include_floor = floor > 0 && s_min.saturating_sub(floor) <= data_span.saturating_mul(6);
        let min_v = if include_floor {
            s_min.min(floor)
        } else {
            s_min
        };
        let max_v = if include_floor {
            s_max.max(floor)
        } else {
            s_max
        };
        let span = max_v.saturating_sub(min_v).max(1024 * 1024) as f64;
        let y_min = (min_v as f64 - span * 0.15).max(0.0);
        let y_max = max_v as f64 + span * 0.15;
        let y_span = (y_max - y_min).max(1.0);

        // Y-axis max / min labels (increase precision if compact labels collide on tiny deltas)
        let mut y_max_lbl = format_bytes_compact(y_max as u64);
        let mut y_min_lbl = format_bytes_compact(y_min as u64);
        let mut needs_wide_axis = false;
        if y_max_lbl == y_min_lbl {
            let gb = 1024.0 * 1024.0 * 1024.0;
            let mb = 1024.0 * 1024.0;
            if y_max >= gb {
                for prec in [3usize, 4, 5] {
                    y_max_lbl = format!("{:.*} GB", prec, y_max / gb);
                    y_min_lbl = format!("{:.*} GB", prec, y_min / gb);
                    if y_max_lbl != y_min_lbl {
                        needs_wide_axis = prec >= 4;
                        break;
                    }
                }
            } else if y_max >= mb {
                for prec in [2usize, 3, 4] {
                    y_max_lbl = format!("{:.*} MB", prec, y_max / mb);
                    y_min_lbl = format!("{:.*} MB", prec, y_min / mb);
                    if y_max_lbl != y_min_lbl {
                        needs_wide_axis = prec >= 3;
                        break;
                    }
                }
            }
        }

        let y_label_w = if needs_wide_axis { 88.0_f32 } else { 72.0_f32 };
        let chart_h = 84.0_f32;
        let total_w = ui.available_width().max(200.0);
        let (outer, resp) = ui.allocate_exact_size(Vec2::new(total_w, chart_h), Sense::hover());
        let rect = Rect::from_min_max(Pos2::new(outer.left() + y_label_w, outer.top()), outer.max);
        let painter = ui.painter();
        painter.text(
            Pos2::new(outer.left(), rect.top() + 2.0),
            egui::Align2::LEFT_TOP,
            y_max_lbl,
            Theme::mono(FS_11),
            t.muted,
        );
        painter.text(
            Pos2::new(outer.left(), rect.bottom() - 2.0),
            egui::Align2::LEFT_BOTTOM,
            y_min_lbl,
            Theme::mono(FS_11),
            t.muted,
        );
        // Baseline grid stroke
        painter.hline(rect.x_range(), rect.bottom(), Stroke::new(1.0_f32, t.line));

        let map_y = |bytes: u64| -> f32 {
            let norm = ((bytes as f64 - y_min) / y_span).clamp(0.0, 1.0) as f32;
            rect.bottom() - norm * rect.height()
        };

        // Dashed amber safety floor (when in range)
        if include_floor {
            let fy = map_y(floor);
            let dash = 8.0_f32;
            let gap = 6.0_f32;
            let mut x = rect.left();
            let stroke = Stroke::new(1.2_f32, t.amber.gamma_multiply(0.85));
            while x < rect.right() {
                let x_end = (x + dash).min(rect.right());
                painter.line_segment([Pos2::new(x, fy), Pos2::new(x_end, fy)], stroke);
                x += dash + gap;
            }
        }

        let t_end = samples.back().map(|s| s.0).unwrap_or(0.0);
        let t_start = samples
            .front()
            .map(|s| s.0)
            .unwrap_or(0.0)
            .max(t_end - 600.0);
        let t_span = (t_end - t_start).max(1.0);

        let pts: Vec<(f64, u64, Pos2)> = samples
            .iter()
            .filter(|&&(ts, _)| ts >= t_start)
            .map(|&(ts, v)| {
                let nx = if samples.len() == 1 {
                    1.0
                } else {
                    ((ts - t_start) / t_span).clamp(0.0, 1.0) as f32
                };
                (ts, v, Pos2::new(rect.left() + nx * rect.width(), map_y(v)))
            })
            .collect();

        if pts.len() == 1 {
            let y = pts[0].2.y;
            painter.line_segment(
                [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
                Stroke::new(2.0_f32, t.green),
            );
        } else if pts.len() >= 2 {
            let line_pts: Vec<Pos2> = pts.iter().map(|p| p.2).collect();
            painter.add(egui::Shape::line(line_pts, Stroke::new(2.0_f32, t.green)));
        }

        // Hover crosshair mapped to cursor X position
        if let Some(pos) = resp.hover_pos() {
            if rect.contains(pos) && !pts.is_empty() {
                let nearest = pts
                    .iter()
                    .min_by(|a, b| {
                        (a.2.x - pos.x)
                            .abs()
                            .partial_cmp(&(b.2.x - pos.x).abs())
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .copied();
                if let Some((ts, val, pt)) = nearest {
                    painter.vline(pt.x, rect.y_range(), Stroke::new(1.0_f32, t.line));
                    painter.circle_filled(pt, 4.0, t.green);
                    let ago = (t_end - ts).max(0.0).round() as u64;
                    egui::show_tooltip_at_pointer(
                        ui.ctx(),
                        egui::Id::new("free_chart_tip"),
                        |ui| {
                            ui.label(
                                RichText::new(format!("{} free", format_bytes_tooltip(val)))
                                    .font(Theme::mono_medium(FS_12))
                                    .color(t.text),
                            );
                            ui.label(
                                RichText::new(if ago == 0 {
                                    "now".into()
                                } else {
                                    format!("{}s ago", ago)
                                })
                                .font(Theme::mono(FS_11))
                                .color(t.muted),
                            );
                            if floor > 0 {
                                ui.label(
                                    RichText::new(format!(
                                        "Safety floor: {}",
                                        format_bytes_compact(floor)
                                    ))
                                    .font(Theme::mono(FS_11))
                                    .color(t.amber),
                                );
                            }
                        },
                    );
                }
            }
        }

        ui.add_space(SP_4);
        let floor_note = match safety_floor_bytes {
            Some(f) if include_floor => {
                format!("Dashed line: {} safety floor", format_bytes_compact(f))
            }
            Some(f) => format!(
                "Safety floor: {} (below chart range)",
                format_bytes_compact(f)
            ),
            None => "No safety floor configured".to_string(),
        };
        let start_lbl = if t_end - t_start >= 60.0 {
            format!("-{:.0}m  ·  now", (t_end - t_start) / 60.0)
        } else {
            format!("-{:.0}s  ·  now", (t_end - t_start).max(0.0))
        };
        if ui.available_width() >= 380.0 {
            let right_w = ui
                .painter()
                .layout_no_wrap(start_lbl.clone(), Theme::mono(FS_11), t.muted)
                .size()
                .x
                + SP_12;
            let left_w = (ui.available_width() - right_w).max(80.0);
            ui.horizontal(|ui| {
                ui.allocate_ui(Vec2::new(left_w, 16.0), |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&floor_note)
                                .font(Theme::ui_font(FS_11))
                                .color(t.amber),
                        )
                        .truncate(true),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(&start_lbl)
                            .font(Theme::mono(FS_11))
                            .color(t.muted),
                    );
                });
            });
        } else {
            ui.add(
                egui::Label::new(
                    RichText::new(&floor_note)
                        .font(Theme::ui_font(FS_11))
                        .color(t.amber),
                )
                .wrap(true),
            );
            ui.label(
                RichText::new(&start_lbl)
                    .font(Theme::mono(FS_11))
                    .color(t.muted),
            );
        }
    });
}

/// Clickable breadcrumb path bar pinned at the bottom (30px height).
/// Reserves space for `meta_right` first and elides leading breadcrumb segments
/// into `…` when narrow so text never collides or clips awkwardly.
pub fn path_bar<T: Clone>(
    ui: &mut egui::Ui,
    t: &Theme,
    crumbs: &[(String, T)],
    meta_right: &str,
) -> Option<T> {
    let mut clicked = None;
    let bar_rect = ui.max_rect();
    ui.set_clip_rect(bar_rect.intersect(ui.clip_rect()));

    let meta_galley =
        ui.painter()
            .layout_no_wrap(meta_right.to_string(), Theme::mono(FS_11), t.muted);
    let meta_w = if meta_right.is_empty() {
        0.0
    } else {
        meta_galley.size().x + SP_16
    };
    let crumbs_max_w = (ui.available_width() - meta_w).max(60.0);

    // Compute how many leading crumbs must be elided to fit cleanly inside crumbs_max_w.
    let font = Theme::mono(FS_11);
    let sep_w = ui
        .painter()
        .layout_no_wrap("›".to_string(), Theme::ui_font(FS_12), t.muted)
        .size()
        .x;
    let ellipsis_w = ui
        .painter()
        .layout_no_wrap("…".to_string(), font.clone(), t.muted)
        .size()
        .x;
    let crumb_widths: Vec<f32> = crumbs
        .iter()
        .map(|(lbl, _)| {
            ui.painter()
                .layout_no_wrap(lbl.clone(), font.clone(), t.text)
                .size()
                .x
                + SP_8
        })
        .collect();

    let mut start_idx = 0usize;
    let total_all: f32 = crumb_widths.iter().sum::<f32>()
        + if crumbs.len() > 1 {
            (crumbs.len() - 1) as f32 * (sep_w + SP_4 * 2.0)
        } else {
            0.0
        };
    if total_all > crumbs_max_w && crumbs.len() > 1 {
        let mut used = ellipsis_w + SP_8 + sep_w + SP_4;
        let mut keep_from = crumbs.len();
        for i in (0..crumbs.len()).rev() {
            let need = crumb_widths[i]
                + if keep_from < crumbs.len() {
                    sep_w + SP_4 * 2.0
                } else {
                    0.0
                };
            if used + need <= crumbs_max_w || keep_from == crumbs.len() {
                used += need;
                keep_from = i;
            } else {
                break;
            }
        }
        start_idx = keep_from;
    }

    ui.horizontal(|ui| {
        ui.set_height(bar_rect.height());
        ui.spacing_mut().item_spacing.x = SP_4;

        ui.allocate_ui_with_layout(
            Vec2::new(crumbs_max_w, bar_rect.height()),
            egui::Layout::left_to_right(Align::Center),
            |ui| {
                ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                ui.spacing_mut().item_spacing.x = SP_4;

                if start_idx > 0 {
                    let full_prefix: String = crumbs[..start_idx]
                        .iter()
                        .map(|(l, _)| l.as_str())
                        .collect::<Vec<_>>()
                        .join(" › ");
                    ui.label(RichText::new("…").font(Theme::mono(FS_11)).color(t.muted))
                        .on_hover_text(full_prefix);
                    ui.label(
                        RichText::new("›")
                            .font(Theme::ui_font(FS_12))
                            .color(t.muted),
                    );
                }

                for (i, (label, target)) in crumbs.iter().enumerate().skip(start_idx) {
                    if i > start_idx {
                        ui.label(
                            RichText::new("›")
                                .font(Theme::ui_font(FS_12))
                                .color(t.muted),
                        );
                    }
                    let is_last = i + 1 == crumbs.len();
                    let text_color = if is_last { t.text } else { t.muted };
                    let rem_w = ui.available_width().max(24.0);
                    let galley =
                        ui.painter()
                            .layout_no_wrap(label.clone(), font.clone(), text_color);
                    let desired_w = (galley.size().x + SP_8).min(rem_w);
                    let (rect, resp) =
                        ui.allocate_exact_size(Vec2::new(desired_w, 22.0), Sense::click());
                    if resp.hovered() {
                        ui.painter()
                            .rect_filled(rect, Rounding::same(6.0), t.hover_bg);
                    }
                    if resp.has_focus() {
                        icons::paint_focus_ring(ui.painter(), rect, 6.0, t.blue);
                    }
                    let text_rect = rect.shrink2(Vec2::new(SP_4, 0.0));
                    let truncated = if galley.size().x + SP_8 > rem_w {
                        let max_chars = ((text_rect.width() / 6.7).floor() as usize).max(6);
                        crate::gui::views_browser::truncate_middle(label, max_chars)
                    } else {
                        label.clone()
                    };
                    ui.painter().with_clip_rect(text_rect).text(
                        egui::pos2(text_rect.left(), text_rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        &truncated,
                        font.clone(),
                        text_color,
                    );
                    let resp = resp.on_hover_cursor(CursorIcon::PointingHand);
                    let resp = if galley.size().x + SP_8 > rem_w {
                        resp.on_hover_text(label)
                    } else {
                        resp
                    };
                    if resp.clicked() {
                        clicked = Some(target.clone());
                    }
                }
            },
        );

        if !meta_right.is_empty() {
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(meta_right)
                            .font(Theme::mono(FS_11))
                            .color(t.muted),
                    )
                    .truncate(true),
                );
            });
        }
    });
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_cell_metadata_and_reclaim_states() {
        // Non-reclaimable archive: completed cells are ReadKept, never Reclaimed.
        assert_eq!(
            classify_cell(0, 100, 100, 1000, 900, &[], None, false, false, true),
            CellState::ReadKept
        );
        // Active & paused cells take priority over unread/reclaimed payloads.
        assert_eq!(
            classify_cell(
                100,
                200,
                100,
                1000,
                900,
                &[],
                Some((150, 180)),
                false,
                false,
                false
            ),
            CellState::Active
        );
        assert_eq!(
            classify_cell(
                100,
                200,
                100,
                1000,
                900,
                &[],
                Some((150, 180)),
                false,
                true,
                false
            ),
            CellState::PausedAt
        );
        // Reclaimed & partially reclaimed cells.
        assert_eq!(
            classify_cell(0, 100, 100, 1000, 900, &[(0, 95)], None, true, false, false),
            CellState::Reclaimed
        );
        assert_eq!(
            classify_cell(0, 100, 100, 1000, 900, &[(0, 25)], None, true, false, false),
            CellState::PartialReclaimed
        );
        // Trailing archive metadata (ZIP CD or RAR QO/RR/end blocks) is always kept.
        assert_eq!(
            classify_cell(850, 950, 100, 1000, 900, &[], None, true, false, false),
            CellState::ZipIndexWithPayload
        );
        assert_eq!(
            classify_cell(900, 1000, 100, 1000, 900, &[], None, true, false, false),
            CellState::ZipIndex
        );
        // RAR without trailing metadata (ceiling == file size) marks cells as payload.
        assert_eq!(
            classify_cell(900, 1000, 100, 1000, 1000, &[], None, false, false, false),
            CellState::Unread
        );
        assert_eq!(
            classify_cell(900, 1000, 100, 1000, 0, &[], None, false, false, false),
            CellState::Unread
        );
    }
}
