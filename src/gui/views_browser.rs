use eframe::egui::{
    self, Align, CursorIcon, Frame, Layout, Margin, RichText, Rounding, ScrollArea, Sense, Stroke,
    Vec2,
};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::archive::{
    detect_archive_format_from_bytes, ArchiveEntryMetadata, ArchiveFormat, ArchiveInspection,
    CompressionMethod,
};
use crate::gui::icons;
use crate::gui::theme::{
    format_bytes_compact, format_bytes_tooltip, format_display_path, Theme, FS_11, FS_12, FS_14,
    LIST_ROW_HEIGHT, RADIUS_BTN, RADIUS_CARD, SP_12, SP_16, SP_4, SP_8,
};
use crate::gui::widgets;
use std::io::Read;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    List,
    Icon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortCol {
    Name,
    Size,
    Packed,
    Codec,
}

#[derive(Debug, Clone)]
pub struct DisplayRow {
    pub path: String,
    pub display_name: String,
    pub depth: usize,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub codec: String,
    pub is_expanded: bool,
}

/// Human-readable archive format badge label (`"ZIP"`, `"Zip64"`, `"RAR4"`, or `"RAR5"`).
pub fn format_badge_label(inspection: &ArchiveInspection) -> &'static str {
    if inspection.is_zip64 && inspection.format == ArchiveFormat::Zip {
        "Zip64"
    } else {
        inspection.format.display_name()
    }
}

/// Returns `true` for secondary multi-volume RAR files like `.part2.rar` or `.part003.rar`.
/// First volumes (`.part1.rar`, `.part01.rar`, `.part001.rar`) return `false`.
pub fn is_secondary_rar_volume(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if let Some(stem) = lower.strip_suffix(".rar") {
        if let Some(idx) = stem.rfind(".part") {
            let num = &stem[idx + 5..];
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                if let Ok(n) = num.parse::<u64>() {
                    return n > 1;
                }
            }
        }
    }
    false
}

/// Returns `true` if `name` should be listed as an openable archive in the filesystem browser.
pub fn is_archive_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        true
    } else if lower.ends_with(".rar") {
        !is_secondary_rar_volume(&lower)
    } else {
        false
    }
}

/// Returns `true` if `name` has a known archive extension accepted for drag-and-drop
/// (including legacy split RAR parts `.r00`..`.r99`).
pub fn is_archive_drop_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".zip") || lower.ends_with(".rar") {
        return true;
    }
    if let Some((_, ext)) = lower.rsplit_once('.') {
        let bytes = ext.as_bytes();
        if bytes.len() == 3
            && bytes[0] == b'r'
            && bytes[1].is_ascii_digit()
            && bytes[2].is_ascii_digit()
        {
            return true;
        }
    }
    false
}

fn detect_kind_label(path: &Path, name: &str) -> &'static str {
    if let Ok(mut file) = fs::File::open(path) {
        let mut head = [0u8; 8];
        if let Ok(n) = file.read(&mut head) {
            if let Some(fmt) = detect_archive_format_from_bytes(&head[..n]) {
                return fmt.display_name();
            }
        }
    }
    if name.to_ascii_lowercase().ends_with(".rar") {
        "RAR"
    } else {
        "ZIP"
    }
}

/// Builds a Finder-style visible row list for the current archive folder & search query.
/// Supports both folder disclosure expansion and double-clicking into a folder.
pub fn build_archive_rows(
    inspection: &ArchiveInspection,
    current_prefix: &str,
    expanded_folders: &HashSet<String>,
    search: &str,
    sort_col: SortCol,
    sort_asc: bool,
) -> Vec<DisplayRow> {
    let query = search.trim().to_ascii_lowercase();
    if !query.is_empty() {
        let mut rows: Vec<DisplayRow> = inspection
            .entries
            .iter()
            .filter(|e| e.name.to_ascii_lowercase().contains(&query))
            .map(|e| DisplayRow {
                path: e.name.clone(),
                display_name: e.name.clone(),
                depth: 0,
                is_dir: e.is_dir,
                size: e.uncompressed_size,
                packed: e.compressed_size,
                codec: if e.is_dir {
                    "Folder".into()
                } else {
                    e.compression_method.as_str().into()
                },
                is_expanded: false,
            })
            .collect();
        sort_rows(&mut rows, sort_col, sort_asc);
        return rows;
    }

    let prefix = if current_prefix.is_empty() || current_prefix.ends_with('/') {
        current_prefix.to_string()
    } else {
        format!("{}/", current_prefix)
    };

    #[derive(Default)]
    struct DirAgg {
        size: u64,
        packed: u64,
        children: usize,
    }

    let mut subdirs: BTreeMap<String, DirAgg> = BTreeMap::new();
    let mut files_here: Vec<&ArchiveEntryMetadata> = Vec::new();

    for entry in &inspection.entries {
        if !entry.name.starts_with(&prefix) {
            continue;
        }
        let rel = &entry.name[prefix.len()..];
        if rel.is_empty() {
            continue;
        }
        if let Some(slash) = rel.find('/') {
            let folder = &rel[..slash];
            let full_folder = format!("{}{}/", prefix, folder);
            let agg = subdirs.entry(full_folder).or_default();
            agg.size = agg.size.saturating_add(entry.uncompressed_size);
            agg.packed = agg.packed.saturating_add(entry.compressed_size);
            agg.children += 1;
        } else if entry.is_dir {
            let full_folder = format!("{}{}/", prefix, rel.trim_end_matches('/'));
            subdirs.entry(full_folder).or_default();
        } else {
            files_here.push(entry);
        }
    }

    let mut out = Vec::new();
    let mut top_items: Vec<DisplayRow> = subdirs
        .iter()
        .map(|(full, agg)| {
            let trimmed = full.trim_end_matches('/');
            let name = trimmed.rsplit('/').next().unwrap_or(trimmed).to_string();
            let is_expanded = expanded_folders.contains(full);
            DisplayRow {
                path: full.clone(),
                display_name: name,
                depth: 0,
                is_dir: true,
                size: agg.size,
                packed: agg.packed,
                codec: format_item_count(agg.children),
                is_expanded,
            }
        })
        .collect();

    for e in files_here {
        let name = e.name[prefix.len()..].to_string();
        top_items.push(DisplayRow {
            path: e.name.clone(),
            display_name: name,
            depth: 0,
            is_dir: false,
            size: e.uncompressed_size,
            packed: e.compressed_size,
            codec: codec_label(e.compression_method).to_string(),
            is_expanded: false,
        });
    }

    sort_rows(&mut top_items, sort_col, sort_asc);

    for item in top_items {
        let is_dir = item.is_dir;
        let is_exp = item.is_expanded;
        let folder_path = item.path.clone();
        out.push(item);
        if is_dir && is_exp {
            append_expanded_children(
                &inspection.entries,
                &folder_path,
                1,
                expanded_folders,
                sort_col,
                sort_asc,
                &mut out,
            );
        }
    }

    out
}

fn append_expanded_children(
    entries: &[ArchiveEntryMetadata],
    folder_prefix: &str,
    depth: usize,
    expanded_folders: &HashSet<String>,
    sort_col: SortCol,
    sort_asc: bool,
    out: &mut Vec<DisplayRow>,
) {
    if depth > 24 {
        return;
    }
    let mut subdirs: BTreeMap<String, (u64, u64, usize)> = BTreeMap::new();
    let mut files: Vec<&ArchiveEntryMetadata> = Vec::new();
    for e in entries {
        if !e.name.starts_with(folder_prefix) {
            continue;
        }
        let rel = &e.name[folder_prefix.len()..];
        if rel.is_empty() {
            continue;
        }
        if let Some(slash) = rel.find('/') {
            let sub = format!("{}{}/", folder_prefix, &rel[..slash]);
            let agg = subdirs.entry(sub).or_insert((0, 0, 0));
            agg.0 = agg.0.saturating_add(e.uncompressed_size);
            agg.1 = agg.1.saturating_add(e.compressed_size);
            agg.2 += 1;
        } else if e.is_dir {
            let sub = format!("{}{}/", folder_prefix, rel.trim_end_matches('/'));
            subdirs.entry(sub).or_insert((0, 0, 0));
        } else {
            files.push(e);
        }
    }

    let mut children: Vec<DisplayRow> = subdirs
        .iter()
        .map(|(full, &(sz, pk, cnt))| {
            let trimmed = full.trim_end_matches('/');
            let name = trimmed.rsplit('/').next().unwrap_or(trimmed).to_string();
            DisplayRow {
                path: full.clone(),
                display_name: name,
                depth,
                is_dir: true,
                size: sz,
                packed: pk,
                codec: format_item_count(cnt),
                is_expanded: expanded_folders.contains(full),
            }
        })
        .collect();
    for e in files {
        let name = e.name[folder_prefix.len()..].to_string();
        children.push(DisplayRow {
            path: e.name.clone(),
            display_name: name,
            depth,
            is_dir: false,
            size: e.uncompressed_size,
            packed: e.compressed_size,
            codec: codec_label(e.compression_method).to_string(),
            is_expanded: false,
        });
    }
    sort_rows(&mut children, sort_col, sort_asc);
    for child in children {
        let is_dir = child.is_dir;
        let is_exp = child.is_expanded;
        let sub_path = child.path.clone();
        out.push(child);
        if is_dir && is_exp {
            append_expanded_children(
                entries,
                &sub_path,
                depth + 1,
                expanded_folders,
                sort_col,
                sort_asc,
                out,
            );
        }
    }
}

fn format_item_count(n: usize) -> String {
    if n == 1 {
        "1 item".to_string()
    } else {
        format!("{} items", n)
    }
}

fn codec_label(m: CompressionMethod) -> &'static str {
    m.as_str()
}

fn sort_rows(rows: &mut [DisplayRow], col: SortCol, asc: bool) {
    rows.sort_by(|a, b| {
        let ord = match col {
            SortCol::Name => a
                .display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase()),
            SortCol::Size => a.size.cmp(&b.size),
            SortCol::Packed => a.packed.cmp(&b.packed),
            SortCol::Codec => a.codec.cmp(&b.codec),
        };
        let ord = if asc { ord } else { ord.reverse() };
        if col == SortCol::Name {
            b.is_dir.cmp(&a.is_dir).then(ord)
        } else {
            ord
        }
    });
}

pub struct BrowserAction {
    pub toggle_expand: Option<String>,
    pub open_folder: Option<String>,
    pub select_path: Option<String>,
    pub sort_click: Option<SortCol>,
}

/// Renders the virtualized list view with seamless 36px striped rows and live-computed column widths.
pub fn render_archive_list_view(
    ui: &mut egui::Ui,
    t: &Theme,
    rows: &[DisplayRow],
    selected_path: Option<&str>,
    sort_col: SortCol,
    sort_asc: bool,
    search_query: &str,
) -> BrowserAction {
    let mut act = BrowserAction {
        toggle_expand: None,
        open_folder: None,
        select_path: None,
        sort_click: None,
    };

    if rows.is_empty() {
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD))
            .inner_margin(Margin::same(SP_16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let msg = if search_query.trim().is_empty() {
                    "This folder is empty.".to_string()
                } else {
                    format!("No entries match \"{}\".", search_query.trim())
                };
                ui.label(
                    RichText::new(msg)
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        return act;
    }

    let avail_outer_w = ui.available_width().max(240.0);
    let avail_outer_h = ui.available_height().max(120.0);
    let card_rect =
        egui::Rect::from_min_size(ui.cursor().min, Vec2::new(avail_outer_w, avail_outer_h));
    let (_, _) = ui.allocate_exact_size(card_rect.size(), Sense::hover());
    ui.painter().rect(
        card_rect,
        Rounding::same(RADIUS_CARD),
        t.surface,
        Stroke::new(1.0_f32, t.line),
    );

    let inner_rect = card_rect.shrink2(Vec2::new(1.0, SP_4));
    let table_clip = inner_rect.intersect(ui.clip_rect());
    let inner_w = inner_rect.width().max(200.0);
    let header_h = 32.0_f32;

    let show_packed = inner_w >= 500.0;
    let show_codec = inner_w >= 390.0;
    let size_w = if show_packed { 88.0 } else { 80.0 };
    let packed_w = if show_packed { 88.0 } else { 0.0 };
    let codec_w = if show_codec {
        if show_packed {
            92.0
        } else {
            78.0
        }
    } else {
        0.0
    };
    let name_w = (inner_w - size_w - packed_w - codec_w).max(100.0);

    // Exact column X spans recomputed fresh every frame (zero stale cache on resize!)
    let x_name = inner_rect.left();
    let x_size = x_name + name_w;
    let x_packed = x_size + size_w;
    let x_codec = x_packed + packed_w;
    let x_end = inner_rect.right();

    let header_rect = egui::Rect::from_min_max(
        inner_rect.min,
        egui::pos2(x_end, inner_rect.top() + header_h),
    );
    ui.allocate_ui_at_rect(header_rect, |ui| {
        ui.set_clip_rect(header_rect.intersect(table_clip));

        let name_h =
            egui::Rect::from_min_max(header_rect.min, egui::pos2(x_size, header_rect.bottom()));
        ui.allocate_ui_at_rect(name_h, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                ui.add_space(SP_12);
                if header_sort_btn(ui, t, "NAME", SortCol::Name, sort_col, sort_asc, false) {
                    act.sort_click = Some(SortCol::Name);
                }
            });
        });

        let size_h = egui::Rect::from_min_max(
            egui::pos2(x_size, header_rect.top()),
            egui::pos2(x_packed, header_rect.bottom()),
        );
        ui.allocate_ui_at_rect(size_h, |ui| {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(if show_packed || show_codec {
                    SP_8
                } else {
                    SP_12
                });
                if header_sort_btn(ui, t, "SIZE", SortCol::Size, sort_col, sort_asc, true) {
                    act.sort_click = Some(SortCol::Size);
                }
            });
        });

        if show_packed {
            let packed_h = egui::Rect::from_min_max(
                egui::pos2(x_packed, header_rect.top()),
                egui::pos2(x_codec, header_rect.bottom()),
            );
            ui.allocate_ui_at_rect(packed_h, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_space(SP_8);
                    if header_sort_btn(ui, t, "PACKED", SortCol::Packed, sort_col, sort_asc, true) {
                        act.sort_click = Some(SortCol::Packed);
                    }
                });
            });
        }

        if show_codec {
            let codec_h = egui::Rect::from_min_max(
                egui::pos2(x_codec, header_rect.top()),
                egui::pos2(x_end, header_rect.bottom()),
            );
            ui.allocate_ui_at_rect(codec_h, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_space(SP_12);
                    if header_sort_btn(ui, t, "CODEC", SortCol::Codec, sort_col, sort_asc, true) {
                        act.sort_click = Some(SortCol::Codec);
                    }
                });
            });
        }

        ui.painter().hline(
            inner_rect.x_range(),
            header_rect.bottom() - 0.5,
            Stroke::new(1.0_f32, t.line),
        );
    });

    let body_rect = egui::Rect::from_min_max(
        egui::pos2(inner_rect.left(), header_rect.bottom()),
        egui::pos2(x_end, inner_rect.bottom()),
    );
    ui.allocate_ui_at_rect(body_rect, |ui| {
        ui.set_clip_rect(body_rect.intersect(table_clip));
        ScrollArea::vertical()
            .id_source("archive_rows_scroll")
            .auto_shrink([false, false])
            .show_rows(ui, LIST_ROW_HEIGHT, rows.len(), |ui, row_range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for idx in row_range {
                    let item = &rows[idx];
                    let (row_rect, row_resp) =
                        ui.allocate_exact_size(Vec2::new(inner_w, LIST_ROW_HEIGHT), Sense::click());
                    let is_selected = selected_path == Some(item.path.as_str());
                    let is_hovered = !is_selected && row_resp.hovered();
                    let row_bg = if is_selected {
                        t.blue
                    } else if is_hovered {
                        t.hover_bg
                    } else if idx % 2 == 1 {
                        t.stripe
                    } else {
                        t.surface
                    };
                    let fg = if is_selected { t.on_blue } else { t.text };
                    let fg_muted = if is_selected { t.on_blue } else { t.muted };
                    let row_tip = if item.is_dir {
                        format!(
                            "{}\nSize: {}\nPacked: {}\n{}",
                            item.path,
                            format_bytes_tooltip(item.size),
                            format_bytes_tooltip(item.packed),
                            item.codec
                        )
                    } else {
                        format!(
                            "{}\nSize: {}\nPacked: {}\nCodec: {}",
                            item.path,
                            format_bytes_tooltip(item.size),
                            format_bytes_tooltip(item.packed),
                            item.codec
                        )
                    };

                    // Seamless full-row background
                    ui.painter().rect_filled(row_rect, Rounding::ZERO, row_bg);

                    // Disclosure triangle slot (clamped so deep nesting never bleeds into SIZE)
                    let max_indent =
                        ((x_size - row_rect.left() - 80.0).max(0.0) / SP_16).floor() as usize;
                    let visual_depth = item.depth.min(max_indent);
                    let tri_x = row_rect.left() + SP_12 + visual_depth as f32 * SP_16;
                    let tri_rect = egui::Rect::from_min_size(
                        egui::pos2(tri_x, row_rect.center().y - 8.0),
                        Vec2::splat(16.0),
                    );
                    let name_clip = egui::Rect::from_min_max(
                        row_rect.min,
                        egui::pos2((x_size - SP_8).max(row_rect.left()), row_rect.bottom()),
                    )
                    .intersect(table_clip);
                    let mut tri_clicked = false;
                    if item.is_dir {
                        let tri_resp = ui
                            .interact(tri_rect, egui::Id::new(("row_tri", idx)), Sense::click())
                            .on_hover_cursor(CursorIcon::PointingHand);
                        icons::paint_disclosure_triangle(
                            &ui.painter().with_clip_rect(name_clip),
                            tri_rect.center(),
                            9.0,
                            item.is_expanded,
                            fg_muted,
                        );
                        tri_clicked = tri_resp.clicked();
                    }

                    // Icon + truncated display name
                    let icon_rect = egui::Rect::from_min_size(
                        egui::pos2(tri_rect.right() + 2.0, row_rect.center().y - 8.0),
                        Vec2::splat(16.0),
                    );
                    if item.is_dir {
                        icons::paint_folder_icon(
                            &ui.painter().with_clip_rect(name_clip),
                            icon_rect.center(),
                            14.0,
                            if is_selected { t.on_blue } else { t.blue },
                            true,
                        );
                    } else {
                        icons::paint_file_icon(
                            &ui.painter().with_clip_rect(name_clip),
                            icon_rect.center(),
                            13.0,
                            fg_muted,
                        );
                    }
                    let name_text_rect = egui::Rect::from_min_max(
                        egui::pos2(icon_rect.right() + SP_8, row_rect.top()),
                        egui::pos2(
                            (x_size - SP_8).max(icon_rect.right() + SP_8),
                            row_rect.bottom(),
                        ),
                    );
                    if name_text_rect.width() > 8.0 {
                        ui.allocate_ui_at_rect(name_text_rect, |ui| {
                            ui.set_clip_rect(name_text_rect.intersect(table_clip));
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&item.display_name)
                                            .font(Theme::ui_medium(FS_12))
                                            .color(fg),
                                    )
                                    .truncate(true),
                                );
                            });
                        });
                    }

                    // SIZE column
                    let size_pad = if show_packed || show_codec {
                        SP_8
                    } else {
                        SP_12
                    };
                    let size_rect = egui::Rect::from_min_max(
                        egui::pos2(x_size + 4.0, row_rect.top()),
                        egui::pos2(x_packed - size_pad, row_rect.bottom()),
                    );
                    ui.painter()
                        .with_clip_rect(size_rect.intersect(table_clip))
                        .text(
                            egui::pos2(size_rect.right(), row_rect.center().y),
                            egui::Align2::RIGHT_CENTER,
                            format_bytes_compact(item.size),
                            Theme::mono(FS_12),
                            fg,
                        );

                    // PACKED column
                    if show_packed {
                        let packed_rect = egui::Rect::from_min_max(
                            egui::pos2(x_packed + 4.0, row_rect.top()),
                            egui::pos2(x_codec - SP_8, row_rect.bottom()),
                        );
                        ui.painter()
                            .with_clip_rect(packed_rect.intersect(table_clip))
                            .text(
                                egui::pos2(packed_rect.right(), row_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                format_bytes_compact(item.packed),
                                Theme::mono(FS_12),
                                fg_muted,
                            );
                    }

                    // CODEC column
                    if show_codec {
                        let codec_rect = egui::Rect::from_min_max(
                            egui::pos2(x_codec + 4.0, row_rect.top()),
                            egui::pos2(x_end - SP_12, row_rect.bottom()),
                        );
                        ui.painter()
                            .with_clip_rect(codec_rect.intersect(table_clip))
                            .text(
                                egui::pos2(codec_rect.right(), row_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                &item.codec,
                                Theme::mono(FS_11),
                                fg_muted,
                            );
                    }

                    let row_resp = row_resp
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text(row_tip);
                    if tri_clicked {
                        act.toggle_expand = Some(item.path.clone());
                    } else if row_resp.double_clicked() && item.is_dir {
                        act.open_folder = Some(item.path.clone());
                    } else if row_resp.clicked() {
                        act.select_path = Some(item.path.clone());
                    }
                }
            });
    });

    act
}

fn header_sort_btn(
    ui: &mut egui::Ui,
    t: &Theme,
    label: &str,
    col: SortCol,
    current: SortCol,
    asc: bool,
    right_aligned: bool,
) -> bool {
    let active = col == current;
    let color = if active { t.text } else { t.muted };
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = SP_4;
        if right_aligned && active {
            let (ar, r) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::click());
            icons::paint_sort_triangle(ui.painter(), ar.center(), 8.0, asc, color);
            clicked |= r.on_hover_cursor(CursorIcon::PointingHand).clicked();
        }
        let resp = ui
            .add(
                egui::Label::new(
                    RichText::new(label)
                        .font(Theme::ui_semibold(FS_11))
                        .color(color),
                )
                .sense(Sense::click()),
            )
            .on_hover_cursor(CursorIcon::PointingHand);
        clicked |= resp.clicked();
        if !right_aligned && active {
            let (ar, r) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::click());
            icons::paint_sort_triangle(ui.painter(), ar.center(), 8.0, asc, color);
            clicked |= r.on_hover_cursor(CursorIcon::PointingHand).clicked();
        }
    });
    clicked
}

/// Renders the Finder-style icon grid view for archive contents.
pub fn render_archive_icon_view(
    ui: &mut egui::Ui,
    t: &Theme,
    rows: &[DisplayRow],
    selected_path: Option<&str>,
    search_query: &str,
) -> BrowserAction {
    let mut act = BrowserAction {
        toggle_expand: None,
        open_folder: None,
        select_path: None,
        sort_click: None,
    };

    if rows.is_empty() {
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD))
            .inner_margin(Margin::same(SP_16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let msg = if search_query.trim().is_empty() {
                    "This folder is empty.".to_string()
                } else {
                    format!("No entries match \"{}\".", search_query.trim())
                };
                ui.label(
                    RichText::new(msg)
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        return act;
    }

    let tile_w = 136.0_f32;
    let tile_h = 104.0_f32;
    let cols = ((ui.available_width() + SP_12) / (tile_w + SP_12))
        .floor()
        .max(2.0) as usize;

    egui::ScrollArea::vertical()
        .id_source("archive_icon_scroll")
        .show(ui, |ui| {
            for chunk in rows.chunks(cols) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = SP_12;
                    for item in chunk {
                        let is_sel = selected_path == Some(item.path.as_str());
                        let (rect, resp) =
                            ui.allocate_exact_size(Vec2::new(tile_w, tile_h), Sense::click());
                        let bg = if is_sel {
                            t.blue
                        } else if resp.hovered() {
                            t.hover_bg
                        } else {
                            t.surface
                        };
                        let fg = if is_sel { t.on_blue } else { t.text };
                        let muted = if is_sel { t.on_blue } else { t.muted };
                        let border = if is_sel {
                            Stroke::NONE
                        } else {
                            Stroke::new(1.0_f32, t.line)
                        };
                        ui.painter()
                            .rect(rect, Rounding::same(RADIUS_CARD), bg, border);
                        if resp.has_focus() {
                            icons::paint_focus_ring(ui.painter(), rect, RADIUS_CARD, t.blue);
                        }

                        let icon_center = egui::pos2(rect.center().x, rect.top() + 34.0);
                        if item.is_dir {
                            icons::paint_folder_icon(
                                ui.painter(),
                                icon_center,
                                36.0,
                                if is_sel { t.on_blue } else { t.blue },
                                true,
                            );
                        } else {
                            icons::paint_file_icon(ui.painter(), icon_center, 32.0, fg);
                        }

                        let name_trunc = truncate_middle(&item.display_name, 16);
                        let tile_clip = rect.shrink2(Vec2::new(SP_8, 0.0));
                        ui.painter().with_clip_rect(tile_clip).text(
                            egui::pos2(rect.center().x, rect.top() + 68.0),
                            egui::Align2::CENTER_CENTER,
                            &name_trunc,
                            Theme::ui_medium(FS_12),
                            fg,
                        );
                        ui.painter().with_clip_rect(tile_clip).text(
                            egui::pos2(rect.center().x, rect.top() + 86.0),
                            egui::Align2::CENTER_CENTER,
                            format_bytes_compact(item.size),
                            Theme::mono(FS_11),
                            muted,
                        );

                        if resp.clicked() {
                            act.select_path = Some(item.path.clone());
                        }
                        if resp.double_clicked() && item.is_dir {
                            act.open_folder = Some(item.path.clone());
                        }
                        resp.on_hover_cursor(CursorIcon::PointingHand)
                            .on_hover_text(format!(
                                "{}\n{} ({})",
                                item.path,
                                format_bytes_tooltip(item.size),
                                item.codec
                            ));
                    }
                });
                ui.add_space(SP_12);
            }
        });

    act
}

/// Real filesystem directory item for Downloads / Drive locations.
#[derive(Debug, Clone)]
pub struct FsBrowserItem {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub is_archive: bool,
    pub kind_label: &'static str,
    pub size: u64,
}

pub fn list_directory_items(dir: &Path, search: &str) -> Vec<FsBrowserItem> {
    let q = search.trim().to_ascii_lowercase();
    let mut items = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return items;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        if !q.is_empty() && !name.to_ascii_lowercase().contains(&q) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let is_dir = meta.is_dir();
        let is_archive = !is_dir && is_archive_filename(&name);
        if is_dir || is_archive {
            let kind_label = if is_dir {
                "Folder"
            } else {
                detect_kind_label(&p, &name)
            };
            items.push(FsBrowserItem {
                path: p,
                name,
                is_dir,
                is_archive,
                kind_label,
                size: if is_dir { 0 } else { meta.len() },
            });
        }
    }
    items.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });
    items
}

pub struct FsBrowserAction {
    pub open_dir: Option<PathBuf>,
    pub open_archive: Option<PathBuf>,
    pub browse_dialog: bool,
    pub quick_check_dialog: bool,
    pub quick_check_path: Option<PathBuf>,
}

pub fn render_fs_browser(
    ui: &mut egui::Ui,
    t: &Theme,
    current_dir: &Path,
    items: &[FsBrowserItem],
    recent_archives: &[PathBuf],
    selected_fs_path: &mut Option<PathBuf>,
) -> FsBrowserAction {
    let mut act = FsBrowserAction {
        open_dir: None,
        open_archive: None,
        browse_dialog: false,
        quick_check_dialog: false,
        quick_check_path: None,
    };

    let banner_outer_w = ui.available_width().max(240.0);
    let banner_inner_w = (banner_outer_w - SP_16 * 2.0).max(160.0);
    let wide_banner = banner_outer_w >= 580.0;
    Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, t.line))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_16, SP_12))
        .show(ui, |ui| {
            ui.set_width(banner_inner_w);
            let draw_buttons = |ui: &mut egui::Ui, act: &mut FsBrowserAction| {
                if widgets::accent_button(
                    ui,
                    t,
                    "Open Archive…",
                    FS_12,
                    t.green,
                    t.on_green,
                    None,
                    Vec2::new(124.0, 32.0),
                    true,
                )
                .clicked()
                {
                    act.browse_dialog = true;
                }
                ui.add_space(SP_8);
                if widgets::compact_button(ui, t, "Quick Check…", Vec2::new(112.0, 32.0), true)
                    .on_hover_text("Fast read-only check if a ZIP or RAR fits on disk")
                    .clicked()
                {
                    act.quick_check_dialog = true;
                }
            };

            let dir_display = format_display_path(current_dir);
            if wide_banner {
                let inner_w = ui.available_width();
                let btn_reserve = 256.0_f32;
                let left_w = (inner_w - btn_reserve).max(160.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui(Vec2::new(left_w, 38.0), |ui| {
                        ui.vertical(|ui| {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(
                                        "Drop a ZIP or RAR archive onto this window or select one below",
                                    )
                                    .font(Theme::ui_semibold(FS_14))
                                    .color(t.text),
                                )
                                .truncate(true),
                            );
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&dir_display)
                                        .font(Theme::mono(FS_11))
                                        .color(t.muted),
                                )
                                .truncate(true),
                            )
                            .on_hover_text(&dir_display);
                        });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        draw_buttons(ui, &mut act);
                    });
                });
            } else {
                ui.add(
                    egui::Label::new(
                        RichText::new(
                            "Drop a ZIP or RAR archive onto this window or select one below",
                        )
                        .font(Theme::ui_semibold(FS_14))
                        .color(t.text),
                    )
                    .wrap(true),
                );
                ui.add(
                    egui::Label::new(
                        RichText::new(&dir_display)
                            .font(Theme::mono(FS_11))
                            .color(t.muted),
                    )
                    .truncate(true),
                )
                .on_hover_text(&dir_display);
                ui.add_space(SP_8);
                ui.horizontal(|ui| {
                    draw_buttons(ui, &mut act);
                });
            }
        });

    ui.add_space(SP_12);

    if items.is_empty() && !recent_archives.is_empty() {
        ui.label(
            RichText::new("RECENT ARCHIVES")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_4);
        let row_w = ui.available_width();
        for p in recent_archives {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| p.display().to_string());
            let (rect, resp) =
                ui.allocate_exact_size(Vec2::new(row_w, LIST_ROW_HEIGHT), Sense::click());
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
                act.open_archive = Some(p.clone());
            }
            ui.add_space(SP_4);
        }
        return act;
    }

    if items.is_empty() {
        Frame::none()
            .fill(t.surface)
            .stroke(Stroke::new(1.0_f32, t.line))
            .rounding(Rounding::same(RADIUS_CARD))
            .inner_margin(Margin::same(SP_16))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("No folders, .zip, or .rar archives found in this location.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        return act;
    }

    let avail_outer_w = ui.available_width().max(240.0);
    let avail_outer_h = ui.available_height().max(120.0);
    let card_rect =
        egui::Rect::from_min_size(ui.cursor().min, Vec2::new(avail_outer_w, avail_outer_h));
    let (_, _) = ui.allocate_exact_size(card_rect.size(), Sense::hover());
    ui.painter().rect(
        card_rect,
        Rounding::same(RADIUS_CARD),
        t.surface,
        Stroke::new(1.0_f32, t.line),
    );

    let inner_rect = card_rect.shrink2(Vec2::new(1.0, SP_4));
    let table_clip = inner_rect.intersect(ui.clip_rect());
    let inner_w = inner_rect.width().max(200.0);
    let header_h = 30.0_f32;
    let show_size = inner_w >= 430.0;
    let size_w = if show_size { 96.0 } else { 0.0 };
    let kind_w = 126.0;
    let name_w = (inner_w - size_w - kind_w).max(100.0);

    let x_name = inner_rect.left();
    let x_size = x_name + name_w;
    let x_kind = x_size + size_w;
    let x_end = inner_rect.right();

    let header_rect = egui::Rect::from_min_max(
        inner_rect.min,
        egui::pos2(x_end, inner_rect.top() + header_h),
    );
    ui.allocate_ui_at_rect(header_rect, |ui| {
        ui.set_clip_rect(header_rect.intersect(table_clip));
        ui.painter().text(
            egui::pos2(x_name + SP_12, header_rect.center().y),
            egui::Align2::LEFT_CENTER,
            "NAME",
            Theme::ui_semibold(FS_11),
            t.muted,
        );
        if show_size {
            ui.painter().text(
                egui::pos2(x_kind - SP_8, header_rect.center().y),
                egui::Align2::RIGHT_CENTER,
                "SIZE",
                Theme::ui_semibold(FS_11),
                t.muted,
            );
        }
        ui.painter().text(
            egui::pos2(x_end - SP_12, header_rect.center().y),
            egui::Align2::RIGHT_CENTER,
            "KIND",
            Theme::ui_semibold(FS_11),
            t.muted,
        );
        ui.painter().hline(
            inner_rect.x_range(),
            header_rect.bottom() - 0.5,
            Stroke::new(1.0_f32, t.line),
        );
    });

    let body_rect = egui::Rect::from_min_max(
        egui::pos2(inner_rect.left(), header_rect.bottom()),
        egui::pos2(x_end, inner_rect.bottom()),
    );
    ui.allocate_ui_at_rect(body_rect, |ui| {
        ui.set_clip_rect(body_rect.intersect(table_clip));
        ScrollArea::vertical()
            .id_source("fs_rows_scroll")
            .auto_shrink([false, false])
            .show_rows(ui, LIST_ROW_HEIGHT, items.len(), |ui, row_range| {
                ui.spacing_mut().item_spacing.y = 0.0;
                for idx in row_range {
                    let item = &items[idx];
                    let (row_rect, row_resp) =
                        ui.allocate_exact_size(Vec2::new(inner_w, LIST_ROW_HEIGHT), Sense::click());
                    let is_sel = selected_fs_path.as_ref() == Some(&item.path);
                    let is_hovered = !is_sel && row_resp.hovered();
                    let bg = if is_sel {
                        t.blue
                    } else if is_hovered {
                        t.hover_bg
                    } else if idx % 2 == 1 {
                        t.stripe
                    } else {
                        t.surface
                    };
                    let fg = if is_sel { t.on_blue } else { t.text };
                    let muted = if is_sel { t.on_blue } else { t.muted };
                    let item_path_display = format_display_path(&item.path);
                    let item_tip = if item.is_dir {
                        item_path_display
                    } else {
                        format!(
                            "{}\nSize: {}\nType: {}",
                            item_path_display,
                            format_bytes_tooltip(item.size),
                            item.kind_label
                        )
                    };

                    ui.painter().rect_filled(row_rect, Rounding::ZERO, bg);

                    let icon_rect = egui::Rect::from_min_size(
                        egui::pos2(x_name + SP_12, row_rect.center().y - 8.0),
                        Vec2::splat(16.0),
                    );
                    if item.is_dir {
                        icons::paint_folder_icon(
                            ui.painter(),
                            icon_rect.center(),
                            14.0,
                            if is_sel { t.on_blue } else { t.blue },
                            true,
                        );
                    } else {
                        icons::paint_archive_icon(
                            ui.painter(),
                            icon_rect.center(),
                            14.0,
                            if is_sel { t.on_blue } else { t.green },
                        );
                    }

                    let name_text_rect = egui::Rect::from_min_max(
                        egui::pos2(icon_rect.right() + SP_8, row_rect.top()),
                        egui::pos2(
                            (x_size - SP_8).max(icon_rect.right() + SP_8),
                            row_rect.bottom(),
                        ),
                    );
                    if name_text_rect.width() > 8.0 {
                        ui.allocate_ui_at_rect(name_text_rect, |ui| {
                            ui.set_clip_rect(name_text_rect.intersect(table_clip));
                            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&item.name)
                                            .font(Theme::ui_medium(FS_12))
                                            .color(fg),
                                    )
                                    .truncate(true),
                                );
                            });
                        });
                    }

                    if show_size {
                        let size_rect = egui::Rect::from_min_max(
                            egui::pos2(x_size + 4.0, row_rect.top()),
                            egui::pos2(x_kind - SP_8, row_rect.bottom()),
                        );
                        ui.painter()
                            .with_clip_rect(size_rect.intersect(table_clip))
                            .text(
                                egui::pos2(size_rect.right(), row_rect.center().y),
                                egui::Align2::RIGHT_CENTER,
                                if item.is_dir {
                                    "—".to_string()
                                } else {
                                    format_bytes_compact(item.size)
                                },
                                Theme::mono(FS_12),
                                muted,
                            );
                    }

                    // KIND column (+ Check button for archives)
                    let mut check_clicked = false;
                    let kind_rect = egui::Rect::from_min_max(
                        egui::pos2(x_kind, row_rect.top()),
                        egui::pos2(x_end, row_rect.bottom()),
                    );
                    ui.allocate_ui_at_rect(kind_rect, |ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_12);
                            if !item.is_dir {
                                if widgets::accent_button(
                                    ui,
                                    t,
                                    "Check",
                                    FS_11,
                                    if is_sel { t.surface } else { t.raised },
                                    t.text,
                                    Some(if is_sel { t.on_blue } else { t.line }),
                                    Vec2::new(50.0, 22.0),
                                    true,
                                )
                                .on_hover_text("Quick check if this archive fits on disk")
                                .clicked()
                                {
                                    check_clicked = true;
                                }
                                ui.add_space(SP_8);
                            }
                            ui.label(
                                RichText::new(item.kind_label)
                                    .font(Theme::mono(FS_11))
                                    .color(muted),
                            );
                        });
                    });

                    let row_resp = row_resp
                        .on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text(item_tip);
                    if check_clicked {
                        act.quick_check_path = Some(item.path.clone());
                    } else if row_resp.double_clicked() {
                        if item.is_dir {
                            act.open_dir = Some(item.path.clone());
                        } else if item.is_archive {
                            act.open_archive = Some(item.path.clone());
                        }
                    } else if row_resp.clicked() {
                        *selected_fs_path = Some(item.path.clone());
                    }
                }
            });
    });

    act
}

pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars || max_chars < 6 {
        return s.to_string();
    }
    let head = max_chars / 2 - 1;
    let tail = max_chars - head - 1;
    let mut out = String::new();
    out.extend(&chars[..head]);
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::EntryState;

    fn make_entry(
        index: usize,
        name: &str,
        is_dir: bool,
        uncompressed_size: u64,
        compressed_size: u64,
        compression_method: CompressionMethod,
    ) -> ArchiveEntryMetadata {
        ArchiveEntryMetadata {
            index,
            name: name.to_string(),
            compressed_size,
            uncompressed_size,
            compression_method,
            crc32: 0,
            local_header_offset: 0,
            data_offset: 0,
            is_dir,
            is_symlink: false,
            external_attributes: 0,
            general_purpose_flags: 0,
            state: EntryState::Pending,
            is_encrypted: false,
            has_crc32: true,
            is_solid_continuation: false,
            is_split: false,
            unix_mode: None,
            reclaimable: false,
            symlink_target: None,
            blake2sp: None,
            header_end_offset: None,
            reclaim_ceiling_offset: None,
        }
    }

    fn make_inspection(
        format: ArchiveFormat,
        is_zip64: bool,
        is_solid: bool,
        reclaim_supported: bool,
        entries: Vec<ArchiveEntryMetadata>,
    ) -> ArchiveInspection {
        let total_uncompressed_size = entries.iter().map(|e| e.uncompressed_size).sum();
        let total_compressed_size = entries.iter().map(|e| e.compressed_size).sum();
        ArchiveInspection {
            path: PathBuf::from("test.rar"),
            file_size: total_compressed_size + 128,
            identity: "id".to_string(),
            total_entries: entries.len(),
            total_uncompressed_size,
            total_compressed_size,
            central_directory_offset: total_compressed_size + 64,
            central_directory_size: 64,
            is_zip64,
            has_overlapping_entries: false,
            entries,
            format,
            is_solid,
            is_multi_volume: false,
            has_encrypted_headers: false,
            reclaim_supported,
            stream_reclaim_supported: false,
            reclaim_blocked_reason: if reclaim_supported {
                None
            } else {
                Some("Solid RAR archives cannot be reclaimed in place.".to_string())
            },
            volumes: vec![PathBuf::from("test.rar")],
            reclaim_ceiling_offset: Some(total_compressed_size + 64),
        }
    }

    #[test]
    fn test_archive_filename_and_drop_filters() {
        assert!(is_archive_filename("data.zip"));
        assert!(is_archive_filename("DATA.ZIP"));
        assert!(is_archive_filename("backup.rar"));
        assert!(is_archive_filename("BACKUP.RAR"));
        assert!(is_archive_filename("split.part1.rar"));
        assert!(is_archive_filename("split.part01.rar"));
        assert!(is_archive_filename("split.part001.rar"));
        assert!(!is_archive_filename("split.part2.rar"));
        assert!(!is_archive_filename("split.part02.rar"));
        assert!(!is_archive_filename("split.part003.rar"));
        assert!(!is_archive_filename("split.r00"));
        assert!(!is_archive_filename("notes.txt"));
        assert!(!is_archive_filename("archive.tar.gz"));

        assert!(is_secondary_rar_volume("movie.part2.rar"));
        assert!(is_secondary_rar_volume("movie.PART10.RAR"));
        assert!(!is_secondary_rar_volume("movie.part1.rar"));
        assert!(!is_secondary_rar_volume("movie.part.rar"));
        assert!(!is_secondary_rar_volume("movie.rar"));

        assert!(is_archive_drop_extension("a.zip"));
        assert!(is_archive_drop_extension("a.rar"));
        assert!(is_archive_drop_extension("a.r00"));
        assert!(is_archive_drop_extension("a.R99"));
        assert!(!is_archive_drop_extension("r00"));
        assert!(!is_archive_drop_extension("a.r0"));
        assert!(!is_archive_drop_extension("a.txt"));
    }

    #[test]
    fn test_format_badge_label() {
        let zip = make_inspection(ArchiveFormat::Zip, false, false, true, vec![]);
        let zip64 = make_inspection(ArchiveFormat::Zip, true, false, true, vec![]);
        let rar4 = make_inspection(ArchiveFormat::Rar4, false, false, false, vec![]);
        let rar5 = make_inspection(ArchiveFormat::Rar5, false, true, false, vec![]);

        assert_eq!(format_badge_label(&zip), "ZIP");
        assert_eq!(format_badge_label(&zip64), "Zip64");
        assert_eq!(format_badge_label(&rar4), "RAR4");
        assert_eq!(format_badge_label(&rar5), "RAR5");
    }

    #[test]
    fn test_build_archive_rows_rar4_and_solid_rar5() {
        let rar4 = make_inspection(
            ArchiveFormat::Rar4,
            false,
            false,
            true,
            vec![
                make_entry(0, "readme.txt", false, 100, 100, CompressionMethod::Stored),
                make_entry(
                    1,
                    "docs/manual.pdf",
                    false,
                    2000,
                    800,
                    CompressionMethod::from_rar4_method(3),
                ),
            ],
        );
        let mut expanded = HashSet::new();
        let rows = build_archive_rows(&rar4, "", &expanded, "", SortCol::Name, true);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].is_dir);
        assert_eq!(rows[0].display_name, "docs");
        assert_eq!(rows[0].size, 2000);
        assert_eq!(rows[0].packed, 800);
        assert_eq!(rows[0].codec, "1 item");
        assert_eq!(rows[1].display_name, "readme.txt");
        assert_eq!(rows[1].codec, "Stored");

        expanded.insert("docs/".to_string());
        let rows_exp = build_archive_rows(&rar4, "", &expanded, "", SortCol::Name, true);
        assert_eq!(rows_exp.len(), 3);
        assert_eq!(rows_exp[1].depth, 1);
        assert_eq!(rows_exp[1].display_name, "manual.pdf");
        assert_eq!(rows_exp[1].codec, "RAR4-m3");

        // Solid non-reclaimable RAR5 still browses and searches cleanly with RAR5 codec labels.
        let rar5 = make_inspection(
            ArchiveFormat::Rar5,
            false,
            true,
            false,
            vec![
                make_entry(0, "assets/", true, 0, 0, CompressionMethod::Stored),
                make_entry(
                    1,
                    "assets/data.bin",
                    false,
                    4096,
                    1024,
                    CompressionMethod::from_rar5_method(5),
                ),
            ],
        );
        let search_rows =
            build_archive_rows(&rar5, "", &HashSet::new(), "data", SortCol::Name, true);
        assert_eq!(search_rows.len(), 1);
        assert_eq!(search_rows[0].path, "assets/data.bin");
        assert_eq!(search_rows[0].codec, "RAR5-m5");
    }
}
