use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::archive::{
    detect_archive_format_from_bytes, ArchiveEntryMetadata, ArchiveFormat, ArchiveInspection,
    CompressionMethod,
};
use crate::cli::inspect::format_bytes;
use crate::gui::icons;
use crate::gui::theme::{
    Theme, FS_11, FS_12, FS_14, LIST_ROW_HEIGHT, RADIUS_BTN, RADIUS_CARD, SP_12, SP_16, SP_4, SP_8,
};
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
                codec: format!("{} items", agg.children),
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
                codec: format!("{} items", cnt),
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

/// Renders the virtualized `egui_extras::TableBuilder` list view with seamless 36px striped rows.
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

    Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, t.line))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(0.0, SP_4))
        .show(ui, |ui| {
            // Eliminate 8px column seam gaps for seamless striped & solid blue selection rows
            ui.spacing_mut().item_spacing.x = 0.0;

            let table = TableBuilder::new(ui)
                .striped(false)
                .resizable(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::remainder().at_least(220.0))
                .column(Column::exact(104.0))
                .column(Column::exact(104.0))
                .column(Column::exact(104.0))
                .min_scrolled_height(160.0);

            table
                .header(32.0, |mut header| {
                    header.col(|ui| {
                        ui.add_space(SP_12);
                        if header_sort_btn(ui, t, "NAME", SortCol::Name, sort_col, sort_asc, false)
                        {
                            act.sort_click = Some(SortCol::Name);
                        }
                    });
                    header.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_8);
                            if header_sort_btn(
                                ui,
                                t,
                                "SIZE",
                                SortCol::Size,
                                sort_col,
                                sort_asc,
                                true,
                            ) {
                                act.sort_click = Some(SortCol::Size);
                            }
                        });
                    });
                    header.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_8);
                            if header_sort_btn(
                                ui,
                                t,
                                "PACKED",
                                SortCol::Packed,
                                sort_col,
                                sort_asc,
                                true,
                            ) {
                                act.sort_click = Some(SortCol::Packed);
                            }
                        });
                    });
                    header.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_12);
                            if header_sort_btn(
                                ui,
                                t,
                                "CODEC",
                                SortCol::Codec,
                                sort_col,
                                sort_asc,
                                true,
                            ) {
                                act.sort_click = Some(SortCol::Codec);
                            }
                        });
                    });
                })
                .body(|body| {
                    body.rows(LIST_ROW_HEIGHT, rows.len(), |mut row| {
                        let idx = row.index();
                        let item = &rows[idx];
                        let is_selected = selected_path == Some(item.path.as_str());
                        let row_bg = if is_selected {
                            t.blue
                        } else if idx % 2 == 1 {
                            t.stripe
                        } else {
                            t.surface
                        };
                        let fg = if is_selected { t.on_blue } else { t.text };
                        let fg_muted = if is_selected { t.on_blue } else { t.muted };

                        row.col(|ui| {
                            let full_rect = ui.max_rect();
                            ui.painter().rect_filled(full_rect, Rounding::ZERO, row_bg);

                            ui.add_space(SP_12 + item.depth as f32 * SP_16);

                            // Dedicated disclosure triangle slot (blank for files so names align cleanly)
                            let (tri_rect, tri_resp) = ui.allocate_exact_size(
                                Vec2::splat(16.0),
                                if item.is_dir {
                                    Sense::click()
                                } else {
                                    Sense::hover()
                                },
                            );
                            if item.is_dir {
                                icons::paint_disclosure_triangle(
                                    ui.painter(),
                                    tri_rect.center(),
                                    9.0,
                                    item.is_expanded,
                                    fg_muted,
                                );
                                if tri_resp.clicked() {
                                    act.toggle_expand = Some(item.path.clone());
                                }
                            }

                            // Remaining clickable area for row select / double-click open
                            let rest_rect = egui::Rect::from_min_max(
                                egui::pos2(tri_rect.right(), full_rect.top()),
                                full_rect.max,
                            );
                            let resp = ui.interact(
                                rest_rect,
                                egui::Id::new(("row_name", idx)),
                                Sense::click(),
                            );
                            if resp.clicked() {
                                act.select_path = Some(item.path.clone());
                            }
                            if resp.double_clicked() && item.is_dir {
                                act.open_folder = Some(item.path.clone());
                            }

                            // Shared icon slot aligned for both folders and files
                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            if item.is_dir {
                                icons::paint_folder_icon(
                                    ui.painter(),
                                    ir.center(),
                                    14.0,
                                    if is_selected { t.on_blue } else { t.blue },
                                    true,
                                );
                            } else {
                                icons::paint_file_icon(ui.painter(), ir.center(), 13.0, fg_muted);
                            }
                            ui.add_space(SP_8);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&item.display_name)
                                        .font(Theme::ui_medium(FS_12))
                                        .color(fg),
                                )
                                .truncate(true),
                            );
                        });

                        row.col(|ui| {
                            let full_rect = ui.max_rect();
                            ui.painter().rect_filled(full_rect, Rounding::ZERO, row_bg);
                            let resp = ui.interact(
                                full_rect,
                                egui::Id::new(("row_sz", idx)),
                                Sense::click(),
                            );
                            if resp.clicked() {
                                act.select_path = Some(item.path.clone());
                            }
                            if resp.double_clicked() && item.is_dir {
                                act.open_folder = Some(item.path.clone());
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(SP_8);
                                ui.label(
                                    RichText::new(format_bytes(item.size))
                                        .font(Theme::mono(FS_12))
                                        .color(fg),
                                );
                            });
                        });

                        row.col(|ui| {
                            let full_rect = ui.max_rect();
                            ui.painter().rect_filled(full_rect, Rounding::ZERO, row_bg);
                            let resp = ui.interact(
                                full_rect,
                                egui::Id::new(("row_pk", idx)),
                                Sense::click(),
                            );
                            if resp.clicked() {
                                act.select_path = Some(item.path.clone());
                            }
                            if resp.double_clicked() && item.is_dir {
                                act.open_folder = Some(item.path.clone());
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(SP_8);
                                ui.label(
                                    RichText::new(format_bytes(item.packed))
                                        .font(Theme::mono(FS_12))
                                        .color(fg_muted),
                                );
                            });
                        });

                        row.col(|ui| {
                            let full_rect = ui.max_rect();
                            ui.painter().rect_filled(full_rect, Rounding::ZERO, row_bg);
                            let resp = ui.interact(
                                full_rect,
                                egui::Id::new(("row_cd", idx)),
                                Sense::click(),
                            );
                            if resp.clicked() {
                                act.select_path = Some(item.path.clone());
                            }
                            if resp.double_clicked() && item.is_dir {
                                act.open_folder = Some(item.path.clone());
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(SP_12);
                                ui.label(
                                    RichText::new(&item.codec)
                                        .font(Theme::mono(FS_11))
                                        .color(fg_muted),
                                );
                            });
                        });
                    });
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
            clicked |= r.clicked();
        }
        let resp = ui.add(
            egui::Label::new(
                RichText::new(label)
                    .font(Theme::ui_semibold(FS_11))
                    .color(color),
            )
            .sense(Sense::click()),
        );
        clicked |= resp.clicked();
        if !right_aligned && active {
            let (ar, r) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::click());
            icons::paint_sort_triangle(ui.painter(), ar.center(), 8.0, asc, color);
            clicked |= r.clicked();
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

    egui::ScrollArea::vertical().show(ui, |ui| {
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
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.top() + 68.0),
                        egui::Align2::CENTER_CENTER,
                        &name_trunc,
                        Theme::ui_medium(FS_12),
                        fg,
                    );
                    ui.painter().text(
                        egui::pos2(rect.center().x, rect.top() + 86.0),
                        egui::Align2::CENTER_CENTER,
                        format_bytes(item.size),
                        Theme::mono(FS_11),
                        muted,
                    );

                    if resp.clicked() {
                        act.select_path = Some(item.path.clone());
                    }
                    if resp.double_clicked() && item.is_dir {
                        act.open_folder = Some(item.path.clone());
                    }
                    resp.on_hover_text(format!(
                        "{}\n{} ({})",
                        item.path,
                        format_bytes(item.size),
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

    Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, t.line))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(SP_16, SP_12))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(
                            "Drop a ZIP or RAR archive onto this window or select one below",
                        )
                        .font(Theme::ui_semibold(FS_14))
                        .color(t.text),
                    );
                    ui.label(
                        RichText::new(current_dir.display().to_string())
                            .font(Theme::mono(FS_11))
                            .color(t.muted),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Open Archive…")
                                    .font(Theme::ui_semibold(FS_12))
                                    .color(t.on_green),
                            )
                            .fill(t.green)
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::same(RADIUS_BTN))
                            .min_size(Vec2::new(124.0, 32.0)),
                        )
                        .clicked()
                    {
                        act.browse_dialog = true;
                    }
                    ui.add_space(SP_8);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Quick Check…")
                                    .font(Theme::ui_semibold(FS_12))
                                    .color(t.text),
                            )
                            .fill(t.surface)
                            .stroke(Stroke::new(1.0_f32, t.line))
                            .rounding(Rounding::same(RADIUS_BTN))
                            .min_size(Vec2::new(112.0, 32.0)),
                        )
                        .on_hover_text("Fast read-only check if a ZIP or RAR fits on disk")
                        .clicked()
                    {
                        act.quick_check_dialog = true;
                    }
                });
            });
        });

    ui.add_space(SP_12);

    if items.is_empty() && !recent_archives.is_empty() {
        ui.label(
            RichText::new("RECENT ARCHIVES")
                .font(Theme::ui_semibold(FS_11))
                .color(t.muted),
        );
        ui.add_space(SP_4);
        for p in recent_archives {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| p.display().to_string());
            let btn = ui.add(
                egui::Button::new(
                    RichText::new(format!("{}  ·  {}", name, p.display()))
                        .font(Theme::mono(FS_12))
                        .color(t.text),
                )
                .fill(t.surface)
                .stroke(Stroke::new(1.0_f32, t.line))
                .rounding(Rounding::same(RADIUS_BTN))
                .min_size(Vec2::new(ui.available_width(), LIST_ROW_HEIGHT)),
            );
            if btn.clicked() {
                act.open_archive = Some(p.clone());
            }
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
                ui.label(
                    RichText::new("No folders, .zip, or .rar archives found in this location.")
                        .font(Theme::ui_font(FS_12))
                        .color(t.muted),
                );
            });
        return act;
    }

    Frame::none()
        .fill(t.surface)
        .stroke(Stroke::new(1.0_f32, t.line))
        .rounding(Rounding::same(RADIUS_CARD))
        .inner_margin(Margin::symmetric(0.0, SP_4))
        .show(ui, |ui| {
            ui.spacing_mut().item_spacing.x = 0.0;

            let table = TableBuilder::new(ui)
                .striped(false)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::remainder().at_least(260.0))
                .column(Column::exact(120.0))
                .column(Column::exact(124.0));

            table
                .header(30.0, |mut h| {
                    h.col(|ui| {
                        ui.add_space(SP_12);
                        ui.label(
                            RichText::new("NAME")
                                .font(Theme::ui_semibold(FS_11))
                                .color(t.muted),
                        );
                    });
                    h.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_8);
                            ui.label(
                                RichText::new("SIZE")
                                    .font(Theme::ui_semibold(FS_11))
                                    .color(t.muted),
                            );
                        });
                    });
                    h.col(|ui| {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.add_space(SP_12);
                            ui.label(
                                RichText::new("KIND")
                                    .font(Theme::ui_semibold(FS_11))
                                    .color(t.muted),
                            );
                        });
                    });
                })
                .body(|body| {
                    body.rows(LIST_ROW_HEIGHT, items.len(), |mut row| {
                        let idx = row.index();
                        let item = &items[idx];
                        let is_sel = selected_fs_path.as_ref() == Some(&item.path);
                        let bg = if is_sel {
                            t.blue
                        } else if idx % 2 == 1 {
                            t.stripe
                        } else {
                            t.surface
                        };
                        let fg = if is_sel { t.on_blue } else { t.text };
                        let muted = if is_sel { t.on_blue } else { t.muted };

                        let mut handle_row_click = |resp: &egui::Response| {
                            if resp.clicked() {
                                *selected_fs_path = Some(item.path.clone());
                            }
                            if resp.double_clicked() {
                                if item.is_dir {
                                    act.open_dir = Some(item.path.clone());
                                } else if item.is_archive {
                                    act.open_archive = Some(item.path.clone());
                                }
                            }
                        };

                        row.col(|ui| {
                            let r = ui.max_rect();
                            ui.painter().rect_filled(r, Rounding::ZERO, bg);
                            let resp = ui.interact(r, egui::Id::new(("fs_n", idx)), Sense::click());
                            handle_row_click(&resp);
                            ui.add_space(SP_12);
                            let (ir, _) = ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                            if item.is_dir {
                                icons::paint_folder_icon(
                                    ui.painter(),
                                    ir.center(),
                                    14.0,
                                    if is_sel { t.on_blue } else { t.blue },
                                    true,
                                );
                            } else {
                                icons::paint_archive_icon(
                                    ui.painter(),
                                    ir.center(),
                                    14.0,
                                    if is_sel { t.on_blue } else { t.green },
                                );
                            }
                            ui.add_space(SP_8);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&item.name)
                                        .font(Theme::ui_medium(FS_12))
                                        .color(fg),
                                )
                                .truncate(true),
                            );
                        });
                        row.col(|ui| {
                            let r = ui.max_rect();
                            ui.painter().rect_filled(r, Rounding::ZERO, bg);
                            let resp = ui.interact(r, egui::Id::new(("fs_s", idx)), Sense::click());
                            handle_row_click(&resp);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(SP_8);
                                ui.label(
                                    RichText::new(if item.is_dir {
                                        "—".into()
                                    } else {
                                        format_bytes(item.size)
                                    })
                                    .font(Theme::mono(FS_12))
                                    .color(muted),
                                );
                            });
                        });
                        row.col(|ui| {
                            let r = ui.max_rect();
                            ui.painter().rect_filled(r, Rounding::ZERO, bg);
                            let resp = ui.interact(r, egui::Id::new(("fs_k", idx)), Sense::click());
                            handle_row_click(&resp);
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(SP_8);
                                if !item.is_dir {
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                RichText::new("Check")
                                                    .font(Theme::ui_medium(FS_11))
                                                    .color(t.text),
                                            )
                                            .fill(t.raised)
                                            .stroke(Stroke::new(1.0_f32, t.line))
                                            .rounding(Rounding::same(RADIUS_BTN))
                                            .min_size(Vec2::new(48.0, 22.0)),
                                        )
                                        .on_hover_text("Quick check if this archive fits on disk")
                                        .clicked()
                                    {
                                        act.quick_check_path = Some(item.path.clone());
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
                    });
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
        assert_eq!(rows[0].codec, "1 items");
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
