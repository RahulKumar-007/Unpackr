use eframe::egui::{self, Align, Frame, Layout, Margin, RichText, Rounding, Sense, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::archive::{CompressionMethod, ZipArchiveInspection, ZipEntryMetadata};
use crate::cli::inspect::format_bytes;
use crate::gui::icons;
use crate::gui::theme::{
    Theme, FS_11, FS_12, FS_14, LIST_ROW_HEIGHT, RADIUS_BTN, RADIUS_CARD, SP_12, SP_16, SP_4, SP_8,
};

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

/// Builds a Finder-style visible row list for the current archive folder & search query.
/// Supports both folder disclosure expansion and double-clicking into a folder.
pub fn build_archive_rows(
    inspection: &ZipArchiveInspection,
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
    let mut files_here: Vec<&ZipEntryMetadata> = Vec::new();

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
    entries: &[ZipEntryMetadata],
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
    let mut files: Vec<&ZipEntryMetadata> = Vec::new();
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
    pub is_zip: bool,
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
        let is_zip = !is_dir && name.to_ascii_lowercase().ends_with(".zip");
        if is_dir || is_zip {
            items.push(FsBrowserItem {
                path: p,
                name,
                is_dir,
                is_zip,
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
    pub open_zip: Option<PathBuf>,
    pub browse_dialog: bool,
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
        open_zip: None,
        browse_dialog: false,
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
                        RichText::new("Drop a ZIP archive onto this window or select one below")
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
                                RichText::new("Open ZIP…")
                                    .font(Theme::ui_semibold(FS_12))
                                    .color(t.on_green),
                            )
                            .fill(t.green)
                            .stroke(Stroke::NONE)
                            .rounding(Rounding::same(RADIUS_BTN))
                            .min_size(Vec2::new(104.0, 32.0)),
                        )
                        .clicked()
                    {
                        act.browse_dialog = true;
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
                act.open_zip = Some(p.clone());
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
                    RichText::new("No folders or .zip archives found in this location.")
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
                .column(Column::exact(96.0));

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
                                } else if item.is_zip {
                                    act.open_zip = Some(item.path.clone());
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
                                ui.add_space(SP_12);
                                ui.label(
                                    RichText::new(if item.is_dir { "Folder" } else { "ZIP" })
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
