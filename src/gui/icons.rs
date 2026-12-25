use eframe::egui::{self, Color32, Painter, Pos2, Rect, Rounding, Stroke, Vec2};

/// Paints the Unpackr V4 Stream-Reclaim U brand mark.
///
/// Keeps the existing signature and derives dark/light complementary colors
/// from `color`'s luminance so callers only pass the theme green accent.
pub fn paint_brand_mark(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let luminance =
        (color.r() as u32 * 299 + color.g() as u32 * 587 + color.b() as u32 * 114) / 1000;
    let is_dark = luminance > 128;

    let (blue, amber, reclaimed_outline, reclaimed_fill, chevron) = if is_dark {
        (
            Color32::from_rgb(0x5A, 0xA9, 0xFF),
            Color32::from_rgb(0xF5, 0xB8, 0x3D),
            Color32::from_rgb(0x23, 0x68, 0x4C),
            Color32::from_rgba_unmultiplied(0x23, 0x68, 0x4C, 82),
            Color32::from_rgb(0x08, 0x1C, 0x33),
        )
    } else {
        (
            Color32::from_rgb(0x0A, 0x64, 0xC9),
            Color32::from_rgb(0xC9, 0x7A, 0x0A),
            Color32::from_rgb(0x5B, 0xB9, 0x8C),
            Color32::from_rgba_unmultiplied(0x5B, 0xB9, 0x8C, 72),
            Color32::WHITE,
        )
    };

    // Map V4 SVG U bounds (x: 54..202, y: 48..212, center: 128, 130) into `size`.
    let s = size / 164.0;
    let pt = |x: f32, y: f32| Pos2::new(center.x + (x - 128.0) * s, center.y + (y - 130.0) * s);
    let rect = |x: f32, y: f32, w: f32, h: f32| Rect::from_min_max(pt(x, y), pt(x + w, y + h));
    let cubic = |p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), p3: (f32, f32), t: f32| {
        let mt = 1.0 - t;
        let x = mt * mt * mt * p0.0
            + 3.0 * mt * mt * t * p1.0
            + 3.0 * mt * t * t * p2.0
            + t * t * t * p3.0;
        let y = mt * mt * mt * p0.1
            + 3.0 * mt * mt * t * p1.1
            + 3.0 * mt * t * t * p2.1
            + t * t * t * p3.1;
        pt(x, y)
    };

    // Left stem: solid green extracted pillar.
    painter.rect_filled(
        rect(54.0, 48.0, 44.0, 90.0),
        Rounding::same((8.0 * s).max(0.75)),
        color,
    );

    // Bottom active streaming bend: solid blue ribbon built as a single seamless mesh.
    const HALF_STEPS: usize = 8;
    let mut mesh = egui::Mesh::default();
    for i in 0..=HALF_STEPS {
        let t = i as f32 / HALF_STEPS as f32;
        let inner = cubic(
            (98.0, 146.0),
            (98.0, 163.0),
            (111.0, 172.0),
            (128.0, 172.0),
            t,
        );
        let outer = cubic(
            (54.0, 146.0),
            (54.0, 187.0),
            (86.0, 212.0),
            (128.0, 212.0),
            t,
        );
        mesh.colored_vertex(inner, blue);
        mesh.colored_vertex(outer, blue);
    }
    for i in 1..=HALF_STEPS {
        let t = i as f32 / HALF_STEPS as f32;
        let inner = cubic(
            (128.0, 172.0),
            (145.0, 172.0),
            (158.0, 163.0),
            (158.0, 146.0),
            t,
        );
        let outer = cubic(
            (128.0, 212.0),
            (170.0, 212.0),
            (202.0, 187.0),
            (202.0, 146.0),
            t,
        );
        mesh.colored_vertex(inner, blue);
        mesh.colored_vertex(outer, blue);
    }
    let segs = HALF_STEPS * 2;
    for i in 0..segs {
        let idx = (i * 2) as u32;
        mesh.add_triangle(idx, idx + 1, idx + 3);
        mesh.add_triangle(idx, idx + 3, idx + 2);
    }
    painter.add(egui::Shape::mesh(mesh));

    // Right stem: 3 reclaimed block bars + top amber kept index bar.
    let bar_rounding = Rounding::same((4.5 * s).max(0.5));
    let bar_sw = (3.5 * s).max(0.8);
    let r_low = rect(159.75, 121.75, 40.5, 14.5);
    painter.rect_filled(r_low, bar_rounding, reclaimed_fill);
    painter.rect_stroke(r_low, bar_rounding, Stroke::new(bar_sw, color));
    painter.rect_stroke(
        rect(159.75, 97.75, 40.5, 14.5),
        bar_rounding,
        Stroke::new(bar_sw, color),
    );
    painter.rect_stroke(
        rect(159.75, 73.75, 40.5, 14.5),
        bar_rounding,
        Stroke::new(bar_sw, reclaimed_outline),
    );
    painter.rect_filled(
        rect(158.0, 48.0, 44.0, 17.0),
        Rounding::same((5.5 * s).max(0.6)),
        amber,
    );

    // Direction chevron inside the bottom blue stream bend.
    painter.add(egui::Shape::line(
        vec![pt(122.0, 182.0), pt(136.0, 192.0), pt(122.0, 202.0)],
        Stroke::new((4.5 * s).max(0.9), chevron),
    ));
}

pub fn paint_chevron_left(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.36;
    let pts = [
        Pos2::new(center.x + s * 0.5, center.y - s),
        Pos2::new(center.x - s * 0.5, center.y),
        Pos2::new(center.x + s * 0.5, center.y + s),
    ];
    painter.line_segment([pts[0], pts[1]], Stroke::new(1.6_f32, color));
    painter.line_segment([pts[1], pts[2]], Stroke::new(1.6_f32, color));
}

pub fn paint_chevron_right(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.36;
    let pts = [
        Pos2::new(center.x - s * 0.5, center.y - s),
        Pos2::new(center.x + s * 0.5, center.y),
        Pos2::new(center.x - s * 0.5, center.y + s),
    ];
    painter.line_segment([pts[0], pts[1]], Stroke::new(1.6_f32, color));
    painter.line_segment([pts[1], pts[2]], Stroke::new(1.6_f32, color));
}

/// Disclosure triangle pointing right (collapsed) or down (expanded).
pub fn paint_disclosure_triangle(
    painter: &Painter,
    center: Pos2,
    size: f32,
    expanded: bool,
    color: Color32,
) {
    let s = size * 0.42;
    let pts = if expanded {
        vec![
            Pos2::new(center.x - s, center.y - s * 0.55),
            Pos2::new(center.x + s, center.y - s * 0.55),
            Pos2::new(center.x, center.y + s * 0.75),
        ]
    } else {
        vec![
            Pos2::new(center.x - s * 0.55, center.y - s),
            Pos2::new(center.x + s * 0.75, center.y),
            Pos2::new(center.x - s * 0.55, center.y + s),
        ]
    };
    painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
}

pub fn paint_list_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let hw = size * 0.42;
    let dy = size * 0.26;
    let stroke = Stroke::new(1.5_f32, color);
    for row in [-1.0_f32, 0.0, 1.0] {
        let y = center.y + row * dy;
        painter.line_segment(
            [Pos2::new(center.x - hw, y), Pos2::new(center.x + hw, y)],
            stroke,
        );
    }
}

pub fn paint_grid_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let gap = size * 0.1;
    let cell = (size * 0.78 - gap * 2.0) / 3.0;
    let start_x = center.x - (cell * 3.0 + gap * 2.0) * 0.5;
    let start_y = center.y - (cell * 3.0 + gap * 2.0) * 0.5;
    for r in 0..3 {
        for c in 0..3 {
            let rect = Rect::from_min_size(
                Pos2::new(
                    start_x + c as f32 * (cell + gap),
                    start_y + r as f32 * (cell + gap),
                ),
                Vec2::splat(cell),
            );
            painter.rect_filled(rect, Rounding::same(1.0), color);
        }
    }
}

pub fn paint_archive_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = Rect::from_center_size(center, Vec2::new(size * 0.76, size * 0.8));
    let pad = (size * 0.16).max(1.5);
    painter.rect_stroke(r, Rounding::same(2.0), Stroke::new(1.4_f32, color));
    let y1 = r.top() + r.height() * 0.34;
    let y2 = r.top() + r.height() * 0.67;
    painter.line_segment(
        [
            Pos2::new(r.left() + pad, y1),
            Pos2::new(r.right() - pad, y1),
        ],
        Stroke::new(1.2_f32, color),
    );
    painter.line_segment(
        [
            Pos2::new(r.left() + pad, y2),
            Pos2::new(r.right() - pad, y2),
        ],
        Stroke::new(1.2_f32, color),
    );
}

pub fn paint_queue_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let hw = size * 0.38;
    let dy = size * 0.24;
    let st = Stroke::new(1.5_f32, color);
    painter.line_segment(
        [
            Pos2::new(center.x - hw, center.y - dy),
            Pos2::new(center.x + hw, center.y - dy),
        ],
        st,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - hw, center.y),
            Pos2::new(center.x + hw * 0.65, center.y),
        ],
        st,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - hw, center.y + dy),
            Pos2::new(center.x + hw * 0.85, center.y + dy),
        ],
        st,
    );
}

pub fn paint_history_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let rad = size * 0.36;
    let st = Stroke::new(1.4_f32, color);
    painter.circle_stroke(center, rad, st);
    painter.line_segment([center, Pos2::new(center.x, center.y - rad * 0.55)], st);
    painter.line_segment(
        [
            center,
            Pos2::new(center.x + rad * 0.45, center.y + rad * 0.2),
        ],
        st,
    );
}

pub fn paint_downloads_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let h = size * 0.38;
    let s = Stroke::new(1.5_f32, color);
    painter.line_segment(
        [
            Pos2::new(center.x, center.y - h),
            Pos2::new(center.x, center.y + h * 0.45),
        ],
        s,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - h * 0.65, center.y - h * 0.1),
            Pos2::new(center.x, center.y + h * 0.5),
        ],
        s,
    );
    painter.line_segment(
        [
            Pos2::new(center.x + h * 0.65, center.y - h * 0.1),
            Pos2::new(center.x, center.y + h * 0.5),
        ],
        s,
    );
    painter.line_segment(
        [
            Pos2::new(center.x - h * 0.85, center.y + h * 0.9),
            Pos2::new(center.x + h * 0.85, center.y + h * 0.9),
        ],
        s,
    );
}

pub fn paint_drive_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let r = Rect::from_center_size(center, Vec2::new(size * 0.82, size * 0.58));
    painter.rect_stroke(r, Rounding::same(2.0), Stroke::new(1.4_f32, color));
    let div_y = r.center().y + r.height() * 0.12;
    painter.line_segment(
        [Pos2::new(r.left(), div_y), Pos2::new(r.right(), div_y)],
        Stroke::new(1.2_f32, color),
    );
    painter.circle_filled(
        Pos2::new(r.right() - size * 0.22, (div_y + r.bottom()) * 0.5),
        (size * 0.08).max(1.0),
        color,
    );
}

pub fn paint_sort_triangle(
    painter: &Painter,
    center: Pos2,
    size: f32,
    ascending: bool,
    color: Color32,
) {
    let s = size * 0.45;
    let pts = if ascending {
        vec![
            Pos2::new(center.x, center.y - s * 0.7),
            Pos2::new(center.x + s, center.y + s * 0.6),
            Pos2::new(center.x - s, center.y + s * 0.6),
        ]
    } else {
        vec![
            Pos2::new(center.x - s, center.y - s * 0.6),
            Pos2::new(center.x + s, center.y - s * 0.6),
            Pos2::new(center.x, center.y + s * 0.7),
        ]
    };
    painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
}

pub fn paint_settings_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let rad = size * 0.25;
    painter.circle_stroke(center, rad, Stroke::new(1.5_f32, color));
    let outer = size * 0.4;
    let inner = size * 0.29;
    for i in 0..8 {
        let a = (i as f32) * std::f32::consts::FRAC_PI_4;
        let p0 = Pos2::new(center.x + a.cos() * inner, center.y + a.sin() * inner);
        let p1 = Pos2::new(center.x + a.cos() * outer, center.y + a.sin() * outer);
        painter.line_segment([p0, p1], Stroke::new(1.8_f32, color));
    }
}

pub fn paint_folder_icon(painter: &Painter, center: Pos2, size: f32, color: Color32, filled: bool) {
    let w = size * 0.86;
    let h = size * 0.66;
    let left = center.x - w * 0.5;
    let top = center.y - h * 0.46;
    let body = Rect::from_min_size(Pos2::new(left, top + h * 0.2), Vec2::new(w, h * 0.8));
    let tab = Rect::from_min_size(Pos2::new(left, top), Vec2::new(w * 0.42, h * 0.26));
    if filled {
        painter.rect_filled(
            tab,
            Rounding {
                nw: 2.0,
                ne: 2.0,
                sw: 0.0,
                se: 0.0,
            },
            color,
        );
        painter.rect_filled(body, Rounding::same(2.0), color);
    } else {
        let st = Stroke::new(1.3_f32, color);
        painter.rect_stroke(body, Rounding::same(2.0), st);
        painter.line_segment(
            [Pos2::new(left, top + h * 0.2), Pos2::new(left, top + 1.5)],
            st,
        );
        painter.line_segment(
            [
                Pos2::new(left, top + 1.5),
                Pos2::new(left + w * 0.36, top + 1.5),
            ],
            st,
        );
        painter.line_segment(
            [
                Pos2::new(left + w * 0.36, top + 1.5),
                Pos2::new(left + w * 0.44, top + h * 0.2),
            ],
            st,
        );
    }
}

pub fn paint_file_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let w = size * 0.66;
    let h = size * 0.82;
    let r = Rect::from_center_size(center, Vec2::new(w, h));
    painter.rect_stroke(r, Rounding::same(2.0), Stroke::new(1.3_f32, color));
    let fold = w * 0.32;
    let st = Stroke::new(1.1_f32, color);
    painter.line_segment(
        [
            Pos2::new(r.right() - fold, r.top()),
            Pos2::new(r.right() - fold, r.top() + fold),
        ],
        st,
    );
    painter.line_segment(
        [
            Pos2::new(r.right() - fold, r.top() + fold),
            Pos2::new(r.right(), r.top() + fold),
        ],
        st,
    );
}

pub fn paint_check_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.38;
    let p0 = Pos2::new(center.x - s, center.y + s * 0.05);
    let p1 = Pos2::new(center.x - s * 0.2, center.y + s * 0.8);
    let p2 = Pos2::new(center.x + s, center.y - s * 0.65);
    let st = Stroke::new(2.2_f32, color);
    painter.line_segment([p0, p1], st);
    painter.line_segment([p1, p2], st);
}

pub fn paint_cross_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let s = size * 0.34;
    let st = Stroke::new(2.0_f32, color);
    painter.line_segment(
        [
            Pos2::new(center.x - s, center.y - s),
            Pos2::new(center.x + s, center.y + s),
        ],
        st,
    );
    painter.line_segment(
        [
            Pos2::new(center.x + s, center.y - s),
            Pos2::new(center.x - s, center.y + s),
        ],
        st,
    );
}

pub fn paint_search_icon(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    let c = Pos2::new(center.x - size * 0.08, center.y - size * 0.08);
    let rad = size * 0.26;
    painter.circle_stroke(c, rad, Stroke::new(1.5_f32, color));
    let start = Pos2::new(c.x + rad * 0.72, c.y + rad * 0.72);
    let end = Pos2::new(center.x + size * 0.36, center.y + size * 0.36);
    painter.line_segment([start, end], Stroke::new(1.6_f32, color));
}

pub fn paint_focus_ring(painter: &Painter, rect: Rect, rounding: f32, color: Color32) {
    painter.rect_stroke(
        rect.expand(2.0),
        Rounding::same(rounding + 2.0),
        Stroke::new(2.0_f32, color),
    );
}
