use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, FontId, Rounding, Stroke, TextStyle,
    Vec2, Visuals,
};
use eframe::epaint::Shadow;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

// Spacing scale (strictly 4 / 8 / 12 / 16 / 24)
pub const SP_4: f32 = 4.0;
pub const SP_8: f32 = 8.0;
pub const SP_12: f32 = 12.0;
pub const SP_16: f32 = 16.0;

// Shape radii
pub const RADIUS_BTN: f32 = 8.0;
pub const RADIUS_CARD: f32 = 10.0;
pub const RADIUS_CARD_LG: f32 = 12.0;

// Typography sizes (strictly 11 / 12 / 14 / 22 / 56)
pub const FS_11: f32 = 11.0;
pub const FS_12: f32 = 12.0;
pub const FS_14: f32 = 14.0;
pub const FS_22: f32 = 22.0;
pub const FS_56: f32 = 56.0;

// Layout dimensions
pub const TOOLBAR_HEIGHT: f32 = 60.0;
pub const PATHBAR_HEIGHT: f32 = 30.0;
pub const SIDEBAR_WIDTH: f32 = 200.0;
pub const PLAN_PANEL_WIDTH: f32 = 300.0;
pub const LIST_ROW_HEIGHT: f32 = 36.0;

// Custom font family keys
pub const FONT_UI_MEDIUM: &str = "Inter-Medium";
pub const FONT_UI_SEMIBOLD: &str = "Inter-SemiBold";
pub const FONT_UI_BOLD: &str = "Inter-Bold";
pub const FONT_MONO_MEDIUM: &str = "JetBrainsMono-Medium";
pub const FONT_MONO_BOLD: &str = "JetBrainsMono-Bold";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThemeMode::System => "System",
            ThemeMode::Light => "Light",
            ThemeMode::Dark => "Dark",
        }
    }
}

/// Single Theme struct driving both Light and Dark palettes.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub is_dark: bool,
    pub bg: Color32,
    pub surface: Color32,
    pub sidebar: Color32,
    pub raised: Color32,
    pub line: Color32,
    pub stripe: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub green: Color32,
    pub on_green: Color32,
    pub blue: Color32,
    pub on_blue: Color32,
    pub amber: Color32,
    pub on_amber: Color32,
    pub amber_bg: Color32,
    pub red: Color32,
    pub on_red: Color32,
    pub unread: Color32,
    pub reclaimed_outline: Color32,
    pub hover_bg: Color32,
    pub active_nav_bg: Color32,
    pub track_bg: Color32,
}

impl Theme {
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            bg: Color32::from_rgb(0x0E, 0x11, 0x16),
            surface: Color32::from_rgb(0x16, 0x1B, 0x22),
            sidebar: Color32::from_rgb(0x17, 0x1C, 0x23),
            raised: Color32::from_rgb(0x1D, 0x24, 0x2D),
            line: Color32::from_rgb(0x2A, 0x33, 0x3F),
            stripe: Color32::from_rgb(0x14, 0x19, 0x20),
            text: Color32::from_rgb(0xE8, 0xED, 0xF2),
            muted: Color32::from_rgb(0x93, 0xA1, 0xB0),
            green: Color32::from_rgb(0x3D, 0xDC, 0x97),
            on_green: Color32::from_rgb(0x06, 0x24, 0x17),
            blue: Color32::from_rgb(0x5A, 0xA9, 0xFF),
            on_blue: Color32::from_rgb(0x08, 0x1C, 0x33),
            amber: Color32::from_rgb(0xF5, 0xB8, 0x3D),
            on_amber: Color32::from_rgb(0x1F, 0x15, 0x00),
            amber_bg: Color32::from_rgba_unmultiplied(0xF5, 0xB8, 0x3D, 24),
            red: Color32::from_rgb(0xFF, 0x6B, 0x6B),
            on_red: Color32::from_rgb(0x1F, 0x06, 0x06),
            unread: Color32::from_rgb(0x4A, 0x56, 0x68),
            reclaimed_outline: Color32::from_rgb(0x23, 0x68, 0x4C),
            hover_bg: Color32::from_rgb(0x22, 0x2A, 0x35),
            active_nav_bg: Color32::from_rgb(0x23, 0x2B, 0x36),
            track_bg: Color32::from_rgb(0x23, 0x2B, 0x36),
        }
    }

    pub fn light() -> Self {
        Self {
            is_dark: false,
            bg: Color32::from_rgb(0xFF, 0xFF, 0xFF),
            surface: Color32::from_rgb(0xF7, 0xF7, 0xF8),
            sidebar: Color32::from_rgb(0xEF, 0xEF, 0xF2),
            raised: Color32::from_rgb(0xE9, 0xE9, 0xEC),
            line: Color32::from_rgb(0xDA, 0xDA, 0xDF),
            stripe: Color32::from_rgb(0xF5, 0xF5, 0xF7),
            text: Color32::from_rgb(0x1D, 0x1D, 0x1F),
            muted: Color32::from_rgb(0x5F, 0x63, 0x68),
            green: Color32::from_rgb(0x0F, 0x7B, 0x4F),
            on_green: Color32::WHITE,
            blue: Color32::from_rgb(0x0A, 0x64, 0xC9),
            on_blue: Color32::WHITE,
            amber: Color32::from_rgb(0x8F, 0x5A, 0x00),
            on_amber: Color32::WHITE,
            amber_bg: Color32::from_rgba_unmultiplied(0x8F, 0x5A, 0x00, 20),
            red: Color32::from_rgb(0xC9, 0x2A, 0x2A),
            on_red: Color32::WHITE,
            unread: Color32::from_rgb(0xB8, 0xBE, 0xC8),
            reclaimed_outline: Color32::from_rgb(0x5B, 0xB9, 0x8C),
            hover_bg: Color32::from_rgb(0xE5, 0xE5, 0xEA),
            active_nav_bg: Color32::from_rgb(0xE1, 0xE1, 0xE6),
            track_bg: Color32::from_rgb(0xE2, 0xE2, 0xE7),
        }
    }

    pub fn resolve(mode: ThemeMode, system_theme: Option<eframe::Theme>) -> Self {
        match mode {
            ThemeMode::Light => Self::light(),
            ThemeMode::Dark => Self::dark(),
            ThemeMode::System => match system_theme {
                Some(eframe::Theme::Light) => Self::light(),
                Some(eframe::Theme::Dark) => Self::dark(),
                None => Self::dark(),
            },
        }
    }

    pub fn ui_font(size: f32) -> FontId {
        FontId::new(size, FontFamily::Proportional)
    }

    pub fn ui_medium(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(FONT_UI_MEDIUM)))
    }

    pub fn ui_semibold(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(FONT_UI_SEMIBOLD)))
    }

    pub fn ui_bold(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(FONT_UI_BOLD)))
    }

    pub fn mono(size: f32) -> FontId {
        FontId::new(size, FontFamily::Monospace)
    }

    pub fn mono_medium(size: f32) -> FontId {
        FontId::new(size, FontFamily::Name(Arc::from(FONT_MONO_MEDIUM)))
    }
}

/// Bundles Inter (UI) and JetBrains Mono (numbers & paths) into egui.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    fonts.font_data.insert(
        "Inter-Regular".to_owned(),
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-Regular.ttf")),
    );
    fonts.font_data.insert(
        FONT_UI_MEDIUM.to_owned(),
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-Medium.ttf")),
    );
    fonts.font_data.insert(
        FONT_UI_SEMIBOLD.to_owned(),
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-SemiBold.ttf")),
    );
    fonts.font_data.insert(
        FONT_UI_BOLD.to_owned(),
        FontData::from_static(include_bytes!("../../assets/fonts/Inter-Bold.ttf")),
    );
    fonts.font_data.insert(
        "JetBrainsMono-Regular".to_owned(),
        FontData::from_static(include_bytes!(
            "../../assets/fonts/JetBrainsMono-Regular.ttf"
        )),
    );
    fonts.font_data.insert(
        FONT_MONO_MEDIUM.to_owned(),
        FontData::from_static(include_bytes!(
            "../../assets/fonts/JetBrainsMono-Medium.ttf"
        )),
    );
    fonts.font_data.insert(
        FONT_MONO_BOLD.to_owned(),
        FontData::from_static(include_bytes!("../../assets/fonts/JetBrainsMono-Bold.ttf")),
    );

    if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
        prop.insert(0, "Inter-Regular".to_owned());
    }
    if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
        mono.insert(0, "JetBrainsMono-Regular".to_owned());
    }

    for key in [FONT_UI_MEDIUM, FONT_UI_SEMIBOLD, FONT_UI_BOLD] {
        fonts.families.insert(
            FontFamily::Name(Arc::from(key)),
            vec![key.to_owned(), "Inter-Regular".to_owned()],
        );
    }
    for key in [FONT_MONO_MEDIUM, FONT_MONO_BOLD] {
        fonts.families.insert(
            FontFamily::Name(Arc::from(key)),
            vec![key.to_owned(), "JetBrainsMono-Regular".to_owned()],
        );
    }

    ctx.set_fonts(fonts);
}

/// Applies the flat, shadow-free, 1px-stroke design system to egui.
pub fn apply_theme(ctx: &egui::Context, t: &Theme) {
    let mut visuals = if t.is_dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.dark_mode = t.is_dark;
    visuals.panel_fill = t.bg;
    visuals.window_fill = t.surface;
    visuals.extreme_bg_color = t.bg;
    visuals.faint_bg_color = t.stripe;
    visuals.code_bg_color = t.raised;
    visuals.override_text_color = None;
    visuals.hyperlink_color = t.blue;
    visuals.warn_fg_color = t.amber;
    visuals.error_fg_color = t.red;

    // Flat fills, strictly no shadows or blur
    visuals.window_shadow = Shadow::NONE;
    visuals.popup_shadow = Shadow::NONE;
    visuals.window_rounding = Rounding::same(RADIUS_CARD_LG);
    visuals.window_stroke = Stroke::new(1.0_f32, t.line);
    visuals.menu_rounding = Rounding::same(RADIUS_BTN);
    visuals.resize_corner_size = 0.0;

    visuals.widgets.noninteractive.bg_fill = t.surface;
    visuals.widgets.noninteractive.weak_bg_fill = t.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, t.line);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, t.text);
    visuals.widgets.noninteractive.rounding = Rounding::same(RADIUS_BTN);

    visuals.widgets.inactive.bg_fill = t.raised;
    visuals.widgets.inactive.weak_bg_fill = t.raised;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, t.line);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, t.text);
    visuals.widgets.inactive.rounding = Rounding::same(RADIUS_BTN);
    visuals.widgets.inactive.expansion = 0.0;

    visuals.widgets.hovered.bg_fill = t.hover_bg;
    visuals.widgets.hovered.weak_bg_fill = t.hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, t.muted);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, t.text);
    visuals.widgets.hovered.rounding = Rounding::same(RADIUS_BTN);
    visuals.widgets.hovered.expansion = 0.0;

    visuals.widgets.active.bg_fill = t.active_nav_bg;
    visuals.widgets.active.weak_bg_fill = t.active_nav_bg;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, t.blue);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, t.text);
    visuals.widgets.active.rounding = Rounding::same(RADIUS_BTN);
    visuals.widgets.active.expansion = 0.0;

    visuals.widgets.open.bg_fill = t.raised;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, t.blue);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, t.text);
    visuals.widgets.open.rounding = Rounding::same(RADIUS_BTN);

    visuals.selection.bg_fill = t.blue;
    visuals.selection.stroke = Stroke::new(1.5_f32, t.on_blue);

    visuals.striped = false; // We render explicit 36px striped rows in TableBuilder
    visuals.handle_shape = egui::style::HandleShape::Circle;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(SP_8, SP_8);
    style.spacing.button_padding = Vec2::new(SP_12, SP_8);
    style.spacing.window_margin = egui::Margin::same(SP_16);
    style.spacing.menu_margin = egui::Margin::same(SP_8);
    style.spacing.indent = SP_16;
    style.spacing.scroll.floating = true;
    style.spacing.scroll.bar_width = 6.0;
    style.spacing.scroll.bar_inner_margin = 2.0;

    style
        .text_styles
        .insert(TextStyle::Small, Theme::ui_font(FS_11));
    style
        .text_styles
        .insert(TextStyle::Body, Theme::ui_font(FS_14));
    style
        .text_styles
        .insert(TextStyle::Button, Theme::ui_medium(FS_14));
    style
        .text_styles
        .insert(TextStyle::Monospace, Theme::mono(FS_12));
    style
        .text_styles
        .insert(TextStyle::Heading, Theme::ui_semibold(FS_22));

    ctx.set_style(style);
}
