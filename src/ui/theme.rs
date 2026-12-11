use egui::{Color32, CornerRadius, Margin, Stroke};

pub const BG_BASE: Color32 = Color32::from_rgb(13, 15, 20);
pub const HEADER_BG: Color32 = Color32::from_rgb(18, 21, 28);
pub const CARD_BG: Color32 = Color32::from_rgb(21, 25, 34);
pub const CARD_BORDER: Color32 = Color32::from_rgb(38, 45, 60);
pub const WELL_BG: Color32 = Color32::from_rgb(14, 17, 24);
pub const GRID_LINE: Color32 = Color32::from_rgb(34, 41, 55);

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(238, 242, 249);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(165, 176, 196);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(108, 120, 142);

pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(96, 165, 250);
pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(167, 139, 250);
pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(52, 211, 153);
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(251, 191, 36);
pub const ACCENT_ORANGE: Color32 = Color32::from_rgb(251, 146, 60);
pub const ACCENT_RED: Color32 = Color32::from_rgb(248, 113, 113);

/// Smooth perceptual heat color ramp from idle (cool emerald-teal) -> moderate (amber) -> high (coral-red).
pub fn usage_color(pct: f32) -> Color32 {
    let p = pct.clamp(0.0, 100.0);
    if p < 30.0 {
        lerp_color(
            Color32::from_rgb(45, 212, 191), // cool teal-emerald
            Color32::from_rgb(52, 211, 153), // vibrant emerald
            p / 30.0,
        )
    } else if p < 60.0 {
        lerp_color(
            Color32::from_rgb(52, 211, 153), // emerald
            Color32::from_rgb(250, 204, 21), // amber-yellow
            (p - 30.0) / 30.0,
        )
    } else if p < 82.0 {
        lerp_color(
            Color32::from_rgb(250, 204, 21), // amber
            Color32::from_rgb(249, 115, 22), // orange
            (p - 60.0) / 22.0,
        )
    } else {
        lerp_color(
            Color32::from_rgb(249, 115, 22), // orange
            Color32::from_rgb(239, 68, 68),  // crimson-red
            (p - 82.0) / 18.0,
        )
    }
}

pub fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let r = a.r() as f32 + (b.r() as f32 - a.r() as f32) * t;
    let g = a.g() as f32 + (b.g() as f32 - a.g() as f32) * t;
    let bl = a.b() as f32 + (b.b() as f32 - a.b() as f32) * t;
    Color32::from_rgb(r.round() as u8, g.round() as u8, bl.round() as u8)
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_BASE;
    visuals.panel_fill = BG_BASE;
    visuals.extreme_bg_color = WELL_BG;
    visuals.faint_bg_color = CARD_BG;
    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 36, 48);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_SECONDARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 50, 66);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.bg_fill = Color32::from_rgb(50, 62, 82);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.selection.bg_fill = with_alpha(ACCENT_BLUE, 70);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    ctx.set_visuals(visuals);
}
