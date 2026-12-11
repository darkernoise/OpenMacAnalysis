// SPDX-License-Identifier: Apache-2.0
//
// Copyright 2026 Joel Blackthorne
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Visual design tokens, dark macOS theme setup, and perceptual heat-color utilities.
//!
//! Centralizes background, surface, text, and accent [`egui::Color32`] constants
//! alongside [`usage_color`] for mapping `0..=100%` utilization metrics to a
//! smooth teal-emerald -> amber -> orange -> crimson palette.

use egui::{Color32, CornerRadius, Margin, Stroke};

/// Primary window canvas background color (`#0D0F14`, opaque sRGB).
pub const BG_BASE: Color32 = Color32::from_rgb(13, 15, 20);
/// Top application header background color (`#12151C`, opaque sRGB).
pub const HEADER_BG: Color32 = Color32::from_rgb(18, 21, 28);
/// Elevated dashboard card background color (`#151922`, opaque sRGB).
pub const CARD_BG: Color32 = Color32::from_rgb(21, 25, 34);
/// Subtle border stroke color for cards, pills, and wells (`#262D3C`, opaque sRGB).
pub const CARD_BORDER: Color32 = Color32::from_rgb(38, 45, 60);
/// Recessed inner well background color for plots, tiles, and tree views (`#0E1118`, opaque sRGB).
pub const WELL_BG: Color32 = Color32::from_rgb(14, 17, 24);
/// Horizontal gridline stroke color for time-series graphs (`#222937`, opaque sRGB).
pub const GRID_LINE: Color32 = Color32::from_rgb(34, 41, 55);

/// High-contrast primary foreground text color (`#EEF2F9`, opaque sRGB).
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(238, 242, 249);
/// Secondary label and metadata text color (`#A5B0C4`, opaque sRGB).
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(165, 176, 196);
/// Muted caption and axis text color (`#6C788E`, opaque sRGB).
pub const TEXT_MUTED: Color32 = Color32::from_rgb(108, 120, 142);

/// Cyan accent used for wireless speed, disk reads, and user CPU pills (`#38BDF8`, opaque sRGB).
pub const ACCENT_CYAN: Color32 = Color32::from_rgb(56, 189, 248);
/// Blue accent used for active tabs, memory usage, and download series (`#60A5FA`, opaque sRGB).
pub const ACCENT_BLUE: Color32 = Color32::from_rgb(96, 165, 250);
/// Violet accent used for compressed memory, USB nodes, and load averages (`#A78BFA`, opaque sRGB).
pub const ACCENT_VIOLET: Color32 = Color32::from_rgb(167, 139, 250);
/// Emerald accent used for healthy/connected indicators and cached memory (`#34D399`, opaque sRGB).
pub const ACCENT_EMERALD: Color32 = Color32::from_rgb(52, 211, 153);
/// Amber accent used for warnings, uploads, and disk writes (`#FBBF24`, opaque sRGB).
pub const ACCENT_AMBER: Color32 = Color32::from_rgb(251, 191, 36);
/// Orange accent used for system CPU, wired memory, and elevated loads (`#FB923C`, opaque sRGB).
pub const ACCENT_ORANGE: Color32 = Color32::from_rgb(251, 146, 60);
/// Red accent used for critical memory pressure and peak utilization (`#F87171`, opaque sRGB).
pub const ACCENT_RED: Color32 = Color32::from_rgb(248, 113, 113);

/// Maps a utilization percentage to a smooth perceptual heat color ramp.
///
/// Interpolates across four segments: idle teal-emerald (`0%..30%`),
/// moderate emerald-to-amber (`30%..60%`), elevated amber-to-orange
/// (`60%..82%`), and peak orange-to-crimson (`82%..=100%`).
///
/// # Parameters
/// - `pct`: Utilization percentage (`0.0..=100.0`, values outside are clamped).
///
/// # Returns
/// An opaque [`Color32`] representing the thermal intensity of `pct`.
pub fn usage_color(pct: f32) -> Color32 {
    let p = pct.clamp(0.0, 100.0);
    // Piecewise linear interpolation across four perceptual heat bands.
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

/// Returns a copy of `c` with its alpha channel replaced by `alpha`.
///
/// # Parameters
/// - `c`: Source sRGB color whose red, green, and blue channels are preserved.
/// - `alpha`: Replacement unmultiplied opacity in `0..=255` (`0` transparent, `255` opaque).
///
/// # Returns
/// A new [`Color32`] with the original RGB channels and the specified `alpha`.
pub fn with_alpha(c: Color32, alpha: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), alpha)
}

/// Linearly interpolates RGB channels between `a` and `b` by factor `t` in `0.0..=1.0`.
///
/// # Parameters
/// - `a`: Starting color returned when `t <= 0.0`.
/// - `b`: Ending color returned when `t >= 1.0`.
/// - `t`: Normalized blend factor (`0.0..=1.0`, clamped).
///
/// # Returns
/// An opaque [`Color32`] whose RGB channels are rounded linear interpolations between `a` and `b`.
pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let r = a.r() as f32 + (b.r() as f32 - a.r() as f32) * t;
    let g = a.g() as f32 + (b.g() as f32 - a.g() as f32) * t;
    let bl = a.b() as f32 + (b.b() as f32 - a.b() as f32) * t;
    Color32::from_rgb(r.round() as u8, g.round() as u8, bl.round() as u8)
}

/// Builds the standard elevated card [`egui::Frame`] used across dashboard sections.
///
/// Uses [`CARD_BG`] fill, a `1.0` pt [`CARD_BORDER`] stroke, `12` pt rounded corners,
/// and `14` pt uniform inner margin.
///
/// # Returns
/// Configured [`egui::Frame`] ready to wrap a dashboard card.
pub fn card_frame() -> egui::Frame {
    egui::Frame::NONE
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
}

/// Applies the OpenMacAnalysis dark theme palette to the global [`egui::Context`].
///
/// # Parameters
/// - `ctx`: Global `egui` context whose [`egui::Visuals`] are replaced with the custom dark palette.
pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();

    // Base canvas, panel, and recessed surface fills.
    visuals.window_fill = BG_BASE;
    visuals.panel_fill = BG_BASE;
    visuals.extreme_bg_color = WELL_BG;
    visuals.faint_bg_color = CARD_BG;

    // Interactive widget state styling (noninteractive, inactive, hovered, active).
    visuals.widgets.noninteractive.bg_fill = CARD_BG;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 36, 48);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_SECONDARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 50, 66);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.active.bg_fill = Color32::from_rgb(50, 62, 82);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);

    // Text and selectable-row highlight tint.
    visuals.selection.bg_fill = with_alpha(ACCENT_BLUE, 70);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_BLUE);
    ctx.set_visuals(visuals);
}
