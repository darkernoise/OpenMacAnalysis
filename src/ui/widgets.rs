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

//! Custom `egui::Painter` telemetry widgets shared across OpenMacAnalysis tabs.
//!
//! Includes heat-colored CPU/GPU core tiles ([`draw_core_tile`]), compact status
//! pills ([`draw_pill`]), multi-series anti-aliased time-series area graphs with
//! interactive hover crosshairs ([`draw_time_series_graph`]), horizontal storage
//! capacity bars ([`draw_storage_bar`]), and inline trend sparklines
//! ([`draw_mini_sparkline`]).

use egui::{
    Align2, Color32, CornerRadius, FontId, Mesh, Pos2, Rect, Sense, Shape, Stroke, StrokeKind, Ui,
    Vec2, epaint::Vertex,
};

use super::theme::{
    CARD_BORDER, GRID_LINE, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG, usage_color,
    with_alpha,
};

/// Draws a single graphical core tile with heat-based color fill and crisp numeric percentage.
pub fn draw_core_tile(
    ui: &mut Ui,
    size: Vec2,
    label: &str,
    pct: f32,
    sub_label: Option<&str>,
    tooltip: impl FnOnce(&mut Ui),
) {
    let (rect, response) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);

    let clamped = pct.clamp(0.0, 100.0);
    let color = usage_color(clamped);
    let corner = CornerRadius::same(8);

    // Base dark well
    painter.rect_filled(rect, corner, WELL_BG);

    // Subtle full-tile ambient heat tint
    let ambient_alpha = (18.0 + (clamped / 100.0) * 52.0) as u8;
    painter.rect_filled(rect, corner, with_alpha(color, ambient_alpha));

    // Vertical fill rising from bottom proportional to utilization
    let fill_frac = (clamped / 100.0).clamp(0.0, 1.0);
    if fill_frac > 0.005 {
        let fill_h = (rect.height() - 2.0) * fill_frac;
        let fill_rect = Rect::from_min_max(
            Pos2::new(rect.left() + 1.0, rect.bottom() - 1.0 - fill_h),
            Pos2::new(rect.right() - 1.0, rect.bottom() - 1.0),
        );
        let fill_alpha = (46.0 + fill_frac * 90.0) as u8;
        painter.rect_filled(fill_rect, CornerRadius::same(6), with_alpha(color, fill_alpha));

        // Bright top meniscus line on the bar
        painter.line_segment(
            [
                Pos2::new(fill_rect.left() + 3.0, fill_rect.top()),
                Pos2::new(fill_rect.right() - 3.0, fill_rect.top()),
            ],
            Stroke::new(1.5_f32, with_alpha(color, 210)),
        );
    }

    // Border tinted by utilization (brighter on hover)
    let border_alpha = if response.hovered() { 230 } else { 115 };
    painter.rect_stroke(
        rect,
        corner,
        Stroke::new(
            if response.hovered() { 1.5_f32 } else { 1.0_f32 },
            with_alpha(color, border_alpha),
        ),
        StrokeKind::Inside,
    );

    // Top-left core label (e.g., C0, G0)
    painter.text(
        Pos2::new(rect.left() + 6.0, rect.top() + 5.0),
        Align2::LEFT_TOP,
        label,
        FontId::monospace(10.0),
        TEXT_SECONDARY,
    );

    // Optional top-right short badge (e.g., S / P / E)
    if let Some(sub) = sub_label {
        painter.text(
            Pos2::new(rect.right() - 6.0, rect.top() + 5.0),
            Align2::RIGHT_TOP,
            sub,
            FontId::proportional(9.5),
            with_alpha(color, 210),
        );
    }

    // Bold numeric percentage readout
    let num_text = if clamped >= 99.5 {
        "100%".to_string()
    } else {
        format!("{:.0}%", clamped)
    };
    painter.text(
        Pos2::new(rect.center().x, rect.center().y + 6.0),
        Align2::CENTER_CENTER,
        num_text,
        FontId::monospace(15.5),
        TEXT_PRIMARY,
    );

    response.on_hover_ui(tooltip);
}

/// Draws a small rounded metric pill with a colored status dot.
pub fn draw_pill(ui: &mut Ui, dot_color: Color32, label: &str, value: &str) {
    let frame = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(7))
        .inner_margin(egui::Margin::symmetric(8, 4));

    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
            ui.painter()
                .circle_filled(dot_rect.center(), 3.3, dot_color);
            ui.label(
                egui::RichText::new(label)
                    .size(11.0)
                    .color(TEXT_MUTED),
            );
            ui.label(
                egui::RichText::new(value)
                    .size(11.5)
                    .monospace()
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
    });
}

/// Descriptor for a single plotted data series inside [`draw_time_series_graph`].
pub struct GraphSeries<'a> {
    /// Series legend/tooltip label.
    pub name: &'a str,
    /// Ordered numeric data points (oldest to newest).
    pub values: &'a [f32],
    /// Primary stroke and highlight dot color.
    pub color: Color32,
    /// Top alpha opacity (`0..=255`) for the vertical gradient area fill (`0` disables fill).
    pub fill_alpha: u8,
    /// Polyline stroke thickness in logical points.
    pub stroke_width: f32,
}

/// Draws a smooth, anti-aliased multi-series time-series area graph with gridlines and hover readout.
pub fn draw_time_series_graph(
    ui: &mut Ui,
    height: f32,
    max_y: f32,
    y_formatter: impl Fn(f32) -> String,
    series: &[GraphSeries<'_>],
) {
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, response) = ui.allocate_exact_size(desired, Sense::hover());
    let painter = ui.painter_at(rect);

    let corner = CornerRadius::same(8);
    painter.rect_filled(rect, corner, WELL_BG);
    painter.rect_stroke(rect, corner, Stroke::new(1.0_f32, CARD_BORDER), StrokeKind::Inside);

    let left_pad = 54.0;
    let right_pad = 12.0;
    let top_pad = 12.0;
    let bottom_pad = 16.0;

    let plot = Rect::from_min_max(
        Pos2::new(rect.left() + left_pad, rect.top() + top_pad),
        Pos2::new(rect.right() - right_pad, rect.bottom() - bottom_pad),
    );
    if plot.width() <= 10.0 || plot.height() <= 10.0 {
        return;
    }

    let safe_max_y = max_y.max(0.001);

    // Horizontal grid lines (0%, 25%, 50%, 75%, 100% of max_y)
    let ticks = 4usize;
    for i in 0..=ticks {
        let frac = i as f32 / ticks as f32;
        let y = plot.bottom() - frac * plot.height();
        let line_color = if i == 0 { CARD_BORDER } else { GRID_LINE };
        painter.line_segment(
            [Pos2::new(plot.left(), y), Pos2::new(plot.right(), y)],
            Stroke::new(1.0_f32, line_color),
        );
        let label_val = frac * safe_max_y;
        painter.text(
            Pos2::new(plot.left() - 6.0, y),
            Align2::RIGHT_CENTER,
            y_formatter(label_val),
            FontId::monospace(10.0),
            TEXT_MUTED,
        );
    }

    let max_samples = series
        .iter()
        .map(|s| s.values.len())
        .max()
        .unwrap_or(0)
        .max(2);

    // Draw each series with vertical gradient area mesh + crisp polyline
    for s in series {
        if s.values.is_empty() {
            continue;
        }
        let n = s.values.len();
        let mut points = Vec::with_capacity(n);
        for (i, &v) in s.values.iter().enumerate() {
            // Right-align points so new samples enter from the right edge cleanly
            let slot = max_samples - n + i;
            let x = plot.left() + (slot as f32 / (max_samples - 1) as f32) * plot.width();
            let norm = (v / safe_max_y).clamp(0.0, 1.0);
            let y = plot.bottom() - norm * plot.height();
            points.push(Pos2::new(x, y));
        }

        // Translucent gradient area fill under curve
        if points.len() >= 2 && s.fill_alpha > 0 {
            let mut mesh = Mesh::default();
            let top_color = with_alpha(s.color, s.fill_alpha);
            let bot_color = with_alpha(s.color, 6);
            for (idx, p) in points.iter().enumerate() {
                let base_i = (idx * 2) as u32;
                mesh.vertices.push(Vertex {
                    pos: *p,
                    uv: Pos2::ZERO,
                    color: top_color,
                });
                mesh.vertices.push(Vertex {
                    pos: Pos2::new(p.x, plot.bottom()),
                    uv: Pos2::ZERO,
                    color: bot_color,
                });
                if idx + 1 < points.len() {
                    mesh.indices.extend_from_slice(&[
                        base_i,
                        base_i + 1,
                        base_i + 2,
                        base_i + 1,
                        base_i + 3,
                        base_i + 2,
                    ]);
                }
            }
            painter.add(Shape::mesh(mesh));
        }

        if points.len() >= 2 {
            painter.add(Shape::line(
                points.clone(),
                Stroke::new(s.stroke_width, s.color),
            ));
        }

        // Live endpoint glow dot
        if let Some(&last) = points.last() {
            painter.circle_filled(last, 4.5, with_alpha(s.color, 55));
            painter.circle_filled(last, 2.5, s.color);
        }
    }

    // Hover vertical guide and values tooltip
    if let Some(hover_pos) = response.hover_pos() {
        if plot.contains(hover_pos) {
            let t = ((hover_pos.x - plot.left()) / plot.width()).clamp(0.0, 1.0);
            let hovered_slot = (t * (max_samples - 1) as f32).round() as usize;
            let guide_x =
                plot.left() + (hovered_slot as f32 / (max_samples - 1) as f32) * plot.width();
            painter.line_segment(
                [Pos2::new(guide_x, plot.top()), Pos2::new(guide_x, plot.bottom())],
                Stroke::new(1.0_f32, with_alpha(TEXT_SECONDARY, 110)),
            );

            for s in series {
                let n = s.values.len();
                let start_slot = max_samples - n;
                if hovered_slot >= start_slot && hovered_slot - start_slot < n {
                    let val = s.values[hovered_slot - start_slot];
                    let norm = (val / safe_max_y).clamp(0.0, 1.0);
                    let y = plot.bottom() - norm * plot.height();
                    painter.circle_filled(Pos2::new(guide_x, y), 3.8, s.color);
                }
            }

            response.on_hover_ui_at_pointer(|ui| {
                ui.set_min_width(140.0);
                for s in series {
                    let n = s.values.len();
                    let start_slot = max_samples - n;
                    if hovered_slot >= start_slot && hovered_slot - start_slot < n {
                        let val = s.values[hovered_slot - start_slot];
                        ui.horizontal(|ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 3.2, s.color);
                            ui.label(egui::RichText::new(s.name).size(11.5).color(TEXT_SECONDARY));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.label(
                                    egui::RichText::new(y_formatter(val))
                                        .size(11.5)
                                        .monospace()
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                );
                            });
                        });
                    }
                }
            });
        }
    }
}

/// Draws a sleek horizontal storage capacity bar with usage color, numeric percentage, and hover details.
pub fn draw_storage_bar(
    ui: &mut Ui,
    name: &str,
    mount_point: &str,
    fs_type: &str,
    used_pct: f32,
    used_label: &str,
    free_label: &str,
    total_label: &str,
) {
    let color = usage_color(used_pct);
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new(name)
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.label(
                egui::RichText::new(fs_type.to_uppercase())
                    .size(10.0)
                    .monospace()
                    .color(TEXT_MUTED),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    egui::RichText::new(format!("{:.1}%", used_pct))
                        .size(12.0)
                        .monospace()
                        .strong()
                        .color(color),
                );
                ui.label(
                    egui::RichText::new(format!("{used_label} / {total_label} ({free_label} free)"))
                        .size(11.0)
                        .color(TEXT_SECONDARY),
                );
            });
        });

        let bar_h = 12.0;
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), bar_h), Sense::hover());
        let painter = ui.painter_at(rect);
        let corner = CornerRadius::same(6);
        painter.rect_filled(rect, corner, WELL_BG);
        painter.rect_stroke(rect, corner, Stroke::new(1.0_f32, CARD_BORDER), StrokeKind::Inside);

        let fill_w = (rect.width() - 2.0) * (used_pct / 100.0).clamp(0.0, 1.0);
        if fill_w > 2.0 {
            let fill_rect = Rect::from_min_max(
                Pos2::new(rect.left() + 1.0, rect.top() + 1.0),
                Pos2::new(rect.left() + 1.0 + fill_w, rect.bottom() - 1.0),
            );
            painter.rect_filled(fill_rect, CornerRadius::same(5), color);
        }

        response.on_hover_ui(|ui| {
            ui.label(egui::RichText::new(name).strong().color(TEXT_PRIMARY));
            ui.separator();
            ui.monospace(format!("Mount:      {mount_point}"));
            ui.monospace(format!("Filesystem: {fs_type}"));
            ui.monospace(format!("Used:       {used_label} ({used_pct:.1}%)"));
            ui.monospace(format!("Available:  {free_label}"));
            ui.monospace(format!("Capacity:   {total_label}"));
        });
    });
}

/// Draws a compact inline sparkline for header trend glanceability.
pub fn draw_mini_sparkline(ui: &mut Ui, size: Vec2, values: &[f32], color: Color32) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let painter = ui.painter_at(rect);
    let corner = CornerRadius::same(5);
    painter.rect_filled(rect, corner, WELL_BG);
    painter.rect_stroke(rect, corner, Stroke::new(1.0_f32, CARD_BORDER), StrokeKind::Inside);

    if values.len() < 2 {
        return;
    }

    let inner = rect.shrink2(Vec2::new(3.0, 3.0));
    let n = values.len();
    let mut pts = Vec::with_capacity(n);
    for (i, &v) in values.iter().enumerate() {
        let x = inner.left() + (i as f32 / (n - 1) as f32) * inner.width();
        let norm = (v / 100.0).clamp(0.0, 1.0);
        let y = inner.bottom() - norm * inner.height();
        pts.push(Pos2::new(x, y));
    }

    painter.add(Shape::line(pts, Stroke::new(1.4_f32, color)));
}
