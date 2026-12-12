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

//! About tab view featuring space-age diagnostic artwork, application metadata,
//! version, GitHub repository links, and the full Apache 2.0 license viewer.
//!
//! Embeds the pre-rendered diagnostic bay banner (`assets/about_banner.png`),
//! macOS app emblem (`assets/window_icon.png`), and the repository `LICENSE`
//! file at compile time, framing the metadata and license cards with custom
//! `egui::Painter` HUD corner reticles, holographic halo rings, circuit-trace
//! accents, and a glowing ECG telemetry pulse divider.

use std::io::Cursor;
use std::time::{Duration, Instant};

use egui::{Color32, ColorImage, CornerRadius, Margin, Pos2, Rect, Sense, Stroke, Ui, Vec2};

use crate::ui::theme::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_VIOLET, CARD_BG, CARD_BORDER,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG, with_alpha,
};
use crate::ui::widgets::draw_pill;
use crate::updater::UpdateStatus;

/// Embedded 960x540 diagnostic bay artwork displayed in the About hero showcase.
const ABOUT_BANNER_PNG: &[u8] = include_bytes!("../../assets/about_banner.png");

/// Embedded 256x256 futuristic macOS app icon displayed inside the holographic emblem frame.
const ABOUT_ICON_PNG: &[u8] = include_bytes!("../../assets/window_icon.png");

/// Full Apache License, Version 2.0 text embedded directly from the repository root `LICENSE`.
const APACHE_LICENSE_TEXT: &str = include_str!("../../LICENSE");

/// Application display name shown in the About hero card.
const APP_NAME: &str = "OpenMacAnalysis";

/// Package version injected by Cargo at compile time.
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Package authors string injected by Cargo at compile time.
const APP_AUTHORS: &str = env!("CARGO_PKG_AUTHORS");

/// Canonical GitHub repository URL injected by Cargo at compile time.
const APP_REPOSITORY: &str = env!("CARGO_PKG_REPOSITORY");

/// SPDX license identifier injected by Cargo at compile time.
const APP_LICENSE_SPDX: &str = env!("CARGO_PKG_LICENSE");

/// One-line package summary injected by Cargo at compile time.
const APP_DESCRIPTION: &str = env!("CARGO_PKG_DESCRIPTION");

/// Official Apache License 2.0 reference URL.
const APACHE_LICENSE_URL: &str = "https://www.apache.org/licenses/LICENSE-2.0";

/// Duration that clipboard copy confirmation banners remain visible.
const COPY_FEEDBACK_DURATION: Duration = Duration::from_secs(2);

/// Persistent UI state for the About tab, caching GPU-uploaded artwork textures
/// and transient clipboard copy notifications.
#[derive(Default)]
pub struct AboutViewState {
    /// Lazily uploaded GPU texture handle for `ABOUT_BANNER_PNG`.
    banner_tex: Option<egui::TextureHandle>,
    /// Lazily uploaded GPU texture handle for `ABOUT_ICON_PNG`.
    icon_tex: Option<egui::TextureHandle>,
    /// Guard preventing redundant PNG decode attempts once initialization has run.
    textures_initialized: bool,
    /// Optional `(label, timestamp)` tuple displaying brief `"Copied!"` confirmation feedback.
    copied_feedback: Option<(String, Instant)>,
}

impl AboutViewState {
    /// Ensures the embedded banner and icon PNGs have been decoded and uploaded
    /// to the `egui` texture atlas once per session.
    ///
    /// # Parameters
    /// - `self`: Mutable About view state receiving the cached texture handles.
    /// - `ctx`: Global `egui` context used to register GPU textures.
    fn ensure_textures(&mut self, ctx: &egui::Context) {
        if self.textures_initialized {
            return;
        }
        self.textures_initialized = true;

        if let Some(img) = decode_png_to_color_image(ABOUT_BANNER_PNG) {
            self.banner_tex = Some(ctx.load_texture(
                "openmac_about_banner",
                img,
                egui::TextureOptions::LINEAR,
            ));
        }
        if let Some(img) = decode_png_to_color_image(ABOUT_ICON_PNG) {
            self.icon_tex = Some(ctx.load_texture(
                "openmac_about_icon",
                img,
                egui::TextureOptions::LINEAR,
            ));
        }
    }

    /// Records a clipboard copy event so the corresponding button displays brief confirmation.
    ///
    /// # Parameters
    /// - `self`: Mutable About view state storing the confirmation token and timestamp.
    /// - `key`: Identifier of the copy action (`"repo"` or `"license"`).
    fn mark_copied(&mut self, key: &str) {
        self.copied_feedback = Some((key.to_string(), Instant::now()));
    }

    /// Checks whether the specified copy action is currently within its feedback window.
    ///
    /// # Parameters
    /// - `self`: About view state inspected for an active feedback timestamp.
    /// - `key`: Identifier of the copy action (`"repo"` or `"license"`).
    ///
    /// # Returns
    /// `true` if `key` was copied within [`COPY_FEEDBACK_DURATION`], otherwise `false`.
    fn is_recently_copied(&self, key: &str) -> bool {
        self.copied_feedback
            .as_ref()
            .is_some_and(|(k, ts)| k == key && ts.elapsed() < COPY_FEEDBACK_DURATION)
    }
}

/// Decodes an in-memory PNG byte slice into an `egui::ColorImage` with 8-bit RGBA pixels.
///
/// Expands paletted, grayscale, or RGB PNG inputs to tightly packed RGBA so the
/// resulting pixel buffer is directly uploadable via `egui::Context::load_texture`.
///
/// # Parameters
/// - `bytes`: Complete PNG file bytes embedded via `include_bytes!`.
///
/// # Returns
/// `Some(ColorImage)` on successful decoding, or `None` if the PNG payload is invalid.
fn decode_png_to_color_image(bytes: &[u8]) -> Option<ColorImage> {
    let mut decoder = png::Decoder::new(Cursor::new(bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    let rgba = &buf[..info.buffer_size()];
    Some(ColorImage::from_rgba_unmultiplied(
        [info.width as usize, info.height as usize],
        rgba,
    ))
}

/// Renders the complete About tab: space-age diagnostic hero card with app
/// metadata, version, GitHub repository panel, live GitHub release update status,
/// a glowing ECG telemetry pulse divider, and the framed Apache 2.0 License card.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the central scroll viewport.
/// - `ctx`: Global `egui` context used for texture uploads, clipboard writes, and URL launches.
/// - `update_status`: Latest result from the background GitHub release update-checker thread.
/// - `state`: Persistent [`AboutViewState`] caching GPU textures and copy feedback.
///
/// # Returns
/// `true` if the user clicked **Check Updates** to launch a new background check thread.
pub fn render_about_tab(
    ui: &mut Ui,
    ctx: &egui::Context,
    update_status: &UpdateStatus,
    state: &mut AboutViewState,
) -> bool {
    state.ensure_textures(ctx);

    // Keep repainting briefly while a "Copied!" button confirmation is counting down.
    if let Some((_, ts)) = &state.copied_feedback {
        if ts.elapsed() < COPY_FEEDBACK_DURATION {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    ui.spacing_mut().item_spacing.y = 12.0;

    // 1. Hero card: embedded space-age artwork + app name, version, GitHub repository & update checker.
    let check_updates_clicked = render_hero_identity_card(ui, ctx, update_status, state);

    // 2. Futuristic ECG telemetry heartbeat & circuit-trace divider.
    draw_ecg_telemetry_divider(ui, 34.0);

    // 3. Community mission, zero-telemetry privacy commitment, technical connections & privilege notice.
    render_description_and_privacy_card(ui);

    // 4. Framed open-source License card with Apache 2.0 summary and full scrollable text.
    render_license_card(ui, ctx, state);

    check_updates_clicked
}

/// Renders the top hero card pairing the diagnostic bay banner artwork and glowing
/// icon emblem with the application name, version, platform metadata, GitHub library,
/// and background update-check status.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context for opening external links and copying text.
/// - `update_status`: Latest [`UpdateStatus`] reported by the background updater thread.
/// - `state`: Mutable [`AboutViewState`] providing cached artwork textures and copy feedback.
///
/// # Returns
/// `true` when the user triggers a manual update check.
fn render_hero_identity_card(
    ui: &mut Ui,
    ctx: &egui::Context,
    update_status: &UpdateStatus,
    state: &mut AboutViewState,
) -> bool {
    let mut check_clicked = false;
    let inner = egui::Frame::NONE
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 70)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            let wide = ui.available_width() >= 840.0;
            if wide {
                // Two-column hero layout: artwork showcase on left, identity & GitHub on right.
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        render_banner_showcase(ui, state.banner_tex.as_ref());
                    });
                    cols[1].vertical(|ui| {
                        check_clicked =
                            render_app_and_github_column(ui, ctx, update_status, state);
                    });
                });
            } else {
                render_banner_showcase(ui, state.banner_tex.as_ref());
                ui.add_space(12.0);
                check_clicked = render_app_and_github_column(ui, ctx, update_status, state);
            }
        });

    // Overlay space-age corner HUD brackets and faint schematic accents around the hero card.
    let painter = ui.painter();
    paint_circuit_corner_accents(painter, inner.response.rect, ACCENT_CYAN, ACCENT_EMERALD);
    paint_hud_corners(painter, inner.response.rect, ACCENT_CYAN, ACCENT_EMERALD);

    check_clicked
}

/// Renders the diagnostic bay hero artwork inside a sleek HUD viewport frame
/// complete with targeting reticles and a bottom telemetry strip.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the hero card.
/// - `banner_tex`: Optional preloaded GPU texture handle for `ABOUT_BANNER_PNG`.
fn render_banner_showcase(ui: &mut Ui, banner_tex: Option<&egui::TextureHandle>) {
    let avail_w = ui.available_width().max(260.0);
    // Preserve the 16:9 aspect ratio of `assets/about_banner.png` within a balanced height cap.
    let target_w = avail_w;
    let target_h = (target_w * 9.0 / 16.0).clamp(180.0, 320.0);

    let (rect, _resp) = ui.allocate_exact_size(Vec2::new(target_w, target_h), Sense::hover());
    let painter = ui.painter();

    // Recessed obsidian viewport backdrop.
    painter.rect(
        rect,
        CornerRadius::same(10),
        WELL_BG,
        Stroke::new(1.2_f32, with_alpha(ACCENT_CYAN, 115)),
        egui::StrokeKind::Inside,
    );

    if let Some(tex) = banner_tex {
        let img_rect = rect.shrink(3.0);
        // Compute centered aspect-fill UV crop so the artwork fills the viewport without distortion.
        let tex_size = tex.size_vec2();
        let tex_aspect = tex_size.x / tex_size.y.max(1.0);
        let box_aspect = img_rect.width() / img_rect.height().max(1.0);
        let uv = if tex_aspect > box_aspect {
            let keep = (box_aspect / tex_aspect).clamp(0.1, 1.0);
            let pad = (1.0 - keep) * 0.5;
            Rect::from_min_max(Pos2::new(pad, 0.0), Pos2::new(1.0 - pad, 1.0))
        } else {
            let keep = (tex_aspect / box_aspect).clamp(0.1, 1.0);
            let pad = (1.0 - keep) * 0.5;
            Rect::from_min_max(Pos2::new(0.0, pad), Pos2::new(1.0, 1.0 - pad))
        };

        painter.image(tex.id(), img_rect, uv, Color32::WHITE);

        // Subtle translucent HUD telemetry strip along the bottom edge of the artwork.
        let hud_bar = Rect::from_min_max(
            Pos2::new(img_rect.left(), img_rect.bottom() - 24.0),
            img_rect.max,
        );
        painter.rect_filled(hud_bar, CornerRadius::same(0), Color32::from_rgba_unmultiplied(8, 12, 20, 178));
        painter.line_segment(
            [Pos2::new(hud_bar.left(), hud_bar.top()), Pos2::new(hud_bar.right(), hud_bar.top())],
            Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 95)),
        );

        // Glowing live-bay status dot + HUD diagnostic caption.
        let dot_center = Pos2::new(hud_bar.left() + 14.0, hud_bar.center().y);
        painter.circle_filled(dot_center, 5.5, with_alpha(ACCENT_EMERALD, 50));
        painter.circle_filled(dot_center, 2.8, ACCENT_EMERALD);

        painter.text(
            Pos2::new(hud_bar.left() + 26.0, hud_bar.center().y),
            egui::Align2::LEFT_CENTER,
            "DIAGNOSTIC BAY // SILICON TELEMETRY CORE",
            egui::FontId::monospace(10.0),
            with_alpha(ACCENT_CYAN, 225),
        );
        painter.text(
            Pos2::new(hud_bar.right() - 10.0, hud_bar.center().y),
            egui::Align2::RIGHT_CENTER,
            format!("REV {}", APP_VERSION),
            egui::FontId::monospace(10.0),
            with_alpha(TEXT_SECONDARY, 210),
        );

        // Crisp inner corner reticles over the viewport.
        paint_viewport_reticles(painter, img_rect.shrink(6.0), ACCENT_CYAN);
    } else {
        painter.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            "OpenMacAnalysis Diagnostic Artwork",
            egui::FontId::proportional(13.0),
            TEXT_MUTED,
        );
    }
}

/// Renders the right-hand identity column containing the glowing app emblem,
/// title, version badges, metadata table, GitHub repository & update-check panel,
/// and tech stack pills.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context for URL launch and clipboard copy actions.
/// - `update_status`: Latest [`UpdateStatus`] reported by the background updater thread.
/// - `state`: Mutable [`AboutViewState`] supplying the icon texture and copy state.
///
/// # Returns
/// `true` if the user clicked **Check Updates** to start a new background check.
fn render_app_and_github_column(
    ui: &mut Ui,
    ctx: &egui::Context,
    update_status: &UpdateStatus,
    state: &mut AboutViewState,
) -> bool {
    let mut check_updates_clicked = false;
    ui.add_space(2.0);

    // Top emblem + title + version header block.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        draw_holographic_icon_emblem(ui, state.icon_tex.as_ref(), 78.0);

        ui.vertical(|ui| {
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(APP_NAME)
                        .size(22.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                draw_pill(ui, ACCENT_CYAN, "Version", &format!("v{}", APP_VERSION));
            });

            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(APP_DESCRIPTION)
                    .size(12.5)
                    .color(TEXT_SECONDARY),
            );

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                draw_pill(ui, ACCENT_EMERALD, "License", APP_LICENSE_SPDX);
                draw_pill(ui, ACCENT_VIOLET, "Arch", "Apple Silicon (arm64)");
            });
        });
    });

    ui.add_space(10.0);

    // Compact metadata specification card.
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::Grid::new("about_metadata_grid")
                .num_columns(2)
                .spacing(Vec2::new(14.0, 5.0))
                .show(ui, |ui| {
                    metadata_row(ui, "Application", APP_NAME, TEXT_PRIMARY);
                    metadata_row(
                        ui,
                        "Version",
                        &format!("v{}  (Rust Edition 2024)", APP_VERSION),
                        ACCENT_CYAN,
                    );
                    metadata_row(ui, "Author", APP_AUTHORS, TEXT_PRIMARY);
                    metadata_row(
                        ui,
                        "Engine",
                        "Native macOS · wgpu Metal · IOKit / CoreWLAN / Mach",
                        TEXT_SECONDARY,
                    );
                });
        });

    ui.add_space(10.0);

    // Highlighted GitHub repository library box with clickable link and clipboard helper.
    let repo_frame = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.1_f32, with_alpha(ACCENT_CYAN, 115)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                draw_git_branch_emblem(ui, 18.0, ACCENT_CYAN);
                ui.label(
                    egui::RichText::new("GitHub Repository")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let copied = state.is_recently_copied("repo");
                    let copy_label = if copied { "Copied!" } else { "Copy URL" };
                    let copy_color = if copied { ACCENT_EMERALD } else { TEXT_SECONDARY };
                    let copy_btn = egui::Button::new(
                        egui::RichText::new(copy_label)
                            .size(11.0)
                            .strong()
                            .color(copy_color),
                    )
                    .fill(if copied {
                        with_alpha(ACCENT_EMERALD, 32)
                    } else {
                        CARD_BG
                    })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if copied { ACCENT_EMERALD } else { CARD_BORDER },
                    ))
                    .corner_radius(CornerRadius::same(6));
                    if ui.add(copy_btn).clicked() {
                        ctx.copy_text(APP_REPOSITORY.to_string());
                        state.mark_copied("repo");
                    }

                    let open_btn = egui::Button::new(
                        egui::RichText::new("Open on GitHub")
                            .size(11.0)
                            .strong()
                            .color(ACCENT_CYAN),
                    )
                    .fill(with_alpha(ACCENT_CYAN, 26))
                    .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 130)))
                    .corner_radius(CornerRadius::same(6));
                    if ui.add(open_btn).clicked() {
                        ctx.open_url(egui::OpenUrl::new_tab(APP_REPOSITORY));
                    }
                });
            });

            ui.add_space(5.0);
            ui.hyperlink_to(
                egui::RichText::new(APP_REPOSITORY)
                    .size(12.0)
                    .monospace()
                    .color(ACCENT_CYAN),
                APP_REPOSITORY,
            );

            ui.add_space(7.0);
            ui.separator();
            ui.add_space(5.0);

            // Live GitHub release version update status + on-demand background check trigger.
            check_updates_clicked = render_update_status_row(ui, ctx, update_status);
        });

    // Subtle left-edge neon accent bar on the GitHub box.
    let bar_rect = Rect::from_min_max(
        Pos2::new(repo_frame.response.rect.left() + 1.0, repo_frame.response.rect.top() + 8.0),
        Pos2::new(repo_frame.response.rect.left() + 3.5, repo_frame.response.rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar_rect, CornerRadius::same(2), ACCENT_CYAN);

    ui.add_space(8.0);

    // Built-with native technology strip.
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
        for (label, color) in [
            ("Rust", ACCENT_AMBER),
            ("eframe / egui", ACCENT_BLUE),
            ("wgpu Metal", ACCENT_CYAN),
            ("IOKit", ACCENT_EMERALD),
            ("CoreWLAN", ACCENT_VIOLET),
            ("Mach VM", ACCENT_CYAN),
            ("libproc", ACCENT_EMERALD),
        ] {
            draw_compact_tag(ui, label, color);
        }
    });

    check_updates_clicked
}

/// Renders the live GitHub update-checker status indicator and manual **Check Updates** button.
///
/// Displays the latest result delivered by the background `github-update-checker` thread
/// (checking spinner text, up-to-date badge, downloadable update notice, or error tooltip).
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the GitHub repository box.
/// - `ctx`: Global `egui` context used when opening release or download links.
/// - `status`: Current [`UpdateStatus`] stored on the root application state.
///
/// # Returns
/// `true` when the user clicks **Check Updates** to spawn a fresh background check thread.
fn render_update_status_row(
    ui: &mut Ui,
    ctx: &egui::Context,
    status: &UpdateStatus,
) -> bool {
    let mut check_clicked = false;

    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(7.0, 4.0);

        match status {
            UpdateStatus::Checking => {
                draw_status_dot(ui, ACCENT_CYAN);
                ui.label(
                    egui::RichText::new("Checking GitHub releases in background...")
                        .size(11.0)
                        .monospace()
                        .color(ACCENT_CYAN),
                );
            }
            UpdateStatus::UpToDate {
                latest_version,
                release_url,
            } => {
                draw_status_dot(ui, ACCENT_EMERALD);
                ui.label(
                    egui::RichText::new("Up to date")
                        .size(11.5)
                        .strong()
                        .color(ACCENT_EMERALD),
                );
                ui.hyperlink_to(
                    egui::RichText::new(format!("Latest GitHub release: {latest_version}"))
                        .size(11.0)
                        .monospace()
                        .color(TEXT_SECONDARY),
                    release_url,
                );
            }
            UpdateStatus::UpdateAvailable {
                latest_version,
                release_name,
                release_url,
                download_url,
                published_date,
                ..
            } => {
                draw_status_dot(ui, ACCENT_AMBER);
                let date_suffix = published_date
                    .as_deref()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                ui.label(
                    egui::RichText::new(format!("Update available: {latest_version}{date_suffix}"))
                        .size(11.5)
                        .strong()
                        .color(ACCENT_AMBER),
                )
                .on_hover_text(release_name);

                let target_url = download_url.as_deref().unwrap_or(release_url.as_str());
                let dl_btn = egui::Button::new(
                    egui::RichText::new("Download")
                        .size(10.5)
                        .strong()
                        .color(ACCENT_EMERALD),
                )
                .fill(with_alpha(ACCENT_EMERALD, 30))
                .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_EMERALD, 140)))
                .corner_radius(CornerRadius::same(6));
                if ui.add(dl_btn).clicked() {
                    ctx.open_url(egui::OpenUrl::new_tab(target_url));
                }

                let notes_btn = egui::Button::new(
                    egui::RichText::new("Release Notes")
                        .size(10.5)
                        .color(ACCENT_CYAN),
                )
                .fill(with_alpha(ACCENT_CYAN, 22))
                .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 110)))
                .corner_radius(CornerRadius::same(6));
                if ui.add(notes_btn).clicked() {
                    ctx.open_url(egui::OpenUrl::new_tab(release_url));
                }
            }
            UpdateStatus::Error(err) => {
                draw_status_dot(ui, ACCENT_AMBER);
                ui.label(
                    egui::RichText::new("Update check unavailable")
                        .size(11.0)
                        .color(ACCENT_AMBER),
                )
                .on_hover_text(err);
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let is_checking = matches!(status, UpdateStatus::Checking);
            let label = if is_checking {
                "Checking..."
            } else {
                "Check Updates"
            };
            let btn = egui::Button::new(
                egui::RichText::new(label)
                    .size(10.5)
                    .strong()
                    .color(if is_checking { TEXT_MUTED } else { TEXT_PRIMARY }),
            )
            .fill(CARD_BG)
            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
            .corner_radius(CornerRadius::same(6));
            if ui.add_enabled(!is_checking, btn).clicked() {
                check_clicked = true;
            }
        });
    });

    check_clicked
}

/// Paints a small glowing indicator circle for inline status rows without relying on Unicode glyphs.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `color`: Accent color for the status dot and soft halo.
fn draw_status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    let p = ui.painter();
    p.circle_filled(rect.center(), 4.6, with_alpha(color, 45));
    p.circle_filled(rect.center(), 2.6, color);
}

/// Renders one key/value specification row inside the About metadata grid.
///
/// # Parameters
/// - `ui`: Target `egui` grid layout region.
/// - `label`: Left-column field name rendered in muted secondary text.
/// - `value`: Right-column monospace value string.
/// - `value_color`: Foreground color applied to `value`.
fn metadata_row(ui: &mut Ui, label: &str, value: &str, value_color: Color32) {
    ui.label(egui::RichText::new(label).size(11.5).color(TEXT_MUTED));
    ui.label(
        egui::RichText::new(value)
            .size(11.5)
            .monospace()
            .color(value_color),
    );
    ui.end_row();
}

/// Renders the embedded app icon inside concentric glowing holographic pedestal
/// rings echoing the diagnostic bay banner artwork.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `icon_tex`: Optional preloaded GPU texture handle for `ABOUT_ICON_PNG`.
/// - `size`: Outer square allocation width and height in logical points.
fn draw_holographic_icon_emblem(ui: &mut Ui, icon_tex: Option<&egui::TextureHandle>, size: f32) {
    let (rect, _resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();
    let center = rect.center();
    let outer_r = size * 0.49;

    // Concentric futuristic halo glow + cardinal tick marks matching the banner's pedestal.
    painter.circle_filled(center, outer_r, with_alpha(ACCENT_CYAN, 16));
    painter.circle_stroke(
        center,
        outer_r,
        Stroke::new(1.1_f32, with_alpha(ACCENT_CYAN, 95)),
    );
    painter.circle_stroke(
        center,
        outer_r - 3.5,
        Stroke::new(1.0_f32, with_alpha(ACCENT_EMERALD, 75)),
    );

    let tick_len = 5.0;
    for (dx, dy) in [(1.0, 0.0), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)] {
        let p0 = Pos2::new(center.x + dx * (outer_r - 2.0), center.y + dy * (outer_r - 2.0));
        let p1 = Pos2::new(
            center.x + dx * (outer_r + tick_len * 0.45),
            center.y + dy * (outer_r + tick_len * 0.45),
        );
        painter.line_segment([p0, p1], Stroke::new(1.4_f32, ACCENT_CYAN));
    }

    // Draw the macOS squircle icon texture centered inside the holographic ring.
    if let Some(tex) = icon_tex {
        let icon_rect = Rect::from_center_size(center, Vec2::splat(size * 0.80));
        painter.image(
            tex.id(),
            icon_rect,
            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
            Color32::WHITE,
        );
    }
}

/// Paints a sleek vector Git branch icon using `egui::Painter` primitives.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `size`: Square icon extent in logical points.
/// - `color`: Accent stroke/fill color for the nodes and branch trace.
fn draw_git_branch_emblem(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let trunk_x = rect.left() + size * 0.30;
    let branch_x = rect.left() + size * 0.72;
    let top_y = rect.top() + size * 0.24;
    let mid_y = rect.center().y;
    let bot_y = rect.bottom() - size * 0.24;

    p.line_segment(
        [Pos2::new(trunk_x, top_y), Pos2::new(trunk_x, bot_y)],
        Stroke::new(1.6_f32, color),
    );
    p.line_segment(
        [Pos2::new(branch_x, top_y), Pos2::new(branch_x, mid_y)],
        Stroke::new(1.6_f32, color),
    );
    p.line_segment(
        [Pos2::new(branch_x, mid_y), Pos2::new(trunk_x, bot_y - 2.0)],
        Stroke::new(1.5_f32, with_alpha(color, 210)),
    );

    for node in [
        Pos2::new(trunk_x, top_y),
        Pos2::new(trunk_x, bot_y),
        Pos2::new(branch_x, top_y),
    ] {
        p.circle_filled(node, 2.7, WELL_BG);
        p.circle_stroke(node, 2.7, Stroke::new(1.5_f32, color));
    }
}

/// Paints a sleek futuristic vector shield badge for the License section header.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `size`: Square emblem extent in logical points.
/// - `color`: Primary accent color for the shield outline and inner core.
fn draw_license_shield_emblem(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let cx = rect.center().x;
    let w = size * 0.40;
    let top = rect.top() + 2.0;
    let shoulder = rect.top() + size * 0.24;
    let waist = rect.top() + size * 0.62;
    let tip = rect.bottom() - 2.0;

    let outline = vec![
        Pos2::new(cx, top),
        Pos2::new(cx + w, shoulder),
        Pos2::new(cx + w * 0.88, waist),
        Pos2::new(cx, tip),
        Pos2::new(cx - w * 0.88, waist),
        Pos2::new(cx - w, shoulder),
    ];

    p.add(egui::Shape::convex_polygon(
        outline.clone(),
        with_alpha(color, 34),
        Stroke::new(1.5_f32, color),
    ));

    // Inner diagnostic checkmark/pulse chevrons inside the shield.
    let c0 = Pos2::new(cx - w * 0.36, rect.center().y + 0.5);
    let c1 = Pos2::new(cx - w * 0.06, rect.center().y + w * 0.34);
    let c2 = Pos2::new(cx + w * 0.40, rect.center().y - w * 0.30);
    p.line_segment([c0, c1], Stroke::new(1.8_f32, color));
    p.line_segment([c1, c2], Stroke::new(1.8_f32, color));
}

/// Renders a compact glowing pill tag for technology stack and license permission badges.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `text`: Badge caption rendered in crisp monospace text.
/// - `color`: Accent color used for the painted indicator dot and subtle border tint.
fn draw_compact_tag(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::NONE
        .fill(with_alpha(color, 20))
        .stroke(Stroke::new(1.0_f32, with_alpha(color, 95)))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.0;
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
                ui.painter().circle_filled(dot_rect.center(), 2.8, color);
                ui.label(
                    egui::RichText::new(text)
                        .size(11.0)
                        .monospace()
                        .color(TEXT_PRIMARY),
                );
            });
        });
}

/// Draws a full-width futuristic ECG telemetry pulse and circuit-trace divider
/// connecting the hero identity section and the license section.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `height`: Vertical allocation height in logical points.
fn draw_ecg_telemetry_divider(ui: &mut Ui, height: f32) {
    let width = ui.available_width().max(240.0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    let painter = ui.painter();
    let cy = rect.center().y;
    let cx = rect.center().x;

    // Subtle horizontal guide rail and tiny tick graduations.
    let rail_left = rect.left() + 18.0;
    let rail_right = rect.right() - 18.0;
    painter.line_segment(
        [Pos2::new(rail_left, cy), Pos2::new(rail_right, cy)],
        Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 42)),
    );

    // Normalized ECG PQRST waveform offsets relative to center x and half-height.
    let amp = height * 0.42;
    let span = (width * 0.26).clamp(120.0, 260.0);
    let samples: &[(f32, f32)] = &[
        (-1.00, 0.00),
        (-0.62, 0.00),
        (-0.52, -0.18),
        (-0.44, 0.00),
        (-0.34, 0.00),
        (-0.28, 0.24),
        (-0.20, -0.96),
        (-0.12, 0.56),
        (-0.04, 0.00),
        (0.08, 0.00),
        (0.18, -0.32),
        (0.28, 0.00),
        (0.46, 0.00),
        (0.54, 0.16),
        (0.60, -0.52),
        (0.66, 0.24),
        (0.74, 0.00),
        (1.00, 0.00),
    ];

    let mut pts: Vec<Pos2> = Vec::with_capacity(samples.len());
    for &(nx, ny) in samples {
        pts.push(Pos2::new(cx + nx * span * 0.5, cy + ny * amp));
    }

    // Soft outer cyan glow followed by sharp inner pulse line.
    painter.add(egui::Shape::line(
        pts.clone(),
        Stroke::new(4.2_f32, with_alpha(ACCENT_CYAN, 42)),
    ));
    painter.add(egui::Shape::line(
        pts,
        Stroke::new(1.7_f32, ACCENT_CYAN),
    ));

    // Symmetric flanking PCB trace brackets & glowing via pads on left and right.
    let left_join = cx - span * 0.5;
    let right_join = cx + span * 0.5;
    for dir in [-1.0_f32, 1.0_f32] {
        let start_x = if dir < 0.0 { left_join } else { right_join };
        let outer_x = if dir < 0.0 {
            rail_left + 14.0
        } else {
            rail_right - 14.0
        };
        let elbow_x = start_x + dir * ((outer_x - start_x).abs() * 0.42).min(90.0);
        let trace_color = if dir < 0.0 { ACCENT_CYAN } else { ACCENT_EMERALD };

        let trace = vec![
            Pos2::new(start_x, cy),
            Pos2::new(elbow_x, cy),
            Pos2::new(elbow_x + dir * 10.0, cy - 6.0),
            Pos2::new(outer_x, cy - 6.0),
        ];
        painter.add(egui::Shape::line(
            trace,
            Stroke::new(1.2_f32, with_alpha(trace_color, 130)),
        ));

        // Glowing endpoint via pad + secondary telemetry dot.
        let pad = Pos2::new(outer_x, cy - 6.0);
        painter.circle_filled(pad, 5.5, with_alpha(trace_color, 45));
        painter.circle_filled(pad, 2.5, trace_color);

        let mid_pad = Pos2::new(start_x, cy);
        painter.circle_filled(mid_pad, 3.0, WELL_BG);
        painter.circle_stroke(mid_pad, 3.0, Stroke::new(1.3_f32, ACCENT_CYAN));
    }
}

/// Paints a sleek vector hexagonal diagnostic/privacy emblem for the About description card.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `size`: Square emblem extent in logical points.
/// - `color`: Accent stroke and core highlight color.
fn draw_privacy_core_emblem(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let r = size * 0.42;

    // Regular hexagon outline representing a sealed local diagnostic core.
    let mut hex = Vec::with_capacity(6);
    for k in 0..6 {
        let angle = (k as f32) * std::f32::consts::FRAC_PI_3 - std::f32::consts::FRAC_PI_2;
        hex.push(Pos2::new(c.x + r * angle.cos(), c.y + r * angle.sin()));
    }
    p.add(egui::Shape::convex_polygon(
        hex,
        with_alpha(color, 30),
        Stroke::new(1.5_f32, color),
    ));

    // Inner glowing node + vertical telemetry line.
    p.circle_filled(c, 3.0, color);
    p.circle_stroke(c, 5.5, Stroke::new(1.1_f32, with_alpha(color, 130)));
}

/// Renders the Community Mission, Privacy Guarantee, Technical Connections Summary,
/// and Privileged Diagnostics explanation card directly above the License section.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the About scroll viewport.
fn render_description_and_privacy_card(ui: &mut Ui) {
    let inner = egui::Frame::NONE
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 72)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // Card header with futuristic hexagonal core emblem and trust badges.
            ui.horizontal_wrapped(|ui| {
                draw_privacy_core_emblem(ui, 24.0, ACCENT_CYAN);
                ui.label(
                    egui::RichText::new("About OpenMacAnalysis")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(4.0);
                draw_compact_tag(ui, "Volunteer Community Project", ACCENT_CYAN);
                draw_compact_tag(ui, "Zero Telemetry", ACCENT_EMERALD);
                draw_compact_tag(ui, "100% Local Data Ownership", ACCENT_BLUE);
                draw_compact_tag(ui, "Privileged Diagnostics", ACCENT_VIOLET);
            });

            ui.add_space(8.0);

            // Community mission and privacy statement.
            ui.label(
                egui::RichText::new(
                    "OpenMacAnalysis is a volunteer-supported community project that brings \
                     powerful diagnostic tools to the Mac. It has no accounts, ads, analytics, \
                     or usage tracking, and it does not harvest your personal information. \
                     The app goes online only for the Speed Test, the network tools you run, \
                     and a version check on GitHub. What it reads about your Mac stays on your \
                     Mac, for you to view and own.",
                )
                .size(12.0)
                .color(TEXT_SECONDARY),
            );

            ui.add_space(10.0);

            // Responsive 2-column technical breakdown: Network Connections + Privileged Access.
            let wide = ui.available_width() >= 820.0;
            if wide {
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        render_technical_connections_panel(ui);
                        ui.add_space(10.0);
                        render_privacy_details_panel(ui);
                    });
                    cols[1].vertical(|ui| {
                        render_privileged_diagnostics_panel(ui);
                    });
                });
            } else {
                render_technical_connections_panel(ui);
                ui.add_space(10.0);
                render_privacy_details_panel(ui);
                ui.add_space(10.0);
                render_privileged_diagnostics_panel(ui);
            }
        });

    // Frame the description card with matching space-age cyan/violet HUD corners.
    let painter = ui.painter();
    paint_circuit_corner_accents(painter, inner.response.rect, ACCENT_CYAN, ACCENT_VIOLET);
    paint_hud_corners(painter, inner.response.rect, ACCENT_CYAN, ACCENT_VIOLET);
}

/// Renders the recessed Technical Connections Summary sub-panel detailing every local
/// interface and optional outbound endpoint used by OpenMacAnalysis.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the description card.
fn render_technical_connections_panel(ui: &mut Ui) {
    let panel = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 85)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(13, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                draw_status_dot(ui, ACCENT_CYAN);
                ui.label(
                    egui::RichText::new("Technical Connections Summary")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });

            ui.add_space(6.0);

            egui::Grid::new("about_tech_connections_grid")
                .num_columns(2)
                .spacing(Vec2::new(12.0, 5.0))
                .show(ui, |ui| {
                    tech_connection_row(
                        ui,
                        "System Readings",
                        "Read on this Mac through macOS APIs (Mach, sysctl, IOKit, CoreWLAN, libproc, getifaddrs); no internet connection needed",
                        ACCENT_EMERALD,
                    );
                    tech_connection_row(
                        ui,
                        "Speed Test",
                        "Tests against Apple (mensura.cdn-apple.com) or a nearby server you select. Opening the Speed Test contacts Apple and gets the server list from www.speedtest.net",
                        ACCENT_CYAN,
                    );
                    tech_connection_row(
                        ui,
                        "Network Tools",
                        "Ping, DNS, Traceroute, and Whois go online only when you run them, to look up or reach the target shown",
                        ACCENT_BLUE,
                    );
                    tech_connection_row(
                        ui,
                        "Version Check",
                        "Asks api.github.com for the latest release each time the app opens, and when you click Check Updates",
                        TEXT_SECONDARY,
                    );
                });
        });

    let bar = Rect::from_min_max(
        Pos2::new(panel.response.rect.left() + 1.0, panel.response.rect.top() + 8.0),
        Pos2::new(panel.response.rect.left() + 3.5, panel.response.rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), ACCENT_CYAN);
}

/// Renders the recessed privacy sub-panel explaining what the app reads, what it saves
/// and where, and what outside servers can see.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the description card.
fn render_privacy_details_panel(ui: &mut Ui) {
    let panel = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_EMERALD, 85)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(13, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                draw_status_dot(ui, ACCENT_EMERALD);
                ui.label(
                    egui::RichText::new("Your Privacy in Detail")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });

            ui.add_space(6.0);

            egui::Grid::new("about_privacy_details_grid")
                .num_columns(2)
                .spacing(Vec2::new(12.0, 5.0))
                .show(ui, |ui| {
                    tech_connection_row(
                        ui,
                        "What It Reads",
                        "Processes, hardware identifiers, and network details such as IP addresses and Wi-Fi names, only to display them to you",
                        ACCENT_EMERALD,
                    );
                    tech_connection_row(
                        ui,
                        "What It Saves",
                        "Speed Test history only: time, results, network interface, and server. Other readings are kept in memory and cleared when you quit",
                        ACCENT_CYAN,
                    );
                    tech_connection_row(
                        ui,
                        "Where It Is Saved",
                        "~/Library/Application Support/OpenMacAnalysis/speed_test_history.csv. You can open, copy, or delete this file at any time",
                        ACCENT_BLUE,
                    );
                    tech_connection_row(
                        ui,
                        "What Others See",
                        "Any server you connect to can see your IP address. GitHub and speedtest.net also receive the app name and version",
                        ACCENT_VIOLET,
                    );
                    tech_connection_row(
                        ui,
                        "Outside Services",
                        "Apple, GitHub, speedtest.net, and test server operators handle those requests under their own privacy policies",
                        TEXT_SECONDARY,
                    );
                });
        });

    let bar = Rect::from_min_max(
        Pos2::new(panel.response.rect.left() + 1.0, panel.response.rect.top() + 8.0),
        Pos2::new(panel.response.rect.left() + 3.5, panel.response.rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), ACCENT_EMERALD);
}

/// Renders one key/description row inside the Technical Connections Summary grid.
///
/// # Parameters
/// - `ui`: Target `egui` grid layout region.
/// - `label`: Left-column subsystem name.
/// - `detail`: Right-column wrapped explanation text.
/// - `label_color`: Accent foreground color for `label`.
fn tech_connection_row(ui: &mut Ui, label: &str, detail: &str, label_color: Color32) {
    ui.label(
        egui::RichText::new(label)
            .size(11.0)
            .strong()
            .color(label_color),
    );
    ui.add(
        egui::Label::new(
            egui::RichText::new(detail)
                .size(11.0)
                .color(TEXT_SECONDARY),
        )
        .wrap(),
    );
    ui.end_row();
}

/// Renders the recessed Privileged Diagnostics & App Store Sandboxing sub-panel explaining
/// why OpenMacAnalysis is distributed directly as an Apple-notarized open-source application.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the description card.
fn render_privileged_diagnostics_panel(ui: &mut Ui) {
    let panel = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_VIOLET, 85)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(13, 10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            ui.horizontal(|ui| {
                draw_status_dot(ui, ACCENT_VIOLET);
                ui.label(
                    egui::RichText::new("Privileged Diagnostics & App Store Sandboxing")
                        .size(12.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
            });

            ui.add_space(6.0);

            ui.add(
                egui::Label::new(
                    egui::RichText::new(
                        "OpenMacAnalysis is privileged in the sense that it shows process and \
                         hardware details that apps in Apple's App Store sandbox cannot. For that \
                         reason, it is distributed directly rather than through the Mac App Store. \
                         It runs under your normal user account, not as root. The sandbox limits:",
                    )
                    .size(11.0)
                    .color(TEXT_SECONDARY),
                )
                .wrap(),
            );

            ui.add_space(6.0);

            for (title, desc) in [
                (
                    "System Process Tree",
                    "Inspecting system-wide processes, parent-child dependencies, memory footprints, \
                     threads, file descriptors, and disk I/O via KERN_PROC_ALL and libproc is \
                     blocked inside App Store sandboxes.",
                ),
                (
                    "Hardware & USB Trees",
                    "Traversing full IOKit IOService, IODeviceTree, and IOUSB device hierarchies \
                     plus Metal IOAccelerator counters requires unsandboxed registry read access.",
                ),
                (
                    "Native Network Tools",
                    "Running built-in macOS diagnostics (/sbin/ping, /usr/sbin/traceroute, \
                     /usr/bin/dig, /usr/sbin/netstat, /usr/bin/networkQuality) is restricted for \
                     sandboxed App Store apps.",
                ),
            ] {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    draw_status_dot(ui, ACCENT_VIOLET);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(
                            egui::RichText::new(title)
                                .size(11.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(desc)
                                    .size(10.5)
                                    .color(TEXT_MUTED),
                            )
                            .wrap(),
                        );
                    });
                });
                ui.add_space(3.0);
            }
        });

    let bar = Rect::from_min_max(
        Pos2::new(panel.response.rect.left() + 1.0, panel.response.rect.top() + 8.0),
        Pos2::new(panel.response.rect.left() + 3.5, panel.response.rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), ACCENT_VIOLET);
}

/// Renders the open-source License card detailing the Apache License, Version 2.0
/// with permission badges, external reference link, copy action, and full scrollable text.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context used for clipboard copy and browser launch.
/// - `state`: Mutable [`AboutViewState`] tracking clipboard feedback state.
fn render_license_card(ui: &mut Ui, ctx: &egui::Context, state: &mut AboutViewState) {
    let inner = egui::Frame::NONE
        .fill(CARD_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_EMERALD, 68)))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // License card header with shield emblem, SPDX badge, and link/copy controls.
            ui.horizontal_wrapped(|ui| {
                draw_license_shield_emblem(ui, 24.0, ACCENT_EMERALD);
                ui.label(
                    egui::RichText::new("License")
                        .size(16.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new("Apache License, Version 2.0")
                        .size(14.5)
                        .strong()
                        .color(ACCENT_EMERALD),
                );
                ui.add_space(4.0);
                draw_pill(ui, ACCENT_CYAN, "SPDX", APP_LICENSE_SPDX);

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let copied = state.is_recently_copied("license");
                    let copy_label = if copied { "Copied!" } else { "Copy License" };
                    let copy_color = if copied { ACCENT_EMERALD } else { TEXT_SECONDARY };
                    let copy_btn = egui::Button::new(
                        egui::RichText::new(copy_label)
                            .size(11.0)
                            .strong()
                            .color(copy_color),
                    )
                    .fill(if copied {
                        with_alpha(ACCENT_EMERALD, 32)
                    } else {
                        WELL_BG
                    })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if copied { ACCENT_EMERALD } else { CARD_BORDER },
                    ))
                    .corner_radius(CornerRadius::same(6));
                    if ui.add(copy_btn).clicked() {
                        ctx.copy_text(APACHE_LICENSE_TEXT.to_string());
                        state.mark_copied("license");
                    }

                    let ref_btn = egui::Button::new(
                        egui::RichText::new("apache.org/licenses/LICENSE-2.0")
                            .size(11.0)
                            .monospace()
                            .color(ACCENT_EMERALD),
                    )
                    .fill(with_alpha(ACCENT_EMERALD, 22))
                    .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_EMERALD, 110)))
                    .corner_radius(CornerRadius::same(6));
                    if ui.add(ref_btn).clicked() {
                        ctx.open_url(egui::OpenUrl::new_tab(APACHE_LICENSE_URL));
                    }
                });
            });

            ui.add_space(8.0);

            // Key Apache 2.0 permissions and notice summary badges.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
                draw_compact_tag(ui, "Permissive Open Source", ACCENT_EMERALD);
                draw_compact_tag(ui, "Commercial Use", ACCENT_CYAN);
                draw_compact_tag(ui, "Modification", ACCENT_BLUE);
                draw_compact_tag(ui, "Distribution", ACCENT_CYAN);
                draw_compact_tag(ui, "Patent Grant", ACCENT_VIOLET);
                draw_compact_tag(ui, "License & Copyright Notice", ACCENT_AMBER);
            });

            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(
                    "Copyright 2026 Joel Blackthorne. Licensed under the Apache License, Version 2.0. \
                     Distributed on an \"AS IS\" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND.",
                )
                .size(11.5)
                .color(TEXT_SECONDARY),
            );

            ui.add_space(10.0);

            // Recessed monospace scroll container displaying the complete embedded LICENSE text.
            egui::Frame::NONE
                .fill(WELL_BG)
                .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                .corner_radius(CornerRadius::same(9))
                .inner_margin(Margin::same(12))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("about_apache_license_scroll")
                        .max_height(240.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(APACHE_LICENSE_TEXT)
                                        .size(11.0)
                                        .monospace()
                                        .color(TEXT_SECONDARY),
                                )
                                .wrap(),
                            );
                        });
                });
        });

    // Frame the license card with matching futuristic emerald/cyan HUD corners.
    let painter = ui.painter();
    paint_circuit_corner_accents(painter, inner.response.rect, ACCENT_EMERALD, ACCENT_CYAN);
    paint_hud_corners(painter, inner.response.rect, ACCENT_EMERALD, ACCENT_CYAN);
}

/// Paints glowing sci-fi HUD L-brackets and corner status dots around a card rectangle.
///
/// # Parameters
/// - `painter`: Active `egui::Painter` on the enclosing UI layer.
/// - `rect`: Outer bounding rectangle of the card to frame.
/// - `primary`: Accent color used for top-left and bottom-right brackets.
/// - `secondary`: Accent color used for top-right and bottom-left brackets.
fn paint_hud_corners(painter: &egui::Painter, rect: Rect, primary: Color32, secondary: Color32) {
    let inset = 2.0;
    let r = rect.shrink(inset);
    let len = 18.0;

    let corners: [(Pos2, f32, f32, Color32); 4] = [
        (r.left_top(), 1.0, 1.0, primary),
        (r.right_top(), -1.0, 1.0, secondary),
        (r.left_bottom(), 1.0, -1.0, secondary),
        (r.right_bottom(), -1.0, -1.0, primary),
    ];

    for (corner, dx, dy, col) in corners {
        let h_end = Pos2::new(corner.x + dx * len, corner.y);
        let v_end = Pos2::new(corner.x, corner.y + dy * len);
        let pts = vec![h_end, corner, v_end];

        // Soft glow pass + crisp foreground corner bracket.
        painter.add(egui::Shape::line(
            pts.clone(),
            Stroke::new(3.6_f32, with_alpha(col, 42)),
        ));
        painter.add(egui::Shape::line(pts, Stroke::new(1.6_f32, col)));

        // Subtle micro telemetry dot nested inside the bracket vertex.
        let dot = Pos2::new(corner.x + dx * 6.0, corner.y + dy * 6.0);
        painter.circle_filled(dot, 1.6, with_alpha(col, 175));
    }
}

/// Paints delicate inner targeting reticles inside the banner artwork viewport.
///
/// # Parameters
/// - `painter`: Active `egui::Painter` targeting the banner viewport.
/// - `rect`: Inset rectangle inside the artwork image bounds.
/// - `color`: Accent color for the translucent targeting ticks.
fn paint_viewport_reticles(painter: &egui::Painter, rect: Rect, color: Color32) {
    let len = 11.0;
    let stroke = Stroke::new(1.2_f32, with_alpha(color, 170));
    for (corner, dx, dy) in [
        (rect.left_top(), 1.0_f32, 1.0_f32),
        (rect.right_top(), -1.0_f32, 1.0_f32),
    ] {
        painter.line_segment(
            [corner, Pos2::new(corner.x + dx * len, corner.y)],
            stroke,
        );
        painter.line_segment(
            [corner, Pos2::new(corner.x, corner.y + dy * len)],
            stroke,
        );
    }
}

/// Paints low-contrast PCB circuit trace accents along the top and bottom edges of a card
/// to extend the futuristic aesthetic without competing with foreground typography.
///
/// # Parameters
/// - `painter`: Active `egui::Painter` on the card's layer.
/// - `rect`: Outer bounding rectangle of the card.
/// - `primary`: Accent color for top-edge trace segments.
/// - `secondary`: Accent color for bottom-edge trace segments.
fn paint_circuit_corner_accents(
    painter: &egui::Painter,
    rect: Rect,
    primary: Color32,
    secondary: Color32,
) {
    let top_y = rect.top() + 1.0;
    let bot_y = rect.bottom() - 1.0;
    let cx = rect.center().x;
    let span = (rect.width() * 0.14).clamp(48.0, 120.0);

    // Top centered accent rail with tiny chamfered notches.
    let top_pts = vec![
        Pos2::new(cx - span, top_y),
        Pos2::new(cx - span + 8.0, top_y + 3.5),
        Pos2::new(cx + span - 8.0, top_y + 3.5),
        Pos2::new(cx + span, top_y),
    ];
    painter.add(egui::Shape::line(
        top_pts,
        Stroke::new(1.1_f32, with_alpha(primary, 95)),
    ));

    // Bottom centered accent rail echoing the top frame.
    let bot_pts = vec![
        Pos2::new(cx - span * 0.85, bot_y),
        Pos2::new(cx - span * 0.85 + 8.0, bot_y - 3.5),
        Pos2::new(cx + span * 0.85 - 8.0, bot_y - 3.5),
        Pos2::new(cx + span * 0.85, bot_y),
    ];
    painter.add(egui::Shape::line(
        bot_pts,
        Stroke::new(1.1_f32, with_alpha(secondary, 85)),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that the embedded banner and icon PNG assets decode cleanly to non-empty RGBA images.
    #[test]
    fn embedded_artwork_decodes_cleanly() {
        let banner = decode_png_to_color_image(ABOUT_BANNER_PNG)
            .expect("embedded about_banner.png must decode");
        assert!(banner.size[0] >= 640 && banner.size[1] >= 360);

        let icon = decode_png_to_color_image(ABOUT_ICON_PNG)
            .expect("embedded window_icon.png must decode");
        assert_eq!(icon.size, [256, 256]);
    }

    /// Verifies that Cargo metadata and the embedded Apache 2.0 license text are populated.
    #[test]
    fn metadata_and_license_are_embedded() {
        assert!(!APP_VERSION.is_empty());
        assert!(APP_REPOSITORY.contains("github.com/darkernoise/OpenMacAnalysis"));
        assert_eq!(APP_LICENSE_SPDX, "Apache-2.0");
        assert!(APACHE_LICENSE_TEXT.contains("Apache License"));
        assert!(APACHE_LICENSE_TEXT.contains("Version 2.0"));
    }
}
