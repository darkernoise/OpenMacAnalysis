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

//! OpenMacAnalysis — Native Apple Silicon macOS telemetry and system analysis suite.
//!
//! Launches the `eframe`/`egui` (`wgpu` Metal-backed) desktop window and hands
//! control to [`ui::OpenMacApp`], which presents live System Usage, System
//! Information (IOKit device and USB trees), Network (CoreWLAN & BSD
//! interface), Processes (dependency tree & diagnostics), Tools (Ping, DNS
//! Query, Route Display, Whois, Speed Test), and About views.
//!
//! Supports optional CLI flags:
//! - `--redact`: Masks sensitive machine identifiers (serial numbers, UUIDs,
//!   hostnames, IP/MAC addresses, Wi-Fi SSIDs, and local usernames).
//! - `--capture-screenshots <dir>`: Captures redacted PNG screenshots of all
//!   tabs into `<dir>` and exits automatically.

mod metrics;
mod ui;
mod updater;

use std::io::Cursor;
use std::path::PathBuf;

use eframe::egui;

/// Embedded 256×256 RGBA PNG window/Dock icon so direct `cargo run` launches
/// display the custom futuristic app icon alongside the `.app` bundle's `.icns`.
const WINDOW_ICON_PNG: &[u8] = include_bytes!("../assets/window_icon.png");

/// Decodes [`WINDOW_ICON_PNG`] into an [`egui::IconData`] buffer for the native viewport.
///
/// # Returns
/// `Some(egui::IconData)` containing tightly packed 8-bit RGBA pixels on success,
/// or `None` if decoding fails.
fn load_window_icon() -> Option<egui::IconData> {
    let mut decoder = png::Decoder::new(Cursor::new(WINDOW_ICON_PNG));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let buf_size = reader.output_buffer_size()?;
    let mut buf = vec![0u8; buf_size];
    let info = reader.next_frame(&mut buf).ok()?;
    let rgba = buf[..info.buffer_size()].to_vec();
    Some(egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    })
}

/// Application entry point configuring the native macOS desktop viewport.
///
/// Parses optional CLI flags (`--redact`, `--capture-screenshots <dir>`), builds a
/// [`ui::LaunchConfig`], attaches the embedded window icon, and starts the `eframe`
/// event loop with a `1240×980` default window (`720×620` minimum).
///
/// # Returns
/// `Ok(())` when the native window closes cleanly, or an `eframe::Error` if GPU/window
/// initialization fails.
fn main() -> eframe::Result {
    let mut redact = false;
    let mut capture_dir: Option<PathBuf> = None;

    // Parse optional CLI flags; `--capture-screenshots` implies `--redact` so
    // generated documentation images never leak private host or network data.
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--redact" => redact = true,
            "--capture-screenshots" => {
                if let Some(dir) = args.next() {
                    capture_dir = Some(PathBuf::from(dir));
                    redact = true;
                }
            }
            _ => {}
        }
    }

    let launch_cfg = ui::LaunchConfig {
        redact,
        capture_dir,
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("OpenMacAnalysis")
        .with_inner_size([1240.0, 980.0])
        .with_min_inner_size([720.0, 620.0]);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    // Configure native window geometry, icon, and title; default backend uses Metal via `wgpu`.
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "OpenMacAnalysis",
        options,
        Box::new(move |cc| Ok(Box::new(ui::OpenMacApp::new(cc, launch_cfg)))),
    )
}
