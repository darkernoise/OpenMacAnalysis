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
//! control to `ui::OpenMacApp`, which presents live System Usage, System
//! Information (IOKit device and USB trees), Network (CoreWLAN & BSD
//! interface), and Processes (dependency tree & diagnostics) views.
//!
//! Supports optional CLI flags:
//! - `--redact`: Masks sensitive machine identifiers (serial numbers, UUIDs,
//!   hostnames, IP/MAC addresses, Wi-Fi SSIDs, and local usernames).
//! - `--capture-screenshots <dir>`: Captures redacted PNG screenshots of all
//!   four tabs into `<dir>` and exits automatically.

/// Native macOS telemetry collectors, snapshots, and privacy redaction helpers.
mod metrics;
/// Desktop user interface views, styling, and application state machine.
mod ui;

use std::path::PathBuf;

use eframe::egui;

/// Application entry point configuring CLI launch options and the native macOS desktop viewport.
///
/// # Returns
///
/// Returns `Ok(())` when the native window event loop exits cleanly, or an
/// `eframe::Error` if graphics/window initialization fails.
fn main() -> eframe::Result {
    let mut redact = false;
    let mut capture_dir: Option<PathBuf> = None;

    // Parse optional CLI flags; automated screenshot capture always enables redaction.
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

    // Configure initial and minimum window dimensions in logical screen points.
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("OpenMacAnalysis")
            .with_inner_size([1240.0, 980.0])
            .with_min_inner_size([720.0, 620.0]),
        ..Default::default()
    };

    // Hand off lifecycle and rendering control to the native eframe event loop.
    eframe::run_native(
        "OpenMacAnalysis",
        options,
        Box::new(move |cc| Ok(Box::new(ui::OpenMacApp::new(cc, launch_cfg)))),
    )
}
