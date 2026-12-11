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
//! Information (IOKit device and USB trees), and Network (CoreWLAN & BSD
//! interface) views.

mod metrics;
mod ui;

use eframe::egui;

/// Application entry point configuring the native macOS desktop viewport.
fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("OpenMacAnalysis")
            .with_inner_size([1180.0, 900.0])
            .with_min_inner_size([720.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        "OpenMacAnalysis",
        options,
        Box::new(|cc| Ok(Box::new(ui::OpenMacApp::new(cc)))),
    )
}
