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

//! Main application shell, tab strip navigation, and System Usage dashboard view.
//!
//! Coordinates the top hardware header bar, refresh/pause sampling controls,
//! the six-tab navigation strip (`System Usage`, `System Information`,
//! `Network`, `Processes`, `Tools`, and `About`), asynchronous background
//! scanning for IOKit device trees, automated screenshot capture, and the
//! primary graphical dashboard cards (CPU Cores, Graphics Cores, Memory Usage,
//! and Disk Usage & I/O).

pub mod about_view;
pub mod network_view;
pub mod processes_view;
pub mod sysinfo_view;
pub mod theme;
pub mod tools_view;
pub mod widgets;

use std::fs::File;
use std::io::BufWriter;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use egui::{CornerRadius, Stroke, Ui, Vec2};

use crate::metrics::memory::MemoryPressure;
use crate::metrics::processes::{ProcessCollector, ProcessSnapshot};
use crate::metrics::redact::{
    redact_process_snapshot, redact_sysinfo_snapshot, redact_system_snapshot,
};
use crate::metrics::sysinfo::SystemInfoSnapshot;
use crate::metrics::{
    DEFAULT_HISTORY_LEN, SystemSnapshot, TelemetryEngine, format_disk_bytes, format_ram_bytes,
    format_throughput,
};
use crate::updater::{GITHUB_RELEASES_WEB_URL, UpdateStatus, spawn_update_check};
use about_view::{AboutViewState, render_about_tab};
use network_view::{NetworkViewState, render_network_tab};
use processes_view::{ProcessesViewState, render_processes_tab};
use sysinfo_view::{SysInfoViewState, render_sysinfo_tab};
use tools_view::{ActiveTool, ToolsViewState, render_tools_tab};
use theme::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_ORANGE, ACCENT_RED,
    ACCENT_VIOLET, CARD_BORDER, HEADER_BG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG,
    apply_theme, card_frame, usage_color, with_alpha,
};
use widgets::{
    GraphSeries, draw_core_tile, draw_mini_sparkline, draw_pill, draw_storage_bar,
    draw_time_series_graph,
};

/// Top-level tab strip sections for OpenMacAnalysis.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToolSection {
    /// Live graphical CPU, GPU, Memory, and Disk dashboard.
    SystemUsage,
    /// Hardware & OS details with full System Devices and USB Devices trees.
    SystemInfo,
    /// Wireless connection speed graph, radio/routing details, and network interfaces.
    Network,
    /// Full macOS system process dependency tree and per-process diagnostics.
    Processes,
    /// Built-in network diagnostic tools (Ping, DNS Query, Route Display, Whois, Speed Test).
    Tools,
    /// Application identity, version, GitHub repository, Apache 2.0 license, and futuristic artwork.
    About,
}

impl ToolSection {
    /// Returns the human-readable tab strip title for this section.
    ///
    /// # Parameters
    /// - `self`: Top-level tab section variant.
    ///
    /// # Returns
    /// Static display label rendered inside the navigation tab button.
    fn label(self) -> &'static str {
        match self {
            ToolSection::SystemUsage => "System Usage",
            ToolSection::SystemInfo => "System Information",
            ToolSection::Network => "Network",
            ToolSection::Processes => "Processes",
            ToolSection::Tools => "Tools",
            ToolSection::About => "About",
        }
    }
}

/// Configurable live telemetry polling cadence selectable from the header bar.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RefreshRate {
    /// High-frequency sampling every `500` ms (`2` Hz).
    Fast,
    /// Default balanced sampling every `1000` ms (`1` Hz).
    Normal,
    /// Low-overhead sampling every `2000` ms (`0.5` Hz).
    Slow,
}

impl RefreshRate {
    /// Converts the selected refresh preset into a wall-clock sampling interval.
    ///
    /// # Parameters
    /// - `self`: Refresh cadence preset.
    ///
    /// # Returns
    /// [`Duration`] between successive telemetry samples.
    fn duration(self) -> Duration {
        match self {
            RefreshRate::Fast => Duration::from_millis(500),
            RefreshRate::Normal => Duration::from_secs(1),
            RefreshRate::Slow => Duration::from_secs(2),
        }
    }

    /// Returns the compact interval label shown on the header selector buttons.
    ///
    /// # Parameters
    /// - `self`: Refresh cadence preset.
    ///
    /// # Returns
    /// Static human-readable duration string (e.g., `"0.5s"`, `"1s"`, `"2s"`).
    fn label(self) -> &'static str {
        match self {
            RefreshRate::Fast => "0.5s",
            RefreshRate::Normal => "1s",
            RefreshRate::Slow => "2s",
        }
    }
}

/// Launch-time configuration passed from CLI arguments to [`OpenMacApp`].
#[derive(Clone, Debug, Default)]
pub struct LaunchConfig {
    /// When `true`, scrubs serial numbers, UUIDs, hostnames, IPs, MACs, SSIDs, and local usernames.
    pub redact: bool,
    /// Optional output directory path for automated redacted PNG screenshot capture of every tab.
    pub capture_dir: Option<PathBuf>,
}

/// State machine driving sequential off-screen PNG captures of every application tab.
struct CaptureQueue {
    /// Destination directory where captured PNG files are written.
    dir: PathBuf,
    /// Ordered `(section, filename)` capture plan executed one tab at a time.
    steps: Vec<(ToolSection, &'static str)>,
    /// Zero-based index into `steps` identifying the tab currently being captured.
    current_idx: usize,
    /// Remaining frames to render before issuing a screenshot command so layouts settle.
    settle_frames: u8,
    /// `true` after `ViewportCommand::Screenshot` has been dispatched while awaiting `Event::Screenshot`.
    awaiting_event: bool,
}

/// Root `eframe::App` state managing live telemetry sampling, tab navigation,
/// and per-tab interactive view state.
pub struct OpenMacApp {
    /// Stateful telemetry collector maintaining rolling CPU, GPU, memory, disk, and network histories.
    engine: TelemetryEngine,
    /// Most recent sampled system snapshot (redacted when `redact` is enabled).
    snapshot: SystemSnapshot,
    /// Monotonic timestamp of the most recent telemetry sample.
    last_sample: Instant,
    /// Active live sampling cadence preset.
    refresh_rate: RefreshRate,
    /// When `true`, live telemetry polling is paused until resumed by the user.
    paused: bool,
    /// When `true`, sensitive host and network identifiers are scrubbed across all tabs.
    redact: bool,
    /// Currently visible top-level tab section.
    active_section: ToolSection,
    /// Lazily populated hardware and IOKit device-tree snapshot for the System Information tab.
    sysinfo: Option<SystemInfoSnapshot>,
    /// Receiver channel for an in-flight background `SystemInfoSnapshot::collect` thread.
    sysinfo_rx: Option<Receiver<SystemInfoSnapshot>>,
    /// Persistent filter, expansion, and selection state for the System Information tab.
    sysinfo_state: SysInfoViewState,
    /// Persistent filter state for the Network tab.
    network_state: NetworkViewState,
    /// Stateful macOS process collector computing per-process deltas and rolling stacked histories.
    process_collector: ProcessCollector,
    /// Most recent process tree snapshot for the Processes tab.
    process_snapshot: Option<ProcessSnapshot>,
    /// Persistent sorting, filtering, expansion, and inspector state for the Processes tab.
    processes_state: ProcessesViewState,
    /// Persistent sub-tool inputs, background jobs, and console buffers for the Tools tab.
    tools_state: ToolsViewState,
    /// Persistent cached artwork textures and clipboard feedback state for the About tab.
    about_state: AboutViewState,
    /// Latest application version check status received from the background GitHub updater thread.
    update_status: UpdateStatus,
    /// Receiver channel for an in-flight background GitHub release check thread.
    update_rx: Option<Receiver<UpdateStatus>>,
    /// Active automated screenshot capture state machine when launched with `--capture-screenshots`.
    capture_queue: Option<CaptureQueue>,
    /// Guard ensuring `apply_theme` is invoked once on the first `update` pass.
    theme_initialized: bool,
}

impl OpenMacApp {
    /// Initializes the telemetry engine, captures an initial snapshot, and sets
    /// the opening tab to [`ToolSection::SystemUsage`].
    ///
    /// When `cfg.capture_dir` is set, synchronously warms up rolling graphs with 24
    /// real samples, pre-populates all five tabs (applying redaction if requested),
    /// pauses live updates, and initializes the screenshot capture state machine.
    ///
    /// # Parameters
    /// - `cc`: `eframe` window and graphics creation context (its `egui_ctx` wakes the UI when background threads finish).
    /// - `cfg`: Launch-time redaction and optional automated screenshot configuration.
    ///
    /// # Returns
    /// A fully initialized [`OpenMacApp`] ready for the `eframe` event loop.
    pub fn new(cc: &eframe::CreationContext<'_>, cfg: LaunchConfig) -> Self {
        let mut engine = TelemetryEngine::new(DEFAULT_HISTORY_LEN);
        let mut process_collector = ProcessCollector::new();
        let mut snapshot = engine.sample();
        let mut sysinfo = None;
        let mut process_snapshot = None;
        let mut sysinfo_state = SysInfoViewState::default();
        let mut processes_state = ProcessesViewState::default();
        let mut tools_state = ToolsViewState::default();
        let mut capture_queue = None;

        // Automated screenshot capture mode: warm up histories and pre-populate all tabs.
        if let Some(dir) = cfg.capture_dir {
            let _ = std::fs::create_dir_all(&dir);
            // Warm up history graphs (including per-process stacked history) with real live samples.
            let mut ps = process_collector.sample_with_memory_used(snapshot.memory.used_bytes);
            for _ in 0..24 {
                std::thread::sleep(Duration::from_millis(90));
                snapshot = engine.sample();
                ps = process_collector.sample_with_memory_used(snapshot.memory.used_bytes);
            }
            if cfg.redact {
                redact_system_snapshot(&mut snapshot);
            }

            let mut si = SystemInfoSnapshot::collect(&snapshot);
            if cfg.redact {
                redact_sysinfo_snapshot(&mut si);
            }
            if let Some(first_sys) = si.system_devices.children.first() {
                sysinfo_state.selected_sys_node = Some(first_sys.id);
            }
            if let Some(first_usb) = si.usb_devices.children.first() {
                sysinfo_state.selected_usb_node = Some(first_usb.id);
            }
            sysinfo = Some(si);

            if cfg.redact {
                redact_process_snapshot(&mut ps);
            }
            processes_state.selected_pid = Some(std::process::id() as i32);
            process_snapshot = Some(ps);
            tools_state.populate_demo_preview(cfg.redact);

            capture_queue = Some(CaptureQueue {
                dir,
                steps: vec![
                    (ToolSection::SystemUsage, "01-system-usage.png"),
                    (ToolSection::SystemInfo, "02-system-information.png"),
                    (ToolSection::Network, "03-network.png"),
                    (ToolSection::Processes, "04-processes.png"),
                    (ToolSection::Tools, "05-tools.png"),
                    (ToolSection::Tools, "06-speed-test.png"),
                    (ToolSection::About, "07-about.png"),
                ],
                current_idx: 0,
                settle_frames: 6,
                awaiting_event: false,
            });
        } else if cfg.redact {
            redact_system_snapshot(&mut snapshot);
        }

        // Kick off a background thread to check for newer releases against GitHub on launch
        // (skipped in deterministic offline `--capture-screenshots` mode).
        let (update_status, update_rx) = if capture_queue.is_some() {
            (
                UpdateStatus::UpToDate {
                    latest_version: format!("v{}", env!("CARGO_PKG_VERSION")),
                    release_url: GITHUB_RELEASES_WEB_URL.to_string(),
                },
                None,
            )
        } else {
            let rx = spawn_update_check(env!("CARGO_PKG_VERSION"), cc.egui_ctx.clone());
            (UpdateStatus::Checking, Some(rx))
        };

        Self {
            engine,
            snapshot,
            last_sample: Instant::now() - Duration::from_millis(650),
            refresh_rate: RefreshRate::Normal,
            paused: capture_queue.is_some(),
            redact: cfg.redact,
            active_section: ToolSection::SystemUsage,
            sysinfo,
            sysinfo_rx: None,
            sysinfo_state,
            network_state: NetworkViewState::default(),
            process_collector,
            process_snapshot,
            processes_state,
            tools_state,
            about_state: AboutViewState::default(),
            update_status,
            update_rx,
            capture_queue,
            theme_initialized: false,
        }
    }

    /// Spawns a background worker thread to collect the IOKit device trees and system details.
    ///
    /// No-ops if a scan is already in flight (`self.sysinfo_rx.is_some()`). Requests an
    /// immediate `egui` repaint upon completion so the UI picks up the new snapshot.
    ///
    /// # Parameters
    /// - `self`: Mutable application state receiving the channel handle in `sysinfo_rx`.
    /// - `ctx`: Global `egui` context cloned into the worker thread to trigger a repaint.
    fn trigger_sysinfo_scan(&mut self, ctx: &egui::Context) {
        if self.sysinfo_rx.is_some() {
            return;
        }
        let live_clone = self.snapshot.clone();
        let redact = self.redact;
        let (tx, rx) = mpsc::channel();
        let repaint_ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut info = SystemInfoSnapshot::collect(&live_clone);
            if redact {
                redact_sysinfo_snapshot(&mut info);
            }
            let _ = tx.send(info);
            repaint_ctx.request_repaint();
        });
        self.sysinfo_rx = Some(rx);
    }

    /// Polls the background System Information channel without blocking the UI thread.
    ///
    /// # Parameters
    /// - `self`: Mutable application state updated with the finished snapshot if ready.
    fn poll_sysinfo(&mut self) {
        if let Some(rx) = &self.sysinfo_rx {
            match rx.try_recv() {
                Ok(info) => {
                    self.sysinfo = Some(info);
                    self.sysinfo_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.sysinfo_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    /// Launches a dedicated background thread to check GitHub Releases for a newer application version.
    ///
    /// No-ops if a version check is already in flight (`self.update_rx.is_some()`).
    ///
    /// # Parameters
    /// - `self`: Mutable application state storing the resulting status and channel receiver.
    /// - `ctx`: Global `egui` context cloned into the worker thread to trigger a repaint on completion.
    fn trigger_update_check(&mut self, ctx: &egui::Context) {
        if self.update_rx.is_some() {
            return;
        }
        self.update_status = UpdateStatus::Checking;
        self.update_rx = Some(spawn_update_check(env!("CARGO_PKG_VERSION"), ctx.clone()));
    }

    /// Non-blockingly polls the background GitHub update-checker thread channel.
    ///
    /// # Parameters
    /// - `self`: Mutable application state updated with the terminal [`UpdateStatus`] once ready.
    fn poll_update_check(&mut self) {
        if let Some(rx) = &self.update_rx {
            match rx.try_recv() {
                Ok(status) => {
                    self.update_status = status;
                    self.update_rx = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.update_rx = None;
                    if matches!(self.update_status, UpdateStatus::Checking) {
                        self.update_status =
                            UpdateStatus::Error("Update checker thread terminated unexpectedly".to_string());
                    }
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    /// Samples fresh system (and, when visible, process) telemetry if the refresh interval has elapsed.
    ///
    /// Schedules the next frame repaint via `ctx.request_repaint_after` so live graphs
    /// continue updating smoothly without busy-spinning.
    ///
    /// # Parameters
    /// - `self`: Mutable application state holding the telemetry collectors and last sample timestamp.
    /// - `ctx`: Global `egui` context used to schedule the next timed repaint.
    fn maybe_refresh(&mut self, ctx: &egui::Context) {
        if self.paused {
            return;
        }
        let interval = self.refresh_rate.duration();
        let elapsed = self.last_sample.elapsed();
        if elapsed >= interval {
            // Collect next system telemetry tick and apply optional privacy redaction.
            let mut next = self.engine.sample();
            if self.redact {
                redact_system_snapshot(&mut next);
            }
            self.snapshot = next;
            // Only sample the full process table while the Processes tab is active to save CPU.
            if self.active_section == ToolSection::Processes {
                let mut ps = self
                    .process_collector
                    .sample_with_memory_used(self.snapshot.memory.used_bytes);
                if self.redact {
                    redact_process_snapshot(&mut ps);
                }
                self.process_snapshot = Some(ps);
            }
            self.last_sample = Instant::now();
            ctx.request_repaint_after(interval);
        } else {
            ctx.request_repaint_after(interval - elapsed);
        }
    }

    /// Renders the top application header bar with brand title, hardware summary pill,
    /// refresh rate selector, and Live/Paused toggle.
    ///
    /// # Parameters
    /// - `self`: Mutable application state read for hardware summary and updated by refresh/pause controls.
    /// - `ui`: Target `egui` layout region inside the top panel.
    fn render_header(&mut self, ui: &mut Ui) {
        egui::Frame::NONE
            .fill(HEADER_BG)
            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
            .inner_margin(egui::Margin::symmetric(16, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Brand title & Apple Silicon hardware summary pill
                    ui.label(
                        egui::RichText::new("OpenMacAnalysis")
                            .size(16.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(6.0);

                    let chip_summary = format!(
                        "{}  ·  {} CPU  ·  {} GPU  ·  {}",
                        self.snapshot.cpu.brand,
                        self.snapshot.cpu.total_cores,
                        self.snapshot.gpu.core_count,
                        format_ram_bytes(self.snapshot.memory.total_bytes),
                    );
                    egui::Frame::NONE
                        .fill(WELL_BG)
                        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                        .corner_radius(CornerRadius::same(7))
                        .inner_margin(egui::Margin::symmetric(9, 3))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(chip_summary)
                                    .size(11.5)
                                    .monospace()
                                    .color(TEXT_SECONDARY),
                            );
                        });

                    // Surface an unobtrusive update badge in the header when GitHub reports a newer release.
                    if let UpdateStatus::UpdateAvailable { latest_version, .. } =
                        &self.update_status
                    {
                        ui.add_space(4.0);
                        let badge = egui::Button::new(
                            egui::RichText::new(format!("Update {latest_version}"))
                                .size(11.0)
                                .strong()
                                .color(ACCENT_AMBER),
                        )
                        .fill(with_alpha(ACCENT_AMBER, 28))
                        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_AMBER, 150)))
                        .corner_radius(CornerRadius::same(7));
                        if ui
                            .add(badge)
                            .on_hover_text("A newer OpenMacAnalysis release is available on GitHub")
                            .clicked()
                        {
                            self.active_section = ToolSection::About;
                        }
                    }

                    // Right-aligned live controls: Pause/Live toggle and refresh interval presets.
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let status_color = if self.paused { ACCENT_AMBER } else { ACCENT_EMERALD };
                        let status_label = if self.paused { "Paused" } else { "Live" };
                        let btn = egui::Button::new(
                            egui::RichText::new(status_label)
                                .size(11.5)
                                .strong()
                                .color(status_color),
                        )
                        .fill(with_alpha(status_color, 26))
                        .stroke(Stroke::new(1.0_f32, with_alpha(status_color, 130)));
                        if ui.add(btn).clicked() {
                            self.paused = !self.paused;
                            if !self.paused {
                                self.last_sample = Instant::now() - self.refresh_rate.duration();
                            }
                        }

                        ui.add_space(6.0);

                        for rate in [RefreshRate::Slow, RefreshRate::Normal, RefreshRate::Fast] {
                            let selected = self.refresh_rate == rate;
                            let btn = egui::Button::new(
                                egui::RichText::new(rate.label())
                                    .size(11.0)
                                    .monospace()
                                    .color(if selected { TEXT_PRIMARY } else { TEXT_MUTED }),
                            )
                            .fill(if selected {
                                with_alpha(ACCENT_BLUE, 55)
                            } else {
                                WELL_BG
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if selected { ACCENT_BLUE } else { CARD_BORDER },
                            ));
                            if ui.add(btn).clicked() {
                                self.refresh_rate = rate;
                            }
                        }

                        ui.label(
                            egui::RichText::new("Refresh")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });
    }

    /// Renders the horizontal six-tab navigation strip and triggers lazy data loads on tab switch.
    ///
    /// # Parameters
    /// - `self`: Mutable application state updated with the newly selected `active_section`.
    /// - `ui`: Target `egui` layout region inside the top panel.
    /// - `ctx`: Global `egui` context forwarded when starting a background IOKit scan.
    fn render_tab_strip(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        egui::Frame::NONE
            .fill(theme::BG_BASE)
            .stroke(Stroke::new(1.0_f32, CARD_BORDER))
            .inner_margin(egui::Margin::symmetric(16, 7))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    // Draw one styled tab button per ToolSection and kick off lazy collectors on selection.
                    for tab in [
                        ToolSection::SystemUsage,
                        ToolSection::SystemInfo,
                        ToolSection::Network,
                        ToolSection::Processes,
                        ToolSection::Tools,
                        ToolSection::About,
                    ] {
                        let active = self.active_section == tab;
                        let fill = if active {
                            with_alpha(ACCENT_BLUE, 52)
                        } else {
                            WELL_BG
                        };
                        let stroke = Stroke::new(
                            if active { 1.2_f32 } else { 1.0_f32 },
                            if active { ACCENT_BLUE } else { CARD_BORDER },
                        );
                        let text_color = if active { TEXT_PRIMARY } else { TEXT_SECONDARY };
                        let btn = egui::Button::new(
                            egui::RichText::new(tab.label())
                                .size(12.5)
                                .strong()
                                .color(text_color),
                        )
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(7))
                        .min_size(Vec2::new(116.0, 28.0));

                        if ui.add(btn).clicked() {
                            self.active_section = tab;
                            if tab == ToolSection::SystemInfo && self.sysinfo.is_none() {
                                self.trigger_sysinfo_scan(ctx);
                            } else if tab == ToolSection::Processes {
                                let mut ps = self
                                    .process_collector
                                    .sample_with_memory_used(self.snapshot.memory.used_bytes);
                                if self.redact {
                                    redact_process_snapshot(&mut ps);
                                }
                                self.process_snapshot = Some(ps);
                            }
                        }
                    }
                });
            });
    }

    /// Renders the CPU Cores dashboard card with aggregate pills, sparkline, and per-cluster core tiles.
    ///
    /// # Parameters
    /// - `self`: Application state supplying the current CPU snapshot.
    /// - `ui`: Target `egui` layout region.
    fn render_cpu_card(&self, ui: &mut Ui) {
        let cpu = &self.snapshot.cpu;
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // Card header: overall utilization readout, User/System/Load pills, and trend sparkline.
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("CPU Cores")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(format!("{:.1}%", cpu.overall_pct))
                        .size(16.0)
                        .monospace()
                        .strong()
                        .color(usage_color(cpu.overall_pct)),
                );
                ui.add_space(6.0);
                draw_pill(
                    ui,
                    ACCENT_CYAN,
                    "User",
                    &format!("{:.1}%", cpu.overall_user_pct),
                );
                draw_pill(
                    ui,
                    ACCENT_ORANGE,
                    "System",
                    &format!("{:.1}%", cpu.overall_system_pct),
                );
                draw_pill(
                    ui,
                    ACCENT_VIOLET,
                    "Load",
                    &format!(
                        "{:.2}  {:.2}  {:.2}",
                        cpu.load_avg[0], cpu.load_avg[1], cpu.load_avg[2]
                    ),
                );
                let hist: Vec<f32> = cpu.history_pct.iter().copied().collect();
                draw_mini_sparkline(
                    ui,
                    Vec2::new(88.0, 22.0),
                    &hist,
                    usage_color(cpu.overall_pct),
                );
            });

            ui.add_space(10.0);

            // Render core clusters (e.g. Super / Performance / Efficiency) with graphical tiles
            let tile_size = Vec2::new(62.0, 50.0);
            for (cluster_idx, cluster) in cpu.clusters.iter().enumerate() {
                if cluster_idx > 0 {
                    ui.add_space(8.0);
                }

                let cluster_avg: f32 = if cluster.core_indices.is_empty() {
                    0.0
                } else {
                    let sum: f32 = cluster
                        .core_indices
                        .iter()
                        .filter_map(|&idx| cpu.cores.get(idx))
                        .map(|c| c.total_pct)
                        .sum();
                    sum / cluster.core_indices.len() as f32
                };

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "{} Cores ({})",
                            cluster.name, cluster.core_count
                        ))
                        .size(11.5)
                        .strong()
                        .color(TEXT_SECONDARY),
                    );
                    ui.label(
                        egui::RichText::new(format!("avg {:.1}%", cluster_avg))
                            .size(11.0)
                            .monospace()
                            .color(usage_color(cluster_avg)),
                    );
                });

                ui.add_space(4.0);

                let short_badge: String = cluster
                    .name
                    .chars()
                    .next()
                    .map(|c| c.to_ascii_uppercase().to_string())
                    .unwrap_or_default();

                // Wrap individual core tiles across rows with per-core user/system/idle hover tooltips.
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                    for &core_idx in &cluster.core_indices {
                        if let Some(core) = cpu.cores.get(core_idx) {
                            draw_core_tile(
                                ui,
                                tile_size,
                                &format!("C{}", core.core_id),
                                core.total_pct,
                                Some(&short_badge),
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Core {} ({})",
                                            core.core_id, core.cluster_name
                                        ))
                                        .strong()
                                        .color(TEXT_PRIMARY),
                                    );
                                    ui.separator();
                                    ui.monospace(format!("Total:  {:5.1}%", core.total_pct));
                                    ui.monospace(format!("User:   {:5.1}%", core.user_pct));
                                    ui.monospace(format!("System: {:5.1}%", core.system_pct));
                                    ui.monospace(format!("Idle:   {:5.1}%", core.idle_pct));
                                },
                            );
                        }
                    }
                });
            }
        });
    }

    /// Renders the Graphics Cores (Metal GPU) card with utilization pills, sparkline, and GPU core tiles.
    ///
    /// # Parameters
    /// - `self`: Application state supplying the current GPU snapshot.
    /// - `ui`: Target `egui` layout region.
    fn render_gpu_card(&self, ui: &mut Ui) {
        let gpu = &self.snapshot.gpu;
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            // Card header: overall GPU utilization, Renderer/Tiler/VRAM pills, and trend sparkline.
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("Graphics Cores")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(format!("{:.0}%", gpu.device_pct))
                        .size(16.0)
                        .monospace()
                        .strong()
                        .color(usage_color(gpu.device_pct)),
                );
                ui.add_space(6.0);
                draw_pill(
                    ui,
                    usage_color(gpu.renderer_pct),
                    "Renderer",
                    &format!("{:.0}%", gpu.renderer_pct),
                );
                draw_pill(
                    ui,
                    usage_color(gpu.tiler_pct),
                    "Tiler",
                    &format!("{:.0}%", gpu.tiler_pct),
                );
                if gpu.in_use_mem_bytes > 0 || gpu.alloc_mem_bytes > 0 {
                    draw_pill(
                        ui,
                        ACCENT_BLUE,
                        "GPU Mem",
                        &format!(
                            "{} / {}",
                            format_ram_bytes(gpu.in_use_mem_bytes),
                            format_ram_bytes(gpu.alloc_mem_bytes)
                        ),
                    );
                }
                let gpu_hist: Vec<f32> = gpu.history_device_pct.iter().copied().collect();
                draw_mini_sparkline(
                    ui,
                    Vec2::new(88.0, 22.0),
                    &gpu_hist,
                    usage_color(gpu.device_pct),
                );
            });

            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(format!("{} · {}-Core Metal GPU", gpu.model, gpu.core_count))
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
                if !gpu.telemetry_available {
                    ui.label(
                        egui::RichText::new("· IOKit GPU stats restricted in current environment")
                            .size(11.0)
                            .color(ACCENT_AMBER),
                    );
                } else {
                    ui.label(
                        egui::RichText::new("· Unified shader core load")
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                }
            });

            ui.add_space(8.0);

            // Graphical GPU core tiles matching the CPU core style
            let tile_size = Vec2::new(62.0, 50.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                for idx in 0..gpu.core_count {
                    draw_core_tile(
                        ui,
                        tile_size,
                        &format!("G{idx}"),
                        gpu.device_pct,
                        Some("GPU"),
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!("{} · GPU Core {idx}", gpu.model))
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.separator();
                            ui.monospace(format!("Device:   {:5.1}%", gpu.device_pct));
                            ui.monospace(format!("Renderer: {:5.1}%", gpu.renderer_pct));
                            ui.monospace(format!("Tiler:    {:5.1}%", gpu.tiler_pct));
                            if gpu.in_use_mem_bytes > 0 {
                                ui.monospace(format!(
                                    "In-Use:   {}",
                                    format_ram_bytes(gpu.in_use_mem_bytes)
                                ));
                            }
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Apple Silicon dispatches Metal workloads uniformly across GPU cores.",
                                )
                                .size(10.5)
                                .color(TEXT_MUTED),
                            );
                        },
                    );
                }
            });
        });
    }

    /// Renders the Memory Usage card with pressure/category pills and a multi-series percentage graph.
    ///
    /// # Parameters
    /// - `self`: Application state supplying the current memory snapshot and rolling history.
    /// - `ui`: Target `egui` layout region.
    fn render_memory_card(&self, ui: &mut Ui) {
        let mem = &self.snapshot.memory;
        let pressure_color = match mem.pressure {
            MemoryPressure::Normal => ACCENT_EMERALD,
            MemoryPressure::Warning => ACCENT_AMBER,
            MemoryPressure::Critical => ACCENT_RED,
        };

        card_frame().show(ui, |ui| {
            // Header row with used/total memory readout and VM breakdown pills.
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("Memory Usage")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(format!(
                        "{} / {} ({:.1}%)",
                        format_ram_bytes(mem.used_bytes),
                        format_ram_bytes(mem.total_bytes),
                        mem.used_pct
                    ))
                    .size(14.5)
                    .monospace()
                    .strong()
                    .color(usage_color(mem.used_pct)),
                );
                ui.add_space(6.0);
                draw_pill(ui, pressure_color, "Pressure", mem.pressure.label());
                draw_pill(ui, ACCENT_BLUE, "App", &format_ram_bytes(mem.app_bytes));
                draw_pill(ui, ACCENT_ORANGE, "Wired", &format_ram_bytes(mem.wired_bytes));
                draw_pill(
                    ui,
                    ACCENT_VIOLET,
                    "Compressed",
                    &format_ram_bytes(mem.compressed_bytes),
                );
                draw_pill(
                    ui,
                    ACCENT_EMERALD,
                    "Cached",
                    &format_ram_bytes(mem.cached_bytes),
                );
                draw_pill(
                    ui,
                    TEXT_MUTED,
                    "Available",
                    &format_ram_bytes(mem.available_bytes),
                );
                if mem.swap_total_bytes > 0 {
                    draw_pill(
                        ui,
                        ACCENT_AMBER,
                        "Swap",
                        &format!(
                            "{} / {}",
                            format_ram_bytes(mem.swap_used_bytes),
                            format_ram_bytes(mem.swap_total_bytes)
                        ),
                    );
                }
            });

            ui.add_space(10.0);

            // Project rolling VM memory history into four overlaid percentage series (0..=100%).
            let used_hist: Vec<f32> = mem.history.iter().map(|p| p.used_pct).collect();
            let wired_hist: Vec<f32> = mem.history.iter().map(|p| p.wired_pct).collect();
            let comp_hist: Vec<f32> = mem.history.iter().map(|p| p.compressed_pct).collect();
            let cached_hist: Vec<f32> = mem.history.iter().map(|p| p.cached_pct).collect();

            let series = [
                GraphSeries {
                    name: "Total Used",
                    values: &used_hist,
                    color: ACCENT_BLUE,
                    fill_alpha: 72,
                    stroke_width: 2.2,
                },
                GraphSeries {
                    name: "Wired",
                    values: &wired_hist,
                    color: ACCENT_ORANGE,
                    fill_alpha: 48,
                    stroke_width: 1.6,
                },
                GraphSeries {
                    name: "Compressed",
                    values: &comp_hist,
                    color: ACCENT_VIOLET,
                    fill_alpha: 42,
                    stroke_width: 1.6,
                },
                GraphSeries {
                    name: "Cached Files",
                    values: &cached_hist,
                    color: ACCENT_EMERALD,
                    fill_alpha: 24,
                    stroke_width: 1.3,
                },
            ];

            draw_time_series_graph(
                ui,
                125.0,
                100.0,
                |v| format!("{:.0}%", v),
                &series,
            );
        });
    }

    /// Renders the Disk Usage & I/O card combining mounted volume capacity bars with a live throughput graph.
    ///
    /// # Parameters
    /// - `self`: Application state supplying mounted volumes and disk I/O history.
    /// - `ui`: Target `egui` layout region.
    fn render_disk_card(&self, ui: &mut Ui) {
        let disk = &self.snapshot.disk;

        card_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new("Disk Usage & I/O")
                        .size(15.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(6.0);
                draw_pill(
                    ui,
                    ACCENT_CYAN,
                    "Read",
                    &format_throughput(disk.read_bytes_per_sec),
                );
                draw_pill(
                    ui,
                    ACCENT_AMBER,
                    "Write",
                    &format_throughput(disk.write_bytes_per_sec),
                );
                draw_pill(
                    ui,
                    TEXT_MUTED,
                    "Peak R/W",
                    &format!(
                        "{} / {}",
                        format_throughput(disk.peak_read_bytes_per_sec),
                        format_throughput(disk.peak_write_bytes_per_sec)
                    ),
                );
            });

            ui.add_space(10.0);

            // Responsive 2-column layout: Volume capacity bars on left, Live I/O graph on right
            let wide = ui.available_width() >= 860.0;
            if wide {
                ui.columns(2, |cols| {
                    cols[0].vertical(|ui| {
                        self.render_disk_volumes(ui);
                    });
                    cols[1].vertical(|ui| {
                        self.render_disk_io_graph(ui);
                    });
                });
            } else {
                self.render_disk_volumes(ui);
                ui.add_space(12.0);
                self.render_disk_io_graph(ui);
            }
        });
    }

    /// Renders horizontal storage capacity bars for all detected mounted volumes.
    ///
    /// # Parameters
    /// - `self`: Application state supplying the current mounted volume list.
    /// - `ui`: Target `egui` layout region.
    fn render_disk_volumes(&self, ui: &mut Ui) {
        let disk = &self.snapshot.disk;
        ui.label(
            egui::RichText::new("Storage Capacity")
                .size(12.0)
                .strong()
                .color(TEXT_SECONDARY),
        );
        ui.add_space(6.0);

        if disk.volumes.is_empty() {
            ui.label(
                egui::RichText::new("No mounted volumes detected")
                    .size(11.5)
                    .color(TEXT_MUTED),
            );
            return;
        }

        for (i, vol) in disk.volumes.iter().enumerate() {
            if i > 0 {
                ui.add_space(8.0);
            }
            draw_storage_bar(
                ui,
                &vol.name,
                &vol.mount_point,
                &vol.fs_type,
                vol.used_pct,
                &format_disk_bytes(vol.used_bytes),
                &format_disk_bytes(vol.available_bytes),
                &format_disk_bytes(vol.total_bytes),
            );
        }
    }

    /// Renders the auto-scaled live disk read/write throughput time-series graph (in MB/s or GB/s).
    ///
    /// # Parameters
    /// - `self`: Application state supplying the rolling disk I/O history.
    /// - `ui`: Target `egui` layout region.
    fn render_disk_io_graph(&self, ui: &mut Ui) {
        let disk = &self.snapshot.disk;
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("Live Disk Throughput")
                    .size(12.0)
                    .strong()
                    .color(TEXT_SECONDARY),
            );
            if !disk.io_telemetry_available {
                ui.label(
                    egui::RichText::new("· IOKit storage counters restricted")
                        .size(10.5)
                        .color(ACCENT_AMBER),
                );
            }
        });
        ui.add_space(6.0);

        let read_mb: Vec<f32> = disk
            .io_history
            .iter()
            .map(|p| (p.read_bytes_per_sec / 1_000_000.0) as f32)
            .collect();
        let write_mb: Vec<f32> = disk
            .io_history
            .iter()
            .map(|p| (p.write_bytes_per_sec / 1_000_000.0) as f32)
            .collect();

        // Auto-scale Y-axis smoothly with a clean minimum floor of 10 MB/s
        let max_val = read_mb
            .iter()
            .chain(write_mb.iter())
            .copied()
            .fold(0.0f32, f32::max);
        let max_y = (max_val * 1.25).max(10.0);

        let series = [
            GraphSeries {
                name: "Read",
                values: &read_mb,
                color: ACCENT_CYAN,
                fill_alpha: 68,
                stroke_width: 2.0,
            },
            GraphSeries {
                name: "Write",
                values: &write_mb,
                color: ACCENT_AMBER,
                fill_alpha: 58,
                stroke_width: 2.0,
            },
        ];

        draw_time_series_graph(
            ui,
            120.0,
            max_y,
            |v| {
                if v >= 1000.0 {
                    format!("{:.1} GB/s", v / 1000.0)
                } else if v >= 10.0 {
                    format!("{:.0} MB/s", v)
                } else {
                    format!("{:.1} MB/s", v)
                }
            },
            &series,
        );
    }

    /// Advances the automated screenshot capture state machine by one frame.
    ///
    /// For each queued tab: switches `active_section`, waits `settle_frames` frames
    /// for layout and paint convergence, dispatches `ViewportCommand::Screenshot`,
    /// saves the returned `Event::Screenshot` RGBA buffer as PNG, and closes the
    /// window once all tabs have been captured.
    ///
    /// # Parameters
    /// - `self`: Mutable application state holding `capture_queue` and `active_section`.
    /// - `ctx`: Global `egui` context inspected for screenshot events and used to send viewport commands.
    fn step_screenshot_capture(&mut self, ctx: &egui::Context) {
        let Some(queue) = self.capture_queue.as_mut() else {
            return;
        };

        // Phase 1: Check whether a completed screenshot event arrived this frame.
        let mut received_img: Option<std::sync::Arc<egui::ColorImage>> = None;
        ctx.input(|i| {
            for ev in &i.events {
                if let egui::Event::Screenshot { image, .. } = ev {
                    received_img = Some(image.clone());
                }
            }
        });

        // Phase 2: Persist the received framebuffer PNG and advance to the next queued tab.
        if let Some(img) = received_img {
            if let Some((_, filename)) = queue.steps.get(queue.current_idx) {
                let path = queue.dir.join(filename);
                if let Err(err) = save_color_image_png(&path, &img) {
                    eprintln!("Failed to save screenshot {}: {err}", path.display());
                } else {
                    eprintln!("Saved redacted screenshot: {}", path.display());
                }
            }
            queue.current_idx += 1;
            queue.awaiting_event = false;
            queue.settle_frames = 6;

            if queue.current_idx >= queue.steps.len() {
                self.capture_queue = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        // Phase 3: Activate the target tab, count down settle frames, then dispatch Screenshot.
        if let Some(&(section, filename)) = queue.steps.get(queue.current_idx) {
            self.active_section = section;
            if filename == "05-tools.png" {
                self.tools_state.active_tool = ActiveTool::Ping;
            } else if filename == "06-speed-test.png" {
                self.tools_state.active_tool = ActiveTool::SpeedTest;
            }
            if !queue.awaiting_event {
                if queue.settle_frames > 0 {
                    queue.settle_frames -= 1;
                    ctx.request_repaint();
                } else {
                    queue.awaiting_event = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                        egui::UserData::default(),
                    ));
                    ctx.request_repaint();
                }
            } else {
                ctx.request_repaint();
            }
        }
    }
}

/// Encodes an `egui::ColorImage` framebuffer as an 8-bit RGBA PNG file on disk.
///
/// # Parameters
/// - `path`: Output filesystem path to create or truncate.
/// - `image`: Source `egui::ColorImage` containing `[width, height]` pixel dimensions and RGBA pixels.
///
/// # Returns
/// `Ok(())` when the PNG header and image data are flushed successfully, or an [`std::io::Error`] on failure.
fn save_color_image_png(path: &std::path::Path, image: &egui::ColorImage) -> std::io::Result<()> {
    let file = File::create(path)?;
    let w = BufWriter::new(file);
    let mut encoder = png::Encoder::new(w, image.size[0] as u32, image.size[1] as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut raw = Vec::with_capacity(image.pixels.len() * 4);
    for px in &image.pixels {
        raw.extend_from_slice(&px.to_array());
    }
    writer
        .write_image_data(&raw)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(())
}

impl eframe::App for OpenMacApp {
    /// Drives one frame of the OpenMacAnalysis UI loop: applies the dark theme on first
    /// run, steps screenshot capture, polls telemetry/background workers, and renders the
    /// top header, tab strip, and active central view.
    ///
    /// # Parameters
    /// - `self`: Mutable application state.
    /// - `ctx`: Global `egui` context for the current frame.
    /// - `_frame`: Native window frame handle (unused).
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Apply global dark visuals once on startup.
        if !self.theme_initialized {
            apply_theme(ctx);
            self.theme_initialized = true;
        }

        // Advance background state machines and periodic telemetry polling before rendering.
        self.step_screenshot_capture(ctx);
        self.maybe_refresh(ctx);
        self.poll_sysinfo();
        self.poll_update_check();

        // Persistent top chrome: hardware summary header + six-tab navigation strip.
        egui::TopBottomPanel::top("header_panel")
            .frame(egui::Frame::NONE.fill(theme::BG_BASE))
            .show(ctx, |ui| {
                self.render_header(ui);
                self.render_tab_strip(ui, ctx);
            });

        // Scrollable central viewport dispatching to the active tab renderer.
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme::BG_BASE)
                    .inner_margin(egui::Margin::same(14)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        match self.active_section {
                            ToolSection::SystemUsage => {
                                ui.spacing_mut().item_spacing.y = 12.0;

                                // 1. CPU Cores graphical display
                                self.render_cpu_card(ui);

                                // 2. Graphics (GPU) Cores graphical display
                                self.render_gpu_card(ui);

                                // 3. Memory Usage graph
                                self.render_memory_card(ui);

                                // 4. Disk Usage & I/O graph (underneath)
                                self.render_disk_card(ui);
                            }
                            ToolSection::SystemInfo => {
                                let loading = self.sysinfo_rx.is_some();
                                if self.sysinfo.is_none() && !loading {
                                    self.trigger_sysinfo_scan(ctx);
                                }
                                let refresh = render_sysinfo_tab(
                                    ui,
                                    self.sysinfo.as_ref(),
                                    loading,
                                    &mut self.sysinfo_state,
                                );
                                if refresh {
                                    self.sysinfo_state.reset_for_refresh();
                                    self.trigger_sysinfo_scan(ctx);
                                }
                            }
                            ToolSection::Network => {
                                render_network_tab(
                                    ui,
                                    &self.snapshot.network,
                                    &mut self.network_state,
                                );
                            }
                            ToolSection::Processes => {
                                if self.process_snapshot.is_none() {
                                    let mut ps = self
                                        .process_collector
                                        .sample_with_memory_used(self.snapshot.memory.used_bytes);
                                    if self.redact {
                                        redact_process_snapshot(&mut ps);
                                    }
                                    self.process_snapshot = Some(ps);
                                }
                                if let Some(psnap) = self.process_snapshot.as_ref() {
                                    render_processes_tab(
                                        ui,
                                        psnap,
                                        self.snapshot.memory.total_bytes,
                                        &mut self.processes_state,
                                    );
                                }
                            }
                            ToolSection::Tools => {
                                render_tools_tab(ui, ctx, self.redact, &mut self.tools_state);
                            }
                            ToolSection::About => {
                                if render_about_tab(
                                    ui,
                                    ctx,
                                    &self.update_status,
                                    &mut self.about_state,
                                ) {
                                    self.trigger_update_check(ctx);
                                }
                            }
                        }
                    });
            });
    }
}
