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

//! System Information tab UI rendering hardware details, the full System Devices
//! tree, and the USB Devices tree.
//!
//! Provides interactive filtering, expand/collapse controls, `IOService` vs
//! `IODeviceTree` plane switching, and a side-by-side IOKit property inspector
//! for any selected device or USB node.

use std::collections::HashSet;

use egui::{CornerRadius, Stroke, Ui, Vec2};

use crate::metrics::sysinfo::{DeviceNode, SystemDetails, SystemInfoSnapshot, format_uptime};

use super::theme::{
    ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_VIOLET, CARD_BORDER, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY, WELL_BG, card_frame, with_alpha,
};
use super::widgets::draw_pill;

/// Active IOKit registry plane displayed in the System Devices tree card.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DevicePlaneView {
    /// Complete live device and driver tree (`IOService` plane).
    IoService,
    /// Apple Silicon firmware/hardware device tree (`IODeviceTree` plane).
    IoDeviceTree,
}

/// Persistent UI interaction state for the System Information tab (filters,
/// expanded node IDs, selected inspector entries, and active registry plane).
pub struct SysInfoViewState {
    /// Selected IOKit plane for the System Devices tree.
    pub plane: DevicePlaneView,
    /// Search filter query for the System Devices tree.
    pub sys_filter: String,
    /// Search filter query for the USB Devices tree.
    pub usb_filter: String,
    /// Set of expanded registry entry IDs in the System Devices tree.
    pub sys_expanded: HashSet<u64>,
    /// Set of expanded registry entry IDs in the USB Devices tree.
    pub usb_expanded: HashSet<u64>,
    /// Currently selected node ID in the System Devices inspector.
    pub selected_sys_node: Option<u64>,
    /// Currently selected node ID in the USB Devices inspector.
    pub selected_usb_node: Option<u64>,
    /// Tracks whether initial tree expansion depths have been seeded for the current snapshot.
    initialized_defaults: bool,
}

impl Default for SysInfoViewState {
    /// Creates an empty [`SysInfoViewState`] defaulted to the `IOService` plane.
    ///
    /// # Returns
    /// A fresh [`SysInfoViewState`] with empty filters, selections, and expansion sets.
    fn default() -> Self {
        Self {
            plane: DevicePlaneView::IoService,
            sys_filter: String::new(),
            usb_filter: String::new(),
            sys_expanded: HashSet::new(),
            usb_expanded: HashSet::new(),
            selected_sys_node: None,
            selected_usb_node: None,
            initialized_defaults: false,
        }
    }
}

impl SysInfoViewState {
    /// Applies initial default tree expansion once a fresh [`SystemInfoSnapshot`] loads.
    ///
    /// Expands the top 2 levels of both System Devices planes and up to 6 levels of
    /// the concise USB Devices hierarchy so the trees open populated without overwhelming
    /// the scroll viewport.
    ///
    /// # Parameters
    /// - `self`: Mutable view state whose expansion sets are populated on first call.
    /// - `info`: Newly collected [`SystemInfoSnapshot`] containing the device trees.
    pub fn ensure_default_expansion(&mut self, info: &SystemInfoSnapshot) {
        if self.initialized_defaults {
            return;
        }
        self.initialized_defaults = true;
        // Expand top 2 levels of System Devices so the tree opens cleanly populated.
        expand_to_depth(&info.system_devices, 2, &mut self.sys_expanded);
        expand_to_depth(&info.hardware_device_tree, 2, &mut self.sys_expanded);
        // Expand all levels of USB Devices by default since USB trees are concise and focused.
        expand_to_depth(&info.usb_devices, 6, &mut self.usb_expanded);
    }

    /// Marks expansion defaults to be re-applied after a manual registry refresh.
    ///
    /// # Parameters
    /// - `self`: Mutable view state whose `initialized_defaults` flag is reset.
    pub fn reset_for_refresh(&mut self) {
        self.initialized_defaults = false;
    }
}

/// Recursively inserts branch node registry IDs into `set` down to `max_depth` levels.
///
/// # Parameters
/// - `node`: Current [`DeviceNode`] subtree root being traversed.
/// - `max_depth`: Remaining recursion depth in tree levels (`0` stops recursion).
/// - `set`: Mutable set of expanded IOKit registry entry IDs.
fn expand_to_depth(node: &DeviceNode, max_depth: usize, set: &mut HashSet<u64>) {
    if max_depth == 0 {
        return;
    }
    if !node.children.is_empty() {
        set.insert(node.id);
        for child in &node.children {
            expand_to_depth(child, max_depth - 1, set);
        }
    }
}

/// Renders the entire System Information tab:
/// 1. System Information detail card
/// 2. Full System Devices tree card
/// 3. USB Devices tree card (underneath)
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `info`: Optional loaded [`SystemInfoSnapshot`]; renders a scanning spinner when `None`.
/// - `loading`: `true` while an asynchronous IOKit rescan is in progress (disables refresh button).
/// - `state`: Persistent [`SysInfoViewState`] holding filters, plane choice, expansions, and selections.
///
/// # Returns
/// `true` if the user clicked the Refresh Trees button during this frame.
pub fn render_sysinfo_tab(
    ui: &mut Ui,
    info: Option<&SystemInfoSnapshot>,
    loading: bool,
    state: &mut SysInfoViewState,
) -> bool {
    let mut refresh_requested = false;

    // Show loading placeholder card until the first background IOKit scan finishes.
    let Some(info) = info else {
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("Scanning macOS IOKit system devices and USB hierarchy...")
                        .size(13.0)
                        .color(TEXT_SECONDARY),
                );
            });
        });
        return false;
    };

    state.ensure_default_expansion(info);
    ui.spacing_mut().item_spacing.y = 12.0;

    // 1. System Information Detail Card
    refresh_requested |= render_details_card(ui, info, loading);

    // 2. Full System Devices Tree Card
    render_system_devices_card(ui, info, state);

    // 3. USB Devices Tree Card (directly underneath)
    render_usb_devices_card(ui, info, state);

    refresh_requested
}

/// Renders the top hardware and OS summary card with quick pills, refresh action, and spec tables.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `info`: Loaded [`SystemInfoSnapshot`] providing hardware and OS details.
/// - `loading`: `true` while a background scan is active.
///
/// # Returns
/// `true` if the user clicked the Refresh Trees button.
fn render_details_card(ui: &mut Ui, info: &SystemInfoSnapshot, loading: bool) -> bool {
    let d: &SystemDetails = &info.details;
    let mut refresh = false;

    card_frame().show(ui, |ui| {
        // Header row: title, summary pills, and right-aligned Refresh Trees trigger.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("System Information")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            draw_pill(ui, ACCENT_BLUE, "Model", &d.model_identifier);
            draw_pill(ui, ACCENT_CYAN, "OS", &format!("{} ({})", d.os_version, d.os_build));
            draw_pill(
                ui,
                ACCENT_EMERALD,
                "Devices",
                &info.system_devices.count_nodes().to_string(),
            );
            draw_pill(
                ui,
                ACCENT_VIOLET,
                "USB Nodes",
                &info.usb_devices.count_nodes().saturating_sub(1).to_string(),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let btn = egui::Button::new(
                    egui::RichText::new(if loading { "Scanning..." } else { "↻ Refresh Trees" })
                        .size(11.5)
                        .color(TEXT_PRIMARY),
                )
                .fill(with_alpha(ACCENT_BLUE, 45))
                .stroke(Stroke::new(1.0_f32, ACCENT_BLUE));
                if ui.add_enabled(!loading, btn).clicked() {
                    refresh = true;
                }
            });
        });

        ui.add_space(10.0);

        let hardware_rows: Vec<(&str, String)> = {
            let mut rows = Vec::new();
            if let Some(name) = &d.model_name {
                rows.push(("Model Name", name.clone()));
            }
            rows.push(("Model Identifier", d.model_identifier.clone()));
            if let Some(target) = &d.board_target {
                rows.push(("Board Target", target.clone()));
            }
            rows.push(("Chip", d.chip.clone()));
            rows.push(("Architecture", d.architecture.clone()));
            rows.push(("Processor", d.cpu_summary.clone()));
            rows.push(("Graphics", d.gpu_summary.clone()));
            rows.push(("Memory", d.memory_total.clone()));
            if let Some(sn) = &d.serial_number {
                rows.push(("Serial Number", sn.clone()));
            }
            rows
        };

        let system_rows: Vec<(&str, String)> = {
            let mut rows = vec![
                ("Operating System", format!("{} (Build {})", d.os_version, d.os_build)),
                ("Kernel Version", d.kernel_release.clone()),
                ("Hostname", d.hostname.clone()),
                (
                    "System Uptime",
                    d.uptime_secs()
                        .map(format_uptime)
                        .unwrap_or_else(|| "Unavailable".to_string()),
                ),
                (
                    "VM Page Size",
                    format!("{} KB ({} bytes)", d.page_size_bytes / 1024, d.page_size_bytes),
                ),
                (
                    "IOService Entries",
                    format!("{} nodes", info.system_devices.count_nodes()),
                ),
                (
                    "IODeviceTree Entries",
                    format!("{} nodes", info.hardware_device_tree.count_nodes()),
                ),
            ];
            if let Some(uuid) = &d.hardware_uuid {
                rows.push(("Hardware UUID", uuid.clone()));
            }
            rows
        };

        // Responsive 2-column layout above 760 pt width, stacking vertically on narrow viewports.
        let wide = ui.available_width() >= 760.0;
        if wide {
            ui.columns(2, |cols| {
                render_spec_table(&mut cols[0], "Hardware Overview", &hardware_rows);
                render_spec_table(&mut cols[1], "Software & System", &system_rows);
            });
        } else {
            render_spec_table(ui, "Hardware Overview", &hardware_rows);
            ui.add_space(8.0);
            render_spec_table(ui, "Software & System", &system_rows);
        }
    });

    refresh
}

/// Renders a framed striped two-column key/value specification table inside a dark well.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `title`: Section heading displayed above the grid (also used to salt the grid ID).
/// - `rows`: Ordered `(label, value)` specification entries to display.
fn render_spec_table(ui: &mut Ui, title: &str, rows: &[(&str, String)]) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(title)
                    .size(12.0)
                    .strong()
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(6.0);
            egui::Grid::new(format!("spec_grid_{title}"))
                .num_columns(2)
                .spacing(Vec2::new(14.0, 5.0))
                .striped(true)
                .show(ui, |ui| {
                    for (label, value) in rows {
                        ui.label(
                            egui::RichText::new(*label)
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(value)
                                .size(11.5)
                                .monospace()
                                .color(TEXT_PRIMARY),
                        );
                        ui.end_row();
                    }
                });
        });
}

/// Renders the System Devices card with `IOService`/`IODeviceTree` plane switcher, filter,
/// collapsible device tree, and side-by-side IOKit property inspector.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `info`: Loaded [`SystemInfoSnapshot`] containing both registry plane trees.
/// - `state`: Mutable [`SysInfoViewState`] tracking plane, filter, expansion, and selection.
fn render_system_devices_card(
    ui: &mut Ui,
    info: &SystemInfoSnapshot,
    state: &mut SysInfoViewState,
) {
    let active_root = match state.plane {
        DevicePlaneView::IoService => &info.system_devices,
        DevicePlaneView::IoDeviceTree => &info.hardware_device_tree,
    };

    card_frame().show(ui, |ui| {
        // Card toolbar: title, node count pill, plane switcher, and filter/expand/collapse controls.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("System Devices")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Nodes",
                &active_root.count_nodes().to_string(),
            );

            ui.add_space(6.0);

            for (plane_opt, label) in [
                (DevicePlaneView::IoService, "IOService (Full)"),
                (DevicePlaneView::IoDeviceTree, "IODeviceTree (HW)"),
            ] {
                let selected = state.plane == plane_opt;
                let btn = egui::Button::new(
                    egui::RichText::new(label)
                        .size(11.0)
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
                    state.plane = plane_opt;
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Collapse").clicked() {
                    state.sys_expanded.clear();
                    state.sys_expanded.insert(active_root.id);
                }
                if ui.small_button("Expand +").clicked() {
                    expand_to_depth(active_root, 4, &mut state.sys_expanded);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut state.sys_filter)
                        .desired_width(190.0)
                        .hint_text("Filter system devices..."),
                );
            });
        });

        ui.add_space(8.0);

        // Split-pane tree (65%) + inspector (35%) when viewport >= 900 pt; stacked otherwise.
        let needle = state.sys_filter.trim().to_lowercase();
        let wide = ui.available_width() >= 900.0;
        let tree_height = 240.0;

        if wide {
            let total_w = ui.available_width();
            let tree_w = (total_w * 0.65).max(420.0);
            let insp_w = (total_w - tree_w - 10.0).max(240.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(tree_w, tree_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_tree_box(
                            ui,
                            "sys_devices_scroll",
                            tree_height,
                            active_root,
                            &needle,
                            &mut state.sys_expanded,
                            &mut state.selected_sys_node,
                            ACCENT_CYAN,
                        );
                    },
                );
                ui.add_space(6.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(insp_w, tree_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let selected = state
                            .selected_sys_node
                            .and_then(|id| active_root.find_by_id(id));
                        render_node_inspector(ui, "sys_insp_scroll", tree_height, selected);
                    },
                );
            });
        } else {
            render_tree_box(
                ui,
                "sys_devices_scroll",
                tree_height,
                active_root,
                &needle,
                &mut state.sys_expanded,
                &mut state.selected_sys_node,
                ACCENT_CYAN,
            );
            if let Some(sel) = state
                .selected_sys_node
                .and_then(|id| active_root.find_by_id(id))
            {
                ui.add_space(8.0);
                render_node_inspector(ui, "sys_insp_scroll", 160.0, Some(sel));
            }
        }
    });
}

/// Renders the USB Devices hierarchy card with controller/node counts, search filter,
/// expandable USB tree, and side-by-side IOKit USB property inspector.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `info`: Loaded [`SystemInfoSnapshot`] containing the USB device hierarchy.
/// - `state`: Mutable [`SysInfoViewState`] tracking USB filter, expansion, and selection.
fn render_usb_devices_card(
    ui: &mut Ui,
    info: &SystemInfoSnapshot,
    state: &mut SysInfoViewState,
) {
    let usb_root = &info.usb_devices;

    card_frame().show(ui, |ui| {
        // Card toolbar: USB controller/node summary pills and filter/expand/collapse controls.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("USB Devices")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            draw_pill(
                ui,
                ACCENT_VIOLET,
                "Controllers",
                &usb_root.children.len().to_string(),
            );
            draw_pill(
                ui,
                ACCENT_EMERALD,
                "Total Nodes",
                &usb_root.count_nodes().saturating_sub(1).to_string(),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Collapse").clicked() {
                    state.usb_expanded.clear();
                    state.usb_expanded.insert(usb_root.id);
                }
                if ui.small_button("Expand All").clicked() {
                    expand_to_depth(usb_root, 12, &mut state.usb_expanded);
                }
                ui.add(
                    egui::TextEdit::singleline(&mut state.usb_filter)
                        .desired_width(190.0)
                        .hint_text("Filter USB devices..."),
                );
            });
        });

        ui.add_space(8.0);

        // Split-pane USB tree (65%) + inspector (35%) when viewport >= 900 pt; stacked otherwise.
        let needle = state.usb_filter.trim().to_lowercase();
        let wide = ui.available_width() >= 900.0;
        let tree_height = 195.0;

        if wide {
            let total_w = ui.available_width();
            let tree_w = (total_w * 0.65).max(420.0);
            let insp_w = (total_w - tree_w - 10.0).max(240.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(tree_w, tree_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_tree_box(
                            ui,
                            "usb_devices_scroll",
                            tree_height,
                            usb_root,
                            &needle,
                            &mut state.usb_expanded,
                            &mut state.selected_usb_node,
                            ACCENT_VIOLET,
                        );
                    },
                );
                ui.add_space(6.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(insp_w, tree_height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let selected = state
                            .selected_usb_node
                            .and_then(|id| usb_root.find_by_id(id));
                        render_node_inspector(ui, "usb_insp_scroll", tree_height, selected);
                    },
                );
            });
        } else {
            render_tree_box(
                ui,
                "usb_devices_scroll",
                tree_height,
                usb_root,
                &needle,
                &mut state.usb_expanded,
                &mut state.selected_usb_node,
                ACCENT_VIOLET,
            );
            if let Some(sel) = state
                .selected_usb_node
                .and_then(|id| usb_root.find_by_id(id))
            {
                ui.add_space(8.0);
                render_node_inspector(ui, "usb_insp_scroll", 150.0, Some(sel));
            }
        }
    });
}

/// Renders a framed bidirectional scroll container hosting a collapsible [`DeviceNode`] tree.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `scroll_id`: Unique `egui` scroll-area ID salt.
/// - `height`: Outer box height in logical points.
/// - `root`: Root [`DeviceNode`] of the hierarchy to display.
/// - `needle`: Lowercased search query string (empty string disables filtering).
/// - `expanded`: Mutable set of currently expanded IOKit registry entry IDs.
/// - `selected_id`: Mutable currently selected registry entry ID for the inspector pane.
/// - `accent`: Accent color used for leaf markers and IOKit class tags.
#[allow(clippy::too_many_arguments)]
fn render_tree_box(
    ui: &mut Ui,
    scroll_id: &str,
    height: f32,
    root: &DeviceNode,
    needle: &str,
    expanded: &mut HashSet<u64>,
    selected_id: &mut Option<u64>,
    accent: egui::Color32,
) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            egui::ScrollArea::both()
                .id_salt(scroll_id)
                .max_height(height - 16.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if !root.matches_filter(needle) {
                        ui.label(
                            egui::RichText::new("No matching devices found.")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        render_tree_node(
                            ui,
                            root,
                            0,
                            needle,
                            expanded,
                            selected_id,
                            accent,
                        );
                    }
                });
        });
}

/// Recursively renders one indented [`DeviceNode`] row and its visible children.
///
/// While a non-empty `needle` is active, prunes non-matching subtrees and automatically
/// expands ancestors along matching paths while highlighting direct matches in emerald.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside the tree scroll area.
/// - `node`: Device node to render on this row.
/// - `depth`: Nesting depth from the root (`16.0` pt indentation per level).
/// - `needle`: Lowercased search filter string.
/// - `expanded`: Mutable set of user-expanded node registry IDs.
/// - `selected_id`: Mutable currently selected node registry ID.
/// - `accent`: Accent color applied to leaf dots and `IOClass` badges.
fn render_tree_node(
    ui: &mut Ui,
    node: &DeviceNode,
    depth: usize,
    needle: &str,
    expanded: &mut HashSet<u64>,
    selected_id: &mut Option<u64>,
    accent: egui::Color32,
) {
    let filtering = !needle.is_empty();
    if filtering && !node.matches_filter(needle) {
        return;
    }

    let has_children = !node.children.is_empty();
    let is_expanded = if filtering {
        // Automatically expand ancestors that lead to matching descendants while filtering.
        has_children
            && node
                .children
                .iter()
                .any(|c| c.matches_filter(needle))
    } else {
        expanded.contains(&node.id)
    };
    let is_selected = *selected_id == Some(node.id);
    let self_hit = filtering && node.self_matches_filter(needle);

    // Indented row: disclosure chevron, selectable name, <IOClass> tag, descendant count, and subtitle.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let indent = (depth as f32) * 16.0;
        if indent > 0.0 {
            ui.add_space(indent);
        }

        // Disclosure toggle button (ASCII for guaranteed font coverage)
        if has_children {
            let arrow = if is_expanded { "v" } else { ">" };
            let btn = egui::Button::new(
                egui::RichText::new(arrow)
                    .size(10.5)
                    .monospace()
                    .strong()
                    .color(TEXT_SECONDARY),
            )
            .frame(false)
            .min_size(Vec2::new(14.0, 16.0));
            if ui.add(btn).clicked() && !filtering {
                if is_expanded {
                    expanded.remove(&node.id);
                } else {
                    expanded.insert(node.id);
                }
            }
        } else {
            ui.label(
                egui::RichText::new("•")
                    .size(10.0)
                    .color(with_alpha(accent, 150)),
            );
        }

        // Selectable device name row
        let name_color = if is_selected {
            TEXT_PRIMARY
        } else if self_hit {
            ACCENT_EMERALD
        } else {
            TEXT_PRIMARY
        };

        let label_resp = ui.selectable_label(
            is_selected,
            egui::RichText::new(&node.name)
                .size(12.0)
                .strong()
                .color(name_color),
        );
        if label_resp.clicked() {
            *selected_id = Some(node.id);
        }
        if label_resp.double_clicked() && has_children && !filtering {
            if is_expanded {
                expanded.remove(&node.id);
            } else {
                expanded.insert(node.id);
            }
        }

        // IOClass subtle monospace tag
        ui.label(
            egui::RichText::new(format!("<{}>", node.io_class))
                .size(10.5)
                .monospace()
                .color(with_alpha(accent, 195)),
        );

        // Child count pill for collapsed/branch nodes
        if has_children {
            ui.label(
                egui::RichText::new(format!("[{}]", node.total_descendants))
                    .size(10.0)
                    .monospace()
                    .color(TEXT_MUTED),
            );
        }

        // Optional human-readable subtitle (Vendor / VID:PID / Speed / Model)
        if let Some(sub) = &node.subtitle {
            ui.label(
                egui::RichText::new(sub)
                    .size(10.5)
                    .color(TEXT_SECONDARY),
            );
        }
    });

    if has_children && is_expanded {
        for child in &node.children {
            render_tree_node(
                ui,
                child,
                depth + 1,
                needle,
                expanded,
                selected_id,
                accent,
            );
        }
    }
}

/// Renders the side-by-side IOKit property inspector panel for the currently selected device node.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `scroll_id`: Unique `egui` scroll-area ID salt for the property list.
/// - `height`: Outer inspector box height in logical points.
/// - `selected`: Currently selected [`DeviceNode`], or `None` to display the empty-selection prompt.
fn render_node_inspector(
    ui: &mut Ui,
    scroll_id: &str,
    height: f32,
    selected: Option<&DeviceNode>,
) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_height(height - 20.0);
            let Some(node) = selected else {
                ui.label(
                    egui::RichText::new("Device Inspector")
                        .size(12.0)
                        .strong()
                        .color(TEXT_SECONDARY),
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new("Select any device in the tree to inspect its class, entry ID, and IOKit properties.")
                        .size(11.5)
                        .color(TEXT_MUTED),
                );
                return;
            };

            // Inspector header: node display name, IOClass, hex registry ID, child count, and subtitle.
            ui.label(
                egui::RichText::new(&node.name)
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.label(
                egui::RichText::new(format!(
                    "Class: {}  ·  ID: 0x{:x}  ·  Children: {}",
                    node.io_class,
                    node.id,
                    node.children.len()
                ))
                .size(10.5)
                .monospace()
                .color(TEXT_SECONDARY),
            );
            if let Some(sub) = &node.subtitle {
                ui.label(
                    egui::RichText::new(sub)
                        .size(11.0)
                        .color(ACCENT_CYAN),
                );
            }
            ui.separator();

            // Scrollable striped key/value grid of readable scalar IOKit registry properties.
            egui::ScrollArea::vertical()
                .id_salt(scroll_id)
                .max_height((height - 86.0).max(80.0))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if node.properties.is_empty() {
                        ui.label(
                            egui::RichText::new("No readable scalar properties on this entry.")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        egui::Grid::new(format!("props_{scroll_id}_{}", node.id))
                            .num_columns(2)
                            .spacing(Vec2::new(10.0, 4.0))
                            .striped(true)
                            .show(ui, |ui| {
                                for (k, v) in &node.properties {
                                    ui.label(
                                        egui::RichText::new(k)
                                            .size(10.5)
                                            .monospace()
                                            .color(TEXT_MUTED),
                                    );
                                    ui.label(
                                        egui::RichText::new(v)
                                            .size(10.5)
                                            .monospace()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                });
        });
}
