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

//! Processes tab UI rendering all macOS system processes in a virtualized
//! multi-column dependency tree table with a full per-process diagnostics inspector.

use std::collections::HashSet;

use egui::{CornerRadius, Sense, Stroke, Ui, Vec2};

use crate::metrics::processes::{
    ProcessChartMetric, ProcessNode, ProcessSnapshot, ProcessSortKey, ProcessState, SortDirection,
    build_stacked_process_series, format_cpu_time,
};
use crate::metrics::sysinfo::format_uptime;
use crate::metrics::{format_disk_bytes, format_ram_bytes, format_throughput};

use super::theme::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_ORANGE, ACCENT_RED,
    ACCENT_VIOLET, CARD_BORDER, HEADER_BG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG,
    card_frame, usage_color, with_alpha,
};
use super::widgets::{StackedSeries, draw_pill, draw_stacked_area_graph};

/// Distinct, high-contrast sRGB colors for the top 8 stacked process bands.
const PROCESS_STACK_PALETTE: [egui::Color32; 8] = [
    egui::Color32::from_rgb(56, 189, 248),  // cyan
    egui::Color32::from_rgb(52, 211, 153),  // emerald
    egui::Color32::from_rgb(167, 139, 250), // violet
    egui::Color32::from_rgb(251, 191, 36),  // amber
    egui::Color32::from_rgb(251, 146, 60),  // orange
    egui::Color32::from_rgb(96, 165, 250),  // blue
    egui::Color32::from_rgb(244, 114, 182), // rose-pink
    egui::Color32::from_rgb(45, 212, 191),  // teal
];
/// Muted slate sRGB color (`#64748B`) for the aggregated "Other" processes band.
const OTHER_STACK_COLOR: egui::Color32 = egui::Color32::from_rgb(100, 116, 139);
/// Indigo sRGB color (`#818CF8`) for the kernel/VM/GPU system-memory reconciliation band.
const SYSTEM_MEM_STACK_COLOR: egui::Color32 = egui::Color32::from_rgb(129, 140, 248);

/// Persistent UI interaction state for the Processes tab.
pub struct ProcessesViewState {
    /// Active sort column for ordering siblings within each tree level.
    pub sort_key: ProcessSortKey,
    /// Active sort direction (`Ascending` or `Descending`).
    pub sort_dir: SortDirection,
    /// Active resource metric plotted in the top rolling stacked area chart.
    pub chart_metric: ProcessChartMetric,
    /// Search filter applied across process name, PID, username, and executable path.
    pub filter: String,
    /// When `true`, displays and sorts by subtree rollup CPU and Memory on parent rows.
    pub show_subtree_rollup: bool,
    /// Set of expanded parent PIDs in the dependency tree.
    pub expanded_pids: HashSet<i32>,
    /// Currently selected PID for the bottom diagnostics inspector.
    pub selected_pid: Option<i32>,
    /// Tracks whether the initial 3-level default tree expansion has been applied.
    initialized_defaults: bool,
}

impl Default for ProcessesViewState {
    /// Creates a default [`ProcessesViewState`] sorted by descending CPU usage.
    ///
    /// # Returns
    /// A fresh [`ProcessesViewState`] with empty filter, selection, and expansion sets.
    fn default() -> Self {
        Self {
            sort_key: ProcessSortKey::Cpu,
            sort_dir: SortDirection::Descending,
            chart_metric: ProcessChartMetric::Cpu,
            filter: String::new(),
            show_subtree_rollup: false,
            expanded_pids: HashSet::new(),
            selected_pid: None,
            initialized_defaults: false,
        }
    }
}

impl ProcessesViewState {
    /// Selects `key` as the active sort column, toggling ascending/descending if already active,
    /// and syncs the top stacked area chart when `key` corresponds to a resource metric.
    ///
    /// # Parameters
    /// - `self`: Mutable view state whose `sort_key`, `sort_dir`, and optional `chart_metric` are updated.
    /// - `key`: Table column sort key clicked by the user.
    pub fn click_sort_column(&mut self, key: ProcessSortKey) {
        if self.sort_key == key {
            self.sort_dir = self.sort_dir.toggle();
        } else {
            self.sort_key = key;
            self.sort_dir = key.default_direction();
        }
        if let Some(metric) = ProcessChartMetric::from_sort_key(key) {
            self.chart_metric = metric;
        }
    }

    /// Expands the top 3 levels of the process dependency tree once upon first render.
    ///
    /// # Parameters
    /// - `self`: Mutable view state whose `expanded_pids` set is populated once.
    /// - `snap`: Initial [`ProcessSnapshot`] supplying the root process nodes.
    fn ensure_default_expansion(&mut self, snap: &ProcessSnapshot) {
        if self.initialized_defaults {
            return;
        }
        self.initialized_defaults = true;
        for root in &snap.roots {
            expand_to_depth(root, 3, &mut self.expanded_pids);
        }
    }
}

/// Recursively inserts branch process PIDs into `set` down to `depth` levels.
///
/// # Parameters
/// - `node`: Current [`ProcessNode`] subtree root.
/// - `depth`: Remaining recursion depth in tree levels (`0` terminates recursion).
/// - `set`: Mutable set of expanded PIDs.
fn expand_to_depth(node: &ProcessNode, depth: usize, set: &mut HashSet<i32>) {
    if depth == 0 || node.children.is_empty() {
        return;
    }
    set.insert(node.info.pid);
    for child in &node.children {
        expand_to_depth(child, depth - 1, set);
    }
}

/// Pre-flattened visible row entry used for O(1) virtualized scrolling in the process tree table.
struct FlatRow<'a> {
    /// Borrowed reference to the backing [`ProcessNode`].
    node: &'a ProcessNode,
    /// Zero-based tree indentation depth from the root (capped at 12 during layout).
    depth: usize,
    /// `true` when `node` has at least one child process.
    has_children: bool,
    /// `true` when `node`'s direct children are currently expanded and visible below this row.
    is_expanded: bool,
    /// `true` when a filter query is active and `node` itself matches (highlighted in emerald).
    self_hit: bool,
}

/// Flattens visible tree nodes in pre-order traversal into `out` for virtualized row rendering.
///
/// When `needle` is non-empty, prunes non-matching subtrees and automatically expands
/// ancestors leading to matching descendants.
///
/// # Parameters
/// - `node`: Current [`ProcessNode`] being visited.
/// - `depth`: Current zero-based nesting depth in the process tree.
/// - `needle`: Lowercased search query string (empty disables filtering).
/// - `expanded`: Set of user-expanded parent PIDs consulted when no filter is active.
/// - `out`: Output vector receiving flattened visible `FlatRow` records.
fn flatten_visible_rows<'a>(
    node: &'a ProcessNode,
    depth: usize,
    needle: &str,
    expanded: &HashSet<i32>,
    out: &mut Vec<FlatRow<'a>>,
) {
    let filtering = !needle.is_empty();
    if filtering && !node.matches_filter(needle) {
        return;
    }
    let has_children = !node.children.is_empty();
    let is_expanded = if filtering {
        has_children && node.children.iter().any(|c| c.matches_filter(needle))
    } else {
        expanded.contains(&node.info.pid)
    };
    let self_hit = filtering && node.self_matches_filter(needle);

    out.push(FlatRow {
        node,
        depth,
        has_children,
        is_expanded,
        self_hit,
    });

    if has_children && is_expanded {
        for child in &node.children {
            flatten_visible_rows(child, depth + 1, needle, expanded, out);
        }
    }
}

/// Renders the Processes tab:
/// 1. Top rolling stacked area chart driven by the selected resource button/column
/// 2. Summary & controls header + virtualized multi-column process dependency tree table
/// 3. Selected process full diagnostics inspector card
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `snapshot`: Latest [`ProcessSnapshot`] containing the process hierarchy and rolling stacked history.
/// - `total_ram_bytes`: Total physical system memory in bytes, used for per-process RAM percentage calculations.
/// - `state`: Persistent [`ProcessesViewState`] holding sort, filter, expansion, chart metric, and selection state.
pub fn render_processes_tab(
    ui: &mut Ui,
    snapshot: &ProcessSnapshot,
    total_ram_bytes: u64,
    state: &mut ProcessesViewState,
) {
    state.ensure_default_expansion(snapshot);
    ui.spacing_mut().item_spacing.y = 12.0;

    // 1. Top Stacked Resource Usage Chart (driven by active resource button/column)
    render_process_stacked_chart(ui, snapshot, state);

    // Clone and sort according to active sort key and direction so sibling ordering stays reactive.
    let mut sorted = snapshot.clone();
    sorted.sort(state.sort_key, state.sort_dir, state.show_subtree_rollup);

    // Flatten the sorted dependency tree into a linear slice for viewport-virtualized scrolling.
    let needle = state.filter.trim().to_lowercase();
    let mut rows: Vec<FlatRow<'_>> = Vec::with_capacity(sorted.total_processes);
    for root in &sorted.roots {
        flatten_visible_rows(root, 0, &needle, &state.expanded_pids, &mut rows);
    }

    // 2. Main Process Tree Table Card
    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("System Processes")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(4.0);
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Processes",
                &sorted.total_processes.to_string(),
            );
            draw_pill(
                ui,
                ACCENT_EMERALD,
                "Running",
                &sorted.running_processes.to_string(),
            );
            draw_pill(
                ui,
                ACCENT_VIOLET,
                "Threads",
                &sorted.total_threads.to_string(),
            );
            draw_pill(
                ui,
                ACCENT_BLUE,
                "User / Root",
                &format!("{} / {}", sorted.user_processes, sorted.root_processes),
            );
            draw_pill(
                ui,
                usage_color(sorted.total_cpu_pct.min(100.0)),
                "Sum CPU",
                &format!("{:.1}%", sorted.total_cpu_pct),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Collapse").clicked() {
                    state.expanded_pids.clear();
                    for root in &sorted.roots {
                        state.expanded_pids.insert(root.info.pid);
                    }
                }
                if ui.small_button("Expand All").clicked() {
                    for root in &sorted.roots {
                        expand_to_depth(root, 32, &mut state.expanded_pids);
                    }
                }
                ui.label(
                    egui::RichText::new(format!("{} shown", rows.len()))
                        .size(11.0)
                        .monospace()
                        .color(TEXT_MUTED),
                );
            });
        });

        ui.add_space(8.0);

        // Controls row: Filter, Sort buttons, Direction toggle, Subtree rollup
        ui.horizontal_wrapped(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.filter)
                    .desired_width(195.0)
                    .hint_text("Filter name, PID, user, path..."),
            );

            ui.add_space(6.0);
            ui.label(egui::RichText::new("Sort:").size(11.0).color(TEXT_MUTED));
            for key in [
                ProcessSortKey::Cpu,
                ProcessSortKey::Memory,
                ProcessSortKey::Threads,
                ProcessSortKey::OpenFiles,
                ProcessSortKey::DiskIo,
                ProcessSortKey::Pid,
                ProcessSortKey::Name,
            ] {
                let selected = state.sort_key == key;
                let text = if selected {
                    format!("{} {}", key.label(), state.sort_dir.indicator())
                } else {
                    key.label().to_string()
                };
                let btn = egui::Button::new(
                    egui::RichText::new(text)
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
                    state.click_sort_column(key);
                }
            }

            let dir_btn = egui::Button::new(
                egui::RichText::new(format!(
                    "{} {}",
                    state.sort_dir.label(),
                    state.sort_dir.indicator()
                ))
                .size(11.0)
                .monospace()
                .color(ACCENT_CYAN),
            )
            .fill(WELL_BG)
            .stroke(Stroke::new(1.0_f32, CARD_BORDER));
            if ui
                .add(dir_btn)
                .on_hover_text("Toggle ascending / descending sort order")
                .clicked()
            {
                state.sort_dir = state.sort_dir.toggle();
            }

            ui.add_space(6.0);
            ui.checkbox(
                &mut state.show_subtree_rollup,
                egui::RichText::new("Subtree rollup")
                    .size(11.0)
                    .color(TEXT_SECONDARY),
            )
            .on_hover_text("Display combined CPU and Memory totals for each process plus all its child dependencies.");
        });

        ui.add_space(8.0);

        // Multi-column virtualized tree table
        render_process_tree_table(ui, &rows, &needle, total_ram_bytes, state);
    });

    // 2. Full Process Diagnostics Inspector Card
    let selected_node = state
        .selected_pid
        .and_then(|pid| sorted.find_by_pid(pid));
    render_process_inspector(ui, selected_node, &sorted, total_ram_bytes, state);
}

/// Renders the virtualized 11-column process dependency tree table with sticky sortable headers.
///
/// Uses a horizontal scroll wrapper around a sticky header bar and a vertical
/// `ScrollArea::show_rows` viewport so only visible rows are laid out and painted
/// even when hundreds of processes are active.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `rows`: Pre-flattened slice of visible `FlatRow` entries in display order.
/// - `needle`: Lowercased active filter query (disables manual expand/collapse toggles while non-empty).
/// - `total_ram_bytes`: Total physical RAM in bytes for highlighting high-memory processes (`>= 5%`).
/// - `state`: Mutable [`ProcessesViewState`] updated when sorting, selecting, or expanding/collapsing rows.
fn render_process_tree_table(
    ui: &mut Ui,
    rows: &[FlatRow<'_>],
    needle: &str,
    total_ram_bytes: u64,
    state: &mut ProcessesViewState,
) {
    let filtering = !needle.is_empty();
    let table_h = 260.0;
    let row_h = 22.0;

    // Fixed metric column widths (logical points); Process Tree column absorbs remaining width (>= 200 pt).
    let col_pid = 58.0;
    let col_ppid = 58.0;
    let col_cpu = 68.0;
    let col_mem = 86.0;
    let col_thr = 56.0;
    let col_fds = 52.0;
    let col_state = 70.0;
    let col_user = 88.0;
    let col_disk = 94.0;
    let col_age = 76.0;
    let fixed_cols = col_pid
        + col_ppid
        + col_cpu
        + col_mem
        + col_thr
        + col_fds
        + col_state
        + col_user
        + col_disk
        + col_age
        + 108.0;
    let col_name = (ui.available_width() - fixed_cols).max(200.0);

    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(6))
        .show(ui, |ui| {
            egui::ScrollArea::horizontal()
                .id_salt("proc_tree_hscroll")
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    // Sticky clickable column header row (click any column to sort asc/desc)
                    egui::Frame::NONE
                        .fill(HEADER_BG)
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(egui::Margin::symmetric(6, 5))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                sortable_header_cell(
                                    ui,
                                    col_name,
                                    "Process Tree (Dependencies)",
                                    ProcessSortKey::Name,
                                    false,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_pid,
                                    "PID",
                                    ProcessSortKey::Pid,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_ppid,
                                    "PPID",
                                    ProcessSortKey::Ppid,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_cpu,
                                    if state.show_subtree_rollup { "Σ CPU %" } else { "CPU %" },
                                    ProcessSortKey::Cpu,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_mem,
                                    if state.show_subtree_rollup { "Σ Memory" } else { "Memory" },
                                    ProcessSortKey::Memory,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_thr,
                                    "Threads",
                                    ProcessSortKey::Threads,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_fds,
                                    "FDs",
                                    ProcessSortKey::OpenFiles,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_state,
                                    "State",
                                    ProcessSortKey::State,
                                    false,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_user,
                                    "User",
                                    ProcessSortKey::User,
                                    false,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_disk,
                                    "Disk R/W",
                                    ProcessSortKey::DiskIo,
                                    true,
                                    state,
                                );
                                sortable_header_cell(
                                    ui,
                                    col_age,
                                    "Age",
                                    ProcessSortKey::Age,
                                    true,
                                    state,
                                );
                            });
                        });

                    ui.add_space(4.0);

                    if rows.is_empty() {
                        ui.label(
                            egui::RichText::new("No matching processes found.")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        return;
                    }

                    // Virtualized rows — only paints visible rows in the viewport.
                    egui::ScrollArea::vertical()
                        .id_salt("proc_tree_vscroll")
                        .max_height(table_h)
                        .auto_shrink([false, false])
                        .show_rows(ui, row_h, rows.len(), |ui, row_range| {
                            ui.spacing_mut().item_spacing.y = 1.0;
                            for idx in row_range {
                                let r = &rows[idx];
                                let info = &r.node.info;
                                let is_selected = state.selected_pid == Some(info.pid);

                                let row_bg = if is_selected {
                                    with_alpha(ACCENT_BLUE, 50)
                                } else if idx % 2 == 1 {
                                    with_alpha(HEADER_BG, 130)
                                } else {
                                    egui::Color32::TRANSPARENT
                                };

                                egui::Frame::NONE
                                    .fill(row_bg)
                                    .corner_radius(CornerRadius::same(4))
                                    .inner_margin(egui::Margin::symmetric(6, 2))
                                    .show(ui, |ui| {
                                        ui.horizontal(|ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;

                                            // 1. Indented Process Tree Name cell
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(col_name, row_h - 4.0),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.set_min_width(col_name);
                                                    ui.set_max_width(col_name);
                                                    ui.set_clip_rect(ui.max_rect());
                                                    let indent = (r.depth.min(12) as f32) * 14.0;
                                                    if indent > 0.0 {
                                                        ui.add_space(indent);
                                                    }
                                                    if r.has_children {
                                                        let arrow = if r.is_expanded { "v" } else { ">" };
                                                        let btn = egui::Button::new(
                                                            egui::RichText::new(arrow)
                                                                .size(10.5)
                                                                .monospace()
                                                                .strong()
                                                                .color(TEXT_SECONDARY),
                                                        )
                                                        .frame(false)
                                                        .min_size(Vec2::new(13.0, 16.0));
                                                        if ui.add(btn).clicked() && !filtering {
                                                            if r.is_expanded {
                                                                state.expanded_pids.remove(&info.pid);
                                                            } else {
                                                                state.expanded_pids.insert(info.pid);
                                                            }
                                                        }
                                                    } else {
                                                        ui.label(
                                                            egui::RichText::new("|-")
                                                                .size(9.5)
                                                                .monospace()
                                                                .color(CARD_BORDER),
                                                        );
                                                    }

                                                    let name_color = if r.self_hit {
                                                        ACCENT_EMERALD
                                                    } else if info.uid == 0 {
                                                        TEXT_SECONDARY
                                                    } else {
                                                        TEXT_PRIMARY
                                                    };

                                                    let resp = ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(&info.name)
                                                                .size(11.5)
                                                                .strong()
                                                                .color(name_color),
                                                        )
                                                        .truncate()
                                                        .sense(Sense::click()),
                                                    );
                                                    if resp.clicked() {
                                                        state.selected_pid = Some(info.pid);
                                                    }
                                                    if resp.double_clicked() && r.has_children && !filtering {
                                                        if r.is_expanded {
                                                            state.expanded_pids.remove(&info.pid);
                                                        } else {
                                                            state.expanded_pids.insert(info.pid);
                                                        }
                                                    }

                                                    if r.has_children {
                                                        ui.label(
                                                            egui::RichText::new(format!(
                                                                "[{}]",
                                                                r.node.descendant_count
                                                            ))
                                                            .size(10.0)
                                                            .monospace()
                                                            .color(TEXT_MUTED),
                                                        );
                                                    }
                                                },
                                            );

                                            // 2. PID
                                            let pid_resp = right_mono_cell(
                                                ui,
                                                col_pid,
                                                &info.pid.to_string(),
                                                TEXT_SECONDARY,
                                            );
                                            if pid_resp.clicked() {
                                                state.selected_pid = Some(info.pid);
                                            }

                                            // 3. PPID
                                            right_mono_cell(
                                                ui,
                                                col_ppid,
                                                &info.ppid.to_string(),
                                                TEXT_MUTED,
                                            );

                                            // 4. CPU %
                                            let cpu_val = if state.show_subtree_rollup {
                                                r.node.subtree_cpu_pct
                                            } else {
                                                info.cpu_pct
                                            };
                                            let cpu_color = if cpu_val >= 1.0 {
                                                usage_color(cpu_val.min(100.0))
                                            } else {
                                                TEXT_MUTED
                                            };
                                            right_mono_cell(
                                                ui,
                                                col_cpu,
                                                &format!("{cpu_val:.1}%"),
                                                cpu_color,
                                            );

                                            // 5. Memory
                                            let mem_val = if state.show_subtree_rollup {
                                                r.node.subtree_memory_bytes
                                            } else {
                                                info.memory_bytes
                                            };
                                            let mem_text = if mem_val > 0 {
                                                format_ram_bytes(mem_val)
                                            } else {
                                                "—".to_string()
                                            };
                                            let mem_pct = if total_ram_bytes > 0 {
                                                (mem_val as f64 / total_ram_bytes as f64 * 100.0) as f32
                                            } else {
                                                0.0
                                            };
                                            let mem_color = if mem_pct >= 5.0 {
                                                ACCENT_AMBER
                                            } else if mem_val > 0 {
                                                TEXT_PRIMARY
                                            } else {
                                                TEXT_MUTED
                                            };
                                            right_mono_cell(ui, col_mem, &mem_text, mem_color);

                                            // 6. Threads
                                            let thr_text = if info.threads > 0 {
                                                if info.running_threads > 0 {
                                                    format!("{}/{}", info.running_threads, info.threads)
                                                } else {
                                                    info.threads.to_string()
                                                }
                                            } else {
                                                "—".to_string()
                                            };
                                            right_mono_cell(
                                                ui,
                                                col_thr,
                                                &thr_text,
                                                if info.running_threads > 0 {
                                                    ACCENT_CYAN
                                                } else {
                                                    TEXT_SECONDARY
                                                },
                                            );

                                            // 7. Open File Descriptors
                                            let fd_text = if info.open_files > 0 {
                                                info.open_files.to_string()
                                            } else {
                                                "—".to_string()
                                            };
                                            right_mono_cell(ui, col_fds, &fd_text, TEXT_MUTED);

                                            // 8. State
                                            left_text_cell(
                                                ui,
                                                col_state,
                                                info.state.label(),
                                                state_color(info.state),
                                            );

                                            // 9. User
                                            left_text_cell(
                                                ui,
                                                col_user,
                                                &info.user,
                                                if info.uid == 0 {
                                                    TEXT_MUTED
                                                } else {
                                                    TEXT_SECONDARY
                                                },
                                            );

                                            // 10. Disk R/W
                                            let io_total = info
                                                .disk_read_bytes
                                                .saturating_add(info.disk_write_bytes);
                                            let io_live = info.disk_read_bps + info.disk_write_bps;
                                            let io_text = if io_live >= 1024.0 {
                                                format_throughput(io_live)
                                            } else if io_total > 0 {
                                                format_disk_bytes(io_total)
                                            } else {
                                                "—".to_string()
                                            };
                                            right_mono_cell(
                                                ui,
                                                col_disk,
                                                &io_text,
                                                if io_live >= 1024.0 {
                                                    ACCENT_CYAN
                                                } else {
                                                    TEXT_MUTED
                                                },
                                            );

                                            // 11. Process Age
                                            let age = info.age_secs();
                                            let age_text = if age > 0 {
                                                format_uptime(age)
                                            } else {
                                                "—".to_string()
                                            };
                                            right_mono_cell(ui, col_age, &age_text, TEXT_MUTED);
                                        });
                                    });
                            }
                        });
                });
        });
}

/// Renders the bottom full-diagnostics inspector card for the selected process.
///
/// Displays executable path, identity/dependency stats, CPU & scheduling counters,
/// memory/I/O/wakeup telemetry across three responsive columns, plus clickable
/// parent and direct-child navigation chips.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `selected`: Currently selected [`ProcessNode`], or `None` to display the selection hint.
/// - `snapshot`: Sorted [`ProcessSnapshot`] queried to resolve parent dependency links.
/// - `total_ram_bytes`: Total physical RAM in bytes for percentage display in the Memory pill.
/// - `state`: Mutable [`ProcessesViewState`] updated when clicking parent/child navigation buttons.
fn render_process_inspector(
    ui: &mut Ui,
    selected: Option<&ProcessNode>,
    snapshot: &ProcessSnapshot,
    total_ram_bytes: u64,
    state: &mut ProcessesViewState,
) {
    card_frame().show(ui, |ui| {
        let Some(node) = selected else {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Process Diagnostics Inspector")
                        .size(14.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new(
                        "Click any process row above to inspect executable path, memory footprint, CPU time, page faults, syscalls, disk I/O, wakeups, and parent/child dependencies.",
                    )
                    .size(11.5)
                    .color(TEXT_MUTED),
                );
            });
            return;
        };

        let p = &node.info;

        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(format!("{} (PID {})", p.name, p.pid))
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            draw_pill(ui, state_color(p.state), "State", p.state.label());
            draw_pill(
                ui,
                usage_color(p.cpu_pct.min(100.0)),
                "CPU",
                &format!("{:.1}%", p.cpu_pct),
            );
            if p.memory_bytes > 0 {
                let ram_pct = if total_ram_bytes > 0 {
                    p.memory_bytes as f64 / total_ram_bytes as f64 * 100.0
                } else {
                    0.0
                };
                draw_pill(
                    ui,
                    ACCENT_BLUE,
                    "Memory",
                    &format!("{} ({:.2}%)", format_ram_bytes(p.memory_bytes), ram_pct),
                );
            }
            if !p.flags.is_empty() {
                draw_pill(ui, ACCENT_VIOLET, "Flags", &p.flags.join(" · "));
            }
            if !p.detailed_stats_available {
                ui.label(
                    egui::RichText::new("· Privileged system process (kernel/root counters restricted without elevated rights)")
                        .size(11.0)
                        .color(ACCENT_AMBER),
                );
            }
        });

        if let Some(path) = &p.exe_path {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(path)
                    .size(11.0)
                    .monospace()
                    .color(TEXT_SECONDARY),
            );
        }

        ui.add_space(8.0);

        let identity_rows = vec![
            ("PID / PPID", format!("{} / {}", p.pid, p.ppid)),
            ("PGID", p.pgid.to_string()),
            ("User (UID)", format!("{} ({})", p.user, p.uid)),
            ("Priority / Nice", format!("{} / {}", p.priority, p.nice)),
            (
                "Process Age",
                if p.age_secs() > 0 {
                    format_uptime(p.age_secs())
                } else {
                    "—".to_string()
                },
            ),
            (
                "Subtree Deps",
                format!(
                    "{} descendants (Σ {:.1}% CPU, {})",
                    node.descendant_count,
                    node.subtree_cpu_pct,
                    format_ram_bytes(node.subtree_memory_bytes)
                ),
            ),
        ];

        let cpu_sched_rows = vec![
            ("Live CPU %", format!("{:.2}%", p.cpu_pct)),
            ("User CPU Time", format_cpu_time(p.cpu_user_ns)),
            ("System CPU Time", format_cpu_time(p.cpu_system_ns)),
            (
                "Threads",
                format!("{} total ({} running)", p.threads, p.running_threads),
            ),
            ("Context Switches", p.context_switches.to_string()),
            (
                "Syscalls (Mach/Unix)",
                format!("{} / {}", p.syscalls_mach, p.syscalls_unix),
            ),
        ];

        let mem_io_rows = vec![
            (
                "Physical Footprint",
                if p.phys_footprint_bytes > 0 {
                    format!(
                        "{} (Peak {})",
                        format_ram_bytes(p.phys_footprint_bytes),
                        format_ram_bytes(p.max_phys_footprint_bytes)
                    )
                } else {
                    "—".to_string()
                },
            ),
            (
                "Resident / Virtual",
                format!(
                    "{} / {}",
                    format_ram_bytes(p.resident_bytes),
                    format_ram_bytes(p.virtual_bytes)
                ),
            ),
            (
                "Wired / Open FDs",
                format!("{} / {}", format_ram_bytes(p.wired_bytes), p.open_files),
            ),
            (
                "Faults (Tot/In/CoW)",
                format!("{} / {} / {}", p.page_faults, p.pageins, p.cow_faults),
            ),
            (
                "Disk Read / Write",
                format!(
                    "{} / {} (live {} / {})",
                    format_disk_bytes(p.disk_read_bytes),
                    format_disk_bytes(p.disk_write_bytes),
                    format_throughput(p.disk_read_bps),
                    format_throughput(p.disk_write_bps)
                ),
            ),
            (
                "Wakeups (Int / Idle)",
                format!("{} / {}", p.interrupt_wakeups, p.pkg_idle_wakeups),
            ),
        ];

        let wide = ui.available_width() >= 920.0;
        if wide {
            ui.columns(3, |cols| {
                render_diag_box(&mut cols[0], "Identity & Dependencies", &identity_rows);
                render_diag_box(&mut cols[1], "CPU & Scheduling", &cpu_sched_rows);
                render_diag_box(&mut cols[2], "Memory, I/O & Energy", &mem_io_rows);
            });
        } else {
            render_diag_box(ui, "Identity & Dependencies", &identity_rows);
            ui.add_space(6.0);
            render_diag_box(ui, "CPU & Scheduling", &cpu_sched_rows);
            ui.add_space(6.0);
            render_diag_box(ui, "Memory, I/O & Energy", &mem_io_rows);
        }

        // Clickable dependency links (Parent + Direct Children)
        let parent_node = if p.ppid != p.pid {
            snapshot.find_by_pid(p.ppid)
        } else {
            None
        };
        if parent_node.is_some() || !node.children.is_empty() {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
                if let Some(parent) = parent_node {
                    ui.label(egui::RichText::new("Parent:").size(11.0).color(TEXT_MUTED));
                    if ui
                        .small_button(format!("{} ({})", parent.info.name, parent.info.pid))
                        .clicked()
                    {
                        state.selected_pid = Some(parent.info.pid);
                    }
                    ui.add_space(8.0);
                }
                if !node.children.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("Direct Children ({}):", node.children.len()))
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                    for child in node.children.iter().take(12) {
                        if ui
                            .small_button(format!("{} ({})", child.info.name, child.info.pid))
                            .clicked()
                        {
                            state.expanded_pids.insert(p.pid);
                            state.selected_pid = Some(child.info.pid);
                        }
                    }
                    if node.children.len() > 12 {
                        ui.label(
                            egui::RichText::new(format!("+{} more", node.children.len() - 12))
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    }
                }
            });
        }
    });
}

/// Renders a framed striped two-column diagnostics table inside the process inspector.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `title`: Diagnostics group heading (also used to salt the `egui::Grid` ID).
/// - `rows`: Ordered `(metric_name, formatted_value)` pairs.
fn render_diag_box(ui: &mut Ui, title: &str, rows: &[(&str, String)]) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(title)
                    .size(11.5)
                    .strong()
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(5.0);
            egui::Grid::new(format!("proc_diag_{title}"))
                .num_columns(2)
                .spacing(Vec2::new(10.0, 4.0))
                .striped(true)
                .show(ui, |ui| {
                    for (k, v) in rows {
                        ui.label(egui::RichText::new(*k).size(11.0).color(TEXT_MUTED));
                        ui.label(
                            egui::RichText::new(v)
                                .size(11.0)
                                .monospace()
                                .color(TEXT_PRIMARY),
                        );
                        ui.end_row();
                    }
                });
        });
}

/// Renders one fixed-width clickable column header button in the sticky process table header.
///
/// Highlights the active sort column in cyan with a direction indicator and updates
/// `state` (plus the synced stacked area chart) on click.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `width`: Fixed column width in logical points.
/// - `label`: Header display text.
/// - `key`: [`ProcessSortKey`] bound to this column.
/// - `right_align`: When `true`, right-aligns the header text to match numeric columns.
/// - `state`: Mutable [`ProcessesViewState`] queried for active sort state and updated on click.
fn sortable_header_cell(
    ui: &mut Ui,
    width: f32,
    label: &str,
    key: ProcessSortKey,
    right_align: bool,
    state: &mut ProcessesViewState,
) {
    let active = state.sort_key == key;
    let text = if active {
        format!("{label} {}", state.sort_dir.indicator())
    } else {
        label.to_string()
    };
    let color = if active { ACCENT_CYAN } else { TEXT_SECONDARY };
    let layout = if right_align {
        egui::Layout::right_to_left(egui::Align::Center)
    } else {
        egui::Layout::left_to_right(egui::Align::Center)
    };
    ui.allocate_ui_with_layout(Vec2::new(width, 18.0), layout, |ui| {
        ui.set_min_width(width);
        ui.set_max_width(width);
        let btn = egui::Button::new(
            egui::RichText::new(text)
                .size(11.0)
                .strong()
                .color(color),
        )
        .frame(false)
        .min_size(Vec2::new(0.0, 18.0));
        let resp = ui
            .add(btn)
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(format!(
                "Click to sort by {label} ({})",
                if active {
                    state.sort_dir.toggle().label()
                } else {
                    key.default_direction().label()
                }
            ));
        if resp.clicked() {
            state.click_sort_column(key);
        }
    });
}

/// Renders a fixed-width, right-aligned, click-sensitive monospace table cell with truncation.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `width`: Cell width in logical points.
/// - `text`: Formatted numeric or identifier string to display.
/// - `color`: Foreground text color.
///
/// # Returns
/// The [`egui::Response`] from the inner label so callers can react to clicks.
fn right_mono_cell(ui: &mut Ui, width: f32, text: &str, color: egui::Color32) -> egui::Response {
    let inner = ui.allocate_ui_with_layout(
        Vec2::new(width, 18.0),
        egui::Layout::right_to_left(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(text)
                        .size(11.0)
                        .monospace()
                        .color(color),
                )
                .truncate()
                .sense(Sense::click()),
            )
        },
    );
    inner.inner
}

/// Renders a fixed-width, left-aligned proportional text table cell with truncation.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `width`: Cell width in logical points.
/// - `text`: Label string to display.
/// - `color`: Foreground text color.
fn left_text_cell(ui: &mut Ui, width: f32, text: &str, color: egui::Color32) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 18.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.add(
                egui::Label::new(egui::RichText::new(text).size(11.0).color(color)).truncate(),
            );
        },
    );
}

/// Renders the top rolling stacked area chart card with synced metric buttons and clickable legend pills.
///
/// Aggregates the top 8 processes (plus System/Other reconciliation bands) across the
/// snapshot history, computes a clean Y-axis ceiling, renders interactive process legend
/// chips that select the process in the inspector below, and delegates painting to
/// [`draw_stacked_area_graph`].
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `snapshot`: Latest [`ProcessSnapshot`] supplying the rolling per-process sample history.
/// - `state`: Mutable [`ProcessesViewState`] providing `chart_metric` and updated on metric/legend clicks.
fn render_process_stacked_chart(
    ui: &mut Ui,
    snapshot: &ProcessSnapshot,
    state: &mut ProcessesViewState,
) {
    // Build top-N stacked time-series bands and find the peak stacked sum across the history window.
    let metric = state.chart_metric;
    let stacked = build_stacked_process_series(&snapshot.history, metric, PROCESS_STACK_PALETTE.len());

    let latest_total: f32 = stacked.iter().map(|s| s.latest).sum();
    let n_samples = snapshot.history.len();
    let mut peak_total = 0.0f32;
    for i in 0..n_samples {
        let sum_at_i: f32 = stacked
            .iter()
            .map(|s| s.values.get(i).copied().unwrap_or(0.0))
            .sum();
        if sum_at_i > peak_total {
            peak_total = sum_at_i;
        }
    }
    let max_y = nice_metric_ceiling(metric, peak_total);

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        // Chart header: title, live stacked total, and quick metric buttons synced with table sort
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(metric.title())
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.label(
                egui::RichText::new(metric.format_value(latest_total))
                    .size(15.5)
                    .monospace()
                    .strong()
                    .color(ACCENT_CYAN),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                for (btn_metric, sort_key, label) in [
                    (ProcessChartMetric::DiskIo, ProcessSortKey::DiskIo, "Disk R/W"),
                    (ProcessChartMetric::OpenFiles, ProcessSortKey::OpenFiles, "FDs"),
                    (ProcessChartMetric::Threads, ProcessSortKey::Threads, "Threads"),
                    (ProcessChartMetric::Memory, ProcessSortKey::Memory, "Memory"),
                    (ProcessChartMetric::Cpu, ProcessSortKey::Cpu, "CPU %"),
                ] {
                    let active = state.chart_metric == btn_metric;
                    let btn = egui::Button::new(
                        egui::RichText::new(label)
                            .size(11.0)
                            .color(if active { TEXT_PRIMARY } else { TEXT_MUTED }),
                    )
                    .fill(if active {
                        with_alpha(ACCENT_BLUE, 55)
                    } else {
                        WELL_BG
                    })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if active { ACCENT_BLUE } else { CARD_BORDER },
                    ));
                    if ui.add(btn).clicked() {
                        state.chart_metric = btn_metric;
                        if state.sort_key != sort_key {
                            state.sort_key = sort_key;
                            state.sort_dir = sort_key.default_direction();
                        }
                    }
                }
            });
        });

        ui.add_space(6.0);

        // Compact clickable legend pills arranged in fixed rows so the card never widens past the viewport
        if !stacked.is_empty() {
            let pills_per_row = ((ui.available_width() / 235.0) as usize).clamp(2, 5);
            for (row_idx, chunk) in stacked.chunks(pills_per_row).enumerate() {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    for (col_idx, series) in chunk.iter().enumerate() {
                        let idx = row_idx * pills_per_row + col_idx;
                        let color = if series.pid.is_some() {
                            PROCESS_STACK_PALETTE[idx % PROCESS_STACK_PALETTE.len()]
                        } else if series.is_system_band {
                            SYSTEM_MEM_STACK_COLOR
                        } else {
                            OTHER_STACK_COLOR
                        };
                        let selected = series.pid.is_some() && state.selected_pid == series.pid;
                        let short_label = truncate_label(&series.label, 22);
                        let frame = egui::Frame::NONE
                            .fill(if selected {
                                with_alpha(color, 36)
                            } else {
                                WELL_BG
                            })
                            .stroke(Stroke::new(
                                1.0_f32,
                                if selected { color } else { CARD_BORDER },
                            ))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(7, 3));

                        let resp = frame
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 5.0;
                                    let (dot, _) =
                                        ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                                    ui.painter().circle_filled(dot.center(), 3.2, color);
                                    ui.label(
                                        egui::RichText::new(&short_label)
                                            .size(10.5)
                                            .color(TEXT_SECONDARY),
                                    );
                                    ui.label(
                                        egui::RichText::new(metric.format_value(series.latest))
                                            .size(10.5)
                                            .monospace()
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                });
                            })
                            .response;

                        if let Some(pid) = series.pid {
                            let click = resp
                                .interact(Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .on_hover_text(format!(
                                    "{} — click to inspect below",
                                    series.label
                                ));
                            if click.clicked() {
                                state.selected_pid = Some(pid);
                            }
                        } else if series.is_system_band {
                            resp.on_hover_text(
                                "Wired kernel/GPU buffers, compressed VM pool, Apple Silicon tag storage, and system overhead reconciling per-process footprints to macOS Activity Monitor Memory Used.",
                            );
                        }
                    }
                });
            }
            ui.add_space(6.0);
        }

        let layers: Vec<StackedSeries<'_>> = stacked
            .iter()
            .enumerate()
            .map(|(idx, s)| StackedSeries {
                name: &s.label,
                values: &s.values,
                color: if s.pid.is_some() {
                    PROCESS_STACK_PALETTE[idx % PROCESS_STACK_PALETTE.len()]
                } else if s.is_system_band {
                    SYSTEM_MEM_STACK_COLOR
                } else {
                    OTHER_STACK_COLOR
                },
            })
            .collect();

        draw_stacked_area_graph(
            ui,
            150.0,
            max_y,
            |v| metric.format_value(v),
            &layers,
        );
    });
}

/// Rounds an observed peak stacked value upward to a clean chart Y-axis ceiling.
///
/// Adds `18%` headroom and applies metric-specific minimum floors and step sizes
/// (percent for CPU, MiB for Memory, counts for Threads/OpenFiles, MB/s for DiskIo).
///
/// # Parameters
/// - `metric`: Active [`ProcessChartMetric`] determining units, minimum floor, and tick steps.
/// - `observed_peak`: Maximum stacked total observed across the current history window.
///
/// # Returns
/// Rounded upper Y-axis bound in `metric`'s native units.
fn nice_metric_ceiling(metric: ProcessChartMetric, observed_peak: f32) -> f32 {
    let target = (observed_peak * 1.18).max(match metric {
        ProcessChartMetric::Cpu => 25.0,
        ProcessChartMetric::Memory => 512.0,
        ProcessChartMetric::Threads => 100.0,
        ProcessChartMetric::OpenFiles => 100.0,
        ProcessChartMetric::DiskIo => 5.0,
    });
    match metric {
        ProcessChartMetric::Cpu => {
            if target >= 200.0 {
                (target / 100.0).ceil() * 100.0
            } else if target >= 100.0 {
                (target / 50.0).ceil() * 50.0
            } else {
                (target / 25.0).ceil() * 25.0
            }
        }
        ProcessChartMetric::Memory => {
            if target >= 4096.0 {
                (target / 2048.0).ceil() * 2048.0
            } else if target >= 1024.0 {
                (target / 512.0).ceil() * 512.0
            } else {
                (target / 256.0).ceil() * 256.0
            }
        }
        ProcessChartMetric::Threads | ProcessChartMetric::OpenFiles => {
            if target >= 2000.0 {
                (target / 1000.0).ceil() * 1000.0
            } else if target >= 500.0 {
                (target / 250.0).ceil() * 250.0
            } else {
                (target / 50.0).ceil() * 50.0
            }
        }
        ProcessChartMetric::DiskIo => {
            if target >= 100.0 {
                (target / 50.0).ceil() * 50.0
            } else if target >= 20.0 {
                (target / 10.0).ceil() * 10.0
            } else {
                (target / 5.0).ceil() * 5.0
            }
        }
    }
}

/// Truncates a UTF-8 label string to at most `max_chars` characters, appending `"..."` if clipped.
///
/// # Parameters
/// - `s`: Source string slice to abbreviate.
/// - `max_chars`: Maximum Unicode scalar character budget before truncation.
///
/// # Returns
/// Original string if within `max_chars`, otherwise the truncated prefix followed by `"..."`.
fn truncate_label(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        format!("{head}...")
    }
}

/// Maps a macOS [`ProcessState`] to its semantic foreground accent color.
///
/// # Parameters
/// - `st`: Process execution state variant.
///
/// # Returns
/// [`egui::Color32`] highlighting running, stopped, zombie, or sleeping/idle states.
fn state_color(st: ProcessState) -> egui::Color32 {
    match st {
        ProcessState::Running => ACCENT_EMERALD,
        ProcessState::Sleeping => TEXT_SECONDARY,
        ProcessState::Idle => TEXT_MUTED,
        ProcessState::Stopped => ACCENT_AMBER,
        ProcessState::Zombie => ACCENT_RED,
        ProcessState::Unknown => ACCENT_ORANGE,
    }
}
