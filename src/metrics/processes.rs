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

//! Native macOS system process enumeration, dependency tree construction, and
//! per-process diagnostics collector.
//!
//! Combines `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_ALL)` (which enumerates
//! every system process including `kernel_task`, `launchd`, and root daemons)
//! with `libproc` (`proc_pidinfo(PROC_PIDTASKALLINFO)`,
//! `proc_pid_rusage(RUSAGE_INFO_V4)`, and `proc_pidpath`) scaled by Apple
//! Silicon's `mach_timebase_info` for accurate live CPU percentages, physical
//! memory footprint, virtual memory, thread counts, open file descriptors, page
//! faults, context switches, disk I/O, and energy wakeups. When running outside
//! a restricted sandbox, root-owned processes whose `libproc` calls return
//! `EPERM` are additionally enriched via `/bin/ps` for live `%cpu` and `rss`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CStr;
use std::mem::size_of;
use std::os::raw::{c_char, c_int, c_void};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAXCOMLEN: usize = 16;
const PROC_PIDTASKALLINFO: c_int = 2;
const RUSAGE_INFO_V4: c_int = 4;
const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

const PROC_FLAG_SYSTEM: u32 = 0x0001;
const PROC_FLAG_TRACED: u32 = 0x0002;
const PROC_FLAG_LP64: u32 = 0x0010;
const PROC_FLAG_PA_THROTTLE: u32 = 0x0800;
const PROC_FLAG_PA_SUSP: u32 = 0x1000;

/// Matches `<mach/mach_time.h>` `mach_timebase_info_data_t`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

/// Matches `<sys/proc_info.h>` `struct proc_bsdinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcBsdInfo {
    pbi_flags: u32,
    pbi_status: u32,
    pbi_xstatus: u32,
    pbi_pid: u32,
    pbi_ppid: u32,
    pbi_uid: u32,
    pbi_gid: u32,
    pbi_ruid: u32,
    pbi_rgid: u32,
    pbi_svuid: u32,
    pbi_svgid: u32,
    rfu_1: u32,
    pbi_comm: [c_char; MAXCOMLEN],
    pbi_name: [c_char; 2 * MAXCOMLEN],
    pbi_nfiles: u32,
    pbi_pgid: u32,
    pbi_pjobc: u32,
    e_tdev: u32,
    e_tpgid: u32,
    pbi_nice: i32,
    pbi_start_tvsec: u64,
    pbi_start_tvusec: u64,
}

/// Matches `<sys/proc_info.h>` `struct proc_taskinfo`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct ProcTaskInfo {
    pti_virtual_size: u64,
    pti_resident_size: u64,
    pti_total_user: u64,
    pti_total_system: u64,
    pti_threads_user: u64,
    pti_threads_system: u64,
    pti_policy: i32,
    pti_faults: i32,
    pti_pageins: i32,
    pti_cow_faults: i32,
    pti_messages_sent: i32,
    pti_messages_received: i32,
    pti_syscalls_mach: i32,
    pti_syscalls_unix: i32,
    pti_csw: i32,
    pti_threadnum: i32,
    pti_numrunning: i32,
    pti_priority: i32,
}

/// Matches `<sys/proc_info.h>` `struct proc_taskallinfo`.
#[repr(C)]
#[derive(Clone, Copy)]
struct ProcTaskAllInfo {
    pbsd: ProcBsdInfo,
    ptinfo: ProcTaskInfo,
}

/// Matches `<sys/resource.h>` `struct rusage_info_v4`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RusageInfoV4 {
    ri_uuid: [u8; 16],
    ri_user_time: u64,
    ri_system_time: u64,
    ri_pkg_idle_wkups: u64,
    ri_interrupt_wkups: u64,
    ri_pageins: u64,
    ri_wired_size: u64,
    ri_resident_size: u64,
    ri_phys_footprint: u64,
    ri_proc_start_abstime: u64,
    ri_proc_exit_abstime: u64,
    ri_child_user_time: u64,
    ri_child_system_time: u64,
    ri_child_pkg_idle_wkups: u64,
    ri_child_interrupt_wkups: u64,
    ri_child_pageins: u64,
    ri_child_elapsed_abstime: u64,
    ri_diskio_bytesread: u64,
    ri_diskio_byteswritten: u64,
    ri_cpu_time_qos_default: u64,
    ri_cpu_time_qos_maintenance: u64,
    ri_cpu_time_qos_background: u64,
    ri_cpu_time_qos_utility: u64,
    ri_cpu_time_qos_legacy: u64,
    ri_cpu_time_qos_user_initiated: u64,
    ri_cpu_time_qos_user_interactive: u64,
    ri_billed_system_time: u64,
    ri_serviced_system_time: u64,
    ri_logical_writes: u64,
    ri_lifetime_max_phys_footprint: u64,
    ri_instructions: u64,
    ri_cycles: u64,
    ri_billed_energy: u64,
    ri_serviced_energy: u64,
    ri_interval_max_phys_footprint: u64,
    ri_runnable_time: u64,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        buffersize: c_int,
    ) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
    fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
}

/// Process scheduling/lifecycle state derived from BSD `p_stat` or `ps` state flags.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessState {
    /// Actively executing or runnable.
    Running,
    /// Interruptible or uninterruptible sleep.
    Sleeping,
    /// Idle / being created.
    Idle,
    /// Stopped by signal or debugger.
    Stopped,
    /// Terminated awaiting parent `wait()`.
    Zombie,
    /// Unknown or unavailable state.
    Unknown,
}

impl ProcessState {
    /// Returns a compact column display label for this state.
    pub fn label(self) -> &'static str {
        match self {
            ProcessState::Running => "Running",
            ProcessState::Sleeping => "Sleeping",
            ProcessState::Idle => "Idle",
            ProcessState::Stopped => "Stopped",
            ProcessState::Zombie => "Zombie",
            ProcessState::Unknown => "Unknown",
        }
    }
}

/// Sort direction for ordering process tree siblings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDirection {
    /// Lowest / A-to-Z first.
    Ascending,
    /// Highest / Z-to-A first.
    Descending,
}

impl SortDirection {
    /// Returns the opposite sort direction.
    pub fn toggle(self) -> Self {
        match self {
            SortDirection::Ascending => SortDirection::Descending,
            SortDirection::Descending => SortDirection::Ascending,
        }
    }

    /// Returns a compact ASCII direction indicator (`"^"` or `"v"`).
    pub fn indicator(self) -> &'static str {
        match self {
            SortDirection::Ascending => "^",
            SortDirection::Descending => "v",
        }
    }

    /// Returns a short display label (`"Asc"` or `"Desc"`).
    pub fn label(self) -> &'static str {
        match self {
            SortDirection::Ascending => "Asc",
            SortDirection::Descending => "Desc",
        }
    }
}

/// Sort key for ordering sibling nodes within each level of the process dependency tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessSortKey {
    /// Sort by process name.
    Name,
    /// Sort by numeric Process ID.
    Pid,
    /// Sort by Parent Process ID.
    Ppid,
    /// Sort by live CPU percentage (or subtree CPU when rollup is enabled).
    Cpu,
    /// Sort by physical memory footprint / RSS (or subtree memory when rollup is enabled).
    Memory,
    /// Sort by thread count.
    Threads,
    /// Sort by open file descriptor count.
    OpenFiles,
    /// Sort by process lifecycle state.
    State,
    /// Sort by owner username.
    User,
    /// Sort by live Disk I/O rate (falling back to cumulative read + write bytes).
    DiskIo,
    /// Sort by process age / uptime.
    Age,
}

impl ProcessSortKey {
    /// Returns a human-readable label for sort controls.
    pub fn label(self) -> &'static str {
        match self {
            ProcessSortKey::Name => "Name",
            ProcessSortKey::Pid => "PID",
            ProcessSortKey::Ppid => "PPID",
            ProcessSortKey::Cpu => "CPU %",
            ProcessSortKey::Memory => "Memory",
            ProcessSortKey::Threads => "Threads",
            ProcessSortKey::OpenFiles => "FDs",
            ProcessSortKey::State => "State",
            ProcessSortKey::User => "User",
            ProcessSortKey::DiskIo => "Disk R/W",
            ProcessSortKey::Age => "Age",
        }
    }

    /// Returns the natural initial sort direction when first selecting this column.
    pub fn default_direction(self) -> SortDirection {
        match self {
            ProcessSortKey::Name
            | ProcessSortKey::Pid
            | ProcessSortKey::Ppid
            | ProcessSortKey::State
            | ProcessSortKey::User => SortDirection::Ascending,
            ProcessSortKey::Cpu
            | ProcessSortKey::Memory
            | ProcessSortKey::Threads
            | ProcessSortKey::OpenFiles
            | ProcessSortKey::DiskIo
            | ProcessSortKey::Age => SortDirection::Descending,
        }
    }
}

/// Complete diagnostic metadata for a single macOS process.
#[derive(Clone, Debug)]
pub struct ProcessInfo {
    /// Process ID.
    pub pid: i32,
    /// Parent Process ID (defines parent-child dependency).
    pub ppid: i32,
    /// Process Group ID.
    pub pgid: i32,
    /// Effective User ID.
    pub uid: u32,
    /// Resolved username for `uid`.
    pub user: String,
    /// Process name (`pbi_name` or `p_comm`).
    pub name: String,
    /// Full executable binary path from `proc_pidpath`, when accessible.
    pub exe_path: Option<String>,
    /// Current lifecycle state.
    pub state: ProcessState,
    /// Live CPU utilization percentage (`0.0..` can exceed `100%` on multi-threaded tasks).
    pub cpu_pct: f32,
    /// Total cumulative user CPU time in nanoseconds.
    pub cpu_user_ns: u64,
    /// Total cumulative kernel/system CPU time in nanoseconds.
    pub cpu_system_ns: u64,
    /// Primary memory metric in bytes (physical footprint when available, else RSS).
    pub memory_bytes: u64,
    /// Resident Set Size (RSS) in bytes.
    pub resident_bytes: u64,
    /// Physical memory footprint (`ri_phys_footprint`) in bytes, matching Activity Monitor.
    pub phys_footprint_bytes: u64,
    /// Lifetime peak physical memory footprint in bytes.
    pub max_phys_footprint_bytes: u64,
    /// Virtual address space size in bytes.
    pub virtual_bytes: u64,
    /// Kernel wired memory attributed to this process in bytes.
    pub wired_bytes: u64,
    /// Number of threads in the task.
    pub threads: u32,
    /// Number of threads currently runnable/running.
    pub running_threads: u32,
    /// Number of open file descriptors (`pbi_nfiles`).
    pub open_files: u32,
    /// Scheduling priority.
    pub priority: i32,
    /// Unix nice value (`-20..=20`).
    pub nice: i32,
    /// Cumulative page faults.
    pub page_faults: u64,
    /// Cumulative major pageins from storage.
    pub pageins: u64,
    /// Copy-on-write page faults.
    pub cow_faults: u64,
    /// Cumulative context switches.
    pub context_switches: u64,
    /// Cumulative Mach system calls.
    pub syscalls_mach: u64,
    /// Cumulative Unix/BSD system calls.
    pub syscalls_unix: u64,
    /// Cumulative storage bytes read by this process.
    pub disk_read_bytes: u64,
    /// Cumulative storage bytes written by this process.
    pub disk_write_bytes: u64,
    /// Live storage read throughput in bytes per second.
    pub disk_read_bps: f64,
    /// Live storage write throughput in bytes per second.
    pub disk_write_bps: f64,
    /// Cumulative interrupt wakeups (power/energy diagnostic).
    pub interrupt_wakeups: u64,
    /// Cumulative package idle wakeups (power/energy diagnostic).
    pub pkg_idle_wakeups: u64,
    /// Process start timestamp in Unix epoch seconds.
    pub start_time_secs: u64,
    /// Human-readable diagnostic flags (`64-bit`, `System`, `Throttled`, `Traced`, etc.).
    pub flags: Vec<&'static str>,
    /// Whether detailed `libproc` task counters were accessible for this process.
    pub detailed_stats_available: bool,
}

impl ProcessInfo {
    /// Computes process age in seconds from [`ProcessInfo::start_time_secs`].
    pub fn age_secs(&self) -> u64 {
        if self.start_time_secs == 0 {
            return 0;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs().saturating_sub(self.start_time_secs))
            .unwrap_or(0)
    }
}

/// Tree node representing a process and its child dependency subtree.
#[derive(Clone, Debug)]
pub struct ProcessNode {
    /// Diagnostic metadata for this process.
    pub info: ProcessInfo,
    /// Direct child processes spawned by (or parented to) this process.
    pub children: Vec<ProcessNode>,
    /// Total number of descendant processes beneath this node.
    pub descendant_count: usize,
    /// Combined CPU percentage of this process plus all descendants.
    pub subtree_cpu_pct: f32,
    /// Combined memory bytes of this process plus all descendants.
    pub subtree_memory_bytes: u64,
}

impl ProcessNode {
    /// Recomputes `descendant_count`, `subtree_cpu_pct`, and `subtree_memory_bytes` recursively.
    fn recompute_rollups(&mut self) {
        let mut desc = 0usize;
        let mut cpu = self.info.cpu_pct;
        let mut mem = self.info.memory_bytes;
        for child in &mut self.children {
            child.recompute_rollups();
            desc += 1 + child.descendant_count;
            cpu += child.subtree_cpu_pct;
            mem = mem.saturating_add(child.subtree_memory_bytes);
        }
        self.descendant_count = desc;
        self.subtree_cpu_pct = cpu;
        self.subtree_memory_bytes = mem;
    }

    /// Recursively sorts child nodes by `sort_key` and `direction` (optionally using subtree rollups).
    pub fn sort_children(
        &mut self,
        sort_key: ProcessSortKey,
        direction: SortDirection,
        use_subtree: bool,
    ) {
        for child in &mut self.children {
            child.sort_children(sort_key, direction, use_subtree);
        }
        self.children
            .sort_by(|a, b| compare_process_nodes(a, b, sort_key, direction, use_subtree));
    }

    /// Returns `true` if this process or any descendant matches `needle_lower`.
    pub fn matches_filter(&self, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return true;
        }
        if self.self_matches_filter(needle_lower) {
            return true;
        }
        self.children.iter().any(|c| c.matches_filter(needle_lower))
    }

    /// Returns `true` if this process's name, PID, user, or executable path matches `needle_lower`.
    pub fn self_matches_filter(&self, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return true;
        }
        if self.info.name.to_lowercase().contains(needle_lower)
            || self.info.user.to_lowercase().contains(needle_lower)
            || self.info.pid.to_string().contains(needle_lower)
        {
            return true;
        }
        if let Some(path) = &self.info.exe_path {
            if path.to_lowercase().contains(needle_lower) {
                return true;
            }
        }
        false
    }

    /// Looks up a [`ProcessNode`] by `pid` anywhere within this subtree.
    pub fn find_by_pid(&self, pid: i32) -> Option<&ProcessNode> {
        if self.info.pid == pid {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_pid(pid) {
                return Some(found);
            }
        }
        None
    }
}

/// Resource metric displayed in the rolling stacked area chart on the Processes tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessChartMetric {
    /// Live CPU utilization percentage per process.
    Cpu,
    /// Physical memory footprint / RSS in MiB per process.
    Memory,
    /// Active thread count per process.
    Threads,
    /// Open file descriptor count per process.
    OpenFiles,
    /// Live Disk Read + Write throughput in MB/s per process.
    DiskIo,
}

impl ProcessChartMetric {
    /// Maps a table [`ProcessSortKey`] to a corresponding chart resource metric when applicable.
    pub fn from_sort_key(key: ProcessSortKey) -> Option<Self> {
        match key {
            ProcessSortKey::Cpu => Some(Self::Cpu),
            ProcessSortKey::Memory => Some(Self::Memory),
            ProcessSortKey::Threads => Some(Self::Threads),
            ProcessSortKey::OpenFiles => Some(Self::OpenFiles),
            ProcessSortKey::DiskIo => Some(Self::DiskIo),
            _ => None,
        }
    }

    /// Returns a human-readable title for the chart header.
    pub fn title(self) -> &'static str {
        match self {
            Self::Cpu => "CPU Usage by Process",
            Self::Memory => "Memory Usage by Process",
            Self::Threads => "Thread Count by Process",
            Self::OpenFiles => "Open File Descriptors by Process",
            Self::DiskIo => "Disk I/O Throughput by Process",
        }
    }

    /// Formats a Y-axis / tooltip value for this metric.
    pub fn format_value(self, val: f32) -> String {
        match self {
            Self::Cpu => {
                if val >= 100.0 {
                    format!("{val:.0}%")
                } else {
                    format!("{val:.1}%")
                }
            }
            Self::Memory => {
                if val >= 1024.0 {
                    format!("{:.2} GB", val / 1024.0)
                } else {
                    format!("{val:.0} MB")
                }
            }
            Self::Threads => format!("{val:.0}"),
            Self::OpenFiles => format!("{val:.0}"),
            Self::DiskIo => {
                if val >= 1000.0 {
                    format!("{:.2} GB/s", val / 1000.0)
                } else if val >= 10.0 {
                    format!("{val:.0} MB/s")
                } else {
                    format!("{val:.2} MB/s")
                }
            }
        }
    }
}

/// Compact per-process resource entry recorded inside a rolling history frame.
#[derive(Clone, Debug)]
pub struct ProcessHistoryEntry {
    /// Process ID.
    pub pid: i32,
    /// Process display name.
    pub name: String,
    /// Live CPU percentage.
    pub cpu_pct: f32,
    /// Memory usage in MiB.
    pub memory_mib: f32,
    /// Thread count.
    pub threads: f32,
    /// Open file descriptors.
    pub open_files: f32,
    /// Live disk throughput (read + write) in MB/s.
    pub disk_mbps: f32,
}

impl ProcessHistoryEntry {
    /// Extracts the scalar value corresponding to `metric`.
    pub fn value(&self, metric: ProcessChartMetric) -> f32 {
        match metric {
            ProcessChartMetric::Cpu => self.cpu_pct,
            ProcessChartMetric::Memory => self.memory_mib,
            ProcessChartMetric::Threads => self.threads,
            ProcessChartMetric::OpenFiles => self.open_files,
            ProcessChartMetric::DiskIo => self.disk_mbps,
        }
    }
}

/// One time-series sample storing per-process metrics for building stacked area charts.
#[derive(Clone, Debug)]
pub struct ProcessHistorySample {
    /// All processes observed in this sample tick.
    pub entries: Vec<ProcessHistoryEntry>,
}

/// Aggregated stacked series ready for rendering in a stacked area chart.
#[derive(Clone, Debug)]
pub struct StackedProcessSeries {
    /// Representative PID (for click-to-select), or `None` for the `"Other"` aggregate band.
    pub pid: Option<i32>,
    /// Legend label (process name or `"Other (N)"`).
    pub label: String,
    /// Per-tick values aligned to the rolling history window.
    pub values: Vec<f32>,
    /// Most recent sample value.
    pub latest: f32,
}

/// Builds Top-`max_named` individual process series plus an `"Other"` aggregate band
/// from a rolling [`ProcessHistorySample`] ring buffer for the chosen `metric`.
pub fn build_stacked_process_series(
    history: &VecDeque<ProcessHistorySample>,
    metric: ProcessChartMetric,
    max_named: usize,
) -> Vec<StackedProcessSeries> {
    let n = history.len();
    if n == 0 {
        return Vec::new();
    }

    // Score each PID by weighted combination of latest value and window total so active
    // top consumers stay prominent and stable across ticks.
    let mut scores: HashMap<i32, (String, f64, f64)> = HashMap::new();
    for (tick_idx, sample) in history.iter().enumerate() {
        let recency_weight = if tick_idx + 1 == n { 4.0 } else { 1.0 };
        for e in &sample.entries {
            let v = e.value(metric) as f64;
            if v <= 0.0 {
                continue;
            }
            let entry = scores
                .entry(e.pid)
                .or_insert_with(|| (e.name.clone(), 0.0, 0.0));
            entry.0 = e.name.clone();
            entry.1 += v * recency_weight;
            if tick_idx + 1 == n {
                entry.2 = v;
            }
        }
    }

    let mut ranked: Vec<(i32, String, f64, f64)> = scores
        .into_iter()
        .map(|(pid, (name, score, latest))| (pid, name, score, latest))
        .collect();
    ranked.sort_by(|a, b| {
        b.2.total_cmp(&a.2)
            .then_with(|| b.3.total_cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });

    let top: Vec<(i32, String)> = ranked
        .into_iter()
        .take(max_named)
        .map(|(pid, name, _, _)| (pid, name))
        .collect();
    let top_index: HashMap<i32, usize> = top
        .iter()
        .enumerate()
        .map(|(idx, (pid, _))| (*pid, idx))
        .collect();

    let mut named_series: Vec<Vec<f32>> = vec![vec![0.0; n]; top.len()];
    let mut other_values: Vec<f32> = vec![0.0; n];
    let mut other_pids: HashSet<i32> = HashSet::new();

    for (tick_idx, sample) in history.iter().enumerate() {
        for e in &sample.entries {
            let v = e.value(metric).max(0.0);
            if v <= 0.0 {
                continue;
            }
            if let Some(&slot) = top_index.get(&e.pid) {
                named_series[slot][tick_idx] += v;
            } else {
                other_values[tick_idx] += v;
                other_pids.insert(e.pid);
            }
        }
    }

    let mut result = Vec::with_capacity(top.len() + 1);
    for ((pid, name), vals) in top.into_iter().zip(named_series.into_iter()) {
        let latest = vals.last().copied().unwrap_or(0.0);
        result.push(StackedProcessSeries {
            pid: Some(pid),
            label: format!("{name} ({pid})"),
            values: vals,
            latest,
        });
    }

    let has_other = other_values.iter().any(|&v| v > 0.0);
    if has_other {
        let latest = other_values.last().copied().unwrap_or(0.0);
        result.push(StackedProcessSeries {
            pid: None,
            label: format!("Other ({})", other_pids.len()),
            values: other_values,
            latest,
        });
    }

    result
}

/// Point-in-time snapshot of the full macOS process tree and aggregate statistics.
#[derive(Clone, Debug)]
pub struct ProcessSnapshot {
    /// Top-level root process nodes (typically `kernel_task` PID 0 and/or `launchd` PID 1).
    pub roots: Vec<ProcessNode>,
    /// Total number of enumerated processes across the system.
    pub total_processes: usize,
    /// Number of processes currently in the `Running` state.
    pub running_processes: usize,
    /// Aggregate thread count across all processes with readable task info.
    pub total_threads: u64,
    /// Total processes owned by `root` (`uid == 0`).
    pub root_processes: usize,
    /// Total processes owned by non-root users.
    pub user_processes: usize,
    /// Sum of measured process CPU percentages.
    pub total_cpu_pct: f32,
    /// Rolling per-process resource history powering the stacked area chart.
    pub history: VecDeque<ProcessHistorySample>,
}

impl ProcessSnapshot {
    /// Finds any process node in the forest by `pid`.
    pub fn find_by_pid(&self, pid: i32) -> Option<&ProcessNode> {
        for root in &self.roots {
            if let Some(found) = root.find_by_pid(pid) {
                return Some(found);
            }
        }
        None
    }

    /// Sorts all root nodes and every child level according to `sort_key` and `direction`.
    pub fn sort(
        &mut self,
        sort_key: ProcessSortKey,
        direction: SortDirection,
        use_subtree: bool,
    ) {
        for root in &mut self.roots {
            root.sort_children(sort_key, direction, use_subtree);
        }
        self.roots
            .sort_by(|a, b| compare_process_nodes(a, b, sort_key, direction, use_subtree));
    }
}

fn compare_process_nodes(
    a: &ProcessNode,
    b: &ProcessNode,
    sort_key: ProcessSortKey,
    direction: SortDirection,
    use_subtree: bool,
) -> std::cmp::Ordering {
    let asc = match sort_key {
        ProcessSortKey::Name => a
            .info
            .name
            .to_lowercase()
            .cmp(&b.info.name.to_lowercase()),
        ProcessSortKey::Pid => a.info.pid.cmp(&b.info.pid),
        ProcessSortKey::Ppid => a.info.ppid.cmp(&b.info.ppid),
        ProcessSortKey::Cpu => {
            let ca = if use_subtree { a.subtree_cpu_pct } else { a.info.cpu_pct };
            let cb = if use_subtree { b.subtree_cpu_pct } else { b.info.cpu_pct };
            ca.total_cmp(&cb)
        }
        ProcessSortKey::Memory => {
            let ma = if use_subtree {
                a.subtree_memory_bytes
            } else {
                a.info.memory_bytes
            };
            let mb = if use_subtree {
                b.subtree_memory_bytes
            } else {
                b.info.memory_bytes
            };
            ma.cmp(&mb)
        }
        ProcessSortKey::Threads => a.info.threads.cmp(&b.info.threads),
        ProcessSortKey::OpenFiles => a.info.open_files.cmp(&b.info.open_files),
        ProcessSortKey::State => a.info.state.label().cmp(b.info.state.label()),
        ProcessSortKey::User => a
            .info
            .user
            .to_lowercase()
            .cmp(&b.info.user.to_lowercase()),
        ProcessSortKey::DiskIo => {
            let a_live = a.info.disk_read_bps + a.info.disk_write_bps;
            let b_live = b.info.disk_read_bps + b.info.disk_write_bps;
            let a_tot = a.info.disk_read_bytes.saturating_add(a.info.disk_write_bytes);
            let b_tot = b.info.disk_read_bytes.saturating_add(b.info.disk_write_bytes);
            a_live.total_cmp(&b_live).then_with(|| a_tot.cmp(&b_tot))
        }
        ProcessSortKey::Age => a.info.age_secs().cmp(&b.info.age_secs()),
    };

    let directed = match direction {
        SortDirection::Ascending => asc,
        SortDirection::Descending => asc.reverse(),
    };
    directed.then_with(|| a.info.pid.cmp(&b.info.pid))
}

#[derive(Clone, Copy)]
struct PrevProcCounters {
    cpu_ns: u64,
    disk_read: u64,
    disk_write: u64,
}

/// Stateful collector tracking per-PID CPU and Disk I/O counter deltas across samples.
pub struct ProcessCollector {
    timebase_numer: u64,
    timebase_denom: u64,
    uid_cache: HashMap<u32, String>,
    prev_counters: HashMap<i32, PrevProcCounters>,
    prev_time: Instant,
    ps_available: bool,
    history: VecDeque<ProcessHistorySample>,
    max_history: usize,
}

impl ProcessCollector {
    /// Creates a new [`ProcessCollector`] calibrated to the host's Mach timebase.
    pub fn new() -> Self {
        Self::with_history(super::DEFAULT_HISTORY_LEN)
    }

    /// Creates a new [`ProcessCollector`] retaining up to `max_history` rolling samples.
    pub fn with_history(max_history: usize) -> Self {
        let (numer, denom) = query_timebase();
        Self {
            timebase_numer: numer,
            timebase_denom: denom,
            uid_cache: HashMap::new(),
            prev_counters: HashMap::new(),
            prev_time: Instant::now(),
            ps_available: true,
            history: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    /// Samples every system process, computes live CPU % and disk I/O rates, and
    /// builds the parent-child dependency forest.
    pub fn sample(&mut self) -> ProcessSnapshot {
        let now = Instant::now();
        let dt_secs = now.duration_since(self.prev_time).as_secs_f64();
        let dt_ns = dt_secs * 1_000_000_000.0;

        let raw_procs = enumerate_kinfo_procs();

        // Optional enrichment map from `/bin/ps` for root-owned processes that deny libproc.
        let ps_map = if self.ps_available {
            match query_ps_fallback() {
                Some(m) => m,
                None => {
                    self.ps_available = false;
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };

        let mut next_counters = HashMap::with_capacity(raw_procs.len());
        let mut by_pid: HashMap<i32, ProcessInfo> = HashMap::with_capacity(raw_procs.len());

        let mut running_processes = 0usize;
        let mut total_threads = 0u64;
        let mut root_processes = 0usize;
        let mut user_processes = 0usize;
        let mut total_cpu_pct = 0.0f32;

        for raw in raw_procs {
            let pid = raw.pid;
            let user = self.resolve_username(raw.uid);
            let mut info = ProcessInfo {
                pid,
                ppid: raw.ppid,
                pgid: raw.pgid,
                uid: raw.uid,
                user,
                name: raw.name,
                exe_path: query_proc_path(pid),
                state: raw.state,
                cpu_pct: 0.0,
                cpu_user_ns: 0,
                cpu_system_ns: 0,
                memory_bytes: 0,
                resident_bytes: 0,
                phys_footprint_bytes: 0,
                max_phys_footprint_bytes: 0,
                virtual_bytes: 0,
                wired_bytes: 0,
                threads: 0,
                running_threads: 0,
                open_files: 0,
                priority: raw.priority,
                nice: raw.nice,
                page_faults: 0,
                pageins: 0,
                cow_faults: 0,
                context_switches: 0,
                syscalls_mach: 0,
                syscalls_unix: 0,
                disk_read_bytes: 0,
                disk_write_bytes: 0,
                disk_read_bps: 0.0,
                disk_write_bps: 0.0,
                interrupt_wakeups: 0,
                pkg_idle_wakeups: 0,
                start_time_secs: raw.start_time_secs,
                flags: Vec::new(),
                detailed_stats_available: false,
            };

            // 1. Enrich with libproc PROC_PIDTASKALLINFO (accessible user/self tasks).
            if let Some(all) = query_proc_taskallinfo(pid) {
                info.detailed_stats_available = true;
                let long_name = c_char_buf_to_string(&all.pbsd.pbi_name);
                if !long_name.is_empty() {
                    info.name = long_name;
                }
                info.open_files = all.pbsd.pbi_nfiles;
                info.nice = all.pbsd.pbi_nice;
                if all.pbsd.pbi_start_tvsec > 0 {
                    info.start_time_secs = all.pbsd.pbi_start_tvsec;
                }
                info.flags = decode_proc_flags(all.pbsd.pbi_flags);

                info.virtual_bytes = all.ptinfo.pti_virtual_size;
                info.resident_bytes = all.ptinfo.pti_resident_size;
                info.memory_bytes = all.ptinfo.pti_resident_size;
                info.cpu_user_ns = self.ticks_to_ns(all.ptinfo.pti_total_user);
                info.cpu_system_ns = self.ticks_to_ns(all.ptinfo.pti_total_system);
                info.threads = all.ptinfo.pti_threadnum.max(0) as u32;
                info.running_threads = all.ptinfo.pti_numrunning.max(0) as u32;
                info.priority = all.ptinfo.pti_priority;
                info.page_faults = all.ptinfo.pti_faults.max(0) as u64;
                info.pageins = all.ptinfo.pti_pageins.max(0) as u64;
                info.cow_faults = all.ptinfo.pti_cow_faults.max(0) as u64;
                info.context_switches = all.ptinfo.pti_csw.max(0) as u64;
                info.syscalls_mach = all.ptinfo.pti_syscalls_mach.max(0) as u64;
                info.syscalls_unix = all.ptinfo.pti_syscalls_unix.max(0) as u64;
                if info.running_threads > 0 {
                    info.state = ProcessState::Running;
                }
            }

            // 2. Enrich with libproc RUSAGE_INFO_V4 (Activity Monitor physical footprint, disk I/O, wakeups).
            if let Some(ru) = query_proc_rusage_v4(pid) {
                info.detailed_stats_available = true;
                info.phys_footprint_bytes = ru.ri_phys_footprint;
                info.max_phys_footprint_bytes = ru.ri_lifetime_max_phys_footprint;
                info.wired_bytes = ru.ri_wired_size;
                if ru.ri_resident_size > 0 && info.resident_bytes == 0 {
                    info.resident_bytes = ru.ri_resident_size;
                }
                if ru.ri_phys_footprint > 0 {
                    info.memory_bytes = ru.ri_phys_footprint;
                }
                info.disk_read_bytes = ru.ri_diskio_bytesread;
                info.disk_write_bytes = ru.ri_diskio_byteswritten;
                info.interrupt_wakeups = ru.ri_interrupt_wkups;
                info.pkg_idle_wakeups = ru.ri_pkg_idle_wkups;
                if info.cpu_user_ns == 0 && info.cpu_system_ns == 0 {
                    info.cpu_user_ns = self.ticks_to_ns(ru.ri_user_time);
                    info.cpu_system_ns = self.ticks_to_ns(ru.ri_system_time);
                }
            }

            // 3. Compute live CPU % and Disk I/O rates from deltas when libproc counters exist.
            let total_cpu_ns = info.cpu_user_ns.saturating_add(info.cpu_system_ns);
            if info.detailed_stats_available {
                if dt_secs > 0.05 {
                    if let Some(prev) = self.prev_counters.get(&pid) {
                        let d_cpu = total_cpu_ns.saturating_sub(prev.cpu_ns) as f64;
                        info.cpu_pct = ((d_cpu / dt_ns) * 100.0).max(0.0) as f32;
                        let d_read = info.disk_read_bytes.saturating_sub(prev.disk_read) as f64;
                        let d_write = info.disk_write_bytes.saturating_sub(prev.disk_write) as f64;
                        info.disk_read_bps = d_read / dt_secs;
                        info.disk_write_bps = d_write / dt_secs;
                    }
                }
                next_counters.insert(
                    pid,
                    PrevProcCounters {
                        cpu_ns: total_cpu_ns,
                        disk_read: info.disk_read_bytes,
                        disk_write: info.disk_write_bytes,
                    },
                );
            } else if let Some(ps) = ps_map.get(&pid) {
                // 4. Fallback enrichment from `/bin/ps` for root-owned / privileged processes.
                info.cpu_pct = ps.cpu_pct;
                info.resident_bytes = ps.rss_bytes;
                info.memory_bytes = ps.rss_bytes;
                info.virtual_bytes = ps.vsz_bytes;
                if let Some(st) = ps.state {
                    info.state = st;
                }
            }

            if info.state == ProcessState::Running {
                running_processes += 1;
            }
            total_threads += info.threads as u64;
            if info.uid == 0 {
                root_processes += 1;
            } else {
                user_processes += 1;
            }
            total_cpu_pct += info.cpu_pct;

            by_pid.insert(pid, info);
        }

        self.prev_counters = next_counters;
        self.prev_time = now;

        let mut history_entries = Vec::with_capacity(by_pid.len());
        for info in by_pid.values() {
            let disk_mbps = ((info.disk_read_bps + info.disk_write_bps) / 1_000_000.0) as f32;
            let mem_mib = (info.memory_bytes as f64 / (1024.0 * 1024.0)) as f32;
            if info.cpu_pct > 0.0
                || mem_mib > 0.0
                || info.threads > 0
                || info.open_files > 0
                || disk_mbps > 0.0
            {
                history_entries.push(ProcessHistoryEntry {
                    pid: info.pid,
                    name: info.name.clone(),
                    cpu_pct: info.cpu_pct,
                    memory_mib: mem_mib,
                    threads: info.threads as f32,
                    open_files: info.open_files as f32,
                    disk_mbps,
                });
            }
        }
        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(ProcessHistorySample {
            entries: history_entries,
        });

        let total_processes = by_pid.len();
        let roots = build_process_forest(by_pid);

        ProcessSnapshot {
            roots,
            total_processes,
            running_processes,
            total_threads,
            root_processes,
            user_processes,
            total_cpu_pct,
            history: self.history.clone(),
        }
    }

    fn ticks_to_ns(&self, ticks: u64) -> u64 {
        ((ticks as u128 * self.timebase_numer as u128) / self.timebase_denom.max(1) as u128) as u64
    }

    fn resolve_username(&mut self, uid: u32) -> String {
        if let Some(cached) = self.uid_cache.get(&uid) {
            return cached.clone();
        }
        let name = unsafe {
            let pw = libc::getpwuid(uid);
            if !pw.is_null() && !(*pw).pw_name.is_null() {
                CStr::from_ptr((*pw).pw_name)
                    .to_string_lossy()
                    .into_owned()
            } else if uid == 0 {
                "root".to_string()
            } else {
                uid.to_string()
            }
        };
        self.uid_cache.insert(uid, name.clone());
        name
    }
}

fn build_process_forest(mut by_pid: HashMap<i32, ProcessInfo>) -> Vec<ProcessNode> {
    let all_pids: HashSet<i32> = by_pid.keys().copied().collect();
    let mut children_map: HashMap<i32, Vec<i32>> = HashMap::new();
    let mut root_pids: Vec<i32> = Vec::new();

    for info in by_pid.values() {
        let is_root = info.pid == 0
            || info.ppid == info.pid
            || !all_pids.contains(&info.ppid);
        if is_root {
            root_pids.push(info.pid);
        } else {
            children_map.entry(info.ppid).or_default().push(info.pid);
        }
    }

    root_pids.sort_unstable();
    let mut visited = HashSet::new();
    let mut roots = Vec::with_capacity(root_pids.len());

    for rpid in root_pids {
        if let Some(mut node) = build_node_recursive(rpid, &mut by_pid, &children_map, &mut visited)
        {
            node.recompute_rollups();
            roots.push(node);
        }
    }

    // Safety net: if any cycle prevented a process from attaching, attach it as a top-level root.
    let mut remaining: Vec<i32> = by_pid.keys().copied().collect();
    remaining.sort_unstable();
    for pid in remaining {
        if let Some(mut node) = build_node_recursive(pid, &mut by_pid, &children_map, &mut visited)
        {
            node.recompute_rollups();
            roots.push(node);
        }
    }

    roots
}

fn build_node_recursive(
    pid: i32,
    by_pid: &mut HashMap<i32, ProcessInfo>,
    children_map: &HashMap<i32, Vec<i32>>,
    visited: &mut HashSet<i32>,
) -> Option<ProcessNode> {
    if !visited.insert(pid) {
        return None;
    }
    let info = by_pid.remove(&pid)?;
    let mut children = Vec::new();
    if let Some(child_pids) = children_map.get(&pid) {
        for &cpid in child_pids {
            if let Some(cnode) = build_node_recursive(cpid, by_pid, children_map, visited) {
                children.push(cnode);
            }
        }
    }
    Some(ProcessNode {
        info,
        children,
        descendant_count: 0,
        subtree_cpu_pct: 0.0,
        subtree_memory_bytes: 0,
    })
}

struct RawKinfoProc {
    pid: i32,
    ppid: i32,
    pgid: i32,
    uid: u32,
    name: String,
    state: ProcessState,
    priority: i32,
    nice: i32,
    start_time_secs: u64,
}

/// Matches macOS 64-bit `struct kinfo_proc` size (648 bytes on arm64/x86_64) and verified field offsets.
const KINFO_PROC_SIZE: usize = 648;
const OFF_P_STARTTIME_SEC: usize = 0;
const OFF_P_STAT: usize = 36;
const OFF_P_PID: usize = 40;
const OFF_P_PRIORITY: usize = 240;
const OFF_P_NICE: usize = 242;
const OFF_P_COMM: usize = 243;
const OFF_E_UID: usize = 420;
const OFF_E_PPID: usize = 560;
const OFF_E_PGID: usize = 564;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct KinfoProcRaw([u8; KINFO_PROC_SIZE]);

#[cfg(target_os = "macos")]
fn enumerate_kinfo_procs() -> Vec<RawKinfoProc> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_ALL, 0];
    let mut size: libc::size_t = 0;

    let res = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if res != 0 || size == 0 {
        return Vec::new();
    }

    // Allocate a small extra margin in case new processes spawn between the two sysctl calls.
    let count_cap = (size / KINFO_PROC_SIZE) + 32;
    let mut buf: Vec<KinfoProcRaw> = vec![KinfoProcRaw([0u8; KINFO_PROC_SIZE]); count_cap];
    let mut buf_bytes = count_cap * KINFO_PROC_SIZE;

    let res = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            buf.as_mut_ptr() as *mut c_void,
            &mut buf_bytes,
            std::ptr::null_mut(),
            0,
        )
    };
    if res != 0 {
        return Vec::new();
    }

    let actual_count = (buf_bytes / KINFO_PROC_SIZE).min(count_cap);
    let mut out = Vec::with_capacity(actual_count);

    for raw in &buf[..actual_count] {
        let b = &raw.0;
        let start_sec = i64::from_ne_bytes(
            b[OFF_P_STARTTIME_SEC..OFF_P_STARTTIME_SEC + 8]
                .try_into()
                .unwrap(),
        );
        let p_stat = b[OFF_P_STAT];
        let pid = i32::from_ne_bytes(b[OFF_P_PID..OFF_P_PID + 4].try_into().unwrap());
        let priority = b[OFF_P_PRIORITY] as i32;
        let nice = (b[OFF_P_NICE] as i8) as i32;
        let comm_slice = &b[OFF_P_COMM..OFF_P_COMM + MAXCOMLEN + 1];
        let comm_end = comm_slice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(comm_slice.len());
        let name = String::from_utf8_lossy(&comm_slice[..comm_end]).into_owned();
        let uid = u32::from_ne_bytes(b[OFF_E_UID..OFF_E_UID + 4].try_into().unwrap());
        let ppid = i32::from_ne_bytes(b[OFF_E_PPID..OFF_E_PPID + 4].try_into().unwrap());
        let pgid = i32::from_ne_bytes(b[OFF_E_PGID..OFF_E_PGID + 4].try_into().unwrap());

        let state = match p_stat {
            1 => ProcessState::Idle,     // SIDL
            2 => ProcessState::Running,  // SRUN
            3 => ProcessState::Sleeping, // SSLEEP
            4 => ProcessState::Stopped,  // SSTOP
            5 => ProcessState::Zombie,   // SZOMB
            _ => ProcessState::Unknown,
        };

        out.push(RawKinfoProc {
            pid,
            ppid,
            pgid,
            uid,
            name: if name.is_empty() {
                format!("pid-{pid}")
            } else {
                name
            },
            state,
            priority,
            nice,
            start_time_secs: start_sec.max(0) as u64,
        });
    }
    out
}

#[cfg(not(target_os = "macos"))]
fn enumerate_kinfo_procs() -> Vec<RawKinfoProc> {
    Vec::new()
}

#[cfg(target_os = "macos")]
fn query_timebase() -> (u64, u64) {
    let mut tb = MachTimebaseInfo::default();
    let kr = unsafe { mach_timebase_info(&mut tb) };
    if kr == 0 && tb.denom > 0 {
        (tb.numer as u64, tb.denom as u64)
    } else {
        (1, 1)
    }
}

#[cfg(not(target_os = "macos"))]
fn query_timebase() -> (u64, u64) {
    (1, 1)
}

#[cfg(target_os = "macos")]
fn query_proc_taskallinfo(pid: i32) -> Option<ProcTaskAllInfo> {
    let mut info: ProcTaskAllInfo = unsafe { std::mem::zeroed() };
    let expected = size_of::<ProcTaskAllInfo>() as c_int;
    let ret = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTASKALLINFO,
            0,
            &mut info as *mut ProcTaskAllInfo as *mut c_void,
            expected,
        )
    };
    if ret == expected { Some(info) } else { None }
}

#[cfg(not(target_os = "macos"))]
fn query_proc_taskallinfo(_pid: i32) -> Option<ProcTaskAllInfo> {
    None
}

#[cfg(target_os = "macos")]
fn query_proc_rusage_v4(pid: i32) -> Option<RusageInfoV4> {
    let mut ru = RusageInfoV4::default();
    let ret = unsafe {
        proc_pid_rusage(
            pid,
            RUSAGE_INFO_V4,
            &mut ru as *mut RusageInfoV4 as *mut c_void,
        )
    };
    if ret == 0 { Some(ru) } else { None }
}

#[cfg(not(target_os = "macos"))]
fn query_proc_rusage_v4(_pid: i32) -> Option<RusageInfoV4> {
    None
}

#[cfg(target_os = "macos")]
fn query_proc_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    let ret = unsafe {
        proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut c_void,
            PROC_PIDPATHINFO_MAXSIZE,
        )
    };
    if ret > 0 {
        let slice = &buf[..(ret as usize).min(buf.len())];
        let s = String::from_utf8_lossy(slice).trim_end_matches('\0').to_string();
        if s.is_empty() { None } else { Some(s) }
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn query_proc_path(_pid: i32) -> Option<String> {
    None
}

struct PsFallbackRow {
    cpu_pct: f32,
    rss_bytes: u64,
    vsz_bytes: u64,
    state: Option<ProcessState>,
}

/// Optional fallback enrichment for privileged/root processes when `/bin/ps` is permitted.
fn query_ps_fallback() -> Option<HashMap<i32, PsFallbackRow>> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,%cpu=,rss=,vsz=,state="])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut map = HashMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(pid_s) = parts.next() else { continue };
        let Some(cpu_s) = parts.next() else { continue };
        let Some(rss_s) = parts.next() else { continue };
        let Some(vsz_s) = parts.next() else { continue };
        let state_s = parts.next().unwrap_or("");

        let Ok(pid) = pid_s.parse::<i32>() else { continue };
        let cpu_pct = cpu_s.parse::<f32>().unwrap_or(0.0).max(0.0);
        // macOS `ps` reports rss and vsz in 1024-byte KiB units.
        let rss_bytes = rss_s.parse::<u64>().unwrap_or(0).saturating_mul(1024);
        let vsz_bytes = vsz_s.parse::<u64>().unwrap_or(0).saturating_mul(1024);
        let state = match state_s.chars().next() {
            Some('R') => Some(ProcessState::Running),
            Some('S') | Some('U') => Some(ProcessState::Sleeping),
            Some('I') => Some(ProcessState::Idle),
            Some('T') => Some(ProcessState::Stopped),
            Some('Z') => Some(ProcessState::Zombie),
            _ => None,
        };
        map.insert(
            pid,
            PsFallbackRow {
                cpu_pct,
                rss_bytes,
                vsz_bytes,
                state,
            },
        );
    }
    Some(map)
}

fn c_char_buf_to_string(buf: &[c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn decode_proc_flags(flags: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & PROC_FLAG_LP64) != 0 {
        out.push("64-bit");
    }
    if (flags & PROC_FLAG_SYSTEM) != 0 {
        out.push("System");
    }
    if (flags & PROC_FLAG_TRACED) != 0 {
        out.push("Traced");
    }
    if (flags & PROC_FLAG_PA_THROTTLE) != 0 {
        out.push("Throttled");
    }
    if (flags & PROC_FLAG_PA_SUSP) != 0 {
        out.push("Suspended");
    }
    out
}

/// Formats cumulative CPU nanoseconds as `MM:SS.d` or `HH:MM:SS`.
pub fn format_cpu_time(ns: u64) -> String {
    let total_secs = ns / 1_000_000_000;
    let tenths = (ns % 1_000_000_000) / 100_000_000;
    let hours = total_secs / 3600;
    let mins = (total_secs % 3600) / 60;
    let secs = total_secs % 60;
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else {
        format!("{mins:02}:{secs:02}.{tenths}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_collector_builds_system_dependency_tree() {
        let mut collector = ProcessCollector::new();
        let _first = collector.sample();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let snap = collector.sample();

        assert!(snap.total_processes > 10);
        assert!(!snap.roots.is_empty());

        // Current test process must be discoverable with detailed libproc stats.
        let my_pid = std::process::id() as i32;
        let me = snap
            .find_by_pid(my_pid)
            .expect("current process should appear in process tree");
        assert!(me.info.detailed_stats_available);
        assert!(me.info.memory_bytes > 0);
        assert!(me.info.threads >= 1);
    }

    #[test]
    fn cpu_time_formatting() {
        assert_eq!(format_cpu_time(12_500_000_000), "00:12.5");
        assert_eq!(format_cpu_time(3_661_000_000_000), "1h 01m 01s");
    }

    #[test]
    fn process_sort_supports_ascending_and_descending() {
        let mut collector = ProcessCollector::new();
        let mut snap = collector.sample();
        snap.sort(ProcessSortKey::Pid, SortDirection::Ascending, false);
        let first_asc = snap.roots.first().map(|r| r.info.pid);
        let last_asc = snap.roots.last().map(|r| r.info.pid);

        snap.sort(ProcessSortKey::Pid, SortDirection::Descending, false);
        let first_desc = snap.roots.first().map(|r| r.info.pid);
        let last_desc = snap.roots.last().map(|r| r.info.pid);

        assert_eq!(first_asc, last_desc);
        assert_eq!(last_asc, first_desc);
        assert_eq!(SortDirection::Ascending.toggle(), SortDirection::Descending);
    }

    #[test]
    fn builds_stacked_process_series_with_other_rollup() {
        let mut hist = VecDeque::new();
        hist.push_back(ProcessHistorySample {
            entries: vec![
                ProcessHistoryEntry {
                    pid: 10,
                    name: "Alpha".into(),
                    cpu_pct: 40.0,
                    memory_mib: 500.0,
                    threads: 10.0,
                    open_files: 20.0,
                    disk_mbps: 5.0,
                },
                ProcessHistoryEntry {
                    pid: 20,
                    name: "Beta".into(),
                    cpu_pct: 25.0,
                    memory_mib: 300.0,
                    threads: 8.0,
                    open_files: 15.0,
                    disk_mbps: 2.0,
                },
                ProcessHistoryEntry {
                    pid: 30,
                    name: "Gamma".into(),
                    cpu_pct: 10.0,
                    memory_mib: 100.0,
                    threads: 4.0,
                    open_files: 5.0,
                    disk_mbps: 1.0,
                },
            ],
        });

        let stacked = build_stacked_process_series(&hist, ProcessChartMetric::Cpu, 2);
        assert_eq!(stacked.len(), 3);
        assert_eq!(stacked[0].pid, Some(10));
        assert_eq!(stacked[1].pid, Some(20));
        assert_eq!(stacked[2].pid, None); // Other (1)
        assert!((stacked[2].values[0] - 10.0).abs() < 0.01);
    }
}
