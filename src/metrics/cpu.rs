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

//! Native Apple Silicon CPU per-core telemetry and `sysctl` query helpers.
//!
//! Detects Apple Silicon heterogeneous core clusters (`hw.perflevel*`, such as
//! Super, Performance, and Efficiency cores) via `sysctlbyname`, samples
//! per-core CPU tick counters via Mach `host_processor_info`
//! (`PROCESSOR_CPU_LOAD_INFO`), and computes rolling overall and per-core usage
//! percentages alongside POSIX `getloadavg`.

use std::collections::VecDeque;
use std::ffi::CString;
use std::mem::size_of;
use std::os::raw::{c_char, c_int, c_void};

/// Mach `host_processor_info` flavor requesting per-CPU load tick arrays (`PROCESSOR_CPU_LOAD_INFO`).
const PROCESSOR_CPU_LOAD_INFO: i32 = 2;
/// Slot index for user-space CPU ticks within a per-core `processor_cpu_load_info_t` tuple.
const CPU_STATE_USER: usize = 0;
/// Slot index for kernel/system CPU ticks within a per-core `processor_cpu_load_info_t` tuple.
const CPU_STATE_SYSTEM: usize = 1;
/// Slot index for idle CPU ticks within a per-core `processor_cpu_load_info_t` tuple.
const CPU_STATE_IDLE: usize = 2;
/// Slot index for niced user-space CPU ticks within a per-core `processor_cpu_load_info_t` tuple.
const CPU_STATE_NICE: usize = 3;
/// Total number of `i32` tick counters per logical core (`CPU_STATE_MAX`).
const CPU_STATE_MAX: usize = 4;
/// Mach kernel success return code (`KERN_SUCCESS` = `0`).
const KERN_SUCCESS: i32 = 0;

// Raw Mach kernel FFI bindings for querying per-core CPU tick counters and freeing Mach VM buffers.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Mach task port representing the current process (`mach_task_self_`).
    static mach_task_self_: u32;
    /// Returns the Mach host port for the local machine.
    ///
    /// # Returns
    ///
    /// Mach `host_t` port handle for the current host.
    fn mach_host_self() -> u32;
    /// Queries per-processor information arrays allocated by the Mach kernel.
    ///
    /// # Parameters
    ///
    /// - `host`: Mach host port obtained from `mach_host_self`.
    /// - `flavor`: Information flavor constant (e.g., `PROCESSOR_CPU_LOAD_INFO`).
    /// - `out_processor_count`: Output pointer receiving the number of logical processors.
    /// - `out_processor_info`: Output pointer receiving the kernel-allocated `i32` array (must be freed via `vm_deallocate`).
    /// - `out_processor_info_cnt`: Output pointer receiving the total number of `i32` elements in `out_processor_info`.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    fn host_processor_info(
        host: u32,
        flavor: i32,
        out_processor_count: *mut u32,
        out_processor_info: *mut *mut i32,
        out_processor_info_cnt: *mut u32,
    ) -> i32;
    /// Releases a virtual memory region allocated by Mach IPC calls (such as `host_processor_info`).
    ///
    /// # Parameters
    ///
    /// - `target_task`: Mach task port owning the allocation (typically `mach_task_self_`).
    /// - `address`: Starting virtual address of the region to deallocate.
    /// - `size`: Size of the region in bytes.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    fn vm_deallocate(target_task: u32, address: usize, size: usize) -> i32;
}

/// Description of a heterogeneous Apple Silicon CPU performance cluster
/// (for example, Super, Performance, or Efficiency cores).
#[derive(Clone, Debug)]
pub struct PerfCluster {
    /// Human-readable cluster name reported by `hw.perflevelN.name`.
    pub name: String,
    /// Number of logical cores belonging to this performance cluster.
    pub core_count: usize,
    /// Zero-based logical core indices into [`CpuSnapshot::cores`] belonging to this cluster.
    pub core_indices: Vec<usize>,
}

/// Instantaneous utilization breakdown for a single CPU core.
#[derive(Clone, Debug, Default)]
pub struct CoreUsage {
    /// Zero-based logical core index reported by XNU.
    pub core_id: usize,
    /// Name of the performance cluster this core belongs to.
    pub cluster_name: String,
    /// Combined non-idle CPU utilization percentage (`0.0..=100.0`, `%`).
    pub total_pct: f32,
    /// User-space (plus nice) utilization percentage (`0.0..=100.0`, `%`).
    pub user_pct: f32,
    /// Kernel/system utilization percentage (`0.0..=100.0`, `%`).
    pub system_pct: f32,
    /// Idle percentage (`0.0..=100.0`, `%`).
    pub idle_pct: f32,
}

/// Point-in-time snapshot of CPU topology, per-core usage, load averages, and history.
#[derive(Clone, Debug)]
pub struct CpuSnapshot {
    /// CPU brand string from `machdep.cpu.brand_string` (e.g. `"Apple M5 Pro"`).
    pub brand: String,
    /// Total number of logical CPU cores.
    pub total_cores: usize,
    /// Detected Apple Silicon performance clusters ordered highest tier first.
    pub clusters: Vec<PerfCluster>,
    /// Per-core utilization metrics indexed by logical core ID.
    pub cores: Vec<CoreUsage>,
    /// Mean total CPU utilization across all cores (`0.0..=100.0`, `%`).
    pub overall_pct: f32,
    /// Mean user-space CPU utilization across all cores (`0.0..=100.0`, `%`).
    pub overall_user_pct: f32,
    /// Mean kernel/system CPU utilization across all cores (`0.0..=100.0`, `%`).
    pub overall_system_pct: f32,
    /// 1-minute, 5-minute, and 15-minute Unix load averages (average runnable threads).
    pub load_avg: [f64; 3],
    /// Rolling history of overall CPU utilization percentages (`0.0..=100.0`, `%`).
    pub history_pct: VecDeque<f32>,
}

/// Cumulative Mach CPU scheduler tick counts for a single logical core.
#[derive(Clone, Copy, Default)]
struct CoreTicks {
    /// Cumulative user-space execution ticks.
    user: u64,
    /// Cumulative kernel/system execution ticks.
    system: u64,
    /// Cumulative idle ticks.
    idle: u64,
    /// Cumulative low-priority (nice) user-space execution ticks.
    nice: u64,
}

/// Stateful collector for per-core Mach CPU tick deltas and cluster metadata.
pub struct CpuCollector {
    /// Cached CPU marketing/brand string from `machdep.cpu.brand_string`.
    brand: String,
    /// Cached Apple Silicon heterogeneous performance cluster definitions.
    clusters: Vec<PerfCluster>,
    /// Lookup table mapping each logical core ID to its owning cluster name.
    core_cluster_names: Vec<String>,
    /// Previous sample's cumulative per-core Mach tick counters for delta computation.
    prev_ticks: Vec<CoreTicks>,
    /// Rolling ring buffer of overall CPU utilization percentages (`0.0..=100.0`, `%`).
    history_pct: VecDeque<f32>,
    /// Maximum number of samples retained in `history_pct`.
    max_history: usize,
}

impl CpuCollector {
    /// Creates a new `CpuCollector`, detects Apple Silicon performance clusters,
    /// and captures an initial per-core tick baseline.
    ///
    /// # Parameters
    ///
    /// - `max_history`: Maximum number of overall utilization samples retained in the rolling history buffer.
    ///
    /// # Returns
    ///
    /// An initialized `CpuCollector` ready for periodic `sample` calls.
    pub fn new(max_history: usize) -> Self {
        let brand = sysctl_string("machdep.cpu.brand_string")
            .unwrap_or_else(|| "Apple Silicon".to_string());
        let total_cores = sysctl_u64("hw.ncpu").unwrap_or(1) as usize;
        let clusters = detect_perf_clusters(total_cores);

        // Precompute a flat core-ID -> cluster-name lookup table for O(1) access during sampling.
        let mut core_cluster_names = vec!["Core".to_string(); total_cores];
        for cluster in &clusters {
            for &idx in &cluster.core_indices {
                if idx < core_cluster_names.len() {
                    core_cluster_names[idx] = cluster.name.clone();
                }
            }
        }

        // Capture initial tick counters so the first live sample computes a real delta.
        let prev_ticks = sample_raw_ticks().unwrap_or_else(|| vec![CoreTicks::default(); total_cores]);

        Self {
            brand,
            clusters,
            core_cluster_names,
            prev_ticks,
            history_pct: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    /// Samples current Mach CPU tick counters, computes per-core and overall utilization
    /// deltas since the previous sample, and updates the rolling history buffer.
    ///
    /// # Returns
    ///
    /// A [`CpuSnapshot`] containing per-core utilization, cluster metadata, load averages,
    /// and updated overall utilization history.
    pub fn sample(&mut self) -> CpuSnapshot {
        let curr_ticks = sample_raw_ticks().unwrap_or_else(|| self.prev_ticks.clone());
        let count = curr_ticks.len().max(1);

        // Guard against dynamic core-count changes (e.g., fallback recovery) by resetting the baseline.
        if self.prev_ticks.len() != curr_ticks.len() {
            self.prev_ticks = curr_ticks.clone();
        }

        let mut cores = Vec::with_capacity(curr_ticks.len());
        let mut sum_total = 0.0f32;
        let mut sum_user = 0.0f32;
        let mut sum_sys = 0.0f32;

        // Compute per-core tick deltas and convert each state's share into clamped percentages.
        for (i, (prev, curr)) in self.prev_ticks.iter().zip(curr_ticks.iter()).enumerate() {
            let d_user = curr.user.saturating_sub(prev.user);
            let d_sys = curr.system.saturating_sub(prev.system);
            let d_idle = curr.idle.saturating_sub(prev.idle);
            let d_nice = curr.nice.saturating_sub(prev.nice);
            let total = d_user + d_sys + d_idle + d_nice;

            let (total_pct, user_pct, system_pct, idle_pct) = if total > 0 {
                let t = total as f32;
                let u = ((d_user + d_nice) as f32 / t * 100.0).clamp(0.0, 100.0);
                let s = (d_sys as f32 / t * 100.0).clamp(0.0, 100.0);
                let busy = (u + s).clamp(0.0, 100.0);
                let idle = (100.0 - busy).clamp(0.0, 100.0);
                (busy, u, s, idle)
            } else {
                // No ticks elapsed since the prior sample; treat the core as 100% idle.
                (0.0, 0.0, 0.0, 100.0)
            };

            sum_total += total_pct;
            sum_user += user_pct;
            sum_sys += system_pct;

            let cluster_name = self
                .core_cluster_names
                .get(i)
                .cloned()
                .unwrap_or_else(|| "CPU".to_string());

            cores.push(CoreUsage {
                core_id: i,
                cluster_name,
                total_pct,
                user_pct,
                system_pct,
                idle_pct,
            });
        }

        self.prev_ticks = curr_ticks;

        // Average per-core percentages into whole-CPU utilization metrics.
        let overall_pct = (sum_total / count as f32).clamp(0.0, 100.0);
        let overall_user_pct = (sum_user / count as f32).clamp(0.0, 100.0);
        let overall_system_pct = (sum_sys / count as f32).clamp(0.0, 100.0);

        // Maintain bounded ring-buffer capacity for historical sparkline rendering.
        if self.history_pct.len() >= self.max_history {
            self.history_pct.pop_front();
        }
        self.history_pct.push_back(overall_pct);

        CpuSnapshot {
            brand: self.brand.clone(),
            total_cores: cores.len(),
            clusters: self.clusters.clone(),
            cores,
            overall_pct,
            overall_user_pct,
            overall_system_pct,
            load_avg: read_load_avg(),
            history_pct: self.history_pct.clone(),
        }
    }
}

/// Detects Apple Silicon heterogeneous CPU performance clusters via `hw.perflevel*` sysctls.
///
/// # Parameters
///
/// - `total_cores`: Total logical core count reported by `hw.ncpu`.
///
/// # Returns
///
/// A vector of [`PerfCluster`] entries ordered from highest performance tier to lowest,
/// falling back to a single unified `"CPU"` cluster when `hw.nperflevels` is absent or inconsistent.
fn detect_perf_clusters(total_cores: usize) -> Vec<PerfCluster> {
    let nperf = sysctl_u64("hw.nperflevels").unwrap_or(0) as usize;
    // Fallback for non-heterogeneous CPUs or systems without `hw.nperflevels`.
    if nperf == 0 {
        return vec![PerfCluster {
            name: "CPU".to_string(),
            core_count: total_cores,
            core_indices: (0..total_cores).collect(),
        }];
    }

    // Collect perf levels from sysctl (level 0 is highest performance tier, e.g. Super/Performance).
    let mut raw_levels = Vec::new();
    for lvl in 0..nperf {
        let name = sysctl_string(&format!("hw.perflevel{lvl}.name"))
            .unwrap_or_else(|| format!("Cluster {lvl}"));
        let count = sysctl_u64(&format!("hw.perflevel{lvl}.logicalcpu"))
            .or_else(|| sysctl_u64(&format!("hw.perflevel{lvl}.physicalcpu")))
            .unwrap_or(0) as usize;
        if count > 0 {
            raw_levels.push((name, count));
        }
    }

    // Ensure cluster core counts partition `total_cores` cleanly before assigning indices.
    let sum: usize = raw_levels.iter().map(|(_, c)| *c).sum();
    if sum != total_cores || raw_levels.is_empty() {
        return vec![PerfCluster {
            name: "CPU".to_string(),
            core_count: total_cores,
            core_indices: (0..total_cores).collect(),
        }];
    }

    // On Apple Silicon, XNU enumerates lower-tier cores (e.g., perflevel1) starting at CPU 0
    // and higher-tier cores (perflevel0) after them. Map indices accordingly while presenting
    // the highest-performance tier first in the UI.
    let mut assigned = Vec::with_capacity(raw_levels.len());
    let mut cursor = 0usize;
    for (name, count) in raw_levels.iter().rev() {
        let indices: Vec<usize> = (cursor..cursor + *count).collect();
        cursor += *count;
        assigned.push(PerfCluster {
            name: name.clone(),
            core_count: *count,
            core_indices: indices,
        });
    }
    assigned.reverse();
    assigned
}

/// Samples raw per-core cumulative CPU scheduler ticks from the macOS Mach kernel.
///
/// # Returns
///
/// `Some(Vec<CoreTicks>)` with one entry per logical core, or `None` if `host_processor_info` fails.
#[cfg(target_os = "macos")]
fn sample_raw_ticks() -> Option<Vec<CoreTicks>> {
    let mut num_cpus: u32 = 0;
    let mut cpu_info: *mut i32 = std::ptr::null_mut();
    let mut num_cpu_info: u32 = 0;

    // Query Mach `host_processor_info`; XNU allocates `cpu_info` in our address space.
    let kr = unsafe {
        host_processor_info(
            mach_host_self(),
            PROCESSOR_CPU_LOAD_INFO,
            &mut num_cpus,
            &mut cpu_info,
            &mut num_cpu_info,
        )
    };
    if kr != KERN_SUCCESS || cpu_info.is_null() {
        return None;
    }

    let mut result = Vec::with_capacity(num_cpus as usize);
    // Unpack flat `[user, system, idle, nice]` 4-tuples per core and release Mach VM memory.
    unsafe {
        let slice = std::slice::from_raw_parts(cpu_info, num_cpu_info as usize);
        for i in 0..(num_cpus as usize) {
            let base = i * CPU_STATE_MAX;
            if base + CPU_STATE_MAX <= slice.len() {
                result.push(CoreTicks {
                    user: slice[base + CPU_STATE_USER] as u32 as u64,
                    system: slice[base + CPU_STATE_SYSTEM] as u32 as u64,
                    idle: slice[base + CPU_STATE_IDLE] as u32 as u64,
                    nice: slice[base + CPU_STATE_NICE] as u32 as u64,
                });
            }
        }
        // Mandatory Mach VM cleanup to prevent leaking the kernel-allocated info array.
        vm_deallocate(
            mach_task_self_,
            cpu_info as usize,
            (num_cpu_info as usize) * size_of::<i32>(),
        );
    }

    Some(result)
}

/// Stub per-core CPU tick sampler for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns `None` on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn sample_raw_ticks() -> Option<Vec<CoreTicks>> {
    None
}

/// Reads the 1-minute, 5-minute, and 15-minute POSIX system load averages.
///
/// # Returns
///
/// A 3-element array `[load_1m, load_5m, load_15m]` in average runnable threads,
/// defaulting to `[0.0, 0.0, 0.0]` if `getloadavg` fails.
fn read_load_avg() -> [f64; 3] {
    let mut avg = [0.0f64; 3];
    // Query POSIX `getloadavg` into our fixed 3-slot stack array.
    unsafe {
        libc::getloadavg(avg.as_mut_ptr(), 3);
    }
    avg
}

/// Queries a UTF-8 string value from macOS `sysctlbyname`.
///
/// # Parameters
///
/// - `name`: Dot-separated `sysctl` MIB name (e.g., `"machdep.cpu.brand_string"`).
///
/// # Returns
///
/// `Some(String)` with trailing NUL terminators stripped, or `None` if the key does not exist
/// or is not valid UTF-8.
pub fn sysctl_string(name: &str) -> Option<String> {
    let c_name = CString::new(name).ok()?;
    let mut size: libc::size_t = 0;
    // Phase 1: probe required buffer size by passing a null output pointer.
    let res = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if res != 0 || size == 0 {
        return None;
    }
    // Phase 2: allocate exact buffer and read the NUL-terminated string bytes.
    let mut buf = vec![0u8; size];
    let res = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            buf.as_mut_ptr() as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if res != 0 {
        return None;
    }
    // Strip trailing NUL bytes
    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf).ok()
}

/// Queries an unsigned integer (`u64` or `u32`/`i32`) value from macOS `sysctlbyname`.
///
/// # Parameters
///
/// - `name`: Dot-separated `sysctl` MIB name (e.g., `"hw.ncpu"`, `"hw.memsize"`).
///
/// # Returns
///
/// `Some(u64)` if the key yields a non-negative 32-bit or 64-bit integer, otherwise `None`.
pub fn sysctl_u64(name: &str) -> Option<u64> {
    let c_name = CString::new(name).ok()?;
    let mut val_u64: u64 = 0;
    let mut size = size_of::<u64>();
    // Attempt an 8-byte read first; XNU writes either 8 bytes (`u64`) or 4 bytes (`u32`).
    let res = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            &mut val_u64 as *mut u64 as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if res == 0 {
        if size == size_of::<u64>() {
            return Some(val_u64);
        } else if size == size_of::<u32>() {
            // Little-endian arm64: low 32 bits contain the u32 value
            return Some((val_u64 & 0xFFFF_FFFF) as u64);
        }
    }
    // Fallback to a 4-byte signed `c_int` read for legacy 32-bit sysctl nodes.
    let mut val_i32: c_int = 0;
    let mut size32 = size_of::<c_int>();
    let res32 = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            &mut val_i32 as *mut c_int as *mut c_void,
            &mut size32,
            std::ptr::null_mut(),
            0,
        )
    };
    if res32 == 0 && val_i32 >= 0 {
        Some(val_i32 as u64)
    } else {
        None
    }
}

/// Queries a fixed-size C struct `T` directly from macOS `sysctlbyname`.
///
/// # Parameters
///
/// - `name`: Dot-separated `sysctl` MIB name returning a fixed-layout struct (e.g., `"vm.swapusage"`).
///
/// # Returns
///
/// `Some(T)` if the sysctl succeeded and wrote exactly `size_of::<T>()` bytes, otherwise `None`.
pub fn sysctl_bytes<T: Default>(name: &str) -> Option<T> {
    let c_name = CString::new(name).ok()?;
    let mut val = T::default();
    let mut size = size_of::<T>();
    // Copy raw struct bytes directly from the kernel and verify exact ABI size match.
    let res = unsafe {
        libc::sysctlbyname(
            c_name.as_ptr(),
            &mut val as *mut T as *mut c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if res == 0 && size == size_of::<T>() {
        Some(val)
    } else {
        None
    }
}

/// No-op anchor keeping the `c_char` type import referenced cleanly across target configurations.
///
/// # Parameters
///
/// - `_`: Ignored C character pointer.
#[allow(dead_code)]
fn _cstr_unused(_: *const c_char) {}
