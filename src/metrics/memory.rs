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

//! Native macOS unified memory, swap, and memory pressure telemetry.
//!
//! Queries Mach `host_statistics64(HOST_VM_INFO64)` using the stable rev1 ABI
//! layout (152 bytes / 38 `integer_t`s) alongside `sysctl` `hw.memsize`,
//! `vm.swapusage`, and `kern.memorystatus_vm_pressure_level` to compute
//! Activity-Monitor-consistent App, Wired, Compressed, Cached, and Free memory.

use std::collections::VecDeque;
use std::mem::size_of;

use super::cpu::{sysctl_bytes, sysctl_u64};

const HOST_VM_INFO64: i32 = 4;
const KERN_SUCCESS: i32 = 0;

/// Matches macOS `<mach/vm_statistics.h>` `vm_statistics64` rev1 layout
/// (`HOST_VM_INFO64_REV1_COUNT` = 38 `integer_t`s = 152 bytes).
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct VmStatistics64Rev1 {
    free_count: u32,
    active_count: u32,
    inactive_count: u32,
    wire_count: u32,
    zero_fill_count: u64,
    reactivations: u64,
    pageins: u64,
    pageouts: u64,
    faults: u64,
    cow_faults: u64,
    lookups: u64,
    hits: u64,
    purges: u64,
    purgeable_count: u32,
    speculative_count: u32,
    decompressions: u64,
    compressions: u64,
    swapins: u64,
    swapouts: u64,
    compressor_page_count: u32,
    throttled_count: u32,
    external_page_count: u32,
    internal_page_count: u32,
    total_uncompressed_pages_in_compressor: u64,
}

#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct XswUsage {
    xsu_total: u64,
    xsu_avail: u64,
    xsu_used: u64,
    xsu_pagesize: u32,
    xsu_encrypted: i32,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mach_host_self() -> u32;
    fn host_page_size(host: u32, out_page_size: *mut usize) -> i32;
    fn host_statistics64(
        host_priv: u32,
        flavor: i32,
        host_info64_out: *mut i32,
        host_info64_out_cnt: *mut u32,
    ) -> i32;
}

/// macOS kernel memory pressure classification reported by
/// `kern.memorystatus_vm_pressure_level`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPressure {
    /// Ample physical memory available (`level == 1`).
    Normal,
    /// Elevated memory pressure; compressor/reclamation active (`level == 2`).
    Warning,
    /// Severe memory pressure (`level == 4`).
    Critical,
}

impl MemoryPressure {
    /// Returns a concise display label for the pressure level.
    pub fn label(&self) -> &'static str {
        match self {
            MemoryPressure::Normal => "Normal",
            MemoryPressure::Warning => "Warning",
            MemoryPressure::Critical => "Critical",
        }
    }
}

/// Single time-series sample of memory breakdown percentages (`0.0..=100.0`).
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryHistoryPoint {
    /// Total used memory percentage (App + Wired + Compressed).
    pub used_pct: f32,
    /// Kernel wired memory percentage.
    pub wired_pct: f32,
    /// Compressed memory percentage.
    pub compressed_pct: f32,
    /// File-backed & purgeable cached memory percentage.
    pub cached_pct: f32,
}

/// Point-in-time snapshot of unified memory allocation, swap, pressure, and history.
#[derive(Clone, Debug)]
pub struct MemorySnapshot {
    /// Total installed physical RAM in bytes (`hw.memsize`).
    pub total_bytes: u64,
    /// Total used memory in bytes (`app + wired + compressed`).
    pub used_bytes: u64,
    /// Anonymous non-purgeable application memory in bytes.
    pub app_bytes: u64,
    /// Non-pageable kernel wired memory in bytes.
    pub wired_bytes: u64,
    /// Memory held inside the macOS virtual memory compressor in bytes.
    pub compressed_bytes: u64,
    /// File-backed and purgeable cached pages in bytes.
    pub cached_bytes: u64,
    /// Remaining available memory (`total - used`) in bytes.
    pub available_bytes: u64,
    /// Currently used swap space in bytes (`vm.swapusage`).
    pub swap_used_bytes: u64,
    /// Total allocated swap space in bytes (`vm.swapusage`).
    pub swap_total_bytes: u64,
    /// Total used memory percentage (`0.0..=100.0`).
    pub used_pct: f32,
    /// Kernel memory pressure level.
    pub pressure: MemoryPressure,
    /// Rolling history of memory percentage breakdowns.
    pub history: VecDeque<MemoryHistoryPoint>,
}

/// Stateful collector for macOS unified memory and swap telemetry.
pub struct MemoryCollector {
    total_bytes: u64,
    page_size: u64,
    history: VecDeque<MemoryHistoryPoint>,
    max_history: usize,
}

impl MemoryCollector {
    pub fn new(max_history: usize) -> Self {
        let total_bytes = sysctl_u64("hw.memsize").unwrap_or(0);
        let page_size = query_page_size().unwrap_or(16384);

        Self {
            total_bytes,
            page_size,
            history: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    pub fn sample(&mut self) -> MemorySnapshot {
        let total = self.total_bytes.max(1);
        let vm = query_vm_stats().unwrap_or_default();
        let ps = self.page_size;

        // Matches macOS Activity Monitor accounting:
        // App Memory = (internal - purgeable) * page_size
        // Wired = wire_count * page_size
        // Compressed = compressor_page_count * page_size
        // Used = App + Wired + Compressed
        // Cached Files = (external + purgeable) * page_size
        let app_pages = vm.internal_page_count.saturating_sub(vm.purgeable_count) as u64;
        let app_bytes = app_pages.saturating_mul(ps);
        let wired_bytes = (vm.wire_count as u64).saturating_mul(ps);
        let compressed_bytes = (vm.compressor_page_count as u64).saturating_mul(ps);
        let cached_bytes =
            ((vm.external_page_count as u64).saturating_add(vm.purgeable_count as u64))
                .saturating_mul(ps);

        let used_bytes = app_bytes
            .saturating_add(wired_bytes)
            .saturating_add(compressed_bytes)
            .min(self.total_bytes);
        let available_bytes = self.total_bytes.saturating_sub(used_bytes);

        let swap = sysctl_bytes::<XswUsage>("vm.swapusage").unwrap_or_default();

        let pressure = match sysctl_u64("kern.memorystatus_vm_pressure_level").unwrap_or(1) {
            4 => MemoryPressure::Critical,
            2 => MemoryPressure::Warning,
            _ => MemoryPressure::Normal,
        };

        let used_pct = (used_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let wired_pct = (wired_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let compressed_pct =
            (compressed_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let cached_pct = (cached_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;

        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(MemoryHistoryPoint {
            used_pct,
            wired_pct,
            compressed_pct,
            cached_pct,
        });

        MemorySnapshot {
            total_bytes: self.total_bytes,
            used_bytes,
            app_bytes,
            wired_bytes,
            compressed_bytes,
            cached_bytes,
            available_bytes,
            swap_used_bytes: swap.xsu_used,
            swap_total_bytes: swap.xsu_total,
            used_pct,
            pressure,
            history: self.history.clone(),
        }
    }
}

#[cfg(target_os = "macos")]
fn query_page_size() -> Option<u64> {
    let mut size: usize = 0;
    let kr = unsafe { host_page_size(mach_host_self(), &mut size) };
    if kr == KERN_SUCCESS && size > 0 {
        Some(size as u64)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn query_page_size() -> Option<u64> {
    Some(4096)
}

#[cfg(target_os = "macos")]
fn query_vm_stats() -> Option<VmStatistics64Rev1> {
    let mut vm = VmStatistics64Rev1::default();
    let mut count = (size_of::<VmStatistics64Rev1>() / size_of::<i32>()) as u32;
    let kr = unsafe {
        host_statistics64(
            mach_host_self(),
            HOST_VM_INFO64,
            &mut vm as *mut VmStatistics64Rev1 as *mut i32,
            &mut count,
        )
    };
    if kr == KERN_SUCCESS {
        Some(vm)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
fn query_vm_stats() -> Option<VmStatistics64Rev1> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vm_statistics64_rev1_size_matches_mach_abi() {
        assert_eq!(size_of::<VmStatistics64Rev1>(), 152);
        assert_eq!(size_of::<VmStatistics64Rev1>() / size_of::<i32>(), 38);
    }
}
