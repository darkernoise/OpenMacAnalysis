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

/// Mach `host_statistics64` flavor requesting 64-bit virtual memory counters (`HOST_VM_INFO64`).
const HOST_VM_INFO64: i32 = 4;
/// Mach kernel success return code (`KERN_SUCCESS` = `0`).
const KERN_SUCCESS: i32 = 0;

/// Matches macOS `<mach/vm_statistics.h>` `vm_statistics64` rev1 layout
/// (`HOST_VM_INFO64_REV1_COUNT` = 38 `integer_t`s = 152 bytes).
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct VmStatistics64Rev1 {
    /// Total free physical memory pages (includes `speculative_count`), in VM pages.
    free_count: u32,
    /// Pages currently in active use by processes, in VM pages.
    active_count: u32,
    /// Recently used pages eligible for reclamation, in VM pages.
    inactive_count: u32,
    /// Non-pageable pages locked in physical RAM by the kernel or drivers, in VM pages.
    wire_count: u32,
    /// Cumulative count of zero-filled pages allocated on demand.
    zero_fill_count: u64,
    /// Cumulative count of inactive pages reactivated back to the active queue.
    reactivations: u64,
    /// Cumulative count of pages read in from backing storage.
    pageins: u64,
    /// Cumulative count of pages written out to backing storage.
    pageouts: u64,
    /// Cumulative count of VM page faults handled by the kernel.
    faults: u64,
    /// Cumulative count of copy-on-write page faults.
    cow_faults: u64,
    /// Cumulative count of object cache lookups.
    lookups: u64,
    /// Cumulative count of object cache hits.
    hits: u64,
    /// Cumulative count of purgeable pages reclaimed.
    purges: u64,
    /// Volatile purgeable pages currently resident in memory, in VM pages.
    purgeable_count: u32,
    /// Speculatively prefetched pages (also counted inside `free_count`), in VM pages.
    speculative_count: u32,
    /// Cumulative count of pages decompressed from the VM compressor.
    decompressions: u64,
    /// Cumulative count of pages compressed into the VM compressor.
    compressions: u64,
    /// Cumulative count of compressed segments read back in from swap.
    swapins: u64,
    /// Cumulative count of compressed segments written out to swap.
    swapouts: u64,
    /// Physical pages currently occupied by the VM compressor store, in VM pages.
    compressor_page_count: u32,
    /// Pages placed on the kernel throttled queue, in VM pages.
    throttled_count: u32,
    /// File-backed (external) pages currently resident in the buffer cache, in VM pages.
    external_page_count: u32,
    /// Anonymous (internal) application pages currently resident in RAM, in VM pages.
    internal_page_count: u32,
    /// Cumulative uncompressed page count stored across compressor segments, in VM pages.
    total_uncompressed_pages_in_compressor: u64,
}

/// Matches macOS `<sys/sysctl.h>` `struct xsw_usage` returned by `sysctl("vm.swapusage")`.
#[repr(C)]
#[derive(Default, Debug, Clone, Copy)]
struct XswUsage {
    /// Total allocated swap space across all swap files, in bytes.
    xsu_total: u64,
    /// Currently unused swap space remaining, in bytes.
    xsu_avail: u64,
    /// Currently occupied swap space, in bytes.
    xsu_used: u64,
    /// System VM page size used for swap accounting, in bytes.
    xsu_pagesize: u32,
    /// Non-zero if macOS swap encryption is active, `0` otherwise.
    xsu_encrypted: i32,
}

// Raw Mach kernel FFI bindings for host VM page size and 64-bit VM statistics queries.
#[cfg(target_os = "macos")]
unsafe extern "C" {
    /// Returns the Mach host port for the local machine.
    ///
    /// # Returns
    ///
    /// Mach `host_t` port handle for the current host.
    fn mach_host_self() -> u32;
    /// Queries the hardware/kernel virtual memory page size for `host`.
    ///
    /// # Parameters
    ///
    /// - `host`: Mach host port obtained from `mach_host_self`.
    /// - `out_page_size`: Output pointer receiving the VM page size in bytes (16,384 on Apple Silicon).
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
    fn host_page_size(host: u32, out_page_size: *mut usize) -> i32;
    /// Queries 64-bit host VM statistics into a caller-provided buffer.
    ///
    /// # Parameters
    ///
    /// - `host_priv`: Mach host port obtained from `mach_host_self`.
    /// - `flavor`: Statistics flavor constant (e.g., `HOST_VM_INFO64`).
    /// - `host_info64_out`: Output buffer pointer cast to `*mut i32` (`integer_t`).
    /// - `host_info64_out_cnt`: In/out pointer specifying the buffer size in `integer_t` units.
    ///
    /// # Returns
    ///
    /// `KERN_SUCCESS` (`0`) on success, or a Mach error code on failure.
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
    ///
    /// # Returns
    ///
    /// Static human-readable label (`"Normal"`, `"Warning"`, or `"Critical"`).
    pub fn label(&self) -> &'static str {
        match self {
            MemoryPressure::Normal => "Normal",
            MemoryPressure::Warning => "Warning",
            MemoryPressure::Critical => "Critical",
        }
    }
}

/// Single time-series sample of memory breakdown percentages (`0.0..=100.0`, `%`).
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryHistoryPoint {
    /// Total used memory percentage (`0.0..=100.0`, `%`).
    pub used_pct: f32,
    /// Kernel wired memory percentage (`0.0..=100.0`, `%`).
    pub wired_pct: f32,
    /// Compressed memory percentage (`0.0..=100.0`, `%`).
    pub compressed_pct: f32,
    /// File-backed & purgeable cached memory percentage (`0.0..=100.0`, `%`).
    pub cached_pct: f32,
}

/// Point-in-time snapshot of unified memory allocation, swap, pressure, and history.
#[derive(Clone, Debug)]
pub struct MemorySnapshot {
    /// Total installed physical RAM in bytes (`hw.memsize`).
    pub total_bytes: u64,
    /// Total used memory in bytes (Activity-Monitor-consistent `total - cached - free_unused`).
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
    /// Total used memory percentage (`0.0..=100.0`, `%`).
    pub used_pct: f32,
    /// Kernel memory pressure level.
    pub pressure: MemoryPressure,
    /// Rolling history of memory percentage breakdowns.
    pub history: VecDeque<MemoryHistoryPoint>,
}

/// Stateful collector for macOS unified memory and swap telemetry.
pub struct MemoryCollector {
    /// Cached total installed physical memory (`hw.memsize`), in bytes.
    total_bytes: u64,
    /// Cached kernel VM page size (`host_page_size`), in bytes (16,384 on Apple Silicon).
    page_size: u64,
    /// Rolling ring buffer of memory breakdown percentage samples.
    history: VecDeque<MemoryHistoryPoint>,
    /// Maximum number of samples retained in `history`.
    max_history: usize,
}

impl MemoryCollector {
    /// Creates a new `MemoryCollector` and caches invariant hardware memory size and VM page size.
    ///
    /// # Parameters
    ///
    /// - `max_history`: Maximum number of historical memory breakdown points retained in the rolling buffer.
    ///
    /// # Returns
    ///
    /// An initialized `MemoryCollector` ready for periodic `sample` calls.
    pub fn new(max_history: usize) -> Self {
        // Cache total physical RAM and VM page size (defaulting to 16 KiB on Apple Silicon).
        let total_bytes = sysctl_u64("hw.memsize").unwrap_or(0);
        let page_size = query_page_size().unwrap_or(16384);

        Self {
            total_bytes,
            page_size,
            history: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    /// Samples current Mach VM statistics, swap usage, and kernel memory pressure,
    /// then appends the normalized percentage breakdown to the rolling history buffer.
    ///
    /// # Returns
    ///
    /// A [`MemorySnapshot`] reflecting current unified memory allocation, swap, and pressure.
    pub fn sample(&mut self) -> MemorySnapshot {
        // Avoid division by zero when computing percentages if `hw.memsize` failed.
        let total = self.total_bytes.max(1);
        let vm = query_vm_stats().unwrap_or_default();
        let ps = self.page_size;

        // Matches macOS Activity Monitor accounting on Apple Silicon:
        //   App Memory   = (internal - purgeable) * page_size
        //   Wired        = wire_count * page_size
        //   Compressed   = compressor_page_count * page_size
        //   Cached Files = (external + purgeable) * page_size
        //   Free Unused  = (free_count - speculative_count) * page_size
        //                  (speculative pages are already counted inside free_count)
        //   Memory Used  = total_bytes - cached_bytes - free_unused_bytes
        //
        // Computing Memory Used as `total - cached - free_unused` matches Activity Monitor
        // because it also accounts for Apple Silicon hardware/firmware carveouts, VM page
        // tables, and MTE tag-storage pages that are not included in App + Wired + Compressed.
        let app_pages = vm.internal_page_count.saturating_sub(vm.purgeable_count) as u64;
        let app_bytes = app_pages.saturating_mul(ps);
        let wired_bytes = (vm.wire_count as u64).saturating_mul(ps);
        let compressed_bytes = (vm.compressor_page_count as u64).saturating_mul(ps);
        let cached_bytes =
            ((vm.external_page_count as u64).saturating_add(vm.purgeable_count as u64))
                .saturating_mul(ps);
        let free_unused_pages = vm.free_count.saturating_sub(vm.speculative_count) as u64;
        let free_unused_bytes = free_unused_pages.saturating_mul(ps);

        // Clamp total used bytes between the explicit component sum and installed physical RAM.
        let component_sum = app_bytes
            .saturating_add(wired_bytes)
            .saturating_add(compressed_bytes);
        let used_bytes = self
            .total_bytes
            .saturating_sub(cached_bytes)
            .saturating_sub(free_unused_bytes)
            .max(component_sum)
            .min(self.total_bytes);
        let available_bytes = self.total_bytes.saturating_sub(used_bytes);

        // Query live swap file totals and XNU memory pressure level via sysctl.
        let swap = sysctl_bytes::<XswUsage>("vm.swapusage").unwrap_or_default();

        let pressure = match sysctl_u64("kern.memorystatus_vm_pressure_level").unwrap_or(1) {
            4 => MemoryPressure::Critical,
            2 => MemoryPressure::Warning,
            _ => MemoryPressure::Normal,
        };

        // Normalize byte counts into clamped percentages (`0.0..=100.0`) for graphing.
        let used_pct = (used_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let wired_pct = (wired_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let compressed_pct =
            (compressed_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;
        let cached_pct = (cached_bytes as f64 / total as f64 * 100.0).clamp(0.0, 100.0) as f32;

        // Evict the oldest history entry before appending when the ring buffer is at capacity.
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

/// Queries the macOS virtual memory page size via Mach `host_page_size`.
///
/// # Returns
///
/// `Some(page_size_bytes)` if the Mach call succeeds and returns a non-zero size, otherwise `None`.
#[cfg(target_os = "macos")]
fn query_page_size() -> Option<u64> {
    let mut size: usize = 0;
    // Query Mach host VM page size (16,384 bytes on Apple Silicon, 4,096 bytes on Intel).
    let kr = unsafe { host_page_size(mach_host_self(), &mut size) };
    if kr == KERN_SUCCESS && size > 0 {
        Some(size as u64)
    } else {
        None
    }
}

/// Stub VM page-size query for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns `Some(4096)` (4 KiB) on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn query_page_size() -> Option<u64> {
    Some(4096)
}

/// Queries 64-bit virtual memory page counters via Mach `host_statistics64(HOST_VM_INFO64)`.
///
/// # Returns
///
/// `Some(VmStatistics64Rev1)` populated by XNU on success, or `None` if the Mach call fails.
#[cfg(target_os = "macos")]
fn query_vm_stats() -> Option<VmStatistics64Rev1> {
    let mut vm = VmStatistics64Rev1::default();
    // Express struct size in 4-byte `integer_t` units as required by `host_statistics64` (38).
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

/// Stub VM statistics query for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns `None` on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn query_vm_stats() -> Option<VmStatistics64Rev1> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that `VmStatistics64Rev1` matches the exact 152-byte / 38-`integer_t`
    /// `HOST_VM_INFO64_REV1_COUNT` Mach ABI layout.
    #[test]
    fn vm_statistics64_rev1_size_matches_mach_abi() {
        assert_eq!(size_of::<VmStatistics64Rev1>(), 152);
        assert_eq!(size_of::<VmStatistics64Rev1>() / size_of::<i32>(), 38);
    }
}
