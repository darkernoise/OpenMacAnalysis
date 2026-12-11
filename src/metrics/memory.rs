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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryPressure {
    Normal,
    Warning,
    Critical,
}

impl MemoryPressure {
    pub fn label(&self) -> &'static str {
        match self {
            MemoryPressure::Normal => "Normal",
            MemoryPressure::Warning => "Warning",
            MemoryPressure::Critical => "Critical",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryHistoryPoint {
    pub used_pct: f32,
    pub wired_pct: f32,
    pub compressed_pct: f32,
    pub cached_pct: f32,
}

#[derive(Clone, Debug)]
pub struct MemorySnapshot {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub app_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub cached_bytes: u64,
    pub available_bytes: u64,
    pub swap_used_bytes: u64,
    pub swap_total_bytes: u64,
    pub used_pct: f32,
    pub pressure: MemoryPressure,
    pub history: VecDeque<MemoryHistoryPoint>,
}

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
