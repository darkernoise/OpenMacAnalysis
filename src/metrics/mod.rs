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

//! Native macOS Apple Silicon telemetry aggregation and unit formatting.
//!
//! This module coordinates the individual hardware and OS telemetry collectors
//! (`cpu`, `gpu`, `memory`, `disk`, `network`, and on-demand `sysinfo`) into a
//! single `TelemetryEngine` that produces immutable `SystemSnapshot` frames
//! for the UI layer.

/// Per-core Apple Silicon CPU utilization, cluster topology, and `sysctl` helpers.
pub mod cpu;
/// Mounted filesystem capacity and live IOKit block storage I/O throughput telemetry.
pub mod disk;
/// Apple Silicon GPU stage utilization and memory telemetry via `IOAccelerator`.
pub mod gpu;
/// Safe RAII wrappers and property extractors for macOS `IOKit` and `CoreFoundation`.
pub mod iokit;
/// Unified memory breakdown, swap usage, and kernel memory pressure telemetry.
pub mod memory;
/// Wireless CoreWLAN radio metrics, BSD interface telemetry, routing, and DNS queries.
pub mod network;
/// Running process inventory, parent-child dependency tree, and resource diagnostics.
pub mod processes;
/// Privacy redaction utilities for masking sensitive identifiers in snapshots.
pub mod redact;
/// Static hardware details and IORegistry/USB device tree discovery.
pub mod sysinfo;
/// On-demand diagnostic utilities and external system tool wrappers.
pub mod tools;

use cpu::{CpuCollector, CpuSnapshot};
use disk::{DiskCollector, DiskSnapshot};
use gpu::{GpuCollector, GpuSnapshot};
use memory::{MemoryCollector, MemorySnapshot};
use network::{NetworkCollector, NetworkSnapshot};

/// Default number of rolling time-series samples (data points) retained per graph.
pub const DEFAULT_HISTORY_LEN: usize = 120;

/// Combined point-in-time snapshot of live system telemetry across all subsystems.
#[derive(Clone, Debug)]
pub struct SystemSnapshot {
    /// Per-core and cluster CPU utilization, load averages, and history.
    pub cpu: CpuSnapshot,
    /// Apple Silicon GPU core count, utilization stages, and GPU memory stats.
    pub gpu: GpuSnapshot,
    /// Unified memory allocation breakdown, swap usage, pressure, and history.
    pub memory: MemorySnapshot,
    /// Mounted volume storage capacities and live block storage Read/Write I/O.
    pub disk: DiskSnapshot,
    /// Wireless PHY link speed, radio details, interfaces, and routing/DNS info.
    pub network: NetworkSnapshot,
}

/// Stateful telemetry engine that maintains previous counter samples and rolling
/// history buffers across all live macOS collectors.
pub struct TelemetryEngine {
    /// Per-core Mach CPU tick collector and performance cluster metadata.
    cpu: CpuCollector,
    /// Apple Silicon `IOAccelerator` GPU utilization and core count collector.
    gpu: GpuCollector,
    /// Unified memory, swap, and VM pressure collector.
    memory: MemoryCollector,
    /// Mounted volume capacity and `IOBlockStorageDriver` I/O delta collector.
    disk: DiskCollector,
    /// Wi-Fi PHY, BSD interface throughput, and routing/DNS collector.
    network: NetworkCollector,
}

impl TelemetryEngine {
    /// Creates a new [`TelemetryEngine`] retaining up to `history_len` samples
    /// per rolling time-series ring buffer.
    ///
    /// # Parameters
    ///
    /// - `history_len`: Maximum number of historical samples retained per subsystem graph.
    ///
    /// # Returns
    ///
    /// A newly initialized [`TelemetryEngine`] with baseline counter samples captured.
    pub fn new(history_len: usize) -> Self {
        Self {
            cpu: CpuCollector::new(history_len),
            gpu: GpuCollector::new(history_len),
            memory: MemoryCollector::new(history_len),
            disk: DiskCollector::new(history_len),
            network: NetworkCollector::new(history_len),
        }
    }

    /// Samples every live subsystem and returns an updated [`SystemSnapshot`].
    ///
    /// # Returns
    ///
    /// A freshly collected [`SystemSnapshot`] combining CPU, GPU, memory, disk,
    /// and network readings for the current interval.
    pub fn sample(&mut self) -> SystemSnapshot {
        SystemSnapshot {
            cpu: self.cpu.sample(),
            gpu: self.gpu.sample(),
            memory: self.memory.sample(),
            disk: self.disk.sample(),
            network: self.network.sample(),
        }
    }
}

/// Formats RAM/unified memory byte counts using base-2 units (`GB`, `MB`, `KB`),
/// matching macOS Activity Monitor conventions.
///
/// # Parameters
///
/// - `bytes`: Memory size in bytes.
///
/// # Returns
///
/// A human-readable formatted string scaled to the largest applicable binary unit
/// (`GB`, `MB`, `KB`, or `B`).
pub fn format_ram_bytes(bytes: u64) -> String {
    /// One kibibyte in bytes (`2^10`).
    const KIB: f64 = 1024.0;
    /// One mebibyte in bytes (`2^20`).
    const MIB: f64 = KIB * 1024.0;
    /// One gibibyte in bytes (`2^30`).
    const GIB: f64 = MIB * 1024.0;

    // Scale to the largest binary unit tier matching Activity Monitor precision.
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GB", b / GIB)
    } else if b >= MIB {
        format!("{:.0} MB", b / MIB)
    } else if b >= KIB {
        format!("{:.0} KB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats storage and transfer byte totals using base-10 SI units (`TB`, `GB`, `MB`, `KB`),
/// matching macOS Finder conventions.
///
/// # Parameters
///
/// - `bytes`: Storage capacity or byte total in bytes.
///
/// # Returns
///
/// A human-readable formatted string scaled to the largest applicable decimal SI unit
/// (`TB`, `GB`, `MB`, `KB`, or `B`).
pub fn format_disk_bytes(bytes: u64) -> String {
    /// One decimal kilobyte in bytes (`10^3`).
    const KB: f64 = 1_000.0;
    /// One decimal megabyte in bytes (`10^6`).
    const MB: f64 = 1_000_000.0;
    /// One decimal gigabyte in bytes (`10^9`).
    const GB: f64 = 1_000_000_000.0;
    /// One decimal terabyte in bytes (`10^12`).
    const TB: f64 = 1_000_000_000_000.0;

    // Scale to the largest SI unit tier matching Finder display precision.
    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.0} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats byte throughput rates in SI units (`GB/s`, `MB/s`, `KB/s`, `B/s`).
///
/// # Parameters
///
/// - `bytes_per_sec`: Transfer rate in bytes per second. Negative values are clamped to `0.0`.
///
/// # Returns
///
/// A human-readable throughput string scaled to the largest applicable SI rate unit.
pub fn format_throughput(bytes_per_sec: f64) -> String {
    /// One decimal kilobyte per second (`10^3` B/s).
    const KB: f64 = 1_000.0;
    /// One decimal megabyte per second (`10^6` B/s).
    const MB: f64 = 1_000_000.0;
    /// One decimal gigabyte per second (`10^9` B/s).
    const GB: f64 = 1_000_000_000.0;

    // Scale to the largest SI throughput tier; guard against negative rates in the B/s fallback.
    if bytes_per_sec >= GB {
        format!("{:.2} GB/s", bytes_per_sec / GB)
    } else if bytes_per_sec >= MB {
        format!("{:.1} MB/s", bytes_per_sec / MB)
    } else if bytes_per_sec >= KB {
        format!("{:.0} KB/s", bytes_per_sec / KB)
    } else {
        format!("{:.0} B/s", bytes_per_sec.max(0.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that `TelemetryEngine` produces sane CPU, GPU, memory, and disk
    /// telemetry values on a live macOS host across two consecutive samples.
    #[test]
    fn telemetry_engine_collects_valid_macos_snapshot() {
        let mut engine = TelemetryEngine::new(16);
        let _first = engine.sample();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let snap = engine.sample();

        // CPU verification
        assert!(snap.cpu.total_cores > 0);
        assert_eq!(snap.cpu.cores.len(), snap.cpu.total_cores);
        let cluster_sum: usize = snap.cpu.clusters.iter().map(|c| c.core_count).sum();
        assert_eq!(cluster_sum, snap.cpu.total_cores);
        assert!((0.0..=100.0).contains(&snap.cpu.overall_pct));
        for core in &snap.cpu.cores {
            assert!((0.0..=100.0).contains(&core.total_pct));
        }

        // GPU verification
        assert!(snap.gpu.core_count > 0);
        assert!((0.0..=100.0).contains(&snap.gpu.device_pct));
        assert!((0.0..=100.0).contains(&snap.gpu.renderer_pct));
        assert!((0.0..=100.0).contains(&snap.gpu.tiler_pct));

        // Memory verification
        assert!(snap.memory.total_bytes > 0);
        assert!(snap.memory.used_bytes <= snap.memory.total_bytes);
        assert!((0.0..=100.0).contains(&snap.memory.used_pct));

        // Disk verification
        assert!(!snap.disk.volumes.is_empty());
        let root = &snap.disk.volumes[0];
        assert!(root.total_bytes > 0);
        assert!((0.0..=100.0).contains(&root.used_pct));
    }

    /// Verifies base-2 RAM, base-10 disk, and SI throughput string formatting.
    #[test]
    fn byte_and_throughput_formatters() {
        assert_eq!(format_ram_bytes(48 * 1024 * 1024 * 1024), "48.00 GB");
        assert_eq!(format_disk_bytes(1_000_000_000_000), "1.00 TB");
        assert_eq!(format_throughput(250_000_000.0), "250.0 MB/s");
    }
}
