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

//! Native macOS storage volume capacity and live block I/O throughput telemetry.
//!
//! Enumerates mounted filesystems via BSD `getmntinfo`/`statfs` (consolidating
//! APFS `/System/Volumes/Data` as `"Macintosh HD"` and listing `/Volumes/*`
//! drives) and queries aggregate Read/Write byte counters from IOKit
//! `IOBlockStorageDriver` services to compute real-time throughput rates.

use std::collections::VecDeque;
use std::ffi::CStr;
use std::time::Instant;

#[cfg(target_os = "macos")]
use super::iokit::{dict_get_dict, dict_get_i64, visit_matching_services};

/// Storage capacity metrics for a single mounted filesystem volume.
#[derive(Clone, Debug)]
pub struct VolumeUsage {
    /// Display name (e.g. `"Macintosh HD"` or external volume name).
    pub name: String,
    /// POSIX mount point path (e.g. `"/System/Volumes/Data"` or `"/Volumes/Backup"`).
    pub mount_point: String,
    /// Filesystem type name (e.g. `"apfs"`, `"exfat"`).
    pub fs_type: String,
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// Used space in bytes (`total - available`).
    pub used_bytes: u64,
    /// Available space for non-root users in bytes.
    pub available_bytes: u64,
    /// Volume utilization percentage (`0.0..=100.0`, `%`).
    pub used_pct: f32,
}

/// Single time-series sample of aggregate block storage throughput.
#[derive(Clone, Copy, Debug, Default)]
pub struct DiskIoPoint {
    /// Aggregate read rate in bytes per second (`B/s`).
    pub read_bytes_per_sec: f64,
    /// Aggregate write rate in bytes per second (`B/s`).
    pub write_bytes_per_sec: f64,
}

/// Point-in-time snapshot of mounted volumes and live block storage I/O rates.
#[derive(Clone, Debug)]
pub struct DiskSnapshot {
    /// Mounted storage volumes ordered with `"Macintosh HD"` first.
    pub volumes: Vec<VolumeUsage>,
    /// Current aggregate read throughput in bytes per second (`B/s`).
    pub read_bytes_per_sec: f64,
    /// Current aggregate write throughput in bytes per second (`B/s`).
    pub write_bytes_per_sec: f64,
    /// Session peak read throughput in bytes per second (`B/s`).
    pub peak_read_bytes_per_sec: f64,
    /// Session peak write throughput in bytes per second (`B/s`).
    pub peak_write_bytes_per_sec: f64,
    /// Whether `IOBlockStorageDriver` statistics were readable in this sample.
    pub io_telemetry_available: bool,
    /// Rolling history of Read/Write throughput samples.
    pub io_history: VecDeque<DiskIoPoint>,
}

/// Cumulative aggregate block storage I/O byte counters summed across all drives.
#[derive(Clone, Copy, Default)]
struct RawIoCounters {
    /// Cumulative bytes read across all `IOBlockStorageDriver` instances, in bytes.
    bytes_read: u64,
    /// Cumulative bytes written across all `IOBlockStorageDriver` instances, in bytes.
    bytes_written: u64,
    /// Whether at least one `IOBlockStorageDriver` exposed readable byte counters.
    found_any: bool,
}

/// Stateful collector for mounted disk capacities and live IOKit block I/O deltas.
pub struct DiskCollector {
    /// Previous sample's cumulative read/write byte counters for throughput delta calculation.
    prev_io: RawIoCounters,
    /// Monotonic timestamp when `prev_io` was captured.
    prev_time: Instant,
    /// Rolling ring buffer of Read/Write throughput samples (`B/s`).
    io_history: VecDeque<DiskIoPoint>,
    /// Maximum number of samples retained in `io_history`.
    max_history: usize,
    /// Highest aggregate read throughput observed during this session, in bytes per second (`B/s`).
    peak_read: f64,
    /// Highest aggregate write throughput observed during this session, in bytes per second (`B/s`).
    peak_write: f64,
}

impl DiskCollector {
    /// Creates a new `DiskCollector` and captures initial cumulative IOKit block I/O baselines.
    ///
    /// # Parameters
    ///
    /// - `max_history`: Maximum number of Read/Write throughput points retained in the rolling history buffer.
    ///
    /// # Returns
    ///
    /// An initialized `DiskCollector` ready for periodic `sample` calls.
    pub fn new(max_history: usize) -> Self {
        // Record initial cumulative byte counters and timestamp so the first live sample has a valid baseline.
        let prev_io = query_disk_io_counters();
        Self {
            prev_io,
            prev_time: Instant::now(),
            io_history: VecDeque::with_capacity(max_history),
            max_history,
            peak_read: 0.0,
            peak_write: 0.0,
        }
    }

    /// Queries mounted filesystem capacities, computes aggregate Read/Write block I/O
    /// throughput since the previous sample, updates session peaks, and appends to rolling history.
    ///
    /// # Returns
    ///
    /// A [`DiskSnapshot`] containing sorted volume capacities, current and peak I/O rates,
    /// and rolling throughput history.
    pub fn sample(&mut self) -> DiskSnapshot {
        let volumes = query_volumes();
        let now = Instant::now();
        let dt = now.duration_since(self.prev_time).as_secs_f64();
        let curr_io = query_disk_io_counters();

        // Compute bytes/sec deltas only when at least 50 ms have elapsed to suppress division noise.
        let (read_bps, write_bps) = if dt > 0.05 && curr_io.found_any && self.prev_io.found_any {
            let dr = curr_io.bytes_read.saturating_sub(self.prev_io.bytes_read) as f64;
            let dw = curr_io
                .bytes_written
                .saturating_sub(self.prev_io.bytes_written) as f64;
            (dr / dt, dw / dt)
        } else {
            (0.0, 0.0)
        };

        self.prev_io = curr_io;
        self.prev_time = now;

        // Track session high-water marks for graph scaling and summary display.
        if read_bps > self.peak_read {
            self.peak_read = read_bps;
        }
        if write_bps > self.peak_write {
            self.peak_write = write_bps;
        }

        // Maintain bounded ring-buffer length for the throughput sparkline.
        if self.io_history.len() >= self.max_history {
            self.io_history.pop_front();
        }
        self.io_history.push_back(DiskIoPoint {
            read_bytes_per_sec: read_bps,
            write_bytes_per_sec: write_bps,
        });

        DiskSnapshot {
            volumes,
            read_bytes_per_sec: read_bps,
            write_bytes_per_sec: write_bps,
            peak_read_bytes_per_sec: self.peak_read,
            peak_write_bytes_per_sec: self.peak_write,
            io_telemetry_available: curr_io.found_any,
            io_history: self.io_history.clone(),
        }
    }
}

/// Sums cumulative `Bytes (Read)` and `Bytes (Write)` counters across all macOS `IOBlockStorageDriver` services.
///
/// # Returns
///
/// A `RawIoCounters` struct containing aggregate read/write bytes and whether any driver reported statistics.
#[cfg(target_os = "macos")]
fn query_disk_io_counters() -> RawIoCounters {
    let mut totals = RawIoCounters::default();

    // Traverse every block storage driver in IORegistry and accumulate its `Statistics` byte totals.
    visit_matching_services("IOBlockStorageDriver", |props| {
        if let Some(stats) = dict_get_dict(props, "Statistics") {
            let r = dict_get_i64(stats, "Bytes (Read)");
            let w = dict_get_i64(stats, "Bytes (Write)");
            if r.is_some() || w.is_some() {
                totals.found_any = true;
                totals.bytes_read = totals.bytes_read.saturating_add(r.unwrap_or(0).max(0) as u64);
                totals.bytes_written = totals
                    .bytes_written
                    .saturating_add(w.unwrap_or(0).max(0) as u64);
            }
        }
    });

    totals
}

/// Stub block I/O counter query for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns a zeroed `RawIoCounters` with `found_any == false` on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn query_disk_io_counters() -> RawIoCounters {
    RawIoCounters::default()
}

/// Enumerates user-visible mounted filesystems on macOS via BSD `getmntinfo`.
///
/// # Returns
///
/// A vector of [`VolumeUsage`] entries with `"Macintosh HD"` placed first and external
/// `/Volumes/*` mounts sorted alphabetically thereafter.
#[cfg(target_os = "macos")]
fn query_volumes() -> Vec<VolumeUsage> {
    let mut mntbuf: *mut libc::statfs = std::ptr::null_mut();
    // Query cached kernel mount table without blocking on unresponsive network shares (`MNT_NOWAIT`).
    let count = unsafe { libc::getmntinfo(&mut mntbuf, libc::MNT_NOWAIT) };
    if count <= 0 || mntbuf.is_null() {
        return Vec::new();
    }

    let entries = unsafe { std::slice::from_raw_parts(mntbuf, count as usize) };
    let mut volumes = Vec::new();
    let mut has_data_vol = false;

    // Pass 1: check whether the APFS Data volume is mounted so `/` can be deduplicated.
    for st in entries {
        let mount_point = unsafe {
            CStr::from_ptr(st.f_mntonname.as_ptr())
                .to_string_lossy()
                .into_owned()
        };
        if mount_point == "/System/Volumes/Data" {
            has_data_vol = true;
            break;
        }
    }

    // Pass 2: filter for real user-facing volumes and convert block counts into bytes.
    for st in entries {
        let mount_point = unsafe {
            CStr::from_ptr(st.f_mntonname.as_ptr())
                .to_string_lossy()
                .into_owned()
        };
        let fs_type = unsafe {
            CStr::from_ptr(st.f_fstypename.as_ptr())
                .to_string_lossy()
                .into_owned()
        };

        // Skip virtual, pseudo, and internal macOS system subvolumes.
        if matches!(fs_type.as_str(), "devfs" | "autofs" | "nullfs" | "fdesc") {
            continue;
        }

        // On modern macOS APFS, `/System/Volumes/Data` represents the primary Macintosh HD container.
        // Avoid duplicating `/` and `/System/Volumes/Data`.
        let display_name = if mount_point == "/System/Volumes/Data" {
            "Macintosh HD".to_string()
        } else if mount_point == "/" {
            if has_data_vol {
                continue;
            }
            "Macintosh HD".to_string()
        } else if let Some(rest) = mount_point.strip_prefix("/Volumes/") {
            if rest.is_empty() || rest.contains('/') {
                continue;
            }
            rest.to_string()
        } else {
            continue;
        };

        // Multiply filesystem block counts by `f_bsize` to obtain byte capacities.
        let block_size = st.f_bsize as u64;
        let total_bytes = (st.f_blocks as u64).saturating_mul(block_size);
        let available_bytes = (st.f_bavail as u64).saturating_mul(block_size);
        if total_bytes == 0 {
            continue;
        }
        let used_bytes = total_bytes.saturating_sub(available_bytes);
        let used_pct = (used_bytes as f64 / total_bytes as f64 * 100.0).clamp(0.0, 100.0) as f32;

        volumes.push(VolumeUsage {
            name: display_name,
            mount_point,
            fs_type,
            total_bytes,
            used_bytes,
            available_bytes,
            used_pct,
        });
    }

    // Keep Macintosh HD first, then external volumes sorted alphabetically.
    volumes.sort_by(|a, b| {
        let a_root = a.name == "Macintosh HD";
        let b_root = b.name == "Macintosh HD";
        b_root.cmp(&a_root).then_with(|| a.name.cmp(&b.name))
    });

    volumes
}

/// Stub mounted volume query for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns an empty vector on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn query_volumes() -> Vec<VolumeUsage> {
    Vec::new()
}
