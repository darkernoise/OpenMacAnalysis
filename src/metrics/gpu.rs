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

//! Native Apple Silicon GPU telemetry via macOS `IOKit` (`IOAccelerator`).
//!
//! Reads GPU model name, `gpu-core-count`, and live `PerformanceStatistics`
//! (`Device Utilization %`, `Renderer Utilization %`, `Tiler Utilization %`,
//! and unified GPU memory usage) directly from the `IOAccelerator` service,
//! with a one-time `system_profiler SPDisplaysDataType` fallback for core count
//! discovery when IORegistry properties are unavailable.

use std::collections::VecDeque;
use std::process::Command;

use super::cpu::sysctl_string;
#[cfg(target_os = "macos")]
use super::iokit::{dict_get_dict, dict_get_i64, dict_get_string, visit_matching_services};

/// Point-in-time snapshot of Apple Silicon GPU metadata, stage utilization, and history.
#[derive(Clone, Debug)]
pub struct GpuSnapshot {
    /// GPU model identifier (e.g. `"Apple M5 Pro"`).
    pub model: String,
    /// Number of physical Apple Silicon GPU cores.
    pub core_count: usize,
    /// Overall GPU device utilization percentage (`0.0..=100.0`, `%`).
    pub device_pct: f32,
    /// Fragment/shader renderer utilization percentage (`0.0..=100.0`, `%`).
    pub renderer_pct: f32,
    /// Geometry/tiler stage utilization percentage (`0.0..=100.0`, `%`).
    pub tiler_pct: f32,
    /// Unified memory currently in active use by the GPU, in bytes.
    pub in_use_mem_bytes: u64,
    /// Unified memory allocated for GPU workloads, in bytes.
    pub alloc_mem_bytes: u64,
    /// Whether live IOKit `PerformanceStatistics` were readable in this sample.
    pub telemetry_available: bool,
    /// Rolling history of overall GPU device utilization percentages (`0.0..=100.0`, `%`).
    pub history_device_pct: VecDeque<f32>,
}

/// Stateful collector for Apple Silicon GPU utilization and core metadata.
pub struct GpuCollector {
    /// Cached GPU model name discovered from `IOAccelerator`, `system_profiler`, or CPU brand fallback.
    cached_model: String,
    /// Cached physical GPU core count (number of cores).
    cached_core_count: usize,
    /// Rolling ring buffer of overall GPU device utilization percentages (`0.0..=100.0`, `%`).
    history_device_pct: VecDeque<f32>,
    /// Maximum number of samples retained in `history_device_pct`.
    max_history: usize,
}

impl GpuCollector {
    /// Creates a new `GpuCollector` and discovers static GPU model and core-count metadata.
    ///
    /// # Parameters
    ///
    /// - `max_history`: Maximum number of GPU device utilization samples retained in the rolling history buffer.
    ///
    /// # Returns
    ///
    /// An initialized `GpuCollector` with cached GPU model name and core count.
    pub fn new(max_history: usize) -> Self {
        let mut model = sysctl_string("machdep.cpu.brand_string")
            .unwrap_or_else(|| "Apple Silicon GPU".to_string());
        let mut core_count: usize = 0;

        // Primary discovery via IOKit `IOAccelerator` registry properties.
        if let Some(raw) = query_iokit_gpu() {
            if let Some(m) = raw.model {
                model = m;
            }
            if let Some(c) = raw.core_count {
                core_count = c;
            }
        }

        // One-time fallback via system_profiler if IOKit did not expose gpu-core-count.
        if core_count == 0 {
            if let Some((sp_model, sp_cores)) = query_system_profiler_gpu() {
                if let Some(m) = sp_model {
                    model = m;
                }
                if let Some(c) = sp_cores {
                    core_count = c;
                }
            }
        }

        if core_count == 0 {
            // Sensible default for Apple Silicon if properties are unavailable.
            core_count = 16;
        }

        Self {
            cached_model: model,
            cached_core_count: core_count,
            history_device_pct: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    /// Samples live GPU utilization and memory statistics from IOKit and updates rolling history.
    ///
    /// # Returns
    ///
    /// A [`GpuSnapshot`] containing current stage percentages, unified GPU memory usage,
    /// availability flag, and updated utilization history.
    pub fn sample(&mut self) -> GpuSnapshot {
        let raw = query_iokit_gpu();

        let mut device_pct = 0.0f32;
        let mut renderer_pct = 0.0f32;
        let mut tiler_pct = 0.0f32;
        let mut in_use_mem_bytes = 0u64;
        let mut alloc_mem_bytes = 0u64;
        let mut telemetry_available = false;

        // Refresh cached metadata if exposed and clamp live utilization stages to `0.0..=100.0`.
        if let Some(r) = raw {
            if let Some(m) = r.model {
                self.cached_model = m;
            }
            if let Some(c) = r.core_count {
                if c > 0 {
                    self.cached_core_count = c;
                }
            }
            if r.has_perf_stats {
                telemetry_available = true;
                device_pct = r.device_pct.clamp(0.0, 100.0);
                renderer_pct = r.renderer_pct.clamp(0.0, 100.0);
                tiler_pct = r.tiler_pct.clamp(0.0, 100.0);
                in_use_mem_bytes = r.in_use_mem_bytes;
                alloc_mem_bytes = r.alloc_mem_bytes;
            }
        }

        push_ring(&mut self.history_device_pct, device_pct, self.max_history);

        GpuSnapshot {
            model: self.cached_model.clone(),
            core_count: self.cached_core_count,
            device_pct,
            renderer_pct,
            tiler_pct,
            in_use_mem_bytes,
            alloc_mem_bytes,
            telemetry_available,
            history_device_pct: self.history_device_pct.clone(),
        }
    }
}

/// Appends a sample to a bounded FIFO ring buffer, evicting the oldest element when full.
///
/// # Parameters
///
/// - `ring`: Mutable reference to the rolling sample queue.
/// - `val`: New sample value to push (percentage, `0.0..=100.0`).
/// - `max_len`: Maximum number of elements allowed in `ring`.
fn push_ring(ring: &mut VecDeque<f32>, val: f32, max_len: usize) {
    // Evict the oldest sample before pushing so the queue length stays bounded by `max_len`.
    if ring.len() >= max_len {
        ring.pop_front();
    }
    ring.push_back(val);
}

/// Raw GPU metadata and performance counter reading extracted from an `IOAccelerator` entry.
struct RawGpuTelemetry {
    /// Optional GPU model string from the `model` IORegistry property.
    model: Option<String>,
    /// Optional physical GPU core count from the `gpu-core-count` IORegistry property.
    core_count: Option<usize>,
    /// Whether at least one utilization metric was present in `PerformanceStatistics`.
    has_perf_stats: bool,
    /// Raw device utilization percentage (`0.0..=100.0`, `%`).
    device_pct: f32,
    /// Raw renderer/shader stage utilization percentage (`0.0..=100.0`, `%`).
    renderer_pct: f32,
    /// Raw tiler/geometry stage utilization percentage (`0.0..=100.0`, `%`).
    tiler_pct: f32,
    /// Unified memory currently in active GPU use, in bytes.
    in_use_mem_bytes: u64,
    /// Unified memory allocated for GPU workloads, in bytes.
    alloc_mem_bytes: u64,
}

/// Queries IOKit `IOAccelerator` services for Apple Silicon GPU metadata and live `PerformanceStatistics`.
///
/// # Returns
///
/// `Some(RawGpuTelemetry)` for the most informative matched accelerator service, or `None`
/// if no accelerator exposed usable properties.
#[cfg(target_os = "macos")]
fn query_iokit_gpu() -> Option<RawGpuTelemetry> {
    let mut found: Option<RawGpuTelemetry> = None;

    // Traverse all registered `IOAccelerator` entries and select the richest candidate.
    visit_matching_services("IOAccelerator", |props| {
        let model = dict_get_string(props, "model");
        let core_count = dict_get_i64(props, "gpu-core-count")
            .and_then(|v| if v > 0 { Some(v as usize) } else { None });

        let mut has_perf_stats = false;
        let mut device_pct = 0.0f32;
        let mut renderer_pct = 0.0f32;
        let mut tiler_pct = 0.0f32;
        let mut in_use_mem_bytes = 0u64;
        let mut alloc_mem_bytes = 0u64;

        // Extract live utilization percentages and unified GPU memory counters when available.
        if let Some(perf) = dict_get_dict(props, "PerformanceStatistics") {
            let dev = dict_get_i64(perf, "Device Utilization %");
            let ren = dict_get_i64(perf, "Renderer Utilization %");
            let til = dict_get_i64(perf, "Tiler Utilization %");
            if dev.is_some() || ren.is_some() || til.is_some() {
                has_perf_stats = true;
            }
            device_pct = dev.unwrap_or(0) as f32;
            renderer_pct = ren.unwrap_or(0) as f32;
            tiler_pct = til.unwrap_or(0) as f32;

            in_use_mem_bytes = dict_get_i64(perf, "In use system memory")
                .or_else(|| dict_get_i64(perf, "In use system memory(driver)"))
                .unwrap_or(0)
                .max(0) as u64;
            alloc_mem_bytes = dict_get_i64(perf, "Alloc system memory")
                .unwrap_or(0)
                .max(0) as u64;
        }

        // Prefer the accelerator that exposes PerformanceStatistics or gpu-core-count.
        let better = match &found {
            None => true,
            Some(prev) => (!prev.has_perf_stats && has_perf_stats)
                || (prev.core_count.is_none() && core_count.is_some()),
        };

        if better && (model.is_some() || core_count.is_some() || has_perf_stats) {
            found = Some(RawGpuTelemetry {
                model,
                core_count,
                has_perf_stats,
                device_pct,
                renderer_pct,
                tiler_pct,
                in_use_mem_bytes,
                alloc_mem_bytes,
            });
        }
    });

    found
}

/// Stub IOKit GPU query for non-macOS compilation targets.
///
/// # Returns
///
/// Always returns `None` on non-macOS targets.
#[cfg(not(target_os = "macos"))]
fn query_iokit_gpu() -> Option<RawGpuTelemetry> {
    None
}

/// Fallback helper that invokes `system_profiler SPDisplaysDataType` to discover GPU model and core count.
///
/// # Returns
///
/// `Some((model, core_count))` if either field was parsed from stdout, or `None` if the command
/// failed or produced no recognizable GPU metadata.
fn query_system_profiler_gpu() -> Option<(Option<String>, Option<usize>)> {
    // Spawn `system_profiler` once during collector initialization as a fallback path.
    let output = Command::new("system_profiler")
        .arg("SPDisplaysDataType")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut model = None;
    let mut cores = None;
    // Parse indented `Chipset Model:` and `Total Number of Cores:` lines from text output.
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Chipset Model:") {
            let m = rest.trim();
            if !m.is_empty() {
                model = Some(m.to_string());
            }
        } else if let Some(rest) = trimmed.strip_prefix("Total Number of Cores:") {
            if let Ok(n) = rest.trim().parse::<usize>() {
                if n > 0 {
                    cores = Some(n);
                }
            }
        }
    }
    if model.is_some() || cores.is_some() {
        Some((model, cores))
    } else {
        None
    }
}
