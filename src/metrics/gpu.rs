use std::collections::VecDeque;
use std::process::Command;

use super::cpu::sysctl_string;
#[cfg(target_os = "macos")]
use super::iokit::{dict_get_dict, dict_get_i64, dict_get_string, visit_matching_services};

#[derive(Clone, Debug)]
pub struct GpuSnapshot {
    pub model: String,
    pub core_count: usize,
    pub device_pct: f32,
    pub renderer_pct: f32,
    pub tiler_pct: f32,
    pub in_use_mem_bytes: u64,
    pub alloc_mem_bytes: u64,
    pub telemetry_available: bool,
    pub history_device_pct: VecDeque<f32>,
}

pub struct GpuCollector {
    cached_model: String,
    cached_core_count: usize,
    history_device_pct: VecDeque<f32>,
    max_history: usize,
}

impl GpuCollector {
    pub fn new(max_history: usize) -> Self {
        let mut model = sysctl_string("machdep.cpu.brand_string")
            .unwrap_or_else(|| "Apple Silicon GPU".to_string());
        let mut core_count: usize = 0;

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

    pub fn sample(&mut self) -> GpuSnapshot {
        let raw = query_iokit_gpu();

        let mut device_pct = 0.0f32;
        let mut renderer_pct = 0.0f32;
        let mut tiler_pct = 0.0f32;
        let mut in_use_mem_bytes = 0u64;
        let mut alloc_mem_bytes = 0u64;
        let mut telemetry_available = false;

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

fn push_ring(ring: &mut VecDeque<f32>, val: f32, max_len: usize) {
    if ring.len() >= max_len {
        ring.pop_front();
    }
    ring.push_back(val);
}

struct RawGpuTelemetry {
    model: Option<String>,
    core_count: Option<usize>,
    has_perf_stats: bool,
    device_pct: f32,
    renderer_pct: f32,
    tiler_pct: f32,
    in_use_mem_bytes: u64,
    alloc_mem_bytes: u64,
}

#[cfg(target_os = "macos")]
fn query_iokit_gpu() -> Option<RawGpuTelemetry> {
    let mut found: Option<RawGpuTelemetry> = None;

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

#[cfg(not(target_os = "macos"))]
fn query_iokit_gpu() -> Option<RawGpuTelemetry> {
    None
}

fn query_system_profiler_gpu() -> Option<(Option<String>, Option<usize>)> {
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
