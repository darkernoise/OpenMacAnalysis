use std::collections::VecDeque;
use std::ffi::CString;
use std::mem::size_of;
use std::os::raw::{c_char, c_int, c_void};

const PROCESSOR_CPU_LOAD_INFO: i32 = 2;
const CPU_STATE_USER: usize = 0;
const CPU_STATE_SYSTEM: usize = 1;
const CPU_STATE_IDLE: usize = 2;
const CPU_STATE_NICE: usize = 3;
const CPU_STATE_MAX: usize = 4;
const KERN_SUCCESS: i32 = 0;

#[cfg(target_os = "macos")]
unsafe extern "C" {
    static mach_task_self_: u32;
    fn mach_host_self() -> u32;
    fn host_processor_info(
        host: u32,
        flavor: i32,
        out_processor_count: *mut u32,
        out_processor_info: *mut *mut i32,
        out_processor_info_cnt: *mut u32,
    ) -> i32;
    fn vm_deallocate(target_task: u32, address: usize, size: usize) -> i32;
}

#[derive(Clone, Debug)]
pub struct PerfCluster {
    pub name: String,
    pub core_count: usize,
    pub core_indices: Vec<usize>,
}

#[derive(Clone, Debug, Default)]
pub struct CoreUsage {
    pub core_id: usize,
    pub cluster_name: String,
    pub total_pct: f32,
    pub user_pct: f32,
    pub system_pct: f32,
    pub idle_pct: f32,
}

#[derive(Clone, Debug)]
pub struct CpuSnapshot {
    pub brand: String,
    pub total_cores: usize,
    pub clusters: Vec<PerfCluster>,
    pub cores: Vec<CoreUsage>,
    pub overall_pct: f32,
    pub overall_user_pct: f32,
    pub overall_system_pct: f32,
    pub load_avg: [f64; 3],
    pub history_pct: VecDeque<f32>,
}

#[derive(Clone, Copy, Default)]
struct CoreTicks {
    user: u64,
    system: u64,
    idle: u64,
    nice: u64,
}

pub struct CpuCollector {
    brand: String,
    clusters: Vec<PerfCluster>,
    core_cluster_names: Vec<String>,
    prev_ticks: Vec<CoreTicks>,
    history_pct: VecDeque<f32>,
    max_history: usize,
}

impl CpuCollector {
    pub fn new(max_history: usize) -> Self {
        let brand = sysctl_string("machdep.cpu.brand_string")
            .unwrap_or_else(|| "Apple Silicon".to_string());
        let total_cores = sysctl_u64("hw.ncpu").unwrap_or(1) as usize;
        let clusters = detect_perf_clusters(total_cores);

        let mut core_cluster_names = vec!["Core".to_string(); total_cores];
        for cluster in &clusters {
            for &idx in &cluster.core_indices {
                if idx < core_cluster_names.len() {
                    core_cluster_names[idx] = cluster.name.clone();
                }
            }
        }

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

    pub fn sample(&mut self) -> CpuSnapshot {
        let curr_ticks = sample_raw_ticks().unwrap_or_else(|| self.prev_ticks.clone());
        let count = curr_ticks.len().max(1);

        if self.prev_ticks.len() != curr_ticks.len() {
            self.prev_ticks = curr_ticks.clone();
        }

        let mut cores = Vec::with_capacity(curr_ticks.len());
        let mut sum_total = 0.0f32;
        let mut sum_user = 0.0f32;
        let mut sum_sys = 0.0f32;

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

        let overall_pct = (sum_total / count as f32).clamp(0.0, 100.0);
        let overall_user_pct = (sum_user / count as f32).clamp(0.0, 100.0);
        let overall_system_pct = (sum_sys / count as f32).clamp(0.0, 100.0);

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

fn detect_perf_clusters(total_cores: usize) -> Vec<PerfCluster> {
    let nperf = sysctl_u64("hw.nperflevels").unwrap_or(0) as usize;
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

#[cfg(target_os = "macos")]
fn sample_raw_ticks() -> Option<Vec<CoreTicks>> {
    let mut num_cpus: u32 = 0;
    let mut cpu_info: *mut i32 = std::ptr::null_mut();
    let mut num_cpu_info: u32 = 0;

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
        vm_deallocate(
            mach_task_self_,
            cpu_info as usize,
            (num_cpu_info as usize) * size_of::<i32>(),
        );
    }

    Some(result)
}

#[cfg(not(target_os = "macos"))]
fn sample_raw_ticks() -> Option<Vec<CoreTicks>> {
    None
}

fn read_load_avg() -> [f64; 3] {
    let mut avg = [0.0f64; 3];
    unsafe {
        libc::getloadavg(avg.as_mut_ptr(), 3);
    }
    avg
}

pub fn sysctl_string(name: &str) -> Option<String> {
    let c_name = CString::new(name).ok()?;
    let mut size: libc::size_t = 0;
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

pub fn sysctl_u64(name: &str) -> Option<u64> {
    let c_name = CString::new(name).ok()?;
    let mut val_u64: u64 = 0;
    let mut size = size_of::<u64>();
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

pub fn sysctl_bytes<T: Default>(name: &str) -> Option<T> {
    let c_name = CString::new(name).ok()?;
    let mut val = T::default();
    let mut size = size_of::<T>();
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

#[allow(dead_code)]
fn _cstr_unused(_: *const c_char) {}
