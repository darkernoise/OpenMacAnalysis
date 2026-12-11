use std::collections::VecDeque;
use std::ffi::CStr;
use std::time::Instant;

#[cfg(target_os = "macos")]
use super::iokit::{dict_get_dict, dict_get_i64, visit_matching_services};

#[derive(Clone, Debug)]
pub struct VolumeUsage {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: f32,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DiskIoPoint {
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
}

#[derive(Clone, Debug)]
pub struct DiskSnapshot {
    pub volumes: Vec<VolumeUsage>,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub peak_read_bytes_per_sec: f64,
    pub peak_write_bytes_per_sec: f64,
    pub io_telemetry_available: bool,
    pub io_history: VecDeque<DiskIoPoint>,
}

#[derive(Clone, Copy, Default)]
struct RawIoCounters {
    bytes_read: u64,
    bytes_written: u64,
    found_any: bool,
}

pub struct DiskCollector {
    prev_io: RawIoCounters,
    prev_time: Instant,
    io_history: VecDeque<DiskIoPoint>,
    max_history: usize,
    peak_read: f64,
    peak_write: f64,
}

impl DiskCollector {
    pub fn new(max_history: usize) -> Self {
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

    pub fn sample(&mut self) -> DiskSnapshot {
        let volumes = query_volumes();
        let now = Instant::now();
        let dt = now.duration_since(self.prev_time).as_secs_f64();
        let curr_io = query_disk_io_counters();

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

        if read_bps > self.peak_read {
            self.peak_read = read_bps;
        }
        if write_bps > self.peak_write {
            self.peak_write = write_bps;
        }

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

#[cfg(target_os = "macos")]
fn query_disk_io_counters() -> RawIoCounters {
    let mut totals = RawIoCounters::default();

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

#[cfg(not(target_os = "macos"))]
fn query_disk_io_counters() -> RawIoCounters {
    RawIoCounters::default()
}

#[cfg(target_os = "macos")]
fn query_volumes() -> Vec<VolumeUsage> {
    let mut mntbuf: *mut libc::statfs = std::ptr::null_mut();
    let count = unsafe { libc::getmntinfo(&mut mntbuf, libc::MNT_NOWAIT) };
    if count <= 0 || mntbuf.is_null() {
        return Vec::new();
    }

    let entries = unsafe { std::slice::from_raw_parts(mntbuf, count as usize) };
    let mut volumes = Vec::new();
    let mut has_data_vol = false;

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

#[cfg(not(target_os = "macos"))]
fn query_volumes() -> Vec<VolumeUsage> {
    Vec::new()
}
