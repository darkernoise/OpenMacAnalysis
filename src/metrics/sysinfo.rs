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

//! Native macOS system information, full IOKit device tree, and USB device tree collector.
//!
//! Collects hardware and operating system metadata via `sysctl` and
//! `IOPlatformExpertDevice`, walks the complete macOS `IOService` and
//! `IODeviceTree` registry planes, and builds a dedicated USB hierarchy from
//! `IOUSB` enriched with Apple Silicon `AppleUSBHostController` root ports.

use std::collections::HashSet;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use super::cpu::{sysctl_bytes, sysctl_string, sysctl_u64};
#[cfg(target_os = "macos")]
use super::iokit::{
    IoObject, entry_children, entry_class, entry_id, entry_name, entry_properties,
    matching_service_entries, root_entry,
};
use super::{SystemSnapshot, format_ram_bytes};

const MAX_TREE_DEPTH: usize = 32;
const MAX_PROPS_PER_NODE: usize = 48;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct Timeval {
    tv_sec: i64,
    tv_usec: i32,
    _pad: i32,
}

/// Structured hardware and operating system identification details for this Mac.
#[derive(Clone, Debug)]
pub struct SystemDetails {
    /// Marketing model name when available (e.g. `"MacBook Pro"`).
    pub model_name: Option<String>,
    /// Hardware model identifier from `hw.model` (e.g. `"Mac17,8"`).
    pub model_identifier: String,
    /// Board/platform target identifier from `hw.targettype` (e.g. `"J716s"`).
    pub board_target: Option<String>,
    /// Apple Silicon SoC brand string (e.g. `"Apple M5 Pro"`).
    pub chip: String,
    /// Machine architecture string (e.g. `"arm64"`).
    pub architecture: String,
    /// Formatted CPU core and cluster breakdown.
    pub cpu_summary: String,
    /// Formatted Metal GPU model and core count.
    pub gpu_summary: String,
    /// Formatted total unified memory string.
    pub memory_total: String,
    /// macOS marketing version string (e.g. `"macOS 27.2.1"`).
    pub os_version: String,
    /// macOS build identifier from `kern.osversion` (e.g. `"26B131"`).
    pub os_build: String,
    /// Darwin kernel release string (e.g. `"Darwin 27.2.0"`).
    pub kernel_release: String,
    /// Local network hostname from `kern.hostname`.
    pub hostname: String,
    /// Unix epoch timestamp of system boot from `kern.boottime`.
    pub boot_time_epoch_secs: Option<u64>,
    /// Virtual memory page size in bytes (`hw.pagesize`).
    pub page_size_bytes: u64,
    /// System hardware serial number when readable.
    pub serial_number: Option<String>,
    /// Platform hardware UUID when readable.
    pub hardware_uuid: Option<String>,
}

impl SystemDetails {
    /// Computes live system uptime in seconds relative to `boot_time_epoch_secs`.
    pub fn uptime_secs(&self) -> Option<u64> {
        let boot = self.boot_time_epoch_secs?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        Some(now.saturating_sub(boot))
    }
}

/// Recursive node representing a single entry in an IOKit registry plane tree.
#[derive(Clone, Debug)]
pub struct DeviceNode {
    /// Unique IOKit registry entry ID (`IORegistryEntryGetRegistryEntryID`).
    pub id: u64,
    /// Registry entry name (or enriched USB product name).
    pub name: String,
    /// IOKit class name (e.g. `"IOPlatformExpertDevice"`, `"AppleT8142USBXHCI"`).
    pub io_class: String,
    /// Optional concise summary (e.g. USB vendor, `VID:PID`, link speed, or model).
    pub subtitle: Option<String>,
    /// Sorted scalar/string IOKit properties extracted for the inspector pane.
    pub properties: Vec<(String, String)>,
    /// Direct child nodes in the registry tree.
    pub children: Vec<DeviceNode>,
    /// Cached total number of descendant nodes beneath this node.
    pub total_descendants: usize,
}

impl DeviceNode {
    /// Returns total node count in this subtree, including `self`.
    pub fn count_nodes(&self) -> usize {
        1 + self.total_descendants
    }

    /// Recursively recomputes [`DeviceNode::total_descendants`] across the subtree.
    pub fn recompute_descendants(&mut self) -> usize {
        let mut total = 0usize;
        for child in &mut self.children {
            total += 1 + child.recompute_descendants();
        }
        self.total_descendants = total;
        total
    }

    /// Returns `true` if this node or any descendant matches `needle_lower`.
    pub fn matches_filter(&self, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return true;
        }
        if self.self_matches_filter(needle_lower) {
            return true;
        }
        self.children.iter().any(|c| c.matches_filter(needle_lower))
    }

    /// Returns `true` if this node's name, class, subtitle, or properties match `needle_lower`.
    pub fn self_matches_filter(&self, needle_lower: &str) -> bool {
        if needle_lower.is_empty() {
            return true;
        }
        if self.name.to_lowercase().contains(needle_lower)
            || self.io_class.to_lowercase().contains(needle_lower)
        {
            return true;
        }
        if let Some(sub) = &self.subtitle {
            if sub.to_lowercase().contains(needle_lower) {
                return true;
            }
        }
        self.properties.iter().any(|(k, v)| {
            k.to_lowercase().contains(needle_lower) || v.to_lowercase().contains(needle_lower)
        })
    }

    /// Searches this subtree for a node matching `id`.
    pub fn find_by_id(&self, id: u64) -> Option<&DeviceNode> {
        if self.id == id {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_by_id(id) {
                return Some(found);
            }
        }
        None
    }
}

/// Complete on-demand snapshot for the System Information tab.
#[derive(Clone, Debug)]
pub struct SystemInfoSnapshot {
    /// Hardware and OS identification details.
    pub details: SystemDetails,
    /// Full live system device & driver hierarchy (`IOService` plane).
    pub system_devices: DeviceNode,
    /// Apple Silicon hardware device tree (`IODeviceTree` plane).
    pub hardware_device_tree: DeviceNode,
    /// Dedicated USB controller, port, hub, and device hierarchy (`IOUSB` + `IOService`).
    pub usb_devices: DeviceNode,
}

impl SystemInfoSnapshot {
    /// Scans macOS `sysctl` and IOKit planes to construct a fresh [`SystemInfoSnapshot`].
    pub fn collect(live: &SystemSnapshot) -> Self {
        let details = collect_system_details(live);
        let system_devices = collect_iokit_tree("IOService");
        let hardware_device_tree = collect_iokit_tree("IODeviceTree");
        let usb_devices = collect_usb_tree();

        Self {
            details,
            system_devices,
            hardware_device_tree,
            usb_devices,
        }
    }
}

fn collect_system_details(live: &SystemSnapshot) -> SystemDetails {
    let model_identifier = sysctl_string("hw.model").unwrap_or_else(|| "Mac".to_string());
    let board_target = sysctl_string("hw.targettype");
    let chip = live.cpu.brand.clone();
    let architecture = sysctl_string("hw.machine").unwrap_or_else(|| "arm64".to_string());

    let cluster_desc: Vec<String> = live
        .cpu
        .clusters
        .iter()
        .map(|c| format!("{} {}", c.core_count, c.name))
        .collect();
    let cpu_summary = if cluster_desc.is_empty() {
        format!("{} cores", live.cpu.total_cores)
    } else {
        format!("{} cores ({})", live.cpu.total_cores, cluster_desc.join(", "))
    };

    let gpu_summary = format!("{} ({}-Core Metal GPU)", live.gpu.model, live.gpu.core_count);
    let memory_total = format!("{} Unified Memory", format_ram_bytes(live.memory.total_bytes));

    let os_version = sysctl_string("kern.osproductversion").unwrap_or_else(|| "macOS".to_string());
    let os_build = sysctl_string("kern.osversion").unwrap_or_else(|| "Unknown".to_string());
    let kernel_release = sysctl_string("kern.osrelease")
        .map(|r| format!("Darwin {r}"))
        .unwrap_or_else(|| "Darwin".to_string());
    let hostname = sysctl_string("kern.hostname").unwrap_or_else(|| "localhost".to_string());
    let page_size_bytes = sysctl_u64("hw.pagesize").unwrap_or(16384);

    let boot_time_epoch_secs = sysctl_bytes::<Timeval>("kern.boottime")
        .and_then(|tv| if tv.tv_sec > 0 { Some(tv.tv_sec as u64) } else { None });

    let (mut model_name, mut serial_number, mut hardware_uuid) = query_platform_expert_identity();

    // Optional one-time fallback via system_profiler if IOKit platform properties are empty.
    if model_name.is_none() || serial_number.is_none() {
        if let Some((sp_model, sp_serial, sp_uuid)) = query_system_profiler_hardware() {
            if model_name.is_none() {
                model_name = sp_model;
            }
            if serial_number.is_none() {
                serial_number = sp_serial;
            }
            if hardware_uuid.is_none() {
                hardware_uuid = sp_uuid;
            }
        }
    }

    SystemDetails {
        model_name,
        model_identifier,
        board_target,
        chip,
        architecture,
        cpu_summary,
        gpu_summary,
        memory_total,
        os_version: format!("macOS {os_version}"),
        os_build,
        kernel_release,
        hostname,
        boot_time_epoch_secs,
        page_size_bytes,
        serial_number,
        hardware_uuid,
    }
}

#[cfg(target_os = "macos")]
fn query_platform_expert_identity() -> (Option<String>, Option<String>, Option<String>) {
    let entries = matching_service_entries("IOPlatformExpertDevice");
    for entry in entries {
        let props = entry_properties(entry.raw(), 64);
        let model = find_prop(&props, "model").map(str::to_string);
        let serial = find_prop(&props, "IOPlatformSerialNumber").map(str::to_string);
        let uuid = find_prop(&props, "IOPlatformUUID").map(str::to_string);
        if model.is_some() || serial.is_some() || uuid.is_some() {
            return (model, serial, uuid);
        }
    }
    (None, None, None)
}

#[cfg(not(target_os = "macos"))]
fn query_platform_expert_identity() -> (Option<String>, Option<String>, Option<String>) {
    (None, None, None)
}

fn query_system_profiler_hardware() -> Option<(Option<String>, Option<String>, Option<String>)> {
    let output = Command::new("system_profiler")
        .arg("SPHardwareDataType")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut model = None;
    let mut serial = None;
    let mut uuid = None;
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("Model Name:") {
            let s = v.trim();
            if !s.is_empty() {
                model = Some(s.to_string());
            }
        } else if let Some(v) = t.strip_prefix("Serial Number (system):") {
            let s = v.trim();
            if !s.is_empty() {
                serial = Some(s.to_string());
            }
        } else if let Some(v) = t.strip_prefix("Hardware UUID:") {
            let s = v.trim();
            if !s.is_empty() {
                uuid = Some(s.to_string());
            }
        }
    }
    if model.is_some() || serial.is_some() || uuid.is_some() {
        Some((model, serial, uuid))
    } else {
        None
    }
}

#[cfg(target_os = "macos")]
fn collect_iokit_tree(plane: &str) -> DeviceNode {
    let Some(root) = root_entry() else {
        return DeviceNode {
            id: 0,
            name: format!("{plane} Root"),
            io_class: "IORegistryEntry".to_string(),
            subtitle: Some("Unable to access IOKit registry".to_string()),
            properties: Vec::new(),
            children: Vec::new(),
            total_descendants: 0,
        };
    };

    let mut path_visited = HashSet::new();
    let mut tree = walk_entry(&root, plane, 0, &mut path_visited, false);
    tree.recompute_descendants();
    tree
}

#[cfg(not(target_os = "macos"))]
fn collect_iokit_tree(plane: &str) -> DeviceNode {
    DeviceNode {
        id: 0,
        name: format!("{plane} Root"),
        io_class: "IORegistryEntry".to_string(),
        subtitle: None,
        properties: Vec::new(),
        children: Vec::new(),
        total_descendants: 0,
    }
}

#[cfg(target_os = "macos")]
fn collect_usb_tree() -> DeviceNode {
    // 1. Walk the dedicated IOUSB plane (Root -> USB Host Controllers -> Hubs -> Connected Devices).
    let mut usb_root = collect_iokit_tree("IOUSB");
    usb_root.name = "USB Device Tree".to_string();

    // Re-decorate USB nodes with rich USB subtitles (Vendor, VID:PID, Speed, Location ID).
    decorate_usb_subtree(&mut usb_root);

    // 2. Enrich controllers with their USB ports and any IOUSBHostDevice nodes from IOService
    //    if a controller had no direct children in the IOUSB plane (e.g., showing physical root ports
    //    or USB devices attached via modern AppleUSBHostController hierarchy).
    let host_controllers = matching_service_entries("AppleUSBHostController");
    if !host_controllers.is_empty() {
        for ctrl in &host_controllers {
            let cid = entry_id(ctrl.raw());
            let mut path_visited = HashSet::new();
            let service_subtree = walk_entry(ctrl, "IOService", 0, &mut path_visited, true);

            if let Some(existing) = usb_root.children.iter_mut().find(|c| c.id == cid) {
                if existing.children.is_empty() && !service_subtree.children.is_empty() {
                    existing.children = service_subtree.children;
                    if existing.properties.is_empty() {
                        existing.properties = service_subtree.properties;
                    }
                    decorate_usb_subtree(existing);
                }
            } else {
                let mut node = service_subtree;
                decorate_usb_subtree(&mut node);
                usb_root.children.push(node);
            }
        }
    }

    usb_root.children.sort_by(|a, b| a.name.cmp(&b.name));
    usb_root.recompute_descendants();
    usb_root
}

#[cfg(not(target_os = "macos"))]
fn collect_usb_tree() -> DeviceNode {
    DeviceNode {
        id: 0,
        name: "USB Device Tree".to_string(),
        io_class: "IOUSB".to_string(),
        subtitle: None,
        properties: Vec::new(),
        children: Vec::new(),
        total_descendants: 0,
    }
}

#[cfg(target_os = "macos")]
fn walk_entry(
    obj: &IoObject,
    plane: &str,
    depth: usize,
    path_visited: &mut HashSet<u64>,
    usb_mode: bool,
) -> DeviceNode {
    let raw = obj.raw();
    let id = entry_id(raw);
    let name = entry_name(raw);
    let io_class = entry_class(raw);
    let properties = entry_properties(raw, MAX_PROPS_PER_NODE);

    let subtitle = if usb_mode {
        build_usb_subtitle(&properties)
    } else {
        build_device_subtitle(&properties)
    };

    let mut children = Vec::new();
    if depth < MAX_TREE_DEPTH && (id == 0 || path_visited.insert(id)) {
        for child in entry_children(raw, plane) {
            let child_node = walk_entry(&child, plane, depth + 1, path_visited, usb_mode);
            children.push(child_node);
        }
        if id != 0 {
            path_visited.remove(&id);
        }
    }

    DeviceNode {
        id,
        name,
        io_class,
        subtitle,
        properties,
        children,
        total_descendants: 0,
    }
}

fn decorate_usb_subtree(node: &mut DeviceNode) {
    if let Some(sub) = build_usb_subtitle(&node.properties) {
        node.subtitle = Some(sub);
    }
    // Prefer friendly USB Product Name when present while keeping the registry name visible in props.
    if let Some(prod) = find_prop(&node.properties, "USB Product Name")
        .or_else(|| find_prop(&node.properties, "kUSBProductString"))
    {
        if !prod.is_empty() && !node.name.contains(prod) {
            node.name = format!("{prod} ({})", node.name);
        }
    }
    for child in &mut node.children {
        decorate_usb_subtree(child);
    }
}

fn build_device_subtitle(props: &[(String, String)]) -> Option<String> {
    let mut parts = Vec::new();
    for key in ["model", "USB Product Name", "Product", "device_type", "compatible"] {
        if let Some(v) = find_prop(props, key) {
            let clean = v.split(',').next().unwrap_or(v).trim();
            if !clean.is_empty() && !parts.iter().any(|p: &String| p == clean) {
                parts.push(clean.to_string());
                if parts.len() >= 2 {
                    break;
                }
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

fn build_usb_subtitle(props: &[(String, String)]) -> Option<String> {
    let mut parts = Vec::new();

    if let Some(vendor) = find_prop(props, "USB Vendor Name")
        .or_else(|| find_prop(props, "kUSBVendorString"))
    {
        parts.push(vendor.to_string());
    }

    let vid = find_prop(props, "idVendor").and_then(|s| s.parse::<u64>().ok());
    let pid = find_prop(props, "idProduct").and_then(|s| s.parse::<u64>().ok());
    if let (Some(v), Some(p)) = (vid, pid) {
        parts.push(format!("VID:PID {v:04x}:{p:04x}"));
    }

    if let Some(speed) = find_prop(props, "Device Speed")
        .or_else(|| find_prop(props, "USBSpeed"))
        .and_then(|s| s.parse::<i64>().ok())
    {
        parts.push(format_usb_speed(speed).to_string());
    }

    if let Some(loc) = find_prop(props, "locationID").and_then(|s| s.parse::<u64>().ok()) {
        parts.push(format!("@0x{loc:08x}"));
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

fn find_prop<'a>(props: &'a [(String, String)], key: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Translates an IOKit USB speed enum integer into a human-readable link speed label.
pub fn format_usb_speed(code: i64) -> &'static str {
    match code {
        0 => "Low Speed (1.5 Mbps)",
        1 => "Full Speed (12 Mbps)",
        2 => "High Speed (480 Mbps)",
        3 => "SuperSpeed (5 Gbps)",
        4 => "SuperSpeed+ (10 Gbps)",
        5 => "SuperSpeed+ (20 Gbps)",
        _ => "USB",
    }
}

/// Formats a duration in seconds as a compact human-readable uptime string (e.g. `"2d 04h 12m"`).
pub fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m")
    } else if hours > 0 {
        format!("{hours}h {mins:02}m")
    } else {
        format!("{mins}m {}s", secs % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::TelemetryEngine;

    #[test]
    fn collects_system_details_device_tree_and_usb_tree() {
        let mut engine = TelemetryEngine::new(8);
        let live = engine.sample();
        let info = SystemInfoSnapshot::collect(&live);

        assert!(!info.details.model_identifier.is_empty());
        assert!(!info.details.chip.is_empty());
        assert!(!info.details.os_version.is_empty());
        assert!(info.details.page_size_bytes >= 4096);

        // System device tree (IOService) should contain a rich hierarchy of Apple Silicon nodes.
        assert!(info.system_devices.count_nodes() > 20);
        // Hardware device tree (IODeviceTree) should also be populated.
        assert!(info.hardware_device_tree.count_nodes() > 10);
        // USB tree should detect the host controllers on Apple Silicon.
        assert!(info.usb_devices.count_nodes() > 1);
    }

    #[test]
    fn uptime_and_usb_speed_formatting() {
        assert_eq!(format_uptime(90_061), "1d 01h 01m");
        assert_eq!(format_uptime(3_660), "1h 01m");
        assert_eq!(format_usb_speed(3), "SuperSpeed (5 Gbps)");
    }
}
