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

//! Privacy redaction helpers for safely sharing screenshots and diagnostics.
//!
//! Replaces sensitive machine and network identifiers — serial numbers,
//! hardware UUIDs, hostnames, IPv4/IPv6 addresses, default gateways, DNS
//! servers, MAC addresses, Wi-Fi SSIDs, local usernames, and home directory
//! paths — with deterministic RFC 5737 / RFC 3849 documentation placeholders
//! or `[REDACTED]` markers while preserving realistic telemetry metrics.

use super::SystemSnapshot;
use super::network::NetworkSnapshot;
use super::processes::{ProcessNode, ProcessSnapshot};
use super::sysinfo::{DeviceNode, SystemInfoSnapshot};

/// Redacts sensitive network identifiers in a live [`SystemSnapshot`].
pub fn redact_system_snapshot(snap: &mut SystemSnapshot) {
    redact_network_snapshot(&mut snap.network);
}

/// Redacts all sensitive wireless, IP, gateway, DNS, and MAC fields in a [`NetworkSnapshot`].
pub fn redact_network_snapshot(net: &mut NetworkSnapshot) {
    if net.wifi.ssid.is_some() || net.wifi.connected {
        net.wifi.ssid = Some("Wi-Fi-Network [REDACTED]".to_string());
    }
    if net.wifi.hardware_mac.is_some() {
        net.wifi.hardware_mac = Some("02:00:00:00:00:01".to_string());
    }
    if net.wifi.country_code.is_some() {
        net.wifi.country_code = Some("--".to_string());
    }

    if net.route_dns.default_gateway.is_some() {
        net.route_dns.default_gateway = Some("192.0.2.1".to_string());
    }
    if !net.route_dns.dns_servers.is_empty() {
        net.route_dns.dns_servers = vec!["192.0.2.53".to_string(), "198.51.100.53".to_string()];
    }
    if !net.route_dns.search_domains.is_empty() {
        net.route_dns.search_domains = vec!["example.local".to_string()];
    }

    for (idx, iface) in net.interfaces.iter_mut().enumerate() {
        if iface.mac_address.is_some() {
            iface.mac_address = Some(format!("02:00:00:00:00:{:02x}", (idx + 1) & 0xFF));
        }

        for (addr_idx, addr) in iface.ipv4_addrs.iter_mut().enumerate() {
            if addr.starts_with("127.") {
                continue;
            }
            let prefix = addr.split_once('/').map(|(_, p)| p).unwrap_or("24");
            let host = (10 + idx * 4 + addr_idx).min(250);
            *addr = format!("192.0.2.{host}/{prefix}");
        }

        for (addr_idx, addr) in iface.ipv6_addrs.iter_mut().enumerate() {
            if addr == "::1" {
                continue;
            }
            *addr = format!("2001:db8::{:x}:{:x}", idx + 1, addr_idx + 1);
        }
    }
}

/// Redacts serial numbers, hardware UUIDs, hostnames, and sensitive IOKit device/USB properties.
pub fn redact_sysinfo_snapshot(info: &mut SystemInfoSnapshot) {
    info.details.hostname = "mac-apple-silicon.local".to_string();
    info.details.serial_number = Some("[REDACTED]".to_string());
    info.details.hardware_uuid = Some("00000000-0000-0000-0000-000000000000".to_string());

    redact_device_node(&mut info.system_devices);
    redact_device_node(&mut info.hardware_device_tree);
    redact_device_node(&mut info.usb_devices);
}

fn redact_device_node(node: &mut DeviceNode) {
    for (k, v) in &mut node.properties {
        let kl = k.to_lowercase();
        let sensitive_key = kl.contains("serial")
            || kl.contains("uuid")
            || kl.contains("guid")
            || kl.contains("mac-address")
            || kl.contains("macaddress")
            || kl.contains("bd_addr")
            || kl.contains("bluetooth")
            || kl.contains("ethernet")
            || kl.contains("bssid")
            || kl.contains("ssid")
            || kl.contains("hostname")
            || kl.contains("ecid")
            || kl.contains("mlb");

        if sensitive_key || looks_like_sensitive_value(v) {
            *v = "[REDACTED]".to_string();
        }
    }

    if let Some(sub) = &mut node.subtitle {
        if looks_like_sensitive_value(sub) {
            *sub = "[REDACTED]".to_string();
        }
    }

    for child in &mut node.children {
        redact_device_node(child);
    }
}

/// Redacts non-system local usernames and `/Users/<name>/` home directory paths in a [`ProcessSnapshot`].
pub fn redact_process_snapshot(snap: &mut ProcessSnapshot) {
    for root in &mut snap.roots {
        redact_process_node(root);
    }
}

fn redact_process_node(node: &mut ProcessNode) {
    if node.info.user != "root" && !node.info.user.starts_with('_') {
        node.info.user = "user".to_string();
    }
    if let Some(path) = &mut node.info.exe_path {
        *path = redact_home_path(path);
    }
    for child in &mut node.children {
        redact_process_node(child);
    }
}

fn redact_home_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/Users/") {
        if let Some((_, tail)) = rest.split_once('/') {
            return format!("/Users/user/{tail}");
        }
        return "/Users/user".to_string();
    }
    path.to_string()
}

fn looks_like_sensitive_value(val: &str) -> bool {
    let trimmed = val.trim();
    // Standard 36-char UUID format (8-4-4-4-12 hex).
    if trimmed.len() == 36
        && trimmed.as_bytes()[8] == b'-'
        && trimmed.as_bytes()[13] == b'-'
        && trimmed.as_bytes()[18] == b'-'
        && trimmed.as_bytes()[23] == b'-'
    {
        return true;
    }
    // Colon-separated 6-byte MAC address.
    if trimmed.len() == 17 && trimmed.split(':').count() == 6 {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_home_paths_and_sensitive_patterns() {
        assert_eq!(
            redact_home_path("/Users/alice/Projects/app"),
            "/Users/user/Projects/app"
        );
        assert_eq!(redact_home_path("/usr/bin/env"), "/usr/bin/env");
        assert!(looks_like_sensitive_value(
            "12345678-1234-1234-1234-1234567890AB"
        ));
        assert!(looks_like_sensitive_value("aa:bb:cc:dd:ee:ff"));
        assert!(!looks_like_sensitive_value("Apple M5 Pro"));
    }
}
