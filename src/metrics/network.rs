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

//! Native macOS wireless (`CoreWLAN`) and BSD network interface (`getifaddrs`) telemetry.
//!
//! Queries `CWWiFiClient`/`CWInterface` through the Objective-C runtime inside an
//! autorelease pool to read live negotiated Wi-Fi PHY transmit rates (Mbps),
//! RSSI, noise floor, channel/band/width, PHY standard (up through Wi-Fi 7
//! `802.11be`), and security mode. Combines this with `libc::getifaddrs` byte
//! and packet counters for per-interface live transfer rates and cached routing
//! and DNS discovery.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CStr, CString};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_void};
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> *mut c_void;
    fn sel_registerName(name: *const c_char) -> *mut c_void;
    fn objc_msgSend();
    fn objc_autoreleasePoolPush() -> *mut c_void;
    fn objc_autoreleasePoolPop(pool: *mut c_void);
}

/// Wireless radio status, PHY link speed, and throughput metrics from `CoreWLAN` and `getifaddrs`.
#[derive(Clone, Debug, Default)]
pub struct WifiInfo {
    /// BSD interface name for the wireless adapter (typically `"en0"`).
    pub interface_name: String,
    /// Whether a `CWInterface` object was exposed by `CoreWLAN`.
    pub available: bool,
    /// Whether the Wi-Fi radio power is currently enabled.
    pub power_on: bool,
    /// Whether the interface is actively associated/connected.
    pub connected: bool,
    /// Associated network SSID, if permitted by macOS privacy controls.
    pub ssid: Option<String>,
    /// Regulatory country code reported by the Wi-Fi driver (e.g. `"US"`).
    pub country_code: Option<String>,
    /// Hardware Ethernet/Wi-Fi MAC address.
    pub hardware_mac: Option<String>,
    /// Active 802.11 PHY mode (e.g. `"802.11be (Wi-Fi 7)"`, `"802.11ax (Wi-Fi 6 / 6E)"`).
    pub phy_mode: String,
    /// Active Wi-Fi security mode (e.g. `"WPA3 Personal"`).
    pub security: String,
    /// Active Wi-Fi channel number.
    pub channel_number: i64,
    /// Active Wi-Fi frequency band (`"2.4 GHz"`, `"5 GHz"`, `"6 GHz"`).
    pub channel_band: String,
    /// Active channel width (`"20 MHz"` through `"320 MHz"`).
    pub channel_width: String,
    /// Received Signal Strength Indicator in dBm.
    pub rssi_dbm: i64,
    /// Measured RF noise floor in dBm.
    pub noise_dbm: i64,
    /// Signal-to-noise ratio (`rssi_dbm - noise_dbm`) in dB.
    pub snr_db: i64,
    /// Live negotiated wireless PHY transmit rate in Mbps (`CWInterface.transmitRate`).
    pub transmit_rate_mbps: f64,
    /// Live wireless interface download throughput in Mbps.
    pub rx_mbps: f64,
    /// Live wireless interface upload throughput in Mbps.
    pub tx_mbps: f64,
}

impl WifiInfo {
    /// Converts RSSI in dBm (`-95..-30`) to a `0..100` signal quality percentage.
    pub fn signal_quality_pct(&self) -> f32 {
        if !self.connected || self.rssi_dbm == 0 {
            return 0.0;
        }
        (((self.rssi_dbm as f32) + 95.0) / 55.0 * 100.0).clamp(0.0, 100.0)
    }

    /// Returns a qualitative signal rating (`"Excellent"`, `"Good"`, `"Fair"`, `"Weak"`, or `"Disconnected"`).
    pub fn signal_rating(&self) -> &'static str {
        if !self.connected || self.rssi_dbm == 0 {
            return "Disconnected";
        }
        match self.rssi_dbm {
            r if r >= -55 => "Excellent",
            r if r >= -67 => "Good",
            r if r >= -75 => "Fair",
            _ => "Weak",
        }
    }
}

/// Single time-series sample of wireless PHY link speed and live transfer rates in Mbps.
#[derive(Clone, Copy, Debug, Default)]
pub struct WirelessSpeedPoint {
    /// Negotiated PHY link speed in Mbps.
    pub link_speed_mbps: f32,
    /// Live Wi-Fi download throughput in Mbps.
    pub rx_mbps: f32,
    /// Live Wi-Fi upload throughput in Mbps.
    pub tx_mbps: f32,
}

/// Addressing, link state, live rate, and cumulative traffic counters for a single BSD interface.
#[derive(Clone, Debug, Default)]
pub struct NetworkInterfaceInfo {
    /// BSD interface name (e.g. `"en0"`, `"utun0"`, `"lo0"`).
    pub name: String,
    /// Human-readable classification (e.g. `"Wi-Fi"`, `"Ethernet / Thunderbolt"`, `"VPN / Tunnel"`).
    pub kind: String,
    /// Whether `IFF_UP` is set.
    pub is_up: bool,
    /// Whether `IFF_RUNNING` is set.
    pub is_running: bool,
    /// Whether this interface matches the system's Wi-Fi interface.
    pub is_wireless: bool,
    /// Whether `IFF_LOOPBACK` is set.
    pub is_loopback: bool,
    /// Hardware MAC address extracted from `AF_LINK` `sockaddr_dl`, if present.
    pub mac_address: Option<String>,
    /// Assigned IPv4 addresses with CIDR prefix lengths.
    pub ipv4_addrs: Vec<String>,
    /// Assigned IPv6 addresses.
    pub ipv6_addrs: Vec<String>,
    /// Interface Maximum Transmission Unit in bytes.
    pub mtu: u32,
    /// Nominal interface baud rate reported by `if_data.ifi_baudrate`.
    pub baudrate_bps: u64,
    /// Cumulative received bytes since boot.
    pub rx_bytes_total: u64,
    /// Cumulative transmitted bytes since boot.
    pub tx_bytes_total: u64,
    /// Cumulative received packet count.
    pub rx_packets: u64,
    /// Cumulative transmitted packet count.
    pub tx_packets: u64,
    /// Cumulative receive error count.
    pub rx_errors: u64,
    /// Cumulative transmit error count.
    pub tx_errors: u64,
    /// Live download rate in bytes per second.
    pub rx_bytes_per_sec: f64,
    /// Live upload rate in bytes per second.
    pub tx_bytes_per_sec: f64,
}

/// Cached default routing gateway and DNS resolver configuration.
#[derive(Clone, Debug, Default)]
pub struct RouteDnsInfo {
    /// Default IPv4 gateway address.
    pub default_gateway: Option<String>,
    /// Primary outbound interface name for the default route.
    pub primary_interface: Option<String>,
    /// Configured DNS nameserver IP addresses.
    pub dns_servers: Vec<String>,
    /// Configured DNS search domains.
    pub search_domains: Vec<String>,
}

/// Point-in-time snapshot of wireless telemetry, interfaces, live rates, and routing/DNS info.
#[derive(Clone, Debug)]
pub struct NetworkSnapshot {
    /// Current Wi-Fi adapter state and radio metrics.
    pub wifi: WifiInfo,
    /// Rolling time-series history of wireless link speed and Rx/Tx Mbps.
    pub wifi_history: VecDeque<WirelessSpeedPoint>,
    /// Session peak negotiated wireless link speed in Mbps.
    pub peak_link_speed_mbps: f64,
    /// Session peak live wireless download speed in Mbps.
    pub peak_wifi_rx_mbps: f64,
    /// Session peak live wireless upload speed in Mbps.
    pub peak_wifi_tx_mbps: f64,
    /// Aggregate live download bytes/sec across all active non-loopback interfaces.
    pub total_rx_bytes_per_sec: f64,
    /// Aggregate live upload bytes/sec across all active non-loopback interfaces.
    pub total_tx_bytes_per_sec: f64,
    /// Enumerated BSD network interfaces sorted with Wi-Fi and active interfaces first.
    pub interfaces: Vec<NetworkInterfaceInfo>,
    /// Cached default gateway and DNS server details.
    pub route_dns: RouteDnsInfo,
}

#[derive(Clone, Copy, Default)]
struct PrevIfCounters {
    rx_bytes: u64,
    tx_bytes: u64,
}

/// Stateful collector for CoreWLAN Wi-Fi metrics, per-interface BSD byte deltas, and routing/DNS.
pub struct NetworkCollector {
    prev_counters: HashMap<String, PrevIfCounters>,
    prev_time: Instant,
    wifi_history: VecDeque<WirelessSpeedPoint>,
    max_history: usize,
    peak_link_speed_mbps: f64,
    peak_wifi_rx_mbps: f64,
    peak_wifi_tx_mbps: f64,
    cached_route_dns: RouteDnsInfo,
    last_route_dns_refresh: Option<Instant>,
}

impl NetworkCollector {
    pub fn new(max_history: usize) -> Self {
        let initial_ifs = query_interfaces();
        let mut prev_counters = HashMap::new();
        for iface in &initial_ifs {
            prev_counters.insert(
                iface.name.clone(),
                PrevIfCounters {
                    rx_bytes: iface.rx_bytes_total,
                    tx_bytes: iface.tx_bytes_total,
                },
            );
        }

        Self {
            prev_counters,
            prev_time: Instant::now(),
            wifi_history: VecDeque::with_capacity(max_history),
            max_history,
            peak_link_speed_mbps: 0.0,
            peak_wifi_rx_mbps: 0.0,
            peak_wifi_tx_mbps: 0.0,
            cached_route_dns: RouteDnsInfo::default(),
            last_route_dns_refresh: None,
        }
    }

    pub fn sample(&mut self) -> NetworkSnapshot {
        let now = Instant::now();
        let dt = now.duration_since(self.prev_time).as_secs_f64();

        let mut wifi = query_corewlan_wifi();
        let mut interfaces = query_interfaces();

        // Refresh gateway & DNS every 15 seconds (avoid spawning CLI every tick).
        let should_refresh_route = match self.last_route_dns_refresh {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_secs(15),
        };
        if should_refresh_route {
            self.cached_route_dns = query_route_and_dns();
            self.last_route_dns_refresh = Some(now);
        }

        let mut total_rx_bps = 0.0f64;
        let mut total_tx_bps = 0.0f64;

        for iface in &mut interfaces {
            if !wifi.interface_name.is_empty() && iface.name == wifi.interface_name {
                iface.is_wireless = true;
                iface.kind = "Wi-Fi".to_string();
            }

            if dt > 0.05 {
                if let Some(prev) = self.prev_counters.get(&iface.name) {
                    let drx = iface.rx_bytes_total.saturating_sub(prev.rx_bytes) as f64;
                    let dtx = iface.tx_bytes_total.saturating_sub(prev.tx_bytes) as f64;
                    iface.rx_bytes_per_sec = drx / dt;
                    iface.tx_bytes_per_sec = dtx / dt;
                }
            }

            self.prev_counters.insert(
                iface.name.clone(),
                PrevIfCounters {
                    rx_bytes: iface.rx_bytes_total,
                    tx_bytes: iface.tx_bytes_total,
                },
            );

            if !iface.is_loopback && iface.is_up && iface.is_running {
                total_rx_bps += iface.rx_bytes_per_sec;
                total_tx_bps += iface.tx_bytes_per_sec;
            }

            if iface.is_wireless {
                wifi.rx_mbps = (iface.rx_bytes_per_sec * 8.0) / 1_000_000.0;
                wifi.tx_mbps = (iface.tx_bytes_per_sec * 8.0) / 1_000_000.0;
                if wifi.hardware_mac.is_none() {
                    wifi.hardware_mac = iface.mac_address.clone();
                }
                // Fallback if CoreWLAN transmitRate is restricted in a sandboxed environment:
                // still mark en0 active if it has an IPv4/IPv6 address and is running.
                if !wifi.connected && iface.is_up && iface.is_running && !iface.ipv4_addrs.is_empty()
                {
                    wifi.connected = true;
                }
            }
        }

        self.prev_time = now;

        if wifi.transmit_rate_mbps > self.peak_link_speed_mbps {
            self.peak_link_speed_mbps = wifi.transmit_rate_mbps;
        }
        if wifi.rx_mbps > self.peak_wifi_rx_mbps {
            self.peak_wifi_rx_mbps = wifi.rx_mbps;
        }
        if wifi.tx_mbps > self.peak_wifi_tx_mbps {
            self.peak_wifi_tx_mbps = wifi.tx_mbps;
        }

        if self.wifi_history.len() >= self.max_history {
            self.wifi_history.pop_front();
        }
        self.wifi_history.push_back(WirelessSpeedPoint {
            link_speed_mbps: wifi.transmit_rate_mbps as f32,
            rx_mbps: wifi.rx_mbps as f32,
            tx_mbps: wifi.tx_mbps as f32,
        });

        // Sort interfaces cleanly: Wi-Fi first, then active interfaces with IPs, then others.
        interfaces.sort_by(|a, b| {
            let score = |i: &NetworkInterfaceInfo| -> u8 {
                if i.is_wireless {
                    0
                } else if i.is_up && i.is_running && !i.is_loopback && !i.ipv4_addrs.is_empty() {
                    1
                } else if i.is_up && i.is_running && !i.is_loopback && !i.ipv6_addrs.is_empty() {
                    2
                } else if i.is_loopback {
                    4
                } else if i.is_up && i.is_running {
                    3
                } else {
                    5
                }
            };
            score(a).cmp(&score(b)).then_with(|| a.name.cmp(&b.name))
        });

        NetworkSnapshot {
            wifi,
            wifi_history: self.wifi_history.clone(),
            peak_link_speed_mbps: self.peak_link_speed_mbps,
            peak_wifi_rx_mbps: self.peak_wifi_rx_mbps,
            peak_wifi_tx_mbps: self.peak_wifi_tx_mbps,
            total_rx_bytes_per_sec: total_rx_bps,
            total_tx_bytes_per_sec: total_tx_bps,
            interfaces,
            route_dns: self.cached_route_dns.clone(),
        }
    }
}

#[cfg(target_os = "macos")]
unsafe fn msg_send_ptr(obj: *mut c_void, sel_name: &str) -> *mut c_void {
    if obj.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(c_sel) = CString::new(sel_name) else {
        return std::ptr::null_mut();
    };
    let sel = unsafe { sel_registerName(c_sel.as_ptr()) };
    let func: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { func(obj, sel) }
}

#[cfg(target_os = "macos")]
unsafe fn msg_send_bool(obj: *mut c_void, sel_name: &str) -> bool {
    if obj.is_null() {
        return false;
    }
    let Ok(c_sel) = CString::new(sel_name) else {
        return false;
    };
    let sel = unsafe { sel_registerName(c_sel.as_ptr()) };
    let func: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8 =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { func(obj, sel) != 0 }
}

#[cfg(target_os = "macos")]
unsafe fn msg_send_isize(obj: *mut c_void, sel_name: &str) -> isize {
    if obj.is_null() {
        return 0;
    }
    let Ok(c_sel) = CString::new(sel_name) else {
        return 0;
    };
    let sel = unsafe { sel_registerName(c_sel.as_ptr()) };
    let func: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { func(obj, sel) }
}

#[cfg(target_os = "macos")]
unsafe fn msg_send_f64(obj: *mut c_void, sel_name: &str) -> f64 {
    if obj.is_null() {
        return 0.0;
    }
    let Ok(c_sel) = CString::new(sel_name) else {
        return 0.0;
    };
    let sel = unsafe { sel_registerName(c_sel.as_ptr()) };
    let func: unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64 =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    unsafe { func(obj, sel) }
}

#[cfg(target_os = "macos")]
unsafe fn nsstring_to_rust(ns_str: *mut c_void) -> Option<String> {
    if ns_str.is_null() {
        return None;
    }
    let Ok(c_sel) = CString::new("UTF8String") else {
        return None;
    };
    let sel = unsafe { sel_registerName(c_sel.as_ptr()) };
    let func: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *const c_char =
        unsafe { std::mem::transmute(objc_msgSend as *const ()) };
    let cptr = unsafe { func(ns_str, sel) };
    if cptr.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(cptr).to_string_lossy().into_owned() };
    if s.is_empty() { None } else { Some(s) }
}

#[cfg(target_os = "macos")]
fn query_corewlan_wifi() -> WifiInfo {
    let mut info = WifiInfo {
        interface_name: "en0".to_string(),
        phy_mode: "None".to_string(),
        security: "Unknown".to_string(),
        channel_band: "—".to_string(),
        channel_width: "—".to_string(),
        ..Default::default()
    };

    unsafe {
        let pool = objc_autoreleasePoolPush();
        let cls_name = CString::new("CWWiFiClient").unwrap();
        let cls = objc_getClass(cls_name.as_ptr());
        if !cls.is_null() {
            let client = msg_send_ptr(cls, "sharedWiFiClient");
            let iface = msg_send_ptr(client, "interface");
            if !iface.is_null() {
                info.available = true;
                if let Some(name) = nsstring_to_rust(msg_send_ptr(iface, "interfaceName")) {
                    info.interface_name = name;
                }
                info.power_on = msg_send_bool(iface, "powerOn");
                let service_active = msg_send_bool(iface, "serviceActive");
                info.transmit_rate_mbps = msg_send_f64(iface, "transmitRate").max(0.0);
                info.rssi_dbm = msg_send_isize(iface, "rssiValue") as i64;
                info.noise_dbm = msg_send_isize(iface, "noiseMeasurement") as i64;
                if info.rssi_dbm != 0 && info.noise_dbm != 0 {
                    info.snr_db = info.rssi_dbm - info.noise_dbm;
                }
                let phy_code = msg_send_isize(iface, "activePHYMode") as i64;
                info.phy_mode = format_phy_mode(phy_code).to_string();

                let sec_code = msg_send_isize(iface, "security") as i64;
                info.security = format_cw_security(sec_code).to_string();

                info.ssid = nsstring_to_rust(msg_send_ptr(iface, "ssid"));
                info.country_code = nsstring_to_rust(msg_send_ptr(iface, "countryCode"));
                info.hardware_mac = nsstring_to_rust(msg_send_ptr(iface, "hardwareAddress"));

                let chan = msg_send_ptr(iface, "wlanChannel");
                if !chan.is_null() {
                    info.channel_number = msg_send_isize(chan, "channelNumber") as i64;
                    let band = msg_send_isize(chan, "channelBand") as i64;
                    let width = msg_send_isize(chan, "channelWidth") as i64;
                    info.channel_band = format_channel_band(band).to_string();
                    info.channel_width = format_channel_width(width).to_string();
                }

                info.connected = info.power_on
                    && (service_active || info.transmit_rate_mbps > 0.0 || info.rssi_dbm != 0);
            }
        }
        objc_autoreleasePoolPop(pool);
    }

    info
}

#[cfg(not(target_os = "macos"))]
fn query_corewlan_wifi() -> WifiInfo {
    WifiInfo::default()
}

/// Translates a `CoreWLAN` `CWPHYMode` integer code into a readable 802.11 / Wi-Fi standard label.
pub fn format_phy_mode(code: i64) -> &'static str {
    match code {
        1 => "802.11a",
        2 => "802.11b",
        3 => "802.11g",
        4 => "802.11n (Wi-Fi 4)",
        5 => "802.11ac (Wi-Fi 5)",
        6 => "802.11ax (Wi-Fi 6 / 6E)",
        7 => "802.11be (Wi-Fi 7)",
        _ => "None",
    }
}

/// Translates a `CoreWLAN` `CWChannelBand` integer code into a frequency band label.
pub fn format_channel_band(code: i64) -> &'static str {
    match code {
        1 => "2.4 GHz",
        2 => "5 GHz",
        3 => "6 GHz",
        _ => "—",
    }
}

/// Translates a `CoreWLAN` `CWChannelWidth` integer code into a channel width label.
pub fn format_channel_width(code: i64) -> &'static str {
    match code {
        1 => "20 MHz",
        2 => "40 MHz",
        3 => "80 MHz",
        4 => "160 MHz",
        5 => "320 MHz",
        _ => "—",
    }
}

/// Translates a `CoreWLAN` `CWSecurity` integer code into a Wi-Fi security label.
pub fn format_cw_security(code: i64) -> &'static str {
    match code {
        0 => "Open (None)",
        1 => "WEP",
        2 => "WPA Personal",
        3 => "WPA Personal Mixed",
        4 => "WPA2 Personal",
        5 => "Personal",
        6 => "Dynamic WEP",
        7 => "WPA Enterprise",
        8 => "WPA Enterprise Mixed",
        9 => "WPA2 Enterprise",
        10 => "Enterprise",
        11 => "WPA3 Personal",
        12 => "WPA3 Enterprise",
        13 => "WPA3 Transition",
        14 => "OWE",
        15 => "OWE Transition",
        _ => "Unknown",
    }
}

/// Formats a network speed given in Mbps into `Gbps`, `Mbps`, or `Kbps`.
pub fn format_mbps(mbps: f64) -> String {
    if mbps >= 1000.0 {
        format!("{:.2} Gbps", mbps / 1000.0)
    } else if mbps >= 10.0 {
        format!("{:.0} Mbps", mbps)
    } else if mbps >= 0.1 {
        format!("{:.2} Mbps", mbps)
    } else if mbps > 0.0005 {
        format!("{:.0} Kbps", mbps * 1000.0)
    } else {
        "0 Mbps".to_string()
    }
}

#[cfg(target_os = "macos")]
fn query_interfaces() -> Vec<NetworkInterfaceInfo> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
        return Vec::new();
    }

    let mut map: HashMap<String, NetworkInterfaceInfo> = HashMap::new();
    let mut cur = ifap;

    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() {
            let name = unsafe { CStr::from_ptr(ifa.ifa_name).to_string_lossy().into_owned() };
            let flags = ifa.ifa_flags as i32;
            let is_up = (flags & libc::IFF_UP) != 0;
            let is_running = (flags & libc::IFF_RUNNING) != 0;
            let is_loopback = (flags & libc::IFF_LOOPBACK) != 0;

            let entry = map.entry(name.clone()).or_insert_with(|| NetworkInterfaceInfo {
                name: name.clone(),
                kind: classify_interface_kind(&name, is_loopback),
                is_up,
                is_running,
                is_wireless: false,
                is_loopback,
                ..Default::default()
            });

            entry.is_up |= is_up;
            entry.is_running |= is_running;

            if !ifa.ifa_addr.is_null() {
                let sa = unsafe { &*ifa.ifa_addr };
                match sa.sa_family as i32 {
                    libc::AF_INET => {
                        let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        let formatted = if !ifa.ifa_netmask.is_null() {
                            let mask_sin =
                                unsafe { &*(ifa.ifa_netmask as *const libc::sockaddr_in) };
                            let prefix = u32::from_be(mask_sin.sin_addr.s_addr).count_ones();
                            format!("{ip}/{prefix}")
                        } else {
                            ip.to_string()
                        };
                        if !entry.ipv4_addrs.contains(&formatted) {
                            entry.ipv4_addrs.push(formatted);
                        }
                    }
                    libc::AF_INET6 => {
                        let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                        let ip6 = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        let s = ip6.to_string();
                        if !entry.ipv6_addrs.contains(&s) {
                            entry.ipv6_addrs.push(s);
                        }
                    }
                    libc::AF_LINK => {
                        let sdl = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_dl) };
                        let alen = sdl.sdl_alen as usize;
                        let nlen = sdl.sdl_nlen as usize;
                        if alen == 6 {
                            let base = sdl.sdl_data.as_ptr() as *const u8;
                            let mac_bytes =
                                unsafe { std::slice::from_raw_parts(base.add(nlen), 6) };
                            if mac_bytes.iter().any(|&b| b != 0) {
                                entry.mac_address = Some(format!(
                                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                                    mac_bytes[0],
                                    mac_bytes[1],
                                    mac_bytes[2],
                                    mac_bytes[3],
                                    mac_bytes[4],
                                    mac_bytes[5]
                                ));
                            }
                        }
                        if !ifa.ifa_data.is_null() {
                            let data = unsafe { &*(ifa.ifa_data as *const libc::if_data) };
                            entry.mtu = data.ifi_mtu;
                            entry.baudrate_bps = data.ifi_baudrate as u64;
                            entry.rx_bytes_total = data.ifi_ibytes as u64;
                            entry.tx_bytes_total = data.ifi_obytes as u64;
                            entry.rx_packets = data.ifi_ipackets as u64;
                            entry.tx_packets = data.ifi_opackets as u64;
                            entry.rx_errors = data.ifi_ierrors as u64;
                            entry.tx_errors = data.ifi_oerrors as u64;
                        }
                    }
                    _ => {}
                }
            }
        }
        cur = ifa.ifa_next;
    }

    unsafe { libc::freeifaddrs(ifap) };
    map.into_values().collect()
}

#[cfg(not(target_os = "macos"))]
fn query_interfaces() -> Vec<NetworkInterfaceInfo> {
    Vec::new()
}

fn classify_interface_kind(name: &str, is_loopback: bool) -> String {
    if is_loopback || name.starts_with("lo") {
        "Loopback".to_string()
    } else if name == "en0" {
        "Wi-Fi / Primary".to_string()
    } else if name.starts_with("en") {
        "Ethernet / Thunderbolt".to_string()
    } else if name.starts_with("bridge") {
        "Bridge".to_string()
    } else if name.starts_with("utun") || name.starts_with("ipsec") || name.starts_with("ppp") {
        "VPN / Tunnel".to_string()
    } else if name.starts_with("awdl") || name.starts_with("llw") {
        "Apple Wireless Direct".to_string()
    } else if name.starts_with("anpi") || name.starts_with("ap") {
        "Internal Link".to_string()
    } else {
        "Network Interface".to_string()
    }
}

fn query_route_and_dns() -> RouteDnsInfo {
    let mut info = RouteDnsInfo::default();

    // Default gateway & primary interface via `route -n get default`.
    if let Ok(out) = Command::new("route").args(["-n", "get", "default"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim();
                if let Some(gw) = t.strip_prefix("gateway:") {
                    let s = gw.trim();
                    if !s.is_empty() {
                        info.default_gateway = Some(s.to_string());
                    }
                } else if let Some(iface) = t.strip_prefix("interface:") {
                    let s = iface.trim();
                    if !s.is_empty() {
                        info.primary_interface = Some(s.to_string());
                    }
                }
            }
        }
    }

    // DNS servers via `scutil --dns` (fallback `/etc/resolv.conf`).
    if let Ok(out) = Command::new("scutil").arg("--dns").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("nameserver[") {
                    if let Some((_, val)) = rest.split_once(':') {
                        let s = val.trim().to_string();
                        if !s.is_empty() && !info.dns_servers.contains(&s) {
                            info.dns_servers.push(s);
                        }
                    }
                } else if let Some(rest) = t.strip_prefix("search domain[") {
                    if let Some((_, val)) = rest.split_once(':') {
                        let s = val.trim().to_string();
                        if !s.is_empty() && !info.search_domains.contains(&s) {
                            info.search_domains.push(s);
                        }
                    }
                }
            }
        }
    }

    if info.dns_servers.is_empty() {
        if let Ok(contents) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in contents.lines() {
                let t = line.trim();
                if let Some(ns) = t.strip_prefix("nameserver ") {
                    let s = ns.trim().to_string();
                    if !s.is_empty() && !info.dns_servers.contains(&s) {
                        info.dns_servers.push(s);
                    }
                } else if let Some(dom) = t.strip_prefix("search ") {
                    for part in dom.split_whitespace() {
                        let s = part.to_string();
                        if !info.search_domains.contains(&s) {
                            info.search_domains.push(s);
                        }
                    }
                }
            }
        }
    }

    info
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_collector_reads_interfaces_and_wifi_safely() {
        let mut collector = NetworkCollector::new(16);
        let snap = collector.sample();

        assert!(!snap.interfaces.is_empty());
        assert!(snap.interfaces.iter().any(|i| i.name == "en0" || i.is_loopback));
        assert!(snap.wifi.transmit_rate_mbps >= 0.0);
        assert_eq!(snap.wifi_history.len(), 1);
    }

    #[test]
    fn wireless_formatters() {
        assert_eq!(format_phy_mode(7), "802.11be (Wi-Fi 7)");
        assert_eq!(format_channel_band(3), "6 GHz");
        assert_eq!(format_channel_width(4), "160 MHz");
        assert_eq!(format_mbps(2400.0), "2.40 Gbps");
        assert_eq!(format_mbps(866.0), "866 Mbps");
    }
}
