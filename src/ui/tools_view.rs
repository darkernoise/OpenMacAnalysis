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

//! Tools tab UI providing native macOS Ping, DNS Query, Route Display
//! (kernel routing table + Traceroute), Whois, and Network Speed Test
//! (`networkQuality`) with non-blocking streaming output and live graphs.

use std::path::PathBuf;
use std::sync::mpsc::Receiver;

use egui::{CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2};

use crate::metrics::tools::{
    DnsSummary, PingStats, RouteEntry, RunningToolJob, SpeedServerProbeResult,
    SpeedTestHistoryEntry, SpeedTestResult, SpeedTestServer, SpeedTestServerKind, ToolEvent,
    WhoisHighlights, append_speed_test_history, current_local_datetime, default_speed_history_path,
    format_mb_per_sec, format_mbytes_per_sec, load_speed_test_history, parse_dig_output,
    parse_network_quality_output, parse_whois_highlights, query_routing_table,
    spawn_speed_server_discovery, spawn_speed_server_probe, validate_host_input,
};

use super::theme::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_ORANGE, ACCENT_RED,
    ACCENT_VIOLET, CARD_BORDER, HEADER_BG, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG,
    card_frame, with_alpha,
};
use super::widgets::{GraphSeries, draw_pill, draw_time_series_graph};

/// Active utility selected inside the Tools tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveTool {
    /// ICMP echo latency probe with live RTT chart.
    Ping,
    /// DNS record query via `dig`.
    Dns,
    /// macOS kernel routing table (`netstat -rn`) and live Traceroute.
    Route,
    /// Domain and IP WHOIS lookup.
    Whois,
    /// Native macOS `networkQuality` bandwidth and responsiveness test.
    SpeedTest,
}

impl ActiveTool {
    /// Returns the human-readable sub-tool selector button label.
    ///
    /// # Parameters
    /// - `self`: Sub-tool variant.
    ///
    /// # Returns
    /// Static display label for the tool selector bar.
    fn label(self) -> &'static str {
        match self {
            ActiveTool::Ping => "Ping",
            ActiveTool::Dns => "DNS Query",
            ActiveTool::Route => "Route Display",
            ActiveTool::Whois => "Whois",
            ActiveTool::SpeedTest => "Speed Test",
        }
    }
}

/// Preset ICMP echo request count modes passed to `/sbin/ping`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PingCount {
    /// Send exactly `4` ICMP echo requests.
    Four,
    /// Send exactly `10` ICMP echo requests.
    Ten,
    /// Send exactly `20` ICMP echo requests.
    Twenty,
    /// Stream ICMP echo requests continuously until cancelled by the user.
    Continuous,
}

impl PingCount {
    /// Returns the compact button label for this ping count preset.
    ///
    /// # Parameters
    /// - `self`: Ping count preset.
    ///
    /// # Returns
    /// Static display string (`"4"`, `"10"`, `"20"`, or `"Continuous"`).
    fn label(self) -> &'static str {
        match self {
            PingCount::Four => "4",
            PingCount::Ten => "10",
            PingCount::Twenty => "20",
            PingCount::Continuous => "Continuous",
        }
    }

    /// Returns the numeric `-c` CLI argument value for `/sbin/ping`, or `None` for continuous mode.
    ///
    /// # Parameters
    /// - `self`: Ping count preset.
    ///
    /// # Returns
    /// `Some(count_str)` for bounded runs, or `None` when pinging continuously.
    fn count_arg(self) -> Option<&'static str> {
        match self {
            PingCount::Four => Some("4"),
            PingCount::Ten => Some("10"),
            PingCount::Twenty => Some("20"),
            PingCount::Continuous => None,
        }
    }
}

/// Active sub-view inside the Route Display utility.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteSubMode {
    /// Interactive filterable snapshot of the macOS kernel routing table (`netstat -rn`).
    Table,
    /// Live streaming network hop probe via `/usr/sbin/traceroute`.
    Traceroute,
}

/// Address-family filter applied to the kernel routing table view.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteFamilyFilter {
    /// Display both IPv4 and IPv6 routes.
    All,
    /// Display only IPv4 routes.
    Ipv4,
    /// Display only IPv6 routes.
    Ipv6,
}

/// Persistent interactive state for every utility inside the Tools tab.
pub struct ToolsViewState {
    /// Currently selected sub-tool.
    pub active_tool: ActiveTool,

    // Ping state
    /// Target hostname or IP address input for `/sbin/ping`.
    ping_host: String,
    /// Selected echo count preset (`4`, `10`, `20`, or `Continuous`).
    ping_count: PingCount,
    /// Active background `/sbin/ping` job handle while running.
    ping_job: Option<RunningToolJob>,
    /// Accumulated stdout/stderr lines from the latest ping run.
    ping_lines: Vec<String>,
    /// Parsed live packet loss, min/avg/max RTT (ms), jitter (ms), and RTT series.
    ping_stats: PingStats,
    /// Validation or non-zero exit error message displayed below the ping controls.
    ping_error: Option<String>,

    // DNS state
    /// Target domain name or IP (for `PTR` lookups) passed to `/usr/bin/dig`.
    dns_domain: String,
    /// Selected DNS record type string (e.g., `"A"`, `"AAAA"`, `"MX"`, `"PTR"`).
    dns_type: String,
    /// Optional custom DNS resolver IP/hostname (`@server`); empty uses system default.
    dns_server: String,
    /// Active background `/usr/bin/dig` job handle while running.
    dns_job: Option<RunningToolJob>,
    /// Accumulated stdout/stderr lines from the latest `dig` run.
    dns_lines: Vec<String>,
    /// Structured summary parsed from `dig` output (status, query time in ms, answers).
    dns_summary: DnsSummary,
    /// Validation or non-zero exit error message for the DNS query tool.
    dns_error: Option<String>,

    // Route & Traceroute state
    /// Active sub-mode inside Route Display (`Table` vs `Traceroute`).
    route_mode: RouteSubMode,
    /// Address family filter (`All`, `Ipv4`, `Ipv6`) applied to `routes`.
    route_family: RouteFamilyFilter,
    /// Case-insensitive substring filter applied across destination, gateway, flags, and netif.
    route_filter: String,
    /// Cached kernel routing table entries loaded from `netstat -rn`.
    routes: Vec<RouteEntry>,
    /// `true` once the kernel routing table has been queried at least once.
    routes_loaded: bool,
    /// Error message recorded if querying the kernel routing table failed.
    routes_error: Option<String>,
    /// Target hostname or IP address input for `/usr/sbin/traceroute`.
    trace_host: String,
    /// When `false`, passes `-n` to skip reverse DNS lookup for faster hop display.
    trace_resolve: bool,
    /// Maximum TTL hop limit passed via `-m` (`15`, `20`, or `30` hops).
    trace_max_hops: u32,
    /// Active background `/usr/sbin/traceroute` job handle while running.
    trace_job: Option<RunningToolJob>,
    /// Accumulated stdout/stderr lines from the latest traceroute run.
    trace_lines: Vec<String>,
    /// Validation or non-zero exit error message for traceroute.
    trace_error: Option<String>,

    // Whois state
    /// Target domain name or IP address passed to `/usr/bin/whois`.
    whois_query: String,
    /// Case-insensitive substring filter applied to the raw WHOIS console lines.
    whois_filter: String,
    /// Active background `/usr/bin/whois` job handle while running.
    whois_job: Option<RunningToolJob>,
    /// Accumulated stdout/stderr lines from the latest WHOIS lookup.
    whois_lines: Vec<String>,
    /// Extracted registration metadata highlights parsed upon WHOIS completion.
    whois_highlights: WhoisHighlights,
    /// Validation or non-zero exit error message for WHOIS.
    whois_error: Option<String>,

    // Speed Test state
    /// When `true`, passes `-s` to `/usr/bin/networkQuality` for sequential DL/UL testing.
    speed_sequential: bool,
    /// Optional BSD interface name passed via `-I` (empty selects system default route).
    speed_interface: String,
    /// Active background `/usr/bin/networkQuality` job handle while running.
    speed_job: Option<RunningToolJob>,
    /// Accumulated stdout/stderr lines from the latest speed test run.
    speed_lines: Vec<String>,
    /// Incrementally parsed download/upload capacity (Mbps), responsiveness (RPM), and latency (ms).
    speed_result: SpeedTestResult,
    /// Validation or non-zero exit error message for the speed test.
    speed_error: Option<String>,
    /// Filesystem path to the persistent CSV history file (`speed_test_history.csv`).
    speed_history_path: PathBuf,
    /// Chronological historical speed test entries loaded from and appended to CSV.
    speed_history: Vec<SpeedTestHistoryEntry>,
    /// Tracks whether the CSV history has been loaded from disk at least once.
    speed_history_loaded: bool,
    /// Optional non-fatal CSV persistence warning or error message.
    speed_history_error: Option<String>,
    /// Available speed-test server locations (Apple Auto plus detected nearby HTTPS servers).
    speed_servers: Vec<SpeedTestServer>,
    /// Index into `speed_servers` for the user's selected test server location.
    speed_selected_server_idx: usize,
    /// `true` once automatic nearby speed-test server discovery has been initiated.
    speed_servers_loaded: bool,
    /// Channel receiver for an in-flight background nearby server discovery thread.
    speed_servers_rx: Option<Receiver<Result<Vec<SpeedTestServer>, String>>>,
    /// Optional non-fatal notice if nearby server discovery fell back to Apple Auto.
    speed_servers_error: Option<String>,
    /// Channel receiver for a lightweight live probe of the selected server's latency and IP.
    speed_probe_rx: Option<Receiver<SpeedServerProbeResult>>,
    /// Temporary `networkQuality -C` JSON config file created for the active custom server test.
    speed_active_config_path: Option<PathBuf>,
}

impl Default for ToolsViewState {
    /// Creates a [`ToolsViewState`] initialized with safe default targets (`1.1.1.1`, `apple.com`)
    /// and no active background jobs.
    ///
    /// # Returns
    /// A fresh [`ToolsViewState`] focused on [`ActiveTool::Ping`].
    fn default() -> Self {
        Self {
            active_tool: ActiveTool::Ping,

            ping_host: "1.1.1.1".to_string(),
            ping_count: PingCount::Ten,
            ping_job: None,
            ping_lines: Vec::new(),
            ping_stats: PingStats::default(),
            ping_error: None,

            dns_domain: "apple.com".to_string(),
            dns_type: "A".to_string(),
            dns_server: String::new(),
            dns_job: None,
            dns_lines: Vec::new(),
            dns_summary: DnsSummary::default(),
            dns_error: None,

            route_mode: RouteSubMode::Table,
            route_family: RouteFamilyFilter::All,
            route_filter: String::new(),
            routes: Vec::new(),
            routes_loaded: false,
            routes_error: None,
            trace_host: "1.1.1.1".to_string(),
            trace_resolve: false,
            trace_max_hops: 20,
            trace_job: None,
            trace_lines: Vec::new(),
            trace_error: None,

            whois_query: "apple.com".to_string(),
            whois_filter: String::new(),
            whois_job: None,
            whois_lines: Vec::new(),
            whois_highlights: WhoisHighlights::default(),
            whois_error: None,

            speed_sequential: false,
            speed_interface: String::new(),
            speed_job: None,
            speed_lines: Vec::new(),
            speed_result: SpeedTestResult::default(),
            speed_error: None,
            speed_history_path: default_speed_history_path(),
            speed_history: Vec::new(),
            speed_history_loaded: false,
            speed_history_error: None,
            speed_servers: vec![SpeedTestServer::apple_auto(None)],
            speed_selected_server_idx: 0,
            speed_servers_loaded: false,
            speed_servers_rx: None,
            speed_servers_error: None,
            speed_probe_rx: None,
            speed_active_config_path: None,
        }
    }
}

impl ToolsViewState {
    /// Polls any active background tool jobs and drains their streaming output lines.
    ///
    /// Drains non-blocking `ToolEvent` queues for Ping, DNS, Traceroute, Whois, and Speed
    /// Test, incrementally updates live parsed metrics/summaries, clears finished jobs, and
    /// schedules a `120` ms repaint while any job remains active.
    ///
    /// # Parameters
    /// - `self`: Mutable tools state whose running jobs, line buffers, and parsed summaries are updated.
    /// - `ctx`: Global `egui` context used to schedule periodic repaints while jobs are running.
    pub fn poll_jobs(&mut self, ctx: &egui::Context) {
        let mut any_running = false;

        // 1. Ping: drain streaming ICMP lines and update live RTT stats.
        if let Some(job) = &self.ping_job {
            let events = job.drain_events();
            let mut finished = false;
            for ev in events {
                match ev {
                    ToolEvent::Line(line) => {
                        self.ping_stats.ingest_line(&line);
                        self.ping_lines.push(line);
                    }
                    ToolEvent::Finished {
                        exit_code,
                        cancelled,
                    } => {
                        if cancelled {
                            self.ping_lines.push("--- Ping stopped by user ---".to_string());
                        } else if let Some(code) = exit_code.filter(|&c| c != 0) {
                            self.ping_error = Some(format!("ping exited with status {code}"));
                        }
                        finished = true;
                    }
                    ToolEvent::Error(e) => {
                        self.ping_error = Some(e);
                        finished = true;
                    }
                }
            }
            if finished {
                self.ping_job = None;
            } else {
                any_running = true;
            }
        }

        // 2. DNS: drain dig output and parse structured answer table upon completion.
        if let Some(job) = &self.dns_job {
            let events = job.drain_events();
            let mut finished = false;
            for ev in events {
                match ev {
                    ToolEvent::Line(line) => self.dns_lines.push(line),
                    ToolEvent::Finished {
                        exit_code,
                        cancelled,
                    } => {
                        self.dns_summary = parse_dig_output(&self.dns_lines);
                        if !cancelled {
                            if let Some(code) = exit_code.filter(|&c| c != 0) {
                                self.dns_error = Some(format!("dig exited with status {code}"));
                            }
                        }
                        finished = true;
                    }
                    ToolEvent::Error(e) => {
                        self.dns_error = Some(e);
                        finished = true;
                    }
                }
            }
            if finished {
                self.dns_job = None;
            } else {
                any_running = true;
            }
        }

        // 3. Traceroute: append streaming hop lines until process exit or cancellation.
        if let Some(job) = &self.trace_job {
            let events = job.drain_events();
            let mut finished = false;
            for ev in events {
                match ev {
                    ToolEvent::Line(line) => self.trace_lines.push(line),
                    ToolEvent::Finished {
                        exit_code,
                        cancelled,
                    } => {
                        if cancelled {
                            self.trace_lines.push("--- Traceroute stopped by user ---".to_string());
                        } else if let Some(code) = exit_code.filter(|&c| c != 0) {
                            self.trace_error = Some(format!("traceroute exited with status {code}"));
                        }
                        finished = true;
                    }
                    ToolEvent::Error(e) => {
                        self.trace_error = Some(e);
                        finished = true;
                    }
                }
            }
            if finished {
                self.trace_job = None;
            } else {
                any_running = true;
            }
        }

        // 4. Whois: buffer response lines and extract registration highlights upon exit.
        if let Some(job) = &self.whois_job {
            let events = job.drain_events();
            let mut finished = false;
            for ev in events {
                match ev {
                    ToolEvent::Line(line) => self.whois_lines.push(line),
                    ToolEvent::Finished {
                        exit_code,
                        cancelled,
                    } => {
                        self.whois_highlights = parse_whois_highlights(&self.whois_lines);
                        if !cancelled {
                            if let Some(code) = exit_code.filter(|&c| c != 0) {
                                self.whois_error = Some(format!("whois exited with status {code}"));
                            }
                        }
                        finished = true;
                    }
                    ToolEvent::Error(e) => {
                        self.whois_error = Some(e);
                        finished = true;
                    }
                }
            }
            if finished {
                self.whois_job = None;
            } else {
                any_running = true;
            }
        }

        // 5. Speed Test: stream networkQuality lines and re-parse gauges incrementally.
        if let Some(job) = &self.speed_job {
            let events = job.drain_events();
            let mut finished = false;
            for ev in events {
                match ev {
                    ToolEvent::Line(line) => {
                        self.speed_lines.push(line);
                        self.speed_result = parse_network_quality_output(&self.speed_lines);
                    }
                    ToolEvent::Finished {
                        exit_code,
                        cancelled,
                    } => {
                        if cancelled {
                            self.speed_lines.push("--- Speed test cancelled ---".to_string());
                        } else if let Some(code) = exit_code.filter(|&c| c != 0) {
                            self.speed_error =
                                Some(format!("networkQuality exited with status {code}"));
                        }
                        self.speed_result = parse_network_quality_output(&self.speed_lines);
                        if let Some(cfg_path) = self.speed_active_config_path.take() {
                            let _ = std::fs::remove_file(cfg_path);
                        }
                        if !cancelled {
                            let now_local = current_local_datetime();
                            self.speed_result.completed_at_local = Some(now_local);
                            let server_label =
                                self.selected_speed_server().map(SpeedTestServer::history_label);
                            if let Some(entry) = SpeedTestHistoryEntry::from_result(
                                &self.speed_result,
                                self.speed_sequential,
                                server_label,
                            ) {
                                self.record_speed_test_entry(entry);
                            }
                        }
                        finished = true;
                    }
                    ToolEvent::Error(e) => {
                        if let Some(cfg_path) = self.speed_active_config_path.take() {
                            let _ = std::fs::remove_file(cfg_path);
                        }
                        self.speed_error = Some(e);
                        finished = true;
                    }
                }
            }
            if finished {
                self.speed_job = None;
            } else {
                any_running = true;
            }
        }

        // Poll background nearby speed-test server discovery thread.
        if let Some(rx) = &self.speed_servers_rx {
            match rx.try_recv() {
                Ok(Ok(servers)) => {
                    let prev_id = self.selected_speed_server().map(|s| s.id.clone());
                    self.speed_servers = if servers.is_empty() {
                        vec![SpeedTestServer::apple_auto(None)]
                    } else {
                        servers
                    };
                    self.speed_selected_server_idx = prev_id
                        .and_then(|id| self.speed_servers.iter().position(|s| s.id == id))
                        .unwrap_or(0);
                    self.speed_servers_error = None;
                    self.speed_servers_rx = None;
                    self.trigger_speed_server_probe(ctx);
                }
                Ok(Err(err)) => {
                    self.speed_servers_error = Some(err);
                    self.speed_servers_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.speed_servers_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    any_running = true;
                }
            }
        }

        // Poll lightweight live latency/IP probe for the currently selected speed-test server.
        if let Some(rx) = &self.speed_probe_rx {
            match rx.try_recv() {
                Ok(probe) => {
                    if let Some(srv) = self
                        .speed_servers
                        .iter_mut()
                        .find(|s| s.id == probe.server_id)
                    {
                        srv.probe_latency_ms = probe.latency_ms;
                        srv.resolved_ip = probe.resolved_ip;
                    }
                    self.speed_probe_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.speed_probe_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {
                    any_running = true;
                }
            }
        }

        // Keep repainting at ~8 Hz while any background utility is actively streaming output.
        if any_running {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
    }

    /// Loads or refreshes the macOS kernel routing table, applying redaction if enabled.
    ///
    /// # Parameters
    /// - `self`: Mutable tools state receiving the parsed `routes` list or `routes_error`.
    /// - `redact`: When `true`, scrubs non-loopback/non-multicast destinations and gateways to RFC 5737/3849 documentation prefixes.
    pub fn refresh_routes(&mut self, redact: bool) {
        self.routes_loaded = true;
        match query_routing_table() {
            Ok(mut entries) => {
                if redact {
                    redact_routes(&mut entries);
                }
                self.routes = entries;
                self.routes_error = None;
            }
            Err(e) => {
                self.routes_error = Some(e);
            }
        }
    }

    /// Loads (or reloads) historical speed test runs from `speed_history_path`.
    pub fn reload_speed_history(&mut self) {
        self.speed_history_loaded = true;
        match load_speed_test_history(&self.speed_history_path) {
            Ok(entries) => {
                self.speed_history = entries;
                self.speed_history_error = None;
            }
            Err(err) => {
                self.speed_history_error = Some(err);
            }
        }
    }

    /// Returns a reference to the currently selected [`SpeedTestServer`], if any.
    ///
    /// # Returns
    /// `Some(&SpeedTestServer)` for the active dropdown selection, falling back to index `0`.
    fn selected_speed_server(&self) -> Option<&SpeedTestServer> {
        self.speed_servers
            .get(self.speed_selected_server_idx)
            .or_else(|| self.speed_servers.first())
    }

    /// Launches a background thread to detect Apple's nearest edge and nearby HTTPS speed-test servers.
    ///
    /// # Parameters
    /// - `self`: Mutable tools state storing the discovery channel handle.
    /// - `ctx`: Global `egui` context notified once discovery completes.
    fn trigger_speed_server_discovery(&mut self, ctx: &egui::Context) {
        if self.speed_servers_rx.is_some() {
            return;
        }
        self.speed_servers_loaded = true;
        self.speed_servers_error = None;
        let repaint = ctx.clone();
        self.speed_servers_rx = Some(spawn_speed_server_discovery(move || {
            repaint.request_repaint();
        }));
    }

    /// Launches a lightweight background probe to measure TCP connect latency and resolved IP
    /// for the currently selected speed-test server.
    ///
    /// # Parameters
    /// - `self`: Mutable tools state storing the probe channel handle.
    /// - `ctx`: Global `egui` context notified when the probe finishes.
    fn trigger_speed_server_probe(&mut self, ctx: &egui::Context) {
        let Some(server) = self.selected_speed_server().cloned() else {
            return;
        };
        let repaint = ctx.clone();
        self.speed_probe_rx = Some(spawn_speed_server_probe(server, move || {
            repaint.request_repaint();
        }));
    }

    /// Appends a completed [`SpeedTestHistoryEntry`] to the CSV log and in-memory history list.
    ///
    /// # Parameters
    /// - `entry`: Completed speed test measurement record to persist.
    fn record_speed_test_entry(&mut self, entry: SpeedTestHistoryEntry) {
        if !self.speed_history_loaded {
            self.reload_speed_history();
        }
        match append_speed_test_history(&self.speed_history_path, &entry) {
            Ok(()) => {
                self.speed_history_error = None;
            }
            Err(err) => {
                self.speed_history_error = Some(err);
            }
        }
        self.speed_history.push(entry);
    }

    /// Populates representative redacted sample state for automated documentation screenshots.
    ///
    /// Seeds a 10-packet RFC 5737 (`192.0.2.1`) ping session with realistic RTTs (`11.4..=14.6` ms)
    /// and preloads the routing table.
    ///
    /// # Parameters
    /// - `self`: Mutable tools state to populate.
    /// - `redact`: Forwarded to `refresh_routes` to redact routing table entries when `true`.
    pub fn populate_demo_preview(&mut self, redact: bool) {
        self.active_tool = ActiveTool::Ping;
        self.ping_host = "192.0.2.1".to_string();
        self.ping_stats = PingStats::default();
        self.ping_lines.clear();
        let sample_rtts = [
            11.4, 12.1, 11.8, 14.6, 12.0, 11.5, 13.2, 11.9, 12.4, 11.7,
        ];
        self.ping_lines
            .push("PING 192.0.2.1 (192.0.2.1): 56 data bytes".to_string());
        for (seq, rtt) in sample_rtts.iter().enumerate() {
            let line = format!("64 bytes from 192.0.2.1: icmp_seq={seq} ttl=57 time={rtt:.3} ms");
            self.ping_stats.ingest_line(&line);
            self.ping_lines.push(line);
        }
        self.ping_lines
            .push("--- 192.0.2.1 ping statistics ---".to_string());
        self.ping_lines.push(
            "10 packets transmitted, 10 packets received, 0.0% packet loss".to_string(),
        );
        self.refresh_routes(redact);

        // Populate in-memory sample speed test servers & history for documentation screenshots
        // without touching the user's real CSV file or exposing real location/IP data.
        self.speed_servers_loaded = true;
        self.speed_servers_error = None;
        self.speed_servers = vec![
            SpeedTestServer {
                id: "apple-auto".into(),
                kind: SpeedTestServerKind::AppleEdge,
                location: "Auto (Nearest Apple Edge)".into(),
                country: "Automatic".into(),
                country_code: String::new(),
                sponsor: "Apple CDN (networkQuality)".into(),
                host: "edge-pop.example.aaplimg.com".into(),
                distance_km: None,
                latitude: None,
                longitude: None,
                probe_latency_ms: Some(14.1),
                resolved_ip: Some("198.51.100.10".into()),
            },
            SpeedTestServer {
                id: "72771".into(),
                kind: SpeedTestServerKind::CustomHttps,
                location: "Austin, TX".into(),
                country: "United States".into(),
                country_code: "US".into(),
                sponsor: "Example Fiber".into(),
                host: "speedtest.example-fiber.net:8080".into(),
                distance_km: Some(11.0),
                latitude: Some(30.2672),
                longitude: Some(-97.7431),
                probe_latency_ms: Some(12.4),
                resolved_ip: Some("198.51.100.42".into()),
            },
            SpeedTestServer {
                id: "68132".into(),
                kind: SpeedTestServerKind::CustomHttps,
                location: "San Antonio, TX".into(),
                country: "United States".into(),
                country_code: "US".into(),
                sponsor: "Metro Telecom".into(),
                host: "speedtest-sat.example.net:8080".into(),
                distance_km: Some(62.0),
                latitude: Some(29.4241),
                longitude: Some(-98.4936),
                probe_latency_ms: Some(18.6),
                resolved_ip: Some("198.51.100.62".into()),
            },
            SpeedTestServer {
                id: "68860".into(),
                kind: SpeedTestServerKind::CustomHttps,
                location: "Houston, TX".into(),
                country: "United States".into(),
                country_code: "US".into(),
                sponsor: "Gulf Coast Net".into(),
                host: "speedtest-hou.example.net:8080".into(),
                distance_km: Some(149.0),
                latitude: Some(29.7604),
                longitude: Some(-95.3698),
                probe_latency_ms: Some(24.2),
                resolved_ip: Some("198.51.100.88".into()),
            },
        ];
        self.speed_selected_server_idx = 1;
        self.speed_history_loaded = true;
        self.speed_history_error = None;
        let now_local = current_local_datetime();
        self.speed_result = SpeedTestResult {
            download_mbps: Some(412.6),
            upload_mbps: Some(194.2),
            responsiveness_rating: Some("High".to_string()),
            responsiveness_rpm: Some(1980),
            loaded_latency_ms: Some(30.3),
            idle_latency_ms: Some(13.8),
            interface_name: Some("en0".to_string()),
            completed_at_local: Some(now_local),
        };
        self.speed_lines = vec![
            "Selected Server: Austin, TX (Example Fiber) -> speedtest.example-fiber.net:8080"
                .to_string(),
            "==== SUMMARY ====".to_string(),
            "Uplink capacity: 194.200 Mbps".to_string(),
            "Downlink capacity: 412.600 Mbps".to_string(),
            "Responsiveness: High (30.300 milliseconds | 1980 RPM)".to_string(),
            "Idle Latency: 13.800 milliseconds | 4347 RPM".to_string(),
            "Interface: en0".to_string(),
        ];
        self.speed_history = vec![
            SpeedTestHistoryEntry {
                timestamp_utc: "2026-12-11T15:10:00Z".into(),
                download_mbps: 528.4,
                upload_mbps: 176.2,
                responsiveness_rpm: Some(1840),
                responsiveness_rating: Some("High".into()),
                idle_latency_ms: Some(14.5),
                loaded_latency_ms: Some(32.6),
                interface_name: Some("en0".into()),
                mode: "parallel".into(),
                server_label: Some("Apple Edge (Auto)".into()),
            },
            SpeedTestHistoryEntry {
                timestamp_utc: "2026-12-11T16:25:00Z".into(),
                download_mbps: 486.1,
                upload_mbps: 248.5,
                responsiveness_rpm: Some(1920),
                responsiveness_rating: Some("High".into()),
                idle_latency_ms: Some(13.9),
                loaded_latency_ms: Some(31.2),
                interface_name: Some("en0".into()),
                mode: "parallel".into(),
                server_label: Some("Austin TX (Example Fiber)".into()),
            },
            SpeedTestHistoryEntry {
                timestamp_utc: "2026-12-11T17:40:00Z".into(),
                download_mbps: 362.8,
                upload_mbps: 215.0,
                responsiveness_rpm: Some(1610),
                responsiveness_rating: Some("High".into()),
                idle_latency_ms: Some(15.2),
                loaded_latency_ms: Some(37.3),
                interface_name: Some("en0".into()),
                mode: "parallel".into(),
                server_label: Some("San Antonio TX (Metro Telecom)".into()),
            },
            SpeedTestHistoryEntry {
                timestamp_utc: "2026-12-11T19:05:00Z".into(),
                download_mbps: 448.9,
                upload_mbps: 264.3,
                responsiveness_rpm: Some(2040),
                responsiveness_rating: Some("High".into()),
                idle_latency_ms: Some(13.4),
                loaded_latency_ms: Some(29.4),
                interface_name: Some("en0".into()),
                mode: "parallel".into(),
                server_label: Some("Austin TX (Example Fiber)".into()),
            },
            SpeedTestHistoryEntry {
                timestamp_utc: "2026-12-11T20:30:00Z".into(),
                download_mbps: 412.6,
                upload_mbps: 194.2,
                responsiveness_rpm: Some(1980),
                responsiveness_rating: Some("High".into()),
                idle_latency_ms: Some(13.8),
                loaded_latency_ms: Some(30.3),
                interface_name: Some("en0".into()),
                mode: "parallel".into(),
                server_label: Some("Austin TX (Example Fiber)".into()),
            },
        ];
    }
}

/// Replaces private/routable IPv4 and IPv6 routing table entries with RFC 5737 / RFC 3849
/// documentation addresses while preserving `default`, loopback, multicast, and link-layer markers.
///
/// # Parameters
/// - `routes`: Mutable slice of [`RouteEntry`] records scrubbed in place.
fn redact_routes(routes: &mut [RouteEntry]) {
    for (idx, r) in routes.iter_mut().enumerate() {
        if r.family == "IPv4" {
            if !r.destination.starts_with("127")
                && r.destination != "default"
                && !r.destination.starts_with("224")
                && !r.destination.starts_with("255")
            {
                r.destination = format!("192.0.2.{}/24", (idx * 8) % 240);
            }
            if r.gateway.contains('.') && !r.gateway.starts_with("127.") {
                r.gateway = "192.0.2.1".to_string();
            }
        } else {
            if r.destination != "default" && r.destination != "::1" && !r.destination.starts_with("ff")
            {
                r.destination = format!("2001:db8::{:x}/64", idx + 1);
            }
            if r.gateway.contains(':') && r.gateway != "::1" && !r.gateway.starts_with("link#") {
                r.gateway = format!("2001:db8::fe{:x}", idx + 1);
            }
        }
    }
}

/// Renders the Tools tab containing Ping, DNS Query, Route Display, Whois, and Speed Test.
///
/// Polls all running background jobs at the start of each frame, renders the five-button
/// sub-tool selector bar (marking running jobs with `*`), and dispatches to the active sub-tool.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context used for repaints, clipboard copy, and spawning background callbacks.
/// - `redact`: When `true`, redacts routing table output on load/refresh.
/// - `state`: Mutable [`ToolsViewState`] holding all sub-tool inputs, jobs, and output buffers.
pub fn render_tools_tab(
    ui: &mut Ui,
    ctx: &egui::Context,
    redact: bool,
    state: &mut ToolsViewState,
) {
    state.poll_jobs(ctx);
    ui.spacing_mut().item_spacing.y = 12.0;

    // Sub-tool selector bar with active indicator and running-job asterisk markers.
    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Network Tools")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(10.0);

            for tool in [
                ActiveTool::Ping,
                ActiveTool::Dns,
                ActiveTool::Route,
                ActiveTool::Whois,
                ActiveTool::SpeedTest,
            ] {
                let active = state.active_tool == tool;
                let running = match tool {
                    ActiveTool::Ping => state.ping_job.is_some(),
                    ActiveTool::Dns => state.dns_job.is_some(),
                    ActiveTool::Route => state.trace_job.is_some(),
                    ActiveTool::Whois => state.whois_job.is_some(),
                    ActiveTool::SpeedTest => state.speed_job.is_some(),
                };
                let label = if running {
                    format!("{} *", tool.label())
                } else {
                    tool.label().to_string()
                };
                let btn = egui::Button::new(
                    egui::RichText::new(label)
                        .size(12.0)
                        .strong()
                        .color(if active { TEXT_PRIMARY } else { TEXT_SECONDARY }),
                )
                .fill(if active {
                    with_alpha(ACCENT_CYAN, 48)
                } else {
                    WELL_BG
                })
                .stroke(Stroke::new(
                    if active { 1.2_f32 } else { 1.0_f32 },
                    if active { ACCENT_CYAN } else { CARD_BORDER },
                ))
                .corner_radius(CornerRadius::same(7))
                .min_size(Vec2::new(108.0, 26.0));

                if ui.add(btn).clicked() {
                    state.active_tool = tool;
                    if tool == ActiveTool::Route && !state.routes_loaded {
                        state.refresh_routes(redact);
                    }
                }
            }
        });
    });

    match state.active_tool {
        ActiveTool::Ping => render_ping_tool(ui, ctx, state),
        ActiveTool::Dns => render_dns_tool(ui, ctx, state),
        ActiveTool::Route => render_route_tool(ui, ctx, redact, state),
        ActiveTool::Whois => render_whois_tool(ui, ctx, state),
        ActiveTool::SpeedTest => render_speed_test_tool(ui, ctx, redact, state),
    }
}

/// Renders the Ping sub-tool card: host/count controls, live RTT statistics pills,
/// auto-scaled RTT latency graph (ms), and streaming console output.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context cloned into the `/sbin/ping` job repaint callback and copy action.
/// - `state`: Mutable [`ToolsViewState`] storing ping inputs, job handle, stats, and lines.
fn render_ping_tool(ui: &mut Ui, ctx: &egui::Context, state: &mut ToolsViewState) {
    let running = state.ping_job.is_some();

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let mut start_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Host / IP:").size(12.0).color(TEXT_SECONDARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.ping_host)
                    .desired_width(220.0)
                    .hint_text("1.1.1.1 or apple.com"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !running {
                start_clicked = true;
            }

            ui.add_space(6.0);
            ui.label(egui::RichText::new("Count:").size(12.0).color(TEXT_MUTED));
            for cnt in [
                PingCount::Four,
                PingCount::Ten,
                PingCount::Twenty,
                PingCount::Continuous,
            ] {
                let sel = state.ping_count == cnt;
                let btn = egui::Button::new(
                    egui::RichText::new(cnt.label())
                        .size(11.0)
                        .color(if sel { TEXT_PRIMARY } else { TEXT_MUTED }),
                )
                .fill(if sel { with_alpha(ACCENT_BLUE, 55) } else { WELL_BG })
                .stroke(Stroke::new(1.0_f32, if sel { ACCENT_BLUE } else { CARD_BORDER }));
                if ui.add(btn).clicked() {
                    state.ping_count = cnt;
                }
            }

            ui.add_space(8.0);
            if running {
                if danger_button(ui, "Stop Ping").clicked() {
                    if let Some(job) = &state.ping_job {
                        job.cancel();
                    }
                }
                ui.spinner();
            } else if primary_button(ui, "Run Ping").clicked() {
                start_clicked = true;
            }
        });

        if start_clicked {
            match validate_host_input(&state.ping_host) {
                Ok(host) => {
                    state.ping_error = None;
                    state.ping_lines.clear();
                    state.ping_stats = PingStats::default();
                    let mut args = Vec::new();
                    if let Some(c) = state.ping_count.count_arg() {
                        args.push("-c".to_string());
                        args.push(c.to_string());
                    }
                    args.push(host);
                    let repaint = ctx.clone();
                    state.ping_job = Some(RunningToolJob::spawn("/sbin/ping", args, move || {
                        repaint.request_repaint();
                    }));
                }
                Err(msg) => state.ping_error = Some(msg.to_string()),
            }
        }

        if let Some(err) = &state.ping_error {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
        }

        ui.add_space(10.0);

        // Summary stats pills
        let st = &state.ping_stats;
        ui.horizontal_wrapped(|ui| {
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Sent / Recv",
                &format!("{} / {}", st.transmitted, st.received),
            );
            draw_pill(
                ui,
                if st.loss_pct > 0.0 { ACCENT_RED } else { ACCENT_EMERALD },
                "Loss",
                &format!("{:.1}%", st.loss_pct),
            );
            if !st.rtt_ms.is_empty() {
                draw_pill(ui, ACCENT_EMERALD, "Min", &format!("{:.1} ms", st.min_ms));
                draw_pill(ui, ACCENT_BLUE, "Avg", &format!("{:.1} ms", st.avg_ms));
                draw_pill(ui, ACCENT_AMBER, "Max", &format!("{:.1} ms", st.max_ms));
                draw_pill(ui, ACCENT_VIOLET, "Jitter", &format!("{:.1} ms", st.jitter_ms));
            }
        });

        ui.add_space(10.0);

        // Live RTT Latency Graph
        let peak_rtt = st.rtt_ms.iter().copied().fold(0.0f32, f32::max);
        let max_y = ((peak_rtt * 1.3).max(20.0) / 10.0).ceil() * 10.0;
        let series = [GraphSeries {
            name: "RTT Latency",
            values: &st.rtt_ms,
            color: ACCENT_CYAN,
            fill_alpha: 70,
            stroke_width: 2.0,
        }];
        draw_time_series_graph(
            ui,
            150.0,
            max_y,
            |v| format!("{v:.0} ms"),
            &series,
        );

        ui.add_space(10.0);
        render_console_output(ui, ctx, "ping_console", 230.0, &state.ping_lines, "Click 'Run Ping' to measure live ICMP latency.");
    });
}

/// Renders the DNS Query sub-tool card with domain/resolver/record-type controls,
/// parsed status pills, structured answer grid, and raw `dig` console output.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context cloned into the `/usr/bin/dig` job repaint callback and copy action.
/// - `state`: Mutable [`ToolsViewState`] storing DNS inputs, job handle, parsed summary, and output lines.
fn render_dns_tool(ui: &mut Ui, ctx: &egui::Context, state: &mut ToolsViewState) {
    let running = state.dns_job.is_some();

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let mut run_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Domain:").size(12.0).color(TEXT_SECONDARY));
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.dns_domain)
                    .desired_width(210.0)
                    .hint_text("apple.com"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !running {
                run_clicked = true;
            }

            ui.add_space(6.0);
            ui.label(egui::RichText::new("Server (opt):").size(12.0).color(TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut state.dns_server)
                    .desired_width(120.0)
                    .hint_text("System default"),
            );

            ui.add_space(8.0);
            if running {
                if danger_button(ui, "Stop").clicked() {
                    if let Some(job) = &state.dns_job {
                        job.cancel();
                    }
                }
                ui.spinner();
            } else if primary_button(ui, "Run DNS Query").clicked() {
                run_clicked = true;
            }
        });

        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new("Record Type:").size(11.5).color(TEXT_MUTED));
            for rtype in ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "PTR", "ANY"] {
                let sel = state.dns_type == rtype;
                let btn = egui::Button::new(
                    egui::RichText::new(rtype)
                        .size(11.0)
                        .monospace()
                        .color(if sel { TEXT_PRIMARY } else { TEXT_MUTED }),
                )
                .fill(if sel { with_alpha(ACCENT_BLUE, 55) } else { WELL_BG })
                .stroke(Stroke::new(1.0_f32, if sel { ACCENT_BLUE } else { CARD_BORDER }));
                if ui.add(btn).clicked() {
                    state.dns_type = rtype.to_string();
                }
            }
        });

        if run_clicked {
            match validate_host_input(&state.dns_domain) {
                Ok(domain) => {
                    let srv_opt = if state.dns_server.trim().is_empty() {
                        Ok(None)
                    } else {
                        validate_host_input(&state.dns_server).map(Some)
                    };
                    match srv_opt {
                        Ok(srv) => {
                            state.dns_error = None;
                            state.dns_lines.clear();
                            state.dns_summary = DnsSummary::default();
                            let mut args = vec!["+stats".to_string()];
                            if let Some(s) = srv {
                                args.push(format!("@{s}"));
                            }
                            if state.dns_type == "PTR" {
                                args.push("-x".to_string());
                                args.push(domain);
                            } else {
                                args.push(domain);
                                args.push(state.dns_type.clone());
                            }
                            let repaint = ctx.clone();
                            state.dns_job =
                                Some(RunningToolJob::spawn("/usr/bin/dig", args, move || {
                                    repaint.request_repaint();
                                }));
                        }
                        Err(e) => state.dns_error = Some(format!("DNS server: {e}")),
                    }
                }
                Err(e) => state.dns_error = Some(e.to_string()),
            }
        }

        if let Some(err) = &state.dns_error {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
        }

        // Parsed summary pills + Answers table
        if state.dns_summary.status.is_some() || !state.dns_summary.answers.is_empty() {
            ui.add_space(10.0);
            ui.horizontal_wrapped(|ui| {
                if let Some(st) = &state.dns_summary.status {
                    let c = if st == "NOERROR" { ACCENT_EMERALD } else { ACCENT_AMBER };
                    draw_pill(ui, c, "Status", st);
                }
                draw_pill(
                    ui,
                    ACCENT_CYAN,
                    "Answers",
                    &state.dns_summary.answers.len().to_string(),
                );
                if let Some(ms) = state.dns_summary.query_time_ms {
                    draw_pill(ui, ACCENT_BLUE, "Query Time", &format!("{ms} ms"));
                }
                if let Some(srv) = &state.dns_summary.server {
                    draw_pill(ui, ACCENT_VIOLET, "Resolver", srv);
                }
            });

            if !state.dns_summary.answers.is_empty() {
                ui.add_space(8.0);
                egui::Frame::NONE
                    .fill(WELL_BG)
                    .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        egui::Grid::new("dns_answers_grid")
                            .num_columns(5)
                            .spacing(Vec2::new(14.0, 5.0))
                            .striped(true)
                            .show(ui, |ui| {
                                for hdr in ["Name", "TTL", "Class", "Type", "Value"] {
                                    ui.label(
                                        egui::RichText::new(hdr)
                                            .size(11.0)
                                            .strong()
                                            .color(TEXT_SECONDARY),
                                    );
                                }
                                ui.end_row();
                                for ans in &state.dns_summary.answers {
                                    ui.monospace(&ans.name);
                                    ui.label(
                                        egui::RichText::new(&ans.ttl)
                                            .size(11.0)
                                            .monospace()
                                            .color(TEXT_MUTED),
                                    );
                                    ui.label(
                                        egui::RichText::new(&ans.class)
                                            .size(11.0)
                                            .monospace()
                                            .color(TEXT_MUTED),
                                    );
                                    ui.label(
                                        egui::RichText::new(&ans.rtype)
                                            .size(11.0)
                                            .monospace()
                                            .strong()
                                            .color(ACCENT_CYAN),
                                    );
                                    ui.label(
                                        egui::RichText::new(&ans.data)
                                            .size(11.5)
                                            .monospace()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.end_row();
                                }
                            });
                    });
            }
        }

        ui.add_space(10.0);
        render_console_output(
            ui,
            ctx,
            "dns_console",
            280.0,
            &state.dns_lines,
            "Enter a domain and click 'Run DNS Query' to inspect DNS records via dig.",
        );
    });
}

/// Renders the Route Display sub-tool card switching between the kernel routing table
/// and live Traceroute views.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context forwarded to Traceroute job execution and console copy.
/// - `redact`: When `true`, scrubs routing table entries when loading or refreshing.
/// - `state`: Mutable [`ToolsViewState`] storing route mode, cached routes, and traceroute state.
fn render_route_tool(
    ui: &mut Ui,
    ctx: &egui::Context,
    redact: bool,
    state: &mut ToolsViewState,
) {
    if !state.routes_loaded {
        state.refresh_routes(redact);
    }

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        ui.horizontal_wrapped(|ui| {
            for (mode, label) in [
                (RouteSubMode::Table, "Routing Table (netstat -rn)"),
                (RouteSubMode::Traceroute, "Traceroute"),
            ] {
                let sel = state.route_mode == mode;
                let btn = egui::Button::new(
                    egui::RichText::new(label)
                        .size(11.5)
                        .strong()
                        .color(if sel { TEXT_PRIMARY } else { TEXT_MUTED }),
                )
                .fill(if sel { with_alpha(ACCENT_BLUE, 55) } else { WELL_BG })
                .stroke(Stroke::new(1.0_f32, if sel { ACCENT_BLUE } else { CARD_BORDER }));
                if ui.add(btn).clicked() {
                    state.route_mode = mode;
                }
            }
        });

        ui.add_space(10.0);

        match state.route_mode {
            RouteSubMode::Table => render_routing_table_view(ui, redact, state),
            RouteSubMode::Traceroute => render_traceroute_view(ui, ctx, state),
        }
    });
}

/// Renders the filterable IPv4/IPv6 kernel routing table (`netstat -rn`) with a Refresh action.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `redact`: Forwarded to `state.refresh_routes` when the user clicks Refresh Routes.
/// - `state`: Mutable [`ToolsViewState`] supplying cached `routes`, family filter, and text query.
fn render_routing_table_view(ui: &mut Ui, redact: bool, state: &mut ToolsViewState) {
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut state.route_filter)
                .desired_width(220.0)
                .hint_text("Filter destination, gateway, netif..."),
        );

        ui.add_space(6.0);
        for (fam, label) in [
            (RouteFamilyFilter::All, "All"),
            (RouteFamilyFilter::Ipv4, "IPv4"),
            (RouteFamilyFilter::Ipv6, "IPv6"),
        ] {
            let sel = state.route_family == fam;
            let btn = egui::Button::new(
                egui::RichText::new(label)
                    .size(11.0)
                    .color(if sel { TEXT_PRIMARY } else { TEXT_MUTED }),
            )
            .fill(if sel { with_alpha(ACCENT_BLUE, 55) } else { WELL_BG })
            .stroke(Stroke::new(1.0_f32, if sel { ACCENT_BLUE } else { CARD_BORDER }));
            if ui.add(btn).clicked() {
                state.route_family = fam;
            }
        }

        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if primary_button(ui, "Refresh Routes").clicked() {
                state.refresh_routes(redact);
            }
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Entries",
                &state.routes.len().to_string(),
            );
        });
    });

    if let Some(err) = &state.routes_error {
        ui.add_space(6.0);
        ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
    }

    ui.add_space(8.0);

    let needle = state.route_filter.trim().to_lowercase();
    let filtered: Vec<&RouteEntry> = state
        .routes
        .iter()
        .filter(|r| match state.route_family {
            RouteFamilyFilter::All => true,
            RouteFamilyFilter::Ipv4 => r.family == "IPv4",
            RouteFamilyFilter::Ipv6 => r.family == "IPv6",
        })
        .filter(|r| {
            needle.is_empty()
                || r.destination.to_lowercase().contains(&needle)
                || r.gateway.to_lowercase().contains(&needle)
                || r.flags.to_lowercase().contains(&needle)
                || r.netif.to_lowercase().contains(&needle)
        })
        .collect();

    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::both()
                .id_salt("route_table_scroll")
                .max_height(430.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.label(
                            egui::RichText::new("No matching routing table entries.")
                                .size(12.0)
                                .color(TEXT_MUTED),
                        );
                        return;
                    }
                    egui::Grid::new("kernel_routes_grid")
                        .num_columns(6)
                        .spacing(Vec2::new(16.0, 5.0))
                        .striped(true)
                        .show(ui, |ui| {
                            for hdr in ["Family", "Destination", "Gateway", "Flags", "Netif", "Expire"]
                            {
                                ui.label(
                                    egui::RichText::new(hdr)
                                        .size(11.0)
                                        .strong()
                                        .color(TEXT_SECONDARY),
                                );
                            }
                            ui.end_row();
                            for r in filtered {
                                ui.label(
                                    egui::RichText::new(r.family)
                                        .size(10.5)
                                        .monospace()
                                        .color(if r.family == "IPv4" {
                                            ACCENT_CYAN
                                        } else {
                                            ACCENT_VIOLET
                                        }),
                                );
                                ui.label(
                                    egui::RichText::new(&r.destination)
                                        .size(11.0)
                                        .monospace()
                                        .strong()
                                        .color(if r.destination == "default" {
                                            ACCENT_EMERALD
                                        } else {
                                            TEXT_PRIMARY
                                        }),
                                );
                                ui.label(
                                    egui::RichText::new(&r.gateway)
                                        .size(11.0)
                                        .monospace()
                                        .color(TEXT_SECONDARY),
                                );
                                ui.label(
                                    egui::RichText::new(&r.flags)
                                        .size(10.5)
                                        .monospace()
                                        .color(TEXT_MUTED),
                                );
                                ui.label(
                                    egui::RichText::new(&r.netif)
                                        .size(11.0)
                                        .monospace()
                                        .color(ACCENT_BLUE),
                                );
                                ui.label(
                                    egui::RichText::new(if r.expire.is_empty() {
                                        "—"
                                    } else {
                                        &r.expire
                                    })
                                    .size(10.5)
                                    .monospace()
                                    .color(TEXT_MUTED),
                                );
                                ui.end_row();
                            }
                        });
                });
        });
}

/// Renders the interactive Traceroute sub-view with target host, max hops, hostname-resolution
/// toggle, and streaming hop output console.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context cloned into the `/usr/sbin/traceroute` job repaint callback.
/// - `state`: Mutable [`ToolsViewState`] storing traceroute parameters, job handle, and output lines.
fn render_traceroute_view(ui: &mut Ui, ctx: &egui::Context, state: &mut ToolsViewState) {
    let running = state.trace_job.is_some();
    let mut run_clicked = false;

    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new("Target:").size(12.0).color(TEXT_SECONDARY));
        let resp = ui.add(
            egui::TextEdit::singleline(&mut state.trace_host)
                .desired_width(210.0)
                .hint_text("1.1.1.1 or apple.com"),
        );
        if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !running {
            run_clicked = true;
        }

        ui.label(egui::RichText::new("Max Hops:").size(11.5).color(TEXT_MUTED));
        for hops in [15u32, 20, 30] {
            let sel = state.trace_max_hops == hops;
            let btn = egui::Button::new(
                egui::RichText::new(hops.to_string())
                    .size(11.0)
                    .color(if sel { TEXT_PRIMARY } else { TEXT_MUTED }),
            )
            .fill(if sel { with_alpha(ACCENT_BLUE, 55) } else { WELL_BG })
            .stroke(Stroke::new(1.0_f32, if sel { ACCENT_BLUE } else { CARD_BORDER }));
            if ui.add(btn).clicked() {
                state.trace_max_hops = hops;
            }
        }

        ui.checkbox(
            &mut state.trace_resolve,
            egui::RichText::new("Resolve hostnames")
                .size(11.5)
                .color(TEXT_SECONDARY),
        );

        ui.add_space(6.0);
        if running {
            if danger_button(ui, "Stop").clicked() {
                if let Some(job) = &state.trace_job {
                    job.cancel();
                }
            }
            ui.spinner();
        } else if primary_button(ui, "Run Traceroute").clicked() {
            run_clicked = true;
        }
    });

    if run_clicked {
        match validate_host_input(&state.trace_host) {
            Ok(host) => {
                state.trace_error = None;
                state.trace_lines.clear();
                let mut args = vec!["-m".to_string(), state.trace_max_hops.to_string()];
                if !state.trace_resolve {
                    args.push("-n".to_string());
                }
                args.push(host);
                let repaint = ctx.clone();
                state.trace_job = Some(RunningToolJob::spawn(
                    "/usr/sbin/traceroute",
                    args,
                    move || {
                        repaint.request_repaint();
                    },
                ));
            }
            Err(e) => state.trace_error = Some(e.to_string()),
        }
    }

    if let Some(err) = &state.trace_error {
        ui.add_space(6.0);
        ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
    }

    ui.add_space(8.0);
    render_console_output(
        ui,
        ctx,
        "traceroute_console",
        380.0,
        &state.trace_lines,
        "Click 'Run Traceroute' to trace network hops to the destination host.",
    );
}

/// Renders the Whois sub-tool card with domain/IP lookup input, output filter,
/// extracted Registration Highlights table, and filterable raw console output.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context cloned into the `/usr/bin/whois` job repaint callback and copy action.
/// - `state`: Mutable [`ToolsViewState`] storing WHOIS inputs, job handle, highlights, and lines.
fn render_whois_tool(ui: &mut Ui, ctx: &egui::Context, state: &mut ToolsViewState) {
    let running = state.whois_job.is_some();

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let mut run_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Domain or IP:")
                    .size(12.0)
                    .color(TEXT_SECONDARY),
            );
            let resp = ui.add(
                egui::TextEdit::singleline(&mut state.whois_query)
                    .desired_width(230.0)
                    .hint_text("apple.com or 1.1.1.1"),
            );
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !running {
                run_clicked = true;
            }

            ui.add_space(6.0);
            if running {
                if danger_button(ui, "Stop").clicked() {
                    if let Some(job) = &state.whois_job {
                        job.cancel();
                    }
                }
                ui.spinner();
            } else if primary_button(ui, "Whois Lookup").clicked() {
                run_clicked = true;
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.whois_filter)
                        .desired_width(180.0)
                        .hint_text("Filter output..."),
                );
            });
        });

        if run_clicked {
            match validate_host_input(&state.whois_query) {
                Ok(target) => {
                    state.whois_error = None;
                    state.whois_lines.clear();
                    state.whois_highlights = WhoisHighlights::default();
                    let repaint = ctx.clone();
                    state.whois_job = Some(RunningToolJob::spawn(
                        "/usr/bin/whois",
                        vec![target],
                        move || {
                            repaint.request_repaint();
                        },
                    ));
                }
                Err(e) => state.whois_error = Some(e.to_string()),
            }
        }

        if let Some(err) = &state.whois_error {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
        }

        if !state.whois_highlights.fields.is_empty() {
            ui.add_space(10.0);
            egui::Frame::NONE
                .fill(WELL_BG)
                .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        egui::RichText::new("Registration Highlights")
                            .size(11.5)
                            .strong()
                            .color(TEXT_SECONDARY),
                    );
                    ui.add_space(5.0);
                    egui::Grid::new("whois_highlights_grid")
                        .num_columns(2)
                        .spacing(Vec2::new(14.0, 4.0))
                        .striped(true)
                        .show(ui, |ui| {
                            for (k, v) in &state.whois_highlights.fields {
                                ui.label(egui::RichText::new(k).size(11.0).color(TEXT_MUTED));
                                ui.label(
                                    egui::RichText::new(v)
                                        .size(11.0)
                                        .monospace()
                                        .color(TEXT_PRIMARY),
                                );
                                ui.end_row();
                            }
                        });
                });
        }

        ui.add_space(10.0);
        let needle = state.whois_filter.trim().to_lowercase();
        let display_lines: Vec<String> = if needle.is_empty() {
            state.whois_lines.clone()
        } else {
            state
                .whois_lines
                .iter()
                .filter(|l| l.to_lowercase().contains(&needle))
                .cloned()
                .collect()
        };
        render_console_output(
            ui,
            ctx,
            "whois_console",
            310.0,
            &display_lines,
            "Enter a domain name or IP address and click 'Whois Lookup'.",
        );
    });
}

/// Renders the macOS native Speed Test (`networkQuality`) sub-tool card with sequential/interface
/// options, four live gauge cards (Download, Upload, Responsiveness, Latency), raw output console,
/// and two bottom historical CSV graphs comparing download and upload speeds across all runs.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context cloned into the `/usr/bin/networkQuality` job repaint callback.
/// - `redact`: When `true`, masks the local username in the displayed CSV file path.
/// - `state`: Mutable [`ToolsViewState`] storing speed test options, job handle, parsed gauges,
///   output lines, and historical CSV entries.
fn render_speed_test_tool(
    ui: &mut Ui,
    ctx: &egui::Context,
    redact: bool,
    state: &mut ToolsViewState,
) {
    if !state.speed_history_loaded {
        state.reload_speed_history();
    }
    if !state.speed_servers_loaded {
        state.trigger_speed_server_discovery(ctx);
    }
    let running = state.speed_job.is_some();
    let discovering = state.speed_servers_rx.is_some();
    let probing = state.speed_probe_rx.is_some();

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("macOS Native Speed Test (networkQuality)")
                    .size(13.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(8.0);
            ui.checkbox(
                &mut state.speed_sequential,
                egui::RichText::new("Sequential (-s)")
                    .size(11.5)
                    .color(TEXT_SECONDARY),
            )
            .on_hover_text("Run download and upload sequentially instead of in parallel.");

            ui.add_space(6.0);
            ui.label(egui::RichText::new("Interface (opt):").size(11.5).color(TEXT_MUTED));
            ui.add(
                egui::TextEdit::singleline(&mut state.speed_interface)
                    .desired_width(72.0)
                    .hint_text("Auto"),
            );

            ui.add_space(8.0);
            if running {
                if danger_button(ui, "Cancel Test").clicked() {
                    if let Some(job) = &state.speed_job {
                        job.cancel();
                    }
                }
                ui.spinner();
                if let Some(job) = &state.speed_job {
                    ui.label(
                        egui::RichText::new(format!("Testing... {:.0}s", job.elapsed_secs()))
                            .size(11.5)
                            .monospace()
                            .color(ACCENT_CYAN),
                    );
                }
            } else if primary_button(ui, "Run Speed Test").clicked() {
                let iface_res = if state.speed_interface.trim().is_empty() {
                    Ok(None)
                } else {
                    validate_host_input(&state.speed_interface).map(Some)
                };
                match iface_res {
                    Ok(iface) => {
                        let selected = state
                            .selected_speed_server()
                            .cloned()
                            .unwrap_or_else(|| SpeedTestServer::apple_auto(None));
                        match selected.write_network_quality_config() {
                            Ok(cfg_path_opt) => {
                                state.speed_error = None;
                                state.speed_lines.clear();
                                state.speed_lines.push(format!(
                                    "Selected Server: {} ({}) -> {}",
                                    selected.location, selected.sponsor, selected.host
                                ));
                                state.speed_result = SpeedTestResult::default();
                                let mut args = vec!["-v".to_string()];
                                if let Some(cfg_path) = cfg_path_opt {
                                    args.push("-C".to_string());
                                    args.push(format!("file://{}", cfg_path.display()));
                                    state.speed_active_config_path = Some(cfg_path);
                                } else {
                                    state.speed_active_config_path = None;
                                }
                                if state.speed_sequential {
                                    args.push("-s".to_string());
                                }
                                if let Some(i) = iface {
                                    args.push("-I".to_string());
                                    args.push(i);
                                }
                                let repaint = ctx.clone();
                                state.speed_job = Some(RunningToolJob::spawn(
                                    "/usr/bin/networkQuality",
                                    args,
                                    move || {
                                        repaint.request_repaint();
                                    },
                                ));
                            }
                            Err(e) => state.speed_error = Some(e),
                        }
                    }
                    Err(e) => state.speed_error = Some(format!("Interface: {e}")),
                }
            }

            // Show current local date/time (or exact local timestamp of the latest completed run).
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let date_label = state
                    .speed_result
                    .completed_at_local
                    .clone()
                    .or_else(|| {
                        state
                            .speed_history
                            .last()
                            .map(|e| e.display_local_timestamp())
                    })
                    .unwrap_or_else(current_local_datetime);
                let pill_name = if state.speed_result.completed_at_local.is_some()
                    || !state.speed_history.is_empty()
                {
                    "Last Run"
                } else {
                    "Date"
                };
                draw_pill(ui, ACCENT_EMERALD, pill_name, &date_label);
            });
        });

        if let Some(err) = &state.speed_error {
            ui.add_space(6.0);
            ui.label(egui::RichText::new(err).size(11.5).color(ACCENT_RED));
        }

        // Server location pull-down + live nearby server detection controls.
        ui.add_space(8.0);
        let prev_idx = state.speed_selected_server_idx;
        let mut refresh_servers_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Server Location:")
                    .size(11.5)
                    .strong()
                    .color(TEXT_SECONDARY),
            );

            let selected_text = state
                .selected_speed_server()
                .map(SpeedTestServer::dropdown_label)
                .unwrap_or_else(|| "Auto - Nearest Apple Edge".to_string());

            ui.add_enabled_ui(!running, |ui| {
                egui::ComboBox::from_id_salt("speed_test_server_location_combo")
                    .width(340.0)
                    .selected_text(
                        egui::RichText::new(selected_text)
                            .size(11.5)
                            .color(TEXT_PRIMARY),
                    )
                    .show_ui(ui, |ui| {
                        for (idx, srv) in state.speed_servers.iter().enumerate() {
                            ui.selectable_value(
                                &mut state.speed_selected_server_idx,
                                idx,
                                srv.dropdown_label(),
                            );
                        }
                    });
            });

            if discovering {
                ui.spinner();
                ui.label(
                    egui::RichText::new("Detecting nearby locations...")
                        .size(11.0)
                        .color(ACCENT_CYAN),
                );
            } else {
                if ui.small_button("Refresh Locations").clicked() {
                    refresh_servers_clicked = true;
                }
                let nearby_count = state.speed_servers.len().saturating_sub(1);
                if nearby_count > 0 {
                    draw_pill(
                        ui,
                        ACCENT_BLUE,
                        "Nearby",
                        &format!("{nearby_count} detected"),
                    );
                }
            }
        });

        if refresh_servers_clicked {
            state.trigger_speed_server_discovery(ctx);
        }
        if state.speed_selected_server_idx != prev_idx {
            state.trigger_speed_server_probe(ctx);
        }

        if let Some(warn) = &state.speed_servers_error {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(warn).size(10.5).color(ACCENT_AMBER));
        }

        // Selected Test Server Details panel displaying rich metadata for the active choice.
        if let Some(selected_server) = state.selected_speed_server().cloned() {
            ui.add_space(8.0);
            render_speed_server_details_card(ui, &selected_server, probing, redact);
        }

        ui.add_space(12.0);

        // 4 Visual Speed & Responsiveness Gauge Cards (displaying speeds in Mb/sec + MB/s)
        let res = &state.speed_result;
        ui.columns(4, |cols| {
            let dl = res.download_mbps.unwrap_or(0.0);
            let dl_sub = if res.download_mbps.is_some() {
                match res.interface_name.as_deref() {
                    Some(iface) => format!("{} · Interface: {iface}", format_mbytes_per_sec(dl)),
                    None => format!("{} · Downlink capacity", format_mbytes_per_sec(dl)),
                }
            } else {
                res.interface_name
                    .as_deref()
                    .map(|i| format!("Interface: {i}"))
                    .unwrap_or_else(|| "Downlink capacity".to_string())
            };
            render_speed_gauge_card(
                &mut cols[0],
                "Download",
                if res.download_mbps.is_some() {
                    format_mb_per_sec(dl)
                } else {
                    "—".to_string()
                },
                (dl as f32 / 1000.0).clamp(0.0, 1.0),
                ACCENT_CYAN,
                dl_sub,
            );

            let ul = res.upload_mbps.unwrap_or(0.0);
            let ul_sub = if res.upload_mbps.is_some() {
                format!("{} · Uplink capacity", format_mbytes_per_sec(ul))
            } else {
                "Uplink capacity".to_string()
            };
            render_speed_gauge_card(
                &mut cols[1],
                "Upload",
                if res.upload_mbps.is_some() {
                    format_mb_per_sec(ul)
                } else {
                    "—".to_string()
                },
                (ul as f32 / 1000.0).clamp(0.0, 1.0),
                ACCENT_AMBER,
                ul_sub,
            );

            let rpm = res.responsiveness_rpm.unwrap_or(0);
            let rpm_color = match res.responsiveness_rating.as_deref() {
                Some("High") => ACCENT_EMERALD,
                Some("Medium") => ACCENT_AMBER,
                Some("Low") => ACCENT_RED,
                _ => ACCENT_VIOLET,
            };
            render_speed_gauge_card(
                &mut cols[2],
                "Responsiveness",
                if res.responsiveness_rpm.is_some() {
                    format!("{rpm} RPM")
                } else {
                    "—".to_string()
                },
                (rpm as f32 / 3000.0).clamp(0.0, 1.0),
                rpm_color,
                res.responsiveness_rating
                    .clone()
                    .unwrap_or_else(|| "Round-trips/min".to_string()),
            );

            let lat_text = match (res.idle_latency_ms, res.loaded_latency_ms) {
                (Some(idle), Some(loaded)) => format!("{idle:.1} / {loaded:.1} ms"),
                (Some(idle), None) => format!("{idle:.1} ms"),
                (None, Some(loaded)) => format!("{loaded:.1} ms"),
                (None, None) => "—".to_string(),
            };
            let lat_val = res
                .idle_latency_ms
                .or(res.loaded_latency_ms)
                .unwrap_or(0.0) as f32;
            let lat_quality = if lat_val > 0.0 {
                (1.0 - (lat_val / 150.0).min(1.0)).max(0.08)
            } else {
                0.0
            };
            render_speed_gauge_card(
                &mut cols[3],
                "Idle / Loaded Latency",
                lat_text,
                lat_quality,
                if lat_val > 80.0 {
                    ACCENT_ORANGE
                } else {
                    ACCENT_BLUE
                },
                "Lower is better".to_string(),
            );
        });

        ui.add_space(10.0);
        render_console_output(
            ui,
            ctx,
            "speed_console",
            125.0,
            &state.speed_lines,
            "Click 'Run Speed Test' to measure Download, Upload, and Responsiveness (RPM) via Apple's native networkQuality tool (~10-15s). Completed runs are saved automatically to CSV.",
        );
    });

    // Bottom Historical Comparison Card: two graphs comparing historical Download & Upload speeds
    render_speed_history_card(ui, redact, state);
}

/// Renders the recessed details card describing the currently selected speed-test server
/// (location, sponsor/provider, endpoint hostname, resolved IP, coordinates/distance, live ping,
/// and `networkQuality` protocol mode).
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `server`: Selected [`SpeedTestServer`] whose metadata is displayed.
/// - `probing`: `true` while a live TCP/HTTPS connect probe is in flight for `server`.
/// - `redact`: When `true`, scrubs resolved IP addresses to RFC 5737 documentation notation.
fn render_speed_server_details_card(
    ui: &mut Ui,
    server: &SpeedTestServer,
    probing: bool,
    redact: bool,
) {
    let frame = egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, with_alpha(ACCENT_CYAN, 85)))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(egui::Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());

            // Top summary row with status dot, title, sponsor, distance, and live connect latency.
            ui.horizontal_wrapped(|ui| {
                let dot_color = if probing {
                    ACCENT_CYAN
                } else if server.probe_latency_ms.is_some() {
                    ACCENT_EMERALD
                } else {
                    ACCENT_BLUE
                };
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                let p = ui.painter();
                p.circle_filled(dot_rect.center(), 4.5, with_alpha(dot_color, 45));
                p.circle_filled(dot_rect.center(), 2.5, dot_color);

                ui.label(
                    egui::RichText::new("Selected Test Server")
                        .size(11.5)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                draw_pill(ui, ACCENT_CYAN, "Provider", &server.sponsor);

                if let Some(km) = server.distance_km {
                    let miles = km * 0.621_371;
                    draw_pill(
                        ui,
                        ACCENT_VIOLET,
                        "Distance",
                        &format!("{km:.0} km ({miles:.1} mi)"),
                    );
                } else {
                    draw_pill(ui, ACCENT_VIOLET, "Routing", "Auto Nearest Edge");
                }

                if probing {
                    draw_pill(ui, ACCENT_CYAN, "Connect", "Probing...");
                } else if let Some(ms) = server.probe_latency_ms {
                    let ping_col = if ms < 35.0 {
                        ACCENT_EMERALD
                    } else if ms < 80.0 {
                        ACCENT_AMBER
                    } else {
                        ACCENT_ORANGE
                    };
                    draw_pill(ui, ping_col, "Connect Ping", &format!("{ms:.1} ms"));
                }
            });

            ui.add_space(6.0);

            let full_location = if server.country.is_empty() || server.kind == SpeedTestServerKind::AppleEdge {
                server.location.clone()
            } else if server.country_code.is_empty() {
                format!("{}, {}", server.location, server.country)
            } else {
                format!("{}, {} ({})", server.location, server.country, server.country_code)
            };

            let ip_text = match server.resolved_ip.as_deref() {
                Some(_) if redact => "198.51.100.42".to_string(),
                Some(ip) => ip.to_string(),
                None if probing => "Resolving...".to_string(),
                None => "—".to_string(),
            };

            let coords_text = match (server.latitude, server.longitude) {
                (Some(lat), Some(lon)) => format!("{lat:.4}, {lon:.4}"),
                _ => "Anycast / Managed by Apple CDN".to_string(),
            };

            let engine_text = match server.kind {
                SpeedTestServerKind::AppleEdge => {
                    "HTTPS · Apple networkQuality (Default Config)".to_string()
                }
                SpeedTestServerKind::CustomHttps => {
                    format!(
                        "HTTPS · Apple networkQuality (-C) · Server ID #{}",
                        server.id
                    )
                }
            };

            // Responsive 2-column metadata grid so all server details stay compact and legible.
            let wide = ui.available_width() >= 760.0;
            if wide {
                ui.columns(2, |cols| {
                    egui::Grid::new("speed_server_details_left")
                        .num_columns(2)
                        .spacing(Vec2::new(12.0, 3.0))
                        .show(&mut cols[0], |ui| {
                            server_detail_row(ui, "Location", &full_location, TEXT_PRIMARY);
                            server_detail_row(ui, "Endpoint", &server.host, ACCENT_CYAN);
                            server_detail_row(ui, "Protocol", &engine_text, TEXT_SECONDARY);
                        });
                    egui::Grid::new("speed_server_details_right")
                        .num_columns(2)
                        .spacing(Vec2::new(12.0, 3.0))
                        .show(&mut cols[1], |ui| {
                            server_detail_row(ui, "Sponsor", &server.sponsor, TEXT_PRIMARY);
                            server_detail_row(ui, "Server IP", &ip_text, TEXT_SECONDARY);
                            server_detail_row(ui, "Coordinates", &coords_text, TEXT_MUTED);
                        });
                });
            } else {
                egui::Grid::new("speed_server_details_single")
                    .num_columns(2)
                    .spacing(Vec2::new(12.0, 3.0))
                    .show(ui, |ui| {
                        server_detail_row(ui, "Location", &full_location, TEXT_PRIMARY);
                        server_detail_row(ui, "Sponsor", &server.sponsor, TEXT_PRIMARY);
                        server_detail_row(ui, "Endpoint", &server.host, ACCENT_CYAN);
                        server_detail_row(ui, "Server IP", &ip_text, TEXT_SECONDARY);
                        server_detail_row(ui, "Coordinates", &coords_text, TEXT_MUTED);
                        server_detail_row(ui, "Protocol", &engine_text, TEXT_SECONDARY);
                    });
            }
        });

    // Subtle neon cyan accent bar on the left edge of the Selected Test Server panel.
    let bar = Rect::from_min_max(
        Pos2::new(frame.response.rect.left() + 1.0, frame.response.rect.top() + 8.0),
        Pos2::new(frame.response.rect.left() + 3.5, frame.response.rect.bottom() - 8.0),
    );
    ui.painter()
        .rect_filled(bar, CornerRadius::same(2), ACCENT_CYAN);
}

/// Renders one label/value detail row inside the Selected Test Server metadata grid.
///
/// # Parameters
/// - `ui`: Target `egui` grid region.
/// - `label`: Muted left-column field label.
/// - `value`: Monospace right-column value string.
/// - `color`: Foreground color applied to `value`.
fn server_detail_row(ui: &mut Ui, label: &str, value: &str, color: egui::Color32) {
    ui.label(egui::RichText::new(label).size(10.5).color(TEXT_MUTED));
    ui.label(
        egui::RichText::new(value)
            .size(10.5)
            .monospace()
            .color(color),
    );
    ui.end_row();
}

/// Renders the bottom CSV history card with two comparison graphs (Historical Download Speed
/// and Historical Upload Speed) plus a compact recent-runs table.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `redact`: When `true`, masks `/Users/<name>/` in the displayed CSV file path.
/// - `state`: Mutable [`ToolsViewState`] owning the loaded CSV speed test history.
fn render_speed_history_card(ui: &mut Ui, redact: bool, state: &mut ToolsViewState) {
    let dl_vals: Vec<f32> = state
        .speed_history
        .iter()
        .map(|e| e.download_mbps as f32)
        .collect();
    let ul_vals: Vec<f32> = state
        .speed_history
        .iter()
        .map(|e| e.upload_mbps as f32)
        .collect();
    let run_count = state.speed_history.len();

    let (avg_dl, peak_dl) = summarize_series(&dl_vals);
    let (avg_ul, peak_ul) = summarize_series(&ul_vals);

    let dl_max_y = nice_speed_graph_ceiling(peak_dl);
    let ul_max_y = nice_speed_graph_ceiling(peak_ul);

    let raw_path = state.speed_history_path.display().to_string();
    let display_path = if redact {
        redact_user_path(&raw_path)
    } else {
        raw_path
    };

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());

        let mut reload_clicked = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Historical Speed Tests (CSV)")
                    .size(14.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.add_space(6.0);
            draw_pill(ui, ACCENT_VIOLET, "Runs", &run_count.to_string());
            if run_count > 0 {
                draw_pill(
                    ui,
                    ACCENT_CYAN,
                    "Down Avg / Peak",
                    &format!(
                        "{} / {}",
                        format_mb_per_sec(avg_dl as f64),
                        format_mb_per_sec(peak_dl as f64)
                    ),
                );
                draw_pill(
                    ui,
                    ACCENT_AMBER,
                    "Up Avg / Peak",
                    &format!(
                        "{} / {}",
                        format_mb_per_sec(avg_ul as f64),
                        format_mb_per_sec(peak_ul as f64)
                    ),
                );
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Reload CSV").clicked() {
                    reload_clicked = true;
                }
            });
        });

        // Show CSV path on its own clean muted caption line so it never collides with summary pills.
        ui.add_space(3.0);
        ui.label(
            egui::RichText::new(format!("CSV: {display_path}"))
                .size(10.5)
                .monospace()
                .color(TEXT_MUTED),
        )
        .on_hover_text("Persistent CSV file storing every completed speed test result");

        if reload_clicked {
            state.reload_speed_history();
        }

        if let Some(err) = &state.speed_history_error {
            ui.add_space(4.0);
            ui.label(egui::RichText::new(err).size(11.0).color(ACCENT_RED));
        }

        ui.add_space(10.0);

        // Two historical comparison graphs side-by-side on wide viewports, stacked on narrow ones.
        let wide = ui.available_width() >= 820.0;
        if wide {
            let total_w = ui.available_width();
            let col_w = ((total_w - 14.0) * 0.5).max(320.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(col_w, 195.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_historical_speed_plot(
                            ui,
                            "Historical Download Speed",
                            &dl_vals,
                            dl_max_y,
                            ACCENT_CYAN,
                            avg_dl,
                            peak_dl,
                        );
                    },
                );
                ui.add_space(10.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(col_w, 195.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_historical_speed_plot(
                            ui,
                            "Historical Upload Speed",
                            &ul_vals,
                            ul_max_y,
                            ACCENT_AMBER,
                            avg_ul,
                            peak_ul,
                        );
                    },
                );
            });
        } else {
            render_historical_speed_plot(
                ui,
                "Historical Download Speed",
                &dl_vals,
                dl_max_y,
                ACCENT_CYAN,
                avg_dl,
                peak_dl,
            );
            ui.add_space(10.0);
            render_historical_speed_plot(
                ui,
                "Historical Upload Speed",
                &ul_vals,
                ul_max_y,
                ACCENT_AMBER,
                avg_ul,
                peak_ul,
            );
        }

        // Compact recent-runs table below the two historical graphs (newest run first).
        if !state.speed_history.is_empty() {
            ui.add_space(10.0);
            egui::Frame::NONE
                .fill(WELL_BG)
                .stroke(Stroke::new(1.0_f32, CARD_BORDER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(egui::Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    egui::ScrollArea::vertical()
                        .id_salt("speed_history_table_scroll")
                        .max_height(130.0)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            egui::Grid::new("speed_history_grid")
                                .num_columns(8)
                                .spacing(Vec2::new(14.0, 4.0))
                                .striped(true)
                                .show(ui, |ui| {
                                    for hdr in [
                                        "Date / Time (Local)",
                                        "Server",
                                        "Download",
                                        "Upload",
                                        "RPM",
                                        "Latency (Idle/Load)",
                                        "Interface",
                                        "Mode",
                                    ] {
                                        ui.label(
                                            egui::RichText::new(hdr)
                                                .size(10.5)
                                                .strong()
                                                .color(TEXT_SECONDARY),
                                        );
                                    }
                                    ui.end_row();

                                    for entry in state.speed_history.iter().rev() {
                                        ui.label(
                                            egui::RichText::new(entry.display_local_timestamp())
                                                .size(10.5)
                                                .monospace()
                                                .color(TEXT_SECONDARY),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                entry
                                                    .server_label
                                                    .as_deref()
                                                    .unwrap_or("Apple Edge (Auto)"),
                                            )
                                            .size(10.5)
                                            .color(TEXT_PRIMARY),
                                        );
                                        ui.label(
                                            egui::RichText::new(format_mb_per_sec(entry.download_mbps))
                                                .size(10.5)
                                                .monospace()
                                                .strong()
                                                .color(ACCENT_CYAN),
                                        );
                                        ui.label(
                                            egui::RichText::new(format_mb_per_sec(entry.upload_mbps))
                                                .size(10.5)
                                                .monospace()
                                                .strong()
                                                .color(ACCENT_AMBER),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                entry
                                                    .responsiveness_rpm
                                                    .map(|r| format!("{r} RPM"))
                                                    .unwrap_or_else(|| "—".to_string()),
                                            )
                                            .size(10.5)
                                            .monospace()
                                            .color(TEXT_PRIMARY),
                                        );
                                        let lat = match (entry.idle_latency_ms, entry.loaded_latency_ms) {
                                            (Some(i), Some(l)) => format!("{i:.1} / {l:.1} ms"),
                                            (Some(i), None) => format!("{i:.1} ms"),
                                            (None, Some(l)) => format!("{l:.1} ms"),
                                            (None, None) => "—".to_string(),
                                        };
                                        ui.label(
                                            egui::RichText::new(lat)
                                                .size(10.5)
                                                .monospace()
                                                .color(TEXT_MUTED),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                entry.interface_name.as_deref().unwrap_or("—"),
                                            )
                                            .size(10.5)
                                            .monospace()
                                            .color(TEXT_MUTED),
                                        );
                                        ui.label(
                                            egui::RichText::new(&entry.mode)
                                                .size(10.5)
                                                .color(TEXT_MUTED),
                                        );
                                        ui.end_row();
                                    }
                                });
                        });
                });
        }
    });
}

/// Renders one historical speed comparison area plot (either Download or Upload).
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `title`: Plot header label.
/// - `values`: Chronological speed readings in Mbps.
/// - `max_y`: Upper Y-axis scale ceiling in Mbps.
/// - `color`: Primary stroke and area fill accent color.
/// - `avg_mbps`: Mean speed across `values` in Mbps.
/// - `peak_mbps`: Maximum speed across `values` in Mbps.
fn render_historical_speed_plot(
    ui: &mut Ui,
    title: &str,
    values: &[f32],
    max_y: f32,
    color: egui::Color32,
    avg_mbps: f32,
    peak_mbps: f32,
) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(title)
                .size(12.0)
                .strong()
                .color(TEXT_SECONDARY),
        );
        if !values.is_empty() {
            ui.label(
                egui::RichText::new(format!(
                    "· Avg {}  Peak {}",
                    format_mb_per_sec(avg_mbps as f64),
                    format_mb_per_sec(peak_mbps as f64)
                ))
                .size(10.5)
                .monospace()
                .color(TEXT_MUTED),
            );
        }
    });
    ui.add_space(5.0);

    let series = [GraphSeries {
        name: title,
        values,
        color,
        fill_alpha: 70,
        stroke_width: 2.0,
    }];

    draw_time_series_graph(
        ui,
        155.0,
        max_y,
        |v| format!("{v:.0} Mb/sec"),
        &series,
    );
}

/// Computes `(mean, peak)` for a slice of speed readings in Mbps.
///
/// # Parameters
/// - `values`: Chronological speed samples in Mbps.
///
/// # Returns
/// Tuple `(average, maximum)`, or `(0.0, 0.0)` when `values` is empty.
fn summarize_series(values: &[f32]) -> (f32, f32) {
    if values.is_empty() {
        return (0.0, 0.0);
    }
    let mut sum = 0.0f32;
    let mut peak = 0.0f32;
    for &v in values {
        sum += v;
        if v > peak {
            peak = v;
        }
    }
    (sum / values.len() as f32, peak)
}

/// Rounds an observed peak speed (Mbps) up to a clean Y-axis ceiling.
///
/// # Parameters
/// - `peak_mbps`: Maximum observed speed in Mbps.
///
/// # Returns
/// Rounded upper Y-axis bound with at least a `50.0` Mbps floor and 20% headroom.
fn nice_speed_graph_ceiling(peak_mbps: f32) -> f32 {
    let target = (peak_mbps * 1.2).max(50.0);
    if target >= 1000.0 {
        (target / 500.0).ceil() * 500.0
    } else if target >= 200.0 {
        (target / 100.0).ceil() * 100.0
    } else {
        (target / 50.0).ceil() * 50.0
    }
}

/// Replaces `/Users/<username>/` with `/Users/user/` when privacy redaction is active.
///
/// # Parameters
/// - `path`: Raw filesystem path string.
///
/// # Returns
/// Redacted path string with the local account name masked.
fn redact_user_path(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("/Users/") {
        if let Some((_, tail)) = rest.split_once('/') {
            return format!("/Users/user/{tail}");
        }
    }
    path.to_string()
}

/// Renders a single rounded speed/responsiveness gauge card with a proportional progress bar.
///
/// # Parameters
/// - `ui`: Target `egui` layout region inside one column of the 4-column gauge strip.
/// - `title`: Gauge heading (e.g., `"Download"`, `"Responsiveness"`).
/// - `value`: Primary large monospace metric readout string (e.g., `"512.4 Mbps"` or `"—"`).
/// - `fill_frac`: Normalized bar fill fraction in `0.0..=1.0` (clamped).
/// - `accent`: Accent color for both the primary numeric readout and the gauge bar fill.
/// - `subtitle`: Muted explanatory caption rendered beneath the progress bar.
fn render_speed_gauge_card(
    ui: &mut Ui,
    title: &str,
    value: String,
    fill_frac: f32,
    accent: egui::Color32,
    subtitle: String,
) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(title)
                    .size(11.5)
                    .strong()
                    .color(TEXT_SECONDARY),
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(value)
                    .size(18.0)
                    .monospace()
                    .strong()
                    .color(accent),
            );
            ui.add_space(6.0);
            // Custom-painted 8 pt rounded horizontal gauge track and proportional fill bar.
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
            let painter = ui.painter_at(rect);
            painter.rect_filled(rect, CornerRadius::same(4), HEADER_BG);
            painter.rect_stroke(
                rect,
                CornerRadius::same(4),
                Stroke::new(1.0_f32, CARD_BORDER),
                StrokeKind::Inside,
            );
            let w = (rect.width() - 2.0) * fill_frac.clamp(0.0, 1.0);
            if w > 1.0 {
                let fill = Rect::from_min_max(
                    Pos2::new(rect.left() + 1.0, rect.top() + 1.0),
                    Pos2::new(rect.left() + 1.0 + w, rect.bottom() - 1.0),
                );
                painter.rect_filled(fill, CornerRadius::same(3), accent);
            }
            ui.add_space(4.0);
            ui.label(egui::RichText::new(subtitle).size(10.5).color(TEXT_MUTED));
        });
}

/// Renders a scrollable monospace console output well with line count and Copy Output button.
///
/// Automatically sticks to the bottom as new lines stream in from background tool jobs.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `ctx`: Global `egui` context used to copy all output lines to the system clipboard.
/// - `salt`: Unique `egui` scroll-area ID salt for this tool's console.
/// - `height`: Maximum scroll viewport height in logical points.
/// - `lines`: Ordered output lines captured from the tool's stdout/stderr.
/// - `empty_hint`: Placeholder instructional text shown when `lines` is empty.
fn render_console_output(
    ui: &mut Ui,
    ctx: &egui::Context,
    salt: &str,
    height: f32,
    lines: &[String],
    empty_hint: &str,
) {
    // Console header bar: title, line count, and clipboard copy button.
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("Output")
                .size(11.5)
                .strong()
                .color(TEXT_SECONDARY),
        );
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !lines.is_empty() && ui.small_button("Copy Output").clicked() {
                ctx.copy_text(lines.join("\n"));
            }
            ui.label(
                egui::RichText::new(format!("{} lines", lines.len()))
                    .size(10.5)
                    .monospace()
                    .color(TEXT_MUTED),
            );
        });
    });
    ui.add_space(4.0);

    // Recessed bidirectional scroll area anchored to bottom for live streaming logs.
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::both()
                .id_salt(salt)
                .max_height(height)
                .stick_to_bottom(true)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if lines.is_empty() {
                        ui.label(
                            egui::RichText::new(empty_hint)
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                    } else {
                        for line in lines {
                            ui.label(
                                egui::RichText::new(line)
                                    .size(11.0)
                                    .monospace()
                                    .color(TEXT_PRIMARY),
                            );
                        }
                    }
                });
        });
}

/// Renders a blue-accented primary action button (used to launch network utilities).
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `label`: Button label text.
///
/// # Returns
/// The [`egui::Response`] from adding the button to `ui`.
fn primary_button(ui: &mut Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        egui::RichText::new(label)
            .size(11.5)
            .strong()
            .color(TEXT_PRIMARY),
    )
    .fill(with_alpha(ACCENT_BLUE, 60))
    .stroke(Stroke::new(1.0_f32, ACCENT_BLUE));
    ui.add(btn)
}

/// Renders a red-accented destructive/cancellation button (used to stop running jobs).
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `label`: Button label text.
///
/// # Returns
/// The [`egui::Response`] from adding the button to `ui`.
fn danger_button(ui: &mut Ui, label: &str) -> egui::Response {
    let btn = egui::Button::new(
        egui::RichText::new(label)
            .size(11.5)
            .strong()
            .color(ACCENT_RED),
    )
    .fill(with_alpha(ACCENT_RED, 40))
    .stroke(Stroke::new(1.0_f32, ACCENT_RED));
    ui.add(btn)
}
