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

//! Native macOS network diagnostic tools runner and output parsers.
//!
//! Spawns built-in macOS networking utilities asynchronously on background
//! threads with safe argument arrays (never invoking a shell), real-time
//! line-by-line streaming, clean cancellation, and structured parsers for:
//! - **Ping** (`/sbin/ping`) with live RTT latency extraction and jitter stats
//! - **DNS Query** (`/usr/bin/dig`) with answer table and query-time parsing
//! - **Route Display** (`/usr/sbin/netstat -rn` kernel table + `/usr/sbin/traceroute`)
//! - **Whois** (`/usr/bin/whois`) with key registrar/network highlight extraction
//! - **Network Speed Test** (`/usr/bin/networkQuality -v`) with Download/Upload
//!   capacity (Mbps), Responsiveness (RPM), and latency parsing

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Streaming event emitted from a background tool subprocess.
#[derive(Clone, Debug)]
pub enum ToolEvent {
    /// A single line of stdout or stderr output.
    Line(String),
    /// Process exited cleanly or with a non-zero status code.
    Finished {
        /// Process exit status code, or `None` if terminated by a signal.
        exit_code: Option<i32>,
        /// `true` if cancellation was explicitly requested prior to completion.
        cancelled: bool,
    },
    /// Failed to launch the binary (for example, restricted environment or missing executable).
    Error(String),
}

/// Handle to a running asynchronous macOS diagnostic tool job.
pub struct RunningToolJob {
    /// Non-blocking channel receiver delivering [`ToolEvent`] messages from worker threads.
    rx: Receiver<ToolEvent>,
    /// Shared atomic flag set when [`RunningToolJob::cancel`] is invoked.
    cancel_flag: Arc<AtomicBool>,
    /// Mutex-guarded child OS PID (`u32`) while the subprocess is alive, or `None` after exit.
    child_pid: Arc<std::sync::Mutex<Option<u32>>>,
    /// Monotonic start instant used to report elapsed job runtime in seconds.
    started_at: Instant,
}

impl RunningToolJob {
    /// Spawns `program` with `args` on a background thread, streaming stdout and stderr lines
    /// and invoking `on_update` whenever new output or completion arrives.
    ///
    /// # Parameters
    /// * `program` - Absolute executable path to launch directly (without invoking a shell).
    /// * `args` - Argument vector passed verbatim to `program`.
    /// * `on_update` - Thread-safe notification callback invoked after each emitted [`ToolEvent`] (e.g. to wake the UI).
    ///
    /// # Returns
    /// Active [`RunningToolJob`] handle for draining events, measuring elapsed time, or cancelling the subprocess.
    pub fn spawn<F>(program: &'static str, args: Vec<String>, on_update: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        let (tx, rx) = mpsc::channel();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let child_pid = Arc::new(std::sync::Mutex::new(None));

        let cancel_bg = cancel_flag.clone();
        let pid_bg = child_pid.clone();
        let notify = Arc::new(on_update);

        thread::spawn(move || {
            // Launch the target diagnostic binary directly with piped stdout/stderr and null stdin.
            let spawn_res = Command::new(program)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();

            let mut child = match spawn_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(ToolEvent::Error(format!("Failed to launch {program}: {err}")));
                    notify();
                    return;
                }
            };

            // Publish child PID so cancel() can send SIGTERM immediately if requested.
            if let Ok(mut guard) = pid_bg.lock() {
                *guard = Some(child.id());
            }

            let stdout = child.stdout.take();
            let stderr = child.stderr.take();

            // Drain stderr concurrently on a helper thread to prevent pipe buffer deadlocks.
            let tx_err = tx.clone();
            let notify_err = notify.clone();
            let err_handle = stderr.map(|se| {
                thread::spawn(move || {
                    let reader = BufReader::new(se);
                    for line in reader.lines().map_while(Result::ok) {
                        if !line.trim().is_empty() {
                            let _ = tx_err.send(ToolEvent::Line(line));
                            notify_err();
                        }
                    }
                })
            });

            // Stream stdout line by line, checking the cancellation flag on each line.
            if let Some(so) = stdout {
                let reader = BufReader::new(so);
                for line in reader.lines().map_while(Result::ok) {
                    if cancel_bg.load(Ordering::Relaxed) {
                        let _ = child.kill();
                        break;
                    }
                    let _ = tx.send(ToolEvent::Line(line));
                    notify();
                }
            }

            // Wait for stderr draining and child reaping, then clear PID and emit completion.
            if let Some(h) = err_handle {
                let _ = h.join();
            }

            let status = child.wait().ok();
            let cancelled = cancel_bg.load(Ordering::Relaxed);
            if let Ok(mut guard) = pid_bg.lock() {
                *guard = None;
            }
            let _ = tx.send(ToolEvent::Finished {
                exit_code: status.and_then(|s| s.code()),
                cancelled,
            });
            notify();
        });

        Self {
            rx,
            cancel_flag,
            child_pid,
            started_at: Instant::now(),
        }
    }

    /// Drains all currently queued [`ToolEvent`] messages without blocking.
    ///
    /// # Returns
    /// Chronologically ordered vector of pending [`ToolEvent`] items received since the last call.
    pub fn drain_events(&self) -> Vec<ToolEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.rx.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Signals cancellation and terminates the underlying child process if still running.
    pub fn cancel(&self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        // Send POSIX SIGTERM to the live child PID so blocking tools (e.g. ping/traceroute) stop promptly.
        if let Ok(guard) = self.child_pid.lock() {
            if let Some(pid) = *guard {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
        }
    }

    /// Returns elapsed runtime in seconds since this tool job was started.
    ///
    /// # Returns
    /// Wall-clock elapsed time in seconds (`f32`).
    pub fn elapsed_secs(&self) -> f32 {
        self.started_at.elapsed().as_secs_f32()
    }
}

impl Drop for RunningToolJob {
    /// Cancels and terminates any still-running background subprocess when the job handle is dropped.
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Validates a hostname, domain, or IP address argument before passing it to a CLI tool.
///
/// # Parameters
/// * `raw` - Untrusted user-entered target string (hostname, IPv4, or IPv6 address).
///
/// # Returns
/// `Ok(String)` containing the trimmed, safe target string, or `Err(&'static str)` describing
/// why the input was rejected (empty, leading hyphen, too long, or disallowed characters).
pub fn validate_host_input(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Target cannot be empty.");
    }
    if trimmed.starts_with('-') {
        return Err("Target must not start with '-'.");
    }
    if trimmed.len() > 255 {
        return Err("Target is too long.");
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'))
    {
        return Err("Target contains unsupported characters.");
    }
    Ok(trimmed.to_string())
}

/// Extracted live latency statistics for a Ping session.
#[derive(Clone, Debug, Default)]
pub struct PingStats {
    /// Ordered RTT latency samples in milliseconds.
    pub rtt_ms: Vec<f32>,
    /// Transmitted packet count reported by summary or inferred from replies/timeouts.
    pub transmitted: u32,
    /// Received ICMP echo reply count.
    pub received: u32,
    /// Packet loss percentage (`0.0..=100.0`).
    pub loss_pct: f32,
    /// Minimum observed RTT in milliseconds.
    pub min_ms: f32,
    /// Average observed RTT in milliseconds.
    pub avg_ms: f32,
    /// Maximum observed RTT in milliseconds.
    pub max_ms: f32,
    /// Mean absolute difference between consecutive RTT samples in milliseconds.
    pub jitter_ms: f32,
}

impl PingStats {
    /// Parses a single `/sbin/ping` output line and updates latency/loss statistics.
    ///
    /// # Parameters
    /// * `line` - Raw line emitted by `/sbin/ping` (echo reply, timeout notice, or packet summary).
    pub fn ingest_line(&mut self, line: &str) {
        if let Some(ms) = parse_ping_rtt_ms(line) {
            self.rtt_ms.push(ms);
            self.received = self.rtt_ms.len() as u32;
            self.transmitted = self.transmitted.max(self.received);
            self.recompute();
            return;
        }
        if line.contains("Request timeout for icmp_seq") {
            self.transmitted += 1;
            self.recompute();
            return;
        }
        // Parse summary line: "4 packets transmitted, 4 packets received, 0.0% packet loss"
        if line.contains("packets transmitted") {
            let parts: Vec<&str> = line.split(',').collect();
            if let Some(tx) = parts.first().and_then(|s| s.split_whitespace().next()) {
                if let Ok(v) = tx.parse::<u32>() {
                    self.transmitted = v;
                }
            }
            if let Some(rx) = parts.get(1).and_then(|s| s.split_whitespace().next()) {
                if let Ok(v) = rx.parse::<u32>() {
                    self.received = v;
                }
            }
            self.recompute();
        }
    }

    /// Recomputes `loss_pct`, `min_ms`, `avg_ms`, `max_ms`, and `jitter_ms` from current counters and RTT samples.
    fn recompute(&mut self) {
        // Compute packet loss percentage from transmitted vs. received packet totals.
        if self.transmitted > 0 {
            let lost = self.transmitted.saturating_sub(self.received);
            self.loss_pct = (lost as f32 / self.transmitted as f32 * 100.0).clamp(0.0, 100.0);
        }
        if self.rtt_ms.is_empty() {
            return;
        }
        // Scan collected RTT samples for min, max, and arithmetic mean.
        let mut min_v = f32::MAX;
        let mut max_v = 0.0f32;
        let mut sum = 0.0f32;
        for &v in &self.rtt_ms {
            if v < min_v {
                min_v = v;
            }
            if v > max_v {
                max_v = v;
            }
            sum += v;
        }
        self.min_ms = min_v;
        self.max_ms = max_v;
        self.avg_ms = sum / self.rtt_ms.len() as f32;

        // Compute jitter as the mean absolute difference between adjacent RTT samples.
        if self.rtt_ms.len() >= 2 {
            let mut diff_sum = 0.0f32;
            for pair in self.rtt_ms.windows(2) {
                diff_sum += (pair[1] - pair[0]).abs();
            }
            self.jitter_ms = diff_sum / (self.rtt_ms.len() - 1) as f32;
        }
    }
}

/// Extracts `time=XX.X ms` RTT latency in milliseconds from a macOS `ping` reply line.
///
/// # Parameters
/// * `line` - Raw line of `/sbin/ping` output.
///
/// # Returns
/// Parsed RTT latency in milliseconds (`f32`), or `None` if no valid `time=` token is present.
pub fn parse_ping_rtt_ms(line: &str) -> Option<f32> {
    let idx = line.find("time=")?;
    let rest = &line[idx + 5..];
    let num_str = rest.split_whitespace().next()?;
    num_str.parse::<f32>().ok()
}

/// Parsed DNS record answer row from `dig`.
#[derive(Clone, Debug)]
pub struct DnsAnswerRecord {
    /// Queried owner name.
    pub name: String,
    /// Record TTL in seconds (string representation from `dig`).
    pub ttl: String,
    /// DNS class (`IN`).
    pub class: String,
    /// Record type (`A`, `AAAA`, `MX`, `TXT`, etc.).
    pub rtype: String,
    /// Record value / rdata.
    pub data: String,
}

/// Structured summary parsed from `/usr/bin/dig` output.
#[derive(Clone, Debug, Default)]
pub struct DnsSummary {
    /// DNS response status (`NOERROR`, `NXDOMAIN`, `SERVFAIL`, etc.).
    pub status: Option<String>,
    /// Query round-trip time in milliseconds.
    pub query_time_ms: Option<u64>,
    /// Answering resolver address.
    pub server: Option<String>,
    /// Parsed records from the `ANSWER SECTION`.
    pub answers: Vec<DnsAnswerRecord>,
}

/// Parses raw `/usr/bin/dig` lines into a structured [`DnsSummary`].
///
/// # Parameters
/// * `lines` - Collected stdout lines produced by `/usr/bin/dig`.
///
/// # Returns
/// [`DnsSummary`] containing response status, query duration (ms), answering server, and answer rows.
pub fn parse_dig_output(lines: &[String]) -> DnsSummary {
    let mut summary = DnsSummary::default();
    let mut in_answer_section = false;

    // Walk dig output lines with a lightweight section state machine for header, answers, and footer stats.
    for line in lines {
        let trimmed = line.trim();
        if trimmed.starts_with(";; ->>HEADER<<-") {
            if let Some(idx) = trimmed.find("status:") {
                let rest = &trimmed[idx + 7..];
                let st = rest.split(',').next().unwrap_or("").trim();
                if !st.is_empty() {
                    summary.status = Some(st.to_string());
                }
            }
            continue;
        }
        if trimmed.starts_with(";; ANSWER SECTION:") {
            in_answer_section = true;
            continue;
        }
        if trimmed.starts_with(";;") || trimmed.is_empty() {
            in_answer_section = false;
            if let Some(rest) = trimmed.strip_prefix(";; Query time:") {
                if let Some(num) = rest.split_whitespace().next() {
                    summary.query_time_ms = num.parse::<u64>().ok();
                }
            } else if let Some(rest) = trimmed.strip_prefix(";; SERVER:") {
                let srv = rest.split_whitespace().next().unwrap_or("").trim();
                if !srv.is_empty() {
                    summary.server = Some(srv.to_string());
                }
            }
            continue;
        }

        // Parse 5+ whitespace-delimited columns inside the ANSWER SECTION (name, ttl, class, type, rdata...).
        if in_answer_section && !trimmed.starts_with(';') {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() >= 5 {
                summary.answers.push(DnsAnswerRecord {
                    name: parts[0].to_string(),
                    ttl: parts[1].to_string(),
                    class: parts[2].to_string(),
                    rtype: parts[3].to_string(),
                    data: parts[4..].join(" "),
                });
            }
        }
    }

    summary
}

/// Single parsed entry from the macOS kernel routing table (`/usr/sbin/netstat -rn`).
#[derive(Clone, Debug)]
pub struct RouteEntry {
    /// Address family (`"IPv4"` or `"IPv6"`).
    pub family: &'static str,
    /// Destination network or host (`default`, `192.168.1/24`, etc.).
    pub destination: String,
    /// Next-hop gateway or link layer identifier (`link#15`, IP address, etc.).
    pub gateway: String,
    /// BSD route flags (`UGScg`, `UHLWI`, `UCS`, etc.).
    pub flags: String,
    /// Outgoing network interface (`en0`, `lo0`, `utun0`, etc.).
    pub netif: String,
    /// Optional route expiration timer in seconds (string representation, or empty if permanent).
    pub expire: String,
}

/// Queries the macOS kernel routing table synchronously via `/usr/sbin/netstat -rn`.
///
/// # Returns
/// `Ok(Vec<RouteEntry>)` containing all parsed IPv4 and IPv6 routes, or `Err(String)` if launching
/// or running `netstat` failed.
pub fn query_routing_table() -> Result<Vec<RouteEntry>, String> {
    let output = Command::new("/usr/sbin/netstat")
        .args(["-rn"])
        .output()
        .map_err(|e| format!("Failed to run netstat -rn: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("netstat exited with error: {}", err.trim()));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_netstat_routes(&text))
}

/// Parses `netstat -rn` output into structured IPv4 and IPv6 [`RouteEntry`] rows.
///
/// # Parameters
/// * `text` - Complete stdout text captured from `/usr/sbin/netstat -rn`.
///
/// # Returns
/// Ordered vector of parsed [`RouteEntry`] rows tagged with `"IPv4"` or `"IPv6"`.
pub fn parse_netstat_routes(text: &str) -> Vec<RouteEntry> {
    let mut routes = Vec::new();
    let mut family = "IPv4";

    // Track section headers ("Internet:" vs "Internet6:") and split each route line into columns.
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Routing tables") {
            continue;
        }
        if trimmed == "Internet:" {
            family = "IPv4";
            continue;
        }
        if trimmed == "Internet6:" {
            family = "IPv6";
            continue;
        }
        if trimmed.starts_with("Destination") {
            continue;
        }

        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() >= 4 {
            let expire = if parts.len() >= 5 {
                parts[4].to_string()
            } else {
                String::new()
            };
            routes.push(RouteEntry {
                family,
                destination: parts[0].to_string(),
                gateway: parts[1].to_string(),
                flags: parts[2].to_string(),
                netif: parts[3].to_string(),
                expire,
            });
        }
    }

    routes
}

/// Key metadata highlights parsed from `/usr/bin/whois` output.
#[derive(Clone, Debug, Default)]
pub struct WhoisHighlights {
    /// Extracted `(Label, Value)` pairs such as Registrar, Organization, CIDR, Expiry, etc.
    pub fields: Vec<(String, String)>,
}

/// Extracts concise highlight fields from raw `whois` lines.
///
/// # Parameters
/// * `lines` - Raw stdout lines returned by `/usr/bin/whois`.
///
/// # Returns
/// [`WhoisHighlights`] containing up to 12 deduplicated `(label, value)` pairs.
pub fn parse_whois_highlights(lines: &[String]) -> WhoisHighlights {
    let mut fields: Vec<(String, String)> = Vec::new();
    let wanted = [
        ("Domain Name", "Domain"),
        ("Registrar", "Registrar"),
        ("Organization", "Organization"),
        ("OrgName", "Organization"),
        ("Creation Date", "Created"),
        ("Registry Expiry Date", "Expires"),
        ("Updated Date", "Updated"),
        ("NetName", "NetName"),
        ("CIDR", "CIDR"),
        ("Country", "Country"),
        ("Name Server", "Name Server"),
    ];

    // Filter WHOIS comments, split key:value pairs, and capture up to 12 unique highlight fields.
    for line in lines {
        let t = line.trim();
        if t.is_empty() || t.starts_with('%') || t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once(':') else { continue };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        for &(match_key, display_label) in &wanted {
            if key.eq_ignore_ascii_case(match_key) {
                let already = fields
                    .iter()
                    .any(|(ek, ev)| ek == display_label && ev.eq_ignore_ascii_case(val));
                if !already && fields.len() < 12 {
                    fields.push((display_label.to_string(), val.to_string()));
                }
                break;
            }
        }
    }

    WhoisHighlights { fields }
}

/// Structured results parsed from Apple's native `/usr/bin/networkQuality -v` speed test.
#[derive(Clone, Debug, Default)]
pub struct SpeedTestResult {
    /// Measured download capacity in Mbps.
    pub download_mbps: Option<f64>,
    /// Measured upload capacity in Mbps.
    pub upload_mbps: Option<f64>,
    /// Measured responsiveness rating label (`High`, `Medium`, `Low`).
    pub responsiveness_rating: Option<String>,
    /// Measured responsiveness in Round-trips Per Minute (RPM).
    pub responsiveness_rpm: Option<u64>,
    /// Loaded latency in milliseconds.
    pub loaded_latency_ms: Option<f64>,
    /// Idle latency in milliseconds.
    pub idle_latency_ms: Option<f64>,
    /// Network interface used for the speed test (e.g. `"en0"`).
    pub interface_name: Option<String>,
    /// Local date and time string recorded when the speed test completed.
    pub completed_at_local: Option<String>,
}

/// CSV header written at the top of `speed_test_history.csv`.
pub const SPEED_HISTORY_CSV_HEADER: &str = "timestamp_utc,download_mbps,upload_mbps,responsiveness_rpm,responsiveness_rating,idle_latency_ms,loaded_latency_ms,interface,mode,server";

/// Public Apple `networkQuality` configuration endpoint returning the nearest Apple edge host.
const APPLE_NQ_CONFIG_URL: &str = "https://mensura.cdn-apple.com/api/v1/gm/config";

/// Public nearby speed-test server directory returning HTTPS servers sorted near the user.
const NEARBY_SPEED_SERVERS_URL: &str =
    "https://www.speedtest.net/api/js/servers?engine=js&limit=20";

/// Classification of a selectable speed-test server endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpeedTestServerKind {
    /// Apple's default auto-routed `networkQuality` CDN edge (`mensura.cdn-apple.com`).
    AppleEdge,
    /// Nearby HTTPS speed-test server executed via `/usr/bin/networkQuality -C file://...`.
    CustomHttps,
}

/// Metadata describing a single selectable speed-test server location.
#[derive(Clone, Debug, PartialEq)]
pub struct SpeedTestServer {
    /// Unique server identifier (`"apple-auto"` or directory ID such as `"16089"`).
    pub id: String,
    /// Execution backend kind (`AppleEdge` or `CustomHttps`).
    pub kind: SpeedTestServerKind,
    /// City/region display label (e.g., `"Austin, TX"` or `"Auto (Nearest Apple Edge)"`).
    pub location: String,
    /// Country name (e.g., `"United States"`).
    pub country: String,
    /// Two-letter ISO country code (e.g., `"US"`).
    pub country_code: String,
    /// Operating provider or sponsor name (e.g., `"University of Texas, Austin"`, `"Apple CDN"`).
    pub sponsor: String,
    /// Server hostname with optional port (e.g., `"speedtest.example.net:8080"`).
    pub host: String,
    /// Approximate geodesic distance from the user in kilometers (`None` for auto-routed edge).
    pub distance_km: Option<f64>,
    /// Optional server latitude in decimal degrees.
    pub latitude: Option<f64>,
    /// Optional server longitude in decimal degrees.
    pub longitude: Option<f64>,
    /// Optional live TCP connect latency measured when the server is selected (ms).
    pub probe_latency_ms: Option<f64>,
    /// Optional resolved server IP address reported by the live probe.
    pub resolved_ip: Option<String>,
}

impl SpeedTestServer {
    /// Constructs the default Apple automatic nearest-edge server entry.
    ///
    /// # Parameters
    /// - `endpoint`: Optional live edge hostname parsed from `mensura.cdn-apple.com/api/v1/gm/config`.
    ///
    /// # Returns
    /// A [`SpeedTestServer`] representing Apple's auto-selected `networkQuality` edge.
    pub fn apple_auto(endpoint: Option<String>) -> Self {
        Self {
            id: "apple-auto".to_string(),
            kind: SpeedTestServerKind::AppleEdge,
            location: "Auto (Nearest Apple Edge)".to_string(),
            country: "Automatic".to_string(),
            country_code: String::new(),
            sponsor: "Apple CDN (networkQuality)".to_string(),
            host: endpoint.unwrap_or_else(|| "mensura.cdn-apple.com".to_string()),
            distance_km: None,
            latitude: None,
            longitude: None,
            probe_latency_ms: None,
            resolved_ip: None,
        }
    }

    /// Formats a concise pull-down menu label showing location, sponsor, and distance.
    ///
    /// # Returns
    /// Display string suitable for `egui::ComboBox` items.
    pub fn dropdown_label(&self) -> String {
        match self.kind {
            SpeedTestServerKind::AppleEdge => "Auto - Nearest Apple Edge".to_string(),
            SpeedTestServerKind::CustomHttps => {
                let dist = self
                    .distance_km
                    .map(|km| format!(" ({km:.0} km)"))
                    .unwrap_or_default();
                if self.sponsor.is_empty() {
                    format!("{}{dist}", self.location)
                } else {
                    format!("{} - {}{dist}", self.location, self.sponsor)
                }
            }
        }
    }

    /// Formats a compact server label stored in `speed_test_history.csv`.
    ///
    /// # Returns
    /// Sanitized compact server identifier (e.g. `"Apple Edge"` or `"Austin, TX (Fiberfirst)"`).
    pub fn history_label(&self) -> String {
        match self.kind {
            SpeedTestServerKind::AppleEdge => "Apple Edge (Auto)".to_string(),
            SpeedTestServerKind::CustomHttps => {
                if self.sponsor.is_empty() {
                    self.location.clone()
                } else {
                    format!("{} ({})", self.location, self.sponsor)
                }
            }
        }
    }

    /// Returns the lightweight HTTPS URL used to probe server connectivity and latency.
    ///
    /// # Returns
    /// Full HTTPS URL targeting a tiny `<= 1 KB` response on this server.
    pub fn probe_url(&self) -> String {
        match self.kind {
            SpeedTestServerKind::AppleEdge => {
                "https://mensura.cdn-apple.com/api/v1/gm/small".to_string()
            }
            SpeedTestServerKind::CustomHttps => {
                format!("https://{}/download?size=1024", self.host)
            }
        }
    }

    /// Writes a temporary Apple `networkQuality` 6-URL JSON config file for custom HTTPS servers.
    ///
    /// Returns `Ok(None)` for [`SpeedTestServerKind::AppleEdge`] so `/usr/bin/networkQuality`
    /// uses Apple's built-in default configuration.
    ///
    /// # Returns
    /// `Ok(Some(PathBuf))` pointing to the generated JSON config file for custom servers,
    /// `Ok(None)` for Apple Auto, or `Err(String)` if the host is invalid or writing fails.
    pub fn write_network_quality_config(&self) -> Result<Option<PathBuf>, String> {
        if self.kind == SpeedTestServerKind::AppleEdge {
            return Ok(None);
        }
        let host = validate_host_input(&self.host)
            .map_err(|e| format!("Invalid speed test server host: {e}"))?;
        let base = format!("https://{host}");
        let json = format!(
            "{{\n  \"version\": 1,\n  \"urls\": {{\n    \"small_https_download_url\": \"{base}/download?size=1024\",\n    \"large_https_download_url\": \"{base}/download?size=50000000\",\n    \"https_upload_url\": \"{base}/upload\",\n    \"small_download_url\": \"{base}/download?size=1024\",\n    \"large_download_url\": \"{base}/download?size=50000000\",\n    \"upload_url\": \"{base}/upload\"\n  }}\n}}\n"
        );
        let cfg_path = std::env::temp_dir().join(format!(
            "openmac_nq_server_{}.json",
            std::process::id()
        ));
        fs::write(&cfg_path, json)
            .map_err(|e| format!("Failed to write networkQuality config: {e}"))?;
        Ok(Some(cfg_path))
    }
}

/// Result returned by a lightweight live TCP/HTTPS probe against a selected speed-test server.
#[derive(Clone, Debug)]
pub struct SpeedServerProbeResult {
    /// Identifier of the probed [`SpeedTestServer`].
    pub server_id: String,
    /// Measured TCP connect latency in milliseconds, if reachable.
    pub latency_ms: Option<f64>,
    /// Resolved remote IP address reported by `/usr/bin/curl`, if available.
    pub resolved_ip: Option<String>,
}

/// Spawns a background thread to detect Apple's nearest `networkQuality` edge and
/// nearby public HTTPS speed-test server locations sorted by distance from the user.
///
/// # Parameters
/// - `on_complete`: Thread-safe notification callback invoked once discovery finishes (e.g. `ctx.request_repaint()`).
///
/// # Returns
/// `Receiver<Result<Vec<SpeedTestServer>, String>>` delivering the discovered server list
/// (always starting with Apple's automatic nearest edge) or a descriptive network error.
pub fn spawn_speed_server_discovery<F>(
    on_complete: F,
) -> Receiver<Result<Vec<SpeedTestServer>, String>>
where
    F: Fn() + Send + Sync + 'static,
{
    let (tx, rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("speed-server-discovery".to_string())
        .spawn(move || {
            let res = discover_nearby_speed_servers();
            let _ = tx.send(res);
            on_complete();
        });
    rx
}

/// Spawns a lightweight background probe thread to measure TCP connect latency and
/// resolved IP address for a selected [`SpeedTestServer`].
///
/// # Parameters
/// - `server`: Snapshot of the selected server to probe.
/// - `on_complete`: Thread-safe callback invoked when the probe completes.
///
/// # Returns
/// `Receiver<SpeedServerProbeResult>` delivering the measured latency and IP address.
pub fn spawn_speed_server_probe<F>(
    server: SpeedTestServer,
    on_complete: F,
) -> Receiver<SpeedServerProbeResult>
where
    F: Fn() + Send + Sync + 'static,
{
    let (tx, rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("speed-server-probe".to_string())
        .spawn(move || {
            let result = probe_speed_server(&server);
            let _ = tx.send(result);
            on_complete();
        });
    rx
}

/// Synchronously queries Apple's `networkQuality` config and the nearby public speed-test
/// server directory using `/usr/bin/curl`.
///
/// # Returns
/// `Ok(Vec<SpeedTestServer>)` beginning with Apple Nearest Edge followed by nearby HTTPS
/// locations sorted by distance, or `Err(String)` if discovery failed completely.
fn discover_nearby_speed_servers() -> Result<Vec<SpeedTestServer>, String> {
    // 1. Discover Apple's live nearest edge hostname for the default Auto option.
    let apple_endpoint = fetch_url_text(APPLE_NQ_CONFIG_URL, 5)
        .ok()
        .and_then(|body| parse_apple_test_endpoint(&body));
    let mut servers = vec![SpeedTestServer::apple_auto(apple_endpoint)];

    // 2. Query nearby HTTPS speed-test servers sorted by proximity to the user's location.
    match fetch_url_text(NEARBY_SPEED_SERVERS_URL, 8) {
        Ok(body) => {
            let mut nearby = parse_nearby_speed_servers_json(&body);
            nearby.sort_by(|a, b| {
                a.distance_km
                    .unwrap_or(f64::MAX)
                    .partial_cmp(&b.distance_km.unwrap_or(f64::MAX))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            servers.extend(nearby);
            Ok(servers)
        }
        Err(err) => {
            // Still succeed with Apple Auto if the nearby directory couldn't be reached,
            // returning an error only when no nearby locations were detected.
            Err(format!("Nearby server lookup failed ({err}); using Apple Auto."))
        }
    }
}

/// Measures TCP connect latency and resolved IP for `server` using `/usr/bin/curl`.
///
/// # Parameters
/// - `server`: Target [`SpeedTestServer`] to probe.
///
/// # Returns
/// [`SpeedServerProbeResult`] containing measured connect latency (ms) and remote IP.
fn probe_speed_server(server: &SpeedTestServer) -> SpeedServerProbeResult {
    let url = server.probe_url();
    let output = Command::new("/usr/bin/curl")
        .args([
            "-sS",
            "-o",
            "/dev/null",
            "--connect-timeout",
            "4",
            "--max-time",
            "6",
            "-w",
            "%{time_connect}|%{remote_ip}",
            &url,
        ])
        .output();

    if let Ok(out) = output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut parts = text.trim().split('|');
            let latency_ms = parts
                .next()
                .and_then(|s| s.parse::<f64>().ok())
                .filter(|&secs| secs > 0.0)
                .map(|secs| secs * 1000.0);
            let resolved_ip = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            return SpeedServerProbeResult {
                server_id: server.id.clone(),
                latency_ms,
                resolved_ip,
            };
        }
    }

    SpeedServerProbeResult {
        server_id: server.id.clone(),
        latency_ms: None,
        resolved_ip: None,
    }
}

/// Fetches a UTF-8 response body from `url` via `/usr/bin/curl` with strict timeouts.
///
/// # Parameters
/// - `url`: Target HTTPS URL.
/// - `timeout_secs`: Maximum total transfer duration in seconds.
///
/// # Returns
/// `Ok(String)` on HTTP 2xx success, or `Err(String)` on network or HTTP failure.
fn fetch_url_text(url: &str, timeout_secs: u32) -> Result<String, String> {
    let timeout_str = timeout_secs.to_string();
    let output = Command::new("/usr/bin/curl")
        .args([
            "-fsSL",
            "--connect-timeout",
            "4",
            "--max-time",
            &timeout_str,
            "-H",
            "User-Agent: OpenMacAnalysis/1.0",
            url,
        ])
        .output()
        .map_err(|e| format!("curl launch failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            "request failed".to_string()
        } else {
            stderr
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).to_string())
}

/// Extracts `"test_endpoint"` from Apple's `mensura.cdn-apple.com/api/v1/gm/config` JSON.
///
/// # Parameters
/// - `json`: Raw JSON string returned by Apple's `networkQuality` config endpoint.
///
/// # Returns
/// `Some(String)` containing the nearest Apple edge hostname, or `None` if absent.
pub fn parse_apple_test_endpoint(json: &str) -> Option<String> {
    extract_json_field_str(json, "test_endpoint").filter(|s| !s.trim().is_empty())
}

/// Parses a JSON array of nearby speed-test server objects into HTTPS-capable [`SpeedTestServer`]s.
///
/// # Parameters
/// - `json`: Raw JSON array string returned by the nearby server directory endpoint.
///
/// # Returns
/// Deduplicated list of valid HTTPS [`SpeedTestServer`] entries with validated hostnames.
pub fn parse_nearby_speed_servers_json(json: &str) -> Vec<SpeedTestServer> {
    let mut servers = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for obj in split_top_level_json_objects(json) {
        // Only include servers that advertise working HTTPS endpoints for networkQuality -C.
        let https_ok = extract_json_field_raw(obj, "https_functional")
            .map(|v| v.trim().trim_matches('"') == "1" || v.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        if !https_ok {
            continue;
        }

        let Some(host) = extract_json_field_str(obj, "host") else {
            continue;
        };
        let Ok(clean_host) = validate_host_input(&host) else {
            continue;
        };

        let id = extract_json_field_str(obj, "id")
            .or_else(|| extract_json_field_raw(obj, "id").map(|s| s.trim().to_string()))
            .unwrap_or_else(|| clean_host.clone());
        if !seen_ids.insert(id.clone()) {
            continue;
        }

        let location = extract_json_field_str(obj, "name").unwrap_or_else(|| clean_host.clone());
        let country = extract_json_field_str(obj, "country").unwrap_or_default();
        let country_code = extract_json_field_str(obj, "cc").unwrap_or_default();
        let sponsor = extract_json_field_str(obj, "sponsor").unwrap_or_default();
        let distance_km = extract_json_field_raw(obj, "distance")
            .and_then(|v| v.trim().trim_matches('"').parse::<f64>().ok());
        let latitude = extract_json_field_raw(obj, "lat")
            .and_then(|v| v.trim().trim_matches('"').parse::<f64>().ok());
        let longitude = extract_json_field_raw(obj, "lon")
            .and_then(|v| v.trim().trim_matches('"').parse::<f64>().ok());

        servers.push(SpeedTestServer {
            id,
            kind: SpeedTestServerKind::CustomHttps,
            location,
            country,
            country_code,
            sponsor,
            host: clean_host,
            distance_km,
            latitude,
            longitude,
            probe_latency_ms: None,
            resolved_ip: None,
        });
    }

    servers
}

/// Splits a JSON array of objects (`[{...}, {...}]`) into individual `{...}` object slices,
/// correctly respecting quoted strings and escape sequences.
///
/// # Parameters
/// - `json`: Raw JSON array string.
///
/// # Returns
/// Vector of string slices, each spanning one balanced `{...}` object inside the array.
fn split_top_level_json_objects(json: &str) -> Vec<&str> {
    let bytes = json.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut obj_start: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(start) = obj_start.take() {
                            out.push(&json[start..=i]);
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    out
}

/// Extracts and unescapes a JSON string value for `key` inside a flat JSON object slice.
///
/// # Parameters
/// - `obj`: Flat `{...}` JSON object slice.
/// - `key`: Exact unescaped field key name to locate.
///
/// # Returns
/// `Some(String)` containing the decoded string value, or `None` if not present or not a string.
fn extract_json_field_str(obj: &str, key: &str) -> Option<String> {
    let raw = extract_json_field_raw(obj, key)?;
    let trimmed = raw.trim();
    if trimmed.starts_with('"') {
        read_json_quoted_str(trimmed, 0).map(|(s, _)| s)
    } else {
        None
    }
}

/// Extracts the raw value slice (string literal, number, or boolean) for `key` inside a flat JSON object.
///
/// # Parameters
/// - `obj`: Flat `{...}` JSON object slice.
/// - `key`: Exact property name to look up.
///
/// # Returns
/// `Some(&str)` spanning the raw JSON value token, or `None` if absent.
fn extract_json_field_raw<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let (token, next_i) = read_json_quoted_str(obj, i)?;
            i = next_i;
            let mut look = i;
            while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < bytes.len() && bytes[look] == b':' {
                look += 1;
                while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                    look += 1;
                }
                if token == key && look < bytes.len() {
                    if bytes[look] == b'"' {
                        let (_, end_i) = read_json_quoted_str(obj, look)?;
                        return Some(&obj[look..end_i]);
                    }
                    let start = look;
                    while look < bytes.len()
                        && !matches!(bytes[look], b',' | b'}' | b']')
                    {
                        look += 1;
                    }
                    return Some(&obj[start..look]);
                }
                i = look;
            }
        } else {
            i += 1;
        }
    }

    None
}

/// Reads and unescapes a JSON double-quoted string beginning at byte offset `start`.
///
/// # Parameters
/// - `s`: Input JSON string slice.
/// - `start`: Byte index of the opening `'"'` quote.
///
/// # Returns
/// `Some((unescaped, next_byte_index))` immediately after the closing quote, or `None` if unterminated.
fn read_json_quoted_str(s: &str, start: usize) -> Option<(String, usize)> {
    let mut chars = s[start..].char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut out = String::new();
    while let Some((rel_idx, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, start + rel_idx + 1)),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Single persisted record representing one completed network speed test run.
#[derive(Clone, Debug, PartialEq)]
pub struct SpeedTestHistoryEntry {
    /// ISO-8601 UTC timestamp when the test completed (e.g. `"2026-12-11T18:10:17Z"`).
    pub timestamp_utc: String,
    /// Measured download capacity in Mbps.
    pub download_mbps: f64,
    /// Measured upload capacity in Mbps.
    pub upload_mbps: f64,
    /// Measured responsiveness in Round-trips Per Minute (RPM), if reported.
    pub responsiveness_rpm: Option<u64>,
    /// Qualitative responsiveness rating (`High`, `Medium`, `Low`), if reported.
    pub responsiveness_rating: Option<String>,
    /// Idle latency in milliseconds, if reported.
    pub idle_latency_ms: Option<f64>,
    /// Loaded latency in milliseconds, if reported.
    pub loaded_latency_ms: Option<f64>,
    /// Network interface name used for the test (e.g. `"en0"`), if reported.
    pub interface_name: Option<String>,
    /// Execution mode (`"sequential"` or `"parallel"`).
    pub mode: String,
    /// Optional selected server location label (e.g. `"Apple Edge (Auto)"` or `"Austin, TX (Fiberfirst)"`).
    pub server_label: Option<String>,
}

impl SpeedTestHistoryEntry {
    /// Constructs a timestamped [`SpeedTestHistoryEntry`] from a completed [`SpeedTestResult`].
    ///
    /// # Parameters
    /// - `result`: Parsed speed test measurements from `/usr/bin/networkQuality -v`.
    /// - `sequential`: Whether the test ran in sequential (`-s`) mode instead of parallel mode.
    /// - `server_label`: Optional human-readable label of the selected test server location.
    ///
    /// # Returns
    /// `Some(SpeedTestHistoryEntry)` when at least download or upload speed was measured, or
    /// `None` if neither bandwidth metric was parsed.
    pub fn from_result(
        result: &SpeedTestResult,
        sequential: bool,
        server_label: Option<String>,
    ) -> Option<Self> {
        if result.download_mbps.is_none() && result.upload_mbps.is_none() {
            return None;
        }
        Some(Self {
            timestamp_utc: current_utc_iso8601(),
            download_mbps: result.download_mbps.unwrap_or(0.0),
            upload_mbps: result.upload_mbps.unwrap_or(0.0),
            responsiveness_rpm: result.responsiveness_rpm,
            responsiveness_rating: result.responsiveness_rating.clone(),
            idle_latency_ms: result.idle_latency_ms,
            loaded_latency_ms: result.loaded_latency_ms,
            interface_name: result.interface_name.clone(),
            mode: if sequential {
                "sequential".to_string()
            } else {
                "parallel".to_string()
            },
            server_label,
        })
    }

    /// Serializes this entry into a single CSV row matching [`SPEED_HISTORY_CSV_HEADER`].
    ///
    /// # Returns
    /// A comma-separated line without a trailing newline.
    pub fn to_csv_line(&self) -> String {
        let rpm = self
            .responsiveness_rpm
            .map(|v| v.to_string())
            .unwrap_or_default();
        let rating = sanitize_csv_field(self.responsiveness_rating.as_deref().unwrap_or(""));
        let idle = self
            .idle_latency_ms
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();
        let loaded = self
            .loaded_latency_ms
            .map(|v| format!("{v:.2}"))
            .unwrap_or_default();
        let iface = sanitize_csv_field(self.interface_name.as_deref().unwrap_or(""));
        let mode = sanitize_csv_field(&self.mode);
        let server = sanitize_csv_field(self.server_label.as_deref().unwrap_or(""));
        let ts = sanitize_csv_field(&self.timestamp_utc);
        format!(
            "{ts},{:.2},{:.2},{rpm},{rating},{idle},{loaded},{iface},{mode},{server}",
            self.download_mbps, self.upload_mbps
        )
    }

    /// Parses one CSV data row into a [`SpeedTestHistoryEntry`].
    ///
    /// # Parameters
    /// - `line`: Raw line read from `speed_test_history.csv`.
    ///
    /// # Returns
    /// `Some(SpeedTestHistoryEntry)` when the row contains valid timestamp and bandwidth fields,
    /// or `None` for header/blank/malformed lines.
    pub fn from_csv_line(line: &str) -> Option<Self> {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("timestamp_utc,") {
            return None;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 3 {
            return None;
        }
        let timestamp_utc = cols[0].trim().to_string();
        let download_mbps = cols[1].trim().parse::<f64>().ok()?;
        let upload_mbps = cols[2].trim().parse::<f64>().ok()?;
        let responsiveness_rpm = cols
            .get(3)
            .and_then(|s| s.trim().parse::<u64>().ok());
        let responsiveness_rating = cols
            .get(4)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let idle_latency_ms = cols
            .get(5)
            .and_then(|s| s.trim().parse::<f64>().ok());
        let loaded_latency_ms = cols
            .get(6)
            .and_then(|s| s.trim().parse::<f64>().ok());
        let interface_name = cols
            .get(7)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mode = cols
            .get(8)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("parallel")
            .to_string();
        let server_label = cols
            .get(9)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        Some(Self {
            timestamp_utc,
            download_mbps,
            upload_mbps,
            responsiveness_rpm,
            responsiveness_rating,
            idle_latency_ms,
            loaded_latency_ms,
            interface_name,
            mode,
            server_label,
        })
    }

    /// Formats this entry's timestamp in the host's local timezone (`YYYY-MM-DD HH:MM:SS`).
    ///
    /// Converts stored ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ`) into local wall-clock
    /// time using `localtime_r`, falling back to the raw stored string if already local or
    /// non-standard.
    ///
    /// # Returns
    /// Human-readable local date and time string matching the Mac's current timezone.
    pub fn display_local_timestamp(&self) -> String {
        if let Some(secs) = parse_utc_iso8601_to_unix(&self.timestamp_utc) {
            format_unix_secs_local(secs)
        } else {
            self.timestamp_utc.clone()
        }
    }
}

/// Resolves the default macOS Application Support path for the speed test CSV history file.
///
/// # Returns
/// `~/Library/Application Support/OpenMacAnalysis/speed_test_history.csv` when `HOME` is set,
/// falling back to `./speed_test_history.csv`.
pub fn default_speed_history_path() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("OpenMacAnalysis")
                .join("speed_test_history.csv");
        }
    }
    PathBuf::from("speed_test_history.csv")
}

/// Loads all historical speed test entries from the CSV file at `path`.
///
/// Returns an empty `Vec` if the file does not yet exist.
///
/// # Parameters
/// - `path`: Filesystem path to `speed_test_history.csv`.
///
/// # Returns
/// `Ok(Vec<SpeedTestHistoryEntry>)` in chronological file order, or `Err(String)` on I/O failure.
pub fn load_speed_test_history(path: &Path) -> Result<Vec<SpeedTestHistoryEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    let mut entries = Vec::new();
    for line in content.lines() {
        if let Some(entry) = SpeedTestHistoryEntry::from_csv_line(line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Appends one [`SpeedTestHistoryEntry`] to the CSV file at `path`, creating parent directories
/// and writing [`SPEED_HISTORY_CSV_HEADER`] if the file is new or empty.
///
/// # Parameters
/// - `path`: Target CSV file path.
/// - `entry`: Completed speed test record to append.
///
/// # Returns
/// `Ok(())` on success, or `Err(String)` if directories cannot be created or the write fails.
pub fn append_speed_test_history(
    path: &Path,
    entry: &SpeedTestHistoryEntry,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
        }
    }

    let needs_header = fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Failed to open {}: {e}", path.display()))?;

    if needs_header {
        writeln!(file, "{SPEED_HISTORY_CSV_HEADER}")
            .map_err(|e| format!("Failed to write CSV header: {e}"))?;
    }
    writeln!(file, "{}", entry.to_csv_line())
        .map_err(|e| format!("Failed to append CSV record: {e}"))?;
    Ok(())
}

/// Strips commas and newlines from a scalar CSV field so single-line CSV rows stay well-formed.
///
/// # Parameters
/// - `s`: Raw string slice to sanitize.
///
/// # Returns
/// Clean field text safe for unquoted CSV serialization.
fn sanitize_csv_field(s: &str) -> String {
    s.chars()
        .filter(|&c| c != ',' && c != '\n' && c != '\r')
        .collect()
}

/// Formats the current wall-clock UTC time as an ISO-8601 string (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's civil-from-days algorithm without external date crates.
///
/// # Returns
/// Current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

/// Formats the current wall-clock local date and time as `YYYY-MM-DD HH:MM:SS`
/// using the Mac's active system timezone (`localtime_r`).
///
/// # Returns
/// Current local date and time string (e.g. `"2026-12-11 19:53:19"`).
pub fn current_local_datetime() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_local(secs)
}

/// Converts a Unix epoch timestamp in seconds to a local date and time string
/// (`YYYY-MM-DD HH:MM:SS`) via POSIX `libc::localtime_r`.
///
/// # Parameters
/// - `unix_secs`: Whole seconds elapsed since `1970-01-01T00:00:00Z`.
///
/// # Returns
/// Formatted local date and time string, falling back to UTC if `localtime_r` fails.
pub fn format_unix_secs_local(unix_secs: u64) -> String {
    let t = unix_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let res = unsafe { libc::localtime_r(&t, &mut tm) };
    if res.is_null() {
        return format_unix_secs_utc(unix_secs);
    }
    let year = tm.tm_year + 1900;
    let mon = tm.tm_mon + 1;
    let day = tm.tm_mday;
    let hour = tm.tm_hour;
    let min = tm.tm_min;
    let sec = tm.tm_sec;
    format!("{year:04}-{mon:02}-{day:02} {hour:02}:{min:02}:{sec:02}")
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) back to Unix epoch seconds.
///
/// # Parameters
/// - `ts`: Timestamp string in `YYYY-MM-DDTHH:MM:SSZ` format.
///
/// # Returns
/// `Some(unix_secs)` on valid UTC ISO-8601 input, or `None` otherwise.
pub fn parse_utc_iso8601_to_unix(ts: &str) -> Option<u64> {
    let s = ts.trim().strip_suffix('Z')?;
    let (date_part, time_part) = s.split_once('T')?;
    let mut d = date_part.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;

    let mut t = time_part.split(':');
    let hour: u64 = t.next()?.parse().ok()?;
    let min: u64 = t.next()?.parse().ok()?;
    let sec: u64 = t.next()?.parse().ok()?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        return None;
    }

    // Howard Hinnant's days-from-civil inverse algorithm (days since 1970-01-01).
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}

/// Formats a speed value in Megabits per second using explicit `Mb/sec` units.
///
/// # Parameters
/// - `mbps`: Bandwidth rate in Megabits per second.
///
/// # Returns
/// Formatted string such as `"401.7 Mb/sec"`, `"269.1 Mb/sec"`, or `"0 Mb/sec"`.
pub fn format_mb_per_sec(mbps: f64) -> String {
    if mbps >= 100.0 {
        format!("{mbps:.1} Mb/sec")
    } else if mbps >= 0.1 {
        format!("{mbps:.1} Mb/sec")
    } else {
        "0 Mb/sec".to_string()
    }
}

/// Formats a speed value in Megabits per second as equivalent Megabytes per second (`MB/s`).
///
/// # Parameters
/// - `mbps`: Bandwidth rate in Megabits per second.
///
/// # Returns
/// Formatted string such as `"50.2 MB/s"`.
pub fn format_mbytes_per_sec(mbps: f64) -> String {
    let mbytes = (mbps / 8.0).max(0.0);
    format!("{mbytes:.1} MB/s")
}

/// Converts a Unix epoch timestamp in seconds to an ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// # Parameters
/// - `unix_secs`: Whole seconds elapsed since `1970-01-01T00:00:00Z`.
///
/// # Returns
/// Formatted UTC timestamp string.
pub fn format_unix_secs_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    // Civil calendar conversion from days since 1970-01-01.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parses output lines from `/usr/bin/networkQuality -v` into a [`SpeedTestResult`].
///
/// # Parameters
/// * `lines` - Raw stdout lines captured from `/usr/bin/networkQuality -v`.
///
/// # Returns
/// Structured [`SpeedTestResult`] populated with any parsed throughput, responsiveness, latency,
/// and interface fields.
pub fn parse_network_quality_output(lines: &[String]) -> SpeedTestResult {
    let mut res = SpeedTestResult::default();

    // Match verbose networkQuality summary prefixes to extract capacities, RPM, and latencies.
    for line in lines {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Downlink capacity:") {
            res.download_mbps = parse_capacity_mbps(rest);
        } else if let Some(rest) = t.strip_prefix("Uplink capacity:") {
            res.upload_mbps = parse_capacity_mbps(rest);
        } else if let Some(rest) = t.strip_prefix("Responsiveness:") {
            let trimmed = rest.trim();
            if let Some(rating) = trimmed.split_whitespace().next() {
                res.responsiveness_rating = Some(rating.to_string());
            }
            // Extract parenthesized "(XX.X milliseconds | NNNN RPM)" metrics when present.
            if let Some(open) = trimmed.find('(') {
                let inside = &trimmed[open + 1..];
                if let Some(ms_pos) = inside.find("milliseconds") {
                    let ms_str = inside[..ms_pos].trim();
                    res.loaded_latency_ms = ms_str.parse::<f64>().ok();
                }
                if let Some(rpm_pos) = inside.find("RPM") {
                    let before_rpm = inside[..rpm_pos].trim();
                    if let Some(rpm_str) = before_rpm.split_whitespace().last() {
                        res.responsiveness_rpm = rpm_str.parse::<u64>().ok();
                    }
                }
            }
        } else if let Some(rest) = t.strip_prefix("Idle Latency:") {
            if let Some(num) = rest.split_whitespace().next() {
                res.idle_latency_ms = num.parse::<f64>().ok();
            }
        } else if let Some(rest) = t.strip_prefix("Interface:") {
            let iface = rest.trim();
            if !iface.is_empty() {
                res.interface_name = Some(iface.to_string());
            }
        }
    }

    res
}

/// Parses a `networkQuality` bandwidth string (e.g. `"642.150 Mbps"`, `"1.25 Gbps"`, `"500 Kbps"`)
/// and normalizes it into megabits per second (Mbps).
///
/// # Parameters
/// * `s` - Trailing value slice following `"Downlink capacity:"` or `"Uplink capacity:"`.
///
/// # Returns
/// Normalized throughput in Mbps (`f64`), or `None` if the leading number cannot be parsed.
fn parse_capacity_mbps(s: &str) -> Option<f64> {
    let mut parts = s.split_whitespace();
    let num: f64 = parts.next()?.parse().ok()?;
    let unit = parts.next().unwrap_or("Mbps");
    if unit.eq_ignore_ascii_case("Gbps") {
        Some(num * 1000.0)
    } else if unit.eq_ignore_ascii_case("Kbps") {
        Some(num / 1000.0)
    } else {
        Some(num)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that `validate_host_input` accepts valid hosts/IPs and rejects shell or flag injection.
    #[test]
    fn validates_host_inputs_safely() {
        assert_eq!(validate_host_input("apple.com").unwrap(), "apple.com");
        assert_eq!(validate_host_input(" 1.1.1.1 ").unwrap(), "1.1.1.1");
        assert!(validate_host_input("").is_err());
        assert!(validate_host_input("-rf").is_err());
        assert!(validate_host_input("a; rm -rf /").is_err());
    }

    /// Verifies incremental RTT, packet count, average, and jitter computation in `PingStats`.
    #[test]
    fn parses_ping_rtt_and_stats() {
        let mut stats = PingStats::default();
        stats.ingest_line("64 bytes from 1.1.1.1: icmp_seq=0 ttl=57 time=12.400 ms");
        stats.ingest_line("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=16.400 ms");
        stats.ingest_line("2 packets transmitted, 2 packets received, 0.0% packet loss");

        assert_eq!(stats.received, 2);
        assert_eq!(stats.transmitted, 2);
        assert!((stats.avg_ms - 14.4).abs() < 0.01);
        assert!((stats.jitter_ms - 4.0).abs() < 0.01);
    }

    /// Verifies structured output parsing for `dig`, `netstat -rn`, and `networkQuality -v`.
    #[test]
    fn parses_dig_netstat_whois_and_network_quality() {
        let dig_lines = vec![
            ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1234".into(),
            ";; ANSWER SECTION:".into(),
            "apple.com.\t\t1200\tIN\tA\t17.253.144.10".into(),
            ";; Query time: 18 msec".into(),
            ";; SERVER: 192.0.2.53#53(192.0.2.53)".into(),
        ];
        let dig = parse_dig_output(&dig_lines);
        assert_eq!(dig.status.as_deref(), Some("NOERROR"));
        assert_eq!(dig.query_time_ms, Some(18));
        assert_eq!(dig.answers.len(), 1);
        assert_eq!(dig.answers[0].data, "17.253.144.10");

        let routes = parse_netstat_routes(
            "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.0.2.1          UGScg                 en0\n\nInternet6:\nDestination                             Gateway                         Flags         Netif Expire\n::1                                     ::1                             UHL             lo0\n",
        );
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].family, "IPv4");
        assert_eq!(routes[0].destination, "default");
        assert_eq!(routes[1].family, "IPv6");
        assert_eq!(routes[1].netif, "lo0");

        let nq_lines = vec![
            "==== SUMMARY ====".into(),
            "Uplink capacity: 185.400 Mbps".into(),
            "Downlink capacity: 642.150 Mbps".into(),
            "Responsiveness: High (28.5 milliseconds | 2105 RPM)".into(),
            "Idle Latency: 14.250 milliseconds | 4210 RPM".into(),
            "Interface: en0".into(),
        ];
        let nq = parse_network_quality_output(&nq_lines);
        assert!((nq.download_mbps.unwrap() - 642.15).abs() < 0.01);
        assert!((nq.upload_mbps.unwrap() - 185.40).abs() < 0.01);
        assert_eq!(nq.responsiveness_rating.as_deref(), Some("High"));
        assert_eq!(nq.responsiveness_rpm, Some(2105));
        assert_eq!(nq.interface_name.as_deref(), Some("en0"));
    }

    /// Verifies UTC ISO-8601 formatting, roundtrip parsing, `Mb/sec` formatting, and CSV persistence.
    #[test]
    fn roundtrips_speed_test_csv_history() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_utc(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(
            parse_utc_iso8601_to_unix("2023-11-14T22:13:20Z"),
            Some(1_700_000_000)
        );
        assert_eq!(format_mb_per_sec(401.72), "401.7 Mb/sec");
        assert_eq!(format_mbytes_per_sec(400.0), "50.0 MB/s");

        let tmp = std::env::temp_dir().join(format!(
            "open_mac_analysis_speed_hist_{}.csv",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let e1 = SpeedTestHistoryEntry {
            timestamp_utc: "2026-12-11T18:00:00Z".into(),
            download_mbps: 512.5,
            upload_mbps: 142.25,
            responsiveness_rpm: Some(1850),
            responsiveness_rating: Some("High".into()),
            idle_latency_ms: Some(12.4),
            loaded_latency_ms: Some(32.1),
            interface_name: Some("en0".into()),
            mode: "parallel".into(),
            server_label: Some("Apple Edge (Auto)".into()),
        };
        let e2 = SpeedTestHistoryEntry {
            timestamp_utc: "2026-12-11T18:15:00Z".into(),
            download_mbps: 620.0,
            upload_mbps: 180.75,
            responsiveness_rpm: Some(2100),
            responsiveness_rating: Some("High".into()),
            idle_latency_ms: Some(11.2),
            loaded_latency_ms: Some(26.5),
            interface_name: Some("en0".into()),
            mode: "sequential".into(),
            server_label: Some("Austin TX (Fiberfirst)".into()),
        };

        append_speed_test_history(&tmp, &e1).expect("append first speed test entry");
        append_speed_test_history(&tmp, &e2).expect("append second speed test entry");

        let loaded = load_speed_test_history(&tmp).expect("load persisted CSV history");
        let _ = fs::remove_file(&tmp);

        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0], e1);
        assert_eq!(loaded[1], e2);

        // Verify backwards compatibility with legacy 9-column CSV rows lacking a server column.
        let legacy = SpeedTestHistoryEntry::from_csv_line(
            "2026-12-11T18:00:00Z,400.00,150.00,1800,High,14.00,30.00,en0,parallel",
        )
        .expect("legacy 9-column CSV line must parse");
        assert_eq!(legacy.server_label, None);
    }

    /// Verifies Apple config endpoint extraction, nearby server JSON parsing, and config generation.
    #[test]
    fn parses_nearby_speed_servers_and_apple_endpoint() {
        let apple_cfg = r#"{ "version": 1, "test_endpoint": "usdal2-edge-fx-015.aaplimg.com" }"#;
        assert_eq!(
            parse_apple_test_endpoint(apple_cfg).as_deref(),
            Some("usdal2-edge-fx-015.aaplimg.com")
        );

        let nearby_json = r#"[
            {"id":"72771","name":"Austin, TX","country":"United States","cc":"US","sponsor":"Fiberfirst","distance":11,"lat":"30.2672","lon":"-97.7431","https_functional":1,"host":"austin.speedtest.fiberfirst.com:8080"},
            {"id":"99999","name":"HTTP Only","country":"US","cc":"US","sponsor":"Old","distance":5,"https_functional":0,"host":"old.example.net:8080"}
        ]"#;
        let parsed = parse_nearby_speed_servers_json(nearby_json);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].location, "Austin, TX");
        assert_eq!(parsed[0].sponsor, "Fiberfirst");
        assert_eq!(parsed[0].distance_km, Some(11.0));
        assert_eq!(parsed[0].host, "austin.speedtest.fiberfirst.com:8080");
        assert!(parsed[0].dropdown_label().contains("Austin, TX"));

        let cfg_path = parsed[0]
            .write_network_quality_config()
            .expect("custom server config should write")
            .expect("custom server should return config path");
        let cfg_text = fs::read_to_string(&cfg_path).expect("read generated config");
        let _ = fs::remove_file(&cfg_path);
        assert!(cfg_text.contains("https://austin.speedtest.fiberfirst.com:8080/download?size=50000000"));
        assert!(cfg_text.contains("https://austin.speedtest.fiberfirst.com:8080/upload"));
    }
}
