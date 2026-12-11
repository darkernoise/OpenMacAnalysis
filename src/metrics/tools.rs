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

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Instant;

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
}
