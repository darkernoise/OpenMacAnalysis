![OpenMacAnalysis Hero Banner](assets/banner.png)

<p align="center">
  <img src="assets/icon_macos.png" alt="OpenMacAnalysis App Icon" width="128" />
</p>

# OpenMacAnalysis

Native Apple Silicon (`arm64`) macOS system analysis and utility suite written in Rust with `eframe`/`egui` (`wgpu` Metal renderer) and direct macOS `Mach`, `sysctl`, `IOKit`, `CoreWLAN`, `libproc`, and BSD `getifaddrs` telemetry.

## About OpenMacAnalysis

OpenMacAnalysis is a volunteer-supported community project that brings powerful diagnostic tools to the Mac. It has no accounts, ads, analytics, or usage tracking, and it does not harvest your personal information. The app goes online only for the Speed Test, the network tools you run, and a version check on GitHub. What it reads about your Mac stays on your Mac, for you to view and own.

### Technical Connections Summary

| Feature | What it connects to |
| --- | --- |
| **System Readings** | Read on this Mac through macOS APIs (Mach, `sysctl`, IOKit, CoreWLAN, `libproc`, `getifaddrs`); no internet connection needed |
| **Speed Test** | Tests against Apple (`mensura.cdn-apple.com`) or a nearby server you select. Opening the Speed Test contacts Apple and gets the server list from `www.speedtest.net` |
| **Network Tools** | Ping, DNS, Traceroute, and Whois go online only when you run them, to look up or reach the target shown |
| **Version Check** | Asks `api.github.com` for the latest release each time the app opens, and when you click **Check Updates** |

### Your Privacy in Detail

- **What it reads:** Processes, hardware identifiers, and network details such as IP addresses and Wi-Fi names, only to display them to you.
- **What it saves:** Speed Test history only: time, results, network interface, and server. Other readings are kept in memory and cleared when you quit.
- **Where it is saved:** `~/Library/Application Support/OpenMacAnalysis/speed_test_history.csv`. You can open, copy, or delete this file at any time.
- **What others see:** Any server you connect to can see your IP address. GitHub and speedtest.net also receive the app name and version.
- **Outside services:** Apple, GitHub, speedtest.net, and test server operators handle those requests under their own privacy policies.

### Privileged Diagnostics & App Store Sandboxing

OpenMacAnalysis is privileged in the sense that it shows process and hardware details that apps in Apple's App Store sandbox cannot. For that reason, it is distributed directly rather than through the Mac App Store. It runs under your normal user account, not as root. The sandbox limits:

- **System Process Tree:** Inspecting system-wide processes, parent-child dependencies, memory footprints, threads, file descriptors, and disk I/O.
- **Hardware & USB Trees:** Traversing the full IOKit device hierarchies and reading Metal `IOAccelerator` counters.
- **Native Network Tools:** Running built-in macOS diagnostics such as `ping`, `traceroute`, `dig`, `netstat`, and `networkQuality`.

## Download & Installation (macOS Apple Silicon)

**Signed & Apple-Notarized** native Apple Silicon (`arm64`, macOS 13+) installers — opens cleanly with macOS Gatekeeper (`source=Notarized Developer ID`):

- **Download Latest Release**: [OpenMacAnalysis GitHub Releases](https://github.com/darkernoise/OpenMacAnalysis/releases)
  - **`OpenMacAnalysis-macOS-arm64.dmg`** *(Recommended — drag-to-Applications installer, signed, notarized & stapled)*
  - **`OpenMacAnalysis-macOS-arm64.zip`** *(Signed, notarized & stapled `.app` archive)*
  - **`OpenMacAnalysis-v1.0.1-source.zip`** *(Clean source bundle for building locally)*
  - **`SHA256SUMS.txt`** *(SHA-256 checksums for verifying downloads)*

### Install Steps (Pre-Built Notarized Installer)

1. Open the **[GitHub Releases](https://github.com/darkernoise/OpenMacAnalysis/releases)** page and download **`OpenMacAnalysis-macOS-arm64.dmg`** (or **`OpenMacAnalysis-macOS-arm64.zip`**) under **Assets**.
2. *(Optional)* Verify the SHA-256 checksum in Terminal:
   ```bash
   cd ~/Downloads && shasum -a 256 -c --ignore-missing SHA256SUMS.txt
   ```
3. Open **`OpenMacAnalysis-macOS-arm64.dmg`** and drag **`OpenMacAnalysis.app`** into **`Applications`** (or extract the `.zip` and move `OpenMacAnalysis.app` to `/Applications`).
4. Launch **OpenMacAnalysis** directly from `/Applications`.

### Build & Run from Source (macOS Apple Silicon)

Prefer compiling locally? Prerequisites: Xcode Command Line Tools (`xcode-select --install`) and Rust (`https://rustup.rs`).

```bash
unzip ~/Downloads/OpenMacAnalysis-v1.0.1-source.zip -d ~/Downloads
cd ~/Downloads/OpenMacAnalysis-1.0.1

# Option A — Compile & run directly:
cargo run --release

# Option B — Compile & install a local macOS .app bundle:
./scripts/bundle_app.sh
cp -R dist/OpenMacAnalysis.app /Applications/
open /Applications/OpenMacAnalysis.app
```

## Screenshots

*(All screenshots below were captured natively using `--redact`, masking serial numbers, hardware UUIDs, hostnames, IPv4/IPv6 addresses, MAC addresses, Wi-Fi SSIDs, and local usernames.)*

### 1. System Usage — CPU Cores, GPU Cores, Memory & Disk I/O
![System Usage Dashboard](docs/screenshots/01-system-usage.png)

### 2. System Information — Hardware Overview, System Devices Tree & USB Tree
![System Information and Device Trees](docs/screenshots/02-system-information.png)

### 3. Network — Wireless Connection Speed Graph, Radio & Interface Details
![Network and Wireless Speed](docs/screenshots/03-network.png)

### 4. Processes — Stacked Resource Usage Chart, Dependency Tree & Diagnostics Inspector
![Processes Dependency Tree](docs/screenshots/04-processes.png)

### 5. Tools — Ping, DNS Query, Route Display, Whois & Native Speed Test
![Network Diagnostic Tools](docs/screenshots/05-tools.png)

### 6. Tools — Native Speed Test & Historical CSV Download/Upload Comparison
![Speed Test and Historical Comparison](docs/screenshots/06-speed-test.png)

### 7. About — Version, GitHub Repository, Apache 2.0 License & Artwork
![About Page](docs/screenshots/07-about.png)

## Features

- **System Usage**
  - Per-core CPU usage tiles grouped by Apple Silicon performance clusters with heat-colored indicators, numeric percentages, load averages, and sparkline
  - Apple Silicon GPU core display via `IOKit` (`IOAccelerator`) with Device, Renderer, and Tiler metrics
  - Real-time Unified Memory usage area graph (App, Wired, Compressed, Cached, Free, Swap, and Memory Pressure)
  - Disk storage capacity bars (`Macintosh HD` and mounted `/Volumes/*`) and live Read/Write throughput graph (`IOBlockStorageDriver`)
- **System Information**
  - Hardware and macOS software summary
  - Interactive full System Devices tree (`IOService` and `IODeviceTree`) with filtering and property inspector
  - Interactive USB Devices tree (`IOUSB` and `AppleUSBHostController`) with filtering and property inspector
- **Network**
  - Real-time Wireless Connection Speed graph (negotiated PHY link rate via `CoreWLAN`) paired with live Wi-Fi download/upload throughput
  - Wireless radio telemetry (PHY standard, channel/band/width, RSSI/noise/SNR, security) and Routing/DNS summary
  - Network interfaces overview (IPv4/IPv6, MAC, MTU, live transfer rates, cumulative traffic, and errors)
- **Processes**
  - Top rolling stacked area chart driven by the selected resource metric (`CPU %`, `Memory`, `Threads`, `FDs`, `Disk R/W`) showing the top consuming processes plus an `"Other"` rollup band with clickable legend pills
  - Full macOS system process dependency tree (`sysctl KERN_PROC_ALL`, `libproc`, `rusage_info_v4`) with parent-child hierarchy, clickable ascending/descending sorting on all 11 columns, and optional subtree CPU/Memory rollups
  - Detailed per-process diagnostics inspector (executable path, physical footprint & peak, RSS/VSZ, wired memory, page faults/pageins/CoW, syscalls, context switches, disk I/O rates, energy wakeups, and clickable parent/child dependency links)
- **Tools**
  - **Ping**: Live streaming ICMP probe (`/sbin/ping`) with real-time RTT latency graph and Min / Avg / Max / Jitter / Loss stats
  - **DNS Query**: Record lookups (`A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, `SOA`, `PTR`, `ANY`) via `/usr/bin/dig` with structured Answers table and optional custom resolver
  - **Route Display**: Filterable IPv4/IPv6 kernel routing table (`/usr/sbin/netstat -rn`) plus live streaming `/usr/sbin/traceroute`
  - **Whois**: Domain & IP `/usr/bin/whois` lookups with extracted registration highlights and live output filtering
  - **Network Speed Test**: Native macOS `/usr/bin/networkQuality` test with visual Download Mbps, Upload Mbps, Responsiveness (RPM), and Idle/Loaded Latency gauges, automatic CSV history logging (`~/Library/Application Support/OpenMacAnalysis/speed_test_history.csv`), and historical Download & Upload comparison graphs; choose Apple's nearest edge or a nearby HTTPS server (list fetched from `www.speedtest.net` when the Speed Test opens)
- **About & Auto Update Check**
  - Space-age diagnostic artwork showcase (`about_banner.png` & holographic app emblem) with custom HUD corner brackets and glowing ECG telemetry pulse divider
  - Application name, Cargo version (`v1.0.1`), platform summary, clickable GitHub repository link with clipboard copy helper, and full scrollable Apache License 2.0 viewer
  - Background update-checker thread (`github-update-checker`) automatically compares the running version against GitHub Releases on launch (and on demand via **Check Updates**) without blocking the UI
  - Project description, technical connections summary, privacy details (what is read, saved, and visible to outside servers), and an explanation of why the app is distributed outside the App Store sandbox
- **Privacy Redaction Mode**
  - Launch with `--redact` to safely share live views or bug reports with serial numbers, hardware UUIDs, hostnames, IP/MAC addresses, Wi-Fi SSIDs, and local usernames masked.

## Project Structure

- `assets/` — Custom futuristic app icon (`AppIcon.icns`, `icon.png`, `icon_macos.png`, `window_icon.png`) and diagnostic bay artwork (`banner.png`, `about_banner.png`).
- `build.rs` — Links native macOS frameworks (`IOKit`, `CoreFoundation`, `CoreWLAN`, `Foundation`, `objc`).
- `scripts/bundle_app.sh` — Builds an optimized Apple Silicon release binary and packages `dist/OpenMacAnalysis.app`, `dist/OpenMacAnalysis-macOS-arm64.zip`, and `dist/OpenMacAnalysis-macOS-arm64.dmg`.
- `src/main.rs` — Application entry point, CLI flags (`--redact`, `--capture-screenshots`), and native macOS window viewport setup.
- `src/updater.rs` — Dedicated background OS thread checking GitHub Releases (`darkernoise/OpenMacAnalysis`) for newer semantic versions.
- `src/metrics/` — Native macOS telemetry collectors (`cpu`, `gpu`, `memory`, `disk`, `sysinfo`, `network`, `processes`, `tools`, `redact`, and `iokit` FFI helpers).
- `src/ui/` — Dashboard UI shell (`mod`), dark theme (`theme`), reusable charts & core tiles (`widgets`), System Information tab (`sysinfo_view`), Network tab (`network_view`), Processes tab (`processes_view`), Tools tab (`tools_view`), and About tab (`about_view`).
- `dist/` — Local build output directory created by `./scripts/bundle_app.sh` (ignored by git).
- `docs/screenshots/` — Redacted screenshots of all six application tabs.

## Build & Run

```bash
cargo run --release
```

Run with privacy redaction enabled:

```bash
cargo run --release -- --redact
```

Build a native `.app` bundle at `dist/OpenMacAnalysis.app`:

```bash
./scripts/bundle_app.sh
open dist/OpenMacAnalysis.app
```

Generate local API documentation:

```bash
cargo doc --no-deps --open
```

## License

Copyright 2026 Joel Blackthorne.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use this project except in compliance with the License. You may obtain a copy of the License in the [LICENSE](LICENSE) file or at http://www.apache.org/licenses/LICENSE-2.0.
