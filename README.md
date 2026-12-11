# OpenMacAnalysis

Native Apple Silicon (`arm64`) macOS system analysis and utility suite written in Rust with `eframe`/`egui` (`wgpu` Metal renderer) and direct macOS `Mach`, `sysctl`, `IOKit`, `CoreWLAN`, `libproc`, and BSD `getifaddrs` telemetry.

## Screenshots

*(All screenshots below were captured natively using `--redact`, masking serial numbers, hardware UUIDs, hostnames, IPv4/IPv6 addresses, MAC addresses, Wi-Fi SSIDs, and local usernames.)*

### 1. System Usage — CPU Cores, GPU Cores, Memory & Disk I/O
![System Usage Dashboard](docs/screenshots/01-system-usage.png)

### 2. System Information — Hardware Overview, System Devices Tree & USB Tree
![System Information and Device Trees](docs/screenshots/02-system-information.png)

### 3. Network — Wireless Connection Speed Graph, Radio & Interface Details
![Network and Wireless Speed](docs/screenshots/03-network.png)

### 4. Processes — Full System Dependency Tree & Diagnostics Inspector
![Processes Dependency Tree](docs/screenshots/04-processes.png)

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
  - Full macOS system process dependency tree (`sysctl KERN_PROC_ALL`, `libproc`, `rusage_info_v4`) with parent-child hierarchy and optional subtree CPU/Memory rollups
  - Columns for Process Tree, PID, PPID, CPU %, Memory, Threads, Open FDs, State, User, Disk R/W, and Process Age
  - Detailed per-process diagnostics inspector (executable path, physical footprint & peak, RSS/VSZ, wired memory, page faults/pageins/CoW, syscalls, context switches, disk I/O rates, energy wakeups, and clickable parent/child dependency links)
- **Privacy Redaction Mode**
  - Launch with `--redact` to safely share live views or bug reports with serial numbers, hardware UUIDs, hostnames, IP/MAC addresses, Wi-Fi SSIDs, and local usernames masked.

## Project Structure

- `build.rs` — Links native macOS frameworks (`IOKit`, `CoreFoundation`, `CoreWLAN`, `Foundation`, `objc`).
- `scripts/bundle_app.sh` — Builds an optimized Apple Silicon release binary and bundles `dist/OpenMacAnalysis.app`.
- `src/main.rs` — Application entry point, CLI flags (`--redact`, `--capture-screenshots`), and native macOS window viewport setup.
- `src/metrics/` — Native macOS telemetry collectors (`cpu`, `gpu`, `memory`, `disk`, `sysinfo`, `network`, `processes`, `redact`, and `iokit` FFI helpers).
- `src/ui/` — Dashboard UI shell (`mod`), dark theme (`theme`), reusable charts & core tiles (`widgets`), System Information tab (`sysinfo_view`), Network tab (`network_view`), and Processes tab (`processes_view`).
- `docs/screenshots/` — Redacted screenshots of all four application tabs.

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
