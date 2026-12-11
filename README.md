# OpenMacAnalysis

Native Apple Silicon (`arm64`) macOS system analysis and utility suite written in Rust with `eframe`/`egui` (`wgpu` Metal renderer) and direct macOS `Mach`, `sysctl`, `IOKit`, `CoreWLAN`, and BSD `getifaddrs` telemetry.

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

## Build & Run

```bash
cargo run --release
```

Build a native `.app` bundle at `dist/OpenMacAnalysis.app`:

```bash
./scripts/bundle_app.sh
open dist/OpenMacAnalysis.app
```
