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

//! Network tab UI rendering the live Wireless Connection Speed graphs, wireless
//! radio and routing/DNS details, and the active/all BSD network interfaces list.

use egui::{CornerRadius, Pos2, Rect, Sense, Stroke, StrokeKind, Ui, Vec2};

use crate::metrics::network::{NetworkInterfaceInfo, NetworkSnapshot, WifiInfo, format_mbps};
use crate::metrics::{format_disk_bytes, format_throughput};

use super::theme::{
    ACCENT_AMBER, ACCENT_BLUE, ACCENT_CYAN, ACCENT_EMERALD, ACCENT_ORANGE, ACCENT_RED,
    ACCENT_VIOLET, CARD_BORDER, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WELL_BG, card_frame,
    with_alpha,
};
use super::widgets::{GraphSeries, draw_pill, draw_time_series_graph};

/// Persistent UI interaction state for the Network tab.
#[derive(Default)]
pub struct NetworkViewState {
    /// When `true`, displays inactive, loopback, and virtual tunnel interfaces alongside active ones.
    pub show_all_interfaces: bool,
}

/// Renders the Network tab:
/// 1. Top: Wireless Connection Speed graph (Negotiated Link Speed + Live Wireless Transfer Speed)
/// 2. Middle: Wireless Radio & Routing/DNS details
/// 3. Bottom: Network Interfaces list with IPs, MACs, live rates, and byte/packet totals
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `net`: Latest [`NetworkSnapshot`] containing Wi-Fi metrics, routing/DNS state, and BSD interfaces.
/// - `state`: Mutable [`NetworkViewState`] storing the inactive/virtual interface filter toggle.
pub fn render_network_tab(
    ui: &mut Ui,
    net: &NetworkSnapshot,
    state: &mut NetworkViewState,
) {
    ui.spacing_mut().item_spacing.y = 12.0;

    // 1. Top Card: Wireless Connection Speed Graph
    render_wireless_speed_card(ui, net);

    // 2. Middle Card: Wireless Radio + Routing & DNS Details
    render_wireless_and_routing_details(ui, net);

    // 3. Bottom Card: Network Interfaces
    render_interfaces_card(ui, net, state);
}

/// Renders the top Wireless Connection Speed card containing status pills and paired
/// negotiated link-rate and live Wi-Fi throughput time-series graphs.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `net`: Latest [`NetworkSnapshot`] supplying Wi-Fi telemetry and rolling history samples.
fn render_wireless_speed_card(ui: &mut Ui, net: &NetworkSnapshot) {
    let wifi = &net.wifi;
    let status_color = if wifi.connected {
        ACCENT_EMERALD
    } else if wifi.power_on {
        ACCENT_AMBER
    } else {
        ACCENT_RED
    };
    let status_text = if wifi.connected {
        "Connected"
    } else if wifi.power_on {
        "Not Associated"
    } else if wifi.available {
        "Wi-Fi Off"
    } else {
        "Unavailable"
    };

    card_frame().show(ui, |ui| {
        // Card header: headline link/transfer rate and live Wi-Fi metric pills.
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Wireless Connection Speed")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            let headline_speed = if wifi.transmit_rate_mbps > 0.0 {
                format_mbps(wifi.transmit_rate_mbps)
            } else {
                format_mbps(wifi.rx_mbps + wifi.tx_mbps)
            };
            ui.label(
                egui::RichText::new(headline_speed)
                    .size(16.0)
                    .monospace()
                    .strong()
                    .color(ACCENT_CYAN),
            );
            ui.add_space(6.0);
            draw_pill(ui, status_color, "Wi-Fi", status_text);
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Link Rate",
                &format_mbps(wifi.transmit_rate_mbps),
            );
            draw_pill(
                ui,
                ACCENT_VIOLET,
                "Peak Link",
                &format_mbps(net.peak_link_speed_mbps),
            );
            draw_pill(ui, ACCENT_BLUE, "Down", &format_mbps(wifi.rx_mbps));
            draw_pill(ui, ACCENT_AMBER, "Up", &format_mbps(wifi.tx_mbps));
            if wifi.rssi_dbm != 0 {
                draw_pill(
                    ui,
                    signal_color(wifi),
                    "Signal",
                    &format!("{} dBm ({})", wifi.rssi_dbm, wifi.signal_rating()),
                );
            }
        });

        ui.add_space(10.0);

        // Extract Mbps series and compute rounded Y-axis ceilings for both plots.
        let link_hist: Vec<f32> = net
            .wifi_history
            .iter()
            .map(|p| p.link_speed_mbps)
            .collect();
        let rx_hist: Vec<f32> = net.wifi_history.iter().map(|p| p.rx_mbps).collect();
        let tx_hist: Vec<f32> = net.wifi_history.iter().map(|p| p.tx_mbps).collect();

        let max_link = link_hist
            .iter()
            .copied()
            .fold(0.0f32, f32::max);
        let link_max_y = nice_mbps_ceiling(max_link, 100.0);

        let max_xfer = rx_hist
            .iter()
            .chain(tx_hist.iter())
            .copied()
            .fold(0.0f32, f32::max);
        let xfer_max_y = nice_mbps_ceiling(max_xfer, 10.0);

        // Responsive layout: 54%/46% split above 860 pt width, stacked vertically when narrow.
        let wide = ui.available_width() >= 860.0;
        if wide {
            let total_w = ui.available_width();
            let left_w = (total_w * 0.54).max(380.0);
            let right_w = (total_w - left_w - 12.0).max(320.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, 200.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_link_speed_plot(ui, wifi, &link_hist, link_max_y);
                    },
                );
                ui.add_space(10.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, 200.0),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        render_wifi_transfer_plot(ui, net, &rx_hist, &tx_hist, xfer_max_y);
                    },
                );
            });
        } else {
            render_link_speed_plot(ui, wifi, &link_hist, link_max_y);
            ui.add_space(10.0);
            render_wifi_transfer_plot(ui, net, &rx_hist, &tx_hist, xfer_max_y);
        }
    });
}

/// Renders the negotiated Wi-Fi PHY transmit link-speed time-series plot.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `wifi`: Current [`WifiInfo`] providing PHY mode and channel band captions.
/// - `link_hist`: Chronological negotiated link speed samples in Mbps.
/// - `max_y`: Upper Y-axis scale ceiling in Mbps.
fn render_link_speed_plot(ui: &mut Ui, wifi: &WifiInfo, link_hist: &[f32], max_y: f32) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new("Negotiated Link Speed (PHY Tx Rate)")
                .size(12.0)
                .strong()
                .color(TEXT_SECONDARY),
        );
        if wifi.phy_mode != "None" {
            ui.label(
                egui::RichText::new(format!("· {} · {}", wifi.phy_mode, wifi.channel_band))
                    .size(11.0)
                    .color(TEXT_MUTED),
            );
        }
    });
    ui.add_space(5.0);

    let series = [GraphSeries {
        name: "Link Speed",
        values: link_hist,
        color: ACCENT_CYAN,
        fill_alpha: 72,
        stroke_width: 2.2,
    }];

    draw_time_series_graph(
        ui,
        165.0,
        max_y,
        |v| format_mbps(v as f64),
        &series,
    );
}

/// Renders the live Wi-Fi download/upload throughput time-series plot.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `net`: Latest [`NetworkSnapshot`] supplying interface name and session peak speeds.
/// - `rx_hist`: Chronological download throughput samples in Mbps.
/// - `tx_hist`: Chronological upload throughput samples in Mbps.
/// - `max_y`: Upper Y-axis scale ceiling in Mbps.
fn render_wifi_transfer_plot(
    ui: &mut Ui,
    net: &NetworkSnapshot,
    rx_hist: &[f32],
    tx_hist: &[f32],
    max_y: f32,
) {
    ui.horizontal(|ui| {
        ui.label(
            egui::RichText::new(format!("Live Wi-Fi Throughput ({})", net.wifi.interface_name))
                .size(12.0)
                .strong()
                .color(TEXT_SECONDARY),
        );
        ui.label(
            egui::RichText::new(format!(
                "· Peak ↓{}  ↑{}",
                format_mbps(net.peak_wifi_rx_mbps),
                format_mbps(net.peak_wifi_tx_mbps)
            ))
            .size(11.0)
            .monospace()
            .color(TEXT_MUTED),
        );
    });
    ui.add_space(5.0);

    let series = [
        GraphSeries {
            name: "Download",
            values: rx_hist,
            color: ACCENT_BLUE,
            fill_alpha: 68,
            stroke_width: 2.0,
        },
        GraphSeries {
            name: "Upload",
            values: tx_hist,
            color: ACCENT_AMBER,
            fill_alpha: 54,
            stroke_width: 2.0,
        },
    ];

    draw_time_series_graph(
        ui,
        165.0,
        max_y,
        |v| format_mbps(v as f64),
        &series,
    );
}

/// Renders the middle Connection Details card containing the Wireless Radio and Routing & DNS tables.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `net`: Latest [`NetworkSnapshot`] providing radio properties, routes, DNS servers, and interfaces.
fn render_wireless_and_routing_details(ui: &mut Ui, net: &NetworkSnapshot) {
    let wifi = &net.wifi;
    let route = &net.route_dns;

    card_frame().show(ui, |ui| {
        ui.label(
            egui::RichText::new("Connection Details")
                .size(15.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(8.0);

        let channel_desc = if wifi.channel_number > 0 {
            format!(
                "Ch {} · {} · {}",
                wifi.channel_number, wifi.channel_band, wifi.channel_width
            )
        } else {
            "—".to_string()
        };

        let ssid_desc = wifi
            .ssid
            .clone()
            .unwrap_or_else(|| {
                if wifi.connected {
                    "Hidden / Redacted by macOS Privacy".to_string()
                } else {
                    "—".to_string()
                }
            });

        let wifi_rows: Vec<(&str, String)> = vec![
            ("Interface", wifi.interface_name.clone()),
            ("Network (SSID)", ssid_desc),
            ("PHY Standard", wifi.phy_mode.clone()),
            ("Channel & Band", channel_desc),
            ("Security", wifi.security.clone()),
            (
                "Signal / Noise",
                if wifi.rssi_dbm != 0 {
                    format!(
                        "{} dBm / {} dBm (SNR {} dB)",
                        wifi.rssi_dbm, wifi.noise_dbm, wifi.snr_db
                    )
                } else {
                    "—".to_string()
                },
            ),
            (
                "Hardware MAC",
                wifi.hardware_mac
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
            ),
            (
                "Country Code",
                wifi.country_code
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
            ),
        ];

        let primary_ipv4 = net
            .interfaces
            .iter()
            .find(|i| {
                route
                    .primary_interface
                    .as_deref()
                    .map(|p| p == i.name)
                    .unwrap_or(i.is_wireless)
            })
            .and_then(|i| i.ipv4_addrs.first().cloned())
            .unwrap_or_else(|| "—".to_string());

        let dns_list = if route.dns_servers.is_empty() {
            "—".to_string()
        } else {
            route
                .dns_servers
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };

        let search_list = if route.search_domains.is_empty() {
            "—".to_string()
        } else {
            route.search_domains.join(", ")
        };

        let routing_rows: Vec<(&str, String)> = vec![
            (
                "Primary Interface",
                route
                    .primary_interface
                    .clone()
                    .unwrap_or_else(|| wifi.interface_name.clone()),
            ),
            ("Primary IPv4", primary_ipv4),
            (
                "Default Gateway",
                route
                    .default_gateway
                    .clone()
                    .unwrap_or_else(|| "—".to_string()),
            ),
            ("DNS Servers", dns_list),
            ("Search Domains", search_list),
            (
                "Total Active Down",
                format_throughput(net.total_rx_bytes_per_sec),
            ),
            (
                "Total Active Up",
                format_throughput(net.total_tx_bytes_per_sec),
            ),
            (
                "Active Interfaces",
                net.interfaces
                    .iter()
                    .filter(|i| i.is_up && i.is_running && !i.is_loopback)
                    .count()
                    .to_string(),
            ),
        ];

        // Side-by-side detail panels above 760 pt width; stacked vertically on narrow viewports.
        let wide = ui.available_width() >= 760.0;
        if wide {
            ui.columns(2, |cols| {
                render_detail_panel(&mut cols[0], "Wireless Radio", &wifi_rows, Some(wifi));
                render_detail_panel(&mut cols[1], "Routing & DNS", &routing_rows, None);
            });
        } else {
            render_detail_panel(ui, "Wireless Radio", &wifi_rows, Some(wifi));
            ui.add_space(8.0);
            render_detail_panel(ui, "Routing & DNS", &routing_rows, None);
        }
    });
}

/// Renders a framed striped two-column detail panel with an optional Wi-Fi signal bar in its header.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `title`: Panel heading text (also used to salt the `egui::Grid` ID).
/// - `rows`: Ordered `(label, value)` metadata rows.
/// - `wifi_signal`: Optional [`WifiInfo`] used to render an inline signal quality meter when `rssi_dbm != 0`.
fn render_detail_panel(
    ui: &mut Ui,
    title: &str,
    rows: &[(&str, String)],
    wifi_signal: Option<&WifiInfo>,
) {
    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(1.0_f32, CARD_BORDER))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(title)
                        .size(12.0)
                        .strong()
                        .color(TEXT_SECONDARY),
                );
                if let Some(w) = wifi_signal {
                    if w.rssi_dbm != 0 {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            draw_signal_bar(ui, w);
                        });
                    }
                }
            });
            ui.add_space(6.0);

            egui::Grid::new(format!("net_grid_{title}"))
                .num_columns(2)
                .spacing(Vec2::new(14.0, 5.0))
                .striped(true)
                .show(ui, |ui| {
                    for (label, value) in rows {
                        ui.label(
                            egui::RichText::new(*label)
                                .size(11.5)
                                .color(TEXT_MUTED),
                        );
                        ui.label(
                            egui::RichText::new(value)
                                .size(11.5)
                                .monospace()
                                .color(TEXT_PRIMARY),
                        );
                        ui.end_row();
                    }
                });
        });
}

/// Paints a compact `72x8` pt Wi-Fi signal quality progress bar alongside its numeric percentage.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `wifi`: Current [`WifiInfo`] supplying normalized signal quality (`0..=100%`) and RSSI color tier.
fn draw_signal_bar(ui: &mut Ui, wifi: &WifiInfo) {
    let pct = wifi.signal_quality_pct();
    let color = signal_color(wifi);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::new(72.0, 8.0), Sense::hover());
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, CornerRadius::same(4), CARD_BORDER);
        let fill_w = rect.width() * (pct / 100.0).clamp(0.0, 1.0);
        if fill_w > 1.0 {
            let fill_rect = Rect::from_min_max(
                rect.min,
                Pos2::new(rect.left() + fill_w, rect.bottom()),
            );
            painter.rect_filled(fill_rect, CornerRadius::same(4), color);
        }
        ui.label(
            egui::RichText::new(format!("{:.0}%", pct))
                .size(10.5)
                .monospace()
                .strong()
                .color(color),
        );
    });
}

/// Renders the bottom Network Interfaces card with an active/all toggle and per-interface cards.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `net`: Latest [`NetworkSnapshot`] supplying the full BSD interface inventory.
/// - `state`: Mutable [`NetworkViewState`] controlling whether inactive/virtual interfaces are shown.
fn render_interfaces_card(
    ui: &mut Ui,
    net: &NetworkSnapshot,
    state: &mut NetworkViewState,
) {
    // Filter to wireless or active non-loopback interfaces unless "Show inactive & virtual" is checked.
    let visible: Vec<&NetworkInterfaceInfo> = net
        .interfaces
        .iter()
        .filter(|i| {
            if state.show_all_interfaces {
                true
            } else {
                i.is_wireless
                    || (i.is_up
                        && i.is_running
                        && !i.is_loopback
                        && (!i.ipv4_addrs.is_empty()
                            || !i.ipv6_addrs.is_empty()
                            || i.rx_bytes_total > 0
                            || i.tx_bytes_total > 0))
            }
        })
        .collect();

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new("Network Interfaces")
                    .size(15.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            draw_pill(
                ui,
                ACCENT_CYAN,
                "Showing",
                &format!("{} / {}", visible.len(), net.interfaces.len()),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.checkbox(
                    &mut state.show_all_interfaces,
                    egui::RichText::new("Show inactive & virtual interfaces")
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            });
        });

        ui.add_space(8.0);

        if visible.is_empty() {
            ui.label(
                egui::RichText::new("No active network interfaces detected.")
                    .size(12.0)
                    .color(TEXT_MUTED),
            );
            return;
        }

        for (idx, iface) in visible.iter().enumerate() {
            if idx > 0 {
                ui.add_space(6.0);
            }
            render_interface_row(ui, iface);
        }
    });
}

/// Renders one bordered BSD network interface row showing status, metadata, live rates, and byte/packet totals.
///
/// # Parameters
/// - `ui`: Target `egui` layout region.
/// - `iface`: [`NetworkInterfaceInfo`] record describing the BSD interface to display.
fn render_interface_row(ui: &mut Ui, iface: &NetworkInterfaceInfo) {
    let active = iface.is_up && iface.is_running;
    let status_color = if active { ACCENT_EMERALD } else { TEXT_MUTED };

    egui::Frame::NONE
        .fill(WELL_BG)
        .stroke(Stroke::new(
            1.0_f32,
            if iface.is_wireless {
                with_alpha(ACCENT_CYAN, 130)
            } else {
                CARD_BORDER
            },
        ))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 8))
        .show(ui, |ui| {
            // Top row: active status dot, BSD name, kind, MTU, MAC, and live down/up rates.
            ui.horizontal_wrapped(|ui| {
                // Status dot
                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.6, status_color);

                ui.label(
                    egui::RichText::new(&iface.name)
                        .size(13.0)
                        .monospace()
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    egui::RichText::new(&iface.kind)
                        .size(11.5)
                        .color(if iface.is_wireless {
                            ACCENT_CYAN
                        } else {
                            TEXT_SECONDARY
                        }),
                );
                if iface.mtu > 0 {
                    ui.label(
                        egui::RichText::new(format!("MTU {}", iface.mtu))
                            .size(10.5)
                            .monospace()
                            .color(TEXT_MUTED),
                    );
                }
                if let Some(mac) = &iface.mac_address {
                    ui.label(
                        egui::RichText::new(format!("MAC {mac}"))
                            .size(10.5)
                            .monospace()
                            .color(TEXT_MUTED),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!(
                            "↑ {}",
                            format_throughput(iface.tx_bytes_per_sec)
                        ))
                        .size(11.5)
                        .monospace()
                        .color(ACCENT_AMBER),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "↓ {}",
                            format_throughput(iface.rx_bytes_per_sec)
                        ))
                        .size(11.5)
                        .monospace()
                        .color(ACCENT_BLUE),
                    );
                });
            });

            ui.add_space(4.0);

            // Second row: IPv4/IPv6 addresses, cumulative byte & packet counters, and error counts.
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                if !iface.ipv4_addrs.is_empty() {
                    ui.label(
                        egui::RichText::new(format!("IPv4: {}", iface.ipv4_addrs.join(", ")))
                            .size(11.0)
                            .monospace()
                            .color(TEXT_PRIMARY),
                    );
                }
                if let Some(v6) = iface.ipv6_addrs.first() {
                    ui.label(
                        egui::RichText::new(format!("IPv6: {v6}"))
                            .size(11.0)
                            .monospace()
                            .color(TEXT_SECONDARY),
                    );
                }
                ui.label(
                    egui::RichText::new(format!(
                        "Total ↓ {} ({} pkts)  ·  ↑ {} ({} pkts)",
                        format_disk_bytes(iface.rx_bytes_total),
                        iface.rx_packets,
                        format_disk_bytes(iface.tx_bytes_total),
                        iface.tx_packets
                    ))
                    .size(10.5)
                    .monospace()
                    .color(TEXT_MUTED),
                );
                if iface.rx_errors > 0 || iface.tx_errors > 0 {
                    ui.label(
                        egui::RichText::new(format!(
                            "Errors: {} in / {} out",
                            iface.rx_errors, iface.tx_errors
                        ))
                        .size(10.5)
                        .monospace()
                        .color(ACCENT_ORANGE),
                    );
                }
            });
        });
}

/// Maps a Wi-Fi RSSI reading (in dBm) to a semantic signal-strength accent color.
///
/// # Parameters
/// - `wifi`: [`WifiInfo`] containing connection state and `rssi_dbm` (dBm).
///
/// # Returns
/// [`egui::Color32`] ranging from emerald (`>= -55` dBm) down to red (`< -75` dBm), or muted when disconnected.
fn signal_color(wifi: &WifiInfo) -> egui::Color32 {
    if !wifi.connected || wifi.rssi_dbm == 0 {
        TEXT_MUTED
    } else if wifi.rssi_dbm >= -55 {
        ACCENT_EMERALD
    } else if wifi.rssi_dbm >= -67 {
        ACCENT_CYAN
    } else if wifi.rssi_dbm >= -75 {
        ACCENT_AMBER
    } else {
        ACCENT_RED
    }
}

/// Rounds an observed maximum wireless rate upward to a clean chart Y-axis ceiling in Mbps.
///
/// Adds `25%` headroom over `observed_max`, enforces a minimum `floor`, and snaps to
/// step increments of `10`, `50`, `200`, or `500` Mbps depending on magnitude.
///
/// # Parameters
/// - `observed_max`: Highest observed sample in the active window (Mbps).
/// - `floor`: Minimum permissible Y-axis ceiling (Mbps).
///
/// # Returns
/// Rounded upper Y-axis bound in Mbps.
fn nice_mbps_ceiling(observed_max: f32, floor: f32) -> f32 {
    let target = (observed_max * 1.25).max(floor);
    if target >= 2000.0 {
        (target / 500.0).ceil() * 500.0
    } else if target >= 400.0 {
        (target / 200.0).ceil() * 200.0
    } else if target >= 100.0 {
        (target / 50.0).ceil() * 50.0
    } else {
        (target / 10.0).ceil() * 10.0
    }
}

/// Retains the `StrokeKind` import without triggering unused-import warnings.
///
/// # Parameters
/// - `_`: Unused [`StrokeKind`] value.
#[allow(dead_code)]
fn _stroke_kind_unused(_: StrokeKind) {}
