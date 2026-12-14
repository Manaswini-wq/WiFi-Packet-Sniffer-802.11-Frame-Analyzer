#!/usr/bin/env python3
"""
WiFi Packet Sniffer - Real-time Terminal Dashboard

Reads JSON-formatted frame data from ESP32 serial output and displays
a live dashboard showing discovered networks, active stations, and alerts.

Usage:
    python visualizer.py --port /dev/ttyUSB0 --baud 115200
    python visualizer.py --port COM3 --baud 115200     (Windows)

Requirements:
    pip install pyserial
"""

import argparse
import json
import sys
import time
import os
from collections import defaultdict
from datetime import datetime

try:
    import serial
except ImportError:
    print("ERROR: pyserial not installed. Run: pip install pyserial")
    sys.exit(1)


class WiFiDashboard:
    """Real-time WiFi monitoring dashboard."""

    def __init__(self):
        self.access_points = {}     # BSSID -> AP info dict
        self.stations = {}          # MAC -> station info dict
        self.alerts = []            # Recent alerts
        self.stats = {}             # Latest stats
        self.frame_count = 0
        self.start_time = time.time()

    def process_frame(self, data):
        """Process a single JSON frame from the sniffer."""
        self.frame_count += 1
        frame_type = data.get("type", "UNKNOWN")

        if frame_type == "BEACON" or frame_type == "PROBE_RESP":
            self._update_ap(data)
        elif frame_type == "PROBE_REQ":
            self._update_station(data)
        elif frame_type == "AUTH":
            self._log_auth(data)
        elif frame_type == "DEAUTH":
            self._log_deauth(data)
        elif frame_type == "ASSOC_REQ":
            self._log_assoc(data)
        elif frame_type == "ALERT":
            self._add_alert(data)
        elif frame_type == "STATS":
            self.stats = data
        elif frame_type in ("DATA", "QOS_DATA"):
            self._update_data_station(data)

    def _update_ap(self, data):
        """Update or add an access point entry."""
        bssid = data.get("bssid", "")
        self.access_points[bssid] = {
            "ssid": data.get("ssid", "<hidden>"),
            "bssid": bssid,
            "channel": data.get("channel", 0),
            "rssi": data.get("rssi", 0),
            "encryption": data.get("encryption", "?"),
            "ht": data.get("ht", False),
            "vht": data.get("vht", False),
            "he": data.get("he", False),
            "last_seen": time.time(),
        }

    def _update_station(self, data):
        """Update or add a station (client device) entry."""
        src = data.get("src", "")
        self.stations[src] = {
            "mac": src,
            "probing_for": data.get("ssid", "<broadcast>"),
            "rssi": data.get("rssi", 0),
            "last_seen": time.time(),
        }

    def _update_data_station(self, data):
        """Track station from data frames."""
        addr2 = data.get("addr2", "")
        if addr2 and addr2 not in self.access_points:
            self.stations.setdefault(addr2, {
                "mac": addr2,
                "probing_for": "",
                "rssi": data.get("rssi", 0),
                "last_seen": time.time(),
            })

    def _log_auth(self, data):
        """Log authentication event."""
        msg = (f"AUTH: {data.get('src','')} -> {data.get('dst','')} "
               f"algo={data.get('algorithm','')} seq={data.get('seq','')} "
               f"status={data.get('status','')}")
        self._add_alert({"event": msg, "timestamp": time.time()})

    def _log_deauth(self, data):
        """Log deauthentication event."""
        msg = (f"DEAUTH: {data.get('src','')} -> {data.get('dst','')} "
               f"reason={data.get('reason','')}")
        self._add_alert({"event": msg, "timestamp": time.time()})

    def _log_assoc(self, data):
        """Log association event."""
        msg = (f"ASSOC: {data.get('src','')} -> {data.get('bssid','')} "
               f"ssid={data.get('ssid','')}")
        self._add_alert({"event": msg, "timestamp": time.time()})

    def _add_alert(self, data):
        """Add alert to list (keep last 20)."""
        self.alerts.append(data)
        if len(self.alerts) > 20:
            self.alerts = self.alerts[-20:]

    def render(self):
        """Render the dashboard to terminal."""
        os.system("cls" if os.name == "nt" else "clear")

        elapsed = time.time() - self.start_time
        fps = self.frame_count / max(elapsed, 1)

        print("=" * 78)
        print("  WiFi Packet Sniffer - Live Dashboard")
        print(f"  Frames: {self.frame_count}  |  Rate: {fps:.1f} frames/sec  "
              f"|  APs: {len(self.access_points)}  |  Stations: {len(self.stations)}")
        print("=" * 78)

        # Access Points table
        print("\n  DISCOVERED ACCESS POINTS")
        print("  " + "-" * 74)
        print(f"  {'SSID':<24} {'BSSID':<18} {'CH':>3} {'RSSI':>5} "
              f"{'ENC':<6} {'WiFi Gen':<10}")
        print("  " + "-" * 74)

        sorted_aps = sorted(self.access_points.values(),
                            key=lambda x: x["rssi"], reverse=True)
        for ap in sorted_aps[:20]:
            wifi_gen = []
            if ap.get("he"):
                wifi_gen.append("6")
            elif ap.get("vht"):
                wifi_gen.append("5")
            elif ap.get("ht"):
                wifi_gen.append("4")
            gen_str = "WiFi " + "/".join(wifi_gen) if wifi_gen else "legacy"

            ssid = ap["ssid"] if ap["ssid"] else "<hidden>"
            print(f"  {ssid:<24} {ap['bssid']:<18} {ap['channel']:>3} "
                  f"{ap['rssi']:>5} {ap['encryption']:<6} {gen_str:<10}")

        # Stations table
        print(f"\n  ACTIVE STATIONS (last 60s)")
        print("  " + "-" * 50)
        cutoff = time.time() - 60
        active_stations = {k: v for k, v in self.stations.items()
                           if v["last_seen"] > cutoff}
        for sta in list(active_stations.values())[:15]:
            print(f"  {sta['mac']:<18} RSSI:{sta['rssi']:>4}  "
                  f"Probing: {sta.get('probing_for', '')}")

        # Alerts
        if self.alerts:
            print(f"\n  ALERTS & EVENTS (last {len(self.alerts)})")
            print("  " + "-" * 74)
            for alert in self.alerts[-10:]:
                event = alert.get("event", "")
                if isinstance(event, str):
                    print(f"  {event}")
                else:
                    src = alert.get("src", "?")
                    count = alert.get("count", 0)
                    print(f"  ** DEAUTH FLOOD from {src} ({count} frames) **")

        print("\n  Press Ctrl+C to exit")


def main():
    parser = argparse.ArgumentParser(description="WiFi Sniffer Dashboard")
    parser.add_argument("--port", required=True, help="Serial port (e.g., /dev/ttyUSB0 or COM3)")
    parser.add_argument("--baud", type=int, default=115200, help="Baud rate")
    parser.add_argument("--log", default=None, help="Log raw JSON to file")
    args = parser.parse_args()

    dashboard = WiFiDashboard()
    log_file = open(args.log, "a") if args.log else None

    print(f"Connecting to {args.port} at {args.baud} baud...")

    try:
        ser = serial.Serial(args.port, args.baud, timeout=1)
    except serial.SerialException as e:
        print(f"ERROR: Could not open {args.port}: {e}")
        sys.exit(1)

    print("Connected. Waiting for data...\n")
    last_render = 0

    try:
        while True:
            line = ser.readline()
            if not line:
                continue

            try:
                line = line.decode("utf-8", errors="ignore").strip()
            except Exception:
                continue

            if not line.startswith("{"):
                continue

            if log_file:
                log_file.write(line + "\n")
                log_file.flush()

            try:
                data = json.loads(line)
                dashboard.process_frame(data)
            except json.JSONDecodeError:
                continue

            # Refresh display every 2 seconds
            now = time.time()
            if now - last_render >= 2.0:
                dashboard.render()
                last_render = now

    except KeyboardInterrupt:
        print("\n\nCapture stopped.")
        print(f"Total frames processed: {dashboard.frame_count}")
        print(f"Access points found: {len(dashboard.access_points)}")
        print(f"Stations tracked: {len(dashboard.stations)}")
    finally:
        ser.close()
        if log_file:
            log_file.close()


if __name__ == "__main__":
    main()
