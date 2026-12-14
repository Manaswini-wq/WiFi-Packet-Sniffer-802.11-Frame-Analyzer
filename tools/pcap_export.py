#!/usr/bin/env python3
"""
WiFi Packet Sniffer - JSON to Summary Export Tool

Reads the JSON log file produced by the sniffer and generates
summary reports in CSV format for analysis.

Usage:
    python pcap_export.py --input capture.json --output report.csv
"""

import argparse
import csv
import json
import sys
from collections import defaultdict


def parse_log(filepath):
    """Parse JSON log file into categorized frame lists."""
    aps = {}
    stations = defaultdict(lambda: {"count": 0, "probes": set()})
    deauths = []
    alerts = []
    total = 0

    with open(filepath, "r") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            total += 1
            ftype = data.get("type", "")

            if ftype in ("BEACON", "PROBE_RESP"):
                bssid = data.get("bssid", "")
                aps[bssid] = {
                    "ssid": data.get("ssid", ""),
                    "bssid": bssid,
                    "channel": data.get("channel", 0),
                    "rssi": data.get("rssi", 0),
                    "encryption": data.get("encryption", ""),
                }
            elif ftype == "PROBE_REQ":
                src = data.get("src", "")
                stations[src]["count"] += 1
                ssid = data.get("ssid", "")
                if ssid:
                    stations[src]["probes"].add(ssid)
            elif ftype == "DEAUTH":
                deauths.append(data)
            elif ftype == "ALERT":
                alerts.append(data)

    return aps, stations, deauths, alerts, total


def export_csv(aps, stations, output_path):
    """Export discovered APs and stations to CSV."""
    with open(output_path, "w", newline="") as f:
        writer = csv.writer(f)

        # APs section
        writer.writerow(["=== Access Points ==="])
        writer.writerow(["SSID", "BSSID", "Channel", "RSSI", "Encryption"])
        for ap in sorted(aps.values(), key=lambda x: x["rssi"], reverse=True):
            writer.writerow([ap["ssid"], ap["bssid"], ap["channel"],
                             ap["rssi"], ap["encryption"]])

        writer.writerow([])

        # Stations section
        writer.writerow(["=== Client Stations ==="])
        writer.writerow(["MAC", "Probe Count", "Probed SSIDs"])
        for mac, info in sorted(stations.items(), key=lambda x: x[1]["count"],
                                 reverse=True):
            probes = "; ".join(info["probes"]) if info["probes"] else "<broadcast>"
            writer.writerow([mac, info["count"], probes])

    print(f"Report exported to: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="Export sniffer capture to CSV")
    parser.add_argument("--input", required=True, help="JSON log file from sniffer")
    parser.add_argument("--output", default="report.csv", help="Output CSV file")
    args = parser.parse_args()

    aps, stations, deauths, alerts, total = parse_log(args.input)

    print(f"\nCapture Summary:")
    print(f"  Total frames: {total}")
    print(f"  Access points: {len(aps)}")
    print(f"  Client stations: {len(stations)}")
    print(f"  Deauth frames: {len(deauths)}")
    print(f"  Security alerts: {len(alerts)}")

    export_csv(aps, stations, args.output)


if __name__ == "__main__":
    main()
