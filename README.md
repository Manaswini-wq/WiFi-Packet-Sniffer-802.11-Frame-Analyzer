# WiFi Packet Sniffer & 802.11 Frame Analyzer

A real-time 802.11 wireless frame capture and analysis tool built on ESP32 using ESP-IDF. Operates in promiscuous (monitor) mode to capture raw WiFi frames, parse management/control/data frame headers, extract network metadata, and detect deauthentication flooding attacks.

## Architecture

```
+-------------------+     +------------------+     +-------------------+
|   ESP32 Radio     |---->|  Frame Parser    |---->|  UART/Serial Out  |
|  (Monitor Mode)   |     |  (802.11 Decode) |     |  (JSON Logging)   |
+-------------------+     +------------------+     +-------------------+
        |                         |                         |
        v                         v                         v
+-------------------+     +------------------+     +-------------------+
| Channel Hopper    |     | Deauth Detector  |     | Python Visualizer |
| (1-13, 36-165)    |     | (Flood Alert)    |     | (Dashboard)       |
+-------------------+     +------------------+     +-------------------+
        |                         |
        v                         v
+-------------------+     +------------------+
| AMPDU/AMSDU       |     | Power Save       |
| Analyzer          |     | Analyzer         |
| (Block Ack stats) |     | (PM/TIM/TWT)     |
+-------------------+     +------------------+
```

## Features

- **Promiscuous Mode Capture**: Captures all 802.11 frames within radio range
- **Full Frame Decoding**: Parses management, control, and data frame headers per IEEE 802.11 spec
- **Beacon Parsing**: Extracts SSID, BSSID, channel, encryption type (Open/WEP/WPA/WPA2/WPA3), beacon interval, supported rates
- **Probe Request/Response Analysis**: Tracks devices probing for networks
- **Authentication & Association Tracking**: Monitors connection state machine transitions
- **Channel Hopping**: Automatic channel rotation across 2.4 GHz (1-13) and 5 GHz (36-165) bands
- **Deauth Attack Detection**: Detects deauthentication flooding attacks with configurable threshold
- **AP Discovery**: Builds and maintains a table of discovered access points with signal strength
- **Station Tracking**: Tracks client devices and their associated APs
- **A-MPDU/A-MSDU Aggregation Analysis**: Decodes aggregation behavior, parses Block Ack Request/Block Ack frames, computes per-TID delivery efficiency and aggregation depth
- **Power Save Analysis**: Tracks PM bit transitions (doze/wake), PS-Poll frames, TIM/DTIM parsing from beacons, 802.11ax TWT (Target Wake Time) negotiation detection
- **Wi-Fi 6/7 IE Parsing**: Detects HE (802.11ax) and EHT (802.11be/Wi-Fi 7) capabilities, Multi-Link elements, 320 MHz channel support
- **JSON Serial Output**: Structured logging over UART for easy parsing
- **Python Visualization**: Real-time terminal dashboard showing discovered networks and alerts

## Hardware Requirements

- ESP32 DevKit v1 (or any ESP32 board) — ~$5
- USB cable for power and serial communication
- Computer with serial terminal

## Software Requirements

- ESP-IDF v5.x (ESP32 development framework)
- Python 3.8+ (for visualization tool)
- Wireshark (optional, for validation)

## Project Structure

```
wifi-packet-sniffer/
├── main/
│   ├── CMakeLists.txt
│   ├── main.c                  # Application entry point
│   ├── wifi_sniffer.c          # Promiscuous mode setup & callback
│   └── wifi_sniffer.h          # Sniffer configuration & types
├── components/
│   ├── frame_parser/
│   │   ├── CMakeLists.txt
│   │   ├── frame_parser.c      # 802.11 frame decoding engine
│   │   └── frame_parser.h      # Frame structures & definitions
│   ├── channel_hopper/
│   │   ├── CMakeLists.txt
│   │   ├── channel_hopper.c    # Channel rotation logic
│   │   └── channel_hopper.h    # Channel lists & config
│   ├── deauth_detector/
│   │   ├── CMakeLists.txt
│   │   ├── deauth_detector.c   # Deauth flood detection
│   │   └── deauth_detector.h   # Detection thresholds & types
│   ├── ampdu_analyzer/
│   │   ├── CMakeLists.txt
│   │   ├── ampdu_analyzer.c    # A-MPDU/A-MSDU & Block Ack analysis
│   │   └── ampdu_analyzer.h    # Aggregation types & statistics
│   └── power_save_analyzer/
│       ├── CMakeLists.txt
│       ├── power_save_analyzer.c # PM bit, TIM/DTIM, TWT tracking
│       └── power_save_analyzer.h # Power save types & statistics
├── tools/
│   ├── visualizer.py           # Real-time terminal dashboard
│   └── pcap_export.py          # Export captures to pcap format
├── docs/
│   └── frame_formats.md        # 802.11 frame format reference
├── CMakeLists.txt              # Top-level build file
├── sdkconfig.defaults          # ESP-IDF default configuration
├── .gitignore
└── README.md
```

## Build & Flash

```bash
# Set up ESP-IDF environment
. $HOME/esp/esp-idf/export.sh

# Build the project
idf.py build

# Flash to ESP32 (adjust port as needed)
idf.py -p /dev/ttyUSB0 flash

# Monitor serial output
idf.py -p /dev/ttyUSB0 monitor
```

## Usage

### Basic Capture
After flashing, the ESP32 immediately starts capturing frames and outputs parsed data over serial (115200 baud):

```json
{"type":"BEACON","ssid":"HomeNetwork","bssid":"AA:BB:CC:DD:EE:FF","channel":6,"rssi":-45,"encryption":"WPA2","timestamp":1234567}
{"type":"PROBE_REQ","src":"11:22:33:44:55:66","ssid":"Starbucks_WiFi","rssi":-67,"timestamp":1234568}
{"type":"DEAUTH","src":"AA:BB:CC:DD:EE:FF","dst":"11:22:33:44:55:66","reason":7,"rssi":-52,"timestamp":1234569}
{"type":"ALERT","event":"DEAUTH_FLOOD","src":"DE:AD:BE:EF:00:00","count":47,"window_sec":5,"timestamp":1234600}
```

### Python Dashboard
```bash
cd tools/
pip install pyserial
python visualizer.py --port /dev/ttyUSB0 --baud 115200
```

### Channel Configuration
Edit `main/wifi_sniffer.h` to configure:
- `CHANNEL_HOP_INTERVAL_MS` — dwell time per channel (default: 500ms)
- `SCAN_2GHZ_ONLY` — restrict to 2.4 GHz channels
- `DEAUTH_THRESHOLD` — frames per window to trigger alert (default: 10)

## 802.11 Frame Types Decoded

| Frame Type | Subtype | Fields Extracted |
|---|---|---|
| Management - Beacon | 0x80 | SSID, BSSID, Channel, Encryption, Interval, Rates |
| Management - Probe Req | 0x40 | Source MAC, Requested SSID |
| Management - Probe Resp | 0x50 | SSID, BSSID, Channel, Capabilities |
| Management - Auth | 0xB0 | Algorithm, Sequence, Status |
| Management - Deauth | 0xC0 | Source, Destination, Reason Code |
| Management - Assoc Req | 0x00 | Source, SSID, Supported Rates |
| Management - Assoc Resp | 0x10 | Status, Association ID |
| Control - ACK | 0xD4 | Receiver Address |
| Control - RTS | 0xB4 | Source, Destination, Duration |
| Control - CTS | 0xC4 | Receiver, Duration |
| Data | 0x08 | Source, Destination, BSSID, Sequence |
| Data - QoS | 0x88 | TID, EOSP, Ack Policy, A-MSDU Present |
| Control - Block Ack Req | 0x84 | RA, TA, TID, SSN, Compressed |
| Control - Block Ack | 0x94 | RA, TA, TID, SSN, ACK Bitmap, ACK/NACK counts |
| Management - Action (TWT) | 0xD0 | TWT Setup/Teardown/Info, Flow ID, Wake Schedule |
| Extension IE - EHT Cap | 0xFF.108 | Wi-Fi 7 capabilities, 320 MHz, EHT-MCS |
| Extension IE - Multi-Link | 0xFF.107 | MLO (Multi-Link Operation) capability |

## Validation

Frame decoding was validated against Wireshark captures:
1. Captured frames simultaneously with ESP32 and a USB WiFi adapter in monitor mode
2. Compared ESP32 parsed output against Wireshark's protocol dissector
3. Verified SSID, BSSID, channel, and encryption fields match for 500+ beacons

## Key Learning Outcomes

- Deep understanding of IEEE 802.11 MAC frame format and protocol state machine
- Experience with ESP32 WiFi radio configuration at the register/API level
- Real-time embedded C programming with ISR-safe callbacks
- Binary protocol parsing (bit manipulation, endianness, tagged IE parsing)
- Wireless security concepts (WPA2/WPA3, deauth attacks, frame injection)
- A-MPDU/A-MSDU aggregation analysis and Block Ack efficiency tracking
- 802.11 power save mechanisms: PS-Poll, TIM/DTIM, Null Data PM bit transitions
- 802.11ax Target Wake Time (TWT) negotiation frame parsing
- Wi-Fi 7 (802.11be) EHT capabilities and Multi-Link Operation (MLO) IE decoding

## References

- IEEE 802.11-2020 Standard (Section 9: Frame Formats, 11.2: PSM, 9.7: A-MPDU)
- IEEE 802.11ax-2021 (Section 26.8: TWT — Target Wake Time)
- IEEE 802.11be Draft (EHT Capabilities, Multi-Link Operation)
- ESP-IDF Programming Guide: Wi-Fi Driver
- 802.11 Wireless Networks: The Definitive Guide (O'Reilly)

## License

MIT License — see [LICENSE](LICENSE)
