# IEEE 802.11 Frame Format Reference

Quick reference for the frame structures decoded by this sniffer. Based on IEEE 802.11-2020, Section 9.

## General MAC Frame Format

```
+------------------+----------+--------+--------+--------+--------+----------+---------+-----+
| Frame Control(2) | Dur/ID(2)| Addr1(6)| Addr2(6)| Addr3(6)| Seq Ctrl(2)| [Addr4(6)]| Body | FCS(4)|
+------------------+----------+--------+--------+--------+--------+----------+---------+-----+
```

## Frame Control Field (2 bytes)

```
Bits:  |  0-1  |  2-3  |  4-7   | 8  | 9  | 10 | 11 | 12 | 13 | 14  | 15  |
Field: |Proto  | Type  |Subtype |ToDS|FrDS|More|Rty |Pwr |More|Prot |+HTC |
       |Version|       |        |    |    |Frag|    |Mgmt|Data|Frame|Order|
```

## Frame Types

| Type Value | Type Name   | Description |
|-----------|-------------|-------------|
| 00 (0)    | Management  | Network management (beacon, auth, assoc) |
| 01 (1)    | Control     | Frame delivery assistance (ACK, RTS, CTS) |
| 10 (2)    | Data        | Actual data transport |

## Management Frame Subtypes

| Subtype | Name | Key Fields |
|---------|------|------------|
| 0000 (0x0) | Association Request | Capability, Listen Interval, SSID, Rates |
| 0001 (0x1) | Association Response | Capability, Status, AID |
| 0100 (0x4) | Probe Request | SSID (may be empty for broadcast) |
| 0101 (0x5) | Probe Response | Same as Beacon |
| 1000 (0x8) | Beacon | Timestamp, Interval, Capability, IEs |
| 1011 (0xB) | Authentication | Algorithm, Seq Num, Status |
| 1100 (0xC) | Deauthentication | Reason Code |

## Beacon Frame Body

```
+---------------+-----------------+---------------------+--------------------+
| Timestamp (8) | Beacon Int. (2) | Capability Info (2) | Tagged Params (var)|
+---------------+-----------------+---------------------+--------------------+
```

## Key Information Elements (Tagged Parameters)

| ID | Name | Content |
|----|------|---------|
| 0  | SSID | Network name (0-32 bytes, 0 = hidden) |
| 1  | Supported Rates | PHY rates in 500 kbps units |
| 3  | DS Parameter Set | Channel number (1 byte) |
| 48 | RSN (WPA2) | Cipher suites, AKM suites |
| 45 | HT Capabilities | 802.11n parameters |
| 191| VHT Capabilities | 802.11ac parameters |
| 221| Vendor Specific | WPA IE (OUI 00:50:F2) |

## RSN Information Element (ID 48 — WPA2/WPA3)

```
+----------+---------------+---------------+-----------+-----------+---------+
| Version  | Group Cipher  | Pairwise Cnt  | Pairwise  | AKM Count | AKM     |
| (2)      | Suite (4)     | (2)           | Suites    | (2)       | Suites  |
+----------+---------------+---------------+-----------+-----------+---------+
```

### AKM Suite Types (OUI 00-0F-AC)
| Type | Authentication Method |
|------|----------------------|
| 1    | 802.1X (Enterprise) |
| 2    | PSK (WPA2-Personal) |
| 8    | SAE (WPA3-Personal) |

## Address Field Interpretation (Data Frames)

| To DS | From DS | Address 1 | Address 2 | Address 3 | Address 4 |
|-------|---------|-----------|-----------|-----------|-----------|
| 0     | 0       | DA        | SA        | BSSID     | N/A       |
| 0     | 1       | DA        | BSSID     | SA        | N/A       |
| 1     | 0       | BSSID     | SA        | DA        | N/A       |
| 1     | 1       | RA        | TA        | DA        | SA (WDS)  |

## Common Deauthentication Reason Codes

| Code | Meaning |
|------|---------|
| 1    | Unspecified reason |
| 2    | Previous auth no longer valid |
| 3    | Station leaving (deauth) |
| 4    | Inactivity timeout |
| 6    | Class 2 frame from non-authenticated station |
| 7    | Class 3 frame from non-associated station |
| 8    | Station leaving (disassoc) |

## A-MPDU Aggregation (IEEE 802.11-2020 Section 9.7)

```
A-MPDU: Multiple MPDUs concatenated into one PPDU
+-------------------------------------------------------------------+
| MPDU Delim(4) | MPDU 1 | MPDU Delim(4) | MPDU 2 | ... | Padding |
+-------------------------------------------------------------------+

MPDU Delimiter (4 bytes):
+-----------+---------------+--------+---------------------+
| Reserved  | MPDU Length(12)| CRC(8) | Delimiter Sig(0x4E) |
| (4 bits)  | (12 bits)     |        |                     |
+-----------+---------------+--------+---------------------+
```

### A-MPDU Limits by Standard

| Standard | Max Subframes | Max Length | BA Window |
|----------|--------------|------------|-----------|
| 802.11n (HT)  | 64    | 65,535 B   | 64        |
| 802.11ac (VHT) | 256  | 1,048,575 B | 256      |
| 802.11ax (HE)  | 1024 | 4,194,304 B | 1024     |

## A-MSDU Aggregation (Section 9.3.2.2)

```
A-MSDU: Multiple MSDUs packed inside one MPDU payload
+---------------------------------------------------------------------+
| DA(6) | SA(6) | Len(2) | MSDU 1 | Pad | DA(6) | SA(6) | Len(2) | MSDU 2 | ...
+---------------------------------------------------------------------+
 Subframe 1 (14 + data + padding)         Subframe 2
```

## Block Ack (BA) Frame Format

```
+--+--------+----+----+------------+------------------------+
|FC| Dur/ID | RA | TA | BA Control | BA Information         |
|(2)|  (2)  |(6) |(6) |    (2)     | SSN(2) + Bitmap(8)     |
+--+--------+----+----+------------+------------------------+

BA Control:
  B0:     ACK Policy
  B1:     Multi-TID
  B2:     Compressed Bitmap
  B12-15: TID

Bitmap: 64 bits, each bit = 1 MPDU (1=ACKed, 0=NACKed)
```

## Power Save — TIM IE (ID=5)

```
+-------------+--------------+---------------+------------------------+
| DTIM Count  | DTIM Period  | Bitmap Ctrl   | Partial Virtual Bitmap |
| (1 byte)    | (1 byte)     | (1 byte)      | (1-251 bytes)          |
+-------------+--------------+---------------+------------------------+

DTIM Count = 0 → This beacon IS the DTIM beacon
Bitmap Ctrl bit 0 = Broadcast/multicast traffic pending
PVB bits → Which AIDs have buffered unicast frames
```

## TWT (Target Wake Time) — 802.11ax Section 26.8

```
TWT Setup Action Frame:
  Category(1) + Action(1) + Dialog Token(1) + TWT Element(var)

TWT Element:
  [Control:1][Request Type:2][Target Wake Time:8]
  [Wake Duration:1][Wake Interval Mantissa:2]

Request Type bits:
  B0-2:  Setup Command (request/accept/reject)
  B3:    Trigger (AP sends trigger frames)
  B4:    Implicit TWT
  B5:    Flow Type (announced/unannounced)
  B6-8:  TWT Flow ID
```

## Wi-Fi 7 (802.11be) Extension IEs

| Extension ID | Name | Key Fields |
|-------------|------|------------|
| 108 | EHT Capabilities | MAC Cap(2), PHY Cap(9), MCS-NSS Set, 320MHz bit |
| 106 | EHT Operation | Channel width, MCS map |
| 107 | Multi-Link | ML Control(2), Common Info, Link Info (MLO) |
| 109 | TID-to-Link Mapping | Per-TID link assignment for MLO |

### EHT Capabilities Element

```
+----------+-----------+------------+---------------------+
| Ext ID   | MAC Cap   | PHY Cap    | EHT-MCS & NSS Set  |
| (1 byte) | (2 bytes) | (9 bytes)  | (variable)          |
+----------+-----------+------------+---------------------+

PHY Cap byte 0 bit 1: 320 MHz in 6 GHz band support
```
