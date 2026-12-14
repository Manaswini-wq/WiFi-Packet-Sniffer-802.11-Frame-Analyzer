/**
 * @file frame_parser.c
 * @brief IEEE 802.11 frame parsing engine implementation
 *
 * Decodes raw 802.11 frames captured in promiscuous mode. Handles:
 * - Management frames: Beacon, Probe Req/Resp, Auth, Deauth, Assoc
 * - Control frames: ACK, RTS, CTS, Block Ack
 * - Data frames: Data, QoS Data, Null
 *
 * Tagged parameter (Information Element) parsing extracts SSID, channel,
 * encryption type, and capability information from management frames.
 */

#include <stdio.h>
#include <string.h>
#include "frame_parser.h"
#include "deauth_detector.h"
#include "esp_log.h"

static const char *TAG = "PARSER";

/*
 * ============================================================================
 * 802.11 MAC Header Layout (Management Frames)
 * ============================================================================
 *
 * Offset  Size    Field
 * 0       2       Frame Control
 * 2       2       Duration/ID
 * 4       6       Address 1 (Destination/Receiver)
 * 10      6       Address 2 (Source/Transmitter)
 * 16      6       Address 3 (BSSID)
 * 22      2       Sequence Control
 * 24      ...     Frame Body (variable)
 *
 * For beacon/probe response, frame body starts with:
 * 24      8       Timestamp
 * 32      2       Beacon Interval
 * 34      2       Capability Information
 * 36      ...     Tagged Parameters (Information Elements)
 */

#define MAC_HDR_LEN             24
#define BEACON_FIXED_PARAMS     12  /* Timestamp(8) + Interval(2) + Capability(2) */
#define BEACON_TAGGED_OFFSET    (MAC_HDR_LEN + BEACON_FIXED_PARAMS)

/* Helper: read 16-bit little-endian value from buffer */
static inline uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

void mac_to_str(const uint8_t *mac, char *buf)
{
    sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

const char *encryption_to_str(encryption_type_t enc)
{
    switch (enc) {
    case ENCRYPT_OPEN:    return "OPEN";
    case ENCRYPT_WEP:     return "WEP";
    case ENCRYPT_WPA:     return "WPA";
    case ENCRYPT_WPA2:    return "WPA2";
    case ENCRYPT_WPA3:    return "WPA3";
    default:              return "UNKNOWN";
    }
}

void parse_frame_control(const uint8_t *frame_data, ieee80211_frame_ctrl_t *fc)
{
    uint16_t raw = read_le16(frame_data);

    fc->protocol       = (raw >> 0) & 0x03;
    fc->type           = (raw >> 2) & 0x03;
    fc->subtype        = (raw >> 4) & 0x0F;
    fc->to_ds          = (raw >> 8) & 0x01;
    fc->from_ds        = (raw >> 9) & 0x01;
    fc->more_frag      = (raw >> 10) & 0x01;
    fc->retry          = (raw >> 11) & 0x01;
    fc->pwr_mgmt       = (raw >> 12) & 0x01;
    fc->more_data      = (raw >> 13) & 0x01;
    fc->protected_frame = (raw >> 14) & 0x01;
    fc->htc_order      = (raw >> 15) & 0x01;
}

/**
 * Parse tagged parameters (Information Elements) from management frames.
 *
 * IE format: | ID (1 byte) | Length (1 byte) | Data (Length bytes) |
 *
 * Extracts: SSID, channel (DS Parameter Set), encryption (RSN/WPA IE)
 */
static void parse_tagged_params(const uint8_t *data, int len, beacon_info_t *info)
{
    int offset = 0;

    while (offset + 2 <= len) {
        uint8_t ie_id  = data[offset];
        uint8_t ie_len = data[offset + 1];

        /* Bounds check: IE data must fit within remaining buffer */
        if (offset + 2 + ie_len > len)
            break;

        const uint8_t *ie_data = &data[offset + 2];

        switch (ie_id) {
        case IE_SSID:
            if (ie_len <= MAX_SSID_LEN) {
                memcpy(info->ssid, ie_data, ie_len);
                info->ssid[ie_len] = '\0';
            }
            break;

        case IE_DS_PARAM_SET:
            /* DS Parameter Set contains a single byte: the channel number */
            if (ie_len >= 1)
                info->channel = ie_data[0];
            break;

        case IE_RSN:
            /*
             * RSN Information Element indicates WPA2 or WPA3.
             * Full RSN parsing: Version(2) + Group Cipher(4) + Pairwise Count(2)
             * + Pairwise Ciphers(4*n) + AKM Count(2) + AKM Suites(4*n)
             *
             * AKM Suite OUI 00-0F-AC with type:
             *   1 = 802.1X (WPA2-Enterprise)
             *   2 = PSK (WPA2-Personal)
             *   8 = SAE (WPA3-Personal)
             */
            if (ie_len >= 2) {
                info->encryption = ENCRYPT_WPA2; /* Base assumption */

                /* Check for SAE (WPA3) in AKM suites */
                if (ie_len >= 10) {
                    int akm_offset = 2 + 4; /* Skip version + group cipher */
                    if (akm_offset + 2 <= ie_len) {
                        uint16_t pairwise_count = read_le16(&ie_data[akm_offset]);
                        akm_offset += 2 + (pairwise_count * 4);

                        if (akm_offset + 2 <= ie_len) {
                            uint16_t akm_count = read_le16(&ie_data[akm_offset]);
                            akm_offset += 2;

                            for (int i = 0; i < akm_count && akm_offset + 4 <= ie_len; i++) {
                                /* Check for SAE AKM type (00-0F-AC:08) */
                                if (ie_data[akm_offset + 3] == 8)
                                    info->encryption = ENCRYPT_WPA3;
                                akm_offset += 4;
                            }
                        }
                    }
                }
            }
            break;

        case IE_VENDOR_SPECIFIC:
            /* Check for WPA IE (Microsoft OUI: 00:50:F2, Type: 01) */
            if (ie_len >= 4 &&
                memcmp(ie_data, WPA_OUI, 3) == 0 &&
                ie_data[3] == WPA_OUI_TYPE) {
                if (info->encryption == ENCRYPT_OPEN)
                    info->encryption = ENCRYPT_WPA;
            }
            break;

        case IE_HT_CAPABILITIES:
            /* HT Capabilities — 802.11n / Wi-Fi 4 */
            info->ht_capable = true;
            break;

        case IE_VHT_CAPABILITIES:
            /* VHT Capabilities — 802.11ac / Wi-Fi 5 */
            info->vht_capable = true;
            break;

        case IE_TIM:
            /*
             * TIM (Traffic Indication Map) — critical for power-save analysis.
             * Body: DTIM Count(1) + DTIM Period(1) + Bitmap Ctrl(1) + PVB(1-251)
             */
            if (ie_len >= 4) {
                info->dtim_count = ie_data[0];
                info->dtim_period = ie_data[1];
                /* Check if any STA has buffered data (non-zero PVB) */
                info->has_buffered_sta = false;
                for (int i = 3; i < ie_len; i++) {
                    if (ie_data[i] != 0) {
                        info->has_buffered_sta = true;
                        break;
                    }
                }
            }
            break;

        case IE_EXT_ID:
            /*
             * Extension Element: IE ID = 255, first byte of data is the
             * Extension Element ID. Used by 802.11ax (HE) and 802.11be (EHT).
             */
            if (ie_len >= 1) {
                uint8_t ext_id = ie_data[0];
                switch (ext_id) {
                case IE_EXT_HE_CAP:
                    /* HE Capabilities — Wi-Fi 6 (802.11ax) */
                    info->he_capable = true;
                    if (ie_len >= 7) {
                        /* HE-MCS and NSS Set at known offset in HE Cap element */
                        info->he_mcs_nss = ie_data[6];
                    }
                    break;

                case IE_EXT_EHT_CAP:
                    /*
                     * EHT Capabilities — Wi-Fi 7 (802.11be)
                     *
                     * EHT Capabilities element body:
                     *   [Extension ID:1]
                     *   [EHT MAC Cap Info:2]
                     *   [EHT PHY Cap Info:9]
                     *   [Supported EHT-MCS and NSS Set:variable]
                     *
                     * PHY Cap byte 0 bit 1: 320 MHz in 6 GHz support
                     */
                    info->eht_capable = true;
                    if (ie_len >= 4) {
                        info->eht_mac_cap = (uint16_t)ie_data[1] |
                                            ((uint16_t)ie_data[2] << 8);
                        info->eht_phy_cap = ie_data[3];
                        info->eht_320mhz = (ie_data[3] >> 1) & 0x01;
                    }
                    if (ie_len >= 13) {
                        info->eht_mcs_nss = ie_data[12];
                    }
                    break;

                case IE_EXT_MULTI_LINK:
                    /*
                     * Multi-Link element — Wi-Fi 7 (802.11be)
                     * Indicates MLO (Multi-Link Operation) capability.
                     * Body: [ML Control:2][Common Info:variable][Link Info:variable]
                     */
                    info->multi_link = true;
                    break;

                case IE_EXT_EHT_OPER:
                    /* EHT Operation element — confirms Wi-Fi 7 BSS */
                    info->eht_capable = true;
                    break;

                default:
                    break;
                }
            }
            break;

        default:
            break;
        }

        offset += 2 + ie_len;
    }

    /* If capability info has privacy bit set but no RSN/WPA IE found, it's WEP */
    if (info->encryption == ENCRYPT_OPEN && (info->capability_info & 0x0010))
        info->encryption = ENCRYPT_WEP;
}

/**
 * Parse and log a beacon or probe response frame.
 */
static void parse_beacon(const uint8_t *data, int len, int8_t rssi, const char *frame_type)
{
    if (len < BEACON_TAGGED_OFFSET)
        return;

    beacon_info_t info;
    memset(&info, 0, sizeof(info));
    info.rssi = rssi;

    /* Extract BSSID (Address 3 in management frame header) */
    memcpy(info.bssid, &data[16], MAC_ADDR_LEN);

    /* Beacon Interval at offset 32 (2 bytes, little-endian) */
    info.beacon_interval = read_le16(&data[MAC_HDR_LEN + 8]);

    /* Capability Information at offset 34 */
    info.capability_info = read_le16(&data[MAC_HDR_LEN + 10]);

    /* Parse tagged parameters starting at offset 36 */
    parse_tagged_params(&data[BEACON_TAGGED_OFFSET],
                        len - BEACON_TAGGED_OFFSET, &info);

    /* Log as JSON */
    char bssid_str[18];
    mac_to_str(info.bssid, bssid_str);

    /* Determine WiFi generation string */
    const char *wifi_gen = "legacy";
    if (info.eht_capable)      wifi_gen = "WiFi7(11be)";
    else if (info.he_capable)  wifi_gen = "WiFi6(11ax)";
    else if (info.vht_capable) wifi_gen = "WiFi5(11ac)";
    else if (info.ht_capable)  wifi_gen = "WiFi4(11n)";

    printf("{\"type\":\"%s\","
           "\"ssid\":\"%s\","
           "\"bssid\":\"%s\","
           "\"channel\":%d,"
           "\"rssi\":%d,"
           "\"encryption\":\"%s\","
           "\"beacon_interval\":%d,"
           "\"wifi_gen\":\"%s\","
           "\"ht\":%s,"
           "\"vht\":%s,"
           "\"he\":%s,"
           "\"eht\":%s,"
           "\"multi_link\":%s,"
           "\"eht_320mhz\":%s,"
           "\"dtim_period\":%d,"
           "\"dtim_count\":%d,"
           "\"buffered\":%s}\n",
           frame_type,
           info.ssid,
           bssid_str,
           info.channel,
           info.rssi,
           encryption_to_str(info.encryption),
           info.beacon_interval,
           wifi_gen,
           info.ht_capable ? "true" : "false",
           info.vht_capable ? "true" : "false",
           info.he_capable ? "true" : "false",
           info.eht_capable ? "true" : "false",
           info.multi_link ? "true" : "false",
           info.eht_320mhz ? "true" : "false",
           info.dtim_period,
           info.dtim_count,
           info.has_buffered_sta ? "true" : "false");
}

/**
 * Parse and log a probe request frame.
 * Probe requests contain the source MAC and optionally a requested SSID.
 */
static void parse_probe_request(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN)
        return;

    char src_str[18];
    mac_to_str(&data[10], src_str);  /* Address 2 = Source */

    /* Extract SSID from tagged parameters (starts right after MAC header) */
    char ssid[MAX_SSID_LEN + 1] = {0};
    if (len > MAC_HDR_LEN + 2) {
        uint8_t ie_id  = data[MAC_HDR_LEN];
        uint8_t ie_len = data[MAC_HDR_LEN + 1];
        if (ie_id == IE_SSID && ie_len > 0 && ie_len <= MAX_SSID_LEN) {
            memcpy(ssid, &data[MAC_HDR_LEN + 2], ie_len);
            ssid[ie_len] = '\0';
        }
    }

    printf("{\"type\":\"PROBE_REQ\","
           "\"src\":\"%s\","
           "\"ssid\":\"%s\","
           "\"rssi\":%d}\n",
           src_str,
           ssid[0] ? ssid : "<broadcast>",
           rssi);
}

/**
 * Parse and log an authentication frame.
 */
static void parse_auth(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN + 6) /* Need at least algo(2) + seq(2) + status(2) */
        return;

    auth_info_t info;
    memcpy(info.dst, &data[4], MAC_ADDR_LEN);
    memcpy(info.src, &data[10], MAC_ADDR_LEN);

    /* Authentication fixed parameters start at offset 24 */
    info.auth_algorithm = read_le16(&data[MAC_HDR_LEN]);
    info.auth_seq       = read_le16(&data[MAC_HDR_LEN + 2]);
    info.status_code    = read_le16(&data[MAC_HDR_LEN + 4]);

    char src_str[18], dst_str[18];
    mac_to_str(info.src, src_str);
    mac_to_str(info.dst, dst_str);

    const char *algo_str;
    switch (info.auth_algorithm) {
    case AUTH_ALGO_OPEN:   algo_str = "OPEN"; break;
    case AUTH_ALGO_SHARED: algo_str = "SHARED_KEY"; break;
    case AUTH_ALGO_SAE:    algo_str = "SAE"; break;
    default:               algo_str = "UNKNOWN"; break;
    }

    printf("{\"type\":\"AUTH\","
           "\"src\":\"%s\","
           "\"dst\":\"%s\","
           "\"algorithm\":\"%s\","
           "\"seq\":%d,"
           "\"status\":%d,"
           "\"rssi\":%d}\n",
           src_str, dst_str, algo_str,
           info.auth_seq, info.status_code, rssi);
}

/**
 * Parse and log a deauthentication frame.
 * Also feeds the deauth detector for flood detection.
 */
static void parse_deauth(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN + 2) /* Need reason code (2 bytes) */
        return;

    deauth_info_t info;
    info.rssi = rssi;
    memcpy(info.dst, &data[4], MAC_ADDR_LEN);
    memcpy(info.src, &data[10], MAC_ADDR_LEN);
    info.reason_code = read_le16(&data[MAC_HDR_LEN]);

    char src_str[18], dst_str[18];
    mac_to_str(info.src, src_str);
    mac_to_str(info.dst, dst_str);

    printf("{\"type\":\"DEAUTH\","
           "\"src\":\"%s\","
           "\"dst\":\"%s\","
           "\"reason\":%d,"
           "\"rssi\":%d}\n",
           src_str, dst_str, info.reason_code, rssi);

    /* Feed to deauth flood detector */
    deauth_detector_feed(info.src);
}

/**
 * Parse and log an association request frame.
 */
static void parse_assoc_request(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN + 4) /* Capability(2) + Listen Interval(2) */
        return;

    char src_str[18], bssid_str[18];
    mac_to_str(&data[10], src_str);
    mac_to_str(&data[16], bssid_str);

    /* Extract SSID from tagged params */
    char ssid[MAX_SSID_LEN + 1] = {0};
    int tagged_offset = MAC_HDR_LEN + 4;
    if (len > tagged_offset + 2) {
        uint8_t ie_id  = data[tagged_offset];
        uint8_t ie_len = data[tagged_offset + 1];
        if (ie_id == IE_SSID && ie_len > 0 && ie_len <= MAX_SSID_LEN) {
            memcpy(ssid, &data[tagged_offset + 2], ie_len);
            ssid[ie_len] = '\0';
        }
    }

    printf("{\"type\":\"ASSOC_REQ\","
           "\"src\":\"%s\","
           "\"bssid\":\"%s\","
           "\"ssid\":\"%s\","
           "\"rssi\":%d}\n",
           src_str, bssid_str, ssid, rssi);
}

/**
 * Parse and log an association response frame.
 */
static void parse_assoc_response(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN + 6) /* Capability(2) + Status(2) + AID(2) */
        return;

    char dst_str[18], bssid_str[18];
    mac_to_str(&data[4], dst_str);
    mac_to_str(&data[16], bssid_str);

    uint16_t status = read_le16(&data[MAC_HDR_LEN + 2]);
    uint16_t aid = read_le16(&data[MAC_HDR_LEN + 4]) & 0x3FFF; /* AID is 14 bits */

    printf("{\"type\":\"ASSOC_RESP\","
           "\"dst\":\"%s\","
           "\"bssid\":\"%s\","
           "\"status\":%d,"
           "\"aid\":%d,"
           "\"rssi\":%d}\n",
           dst_str, bssid_str, status, aid, rssi);
}

void handle_management_frame(const uint8_t *data, int len, int8_t rssi, uint8_t channel)
{
    ieee80211_frame_ctrl_t fc;
    parse_frame_control(data, &fc);

    switch (fc.subtype) {
    case MGMT_BEACON:
        parse_beacon(data, len, rssi, "BEACON");
        break;

    case MGMT_PROBE_REQ:
        parse_probe_request(data, len, rssi);
        break;

    case MGMT_PROBE_RESP:
        parse_beacon(data, len, rssi, "PROBE_RESP");
        break;

    case MGMT_AUTH:
        parse_auth(data, len, rssi);
        break;

    case MGMT_DEAUTH:
        parse_deauth(data, len, rssi);
        break;

    case MGMT_DISASSOC:
        parse_deauth(data, len, rssi); /* Similar format to deauth */
        break;

    case MGMT_ASSOC_REQ:
        parse_assoc_request(data, len, rssi);
        break;

    case MGMT_ASSOC_RESP:
        parse_assoc_response(data, len, rssi);
        break;

    default:
        ESP_LOGD(TAG, "Unhandled mgmt subtype: 0x%02x", fc.subtype);
        break;
    }
}

void handle_control_frame(const uint8_t *data, int len, int8_t rssi)
{
    ieee80211_frame_ctrl_t fc;
    parse_frame_control(data, &fc);

    char addr_str[18];

    switch (fc.subtype) {
    case CTRL_ACK:
        if (len >= 10) {
            mac_to_str(&data[4], addr_str); /* Receiver Address */
            printf("{\"type\":\"ACK\",\"ra\":\"%s\",\"rssi\":%d}\n",
                   addr_str, rssi);
        }
        break;

    case CTRL_RTS:
        if (len >= 16) {
            char ta_str[18];
            mac_to_str(&data[4], addr_str);  /* Receiver */
            mac_to_str(&data[10], ta_str);   /* Transmitter */
            uint16_t duration = read_le16(&data[2]);
            printf("{\"type\":\"RTS\",\"ra\":\"%s\",\"ta\":\"%s\","
                   "\"duration\":%d,\"rssi\":%d}\n",
                   addr_str, ta_str, duration, rssi);
        }
        break;

    case CTRL_CTS:
        if (len >= 10) {
            mac_to_str(&data[4], addr_str);
            uint16_t duration = read_le16(&data[2]);
            printf("{\"type\":\"CTS\",\"ra\":\"%s\",\"duration\":%d,"
                   "\"rssi\":%d}\n",
                   addr_str, duration, rssi);
        }
        break;

    case CTRL_BA:
        if (len >= 16) {
            mac_to_str(&data[4], addr_str);
            printf("{\"type\":\"BLOCK_ACK\",\"ra\":\"%s\",\"rssi\":%d}\n",
                   addr_str, rssi);
        }
        break;

    default:
        break;
    }
}

void handle_data_frame(const uint8_t *data, int len, int8_t rssi)
{
    if (len < MAC_HDR_LEN)
        return;

    ieee80211_frame_ctrl_t fc;
    parse_frame_control(data, &fc);

    /*
     * Address interpretation depends on To DS / From DS bits:
     *
     * To DS | From DS | Addr1     | Addr2     | Addr3
     * 0     | 0       | DA (Dest) | SA (Src)  | BSSID
     * 0     | 1       | DA        | BSSID     | SA
     * 1     | 0       | BSSID     | SA        | DA
     * 1     | 1       | RA        | TA        | DA (WDS)
     */

    char addr1_str[18], addr2_str[18], addr3_str[18];
    mac_to_str(&data[4], addr1_str);
    mac_to_str(&data[10], addr2_str);
    mac_to_str(&data[16], addr3_str);

    /* Sequence control at offset 22 */
    uint16_t seq_ctrl = read_le16(&data[22]);
    uint16_t seq_num = seq_ctrl >> 4;
    uint8_t frag_num = seq_ctrl & 0x0F;

    const char *subtype_str;
    switch (fc.subtype & 0x0C) { /* Mask off QoS variants */
    case DATA_DATA:     subtype_str = "DATA"; break;
    case DATA_NULL:     subtype_str = "NULL"; break;
    default:            subtype_str = "DATA"; break;
    }

    bool is_qos = (fc.subtype & 0x08) != 0;

    printf("{\"type\":\"%s%s\","
           "\"addr1\":\"%s\","
           "\"addr2\":\"%s\","
           "\"addr3\":\"%s\","
           "\"seq\":%d,"
           "\"frag\":%d,"
           "\"to_ds\":%s,"
           "\"from_ds\":%s,"
           "\"protected\":%s,"
           "\"rssi\":%d,"
           "\"len\":%d}\n",
           is_qos ? "QOS_" : "", subtype_str,
           addr1_str, addr2_str, addr3_str,
           seq_num, frag_num,
           fc.to_ds ? "true" : "false",
           fc.from_ds ? "true" : "false",
           fc.protected_frame ? "true" : "false",
           rssi, len);
}
