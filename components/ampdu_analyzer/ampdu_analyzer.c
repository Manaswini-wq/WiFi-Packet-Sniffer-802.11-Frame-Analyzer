/**
 * @file ampdu_analyzer.c
 * @brief A-MPDU/A-MSDU aggregation and Block Ack analysis
 *
 * Tracks aggregation behavior across all 8 TIDs:
 * - Detects A-MPDU sub-frames via ESP32 rx_ctrl.ampdu flag
 * - Detects A-MSDU via QoS Control "A-MSDU Present" subfield (bit 7)
 * - Parses Block Ack Request (BAR) and Block Ack (BA) control frames
 * - Computes per-TID aggregation efficiency from BA bitmap analysis
 *
 * This data is valuable for WLAN firmware performance tuning:
 * - Low aggregation depth → throughput bottleneck (BA window too small?)
 * - High BA NACK rate → channel conditions or rate adaptation issues
 * - A-MSDU vs A-MPDU usage → firmware aggregation policy validation
 */

#include <stdio.h>
#include <string.h>
#include "ampdu_analyzer.h"
#include "frame_parser.h"
#include "esp_log.h"

static const char *TAG = "AMPDU";

static aggregation_stats_t s_stats;

/* Track current A-MPDU burst (consecutive frames with same TA) */
static uint8_t  s_current_burst_ta[6];
static uint32_t s_current_burst_count;

/* Helper: read 16-bit little-endian */
static inline uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/* Helper: count set bits in a byte (population count) */
static inline int popcount8(uint8_t b)
{
    int count = 0;
    while (b) {
        count += b & 1;
        b >>= 1;
    }
    return count;
}

void ampdu_analyzer_init(void)
{
    memset(&s_stats, 0, sizeof(s_stats));
    memset(s_current_burst_ta, 0, sizeof(s_current_burst_ta));
    s_current_burst_count = 0;

    for (int i = 0; i < 8; i++)
        s_stats.tid_stats[i].tid = i;

    ESP_LOGI(TAG, "A-MPDU/A-MSDU analyzer initialized");
}

/**
 * Process a QoS Data frame for aggregation tracking.
 *
 * QoS Control field (2 bytes at offset 24 in QoS data frame):
 *   B0-B3:  TID (Traffic Identifier)
 *   B4:     EOSP (End of Service Period)
 *   B5-B6:  Ack Policy (00=Normal, 01=No Ack, 10=No explicit, 11=Block Ack)
 *   B7:     A-MSDU Present (1 = payload is an A-MSDU)
 *   B8-B15: TXOP Limit / Queue Size / AP PS Buffer State
 */
void ampdu_analyzer_process_data(const uint8_t *data, int len,
                                  int8_t rssi, bool is_ampdu)
{
    if (len < 26) /* Need MAC header (24) + QoS Control (2) */
        return;

    ieee80211_frame_ctrl_t fc;
    parse_frame_control(data, &fc);

    /* Only process QoS data frames (subtype bit 3 set) */
    if (!(fc.subtype & 0x08))
        return;

    /* QoS Control field at offset 24 */
    uint16_t qos_ctrl = read_le16(&data[24]);
    uint8_t tid = qos_ctrl & 0x0F;
    bool amsdu_present = (qos_ctrl >> 7) & 0x01;
    uint8_t ack_policy = (qos_ctrl >> 5) & 0x03;

    if (tid > 7) tid = 0; /* Clamp invalid TID */

    tid_aggregation_stats_t *ts = &s_stats.tid_stats[tid];

    /*
     * A-MPDU detection:
     * ESP32 rx_ctrl provides an 'ampdu_cnt' field indicating whether the
     * received frame was part of an A-MPDU. We use this hardware indication
     * rather than trying to detect A-MPDUs from the MAC header alone
     * (since A-MPDU delimiters are stripped by the hardware).
     */
    if (is_ampdu) {
        const uint8_t *ta = &data[10]; /* Address 2 = Transmitter */

        /* Track burst: consecutive A-MPDU frames from same transmitter */
        if (memcmp(ta, s_current_burst_ta, 6) == 0) {
            s_current_burst_count++;
        } else {
            /* New burst — record stats from previous burst */
            if (s_current_burst_count > 0) {
                ts->ampdu_count++;
                ts->total_subframes += s_current_burst_count;
                s_stats.total_ampdus++;

                if (s_current_burst_count > ts->max_subframes)
                    ts->max_subframes = s_current_burst_count;

                ts->avg_subframes = (float)ts->total_subframes /
                                    (float)ts->ampdu_count;
            }

            memcpy(s_current_burst_ta, ta, 6);
            s_current_burst_count = 1;
        }
    }

    /* A-MSDU detection via QoS Control bit 7 */
    if (amsdu_present) {
        ts->amsdu_count++;
        s_stats.total_amsdus++;

        /* Log A-MSDU with subframe count estimation */
        char ta_str[18];
        mac_to_str(&data[10], ta_str);

        /*
         * A-MSDU subframe parsing:
         * Each subframe has: DA(6) + SA(6) + Length(2) + MSDU + Padding
         * We walk the payload to count subframes.
         */
        int amsdu_offset = 26; /* After QoS Control */
        int subframe_count = 0;

        while (amsdu_offset + AMSDU_SUBFRAME_HDR_SIZE <= len) {
            uint16_t msdu_len = ((uint16_t)data[amsdu_offset + 12] << 8) |
                                data[amsdu_offset + 13];

            if (msdu_len == 0 || amsdu_offset + AMSDU_SUBFRAME_HDR_SIZE + msdu_len > len)
                break;

            subframe_count++;

            /* Advance to next subframe (4-byte aligned padding) */
            int total = AMSDU_SUBFRAME_HDR_SIZE + msdu_len;
            int padded = (total + 3) & ~3;
            amsdu_offset += padded;
        }

        printf("{\"type\":\"AMSDU\","
               "\"ta\":\"%s\","
               "\"tid\":%d,"
               "\"subframes\":%d,"
               "\"len\":%d,"
               "\"rssi\":%d}\n",
               ta_str, tid, subframe_count, len, rssi);
    }

    /* Log Block Ack policy usage for aggregation analysis */
    if (ack_policy == 3) { /* Block Ack policy */
        /* Frame expects Block Ack rather than individual ACK */
        ESP_LOGD(TAG, "QoS Data TID=%d using Block Ack policy", tid);
    }
}

/**
 * Parse Block Ack Request (BAR) control frame.
 *
 * BAR frame body layout (after FC + Duration):
 *   Offset 4:  RA (6 bytes) — Receiver Address
 *   Offset 10: TA (6 bytes) — Transmitter Address
 *   Offset 16: BAR Control (2 bytes)
 *   Offset 18: BAR Information (variable, typically SSN = 2 bytes)
 */
void ampdu_analyzer_process_bar(const uint8_t *data, int len, int8_t rssi)
{
    if (len < 20)
        return;

    bar_info_t bar;
    memcpy(bar.ra, &data[4], 6);
    memcpy(bar.ta, &data[10], 6);

    uint16_t bar_ctrl = read_le16(&data[16]);
    bar.multi_tid  = (bar_ctrl & BA_CTRL_MULTI_TID) != 0;
    bar.compressed = (bar_ctrl & BA_CTRL_COMPRESSED) != 0;
    bar.tid = (bar_ctrl & BA_CTRL_TID_MASK) >> BA_CTRL_TID_SHIFT;

    /* SSN (Starting Sequence Number) in bits 4-15 of BAR Information */
    uint16_t bar_info = read_le16(&data[18]);
    bar.ssn = bar_info >> 4;

    if (bar.tid <= 7) {
        s_stats.tid_stats[bar.tid].bar_sent++;
        s_stats.tid_stats[bar.tid].last_ssn = bar.ssn;
    }
    s_stats.total_bar++;

    char ra_str[18], ta_str[18];
    mac_to_str(bar.ra, ra_str);
    mac_to_str(bar.ta, ta_str);

    printf("{\"type\":\"BAR\","
           "\"ra\":\"%s\","
           "\"ta\":\"%s\","
           "\"tid\":%d,"
           "\"ssn\":%d,"
           "\"compressed\":%s,"
           "\"rssi\":%d}\n",
           ra_str, ta_str, bar.tid, bar.ssn,
           bar.compressed ? "true" : "false", rssi);
}

/**
 * Parse Block Ack (BA) control frame and analyze per-MPDU delivery.
 *
 * BA frame body layout (after FC + Duration):
 *   Offset 4:  RA (6 bytes)
 *   Offset 10: TA (6 bytes)
 *   Offset 16: BA Control (2 bytes)
 *   Offset 18: BA Information: SSN (2 bytes) + Bitmap (8 bytes)
 *
 * The bitmap has 64 bits; each bit corresponds to one MPDU starting
 * from SSN. bit=1 means that MPDU was successfully received.
 */
void ampdu_analyzer_process_ba(const uint8_t *data, int len, int8_t rssi)
{
    if (len < 28) /* Need at least FC+Dur+RA+TA+Ctrl+SSN+Bitmap */
        return;

    ba_info_t ba;
    memcpy(ba.ra, &data[4], 6);
    memcpy(ba.ta, &data[10], 6);

    uint16_t ba_ctrl = read_le16(&data[16]);
    ba.compressed = (ba_ctrl & BA_CTRL_COMPRESSED) != 0;
    ba.tid = (ba_ctrl & BA_CTRL_TID_MASK) >> BA_CTRL_TID_SHIFT;

    /* SSN from BA Information field */
    uint16_t ba_ssc = read_le16(&data[18]);
    ba.ssn = ba_ssc >> 4;

    /* Copy bitmap (8 bytes for compressed BA) */
    ba.bitmap_len = BA_BITMAP_SIZE_COMPRESSED;
    if (len >= 20 + ba.bitmap_len) {
        memcpy(ba.bitmap, &data[20], ba.bitmap_len);
    } else {
        memset(ba.bitmap, 0, sizeof(ba.bitmap));
        ba.bitmap_len = 0;
    }

    /* Count ACKed and NACKed MPDUs from bitmap */
    ba.acked_count = 0;
    ba.total_count = ba.bitmap_len * 8;
    for (int i = 0; i < ba.bitmap_len; i++)
        ba.acked_count += popcount8(ba.bitmap[i]);

    uint16_t nacked = ba.total_count - ba.acked_count;

    /* Update per-TID statistics */
    if (ba.tid <= 7) {
        tid_aggregation_stats_t *ts = &s_stats.tid_stats[ba.tid];
        ts->ba_received++;
        ts->ba_acked_mpdus += ba.acked_count;
        ts->ba_nacked_mpdus += nacked;
    }

    s_stats.total_block_acks++;
    s_stats.ack_success_count += ba.acked_count;
    s_stats.ack_fail_count += nacked;

    /* Compute running efficiency */
    uint32_t total = s_stats.ack_success_count + s_stats.ack_fail_count;
    if (total > 0)
        s_stats.aggregate_efficiency = (float)s_stats.ack_success_count / (float)total;

    char ra_str[18], ta_str[18];
    mac_to_str(ba.ra, ra_str);
    mac_to_str(ba.ta, ta_str);

    printf("{\"type\":\"BLOCK_ACK_DETAIL\","
           "\"ra\":\"%s\","
           "\"ta\":\"%s\","
           "\"tid\":%d,"
           "\"ssn\":%d,"
           "\"acked\":%d,"
           "\"nacked\":%d,"
           "\"bitmap\":\"0x%02X%02X%02X%02X%02X%02X%02X%02X\","
           "\"rssi\":%d}\n",
           ra_str, ta_str, ba.tid, ba.ssn,
           ba.acked_count, nacked,
           ba.bitmap[0], ba.bitmap[1], ba.bitmap[2], ba.bitmap[3],
           ba.bitmap[4], ba.bitmap[5], ba.bitmap[6], ba.bitmap[7],
           rssi);
}

void ampdu_analyzer_get_stats(aggregation_stats_t *stats)
{
    if (stats)
        memcpy(stats, &s_stats, sizeof(s_stats));
}

void ampdu_analyzer_print_summary(void)
{
    printf("\n{\"type\":\"AGGREGATION_SUMMARY\","
           "\"total_ampdus\":%lu,"
           "\"total_amsdus\":%lu,"
           "\"total_block_acks\":%lu,"
           "\"total_bar\":%lu,"
           "\"ack_success\":%lu,"
           "\"ack_fail\":%lu,"
           "\"efficiency\":%.3f,"
           "\"per_tid\":[",
           (unsigned long)s_stats.total_ampdus,
           (unsigned long)s_stats.total_amsdus,
           (unsigned long)s_stats.total_block_acks,
           (unsigned long)s_stats.total_bar,
           (unsigned long)s_stats.ack_success_count,
           (unsigned long)s_stats.ack_fail_count,
           s_stats.aggregate_efficiency);

    for (int i = 0; i < 8; i++) {
        tid_aggregation_stats_t *ts = &s_stats.tid_stats[i];
        if (i > 0) printf(",");
        printf("{\"tid\":%d,"
               "\"ampdus\":%lu,"
               "\"avg_depth\":%.1f,"
               "\"max_depth\":%lu,"
               "\"amsdus\":%lu,"
               "\"ba_acked\":%lu,"
               "\"ba_nacked\":%lu}",
               i,
               (unsigned long)ts->ampdu_count,
               ts->avg_subframes,
               (unsigned long)ts->max_subframes,
               (unsigned long)ts->amsdu_count,
               (unsigned long)ts->ba_acked_mpdus,
               (unsigned long)ts->ba_nacked_mpdus);
    }
    printf("]}\n");
}
