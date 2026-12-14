/**
 * @file power_save_analyzer.c
 * @brief 802.11 Power Save mechanism analysis implementation
 *
 * Tracks three power save mechanisms:
 *
 * 1. Legacy PSM: Monitors PM bit transitions in Frame Control to detect
 *    doze/awake state changes. Tracks PS-Poll and Null Data frames.
 *
 * 2. TIM/DTIM: Parses Traffic Indication Map from beacons to determine
 *    AP buffering behavior and DTIM intervals.
 *
 * 3. TWT (Target Wake Time): Parses 802.11ax TWT Setup/Teardown/Info
 *    action frames to track negotiated wake schedules.
 *
 * This analysis is directly relevant to WLAN firmware power optimization:
 * - Verifying STA enters doze mode at the right time
 * - Validating DTIM wake-up timing
 * - Debugging TWT negotiation failures
 * - Measuring actual vs expected sleep duty cycle
 */

#include <stdio.h>
#include <string.h>
#include "power_save_analyzer.h"
#include "frame_parser.h"
#include "esp_timer.h"
#include "esp_log.h"

static const char *TAG = "PSM";

static power_save_stats_t s_stats;

/* Track up to 16 stations' PS state */
#define MAX_TRACKED_STAS    16
static station_ps_state_t s_stations[MAX_TRACKED_STAS];
static int s_station_count = 0;

/* Accumulated DTIM period for averaging */
static uint32_t s_dtim_period_sum = 0;
static uint32_t s_dtim_period_count = 0;

static inline uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

/**
 * Find or create a station PS state entry by MAC address.
 */
static station_ps_state_t *find_or_create_station(const uint8_t *mac)
{
    for (int i = 0; i < s_station_count; i++) {
        if (memcmp(s_stations[i].mac, mac, 6) == 0)
            return &s_stations[i];
    }

    if (s_station_count >= MAX_TRACKED_STAS)
        return NULL;

    station_ps_state_t *sta = &s_stations[s_station_count++];
    memset(sta, 0, sizeof(*sta));
    memcpy(sta->mac, mac, 6);
    return sta;
}

void power_save_init(void)
{
    memset(&s_stats, 0, sizeof(s_stats));
    memset(s_stations, 0, sizeof(s_stations));
    s_station_count = 0;
    s_dtim_period_sum = 0;
    s_dtim_period_count = 0;

    ESP_LOGI(TAG, "Power save analyzer initialized");
}

/**
 * Analyze every captured frame for power management indicators.
 *
 * Key checks:
 * 1. PM bit in Frame Control → doze/awake state transition
 * 2. Null Data subtype → explicit PS state notification
 * 3. PS-Poll control frame → buffered frame retrieval
 * 4. Action frame → TWT negotiation
 */
void power_save_analyze_frame(const uint8_t *data, int len, int8_t rssi)
{
    if (len < 24)
        return;

    ieee80211_frame_ctrl_t fc;
    parse_frame_control(data, &fc);

    /* Track PM bit on all frames from STAs (not from AP) */
    if (fc.type != FRAME_TYPE_CTRL && !fc.from_ds) {
        const uint8_t *sta_mac = &data[10]; /* Address 2 = Source */
        station_ps_state_t *sta = find_or_create_station(sta_mac);

        if (sta) {
            if (fc.pwr_mgmt && !sta->is_dozing) {
                /* STA entering doze mode */
                sta->is_dozing = true;
                sta->doze_count++;
                sta->last_doze_time_us = esp_timer_get_time();
                s_stats.pm_set_count++;

                char mac_str[18];
                mac_to_str(sta_mac, mac_str);
                printf("{\"type\":\"PS_DOZE\","
                       "\"sta\":\"%s\","
                       "\"rssi\":%d}\n",
                       mac_str, rssi);

            } else if (!fc.pwr_mgmt && sta->is_dozing) {
                /* STA waking up */
                uint64_t now = esp_timer_get_time();
                if (sta->last_doze_time_us > 0)
                    sta->total_doze_us += (now - sta->last_doze_time_us);

                sta->is_dozing = false;
                sta->wake_count++;
                s_stats.pm_clear_count++;

                char mac_str[18];
                mac_to_str(sta_mac, mac_str);
                printf("{\"type\":\"PS_WAKE\","
                       "\"sta\":\"%s\","
                       "\"doze_ms\":%.1f,"
                       "\"rssi\":%d}\n",
                       mac_str,
                       (now - sta->last_doze_time_us) / 1000.0f,
                       rssi);
            }
        }
    }

    /* Null Data detection (explicit PS state notification) */
    if (fc.type == FRAME_TYPE_DATA) {
        bool is_null = (fc.subtype == DATA_NULL || fc.subtype == DATA_QOS_NULL);
        if (is_null) {
            s_stats.null_data_total++;
            const uint8_t *sta_mac = &data[10];
            station_ps_state_t *sta = find_or_create_station(sta_mac);
            if (sta) {
                if (fc.pwr_mgmt)
                    sta->null_pm1_count++;
                else
                    sta->null_pm0_count++;
            }

            char src_str[18];
            mac_to_str(sta_mac, src_str);
            printf("{\"type\":\"%s\","
                   "\"src\":\"%s\","
                   "\"pm\":%d,"
                   "\"more_data\":%s,"
                   "\"rssi\":%d}\n",
                   fc.subtype == DATA_QOS_NULL ? "QOS_NULL" : "NULL_DATA",
                   src_str,
                   fc.pwr_mgmt ? 1 : 0,
                   fc.more_data ? "true" : "false",
                   rssi);
        }
    }

    /* PS-Poll control frame detection */
    if (fc.type == FRAME_TYPE_CTRL && fc.subtype == CTRL_PS_POLL) {
        s_stats.ps_poll_total++;
        if (len >= 16) {
            const uint8_t *sta_mac = &data[10]; /* Address 2 = TA */
            station_ps_state_t *sta = find_or_create_station(sta_mac);
            if (sta)
                sta->ps_poll_count++;

            char sta_str[18], bssid_str[18];
            mac_to_str(sta_mac, sta_str);
            mac_to_str(&data[4], bssid_str); /* Address 1 = BSSID */

            /* AID is in Duration/ID field for PS-Poll */
            uint16_t aid = read_le16(&data[2]) & 0x3FFF;

            printf("{\"type\":\"PS_POLL\","
                   "\"sta\":\"%s\","
                   "\"bssid\":\"%s\","
                   "\"aid\":%d,"
                   "\"rssi\":%d}\n",
                   sta_str, bssid_str, aid, rssi);
        }
    }

    /* Action frame → check for TWT */
    if (fc.type == FRAME_TYPE_MGMT && fc.subtype == MGMT_ACTION) {
        if (len > 25) {
            uint8_t category = data[24];
            if (category == ACTION_CATEGORY_S1G ||
                category == ACTION_CATEGORY_HE) {
                power_save_parse_twt(&data[24], len - 24, rssi);
            }
        }
    }
}

/**
 * Parse TIM IE from beacon.
 *
 * TIM IE body:
 *   [DTIM Count:1][DTIM Period:1][Bitmap Control:1][PVB:1-251]
 *
 * DTIM Count = 0 means this beacon IS the DTIM beacon.
 * Bitmap Control bit 0 = broadcast/multicast traffic buffered.
 * PVB (Partial Virtual Bitmap) indicates which AIDs have buffered data.
 */
void power_save_parse_tim(const uint8_t *ie_data, uint8_t ie_len,
                           const uint8_t *bssid)
{
    if (ie_len < 4)
        return;

    tim_info_t tim;
    tim.dtim_count = ie_data[TIM_DTIM_COUNT_OFFSET];
    tim.dtim_period = ie_data[TIM_DTIM_PERIOD_OFFSET];
    tim.bitmap_ctrl = ie_data[TIM_BITMAP_CTRL_OFFSET];
    tim.is_dtim = (tim.dtim_count == 0);

    /* Check if any STA has buffered data (non-zero PVB) */
    tim.has_buffered = false;
    for (int i = TIM_PVB_OFFSET; i < ie_len; i++) {
        if (ie_data[i] != 0) {
            tim.has_buffered = true;
            break;
        }
    }

    s_stats.tim_beacons++;
    if (tim.is_dtim) {
        s_stats.dtim_beacons++;
        s_dtim_period_sum += tim.dtim_period;
        s_dtim_period_count++;
        s_stats.avg_dtim_period = (float)s_dtim_period_sum /
                                   (float)s_dtim_period_count;
    }
    if (tim.has_buffered)
        s_stats.buffered_indicated++;

    char bssid_str[18];
    mac_to_str(bssid, bssid_str);

    printf("{\"type\":\"TIM\","
           "\"bssid\":\"%s\","
           "\"dtim_count\":%d,"
           "\"dtim_period\":%d,"
           "\"is_dtim\":%s,"
           "\"buffered\":%s,"
           "\"multicast_pending\":%s}\n",
           bssid_str,
           tim.dtim_count,
           tim.dtim_period,
           tim.is_dtim ? "true" : "false",
           tim.has_buffered ? "true" : "false",
           (tim.bitmap_ctrl & 0x01) ? "true" : "false");
}

/**
 * Parse TWT (Target Wake Time) action frame.
 *
 * TWT Setup action frame body (after Category + Action):
 *   [Dialog Token:1][TWT Element:variable]
 *
 * TWT Element:
 *   [Element ID:1][Length:1][Control:1][TWT Parameter Information:variable]
 *
 * TWT Parameter Information:
 *   [Request Type:2][Target Wake Time:8][TWT Wake Duration:1]
 *   [TWT Wake Interval Mantissa:2]
 *   [TWT Channel:1 (optional)]
 *
 * Request Type bits:
 *   B0-B2: TWT Setup Command (request/accept/reject...)
 *   B3:    Trigger (AP will send trigger frames)
 *   B4:    Implicit TWT
 *   B5:    Flow Type (announced vs unannounced)
 *   B6-B8: TWT Flow ID
 *   B9:    TWT Wake Interval Exponent (combined with Mantissa)
 *   B10:   TWT Protection
 */
void power_save_parse_twt(const uint8_t *data, int len, int8_t rssi)
{
    if (len < 3)
        return;

    uint8_t category = data[0];
    uint8_t action = data[1];

    (void)category;

    if (action == ACTION_TWT_SETUP) {
        s_stats.twt_setup_count++;

        if (len >= 15) {
            /* Dialog token at offset 2, TWT element starts at 3 */
            /* Skip Element ID + Length + Control = 3 bytes */
            int twt_offset = 2 + 1 + 3;

            if (twt_offset + 12 <= len) {
                uint16_t req_type = read_le16(&data[twt_offset]);

                twt_params_t twt;
                twt.setup_command = req_type & 0x07;
                twt.trigger_enabled = (req_type >> 3) & 0x01;
                twt.implicit = (req_type >> 4) & 0x01;
                twt.announced = !((req_type >> 5) & 0x01);
                twt.flow_id = (req_type >> 6) & 0x07;

                uint8_t wake_interval_exp = (req_type >> 9) & 0x1F;

                /* Target Wake Time (8 bytes) */
                twt.target_wake_time = 0;
                for (int i = 0; i < 8 && twt_offset + 2 + i < len; i++)
                    twt.target_wake_time |= ((uint64_t)data[twt_offset + 2 + i]) << (i * 8);

                /* Nominal Wake Duration (1 byte, in units of 256 us) */
                if (twt_offset + 10 < len)
                    twt.wake_duration_us = data[twt_offset + 10] * 256;

                /* Wake Interval Mantissa (2 bytes) */
                if (twt_offset + 12 <= len) {
                    uint16_t mantissa = read_le16(&data[twt_offset + 11]);
                    twt.wake_interval_us = (uint32_t)mantissa << wake_interval_exp;
                }

                const char *cmd_str;
                switch (twt.setup_command) {
                case TWT_SETUP_REQUEST:   cmd_str = "REQUEST"; break;
                case TWT_SETUP_ACCEPT:    cmd_str = "ACCEPT"; break;
                case TWT_SETUP_REJECT:    cmd_str = "REJECT"; break;
                case TWT_SETUP_SUGGEST:   cmd_str = "SUGGEST"; break;
                case TWT_SETUP_ALTERNATE: cmd_str = "ALTERNATE"; break;
                default:                  cmd_str = "UNKNOWN"; break;
                }

                printf("{\"type\":\"TWT_SETUP\","
                       "\"command\":\"%s\","
                       "\"flow_id\":%d,"
                       "\"implicit\":%s,"
                       "\"announced\":%s,"
                       "\"trigger\":%s,"
                       "\"wake_duration_us\":%lu,"
                       "\"wake_interval_us\":%lu,"
                       "\"rssi\":%d}\n",
                       cmd_str,
                       twt.flow_id,
                       twt.implicit ? "true" : "false",
                       twt.announced ? "true" : "false",
                       twt.trigger_enabled ? "true" : "false",
                       (unsigned long)twt.wake_duration_us,
                       (unsigned long)twt.wake_interval_us,
                       rssi);
            }
        }
    } else if (action == ACTION_TWT_TEARDOWN) {
        s_stats.twt_teardown_count++;
        printf("{\"type\":\"TWT_TEARDOWN\",\"rssi\":%d}\n", rssi);

    } else if (action == ACTION_TWT_INFORMATION) {
        s_stats.twt_info_count++;
        printf("{\"type\":\"TWT_INFO\",\"rssi\":%d}\n", rssi);
    }
}

void power_save_get_stats(power_save_stats_t *stats)
{
    if (stats)
        memcpy(stats, &s_stats, sizeof(s_stats));
}

void power_save_print_summary(void)
{
    printf("\n{\"type\":\"POWER_SAVE_SUMMARY\","
           "\"pm_set\":%lu,"
           "\"pm_clear\":%lu,"
           "\"ps_poll\":%lu,"
           "\"null_data\":%lu,"
           "\"tim_beacons\":%lu,"
           "\"dtim_beacons\":%lu,"
           "\"avg_dtim_period\":%.1f,"
           "\"buffered_indicated\":%lu,"
           "\"twt_setup\":%lu,"
           "\"twt_teardown\":%lu,"
           "\"stations_tracked\":%d}\n",
           (unsigned long)s_stats.pm_set_count,
           (unsigned long)s_stats.pm_clear_count,
           (unsigned long)s_stats.ps_poll_total,
           (unsigned long)s_stats.null_data_total,
           (unsigned long)s_stats.tim_beacons,
           (unsigned long)s_stats.dtim_beacons,
           s_stats.avg_dtim_period,
           (unsigned long)s_stats.buffered_indicated,
           (unsigned long)s_stats.twt_setup_count,
           (unsigned long)s_stats.twt_teardown_count,
           s_station_count);
}
