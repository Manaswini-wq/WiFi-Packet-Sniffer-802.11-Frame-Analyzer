/**
 * @file power_save_analyzer.h
 * @brief 802.11 Power Save mechanism analyzer
 *
 * Analyzes power management behavior from captured frames:
 *
 * Legacy Power Save (PSM):
 *   - PM bit in Frame Control: STA signals doze/awake transitions
 *   - TIM/DTIM in beacons: AP signals buffered frames for sleeping STAs
 *   - PS-Poll: STA requests buffered frame from AP
 *   - Null Data with PM=1: STA tells AP it is going to sleep
 *   - Null Data with PM=0: STA tells AP it is waking up
 *
 * WMM/UAPSD (Unscheduled Automatic Power Save Delivery):
 *   - QoS Null with EOSP: triggers delivery of buffered frames
 *   - More Data bit: AP has additional buffered frames
 *
 * 802.11ax Target Wake Time (TWT):
 *   - TWT Setup action frame: negotiates wake schedule
 *   - TWT Teardown: terminates TWT agreement
 *   - TWT Information: announces upcoming TWT service period
 *   - Parsed from Action frames (Category=S1G/HE, Action=TWT Setup/Teardown)
 *
 * Reference: IEEE 802.11-2020 Sections 11.2 (PSM), 26.8 (TWT)
 */

#ifndef POWER_SAVE_ANALYZER_H
#define POWER_SAVE_ANALYZER_H

#include <stdint.h>
#include <stdbool.h>

/* TIM IE fields */
#define IE_TIM_ID               5
#define TIM_DTIM_COUNT_OFFSET   0   /* DTIM Count (1 byte) */
#define TIM_DTIM_PERIOD_OFFSET  1   /* DTIM Period (1 byte) */
#define TIM_BITMAP_CTRL_OFFSET  2   /* Bitmap Control (1 byte) */
#define TIM_PVB_OFFSET          3   /* Partial Virtual Bitmap */

/* Action frame categories for TWT */
#define ACTION_CATEGORY_S1G         22
#define ACTION_CATEGORY_HE          30  /* Protected HE */
#define ACTION_TWT_SETUP            6
#define ACTION_TWT_TEARDOWN         7
#define ACTION_TWT_INFORMATION      11

/* TWT Setup Command field values */
#define TWT_SETUP_REQUEST           0
#define TWT_SETUP_SUGGEST           1
#define TWT_SETUP_DEMAND            2
#define TWT_SETUP_ACCEPT            4
#define TWT_SETUP_ALTERNATE         5
#define TWT_SETUP_REJECT            7

/* Per-station power save tracking */
typedef struct {
    uint8_t  mac[6];
    bool     is_dozing;             /* Current PM state */
    uint32_t doze_count;            /* Times entered doze */
    uint32_t wake_count;            /* Times exited doze */
    uint32_t ps_poll_count;         /* PS-Poll frames sent */
    uint32_t null_pm1_count;        /* Null frames with PM=1 (sleep) */
    uint32_t null_pm0_count;        /* Null frames with PM=0 (wake) */
    uint32_t buffered_frames_recv;  /* Frames received after PS-Poll */
    uint64_t last_doze_time_us;     /* Timestamp of last doze entry */
    uint64_t total_doze_us;         /* Total time spent dozing */
} station_ps_state_t;

/* TIM information from beacon */
typedef struct {
    uint8_t  dtim_count;            /* Beacons until next DTIM */
    uint8_t  dtim_period;           /* DTIM interval in beacons */
    uint8_t  bitmap_ctrl;           /* Bit 0 = broadcast/multicast pending */
    bool     has_buffered;          /* Any STAs have buffered frames */
    uint16_t aid_bitmap;            /* Which AIDs have data (simplified) */
    bool     is_dtim;               /* This beacon is a DTIM beacon */
} tim_info_t;

/* TWT negotiation parameters */
typedef struct {
    uint8_t  peer_mac[6];
    uint8_t  setup_command;         /* Request/Accept/Reject */
    uint8_t  flow_id;               /* TWT flow identifier (0-7) */
    bool     implicit;              /* Implicit TWT (auto-renegotiate) */
    bool     announced;             /* Announced vs unannounced TWT */
    bool     trigger_enabled;       /* AP will send trigger frames */
    uint64_t target_wake_time;      /* When STA should wake (us) */
    uint32_t wake_duration_us;      /* How long to stay awake */
    uint32_t wake_interval_us;      /* Interval between wake periods */
} twt_params_t;

/* Overall power save statistics */
typedef struct {
    uint32_t pm_set_count;          /* Frames with PM bit = 1 */
    uint32_t pm_clear_count;        /* Frames with PM bit = 0 */
    uint32_t ps_poll_total;         /* Total PS-Poll frames */
    uint32_t null_data_total;       /* Total Null Data frames */
    uint32_t tim_beacons;           /* Beacons with TIM parsed */
    uint32_t dtim_beacons;          /* DTIM beacons seen */
    uint32_t buffered_indicated;    /* Times TIM indicated buffered data */
    uint32_t twt_setup_count;       /* TWT Setup frames */
    uint32_t twt_teardown_count;    /* TWT Teardown frames */
    uint32_t twt_info_count;        /* TWT Information frames */
    uint32_t uapsd_trigger_count;   /* UAPSD triggers detected */
    float    avg_dtim_period;       /* Average DTIM period observed */
} power_save_stats_t;

/**
 * @brief Initialize power save analyzer
 */
void power_save_init(void);

/**
 * @brief Analyze PM bit and power-save indicators in any frame
 * @param data Raw frame bytes
 * @param len  Frame length
 * @param rssi Signal strength
 */
void power_save_analyze_frame(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Parse TIM IE from beacon frame
 * @param ie_data TIM IE data (after ID and length bytes)
 * @param ie_len  Length of TIM IE data
 * @param bssid   BSSID of the beacon source
 */
void power_save_parse_tim(const uint8_t *ie_data, uint8_t ie_len,
                           const uint8_t *bssid);

/**
 * @brief Parse TWT action frame
 * @param data Raw action frame body (after MAC header)
 * @param len  Frame body length
 * @param rssi Signal strength
 */
void power_save_parse_twt(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Get current power save statistics
 * @param stats Pointer to stats struct to fill
 */
void power_save_get_stats(power_save_stats_t *stats);

/**
 * @brief Print power save analysis summary
 */
void power_save_print_summary(void);

#endif /* POWER_SAVE_ANALYZER_H */
