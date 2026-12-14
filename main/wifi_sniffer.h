/**
 * @file wifi_sniffer.h
 * @brief WiFi promiscuous mode sniffer configuration and interface
 *
 * Configures the ESP32 WiFi radio in promiscuous (monitor) mode to capture
 * raw 802.11 frames. Provides callback registration and filter configuration.
 */

#ifndef WIFI_SNIFFER_H
#define WIFI_SNIFFER_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_wifi_types.h"

/* Channel hopping configuration */
#define CHANNEL_HOP_INTERVAL_MS     500     /* Dwell time per channel in ms */
#define SCAN_2GHZ_ONLY              false   /* Set true to skip 5 GHz channels */

/* Deauth detection configuration */
#define DEAUTH_THRESHOLD            10      /* Deauth frames per window to trigger alert */
#define DEAUTH_WINDOW_SEC           5       /* Detection window in seconds */

/* Logging configuration */
#define SNIFFER_LOG_JSON            true    /* Output in JSON format over UART */
#define SNIFFER_LOG_HEX_DUMP       false   /* Hex dump raw frame bytes */

/* Frame filter - which frame types to process */
typedef struct {
    bool capture_mgmt;      /* Management frames (beacons, probes, auth, etc.) */
    bool capture_ctrl;      /* Control frames (ACK, RTS, CTS) */
    bool capture_data;      /* Data frames */
    int8_t min_rssi;        /* Minimum RSSI to process frame (dBm), 0 = no filter */
} sniffer_filter_t;

/* Statistics counters */
typedef struct {
    uint32_t total_frames;
    uint32_t mgmt_frames;
    uint32_t ctrl_frames;
    uint32_t data_frames;
    uint32_t beacons;
    uint32_t probe_requests;
    uint32_t probe_responses;
    uint32_t deauth_frames;
    uint32_t auth_frames;
    uint32_t assoc_frames;
    uint32_t block_ack_frames;
    uint32_t bar_frames;
    uint32_t ps_poll_frames;
    uint32_t null_data_frames;
    uint32_t dropped_frames;    /* Frames dropped due to filter/queue full */
} sniffer_stats_t;

/**
 * @brief Initialize WiFi in promiscuous mode
 * @param filter Frame type filter configuration
 * @return ESP_OK on success
 */
esp_err_t sniffer_init(const sniffer_filter_t *filter);

/**
 * @brief Start capturing frames
 * @return ESP_OK on success
 */
esp_err_t sniffer_start(void);

/**
 * @brief Stop capturing frames
 * @return ESP_OK on success
 */
esp_err_t sniffer_stop(void);

/**
 * @brief Get current capture statistics
 * @param stats Pointer to stats struct to fill
 */
void sniffer_get_stats(sniffer_stats_t *stats);

/**
 * @brief Reset capture statistics counters
 */
void sniffer_reset_stats(void);

#endif /* WIFI_SNIFFER_H */
