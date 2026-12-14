/**
 * @file deauth_detector.c
 * @brief Deauthentication flood attack detector implementation
 *
 * Tracks deauth frames per source MAC using a simple sliding window counter.
 * When a source sends more deauths than the threshold within the window,
 * an alert is printed to serial output.
 *
 * Data structure: Fixed-size array of tracked sources (no dynamic allocation).
 * This is intentional for embedded firmware — deterministic memory usage.
 */

#include <stdio.h>
#include <string.h>
#include "deauth_detector.h"
#include "esp_log.h"
#include "esp_timer.h"

static const char *TAG = "DEAUTH_DET";

/* Tracked source entry */
typedef struct {
    uint8_t mac[MAC_ADDR_LEN_DET];
    uint32_t count;             /* Deauth count in current window */
    int64_t window_start_us;    /* Window start timestamp (microseconds) */
    bool active;                /* Slot in use */
    bool alerted;               /* Alert already fired for this window */
} deauth_source_t;

static deauth_source_t s_sources[DEAUTH_TRACK_MAX];
static uint32_t s_threshold = 10;
static int64_t s_window_us = 5000000;  /* 5 seconds in microseconds */

static void mac_to_string(const uint8_t *mac, char *buf)
{
    sprintf(buf, "%02X:%02X:%02X:%02X:%02X:%02X",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void deauth_detector_init(uint32_t threshold, uint32_t window_sec)
{
    s_threshold = threshold;
    s_window_us = (int64_t)window_sec * 1000000;
    memset(s_sources, 0, sizeof(s_sources));

    ESP_LOGI(TAG, "Deauth detector initialized (threshold=%lu, window=%lus)",
             (unsigned long)threshold, (unsigned long)window_sec);
}

void deauth_detector_feed(const uint8_t *src_mac)
{
    int64_t now = esp_timer_get_time();
    int free_slot = -1;
    int oldest_slot = 0;
    int64_t oldest_time = INT64_MAX;

    /* Search for existing entry or find a free/oldest slot */
    for (int i = 0; i < DEAUTH_TRACK_MAX; i++) {
        if (!s_sources[i].active) {
            if (free_slot < 0)
                free_slot = i;
            continue;
        }

        /* Check if window expired — reset the slot */
        if ((now - s_sources[i].window_start_us) > s_window_us) {
            s_sources[i].count = 0;
            s_sources[i].alerted = false;
            s_sources[i].window_start_us = now;
        }

        /* Track oldest for eviction */
        if (s_sources[i].window_start_us < oldest_time) {
            oldest_time = s_sources[i].window_start_us;
            oldest_slot = i;
        }

        /* Found matching source */
        if (memcmp(s_sources[i].mac, src_mac, MAC_ADDR_LEN_DET) == 0) {
            s_sources[i].count++;

            /* Check threshold */
            if (s_sources[i].count >= s_threshold && !s_sources[i].alerted) {
                s_sources[i].alerted = true;

                char mac_str[18];
                mac_to_string(src_mac, mac_str);

                printf("{\"type\":\"ALERT\","
                       "\"event\":\"DEAUTH_FLOOD\","
                       "\"src\":\"%s\","
                       "\"count\":%lu,"
                       "\"window_sec\":%lld}\n",
                       mac_str,
                       (unsigned long)s_sources[i].count,
                       (long long)(s_window_us / 1000000));

                ESP_LOGW(TAG, "DEAUTH FLOOD DETECTED from %s (%lu frames in %llds)",
                         mac_str, (unsigned long)s_sources[i].count,
                         (long long)(s_window_us / 1000000));
            }
            return;
        }
    }

    /* New source — allocate a slot */
    int slot = (free_slot >= 0) ? free_slot : oldest_slot;

    memcpy(s_sources[slot].mac, src_mac, MAC_ADDR_LEN_DET);
    s_sources[slot].count = 1;
    s_sources[slot].window_start_us = now;
    s_sources[slot].active = true;
    s_sources[slot].alerted = false;
}

void deauth_detector_reset(void)
{
    memset(s_sources, 0, sizeof(s_sources));
}
