/**
 * @file wifi_sniffer.c
 * @brief ESP32 WiFi promiscuous mode sniffer implementation
 *
 * Sets up the ESP32 WiFi radio in monitor mode and registers a promiscuous
 * callback to capture raw 802.11 frames. Frames are parsed and logged.
 */

#include <string.h>
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_event.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "wifi_sniffer.h"
#include "frame_parser.h"
#include "channel_hopper.h"
#include "deauth_detector.h"
#include "ampdu_analyzer.h"
#include "power_save_analyzer.h"

static const char *TAG = "SNIFFER";

static sniffer_filter_t s_filter;
static sniffer_stats_t s_stats;
static bool s_running = false;

/**
 * Promiscuous mode RX callback — called from WiFi task context for every
 * captured frame. Must be fast: parse header, update stats, log, return.
 * Heavy processing should be deferred to a queue/task (future enhancement).
 */
static void IRAM_ATTR promisc_rx_cb(void *buf, wifi_promiscuous_pkt_type_t type)
{
    if (!s_running)
        return;

    const wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t *)buf;
    const wifi_pkt_rx_ctrl_t *rx_ctrl = &pkt->rx_ctrl;
    const uint8_t *payload = pkt->payload;
    int len = rx_ctrl->sig_len;

    /* RSSI filter */
    if (s_filter.min_rssi != 0 && rx_ctrl->rssi < s_filter.min_rssi) {
        s_stats.dropped_frames++;
        return;
    }

    s_stats.total_frames++;

    /* Extract frame control field (first 2 bytes of 802.11 header) */
    if (len < 2)
        return;

    ieee80211_frame_ctrl_t fc;
    parse_frame_control(payload, &fc);

    /* Feed every frame to power save analyzer (tracks PM bit transitions) */
    power_save_analyze_frame(payload, len, rx_ctrl->rssi);

    switch (fc.type) {
    case FRAME_TYPE_MGMT:
        if (!s_filter.capture_mgmt) return;
        s_stats.mgmt_frames++;
        handle_management_frame(payload, len, rx_ctrl->rssi, rx_ctrl->channel);
        break;

    case FRAME_TYPE_CTRL:
        if (!s_filter.capture_ctrl) return;
        s_stats.ctrl_frames++;
        handle_control_frame(payload, len, rx_ctrl->rssi);

        /* Feed BAR/BA to aggregation analyzer */
        if (fc.subtype == CTRL_BAR)
            ampdu_analyzer_process_bar(payload, len, rx_ctrl->rssi);
        else if (fc.subtype == CTRL_BA)
            ampdu_analyzer_process_ba(payload, len, rx_ctrl->rssi);
        break;

    case FRAME_TYPE_DATA:
        if (!s_filter.capture_data) return;
        s_stats.data_frames++;
        handle_data_frame(payload, len, rx_ctrl->rssi);

        /* Feed QoS data to aggregation analyzer */
        ampdu_analyzer_process_data(payload, len, rx_ctrl->rssi,
                                     rx_ctrl->ampdu_cnt > 0);
        break;

    default:
        break;
    }
}

esp_err_t sniffer_init(const sniffer_filter_t *filter)
{
    esp_err_t ret;

    if (filter)
        memcpy(&s_filter, filter, sizeof(sniffer_filter_t));

    memset(&s_stats, 0, sizeof(sniffer_stats_t));

    /* Initialize NVS — required by WiFi driver */
    ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* Initialize TCP/IP and event loop (required even for monitor mode) */
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    /* Initialize WiFi with default config */
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));

    /* Set to station mode (required before enabling promiscuous) */
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());

    /* Configure promiscuous mode filter */
    wifi_promiscuous_filter_t promisc_filter = {0};
    if (s_filter.capture_mgmt)
        promisc_filter.filter_mask |= WIFI_PROMIS_FILTER_MASK_MGMT;
    if (s_filter.capture_ctrl)
        promisc_filter.filter_mask |= WIFI_PROMIS_FILTER_MASK_CTRL;
    if (s_filter.capture_data)
        promisc_filter.filter_mask |= WIFI_PROMIS_FILTER_MASK_DATA;

    /* If no filter specified, capture everything */
    if (promisc_filter.filter_mask == 0)
        promisc_filter.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;

    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_filter(&promisc_filter));
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous_rx_cb(promisc_rx_cb));

    /* Initialize deauth detector */
    deauth_detector_init(DEAUTH_THRESHOLD, DEAUTH_WINDOW_SEC);

    ESP_LOGI(TAG, "Sniffer initialized (mgmt=%d ctrl=%d data=%d rssi_min=%d)",
             s_filter.capture_mgmt, s_filter.capture_ctrl,
             s_filter.capture_data, s_filter.min_rssi);

    return ESP_OK;
}

esp_err_t sniffer_start(void)
{
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(true));
    s_running = true;

    /* Start channel hopping task */
    channel_hopper_start(CHANNEL_HOP_INTERVAL_MS, SCAN_2GHZ_ONLY);

    ESP_LOGI(TAG, "Promiscuous capture started");
    return ESP_OK;
}

esp_err_t sniffer_stop(void)
{
    s_running = false;
    channel_hopper_stop();
    ESP_ERROR_CHECK(esp_wifi_set_promiscuous(false));

    ESP_LOGI(TAG, "Capture stopped. Total frames: %lu", (unsigned long)s_stats.total_frames);
    return ESP_OK;
}

void sniffer_get_stats(sniffer_stats_t *stats)
{
    if (stats)
        memcpy(stats, &s_stats, sizeof(sniffer_stats_t));
}

void sniffer_reset_stats(void)
{
    memset(&s_stats, 0, sizeof(sniffer_stats_t));
}
