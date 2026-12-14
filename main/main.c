/**
 * @file main.c
 * @brief WiFi Packet Sniffer - Application entry point
 *
 * Initializes the ESP32 WiFi radio in promiscuous mode and starts
 * real-time 802.11 frame capture, parsing, and logging.
 *
 * Output: JSON-formatted frame data over UART (115200 baud)
 */

#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "wifi_sniffer.h"
#include "ampdu_analyzer.h"
#include "power_save_analyzer.h"

static const char *TAG = "MAIN";

/**
 * Periodic stats reporting task.
 * Prints capture statistics every 30 seconds.
 */
static void stats_task(void *pvParameters)
{
    sniffer_stats_t stats;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(30000));

        sniffer_get_stats(&stats);
        printf("{\"type\":\"STATS\","
               "\"total\":%lu,"
               "\"mgmt\":%lu,"
               "\"ctrl\":%lu,"
               "\"data\":%lu,"
               "\"beacons\":%lu,"
               "\"probes\":%lu,"
               "\"deauths\":%lu,"
               "\"dropped\":%lu}\n",
               (unsigned long)stats.total_frames,
               (unsigned long)stats.mgmt_frames,
               (unsigned long)stats.ctrl_frames,
               (unsigned long)stats.data_frames,
               (unsigned long)stats.beacons,
               (unsigned long)stats.probe_requests,
               (unsigned long)stats.deauth_frames,
               (unsigned long)stats.dropped_frames);

        /* Print aggregation and power-save summaries every cycle */
        ampdu_analyzer_print_summary();
        power_save_print_summary();
    }
}

void app_main(void)
{
    ESP_LOGI(TAG, "=== WiFi Packet Sniffer & 802.11 Frame Analyzer ===");
    ESP_LOGI(TAG, "Starting capture on all channels...");

    /* Configure frame filter */
    sniffer_filter_t filter = {
        .capture_mgmt = true,       /* Beacons, probes, auth, deauth */
        .capture_ctrl = true,       /* ACK, RTS, CTS */
        .capture_data = true,       /* Data frames */
        .min_rssi = -90,            /* Ignore very weak signals */
    };

    /* Initialize analysis engines */
    ampdu_analyzer_init();
    power_save_init();

    /* Initialize and start sniffer */
    ESP_ERROR_CHECK(sniffer_init(&filter));
    ESP_ERROR_CHECK(sniffer_start());

    /* Launch statistics reporting task */
    xTaskCreate(stats_task, "stats_task", 4096, NULL, 2, NULL);

    ESP_LOGI(TAG, "Sniffer running. JSON output on UART.");
    ESP_LOGI(TAG, "Analyzers: AMPDU/AMSDU aggregation, Power Save, Wi-Fi 7 (EHT)");
}
