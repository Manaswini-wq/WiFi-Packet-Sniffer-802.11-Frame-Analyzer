/**
 * @file channel_hopper.c
 * @brief WiFi channel hopping controller implementation
 *
 * Runs a FreeRTOS task that cycles through WiFi channels at a configurable
 * interval. Supports both 2.4 GHz (channels 1-13) and 5 GHz (UNII bands).
 */

#include "channel_hopper.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "CH_HOP";

/* 2.4 GHz channels (1-13, channel 14 is Japan-only) */
static const uint8_t channels_2ghz[] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13
};

/*
 * 5 GHz channels (UNII-1, UNII-2, UNII-2 Extended, UNII-3)
 * Note: DFS channels (52-144) may not be available in all regions.
 * ESP32 supports a subset of these depending on the configured country.
 */
static const uint8_t channels_5ghz[] = {
    36, 40, 44, 48,         /* UNII-1 */
    52, 56, 60, 64,         /* UNII-2 (DFS) */
    100, 104, 108, 112,     /* UNII-2 Extended (DFS) */
    116, 120, 124, 128,
    132, 136, 140, 144,
    149, 153, 157, 161, 165 /* UNII-3 */
};

#define NUM_2GHZ    (sizeof(channels_2ghz) / sizeof(channels_2ghz[0]))
#define NUM_5GHZ    (sizeof(channels_5ghz) / sizeof(channels_5ghz[0]))

static TaskHandle_t s_task_handle = NULL;
static uint32_t s_interval_ms = 500;
static bool s_only_2ghz = false;
static uint8_t s_current_channel = 1;
static uint8_t s_locked_channel = 0;   /* 0 = hopping enabled */
static volatile bool s_running = false;

/**
 * Channel hopping task.
 * Cycles through the channel list, switching the radio on each iteration.
 */
static void channel_hop_task(void *pvParameters)
{
    uint8_t ch_idx_2g = 0;
    uint8_t ch_idx_5g = 0;
    bool on_5ghz = false;

    ESP_LOGI(TAG, "Channel hopping started (interval=%lums, 2.4GHz_only=%d)",
             (unsigned long)s_interval_ms, s_only_2ghz);

    while (s_running) {
        vTaskDelay(pdMS_TO_TICKS(s_interval_ms));

        if (!s_running)
            break;

        /* If locked to a channel, don't hop */
        if (s_locked_channel != 0) {
            if (s_current_channel != s_locked_channel) {
                esp_wifi_set_channel(s_locked_channel, WIFI_SECOND_CHAN_NONE);
                s_current_channel = s_locked_channel;
            }
            continue;
        }

        uint8_t next_channel;

        if (s_only_2ghz || !on_5ghz) {
            /* Hop to next 2.4 GHz channel */
            next_channel = channels_2ghz[ch_idx_2g];
            ch_idx_2g = (ch_idx_2g + 1) % NUM_2GHZ;

            /* After cycling all 2.4 GHz channels, switch to 5 GHz */
            if (!s_only_2ghz && ch_idx_2g == 0)
                on_5ghz = true;
        } else {
            /* Hop to next 5 GHz channel */
            next_channel = channels_5ghz[ch_idx_5g];
            ch_idx_5g = (ch_idx_5g + 1) % NUM_5GHZ;

            /* After cycling all 5 GHz channels, switch back to 2.4 GHz */
            if (ch_idx_5g == 0)
                on_5ghz = false;
        }

        esp_err_t err = esp_wifi_set_channel(next_channel, WIFI_SECOND_CHAN_NONE);
        if (err == ESP_OK) {
            s_current_channel = next_channel;
        } else {
            /* Some channels may fail (DFS, region restrictions) — skip */
            ESP_LOGD(TAG, "Failed to set channel %d: %s", next_channel, esp_err_to_name(err));
        }
    }

    ESP_LOGI(TAG, "Channel hopping stopped");
    vTaskDelete(NULL);
}

esp_err_t channel_hopper_start(uint32_t interval_ms, bool only_2ghz)
{
    if (s_running)
        return ESP_ERR_INVALID_STATE;

    s_interval_ms = interval_ms;
    s_only_2ghz = only_2ghz;
    s_running = true;
    s_locked_channel = 0;

    BaseType_t ret = xTaskCreate(channel_hop_task, "ch_hop", 2048, NULL, 3, &s_task_handle);
    if (ret != pdPASS) {
        s_running = false;
        return ESP_FAIL;
    }

    return ESP_OK;
}

void channel_hopper_stop(void)
{
    s_running = false;
    /* Task will self-delete after detecting s_running = false */
    s_task_handle = NULL;
}

uint8_t channel_hopper_get_current(void)
{
    return s_current_channel;
}

void channel_hopper_lock(uint8_t channel)
{
    s_locked_channel = channel;
    if (channel != 0)
        ESP_LOGI(TAG, "Locked to channel %d", channel);
    else
        ESP_LOGI(TAG, "Channel hopping resumed");
}
