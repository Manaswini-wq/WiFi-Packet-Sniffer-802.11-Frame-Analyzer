/**
 * @file channel_hopper.h
 * @brief WiFi channel hopping controller
 *
 * Rotates the WiFi radio across 2.4 GHz and 5 GHz channels to capture
 * frames from all available networks. Runs as a FreeRTOS task.
 */

#ifndef CHANNEL_HOPPER_H
#define CHANNEL_HOPPER_H

#include <stdint.h>
#include <stdbool.h>
#include "esp_err.h"

/**
 * @brief Start channel hopping task
 * @param interval_ms Dwell time per channel in milliseconds
 * @param only_2ghz If true, only hop across 2.4 GHz channels (1-13)
 * @return ESP_OK on success
 */
esp_err_t channel_hopper_start(uint32_t interval_ms, bool only_2ghz);

/**
 * @brief Stop channel hopping task
 */
void channel_hopper_stop(void);

/**
 * @brief Get the current channel
 * @return Current channel number
 */
uint8_t channel_hopper_get_current(void);

/**
 * @brief Lock on a specific channel (stop hopping)
 * @param channel Channel to lock on (0 to resume hopping)
 */
void channel_hopper_lock(uint8_t channel);

#endif /* CHANNEL_HOPPER_H */
