/**
 * @file deauth_detector.h
 * @brief Deauthentication flood attack detector
 *
 * Monitors incoming deauthentication frames and alerts when the rate
 * from a single source exceeds a configurable threshold within a
 * sliding time window — indicating a potential deauth flooding attack.
 */

#ifndef DEAUTH_DETECTOR_H
#define DEAUTH_DETECTOR_H

#include <stdint.h>

#define DEAUTH_TRACK_MAX    16  /* Max unique sources to track simultaneously */
#define MAC_ADDR_LEN_DET    6

/**
 * @brief Initialize the deauth detector
 * @param threshold Number of deauths per window to trigger alert
 * @param window_sec Detection window in seconds
 */
void deauth_detector_init(uint32_t threshold, uint32_t window_sec);

/**
 * @brief Feed a deauth frame to the detector
 * @param src_mac Source MAC address of the deauth frame
 */
void deauth_detector_feed(const uint8_t *src_mac);

/**
 * @brief Reset all tracked sources
 */
void deauth_detector_reset(void);

#endif /* DEAUTH_DETECTOR_H */
