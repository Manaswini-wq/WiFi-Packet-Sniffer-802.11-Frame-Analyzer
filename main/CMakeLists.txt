idf_component_register(
    SRCS "main.c" "wifi_sniffer.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi esp_event nvs_flash frame_parser channel_hopper deauth_detector
             ampdu_analyzer power_save_analyzer
)
