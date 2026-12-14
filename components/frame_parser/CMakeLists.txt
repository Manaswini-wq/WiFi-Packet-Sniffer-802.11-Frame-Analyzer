idf_component_register(
    SRCS "frame_parser.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi deauth_detector
)
