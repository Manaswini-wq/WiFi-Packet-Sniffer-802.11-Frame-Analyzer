cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}/components/frame_parser
    ${CMAKE_CURRENT_SOURCE_DIR}/components/channel_hopper
    ${CMAKE_CURRENT_SOURCE_DIR}/components/deauth_detector
)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(wifi_packet_sniffer)
