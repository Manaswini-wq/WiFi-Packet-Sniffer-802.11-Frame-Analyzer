/**
 * @file frame_parser.h
 * @brief IEEE 802.11 frame parsing engine
 *
 * Defines the 802.11 MAC frame structures and provides functions to decode
 * management, control, and data frames from raw captured bytes.
 *
 * Reference: IEEE 802.11-2020, Section 9 (Frame Formats)
 */

#ifndef FRAME_PARSER_H
#define FRAME_PARSER_H

#include <stdint.h>
#include <stdbool.h>

/*
 * ============================================================================
 * IEEE 802.11 Frame Control Field (2 bytes)
 * ============================================================================
 *
 * Bit layout (little-endian as received over the air):
 *
 *  B0-B1: Protocol Version (always 0)
 *  B2-B3: Type (0=Mgmt, 1=Ctrl, 2=Data)
 *  B4-B7: Subtype
 *  B8:    To DS
 *  B9:    From DS
 *  B10:   More Fragments
 *  B11:   Retry
 *  B12:   Power Management
 *  B13:   More Data
 *  B14:   Protected Frame
 *  B15:   +HTC/Order
 */

/* Frame type definitions */
#define FRAME_TYPE_MGMT     0x00
#define FRAME_TYPE_CTRL     0x01
#define FRAME_TYPE_DATA     0x02

/* Management frame subtypes */
#define MGMT_ASSOC_REQ      0x00
#define MGMT_ASSOC_RESP     0x01
#define MGMT_REASSOC_REQ    0x02
#define MGMT_REASSOC_RESP   0x03
#define MGMT_PROBE_REQ      0x04
#define MGMT_PROBE_RESP     0x05
#define MGMT_BEACON         0x08
#define MGMT_DISASSOC       0x0A
#define MGMT_AUTH            0x0B
#define MGMT_DEAUTH         0x0C
#define MGMT_ACTION          0x0D

/* Control frame subtypes */
#define CTRL_BAR            0x08    /* Block Ack Request */
#define CTRL_BA             0x09    /* Block Ack */
#define CTRL_PS_POLL        0x0A
#define CTRL_RTS            0x0B
#define CTRL_CTS            0x0C
#define CTRL_ACK            0x0D
#define CTRL_CF_END         0x0E

/* Data frame subtypes */
#define DATA_DATA           0x00
#define DATA_NULL           0x04
#define DATA_QOS            0x08
#define DATA_QOS_NULL       0x0C

/* Information Element IDs (802.11 Tagged Parameters) */
#define IE_SSID             0
#define IE_SUPPORTED_RATES  1
#define IE_DS_PARAM_SET     3       /* Contains channel number */
#define IE_TIM              5
#define IE_COUNTRY          7
#define IE_RSN              48      /* Robust Security Network (WPA2) */
#define IE_EXT_RATES        50
#define IE_VENDOR_SPECIFIC  221
#define IE_HT_CAPABILITIES  45     /* 802.11n */
#define IE_HT_OPERATION     61
#define IE_VHT_CAPABILITIES 191    /* 802.11ac */
#define IE_VHT_OPERATION    192
#define IE_HE_CAPABILITIES  255    /* 802.11ax (Extension IE) */

/* Extension Element IDs (used with IE_ID=255, Extension ID follows) */
#define IE_EXT_ID           255
#define IE_EXT_HE_CAP       35     /* HE Capabilities */
#define IE_EXT_HE_OPER      36     /* HE Operation */
#define IE_EXT_EHT_CAP      108    /* EHT (802.11be / Wi-Fi 7) Capabilities */
#define IE_EXT_EHT_OPER     106    /* EHT Operation */
#define IE_EXT_MULTI_LINK   107    /* Multi-Link element (802.11be) */
#define IE_EXT_TID_TO_LINK  109    /* TID-to-Link Mapping (802.11be) */

/* WPA OUI for vendor-specific WPA IE */
#define WPA_OUI_TYPE        0x01
#define WPA_OUI             "\x00\x50\xf2"

/* Authentication algorithm numbers */
#define AUTH_ALGO_OPEN      0
#define AUTH_ALGO_SHARED    1
#define AUTH_ALGO_SAE       3       /* WPA3 */

/* Maximum sizes */
#define MAX_SSID_LEN        32
#define MAC_ADDR_LEN        6

/* Encryption types derived from parsing RSN/WPA IEs */
typedef enum {
    ENCRYPT_OPEN = 0,
    ENCRYPT_WEP,
    ENCRYPT_WPA,
    ENCRYPT_WPA2,
    ENCRYPT_WPA3,
    ENCRYPT_UNKNOWN
} encryption_type_t;

/* Parsed frame control field */
typedef struct {
    uint8_t protocol;       /* Protocol version (always 0) */
    uint8_t type;           /* 0=Mgmt, 1=Ctrl, 2=Data */
    uint8_t subtype;        /* Frame subtype */
    bool to_ds;             /* To Distribution System */
    bool from_ds;           /* From Distribution System */
    bool more_frag;         /* More Fragments */
    bool retry;             /* Retransmission */
    bool pwr_mgmt;          /* Power Management */
    bool more_data;         /* More Data */
    bool protected_frame;   /* Frame is encrypted */
    bool htc_order;         /* HTC/Order bit */
} ieee80211_frame_ctrl_t;

/* Parsed beacon/probe response information */
typedef struct {
    char ssid[MAX_SSID_LEN + 1];
    uint8_t bssid[MAC_ADDR_LEN];
    uint8_t channel;
    int8_t rssi;
    encryption_type_t encryption;
    uint16_t beacon_interval;   /* In TU (1 TU = 1024 us) */
    uint16_t capability_info;
    bool ht_capable;            /* 802.11n */
    bool vht_capable;           /* 802.11ac */
    bool he_capable;            /* 802.11ax / Wi-Fi 6 */
    bool eht_capable;           /* 802.11be / Wi-Fi 7 */
    bool multi_link;            /* Multi-Link capable (Wi-Fi 7) */

    /* Wi-Fi 6 (HE) details */
    uint8_t he_mcs_nss;         /* Max HE-MCS and NSS */

    /* Wi-Fi 7 (EHT) details */
    uint8_t eht_mcs_nss;        /* Max EHT-MCS and NSS */
    uint16_t eht_mac_cap;       /* EHT MAC Capabilities (first 2 bytes) */
    uint8_t eht_phy_cap;        /* EHT PHY Capabilities (first byte) */
    bool eht_320mhz;            /* 320 MHz channel support */

    /* TIM info for power-save analysis */
    uint8_t dtim_count;
    uint8_t dtim_period;
    bool    has_buffered_sta;
} beacon_info_t;

/* Parsed authentication frame */
typedef struct {
    uint8_t src[MAC_ADDR_LEN];
    uint8_t dst[MAC_ADDR_LEN];
    uint16_t auth_algorithm;    /* Open, Shared Key, SAE */
    uint16_t auth_seq;          /* Sequence number (1 or 2) */
    uint16_t status_code;       /* 0 = success */
} auth_info_t;

/* Parsed deauthentication frame */
typedef struct {
    uint8_t src[MAC_ADDR_LEN];
    uint8_t dst[MAC_ADDR_LEN];
    uint16_t reason_code;
    int8_t rssi;
} deauth_info_t;

/**
 * @brief Parse the Frame Control field from raw bytes
 * @param frame_data Pointer to start of 802.11 frame
 * @param fc Pointer to structure to fill
 */
void parse_frame_control(const uint8_t *frame_data, ieee80211_frame_ctrl_t *fc);

/**
 * @brief Handle a management frame — parse and log
 * @param data Raw frame bytes
 * @param len Frame length
 * @param rssi Received signal strength
 * @param channel Channel frame was captured on
 */
void handle_management_frame(const uint8_t *data, int len, int8_t rssi, uint8_t channel);

/**
 * @brief Handle a control frame — parse and log
 * @param data Raw frame bytes
 * @param len Frame length
 * @param rssi Received signal strength
 */
void handle_control_frame(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Handle a data frame — parse and log
 * @param data Raw frame bytes
 * @param len Frame length
 * @param rssi Received signal strength
 */
void handle_data_frame(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Format MAC address as string
 * @param mac 6-byte MAC address
 * @param buf Output buffer (at least 18 bytes)
 */
void mac_to_str(const uint8_t *mac, char *buf);

/**
 * @brief Get human-readable encryption type name
 * @param enc Encryption type enum
 * @return Static string
 */
const char *encryption_to_str(encryption_type_t enc);

#endif /* FRAME_PARSER_H */
