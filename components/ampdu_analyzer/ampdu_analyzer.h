/**
 * @file ampdu_analyzer.h
 * @brief A-MPDU and A-MSDU aggregation frame analyzer
 *
 * Decodes and tracks 802.11n/ac/ax frame aggregation:
 *
 * A-MPDU (Aggregate MAC Protocol Data Unit):
 *   Multiple MPDUs concatenated into a single PPDU for transmission.
 *   Each sub-frame has a 4-byte MPDU delimiter:
 *     [Reserved:4][MPDU Length:12][CRC:8][Delimiter Signature:8]
 *   Block Ack (BA) confirms/NACKs individual MPDUs via bitmap.
 *
 * A-MSDU (Aggregate MAC Service Data Unit):
 *   Multiple MSDUs packed inside a single MPDU payload.
 *   Each sub-frame has an A-MSDU subframe header:
 *     [DA:6][SA:6][Length:2][MSDU data][Padding to 4-byte boundary]
 *
 * Block Ack Mechanism:
 *   BAR (Block Ack Request): sender requests receiver to send BA
 *   BA (Block Ack):  receiver reports per-MPDU delivery status via bitmap
 *
 * Reference: IEEE 802.11-2020 Section 9.7 (A-MPDU), 9.3.2.2 (A-MSDU)
 */

#ifndef AMPDU_ANALYZER_H
#define AMPDU_ANALYZER_H

#include <stdint.h>
#include <stdbool.h>

/* A-MPDU delimiter (4 bytes preceding each sub-frame in an A-MPDU) */
#define AMPDU_DELIMITER_SIZE        4
#define AMPDU_DELIMITER_SIGNATURE   0x4E    /* Fixed pattern byte */
#define AMPDU_EOF_DELIMITER         0       /* Zero-length = padding delimiter */

/* Maximum subframes per A-MPDU (varies by standard) */
#define AMPDU_MAX_SUBFRAMES_HT     64      /* 802.11n */
#define AMPDU_MAX_SUBFRAMES_VHT    256     /* 802.11ac */
#define AMPDU_MAX_SUBFRAMES_HE     1024    /* 802.11ax */

/* A-MSDU subframe header size: DA(6) + SA(6) + Length(2) = 14 bytes */
#define AMSDU_SUBFRAME_HDR_SIZE     14

/* Block Ack bitmap sizes */
#define BA_BITMAP_SIZE_BASIC        8       /* 64 bits = 64 MPDUs */
#define BA_BITMAP_SIZE_COMPRESSED   8
#define BA_BITMAP_SIZE_MULTI_TID    8

/* Block Ack control field bits */
#define BA_CTRL_ACK_POLICY          0x01
#define BA_CTRL_MULTI_TID           0x02
#define BA_CTRL_COMPRESSED          0x04
#define BA_CTRL_GCR                 0x08
#define BA_CTRL_TID_MASK            0xF000
#define BA_CTRL_TID_SHIFT           12

/* Per-TID aggregation statistics */
typedef struct {
    uint8_t  tid;                    /* Traffic Identifier (0-7) */
    uint32_t ampdu_count;            /* Number of A-MPDUs seen */
    uint32_t total_subframes;        /* Total MPDUs across all A-MPDUs */
    uint32_t max_subframes;          /* Largest A-MPDU seen (subframe count) */
    float    avg_subframes;          /* Average subframes per A-MPDU */
    uint32_t amsdu_count;            /* A-MSDUs detected (via AMSDU Present bit) */
    uint32_t ba_received;            /* Block Acks received */
    uint32_t ba_acked_mpdus;         /* Total MPDUs ACKed via BA */
    uint32_t ba_nacked_mpdus;        /* Total MPDUs not ACKed (retransmit needed) */
    uint32_t bar_sent;               /* Block Ack Requests seen */
    uint16_t last_ssn;               /* Last starting sequence number */
} tid_aggregation_stats_t;

/* Overall aggregation statistics */
typedef struct {
    tid_aggregation_stats_t tid_stats[8]; /* One per TID (0-7) */
    uint32_t total_ampdus;
    uint32_t total_amsdus;
    uint32_t total_block_acks;
    uint32_t total_bar;
    uint32_t ack_success_count;      /* MPDUs successfully ACKed */
    uint32_t ack_fail_count;         /* MPDUs requiring retransmission */
    float    aggregate_efficiency;   /* acked / (acked + nacked) */
} aggregation_stats_t;

/* Parsed Block Ack Request (BAR) frame */
typedef struct {
    uint8_t  ra[6];                  /* Receiver Address */
    uint8_t  ta[6];                  /* Transmitter Address */
    uint8_t  tid;                    /* Traffic Identifier */
    uint16_t ssn;                    /* Starting Sequence Number */
    bool     multi_tid;
    bool     compressed;
} bar_info_t;

/* Parsed Block Ack (BA) frame */
typedef struct {
    uint8_t  ra[6];
    uint8_t  ta[6];
    uint8_t  tid;
    uint16_t ssn;                    /* Starting Sequence Number */
    uint8_t  bitmap[BA_BITMAP_SIZE_BASIC]; /* Per-MPDU ACK bitmap */
    uint8_t  bitmap_len;
    bool     compressed;
    uint16_t acked_count;            /* Number of set bits in bitmap */
    uint16_t total_count;            /* Total MPDUs covered by bitmap */
} ba_info_t;

/**
 * @brief Initialize aggregation analyzer
 */
void ampdu_analyzer_init(void);

/**
 * @brief Analyze a data frame for A-MPDU/A-MSDU aggregation indicators
 *
 * Checks QoS header for A-MSDU Present subfield and tracks aggregation.
 * Called from handle_data_frame() for every QoS data frame.
 *
 * @param data Raw frame bytes
 * @param len  Frame length
 * @param rssi Signal strength
 * @param is_ampdu True if ESP32 rx_ctrl indicates this is part of an A-MPDU
 */
void ampdu_analyzer_process_data(const uint8_t *data, int len,
                                  int8_t rssi, bool is_ampdu);

/**
 * @brief Parse and log a Block Ack Request (BAR) control frame
 *
 * BAR format (after Frame Control + Duration):
 *   [RA:6][TA:6][BAR Control:2][BAR Information:variable]
 *
 * BAR Control field:
 *   B0:    BAR Ack Policy
 *   B1:    Multi-TID
 *   B2:    Compressed Bitmap
 *   B12-15: TID
 *
 * BAR Information (Compressed):
 *   [SSN:2] where bits 4-15 = sequence number, bits 0-3 = fragment
 *
 * @param data Raw frame bytes
 * @param len  Frame length
 * @param rssi Signal strength
 */
void ampdu_analyzer_process_bar(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Parse and log a Block Ack (BA) control frame
 *
 * BA format (after Frame Control + Duration):
 *   [RA:6][TA:6][BA Control:2][BA Information:variable]
 *
 * BA Information (Compressed):
 *   [SSN:2][Bitmap:8]
 *   Each bit in the bitmap corresponds to one MPDU:
 *     bit=1 means ACKed, bit=0 means not received (needs retransmit)
 *
 * @param data Raw frame bytes
 * @param len  Frame length
 * @param rssi Signal strength
 */
void ampdu_analyzer_process_ba(const uint8_t *data, int len, int8_t rssi);

/**
 * @brief Get current aggregation statistics
 * @param stats Pointer to stats struct to fill
 */
void ampdu_analyzer_get_stats(aggregation_stats_t *stats);

/**
 * @brief Print aggregation statistics summary
 */
void ampdu_analyzer_print_summary(void);

#endif /* AMPDU_ANALYZER_H */
