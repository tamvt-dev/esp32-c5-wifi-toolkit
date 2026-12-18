#pragma once
/*
 * C5 Coprocessor Protocol (UART)
 * S3: TX=GPIO5 (→C5 RX), RX=GPIO6 (←C5 TX), RST=GPIO7
 * Baudrate: 115200
 *
 * Frame: [STX=0xAA][LEN_H][LEN_L][CMD][PAYLOAD 0-255][CRC8]
 * LEN = 1(CMD) + payload_len
 * CRC8 covers bytes from LEN_H to end of PAYLOAD
 */

#include <stdint.h>

// ---- Frame constants ----
#define C5_STX         0xAA
#define C5_BAUD        115200
#define C5_MAX_PAYLOAD 255
#define C5_MAX_FRAME   (5 + C5_MAX_PAYLOAD)
#define C5_TIMEOUT_MS  2000

// ==================================================================
// COMMANDS  (S3 → C5)
// ==================================================================

// --- System ---
#define C5_CMD_PING              0x01  // no payload
#define C5_CMD_RESET             0x02  // no payload
#define C5_CMD_GET_STATUS        0x03  // no payload → C5_RSP_STATUS

// --- WiFi Station ---
#define C5_CMD_WIFI_SCAN         0x10  // [band: 0=2.4G 1=5G 2=both]
#define C5_CMD_WIFI_CONNECT      0x11  // [ssid_len][ssid][pass_len][pass][band]
#define C5_CMD_WIFI_DISCONNECT   0x12  // no payload
#define C5_CMD_WIFI_STATUS       0x13  // no payload → C5_RSP_WIFI_STATUS
#define C5_CMD_WIFI_GET_IP       0x14  // no payload → C5_RSP_WIFI_IP
#define C5_CMD_WIFI_SET_CHANNEL  0x15  // [channel]

// --- WiFi AP mode ---
#define C5_CMD_AP_START          0x20  // [ssid_len][ssid][pass_len][pass][channel][hidden]
#define C5_CMD_AP_STOP           0x21  // no payload
#define C5_CMD_AP_GET_CLIENTS    0x22  // no payload → C5_RSP_AP_CLIENTS

// --- Scan / Recon ---
#define C5_CMD_SCAN_HOSTS        0x30  // [ip_base 4B][mask] → async C5_RSP_SCAN_HOST
#define C5_CMD_CHANNEL_ANALYZER  0x31  // [band][duration_ms 2B] → C5_RSP_CHANNEL_INFO
#define C5_CMD_AP_INFO           0x32  // [bssid 6B] → C5_RSP_AP_INFO

// --- Attack / Offensive ---
#define C5_CMD_DEAUTH_START      0x40  // [bssid 6B][client 6B][reason][count]
#define C5_CMD_DEAUTH_STOP       0x41
#define C5_CMD_EVIL_PORTAL_START 0x42  // [ssid_len][ssid][html_len_h][html_len_l][html...]
#define C5_CMD_EVIL_PORTAL_STOP  0x43
#define C5_CMD_KARMA_START       0x44  // no payload (respond to any probe)
#define C5_CMD_KARMA_STOP        0x45
#define C5_CMD_JAM_DETECT_START  0x46  // [channel]
#define C5_CMD_JAM_DETECT_STOP   0x47
#define C5_CMD_NETCUT_START      0x48  // [target_ip 4B][gateway_ip 4B]
#define C5_CMD_NETCUT_STOP       0x49
#define C5_CMD_RESPONDER_START   0x4A  // [mode: 0=NBNS 1=MDNS 2=LLMNR]
#define C5_CMD_RESPONDER_STOP    0x4B
#define C5_CMD_SOCKS_START       0x4C  // [port_h][port_l]
#define C5_CMD_SOCKS_STOP        0x4D

// --- Beacon Flood ---
#define C5_CMD_BEACON_FLOOD_START 0x4E  // [channel][count_h][count_l][ssid_prefix_len][ssid_prefix...]
                                        // count=0 means infinite
#define C5_CMD_BEACON_FLOOD_STOP  0x4F

// --- Sniffer ---
#define C5_CMD_SNIFF_START       0x50  // [channel][filter: 0=all 1=mgmt 2=data 3=beacon]
#define C5_CMD_SNIFF_STOP        0x51
#define C5_CMD_SNIFF_SET_CHANNEL 0x52  // [channel]

// --- Packet inject ---
#define C5_CMD_PKT_INJECT        0x60  // [channel][len_h][len_l][raw 802.11 frame...]

// --- Deauth Flood (scan + deauth all APs on band, or selected list) ---
#define C5_CMD_DEAUTH_FLOOD_START 0x61
// payload mode=0: [0x00][band: 0=2.4G 1=5G 2=both]
// payload mode=1: [0x01][count][{bssid 6B, channel 1B} x count]  — no limit
#define C5_CMD_DEAUTH_FLOOD_STOP  0x62

// --- Handshake capture (WPA2 4-way) ---
#define C5_CMD_HANDSHAKE_START   0x63  // [bssid 6B][channel 1B][seconds 1B]
#define C5_CMD_HANDSHAKE_STOP    0x64

// --- PMKID Attack (active, no client needed) ---
#define C5_CMD_PMKID_ATTACK      0x6E  // [bssid 6B][channel 1B][ssid_len 1B][ssid...]
#define C5_CMD_PMKID_STOP        0x6F

// --- AP Fingerprint / Channel Scanner ---
#define C5_CMD_AP_FINGER         0x67  // [channel 1B][seconds 1B]
#define C5_CMD_CH_SCAN           0x68  // [seconds 1B]
#define C5_CMD_FP_STOP           0x69

// --- Probe Sniffer ---
#define C5_CMD_PROBE_SNIFF_START 0x6A  // [channel 1B] (0=current channel)
#define C5_CMD_PROBE_SNIFF_STOP  0x6B

// --- WPS Pixie Dust ---
#define C5_CMD_WPS_PIXIE_START   0x6C  // [bssid 6B][channel 1B]
#define C5_CMD_WPS_PIXIE_STOP    0x6D

// --- OTA (update C5 firmware) ---
#define C5_CMD_OTA_START         0x70  // [size 4B]
#define C5_CMD_OTA_DATA          0x71  // [chunk...]
#define C5_CMD_OTA_END           0x72  // [crc32 4B]

// ==================================================================
// RESPONSES  (C5 → S3)
// ==================================================================
#define C5_RSP_ACK               0x06  // generic OK
#define C5_RSP_NACK              0x07  // [err_code]
#define C5_RSP_STATUS            0x08  // [mode][connected][channel][rssi][ip 4B]

// WiFi
#define C5_RSP_SCAN_RESULT       0x18  // [count][{ssid_len ssid rssi channel band}...]
#define C5_RSP_WIFI_STATUS       0x19  // [connected][band][channel][rssi]
#define C5_RSP_WIFI_IP           0x1A  // [ip 4B][gw 4B][nm 4B]
#define C5_RSP_AP_CLIENTS        0x28  // [count][{mac 6B ip 4B}...]

// Recon
#define C5_RSP_SCAN_HOST         0x38  // async: [ip 4B][mac 6B][hostname_len][hostname]
#define C5_RSP_CHANNEL_INFO      0x39  // [channel][utilization][noise]
#define C5_RSP_AP_INFO           0x3A  // [bssid 6B][ssid_len][ssid][channel][rssi][enc]

// Attack events (async from C5)
#define C5_RSP_EVIL_CRED         0x48  // [user_len][user][pass_len][pass]
#define C5_RSP_JAM_ALERT         0x4C  // [channel][level]
#define C5_RSP_KARMA_ASSOC       0x4E  // [mac 6B][ssid_len][ssid]

// Sniffer (async)
#define C5_RSP_SNIFF_PKT         0x58  // [channel][rssi][len_h][len_l][raw frame...]

// Handshake capture (async, one per complete 4-way)
// [bssid 6B][client 6B][ssid_len 1B][ssid][anonce 32B][snonce 32B][mic 16B][eapol2_len][eapol2...]
#define C5_RSP_HANDSHAKE         0x65

// PMKID capture (async, from EAPOL msg1 — no client needed)
// [bssid 6B][client 6B][pmkid 16B][ssid_len 1B][ssid...]
#define C5_RSP_PMKID             0x66

// AP Fingerprint record (async, one per new AP seen)
// [bssid 6B][ch 1B][rssi 1B][flags 1B][ssid_len 1B][ssid][he_mcs 1B][he_ss 1B][he_chw_h 1B][he_chw_l 1B]
// flags: b0=WPA2 b1=WPA3 b2=WPS b3=HT b4=VHT b5=HE b6=TWT
#define C5_RSP_AP_FINGER         0x67

// Probe Request capture (async)
// [mac 6B][rssi 1B (signed)][ch 1B][ssid_len 1B][ssid...]
// ssid_len=0 means wildcard probe (scanning for any SSID)
#define C5_RSP_PROBE_REQ         0x68

// WPS Pixie Dust data (sent when M3 captured)
// [ap_mac 6B][e_hash1 32B][e_hash2 32B][auth_key 32B][e_nonce 16B][r_nonce 16B]
#define C5_RSP_WPS_PIXIE         0x69

// ==================================================================
// Error codes
// ==================================================================
#define C5_ERR_UNKNOWN_CMD       0x01
#define C5_ERR_INVALID_FRAME     0x02
#define C5_ERR_BUSY              0x03
#define C5_ERR_CRC               0x04
#define C5_ERR_WIFI_FAIL         0x10
#define C5_ERR_NO_AP             0x11
#define C5_ERR_AUTH_FAIL         0x12
#define C5_ERR_RF_FAIL           0x20
#define C5_ERR_OTA_FAIL          0x30
#define C5_ERR_INJECT_FAIL       0x40

// ==================================================================
// CRC8 (poly 0x07, init 0x00)
// ==================================================================
static inline uint8_t c5_crc8(const uint8_t *data, uint16_t len) {
    uint8_t crc = 0;
    for (uint16_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (uint8_t b = 0; b < 8; b++)
            crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 0x07) : (uint8_t)(crc << 1);
    }
    return crc;
}

// ==================================================================
// Frame builder — returns total bytes written to buf
// ==================================================================
static inline uint16_t c5_build_frame(uint8_t *buf, uint8_t cmd,
                                       const uint8_t *payload, uint16_t plen) {
    uint16_t len = 1 + plen;
    buf[0] = C5_STX;
    buf[1] = (len >> 8) & 0xFF;
    buf[2] =  len       & 0xFF;
    buf[3] = cmd;
    for (uint16_t i = 0; i < plen; i++) buf[4 + i] = payload[i];
    buf[4 + plen] = c5_crc8(buf + 1, 2 + 1 + plen);
    return 5 + plen;
}
