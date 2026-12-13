#include "ble_terminal.h"

#include <stdarg.h>
#include <BLEDevice.h>
#include <BLEServer.h>
#include <BLEUtils.h>
#include <BLE2902.h>

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>

// Nordic UART Service UUIDs
#define BLE_SERVICE_UUID  "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_RX_CHAR_UUID  "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"
#define BLE_TX_CHAR_UUID  "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"

// Số byte tối đa của 1 lệnh BLE (bảo vệ khỏi app gửi rác dài)
#define BLE_CMD_MAX_LEN   256
// Số lệnh tối đa trong queue
#define BLE_QUEUE_LEN     8

// =====================================================================
// State
// =====================================================================
static BLECharacteristic *s_txChar    = nullptr;
static volatile bool      s_connected = false;
static bool               s_started   = false;

static QueueHandle_t      s_cmdQueue  = nullptr;
static void             (*s_handler)(const String &) = nullptr;
static void             (*s_binHandler)(const uint8_t *, uint16_t) = nullptr;

// Raw binary queue cho S3 protocol frames
#define BLE_BIN_QUEUE_LEN  4
#define BLE_BIN_MAX_LEN    260  // C5_MAX_FRAME

struct BleBinItem {
    uint8_t  data[BLE_BIN_MAX_LEN];
    uint16_t len;
};
static QueueHandle_t s_binQueue = nullptr;

// Cờ báo hiện tại đang xử lý lệnh BLE (để BleStream biết có nên mirror ra BLE)
static volatile bool      s_inBleCmd  = false;

// =====================================================================
// BleStream — Print wrapper ghi ra cả USB Serial và BLE notify
// =====================================================================
class BleStream : public Stream {
public:
    size_t write(uint8_t c) override {
        Serial.write(c);
        _buf += (char)c;
        // Flush khi gặp newline, hoặc khi buffer đủ lớn để tránh trễ
        if (c == '\n' || _buf.length() >= _maxChunk) {
            flush();
        }
        return 1;
    }

    size_t write(const uint8_t *buf, size_t size) override {
        for (size_t i = 0; i < size; i++) write(buf[i]);
        return size;
    }

    int available() override { return Serial.available(); }
    int read()      override { return Serial.read(); }
    int peek()      override { return Serial.peek(); }

    void flush() override {
        if (_buf.length() > 0) {
            _notifyChunked(_buf);
            _buf = "";
        }
        Serial.flush();
    }

private:
    String _buf;
    // Chunk size dựa trên MTU hiện tại. MTU mặc định 23 → payload 20.
    // Khi client thương lượng MTU lớn hơn, dùng mtu-3 (ATT overhead).
    size_t _maxChunk = 20;

    static void _notifyChunked(const String &s) {
        if (!s_connected || !s_txChar) return;

        size_t mtu = BLEDevice::getMTU();
        size_t chunk = (mtu > 3) ? (mtu - 3) : 20;
        if (chunk > 180) chunk = 180; // giới hạn an toàn cho stack BLE

        for (size_t i = 0; i < s.length(); i += chunk) {
            String part = s.substring(i, i + chunk);
            s_txChar->setValue((uint8_t *)part.c_str(), part.length());
            s_txChar->notify();
            delay(12); // cho stack BLE kịp gửi notify
        }
    }
};

// Instance duy nhất — dùng khi đang xử lý lệnh BLE
static BleStream s_bleStream;

// =====================================================================
// Callbacks
// =====================================================================
class ServerCB : public BLEServerCallbacks {
    void onConnect(BLEServer *) override {
        s_connected = true;
        Serial.println("[BLE] Connected");
    }

    void onDisconnect(BLEServer *srv) override {
        s_connected = false;
        // Giữ s_txChar — nó vẫn hợp lệ sau reconnect.
        // Nhưng đánh dấu không gửi notify khi chưa connect lại.
        Serial.println("[BLE] Disconnected");
        srv->startAdvertising();
    }
};

class RxCB : public BLECharacteristicCallbacks {
    // Reassembly buffer for binary frames that arrive in multiple BLE writes
    uint8_t  _raBuf[BLE_BIN_MAX_LEN];
    uint16_t _raLen  = 0;
    uint16_t _raExpected = 0;  // 0 = not assembling

    void _resetRa() { _raLen = 0; _raExpected = 0; }

    void _pushBin(const uint8_t *data, uint16_t len) {
        if (!s_binQueue) return;
        BleBinItem item;
        item.len = len < BLE_BIN_MAX_LEN ? len : BLE_BIN_MAX_LEN;
        memcpy(item.data, data, item.len);
        xQueueSend(s_binQueue, &item, 0);
    }

    void onWrite(BLECharacteristic *c) override {
        String valStr = c->getValue();
        if (valStr.length() == 0) return;

        const uint8_t *data = (const uint8_t*)valStr.c_str();
        uint16_t dlen = (uint16_t)valStr.length();

        // --- Binary reassembly path ---
        if (_raLen > 0 || (dlen >= 1 && data[0] == 0xAA)) {
            if (_raLen == 0) {
                // New frame starting
                if (dlen < 3) {
                    // Too short to know expected length yet — buffer it
                    memcpy(_raBuf, data, dlen);
                    _raLen = dlen;
                    _raExpected = 0;
                    return;
                }
                uint16_t len = ((uint16_t)data[1] << 8) | data[2];
                _raExpected = 4 + len; // STX + LEN_H + LEN_L + [len bytes] + CRC
            } else {
                // Continue assembling
                if (_raExpected == 0 && _raLen >= 3) {
                    uint16_t len = ((uint16_t)_raBuf[1] << 8) | _raBuf[2];
                    _raExpected = 4 + len;
                }
            }

            // Append to buffer
            uint16_t copy = dlen;
            if (_raLen + copy > BLE_BIN_MAX_LEN) copy = BLE_BIN_MAX_LEN - _raLen;
            memcpy(_raBuf + _raLen, data, copy);
            _raLen += copy;

            if (_raExpected > 0 && _raLen >= _raExpected) {
                _pushBin(_raBuf, _raExpected);
                _resetRa();
            }
            return;
        }

        // --- Text command path ---
        String raw((const char*)data, dlen);
        raw.trim();
        if (raw.length() == 0) return;
        if (raw.length() > BLE_CMD_MAX_LEN) raw = raw.substring(0, BLE_CMD_MAX_LEN);
        if (!s_cmdQueue) return;

        String *item = new String(raw);
        if (xQueueSend(s_cmdQueue, &item, 0) != pdTRUE) {
            delete item;
            Serial.println("[BLE] Cmd queue full, dropped");
        }
    }
};

// =====================================================================
// Public API
// =====================================================================
void bleTerminalBegin(const char *deviceName) {
    if (s_started) return;

    // Tạo queue 1 lần
    if (!s_cmdQueue) {
        s_cmdQueue = xQueueCreate(BLE_QUEUE_LEN, sizeof(String *));
    }
    if (!s_binQueue) {
        s_binQueue = xQueueCreate(BLE_BIN_QUEUE_LEN, sizeof(BleBinItem));
    }

    BLEDevice::init(deviceName);
    BLEServer *srv = BLEDevice::createServer();
    srv->setCallbacks(new ServerCB());

    BLEService *svc = srv->createService(BLE_SERVICE_UUID);

    // TX — notify về client
    s_txChar = svc->createCharacteristic(
        BLE_TX_CHAR_UUID,
        BLECharacteristic::PROPERTY_NOTIFY
    );
    // BLE2902 is auto-added by the stack when NOTIFY is set — no need to add manually

    // RX — client ghi lệnh vào
    BLECharacteristic *rx = svc->createCharacteristic(
        BLE_RX_CHAR_UUID,
        BLECharacteristic::PROPERTY_WRITE | BLECharacteristic::PROPERTY_WRITE_NR
    );
    rx->setCallbacks(new RxCB());

    svc->start();
    srv->getAdvertising()->addServiceUUID(BLE_SERVICE_UUID);
    srv->getAdvertising()->start();

    s_started = true;
    Serial.printf("[BLE] Started — %s\n", deviceName);
}

void bleTerminalSetCommandHandler(void (*handler)(const String &)) {
    s_handler = handler;
}

void bleTerminalSetBinaryHandler(void (*handler)(const uint8_t *, uint16_t)) {
    s_binHandler = handler;
}

void bleTerminalSendRaw(const uint8_t *data, uint16_t len) {
    if (!s_connected || !s_txChar || len == 0) return;
    // Chunk theo MTU
    size_t mtu = BLEDevice::getMTU();
    size_t chunk = (mtu > 3) ? (mtu - 3) : 20;
    if (chunk > 180) chunk = 180;
    for (uint16_t i = 0; i < len; i += chunk) {
        uint16_t sz = (len - i < (uint16_t)chunk) ? (len - i) : (uint16_t)chunk;
        s_txChar->setValue((uint8_t*)(data + i), sz);
        s_txChar->notify();
        delay(10);
    }
}

void bleTerminalPoll() {
    // Drain binary frames first (from S3 host protocol)
    if (s_binQueue && s_binHandler) {
        BleBinItem binItem;
        for (int i = 0; i < 4; i++) {
            if (xQueueReceive(s_binQueue, &binItem, 0) != pdTRUE) break;
            s_binHandler(binItem.data, binItem.len);
        }
    }

    if (!s_cmdQueue) return;

    String *item = nullptr;
    // Lấy tối đa vài lệnh mỗi vòng loop để không block quá lâu
    for (int i = 0; i < 4; i++) {
        if (xQueueReceive(s_cmdQueue, &item, 0) != pdTRUE) break;
        if (!item) break;

        String cmd = *item;
        delete item;

        if (!s_handler) continue;

        // Đánh dấu đang xử lý BLE → BleStream mirror ra BLE
        s_inBleCmd = true;

        // Echo lệnh
        s_bleStream.println(String("> ") + cmd);

        // Gọi handler
        s_handler(cmd);

        // Flush phần còn lại của buffer
        s_bleStream.flush();

        s_inBleCmd = false;
    }
}

Print *bleTerminalGetOutput() {
    // Nếu đang xử lý lệnh BLE → dùng BleStream (ghi cả USB lẫn BLE)
    // Nếu đang xử lý lệnh USB → dùng Serial (chỉ USB)
    if (s_inBleCmd) return &s_bleStream;
    return &Serial;
}

bool bleTerminalConnected() {
    return s_connected;
}

void bleTerminalEnd() {
    if (!s_started) return;
    BLEDevice::deinit(true);
    s_started = false;
    s_connected = false;
    s_txChar = nullptr;
}

// Send a log line to both Serial and BLE (regardless of s_inBleCmd)
void bleTerminalLog(const char *msg) {
    Serial.print(msg);
    if (s_connected && s_txChar) {
        // Reuse BleStream's chunked notify
        s_bleStream.print(msg);
        s_bleStream.flush();
    }
}

void bleTerminalLogf(const char *fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    bleTerminalLog(buf);
}
