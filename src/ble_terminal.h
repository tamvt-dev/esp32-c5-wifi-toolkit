/*
 * BLE Terminal Module for ESP32-C5
 * Nordic UART Service (NUS) — nhận lệnh + trả output
 *
 * Cách dùng trong main firmware:
 *
 *   #include "ble_terminal.h"
 *
 *   void setup() {
 *       ...
 *       bleTerminalBegin("C5-WiFi6");   // khởi động BLE
 *       bleTerminalSetCommandHandler(handleSerialCmd);
 *   }
 *
 *   void loop() {
 *       bleTerminalPoll();   // dequeue lệnh, gọi handler, gửi output
 *       ...
 *   }
 *
 * Trong handleSerialCmd(), để output đi cả USB lẫn BLE, dùng:
 *
 *   Print *out = bleTerminalGetOutput();   // trả về &Serial nếu không có BLE cmd,
 *                                          // hoặc &bleStream nếu đang xử lý BLE cmd
 *   out->println("Hello");
 *
 * Hoặc đơn giản: ghi thẳng ra Serial như cũ — module sẽ KHÔNG tự
 * mirror sang BLE. Muốn mirror, phải dùng out->print như trên.
 */
#pragma once

#include <Arduino.h>

// Khởi động BLE stack + NUS service
void bleTerminalBegin(const char *deviceName);

// Poll từ loop(): dequeue lệnh BLE, gọi handler đã đăng ký
void bleTerminalPoll();

// Đăng ký hàm xử lý lệnh (thường là handleSerialCmd)
void bleTerminalSetCommandHandler(void (*handler)(const String &));

// Trả về Print* đích cho output:
//   - &Serial nếu đang KHÔNG xử lý lệnh BLE (output chỉ ra USB)
//   - con trỏ nội bộ (BleStream) nếu đang xử lý lệnh BLE (output ra cả USB + BLE)
// Gọi hàm này ở đầu mỗi lệnh trong handleSerialCmd để lấy đích đúng.
Print *bleTerminalGetOutput();

// ---- Binary frame handler (C5 protocol over BLE) ----
// Set this to handle binary protocol frames from S3 host via BLE.
// If set, frames starting with C5_STX (0xAA) are routed here instead of text queue.
void bleTerminalSetBinaryHandler(void (*handler)(const uint8_t *frame, uint16_t len));

// Trạng thái kết nối
bool bleTerminalConnected();

// Binary frame handler: nhận frame protocol từ S3 host (nếu cần)
void bleTerminalSetBinaryHandler(void (*handler)(const uint8_t *frame, uint16_t len));

// Gửi raw bytes về BLE client (dùng cho binary response về S3)
void bleTerminalSendRaw(const uint8_t *data, uint16_t len);

// Gửi text ra BLE bất kể đang xử lý lệnh hay không (dùng cho log từ task)
// Nếu BLE không connect thì chỉ ghi ra Serial.
void bleTerminalLog(const char *msg);
void bleTerminalLogf(const char *fmt, ...);
