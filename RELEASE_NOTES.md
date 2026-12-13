# v1.0.0 — Initial Release

First public release of the ESP32-C5 WiFi6 coprocessor firmware.

## Flash

```bash
esptool.py --chip esp32c5 --baud 460800 write_flash 0x0 firmware.bin
```

Or via PlatformIO:

```bash
pio run --target upload
```

## What's in this release

### WPA2 Handshake Capture
Sends deauth frames to force a client reconnect, captures the 4-way handshake (M1+M2 or M2+M3 pair), and exports it in **hc22000 format** ready for hashcat:

```
hashcat -m 22000 capture.hc22000 wordlist.txt
```

Supports both 2.4 GHz and 5 GHz targets.

### PMKID Capture
Extracts PMKID from EAPOL Message 1 — no connected client required.

### Deauth / Deauth Flood
- Single target deauth on a fixed channel
- Flood mode: scans all APs on 2.4G / 5G / both and round-robins deauth frames across them
- `deauthperf [eco|normal|turbo]` — tune TX burst rate vs chip temperature

### BLE Terminal + c5_terminal.py
Full command interface over BLE. `c5_terminal.py` provides a GUI terminal with integrated hashcat cracking — paste a wordlist path, capture a handshake, and cracking starts automatically.

### Crack Server
Optionally forwards captured hashes to a remote HTTP server for GPU-accelerated cracking (`crackserver <host:port>`).

### Recon
- Raw packet sniffer with frame filtering
- AP fingerprinting (passive vendor/OS ID from beacons)
- Full 2.4G + 5G channel sweep
- Probe request sniffer (reveals client history)
- RSSI-based distance estimator

### Other
### WPS info capture
Captures E-Hash1, E-Hash2, AuthKey, Enrollee Nonce, and Registrar Nonce from the WPS M1→M3 exchange. Data is logged and forwarded to the S3 host for offline analysis.

E-SNonce1/2 decryption (requires M5/M7 and KeyWrapKey AES unwrap) and full Pixie Dust PIN recovery are **not yet implemented** in this release.
- Beacon flood, Evil Portal, Karma
- SOCKS5 proxy
- LLMNR / NBT-NS responder

## Bug fixes in this release

- **WiFi IPC starvation** — `hsCb` (promiscuous callback) was doing blocking I/O (LOG, sendFrame, HTTP) directly in the WiFi driver task, starving the IPC queue and causing `wifi ipc: failed to post wifi task`. Fixed by offloading all processing to a dedicated FreeRTOS worker task via a packet queue.
- **hc22000 format** — corrected TYPE field (`WPA*02*` = EAPOL handshake, `WPA*01*` = PMKID), fixed MIC offset (byte 73), fixed trailing MESSAGEPAIR field. Hashcat now accepts the output without errors.
- **M2/M4 misidentification** — M4 frames (SNonce=0, no Key Data) were being reported as complete handshakes. Fixed by checking Key Data Length at EAPOL[89-90].
- **Duplicate M2 handler** — two consecutive `else if (!key_ack && key_mic && !key_enc)` blocks meant M2 frames were silently dropped. Merged into one block.
- **deauthfloodstop** — `startsWith("deauthflood")` matched before `deauthfloodstop` was checked, making it impossible to stop the flood. Fixed ordering.
- **Queue teardown crash** — `assert failed: xQueueReceive` on handshake stop. Fixed by transferring queue ownership to the worker task (worker drains and deletes on exit).
- **5G deauth crash** — `Load access fault` when switching to 5G band. Fixed by calling `esp_wifi_set_promiscuous(false)` and `WiFi.mode(WIFI_STA)` before band switch.
- **ESP_ERR_NO_MEM spam** — TX buffer overflow in turbo mode logged every frame. Now yields 3–5ms on NO_MEM instead of retrying immediately.

## Hardware tested

- ESP32-C5-DevKitC-1

## Legal

For authorized security testing and educational use only.
