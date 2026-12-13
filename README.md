# ESP32-C5 WiFi6 Coprocessor Firmware

Offensive WiFi firmware for ESP32-C5, designed to run as a coprocessor alongside an ESP32-S3 host (Bruce firmware).

## Features

- **WPA2 Handshake Capture** — deauth client, capture M1+M2, auto-crack via hashcat `-m 22000`
- **PMKID Capture** — clientless WPA2 hash capture
- **Deauth / Deauth Flood** — single target or all APs on 2.4G/5G
- **Performance modes** — `deauthperf [eco|normal|turbo]` balances TX rate vs chip temperature
- **BLE Terminal** — control via BLE from host or `c5_terminal.py`
- **Crack Server** — auto-upload handshakes/PMKIDs to remote cracking server
- **Recon** — packet sniffer, AP fingerprinting, channel scan, probe sniffer, WPS Pixie Dust
- **Other** — beacon flood, evil portal, karma, SOCKS4 proxy, LLMNR/NBT-NS responder

## Hardware

- ESP32-C5 (WiFi 6, dual-band 2.4G/5G)
- Communicates with S3 host via UART IPC

## Build

```bash
pip install platformio
pio run
pio run --target upload
```

## Terminal

```bash
pip install pyserial
python c5_terminal.py
```

Connect via BLE or serial, then type `help` for all commands.

## Key Commands

```
scan
handshake <bssid> <ch> [sec]   # capture WPA2 handshake + auto-crack
pmkid <bssid> <ch>             # capture PMKID
deauth <bssid> [ch]            # deauth single target
deauthflood [2.4G|5G|all]      # flood all APs
deauthperf [eco|normal|turbo]  # set TX rate/temp balance
crackserver <host:port>        # set remote crack server
help                           # full command list
```

## Legal

**For authorized security testing and educational use only.**  
Do not use against networks you do not own or have explicit permission to test.

## License

MIT
