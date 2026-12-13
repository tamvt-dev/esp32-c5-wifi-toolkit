# ESP32-C5 WiFi6 Coprocessor Firmware

Offensive WiFi firmware for ESP32-C5, designed to run as a coprocessor alongside an ESP32-S3 host ([Bruce firmware](https://github.com/pr3y/Bruce)).

## Why ESP32-C5?

Most ESP32 variants are 2.4 GHz only. The C5 is one of the few microcontrollers with **dual-band 802.11ax (WiFi 6)** support — 2.4 GHz and 5 GHz in a single chip — making it possible to target modern networks and devices that have migrated to 5 GHz. It also supports promiscuous mode on both bands, which is the foundation for all passive capture features here.

## Features

- **WPA2 Handshake Capture** — sends deauth frames to trigger a 4-way handshake, captures M1+M2 (or M2+M3), exports in hc22000 format for offline password recovery with hashcat `-m 22000`
- **PMKID Capture** — extracts PMKID from EAPOL Message 1 without requiring a connected client
- **Deauth** — targeted deauth or broadcast flood across all APs on 2.4G / 5G / both
- **Performance modes** — `deauthperf [eco|normal|turbo]` tunes TX burst rate against chip temperature
- **BLE Terminal** — full command interface over BLE; also controllable via `c5_terminal.py`
- **Crack Server** — optionally forwards captured hashes to a remote server for GPU-accelerated cracking
- **Packet Sniffer** — raw 802.11 frame capture with filtering
- **AP Fingerprinting** — passive OS/vendor identification from beacon and probe frames
- **Channel Scanner** — full 2.4G + 5G channel sweep
- **Probe Sniffer** — logs client probe requests (reveals previously connected SSIDs)
- **WPS info capture** — captures E-Hash1, E-Hash2, AuthKey, PKe from WPS handshake (M1→M3). E-SNonce decryption and full Pixie Dust PIN recovery not yet implemented — data is exported for offline analysis.
- **Beacon Flood** — fake AP beacon injection
- **Evil Portal** — rogue AP with captive portal
- **Karma** — responds to directed probe requests to lure clients
- **SOCKS5 Proxy** — tunnels TCP traffic through the C5 when connected to a target network
- **LLMNR / NBT-NS Responder** — credential capture on local networks

## Hardware

- **MCU:** ESP32-C5 (RISC-V, 240 MHz, WiFi 6 2.4G + 5G)
- **Host:** ESP32-S3 running Bruce firmware, connected via UART IPC
- Standalone use also supported via BLE terminal or serial

## Build

```bash
pip install platformio
cd esp32-c5-wifi6-firmware
pio run
pio run --target upload
```

## Terminal

```bash
pip install pyserial
python c5_terminal.py
```

Connect over BLE or USB serial, then type `help` for the full command list.

## Key Commands

```
scan
handshake <bssid> <ch> [sec]   # capture 4-way handshake, export hc22000
pmkid <bssid> <ch>             # capture PMKID from EAPOL M1
deauth <bssid> [ch]            # deauth single target
deauthflood [2.4G|5G|all]      # flood all discovered APs
deauthperf [eco|normal|turbo]  # TX rate / temperature tradeoff
crackserver <host:port>        # set remote hash forwarding server
help                           # full command list
```

## Legal

This firmware is provided for **authorized penetration testing, security research, and educational purposes only**.

- Only use against networks and devices you own or have **explicit written permission** to test.
- Deauthentication attacks, credential capture, and rogue AP features may be **illegal** in your jurisdiction without authorization — check local laws before use.
- The authors take no responsibility for misuse.

## License

MIT
