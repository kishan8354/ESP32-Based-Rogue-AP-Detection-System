# Rogue AP Detector — ESP32 WiFi Beacon Sniffer

A lightweight security tool that runs on any ESP32 dev board and passively monitors all 13 WiFi channels for suspicious access points — no router access or network changes required.

---

## Table of Contents

- [Overview](#overview)
- [How It Works](#how-it-works)
- [Alert Types](#alert-types)
- [Folder Structure](#folder-structure)
- [Hardware Requirements](#hardware-requirements)
- [Software Requirements](#software-requirements)
- [Configuration](#configuration)
  - [config.h — Pins, Timing & Features](#configh--pins-timing--features)
  - [trusted_aps.h — Known Networks](#trusted_apsh--known-networks)
- [Telegram Alerts (Optional)](#telegram-alerts-optional)
- [Alert Channels](#alert-channels)
- [Serial Monitor Output](#serial-monitor-output)
- [How to Flash](#how-to-flash)
- [Tuning & Tips](#tuning--tips)
- [License](#license)

---

## Overview

**Rogue AP Detector** puts an ESP32 into promiscuous (monitor) mode and inspects every 802.11 beacon frame it hears. It compares each discovered SSID and BSSID against a user-defined trusted list, then raises a multi-channel alert whenever something unexpected appears on air.

Key capabilities:

- Hops all 13 channels automatically so nothing is missed
- Deduplicates alerts with a configurable time window (default 60 s)
- Optionally pushes alerts to a **Telegram bot** over WiFi
- Blinks an **LED** and sounds a **buzzer** for offline/standalone deployments
- Prints structured stats to the **Serial monitor** every 30 seconds
- Zero cloud dependency — runs fully offline if Telegram is disabled

---

## How It Works

```
ESP32 (promiscuous mode)
        │
        ▼
  packetCallback()        ← called for every management frame
        │
        ├─ Parse beacon frame → extract SSID + BSSID
        │
        ├─ Skip empty / non-ASCII SSIDs
        ├─ Skip SSIDs in EXCLUDED_SSIDS list
        │
        ├─ Look up SSID in TRUSTED_APS
        │     ├─ Not found         → [UNKNOWN AP] alert
        │     └─ Found, BSSID match → trusted, silently ignored
        │           BSSID mismatch  → [EVIL TWIN] alert
        │
        └─ raiseAlert() → Serial + LED + Buzzer + Telegram
```

Channel hopping runs independently in `loop()` every `CHANNEL_HOP_INTERVAL_MS` (default 200 ms).

---

## Alert Types

| Alert Tag | Meaning |
|-----------|---------|
| `[UNKNOWN AP]` | An SSID was heard that is not in your trusted list. Could be a neighbour's AP or a rogue hotspot. |
| `[EVIL TWIN]` | A known SSID is broadcasting from an **unexpected BSSID** — classic man-in-the-middle / evil-twin attack pattern. |

Alert format printed to Serial:

```
[  42s] *** ALERT *** [EVIL TWIN] SSID="MyHomeNetwork"  BSSID=DE:AD:BE:EF:00:01  RSSI=-68 dBm  CH=6
```

---

## Folder Structure

```
RogueAPDetector/
├── RogueAPDetector.ino   # Main sketch — sniffer logic, setup, loop
├── config.h              # Pin assignments, timing, feature flags
└── trusted_aps.h         # Your personal SSID + BSSID whitelist
```

---

## Hardware Requirements

| Component | Notes |
|-----------|-------|
| ESP32 dev board | Any variant (WROOM, WROVER, S2, S3, C3, etc.) |
| LED *(optional)* | Connected to `ALERT_LED_PIN` (default GPIO 2) via a 220 Ω resistor |
| Buzzer *(optional)* | Active buzzer connected to `ALERT_BUZZ_PIN` (default GPIO 4) |
| USB cable | For flashing and Serial monitoring |

The LED and buzzer pins are fully configurable. Both are optional — the device works fine with only the Serial monitor.

---

## Software Requirements

- [Arduino IDE](https://www.arduino.cc/en/software) 2.x **or** [PlatformIO](https://platformio.org/)
- **Espressif Arduino ESP32 core** — install via Arduino Board Manager:
  - URL: `https://raw.githubusercontent.com/espressif/arduino-esp32/gh-pages/package_esp32_index.json`
- *(Telegram only)* `WiFiClientSecure` and `HTTPClient` — both included with the ESP32 core, no extra install needed

---

## Configuration

### `config.h` — Pins, Timing & Features

```cpp
// Hardware pins
#define ALERT_LED_PIN       2     // GPIO for alert LED
#define ALERT_BUZZ_PIN      4     // GPIO for active buzzer
#define ALERT_BLINK_COUNT   3     // How many times to blink per alert
#define ALERT_BLINK_MS     80     // On/off duration per blink (ms)
#define ALERT_BUZZ_MS     200     // Buzzer beep duration (ms)

// Scanning behaviour
#define MAX_CHANNEL              13     // Highest channel to hop to (1–13)
#define CHANNEL_HOP_INTERVAL_MS  200   // Time spent per channel (ms)
#define DEDUP_WINDOW_MS  (60 * 1000UL) // Suppress repeated alerts for 60 s
#define STATS_INTERVAL_MS (30 * 1000UL)// Print stats every 30 s
```

To **disable** the LED or buzzer, simply remove (or comment out) the corresponding `#define`.

---

### `trusted_aps.h` — Known Networks

Add every access point you trust. For mesh systems, list **all node BSSIDs**. For dual-band routers, add both 2.4 GHz and 5 GHz BSSIDs (they usually differ by one byte).

```cpp
const std::vector<TrustedAP> TRUSTED_APS = {

  // Single router
  { "MyHomeNetwork",    { "A4:3E:51:20:F1:3C" } },

  // Mesh system — one entry per node
  { "MyMeshNetwork",    { "B8:27:EB:12:34:56",
                          "B8:27:EB:78:9A:BC" } },

  // 5 GHz band
  { "MyHomeNetwork-5G", { "A4:3E:51:20:F1:3D" } },
};
```

SSIDs you never want to be alerted about (public hotspots, neighbours, etc.) go in the exclusion list:

```cpp
const std::vector<const char *> EXCLUDED_SSIDS = {
  "Starbucks_WiFi",
  "XFINITY",
  "AndroidAP",
};
```

> **How to find your BSSID:** On Windows run `netsh wlan show interfaces`; on Linux/macOS run `ip link` or `airport -I`; on Android/iOS check the router's admin page or a WiFi analyser app.

---

## Telegram Alerts (Optional)

1. Open Telegram and search for **@BotFather**. Create a new bot and copy the token.
2. Start a chat with your bot, then visit `https://api.telegram.org/bot<TOKEN>/getUpdates` to find your `chat_id`.
3. In `config.h`, uncomment `#define TELEGRAM_ENABLED` and fill in the four fields:

```cpp
#define TELEGRAM_ENABLED
#define TELEGRAM_BOT_TOKEN  "123456789:AABBCCDDEEFFaabbccddeeff"
#define TELEGRAM_CHAT_ID    "987654321"
#define WIFI_SSID           "YourHomeSSID"
#define WIFI_PASSWORD       "YourPassword"
```

The ESP32 will connect to WiFi at boot (for Telegram delivery) while still sniffing in promiscuous mode. If the connection fails, Telegram alerts are silently skipped — all other alert channels still work.

---

## Alert Channels

| Channel | Always on? | Requires |
|---------|-----------|---------|
| Serial monitor | ✅ Yes | USB connection |
| LED blink | Optional | `ALERT_LED_PIN` defined |
| Buzzer beep | Optional | `ALERT_BUZZ_PIN` defined |
| Telegram message | Optional | `TELEGRAM_ENABLED` + WiFi credentials |

---

## Serial Monitor Output

Set baud rate to **115200**.

```
=============================================
  Rogue AP Detector  |  ESP32 WiFi Sniffer
=============================================
[CONFIG] Trusted APs  : 4 entries
[CONFIG] Excluded SSIDs: 5 entries
[CONFIG] Channel hop   : every 200 ms, CH 1-13
[SNIFFER] Scanning started...

[  30s] [STATS] Beacons: 214 | Alerts: 0 | Channel: 8
[  42s] *** ALERT *** [EVIL TWIN] SSID="MyHomeNetwork"  BSSID=DE:AD:BE:EF:00:01  RSSI=-68 dBm  CH=6
[  60s] [STATS] Beacons: 431 | Alerts: 1 | Channel: 3
```

---

## How to Flash

1. Clone or download this repository.
2. Open `RogueAPDetector.ino` in Arduino IDE.
3. Go to **Tools → Board** and select your ESP32 variant.
4. Select the correct **Port**.
5. Edit `trusted_aps.h` with your own networks.
6. *(Optional)* Edit `config.h` to enable Telegram or change pins.
7. Click **Upload**.
8. Open **Tools → Serial Monitor** at 115200 baud.

---

## Tuning & Tips

- **Too many `[UNKNOWN AP]` alerts?** Add noisy public SSIDs (neighbours, hotspots) to `EXCLUDED_SSIDS`.
- **Missed some channels?** Lower `CHANNEL_HOP_INTERVAL_MS` — 100 ms is safe on most boards.
- **Duplicate alerts filling the log?** Increase `DEDUP_WINDOW_MS` (e.g. `5 * 60 * 1000UL` for 5 minutes).
- **Mesh / roaming networks:** List every AP node's BSSID under a single `TrustedAP` entry — the detector will accept any of them for that SSID.
- **5 GHz networks:** The standard ESP32 WROOM/WROVER only supports 2.4 GHz. Use an ESP32-S2 or an external dual-band sniffer for 5 GHz coverage.
- **False positives on hidden SSIDs:** Hidden networks broadcast empty SSIDs — these are silently dropped by the parser.

---

## License

This project is released under the **MIT License**. See `LICENSE` for details.

> **Legal notice:** Passive beacon sniffing is generally legal since beacon frames are publicly broadcast. Do not use this tool to capture data frames or user traffic. Always comply with local radio and privacy regulations.