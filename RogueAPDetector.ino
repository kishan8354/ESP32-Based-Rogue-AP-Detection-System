/*
 * =====================================================================
 *  Rogue AP Detector — ESP32 WiFi Beacon Sniffer
 * =====================================================================
 *
 *  Scans all 13 WiFi channels for beacon frames and raises an alert
 *  when it detects either:
 *
 *    [UNKNOWN]    An SSID not in the trusted list
 *    [EVIL TWIN]  A known SSID broadcasting from an unexpected BSSID
 *                 (classic man-in-the-middle / evil-twin attack)
 *
 *  Alert channels (all configurable in config.h):
 *    • Serial monitor — always on
 *    • LED            — GPIO blink on alert
 *    • Buzzer         — GPIO tone on alert
 *    • Telegram bot   — HTTP POST via WiFi (optional)
 *
 *  Hardware required:
 *    • Any ESP32 dev board
 *    • Optional: LED on ALERT_LED_PIN, buzzer on ALERT_BUZZ_PIN
 *
 *  Libraries required (install via Arduino Library Manager):
 *    • Arduino ESP32 core (espressif/arduino-esp32)
 *
 *  Folder structure:
 *    RogueAPDetector/
 *      RogueAPDetector.ino   ← this file
 *      config.h              ← pins, timing, feature flags
 *      trusted_aps.h         ← your known SSID + BSSID table
 * =====================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include "config.h"
#include "trusted_aps.h"

#ifdef TELEGRAM_ENABLED
  #include <WiFiClientSecure.h>
  #include <HTTPClient.h>
#endif

// ── 802.11 frame layout constants ────────────────────────────────────
#define FRAME_CTRL_OFFSET       0
#define BSSID_OFFSET           10
#define FIXED_PARAMS_OFFSET    36
#define TAG_SSID_ID             0
#define BEACON_FRAME_SUBTYPE 0x80

// ── Internal state ────────────────────────────────────────────────────
static volatile bool alertPending = false;
static String        alertMessage  = "";

#define DEDUP_CACHE_SIZE 32
struct DedupEntry {
  uint32_t hash;
  uint32_t lastSeenMs;
};
static DedupEntry dedupCache[DEDUP_CACHE_SIZE];
static uint8_t    dedupIdx = 0;

static uint8_t  currentChannel = 1;
static uint32_t lastHopMs      = 0;
static uint32_t beaconsTotal   = 0;
static uint32_t alertsTotal    = 0;
static uint32_t lastStatsMs    = 0;

// ── Helpers ───────────────────────────────────────────────────────────

static String macToString(const uint8_t *mac) {
  char buf[18];
  snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  return String(buf);
}

static uint32_t hashString(const String &s) {
  uint32_t h = 5381;
  for (char c : s) h = ((h << 5) + h) + (uint8_t)c;
  return h;
}

static bool recentlyAlerted(const String &ssid, const String &bssid) {
  String key = ssid + bssid;
  uint32_t h = hashString(key);
  uint32_t now = millis();
  for (auto &e : dedupCache) {
    if (e.hash == h && (now - e.lastSeenMs) < DEDUP_WINDOW_MS) {
      e.lastSeenMs = now;
      return true;
    }
  }
  dedupCache[dedupIdx] = { h, now };
  dedupIdx = (dedupIdx + 1) % DEDUP_CACHE_SIZE;
  return false;
}

static bool macEquals(const uint8_t *a, const uint8_t *b) {
  return memcmp(a, b, 6) == 0;
}

static String parseSSID(const uint8_t *payload, uint16_t len) {
  if (len <= FIXED_PARAMS_OFFSET) return "";

  const uint8_t *tagPtr = payload + FIXED_PARAMS_OFFSET;
  const uint8_t *end    = payload + len;

  while (tagPtr + 2 <= end) {
    uint8_t tagId  = tagPtr[0];
    uint8_t tagLen = tagPtr[1];

    if (tagPtr + 2 + tagLen > end) break;

    if (tagId == TAG_SSID_ID) {
      if (tagLen == 0) return "";
      for (uint8_t i = 0; i < tagLen; i++) {
        if (tagPtr[2 + i] < 0x20 || tagPtr[2 + i] > 0x7E) return "";
      }
      return String((const char *)(tagPtr + 2), tagLen);
    }
    tagPtr += 2 + tagLen;
  }
  return "";
}

static void triggerHardwareAlert() {
  #ifdef ALERT_LED_PIN
    for (int i = 0; i < ALERT_BLINK_COUNT; i++) {
      digitalWrite(ALERT_LED_PIN, HIGH);
      delay(ALERT_BLINK_MS);
      digitalWrite(ALERT_LED_PIN, LOW);
      delay(ALERT_BLINK_MS);
    }
  #endif
  #ifdef ALERT_BUZZ_PIN
    digitalWrite(ALERT_BUZZ_PIN, HIGH);
    delay(ALERT_BUZZ_MS);
    digitalWrite(ALERT_BUZZ_PIN, LOW);
  #endif
}

static void sendTelegram(const String &msg) {
  #ifdef TELEGRAM_ENABLED
    if (WiFi.status() != WL_CONNECTED) return;
    WiFiClientSecure client;
    client.setInsecure();
    HTTPClient http;
    String url = "https://api.telegram.org/bot" TELEGRAM_BOT_TOKEN
                 "/sendMessage?chat_id=" TELEGRAM_CHAT_ID
                 "&text=" + msg;
    url.replace(" ", "%20");
    url.replace(":", "%3A");
    http.begin(client, url);
    int code = http.GET();
    if (code != 200) Serial.printf("[TELEGRAM] HTTP %d\n", code);
    http.end();
  #else
    (void)msg;
  #endif
}

// ── Core alert logic ──────────────────────────────────────────────────

static void IRAM_ATTR raiseAlert(const String &type,
                                  const String &ssid,
                                  const String &bssid,
                                  int rssi,
                                  uint8_t channel) {
  if (recentlyAlerted(ssid, bssid)) return;
  alertsTotal++;
  alertMessage = "[" + type + "] SSID=\"" + ssid + "\""
               + "  BSSID=" + bssid
               + "  RSSI=" + String(rssi) + " dBm"
               + "  CH=" + String(channel);
  alertPending = true;
}

// ── Promiscuous packet callback ───────────────────────────────────────

static void IRAM_ATTR packetCallback(void *buf,
                                      wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;

  const wifi_promiscuous_pkt_t *pkt =
      reinterpret_cast<const wifi_promiscuous_pkt_t *>(buf);

  const uint8_t *payload = pkt->payload;
  uint16_t       len     = pkt->rx_ctrl.sig_len;

  if (len < FIXED_PARAMS_OFFSET + 4) return;
  if (payload[FRAME_CTRL_OFFSET] != BEACON_FRAME_SUBTYPE) return;

  beaconsTotal++;

  const uint8_t *bssidRaw = payload + BSSID_OFFSET;
  String bssid   = macToString(bssidRaw);
  int    rssi    = pkt->rx_ctrl.rssi;
  uint8_t ch     = pkt->rx_ctrl.channel;

  String ssid = parseSSID(payload, len);
  if (ssid.isEmpty()) return;

  // Skip excluded SSIDs
  for (const auto &exc : EXCLUDED_SSIDS) {
    if (ssid.equalsIgnoreCase(exc)) return;
  }

  // Check against trusted list
  bool ssidKnown = false;

  for (const auto &ap : TRUSTED_APS) {
    if (!ssid.equalsIgnoreCase(ap.ssid)) continue;
    ssidKnown = true;

    for (const auto &trustedBssid : ap.bssids) {
      uint8_t trustedMac[6];
      if (sscanf(trustedBssid,
                 "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
                 &trustedMac[0], &trustedMac[1], &trustedMac[2],
                 &trustedMac[3], &trustedMac[4], &trustedMac[5]) == 6) {
        if (macEquals(bssidRaw, trustedMac)) return; // ✓ trusted
      }
    }

    // SSID found but BSSID didn't match — evil twin
    raiseAlert("EVIL TWIN", ssid, bssid, rssi, ch);
    return;
  }

  if (!ssidKnown) {
    raiseAlert("UNKNOWN AP", ssid, bssid, rssi, ch);
  }
}

// ── Channel hopping ───────────────────────────────────────────────────

static void hopChannel() {
  currentChannel++;
  if (currentChannel > MAX_CHANNEL) currentChannel = 1;
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);
}

// ── Setup ─────────────────────────────────────────────────────────────

void setup() {
  Serial.begin(115200);
  delay(500);

  Serial.println(F("\n============================================="));
  Serial.println(F("  Rogue AP Detector  |  ESP32 WiFi Sniffer  "));
  Serial.println(F("============================================="));

  #ifdef ALERT_LED_PIN
    pinMode(ALERT_LED_PIN, OUTPUT);
    digitalWrite(ALERT_LED_PIN, LOW);
  #endif
  #ifdef ALERT_BUZZ_PIN
    pinMode(ALERT_BUZZ_PIN, OUTPUT);
    digitalWrite(ALERT_BUZZ_PIN, LOW);
  #endif

  #ifdef TELEGRAM_ENABLED
    Serial.printf("[WiFi] Connecting to %s", WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    uint8_t attempts = 0;
    while (WiFi.status() != WL_CONNECTED && attempts < 20) {
      delay(500); Serial.print('.'); attempts++;
    }
    if (WiFi.status() == WL_CONNECTED)
      Serial.printf("\n[WiFi] Connected. IP: %s\n", WiFi.localIP().toString().c_str());
    else
      Serial.println(F("\n[WiFi] Failed — Telegram alerts disabled"));
  #endif

  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);

  esp_wifi_set_promiscuous(true);
  esp_wifi_set_promiscuous_rx_cb(packetCallback);

  wifi_promiscuous_filter_t filter = { .filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT };
  esp_wifi_set_promiscuous_filter(&filter);
  esp_wifi_set_channel(currentChannel, WIFI_SECOND_CHAN_NONE);

  Serial.printf("[CONFIG] Trusted APs  : %u entries\n", (unsigned)TRUSTED_APS.size());
  Serial.printf("[CONFIG] Excluded SSIDs: %u entries\n", (unsigned)EXCLUDED_SSIDS.size());
  Serial.printf("[CONFIG] Channel hop   : every %u ms, CH 1-%u\n",
                CHANNEL_HOP_INTERVAL_MS, MAX_CHANNEL);
  Serial.println(F("[SNIFFER] Scanning started...\n"));
}

// ── Loop ──────────────────────────────────────────────────────────────

void loop() {
  uint32_t now = millis();

  if (now - lastHopMs >= CHANNEL_HOP_INTERVAL_MS) {
    lastHopMs = now;
    hopChannel();
  }

  if (alertPending) {
    alertPending = false;
    String msg = alertMessage;
    Serial.printf("[%5us] *** ALERT *** %s\n", now / 1000, msg.c_str());
    triggerHardwareAlert();
    sendTelegram("ESP32 Rogue AP Alert: " + msg);
  }

  if (now - lastStatsMs >= STATS_INTERVAL_MS) {
    lastStatsMs = now;
    Serial.printf("[STATS] Beacons: %u | Alerts: %u | Channel: %u\n",
                  beaconsTotal, alertsTotal, currentChannel);
  }
}