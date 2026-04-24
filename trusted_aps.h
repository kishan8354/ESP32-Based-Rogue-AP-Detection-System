#pragma once
#include <vector>
#include <initializer_list>

struct TrustedAP {
  const char *ssid;
  std::initializer_list<const char *> bssids;
};

const std::vector<TrustedAP> TRUSTED_APS = {

  // Single router
  { "MyHomeNetwork",    { "A4:3E:51:20:F1:3C" } },

  // Mesh system — list every node's BSSID
  { "MyMeshNetwork",    { "B8:27:EB:12:34:56",
                          "B8:27:EB:78:9A:BC" } },

  // 5GHz band (different BSSID, same or different SSID)
  { "MyHomeNetwork-5G", { "A4:3E:51:20:F1:3D" } },

  // Office APs
  { "OfficeWiFi",       { "00:1A:2B:3C:4D:5E",
                          "00:1A:2B:3C:4D:5F" } },
};

// These SSIDs are silently ignored — no alert raised
const std::vector<const char *> EXCLUDED_SSIDS = {
  "Starbucks_WiFi",
  "XFINITY",
  "xfinitywifi",
  "AndroidAP",
  "iPhone",
};