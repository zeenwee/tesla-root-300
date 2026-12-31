#pragma once
// F13: ESP32-P4 network backend.
//   * Waveshare ESP32-P4-ETH-M (32MB flash): onboard IP101 PHY -> wired Ethernet (DHCP, 192.168.77.1/30 fallback)
//   * ESP32-P4 + ESP32-C6 (16MB flash) or + ESP32-C5 (32MB flash): ESP-Hosted SDIO Wi-Fi (same WiFi API as S3)
//     - C5 needs the patched transport object (tools/patch_c5_hosted.py) and a 20 MHz SDIO clock
//       (src/p4_hosted_clock.c, linked with -Wl,--wrap=esp_hosted_sdio_set_config).
// The PHY probe (MDIO bit-bang on GPIO31/52/51) tells ETH-M from the Wi-Fi boards at runtime, so one
// 32MB image covers ETH-M + C5, and the 16MB image covers the C6 board.
#if defined(CONFIG_IDF_TARGET_ESP32P4)

#include <Arduino.h>
#include <ETH.h>
#include "hosted_clock_patch.h"
#if defined(CONFIG_ESP_HOSTED_ENABLED) || defined(CONFIG_ESP_HOSTED_ENABLE_BT_NIMBLE)
#include "esp32-hal-hosted.h"
#define P4_HAVE_HOSTED 1
#else
#define P4_HAVE_HOSTED 0
#endif

// ETH-M board: IP101 PHY (PHYID1 = 0x0243), external RMII clock
#define P4_ETH_PHY_ADDR 1
#define P4_ETH_MDC      31
#define P4_ETH_MDIO     52
#define P4_ETH_RST      51
// Wi-Fi boards: ESP-Hosted SDIO pins (C6 / C5 identical)
#define P4_HOSTED_CLK   18
#define P4_HOSTED_CMD   19
#define P4_HOSTED_D0    14
#define P4_HOSTED_D1    15
#define P4_HOSTED_D2    16
#define P4_HOSTED_D3    17
#define P4_HOSTED_RST   54
// C5 board SDIO wiring has little margin: drop the clock from 40 MHz to 20 MHz
#define P4_SDIO_CLK_KHZ_C5 20000u
// Wired direct-cable fallback when no DHCP lease arrives (PC side: 192.168.77.2/30)
#define P4_ETH_DHCP_TIMEOUT_MS 15000u
#define P4_ETH_FB_IP0 192
#define P4_ETH_FB_IP1 168
#define P4_ETH_FB_IP2 77
#define P4_ETH_FB_IP3 1
#define P4_ETH_FB_MASK3 252

enum P4NetKind : uint8_t { P4_NET_UNKNOWN = 0, P4_NET_ETH = 1, P4_NET_WIFI = 2 };
static P4NetKind g_p4_net_kind = P4_NET_UNKNOWN;
static bool g_p4_eth_started = false;
static volatile bool g_p4_eth_link = false;
static volatile bool g_p4_eth_has_ip = false;
static volatile bool g_p4_eth_fallback = false;
static uint32_t g_p4_eth_last_begin_ms = 0;
static uint32_t g_p4_eth_link_up_ms = 0;
static bool g_p4_hosted_prepared = false;

static bool p4IsEth() { return g_p4_net_kind == P4_NET_ETH; }

// ---- MDIO bit-bang (IEEE 802.3 clause 22 read) ----
static void p4_mdio_write_bit(int mdc, int mdio, int bit) {
  pinMode(mdio, OUTPUT);
  digitalWrite(mdio, bit ? HIGH : LOW);
  delayMicroseconds(2);
  digitalWrite(mdc, HIGH);
  delayMicroseconds(2);
  digitalWrite(mdc, LOW);
  delayMicroseconds(2);
}

static int p4_mdio_read_bit(int mdc, int mdio) {
  pinMode(mdio, INPUT_PULLUP);
  delayMicroseconds(2);
  digitalWrite(mdc, HIGH);
  delayMicroseconds(2);
  const int v = digitalRead(mdio) ? 1 : 0;
  digitalWrite(mdc, LOW);
  delayMicroseconds(2);
  return v;
}

static uint16_t p4_mdio_read(uint8_t phy, uint8_t reg) {
  const int mdc = P4_ETH_MDC, mdio = P4_ETH_MDIO;
  pinMode(mdc, OUTPUT);
  digitalWrite(mdc, LOW);
  for (int i = 0; i < 32; i++) p4_mdio_write_bit(mdc, mdio, 1);   // preamble
  p4_mdio_write_bit(mdc, mdio, 0);                                // START = 01
  p4_mdio_write_bit(mdc, mdio, 1);
  p4_mdio_write_bit(mdc, mdio, 1);                                // OPCODE = 10 (read)
  p4_mdio_write_bit(mdc, mdio, 0);
  for (int i = 4; i >= 0; i--) p4_mdio_write_bit(mdc, mdio, (phy >> i) & 1);
  for (int i = 4; i >= 0; i--) p4_mdio_write_bit(mdc, mdio, (reg >> i) & 1);
  pinMode(mdio, INPUT_PULLUP);                                     // turnaround
  for (int i = 0; i < 2; i++) {
    delayMicroseconds(2); digitalWrite(mdc, HIGH);
    delayMicroseconds(2); digitalWrite(mdc, LOW);
    delayMicroseconds(2);
  }
  uint16_t v = 0;
  for (int i = 15; i >= 0; i--) v = (uint16_t)((v << 1) | p4_mdio_read_bit(mdc, mdio));
  return v;
}

// Probe the IP101 PHY on GPIO31/52/51. Returns true only for a plausible PHY ID
// (the Wi-Fi boards leave these pins unconnected -> 0xFFFF / 0x0000).
static bool p4_probe_eth_phy() {
  pinMode(P4_ETH_RST, OUTPUT);
  digitalWrite(P4_ETH_RST, HIGH);          // PHY reset is active-low: release
  pinMode(P4_ETH_MDC, OUTPUT);
  digitalWrite(P4_ETH_MDC, LOW);
  pinMode(P4_ETH_MDIO, INPUT_PULLUP);
  delay(20);
  const uint16_t id1a = p4_mdio_read(P4_ETH_PHY_ADDR, 2);
  const uint16_t id1b = p4_mdio_read(P4_ETH_PHY_ADDR, 2);
  const uint16_t id2 = p4_mdio_read(P4_ETH_PHY_ADDR, 3);
  pinMode(P4_ETH_MDC, INPUT);
  pinMode(P4_ETH_MDIO, INPUT);
  pinMode(P4_ETH_RST, INPUT);
  bool ok = false;
  if (id1a == id1b && id1a != 0xFFFFu && id1a != 0x0000u) {
    ok = (id1a == 0x0243u) || (id2 != 0xFFFFu && id2 != 0x0000u);
  }
  Serial.printf("[net] P4 PHY probe: PHYID1=0x%04X PHYID2=0x%04X -> %s\n",
                (unsigned)id1a, (unsigned)id2, ok ? "ETH-M (IP101)" : "no PHY -> Wi-Fi board");
  return ok;
}

static bool p4_eth_begin() {
  g_p4_eth_last_begin_ms = millis();
  const bool ok = ETH.begin(ETH_PHY_IP101, P4_ETH_PHY_ADDR, P4_ETH_MDC, P4_ETH_MDIO,
                            P4_ETH_RST, EMAC_CLK_EXT_IN);
  g_p4_eth_started = ok;
  Serial.printf("[net] ETH.begin(IP101) -> %s\n", ok ? "ok" : "failed (retry in 3s)");
  return ok;
}

// ETH link / DHCP supervision (call from loop()).
static void p4NetPoll() {
  if (!p4IsEth()) return;
  const uint32_t now = millis();
  if (!g_p4_eth_started) {
    if (now - g_p4_eth_last_begin_ms >= 3000u) p4_eth_begin();
    return;
  }
  const bool link = ETH.linkUp();
  if (link != g_p4_eth_link) {
    g_p4_eth_link = link;
    g_p4_eth_has_ip = false;
    g_p4_eth_fallback = false;
    g_p4_eth_link_up_ms = link ? now : 0u;
    Serial.printf("[net] ETH link %s\n", link ? "up" : "down");
  }
  const IPAddress ip = ETH.localIP();
  const bool has = link && !(ip == IPAddress(0, 0, 0, 0));
  if (has) {
    g_p4_eth_has_ip = true;
    return;
  }
  g_p4_eth_has_ip = false;
  if (link && !g_p4_eth_fallback && g_p4_eth_link_up_ms &&
      (uint32_t)(now - g_p4_eth_link_up_ms) >= P4_ETH_DHCP_TIMEOUT_MS) {
    ETH.config(IPAddress(P4_ETH_FB_IP0, P4_ETH_FB_IP1, P4_ETH_FB_IP2, P4_ETH_FB_IP3),
               IPAddress(P4_ETH_FB_IP0, P4_ETH_FB_IP1, P4_ETH_FB_IP2, P4_ETH_FB_IP3),
               IPAddress(255, 255, 255, P4_ETH_FB_MASK3));
    g_p4_eth_fallback = true;
    Serial.println("[net] ETH DHCP timeout -> DIRECT fallback 192.168.77.1/30 (PC: 192.168.77.2/30)");
  }
}

// Called once from setup(): detect the board and bring up the right backend's pins/PHY.
// Returns true = wired Ethernet, false = ESP-Hosted Wi-Fi (then the sketch runs the normal
// WiFi.mode(AP_STA)/softAP/begin sequence).
static bool p4NetBegin() {
  if (p4_probe_eth_phy()) {
    g_p4_net_kind = P4_NET_ETH;
    p4_eth_begin();
    return true;
  }
  g_p4_net_kind = P4_NET_WIFI;
#if P4_HAVE_HOSTED
  hostedSetPins(P4_HOSTED_CLK, P4_HOSTED_CMD, P4_HOSTED_D0, P4_HOSTED_D1,
                P4_HOSTED_D2, P4_HOSTED_D3, P4_HOSTED_RST);
#endif
#if defined(P4_VARIANT_32M)
  // 32MB image is used on ETH-M and on the ESP32-P4-WIFI6-DB (C5): C5 wiring wants 20 MHz SDIO
  hostedSetSdioClock(P4_SDIO_CLK_KHZ_C5);
#endif
  g_p4_hosted_prepared = true;
  return false;
}

#endif  // CONFIG_IDF_TARGET_ESP32P4
