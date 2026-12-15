/*
 * ESP32-C3 SuperMini - passive 2.4 GHz 802.11 sniffer / channel analyser
 *
 * One radio does two jobs:
 *   1) open a softAP ("ESP32-SNIFFER") serving the web dashboard. The home
 *      channel (default 6) is NVS-persisted; the AP starts on it at boot and
 *      is the channel it returns to.
 *   2) promiscuous capture on the current channel, parsed into bounded
 *      in-memory state (512-frame ring, up to 64 BSSIDs, 32-slot SSID pool,
 *      nominal 1 s rate buckets (128 stored samples)) exposed via a small
 *      JSON HTTP API.
 *
 * S3 milestone: channel sweep 1-13. A loop()-tick state machine hops the AP
 * (esp_wifi_set_channel) sequentially through channels 1..13, ~500 ms settle
 * then a dwell (2-10 s, default 4) of capture per channel. The promiscuous RX
 * callback buckets frames into the current sweep channel via the volatile
 * g_sw_active variable (0 = off, 1..13 = sweep channel, 128+ch = pre-sweep
 * baseline observation). Per-channel metrics: frames, frame rate, distinct
 * BSSIDs (cap 32), distinct SSIDs, security mix (open/wpa2/wpa3/other from
 * beacon IEs), strongest-BSSID RSSI (max + mean), RTS/CTS/ACK count, and
 * activity_pct = fraction of the dwell during which at least one frame was
 * seen within the last 250 ms - an occupancy estimate, NOT a noise floor.
 * New/moved BSSIDs are detected vs the previous sweep (RAM); the first sweep
 * builds its baseline from a ~5 s pre-sweep observation on the home channel.
 * S4 milestone: event/anomaly engine. NEW_SSID (a (bssid,ssid) pair seen for
 * the first time since boot; pairs seen during the first EVENT_NEWSSID_GRACE_MS
 * are silently baselined), DEAUTH_BURST (EVENT_DEAUTH_BURST_N deauth mgmt
 * frames, subtype 0x0C, from one BSSID within EVENT_DEAUTH_WINDOW_MS) and
 * RATE_SPIKE (current 1 s bucket > EVENT_SPIKE_RATIO_NUM x the trailing
 * EVENT_SPIKE_BASE_S baseline rate) are derived inside the existing
 * promiscuous frame path - no new capture machinery, no extra WiFi overhead.
 * A 32-entry in-RAM ring (< 4 KB) persists to LittleFS "/events.json" (JSON
 * array, newest last; capped at EVENT_FILE_MAX_BYTES, oldest truncated;
 * write-through debounced at EVENT_FLUSH_DEBOUNCE_MS).
 * S5 milestone: session capture + CSV/JSON export. One open session at a
 * time ("session start" / "session stop" / "session list" on the serial
 * console AND /api/session/start|stop|list); state at /api/session; closed
 * sessions persist to LittleFS as /sN.json + /sN.csv (monotonic id counter
 * in /sess.idx, newest 3 closed kept), built from snapshots of the EXISTING
 * bounded structures (g_bss rows, g_ssid pool, event ring, sweep channel
 * counters) - no new unbounded stores. While a session is open its snapshot
 * is rewritten every 60 s (loop() millis() debounce, same pattern as the S4
 * 5 s events flush) via tmp+rename, which littleFS executes atomically.
 * Export: /api/session/export?fmt=csv|json&id=N streams the files with
 * Content-Disposition attachment (bounded heap). No new RTOS tasks; no
 * littleFS writes on the frame-callback path.
 * S6 milestone: offline OUI vendor table + client tracker. A generated,
 * PROGMEM-resident, sorted IEEE OUI table (>= 512 prefixes; 3831 shipped,
 * generated from standards-oui.ieee.org oui.csv with per-vendor caps) is
 * resolved by bsearch with zero network access. An optional bounded
 * LittleFS overlay (/oui.csv, "AA:BB:CC,Vendor Name", max 1024 entries) is
 * loaded once at boot (loop context, malloc'd only when the file exists so
 * baseline .bss is unaffected) and consulted BEFORE the PROGMEM table.
 * DATA frames whose TA (addr2) differs from the parsed BSSID are stations
 * talking through an AP: they enter a bounded 48-entry client table (LRU
 * overwrite on full, same semantics as the frame ring) updated O(1) per
 * frame inside the existing promiscuous critical section. Per client: mac,
 * first/last ms, frames, RSSI last/min/max + avg accumulator, most-seen
 * AP BSSID (top-2 counters) and the OUI hit flag. Exposed via
 * /api/clients + the 'clients' serial command; 'oui' prints table hits /
 * misses / overlay_count. No per-client RSSI history ring: /api/rssi
 * remains BSSID-only (its history lives in g_bss rows; clients carry
 * scalar rmin/avg/rmax only - documented design choice).
 * Serial console (USB-Serial-JTAG, CRLF, case-insensitive):
 *   sweep [dwell_s] | sweep stop | home | ch N | diag | events | events clear
 *   | session [start|stop|list] | clients | beacons | oui
 * API (additive): /api/sweep, /api/sweep/start?dwell=N, /api/sweep/stop,
 * /api/events, /api/session, /api/session/start, /api/session/stop,
 * /api/session/list, /api/session/export, /api/clients, /api/beacons.
 * S7 (passive beacon quality): per-BSS telemetry on the existing beacon
 * classification (t==0,s==8): TSF-clock inter-beacon gap (largest gap,
 * saturating missed-beacon estimate from gap>3x interval ONLY - S7-fix1:
 * seqctl decode fixed and seq used purely as a retransmit/duplicate filter,
 * the old seq-delta missed path was a spec double-add and is removed)
 * and a saturating backward/anomalous-TSF jump counter.
 * Health bands (ok/degraded/poor) are computed at query time from the
 * counters; a POOR edge crossing emits one bounded 60 s rate-limited
 * "beacon_poor" event per BSSID. Exposed via /api/beacons + 'beacons'.
 * All updates are O(1) integer struct writes inside the existing promiscuous
 * critical section - no new tasks, no LittleFS on the frame path.
 *
 * Capture uses the esp_wifi promiscuous API available in the IDF floor used
 * by arduino-esp32 2.0.17 (IDF 4.4 base):
 *     wifi_promiscuous_filter_t f = { WIFI_PROMIS_FILTER_MASK_ALL };
 *     esp_wifi_set_promiscuous_filter(&f);
 *     esp_wifi_set_promiscuous_rx_cb(promiscuous_cb);   // void(void*, wifi_promiscuous_pkt_type_t)
 *     esp_wifi_set_promiscuous(true);
 * The callback buffer is wifi_promiscuous_pkt_t* (wifi_pkt_rx_ctrl_t rx_ctrl then
 * payload). We read rx_ctrl.rssi (dBm), rx_ctrl.sig_len (frame length incl. the
 * 4-byte FCS - subtract 4), rx_ctrl.channel, rx_ctrl.rate, rx_ctrl.sig_mode.
 *
 * No libraries beyond the built-in WiFi / WebServer / LittleFS / NVS.
 * Single-core FreeRTOS: the capture callback only does bounded state updates
 * under a short portMUX critical section (no allocation, no I/O), so it does
 * not starve the web link.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WebServer.h>
#include <LittleFS.h>
#include "esp_wifi.h"
#include "nvs.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

// ----------------------------- configuration -----------------------------
#define FW_VERSION    "0.7.0-beacons"
#define CHIP_NAME     "ESP32-C3"
#define AP_SSID       "ESP32-SNIFFER"
#define AP_CHANNEL    6      // default home channel (NVS may hold 1..13)
#define BTN_PIN       9
#define MONITOR_BAUD  115200

#define RING_SIZE     512
#define BSS_MAX       64
#define RSSI_HIST     128
#define SSID_MAX      32
#define SSID_MAXLEN   32
#define RATE_SLOTS    128

// sweep 1-13
#define SETTLE_MS     500    // radio settle after each channel hop
#define PRIME_MS      5000   // first-sweep baseline observation on home channel
#define SWEEP_BSS_CAP 32     // distinct BSSIDs tracked per sweep channel
#define SWEEP_LIST_CAP 16    // max new/moved entries reported

// event/anomaly engine (S4) - owner-tunable thresholds
#define EVENT_RING_SIZE       32      // in-RAM ring (40 B/event -> 1.25 KB)
#define EVENT_FILE_MAX_BYTES  16384   // \events.json cap; oldest truncated on overflow
#define EVENT_FLUSH_DEBOUNCE_MS 5000  // write-through flush at most once per period
#define EVENT_NEWSSID_GRACE_MS 60000  // pairs first seen inside this window are silently baselined
#define EVENT_DEAUTH_BURST_N  3       // deauths from one BSSID ...
#define EVENT_DEAUTH_WINDOW_MS 10000  // ... within this window -> DEAUTH_BURST
#define EVENT_SPIKE_RATIO_NUM 2       // current 1 s bucket > 2 x baseline -> RATE_SPIKE
#define EVENT_SPIKE_BASE_S    60      // trailing baseline window (1 s buckets)
#define EVENT_SPIKE_MIN_S     15      // no spike event before this much baseline data
#define EVENT_SPIKE_REARM_MS  15000   // re-arm delay after a spike event (no flooding)
#define EVENT_PAIR_CAP        32      // (bssid,ssid) dedup table
#define EVENT_DEAUTH_CAP      16      // per-BSSID deauth burst trackers
#define EVENT_FILE          "/events.json"

// S7 passive beacon-quality analysis (integer ms/us arithmetic only; the
// per-beacon path stays O(1) under g_mux). Health bands are computed at
// QUERY time from the saturating counters below - never stored.
#define BEACON_OK_MISS_ABS      2         // OK band: missed <= max(2, 5% of beacons)
#define BEACON_OK_MISS_PCT      5         // ... percent of beacons seen
#define BEACON_DEGRADED_PCT     25        // DEGRADED band: missed <= 25% estimate
#define BEACON_GAP_MISS_FACTOR  3         // tsf-gap > 3 x interval -> missed estimate
#define BEACON_TSF_JUMP_FACTOR  5         // tsf-gap > 5 x interval with no seq move -> jump
#define BEACON_MISS_MAX         32767u    // 15-bit saturating missed-beacon estimate
#define BEACON_TSF_JUMP_MAX     15u       // 4-bit saturating TSF-jump counter
#define BEACON_COUNT_MAX        65535u    // 16-bit saturating beacon rx counter
#define BEACON_GAP_MAX_CAP_MS   65535u    // 16-bit saturating largest-gap record
#define BEACON_EVENT_MIN_MS     60000u    // per-BSS beacon_poor event rate limit (60 s)
#define BEACON_RL_CAP           8         // bounded rate-limit table (no per-BSS timestamp)
#define BEACON_ROWS_CAP         32        // /api/beacons + console row cap (worst-first)

// session capture + export (S5)
#define SESSION_FILE_MAX_BYTES    65536  // per-file cap for /sN.json and /sN.csv
#define SESSION_FLUSH_DEBOUNCE_MS 60000  // open-session rewrite period (loop millis() gate)
#define SESSION_KEEP              3      // newest closed sessions retained
#define SESSION_CSV_BSS_CAP       64     // flat CSV rows, one per BSS (== BSS_MAX)
#define SESSION_IDX_FILE          "/sess.idx"

// client tracker + OUI vendor resolution (S6)
#define MAX_CLIENTS          48        // bounded station table; LRU overwrite when full
#define OUI_OVERLAY_MAX      1024      // /oui.csv override entries (heap, only when file exists)
#define OUI_OVERLAY_FILE     "/oui.csv"
#define OUI_OVERLAY_MAXBYTES 65536     // overlay file sanity cap
#define OUI_NAME_MAX         32        // overlay vendor name length (PROGMEM pool allows 48)

// ----------------------------- S9: device panel + presets + status LED -----
// LED pin: GPIO8 - documented assumption (SuperMini clone standard). The repo
// never touched any LED before this milestone; nothing in the tree allocates
// GPIO8. All digitalWrite(LED_PIN,...) happens in loop() via led_tick() -
// hard ban on per-frame GPIO writes.
#define LED_PIN              8
#define LED_MODE_IDLE        0   // capture on, idle: double-blink every 4 s
#define LED_MODE_SWEEP       1   // sweep active: 1 short tick per channel step
#define LED_MODE_BURST       2   // rate_burst (pps>100 edge): <=1 flash/2 s
#define LED_MODE_REC         3   // session REC: triple pulse every 30 s
#define LED_BLINK_MS         120 // on-time for a single LED tick
#define IDLE_BLINK_PERIOD_MS 4000
#define REC_PERIOD_MS        30000
#define BURST_COOLDOWN_MS    2000
#define PPS_BURST_EDGE       100 // >100 pps enters rate_burst LED mode

// /presets.json: 3 slots, atomic tmp+rename (reusing the session pattern),
// loaded at boot into the static struct below. File stays <1 KB.
#define PRESET_FILE          "/presets.json"
#define PRESET_N             3
#define PRESET_NAME_LEN      12  // incl. NUL -> 11 usable chars

// ----------------------------- bounded state -----------------------------
enum { SEC_OPEN=0, SEC_WEP, SEC_WPA, SEC_WPA2, SEC_WPA3, SEC_WPA2_3, SEC_ENT, SEC_UNKNOWN };
static const char* const sec_name[] = {"OPEN","WEP","WPA","WPA2","WPA3","WPA2-3","ENT","?"};

struct RingEntry {
  uint32_t ts;      // uptime ms
  uint8_t  ch;
  int8_t   rssi;    // dBm
  uint8_t  type;    // 0 mgmt / 1 ctrl / 2 data / 3 other
  uint8_t  subtype;
  uint16_t rate;    // raw PHY rate code (11b/g)
  uint8_t  phy;     // sig_mode: 0 11b/g, 1 11n, 3 11ac
  uint8_t  src[6];
  uint8_t  bssid[6];
  uint8_t  ssid_idx; // 255 = none
};

struct SSIDEntry {
  uint8_t len;
  uint8_t data[SSID_MAXLEN];
  uint8_t used;
};

struct BSS {
  uint8_t  mac[6];
  uint8_t  used;
  uint8_t  ssid_idx;
  uint8_t  sec;
  int8_t   rssi;    // live (latest beacon/probe-resp), -127 = unknown
  int8_t   rmin;    // 127 = unknown
  int8_t   rmax;    // -127 = unknown
  uint32_t bc_tsf_lo; // S7: TSF us low-32 of last received beacon (fills the
                      // alignment hole before rsum - zero added struct bytes)
  int64_t  rsum;    // sum over mgmt RSSI samples
  uint32_t rsum_n;  // mgmt RSSI sample count
  uint32_t frames;  // total frames seen for this bssid
  uint32_t first_ms;
  uint32_t last_ms;
  uint16_t beacon_int; // raw field (units of 1.024 ms)
  uint8_t  ch;         // channel of the last frame seen for this BSS (S5; 0 = unknown)
  // ---- S7 beacon telemetry (packed into existing padding: +8 B/entry).
  // Counters saturate; health is computed at query time, never stored.
  // Width deviations from the stage spec are RAM-gate forced (see report):
  // seq needs only its 12 bits, jumps saturates well below 255, missed is
  // capped at 32767 (>> 25% of any useful observation window).
  uint16_t bc_missed:15;      // saturating missed-beacon estimate
  uint16_t bc_poor_latched:1; // edge-trigger flag: POOR event already emitted
  uint16_t bc_last_seq:12;    // beacon seq of last rx (12-bit field, wrap-safe deltas)
  uint16_t bc_tsf_jumps:4;    // saturating backward/anomalous TSF count
  uint16_t bc_gap_max_ms;     // largest inter-beacon gap (AP clock, ms; sat 65535)
  uint16_t bc_count;          // beacons received (sat 65535); 0 = none seen yet
  int8_t   hist[RSSI_HIST];
  uint8_t  hist_head;
  uint8_t  hist_count;
};

// Per-BSSID record inside a sweep channel (or the pre-sweep baseline).
struct SweepBss {
  uint8_t mac[6];
  int8_t  rmax;      // strongest RSSI seen (mgmt beacon/probe-resp), -127 none
  uint8_t sec;       // last parsed security (SEC_*)
  uint8_t ssid_idx;  // 255 = none
  uint8_t used;
};

// Per sweep-channel raw counters (finalized values are computed on demand).
struct SweepCh {
  uint32_t frames;      // all frame types bucketed on this channel during dwell
  uint32_t ctrl;        // RTS/CTS/ACK frames
  uint32_t active_ms;   // ms of the dwell with a frame within the last 250 ms
  uint32_t ssid_mask;   // bits over the global 32-slot SSID pool
  SweepBss bss[SWEEP_BSS_CAP];
  uint8_t  bss_n;
};

// Derived, per-channel metric snapshot used for logging + JSON.
struct ChMetrics {
  uint32_t frames;
  uint32_t ctrl;
  uint16_t rate;        // frames/s over the (elapsed) dwell
  uint8_t  act;         // activity % 0..100 (occupancy estimate)
  uint8_t  bssids;
  uint8_t  ssids;
  uint8_t  sec_open, sec_wpa2, sec_wpa3, sec_other;
  int8_t   rmax, ravg;  // strongest-BSSID RSSI max / mean, -127 = none
};

static RingEntry  g_ring[RING_SIZE];
// S7 regression guard: beacon telemetry must fit the pre-existing padding
// holes (+8 B/entry budget; g_bss + shared snap_bss are the only BSS arrays).
static_assert(sizeof(BSS) == 184, "S7: BSS beacon fields exceeded the +8 B/entry RAM budget");
static volatile uint32_t g_ring_head = 0;   // next write index
static volatile uint32_t g_ring_total = 0;  // total frames ever written

static BSS        g_bss[BSS_MAX];
static SSIDEntry  g_ssid[SSID_MAX];
static volatile uint8_t g_ssid_used = 0;
// S7: shared loop-task snapshot scratch (see handle_ssids comment; sized once,
// reused by /api/ssids, /api/beacons and the 'beacons' console command).
static BSS        snap_bss[BSS_MAX];
static SSIDEntry  snap_ssid[SSID_MAX];

static volatile uint32_t g_total   = 0;
static volatile uint32_t g_dropped = 0;     // ring overwrites (events after RING_SIZE writes)
static uint32_t  g_type_cnt[4];
static uint32_t  g_sub_cnt[4][16];

static uint16_t  g_rate[RATE_SLOTS];
static volatile uint32_t  g_rate_idx = 0;
static volatile uint32_t  g_rate_in_progress = 0;
static uint32_t  g_rate_bucket_start = 0;
static uint32_t  g_rate_window_ms = 0;

static portMUX_TYPE g_mux = portMUX_INITIALIZER_UNLOCKED;

static uint8_t  g_ap_mac[6] = {0};
static char     g_ap_mac_str[18] = "00:00:00:00:00:00";
static String   g_ap_ip = "192.168.4.1";
static uint8_t  g_channel = AP_CHANNEL;
static uint8_t  g_home_ch = AP_CHANNEL;   // NVS-persisted home channel (1..13)
static bool     g_promisc = false;

WebServer server(80);

// ----------------------------- sweep state -------------------------------
enum { SW_IDLE=0, SW_PRIME, SW_SETTLE, SW_DWELL, SW_HOME, SW_DONE };
enum { HA_NONE=0, HA_BEGIN_SWEEP, HA_DONE, HA_ABORT };
static volatile uint8_t g_sw_state = SW_IDLE;
static volatile uint8_t g_sw_ch = 0;        // channel being settled / captured
static volatile uint8_t g_sw_active = 0;    // 0 off, 1..13 sweep ch, 128+ch baseline
static volatile uint8_t g_sw_home_action = HA_NONE; // where SW_HOME settles to
static volatile uint32_t g_sw_last_frame_ms = 0;    // last frame bucketed this dwell
static uint32_t g_sw_start_ms = 0;          // uptime ms at sweep start
static uint32_t g_sw_phase_ms = 0;          // uptime ms at current phase start
static uint32_t g_sw_done_ms = 0;           // duration of last completed sweep
static uint32_t g_sw_tick_ms = 0;           // last activity-accumulation tick
static uint8_t  g_sw_dwell_s = 4;
static uint8_t  g_quietest = 0;             // 0 until a sweep completes
static bool     g_have_baseline = false;    // previous-sweep baseline available

static SweepCh   g_sweep_ch[13];            // raw per-channel counters (13 ch)
static SweepBss  g_base[13][SWEEP_BSS_CAP]; // baseline BSSIDs per channel
static uint8_t   g_base_n[13];

static uint8_t g_new_mac[SWEEP_LIST_CAP][6];
static uint8_t g_new_ssid[SWEEP_LIST_CAP];
static uint8_t g_new_ch[SWEEP_LIST_CAP];
static uint8_t g_new_n = 0;
static uint8_t g_moved_mac[SWEEP_LIST_CAP][6];
static uint8_t g_moved_from[SWEEP_LIST_CAP];
static uint8_t g_moved_to[SWEEP_LIST_CAP];
static uint8_t g_moved_n = 0;

// ----------------------------- event engine (S4) -------------------------
// Bounded event/anomaly engine; thresholds in the #define block above.
// Detection hooks the existing promiscuous frame path: ev_detect() is called
// from the RX callback under g_mux (no new capture machinery, no extra WiFi
// overhead). The in-RAM ring (32 x 40 B < 4 KB) persists to LittleFS
// "/events.json" (JSON array, newest last) with a 5 s write-through debounce;
// the file is capped at EVENT_FILE_MAX_BYTES (oldest truncated on overflow).
static void hexmac(const uint8_t* m, char out[18]);      // fwd (helpers below)
static void appendSsid(String& s, const uint8_t* d, uint8_t len); // fwd (helpers below)
enum { EV_NEW_SSID=1, EV_DEAUTH_BURST=2, EV_RATE_SPIKE=3, EV_BEACON_POOR=4 };
static const char* ev_type_name(uint8_t t){
  switch (t){
    case EV_NEW_SSID:     return "new_ssid";
    case EV_DEAUTH_BURST: return "deauth_burst";
    case EV_RATE_SPIKE:   return "rate_spike";
    case EV_BEACON_POOR:  return "beacon_poor";
    default:              return "unknown";
  }
}
struct EvEntry {
  uint32_t ts_s;      // seconds since boot
  uint8_t  type;      // EV_*
  uint8_t  ch;        // 1-13, 0 if unknown
  char     detail[32]; // up to 31 chars + NUL
};
struct EvPair {       // (bssid,ssid) dedup; ssid_idx 255 = hidden (no SSID IE)
  uint8_t mac[6];
  uint8_t ssid_idx;
  uint8_t used;
};
struct EvDeauth {     // per-BSSID deauth burst tracker
  uint8_t  mac[6];
  uint32_t last_ms;
  uint8_t  cnt;
  uint8_t  used;
};

static EvEntry   g_ev_ring[EVENT_RING_SIZE];
static volatile uint32_t g_ev_head = 0;    // next write index
static volatile uint8_t  g_ev_fill = 0;    // 0..EVENT_RING_SIZE
static volatile uint8_t  g_ev_pending = 0; // write-through pending
static uint32_t  g_ev_last_flush_ms = 0;
static EvPair    g_ev_pair[EVENT_PAIR_CAP];
static uint8_t   g_ev_baseline_cnt = 0;    // distinct pairs baselined during the grace window
static EvDeauth  g_ev_deauth[EVENT_DEAUTH_CAP];
static uint32_t  g_ev_last_spike_ms = 0;
static uint8_t   g_ev_loaded_boot = 0;     // events loaded from LittleFS at boot

// ----------------------------- S9: status LED + presets state -------------
// All of the below is touched ONLY from loop()/HTTP/console context (single
// thread) - never from the promiscuous RX callback. LED outputs are emitted
// exclusively by led_tick(), called from loop().
static uint8_t   g_led_pin = LED_PIN;
static bool      g_led_state = false;      // last written output level
static uint8_t   g_led_mode = LED_MODE_IDLE;
static uint32_t  g_led_phase_start = 0;    // uptime ms at current phase start
static uint8_t   g_led_pending_off = 0;    // 1 = a blink off is scheduled
static uint32_t  g_led_next_off_ms = 0;    // when to execute the pending off
static uint8_t   g_led_last_sw_ch = 0;     // last sweep channel we ticked on
static uint8_t   g_led_pps_high = 0;       // pps was > PPS_BURST_EDGE last second
static uint8_t   g_led_burst_armed = 0;    // rising edge -> flash once
static uint32_t  g_led_last_pps = 0;       // last committed 1 s pps sample
static bool      g_led_enabled = true;     // persisted in presets.json ('led on|off')

static struct {
  char  name[PRESET_NAME_LEN];
  uint8_t ch;
  uint8_t used;
} g_preset[PRESET_N];
static uint8_t  g_preset_active = 0xff;  // 0..2 active slot, 0xff = none

// S7: bounded per-BSSID beacon_poor rate-limit table (counter+timestamp,
// scanned only on a POOR edge crossing, never per frame). last_ms==0 = free.
struct BcRL { uint8_t mac[6]; uint8_t pad[2]; uint32_t last_ms; };
static BcRL g_bc_rl[BEACON_RL_CAP];

// --------------------------- session logging (S5) -------------------------
// One active session at a time; all updates from loop()/HTTP/console context
// (single-threaded loop task) - the frame callback only touches g_total.
static bool     g_sess_active = false;
static uint32_t g_sess_start_ms = 0;       // uptime ms at start
static uint32_t g_sess_total0 = 0;         // g_total at start
static uint8_t  g_sess_open_id = 0;        // id reserved for the open session
static uint8_t  g_sess_last_closed = 0;    // last closed id (from /sess.idx)
static uint32_t g_sess_last_flush_ms = 0;  // 60 s open-snapshot flush gate

// Called with g_mux held. Overwrites the oldest event when full (ring semantics).
static void ev_push(uint8_t type, uint8_t ch, const char* det, uint32_t now_ms){
  EvEntry e;
  e.ts_s = now_ms / 1000;
  e.type = type;
  e.ch = (ch >= 1 && ch <= 13) ? ch : 0;
  if (det) strncpy(e.detail, det, sizeof(e.detail) - 1);
  e.detail[sizeof(e.detail) - 1] = '\0';
  g_ev_ring[g_ev_head] = e;
  g_ev_head = (g_ev_head + 1) % EVENT_RING_SIZE;
  if (g_ev_fill < EVENT_RING_SIZE) g_ev_fill++;
  g_ev_pending = 1;
}
// Called with g_mux held. NEW_SSID: a (bssid,ssid) pair seen for the first
// time since boot; pairs first seen during the grace window are silently
// baselined (counted, reported on the diag line).
static void ev_pair_check(const uint8_t* mac, uint8_t key, uint8_t ch, uint8_t sslen, uint8_t ssid_idx, uint32_t now_ms){
  for (int i = 0; i < EVENT_PAIR_CAP; i++){
    if (g_ev_pair[i].used && !memcmp(g_ev_pair[i].mac, mac, 6) && g_ev_pair[i].ssid_idx == key)
      return;                                 // pair already known
  }
  int fi = -1;
  for (int i = 0; i < EVENT_PAIR_CAP; i++) if (!g_ev_pair[i].used){ fi = i; break; }
  if (fi < 0) return;                         // dedup table full: silently skip
  g_ev_pair[fi].used = 1;
  g_ev_pair[fi].ssid_idx = key;
  memcpy(g_ev_pair[fi].mac, mac, 6);
  if (now_ms < EVENT_NEWSSID_GRACE_MS){
    g_ev_baseline_cnt++;                      // silently baseline during the grace window
    return;
  }
  char det[32];
  if (sslen > 0){
    uint8_t l = (ssid_idx < SSID_MAX && g_ssid[ssid_idx].used) ? g_ssid[ssid_idx].len : 0;
    if (l > 31) l = 31;
    memcpy(det, g_ssid[ssid_idx].data, l);
    det[l] = '\0';
  } else {
    strcpy(det, "hidden");
  }
  ev_push(EV_NEW_SSID, ch, det, now_ms);
}
// Called with g_mux held. DEAUTH_BURST: EVENT_DEAUTH_BURST_N deauth mgmt
// frames (subtype 0x0C) from one BSSID within EVENT_DEAUTH_WINDOW_MS; one
// event per burst (counter resets + re-arms after the window).
static void ev_deauth_hit(const uint8_t* mac, uint8_t ch, uint32_t now_ms){
  EvDeauth* t = nullptr;
  int fi = -1;
  for (int i = 0; i < EVENT_DEAUTH_CAP; i++){
    if (g_ev_deauth[i].used){
      if (!memcmp(g_ev_deauth[i].mac, mac, 6)) t = &g_ev_deauth[i];
      break;
    } else if (fi < 0) fi = i;
  }
  if (!t){
    if (fi < 0) return;                       // trackers full: silently skip
    t = &g_ev_deauth[fi];
    memset(t, 0, sizeof(*t));
    memcpy(t->mac, mac, 6);
    t->used = 1;
  }
  if (now_ms - t->last_ms > EVENT_DEAUTH_WINDOW_MS) t->cnt = 0; // window elapsed: re-arm
  t->last_ms = now_ms;
  t->cnt++;
  if (t->cnt >= EVENT_DEAUTH_BURST_N){
    char det[18];
    hexmac(mac, det);
    ev_push(EV_DEAUTH_BURST, ch, det, now_ms);
    t->cnt = 0;
  }
}
// Called with g_mux held from the promiscuous RX callback.
static void ev_detect(uint8_t* f, uint16_t len, uint8_t type, uint8_t subtype,
                      const uint8_t* bssid, bool bssid_set, uint8_t ch,
                      uint8_t ssid_idx, uint8_t sslen, uint32_t now_ms){
  // NEW_SSID: beacon (8) / probe-resp (5) carrying a BSSID; hidden SSID -> key 255.
  if (type == 0 && (subtype == 5 || subtype == 8) && bssid_set){
    uint8_t key;
    if (sslen > 0){
      if (ssid_idx == 255) return;            // SSID pool full: nothing to key on
      key = ssid_idx;
    } else {
      key = 255;
    }
    ev_pair_check(bssid, key, ch, sslen, ssid_idx, now_ms);
  }
  // DEAUTH_BURST: deauth mgmt frames. BSSID = addr3 (f+16); fall back to the
  // transmitter addr2 (f+10) when addr3 is all zeros.
  if (type == 0 && subtype == 0x0C && len >= 24){
    uint8_t db[6];
    memcpy(db, f + 16, 6);
    bool nz = false;
    for (int i = 0; i < 6; i++) if (db[i]) nz = true;
    if (!nz){
      memcpy(db, f + 10, 6);
      nz = false;
      for (int i = 0; i < 6; i++) if (db[i]) nz = true;
    }
    if (nz && (db[0] & 0x01) == 0) ev_deauth_hit(db, ch, now_ms);
  }
}
// ---- S7 beacon-quality helpers (called with g_mux held from the RX path;
// pure integer struct writes - no LittleFS, no allocation, no floats). ----
// Health bands are computed at QUERY time (never stored):
//   OK: missed <= max(BEACON_OK_MISS_ABS, BEACON_OK_MISS_PCT% of beacons)
//       AND no TSF jumps ever (spec's "last window" is cumulative here -
//       a windowed variant would need per-BSS timestamps we cannot afford).
//   DEGRADED: missed <= BEACON_DEGRADED_PCT% of beacons. POOR: beyond.
// Returns 0=ok 1=degraded 2=poor. count==0 (no beacon yet) => ok/neutral.
static uint8_t bc_health_of(uint16_t count, uint16_t missed, uint16_t jumps){
  if (count == 0) return 0;
  uint32_t ok_n = (uint32_t)count * BEACON_OK_MISS_PCT / 100u;
  if (ok_n < BEACON_OK_MISS_ABS) ok_n = BEACON_OK_MISS_ABS;
  if (missed <= ok_n && jumps == 0) return 0;
  uint32_t deg_n = (uint32_t)count * BEACON_DEGRADED_PCT / 100u;
  if (missed <= deg_n) return 1;
  return 2;
}
// Bounded 60 s per-BSSID rate limit for beacon_poor events. Returns true and
// stamps 'now' when the event may fire. Full table recycles the oldest slot
// (bounded work, no unbounded growth). g_mux held.
static bool beacon_rl_allow(const uint8_t* mac, uint32_t now){
  int free_i = -1, oldest_i = -1; uint32_t oldest = UINT32_MAX;
  for (int i = 0; i < BEACON_RL_CAP; i++){
    BcRL* r = &g_bc_rl[i];
    if (r->last_ms){
      if (!memcmp(r->mac, mac, 6)){
        if (now - r->last_ms < BEACON_EVENT_MIN_MS) return false; // blocked
        r->last_ms = now; return true;                             // re-emit
      }
      if (r->last_ms < oldest){ oldest = r->last_ms; oldest_i = i; }
    } else if (free_i < 0){
      free_i = i;
    }
  }
  int use = (free_i >= 0) ? free_i : oldest_i;
  if (use < 0) return true;          // degenerate (cap 0): do not block
  memcpy(g_bc_rl[use].mac, mac, 6);
  g_bc_rl[use].last_ms = now;
  return true;
}
// Per-beacon telemetry update (t==0,s==8, frame_len>=36). Gaps are measured
// on the AP clock (TSF delta of consecutive received beacons): identical to
// an rx-clock gap for beacon streams but immune to our own dwell/hop timing.
// S7-fix1 (root cause of C6-2 saturation, see stage report):
//   (1) seq decode was (f[23]<<8)|(f[22]>>4); the seqctl high byte holds
//       seq bits 4..11, so the correct decode is (f[23]<<4)|(f[22]>>4). The
//       wrong shift made every 16th real beacon look like a +241 seq jump,
//       and the old seq-delta missed path (see 2) saturated bc_missed at
//       32767 on idle APs while TSF gaps stayed plausible.
//   (2) SPEC CORRECTION: missed accounting is GAP-PRIMARY ONLY. The original
//       stage spec added a seq-delta estimate on top of the TSF-gap estimate;
//       both counted the same loss window (double-add) - removed.
//   (3) The 12-bit seq is now used solely as a RETRANSMIT/DUPLICATE FILTER:
//       same seq as this BSSID's previous beacon => copy => skip the entire
//       gap/missed/jump/health update (no double-count). bc_count still
//       counts every beacon frame received (rx-count semantics unchanged).
//   (4) Bogus beacon interval (raw TU ==0 or >1000, i.e. 0 ms / >1024 ms)
//       falls back to the 100 TU = 102.4 ms default (integer *1024/1000)
//       for the gap math instead of disabling it.
// O(1), integer us/ms math only.
static void bc_update_beacon(BSS* b, const uint8_t* f, uint8_t ch, uint32_t now){
  uint32_t tsf = (uint32_t)f[24] | ((uint32_t)f[25] << 8) |
                 ((uint32_t)f[26] << 16) | ((uint32_t)f[27] << 24);
  uint16_t seq = (uint16_t)(((uint16_t)f[23] << 4) | (f[22] >> 4)); // 12-bit
  uint16_t bi = b->beacon_int;                        // raw 1.024 ms units
  uint32_t iv_us = (bi >= 1u && bi <= 1000u) ? (uint32_t)bi * 1024u
                                             : 102400u; // 100 TU default (S7-fix1)
  if (b->bc_count){
    uint16_t dseq = (uint16_t)((seq - b->bc_last_seq) & 0x0FFFu); // 12-bit wrap-safe
    if (dseq != 0u){                 // retransmit filter: same seq => copy, skip
    uint32_t td = tsf - b->bc_tsf_lo;        // unsigned mod-2^32 us delta
    bool backward = (td >= (UINT32_C(1) << 31));             // AP clock went back
    uint32_t gap_ms = td / 1000u;                         // us -> ms (exact)
    if (backward) gap_ms = BEACON_GAP_MAX_CAP_MS;            // record as extreme
    uint16_t gsat = (gap_ms > BEACON_GAP_MAX_CAP_MS) ? (uint16_t)BEACON_GAP_MAX_CAP_MS
                                                     : (uint16_t)gap_ms;
    if (gsat > b->bc_gap_max_ms) b->bc_gap_max_ms = gsat;
    uint32_t m = b->bc_missed;
    // Missed estimate (gap based; the ONLY missed source after S7-fix1):
    // TSF-gap > 3x interval => round(gap/iv)-1 beacons not observed.
    if (!backward && td > iv_us * BEACON_GAP_MISS_FACTOR){
      uint32_t est = (td + iv_us/2u) / iv_us;
      if (est) est -= 1u;
      m += est;
    }
    if (m > BEACON_MISS_MAX) m = BEACON_MISS_MAX;
    b->bc_missed = (uint16_t)m;
    // TSF jump: clock moved backward, or leapt >5x the interval while the
    // seq counter stayed still (a real beacon loss advances both together).
    // dseq != 0 is guaranteed here by the retransmit filter above.
    if (backward || (td > iv_us * BEACON_TSF_JUMP_FACTOR && dseq <= 1u)){
      if (b->bc_tsf_jumps < BEACON_TSF_JUMP_MAX) b->bc_tsf_jumps++;
    }
    // Edge-triggered POOR event: latch per BSS + bounded 60 s rate limit.
    uint8_t h = bc_health_of(b->bc_count, b->bc_missed, b->bc_tsf_jumps);
    if (h == 2){
      if (!b->bc_poor_latched && beacon_rl_allow(b->mac, now)){
        b->bc_poor_latched = 1;
        char det[32];   // compact form: 'missed=/gapmax=/jumps=' needs <=31 B
        snprintf(det, sizeof(det), "%02x%02x%02x m=%u g=%ums j=%u",
                 b->mac[3], b->mac[4], b->mac[5],
                 (unsigned)b->bc_missed, (unsigned)b->bc_gap_max_ms,
                 (unsigned)b->bc_tsf_jumps);
        ev_push(EV_BEACON_POOR, ch, det, now);
      }
    } else {
      b->bc_poor_latched = 0;             // recovered: re-arm the edge trigger
    }
    }
  }
  b->bc_tsf_lo = tsf;
  b->bc_last_seq = seq;
  if (b->bc_count < BEACON_COUNT_MAX) b->bc_count++;
}
// Serial 'beacons' table (loop-task context; uses the shared snap_bss scratch).
static void beacons_print_console(void){
  uint8_t hlt[BSS_MAX], idx[BSS_MAX];
  int n = 0;
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < BSS_MAX; i++) if (g_bss[i].used && g_bss[i].bc_count){
    snap_bss[n] = g_bss[i]; idx[n] = (uint8_t)n; n++;
  }
  portEXIT_CRITICAL(&g_mux);
  for (int i = 0; i < n; i++)
    hlt[i] = bc_health_of(snap_bss[i].bc_count, snap_bss[i].bc_missed, snap_bss[i].bc_tsf_jumps);
  for (int a = 1; a < n; a++){                  // worst-first, then frames desc
    uint8_t k = idx[a]; int b = a - 1;
    while (b >= 0 && (hlt[idx[b]] < hlt[k] ||
           (hlt[idx[b]] == hlt[k] && snap_bss[idx[b]].frames < snap_bss[k].frames))){
      idx[b + 1] = idx[b]; b--;
    }
    idx[b + 1] = k;
  }
  Serial.println("[beacons] bssid              ch interval beacons missed gapmax jumps health");
  int rows = (n > BEACON_ROWS_CAP) ? BEACON_ROWS_CAP : n;
  for (int a = 0; a < rows; a++){
    const BSS* e = &snap_bss[idx[a]];
    Serial.printf("[beacons] %02x:%02x:%02x:%02x:%02x:%02x %3u %7u ms %7u %6u %5u ms %5u %s\n",
                  e->mac[0], e->mac[1], e->mac[2], e->mac[3], e->mac[4], e->mac[5],
                  (unsigned)e->ch, (unsigned)((uint32_t)e->beacon_int * 1024UL / 1000UL),
                  (unsigned)e->bc_count, (unsigned)e->bc_missed,
                  (unsigned)e->bc_gap_max_ms, (unsigned)e->bc_tsf_jumps,
                  hlt[idx[a]] == 2 ? "POOR" : (hlt[idx[a]] == 1 ? "DEGRADED" : "OK"));
  }
  if (!rows) Serial.println("[beacons] no beacon-bearing APs yet");
  else if (n > rows) Serial.printf("[beacons] (+%u more, capped at %u)\n",
                                   (unsigned)(n - rows), (unsigned)BEACON_ROWS_CAP);
}
// Called from loop() after each committed 1 s bucket (g_mux NOT held).
// RATE_SPIKE: current bucket > EVENT_SPIKE_RATIO_NUM x the trailing
// EVENT_SPIKE_BASE_S baseline rate; no event until the baseline has
// EVENT_SPIKE_MIN_S of data; zero baseline guarded; re-arms after an event.
static void ev_rate_check(uint16_t cur, const uint16_t* base, uint32_t bn){
  if (bn < EVENT_SPIKE_MIN_S) return;
  uint32_t sum = 0;
  for (uint32_t i = 0; i < bn; i++) sum += base[i];
  uint32_t mean = sum / bn;
  if (mean == 0) return;                       // zero-baseline guard
  if (cur <= mean * EVENT_SPIKE_RATIO_NUM) return;  // strictly greater required
  uint32_t now = millis();
  if (now - g_ev_last_spike_ms < EVENT_SPIKE_REARM_MS) return;
  g_ev_last_spike_ms = now;
  char det[24];
  snprintf(det, sizeof(det), "%u pps vs %u pps", (unsigned)cur, (unsigned)mean);
  portENTER_CRITICAL(&g_mux);
  ev_push(EV_RATE_SPIKE, g_channel, det, now);
  portEXIT_CRITICAL(&g_mux);
}
// Serialize the first n entries (oldest first) as a JSON array; detail is
// escaped with the same rules as SSIDs (appendSsid).
static void events_json_to(String& s, const EvEntry* a, int n){
  s += '[';
  for (int i = 0; i < n; i++){
    const EvEntry* e = &a[i];
    if (i) s += ',';
    s += "{\"ts\":"; s += (unsigned)e->ts_s;
    s += ",\"type\":\""; s += ev_type_name(e->type); s += "\"";
    s += ",\"ch\":"; s += (int)(e->ch ? e->ch : 0);
    s += ",\"detail\":\"";
    appendSsid(s, (const uint8_t*)e->detail, (uint8_t)strlen(e->detail));
    s += "\"}";
  }
  s += ']';
}
// Write-through: persist the ring to EVENT_FILE, capping the file at
// EVENT_FILE_MAX_BYTES by truncating the oldest events.
static void events_flush(){
  static EvEntry snap[EVENT_RING_SIZE];
  uint8_t fill = 0;
  uint32_t head = 0;
  portENTER_CRITICAL(&g_mux);
  fill = g_ev_fill;
  head = g_ev_head;
  for (int i = 0; i < (int)fill; i++){
    uint32_t idx = (head + EVENT_RING_SIZE - fill + i) % EVENT_RING_SIZE; // oldest first
    snap[i] = g_ev_ring[idx];
  }
  portEXIT_CRITICAL(&g_mux);
  String s;
  s.reserve(3300);
  int n = fill;
  while (n > 0){
    s = String();
    events_json_to(s, snap, n);
    if ((int)s.length() <= EVENT_FILE_MAX_BYTES) break;
    n--;                                       // file cap: truncate oldest
  }
  if (n == 0) s = "[]";
  File f = LittleFS.open(EVENT_FILE, "w");
  if (f){
    f.print(s);
    f.close();
  }
}
// Strict JSON array parser for the events file: whitespace-tolerant, detail
// escapes unescaped; any structural/semantic defect -> 0 (start empty, no
// crash). Events stream into win (a ring of wcap >= EVENT_RING_SIZE+1 slots).
static int events_parse(const char* p, int len, EvEntry* win, uint32_t wcap){
  int i = 0;
  auto skipws = [&](){ while (i < len && (p[i]==' '||p[i]=='\t'||p[i]=='\n'||p[i]=='\r')) i++; };
  skipws();
  if (i >= len || p[i] != '[') return 0;
  i++;
  skipws();
  if (i < len && p[i] == ']') return 0;        // empty array
  uint32_t total = 0;
  while (true){
    skipws();
    if (i >= len || p[i] != '{') return 0;
    i++;
    EvEntry e;
    memset(&e, 0, sizeof(e));
    char det[32];
    int dlen = 0;
    bool have_ts = false, have_type = false, have_det = false;
    bool bad = false;
    while (true){
      skipws();
      if (i >= len || p[i] != '"'){ bad = true; break; }
      i++;
      char key[8];
      int kl = 0;
      while (i < len && p[i] != '"'){
        char c = p[i++];
        if (c == '\\' && i < len) c = p[i++];
        if (kl < 7) key[kl++] = c;
      }
      if (i >= len){ bad = true; break; }
      i++;
      key[kl] = 0;
      skipws();
      if (i >= len || p[i] != ':'){ bad = true; break; }
      i++;
      if (strcmp(key, "ts") == 0){
        skipws();
        if (i >= len || p[i] < '0' || p[i] > '9'){ bad = true; break; }
        unsigned long v = 0;
        while (i < len && p[i] >= '0' && p[i] <= '9'){
          v = v * 10 + (uint32_t)(p[i++] - '0');
          if (v > 0xFFFFFFFFUL){ bad = true; break; }
        }
        if (bad) break;
        e.ts_s = (uint32_t)v;
        have_ts = true;
      } else if (strcmp(key, "type") == 0){
        if (i >= len || p[i] != '"'){ bad = true; break; }
        i++;
        char tv[16];
        int tl = 0;
        while (i < len && p[i] != '"'){
          char c = p[i++];
          if (c == '\\' && i < len) c = p[i++];
          if (tl < 15) tv[tl++] = c;
        }
        if (i >= len){ bad = true; break; }
        i++;
        tv[tl] = 0;
        if (strcmp(tv, "new_ssid") == 0) e.type = EV_NEW_SSID;
        else if (strcmp(tv, "deauth_burst") == 0) e.type = EV_DEAUTH_BURST;
        else if (strcmp(tv, "rate_spike") == 0) e.type = EV_RATE_SPIKE;
        else { bad = true; break; }
        have_type = true;
      } else if (strcmp(key, "ch") == 0){
        skipws();
        if (i >= len || p[i] < '0' || p[i] > '9'){ bad = true; break; }
        unsigned long v = 0;
        while (i < len && p[i] >= '0' && p[i] <= '9'){
          v = v * 10 + (uint32_t)(p[i++] - '0');
          if (v > 13){ bad = true; break; }
        }
        if (bad) break;
        e.ch = (uint8_t)v;
      } else if (strcmp(key, "detail") == 0){
        if (i >= len || p[i] != '"'){ bad = true; break; }
        i++;
        while (i < len && p[i] != '"'){
          char c = p[i];
          if (c == '\\'){
            i++;
            if (i >= len){ bad = true; break; }
            char q = p[i++];
            if (q == 'n') c = '\n';
            else if (q == 'r') c = '\r';
            else if (q == 't') c = '\t';
            else if (q == 'u'){
              if (i + 4 > len){ bad = true; break; }
              int code = 0;
              for (int k = 0; k < 4; k++){
                char h = p[i++];
                int d;
                if (h >= '0' && h <= '9') d = h - '0';
                else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                else { bad = true; break; }
                code = code * 16 + d;
              }
              if (bad) break;
              c = (code < 0x100) ? (char)code : '?';
            }
            else c = q;                        // \" \\ \/ and friends
          } else {
            i++;
          }
          if (dlen < 31) det[dlen++] = c;      // detail is bounded at 31 chars
        }
        if (i >= len){ bad = true; break; }
        i++;
        det[dlen] = 0;
        have_det = true;
      } else {
        bad = true; break;                    // unknown key: not our format
      }
      skipws();
      if (i < len && p[i] == ','){ i++; continue; }
      if (i < len && p[i] == '}'){ i++; break; }
      bad = true; break;
    }
    if (bad || !have_ts || !have_type || !have_det) return 0;
    memcpy(e.detail, det, sizeof(e.detail));
    win[total % wcap] = e;
    total++;
    skipws();
    if (i < len && p[i] == ','){ i++; continue; }
    if (i < len && p[i] == ']'){ i++; break; }
    return 0;
  }
  skipws();
  if (i != len) return 0;                     // trailing garbage: corrupt
  return (int)total;
}
// Boot load: read EVENT_FILE into the ring (newest last in the file).
// Missing or corrupt file -> start empty (no crash). Returns events loaded.
static uint8_t events_load(){
  if (!LittleFS.exists(EVENT_FILE)) return 0;
  File f = LittleFS.open(EVENT_FILE, "r");
  if (!f) return 0;
  int len = f.size();
  if (len <= 0 || len > EVENT_FILE_MAX_BYTES + 256){ f.close(); return 0; }
  uint8_t* buf = (uint8_t*)malloc((size_t)len + 1);
  if (!buf){ f.close(); return 0; }
  int rd = (int)f.read(buf, (size_t)len);
  f.close();
  if (rd != len){ free(buf); return 0; }
  buf[rd] = '\0';
  static EvEntry win[EVENT_RING_SIZE + 1];
  int total = events_parse((const char*)buf, len, win, EVENT_RING_SIZE + 1);
  free(buf);
  if (total <= 0) return 0;
  int take = total > EVENT_RING_SIZE ? EVENT_RING_SIZE : total;
  int start = (total - take) % (int)(EVENT_RING_SIZE + 1);
  portENTER_CRITICAL(&g_mux);
  for (int k = 0; k < take; k++){
    g_ev_ring[k] = win[(start + k) % (EVENT_RING_SIZE + 1)];
  }
  g_ev_fill = (uint8_t)take;
  g_ev_head = (uint32_t)take;
  g_ev_pending = 0;
  portEXIT_CRITICAL(&g_mux);
  return (uint8_t)take;
}
// "events clear": clear the ring AND truncate the LittleFS file.
static void events_clear(){
  portENTER_CRITICAL(&g_mux);
  g_ev_fill = 0;
  g_ev_head = 0;
  g_ev_pending = 0;
  portEXIT_CRITICAL(&g_mux);
  File f = LittleFS.open(EVENT_FILE, "w");
  if (f){
    f.print("[]");
    f.close();
  }
}
// "events": print the current ring, compact, newest first.
static void events_print_console(){
  static EvEntry snap[EVENT_RING_SIZE];
  uint8_t fill = 0;
  uint32_t head = 0;
  portENTER_CRITICAL(&g_mux);
  fill = g_ev_fill;
  head = g_ev_head;
  for (int i = 0; i < (int)fill; i++){
    uint32_t idx = (head + EVENT_RING_SIZE - 1 - i) % EVENT_RING_SIZE;
    snap[i] = g_ev_ring[idx];
  }
  portEXIT_CRITICAL(&g_mux);
  if (!fill){
    Serial.println("[events] (none)");
    return;
  }
  for (int i = 0; i < (int)fill; i++){
    const EvEntry* e = &snap[i];
    Serial.printf("[events] %s ch=%u ts=%us %.*s\n", ev_type_name(e->type),
                  (unsigned)(e->ch ? e->ch : 0), (unsigned)e->ts_s,
                  (int)strlen(e->detail), e->detail);
  }
}

// ----------------------------- NVS (home channel) ------------------------
static void nvs_load_home(){
  nvs_handle_t h;
  if (nvs_open("sniffer", NVS_READONLY, &h) != ESP_OK) return;
  uint8_t v = 0;
  if (nvs_get_u8(h, "homech", &v) == ESP_OK && v >= 1 && v <= 13) g_home_ch = (uint8_t)v;
  nvs_close(h);
}
static void nvs_save_home(uint8_t ch){
  nvs_handle_t h;
  if (nvs_open("sniffer", NVS_READWRITE, &h) != ESP_OK) return;
  nvs_set_u8(h, "homech", ch);
  nvs_commit(h);
  nvs_close(h);
}

// ----------------------------- helpers -----------------------------------
static int hexval(char c){
  if (c>='0'&&c<='9') return c-'0';
  if (c>='a'&&c<='f') return c-'a'+10;
  if (c>='A'&&c<='F') return c-'A'+10;
  return -1;
}
static bool parse_mac(const String& s, uint8_t* out){
  if (s.length()!=17) return false;
  const char* c = s.c_str();
  uint8_t tmp[6];
  for (int k=0;k<6;k++){
    int i=3*k;
    if (k>0 && c[i-1]!=':') return false;
    int h=hexval(c[i]), l=hexval(c[i+1]);
    if (h<0||l<0) return false;
    tmp[k]=(uint8_t)((h<<4)|l);
  }
  memcpy(out, tmp, 6);   // commit only on full success
  return true;
}
static void appendMac(String& s, const uint8_t* m){
  static const char* hex="0123456789ABCDEF";
  for (int i=0;i<6;i++){
    s += hex[m[i]>>4]; s += hex[m[i]&0xF];
    if (i<5) s += ':';
  }
}
static void hexmac(const uint8_t* m, char out[18]){
  static const char* hex="0123456789ABCDEF";
  for (int i=0;i<6;i++){
    out[3*i]=hex[m[i]>>4]; out[3*i+1]=hex[m[i]&0xF];
    if (i<5) out[3*i+2]=':';
  }
  out[17]='\0';
}
// Binary-safe SSID -> JSON (printable ASCII literal, everything else \u00XX).
static void appendSsid(String& s, const uint8_t* d, uint8_t len){
  char b[8];
  for (int i=0;i<len;i++){
    uint8_t c=d[i];
    if (c=='"')      s += "\\\"";
    else if (c=='\\') s += "\\\\";
    else if (c=='\n') s += "\\n";
    else if (c=='\r') s += "\\r";
    else if (c=='\t') s += "\\t";
    else if (c<0x20 || c>=0x7f){ snprintf(b, sizeof(b), "\\u%04X", c); s += b; }
    else s += (char)c;
  }
}
static int bss_count(){
  int c=0;
  for (int i=0;i<BSS_MAX;i++) if (g_bss[i].used) c++;
  return c;
}
static uint8_t ssid_lookup(const uint8_t* d, uint8_t len){
  for (int i=0;i<SSID_MAX;i++){
    if (g_ssid[i].used && g_ssid[i].len==len && !memcmp(g_ssid[i].data,d,len)) return (uint8_t)i;
  }
  return 255;
}
static uint8_t ssid_add(const uint8_t* d, uint8_t len){
  uint8_t idx = ssid_lookup(d,len);
  if (idx!=255) return idx;
  for (int i=0;i<SSID_MAX;i++){
    if (!g_ssid[i].used){
      g_ssid[i].used=1; g_ssid[i].len=len; memcpy(g_ssid[i].data,d,len);
      g_ssid_used++;
      return (uint8_t)i;
    }
  }
  return 255;
}
static BSS* bss_find_locked(const uint8_t* mac){
  for (int i=0;i<BSS_MAX;i++) if (g_bss[i].used && !memcmp(g_bss[i].mac,mac,6)) return &g_bss[i];
  return nullptr;
}
// Called while holding g_mux.
static BSS* bss_find_or_create(const uint8_t* mac, bool create){
  BSS* found = bss_find_locked(mac);
  if (found) return found;
  if (!create) return nullptr;
  for (int i=0;i<BSS_MAX;i++){
    if (!g_bss[i].used){
      BSS* b=&g_bss[i];
      memset(b,0,sizeof(*b));
      memcpy(b->mac,mac,6);
      b->used=1; b->rssi=-127; b->rmin=127; b->rmax=-127;
      b->ssid_idx=255; b->sec=SEC_UNKNOWN;
      return b;
    }
  }
  return nullptr; // table full
}
// SSID element (id 0): probe-request (4) IEs start at offset 24,
// probe-response (5) / beacon (8) IEs start at offset 36.
// Only those subtypes carry this element; any other subtype, or a header
// too short to reach the element, yields 0 (no SSID). An SSID element whose
// length exceeds maxlen is rejected outright, never truncated.
static uint8_t parse_ssid(uint8_t* f, uint16_t len, uint8_t subtype, uint8_t* out, uint8_t maxlen){
  uint16_t ie_start;
  if (subtype==4) ie_start = 24;
  else if (subtype==5 || subtype==8) ie_start = 36;
  else return 0;
  if (len < ie_start) return 0;
  for (uint16_t off=ie_start; off+2<=len;){
    uint8_t id=f[off], l=f[off+1];
    if (off+2+l>len) break;
    if (id==0){
      if (l>maxlen) return 0;
      memcpy(out, f+off+2, l);
      return l;
    }
    off += 2 + l;
  }
  return 0;
}
// Security metadata from the management-frame IE list, beacon (8) and
// probe-response (5) only, with len>=36. IEs are walked from offset 36 with
// bounds LOCAL to each IE. A single IE whose length field overruns the frame
// end is truncated and forces SEC_UNKNOWN - we never silently stop and label a
// privacy frame WEP. The 0x0010 privacy bit is a legacy heuristic: a privacy
// frame advertising no RSN/WPA IE is reported SEC_WEP (NOT a cryptographic
// guarantee: it cannot distinguish WEP from other ciphers or validate keys).
// RSN (id 48) and WPA (id 221) bodies carry a 4-byte vendor prefix
// (OUI + version) before the pairwise count, then count+4-byte selector
// pairs. RSN OUI 00:0f:ac; WPA prefix 00:50:f2:01. Pairwise TKIP=2, CCMP=4.
// AKM classes (wpa_common.h selectors): 2/4/6 PSK family, 8/9 SAE family,
// 1/3/5 enterprise family. SAE+PSK->WPA2-3, SAE only->WPA3, supported PSK
// ->WPA2, enterprise->ENT. Malformed/truncated/unsupported -> SEC_UNKNOWN.
static uint8_t parse_security(uint8_t* f, uint16_t len, uint8_t subtype) {
    if (subtype != 8 && subtype != 5) return SEC_UNKNOWN;
    if (!f || len < 36) return SEC_UNKNOWN;

    uint16_t cap = (uint16_t)(f[34] | (f[35] << 8));
    bool privacy = (cap & 0x0010) != 0;

    auto oui_eq = [](const uint8_t* p, const uint8_t* o) {
        return p[0] == o[0] && p[1] == o[1] && p[2] == o[2];
    };

    auto parse_rsn = [&](const uint8_t* d, uint8_t l) -> uint8_t {
        static const uint8_t RSN_OUI[3] = {0x00, 0x0f, 0xac};
        if (l < 8) return SEC_UNKNOWN;
        uint16_t ver = (uint16_t)(d[0] | (d[1] << 8));
        if (ver != 1) return SEC_UNKNOWN;

        if (!oui_eq(d + 2, RSN_OUI)) return SEC_UNKNOWN;
        uint8_t group_type = d[5];
        if (group_type != 2 && group_type != 4) return SEC_UNKNOWN;

        uint16_t pc = (uint16_t)(d[6] | (d[7] << 8));
        if (pc == 0) return SEC_UNKNOWN;
        if ((uint16_t)(l - 8) < (uint16_t)pc * 4) return SEC_UNKNOWN;

        bool valid_cipher = false;
        for (uint16_t k = 0; k < pc; k++) {
            const uint8_t* sel = d + 8 + k * 4;
            if (!oui_eq(sel, RSN_OUI)) return SEC_UNKNOWN;
            uint8_t t = sel[3];
            if (t == 2 || t == 4) valid_cipher = true; else return SEC_UNKNOWN;
        }

        uint16_t ac_off = 8 + pc * 4;
        if ((uint16_t)(l - ac_off) < 2) return SEC_UNKNOWN;
        uint16_t ac = (uint16_t)(d[ac_off] | (d[ac_off + 1] << 8));
        if (ac == 0) return SEC_UNKNOWN;
        if ((uint16_t)(l - ac_off - 2) < (uint16_t)ac * 4) return SEC_UNKNOWN;

        bool psk = false, sae = false, ent = false, bad = false;
        for (uint16_t k = 0; k < ac; k++) {
            const uint8_t* sel = d + ac_off + 2 + k * 4;
            if (!oui_eq(sel, RSN_OUI)) return SEC_UNKNOWN;
            switch (sel[3]) {
                case 2: case 4: case 6: psk = true; break;
                case 8: case 9: sae = true; break;
                case 1: case 3: case 5: ent = true; break;
                default: bad = true; break;
            }
        }
        if (bad) return SEC_UNKNOWN;
        if (!psk && !sae && !ent) return SEC_UNKNOWN;
        if (!valid_cipher) return SEC_UNKNOWN;

        if (sae && psk) return SEC_WPA2_3;
        if (sae) return SEC_WPA3;
        if (ent) return SEC_ENT;
        if (psk) return SEC_WPA2;
        return SEC_UNKNOWN;
    };

    auto parse_wpa = [&](const uint8_t* d, uint8_t l) -> uint8_t {
        static const uint8_t WPA_OUI[3] = {0x00, 0x50, 0xf2};
        if (l < 12) return SEC_UNKNOWN;
        if (!oui_eq(d, WPA_OUI) || d[3] != 1) return SEC_UNKNOWN;

        uint16_t ver = (uint16_t)(d[4] | (d[5] << 8));
        if (ver != 1) return SEC_UNKNOWN;

        if (!oui_eq(d + 6, WPA_OUI)) return SEC_UNKNOWN;
        uint8_t group_type = d[9];
        if (group_type != 2 && group_type != 4) return SEC_UNKNOWN;

        uint16_t pc = (uint16_t)(d[10] | (d[11] << 8));
        if (pc == 0) return SEC_UNKNOWN;
        if ((uint16_t)(l - 12) < (uint16_t)pc * 4) return SEC_UNKNOWN;

        bool valid_cipher = false;
        for (uint16_t k = 0; k < pc; k++) {
            const uint8_t* sel = d + 12 + k * 4;
            if (!oui_eq(sel, WPA_OUI)) return SEC_UNKNOWN;
            uint8_t t = sel[3];
            if (t == 2 || t == 4) valid_cipher = true; else return SEC_UNKNOWN;
        }

        uint16_t ac_off = 12 + pc * 4;
        if ((uint16_t)(l - ac_off) < 2) return SEC_UNKNOWN;
        uint16_t ac = (uint16_t)(d[ac_off] | (d[ac_off + 1] << 8));
        if (ac == 0) return SEC_UNKNOWN;
        if ((uint16_t)(l - ac_off - 2) < (uint16_t)ac * 4) return SEC_UNKNOWN;

        bool psk = false, ent = false, bad = false;
        for (uint16_t k = 0; k < ac; k++) {
            const uint8_t* sel = d + ac_off + 2 + k * 4;
            if (!oui_eq(sel, WPA_OUI)) return SEC_UNKNOWN;
            switch (sel[3]) {
                case 2: psk = true; break;
                case 1: ent = true; break;
                default: bad = true; break;
            }
        }
        if (bad) return SEC_UNKNOWN;
        if (!psk && !ent) return SEC_UNKNOWN;
        if (!valid_cipher) return SEC_UNKNOWN;

        if (ent) return SEC_ENT;
        if (psk) return SEC_WPA;
        return SEC_UNKNOWN;
    };

    uint8_t rsn_sec = SEC_UNKNOWN;
    uint8_t wpa_sec = SEC_UNKNOWN;
    bool rsn_found = false;
    bool wpa_found = false;
    bool malformed = false;

    uint16_t off = 36;
    while (off + 2 <= len) {
        uint8_t id = f[off];
        uint8_t l = f[off + 1];
        if (l > len - off - 2) {
            malformed = true;
            break;
        }
        if (id == 48) {
            rsn_found = true;
            rsn_sec = parse_rsn(f + off + 2, l);
            if (rsn_sec == SEC_UNKNOWN) malformed = true;
        } else if (id == 221) {
            if (l >= 4 && f[off + 2] == 0x00 && f[off + 3] == 0x50 && f[off + 4] == 0xf2 && f[off + 5] == 0x01) {
                wpa_found = true;
                wpa_sec = parse_wpa(f + off + 2, l);
                if (wpa_sec == SEC_UNKNOWN) malformed = true;
            }
        }
        off += 2 + l;
    }

    if (off != len) return SEC_UNKNOWN;
    if (malformed) return SEC_UNKNOWN;
    if (!privacy && (rsn_found || wpa_found)) return SEC_UNKNOWN;

    if (rsn_found && rsn_sec != SEC_UNKNOWN) return rsn_sec;
    if (wpa_found && wpa_sec != SEC_UNKNOWN) return wpa_sec;

    if (privacy) return SEC_WEP;
    return SEC_OPEN;
}

// --------------------------- OUI vendor table (S6) ------------------------
// Fully offline IEEE OUI resolution. The table below is GENERATED from the
// IEEE OUI registry (standards-oui.ieee.org/oui/oui.csv) with curated
// per-vendor caps; keys are strictly ascending so bsearch() is valid, and a
// one-time boot check (oui_table_check) asserts sortedness on-device.
// Lookup order: LittleFS overlay (/oui.csv) first, then the PROGMEM table.
// The overlay array is malloc'd ONCE from setup() when the file exists
// (loop-side FS read; never touched by promiscuous_cb) and is never freed:
// bounded, deterministic, and zero cost to baseline .bss when absent.
struct OuiEntry { uint8_t oui[3]; uint16_t str_off; } __attribute__((packed));

// GENERATED TABLE - do not edit by hand.
// Source: IEEE OUI registry (standards-oui.ieee.org/oui/oui.csv), curated per-vendor caps.
// 3831 distinct IEEE-assigned prefixes, 197 vendor strings, 4898 B pool.
// Keys strictly ascending (bsearch; verified once at boot via oui_table_check()).
static const char OUI_STRINGS[] PROGMEM =
  "Cisco Systems, Inc\0SONY TEKTRONIX CORP\0Dell EMC\0"
  "Edimax Technology Co. Ltd\0British Telecommunications plc\0"
  "TCL INCORPORATED\0Samsung Electronics Co.,Ltd\0Sony Corporation\0"
  "Adtran Inc\0FOXCONN\0Hewlett Packard\0Ericsson Group\0Ericsson\0"
  "Compal Electronics INC\0Philips CFT\0Intel Corporation\0"
  "Nokia Danmark A/S\0Apple, Inc\0Microsoft Corporation\0"
  "Asus Network Technologies, Inc\0Sony Interactive Entertainment Inc\0"
  "SONOS Co., Ltd\0The Linksys Group, Inc\0Philips\0Garmin International\0"
  "D-LINK SYSTEMS, INC\0LG Innotek\0"
  "Notebook Development Lab. Lenovo Japan Ltd\0Honeywell Co., Ltd. (KOREA)\0"
  "Dell Inc\0BUFFALO.INC\0Ubiquoss Inc\0Philips Consumer Communications\0"
  "ZOOM Networks Inc\0Fortinet, Inc\0SAMSUNG TECHWIN CO.,LTD\0NETGEAR\0"
  "Philips Medical Systems - Cardiac and Monitoring\0"
  "Philips Patient Monitoring\0MediaTek Inc\0TP-LINK TECHNOLOGIES CO.,LTD\0"
  "Grandstream Networks, Inc\0Hewlett Packard Enterprise\0"
  "Cisco-Linksys, LLC\0ASUSTek COMPUTER INC\0Bose Corporation\0"
  "Audio BU - Logitech\0Roku, Inc\0Sonos, Inc\0D-Link Corporation\0"
  "Harman Music Group\0Belkin Corporation\0Arcadyan Corporation\0"
  "Intel Corporate\0Zyxel Communications Corporation\0"
  "Sichuan Changhong Electric Ltd\0TRENDnet, Inc\0Nokia Corporation\0"
  "Ubiquiti Inc\0zte corporation\0Belkin International Inc\0"
  "Philips Lighting BV\0Cisco SPVTG\0HUAWEI TECHNOLOGIES CO.,LTD\0"
  "Harman Multimedia\0Google, Inc\0Konka Group Co., Ltd\0"
  "Hisense Mobile Communications Technoligy Co.,Ltd\0"
  "TCL Technoly Electronics (Huizhou) Co., Ltd\0"
  "LG Electronics (Mobile Communications)\0Intel GE Care Innovations LLC\0"
  "DrayTek Corp\0Honeywell Life Safety\0PHILIPS ELECTRONICS UK LTD\0"
  "COMPAL INFORMATION (KUNSHAN) CO., LTD\0Logitech Europe SA\0"
  "Honeywell Environmental & Combustion Controls\0"
  "Ericsson Television Limited\0SAMSUNG ELECTRO MECHANICS CO., LTD\0"
  "Sony Computer Entertainment America\0SAMSUNG Electronics. Co. LTD\0"
  "Philips CareServant\0Samsung Electronics Co., Ltd., Memory Division\0"
  "Honeywell GmbH\0BELKIN COMPONENTS\0TP-Link Systems Inc\0Tuya Smart Inc\0"
  "Huawei Device Co., Ltd\0Espressif Inc\0PHILIPS BROADBAND NETWORKS\0"
  "Motorola Mobility LLC, a Lenovo Company\0HP Inc\0"
  "Amazon Technologies Inc\0Nokia\0PHILIPS ANALYTICAL X-RAY B.V\0"
  "HONEYWELL-DATING\0N.V. PHILIPS INDUSTRIAL ACTIVITIES\0"
  "vivo Mobile Communication Co., Ltd\0Xiaomi Communications Co Ltd\0"
  "LG Electronics\0D-Link International\0Ring LLC\0"
  "PHILIPS MULTIMEDIA NETWORK\0REALTEK SEMICONDUCTOR CORP\0"
  "MERCUSYS TECHNOLOGIES CO., LTD\0TECNO MOBILE LIMITED\0Ericsson AB\0"
  "Beijing Xiaomi Electronics Co., Ltd\0XIAOMI Electronics,CO.,LTD\0"
  "PHILIPS APELDOORN B.V\0Samsung Electronics Co., Ltd. ARTIK\0"
  "Cisco Meraki\0Nokia Shanghai Bell Co., Ltd\0"
  "Nokia Solutions and Networks GmbH & Co. KG\0"
  "Beijing Xiaomi Mobile Software Co., Ltd\0"
  "Hisense broadband multimedia technology Co.,Ltd\0Logitech Hong Kong\0"
  "Espressif Systems (Singapore) Pte. Ltd\0Lenovo\0"
  "Lenovo Mobile Communication Technology Ltd\0"
  "Sony Home Entertainment&Sound Products Inc\0"
  "SHENZHEN IP-COM NETWORKS CO.,LTD\0Fitbit Inc\0Nest Labs Inc\0"
  "Beijing Xiaomi Electronics Co.,Ltd\0Philips Electronics Nederland BV\0"
  "Hisense Home Appliances Group Co., Ltd. Qingdao\0"
  "Hangzhou BroadLink Technology Co., Ltd\0Philips Lifeline\0"
  "Sichuan Changhong Network Technologies Co., Ltd\0"
  "Hangzhou BroadLink Technology Co.,Ltd\0"
  "Qingdao Hisense Communications Co.,Ltd\0Philips Oral Healthcare, Inc\0"
  "Harman/Becker Automotive Systems GmbH\0Raspberry Pi Trading Ltd\0"
  "Sony Imaging Products & Solutions Inc\0"
  "OnePlus Technology (Shenzhen) Co., Ltd\0Raspberry Pi (Trading) Ltd\0"
  "TCL King Electrical Appliances(Huizhou)Co.,Ltd\0"
  "SAMSUNG ELECTRO-MECHANICS(THAILAND)\0Microsoft Mobile Oy\0Arris\0"
  "Logitech Far East\0Compal Broadband Networks, Inc\0Logitech\0"
  "daesung network\0Blink by Amazon\0LG ELECTRONICS INC\0"
  "Shenzhen TCL New Technology Co., Ltd\0ecobee inc\0daesung eltec\0"
  "Microsoft\0Fitbit, Inc\0Honeywell\0Amazon.com, LLC\0HP Tuners LLC\0"
  "Vuzix / Lenovo\0Sonos Inc\0Qingdao Hisense Electronics Co.,Ltd\0"
  "Sony Video & Sound Products Inc\0SONY Visual Products Inc\0"
  "Lenovo Mobile Communication (Wuhan) Company Limi\0Linksys USA, Inc\0"
  "Samsung Semiconductor Inc\0COMPAL INFORMATION(KUNSHAN)CO.,LTD\0"
  "Philips Healthcare PCCI\0TCL Yuxin Zhixing Technology (Huizhou) Co.,Ltd\0"
  "Logitech, Inc\0ShenZhen Konka Telecommunication Technology Co\0"
  "FOXCONN INTERCONNECT TECHNOLOGY\0HISENSE VISUAL TECHNOLOGY CO.,LTD\0"
  "Ericsson, EAB/RWI/K\0Nokia Solutions (Shanghai) Co.,Ltd\0"
  "TCL MOKA International Limited\0Foxconn(NanJing) Communication Co.,Ltd\0"
  "Ericsson - North America\0Harman Consumer Group\0"
  "Lenovo Future Communication Technology (Chongqin\0"
  "Lenovo (Beijing) Co., Ltd\0OnePlus Electronics (Shenzhen) Co., Ltd\0"
  "Nokia Solutions and Networks India Private Limit\0"
  "D-Link Middle East FZCO\0Hisense Electric Co.,Ltd\0"
  "Ericsson-LG Enterprise\0LG-Ericsson Co.,Ltd\0Broadlink Pty Ltd\0"
  "Raspberry Pi Foundation\0LG Electronics NV\0SHENZHEN TECNO TECHNOLOGY\0"
  "ZOOM SERVER\0TCL King Electrical Appliances (Huizhou) Co., Lt\0"
  "SHENZHEN IP-COM Network Co.,Ltd\0LG ELECTRONICS\0"
  "Lenovo Information Products (Shenzhen)Co.,Ltd\0"
  "CHANGHONG (HONGKONG) TRADING LIMITED\0Grandstream Networks Inc\0"
  "Honeywell Connected Building\0";

static const OuiEntry OUI_TABLE[] PROGMEM = {
  {{0x00,0x00,0x0C},0},
  {{0x00,0x00,0x95},19},
  {{0x00,0x00,0x97},39},
  {{0x00,0x00,0xB4},48},
  {{0x00,0x00,0xDB},74},
  {{0x00,0x00,0xDD},105},
  {{0x00,0x00,0xF0},122},
  {{0x00,0x01,0x4A},150},
  {{0x00,0x01,0x4F},167},
  {{0x00,0x01,0x6C},178},
  {{0x00,0x01,0xE6},186},
  {{0x00,0x01,0xEC},202},
  {{0x00,0x02,0x16},0},
  {{0x00,0x02,0x3B},217},
  {{0x00,0x02,0x3F},226},
  {{0x00,0x02,0x6C},249},
  {{0x00,0x02,0xB3},261},
  {{0x00,0x02,0xBA},0},
  {{0x00,0x02,0xEE},279},
  {{0x00,0x03,0x93},297},
  {{0x00,0x03,0xE3},0},
  {{0x00,0x03,0xFF},308},
  {{0x00,0x04,0x0F},330},
  {{0x00,0x04,0x1F},361},
  {{0x00,0x04,0x3C},396},
  {{0x00,0x04,0x5A},411},
  {{0x00,0x04,0x6D},0},
  {{0x00,0x05,0x01},0},
  {{0x00,0x05,0x4E},434},
  {{0x00,0x05,0x4F},442},
  {{0x00,0x05,0x5D},463},
  {{0x00,0x05,0x9B},0},
  {{0x00,0x05,0xC9},483},
  {{0x00,0x06,0x1B},494},
  {{0x00,0x06,0x25},411},
  {{0x00,0x06,0x4A},537},
  {{0x00,0x06,0x5B},565},
  {{0x00,0x06,0xD6},0},
  {{0x00,0x07,0x40},574},
  {{0x00,0x07,0x70},586},
  {{0x00,0x07,0x85},0},
  {{0x00,0x07,0xE9},261},
  {{0x00,0x08,0x02},186},
  {{0x00,0x08,0x30},0},
  {{0x00,0x08,0xC6},599},
  {{0x00,0x08,0xD2},631},
  {{0x00,0x08,0xE3},0},
  {{0x00,0x09,0x0F},649},
  {{0x00,0x09,0x18},663},
  {{0x00,0x09,0x5B},687},
  {{0x00,0x09,0x5C},695},
  {{0x00,0x09,0xB7},0},
  {{0x00,0x09,0xFB},744},
  {{0x00,0x0A,0x00},771},
  {{0x00,0x0A,0xD9},150},
  {{0x00,0x0A,0xEB},784},
  {{0x00,0x0A,0xF3},0},
  {{0x00,0x0B,0x82},813},
  {{0x00,0x0B,0x86},839},
  {{0x00,0x0B,0xBF},0},
  {{0x00,0x0C,0x41},866},
  {{0x00,0x0C,0x43},771},
  {{0x00,0x0C,0x6E},885},
  {{0x00,0x0C,0x8A},906},
  {{0x00,0x0C,0xE7},771},
  {{0x00,0x0D,0x28},0},
  {{0x00,0x0D,0x44},923},
  {{0x00,0x0D,0x4B},943},
  {{0x00,0x0D,0x56},565},
  {{0x00,0x0D,0x67},217},
  {{0x00,0x0E,0x07},150},
  {{0x00,0x0E,0x08},866},
  {{0x00,0x0E,0x2E},48},
  {{0x00,0x0E,0x35},261},
  {{0x00,0x0E,0x39},0},
  {{0x00,0x0E,0x58},953},
  {{0x00,0x0F,0x20},186},
  {{0x00,0x0F,0x35},0},
  {{0x00,0x0F,0x3D},964},
  {{0x00,0x0F,0x66},866},
  {{0x00,0x0F,0xB5},687},
  {{0x00,0x0F,0xD7},983},
  {{0x00,0x0F,0xDE},150},
  {{0x00,0x10,0x14},0},
  {{0x00,0x10,0x67},217},
  {{0x00,0x10,0xF6},0},
  {{0x00,0x10,0xFA},297},
  {{0x00,0x11,0x0A},186},
  {{0x00,0x11,0x2F},885},
  {{0x00,0x11,0x43},565},
  {{0x00,0x11,0x50},1002},
  {{0x00,0x11,0x95},964},
  {{0x00,0x11,0x9F},279},
  {{0x00,0x11,0xBC},0},
  {{0x00,0x12,0x17},866},
  {{0x00,0x12,0xBF},1021},
  {{0x00,0x12,0xDA},0},
  {{0x00,0x12,0xEE},150},
  {{0x00,0x12,0xF0},1042},
  {{0x00,0x12,0xFB},122},
  {{0x00,0x13,0x10},866},
  {{0x00,0x13,0x15},361},
  {{0x00,0x13,0x49},1058},
  {{0x00,0x13,0x72},565},
  {{0x00,0x13,0xA9},150},
  {{0x00,0x13,0xE8},1042},
  {{0x00,0x14,0x1B},0},
  {{0x00,0x14,0x38},839},
  {{0x00,0x14,0x49},1091},
  {{0x00,0x14,0x6C},687},
  {{0x00,0x14,0x78},784},
  {{0x00,0x14,0xBF},866},
  {{0x00,0x14,0xD1},1122},
  {{0x00,0x15,0x2A},1136},
  {{0x00,0x15,0x2C},0},
  {{0x00,0x15,0x30},39},
  {{0x00,0x15,0x58},178},
  {{0x00,0x15,0x5D},308},
  {{0x00,0x15,0x6D},1154},
  {{0x00,0x15,0xB9},122},
  {{0x00,0x15,0xC1},361},
  {{0x00,0x15,0xE0},217},
  {{0x00,0x15,0xE9},964},
  {{0x00,0x15,0xEB},1167},
  {{0x00,0x15,0xF2},885},
  {{0x00,0x16,0x20},150},
  {{0x00,0x16,0x47},0},
  {{0x00,0x16,0x6F},1042},
  {{0x00,0x16,0xB6},866},
  {{0x00,0x16,0xB8},150},
  {{0x00,0x16,0xDB},122},
  {{0x00,0x16,0xEB},1042},
  {{0x00,0x17,0x08},186},
  {{0x00,0x17,0x3F},1183},
  {{0x00,0x17,0x4B},279},
  {{0x00,0x17,0x5A},0},
  {{0x00,0x17,0x88},1208},
  {{0x00,0x17,0x9A},964},
  {{0x00,0x17,0xA5},771},
  {{0x00,0x18,0x13},150},
  {{0x00,0x18,0x39},866},
  {{0x00,0x18,0x4D},687},
  {{0x00,0x18,0x68},1228},
  {{0x00,0x18,0x82},1240},
  {{0x00,0x18,0x8B},565},
  {{0x00,0x18,0xAF},122},
  {{0x00,0x18,0xF3},885},
  {{0x00,0x18,0xF8},866},
  {{0x00,0x19,0x2D},1136},
  {{0x00,0x19,0x47},1228},
  {{0x00,0x19,0x50},1268},
  {{0x00,0x19,0x63},150},
  {{0x00,0x19,0xBB},186},
  {{0x00,0x19,0xC5},361},
  {{0x00,0x19,0xD1},1042},
  {{0x00,0x19,0xE0},784},
  {{0x00,0x19,0xE3},297},
  {{0x00,0x1A,0x11},1286},
  {{0x00,0x1A,0x16},279},
  {{0x00,0x1A,0x30},0},
  {{0x00,0x1A,0x34},1298},
  {{0x00,0x1A,0x70},866},
  {{0x00,0x1A,0x75},150},
  {{0x00,0x1A,0x80},150},
  {{0x00,0x1A,0x95},1319},
  {{0x00,0x1A,0xA0},565},
  {{0x00,0x1B,0x11},964},
  {{0x00,0x1B,0x2A},0},
  {{0x00,0x1B,0x2F},687},
  {{0x00,0x1B,0x59},150},
  {{0x00,0x1B,0x77},1042},
  {{0x00,0x1B,0xD7},1228},
  {{0x00,0x1B,0xEE},279},
  {{0x00,0x1C,0x10},866},
  {{0x00,0x1C,0x50},1368},
  {{0x00,0x1C,0x62},1412},
  {{0x00,0x1C,0xA4},150},
  {{0x00,0x1C,0xDF},1183},
  {{0x00,0x1C,0xF0},964},
  {{0x00,0x1C,0xF9},0},
  {{0x00,0x1D,0x0D},361},
  {{0x00,0x1D,0x0F},784},
  {{0x00,0x1D,0x25},122},
  {{0x00,0x1D,0x28},150},
  {{0x00,0x1D,0x3B},279},
  {{0x00,0x1D,0x40},1451},
  {{0x00,0x1D,0x60},885},
  {{0x00,0x1D,0x73},574},
  {{0x00,0x1D,0x7E},866},
  {{0x00,0x1D,0xAA},1481},
  {{0x00,0x1D,0xBA},150},
  {{0x00,0x1E,0x0B},186},
  {{0x00,0x1E,0x13},0},
  {{0x00,0x1E,0x1E},1494},
  {{0x00,0x1E,0x2A},687},
  {{0x00,0x1E,0x3A},279},
  {{0x00,0x1E,0x45},150},
  {{0x00,0x1E,0x4F},565},
  {{0x00,0x1E,0x64},1042},
  {{0x00,0x1E,0x75},1412},
  {{0x00,0x1E,0xBE},0},
  {{0x00,0x1E,0xC2},297},
  {{0x00,0x1E,0xCF},1516},
  {{0x00,0x1E,0xDC},150},
  {{0x00,0x1E,0xE1},122},
  {{0x00,0x1E,0xE5},866},
  {{0x00,0x1E,0xEC},1543},
  {{0x00,0x1F,0x01},279},
  {{0x00,0x1F,0x1F},48},
  {{0x00,0x1F,0x20},1581},
  {{0x00,0x1F,0x33},687},
  {{0x00,0x1F,0x3B},1042},
  {{0x00,0x1F,0x6B},1412},
  {{0x00,0x1F,0xA7},361},
  {{0x00,0x1F,0xC6},885},
  {{0x00,0x1F,0xC9},0},
  {{0x00,0x1F,0xE3},1412},
  {{0x00,0x1F,0xE4},150},
  {{0x00,0x20,0x3D},1600},
  {{0x00,0x20,0xAA},1646},
  {{0x00,0x21,0x08},279},
  {{0x00,0x21,0x19},1674},
  {{0x00,0x21,0x27},784},
  {{0x00,0x21,0x29},866},
  {{0x00,0x21,0x5D},1042},
  {{0x00,0x21,0x70},565},
  {{0x00,0x21,0x91},964},
  {{0x00,0x21,0x9E},150},
  {{0x00,0x21,0xBE},1228},
  {{0x00,0x21,0xD2},122},
  {{0x00,0x21,0xFB},1412},
  {{0x00,0x21,0xFE},279},
  {{0x00,0x22,0x3F},687},
  {{0x00,0x22,0x6B},866},
  {{0x00,0x22,0x75},1183},
  {{0x00,0x22,0x91},0},
  {{0x00,0x22,0x98},150},
  {{0x00,0x22,0xA6},1709},
  {{0x00,0x22,0xA9},1412},
  {{0x00,0x22,0xB0},964},
  {{0x00,0x22,0xFA},1042},
  {{0x00,0x23,0x12},297},
  {{0x00,0x23,0x15},1042},
  {{0x00,0x23,0x45},150},
  {{0x00,0x23,0x54},885},
  {{0x00,0x23,0x5E},0},
  {{0x00,0x23,0x69},866},
  {{0x00,0x23,0x7D},186},
  {{0x00,0x23,0xAE},565},
  {{0x00,0x23,0xC2},1745},
  {{0x00,0x23,0xCD},784},
  {{0x00,0x23,0xF1},150},
  {{0x00,0x23,0xF8},1058},
  {{0x00,0x24,0x03},279},
  {{0x00,0x24,0x45},167},
  {{0x00,0x24,0x50},0},
  {{0x00,0x24,0x54},122},
  {{0x00,0x24,0x83},1412},
  {{0x00,0x24,0x8D},361},
  {{0x00,0x24,0xB2},687},
  {{0x00,0x24,0xBE},150},
  {{0x00,0x24,0xEF},150},
  {{0x00,0x25,0x00},297},
  {{0x00,0x25,0x1B},1774},
  {{0x00,0x25,0x38},1794},
  {{0x00,0x25,0x45},0},
  {{0x00,0x25,0x48},279},
  {{0x00,0x25,0x64},565},
  {{0x00,0x25,0x86},784},
  {{0x00,0x25,0x9C},866},
  {{0x00,0x25,0xAE},308},
  {{0x00,0x25,0xE5},1412},
  {{0x00,0x25,0xE7},150},
  {{0x00,0x26,0x37},1674},
  {{0x00,0x26,0x51},0},
  {{0x00,0x26,0x55},186},
  {{0x00,0x26,0x5A},964},
  {{0x00,0x26,0xB0},297},
  {{0x00,0x26,0xC6},1042},
  {{0x00,0x26,0xCC},279},
  {{0x00,0x26,0xE2},1412},
  {{0x00,0x26,0xF2},687},
  {{0x00,0x27,0x10},1042},
  {{0x00,0x27,0x19},784},
  {{0x00,0x27,0x22},1154},
  {{0x00,0x27,0xE3},0},
  {{0x00,0x30,0x40},0},
  {{0x00,0x30,0x88},217},
  {{0x00,0x30,0xAF},1841},
  {{0x00,0x30,0xB6},0},
  {{0x00,0x30,0xBD},1856},
  {{0x00,0x31,0x92},1874},
  {{0x00,0x33,0x7A},1894},
  {{0x00,0x34,0xDA},1412},
  {{0x00,0x3A,0x9B},0},
  {{0x00,0x3D,0xE8},1412},
  {{0x00,0x3E,0xC4},1909},
  {{0x00,0x40,0x26},574},
  {{0x00,0x45,0x1D},0},
  {{0x00,0x4A,0x77},1167},
  {{0x00,0x4B,0x12},1932},
  {{0x00,0x4E,0x01},565},
  {{0x00,0x50,0x09},1946},
  {{0x00,0x50,0x73},0},
  {{0x00,0x50,0x7F},1481},
  {{0x00,0x50,0x8B},186},
  {{0x00,0x50,0xBA},964},
  {{0x00,0x50,0xFC},48},
  {{0x00,0x56,0x2B},0},
  {{0x00,0x56,0xCD},297},
  {{0x00,0x57,0xC1},1412},
  {{0x00,0x5F,0x67},1874},
  {{0x00,0x60,0x47},0},
  {{0x00,0x62,0x01},1973},
  {{0x00,0x66,0x19},1909},
  {{0x00,0x68,0xEB},2013},
  {{0x00,0x6F,0x64},122},
  {{0x00,0x70,0x07},1932},
  {{0x00,0x71,0x47},2020},
  {{0x00,0x72,0x78},0},
  {{0x00,0x72,0xEE},1042},
  {{0x00,0x78,0x39},2044},
  {{0x00,0x7C,0x2D},122},
  {{0x00,0x7D,0x60},297},
  {{0x00,0x80,0x37},202},
  {{0x00,0x86,0x21},2020},
  {{0x00,0x8A,0x96},0},
  {{0x00,0x8E,0xF2},687},
  {{0x00,0x90,0x20},2050},
  {{0x00,0x90,0x30},2079},
  {{0x00,0x90,0x3E},2096},
  {{0x00,0x90,0x92},0},
  {{0x00,0x93,0x37},1042},
  {{0x00,0x97,0xF1},297},
  {{0x00,0x9A,0xCD},1240},
  {{0x00,0x9C,0x02},186},
  {{0x00,0x9C,0xC0},2131},
  {{0x00,0x9E,0x1E},0},
  {{0x00,0x9E,0xC8},2166},
  {{0x00,0xA1,0x59},2195},
  {{0x00,0xAA,0x00},261},
  {{0x00,0xAA,0x70},1412},
  {{0x00,0xAD,0x24},2210},
  {{0x00,0xAF,0x1F},0},
  {{0x00,0xB0,0xD0},565},
  {{0x00,0xB4,0x63},2231},
  {{0x00,0xB7,0x71},0},
  {{0x00,0xBB,0x3A},2020},
  {{0x00,0xBF,0x61},122},
  {{0x00,0xC2,0xC6},1042},
  {{0x00,0xCC,0xFC},0},
  {{0x00,0xCD,0xFE},297},
  {{0x00,0xD0,0xBB},0},
  {{0x00,0xD0,0xDE},2240},
  {{0x00,0xD7,0x6D},1042},
  {{0x00,0xD8,0xA2},1909},
  {{0x00,0xD9,0xD1},361},
  {{0x00,0xDE,0xFB},0},
  {{0x00,0xE0,0x18},885},
  {{0x00,0xE0,0x4C},2267},
  {{0x00,0xE0,0x91},2195},
  {{0x00,0xE0,0xF7},0},
  {{0x00,0xE3,0xB2},122},
  {{0x00,0xE4,0x00},1091},
  {{0x00,0xE4,0x21},361},
  {{0x00,0xEB,0x2D},150},
  {{0x00,0xEB,0xD8},2294},
  {{0x00,0xEC,0x0A},2166},
  {{0x00,0xF3,0x61},2020},
  {{0x00,0xF6,0x20},1286},
  {{0x00,0xF6,0x63},0},
  {{0x00,0xFA,0xDE},1973},
  {{0x00,0xFB,0x4A},1932},
  {{0x00,0xFC,0x8B},2020},
  {{0x04,0x00,0x6E},1286},
  {{0x04,0x01,0xA1},649},
  {{0x04,0x01,0xBB},2325},
  {{0x04,0x02,0x1F},1240},
  {{0x04,0x09,0x86},1021},
  {{0x04,0x0C,0xCE},297},
  {{0x04,0x0F,0x66},1874},
  {{0x04,0x10,0x6B},2166},
  {{0x04,0x18,0xD6},1154},
  {{0x04,0x1B,0x6D},1412},
  {{0x04,0x1B,0xBA},122},
  {{0x04,0x1C,0x6C},1042},
  {{0x04,0x23,0x36},1058},
  {{0x04,0x2E,0xC1},297},
  {{0x04,0x3D,0x6E},2044},
  {{0x04,0x4A,0x6C},1240},
  {{0x04,0x4E,0x06},2346},
  {{0x04,0x52,0xF3},297},
  {{0x04,0x5D,0x4B},150},
  {{0x04,0x64,0xFA},565},
  {{0x04,0x6C,0x59},1042},
  {{0x04,0x6C,0x9D},0},
  {{0x04,0x6F,0x00},2195},
  {{0x04,0x72,0xEF},297},
  {{0x04,0x79,0x70},1240},
  {{0x04,0x7A,0x0B},2358},
  {{0x04,0x83,0x08},1932},
  {{0x04,0x92,0x26},885},
  {{0x04,0xA1,0x51},687},
  {{0x04,0xA8,0x1C},1240},
  {{0x04,0xB1,0x67},2166},
  {{0x04,0xB2,0x47},1932},
  {{0x04,0xB4,0x29},122},
  {{0x04,0xBA,0xD6},964},
  {{0x04,0xBC,0x6D},297},
  {{0x04,0xBD,0x88},839},
  {{0x04,0xBF,0x6D},1058},
  {{0x04,0xC2,0x41},2044},
  {{0x04,0xC8,0x45},1874},
  {{0x04,0xC8,0xB0},1286},
  {{0x04,0xCA,0xED},1240},
  {{0x04,0xCB,0x01},122},
  {{0x04,0xCF,0x8C},2394},
  {{0x04,0xD1,0x3A},2166},
  {{0x04,0xD3,0xB0},1042},
  {{0x04,0xD9,0xF5},885},
  {{0x04,0xEC,0xD8},1042},
  {{0x04,0xEF,0x61},565},
  {{0x04,0xF1,0x3E},297},
  {{0x04,0xF7,0x78},361},
  {{0x04,0xF9,0xF8},784},
  {{0x04,0xFB,0x66},2346},
  {{0x04,0xFE,0x31},122},
  {{0x04,0xFE,0x7F},0},
  {{0x04,0xFE,0x8D},1240},
  {{0x08,0x00,0x46},150},
  {{0x08,0x00,0x6F},2421},
  {{0x08,0x02,0x8E},687},
  {{0x08,0x11,0x96},1042},
  {{0x08,0x12,0xA5},2020},
  {{0x08,0x15,0x2F},2443},
  {{0x08,0x18,0x1A},1167},
  {{0x08,0x1C,0x6E},2166},
  {{0x08,0x1F,0x71},784},
  {{0x08,0x27,0x6B},1909},
  {{0x08,0x2C,0xB6},297},
  {{0x08,0x35,0x7D},308},
  {{0x08,0x36,0xC9},687},
  {{0x08,0x3A,0x8D},1932},
  {{0x08,0x3A,0xF2},1932},
  {{0x08,0x3D,0x88},122},
  {{0x08,0x3F,0x21},1973},
  {{0x08,0x57,0x00},784},
  {{0x08,0x57,0xFB},2020},
  {{0x08,0x63,0x61},1240},
  {{0x08,0x6A,0xE5},2020},
  {{0x08,0x6D,0x41},297},
  {{0x08,0x71,0x1C},2479},
  {{0x08,0x71,0x90},1042},
  {{0x08,0x7B,0x0F},2020},
  {{0x08,0x7C,0x39},2020},
  {{0x08,0x84,0x9D},2020},
  {{0x08,0x86,0x3B},1183},
  {{0x08,0x8A,0xF1},2294},
  {{0x08,0x8B,0xC8},1286},
  {{0x08,0x8F,0xC3},1543},
  {{0x08,0x91,0x15},2020},
  {{0x08,0x91,0xA3},2020},
  {{0x08,0x92,0x72},1932},
  {{0x08,0x95,0x42},297},
  {{0x08,0x97,0x34},839},
  {{0x08,0x9C,0x86},2492},
  {{0x08,0x9E,0x08},1286},
  {{0x08,0x9E,0x84},1240},
  {{0x08,0xA6,0xBC},2020},
  {{0x08,0xA6,0xF7},1932},
  {{0x08,0xAD,0x0A},1932},
  {{0x08,0xAE,0xD6},122},
  {{0x08,0xB3,0x39},2166},
  {{0x08,0xB4,0xB1},1286},
  {{0x08,0xB6,0x1F},1932},
  {{0x08,0xBD,0x43},687},
  {{0x08,0xBE,0xAC},48},
  {{0x08,0xBF,0xB8},885},
  {{0x08,0xC2,0x24},2020},
  {{0x08,0xCC,0x27},1973},
  {{0x08,0xD1,0xF9},1932},
  {{0x08,0xD2,0x3E},1042},
  {{0x08,0xD4,0x2B},122},
  {{0x08,0xD4,0x6A},1412},
  {{0x08,0xDF,0x1F},906},
  {{0x08,0xE6,0x3B},1167},
  {{0x08,0xE7,0xE5},1909},
  {{0x08,0xEC,0xF5},0},
  {{0x08,0xF4,0xAB},297},
  {{0x08,0xF9,0xE0},1932},
  {{0x08,0xFD,0x0E},122},
  {{0x0C,0x0E,0x76},2210},
  {{0x0C,0x0E,0xCB},1909},
  {{0x0C,0x15,0x63},297},
  {{0x0C,0x1C,0x31},2294},
  {{0x0C,0x1D,0xAF},2166},
  {{0x0C,0x20,0xD3},2131},
  {{0x0C,0x29,0xEF},565},
  {{0x0C,0x2F,0xB0},122},
  {{0x0C,0x31,0xDC},1240},
  {{0x0C,0x3E,0x9F},297},
  {{0x0C,0x41,0x3E},308},
  {{0x0C,0x43,0xF9},2020},
  {{0x0C,0x47,0xC9},2020},
  {{0x0C,0x48,0x85},1412},
  {{0x0C,0x4B,0x54},784},
  {{0x0C,0x4E,0xA0},1932},
  {{0x0C,0x54,0x15},1042},
  {{0x0C,0x6A,0xC4},297},
  {{0x0C,0x70,0x43},361},
  {{0x0C,0x72,0x2C},784},
  {{0x0C,0x72,0xD9},1167},
  {{0x0C,0x75,0xBD},0},
  {{0x0C,0x7C,0x28},2521},
  {{0x0C,0x7D,0xB0},1973},
  {{0x0C,0x80,0x63},784},
  {{0x0C,0x82,0x68},784},
  {{0x0C,0x83,0x9A},1909},
  {{0x0C,0x8B,0x95},1932},
  {{0x0C,0x8D,0xCA},122},
  {{0x0C,0x8E,0x29},1021},
  {{0x0C,0x91,0x92},1042},
  {{0x0C,0x98,0x38},2166},
  {{0x0C,0xA3,0xB2},297},
  {{0x0C,0xB6,0xD2},2210},
  {{0x0C,0xB7,0x8E},1909},
  {{0x0C,0xB8,0x15},1932},
  {{0x0C,0xC4,0x13},1286},
  {{0x0C,0xC9,0x8A},1042},
  {{0x0C,0xD7,0x46},297},
  {{0x0C,0xDC,0x7E},1932},
  {{0x0C,0xDC,0x91},2020},
  {{0x0C,0xDF,0xA4},122},
  {{0x0C,0xE6,0x23},1909},
  {{0x0C,0xEA,0x14},1154},
  {{0x0C,0xEC,0x8D},1973},
  {{0x0C,0xED,0xC8},2166},
  {{0x0C,0xEE,0x99},2020},
  {{0x0C,0xEF,0x15},1874},
  {{0x0C,0xF5,0xA4},0},
  {{0x0C,0xFE,0x45},361},
  {{0x10,0x00,0x20},297},
  {{0x10,0x00,0x3B},1932},
  {{0x10,0x01,0x8C},2564},
  {{0x10,0x02,0xB5},1042},
  {{0x10,0x06,0x1C},1932},
  {{0x10,0x09,0xF9},2020},
  {{0x10,0x0C,0x6B},687},
  {{0x10,0x0D,0x7F},687},
  {{0x10,0x1D,0x6E},839},
  {{0x10,0x20,0xBA},1932},
  {{0x10,0x25,0x13},2195},
  {{0x10,0x27,0xF5},1874},
  {{0x10,0x29,0xAB},122},
  {{0x10,0x39,0x17},122},
  {{0x10,0x39,0x4E},2604},
  {{0x10,0x3B,0x54},1240},
  {{0x10,0x3D,0x1C},1042},
  {{0x10,0x3F,0x44},2166},
  {{0x10,0x40,0xF3},297},
  {{0x10,0x4E,0x89},442},
  {{0x10,0x4F,0xA8},150},
  {{0x10,0x51,0xDB},1932},
  {{0x10,0x52,0x1C},1932},
  {{0x10,0x5A,0x95},1874},
  {{0x10,0x5F,0xAD},1042},
  {{0x10,0x62,0xE5},186},
  {{0x10,0x67,0xA3},1240},
  {{0x10,0x68,0x3F},1412},
  {{0x10,0x71,0xB3},1058},
  {{0x10,0x7B,0x44},885},
  {{0x10,0x7B,0xCE},2044},
  {{0x10,0x7D,0x1A},565},
  {{0x10,0x8E,0xE0},122},
  {{0x10,0x91,0xA8},1932},
  {{0x10,0x94,0x97},2652},
  {{0x10,0x94,0xBB},297},
  {{0x10,0x96,0x93},2020},
  {{0x10,0x97,0xBD},1932},
  {{0x10,0xA2,0xD3},297},
  {{0x10,0xA4,0xDA},1240},
  {{0x10,0xA5,0x1D},1042},
  {{0x10,0xA8,0x5B},2671},
  {{0x10,0xAE,0x60},2020},
  {{0x10,0xB3,0xC6},0},
  {{0x10,0xB4,0x1D},1932},
  {{0x10,0xB6,0x76},2013},
  {{0x10,0xBD,0xA3},1932},
  {{0x10,0xBE,0xF5},2210},
  {{0x10,0xBF,0x67},2020},
  {{0x10,0xC1,0x97},2166},
  {{0x10,0xC3,0x7B},885},
  {{0x10,0xC5,0x95},2710},
  {{0x10,0xC5,0xFA},1058},
  {{0x10,0xC7,0x35},308},
  {{0x10,0xCE,0x02},2020},
  {{0x10,0xCE,0xE9},297},
  {{0x10,0xD3,0x8A},122},
  {{0x10,0xD9,0xA2},1286},
  {{0x10,0xDA,0x43},687},
  {{0x10,0xDA,0x49},1909},
  {{0x10,0xF1,0xF2},1412},
  {{0x10,0xF9,0x6F},1412},
  {{0x10,0xFE,0xED},784},
  {{0x14,0x01,0x52},122},
  {{0x14,0x04,0x98},297},
  {{0x14,0x08,0x08},1932},
  {{0x14,0x09,0xB4},1167},
  {{0x14,0x0A,0xC5},2020},
  {{0x14,0x0F,0x42},2044},
  {{0x14,0x13,0x0B},442},
  {{0x14,0x16,0x9D},0},
  {{0x14,0x18,0x77},565},
  {{0x14,0x18,0xC3},1042},
  {{0x14,0x1A,0xA3},1973},
  {{0x14,0x20,0x5E},297},
  {{0x14,0x22,0x3B},1286},
  {{0x14,0x2B,0x2F},1932},
  {{0x14,0x30,0x04},1240},
  {{0x14,0x32,0xD1},122},
  {{0x14,0x33,0x5C},1932},
  {{0x14,0x36,0x0E},1058},
  {{0x14,0x36,0xC6},2717},
  {{0x14,0x3F,0xA6},2760},
  {{0x14,0x49,0xBC},1481},
  {{0x14,0x4C,0xFF},813},
  {{0x14,0x56,0x3A},1909},
  {{0x14,0x59,0xC0},687},
  {{0x14,0x60,0xCB},297},
  {{0x14,0x63,0x93},1932},
  {{0x14,0x75,0x5B},1042},
  {{0x14,0x75,0x90},784},
  {{0x14,0x76,0x49},839},
  {{0x14,0x7B,0xAC},2044},
  {{0x14,0x86,0x92},784},
  {{0x14,0x87,0x6A},297},
  {{0x14,0x8C,0x4A},1240},
  {{0x14,0x90,0x7A},2564},
  {{0x14,0x91,0x38},2020},
  {{0x14,0x91,0x82},1183},
  {{0x14,0x95,0xCE},297},
  {{0x14,0x96,0xE5},122},
  {{0x14,0x9F,0xE8},2717},
  {{0x14,0xA6,0xB9},122},
  {{0x14,0xB3,0x1F},565},
  {{0x14,0xB9,0x03},1240},
  {{0x14,0xBD,0x61},297},
  {{0x14,0xC1,0x4E},1286},
  {{0x14,0xC1,0x9F},1932},
  {{0x14,0xC9,0x13},2195},
  {{0x14,0xCC,0x20},784},
  {{0x14,0xCF,0x92},784},
  {{0x14,0xD5,0x5C},297},
  {{0x14,0xD6,0x4D},2210},
  {{0x14,0xD8,0x64},784},
  {{0x14,0xD8,0x81},2564},
  {{0x14,0xDD,0xA9},885},
  {{0x14,0xE6,0xE4},784},
  {{0x14,0xEB,0x03},2803},
  {{0x14,0xEB,0x08},1240},
  {{0x14,0xEB,0xB6},1874},
  {{0x14,0xF4,0x2A},122},
  {{0x14,0xF6,0xD8},1042},
  {{0x18,0x00,0x2D},150},
  {{0x18,0x00,0xDB},2836},
  {{0x18,0x01,0xF1},2166},
  {{0x18,0x02,0xAE},2131},
  {{0x18,0x0B,0x1B},2020},
  {{0x18,0x1E,0xB0},122},
  {{0x18,0x26,0x66},122},
  {{0x18,0x3D,0xA2},1042},
  {{0x18,0x3E,0xEF},297},
  {{0x18,0x44,0xE6},1167},
  {{0x18,0x46,0x17},122},
  {{0x18,0x48,0xBE},2020},
  {{0x18,0x55,0x0F},1228},
  {{0x18,0x56,0x44},1240},
  {{0x18,0x59,0x36},2166},
  {{0x18,0x5A,0x58},565},
  {{0x18,0x5B,0x00},2044},
  {{0x18,0x5B,0xB3},122},
  {{0x18,0x65,0x90},297},
  {{0x18,0x69,0x45},1874},
  {{0x18,0x74,0x2E},2020},
  {{0x18,0x7A,0x3B},839},
  {{0x18,0x83,0x31},122},
  {{0x18,0x8B,0x0E},1932},
  {{0x18,0x93,0x41},1042},
  {{0x18,0xA5,0xFF},1021},
  {{0x18,0xA6,0xF7},784},
  {{0x18,0xA9,0x9B},565},
  {{0x18,0xAF,0x61},297},
  {{0x18,0xB4,0x30},2847},
  {{0x18,0xBF,0xB3},1794},
  {{0x18,0xC5,0x8A},1240},
  {{0x18,0xD6,0xC7},784},
  {{0x18,0xE7,0xF4},297},
  {{0x18,0xE8,0x29},1154},
  {{0x18,0xEC,0xE7},574},
  {{0x18,0xF0,0xE4},2166},
  {{0x18,0xF2,0x2C},784},
  {{0x18,0xF7,0xF6},2346},
  {{0x18,0xF9,0x35},0},
  {{0x18,0xFE,0x34},1932},
  {{0x1C,0x08,0xC1},483},
  {{0x1C,0x0B,0x8B},1154},
  {{0x1C,0x0D,0x7D},297},
  {{0x1C,0x0E,0xAF},1909},
  {{0x1C,0x12,0xB0},2020},
  {{0x1C,0x1A,0xDF},308},
  {{0x1C,0x1B,0xB5},1042},
  {{0x1C,0x23,0x2C},122},
  {{0x1C,0x27,0x04},1167},
  {{0x1C,0x28,0xAF},839},
  {{0x1C,0x29,0x04},1932},
  {{0x1C,0x2A,0x8B},2044},
  {{0x1C,0x2A,0xB0},2861},
  {{0x1C,0x3B,0xF3},784},
  {{0x1C,0x3C,0x78},297},
  {{0x1C,0x3C,0xD4},1240},
  {{0x1C,0x40,0x24},565},
  {{0x1C,0x44,0x19},784},
  {{0x1C,0x4D,0x66},2020},
  {{0x1C,0x53,0xF9},1286},
  {{0x1C,0x56,0xFE},1973},
  {{0x1C,0x5A,0x6B},2896},
  {{0x1C,0x5F,0x2B},2210},
  {{0x1C,0x61,0xB4},1874},
  {{0x1C,0x62,0xB8},122},
  {{0x1C,0x64,0x65},1932},
  {{0x1C,0x67,0x58},1240},
  {{0x1C,0x69,0x20},1932},
  {{0x1C,0x69,0x32},2929},
  {{0x1C,0x6A,0x1B},1154},
  {{0x1C,0x71,0x25},297},
  {{0x1C,0x74,0x0D},1058},
  {{0x1C,0x7A,0xCF},2131},
  {{0x1C,0x7B,0x21},150},
  {{0x1C,0x7E,0xE5},2210},
  {{0x1C,0x86,0x9A},122},
  {{0x1C,0x87,0x2C},885},
  {{0x1C,0x87,0xE3},2325},
  {{0x1C,0x8B,0x84},2671},
  {{0x1C,0x8F,0x57},1932},
  {{0x1C,0x90,0xBE},2346},
  {{0x1C,0x91,0x80},297},
  {{0x1C,0x93,0xC4},2020},
  {{0x1C,0x9D,0xC2},1932},
  {{0x1C,0xB4,0x6C},1240},
  {{0x1C,0xBD,0xB9},2210},
  {{0x1C,0xC1,0x0C},1042},
  {{0x1C,0xC2,0x12},649},
  {{0x1C,0xC3,0xAB},1932},
  {{0x1C,0xCC,0xD6},2166},
  {{0x1C,0xD1,0xD7},2977},
  {{0x1C,0xDB,0xD4},1932},
  {{0x1C,0xDE,0xA7},0},
  {{0x1C,0xE4,0xCB},2671},
  {{0x1C,0xE6,0x1D},122},
  {{0x1C,0xE6,0x2B},297},
  {{0x1C,0xEA,0xAC},2564},
  {{0x1C,0xF2,0x9A},1286},
  {{0x1C,0xFA,0x68},784},
  {{0x1C,0xFE,0x2B},2020},
  {{0x20,0x04,0x0F},565},
  {{0x20,0x08,0xED},1240},
  {{0x20,0x0C,0xC8},687},
  {{0x20,0x10,0xB1},2020},
  {{0x20,0x15,0x82},297},
  {{0x20,0x15,0xDE},122},
  {{0x20,0x17,0x42},2195},
  {{0x20,0x1A,0x06},1543},
  {{0x20,0x1F,0x3B},1286},
  {{0x20,0x21,0xA5},1412},
  {{0x20,0x23,0x51},1874},
  {{0x20,0x25,0x65},1932},
  {{0x20,0x33,0x89},1286},
  {{0x20,0x34,0x62},2166},
  {{0x20,0x36,0x26},1874},
  {{0x20,0x36,0xD0},1973},
  {{0x20,0x3A,0x43},1042},
  {{0x20,0x3B,0x34},2166},
  {{0x20,0x3B,0x67},122},
  {{0x20,0x3C,0xAE},297},
  {{0x20,0x43,0xA8},1932},
  {{0x20,0x4C,0x03},839},
  {{0x20,0x4C,0x9E},0},
  {{0x20,0x4E,0x7F},687},
  {{0x20,0x50,0x0D},1932},
  {{0x20,0x53,0x83},1240},
  {{0x20,0x54,0x76},150},
  {{0x20,0x5A,0x1D},1167},
  {{0x20,0x5D,0x47},2131},
  {{0x20,0x5F,0x3D},167},
  {{0x20,0x64,0x32},1674},
  {{0x20,0x6B,0xE7},784},
  {{0x20,0x6E,0xF1},1932},
  {{0x20,0x72,0xA9},2861},
  {{0x20,0x78,0xCD},297},
  {{0x20,0x82,0xC0},2166},
  {{0x20,0x91,0xDF},297},
  {{0x20,0x9B,0xA9},1932},
  {{0x20,0xA1,0x71},2020},
  {{0x20,0xA2,0x00},1240},
  {{0x20,0xA6,0x0C},2166},
  {{0x20,0xA9,0x9B},308},
  {{0x20,0xAA,0x4B},866},
  {{0x20,0xAB,0x53},1973},
  {{0x20,0xBE,0xB8},2020},
  {{0x20,0xC9,0xD0},297},
  {{0x20,0xD4,0x76},2020},
  {{0x20,0xD5,0xBF},122},
  {{0x20,0xD5,0xC2},2671},
  {{0x20,0xDA,0x22},1240},
  {{0x20,0xDC,0xE6},784},
  {{0x20,0xDE,0x1E},2044},
  {{0x20,0xDF,0xB9},1286},
  {{0x20,0xE1,0x5D},1874},
  {{0x20,0xE5,0x2A},687},
  {{0x20,0xE5,0xA4},2671},
  {{0x20,0xE7,0xC8},1932},
  {{0x20,0xF0,0x94},1286},
  {{0x20,0xF1,0xB2},1894},
  {{0x20,0xFA,0x85},297},
  {{0x20,0xFE,0x00},2020},
  {{0x24,0x01,0x6F},1909},
  {{0x24,0x05,0x88},1286},
  {{0x24,0x0A,0x3F},122},
  {{0x24,0x0A,0xC4},1932},
  {{0x24,0x11,0x45},2166},
  {{0x24,0x21,0xAB},150},
  {{0x24,0x23,0x61},2131},
  {{0x24,0x29,0x34},1286},
  {{0x24,0x29,0xB0},1240},
  {{0x24,0x2A,0x04},0},
  {{0x24,0x2B,0xD6},2231},
  {{0x24,0x2F,0xD0},1874},
  {{0x24,0x41,0x8C},1042},
  {{0x24,0x46,0xC8},1973},
  {{0x24,0x46,0xE4},1240},
  {{0x24,0x4B,0x03},122},
  {{0x24,0x4B,0xFE},885},
  {{0x24,0x4C,0xAB},1932},
  {{0x24,0x4C,0xE3},2020},
  {{0x24,0x53,0xED},565},
  {{0x24,0x55,0x9A},297},
  {{0x24,0x58,0x7C},1932},
  {{0x24,0x5A,0x4C},1154},
  {{0x24,0x5A,0x5F},784},
  {{0x24,0x60,0xB3},122},
  {{0x24,0x62,0xAB},1932},
  {{0x24,0x62,0xCE},839},
  {{0x24,0x64,0x77},2564},
  {{0x24,0x64,0x9F},1909},
  {{0x24,0x69,0x68},784},
  {{0x24,0x6A,0x0E},2013},
  {{0x24,0x6F,0x28},1932},
  {{0x24,0x71,0x52},565},
  {{0x24,0x81,0xC7},1909},
  {{0x24,0x92,0x0E},122},
  {{0x24,0x95,0x2F},1286},
  {{0x24,0xA0,0x74},297},
  {{0x24,0xA1,0x60},1932},
  {{0x24,0xA4,0x3C},1154},
  {{0x24,0xA6,0x5E},1167},
  {{0x24,0xB2,0xDE},1932},
  {{0x24,0xB6,0x57},0},
  {{0x24,0xC4,0x2F},3016},
  {{0x24,0xCB,0xE1},2346},
  {{0x24,0xCE,0x33},2020},
  {{0x24,0xCF,0x24},2564},
  {{0x24,0xD5,0x3B},1973},
  {{0x24,0xD7,0xEB},1932},
  {{0x24,0xD9,0x04},3033},
  {{0x24,0xDA,0x33},1240},
  {{0x24,0xDB,0xED},122},
  {{0x24,0xDC,0xC3},1932},
  {{0x24,0xDE,0x8A},2521},
  {{0x24,0xDF,0xA7},3081},
  {{0x24,0xE2,0x71},3119},
  {{0x24,0xE3,0x14},297},
  {{0x24,0xE5,0x0F},1286},
  {{0x24,0xE5,0xAA},3158},
  {{0x24,0xEB,0xED},1240},
  {{0x24,0xEC,0x4A},1932},
  {{0x24,0xEE,0x9A},1042},
  {{0x24,0xF5,0xA2},1183},
  {{0x24,0xF5,0xAA},122},
  {{0x28,0x05,0xA5},1932},
  {{0x28,0x0B,0x5C},297},
  {{0x28,0x0D,0xFC},361},
  {{0x28,0x12,0xD0},1973},
  {{0x28,0x16,0x7F},2166},
  {{0x28,0x16,0xAD},1042},
  {{0x28,0x24,0xC9},2020},
  {{0x28,0x27,0xBF},122},
  {{0x28,0x2C,0xB2},784},
  {{0x28,0x2C,0xC4},1240},
  {{0x28,0x37,0x2F},1932},
  {{0x28,0x3B,0x82},2210},
  {{0x28,0x3F,0x69},150},
  {{0x28,0x40,0xDD},361},
  {{0x28,0x41,0xEC},1240},
  {{0x28,0x4B,0x54},297},
  {{0x28,0x56,0x2F},1932},
  {{0x28,0x56,0xC1},3187},
  {{0x28,0x64,0xB0},1909},
  {{0x28,0x6C,0x07},2394},
  {{0x28,0x70,0x4E},1154},
  {{0x28,0x72,0xC6},122},
  {{0x28,0x73,0xF6},2020},
  {{0x28,0x74,0xF5},2521},
  {{0x28,0x77,0x77},1167},
  {{0x28,0x77,0xF1},297},
  {{0x28,0x80,0x23},186},
  {{0x28,0x80,0x88},687},
  {{0x28,0x84,0x85},1932},
  {{0x28,0x87,0xBA},1874},
  {{0x28,0x91,0x04},1874},
  {{0x28,0x92,0x00},1042},
  {{0x28,0x93,0xFE},0},
  {{0x28,0x94,0x01},687},
  {{0x28,0xA4,0x4A},1042},
  {{0x28,0xA9,0xAE},1240},
  {{0x28,0xAF,0x42},122},
  {{0x28,0xBD,0x89},1286},
  {{0x28,0xC1,0xA0},297},
  {{0x28,0xC6,0x3F},1042},
  {{0x28,0xC6,0x8E},687},
  {{0x28,0xCC,0x01},122},
  {{0x28,0xCD,0xC1},3225},
  {{0x28,0xD5,0xB1},297},
  {{0x28,0xE3,0x1F},2166},
  {{0x28,0xE3,0x4E},1240},
  {{0x28,0xEA,0x0B},308},
  {{0x28,0xEC,0x95},297},
  {{0x28,0xEE,0x52},784},
  {{0x28,0xEF,0x01},2020},
  {{0x28,0xF1,0x0E},565},
  {{0x28,0xFA,0xA0},2131},
  {{0x28,0xFF,0x3E},1167},
  {{0x2C,0x0B,0x97},2166},
  {{0x2C,0x0D,0xA7},1042},
  {{0x2C,0x15,0xBF},122},
  {{0x2C,0x18,0x09},297},
  {{0x2C,0x19,0x5C},2564},
  {{0x2C,0x1A,0x01},1240},
  {{0x2C,0x1A,0x05},0},
  {{0x2C,0x30,0x33},687},
  {{0x2C,0x33,0x61},297},
  {{0x2C,0x3A,0xE8},1932},
  {{0x2C,0x41,0x38},186},
  {{0x2C,0x41,0xA1},906},
  {{0x2C,0x54,0xCF},1412},
  {{0x2C,0x56,0xDC},885},
  {{0x2C,0x57,0x41},0},
  {{0x2C,0x58,0xB9},2013},
  {{0x2C,0x58,0xE8},1240},
  {{0x2C,0x59,0x8A},1412},
  {{0x2C,0x71,0xFF},2020},
  {{0x2C,0x79,0xBE},784},
  {{0x2C,0x7B,0xA0},1042},
  {{0x2C,0x81,0xBF},297},
  {{0x2C,0x97,0xED},3250},
  {{0x2C,0x99,0x75},122},
  {{0x2C,0x9E,0x00},361},
  {{0x2C,0xA0,0x42},1909},
  {{0x2C,0xA7,0xEF},3288},
  {{0x2C,0xB0,0x5D},687},
  {{0x2C,0xBC,0xBB},1932},
  {{0x2C,0xBE,0x08},297},
  {{0x2C,0xCC,0x44},361},
  {{0x2C,0xCF,0x58},1240},
  {{0x2C,0xCF,0x67},3327},
  {{0x2C,0xD0,0x2D},0},
  {{0x2C,0xD2,0xE7},1136},
  {{0x2C,0xE0,0x32},3354},
  {{0x2C,0xE5,0xBD},1154},
  {{0x2C,0xEA,0xFC},1042},
  {{0x2C,0xF0,0xEE},297},
  {{0x2C,0xF2,0x95},1909},
  {{0x2C,0xF4,0x32},1932},
  {{0x2C,0xFE,0x4F},2166},
  {{0x30,0x07,0x4D},3401},
  {{0x30,0x09,0xC0},1973},
  {{0x30,0x0C,0x23},1167},
  {{0x30,0x0D,0x43},3437},
  {{0x30,0x0E,0xB8},2195},
  {{0x30,0x15,0x77},1058},
  {{0x30,0x16,0x9D},2294},
  {{0x30,0x17,0xC8},150},
  {{0x30,0x1C,0x22},839},
  {{0x30,0x23,0x03},1183},
  {{0x30,0x30,0xF9},1932},
  {{0x30,0x34,0xDB},483},
  {{0x30,0x39,0x26},150},
  {{0x30,0x3A,0x64},1042},
  {{0x30,0x3B,0x7C},297},
  {{0x30,0x46,0x9A},687},
  {{0x30,0x4D,0x1F},2020},
  {{0x30,0x4E,0x1B},1909},
  {{0x30,0x50,0xCE},2166},
  {{0x30,0x68,0x93},1874},
  {{0x30,0x6A,0x4F},943},
  {{0x30,0x6A,0x85},122},
  {{0x30,0x75,0x12},150},
  {{0x30,0x76,0x6F},1412},
  {{0x30,0x76,0xF5},1932},
  {{0x30,0x83,0x98},1932},
  {{0x30,0x83,0xD2},1973},
  {{0x30,0x85,0xA9},885},
  {{0x30,0x8A,0xF7},1909},
  {{0x30,0x90,0x48},297},
  {{0x30,0xA2,0xC2},1909},
  {{0x30,0xA8,0xDB},150},
  {{0x30,0xAE,0xA4},1932},
  {{0x30,0xAF,0xCE},2131},
  {{0x30,0xB1,0xB5},1021},
  {{0x30,0xB4,0x9E},784},
  {{0x30,0xB4,0xB8},2195},
  {{0x30,0xB5,0xC2},784},
  {{0x30,0xB9,0x30},1167},
  {{0x30,0xBD,0x13},1058},
  {{0x30,0xC6,0xF7},1932},
  {{0x30,0xC7,0xAE},122},
  {{0x30,0xC9,0x22},1932},
  {{0x30,0xCD,0xA7},122},
  {{0x30,0xD0,0x42},565},
  {{0x30,0xD5,0x3E},297},
  {{0x30,0xDE,0x4B},1874},
  {{0x30,0xE0,0x44},1286},
  {{0x30,0xE2,0x26},297},
  {{0x30,0xE3,0x7A},1042},
  {{0x30,0xE4,0xD8},1909},
  {{0x30,0xE8,0xB9},2671},
  {{0x30,0xED,0xA0},1932},
  {{0x30,0xF6,0x5D},839},
  {{0x30,0xF7,0x0D},0},
  {{0x30,0xF9,0xED},150},
  {{0x30,0xFC,0x68},784},
  {{0x30,0xFC,0xEB},1412},
  {{0x30,0xFD,0x38},1286},
  {{0x34,0x00,0xA3},1240},
  {{0x34,0x02,0x86},1042},
  {{0x34,0x02,0x9C},964},
  {{0x34,0x03,0x3D},2013},
  {{0x34,0x07,0xFB},2346},
  {{0x34,0x0A,0x33},2210},
  {{0x34,0x10,0xBE},297},
  {{0x34,0x14,0x5F},122},
  {{0x34,0x1C,0xF0},2166},
  {{0x34,0x20,0xD3},2803},
  {{0x34,0x25,0xBE},2020},
  {{0x34,0x2B,0x70},3457},
  {{0x34,0x2D,0x0F},1167},
  {{0x34,0x2E,0xB6},1240},
  {{0x34,0x31,0x11},122},
  {{0x34,0x31,0x8F},297},
  {{0x34,0x39,0x16},1286},
  {{0x34,0x3E,0xA4},2231},
  {{0x34,0x41,0x5D},1042},
  {{0x34,0x48,0xED},565},
  {{0x34,0x4D,0xF7},1412},
  {{0x34,0x5F,0x45},1932},
  {{0x34,0x60,0xF9},1874},
  {{0x34,0x66,0x79},1240},
  {{0x34,0x69,0x87},1167},
  {{0x34,0x6E,0x9D},2346},
  {{0x34,0x70,0x69},0},
  {{0x34,0x7C,0x25},297},
  {{0x34,0x7E,0x39},279},
  {{0x34,0x7E,0x5C},953},
  {{0x34,0x80,0xB3},2166},
  {{0x34,0x84,0x46},2346},
  {{0x34,0x85,0x18},1932},
  {{0x34,0x86,0x5D},1932},
  {{0x34,0x88,0x5D},3463},
  {{0x34,0x8A,0x3B},1909},
  {{0x34,0x8E,0x89},2977},
  {{0x34,0x94,0x54},1932},
  {{0x34,0x96,0x72},784},
  {{0x34,0x97,0xF6},885},
  {{0x34,0x98,0x7A},1932},
  {{0x34,0x98,0xB5},687},
  {{0x34,0xAB,0x37},297},
  {{0x34,0xAB,0x95},1932},
  {{0x34,0xAF,0xB3},2020},
  {{0x34,0xB1,0x26},1874},
  {{0x34,0xB4,0x72},1932},
  {{0x34,0xB7,0xDA},1932},
  {{0x34,0xBE,0x00},122},
  {{0x34,0xC5,0x15},839},
  {{0x34,0xC7,0xE9},1286},
  {{0x34,0xC9,0x34},1932},
  {{0x34,0xCD,0xB0},1932},
  {{0x34,0xCE,0x00},2394},
  {{0x34,0xCF,0xF6},1042},
  {{0x34,0xD2,0x70},2020},
  {{0x34,0xD6,0x93},1909},
  {{0x34,0xDB,0xFD},0},
  {{0x34,0xDD,0xCC},1286},
  {{0x34,0xE2,0xFD},297},
  {{0x34,0xE3,0xFB},122},
  {{0x34,0xE6,0xAD},1042},
  {{0x34,0xE6,0xD7},565},
  {{0x34,0xE8,0x94},784},
  {{0x34,0xF0,0x15},2564},
  {{0x34,0xF7,0x16},784},
  {{0x34,0xFC,0xEF},1412},
  {{0x34,0xFD,0x6A},297},
  {{0x38,0x00,0x25},1042},
  {{0x38,0x0A,0x94},122},
  {{0x38,0x16,0x5A},1167},
  {{0x38,0x18,0x2B},1932},
  {{0x38,0x18,0x4C},2760},
  {{0x38,0x21,0xC7},839},
  {{0x38,0x26,0x56},3354},
  {{0x38,0x2D,0xD1},122},
  {{0x38,0x30,0xF9},1412},
  {{0x38,0x37,0x8B},1240},
  {{0x38,0x39,0xDD},2044},
  {{0x38,0x3E,0x51},1932},
  {{0x38,0x42,0x0B},953},
  {{0x38,0x43,0x7D},3481},
  {{0x38,0x44,0xBE},1932},
  {{0x38,0x45,0x54},3187},
  {{0x38,0x48,0x4C},297},
  {{0x38,0x56,0x3D},308},
  {{0x38,0x6A,0x77},122},
  {{0x38,0x6E,0xA2},2131},
  {{0x38,0x6F,0xF4},2020},
  {{0x38,0x70,0xF2},1240},
  {{0x38,0x71,0xDE},297},
  {{0x38,0x78,0x62},150},
  {{0x38,0x7A,0x0E},1042},
  {{0x38,0x80,0xDF},1973},
  {{0x38,0x83,0x45},784},
  {{0x38,0x86,0xF7},1286},
  {{0x38,0x8B,0x59},1286},
  {{0x38,0x8C,0x50},2195},
  {{0x38,0x8F,0x30},122},
  {{0x38,0x91,0x48},1167},
  {{0x38,0x91,0xB7},0},
  {{0x38,0x94,0xED},687},
  {{0x38,0xA4,0xED},2166},
  {{0x38,0xA5,0xC9},1894},
  {{0x38,0xB5,0x4D},297},
  {{0x38,0xBC,0x01},1240},
  {{0x38,0xC0,0xEA},649},
  {{0x38,0xC6,0xBD},2166},
  {{0x38,0xCA,0x84},2013},
  {{0x38,0xD4,0x0B},122},
  {{0x38,0xD5,0x47},885},
  {{0x38,0xDE,0xAD},1042},
  {{0x38,0xEC,0x0D},297},
  {{0x38,0xF0,0xC8},3512},
  {{0x38,0xF6,0xCF},1167},
  {{0x38,0xF7,0x3D},2020},
  {{0x38,0xF8,0xF6},167},
  {{0x38,0xF9,0xF5},442},
  {{0x38,0xFF,0x59},565},
  {{0x3C,0x01,0xEF},150},
  {{0x3C,0x05,0x8E},1240},
  {{0x3C,0x06,0xA7},784},
  {{0x3C,0x07,0x71},150},
  {{0x3C,0x0A,0x7A},122},
  {{0x3C,0x0D,0x0D},2671},
  {{0x3C,0x0F,0x02},1932},
  {{0x3C,0x10,0x40},3521},
  {{0x3C,0x13,0x5A},2166},
  {{0x3C,0x15,0xC2},297},
  {{0x3C,0x19,0x7D},2346},
  {{0x3C,0x1A,0x65},2044},
  {{0x3C,0x1E,0x04},2210},
  {{0x3C,0x26,0xE4},0},
  {{0x3C,0x28,0x6D},1286},
  {{0x3C,0x2C,0xA6},2861},
  {{0x3C,0x2E,0xFF},297},
  {{0x3C,0x31,0x74},1286},
  {{0x3C,0x31,0x8A},122},
  {{0x3C,0x37,0x86},687},
  {{0x3C,0x38,0xF4},150},
  {{0x3C,0x46,0xD8},784},
  {{0x3C,0x4A,0x92},186},
  {{0x3C,0x4A,0xC9},1909},
  {{0x3C,0x50,0x02},297},
  {{0x3C,0x52,0xA1},1874},
  {{0x3C,0x58,0xC2},1042},
  {{0x3C,0x5A,0xB4},1286},
  {{0x3C,0x5C,0xC4},2020},
  {{0x3C,0x61,0x05},1932},
  {{0x3C,0x62,0x00},122},
  {{0x3C,0x64,0xCF},1874},
  {{0x3C,0x6A,0x48},784},
  {{0x3C,0x6A,0xD2},1874},
  {{0x3C,0x71,0xBF},1932},
  {{0x3C,0x78,0x95},1874},
  {{0x3C,0x7F,0x6E},2166},
  {{0x3C,0x84,0x27},1932},
  {{0x3C,0x84,0x6A},784},
  {{0x3C,0x86,0x9A},1240},
  {{0x3C,0x8A,0x1F},1932},
  {{0x3C,0x8C,0xF8},1122},
  {{0x3C,0x8D,0x20},1286},
  {{0x3C,0xA0,0x70},3537},
  {{0x3C,0xA8,0x0A},2131},
  {{0x3C,0xA9,0xF4},1042},
  {{0x3C,0xB2,0x33},1909},
  {{0x3C,0xBD,0x3E},2358},
  {{0x3C,0xBD,0xD8},3553},
  {{0x3C,0xBF,0x60},297},
  {{0x3C,0xCD,0x93},3553},
  {{0x3C,0xDC,0x75},1932},
  {{0x3C,0xDC,0xBC},122},
  {{0x3C,0xDD,0x57},297},
  {{0x3C,0xE2,0x55},1932},
  {{0x3C,0xE4,0x41},2020},
  {{0x3C,0xE8,0x6E},839},
  {{0x3C,0xE9,0x0E},1932},
  {{0x3C,0xEF,0x11},1240},
  {{0x3C,0xF6,0x52},1167},
  {{0x3C,0xF7,0x2A},1136},
  {{0x3C,0xF8,0x62},1042},
  {{0x3C,0xFA,0x06},308},
  {{0x40,0x01,0x7A},0},
  {{0x40,0x08,0x77},2166},
  {{0x40,0x11,0xC3},122},
  {{0x40,0x14,0xAD},1909},
  {{0x40,0x16,0x9F},784},
  {{0x40,0x22,0xD8},1932},
  {{0x40,0x25,0xC2},1042},
  {{0x40,0x2B,0xA1},150},
  {{0x40,0x2B,0xD6},1932},
  {{0x40,0x30,0x04},297},
  {{0x40,0x31,0x3C},2394},
  {{0x40,0x3F,0x8C},784},
  {{0x40,0x40,0xA7},150},
  {{0x40,0x45,0xC4},1240},
  {{0x40,0x4A,0x03},1058},
  {{0x40,0x4C,0xCA},1932},
  {{0x40,0x53,0x8C},2195},
  {{0x40,0x58,0x99},3463},
  {{0x40,0x5C,0xFD},565},
  {{0x40,0x5D,0x82},687},
  {{0x40,0x6C,0x8F},297},
  {{0x40,0x78,0x6A},1973},
  {{0x40,0x86,0xCB},964},
  {{0x40,0x89,0xC6},2020},
  {{0x40,0x8B,0xF6},3572},
  {{0x40,0x91,0x51},1932},
  {{0x40,0x92,0x1A},297},
  {{0x40,0x95,0x95},1874},
  {{0x40,0x9A,0x30},2325},
  {{0x40,0x9B,0x21},2044},
  {{0x40,0x9B,0xCD},2210},
  {{0x40,0xA2,0xDB},2020},
  {{0x40,0xA4,0x4A},1286},
  {{0x40,0xA6,0x54},1240},
  {{0x40,0xA6,0xB7},1042},
  {{0x40,0xA9,0xCF},2020},
  {{0x40,0xAE,0x30},1874},
  {{0x40,0xB0,0x76},885},
  {{0x40,0xB0,0xFA},1412},
  {{0x40,0xB3,0xFA},297},
  {{0x40,0xB4,0xCD},2020},
  {{0x40,0xB5,0xC1},0},
  {{0x40,0xB8,0x37},150},
  {{0x40,0xCD,0x7A},3119},
  {{0x40,0xD3,0x2D},297},
  {{0x40,0xD3,0xAE},122},
  {{0x40,0xE3,0xD6},839},
  {{0x40,0xEC,0xBD},1042},
  {{0x40,0xED,0x00},1874},
  {{0x40,0xEE,0x6D},1240},
  {{0x40,0xF5,0x20},1932},
  {{0x40,0xF6,0xBC},2020},
  {{0x40,0xFA,0xFE},1973},
  {{0x44,0x00,0x10},297},
  {{0x44,0x00,0x49},2020},
  {{0x44,0x07,0x0B},1286},
  {{0x44,0x10,0x30},1286},
  {{0x44,0x16,0x22},308},
  {{0x44,0x16,0xFA},122},
  {{0x44,0x17,0x93},1932},
  {{0x44,0x1B,0xF6},1932},
  {{0x44,0x1D,0x64},1932},
  {{0x44,0x25,0xF4},297},
  {{0x44,0x27,0x2E},1909},
  {{0x44,0x3D,0x54},2020},
  {{0x44,0x41,0xF0},1167},
  {{0x44,0x42,0x01},2020},
  {{0x44,0x48,0xC1},839},
  {{0x44,0x49,0x88},1042},
  {{0x44,0x4A,0x37},2166},
  {{0x44,0x58,0x29},1228},
  {{0x44,0x61,0x32},3609},
  {{0x44,0x63,0xB6},297},
  {{0x44,0x63,0xC2},1058},
  {{0x44,0x65,0x0D},2020},
  {{0x44,0x66,0x90},784},
  {{0x44,0x6D,0x6C},122},
  {{0x44,0x6D,0x7F},2020},
  {{0x44,0x6E,0xE5},1240},
  {{0x44,0x71,0x47},2861},
  {{0x44,0x73,0xD6},3512},
  {{0x44,0x74,0x6C},150},
  {{0x44,0x7B,0x30},1932},
  {{0x44,0x7B,0x45},2020},
  {{0x44,0x80,0xEB},1973},
  {{0x44,0x94,0xFC},687},
  {{0x44,0x9E,0xF9},2131},
  {{0x44,0xA1,0x91},1240},
  {{0x44,0xA5,0x6E},687},
  {{0x44,0xA7,0xF4},297},
  {{0x44,0xA8,0x42},565},
  {{0x44,0xAF,0x28},1042},
  {{0x44,0xB1,0x76},1932},
  {{0x44,0xB3,0x2D},784},
  {{0x44,0xB4,0xB2},2020},
  {{0x44,0xBB,0x3B},1286},
  {{0x44,0xBD,0x8D},1932},
  {{0x44,0xC6,0x3C},122},
  {{0x44,0xCB,0x8B},483},
  {{0x44,0xCB,0xAD},2166},
  {{0x44,0xD4,0xE0},150},
  {{0x44,0xD5,0xCC},2020},
  {{0x44,0xD7,0x91},1240},
  {{0x44,0xD9,0xE7},1154},
  {{0x44,0xDF,0x65},2564},
  {{0x44,0xE0,0x8E},1228},
  {{0x44,0xE6,0x6E},297},
  {{0x44,0xF7,0x70},2564},
  {{0x44,0xFE,0x3B},1021},
  {{0x48,0x0A,0x28},297},
  {{0x48,0x0E,0xEC},784},
  {{0x48,0x12,0x8F},1240},
  {{0x48,0x13,0x18},1167},
  {{0x48,0x22,0x54},1874},
  {{0x48,0x27,0xE2},1932},
  {{0x48,0x27,0xEA},122},
  {{0x48,0x2F,0x6B},839},
  {{0x48,0x31,0xB7},1932},
  {{0x48,0x38,0x71},1909},
  {{0x48,0x3B,0x38},297},
  {{0x48,0x3F,0xDA},1932},
  {{0x48,0x41,0x7B},2521},
  {{0x48,0x43,0xDD},2020},
  {{0x48,0x45,0x20},1042},
  {{0x48,0x49,0xC7},122},
  {{0x48,0x4C,0x29},1240},
  {{0x48,0x55,0x19},1932},
  {{0x48,0x59,0x29},1412},
  {{0x48,0x5B,0x39},885},
  {{0x48,0x5F,0x08},784},
  {{0x48,0x5F,0x2D},2020},
  {{0x48,0x60,0x5F},1412},
  {{0x48,0x68,0x4A},1042},
  {{0x48,0x74,0x10},0},
  {{0x48,0x74,0x12},3288},
  {{0x48,0x78,0x5E},2020},
  {{0x48,0x7D,0x2E},784},
  {{0x48,0x82,0xDF},1909},
  {{0x48,0x87,0x59},2166},
  {{0x48,0x90,0x2F},1412},
  {{0x48,0x9A,0x58},122},
  {{0x48,0x9D,0x31},1932},
  {{0x48,0xA1,0x95},297},
  {{0x48,0xA6,0xB8},953},
  {{0x48,0xAD,0x9A},1042},
  {{0x48,0xAF,0xF3},1932},
  {{0x48,0xB4,0x23},2020},
  {{0x48,0xC3,0x81},1874},
  {{0x48,0xC7,0x96},122},
  {{0x48,0xCA,0x43},1932},
  {{0x48,0xCF,0xA9},1240},
  {{0x48,0xD6,0x82},1167},
  {{0x48,0xD6,0xD5},1286},
  {{0x48,0xD7,0x05},297},
  {{0x48,0xDF,0x37},839},
  {{0x48,0xE7,0x29},1932},
  {{0x48,0xED,0x80},3620},
  {{0x48,0xF6,0xEE},1932},
  {{0x48,0xF8,0xB3},866},
  {{0x48,0xFD,0x8E},1240},
  {{0x4C,0x02,0x20},2166},
  {{0x4C,0x03,0x4F},1042},
  {{0x4C,0x0B,0xBE},3634},
  {{0x4C,0x10,0xD5},784},
  {{0x4C,0x11,0xAE},1932},
  {{0x4C,0x14,0xA3},1368},
  {{0x4C,0x17,0x44},2020},
  {{0x4C,0x20,0xB8},297},
  {{0x4C,0x21,0x13},2492},
  {{0x4C,0x21,0xD0},150},
  {{0x4C,0x22,0xF3},1021},
  {{0x4C,0x34,0x88},1042},
  {{0x4C,0x3C,0x16},122},
  {{0x4C,0x49,0xE3},2166},
  {{0x4C,0x53,0xFD},2020},
  {{0x4C,0x54,0x99},1240},
  {{0x4C,0x5D,0x3C},0},
  {{0x4C,0x5D,0x6A},297},
  {{0x4C,0x60,0xAD},2020},
  {{0x4C,0x60,0xDE},687},
  {{0x4C,0x63,0x71},2166},
  {{0x4C,0x66,0xA6},122},
  {{0x4C,0x75,0x25},1932},
  {{0x4C,0x76,0x25},565},
  {{0x4C,0x77,0xCB},1042},
  {{0x4C,0x7C,0xD9},297},
  {{0x4C,0x80,0x93},1042},
  {{0x4C,0x80,0xFB},1286},
  {{0x4C,0x84,0x21},1932},
  {{0x4C,0x87,0x5D},906},
  {{0x4C,0x9E,0xFF},1058},
  {{0x4C,0xAB,0x4F},297},
  {{0x4C,0xAC,0x0A},1167},
  {{0x4C,0xAE,0x13},1240},
  {{0x4C,0xC0,0x0A},2131},
  {{0x4C,0xC3,0x82},1932},
  {{0x4C,0xC6,0x4C},2564},
  {{0x4C,0xC8,0xA1},2479},
  {{0x4C,0xCF,0x7C},2013},
  {{0x4C,0xD0,0x12},297},
  {{0x4C,0xD0,0xDD},1240},
  {{0x4C,0xD7,0x17},565},
  {{0x4C,0xDD,0x31},122},
  {{0x4C,0xE2,0x0F},2166},
  {{0x4C,0xE4,0xB6},1973},
  {{0x4C,0xE6,0x76},574},
  {{0x4C,0xEB,0x42},1042},
  {{0x4C,0xEB,0xD6},1932},
  {{0x4C,0xEF,0xC0},2020},
  {{0x4C,0xF2,0x02},2166},
  {{0x4C,0xFB,0x45},1240},
  {{0x50,0x01,0xBB},122},
  {{0x50,0x02,0x91},1932},
  {{0x50,0x07,0xC3},2020},
  {{0x50,0x12,0x5C},150},
  {{0x50,0x16,0xF4},1973},
  {{0x50,0x17,0xFF},0},
  {{0x50,0x1D,0x93},1240},
  {{0x50,0x2D,0x1D},1136},
  {{0x50,0x2F,0x9B},1042},
  {{0x50,0x32,0x37},297},
  {{0x50,0x3C,0xC4},2717},
  {{0x50,0x3D,0xD1},1874},
  {{0x50,0x3E,0xAA},784},
  {{0x50,0x46,0x5D},885},
  {{0x50,0x4A,0x6E},687},
  {{0x50,0x4F,0x3B},2564},
  {{0x50,0x50,0xA4},122},
  {{0x50,0x55,0x27},1412},
  {{0x50,0x58,0x6F},1909},
  {{0x50,0x61,0xBF},0},
  {{0x50,0x65,0xF3},186},
  {{0x50,0x67,0xF0},1058},
  {{0x50,0x6A,0x03},687},
  {{0x50,0x78,0x7D},1932},
  {{0x50,0x78,0xB0},1909},
  {{0x50,0x81,0x14},297},
  {{0x50,0x84,0x92},1042},
  {{0x50,0x85,0x69},122},
  {{0x50,0x88,0x11},2564},
  {{0x50,0x8C,0xC9},1167},
  {{0x50,0x8F,0x4C},2166},
  {{0x50,0x91,0xE3},1874},
  {{0x50,0x92,0x6A},2564},
  {{0x50,0x99,0x5A},2020},
  {{0x50,0x9A,0x88},1240},
  {{0x50,0xA0,0x09},2166},
  {{0x50,0xB0,0x3B},361},
  {{0x50,0xB7,0xC3},122},
  {{0x50,0xBC,0x96},297},
  {{0x50,0xBD,0x5F},784},
  {{0x50,0xC7,0xBF},784},
  {{0x50,0xD4,0x5C},2020},
  {{0x50,0xD4,0xF7},784},
  {{0x50,0xDA,0xD6},2166},
  {{0x50,0xDC,0xE7},2020},
  {{0x50,0xDD,0xAB},122},
  {{0x50,0xE0,0x39},1058},
  {{0x50,0xE0,0xEF},2044},
  {{0x50,0xEE,0xF8},2166},
  {{0x50,0xF3,0x51},297},
  {{0x50,0xF5,0xDA},2020},
  {{0x50,0xFA,0x84},784},
  {{0x50,0xFE,0x39},2564},
  {{0x54,0x07,0x64},1909},
  {{0x54,0x07,0x7D},687},
  {{0x54,0x10,0x4F},122},
  {{0x54,0x14,0xF3},1042},
  {{0x54,0x16,0xA5},2671},
  {{0x54,0x23,0x69},1240},
  {{0x54,0x26,0x3D},150},
  {{0x54,0x2A,0x1B},953},
  {{0x54,0x2A,0x43},297},
  {{0x54,0x2B,0x1C},2020},
  {{0x54,0x2B,0x76},1167},
  {{0x54,0x2B,0x88},2671},
  {{0x54,0x32,0x04},1932},
  {{0x54,0x40,0xAD},122},
  {{0x54,0x42,0x49},150},
  {{0x54,0x43,0xB2},1932},
  {{0x54,0x48,0x10},565},
  {{0x54,0x4C,0x8A},308},
  {{0x54,0x51,0x1B},1240},
  {{0x54,0x53,0xED},150},
  {{0x54,0x5A,0xA6},1932},
  {{0x54,0x60,0x09},1286},
  {{0x54,0x62,0xE2},297},
  {{0x54,0x67,0x49},1286},
  {{0x54,0x73,0x5A},1909},
  {{0x54,0x75,0x95},784},
  {{0x54,0x75,0xD0},0},
  {{0x54,0x8D,0x5A},1042},
  {{0x54,0x9B,0x12},122},
  {{0x54,0x9B,0x72},2346},
  {{0x54,0x9D,0xEA},1932},
  {{0x54,0xA0,0x50},885},
  {{0x54,0xA7,0x03},784},
  {{0x54,0xAF,0x97},1874},
  {{0x54,0xB8,0x0A},2210},
  {{0x54,0xB8,0xDB},297},
  {{0x54,0xBA,0xD6},1240},
  {{0x54,0xBF,0x64},565},
  {{0x54,0xC8,0x0F},784},
  {{0x54,0xD1,0x7D},122},
  {{0x54,0xD2,0x99},1874},
  {{0x54,0xD4,0x6F},1228},
  {{0x54,0xD7,0xE3},839},
  {{0x54,0xDE,0xD3},1167},
  {{0x54,0xE0,0x19},2231},
  {{0x54,0xE6,0xFC},784},
  {{0x54,0xE6,0xFD},361},
  {{0x54,0xF6,0x07},1909},
  {{0x54,0xFC,0xF0},122},
  {{0x58,0x04,0x4F},1874},
  {{0x58,0x07,0xF8},2521},
  {{0x58,0x09,0x87},2020},
  {{0x58,0x0A,0xD4},297},
  {{0x58,0x17,0x0C},150},
  {{0x58,0x18,0x62},150},
  {{0x58,0x20,0x59},2166},
  {{0x58,0x24,0x29},1286},
  {{0x58,0x2A,0xBD},1932},
  {{0x58,0x2B,0xD3},1932},
  {{0x58,0x3F,0x54},1412},
  {{0x58,0x40,0x4E},297},
  {{0x58,0x41,0x20},784},
  {{0x58,0x45,0x4C},2346},
  {{0x58,0x48,0x22},150},
  {{0x58,0x56,0xC2},1240},
  {{0x58,0x64,0xC4},297},
  {{0x58,0x6C,0x25},1042},
  {{0x58,0x6D,0x8F},866},
  {{0x58,0x70,0x7F},2346},
  {{0x58,0x87,0x85},167},
  {{0x58,0x8B,0xF3},1058},
  {{0x58,0x8C,0x81},1932},
  {{0x58,0x93,0xE8},297},
  {{0x58,0x95,0x7E},1909},
  {{0x58,0x96,0x0A},2195},
  {{0x58,0x96,0x1D},1042},
  {{0x58,0x9A,0x3E},2020},
  {{0x58,0xA2,0xB5},1412},
  {{0x58,0xA6,0x39},122},
  {{0x58,0xA8,0x7B},3644},
  {{0x58,0xA8,0xE8},2020},
  {{0x58,0xAC,0x78},0},
  {{0x58,0xB1,0x45},2671},
  {{0x58,0xB6,0x23},2564},
  {{0x58,0xBF,0x25},1932},
  {{0x58,0xCB,0x52},1286},
  {{0x58,0xCE,0x2A},1042},
  {{0x58,0xCF,0x79},1932},
  {{0x58,0xD5,0x6E},2210},
  {{0x58,0xD6,0x1F},1154},
  {{0x58,0xD7,0x59},1240},
  {{0x58,0xD8,0x12},1874},
  {{0x58,0xD9,0xC3},1973},
  {{0x58,0xE2,0x8F},297},
  {{0x58,0xE4,0x88},2020},
  {{0x58,0xE6,0xC5},1932},
  {{0x58,0xED,0x99},1167},
  {{0x58,0xEF,0x68},1183},
  {{0x58,0xFC,0xC8},3656},
  {{0x58,0xFD,0xB1},2195},
  {{0x5C,0x01,0x3B},1932},
  {{0x5C,0x02,0x14},2564},
  {{0x5C,0x09,0x79},1240},
  {{0x5C,0x0A,0x5B},1674},
  {{0x5C,0x1B,0xF4},297},
  {{0x5C,0x33,0x7B},1286},
  {{0x5C,0x35,0x3B},3481},
  {{0x5C,0x3C,0x27},122},
  {{0x5C,0x40,0x71},2166},
  {{0x5C,0x41,0x5A},3666},
  {{0x5C,0x52,0x30},297},
  {{0x5C,0x57,0x9B},2479},
  {{0x5C,0x5E,0x0A},122},
  {{0x5C,0x5F,0x67},1042},
  {{0x5C,0x61,0x17},1240},
  {{0x5C,0x62,0x8B},1874},
  {{0x5C,0x63,0xBF},784},
  {{0x5C,0x6A,0x80},1058},
  {{0x5C,0x70,0xA3},1412},
  {{0x5C,0x75,0xAF},3644},
  {{0x5C,0x84,0x3C},361},
  {{0x5C,0x87,0x9C},1042},
  {{0x5C,0x89,0x9A},784},
  {{0x5C,0x89,0xBC},297},
  {{0x5C,0x8A,0x38},186},
  {{0x5C,0x8B,0x6B},2020},
  {{0x5C,0x8F,0x40},2325},
  {{0x5C,0x96,0x66},361},
  {{0x5C,0x97,0xF3},297},
  {{0x5C,0x9A,0xA1},1909},
  {{0x5C,0x9A,0xE1},2346},
  {{0x5C,0xA3,0x9D},1674},
  {{0x5C,0xA4,0xF4},1167},
  {{0x5C,0xA6,0x4F},1874},
  {{0x5C,0xA6,0xE6},1874},
  {{0x5C,0xAA,0xFD},953},
  {{0x5C,0xAD,0x76},3572},
  {{0x5C,0xAD,0xCF},297},
  {{0x5C,0xAF,0x06},1412},
  {{0x5C,0xB5,0x24},150},
  {{0x5C,0xBA,0x37},308},
  {{0x5C,0xC3,0x07},1240},
  {{0x5C,0xC5,0xD4},1042},
  {{0x5C,0xCF,0x7F},1932},
  {{0x5C,0xD3,0x3D},122},
  {{0x5C,0xDC,0x96},1021},
  {{0x5C,0xE0,0xC5},1042},
  {{0x5C,0xE1,0x76},0},
  {{0x5C,0xE5,0x0C},2564},
  {{0x5C,0xE7,0xA0},2044},
  {{0x5C,0xE9,0x31},1874},
  {{0x5C,0xED,0x8C},839},
  {{0x5C,0xED,0xF4},122},
  {{0x5C,0xF4,0xAB},1058},
  {{0x5C,0xF9,0x38},297},
  {{0x5C,0xF9,0xDD},565},
  {{0x60,0x01,0x94},1932},
  {{0x60,0x08,0x10},1240},
  {{0x60,0x15,0x6F},1874},
  {{0x60,0x1D,0x91},1973},
  {{0x60,0x22,0x32},1154},
  {{0x60,0x29,0x2B},784},
  {{0x60,0x30,0xD4},297},
  {{0x60,0x32,0xB1},784},
  {{0x60,0x34,0x57},3682},
  {{0x60,0x38,0xE0},1183},
  {{0x60,0x3A,0x7C},784},
  {{0x60,0x3C,0xEE},1412},
  {{0x60,0x41,0x5A},1286},
  {{0x60,0x45,0x2E},1042},
  {{0x60,0x45,0xCB},885},
  {{0x60,0x4D,0xE1},1240},
  {{0x60,0x55,0xF9},1932},
  {{0x60,0x5B,0x30},565},
  {{0x60,0x63,0x4C},2210},
  {{0x60,0x69,0x44},297},
  {{0x60,0x6B,0xB3},1167},
  {{0x60,0x6B,0xBD},122},
  {{0x60,0x70,0x6C},1286},
  {{0x60,0x75,0x6C},2195},
  {{0x60,0x7E,0xCD},1240},
  {{0x60,0x83,0x73},297},
  {{0x60,0x83,0xE7},1874},
  {{0x60,0x84,0xBD},574},
  {{0x60,0x8E,0x08},122},
  {{0x60,0x91,0xF3},2131},
  {{0x60,0x95,0xBD},297},
  {{0x60,0x99,0xD1},3696},
  {{0x60,0xA1,0x0A},122},
  {{0x60,0xA3,0xE3},784},
  {{0x60,0xA4,0xB7},1874},
  {{0x60,0xA5,0xE2},1042},
  {{0x60,0xA7,0x51},1909},
  {{0x60,0xAB,0x67},2166},
  {{0x60,0xAB,0xD2},906},
  {{0x60,0xB7,0x6E},1286},
  {{0x60,0xC5,0xAD},122},
  {{0x60,0xC8,0x07},297},
  {{0x60,0xD9,0xA0},2717},
  {{0x60,0xDE,0x18},297},
  {{0x60,0xDE,0x94},1240},
  {{0x60,0xE3,0x27},784},
  {{0x60,0xE3,0xAC},1412},
  {{0x60,0xF2,0x62},1042},
  {{0x60,0xF6,0x20},3711},
  {{0x60,0xFB,0x42},297},
  {{0x64,0x03,0x7F},122},
  {{0x64,0x08,0x64},0},
  {{0x64,0x09,0x80},2166},
  {{0x64,0x0D,0x22},1412},
  {{0x64,0x16,0x66},2847},
  {{0x64,0x16,0xF0},1240},
  {{0x64,0x1C,0xAE},122},
  {{0x64,0x20,0x0C},297},
  {{0x64,0x29,0x43},964},
  {{0x64,0x2F,0x4F},308},
  {{0x64,0x3E,0x8C},1240},
  {{0x64,0x49,0x7D},1042},
  {{0x64,0x56,0x01},784},
  {{0x64,0x56,0x47},2044},
  {{0x64,0x57,0xBA},1042},
  {{0x64,0x5A,0xED},297},
  {{0x64,0x5D,0xF4},122},
  {{0x64,0x63,0x06},2166},
  {{0x64,0x66,0xB3},784},
  {{0x64,0x6E,0x97},784},
  {{0x64,0x70,0x02},784},
  {{0x64,0x79,0x24},1909},
  {{0x64,0x79,0xF0},1042},
  {{0x64,0x7B,0xCE},122},
  {{0x64,0x7D,0x4D},1021},
  {{0x64,0x89,0x14},1932},
  {{0x64,0x89,0x9A},1412},
  {{0x64,0x90,0xC1},2564},
  {{0x64,0x95,0x6C},2195},
  {{0x64,0x9A,0x63},2231},
  {{0x64,0x9D,0x38},1286},
  {{0x64,0xA2,0x00},2166},
  {{0x64,0xA2,0xF9},3288},
  {{0x64,0xA3,0x37},442},
  {{0x64,0xA3,0xCB},297},
  {{0x64,0xAE,0xF1},3721},
  {{0x64,0xB3,0x10},122},
  {{0x64,0xB4,0x73},2166},
  {{0x64,0xB7,0x08},1932},
  {{0x64,0xBA,0xA4},1167},
  {{0x64,0xBC,0x0C},1412},
  {{0x64,0xBC,0x43},1240},
  {{0x64,0xC0,0x45},297},
  {{0x64,0xC2,0xDE},1412},
  {{0x64,0xC9,0xF1},2020},
  {{0x64,0xCD,0xC2},2020},
  {{0x64,0xD4,0xDA},1042},
  {{0x64,0xD9,0x89},0},
  {{0x64,0xDD,0x68},1058},
  {{0x64,0xDD,0xE9},2166},
  {{0x64,0xE4,0xA5},2195},
  {{0x64,0xE7,0xD8},122},
  {{0x64,0xE8,0x33},1932},
  {{0x64,0xE8,0x81},839},
  {{0x68,0x01,0x25},2020},
  {{0x68,0x05,0xCA},1042},
  {{0x68,0x09,0x27},297},
  {{0x68,0x09,0x47},1932},
  {{0x68,0x13,0xF3},2020},
  {{0x68,0x1B,0xEF},1240},
  {{0x68,0x25,0xDD},1932},
  {{0x68,0x28,0x6C},361},
  {{0x68,0x2E,0x3C},1154},
  {{0x68,0x34,0x21},1042},
  {{0x68,0x37,0xE9},2020},
  {{0x68,0x3B,0x78},0},
  {{0x68,0x3E,0xC0},297},
  {{0x68,0x48,0x98},122},
  {{0x68,0x4F,0x64},565},
  {{0x68,0x54,0xFD},2020},
  {{0x68,0x5D,0x43},1042},
  {{0x68,0x5E,0xDD},297},
  {{0x68,0x63,0x72},1909},
  {{0x68,0x67,0x25},1932},
  {{0x68,0x72,0x51},1154},
  {{0x68,0x76,0x4F},150},
  {{0x68,0x77,0x24},784},
  {{0x68,0x77,0xDA},1167},
  {{0x68,0x7D,0x6B},122},
  {{0x68,0x7F,0x74},866},
  {{0x68,0x7F,0xF0},1874},
  {{0x68,0x87,0x1C},1973},
  {{0x68,0x9A,0x87},2020},
  {{0x68,0x9D,0xD2},1932},
  {{0x68,0x9E,0x0B},0},
  {{0x68,0x9F,0xD4},2020},
  {{0x68,0xA0,0x3E},1240},
  {{0x68,0xA5,0x93},297},
  {{0x68,0xAB,0xBC},2564},
  {{0x68,0xB6,0x91},2020},
  {{0x68,0xB6,0xB3},1932},
  {{0x68,0xC4,0x4C},2166},
  {{0x68,0xC4,0x4D},1973},
  {{0x68,0xC6,0x3A},1932},
  {{0x68,0xCA,0xC4},297},
  {{0x68,0xCC,0xAE},649},
  {{0x68,0xD7,0x9A},1154},
  {{0x68,0xDB,0xF5},2020},
  {{0x68,0xDD,0xB7},784},
  {{0x68,0xDF,0xDD},2166},
  {{0x68,0xDF,0xE4},122},
  {{0x68,0xEC,0xC5},1042},
  {{0x68,0xEE,0x8F},1932},
  {{0x68,0xEF,0xDC},297},
  {{0x68,0xF5,0x43},1240},
  {{0x68,0xF6,0x3B},2020},
  {{0x68,0xFE,0x71},1932},
  {{0x68,0xFF,0x7B},784},
  {{0x6C,0x00,0x6B},122},
  {{0x6C,0x03,0x09},0},
  {{0x6C,0x0C,0x9A},2020},
  {{0x6C,0x0D,0xC4},2358},
  {{0x6C,0x0E,0x0D},150},
  {{0x6C,0x11,0xBA},1167},
  {{0x6C,0x15,0x44},308},
  {{0x6C,0x1D,0x2C},1240},
  {{0x6C,0x1F,0x8A},297},
  {{0x6C,0x22,0xF7},2492},
  {{0x6C,0x23,0xB9},150},
  {{0x6C,0x24,0xA6},2131},
  {{0x6C,0x2F,0x80},1042},
  {{0x6C,0x2F,0xA0},1932},
  {{0x6C,0x3B,0xE5},186},
  {{0x6C,0x3C,0x8C},565},
  {{0x6C,0x3D,0xD8},2671},
  {{0x6C,0x4C,0xBC},1874},
  {{0x6C,0x4D,0x73},297},
  {{0x6C,0x4F,0xA1},0},
  {{0x6C,0x55,0x63},122},
  {{0x6C,0x55,0xB1},2020},
  {{0x6C,0x56,0x97},2020},
  {{0x6C,0x5A,0xB0},1874},
  {{0x6C,0x5D,0x3A},308},
  {{0x6C,0x60,0xD0},1909},
  {{0x6C,0x63,0xF8},1154},
  {{0x6C,0x68,0x8A},2020},
  {{0x6C,0x72,0x20},2210},
  {{0x6C,0x82,0x43},1909},
  {{0x6C,0x88,0x14},1042},
  {{0x6C,0x8D,0x77},0},
  {{0x6C,0x94,0xF8},297},
  {{0x6C,0x97,0x6D},1973},
  {{0x6C,0x99,0x9D},2020},
  {{0x6C,0xAE,0xE3},2044},
  {{0x6C,0xB0,0xCE},687},
  {{0x6C,0xB1,0x58},784},
  {{0x6C,0xB2,0x27},3757},
  {{0x6C,0xB4,0x56},1932},
  {{0x6C,0xB7,0xF4},122},
  {{0x6C,0xC4,0xAF},2671},
  {{0x6C,0xC8,0x40},1932},
  {{0x6C,0xCD,0xD6},687},
  {{0x6C,0xD0,0x32},2195},
  {{0x6C,0xD6,0x8A},1412},
  {{0x6C,0xE2,0x10},2671},
  {{0x6C,0xE5,0xC9},297},
  {{0x6C,0xE8,0x73},784},
  {{0x6C,0xEB,0xB6},1240},
  {{0x6C,0xEF,0xBD},2479},
  {{0x6C,0xF3,0x73},122},
  {{0x6C,0xF6,0xDA},1042},
  {{0x6C,0xF7,0x84},2166},
  {{0x70,0x03,0x9F},1932},
  {{0x70,0x04,0x1D},1932},
  {{0x70,0x05,0x14},1412},
  {{0x70,0x10,0x6F},839},
  {{0x70,0x11,0x0E},1167},
  {{0x70,0x15,0xFB},1042},
  {{0x70,0x22,0xFE},297},
  {{0x70,0x26,0x05},3789},
  {{0x70,0x28,0x7D},1286},
  {{0x70,0x2A,0xD5},122},
  {{0x70,0x30,0x5D},586},
  {{0x70,0x32,0x17},1042},
  {{0x70,0x3A,0x51},2166},
  {{0x70,0x3A,0xCB},1286},
  {{0x70,0x47,0xE9},2131},
  {{0x70,0x49,0xA2},1058},
  {{0x70,0x4B,0xCA},1932},
  {{0x70,0x4C,0xA2},297},
  {{0x70,0x4D,0x7B},885},
  {{0x70,0x4F,0x57},784},
  {{0x70,0x5F,0xA3},2166},
  {{0x70,0x61,0x7B},0},
  {{0x70,0x62,0xB8},2210},
  {{0x70,0x66,0x2A},361},
  {{0x70,0x66,0xB9},1909},
  {{0x70,0x70,0xAA},2020},
  {{0x70,0x73,0xCB},297},
  {{0x70,0x7C,0xE3},1240},
  {{0x70,0x81,0x05},0},
  {{0x70,0x89,0x76},1894},
  {{0x70,0x97,0x41},1021},
  {{0x70,0x9E,0x29},361},
  {{0x70,0xA6,0xCC},1042},
  {{0x70,0xA7,0x41},1154},
  {{0x70,0xAD,0x43},3537},
  {{0x70,0xAE,0x2A},297},
  {{0x70,0xAF,0x09},1932},
  {{0x70,0xB1,0x3D},122},
  {{0x70,0xB8,0xF6},1932},
  {{0x70,0xBB,0xE9},2166},
  {{0x70,0xBE,0x8E},1909},
  {{0x70,0xCF,0x49},1042},
  {{0x70,0xDB,0x98},0},
  {{0x70,0xDE,0xE2},297},
  {{0x70,0xF0,0x87},297},
  {{0x70,0xF8,0xAE},308},
  {{0x74,0x00,0xE8},1240},
  {{0x74,0x04,0x2B},3814},
  {{0x74,0x04,0xF1},1042},
  {{0x74,0x05,0xA5},784},
  {{0x74,0x11,0xA0},2044},
  {{0x74,0x12,0x13},3863},
  {{0x74,0x13,0x48},3537},
  {{0x74,0x19,0x0A},122},
  {{0x74,0x1B,0xB2},297},
  {{0x74,0x23,0x44},2166},
  {{0x74,0x26,0xAC},0},
  {{0x74,0x33,0xE9},1167},
  {{0x74,0x39,0x89},784},
  {{0x74,0x3C,0xDE},839},
  {{0x74,0x40,0xBE},483},
  {{0x74,0x42,0x18},297},
  {{0x74,0x44,0x01},687},
  {{0x74,0x45,0x2D},1909},
  {{0x74,0x4D,0xBD},1932},
  {{0x74,0x51,0xBA},2166},
  {{0x74,0x58,0xF3},2020},
  {{0x74,0x5F,0x00},3880},
  {{0x74,0x67,0x5F},3906},
  {{0x74,0x70,0x69},1909},
  {{0x74,0x70,0xFD},1042},
  {{0x74,0x74,0x46},1286},
  {{0x74,0x75,0x48},2020},
  {{0x74,0x77,0x86},297},
  {{0x74,0x78,0xA6},649},
  {{0x74,0x78,0xDE},2131},
  {{0x74,0x83,0xC2},1154},
  {{0x74,0x86,0x7A},565},
  {{0x74,0x89,0x27},1932},
  {{0x74,0x98,0xF4},574},
  {{0x74,0xA6,0xCD},297},
  {{0x74,0xA7,0x22},1412},
  {{0x74,0xA7,0xEA},2020},
  {{0x74,0xA9,0x81},1240},
  {{0x74,0xAB,0x93},3537},
  {{0x74,0xAC,0xB9},1154},
  {{0x74,0xB0,0x59},1973},
  {{0x74,0xB5,0x7E},1167},
  {{0x74,0xC1,0x7E},2195},
  {{0x74,0xC2,0x46},2020},
  {{0x74,0xC9,0x9A},2346},
  {{0x74,0xCA,0x60},953},
  {{0x74,0xD0,0x2B},885},
  {{0x74,0xD0,0xDC},2346},
  {{0x74,0xD4,0x23},2020},
  {{0x74,0xD6,0x37},2020},
  {{0x74,0xD8,0x09},308},
  {{0x74,0xDA,0x38},48},
  {{0x74,0xDA,0x78},2013},
  {{0x74,0xDA,0x88},784},
  {{0x74,0xE2,0x0C},2020},
  {{0x74,0xE2,0xE7},0},
  {{0x74,0xE2,0xF5},297},
  {{0x74,0xE5,0x0B},1042},
  {{0x74,0xE6,0xB8},2195},
  {{0x74,0xE6,0xE2},565},
  {{0x74,0xEA,0x3A},784},
  {{0x74,0xEB,0x80},122},
  {{0x74,0xEC,0xB2},2020},
  {{0x74,0xF2,0xFA},2166},
  {{0x74,0xF9,0x2C},1154},
  {{0x74,0xFA,0x29},1154},
  {{0x74,0xFC,0x77},1240},
  {{0x74,0xFE,0xCE},1874},
  {{0x78,0x00,0x9E},122},
  {{0x78,0x11,0xDC},2394},
  {{0x78,0x17,0xBE},1240},
  {{0x78,0x1C,0x3C},1932},
  {{0x78,0x20,0x51},1874},
  {{0x78,0x21,0x84},1932},
  {{0x78,0x28,0xCA},953},
  {{0x78,0x2B,0x46},1042},
  {{0x78,0x2B,0x64},906},
  {{0x78,0x2D,0x7E},1122},
  {{0x78,0x32,0x1B},2210},
  {{0x78,0x33,0xC6},122},
  {{0x78,0x34,0xB4},1240},
  {{0x78,0x3E,0xA1},2492},
  {{0x78,0x3F,0x4D},297},
  {{0x78,0x42,0x1C},1932},
  {{0x78,0x44,0xFD},784},
  {{0x78,0x45,0x58},1154},
  {{0x78,0x46,0xD4},122},
  {{0x78,0x54,0x2E},2210},
  {{0x78,0x59,0x5E},122},
  {{0x78,0x5D,0xC8},2195},
  {{0x78,0x60,0x5B},784},
  {{0x78,0x62,0x56},1240},
  {{0x78,0x6C,0x1C},297},
  {{0x78,0x6C,0x84},2020},
  {{0x78,0x7E,0x42},1167},
  {{0x78,0x84,0x3C},150},
  {{0x78,0x85,0x17},0},
  {{0x78,0x88,0x6D},297},
  {{0x78,0x8A,0x20},1154},
  {{0x78,0x8C,0xB5},1874},
  {{0x78,0x99,0x87},2166},
  {{0x78,0xA0,0x3F},2020},
  {{0x78,0xA1,0x06},784},
  {{0x78,0xA8,0x73},122},
  {{0x78,0xAC,0x44},565},
  {{0x78,0xAF,0x08},1042},
  {{0x78,0xB4,0x6A},1240},
  {{0x78,0xC0,0x5A},1874},
  {{0x78,0xC1,0x1D},122},
  {{0x78,0xC5,0x7D},1058},
  {{0x78,0xC8,0x81},361},
  {{0x78,0xCA,0x39},297},
  {{0x78,0xD2,0x94},687},
  {{0x78,0xD3,0x47},2346},
  {{0x78,0xDA,0xAF},1240},
  {{0x78,0xE0,0x4D},361},
  {{0x78,0xE0,0xC5},122},
  {{0x78,0xE1,0x03},2020},
  {{0x78,0xE3,0x6D},1932},
  {{0x78,0xE3,0xB5},186},
  {{0x78,0xEE,0x4C},1932},
  {{0x78,0xF5,0xFD},1240},
  {{0x78,0xF8,0x82},1412},
  {{0x78,0xFD,0x94},297},
  {{0x78,0xFF,0xCA},2325},
  {{0x7C,0x03,0x5E},2166},
  {{0x7C,0x03,0xAB},2166},
  {{0x7C,0x0B,0xC6},122},
  {{0x7C,0x0C,0x5F},1932},
  {{0x7C,0x10,0xC9},885},
  {{0x7C,0x19,0xE3},1286},
  {{0x7C,0x1C,0xF1},1240},
  {{0x7C,0x1D,0xD9},2166},
  {{0x7C,0x1E,0x52},3634},
  {{0x7C,0x24,0x99},297},
  {{0x7C,0x2A,0x31},1042},
  {{0x7C,0x2C,0x67},1932},
  {{0x7C,0x2E,0xBD},1286},
  {{0x7C,0x2E,0xDD},122},
  {{0x7C,0x41,0xA2},2044},
  {{0x7C,0x49,0xEB},2394},
  {{0x7C,0x4F,0xAD},1932},
  {{0x7C,0x4F,0xB5},1021},
  {{0x7C,0x4F,0xCD},297},
  {{0x7C,0x60,0xDB},1167},
  {{0x7C,0x61,0x66},2020},
  {{0x7C,0x62,0xE7},0},
  {{0x7C,0x63,0x05},2020},
  {{0x7C,0x64,0x6C},2195},
  {{0x7C,0x66,0x9A},1240},
  {{0x7C,0x67,0xA2},1042},
  {{0x7C,0x67,0xAB},943},
  {{0x7C,0x6D,0xF8},297},
  {{0x7C,0x72,0x6E},2346},
  {{0x7C,0x73,0x98},1932},
  {{0x7C,0x78,0x7E},122},
  {{0x7C,0x7B,0x1C},1973},
  {{0x7C,0x87,0xCE},1932},
  {{0x7C,0x8B,0xB5},122},
  {{0x7C,0x8B,0xCA},784},
  {{0x7C,0x94,0x2A},1240},
  {{0x7C,0x94,0xB2},3941},
  {{0x7C,0x9E,0xBD},1932},
  {{0x7C,0xA5,0x3E},1973},
  {{0x7C,0xA8,0xEC},839},
  {{0x7C,0xB0,0xC2},1042},
  {{0x7C,0xB5,0x9B},784},
  {{0x7C,0xC1,0x78},2346},
  {{0x7C,0xC1,0x80},297},
  {{0x7C,0xC2,0x94},2564},
  {{0x7C,0xC2,0xC6},1874},
  {{0x7C,0xC8,0x82},1240},
  {{0x7C,0xCC,0xB8},1042},
  {{0x7C,0xD1,0xC3},297},
  {{0x7C,0xD5,0x44},1932},
  {{0x7C,0xD5,0x66},2020},
  {{0x7C,0xD6,0x61},2166},
  {{0x7C,0xD9,0x5C},1286},
  {{0x7C,0xDF,0xA1},1932},
  {{0x7C,0xE8,0xB1},1932},
  {{0x7C,0xED,0x8D},3634},
  {{0x7C,0xED,0xC6},2020},
  {{0x7C,0xF0,0xE5},3288},
  {{0x7C,0xF1,0x7E},1874},
  {{0x7C,0xF3,0x1B},1412},
  {{0x7C,0xF3,0x4D},297},
  {{0x7C,0xF9,0x0E},122},
  {{0x80,0x0C,0x67},297},
  {{0x80,0x0C,0xF9},2020},
  {{0x80,0x0E,0xA9},3965},
  {{0x80,0x18,0x44},565},
  {{0x80,0x18,0xA7},122},
  {{0x80,0x19,0x34},1042},
  {{0x80,0x1F,0x02},48},
  {{0x80,0x24,0x8F},0},
  {{0x80,0x26,0x89},2210},
  {{0x80,0x2A,0xA8},1154},
  {{0x80,0x2E,0xC3},1240},
  {{0x80,0x35,0xC1},2166},
  {{0x80,0x37,0x73},687},
  {{0x80,0x39,0x8C},122},
  {{0x80,0x3C,0x04},1874},
  {{0x80,0x45,0x6B},1932},
  {{0x80,0x45,0xDD},1042},
  {{0x80,0x49,0x71},297},
  {{0x80,0x4A,0xF2},953},
  {{0x80,0x4E,0x81},122},
  {{0x80,0x53,0xE0},1932},
  {{0x80,0x5A,0x04},1412},
  {{0x80,0x5A,0x70},649},
  {{0x80,0x64,0x6F},1932},
  {{0x80,0x65,0x6D},122},
  {{0x80,0x65,0x99},1932},
  {{0x80,0x69,0x1A},1183},
  {{0x80,0x69,0x33},1240},
  {{0x80,0x6C,0x1B},1973},
  {{0x80,0x6D,0x71},2020},
  {{0x80,0x7D,0x3A},1932},
  {{0x80,0x82,0x23},297},
  {{0x80,0x86,0xD9},122},
  {{0x80,0x88,0x00},1167},
  {{0x80,0x89,0x17},784},
  {{0x80,0x8F,0x1D},784},
  {{0x80,0x99,0xE7},150},
  {{0x80,0x9B,0x20},1042},
  {{0x80,0xA6,0x3C},2020},
  {{0x80,0xA9,0x97},297},
  {{0x80,0xAD,0x16},2166},
  {{0x80,0xAE,0x54},784},
  {{0x80,0xB5,0x4E},1932},
  {{0x80,0xB5,0x75},1240},
  {{0x80,0xB9,0x46},2044},
  {{0x80,0xC3,0x27},297},
  {{0x80,0xCC,0x9C},687},
  {{0x80,0xCE,0x62},186},
  {{0x80,0xCE,0xB9},122},
  {{0x80,0xCF,0x41},2717},
  {{0x80,0xE4,0xBA},1042},
  {{0x80,0xEA,0x07},784},
  {{0x80,0xEA,0x0B},1058},
  {{0x80,0xED,0x2C},297},
  {{0x80,0xF1,0xA4},1240},
  {{0x80,0xF1,0xB2},1932},
  {{0x80,0xF3,0xDA},1932},
  {{0x84,0x00,0xD2},150},
  {{0x84,0x0D,0x8E},1932},
  {{0x84,0x16,0xF9},784},
  {{0x84,0x19,0x85},122},
  {{0x84,0x1B,0x5E},687},
  {{0x84,0x1B,0x77},1042},
  {{0x84,0x1F,0xE8},1932},
  {{0x84,0x28,0x59},2020},
  {{0x84,0x2A,0xFD},2013},
  {{0x84,0x2C,0x80},1091},
  {{0x84,0x2E,0x27},122},
  {{0x84,0x2F,0x57},297},
  {{0x84,0x39,0x8F},649},
  {{0x84,0x3C,0x99},1167},
  {{0x84,0x3D,0xC6},0},
  {{0x84,0x46,0x93},2564},
  {{0x84,0x46,0xFE},1240},
  {{0x84,0x48,0x80},2020},
  {{0x84,0x4D,0x4C},167},
  {{0x84,0x51,0x81},122},
  {{0x84,0x57,0xEB},1973},
  {{0x84,0x63,0xD6},308},
  {{0x84,0x68,0x3E},1042},
  {{0x84,0x76,0x37},1240},
  {{0x84,0x78,0x48},1154},
  {{0x84,0x7B,0xEB},565},
  {{0x84,0x85,0x06},297},
  {{0x84,0x8E,0xDF},150},
  {{0x84,0x94,0x37},297},
  {{0x84,0xA4,0x66},122},
  {{0x84,0xA8,0x24},1286},
  {{0x84,0xAE,0xDE},2166},
  {{0x84,0xB1,0x53},297},
  {{0x84,0xB5,0x17},0},
  {{0x84,0xB8,0x90},784},
  {{0x84,0xC5,0xA6},1042},
  {{0x84,0xC7,0xBB},1932},
  {{0x84,0xC7,0xEA},150},
  {{0x84,0xC9,0xB2},2210},
  {{0x84,0xCC,0x63},1909},
  {{0x84,0xCC,0xA8},1932},
  {{0x84,0xD4,0x7E},839},
  {{0x84,0xD6,0xD0},2020},
  {{0x84,0xD8,0x1B},784},
  {{0x84,0xDB,0xFC},2044},
  {{0x84,0xE6,0x57},361},
  {{0x84,0xEE,0xE4},122},
  {{0x84,0xF3,0xEB},1932},
  {{0x84,0xF7,0x03},1932},
  {{0x84,0xFC,0xE6},1932},
  {{0x84,0xFD,0xD1},1042},
  {{0x84,0xFE,0x40},1240},
  {{0x88,0x03,0x55},1021},
  {{0x88,0x03,0x9E},297},
  {{0x88,0x07,0x4B},1412},
  {{0x88,0x13,0xBF},1932},
  {{0x88,0x1F,0xA1},297},
  {{0x88,0x25,0x93},784},
  {{0x88,0x29,0xBF},2020},
  {{0x88,0x36,0x5F},1412},
  {{0x88,0x3D,0x24},1286},
  {{0x88,0x3F,0xD3},1240},
  {{0x88,0x43,0xE1},0},
  {{0x88,0x46,0x04},2166},
  {{0x88,0x51,0xFB},186},
  {{0x88,0x53,0x95},297},
  {{0x88,0x54,0x1F},1286},
  {{0x88,0x54,0x8E},2131},
  {{0x88,0x54,0xE0},2166},
  {{0x88,0x56,0xA6},1932},
  {{0x88,0x57,0x21},1932},
  {{0x88,0x57,0xEE},574},
  {{0x88,0x67,0xDC},1240},
  {{0x88,0x6B,0x6E},297},
  {{0x88,0x6F,0xD4},565},
  {{0x88,0x71,0xE5},2020},
  {{0x88,0x75,0x98},122},
  {{0x88,0x79,0x5B},1298},
  {{0x88,0x79,0x7E},1973},
  {{0x88,0x7B,0x2C},1167},
  {{0x88,0x8A,0xF5},1042},
  {{0x88,0x8E,0x68},1909},
  {{0x88,0x99,0x86},784},
  {{0x88,0x9F,0x6F},122},
  {{0x88,0xA2,0x9E},3327},
  {{0x88,0xA9,0xB7},297},
  {{0x88,0xB9,0x51},2166},
  {{0x88,0xC0,0x8B},297},
  {{0x88,0xC3,0x44},1286},
  {{0x88,0xC3,0x97},2564},
  {{0x88,0xC6,0x26},4012},
  {{0x88,0xC6,0xE8},1240},
  {{0x88,0xC9,0xD0},1412},
  {{0x88,0xC9,0xE8},150},
  {{0x88,0xE3,0xAB},1240},
  {{0x88,0xE9,0xFE},297},
  {{0x88,0xF1,0x55},1932},
  {{0x88,0xF3,0xD5},1058},
  {{0x88,0xF4,0xDA},1042},
  {{0x88,0xFC,0x5D},0},
  {{0x8C,0x14,0xB4},1167},
  {{0x8C,0x15,0xC7},1240},
  {{0x8C,0x19,0x52},2020},
  {{0x8C,0x1A,0xBF},122},
  {{0x8C,0x21,0x0A},784},
  {{0x8C,0x29,0x37},297},
  {{0x8C,0x2A,0x85},2020},
  {{0x8C,0x30,0x66},1154},
  {{0x8C,0x3A,0xE3},1412},
  {{0x8C,0x3B,0xAD},687},
  {{0x8C,0x45,0x98},1932},
  {{0x8C,0x4B,0x14},1932},
  {{0x8C,0x4E,0x46},1973},
  {{0x8C,0x4E,0xBB},2020},
  {{0x8C,0x4F,0x00},1932},
  {{0x8C,0x55,0x4A},1042},
  {{0x8C,0x56,0x46},2195},
  {{0x8C,0x5A,0xC1},1909},
  {{0x8C,0x5A,0xF8},2358},
  {{0x8C,0x64,0x22},150},
  {{0x8C,0x71,0xF8},122},
  {{0x8C,0x7A,0x00},2044},
  {{0x8C,0x7B,0x9D},297},
  {{0x8C,0x86,0xDD},1874},
  {{0x8C,0x8C,0x29},1932},
  {{0x8C,0x8E,0xF2},297},
  {{0x8C,0x90,0x2D},1874},
  {{0x8C,0x94,0x61},0},
  {{0x8C,0x94,0xDF},1932},
  {{0x8C,0x98,0x85},122},
  {{0x8C,0xA0,0x2C},1021},
  {{0x8C,0xA2,0x29},1909},
  {{0x8C,0xA6,0xDF},784},
  {{0x8C,0xA9,0x82},1042},
  {{0x8C,0xAA,0xB5},1932},
  {{0x8C,0xAA,0xCE},2166},
  {{0x8C,0xB8,0x4A},3401},
  {{0x8C,0xBF,0xEA},1932},
  {{0x8C,0xC5,0xE1},4026},
  {{0x8C,0xCB,0xDF},4073},
  {{0x8C,0xCE,0x4E},1932},
  {{0x8C,0xCF,0x09},39},
  {{0x8C,0xD0,0xB2},2564},
  {{0x8C,0xD9,0xD6},2166},
  {{0x8C,0xDE,0xE6},122},
  {{0x8C,0xE0,0x42},2131},
  {{0x8C,0xE1,0x17},1167},
  {{0x8C,0xE9,0xEE},1042},
  {{0x8C,0xEC,0x4B},565},
  {{0x8C,0xEC,0x7B},297},
  {{0x8C,0xED,0xE1},1154},
  {{0x8C,0xF5,0xA3},3401},
  {{0x8C,0xF6,0x7D},687},
  {{0x8C,0xFA,0xDD},1240},
  {{0x8C,0xFD,0x49},1932},
  {{0x90,0x0C,0xC8},1286},
  {{0x90,0x10,0x57},1042},
  {{0x90,0x11,0x95},2020},
  {{0x90,0x15,0x06},1932},
  {{0x90,0x17,0xC8},1240},
  {{0x90,0x18,0x7C},1674},
  {{0x90,0x1F,0x94},1874},
  {{0x90,0x20,0xC2},839},
  {{0x90,0x23,0x5B},2020},
  {{0x90,0x2A,0xEE},2166},
  {{0x90,0x2C,0x09},297},
  {{0x90,0x31,0x96},2803},
  {{0x90,0x38,0x09},2346},
  {{0x90,0x38,0x0C},1932},
  {{0x90,0x39,0x5F},2020},
  {{0x90,0x3C,0x1D},4105},
  {{0x90,0x41,0xB2},1154},
  {{0x90,0x47,0x48},361},
  {{0x90,0x55,0xAE},4139},
  {{0x90,0x5F,0x7A},297},
  {{0x90,0x61,0xAE},1042},
  {{0x90,0x64,0x9B},1932},
  {{0x90,0x64,0xAD},1240},
  {{0x90,0x68,0xC3},1973},
  {{0x90,0x70,0x69},1932},
  {{0x90,0x75,0xBC},2492},
  {{0x90,0x81,0x58},297},
  {{0x90,0x81,0x75},122},
  {{0x90,0x8D,0x78},2210},
  {{0x90,0x94,0xE4},2210},
  {{0x90,0x97,0xD5},1932},
  {{0x90,0x9A,0x4A},784},
  {{0x90,0x9C,0x4A},297},
  {{0x90,0x9F,0x22},1058},
  {{0x90,0xA5,0x7D},1909},
  {{0x90,0xA8,0x22},2020},
  {{0x90,0xAE,0x1B},784},
  {{0x90,0xB0,0x21},1042},
  {{0x90,0xB1,0x41},1973},
  {{0x90,0xB3,0x39},1932},
  {{0x90,0xB7,0x90},297},
  {{0x90,0xB9,0x42},1167},
  {{0x90,0xC1,0x15},150},
  {{0x90,0xCA,0xFA},1286},
  {{0x90,0xDA,0x72},1932},
  {{0x90,0xE1,0x7B},297},
  {{0x90,0xE2,0xBA},1042},
  {{0x90,0xE5,0xB1},1932},
  {{0x90,0xEE,0xC7},122},
  {{0x90,0xF0,0x4C},4159},
  {{0x90,0xF6,0x52},784},
  {{0x90,0xF8,0x2E},2020},
  {{0x90,0xF9,0xB7},1240},
  {{0x90,0xFB,0x5D},2564},
  {{0x94,0x01,0xC2},122},
  {{0x94,0x02,0x30},3512},
  {{0x94,0x0B,0x83},1167},
  {{0x94,0x0C,0x6D},784},
  {{0x94,0x0D,0x4B},0},
  {{0x94,0x0E,0x5F},297},
  {{0x94,0x10,0x3E},1183},
  {{0x94,0x10,0x5A},565},
  {{0x94,0x15,0xB2},1909},
  {{0x94,0x18,0x65},687},
  {{0x94,0x1D,0xD4},1286},
  {{0x94,0x2A,0x6F},1154},
  {{0x94,0x31,0xCB},2131},
  {{0x94,0x3A,0x91},2020},
  {{0x94,0x3B,0x22},687},
  {{0x94,0x3C,0xC6},1932},
  {{0x94,0x3F,0xC2},839},
  {{0x94,0x44,0x52},1183},
  {{0x94,0x45,0x60},1286},
  {{0x94,0x49,0xF6},1909},
  {{0x94,0x4F,0xDB},2044},
  {{0x94,0x51,0x03},122},
  {{0x94,0x51,0xDC},1932},
  {{0x94,0x53,0xFF},1042},
  {{0x94,0x54,0xC5},1932},
  {{0x94,0x59,0x15},2020},
  {{0x94,0x5A,0xFC},2020},
  {{0x94,0x5C,0x9A},297},
  {{0x94,0x62,0x6D},2861},
  {{0x94,0x64,0x24},839},
  {{0x94,0x65,0x2D},3288},
  {{0x94,0x74,0x2E},2294},
  {{0x94,0x7B,0xAE},2166},
  {{0x94,0x7B,0xE7},122},
  {{0x94,0x85,0x80},2020},
  {{0x94,0x8B,0x93},2166},
  {{0x94,0x95,0xA0},1286},
  {{0x94,0x9A,0xA9},308},
  {{0x94,0x9F,0x3E},953},
  {{0x94,0xA0,0x7D},1909},
  {{0x94,0xA6,0x7E},687},
  {{0x94,0xA9,0x90},1932},
  {{0x94,0xB4,0x3A},122},
  {{0x94,0xB5,0x55},1932},
  {{0x94,0xB8,0x6D},1042},
  {{0x94,0xB9,0x7E},1932},
  {{0x94,0xBF,0x2D},297},
  {{0x94,0xCE,0x2C},150},
  {{0x94,0xD0,0x0D},1240},
  {{0x94,0xD9,0xB3},784},
  {{0x94,0xDB,0x56},2760},
  {{0x94,0xE3,0xEE},1167},
  {{0x94,0xE6,0x86},1932},
  {{0x94,0xE7,0x0B},1042},
  {{0x94,0xE7,0xF3},1240},
  {{0x94,0xEB,0x2C},1286},
  {{0x94,0xEF,0x50},1874},
  {{0x94,0xFC,0x9A},1286},
  {{0x94,0xFF,0x3C},649},
  {{0x98,0x00,0xC6},297},
  {{0x98,0x03,0x8E},1874},
  {{0x98,0x06,0x3C},122},
  {{0x98,0x0A,0x4B},2521},
  {{0x98,0x0D,0x67},1058},
  {{0x98,0x10,0xE8},297},
  {{0x98,0x12,0xE0},2166},
  {{0x98,0x1D,0xFA},122},
  {{0x98,0x22,0x6E},2020},
  {{0x98,0x24,0x7B},1240},
  {{0x98,0x25,0x4A},1874},
  {{0x98,0x28,0xA6},1543},
  {{0x98,0x2B,0xA6},1973},
  {{0x98,0x3A,0x1F},1286},
  {{0x98,0x3D,0xAE},1932},
  {{0x98,0x43,0xFA},1042},
  {{0x98,0x48,0x27},784},
  {{0x98,0x4B,0xE1},186},
  {{0x98,0x4E,0x8A},122},
  {{0x98,0x50,0x2E},297},
  {{0x98,0x51,0xFC},1909},
  {{0x98,0x5F,0x41},1042},
  {{0x98,0x6C,0xF5},1167},
  {{0x98,0x75,0x52},2166},
  {{0x98,0x7A,0x10},2346},
  {{0x98,0x7A,0x9B},4194},
  {{0x98,0x83,0x89},122},
  {{0x98,0x87,0x6C},1909},
  {{0x98,0x88,0xE0},1932},
  {{0x98,0x90,0x96},565},
  {{0x98,0x93,0xCC},3553},
  {{0x98,0x97,0xCC},784},
  {{0x98,0x98,0xFB},1286},
  {{0x98,0xA3,0x16},1932},
  {{0x98,0xA4,0x04},2346},
  {{0x98,0xA5,0xF9},297},
  {{0x98,0xB8,0xBA},1412},
  {{0x98,0xBA,0x5F},1874},
  {{0x98,0xBD,0x80},1042},
  {{0x98,0xC0,0x63},1240},
  {{0x98,0xC3,0x77},1932},
  {{0x98,0xC5,0xDB},2346},
  {{0x98,0xCC,0xF3},2020},
  {{0x98,0xCD,0xAC},1932},
  {{0x98,0xCF,0x7D},297},
  {{0x98,0xD2,0x93},1286},
  {{0x98,0xD6,0xF7},1412},
  {{0x98,0xDA,0xC4},784},
  {{0x98,0xDE,0xD0},784},
  {{0x98,0xE0,0x81},2564},
  {{0x98,0xE7,0x9A},4225},
  {{0x98,0xF0,0xAB},297},
  {{0x98,0xF4,0xAB},1932},
  {{0x98,0xF6,0x21},2166},
  {{0x98,0xFA,0x2E},361},
  {{0x98,0xFB,0x27},122},
  {{0x98,0xFC,0x11},866},
  {{0x98,0xFE,0x03},4264},
  {{0x98,0xFE,0x54},3327},
  {{0x9C,0x05,0xD6},1154},
  {{0x9C,0x09,0x8B},0},
  {{0x9C,0x13,0x9E},1932},
  {{0x9C,0x1C,0x12},839},
  {{0x9C,0x1D,0x36},1240},
  {{0x9C,0x20,0x7B},297},
  {{0x9C,0x21,0x6A},784},
  {{0x9C,0x28,0xF7},2166},
  {{0x9C,0x2A,0x83},122},
  {{0x9C,0x2E,0xA1},2166},
  {{0x9C,0x37,0xCB},361},
  {{0x9C,0x3D,0xCF},687},
  {{0x9C,0x47,0x82},784},
  {{0x9C,0x4A,0x7B},1136},
  {{0x9C,0x4E,0x36},1042},
  {{0x9C,0x4F,0x5F},1286},
  {{0x9C,0x4F,0xAC},1167},
  {{0x9C,0x4F,0xDA},297},
  {{0x9C,0x53,0x22},1874},
  {{0x9C,0x5C,0x8E},885},
  {{0x9C,0x5C,0xF9},150},
  {{0x9C,0x5F,0xB0},122},
  {{0x9C,0x61,0xD7},1240},
  {{0x9C,0x64,0x5E},4289},
  {{0x9C,0x6C,0x15},308},
  {{0x9C,0x76,0x0E},297},
  {{0x9C,0x76,0x13},2231},
  {{0x9C,0x82,0x81},2131},
  {{0x9C,0x83,0x06},122},
  {{0x9C,0x8E,0x9C},1909},
  {{0x9C,0x96,0x13},4311},
  {{0x9C,0x96,0xD5},2671},
  {{0x9C,0x97,0x1B},1042},
  {{0x9C,0x99,0xA0},2166},
  {{0x9C,0x9C,0x1F},1932},
  {{0x9C,0x9E,0x6E},1932},
  {{0x9C,0x9E,0xD5},2166},
  {{0x9C,0xA2,0xF4},1874},
  {{0x9C,0xA6,0x15},784},
  {{0x9C,0xA9,0xC5},297},
  {{0x9C,0xAF,0xCA},0},
  {{0x9C,0xB2,0xE8},1240},
  {{0x9C,0xB6,0x54},186},
  {{0x9C,0xC8,0xE9},2020},
  {{0x9C,0xC9,0xEB},687},
  {{0x9C,0xCC,0x01},1932},
  {{0x9C,0xD2,0x4B},1167},
  {{0x9C,0xD3,0x6D},687},
  {{0x9C,0xDA,0x3E},1042},
  {{0x9C,0xE0,0x63},122},
  {{0x9C,0xE0,0x87},2671},
  {{0x9C,0xF1,0x55},2044},
  {{0x9C,0xF1,0xD4},943},
  {{0x9C,0xF3,0x87},297},
  {{0x9C,0xF5,0x5F},3187},
  {{0x9C,0xFC,0x28},297},
  {{0xA0,0x02,0xDC},2020},
  {{0xA0,0x04,0x60},687},
  {{0xA0,0x07,0x98},122},
  {{0xA0,0x0A,0x9A},1909},
  {{0xA0,0x1D,0x48},186},
  {{0xA0,0x20,0xA6},1932},
  {{0xA0,0x21,0x95},122},
  {{0xA0,0x21,0xB7},687},
  {{0xA0,0x28,0x84},442},
  {{0xA0,0x29,0x42},1042},
  {{0xA0,0x32,0x99},4360},
  {{0xA0,0x39,0xF7},1412},
  {{0xA0,0x40,0xA0},687},
  {{0xA0,0x43,0xB0},3081},
  {{0xA0,0x44,0x5C},1240},
  {{0xA0,0x4E,0x8D},2479},
  {{0xA0,0x4F,0x85},1412},
  {{0xA0,0x51,0x0B},1042},
  {{0xA0,0x52,0x72},297},
  {{0xA0,0x60,0x25},2671},
  {{0xA0,0x60,0x90},122},
  {{0xA0,0x63,0x91},687},
  {{0xA0,0x76,0x4E},1932},
  {{0xA0,0x7D,0x42},1543},
  {{0xA0,0x85,0x27},1042},
  {{0xA0,0x85,0xE3},1932},
  {{0xA0,0x85,0xFC},308},
  {{0xA0,0x86,0xC6},2166},
  {{0xA0,0x8C,0xFD},186},
  {{0xA0,0x8D,0x16},1240},
  {{0xA0,0x91,0x69},1412},
  {{0xA0,0x91,0xA2},4386},
  {{0xA0,0x99,0x9B},297},
  {{0xA0,0x9C,0xC2},4426},
  {{0xA0,0x9F,0x7A},4475},
  {{0xA0,0xA3,0xB3},1932},
  {{0xA0,0xA3,0xF0},2210},
  {{0xA0,0xA8,0xCD},1042},
  {{0xA0,0xAC,0x69},122},
  {{0xA0,0xAD,0x9F},885},
  {{0xA0,0xB1,0x5C},1286},
  {{0xA0,0xB7,0x65},1932},
  {{0xA0,0xC0,0x16},3033},
  {{0xA0,0xC1,0xC5},297},
  {{0xA0,0xC5,0x89},1042},
  {{0xA0,0xCB,0xFD},122},
  {{0xA0,0xCF,0x5B},0},
  {{0xA0,0xCF,0xF5},1167},
  {{0xA0,0xD0,0xDC},2020},
  {{0xA0,0xD2,0xB1},2020},
  {{0xA0,0xD8,0x07},1909},
  {{0xA0,0xDD,0x6C},1932},
  {{0xA0,0xE4,0x53},150},
  {{0xA0,0xE7,0x0B},1042},
  {{0xA0,0xEE,0x1A},297},
  {{0xA0,0xF2,0x62},1932},
  {{0xA0,0xF3,0xC1},784},
  {{0xA4,0x02,0xB7},2020},
  {{0xA4,0x07,0xB6},122},
  {{0xA4,0x08,0x01},2020},
  {{0xA4,0x0E,0x75},839},
  {{0xA4,0x11,0x94},2710},
  {{0xA4,0x16,0xE7},1240},
  {{0xA4,0x1A,0x3A},784},
  {{0xA4,0x1F,0x72},565},
  {{0xA4,0x2A,0x95},2210},
  {{0xA4,0x2B,0x8C},687},
  {{0xA4,0x2B,0xB0},784},
  {{0xA4,0x2D,0xF1},1973},
  {{0xA4,0x34,0xD9},1042},
  {{0xA4,0x39,0xB3},2564},
  {{0xA4,0x42,0x80},297},
  {{0xA4,0x4B,0xD5},2166},
  {{0xA4,0x4C,0x11},0},
  {{0xA4,0x55,0x90},2166},
  {{0xA4,0x6B,0xB6},1042},
  {{0xA4,0x6C,0x24},1240},
  {{0xA4,0x75,0xB9},122},
  {{0xA4,0x77,0x33},1286},
  {{0xA4,0x7B,0x2C},2044},
  {{0xA4,0x7B,0x9D},1932},
  {{0xA4,0x8C,0xDB},2710},
  {{0xA4,0x93,0xFE},1240},
  {{0xA4,0x9B,0xCD},0},
  {{0xA4,0x9F,0xE7},122},
  {{0xA4,0xA1,0xC2},2346},
  {{0xA4,0xB1,0x97},297},
  {{0xA4,0xBA,0x70},2564},
  {{0xA4,0xBA,0x76},1240},
  {{0xA4,0xBA,0xDB},565},
  {{0xA4,0xC3,0xBE},2166},
  {{0xA4,0xC3,0xF0},1042},
  {{0xA4,0xCB,0x8F},1932},
  {{0xA4,0xCC,0xB3},2166},
  {{0xA4,0xCF,0x12},1932},
  {{0xA4,0xCF,0x99},297},
  {{0xA4,0xD9,0x90},122},
  {{0xA4,0xDC,0xBE},1240},
  {{0xA4,0xE5,0x7C},1932},
  {{0xA4,0xE9,0x72},1932},
  {{0xA4,0xE9,0x75},297},
  {{0xA4,0xF0,0x0F},1932},
  {{0xA4,0xF8,0xFF},1154},
  {{0xA4,0xF9,0x21},297},
  {{0xA4,0xFC,0xA1},2521},
  {{0xA4,0xFF,0x9F},2166},
  {{0xA8,0x03,0x2A},1932},
  {{0xA8,0x05,0x56},2131},
  {{0xA8,0x15,0x4D},784},
  {{0xA8,0x16,0xB2},1412},
  {{0xA8,0x23,0xFE},2195},
  {{0xA8,0x29,0x48},1874},
  {{0xA8,0x29,0xDC},1874},
  {{0xA8,0x2B,0xB9},122},
  {{0xA8,0x37,0x59},1909},
  {{0xA8,0x3C,0xA5},565},
  {{0xA8,0x40,0x21},1167},
  {{0xA8,0x42,0xA1},1874},
  {{0xA8,0x42,0xE3},1932},
  {{0xA8,0x44,0x81},1136},
  {{0xA8,0x46,0x74},1932},
  {{0xA8,0x48,0xFA},1932},
  {{0xA8,0x4A,0x28},297},
  {{0xA8,0x4B,0x4D},122},
  {{0xA8,0x57,0x4E},784},
  {{0xA8,0x59,0x5F},1042},
  {{0xA8,0x5B,0xF7},839},
  {{0xA8,0x5F,0x61},297},
  {{0xA8,0x6A,0x86},2166},
  {{0xA8,0x6E,0x84},1874},
  {{0xA8,0x72,0x4D},1042},
  {{0xA8,0x79,0x71},1240},
  {{0xA8,0x7C,0x01},122},
  {{0xA8,0x82,0x00},4499},
  {{0xA8,0x86,0xDD},297},
  {{0xA8,0x92,0x2C},1412},
  {{0xA8,0x96,0x8A},297},
  {{0xA8,0x9C,0x6C},1154},
  {{0xA8,0x9C,0xED},2166},
  {{0xA8,0x9D,0x21},0},
  {{0xA8,0x9F,0xBA},122},
  {{0xA8,0xA2,0x37},1021},
  {{0xA8,0xB8,0x6E},1412},
  {{0xA8,0xBE,0x27},297},
  {{0xA8,0xC4,0x07},1240},
  {{0xA8,0xCA,0x77},2020},
  {{0xA8,0xDB,0x03},3401},
  {{0xA8,0xDD,0xBC},1894},
  {{0xA8,0xE3,0xEE},361},
  {{0xA8,0xE5,0xEC},2044},
  {{0xA8,0xE6,0x21},2020},
  {{0xA8,0xE9,0x78},1909},
  {{0xA8,0xFB,0x45},1286},
  {{0xA8,0xFD,0x07},1932},
  {{0xAC,0x0B,0xFB},1932},
  {{0xAC,0x0D,0x1B},1412},
  {{0xAC,0x15,0x18},1932},
  {{0xAC,0x15,0xA2},1874},
  {{0xAC,0x15,0xF4},297},
  {{0xAC,0x16,0xDE},1042},
  {{0xAC,0x1E,0x92},122},
  {{0xAC,0x27,0x6E},1932},
  {{0xAC,0x31,0x84},1909},
  {{0xAC,0x33,0x51},2346},
  {{0xAC,0x38,0x70},2717},
  {{0xAC,0x3C,0x0B},297},
  {{0xAC,0x3D,0xCB},1042},
  {{0xAC,0x3E,0xB1},1286},
  {{0xAC,0x41,0x6A},2020},
  {{0xAC,0x51,0xEE},167},
  {{0xAC,0x5A,0xF0},2195},
  {{0xAC,0x5F,0x3E},3401},
  {{0xAC,0x60,0xB6},2346},
  {{0xAC,0x61,0x75},1240},
  {{0xAC,0x63,0xBE},2020},
  {{0xAC,0x64,0x62},1167},
  {{0xAC,0x66,0xB3},574},
  {{0xAC,0x67,0x5D},1042},
  {{0xAC,0x67,0x84},1286},
  {{0xAC,0x67,0xB2},1932},
  {{0xAC,0x7A,0x56},0},
  {{0xAC,0x7B,0xA1},1042},
  {{0xAC,0x7F,0x3E},297},
  {{0xAC,0x80,0x0A},150},
  {{0xAC,0x84,0xC6},784},
  {{0xAC,0x8B,0xA9},1154},
  {{0xAC,0x8C,0x46},2564},
  {{0xAC,0x8F,0xF8},2044},
  {{0xAC,0x90,0x73},1240},
  {{0xAC,0x90,0x85},297},
  {{0xAC,0x91,0xA1},565},
  {{0xAC,0x9B,0x0A},150},
  {{0xAC,0x9E,0x17},885},
  {{0xAC,0x9F,0xC3},2231},
  {{0xAC,0xA2,0x6A},2671},
  {{0xAC,0xA7,0x04},1932},
  {{0xAC,0xA7,0xF1},1874},
  {{0xAC,0xAF,0xB9},122},
  {{0xAC,0xCC,0xFC},2020},
  {{0xAC,0xCF,0x5C},297},
  {{0xAC,0xCF,0x85},1240},
  {{0xAC,0xD0,0x74},1932},
  {{0xAC,0xD6,0x18},3288},
  {{0xAC,0xDF,0x9F},1021},
  {{0xAC,0xE2,0xD3},186},
  {{0xAC,0xE4,0xD8},2166},
  {{0xAC,0xE6,0xBB},1286},
  {{0xAC,0xEB,0xE6},1932},
  {{0xAC,0xF1,0xDF},2210},
  {{0xAC,0xF2,0xC5},0},
  {{0xAC,0xF4,0x66},2013},
  {{0xAC,0xF6,0xF7},1412},
  {{0xAC,0xFD,0xCE},1042},
  {{0xAC,0xFF,0x6B},1240},
  {{0xB0,0x0B,0xE2},2166},
  {{0xB0,0x18,0x31},297},
  {{0xB0,0x19,0x21},1874},
  {{0xB0,0x2A,0x43},1286},
  {{0xB0,0x37,0x95},2195},
  {{0xB0,0x39,0x56},687},
  {{0xB0,0x3F,0xD3},1932},
  {{0xB0,0x42,0xB7},1240},
  {{0xB0,0x47,0xE9},1042},
  {{0xB0,0x48,0x1A},297},
  {{0xB0,0x48,0x7A},784},
  {{0xB0,0x4A,0x6A},122},
  {{0xB0,0x4E,0x26},784},
  {{0xB0,0x4F,0x13},565},
  {{0xB0,0x61,0xC7},4524},
  {{0xB0,0x6A,0x41},1286},
  {{0xB0,0x6F,0xE0},122},
  {{0xB0,0x73,0x9C},2020},
  {{0xB0,0x75,0x4D},2044},
  {{0xB0,0x79,0x94},1973},
  {{0xB0,0x7A,0xDF},1240},
  {{0xB0,0x7F,0xB9},687},
  {{0xB0,0x81,0x84},1932},
  {{0xB0,0x82,0xE2},885},
  {{0xB0,0x8B,0xA8},2020},
  {{0xB0,0x8C,0x75},297},
  {{0xB0,0x8D,0x57},0},
  {{0xB0,0x95,0x75},784},
  {{0xB0,0x95,0x8E},784},
  {{0xB0,0x9C,0x63},2166},
  {{0xB0,0x9C,0xB2},1286},
  {{0xB0,0xA4,0x60},1042},
  {{0xB0,0xA5,0xB3},839},
  {{0xB0,0xA6,0x04},1932},
  {{0xB0,0xA7,0x32},1932},
  {{0xB0,0xA7,0x37},943},
  {{0xB0,0xA7,0xB9},1874},
  {{0xB0,0xB2,0x1C},1932},
  {{0xB0,0xB2,0xDC},1058},
  {{0xB0,0xB9,0x8A},687},
  {{0xB0,0xBC,0x7A},3187},
  {{0xB0,0xBE,0x76},784},
  {{0xB0,0xC1,0x9E},1167},
  {{0xB0,0xC5,0x54},2210},
  {{0xB0,0xCA,0x68},297},
  {{0xB0,0xCA,0xE7},1909},
  {{0xB0,0xCB,0xD8},1932},
  {{0xB0,0xCF,0xCB},2020},
  {{0xB0,0xD0,0x9C},122},
  {{0xB0,0xD5,0xFB},1286},
  {{0xB0,0xE4,0x5C},122},
  {{0xB0,0xE4,0xD5},1286},
  {{0xB0,0xEC,0x69},297},
  {{0xB0,0xF7,0xC4},2020},
  {{0xB0,0xFA,0x8B},1909},
  {{0xB0,0xFC,0x0D},2020},
  {{0xB4,0x05,0xA1},2166},
  {{0xB4,0x0A,0xD8},361},
  {{0xB4,0x0B,0x1D},122},
  {{0xB4,0x0E,0xDC},4547},
  {{0xB4,0x10,0x7A},2020},
  {{0xB4,0x13,0x24},1286},
  {{0xB4,0x1F,0x4D},361},
  {{0xB4,0x23,0xA2},1286},
  {{0xB4,0x28,0x02},1042},
  {{0xB4,0x38,0x36},1240},
  {{0xB4,0x3A,0x28},122},
  {{0xB4,0x3A,0x45},1932},
  {{0xB4,0x40,0xA4},297},
  {{0xB4,0x43,0x0D},4567},
  {{0xB4,0x45,0x06},565},
  {{0xB4,0x4C,0x90},0},
  {{0xB4,0x52,0x7D},150},
  {{0xB4,0x52,0x7E},150},
  {{0xB4,0x5B,0xD1},1874},
  {{0xB4,0x60,0x77},1091},
  {{0xB4,0x6E,0x10},2131},
  {{0xB4,0x74,0x43},122},
  {{0xB4,0x75,0x0E},1183},
  {{0xB4,0x76,0xA4},1909},
  {{0xB4,0x7C,0x9C},2020},
  {{0xB4,0x7E,0x9F},2166},
  {{0xB4,0x83,0x51},1042},
  {{0xB4,0x85,0xE1},297},
  {{0xB4,0x8A,0x0A},1932},
  {{0xB4,0x98,0x42},1167},
  {{0xB4,0x99,0xBA},186},
  {{0xB4,0xA6,0x4A},1932},
  {{0xB4,0xAE,0x2B},3634},
  {{0xB4,0xB0,0x24},1874},
  {{0xB4,0xB0,0x55},1240},
  {{0xB4,0xB2,0x91},2195},
  {{0xB4,0xB2,0xE9},649},
  {{0xB4,0xB7,0x42},2020},
  {{0xB4,0xBA,0x6A},2325},
  {{0xB4,0xBF,0xE9},1932},
  {{0xB4,0xBF,0xF6},122},
  {{0xB4,0xC0,0xC3},1874},
  {{0xB4,0xD5,0xBD},1042},
  {{0xB4,0xE2,0x5B},2013},
  {{0xB4,0xE3,0xD0},2195},
  {{0xB4,0xE4,0x54},2020},
  {{0xB4,0xE6,0x2A},483},
  {{0xB4,0xE6,0x2D},1932},
  {{0xB4,0xE9,0xB8},565},
  {{0xB4,0xF0,0xAB},297},
  {{0xB4,0xF1,0xDA},1412},
  {{0xB4,0xF5,0x8E},1240},
  {{0xB4,0xF7,0xA1},1412},
  {{0xB4,0xFB,0xE4},1154},
  {{0xB4,0xFE,0xB5},2671},
  {{0xB8,0x09,0x8A},297},
  {{0xB8,0x1D,0x1F},1240},
  {{0xB8,0x1D,0xAA},1412},
  {{0xB8,0x1F,0x3F},1932},
  {{0xB8,0x27,0xEB},4585},
  {{0xB8,0x2A,0xA9},297},
  {{0xB8,0x34,0x46},1973},
  {{0xB8,0x37,0x4B},839},
  {{0xB8,0x38,0x61},0},
  {{0xB8,0x3B,0xCC},2166},
  {{0xB8,0x45,0xEB},297},
  {{0xB8,0x4F,0xD5},308},
  {{0xB8,0x50,0xD8},2564},
  {{0xB8,0x51,0xA9},2044},
  {{0xB8,0x53,0x84},2166},
  {{0xB8,0x57,0xD8},122},
  {{0xB8,0x5F,0x98},2020},
  {{0xB8,0x63,0x4D},297},
  {{0xB8,0x6C,0xE0},839},
  {{0xB8,0x6C,0xE8},122},
  {{0xB8,0x75,0x2E},1909},
  {{0xB8,0x7B,0x4D},1932},
  {{0xB8,0x7B,0xD4},1286},
  {{0xB8,0x81,0x98},1042},
  {{0xB8,0x88,0xE3},1543},
  {{0xB8,0x90,0x47},297},
  {{0xB8,0x98,0xAD},1973},
  {{0xB8,0xA3,0x86},2210},
  {{0xB8,0xAC,0x6F},565},
  {{0xB8,0xB8,0x1E},1042},
  {{0xB8,0xBB,0x11},2671},
  {{0xB8,0xBB,0xAF},122},
  {{0xB8,0xC3,0x85},1240},
  {{0xB8,0xCB,0x29},565},
  {{0xB8,0xD5,0x26},1058},
  {{0xB8,0xD6,0x1A},1932},
  {{0xB8,0xD9,0xCE},122},
  {{0xB8,0xDB,0x38},1286},
  {{0xB8,0xE3,0xBF},1167},
  {{0xB8,0xE8,0x56},297},
  {{0xB8,0xE9,0x37},953},
  {{0xB8,0xEA,0x98},2166},
  {{0xB8,0xF0,0x09},1932},
  {{0xB8,0xF4,0xA4},1286},
  {{0xB8,0xF8,0x62},1932},
  {{0xB8,0xF8,0x83},784},
  {{0xB8,0xF9,0x34},150},
  {{0xB8,0xFB,0xB3},1874},
  {{0xB8,0xFE,0x90},0},
  {{0xB8,0xFE,0x96},2020},
  {{0xBC,0x03,0x58},1042},
  {{0xBC,0x07,0x1D},1874},
  {{0xBC,0x0F,0x9A},2210},
  {{0xBC,0x17,0xB8},1042},
  {{0xBC,0x18,0x27},297},
  {{0xBC,0x19,0x26},1932},
  {{0xBC,0x1D,0x89},1973},
  {{0xBC,0x1E,0x85},1240},
  {{0xBC,0x20,0xA4},122},
  {{0xBC,0x33,0x29},361},
  {{0xBC,0x3E,0xCB},2131},
  {{0xBC,0x44,0x86},122},
  {{0xBC,0x46,0x99},784},
  {{0xBC,0x4F,0x2D},297},
  {{0xBC,0x52,0xB4},2044},
  {{0xBC,0x54,0x51},122},
  {{0xBC,0x60,0x10},3119},
  {{0xBC,0x60,0xA7},361},
  {{0xBC,0x62,0x0E},1240},
  {{0xBC,0x6A,0xD1},2166},
  {{0xBC,0x6E,0x64},150},
  {{0xBC,0x6E,0xE2},1042},
  {{0xBC,0x74,0xEA},297},
  {{0xBC,0x76,0xF9},586},
  {{0xBC,0x79,0xAD},122},
  {{0xBC,0x7E,0xC3},1058},
  {{0xBC,0x7F,0xA4},2166},
  {{0xBC,0x83,0x85},308},
  {{0xBC,0x87,0xFA},906},
  {{0xBC,0x8C,0xCD},3401},
  {{0xBC,0x8D,0x1F},0},
  {{0xBC,0x90,0x1C},1240},
  {{0xBC,0x9F,0x58},297},
  {{0xBC,0xA5,0x11},687},
  {{0xBC,0xA5,0x8B},122},
  {{0xBC,0xBB,0x58},297},
  {{0xBC,0xBC,0xCA},1909},
  {{0xBC,0xBD,0x84},1167},
  {{0xBC,0xBF,0x2E},885},
  {{0xBC,0xC6,0xDB},1136},
  {{0xBC,0xCD,0x99},1042},
  {{0xBC,0xCF,0x4F},1058},
  {{0xBC,0xD1,0x77},784},
  {{0xBC,0xD7,0xA5},839},
  {{0xBC,0xD7,0xD4},943},
  {{0xBC,0xD8,0x10},2020},
  {{0xBC,0xD8,0x49},1874},
  {{0xBC,0xDD,0xC2},1932},
  {{0xBC,0xDF,0x58},1286},
  {{0xBC,0xE6,0x3F},122},
  {{0xBC,0xE7,0x12},0},
  {{0xBC,0xE9,0x2F},2013},
  {{0xBC,0xF5,0xAC},1412},
  {{0xBC,0xF6,0x85},2210},
  {{0xBC,0xF8,0x7E},1021},
  {{0xBC,0xFF,0x4D},1932},
  {{0xBC,0xFF,0xEB},1973},
  {{0xC0,0x01,0x95},2020},
  {{0xC0,0x06,0xC3},1874},
  {{0xC0,0x11,0x73},122},
  {{0xC0,0x13,0x2B},1091},
  {{0xC0,0x15,0x1B},361},
  {{0xC0,0x17,0x54},297},
  {{0xC0,0x1C,0x6A},1286},
  {{0xC0,0x25,0xE9},784},
  {{0xC0,0x28,0x8D},4012},
  {{0xC0,0x3A,0x55},1874},
  {{0xC0,0x3C,0x59},1042},
  {{0xC0,0x3E,0x50},1240},
  {{0xC0,0x3E,0xBA},565},
  {{0xC0,0x3F,0x0E},687},
  {{0xC0,0x41,0xF6},3553},
  {{0xC0,0x48,0xE6},122},
  {{0xC0,0x49,0xEF},1932},
  {{0xC0,0x4A,0x00},784},
  {{0xC0,0x4E,0x30},1932},
  {{0xC0,0x54,0x4D},2492},
  {{0xC0,0x56,0x27},1183},
  {{0xC0,0x5B,0x44},2564},
  {{0xC0,0x5D,0x89},1932},
  {{0xC0,0x61,0x18},784},
  {{0xC0,0x62,0x6B},0},
  {{0xC0,0x6C,0x0C},297},
  {{0xC0,0x74,0xAD},813},
  {{0xC0,0x78,0x31},1909},
  {{0xC0,0x87,0xEB},122},
  {{0xC0,0x8C,0x71},1973},
  {{0xC0,0x8D,0x51},2020},
  {{0xC0,0x91,0xB9},2020},
  {{0xC0,0x92,0x96},1167},
  {{0xC0,0x95,0xCF},2020},
  {{0xC0,0xA0,0xBB},2210},
  {{0xC0,0xA5,0x3E},297},
  {{0xC0,0xB4,0x7D},1909},
  {{0xC0,0xB6,0xF9},1042},
  {{0xC0,0xBD,0xD1},3401},
  {{0xC0,0xC1,0xC0},866},
  {{0xC0,0xC9,0xE3},784},
  {{0xC0,0xCC,0xF8},297},
  {{0xC0,0xCD,0xD6},1932},
  {{0xC0,0xD4,0x6B},1909},
  {{0xC0,0xD5,0xE2},122},
  {{0xC0,0xE4,0x2D},784},
  {{0xC0,0xF6,0xC2},1240},
  {{0xC0,0xFF,0xD4},687},
  {{0xC4,0x04,0x15},687},
  {{0xC4,0x0B,0x31},297},
  {{0xC4,0x0D,0x96},1240},
  {{0xC4,0x0F,0x08},1042},
  {{0xC4,0x14,0x3C},0},
  {{0xC4,0x2C,0x03},297},
  {{0xC4,0x34,0x5B},1240},
  {{0xC4,0x38,0x75},953},
  {{0xC4,0x3A,0xBE},150},
  {{0xC4,0x3D,0xC7},687},
  {{0xC4,0x41,0x1E},1183},
  {{0xC4,0x42,0x02},122},
  {{0xC4,0x43,0x8F},1412},
  {{0xC4,0x47,0x4E},1042},
  {{0xC4,0x4F,0x33},1932},
  {{0xC4,0x5A,0xB1},565},
  {{0xC4,0x5B,0xBE},1932},
  {{0xC4,0x5D,0x83},122},
  {{0xC4,0x5E,0x5C},1240},
  {{0xC4,0x61,0x8B},297},
  {{0xC4,0x69,0x40},2166},
  {{0xC4,0x6E,0x1F},784},
  {{0xC4,0x71,0x0F},2166},
  {{0xC4,0x71,0x54},784},
  {{0xC4,0x71,0xFE},0},
  {{0xC4,0x74,0x1E},1167},
  {{0xC4,0x7B,0xE3},1240},
  {{0xC4,0x7D,0x9F},122},
  {{0xC4,0x84,0xC0},1973},
  {{0xC4,0x8A,0xCE},4105},
  {{0xC4,0x93,0xBB},2564},
  {{0xC4,0x95,0x00},2020},
  {{0xC4,0x96,0x9F},2020},
  {{0xC4,0x9A,0x02},1412},
  {{0xC4,0x9A,0x31},1058},
  {{0xC4,0x9A,0x90},2671},
  {{0xC4,0x9D,0xED},308},
  {{0xC4,0x9E,0x7E},1932},
  {{0xC4,0xA8,0x1D},2210},
  {{0xC4,0xAC,0xAA},297},
  {{0xC4,0xAE,0x12},122},
  {{0xC4,0xB1,0xD9},1240},
  {{0xC4,0xB9,0xCD},0},
  {{0xC4,0xBD,0xE5},1042},
  {{0xC4,0xCB,0x33},442},
  {{0xC4,0xD8,0xD5},1932},
  {{0xC4,0xDD,0x57},1932},
  {{0xC4,0xDE,0x7B},1909},
  {{0xC4,0xDE,0xE2},1932},
  {{0xC4,0xE9,0x0A},2210},
  {{0xC4,0xE9,0x84},784},
  {{0xC4,0xEB,0x81},297},
  {{0xC4,0xEF,0xDA},3656},
  {{0xC4,0xFF,0x99},1042},
  {{0xC8,0x08,0xE9},2195},
  {{0xC8,0x10,0x2F},687},
  {{0xC8,0x14,0x79},122},
  {{0xC8,0x19,0xD8},3537},
  {{0xC8,0x1F,0x66},565},
  {{0xC8,0x1F,0xBE},1240},
  {{0xC8,0x21,0x58},1042},
  {{0xC8,0x2A,0x14},297},
  {{0xC8,0x2A,0xDD},1286},
  {{0xC8,0x2B,0x96},1932},
  {{0xC8,0x2E,0x18},1932},
  {{0xC8,0x35,0xB8},4139},
  {{0xC8,0x3D,0xDC},2166},
  {{0xC8,0x3F,0x26},308},
  {{0xC8,0x4A,0xA0},361},
  {{0xC8,0x4C,0x75},0},
  {{0xC8,0x51,0x42},122},
  {{0xC8,0x54,0x4B},1058},
  {{0xC8,0x58,0x95},1973},
  {{0xC8,0x5A,0x9F},1167},
  {{0xC8,0x5E,0xA9},1042},
  {{0xC8,0x60,0x00},885},
  {{0xC8,0x63,0xF1},361},
  {{0xC8,0x68,0xDE},1909},
  {{0xC8,0x6C,0x3D},2020},
  {{0xC8,0x6C,0x87},1058},
  {{0xC8,0x75,0xDD},4609},
  {{0xC8,0x7E,0xA1},4194},
  {{0xC8,0x80,0x6D},297},
  {{0xC8,0x85,0x41},1932},
  {{0xC8,0x8A,0x7B},1932},
  {{0xC8,0x95,0xCE},1042},
  {{0xC8,0x97,0x9F},1136},
  {{0xC8,0x9E,0x43},687},
  {{0xC8,0xA1,0xDC},1973},
  {{0xC8,0xA6,0xEF},122},
  {{0xC8,0xB3,0x73},866},
  {{0xC8,0xB5,0xAD},839},
  {{0xC8,0xB6,0xD3},1240},
  {{0xC8,0xB6,0xFE},3644},
  {{0xC8,0xBC,0xC8},297},
  {{0xC8,0xBD,0x69},122},
  {{0xC8,0xBE,0x19},2210},
  {{0xC8,0xBF,0x4C},2564},
  {{0xC8,0xC9,0xA3},1932},
  {{0xC8,0xC9,0xB2},2020},
  {{0xC8,0xD1,0x5E},1240},
  {{0xC8,0xD3,0xA3},2210},
  {{0xC8,0xD7,0x19},866},
  {{0xC8,0xDA,0x29},2671},
  {{0xC8,0xDD,0xC9},2717},
  {{0xC8,0xE2,0x65},1042},
  {{0xC8,0xEA,0x71},1932},
  {{0xC8,0xED,0x8B},1932},
  {{0xC8,0xF0,0x9E},1932},
  {{0xC8,0xF3,0x19},1412},
  {{0xC8,0xF7,0x50},565},
  {{0xCC,0x03,0xD9},2479},
  {{0xCC,0x07,0xAB},122},
  {{0xCC,0x08,0xE0},297},
  {{0xCC,0x08,0xFB},784},
  {{0xCC,0x0D,0xF2},1973},
  {{0xCC,0x1E,0x56},1240},
  {{0xCC,0x22,0x93},2020},
  {{0xCC,0x25,0xEF},297},
  {{0xCC,0x28,0xAA},885},
  {{0xCC,0x29,0xBD},1167},
  {{0xCC,0x2D,0x8C},3553},
  {{0xCC,0x2F,0x71},1042},
  {{0xCC,0x32,0xE5},784},
  {{0xCC,0x34,0x29},784},
  {{0xCC,0x35,0xD9},1154},
  {{0xCC,0x3B,0xFB},2231},
  {{0xCC,0x3E,0x5F},186},
  {{0xCC,0x40,0xD0},687},
  {{0xCC,0x42,0x10},2166},
  {{0xCC,0x44,0x63},297},
  {{0xCC,0x46,0x4E},122},
  {{0xCC,0x4D,0x75},2564},
  {{0xCC,0x50,0xE3},1932},
  {{0xCC,0x5C,0x61},1909},
  {{0xCC,0x60,0xC8},308},
  {{0xCC,0x66,0x18},167},
  {{0xCC,0x66,0xB2},2044},
  {{0xCC,0x68,0xB6},1874},
  {{0xCC,0x68,0xC7},1932},
  {{0xCC,0x69,0xFA},297},
  {{0xCC,0x79,0xD7},0},
  {{0xCC,0x7A,0x8B},4627},
  {{0xCC,0x7B,0x5C},1932},
  {{0xCC,0x7E,0x1F},1932},
  {{0xCC,0x8C,0xBF},1894},
  {{0xCC,0x8D,0xA2},1932},
  {{0xCC,0x98,0x8B},3789},
  {{0xCC,0x9E,0xA2},2020},
  {{0xCC,0xA2,0x23},1240},
  {{0xCC,0xA7,0xC1},1286},
  {{0xCC,0xAF,0xE3},2020},
  {{0xCC,0xBA,0x97},1932},
  {{0xCC,0xBA,0xBD},1874},
  {{0xCC,0xBC,0xE3},1240},
  {{0xCC,0xBE,0x61},297},
  {{0xCC,0xC3,0xEA},1973},
  {{0xCC,0xC5,0xE5},565},
  {{0xCC,0xD3,0x42},0},
  {{0xCC,0xD4,0x2E},1021},
  {{0xCC,0xD8,0x43},2564},
  {{0xCC,0xDB,0xA7},1932},
  {{0xCC,0xE1,0xD5},574},
  {{0xCC,0xE6,0x86},122},
  {{0xCC,0xE7,0x32},1932},
  {{0xCC,0xEB,0x5E},2166},
  {{0xCC,0xF4,0x11},1286},
  {{0xCC,0xF7,0x35},2020},
  {{0xCC,0xF9,0xE4},1042},
  {{0xCC,0xF9,0xF0},122},
  {{0xCC,0xFA,0x00},1412},
  {{0xD0,0x04,0xB0},122},
  {{0xD0,0x11,0xE5},297},
  {{0xD0,0x13,0xFD},1412},
  {{0xD0,0x15,0x4A},1167},
  {{0xD0,0x16,0xB4},1240},
  {{0xD0,0x21,0xF9},1154},
  {{0xD0,0x25,0x44},3401},
  {{0xD0,0x27,0x91},1874},
  {{0xD0,0x32,0xC3},964},
  {{0xD0,0x37,0x45},784},
  {{0xD0,0x3E,0x07},297},
  {{0xD0,0x46,0x0C},565},
  {{0xD0,0x49,0x8B},4653},
  {{0xD0,0x4D,0xC6},839},
  {{0xD0,0x51,0x62},150},
  {{0xD0,0x56,0xFB},122},
  {{0xD0,0x57,0x7E},1042},
  {{0xD0,0x5D,0x01},1874},
  {{0xD0,0x65,0x44},297},
  {{0xD0,0x65,0xB3},3354},
  {{0xD0,0x6D,0xC8},1240},
  {{0xD0,0x72,0xDC},0},
  {{0xD0,0x76,0xE7},784},
  {{0xD0,0x77,0x14},1973},
  {{0xD0,0x87,0xE2},122},
  {{0xD0,0x92,0x82},297},
  {{0xD0,0x92,0x9E},308},
  {{0xD0,0x94,0x66},565},
  {{0xD0,0x96,0xEA},2131},
  {{0xD0,0x9A,0xAF},2671},
  {{0xD0,0xAB,0xD5},1042},
  {{0xD0,0xAD,0x08},2013},
  {{0xD0,0xAE,0x05},2166},
  {{0xD0,0xBB,0x61},1167},
  {{0xD0,0xC1,0xBF},2166},
  {{0xD0,0xC2,0x4E},122},
  {{0xD0,0xC6,0x5B},1240},
  {{0xD0,0xC7,0xC0},784},
  {{0xD0,0xCD,0xBF},2195},
  {{0xD0,0xCF,0x13},1932},
  {{0xD0,0xD2,0x3C},297},
  {{0xD0,0xD3,0xE0},839},
  {{0xD0,0xDB,0x32},1136},
  {{0xD0,0xE5,0x81},297},
  {{0xD0,0xEC,0x35},0},
  {{0xD0,0xEF,0x76},1932},
  {{0xD0,0xF0,0xDB},217},
  {{0xD0,0xF4,0xF7},1909},
  {{0xD4,0x01,0x6D},784},
  {{0xD4,0x05,0x92},1932},
  {{0xD4,0x11,0xA3},122},
  {{0xD4,0x17,0x61},2166},
  {{0xD4,0x1A,0xD1},1058},
  {{0xD4,0x2F,0xCA},297},
  {{0xD4,0x38,0x9C},150},
  {{0xD4,0x3A,0x2C},1286},
  {{0xD4,0x3B,0x04},1042},
  {{0xD4,0x43,0x8A},2564},
  {{0xD4,0x53,0x2A},2564},
  {{0xD4,0x5B,0x51},1973},
  {{0xD4,0x5D,0x64},885},
  {{0xD4,0x61,0x2E},1240},
  {{0xD4,0x61,0x95},1167},
  {{0xD4,0x61,0xDA},297},
  {{0xD4,0x63,0xC6},1973},
  {{0xD4,0x6E,0x0E},784},
  {{0xD4,0x81,0xD7},565},
  {{0xD4,0x87,0xD8},122},
  {{0xD4,0x88,0x66},1240},
  {{0xD4,0x89,0xC1},1154},
  {{0xD4,0x8A,0xFC},1932},
  {{0xD4,0x8C,0x49},1932},
  {{0xD4,0x8C,0xB5},0},
  {{0xD4,0x91,0x0F},2020},
  {{0xD4,0x97,0x0B},2166},
  {{0xD4,0x9A,0x20},297},
  {{0xD4,0xA9,0x23},1240},
  {{0xD4,0xAB,0x61},1042},
  {{0xD4,0xAE,0x05},122},
  {{0xD4,0xBE,0xD7},565},
  {{0xD4,0xC1,0xC8},1167},
  {{0xD4,0xC1,0xFC},1136},
  {{0xD4,0xD4,0xDA},1932},
  {{0xD4,0xD6,0xDF},1874},
  {{0xD4,0xD9,0x6A},2166},
  {{0xD4,0xE0,0x71},839},
  {{0xD4,0xE2,0x2F},943},
  {{0xD4,0xE9,0x8A},1042},
  {{0xD4,0xE9,0xF4},1932},
  {{0xD4,0xEC,0xAB},2131},
  {{0xD4,0xF0,0xEA},2564},
  {{0xD4,0xF4,0x6F},297},
  {{0xD4,0xF5,0x47},1286},
  {{0xD4,0xF7,0xD5},361},
  {{0xD4,0xF9,0x8D},1932},
  {{0xD8,0x07,0xB6},784},
  {{0xD8,0x08,0x31},122},
  {{0xD8,0x0A,0x60},1240},
  {{0xD8,0x0D,0x17},784},
  {{0xD8,0x13,0x2A},1932},
  {{0xD8,0x14,0xDF},4665},
  {{0xD8,0x15,0x0D},784},
  {{0xD8,0x1D,0x72},297},
  {{0xD8,0x23,0x32},2671},
  {{0xD8,0x24,0xBD},0},
  {{0xD8,0x32,0xE3},2166},
  {{0xD8,0x38,0x0D},4714},
  {{0xD8,0x3A,0xDD},3225},
  {{0xD8,0x3B,0xDA},1932},
  {{0xD8,0x40,0x08},1240},
  {{0xD8,0x44,0x89},1874},
  {{0xD8,0x47,0x32},784},
  {{0xD8,0x4A,0x2B},1167},
  {{0xD8,0x4F,0xB8},4746},
  {{0xD8,0x53,0xBC},4761},
  {{0xD8,0x57,0xEF},122},
  {{0xD8,0x5D,0x4C},784},
  {{0xD8,0x68,0xC3},122},
  {{0xD8,0x6C,0x63},1286},
  {{0xD8,0x6D,0x17},1240},
  {{0xD8,0x85,0xAC},1932},
  {{0xD8,0x8C,0x73},1167},
  {{0xD8,0x8C,0x79},1286},
  {{0xD8,0x8F,0x76},297},
  {{0xD8,0x91,0x2A},1058},
  {{0xD8,0x93,0xD4},2166},
  {{0xD8,0x9A,0xC1},2044},
  {{0xD8,0x9B,0x3B},1240},
  {{0xD8,0x9D,0x67},186},
  {{0xD8,0x9E,0xF3},565},
  {{0xD8,0xA0,0x1D},1932},
  {{0xD8,0xA3,0x5C},122},
  {{0xD8,0xB3,0x70},1154},
  {{0xD8,0xBC,0x38},1932},
  {{0xD8,0xBE,0x1F},297},
  {{0xD8,0xBE,0x65},2020},
  {{0xD8,0xBF,0x42},1042},
  {{0xD8,0xBF,0xC0},1932},
  {{0xD8,0xC2,0x62},1154},
  {{0xD8,0xC8,0x0C},1894},
  {{0xD8,0xCE,0x3A},2166},
  {{0xD8,0xCF,0xBF},1973},
  {{0xD8,0xD4,0x3C},150},
  {{0xD8,0xE3,0x5E},483},
  {{0xD8,0xE5,0x93},297},
  {{0xD8,0xEB,0x46},1286},
  {{0xD8,0xEB,0x97},1122},
  {{0xD8,0xEB,0xA7},1240},
  {{0xD8,0xEC,0x5E},1183},
  {{0xD8,0xED,0xA8},2166},
  {{0xD8,0xF1,0x2E},1874},
  {{0xD8,0xF1,0x5B},1932},
  {{0xD8,0xFB,0xD6},2020},
  {{0xD8,0xFC,0x93},1042},
  {{0xD8,0xFE,0xE3},2210},
  {{0xDC,0x00,0x77},784},
  {{0xDC,0x06,0x75},1932},
  {{0xDC,0x0A,0x69},1932},
  {{0xDC,0x0B,0x34},1412},
  {{0xDC,0x1E,0xD5},1932},
  {{0xDC,0x21,0x5C},1042},
  {{0xDC,0x2B,0x61},297},
  {{0xDC,0x30,0x52},1167},
  {{0xDC,0x31,0xD1},2131},
  {{0xDC,0x33,0x3D},1909},
  {{0xDC,0x44,0xB6},122},
  {{0xDC,0x46,0x28},1042},
  {{0xDC,0x4A,0x3E},186},
  {{0xDC,0x4F,0x22},1932},
  {{0xDC,0x53,0x7C},3481},
  {{0xDC,0x53,0x92},297},
  {{0xDC,0x54,0x75},1932},
  {{0xDC,0x54,0xD7},2020},
  {{0xDC,0x55,0xB1},1932},
  {{0xDC,0x62,0x79},1874},
  {{0xDC,0x6A,0xE7},2166},
  {{0xDC,0x74,0xA8},122},
  {{0xDC,0x77,0x4C},0},
  {{0xDC,0x77,0x94},1909},
  {{0xDC,0x86,0xD8},297},
  {{0xDC,0x8B,0x28},1042},
  {{0xDC,0x91,0xBF},2020},
  {{0xDC,0x98,0x40},308},
  {{0xDC,0x9A,0x7D},4105},
  {{0xDC,0x9C,0x99},1240},
  {{0xDC,0x9D,0xED},122},
  {{0xDC,0x9F,0xDB},1154},
  {{0xDC,0xA0,0xD0},2020},
  {{0xDC,0xA1,0x20},2044},
  {{0xDC,0xA4,0xCA},297},
  {{0xDC,0xA6,0x32},3225},
  {{0xDC,0xA9,0x71},1042},
  {{0xDC,0xB4,0xD9},1932},
  {{0xDC,0xD9,0x16},1240},
  {{0xDC,0xDA,0x0C},1932},
  {{0xDC,0xDC,0xE2},122},
  {{0xDC,0xE5,0x5B},1286},
  {{0xDC,0xE5,0xD8},1167},
  {{0xDC,0xEB,0x94},0},
  {{0xDC,0xED,0x83},2564},
  {{0xDC,0xEF,0x09},687},
  {{0xDC,0xF4,0xCA},297},
  {{0xDC,0xFB,0x02},574},
  {{0xDC,0xFE,0x18},784},
  {{0xE0,0x05,0xC5},784},
  {{0xE0,0x07,0x1B},839},
  {{0xE0,0x15,0x0B},1240},
  {{0xE0,0x1A,0xDF},1286},
  {{0xE0,0x1C,0xFC},2210},
  {{0xE0,0x1F,0x2B},2521},
  {{0xE0,0x23,0xFF},649},
  {{0xE0,0x28,0x0A},1874},
  {{0xE0,0x2C,0xB2},3814},
  {{0xE0,0x3A,0xAA},1042},
  {{0xE0,0x40,0x07},1909},
  {{0xE0,0x46,0x9A},687},
  {{0xE0,0x46,0xEE},687},
  {{0xE0,0x47,0x35},2346},
  {{0xE0,0x51,0x63},1021},
  {{0xE0,0x5A,0x1B},1932},
  {{0xE0,0x62,0x67},2166},
  {{0xE0,0x63,0xDA},1154},
  {{0xE0,0x63,0xE5},150},
  {{0xE0,0x66,0x78},297},
  {{0xE0,0x72,0xA1},1932},
  {{0xE0,0x89,0x9D},0},
  {{0xE0,0x8C,0xFE},1932},
  {{0xE0,0x91,0xF5},687},
  {{0xE0,0x94,0x67},1042},
  {{0xE0,0x97,0x96},1240},
  {{0xE0,0x98,0x06},1932},
  {{0xE0,0x98,0x61},1973},
  {{0xE0,0x99,0x71},122},
  {{0xE0,0x9D,0x1E},1167},
  {{0xE0,0xB5,0x2D},297},
  {{0xE0,0xB6,0x55},2358},
  {{0xE0,0xBF,0xB2},297},
  {{0xE0,0xC2,0x50},687},
  {{0xE0,0xC9,0x32},1042},
  {{0xE0,0xCB,0x1D},2020},
  {{0xE0,0xCB,0x4E},885},
  {{0xE0,0xCB,0xEE},122},
  {{0xE0,0xCC,0xF8},2166},
  {{0xE0,0xD3,0x62},1874},
  {{0xE0,0xD4,0xE8},1042},
  {{0xE0,0xD8,0x48},565},
  {{0xE0,0xDA,0x90},1240},
  {{0xE0,0xE2,0xE6},1932},
  {{0xE0,0xF5,0xC6},297},
  {{0xE0,0xF7,0x28},2020},
  {{0xE4,0x02,0x9B},1042},
  {{0xE4,0x07,0xB4},1240},
  {{0xE4,0x0D,0x3B},2346},
  {{0xE4,0x10,0x88},122},
  {{0xE4,0x18,0x6B},1058},
  {{0xE4,0x1B,0x43},2564},
  {{0xE4,0x22,0x24},1973},
  {{0xE4,0x2B,0x79},2044},
  {{0xE4,0x2F,0x37},297},
  {{0xE4,0x37,0x9F},0},
  {{0xE4,0x38,0x83},1154},
  {{0xE4,0x41,0x22},3288},
  {{0xE4,0x42,0xA6},1042},
  {{0xE4,0x43,0x4B},565},
  {{0xE4,0x43,0xCF},1874},
  {{0xE4,0x46,0xDA},2166},
  {{0xE4,0x47,0xB3},1167},
  {{0xE4,0x54,0xE5},1909},
  {{0xE4,0x57,0x68},2131},
  {{0xE4,0x58,0xB8},122},
  {{0xE4,0x58,0xBC},906},
  {{0xE4,0x5E,0x1B},1286},
  {{0xE4,0x5F,0x01},3225},
  {{0xE4,0x60,0x17},1042},
  {{0xE4,0x65,0xB8},1932},
  {{0xE4,0x6F,0x13},2210},
  {{0xE4,0x76,0x84},297},
  {{0xE4,0x7C,0xF9},122},
  {{0xE4,0x7E,0x9A},1167},
  {{0xE4,0x8E,0xC5},1240},
  {{0xE4,0x90,0x7E},1973},
  {{0xE4,0x98,0xD1},3437},
  {{0xE4,0x9A,0xDC},297},
  {{0xE4,0x9F,0x7D},122},
  {{0xE4,0xA4,0x1C},0},
  {{0xE4,0xA7,0xA0},1042},
  {{0xE4,0xAA,0xE4},2166},
  {{0xE4,0xB0,0x63},1932},
  {{0xE4,0xB1,0x07},1909},
  {{0xE4,0xB3,0x23},1932},
  {{0xE4,0xBC,0xAA},2166},
  {{0xE4,0xC3,0x2A},784},
  {{0xE4,0xC6,0x3D},297},
  {{0xE4,0xD3,0x32},784},
  {{0xE4,0xDB,0x6D},2358},
  {{0xE4,0xDC,0x43},1909},
  {{0xE4,0xE0,0xC5},122},
  {{0xE4,0xEC,0x10},1136},
  {{0xE4,0xF0,0x04},565},
  {{0xE4,0xF0,0x42},1286},
  {{0xE4,0xF4,0xC6},687},
  {{0xE4,0xFA,0xC4},1874},
  {{0xE4,0xFA,0xED},122},
  {{0xE4,0xFA,0xFD},1042},
  {{0xE4,0xFE,0xD4},308},
  {{0xE8,0x06,0x88},297},
  {{0xE8,0x06,0x90},1932},
  {{0xE8,0x10,0x98},839},
  {{0xE8,0x16,0x56},3081},
  {{0xE8,0x28,0x8D},1909},
  {{0xE8,0x31,0xCD},1932},
  {{0xE8,0x3A,0x12},122},
  {{0xE8,0x3D,0xC1},1932},
  {{0xE8,0x48,0xB8},1874},
  {{0xE8,0x4A,0x54},2564},
  {{0xE8,0x4C,0x4A},2020},
  {{0xE8,0x4E,0xBA},1286},
  {{0xE8,0x56,0x7A},1167},
  {{0xE8,0x5B,0x5B},3553},
  {{0xE8,0x5F,0xB4},2166},
  {{0xE8,0x62,0xBE},1042},
  {{0xE8,0x68,0xE7},1932},
  {{0xE8,0x6B,0xEA},1932},
  {{0xE8,0x6D,0xCB},122},
  {{0xE8,0x6E,0x3A},361},
  {{0xE8,0x70,0x72},3081},
  {{0xE8,0x78,0x65},297},
  {{0xE8,0x79,0xA3},0},
  {{0xE8,0x7E,0x1C},1240},
  {{0xE8,0x7E,0xEF},2166},
  {{0xE8,0x8D,0x28},297},
  {{0xE8,0x92,0xA4},1412},
  {{0xE8,0x94,0xF6},784},
  {{0xE8,0x98,0x47},2166},
  {{0xE8,0x9F,0x6D},1932},
  {{0xE8,0x9F,0x80},1183},
  {{0xE8,0xAA,0xCB},122},
  {{0xE8,0xAC,0x23},1240},
  {{0xE8,0xB1,0xFC},1042},
  {{0xE8,0xB2,0x65},565},
  {{0xE8,0xC1,0xD7},434},
  {{0xE8,0xC6,0xE6},4807},
  {{0xE8,0xC8,0x29},1042},
  {{0xE8,0xCB,0xA1},1136},
  {{0xE8,0xD5,0x2B},1286},
  {{0xE8,0xD8,0x7E},2020},
  {{0xE8,0xD8,0xD1},2013},
  {{0xE8,0xDB,0x84},1932},
  {{0xE8,0xDE,0x27},784},
  {{0xE8,0xE7,0xC3},1167},
  {{0xE8,0xEA,0x4D},1240},
  {{0xE8,0xED,0xBD},1932},
  {{0xE8,0xED,0xD6},649},
  {{0xE8,0xF6,0x0A},1932},
  {{0xE8,0xF7,0x91},2166},
  {{0xE8,0xFB,0xE9},297},
  {{0xE8,0xFC,0xAF},687},
  {{0xEC,0x01,0xD5},0},
  {{0xEC,0x01,0xE2},4073},
  {{0xEC,0x02,0x73},839},
  {{0xEC,0x08,0x6B},784},
  {{0xEC,0x08,0xE5},1973},
  {{0xEC,0x0B,0xAE},3081},
  {{0xEC,0x0D,0xE4},2020},
  {{0xEC,0x10,0x7B},122},
  {{0xEC,0x17,0x2F},784},
  {{0xEC,0x1A,0x02},1240},
  {{0xEC,0x1A,0x59},1183},
  {{0xEC,0x22,0x80},2210},
  {{0xEC,0x26,0xCA},784},
  {{0xEC,0x28,0xD3},297},
  {{0xEC,0x2A,0x72},565},
  {{0xEC,0x2B,0xEB},2020},
  {{0xEC,0x30,0xB3},2166},
  {{0xEC,0x31,0x5F},2020},
  {{0xEC,0x3E,0xB3},1058},
  {{0xEC,0x41,0x18},2394},
  {{0xEC,0x42,0xCC},297},
  {{0xEC,0x46,0x84},308},
  {{0xEC,0x53,0x6F},1240},
  {{0xEC,0x60,0x73},784},
  {{0xEC,0x62,0x60},1932},
  {{0xEC,0x63,0xD7},1042},
  {{0xEC,0x64,0xC9},1932},
  {{0xEC,0x67,0x94},839},
  {{0xEC,0x6C,0x9A},1021},
  {{0xEC,0x74,0x8C},361},
  {{0xEC,0x74,0xD7},4844},
  {{0xEC,0x75,0x0C},1874},
  {{0xEC,0x81,0x93},4012},
  {{0xEC,0x82,0x63},1167},
  {{0xEC,0x88,0x8F},784},
  {{0xEC,0x89,0x14},1240},
  {{0xEC,0x89,0xF5},2717},
  {{0xEC,0x8A,0xC4},2020},
  {{0xEC,0x90,0xC1},122},
  {{0xEC,0x94,0xCB},1932},
  {{0xEC,0x97,0xA2},297},
  {{0xEC,0x9B,0x8B},839},
  {{0xEC,0xA1,0x38},2020},
  {{0xEC,0xAD,0xE0},2210},
  {{0xEC,0xB5,0xFA},1208},
  {{0xEC,0xB9,0x31},1874},
  {{0xEC,0xC0,0x18},0},
  {{0xEC,0xC0,0x1B},1240},
  {{0xEC,0xC9,0xFF},1932},
  {{0xEC,0xD0,0x9F},2166},
  {{0xEC,0xD6,0x1B},1932},
  {{0xEC,0xDA,0x3B},1932},
  {{0xEC,0xDC,0xAA},297},
  {{0xEC,0xDF,0x3A},2131},
  {{0xEC,0xE0,0x9B},122},
  {{0xEC,0xE3,0x34},1932},
  {{0xEC,0xED,0x04},1042},
  {{0xEC,0xF3,0x5B},1136},
  {{0xEC,0xFA,0xBC},1932},
  {{0xEC,0xFC,0xC6},839},
  {{0xF0,0x08,0xD1},1932},
  {{0xF0,0x09,0x0D},1874},
  {{0xF0,0x16,0x1D},1932},
  {{0xF0,0x18,0x98},297},
  {{0xF0,0x1C,0x13},1412},
  {{0xF0,0x1F,0xAF},565},
  {{0xF0,0x24,0xF9},1932},
  {{0xF0,0x25,0x8E},1240},
  {{0xF0,0x25,0xB7},3401},
  {{0xF0,0x27,0x2D},2020},
  {{0xF0,0x29,0x29},0},
  {{0xF0,0x2E,0x7A},1973},
  {{0xF0,0x2F,0x74},885},
  {{0xF0,0x2F,0x9E},2020},
  {{0xF0,0x2F,0xBA},297},
  {{0xF0,0x42,0x1C},1042},
  {{0xF0,0x4F,0x7C},2020},
  {{0xF0,0x51,0xEA},3644},
  {{0xF0,0x54,0x94},4869},
  {{0xF0,0x5C,0x0E},1909},
  {{0xF0,0x5C,0x77},1286},
  {{0xF0,0x65,0xAE},122},
  {{0xF0,0x6C,0x5D},2166},
  {{0xF0,0x6E,0x0B},308},
  {{0xF0,0x70,0x4F},122},
  {{0xF0,0x72,0xEA},1286},
  {{0xF0,0x74,0xC1},3537},
  {{0xF0,0x79,0x60},297},
  {{0xF0,0x7A,0x55},1167},
  {{0xF0,0x81,0x73},2020},
  {{0xF0,0x87,0x56},1058},
  {{0xF0,0x92,0x1C},186},
  {{0xF0,0x99,0x19},442},
  {{0xF0,0x9E,0x4A},1042},
  {{0xF0,0x9E,0x9E},1932},
  {{0xF0,0x9F,0xC2},1154},
  {{0xF0,0xA2,0x25},2020},
  {{0xF0,0xA7,0x31},1874},
  {{0xF0,0xA9,0x51},1240},
  {{0xF0,0xB0,0xE7},297},
  {{0xF0,0xB1,0x07},2346},
  {{0xF0,0xB4,0xD2},2210},
  {{0xF0,0xBF,0x97},150},
  {{0xF0,0xC7,0x25},297},
  {{0xF0,0xC7,0x45},2325},
  {{0xF0,0xD2,0xF1},2020},
  {{0xF0,0xD5,0xBF},1042},
  {{0xF0,0xD7,0x93},297},
  {{0xF0,0xD7,0xEE},1909},
  {{0xF0,0xE4,0x26},122},
  {{0xF0,0xEF,0x86},1286},
  {{0xF0,0xF0,0xA4},2020},
  {{0xF0,0xF3,0x36},784},
  {{0xF0,0xF5,0x64},122},
  {{0xF0,0xF5,0xBD},1932},
  {{0xF0,0xF6,0x1C},297},
  {{0xF0,0xF6,0xC1},953},
  {{0xF0,0xF7,0x55},0},
  {{0xF0,0xF8,0x32},1286},
  {{0xF4,0x02,0x70},565},
  {{0xF4,0x03,0x04},1286},
  {{0xF4,0x03,0x2A},2020},
  {{0xF4,0x0E,0x22},122},
  {{0xF4,0x12,0xFA},1932},
  {{0xF4,0x1A,0x9C},2166},
  {{0xF4,0x1D,0x6B},1240},
  {{0xF4,0x1F,0x88},1167},
  {{0xF4,0x21,0xCA},297},
  {{0xF4,0x2A,0x7D},784},
  {{0xF4,0x2D,0xC9},1932},
  {{0xF4,0x30,0x8B},2166},
  {{0xF4,0x39,0x09},186},
  {{0xF4,0x39,0xA6},297},
  {{0xF4,0x3B,0xD8},1042},
  {{0xF4,0x3C,0x96},2346},
  {{0xF4,0x4D,0x5C},1058},
  {{0xF4,0x55,0x9C},1240},
  {{0xF4,0x64,0x12},361},
  {{0xF4,0x65,0x0B},1932},
  {{0xF4,0x6D,0x2F},784},
  {{0xF4,0x6D,0x3F},1042},
  {{0xF4,0x71,0x90},122},
  {{0xF4,0x73,0x35},3463},
  {{0xF4,0x7D,0x8F},1286},
  {{0xF4,0x7F,0x35},0},
  {{0xF4,0x81,0xC4},297},
  {{0xF4,0x83,0xCD},784},
  {{0xF4,0x84,0x8D},784},
  {{0xF4,0x87,0xC5},1909},
  {{0xF4,0x8B,0x32},2166},
  {{0xF4,0x8C,0xEB},2210},
  {{0xF4,0x92,0xBF},1154},
  {{0xF4,0x96,0x34},1042},
  {{0xF4,0xB2,0x4E},1909},
  {{0xF4,0xBB,0xC7},2131},
  {{0xF4,0xBE,0xEC},297},
  {{0xF4,0xC2,0x48},122},
  {{0xF4,0xC8,0x8A},1042},
  {{0xF4,0xCF,0xA2},1932},
  {{0xF4,0xE2,0xC6},1154},
  {{0xF4,0xE4,0x51},1240},
  {{0xF4,0xE4,0xAD},1167},
  {{0xF4,0xEC,0x38},784},
  {{0xF4,0xEE,0x08},565},
  {{0xF4,0xEE,0x31},0},
  {{0xF4,0xF1,0x5A},297},
  {{0xF4,0xF1,0xE1},1973},
  {{0xF4,0xF2,0x6D},784},
  {{0xF4,0xF3,0x09},122},
  {{0xF4,0xF5,0x0B},1874},
  {{0xF4,0xF5,0xD8},1286},
  {{0xF4,0xF5,0xE8},1286},
  {{0xF8,0x01,0xB4},2195},
  {{0xF8,0x0C,0x4E},1932},
  {{0xF8,0x0C,0xF3},1412},
  {{0xF8,0x0F,0xF9},1286},
  {{0xF8,0x13,0x08},2044},
  {{0xF8,0x16,0x54},1042},
  {{0xF8,0x1A,0x2B},1286},
  {{0xF8,0x1A,0x67},784},
  {{0xF8,0x1E,0x49},297},
  {{0xF8,0x1F,0x32},1973},
  {{0xF8,0x20,0xA9},1909},
  {{0xF8,0x32,0xE4},885},
  {{0xF8,0x38,0x69},2195},
  {{0xF8,0x38,0x80},297},
  {{0xF8,0x3D,0xFF},1240},
  {{0xF8,0x43,0xEE},1932},
  {{0xF8,0x43,0xEF},2166},
  {{0xF8,0x45,0xAD},1298},
  {{0xF8,0x46,0x1C},361},
  {{0xF8,0x4E,0x17},150},
  {{0xF8,0x4E,0x58},122},
  {{0xF8,0x54,0xB8},2020},
  {{0xF8,0x5B,0x1B},1932},
  {{0xF8,0x5C,0x24},3711},
  {{0xF8,0x5E,0xA0},1042},
  {{0xF8,0x60,0xF0},839},
  {{0xF8,0x64,0xB8},1167},
  {{0xF8,0x66,0x5A},297},
  {{0xF8,0x6F,0xB0},784},
  {{0xF8,0x72,0xEA},0},
  {{0xF8,0x73,0x94},687},
  {{0xF8,0x79,0x07},1909},
  {{0xF8,0x83,0x06},2564},
  {{0xF8,0x84,0xF2},122},
  {{0xF8,0x87,0xF1},297},
  {{0xF8,0x8C,0x21},784},
  {{0xF8,0x8F,0xCA},1286},
  {{0xF8,0x94,0x97},574},
  {{0xF8,0x95,0xC7},1412},
  {{0xF8,0x97,0xA9},2346},
  {{0xF8,0x9E,0x94},1042},
  {{0xF8,0xA4,0x5F},2166},
  {{0xF8,0xA9,0xD0},1412},
  {{0xF8,0xAF,0x05},1909},
  {{0xF8,0xB2,0x2C},943},
  {{0xF8,0xB3,0xB7},1932},
  {{0xF8,0xB9,0x5A},483},
  {{0xF8,0xBA,0xE6},2044},
  {{0xF8,0xC6,0x50},0},
  {{0xF8,0xC9,0x03},784},
  {{0xF8,0xCA,0xB8},565},
  {{0xF8,0xCE,0x21},784},
  {{0xF8,0xD0,0xAC},361},
  {{0xF8,0xD1,0x11},784},
  {{0xF8,0xD3,0xF0},297},
  {{0xF8,0xE0,0x79},1973},
  {{0xF8,0xE4,0xE3},1042},
  {{0xF8,0xED,0xFC},2013},
  {{0xF8,0xF1,0xB6},1973},
  {{0xF8,0xF1,0xE6},122},
  {{0xF8,0xFC,0xE1},2020},
  {{0xF8,0xFF,0xC2},297},
  {{0xFC,0x01,0x2C},1932},
  {{0xFC,0x02,0x96},2166},
  {{0xFC,0x0F,0x76},2020},
  {{0xFC,0x0F,0xE6},361},
  {{0xFC,0x11,0x93},1240},
  {{0xFC,0x19,0x10},122},
  {{0xFC,0x22,0xF4},1058},
  {{0xFC,0x31,0x5D},297},
  {{0xFC,0x3D,0xA5},1021},
  {{0xFC,0x41,0x16},1286},
  {{0xFC,0x43,0x45},2166},
  {{0xFC,0x44,0x82},1042},
  {{0xFC,0x44,0x9F},1167},
  {{0xFC,0x45,0x96},1543},
  {{0xFC,0x48,0xEF},1240},
  {{0xFC,0x49,0x2D},2020},
  {{0xFC,0x4C,0xEA},565},
  {{0xFC,0x57,0x03},2604},
  {{0xFC,0x64,0x3A},122},
  {{0xFC,0x64,0xBA},2166},
  {{0xFC,0x65,0xDE},2020},
  {{0xFC,0x67,0x1F},1894},
  {{0xFC,0x75,0x16},2210},
  {{0xFC,0x79,0xDD},1909},
  {{0xFC,0x7F,0xF1},839},
  {{0xFC,0x88,0x27},297},
  {{0xFC,0x8C,0x11},308},
  {{0xFC,0x91,0x5D},1286},
  {{0xFC,0x93,0x4E},2267},
  {{0xFC,0x93,0x6B},122},
  {{0xFC,0x9E,0x53},1042},
  {{0xFC,0xA1,0x83},2020},
  {{0xFC,0xA6,0x67},2020},
  {{0xFC,0xA9,0xF5},2166},
  {{0xFC,0xAB,0x90},1240},
  {{0xFC,0xB2,0x14},297},
  {{0xFC,0xB4,0x67},1932},
  {{0xFC,0xBE,0x7B},2131},
  {{0xFC,0xC2,0x33},885},
  {{0xFC,0xC7,0x34},122},
  {{0xFC,0xCA,0x10},2294},
  {{0xFC,0xCA,0x40},361},
  {{0xFC,0xD4,0x36},1973},
  {{0xFC,0xD7,0x33},784},
  {{0xFC,0xD7,0x49},2020},
  {{0xFC,0xD9,0x08},2166},
  {{0xFC,0xE5,0x57},1136},
  {{0xFC,0xE8,0xC0},1932},
  {{0xFC,0xE9,0xD8},2020},
  {{0xFC,0xEC,0xDA},1154},
  {{0xFC,0xF1,0x36},122},
  {{0xFC,0xF1,0x52},150},
  {{0xFC,0xF5,0x28},1058},
  {{0xFC,0xF5,0xC4},1932},
  {{0xFC,0xF7,0x7B},1909},
  {{0xFC,0xF8,0x61},3187},
  {{0xFC,0xF8,0xAE},1042},
  {{0xFC,0xFA,0x21},1167},
  {{0xFC,0xFB,0xFB},0},
  {{0xFC,0xFC,0x48},297},
};
#define OUI_TABLE_N (sizeof(OUI_TABLE)/sizeof(OUI_TABLE[0]))

struct OuiOv {                       // overlay row: 3-byte key + NUL-terminated name
  uint8_t oui[3];
  uint8_t len;                       // name length (1..OUI_NAME_MAX)
  char    name[OUI_NAME_MAX + 1];
};
static OuiOv*  g_oui_ov   = nullptr; // malloc'd at boot only when /oui.csv exists
static uint16_t g_oui_ov_n = 0;      // entries actually loaded
static volatile uint32_t g_oui_hits = 0, g_oui_misses = 0;  // client-creation resolutions
static uint32_t g_oui_sorted_bad = 0; // boot sortedness check: 0 = ok, else offending index+1

static int oui_key_cmp(const void* key, const void* el){
  const uint8_t* k = (const uint8_t*)key;
  OuiEntry e;
  memcpy_P(&e, el, sizeof(e));      // packed PROGMEM row -> local
  for (int i = 0; i < 3; i++){
    if (k[i] < e.oui[i]) return -1;
    if (k[i] > e.oui[i]) return 1;
  }
  return 0;
}
// Boot-only: verify keys strictly ascending (generated table contract).
static uint32_t oui_table_check(void){
  uint8_t prev[3] = {0};
  bool first = true;
  for (uint32_t i = 0; i < OUI_TABLE_N; i++){
    OuiEntry e;
    memcpy_P(&e, &OUI_TABLE[i], sizeof(e));
    if (!first && memcmp(prev, e.oui, 3) >= 0) return i + 1;  // not strictly ascending
    memcpy(prev, e.oui, 3);
    first = false;
  }
  return 0;
}
// Copy the vendor name for a 3-byte prefix. Overlay first, then the PROGMEM
// table. Returns true when a vendor was found (out is a NUL-terminated name),
// false -> caller shows "UNKNOWN". Safe without g_mux: both stores are
// immutable after oui_overlay_load()/boot.
static bool oui_name(char* out, size_t outsz, const uint8_t* mac){
  if (g_oui_ov){
    for (uint16_t i = 0; i < g_oui_ov_n; i++){
      const OuiOv* o = &g_oui_ov[i];
      if (o->oui[0] == mac[0] && o->oui[1] == mac[1] && o->oui[2] == mac[2]){
        strncpy(out, o->name, outsz - 1);
        out[outsz - 1] = '\0';
        return true;
      }
    }
  }
  const OuiEntry* e = (const OuiEntry*)bsearch(mac, OUI_TABLE, OUI_TABLE_N,
                                               sizeof(OuiEntry), oui_key_cmp);
  if (!e) return false;
  OuiEntry row;
  memcpy_P(&row, e, sizeof(row));
  size_t i = 0;
  while (i + 1 < outsz){
    char c = (char)pgm_read_byte(&OUI_STRINGS[row.str_off + i]);
    if (!c) break;
    out[i++] = c;
  }
  out[i] = '\0';
  return true;
}
// Strict "AA:BB:CC,Vendor Name" line parse (case-insensitive hex). Anything
// else -> false (malformed lines are skipped, never partially applied).
static bool oui_parse_line(char* s, uint8_t* oui, char* name, size_t namesz){
  while (*s == ' ' || *s == '\t') s++;
  for (int i = 0; i < 3; i++){
    int h1 = hexval(s[0]), h2 = hexval(s[1]);
    if (h1 < 0 || h2 < 0) return false;
    oui[i] = (uint8_t)((h1 << 4) | h2);
    s += 2;
    if (i < 2){
      if (*s != ':') return false;
      s++;
    }
  }
  while (*s == ' ') s++;
  if (*s != ',') return false;
  s++;
  while (*s == ' ') s++;
  size_t l = strlen(s);
  while (l > 0 && (s[l - 1] == ' ' || s[l - 1] == '\t')) l--;
  if (l == 0 || l >= namesz) return false;
  for (size_t i = 0; i < l; i++){
    unsigned char ch = (unsigned char)s[i];
    if (ch < 0x20 || ch > 0x7E) return false;    // printable ASCII only
  }
  memcpy(name, s, l);
  name[l] = '\0';
  return true;
}
// Boot load of the optional LittleFS overlay. Called from setup() only
// (loop context): streaming byte-wise read, bounded file size, bounded line
// buffer, malformed lines skipped, hard cap OUI_OVERLAY_MAX.
static void oui_overlay_load(void){
  if (!LittleFS.exists(OUI_OVERLAY_FILE)) return;
  File f = LittleFS.open(OUI_OVERLAY_FILE, "r");
  if (!f) return;
  if (f.size() > OUI_OVERLAY_MAXBYTES){
    f.close();
    Serial.println("[oui] /oui.csv too large - overlay ignored");
    return;
  }
  OuiOv* ov = (OuiOv*)malloc(OUI_OVERLAY_MAX * sizeof(OuiOv));
  if (!ov){
    f.close();
    Serial.println("[oui] overlay alloc failed - PROGMEM table only");
    return;
  }
  uint16_t n = 0;
  char line[96];
  int li = 0;
  bool skip = false;                    // line longer than buffer: drop rest to \n
  int c;
  bool have = false;
  while ((c = f.read()) >= 0){
    have = true;
    if (c == '\n'){
      if (!skip && li > 0){
        line[li] = '\0';
        uint8_t oui[3];
        char nm[OUI_NAME_MAX + 1];
        if (n < OUI_OVERLAY_MAX && oui_parse_line(line, oui, nm, sizeof(nm))){
          memcpy(ov[n].oui, oui, 3);
          ov[n].len = (uint8_t)strlen(nm);
          memcpy(ov[n].name, nm, ov[n].len + 1);
          n++;
        }
      }
      li = 0; skip = false; have = false;
    } else if (c == '\r'){
      // ignore: CR is a line-ending half (CRLF)
    } else if (!skip){
      if (li < (int)sizeof(line) - 1) line[li++] = (char)c;
      else skip = true;
    }
  }
  if (!skip && have && li > 0){          // final line without trailing newline
    line[li] = '\0';
    uint8_t oui[3];
    char nm[OUI_NAME_MAX + 1];
    if (n < OUI_OVERLAY_MAX && oui_parse_line(line, oui, nm, sizeof(nm))){
      memcpy(ov[n].oui, oui, 3);
      ov[n].len = (uint8_t)strlen(nm);
      memcpy(ov[n].name, nm, ov[n].len + 1);
      n++;
    }
  }
  f.close();
  if (!n){
    free(ov);
    Serial.println("[oui] /oui.csv: no valid entries");
    return;
  }
  g_oui_ov = ov;
  g_oui_ov_n = n;
  Serial.printf("[oui] overlay: %u entries from %s\n", (unsigned)n, OUI_OVERLAY_FILE);
}
// 'oui' serial command.
static void oui_print_console(void){
  Serial.printf("[oui] table=%lu hits=%lu misses=%lu overlay=%u %s\n",
                (unsigned long)OUI_TABLE_N, (unsigned long)g_oui_hits,
                (unsigned long)g_oui_misses, (unsigned)g_oui_ov_n,
                g_oui_sorted_bad ? "SORT=FAIL" : "sorted=ok");
}

// ----------------------------- client tracker (S6) ------------------------
// Station table: a MAC seen as the TA (addr2) of a DATA frame whose parsed
// BSSID differs from it (ToDS side - the frame goes through an AP). Bounded
// 48-entry array, LRU overwrite when full (oldest last_ms evicted), updated
// O(1) per frame from promiscuous_cb under g_mux - same linear-scan style
// as the bss/sweep tables. No RSSI history ring here (that lives in g_bss);
// /api/rssi stays BSSID-only, clients expose scalar rmin/avg/rmax.
struct CliEntry {
  uint8_t  mac[6];
  uint8_t  used;
  uint8_t  oui_known;              // 1 when the vendor resolved at creation
  int8_t   rssi_last, rmin, rmax;  // rmin 127 / rmax -127 = no sample (impossible in practice: created on frame)
  uint8_t  ap[6], ap_alt[6];       // top-2 most-seen BSSIDs for this TA
  uint8_t  ap_n, ap_alt_n;         // saturating counters
  int32_t  rsum;                   // sum over data-frame RSSI samples
  uint32_t rsum_n;
  uint32_t frames;
  uint32_t first_ms, last_ms;
};
static CliEntry g_cli[MAX_CLIENTS];
static volatile uint8_t g_cli_n = 0;

// Called with g_mux held (promiscuous_cb). O(1)-bounded work per frame:
// one <=48-entry scan; vendor resolution runs only on (re)creation, which
// is rare and bounded (LRU keeps the table size fixed).
static void cli_update_locked(const uint8_t* src, const uint8_t* bssid,
                              int8_t rssi, uint32_t now){
  CliEntry* c = nullptr;
  int fi = -1;
  uint8_t evict = 0;
  uint32_t oldest = UINT32_MAX;
  for (int i = 0; i < MAX_CLIENTS; i++){
    if (g_cli[i].used){
      if (!memcmp(g_cli[i].mac, src, 6)){ c = &g_cli[i]; break; }
      if (g_cli[i].last_ms < oldest){ oldest = g_cli[i].last_ms; evict = (uint8_t)i; }
    } else if (fi < 0){
      fi = i;
    }
  }
  if (!c){
    c = (fi >= 0) ? &g_cli[fi] : &g_cli[evict];   // LRU overwrite when full
    bool was_used = (c->used != 0);
    memset(c, 0, sizeof(*c));
    memcpy(c->mac, src, 6);
    c->used = 1;
    c->rmin = 127; c->rmax = -127;
    c->first_ms = now;
    if (!was_used) g_cli_n++;                      // stays <= MAX_CLIENTS
    char vn[OUI_NAME_MAX + 17];                    // >= 49: longest pool name
    bool known = oui_name(vn, sizeof(vn), src);
    c->oui_known = known ? 1 : 0;
    if (known){ if (g_oui_hits < UINT32_MAX) g_oui_hits++; }
    else      { if (g_oui_misses < UINT32_MAX) g_oui_misses++; }
  }
  if (c->frames < UINT32_MAX) c->frames++;
  c->last_ms = now;
  if (c->rsum_n == 0){ c->rmin = rssi; c->rmax = rssi; }
  if (rssi < c->rmin) c->rmin = rssi;
  if (rssi > c->rmax) c->rmax = rssi;
  c->rssi_last = rssi;
  if (c->rsum_n != UINT32_MAX){ c->rsum += (int32_t)rssi; c->rsum_n++; }
  // most-seen AP: top-2 counters, bounded, overflow-safe.
  if (c->ap_n == 0){ memcpy(c->ap, bssid, 6); c->ap_n = 1; }
  else if (!memcmp(c->ap, bssid, 6)){ if (c->ap_n < UINT8_MAX) c->ap_n++; }
  else if (c->ap_alt_n == 0){ memcpy(c->ap_alt, bssid, 6); c->ap_alt_n = 1; }
  else if (!memcmp(c->ap_alt, bssid, 6)){
    if (c->ap_alt_n < UINT8_MAX) c->ap_alt_n++;
    if (c->ap_alt_n > c->ap_n){                  // challenger overtakes: swap
      uint8_t t[6]; uint8_t tn;
      memcpy(t, c->ap, 6); tn = c->ap_n;
      memcpy(c->ap, c->ap_alt, 6); c->ap_n = c->ap_alt_n;
      memcpy(c->ap_alt, t, 6); c->ap_alt_n = tn;
    }
  } else if (c->ap_n > c->ap_alt_n){ c->ap_n--; } // slow decay, keeps top fresh
}
// 'clients' serial command: compact list, newest-active first.
static void clients_print_console(void){
  static CliEntry snap[MAX_CLIENTS];
  int n = 0;
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < MAX_CLIENTS; i++) if (g_cli[i].used) snap[n++] = g_cli[i];
  portEXIT_CRITICAL(&g_mux);
  if (!n){ Serial.println("[clients] (none)"); return; }
  for (int a = 1; a < n; a++){                    // insertion sort: last_ms desc
    CliEntry key = snap[a];
    int b = a - 1;
    while (b >= 0 && snap[b].last_ms < key.last_ms){ snap[b + 1] = snap[b]; b--; }
    snap[b + 1] = key;
  }
  uint32_t now = millis();
  for (int i = 0; i < n; i++){
    const CliEntry* c = &snap[i];
    char vn[OUI_NAME_MAX + 17];
    bool known = oui_name(vn, sizeof(vn), c->mac);
    char mac[18], ap[18];
    hexmac(c->mac, mac);
    hexmac(c->ap, ap);
    int avg = (c->rsum_n > 0) ? (int)(c->rsum / (int64_t)c->rsum_n) : 0;
    Serial.printf("[clients] %s %-20.20s ap=%s rssi=%d/%d/%d f=%lu last=%lus\n",
                  mac, known ? vn : "UNKNOWN", ap,
                  (int)c->rssi_last, avg, (int)c->rmax,
                  (unsigned long)c->frames,
                  (unsigned long)((now >= c->last_ms) ? (now - c->last_ms) / 1000 : 0));
  }
}

// ----------------------------- capture callback --------------------------
static void promiscuous_cb(void* buf, wifi_promiscuous_pkt_type_t ptype){
  if (!buf) return;
  wifi_promiscuous_pkt_t* p = (wifi_promiscuous_pkt_t*)buf;
  uint32_t sig_len = p->rx_ctrl.sig_len;
  if (sig_len <= 4) return;                              // nothing but FCS
  uint16_t frame_len = (uint16_t)(sig_len - 4);          // subtract 4-byte FCS

  uint8_t type;
  switch (ptype){
    case WIFI_PKT_MGMT: type=0; break;
    case WIFI_PKT_CTRL: type=1; break;
    case WIFI_PKT_DATA: type=2; break;
    default:            type=3; break;                 // WIFI_PKT_MISC
  }

  // Per the installed SDK, WIFI_PKT_MISC carries a zero-length payload: it is
  // metadata-only (channel switch, sleep-wake and other vendor packets).
  // Never parse it as 802.11; count it as an "other" frame with no fabricated
  // address or frame-control fields.
  if (type==3){
    uint32_t now = millis();
    portENTER_CRITICAL(&g_mux);
    if (g_ring_total >= RING_SIZE) { if (g_dropped < UINT32_MAX) g_dropped++; }
    RingEntry e;
    memset(&e,0,sizeof(e));
    e.ts=now; e.ch=(uint8_t)p->rx_ctrl.channel;
    e.rssi=(int8_t)p->rx_ctrl.rssi; e.type=type;
    e.rate=(uint16_t)p->rx_ctrl.rate; e.phy=(uint8_t)p->rx_ctrl.sig_mode;
    e.ssid_idx=255;                                     // src/bssid left zero
    g_ring[g_ring_head]=e;
    g_ring_head=(g_ring_head+1)%RING_SIZE;
    if (g_ring_total < UINT32_MAX) g_ring_total++;
    if (g_total < UINT32_MAX) g_total++;
    if (g_type_cnt[type] < UINT32_MAX) g_type_cnt[type]++;
    if (g_rate_in_progress < UINT32_MAX) g_rate_in_progress++;
    // MISC has no 802.11 content: for sweep bookkeeping it only counts toward
    // per-channel frames + activity, never BSSID/SSID/security.
    if (g_sw_active && g_sw_active <= 13){
      SweepCh* sc = &g_sweep_ch[g_sw_active-1];
      if (sc->frames < UINT32_MAX) sc->frames++;
      g_sw_last_frame_ms = now;
    }
    portEXIT_CRITICAL(&g_mux);
    return;
  }

  uint8_t* f = p->payload;
  // ACK/CTS: 10 bytes, RA only at f+4. RTS: 16 bytes, RA at f+4, TA at f+10.
  // A 3-addr management/data header needs 24. Do not impose a universal 24-byte
  // floor: valid short control frames must still be counted.
  if (type==1 ? frame_len < 10 : frame_len < 24) return;

  int8_t   rssi  = (int8_t)p->rx_ctrl.rssi;              // signed dBm
  uint8_t  ch    = (uint8_t)p->rx_ctrl.channel;
  uint16_t rate  = (uint16_t)p->rx_ctrl.rate;            // 11b/g PHY rate code
  uint8_t  phy   = (uint8_t)p->rx_ctrl.sig_mode;         // 0 11b/g, 1 11n, 3 11ac

  uint16_t fc = (uint16_t)(f[0] | (f[1]<<8));
  uint8_t  subtype = (fc >> 4) & 0x0F;

  uint8_t src[6]; memset(src,0,6);                       // transmitter / TA
  if (type==2){                                          // data: TA is addr2 (24B hdr)
    memcpy(src, f+10, 6);
  } else if (type==1 && (subtype==11)){                  // control: only RTS
    if (frame_len >= 16) memcpy(src, f+10, 6);           // TA is addr2
  }                                                      // ACK/CTS: no source addr; stays zero

  uint8_t bssid[6]; memset(bssid,0,6);
  bool bss_create=false;
  bool bssid_set=false;
  if (type==0){                                          // management
    if (subtype==8 || subtype==5){
      if (frame_len >= 36) { memcpy(bssid, f+16, 6); bssid_set=true; } // BSSID = addr3
    }
    memcpy(src, f+10, 6);                                // TA = addr2
  } else if (type==2){                                   // data: ToDS/FromDS addr rules
    bool tds = (fc & 0x0100) != 0;
    bool fds = (fc & 0x0200) != 0;
    if (!tds && !fds){
      if (frame_len >= 24) { memcpy(bssid, f+16, 6); bssid_set=true; } // BSSID = addr3
    } else if (tds && !fds){
      if (frame_len >= 24) { memcpy(bssid, f+4, 6); bssid_set=true; }  // BSSID = addr1
    } else if (!tds && fds){
      if (frame_len >= 24) { memcpy(bssid, f+10, 6); bssid_set=true; } // BSSID = addr2
    } else if (tds && fds){
      if (frame_len < 30) return;
      // Four-address WDS has NO BSSID; leave bssid zero and bssid_set false
    }
  }
  if (bssid_set){
    bool nonzero = false;
    for (int i=0; i<6; i++) if (bssid[i] != 0) { nonzero = true; break; }
    bool unicast = (bssid[0] & 0x01) == 0;
    if (nonzero && unicast) bss_create = true;
    else { memset(bssid, 0, 6); bssid_set = false; }
  }

  // SSID / security: bounded locals computed BEFORE taking g_mux; the pool
  // mutation (ssid_add) happens under the same lock as BSS/ring state.
  uint8_t ssid_idx=255; uint8_t ssidbuf[SSID_MAXLEN]; uint8_t sslen=0;
  uint8_t sec = SEC_UNKNOWN;
  if (type==0){
    if (subtype==8 || subtype==5 || subtype==4){
      sslen = parse_ssid(f, frame_len, subtype, ssidbuf, SSID_MAXLEN);
    }
    if (subtype==8 || subtype==5){
      sec = parse_security(f, frame_len, subtype);
    }
  }

  uint32_t now = millis();
  bool is_mgmt_ap = (type==0 && (subtype==8 || subtype==5) && frame_len>=36); // RSSI-representative

  portENTER_CRITICAL(&g_mux);
  if (g_ring_total >= RING_SIZE) { if (g_dropped < UINT32_MAX) g_dropped++; }
  RingEntry e;
  e.ts=now; e.ch=ch; e.rssi=rssi; e.type=type; e.subtype=subtype;
  e.rate=rate; e.phy=phy;
  memcpy(e.src,src,6); memcpy(e.bssid,bssid,6);
  if (sslen>0) ssid_idx = ssid_add(ssidbuf, sslen);      // pool mutation under g_mux
  e.ssid_idx=ssid_idx;
  g_ring[g_ring_head]=e;
  g_ring_head=(g_ring_head+1)%RING_SIZE;
  if (g_ring_total < UINT32_MAX) g_ring_total++;
  if (g_total < UINT32_MAX) g_total++;
  if (g_type_cnt[type] < UINT32_MAX) g_type_cnt[type]++;
  if (subtype<16 && g_sub_cnt[type][subtype] < UINT32_MAX) g_sub_cnt[type][subtype]++;
  if (g_rate_in_progress < UINT32_MAX) g_rate_in_progress++;

  if (bss_create){
    BSS* b = bss_find_or_create(bssid, true);
    if (b){
      if (b->first_ms==0) b->first_ms=now;
      b->last_ms=now;
      b->ch=ch;                                         // S5: last-seen channel (bounded overwrite)
      if (b->frames < UINT32_MAX) b->frames++;
      if (is_mgmt_ap){
        if (b->rsum_n==0){ b->rmin=rssi; b->rmax=rssi; }
        if (rssi<b->rmin) b->rmin=rssi;
        if (rssi>b->rmax) b->rmax=rssi;
        b->rssi=rssi;
        if (b->rsum_n != UINT32_MAX) { b->rsum += (int64_t)rssi; b->rsum_n++; }
        b->hist[b->hist_head]=rssi;
        b->hist_head=(b->hist_head+1)%RSSI_HIST;
        if (b->hist_count<RSSI_HIST) b->hist_count++;
        b->sec = sec;
        if (sslen>0) b->ssid_idx=ssid_idx;
        if (subtype==8 && frame_len>=36){
          b->beacon_int = (uint16_t)(f[32] | (f[33]<<8));
          bc_update_beacon(b, f, ch, now);   // S7 beacon telemetry (O(1), g_mux)
        }
      }
    }
  }

  // ---------------- sweep bucketing (g_mux held) ----------------
  // g_sw_active: 0 = off, 1..13 = capture into that sweep channel,
  // 128+ch = pre-sweep baseline observation on channel ch.
  if (g_sw_active){
    if (g_sw_active <= 13){
      SweepCh* sc = &g_sweep_ch[g_sw_active-1];
      if (sc->frames < UINT32_MAX) sc->frames++;
      if (type==1 && (subtype==11 || subtype==12 || subtype==13))
        if (sc->ctrl < UINT32_MAX) sc->ctrl++;
      if (bssid_set){
        SweepBss* e2 = nullptr;
        for (int k=0;k<SWEEP_BSS_CAP;k++){
          if (sc->bss[k].used && !memcmp(sc->bss[k].mac,bssid,6)){ e2=&sc->bss[k]; break; }
        }
        if (!e2 && sc->bss_n < SWEEP_BSS_CAP){
          e2 = &sc->bss[sc->bss_n++];
          memset(e2,0,sizeof(*e2));
          memcpy(e2->mac,bssid,6);
          e2->rmax=-127; e2->used=1;
        }
        if (e2){
          if (is_mgmt_ap && rssi>e2->rmax) e2->rmax=rssi;
          if (sec!=SEC_UNKNOWN) e2->sec=sec;
          if (sslen>0) e2->ssid_idx=ssid_idx;
        }
      }
      if (sslen>0 && ssid_idx<SSID_MAX) sc->ssid_mask |= (1u<<ssid_idx);
      g_sw_last_frame_ms = now;
    } else {
      // Pre-sweep observation: record BSSIDs seen on the home channel.
      uint8_t bc = (uint8_t)(g_sw_active-128);
      if (bssid_set && bc <= 12){
        SweepBss* tab = g_base[bc];
        SweepBss* e2 = nullptr;
        for (int k=0;k<SWEEP_BSS_CAP;k++){
          if (tab[k].used && !memcmp(tab[k].mac,bssid,6)){ e2=&tab[k]; break; }
        }
        if (!e2 && g_base_n[bc] < SWEEP_BSS_CAP){
          e2 = &tab[g_base_n[bc]];
          memset(e2,0,sizeof(*e2));
          memcpy(e2->mac,bssid,6);
          e2->rmax=-127; e2->used=1;
          g_base_n[bc]++;
        }
      }
    }
  }
  // ---------------- client tracking (S6; g_mux held) ----------------
  // DATA frame whose TA (addr2) differs from the parsed BSSID = a station
  // talking through an AP (ToDS side). O(1) bounded update, no allocation.
  if (type==2 && bssid_set && (src[0] & 0x01) == 0 && memcmp(src, bssid, 6) != 0){
    bool src_nz = false;
    for (int i = 0; i < 6; i++) if (src[i]) { src_nz = true; break; }
    if (src_nz) cli_update_locked(src, bssid, rssi, now);
  }
  // ---------------- event detection (S4; g_mux held) ----------------
  ev_detect(f, frame_len, type, subtype, bssid, bssid_set, ch,
            ssid_idx, sslen, now);
  portEXIT_CRITICAL(&g_mux);
}

// ----------------------------- sweep engine ------------------------------
static bool wifi_hop(uint8_t ch){
  // Move the whole wifi driver (softAP follows) to the primary channel.
  esp_err_t e = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  if (e != ESP_OK){
    Serial.printf("[sweep] esp_wifi_set_channel(%u) failed: %s\n", (unsigned)ch, esp_err_to_name(e));
    return false;
  }
  g_channel = ch;
  return true;
}
// Called while holding g_mux.
static void sweep_reset_tables(){
  memset(g_sweep_ch, 0, sizeof(g_sweep_ch));
  g_new_n = 0; g_moved_n = 0; g_quietest = 0;
}
// Derived metrics for one channel. elapsed_ms = full dwell (finalized) or the
// time elapsed so far (live, in-progress channel).
static void sweep_channel_metrics(SweepCh* c, uint32_t elapsed_ms, ChMetrics* m){
  m->frames = c->frames;
  m->ctrl   = c->ctrl;
  uint32_t r = elapsed_ms ? (c->frames * 1000ULL / elapsed_ms) : 0;
  m->rate   = (r > 65535) ? 65535 : (uint16_t)r;
  uint32_t a = elapsed_ms ? (c->active_ms * 100ULL / elapsed_ms) : 0;
  m->act    = (a > 100) ? 100 : (uint8_t)a;
  m->bssids = c->bss_n;
  m->ssids  = (uint8_t)__builtin_popcount(c->ssid_mask);
  m->sec_open = m->sec_wpa2 = m->sec_wpa3 = m->sec_other = 0;
  m->rmax = -127; m->ravg = -127;
  int64_t sum = 0; uint32_t n = 0;
  for (int k=0;k<(int)c->bss_n;k++){
    SweepBss* b = &c->bss[k];
    switch (b->sec){
      case SEC_OPEN: m->sec_open++; break;
      case SEC_WPA2: m->sec_wpa2++; break;
      case SEC_WPA3: m->sec_wpa3++; break;
      default:       m->sec_other++; break;   // WEP/WPA/WPA2-3/ENT/unknown
    }
    if (b->rmax != -127){
      if (b->rmax > m->rmax) m->rmax = b->rmax;
      sum += (int64_t)b->rmax; n++;
    }
  }
  if (n) m->ravg = (int8_t)(sum / n);
}
// Called while holding g_mux (after the final channel's counters are settled).
static void sweep_compute_new_moved(){
  g_new_n = 0; g_moved_n = 0;
  for (uint8_t ch = 1; ch <= 13; ch++){
    SweepCh* c = &g_sweep_ch[ch-1];
    for (int k = 0; k < (int)c->bss_n; k++){
      SweepBss* b = &c->bss[k];
      uint8_t base_ch = 0;
      for (int bc = 0; bc < 13 && !base_ch; bc++){
        for (int j = 0; j < g_base_n[bc]; j++){
          if (!memcmp(g_base[bc][j].mac, b->mac, 6)){ base_ch = (uint8_t)(bc+1); break; }
        }
      }
      if (base_ch == 0){
        if (g_new_n < SWEEP_LIST_CAP){
          memcpy(g_new_mac[g_new_n], b->mac, 6);
          g_new_ssid[g_new_n] = b->ssid_idx;
          g_new_ch[g_new_n] = ch;
          g_new_n++;
        }
      } else if (base_ch != ch){
        if (g_moved_n < SWEEP_LIST_CAP){
          memcpy(g_moved_mac[g_moved_n], b->mac, 6);
          g_moved_from[g_moved_n] = base_ch;
          g_moved_to[g_moved_n] = ch;
          g_moved_n++;
        }
      }
    }
  }
}
// Quietest channel = lowest weighted score over (activity_pct, frame rate,
// BSSID count), each term normalized by its own max across the 13 channels:
//   score = 0.5*(act/max_act) + 0.3*(rate/max_rate) + 0.2*(bss/max_bss)
// All-zero sweep -> channel 1. Ties -> lower channel number.
static void sweep_compute_quietest(){
  ChMetrics m[13];
  uint32_t dwell_ms = (uint32_t)g_sw_dwell_s * 1000;
  uint32_t max_act = 0, max_rate = 0, max_bss = 0;
  for (int i=0;i<13;i++){
    sweep_channel_metrics(&g_sweep_ch[i], dwell_ms, &m[i]);
    if (m[i].act > max_act) max_act = m[i].act;
    if (m[i].rate > max_rate) max_rate = m[i].rate;
    if (m[i].bssids > max_bss) max_bss = m[i].bssids;
  }
  if (max_act == 0 && max_rate == 0 && max_bss == 0){ g_quietest = 1; return; }
  uint32_t best = UINT32_MAX;
  uint8_t  bestch = 1;
  for (int i=0;i<13;i++){
    uint64_t score = 0;
    if (max_act)  score += (uint64_t)m[i].act    * 5000ULL / max_act;
    if (max_rate) score += (uint64_t)m[i].rate   * 3000ULL / max_rate;
    if (max_bss)  score += (uint64_t)m[i].bssids * 2000ULL / max_bss;
    if (score < best){ best = score; bestch = (uint8_t)(i+1); }
  }
  g_quietest = bestch;
}
// Called while holding g_mux (at sweep completion).
static void sweep_store_baseline(){
  for (int i=0;i<13;i++){
    memcpy(g_base[i], g_sweep_ch[i].bss, sizeof(g_base[i]));
    g_base_n[i] = g_sweep_ch[i].bss_n;
  }
  g_have_baseline = true;
}
// Returns 0 started, 1 busy, 2 hop failed.
static int sweep_start(uint8_t dwell_s){
  uint8_t st = g_sw_state;
  if (st != SW_IDLE && st != SW_DONE) return 1;
  uint32_t now = millis();
  portENTER_CRITICAL(&g_mux);
  sweep_reset_tables();
  g_sw_dwell_s = dwell_s;
  g_sw_start_ms = now;
  g_sw_done_ms = 0;
  g_sw_last_frame_ms = 0;
  g_sw_tick_ms = 0;
  g_sw_home_action = HA_NONE;
  portEXIT_CRITICAL(&g_mux);
  Serial.printf("[sweep] start: home ch %u -> ch 1 (dwell %u s)\n", (unsigned)g_home_ch, (unsigned)dwell_s);
  if (g_channel != g_home_ch){
    if (!wifi_hop(g_home_ch)) return 2;
    g_sw_state = SW_HOME; g_sw_home_action = HA_BEGIN_SWEEP; g_sw_phase_ms = now;
    return 0;
  }
  if (!g_have_baseline){
    portENTER_CRITICAL(&g_mux); g_sw_active = (uint8_t)(128 + g_home_ch); portEXIT_CRITICAL(&g_mux);
    g_sw_state = SW_PRIME; g_sw_phase_ms = now;
    Serial.printf("[sweep] pre-observe %u s on home ch %u (first-sweep baseline)\n",
                  (unsigned)(PRIME_MS/1000), (unsigned)g_home_ch);
  } else {
    if (!wifi_hop(1)) return 2;
    g_sw_ch = 1; g_sw_state = SW_SETTLE; g_sw_phase_ms = now;
  }
  return 0;
}
// Returns 0 stopped a running sweep, 1 nothing running, 2 canceled pending start.
static int sweep_stop(){
  uint8_t st = g_sw_state;
  if (st != SW_PRIME && st != SW_SETTLE && st != SW_DWELL){
    if (st == SW_HOME && g_sw_home_action == HA_BEGIN_SWEEP){
      g_sw_home_action = HA_ABORT;
      return 2;
    }
    return 1;
  }
  uint32_t now = millis();
  portENTER_CRITICAL(&g_mux);
  if (st == SW_PRIME){
    // Aborted mid-observation: the partial baseline is discarded.
    memset(g_base, 0, sizeof(g_base));
    memset(g_base_n, 0, sizeof(g_base_n));
    g_have_baseline = false;
  }
  g_sw_active = 0;
  sweep_reset_tables();
  g_sw_done_ms = 0;
  portEXIT_CRITICAL(&g_mux);
  Serial.printf("[sweep] aborted at ch %u, returning to home ch %u\n",
                (unsigned)(st == SW_PRIME ? g_home_ch : g_sw_ch), (unsigned)g_home_ch);
  if (g_channel != g_home_ch){
    if (wifi_hop(g_home_ch)){ g_sw_state = SW_HOME; g_sw_home_action = HA_ABORT; g_sw_phase_ms = now; }
    else g_sw_state = SW_IDLE;
  } else {
    g_sw_state = SW_IDLE;
  }
  return 0;
}
// Returns 0 ok / 1 aborted a sweep / 2 hop failed.
static int cmd_home(){
  uint8_t st = g_sw_state;
  if (st == SW_PRIME || st == SW_SETTLE || st == SW_DWELL){
    sweep_stop();
    return 1;
  }
  if (st == SW_HOME && g_sw_home_action == HA_BEGIN_SWEEP){
    g_sw_home_action = HA_ABORT;
    return 1;
  }
  if (g_channel != g_home_ch && !wifi_hop(g_home_ch)) return 2;
  return 0;
}
// Loop-tick state machine: IDLE | PRIME | SETTLE | DWELL | HOME | DONE.
static void sweep_tick(){
  uint32_t now = millis();
  uint8_t st = g_sw_state;
  if (st == SW_PRIME){
    if (now - g_sw_phase_ms >= PRIME_MS){
      portENTER_CRITICAL(&g_mux);
      g_have_baseline = true;
      g_sw_active = 0;
      portEXIT_CRITICAL(&g_mux);
      Serial.printf("[sweep] pre-observe done on home ch %u -> ch 1\n", (unsigned)g_home_ch);
      if (wifi_hop(1)){ g_sw_ch = 1; g_sw_state = SW_SETTLE; g_sw_phase_ms = now; }
      else            { g_sw_state = SW_HOME; g_sw_home_action = HA_ABORT; g_sw_phase_ms = now; }
    }
  } else if (st == SW_SETTLE){
    if (now - g_sw_phase_ms >= SETTLE_MS){
      portENTER_CRITICAL(&g_mux);
      g_sw_active = g_sw_ch;
      g_sw_last_frame_ms = 0;
      g_sw_state = SW_DWELL;
      g_sw_phase_ms = now;
      portEXIT_CRITICAL(&g_mux);
    }
  } else if (st == SW_DWELL){
    // activity_pct: accumulate ms of the dwell during which at least one
    // frame was seen within the last 250 ms (occupancy estimate, NOT a noise
    // floor). loop() ticks ~every 2 ms, so sampling is ~0.1% resolution.
    uint32_t dt = now - g_sw_tick_ms;
    g_sw_tick_ms = now;
    if (dt > 0 && dt < 500){
      uint32_t lf = g_sw_last_frame_ms;
      if (lf && (now - lf) <= 250){
        portENTER_CRITICAL(&g_mux);
        uint32_t* am = &g_sweep_ch[g_sw_ch-1].active_ms;
        if (*am < UINT32_MAX) *am += dt;
        portEXIT_CRITICAL(&g_mux);
      }
    }
    if (now - g_sw_phase_ms >= (uint32_t)g_sw_dwell_s * 1000){
      portENTER_CRITICAL(&g_mux);
      g_sw_active = 0;
      ChMetrics m;
      sweep_channel_metrics(&g_sweep_ch[g_sw_ch-1], (uint32_t)g_sw_dwell_s * 1000, &m);
      uint8_t donech = g_sw_ch;
      portEXIT_CRITICAL(&g_mux);
      Serial.printf("[sweep] ch %u: frames=%lu rate=%u pps bssids=%u activity=%u%%\n",
                    (unsigned)donech, (unsigned long)m.frames, (unsigned)m.rate,
                    (unsigned)m.bssids, (unsigned)m.act);
      uint32_t now2 = millis();
      if (donech < 13){
        if (wifi_hop((uint8_t)(donech+1))){
          g_sw_ch = (uint8_t)(donech+1); g_sw_state = SW_SETTLE; g_sw_phase_ms = now2;
        } else {
          g_sw_state = SW_HOME; g_sw_home_action = HA_ABORT; g_sw_phase_ms = now2;
        }
      } else {
        // Sweep complete: finalize new/moved + quietest, store the baseline,
        // then hop home.
        portENTER_CRITICAL(&g_mux);
        sweep_compute_new_moved();
        sweep_compute_quietest();
        sweep_store_baseline();
        g_sw_done_ms = now2 - g_sw_start_ms;
        portEXIT_CRITICAL(&g_mux);
        Serial.printf("[sweep] done: %lu ms, quietest ch %u, new=%u moved=%u\n",
                      (unsigned long)g_sw_done_ms, (unsigned)g_quietest,
                      (unsigned)g_new_n, (unsigned)g_moved_n);
        if (wifi_hop(g_home_ch)){ g_sw_state = SW_HOME; g_sw_home_action = HA_DONE; g_sw_phase_ms = now2; }
        else                     { g_sw_state = SW_DONE; }
      }
    }
  } else if (st == SW_HOME){
    if (now - g_sw_phase_ms >= SETTLE_MS){
      uint8_t act = g_sw_home_action;
      g_sw_home_action = HA_NONE;
      if (act == HA_BEGIN_SWEEP){
        if (!g_have_baseline){
          portENTER_CRITICAL(&g_mux); g_sw_active = (uint8_t)(128 + g_home_ch); portEXIT_CRITICAL(&g_mux);
          g_sw_state = SW_PRIME; g_sw_phase_ms = now;
          Serial.printf("[sweep] pre-observe %u s on home ch %u (first-sweep baseline)\n",
                        (unsigned)(PRIME_MS/1000), (unsigned)g_home_ch);
        } else if (wifi_hop(1)){
          g_sw_ch = 1; g_sw_state = SW_SETTLE; g_sw_phase_ms = now;
        } else {
          g_sw_state = SW_IDLE;
        }
      } else if (act == HA_DONE){
        g_sw_state = SW_DONE;
      } else {
        g_sw_state = SW_IDLE;
      }
    }
  }
}

// ----------------------------- session logging (S5) ----------------------
// One open session at a time. All content is snapshotted from the EXISTING
// bounded structures (g_bss, g_ssid, g_ev_ring, g_sweep_ch) at flush/stop
// time - no new unbounded stores. littleFS writes happen only from loop()
// (debounced) and HTTP-handler (loop-context) code paths, never from the
// frame callback. Closed sessions persist as /sN.json + /sN.csv; N comes
// from /sess.idx (littleFS text counter - NVS intentionally not used).
// Rotation keeps the newest SESSION_KEEP closed sessions.
// Globals live with the other bounded state above; functions here are called
// from loop(), the serial console and the web handlers only.

// Compact per-BSS row (~32 B) snapshotted under g_mux: avoids copying the
// full BSS table (hist rings) and keeps the critical section short.
struct SessBss {
  uint8_t  mac[6];
  uint8_t  ssid_idx, sec, ch;
  int8_t   rssi, rmin, rmax;
  uint8_t  has_rssi;        // 1 when rsum_n > 0 (mgmt RSSI samples exist)
  int16_t  ravg;            // rsum / rsum_n, dBm (0 when no sample)
  uint32_t frames;
  uint32_t first_ms, last_ms;
  uint16_t beacon_int;
};
// Compact per-channel scalars (only what channels[] needs).
struct SessCh {
  uint32_t frames, ctrl, active_ms;
  uint8_t  bss_n;
};
struct SessSnap {
  int       nb;
  SessBss   bss[SESSION_CSV_BSS_CAP];
  SSIDEntry ssid[SSID_MAX];
  int       nev;
  EvEntry   ev[EVENT_RING_SIZE];   // newest first
  SessCh    ch[13];
  bool      have_base;
  uint8_t   dwell_s;
};

static void sess_paths(uint8_t id, char* json, char* csv){
  snprintf(json, 16, "/s%u.json", (unsigned)id);
  snprintf(csv, 16, "/s%u.csv", (unsigned)id);
}
static uint8_t sess_read_idx(){
  if (!LittleFS.exists(SESSION_IDX_FILE)) return 0;
  File f = LittleFS.open(SESSION_IDX_FILE, "r");
  if (!f) return 0;
  char buf[8];
  int n = (int)f.read((uint8_t*)buf, 7);
  f.close();
  if (n <= 0) return 0;
  buf[n] = '\0';
  long v = strtol(buf, nullptr, 10);
  return (v >= 0 && v <= 255) ? (uint8_t)v : 0;
}
// Write via tmp + rename: lfs_rename() is atomic on littleFS (a reader sees
// the old file or the new one, never a mix; an existing destination is
// atomically replaced), so this implements the design's "remove old + write
// new" in the strictly stronger rename form - a crash mid-write leaves the
// intact previous file plus a discarded .tmp.
static bool sess_write_file(const char* path, const String& data){
  char tmp[24];
  snprintf(tmp, sizeof(tmp), "%s.tmp", path);
  File f = LittleFS.open(tmp, "w");
  if (!f) return false;
  size_t w = f.print(data);
  f.close();
  if (w != data.length()){ LittleFS.remove(tmp); return false; }
  if (!LittleFS.rename(tmp, path)){ LittleFS.remove(tmp); return false; }
  return true;
}
// Copy the bounded structures into a SessSnap under g_mux (loop context).
static void sess_snapshot(SessSnap& sn, uint32_t& now_out){
  now_out = millis();
  portENTER_CRITICAL(&g_mux);
  sn.nb = 0;
  for (int i = 0; i < BSS_MAX && sn.nb < SESSION_CSV_BSS_CAP; i++) if (g_bss[i].used){
    SessBss* r = &sn.bss[sn.nb++];
    const BSS* b = &g_bss[i];
    memcpy(r->mac, b->mac, 6);
    r->ssid_idx = b->ssid_idx; r->sec = b->sec; r->ch = b->ch;
    r->rssi = b->rssi; r->rmin = b->rmin; r->rmax = b->rmax;
    r->has_rssi = (b->rsum_n > 0) ? 1 : 0;
    r->ravg = (b->rsum_n > 0) ? (int16_t)(b->rsum / (int64_t)b->rsum_n) : 0;
    r->frames = b->frames; r->first_ms = b->first_ms; r->last_ms = b->last_ms;
    r->beacon_int = b->beacon_int;
  }
  for (int i = 0; i < SSID_MAX; i++) sn.ssid[i] = g_ssid[i];
  sn.nev = (int)g_ev_fill;
  for (int i = 0; i < (int)g_ev_fill; i++){
    uint32_t idx = (g_ev_head + EVENT_RING_SIZE - 1 - i) % EVENT_RING_SIZE; // newest first
    sn.ev[i] = g_ev_ring[idx];
  }
  sn.have_base = g_have_baseline;
  sn.dwell_s = g_sw_dwell_s;
  for (int i = 0; i < 13; i++){
    sn.ch[i].frames = g_sweep_ch[i].frames;
    sn.ch[i].ctrl = g_sweep_ch[i].ctrl;
    sn.ch[i].active_ms = g_sweep_ch[i].active_ms;
    sn.ch[i].bss_n = g_sweep_ch[i].bss_n;
  }
  portEXIT_CRITICAL(&g_mux);
}
static void sess_build_meta(String& s, uint8_t id, uint32_t dur_s, uint32_t frames, uint32_t closed_ms){
  s += "{\"meta\":{\"id\":"; s += (int)id;
  s += ",\"fw\":\""; s += FW_VERSION; s += "\"";
  s += ",\"start_uptime_ms\":"; s += (unsigned)g_sess_start_ms;
  s += ",\"dur_s\":"; s += (unsigned)dur_s;
  s += ",\"frames\":"; s += (unsigned)frames;
  s += ",\"home_ch\":"; s += (int)g_home_ch;
  s += ",\"ap_ssid\":\""; s += AP_SSID; s += "\"";
  s += ",\"chip_mac\":\""; s += g_ap_mac_str; s += "\"";
  s += ",\"heap\":"; s += (unsigned)ESP.getFreeHeap();
  s += ",\"events_n\":"; s += (int)g_ev_fill;
  s += ",\"closed_uptime_ms\":"; s += (unsigned)closed_ms;
  s += "}";
}
static void sess_build_json(String& s, uint8_t id, uint32_t dur_s, uint32_t frames,
                            uint32_t closed_ms, const SessSnap& sn, int rows){
  s.reserve(6144);
  sess_build_meta(s, id, dur_s, frames, closed_ms);
  // channels[13]: last completed sweep when a baseline exists, else live
  // counters derived from g_bss (per-channel BSSID count + summed per-BSS
  // frames; activity_pct stays 0 - occupancy is sweep-only data).
  s += ",\"channels\":[";
  for (int ch = 1; ch <= 13; ch++){
    if (ch > 1) s += ",";
    uint32_t fr = 0; uint8_t bssn = 0; uint8_t act = 0;
    if (sn.have_base){
      const SessCh* c = &sn.ch[ch-1];
      fr = c->frames; bssn = c->bss_n;
      uint32_t dwell_ms = (uint32_t)sn.dwell_s * 1000;
      uint32_t a = dwell_ms ? (c->active_ms * 100ULL / dwell_ms) : 0;
      act = (a > 100) ? 100 : (uint8_t)a;
    } else {
      for (int i = 0; i < rows; i++){
        if (sn.bss[i].ch == (uint8_t)ch){ bssn++; fr += sn.bss[i].frames; }
      }
    }
    s += "{\"ch\":"; s += ch;
    s += ",\"frames\":"; s += (unsigned)fr;
    s += ",\"bssids\":"; s += (int)bssn;
    s += ",\"activity_pct\":"; s += (int)act;
    s += "}";
  }
  s += "],\"bss\":[";
  for (int a = 0; a < rows; a++){
    const SessBss* b = &sn.bss[a];
    if (a) s += ",";
    s += "{\"bssid\":\""; appendMac(s, b->mac); s += "\"";
    s += ",\"ssid\":";
    if (b->ssid_idx < 255 && b->ssid_idx < SSID_MAX && sn.ssid[b->ssid_idx].used){
      s += "\""; appendSsid(s, sn.ssid[b->ssid_idx].data, sn.ssid[b->ssid_idx].len); s += "\"";
    } else s += "null";
    s += ",\"sec\":\""; s += sec_name[b->sec <= SEC_UNKNOWN ? b->sec : SEC_UNKNOWN]; s += "\"";
    s += ",\"ch\":"; s += (int)b->ch;
    if (b->has_rssi){
      s += ",\"rssi\":"; s += (int)b->rssi;
      s += ",\"rmin\":"; s += (int)b->rmin;
      s += ",\"rmax\":"; s += (int)b->rmax;
      s += ",\"avg\":"; s += (int)b->ravg;
    } else s += ",\"rssi\":null,\"rmin\":null,\"rmax\":null,\"avg\":null";
    s += ",\"count\":"; s += (unsigned)b->frames;
    s += ",\"first\":"; s += (unsigned)b->first_ms;
    s += ",\"last\":"; s += (unsigned)b->last_ms;
    s += ",\"interval_ms\":"; s += (unsigned)(b->beacon_int * 1024UL / 1000UL);
    s += "}";
  }
  s += "],\"ssids\":[";
  // Current SSID pool; bssid/ch resolved from the first BSS row advertising
  // the SSID (g_ssid itself carries no bssid/channel).
  bool firsts = true;
  for (int i = 0; i < SSID_MAX; i++){
    if (!sn.ssid[i].used) continue;
    if (!firsts) s += ",";
    firsts = false;
    const SessBss* owner = nullptr;
    for (int a = 0; a < rows; a++) if (sn.bss[a].ssid_idx == (uint8_t)i){ owner = &sn.bss[a]; break; }
    s += "{\"ssid\":\""; appendSsid(s, sn.ssid[i].data, sn.ssid[i].len); s += "\",\"bssid\":";
    if (owner){ s += "\""; appendMac(s, owner->mac); s += "\""; } else s += "null";
    s += ",\"ch\":"; s += (int)(owner ? owner->ch : 0);
    s += "}";
  }
  s += "],\"events\":[";
  for (int i = 0; i < sn.nev; i++){          // newest first, same shape as /api/events
    const EvEntry* e = &sn.ev[i];
    if (i) s += ",";
    s += "{\"ts\":"; s += (unsigned)e->ts_s;
    s += ",\"type\":\""; s += ev_type_name(e->type); s += "\"";
    s += ",\"ch\":"; s += (int)(e->ch ? e->ch : 0);
    s += ",\"detail\":\"";
    appendSsid(s, (const uint8_t*)e->detail, (uint8_t)strlen(e->detail));
    s += "\"}";
  }
  s += "]}";
}
// CSV field: always quoted; embedded quotes doubled; control chars replaced
// so the file stays strictly line-per-record.
static void sess_csv_field(String& s, const uint8_t* d, uint8_t len){
  s += '"';
  for (int i = 0; i < (int)len; i++){
    uint8_t c = d[i];
    if (c == '"') s += "\"\"";
    else if (c == '\n' || c == '\r') s += ' ';
    else if (c < 0x20 || c == 0x7F) s += '.';
    else s += (char)c;
  }
  s += '"';
}
static void sess_build_csv(String& s, uint8_t id, uint32_t dur_s, uint32_t frames,
                           uint32_t closed_ms, const SessSnap& sn, int rows){
  s.reserve(4096);
  s += "# session id="; s += (int)id;
  s += " fw="; s += FW_VERSION;
  s += " start_uptime_ms="; s += (unsigned)g_sess_start_ms;
  s += " dur_s="; s += (unsigned)dur_s;
  s += " frames="; s += (unsigned)frames;
  s += " home_ch="; s += (int)g_home_ch;
  s += " ap_ssid="; s += AP_SSID;
  s += " chip_mac="; s += g_ap_mac_str;
  s += " heap="; s += (unsigned)ESP.getFreeHeap();
  s += " closed_uptime_ms="; s += (unsigned)closed_ms;
  s += " events_n="; s += (int)sn.nev;
  s += "\n# columns=bssid,ssid,sec,ch,rssi,rmin,avg,count,first,last,interval_ms\n";
  for (int a = 0; a < rows; a++){
    const SessBss* b = &sn.bss[a];
    char mac[18];
    hexmac(b->mac, mac);
    s += mac; s += ',';
    if (b->ssid_idx < 255 && b->ssid_idx < SSID_MAX && sn.ssid[b->ssid_idx].used)
      sess_csv_field(s, sn.ssid[b->ssid_idx].data, sn.ssid[b->ssid_idx].len);
    else s += "\"\"";
    s += ','; s += sec_name[b->sec <= SEC_UNKNOWN ? b->sec : SEC_UNKNOWN];
    s += ','; s += (int)b->ch;
    if (b->has_rssi){
      s += ','; s += (int)b->rssi;
      s += ','; s += (int)b->rmin;
      s += ','; s += (int)b->ravg;
    } else s += ",,,";
    s += ','; s += (unsigned)b->frames;
    s += ','; s += (unsigned)b->first_ms;
    s += ','; s += (unsigned)b->last_ms;
    s += ','; s += (unsigned)(b->beacon_int * 1024UL / 1000UL);
    s += '\n';
  }
}
// Build both session files, shrinking the bss row count until each fits
// SESSION_FILE_MAX_BYTES (with rows <= 64, events <= 32, ssids <= 32 and a
// fixed 13-channel block the cap is a safety net, not the norm).
static bool sess_write_pair(uint8_t id){
  static SessSnap sn;                       // ~4.8 KB static, same pattern as handle_packets
  uint32_t now;
  sess_snapshot(sn, now);
  uint32_t dur_s = (now >= g_sess_start_ms) ? ((now - g_sess_start_ms) / 1000) : 0;
  uint32_t gt = g_total;                    // 32-bit reads are atomic; wrap-safe delta
  uint32_t frames = (gt >= g_sess_total0) ? (gt - g_sess_total0) : gt;
  int rows = sn.nb;
  String js, cs;
  for (;;){
    js = String(); cs = String();
    sess_build_json(js, id, dur_s, frames, now, sn, rows);
    sess_build_csv(cs, id, dur_s, frames, now, sn, rows);
    if ((int)js.length() <= SESSION_FILE_MAX_BYTES &&
        (int)cs.length() <= SESSION_FILE_MAX_BYTES) break;
    if (rows == 0) break;                   // meta only; write anyway
    rows--;
  }
  char jp[16], cp[16];
  sess_paths(id, jp, cp);
  return sess_write_file(jp, js) && sess_write_file(cp, cs);
}
// Shared entry points (serial console AND HTTP funnel here). One active
// session at a time; starting while active prints 'already recording'.
static bool session_start(void){
  if (g_sess_active){
    Serial.println("[session] already recording");
    return false;
  }
  g_sess_open_id = (uint8_t)(g_sess_last_closed + 1);   // id reserved for this session
  g_sess_start_ms = millis();
  g_sess_total0 = g_total;
  g_sess_last_flush_ms = millis();
  g_sess_active = true;
  Serial.println("[session] recording started");
  return true;
}
// Returns the closed id (>=1), -1 when nothing was recording (no-op message),
// or 0 when the LittleFS persist failed (session stays open for retry).
static int session_stop(void){
  if (!g_sess_active){
    Serial.println("[session] not recording");
    return -1;
  }
  uint8_t id = g_sess_open_id;
  if (!sess_write_pair(id)){
    Serial.println("[session] stop: LittleFS write FAILED (still recording; retry stop)");
    return 0;
  }
  g_sess_active = false;
  g_sess_last_closed = id;
  char ibuf[8];
  snprintf(ibuf, sizeof(ibuf), "%u", (unsigned)id);
  if (!sess_write_file(SESSION_IDX_FILE, String(ibuf)))
    Serial.println("[session] warn: /sess.idx write failed (counter may reset on reboot)");
  // Rotation: on write of sN delete s(N-3) (keep newest SESSION_KEEP closed).
  char jp[16], cp[16];
  sess_paths((uint8_t)(id - SESSION_KEEP), jp, cp);
  LittleFS.remove(jp);
  LittleFS.remove(cp);
  Serial.printf("[session] stopped: id=%u -> %s + %s\n", (unsigned)id, jp, cp);
  return (int)id;
}
// 60 s debounced rewrite of the OPEN session snapshot to the reserved id's
// files (crash-safe-ish; called from loop() only). Silent on success, same
// as the S4 events flush.
static void session_flush_open(void){
  if (!sess_write_pair(g_sess_open_id))
    Serial.println("[session] flush: LittleFS write failed (retry next period)");
}
// Shared list builder (console + HTTP): newest SESSION_KEEP closed sessions.
// id/bytes from the files; closed_uptime_ms recovered from the JSON meta
// (meta is written first, so the leading 512 bytes always contain it).
static void session_list(String& out){
  out = "{\"sessions\":[";
  uint8_t hi = g_sess_last_closed;
  uint8_t lo = (hi >= SESSION_KEEP) ? (uint8_t)(hi - SESSION_KEEP + 1) : (uint8_t)1;
  bool firsts = true;
  for (uint8_t id = lo; id <= hi; id++){
    char jp[16], cp[16];
    sess_paths(id, jp, cp);
    (void)cp;
    if (!LittleFS.exists(jp)) continue;
    File f = LittleFS.open(jp, "r");
    if (!f) continue;
    size_t bytes = f.size();
    char head[513];
    int n = (int)f.read((uint8_t*)head, 512);
    f.close();
    if (n < 0) n = 0;
    head[n] = '\0';
    uint32_t start_ms = 0, dur_s = 0;
    const char* p = strstr(head, "\"start_uptime_ms\":");
    if (p) start_ms = strtoul(p + 18, nullptr, 10);
    p = strstr(head, "\"dur_s\":");
    if (p) dur_s = strtoul(p + 8, nullptr, 10);
    if (!firsts) out += ",";
    firsts = false;
    out += "{\"id\":"; out += (int)id;
    out += ",\"closed_uptime_ms\":"; out += (unsigned)(start_ms + dur_s * 1000UL);
    out += ",\"bytes\":"; out += (unsigned)bytes;
    out += "}";
  }
  out += "]}";
}
static void session_print_state_console(void){
  if (g_sess_active){
    uint32_t dur = (millis() >= g_sess_start_ms) ? ((millis() - g_sess_start_ms) / 1000) : 0;
    uint32_t gt = g_total;
    uint32_t frames = (gt >= g_sess_total0) ? (gt - g_sess_total0) : gt;
    Serial.printf("[session] REC id=%u elapsed=%lus frames=%lu\n",
                  (unsigned)g_sess_open_id, (unsigned long)dur, (unsigned long)frames);
  } else {
    Serial.printf("[session] IDLE (last closed id=%u)\n", (unsigned)g_sess_last_closed);
  }
}

// ----------------------------- serial console ----------------------------
static void start_sweep_console(uint8_t dwell){
  int r = sweep_start(dwell);
  if (r == 0)
    Serial.printf("[console] sweep: started (dwell %u s, home ch %u)\n", (unsigned)dwell, (unsigned)g_home_ch);
  else if (r == 1)
    Serial.printf("[console] sweep: already in progress (ch %u)\n",
                  (unsigned)(g_sw_state == SW_PRIME ? g_home_ch : g_sw_ch));
  else
    Serial.println("[console] sweep: start failed (channel hop error)");
}
static void print_diagnostics();  // fwd decl (defined later, ~L1496)
// forward declarations (defined below, used by process_command)
static bool presets_write_file(void);
static void preset_apply(uint8_t idx);
static void preset_cmd_console(const String& arg);
static void led_tick(void);

static void process_command(const String& raw){
  String line = raw;
  line.trim();
  if (!line.length()) return;
  int sp = line.indexOf(' ');
  String cmd = (sp < 0) ? line : line.substring(0, sp);
  String arg = (sp < 0) ? String() : line.substring(sp + 1);
  arg.trim();
  String cmd_l = cmd; cmd_l.toLowerCase();
  if (cmd_l == "sweep"){
    String arg_l = arg; arg_l.toLowerCase();
    if (arg_l == "stop"){
      int r = sweep_stop();
      if (r == 0)      Serial.println("[console] sweep: stopped, returning to home");
      else if (r == 2) Serial.println("[console] sweep: pending start canceled");
      else             Serial.println("[console] sweep: nothing running");
    } else if (arg.length() == 0){
      start_sweep_console(4);
    } else {
      int d = arg.toInt();
      if (d < 2 || d > 10)
        Serial.printf("[console] sweep: dwell must be 2-10 s (got %d)\n", d);
      else
        start_sweep_console((uint8_t)d);
    }
  } else if (cmd_l == "home"){
    int r = cmd_home();
    if (r == 0)  Serial.printf("[console] home: now on ch %u\n", (unsigned)g_channel);
    else if (r == 1) Serial.printf("[console] home: sweep aborted, now on ch %u\n", (unsigned)g_channel);
    else Serial.println("[console] home: channel hop failed");
  } else if (cmd_l == "ch"){
    int n = arg.toInt();
    if (n < 1 || n > 13){
      Serial.println("[console] ch: channel must be 1-13");
    } else {
      g_home_ch = (uint8_t)n;
      nvs_save_home(g_home_ch);
      Serial.printf("[console] home channel set to %d (persisted)\n", n);
    }
  } else if (cmd_l == "diag"){
    print_diagnostics();
  } else if (cmd_l == "events"){
    String arg_l = arg; arg_l.toLowerCase();
    if (arg_l == "clear"){
      events_clear();
      Serial.println("[console] events: ring cleared, /events.json truncated");
    } else if (arg_l.length() == 0){
      events_print_console();
    } else {
      Serial.println("[console] events: usage: events | events clear");
    }
  } else if (cmd_l == "session"){
    String arg_l = arg; arg_l.toLowerCase();
    if (arg_l == "start"){
      session_start();                      // echoes '[session] recording started' / 'already recording'
    } else if (arg_l == "stop"){
      session_stop();                       // persists + closes; no-op message when idle
    } else if (arg_l == "list"){
      String s; session_list(s);
      Serial.printf("[session] %s\n", s.c_str());
    } else if (arg_l.length() == 0){
      session_print_state_console();
    } else {
      Serial.println("[console] session: usage: session | session start | session stop | session list");
    }
  } else if (cmd_l == "clients"){
    clients_print_console();
  } else if (cmd_l == "beacons"){
    beacons_print_console();
  } else if (cmd_l == "oui"){
    oui_print_console();
  } else if (cmd_l == "preset"){
    preset_cmd_console(arg);
  } else if (cmd_l == "led"){
    String arg_l = arg; arg_l.toLowerCase();
    if (arg_l == "on"){ g_led_enabled = true; presets_write_file(); Serial.println("[led] on"); }
    else if (arg_l == "off"){ g_led_enabled = false; presets_write_file(); Serial.println("[led] off"); }
    else Serial.println("[led] usage: led on | led off");
  } else {
    Serial.printf("[console] unknown command: \"%s\" - try: sweep [2-10] | sweep stop | home | ch <1-13> | diag | events | events clear | session [start|stop|list] | clients | beacons | oui | preset [list|N|set N M|name N <txt>] | led on|off\n",
                  cmd.c_str());
  }
}
static void serial_console(){
  static String line;
  while (Serial.available()){
    int c = Serial.read();
    if (c < 0) continue;
    if (c == '\n'){
      if (line.length()) process_command(line);
      line = String();
    } else if (c == '\r'){
      // CRLF: '\r' is a line-ending half, skipped; '\n' commits.
    } else if (c == 0x7F){
      if (line.length()) line.remove(line.length() - 1);   // DEL backspace
    } else {
      if (line.length() < 63) line += (char)c;
    }
  }
}

// ----------------------------- S9: status LED + presets + /api/device -----

// LED output (only called from led_tick(), which is called from loop()).
static void led_write(bool on){
  digitalWrite(g_led_pin, on ? HIGH : LOW);
  g_led_state = on;
}

// Demanded mode given current device state. Sweep > session > burst > idle.
static uint8_t led_demand_mode(void){
  if (g_sw_state != SW_IDLE) return LED_MODE_SWEEP;
  if (g_sess_active)         return LED_MODE_REC;
  if (g_led_last_pps > PPS_BURST_EDGE) return LED_MODE_BURST;
  return LED_MODE_IDLE;
}

// loop()-driven millis() LED state machine. No GPIO outside here/led_write.
// Modes:
//   IDLE    - capture on, idle: double-blink every 4 s
//   SWEEP   - 1 short tick whenever the sweep channel steps
//   BURST   - pps>100 rising edge: one flash, then >=2 s cooldown
//   REC     - session recording: triple pulse every 30 s
static void led_tick(void){
  if (!g_led_enabled){ led_write(false); return; }
  uint32_t now = millis();
  uint8_t mode = led_demand_mode();

  if (mode != g_led_mode){
    g_led_mode = mode;
    g_led_phase_start = now;
    g_led_pending_off = 0;
    g_led_next_off_ms = 0;
    led_write(false);
  }

  // Execute a pending off (single-tick modes SWEEP/BURST).
  if (g_led_pending_off && now >= g_led_next_off_ms){
    led_write(false);
    g_led_pending_off = 0;
    g_led_next_off_ms = 0;
  }

  switch (g_led_mode){
    case LED_MODE_IDLE: {
      const uint32_t period = IDLE_BLINK_PERIOD_MS;
      uint32_t t = (now - g_led_phase_start) % period;
      if (t < LED_BLINK_MS)                    led_write(true);
      else if (t < LED_BLINK_MS + 80)          led_write(false);
      else if (t < 2 * LED_BLINK_MS + 80)      led_write(true);
      else                                     led_write(false);
      break;
    }
    case LED_MODE_SWEEP: {
      if (g_sw_ch != 0 && g_sw_ch != g_led_last_sw_ch){
        g_led_last_sw_ch = g_sw_ch;
        led_write(true);
        g_led_pending_off = 1;
        g_led_next_off_ms = now + LED_BLINK_MS;
      }
      break;
    }
    case LED_MODE_BURST: {
      if (g_led_burst_armed){
        g_led_burst_armed = 0;
        led_write(true);
        g_led_pending_off = 1;
        g_led_next_off_ms = now + LED_BLINK_MS;
      }
      break;
    }
    case LED_MODE_REC: {
      const uint32_t period = REC_PERIOD_MS;
      uint32_t t = (now - g_led_phase_start) % period;
      if (t < LED_BLINK_MS)                         led_write(true);
      else if (t < LED_BLINK_MS + 80)               led_write(false);
      else if (t < 2 * LED_BLINK_MS + 80)           led_write(true);
      else if (t < 2 * LED_BLINK_MS + 160)          led_write(false);
      else if (t < 3 * LED_BLINK_MS + 160)          led_write(true);
      else                                          led_write(false);
      break;
    }
  }
}

// ---- preset default name "P <n> ch <ch>" --------------------------------
static void preset_default_name(uint8_t idx, char out[PRESET_NAME_LEN]){
  snprintf(out, PRESET_NAME_LEN, "P %u ch %u", (unsigned)(idx + 1),
           (unsigned)g_preset[idx].ch);
}

// ---- presets persistence (atomic tmp+rename, reusing session pattern) ----
static bool presets_write_file(void){
  char tmp[24];
  snprintf(tmp, sizeof(tmp), "%s.tmp", PRESET_FILE);
  String s;
  s.reserve(220);
  s += "{\"led\":"; s += (g_led_enabled ? "true" : "false");
  s += ",\"active\":"; s += (g_preset_active == 0xff ? -1 : (int)g_preset_active);
  s += ",\"p\":[";
  for (uint8_t i = 0; i < PRESET_N; i++){
    if (i) s += ",";
    s += "{\"n\":\"";
    s += g_preset[i].name;
    s += "\",\"c\":";
    s += (int)g_preset[i].ch;
    s += ",\"u\":"; s += (g_preset[i].used ? "true" : "false"); s += "}";
  }
  s += "]}";
  File f = LittleFS.open(tmp, "w");
  if (!f) return false;
  size_t w = f.print(s);
  f.close();
  if (w != s.length()){ LittleFS.remove(tmp); return false; }
  if (!LittleFS.rename(tmp, PRESET_FILE)){ LittleFS.remove(tmp); return false; }
  return true;
}

static void presets_load(void){
  if (!LittleFS.exists(PRESET_FILE)){
    // factory defaults: P1 ch6, P2 ch1, P3 ch11; led on; no active preset
    for (uint8_t i = 0; i < PRESET_N; i++){
      g_preset[i].used = 1;
      g_preset[i].ch = (uint8_t)(i == 0 ? 6 : (i == 1 ? 1 : 11));
      preset_default_name(i, g_preset[i].name);
    }
    g_led_enabled = true;
    g_preset_active = 0xff;
    return;
  }
  File f = LittleFS.open(PRESET_FILE, "r");
  if (!f) return;
  int len = (int)f.size();
  if (len <= 0 || len > 1024){ f.close(); return; }
  static char buf[1024 + 1];
  if ((int)f.read((uint8_t*)buf, (size_t)len) != len){ f.close(); return; }
  buf[len] = '\0';
  f.close();
  // Minimal tolerant parse: {"led":bool,"active":N,"p":[{"n":str,"c":N,"u":bool}...]}
  const char* p = buf;
  p = buf;
  // led
  if (const char* k = strstr(p, "\"led\":")){
    k += 6; while (*k==' '||*k=='\t') k++;
    g_led_enabled = (*k == 't');
  }
  // active
  if (const char* k = strstr(p, "\"active\":")){
    k += 9; while (*k==' '||*k=='\t') k++;
    long v = atol(k);
    g_preset_active = (v >= 0 && v < PRESET_N) ? (uint8_t)v : 0xff;
  }
  // presets array
  for (uint8_t i = 0; i < PRESET_N; i++){
    g_preset[i].used = 0;
    g_preset[i].ch = (uint8_t)(i == 0 ? 6 : (i == 1 ? 1 : 11));
    preset_default_name(i, g_preset[i].name);
  }
  // name of each slot: find "n":"..." occurrences in order
  uint8_t slot = 0;
  const char* q = buf;
  while (slot < PRESET_N){
    const char* k = strstr(q, "\"n\":\"");
    if (!k) break;
    k += 5;
    const char* end = strchr(k, '"');
    if (!end) break;
    size_t nlen = (size_t)(end - k);
    if (nlen >= PRESET_NAME_LEN) nlen = PRESET_NAME_LEN - 1;
    memcpy(g_preset[slot].name, k, nlen);
    g_preset[slot].name[nlen] = '\0';
    q = end + 1;
    slot++;
  }
  // channel of each slot: find "c":N occurrences in order
  slot = 0; q = buf;
  while (slot < PRESET_N){
    const char* k = strstr(q, "\"c\":");
    if (!k) break;
    k += 4; while (*k==' '||*k=='\t') k++;
    long v = atol(k);
    if (v >= 1 && v <= 13) g_preset[slot].ch = (uint8_t)v;
    g_preset[slot].used = 1;
    q = k;
    slot++;
  }
  if (!presets_write_file()) Serial.println("[presets] boot: save-normalize failed");
}


static void preset_apply(uint8_t idx){
  if (idx >= PRESET_N || !g_preset[idx].used) return;
  uint8_t ch = g_preset[idx].ch;
  g_channel = ch;
  g_home_ch = ch;
  nvs_save_home(g_home_ch);
  esp_err_t e = esp_wifi_set_channel(ch, WIFI_SECOND_CHAN_NONE);
  g_preset_active = idx;
  presets_write_file();
  Serial.printf("[preset] jumped to P%u ch %u (nvs saved, %s)\n",
                (unsigned)(idx + 1), (unsigned)ch,
                (e == ESP_OK) ? "ok" : esp_err_to_name(e));
}

// ---- preset console command: preset | preset list | preset N | preset set N M | preset name N <txt> ----
static void preset_cmd_console(const String& arg){
  String a = arg; a.trim();
  int sp = a.indexOf(' ');
  String sub = (sp < 0) ? a : a.substring(0, sp);
  String rest = (sp < 0) ? String() : a.substring(sp + 1); rest.trim();
  String sub_l = sub; sub_l.toLowerCase();
  if (sub_l == "list"){
    for (uint8_t i = 0; i < PRESET_N; i++){
      Serial.printf("[preset] P%u %s ch %u %s\n",
                    (unsigned)(i + 1),
                    g_preset[i].used ? g_preset[i].name : "-",
                    (unsigned)g_preset[i].ch,
                    (i == g_preset_active) ? "(active)" : "");
    }
    Serial.printf("[preset] led=%s active=%s\n",
                  g_led_enabled ? "on" : "off",
                  g_preset_active == 0xff ? "none" : String(g_preset_active + 1).c_str());
    return;
  }
  if (sub_l.length() == 1 && sub_l >= "1" && sub_l <= "3"){
    uint8_t idx = (uint8_t)(sub_l.toInt() - 1);
    preset_apply(idx);
    return;
  }
  if (sub_l == "set"){
    int sp2 = rest.indexOf(' ');
    String sN = (sp2 < 0) ? rest : rest.substring(0, sp2);
    String sCh = (sp2 < 0) ? String() : rest.substring(sp2 + 1); sCh.trim();
    int n = sN.toInt(), m = sCh.toInt();
    if (n < 1 || n > PRESET_N || m < 1 || m > 13){ Serial.println("[preset] usage: preset set <1-3> <1-13>"); return; }
    uint8_t idx = (uint8_t)(n - 1);
    g_preset[idx].used = 1;
    g_preset[idx].ch = (uint8_t)m;
    preset_default_name(idx, g_preset[idx].name);
    g_preset_active = idx;
    presets_write_file();
    Serial.printf("[preset] set P%u ch %u\n", (unsigned)n, (unsigned)m);
    return;
  }
  if (sub_l == "name"){
    int sp2 = rest.indexOf(' ');
    String sN = (sp2 < 0) ? rest : rest.substring(0, sp2);
    String txt = (sp2 < 0) ? String() : rest.substring(sp2 + 1); txt.trim();
    int n = sN.toInt();
    if (n < 1 || n > PRESET_N || !txt.length()){ Serial.println("[preset] usage: preset name <1-3> <text>"); return; }
    uint8_t idx = (uint8_t)(n - 1);
    g_preset[idx].used = 1;
    size_t tlen = txt.length(); if (tlen >= PRESET_NAME_LEN) tlen = PRESET_NAME_LEN - 1;
    memcpy(g_preset[idx].name, txt.c_str(), tlen); g_preset[idx].name[tlen] = 0;
    presets_write_file();
    Serial.printf("[preset] name P%u = %s\n", (unsigned)n, g_preset[idx].name);
    return;
  }
  Serial.println("[preset] usage: preset | preset list | preset <1-3> | preset set <1-3> <1-13> | preset name <1-3> <text>");
}

static const char* esp_reset_reason_to_string(void){
  int r = esp_reset_reason();
  switch (r){
    case 1:  return "PWRON";
    case 3:  return "SW";
    case 4:  return "OWD";
    case 5:  return "DEEPSLEEP";
    case 6:  return "SDIO";
    case 7:  return "TG0WDT";
    case 8:  return "TG1WDT";
    case 9:  return "RTCWDT";
    case 10: return "INTR";
    case 11: return "TGCWDT";
    case 12: return "EXT";
    case 13: return "RTCWDT_BROWN";
    case 14: return "BROWNOUT";
    default: return "UNKNOWN";
  }
}

static void handle_device(){
  esp_chip_info_t info; esp_chip_info(&info);
  uint32_t flash = ESP.getFlashChipSize();
  uint32_t sketch = ESP.getSketchSize();
  uint32_t slot = 0x200000;   // app0 slot size from partitions.csv
  uint32_t used_pct = (slot ? (sketch * 100 / slot) : 0);
  uint32_t lfstotal = LittleFS.totalBytes(), lfsused = LittleFS.usedBytes();
  uint32_t nfiles = 0;
  // count files in / (bounded scan over known filenames)
  const char* const known[] = {
    "/index.html", "/events.json", "/sess.idx", "/presets.json", "/oui.csv",
    "/s1.json", "/s1.csv", "/s2.json", "/s2.csv", "/s3.json", "/s3.csv"
  };
  for (size_t k = 0; k < sizeof(known)/sizeof(known[0]); k++)
    if (LittleFS.exists(known[k])) nfiles++;
  uint8_t clients_n = 0;
  uint8_t bss_n = 0;
  for (int i = 0; i < BSS_MAX; i++) if (g_bss[i].used) bss_n++;
  uint32_t events_n = 0;
  portENTER_CRITICAL(&g_mux);
  events_n = g_ev_fill;
  portEXIT_CRITICAL(&g_mux);

  String s;
  s.reserve(700);
  s += "{\"fw\":\""; s += FW_VERSION; s += "\"";
  s += ",\"chip_model\":\""; s += CHIP_NAME; s += "\"";
  s += ",\"chip_rev\":"; s += (int)info.revision;
  s += ",\"sdk\":\"arduino-esp32\"";
  s += ",\"idf\":\""; s += esp_get_idf_version(); s += "\"";
  s += ",\"app\":{\"label\":\""; s += FW_VERSION; s += "\",\"addr\":";
  s += (unsigned)0x10000; s += ",\"size\":"; s += (unsigned)slot;
  s += ",\"used_pct_of_slot\":"; s += (int)used_pct; s += "}";
  s += ",\"boot\":{\"heap_free\":"; s += (unsigned)ESP.getFreeHeap();
  s += ",\"heap_min\":"; s += (unsigned)ESP.getMinFreeHeap();
  s += ",\"max_alloc\":"; s += (unsigned)0;
  // max_alloc not tracked; report 0 (bounded, no dynamic alloc in handler)
  s += ",\"reset_reason\":\""; s += esp_reset_reason_to_string(); s += "\"";
  s += ",\"uptime_s\":"; s += (millis() / 1000); s += "}";
  s += ",\"fs\":{\"total\":"; s += (unsigned)lfstotal;
  s += ",\"used\":"; s += (unsigned)lfsused;
  s += ",\"files\":"; s += (unsigned)nfiles; s += "}";
  s += ",\"counters\":{\"events\":"; s += (unsigned)events_n;
  s += ",\"sessions_last_id\":"; s += (unsigned)g_sess_last_closed;
  s += ",\"clients\":"; s += (unsigned)clients_n;
  s += ",\"bss\":"; s += (unsigned)bss_n; s += "}";
  s += "}";
  server.send(200, "application/json", s);
}

static void handle_presets(){
  String s;
  s.reserve(260);
  s += "{\"led\":"; s += (g_led_enabled ? "true" : "false");
  s += ",\"active\":"; s += (g_preset_active == 0xff ? -1 : (int)g_preset_active);
  s += ",\"p\":[";
  for (uint8_t i = 0; i < PRESET_N; i++){
    if (i) s += ",";
    s += "{\"n\":\""; s += g_preset[i].name; s += ",\"c\":"; s += (int)g_preset[i].ch;


    s += ",\"u\":"; s += (g_preset[i].used ? "true" : "false"); s += "}";
  }
}

// ----------------------------- JSON handlers -----------------------------
void handle_index(){
  if (LittleFS.exists("/index.html")){
    File f = LittleFS.open("/index.html","r");
    if (f){ server.streamFile(f,"text/html"); f.close(); return; }
  }
  server.send(200,"text/html",
    "<!doctype html><meta charset=utf-8><title>ESP32-SNIFFER</title>"
    "<body style='background:#0d1117;color:#c9d1d9;font-family:monospace;padding:24px'>"
    "<h1>ESP32-C3 Sniffer</h1>"
    "<p>The dashboard file <code>/index.html</code> is missing from LittleFS.</p>"
    "<p>Flash it with: <code>pio run -t uploadfs</code></p>"
    "<p>API still available: <a href='/api/stats' style='color:#58a6ff'>/api/stats</a></p></body>");
}
void handle_stats() {
  uint32_t flash = ESP.getFlashChipSize();
  uint32_t lfsfree = (LittleFS.totalBytes() >= LittleFS.usedBytes())
                       ? (LittleFS.totalBytes() - LittleFS.usedBytes()) : 0;

  uint16_t rate;
  uint32_t total, dropped, ring_overwrites;
  uint32_t rate_window_ms;
  uint8_t channel;
  bool promisc;
  uint8_t bss_count = 0;
  uint8_t ssid_count = 0;

  portENTER_CRITICAL(&g_mux);
  rate = g_rate[(g_rate_idx + RATE_SLOTS - 1) % RATE_SLOTS];
  total = g_total;
  dropped = g_dropped;
  ring_overwrites = g_dropped;
  rate_window_ms = g_rate_window_ms;
  channel = g_channel;
  promisc = g_promisc;
  for (int i = 0; i < BSS_MAX; i++) {
    if (g_bss[i].used) bss_count++;
  }
  ssid_count = g_ssid_used;
  portEXIT_CRITICAL(&g_mux);

  String s;
  s.reserve(320);
  s += "{\"fw\":\""; s += FW_VERSION;
  s += "\",\"chip\":\""; s += CHIP_NAME;
  s += "\",\"cpu_mhz\":"; s += (int)ESP.getCpuFreqMHz();
  s += ",\"flash_bytes\":"; s += (unsigned)flash;
  s += ",\"lfs_free\":"; s += (unsigned)lfsfree;
  s += ",\"heap\":"; s += (unsigned)ESP.getFreeHeap();
  s += ",\"uptime_s\":"; s += (millis() / 1000);
  s += ",\"channel\":"; s += (int)channel;
  s += ",\"ap_ssid\":\""; s += AP_SSID; s += "\"";
  s += ",\"ap_mac\":\""; s += g_ap_mac_str; s += "\"";
  s += ",\"ap_ip\":\""; s += g_ap_ip; s += "\"";
  s += ",\"total\":"; s += (unsigned)total;
  s += ",\"dropped\":"; s += (unsigned)dropped;
  s += ",\"ring_overwrites\":"; s += (unsigned)ring_overwrites;
  s += ",\"rate_pps\":"; s += (int)rate;
  s += ",\"rate_window_ms\":"; s += (unsigned)rate_window_ms;
  s += ",\"bss_count\":"; s += (int)bss_count;
  s += ",\"ssid_count\":"; s += (int)ssid_count;
  s += ",\"promisc\":"; s += (promisc ? "true" : "false");
  s += "}";
  server.send(200, "application/json", s);
}
void handle_packets() {
  int n = 80;
  if (server.hasArg("n")) n = server.arg("n").toInt();
  if (n < 1) n = 1;
  if (n > 80) n = 80;

  static RingEntry snap_ring[80];
  static SSIDEntry snap_ssid[SSID_MAX];

  uint32_t head, total;
  portENTER_CRITICAL(&g_mux);
  head = g_ring_head;
  total = g_ring_total;
  uint32_t avail = total < RING_SIZE ? total : RING_SIZE;
  if (n > (int)avail) n = (int)avail;
  for (int i = 0; i < n; i++) {
    uint32_t idx = (head + RING_SIZE - 1 - i) % RING_SIZE;
    snap_ring[i] = g_ring[idx];
  }
  for (int i = 0; i < SSID_MAX; i++) {
    snap_ssid[i] = g_ssid[i];
  }
  portEXIT_CRITICAL(&g_mux);

  String s;
  s.reserve((size_t)n * 150 + 32);
  s += "{\"packets\":[";
  for (int i = 0; i < n; i++) {
    RingEntry e = snap_ring[i];
    if (i) s += ",";
    s += "{\"ts\":"; s += (unsigned)e.ts;
    s += ",\"ch\":"; s += (int)e.ch;
    s += ",\"rssi\":"; s += (int)e.rssi;
    s += ",\"t\":"; s += (int)e.type;
    s += ",\"s\":"; s += (int)e.subtype;
    s += ",\"rate\":"; s += (unsigned)e.rate;
    s += ",\"phy\":"; s += (int)e.phy;
    s += ",\"src\":\""; appendMac(s, e.src); s += "\"";
    s += ",\"bssid\":\""; appendMac(s, e.bssid); s += "\"";
    s += ",\"ssid\":";
    if (e.ssid_idx < 255 && e.ssid_idx < SSID_MAX && snap_ssid[e.ssid_idx].used) {
      int len = snap_ssid[e.ssid_idx].len > SSID_MAXLEN ? SSID_MAXLEN : snap_ssid[e.ssid_idx].len;
      s += "\""; appendSsid(s, snap_ssid[e.ssid_idx].data, (uint8_t)len); s += "\"";
    } else {
      s += "null";
    }
    s += "}";
  }
  s += "]}";
  server.send(200, "application/json", s);
}
void handle_ssids() {
  // S7: snap_bss/snap_ssid are file-scope snapshot scratch shared by the
  // loop-task handlers only (/api/ssids, /api/beacons, console 'beacons') -
  // WebServer + serial run single-threaded in loop(), never concurrently.
  int idx[BSS_MAX];
  int n = 0;
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < BSS_MAX; i++) {
    if (g_bss[i].used) {
      snap_bss[i] = g_bss[i];
      idx[n++] = i;
    }
  }
  for (int i = 0; i < SSID_MAX; i++) {
    snap_ssid[i] = g_ssid[i];
  }
  portEXIT_CRITICAL(&g_mux);

  for (int a = 1; a < n; a++) {
    int key = idx[a];
    int b = a - 1;
    while (b >= 0 && snap_bss[idx[b]].rssi < snap_bss[key].rssi) {
      idx[b + 1] = idx[b];
      b--;
    }
    idx[b + 1] = key;
  }

  String s;
  s.reserve((size_t)n * 150 + 32);
  s += "{\"bss\":[";
  for (int a = 0; a < n; a++) {
    BSS* b = &snap_bss[idx[a]];
    if (a) s += ",";
    s += "{\"bssid\":\""; appendMac(s, b->mac); s += "\",\"ssid\":";
    if (b->ssid_idx < 255 && b->ssid_idx < SSID_MAX && snap_ssid[b->ssid_idx].used) {
      int len = snap_ssid[b->ssid_idx].len > SSID_MAXLEN ? SSID_MAXLEN : snap_ssid[b->ssid_idx].len;
      s += "\""; appendSsid(s, snap_ssid[b->ssid_idx].data, (uint8_t)len); s += "\"";
    } else {
      s += "null";
    }
    s += ",\"sec\":\""; s += sec_name[b->sec <= SEC_UNKNOWN ? b->sec : SEC_UNKNOWN]; s += "\"";
    s += ",\"rssi\":";
    if (b->rsum_n > 0) {
      s += (int)b->rssi; s += ",\"rmin\":"; s += (int)b->rmin; s += ",\"rmax\":"; s += (int)b->rmax;
    } else {
      s += "null,\"rmin\":null,\"rmax\":null";
    }
    s += ",\"rsum\":"; s += (long long)b->rsum;
    s += ",\"rsum_n\":"; s += (unsigned)b->rsum_n;
    s += ",\"count\":"; s += (unsigned)b->frames;
    s += ",\"first\":"; s += (unsigned)b->first_ms;
    s += ",\"last\":"; s += (unsigned)b->last_ms;
    s += ",\"interval_ms\":"; s += (double)b->beacon_int * 1.024;
    s += "}";
  }
  s += "]}";
  server.send(200, "application/json", s);
}
void handle_rssi() {
  String bstr = server.hasArg("bssid") ? server.arg("bssid") : String("");
  uint8_t mac[6] = {0};
  bool ok = parse_mac(bstr, mac);

  if (!ok) {
    String s;
    s.reserve(64);
    s += "{\"bssid\":\"\",\"vals\":[]}";
    server.send(400, "application/json", s);
    return;
  }

  static int8_t snap_hist[RSSI_HIST];
  uint8_t snap_head = 0;
  uint8_t snap_count = 0;
  uint8_t snap_mac[6];
  memcpy(snap_mac, mac, 6);
  bool found = false;

  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < BSS_MAX; i++) {
    if (g_bss[i].used) {
      bool match = true;
      for (int j = 0; j < 6; j++) {
        if (g_bss[i].mac[j] != mac[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        found = true;
        memcpy(snap_mac, g_bss[i].mac, 6);
        memcpy(snap_hist, g_bss[i].hist, sizeof(snap_hist));
        snap_head = g_bss[i].hist_head;
        snap_count = g_bss[i].hist_count;
        break;
      }
    }
  }
  portEXIT_CRITICAL(&g_mux);

  String s;
  s.reserve(400);
  s += "{\"bssid\":\"";
  appendMac(s, snap_mac);
  s += "\",\"vals\":[";
  if (found) {
    uint8_t start = (snap_head + RSSI_HIST - snap_count) % RSSI_HIST;
    for (int i = 0; i < snap_count; i++) {
      if (i) s += ",";
      s += (int)snap_hist[(start + i) % RSSI_HIST];
    }
  }
  s += "]}";
  server.send(200, "application/json", s);
}
void handle_rate(){
  uint16_t local[RATE_SLOTS]; uint32_t idx;
  portENTER_CRITICAL(&g_mux); memcpy(local,g_rate,sizeof(local)); idx=g_rate_idx; portEXIT_CRITICAL(&g_mux);
  const int W=120;                       // 2 minutes of 1 s buckets
  uint32_t newest = (idx + RATE_SLOTS - 1) % RATE_SLOTS;
  int32_t  start = (int32_t)newest - (W-1);
  String s; s.reserve(W*4+16);
  s += "{\"vals\":[";
  for (int i=0;i<W;i++){
    int32_t k = (start + i) % RATE_SLOTS; if (k<0) k+=RATE_SLOTS;
    if (i) s += ",";
    s += (unsigned)local[k];
  }
  s += "]}";
  server.send(200,"application/json",s);
}
void handle_frames(){
  uint32_t tc[4]; uint32_t sc[4][16];
  portENTER_CRITICAL(&g_mux); memcpy(tc,g_type_cnt,sizeof(tc)); memcpy(sc,g_sub_cnt,sizeof(sc)); portEXIT_CRITICAL(&g_mux);
  String s; s.reserve(512);
  s += "{\"types\":[";
  for (int i=0;i<4;i++){ if (i) s += ","; s += (unsigned)tc[i]; }
  s += "],\"sub\":[";
  for (int i=0;i<4;i++){
    s += "[";
    for (int j=0;j<16;j++){ if (j) s += ","; s += (unsigned)sc[i][j]; }
    s += "]";
    if (i<3) s += ",";
  }
  s += "]}";
  server.send(200,"application/json",s);
}

// ---- events API (S4; additive; existing endpoints unchanged) ----
void handle_events(){
  static EvEntry snap[EVENT_RING_SIZE];
  uint8_t fill = 0;
  uint32_t head = 0;
  portENTER_CRITICAL(&g_mux);
  fill = g_ev_fill;
  head = g_ev_head;
  for (int i = 0; i < (int)fill; i++){
    uint32_t idx = (head + EVENT_RING_SIZE - 1 - i) % EVENT_RING_SIZE; // newest first
    snap[i] = g_ev_ring[idx];
  }
  portEXIT_CRITICAL(&g_mux);
  String s;
  s.reserve((size_t)fill * 110 + 64);
  s += "{\"count\":"; s += (int)fill;
  s += ",\"events\":[";
  for (int i = 0; i < (int)fill; i++){
    const EvEntry* e = &snap[i];
    if (i) s += ",";
    s += "{\"ts\":"; s += (unsigned)e->ts_s;
    s += ",\"type\":"; s += "\""; s += ev_type_name(e->type); s += "\"";
    s += ",\"ch\":"; s += (int)(e->ch ? e->ch : 0);
    s += ",\"detail\":"; s += "\"";
    appendSsid(s, (const uint8_t*)e->detail, (uint8_t)strlen(e->detail));
    s += "\"}";
  }
  s += "]}";
  server.send(200, "application/json", s);
}

// ---- clients API (S6; additive; existing endpoints unchanged) ----
// GET /api/clients -> {"count":N,"clients":[{mac,vendor,oui_known,ap,rssi,
// rmin,rmax,avg,frames,last_s,first_s}...]} newest-active first, cap 48.
// Vendor is resolved per row from the (immutable) overlay + PROGMEM table;
// avg = rsum/rsum_n over data-frame RSSI samples (null-guarded).
void handle_clients(){
  static CliEntry snap[MAX_CLIENTS];
  int n = 0;
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < MAX_CLIENTS; i++) if (g_cli[i].used) snap[n++] = g_cli[i];
  portEXIT_CRITICAL(&g_mux);
  for (int a = 1; a < n; a++){                    // insertion sort: last_ms desc
    CliEntry key = snap[a];
    int b = a - 1;
    while (b >= 0 && snap[b].last_ms < key.last_ms){ snap[b + 1] = snap[b]; b--; }
    snap[b + 1] = key;
  }
  String s;
  s.reserve((size_t)n * 170 + 48);
  s += "{\"count\":"; s += n;
  s += ",\"clients\":[";
  for (int i = 0; i < n; i++){
    const CliEntry* c = &snap[i];
    if (i) s += ",";
    char vn[OUI_NAME_MAX + 17] = {0};                // per-row, zero-init (C5-2 fix)
    bool known = oui_name(vn, sizeof(vn), c->mac);   // display truth, mirrors oui_known
    s += "{\"mac\":\""; appendMac(s, c->mac); s += "\"";
    s += ",\"vendor\":\"";
    appendSsid(s, (const uint8_t*)(known ? vn : "UNKNOWN"), (uint8_t)strlen(known ? vn : "UNKNOWN"));   // same escaper as SSIDs
    s += "\"";
    s += ",\"oui_known\":"; s += (c->oui_known ? "true" : "false");
    s += ",\"ap\":\""; appendMac(s, c->ap); s += "\"";
    s += ",\"rssi\":"; s += (int)c->rssi_last;
    if (c->rsum_n > 0){
      s += ",\"rmin\":"; s += (int)c->rmin;
      s += ",\"rmax\":"; s += (int)c->rmax;
      s += ",\"avg\":"; s += (int)(c->rsum / (int64_t)c->rsum_n);
    } else {
      s += ",\"rmin\":null,\"rmax\":null,\"avg\":null";
    }
    s += ",\"frames\":"; s += (unsigned)c->frames;
    s += ",\"last_s\":"; s += (unsigned)(c->last_ms / 1000);
    s += ",\"first_s\":"; s += (unsigned)(c->first_ms / 1000);
    s += "}";
  }
  s += "]}";
  server.send(200, "application/json", s);
}

// ---- beacon-quality API (S7; additive; existing endpoints unchanged) ----
// GET /api/beacons -> {"count":N,"beacons":[{bssid,ssid,ch,interval_ms,
// beacons,missed,gap_max_ms,tsf_jumps,health:"ok|degraded|poor"}...]}
// Rows: BSS entries with >=1 beacon received; worst health first, ties by
// frames desc; serialized rows capped at BEACON_ROWS_CAP, count is the
// pre-cap total. Health is computed here (query time), never stored.
void handle_beacons(){
  uint8_t hlt[BSS_MAX], idx[BSS_MAX];
  int n = 0;
  portENTER_CRITICAL(&g_mux);
  for (int i = 0; i < BSS_MAX; i++) if (g_bss[i].used && g_bss[i].bc_count){
    snap_bss[n] = g_bss[i]; idx[n] = (uint8_t)n; n++;
  }
  for (int i = 0; i < SSID_MAX; i++) snap_ssid[i] = g_ssid[i];
  portEXIT_CRITICAL(&g_mux);
  for (int i = 0; i < n; i++)
    hlt[i] = bc_health_of(snap_bss[i].bc_count, snap_bss[i].bc_missed, snap_bss[i].bc_tsf_jumps);
  for (int a = 1; a < n; a++){
    uint8_t k = idx[a]; int b = a - 1;
    while (b >= 0 && (hlt[idx[b]] < hlt[k] ||
           (hlt[idx[b]] == hlt[k] && snap_bss[idx[b]].frames < snap_bss[k].frames))){
      idx[b + 1] = idx[b]; b--;
    }
    idx[b + 1] = k;
  }
  int rows = (n > BEACON_ROWS_CAP) ? BEACON_ROWS_CAP : n;
  String s;
  s.reserve((size_t)rows * 150 + 48);
  s += "{\"count\":"; s += n;
  s += ",\"beacons\":[";
  for (int a = 0; a < rows; a++){
    const BSS* e = &snap_bss[idx[a]];
    if (a) s += ",";
    s += "{\"bssid\":\""; appendMac(s, e->mac); s += "\",\"ssid\":";
    if (e->ssid_idx < 255 && e->ssid_idx < SSID_MAX && snap_ssid[e->ssid_idx].used) {
      int len = snap_ssid[e->ssid_idx].len > SSID_MAXLEN ? SSID_MAXLEN : snap_ssid[e->ssid_idx].len;
      s += "\""; appendSsid(s, snap_ssid[e->ssid_idx].data, (uint8_t)len); s += "\"";
    } else {
      s += "null";
    }
    s += ",\"ch\":"; s += (int)e->ch;
    s += ",\"interval_ms\":"; s += (unsigned)((uint32_t)e->beacon_int * 1024UL / 1000UL);
    s += ",\"beacons\":"; s += (unsigned)e->bc_count;
    s += ",\"missed\":"; s += (unsigned)e->bc_missed;
    s += ",\"gap_max_ms\":"; s += (unsigned)e->bc_gap_max_ms;
    s += ",\"tsf_jumps\":"; s += (unsigned)e->bc_tsf_jumps;
    s += ",\"health\":\"";
    s += (hlt[idx[a]] == 2 ? "poor" : (hlt[idx[a]] == 1 ? "degraded" : "ok"));
    s += "\"}";
  }
  s += "]}";
  server.send(200, "application/json", s);
}

// ---- sweep API (additive; existing endpoints unchanged) ----
static bool sweep_is_done(uint8_t st){
  return (st == SW_DONE) || (st == SW_HOME && g_sw_home_action == HA_DONE);
}
static bool sweep_is_sweeping(uint8_t st){
  return (st == SW_PRIME || st == SW_SETTLE || st == SW_DWELL);
}
static uint8_t sweep_active_ch(uint8_t st){
  switch (st){
    case SW_PRIME:  return g_home_ch;
    case SW_SETTLE:
    case SW_DWELL:  return g_sw_ch;
    case SW_HOME:
    case SW_DONE:   return g_home_ch;
    default:        return 0;
  }
}
static void build_sweep_json(String& s){
  static SweepCh snap[13];
  static SSIDEntry snap_ssid[SSID_MAX];
  static uint8_t snap_new_mac[SWEEP_LIST_CAP][6];
  static uint8_t snap_new_ssid[SWEEP_LIST_CAP];
  static uint8_t snap_new_ch[SWEEP_LIST_CAP];
  static uint8_t snap_moved_mac[SWEEP_LIST_CAP][6];
  static uint8_t snap_moved_from[SWEEP_LIST_CAP];
  static uint8_t snap_moved_to[SWEEP_LIST_CAP];

  uint8_t st, ch_now, active, dwell_s, quietest, new_n, moved_n;
  uint32_t start_ms, done_ms, phase_ms;
  portENTER_CRITICAL(&g_mux);
  st = g_sw_state;
  ch_now = g_sw_ch;
  active = sweep_active_ch(st);
  dwell_s = g_sw_dwell_s;
  quietest = g_quietest;
  start_ms = g_sw_start_ms;
  done_ms = g_sw_done_ms;
  phase_ms = g_sw_phase_ms;
  memcpy(snap, g_sweep_ch, sizeof(snap));
  new_n = g_new_n; moved_n = g_moved_n;
  memcpy(snap_new_mac, g_new_mac, sizeof(snap_new_mac));
  memcpy(snap_new_ssid, g_new_ssid, sizeof(snap_new_ssid));
  memcpy(snap_new_ch, g_new_ch, sizeof(snap_new_ch));
  memcpy(snap_moved_mac, g_moved_mac, sizeof(snap_moved_mac));
  memcpy(snap_moved_from, g_moved_from, sizeof(snap_moved_from));
  memcpy(snap_moved_to, g_moved_to, sizeof(snap_moved_to));
  for (int i = 0; i < SSID_MAX; i++) snap_ssid[i] = g_ssid[i];
  portEXIT_CRITICAL(&g_mux);

  uint32_t now = millis();
  uint32_t duration;
  if (sweep_is_done(st))      duration = done_ms;
  else if (sweep_is_sweeping(st)) duration = (now >= start_ms) ? (now - start_ms) : 0;
  else                          duration = 0;

  s += "{\"state\":\"";
  if (sweep_is_sweeping(st)) s += "sweeping";
  else if (sweep_is_done(st)) s += "done";
  else s += "idle";
  s += "\",\"home_channel\":"; s += (int)g_home_ch;
  s += ",\"dwell_s\":"; s += (int)dwell_s;
  s += ",\"active_channel\":"; s += (int)active;
  s += ",\"started_ms\":"; s += (unsigned)((st == SW_IDLE) ? 0 : start_ms);
  s += ",\"duration_ms\":"; s += (unsigned)duration;
  s += ",\"quietest\":"; s += (int)quietest;
  s += ",\"channels\":{";
  for (int ch = 1; ch <= 13; ch++){
    ChMetrics m;
    uint32_t elapsed;
    bool live = (st == SW_DWELL && ch_now == (uint8_t)ch);
    elapsed = live ? ((now >= phase_ms) ? (now - phase_ms) : 0)
                   : ((uint32_t)dwell_s * 1000);
    sweep_channel_metrics(&snap[ch-1], elapsed, &m);
    if (ch > 1) s += ",";
    s += "\""; s += ch; s += "\":{\"frames\":"; s += (unsigned)m.frames;
    s += ",\"rate\":"; s += (unsigned)m.rate;
    s += ",\"bssids\":"; s += (unsigned)m.bssids;
    s += ",\"ssids\":"; s += (unsigned)m.ssids;
    s += ",\"sec_open\":"; s += (unsigned)m.sec_open;
    s += ",\"sec_wpa2\":"; s += (unsigned)m.sec_wpa2;
    s += ",\"sec_wpa3\":"; s += (unsigned)m.sec_wpa3;
    s += ",\"sec_other\":"; s += (unsigned)m.sec_other;
    s += ",\"rssi_max\":";
    if (m.rmax != -127) s += (int)m.rmax; else s += "null";
    s += ",\"rssi_avg\":";
    if (m.rmax != -127) s += (int)m.ravg; else s += "null";
    s += ",\"ctrl_frames\":"; s += (unsigned)m.ctrl;
    s += ",\"activity_pct\":"; s += (unsigned)m.act;
    s += "}";
  }
  s += "},\"new\":[";
  for (int i = 0; i < (int)new_n; i++){
    if (i) s += ",";
    s += "{\"bssid\":\""; appendMac(s, snap_new_mac[i]); s += "\",\"ssid\":";
    uint8_t si = snap_new_ssid[i];
    if (si < 255 && si < SSID_MAX && snap_ssid[si].used){
      int len = snap_ssid[si].len > SSID_MAXLEN ? SSID_MAXLEN : snap_ssid[si].len;
      s += "\""; appendSsid(s, snap_ssid[si].data, (uint8_t)len); s += "\"";
    } else s += "null";
    s += ",\"ch\":"; s += (int)snap_new_ch[i];
    s += "}";
  }
  s += "],\"moved\":[";
  for (int i = 0; i < (int)moved_n; i++){
    if (i) s += ",";
    s += "{\"bssid\":\""; appendMac(s, snap_moved_mac[i]); s += "\"";
    s += ",\"from\":"; s += (int)snap_moved_from[i];
    s += ",\"to\":"; s += (int)snap_moved_to[i];
    s += "}";
  }
  s += "]}";
}
void handle_sweep(){
  String s;
  s.reserve(3000);
  build_sweep_json(s);
  server.send(200, "application/json", s);
}
void handle_sweep_start(){
  uint8_t dwell = 4;
  if (server.hasArg("dwell")){
    int d = server.arg("dwell").toInt();
    if (d < 2 || d > 10){
      server.send(400, "application/json", "{\"error\":\"dwell out of range (2-10)\"}");
      return;
    }
    dwell = (uint8_t)d;
  }
  int r = sweep_start(dwell);
  if (r == 1){
    server.send(409, "application/json", "{\"error\":\"sweep already in progress\"}");
    return;
  }
  if (r == 2){
    server.send(500, "application/json", "{\"error\":\"channel hop failed\"}");
    return;
  }
  String s;
  s.reserve(3000);
  build_sweep_json(s);
  server.send(200, "application/json", s);
}
void handle_sweep_stop(){
  sweep_stop(); // idempotent: 409-free stop of a non-running sweep
  String s;
  s.reserve(3000);
  build_sweep_json(s);
  server.send(200, "application/json", s);
}
void handle_404(){
  server.send(404,"application/json","{\"error\":404,\"message\":\"not found\"}");
}

// ---- session API (S5; additive; existing endpoints unchanged) ----
void handle_session(){
  bool active = g_sess_active;
  uint32_t start_ms = g_sess_start_ms;
  uint32_t t0 = g_sess_total0;
  uint32_t gt = g_total;
  uint32_t frames = (gt >= t0) ? (gt - t0) : gt;
  uint32_t dur_s = active ? ((millis() - start_ms) / 1000) : 0;
  String s; s.reserve(96);
  s += "{\"active\":"; s += (active ? "true" : "false");
  s += ",\"start_ms\":"; s += (unsigned)start_ms;
  s += ",\"dur_s\":"; s += (unsigned)dur_s;
  s += ",\"frames\":"; s += (unsigned)frames;
  s += "}";
  server.send(200, "application/json", s);
}
void handle_session_start(){
  if (!session_start()){                    // serial echo '[session] already recording'
    server.send(409, "application/json", "{\"ok\":false,\"error\":\"already recording\"}");
    return;
  }
  String s; s.reserve(96);
  s += "{\"ok\":true,\"start_ms\":"; s += (unsigned)g_sess_start_ms;
  s += ",\"frames\":0}";
  server.send(200, "application/json", s);
}
void handle_session_stop(){
  int id = session_stop();
  if (id < 0){                              // serial echo '[session] not recording'
    server.send(409, "application/json", "{\"ok\":false,\"error\":\"not recording\"}");
    return;
  }
  if (id == 0){
    server.send(500, "application/json", "{\"ok\":false,\"error\":\"LittleFS write failed\"}");
    return;
  }
  char jp[16], cp[16];
  sess_paths((uint8_t)id, jp, cp);
  String s; s.reserve(160);
  s += "{\"ok\":true,\"id\":"; s += id;
  s += ",\"csv\":\""; s += cp;
  s += "\",\"json\":\""; s += jp; s += "\"}";
  server.send(200, "application/json", s);
}
void handle_session_list(){
  String s;
  session_list(s);
  server.send(200, "application/json", s);
}
void handle_session_export(){
  String fmt = server.hasArg("fmt") ? server.arg("fmt") : String("json");
  fmt.toLowerCase();
  if (fmt != "csv" && fmt != "json"){
    server.send(400, "application/json", "{\"error\":\"fmt must be csv|json\"}");
    return;
  }
  int id = server.hasArg("id") ? server.arg("id").toInt() : (int)g_sess_last_closed;
  if (id < 1 || id > 255){
    server.send(404, "application/json", "{\"error\":\"no such session\"}");
    return;
  }
  char path[16];
  snprintf(path, sizeof(path), "/s%u.%s", (unsigned)id, (fmt == "csv") ? "csv" : "json");
  if (!LittleFS.exists(path)){
    server.send(404, "application/json", "{\"error\":\"session file not found\"}");
    return;
  }
  File f = LittleFS.open(path, "r");
  if (!f){
    server.send(500, "application/json", "{\"error\":\"file open failed\"}");
    return;
  }
  // Streamed from LittleFS with bounded heap: streamFile() sends the headers
  // (incl. our extra Content-Disposition) and then WiFiClient::write(File&)
  // pumps the file in 256-byte chunks - the same proven path handle_index
  // uses for /index.html.
  String disp = "attachment; filename=\"s" + String(id) + "." + fmt + "\"";
  server.sendHeader("Content-Disposition", disp);
  server.sendHeader("Cache-Control", "no-store");
  server.streamFile(f, (fmt == "csv") ? "text/csv" : "application/json");
  f.close();
}

// ----------------------------- BOOT button -------------------------------
static void reset_stats(){
  portENTER_CRITICAL(&g_mux);
  memset(g_ring,0,sizeof(g_ring));
  g_ring_head=0; g_ring_total=0;
  g_total=0; g_dropped=0;
  memset(g_type_cnt,0,sizeof(g_type_cnt));
  memset(g_sub_cnt,0,sizeof(g_sub_cnt));
  memset(g_bss,0,sizeof(g_bss));
  memset(g_ssid,0,sizeof(g_ssid));
  g_ssid_used=0;
  memset(g_cli,0,sizeof(g_cli));          // S6: client table is capture statistics too
  g_cli_n=0;
  memset(g_bc_rl,0,sizeof(g_bc_rl));      // S7: beacon event rate-limit table
  memset(g_rate,0,sizeof(g_rate));
  g_rate_idx=0; g_rate_in_progress=0; g_rate_bucket_start=millis(); g_rate_window_ms=0;
  portEXIT_CRITICAL(&g_mux);
  Serial.println("[sniffer] statistics reset (capture continues)");
}
static void print_diagnostics(){
  uint32_t lfsfree = (LittleFS.totalBytes() >= LittleFS.usedBytes())
                       ? (LittleFS.totalBytes()-LittleFS.usedBytes()) : 0;
  uint16_t rate;
  portENTER_CRITICAL(&g_mux); rate=g_rate[(g_rate_idx + RATE_SLOTS - 1) % RATE_SLOTS]; portEXIT_CRITICAL(&g_mux);
  Serial.printf("[diag] up=%lums total=%lu drops=%lu rate=%dpps bss=%d ssids=%d heap=%lu lfs_free=%lu ch=%d events=%u ssid baseline=%u clients=%u\n",
    (unsigned long)millis(), (unsigned long)g_total, (unsigned long)g_dropped, (int)rate,
    bss_count(), (int)g_ssid_used, (unsigned long)ESP.getFreeHeap(),
    (unsigned long)lfsfree, (int)g_channel, (unsigned)g_ev_fill, (unsigned)g_ev_baseline_cnt,
    (unsigned)g_cli_n);
}
static bool     btn_was = false;
static uint32_t btn_press_ms = 0;
static bool     btn_long_done = false;
static void button_check(){
  bool pressed = (digitalRead(BTN_PIN) == LOW);   // INPUT_PULLUP -> LOW = pressed
  uint32_t now = millis();
  if (pressed && !btn_was){ btn_press_ms=now; btn_long_done=false; }
  if (pressed && !btn_long_done && (now - btn_press_ms) >= 4000){ reset_stats(); btn_long_done=true; }
  if (!pressed && btn_was){
    uint32_t dur = now - btn_press_ms;
    if (!btn_long_done && dur >= 80) print_diagnostics();
  }
  btn_was = pressed;
}

// ----------------------------- banner / setup / loop ---------------------
static void banner(){
  uint32_t flash = ESP.getFlashChipSize();
  uint32_t lfsfree = (LittleFS.totalBytes() >= LittleFS.usedBytes())
                       ? (LittleFS.totalBytes()-LittleFS.usedBytes()) : 0;
  Serial.println();
  Serial.println("================ ESP32-C3 SNIFFER ================");
  Serial.printf("fw=%s chip=%s cpu=%dMHz\n", FW_VERSION, CHIP_NAME, (int)ESP.getCpuFreqMHz());
  Serial.printf("flash=%u bytes (%.1f MB)%s\n", (unsigned)flash, (float)flash/1048576.0f,
                 (flash==4194304)?"":"   [WARN: expected 4 MB flash]");
  Serial.printf("lfs_free=%u B heap=%u B\n", (unsigned)lfsfree, (unsigned)ESP.getFreeHeap());
  if (!LittleFS.exists("/index.html"))
    Serial.println("warn: /index.html missing in LittleFS - run 'pio run -t uploadfs'");
  Serial.printf("AP ssid=%s channel=%d ip=%s mac=%s\n", AP_SSID, (int)g_channel,
                 g_ap_ip.c_str(), g_ap_mac_str);
  Serial.printf("home channel=%u (NVS-persisted)\n", (unsigned)g_home_ch);
  Serial.printf("events ready (loaded=%u)\n", (unsigned)g_ev_loaded_boot);
  Serial.printf("sessions: last closed id=%u (/sess.idx) - newest %u kept\n",
                 (unsigned)g_sess_last_closed, (unsigned)SESSION_KEEP);
  Serial.println("console commands: sweep [2-10] | sweep stop | home | ch <1-13> | diag | events | events clear | session [start|stop|list] | clients | beacons | oui");
  Serial.printf("oui: table=%lu overlay=%u sorted=%s (counters via 'oui')\n",
                 (unsigned long)OUI_TABLE_N, (unsigned)g_oui_ov_n,
                 g_oui_sorted_bad ? "FAIL" : "ok");
}
void setup(){
  Serial.begin(MONITOR_BAUD);
  delay(200);

  pinMode(BTN_PIN, INPUT_PULLUP);
  pinMode(LED_PIN, OUTPUT);
  digitalWrite(LED_PIN, LOW);

  nvs_load_home();

  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, nullptr, g_home_ch, false, 4);
  delay(50);
  g_ap_ip = WiFi.softAPIP().toString();
  String apmacstr = WiFi.softAPmacAddress();   // returns "AA:BB:CC:DD:EE:FF" (String)
  parse_mac(apmacstr, g_ap_mac);
  hexmac(g_ap_mac, g_ap_mac_str);
  g_channel = g_home_ch;

  if (!LittleFS.begin(false, "/littlefs", 10, "lfs")) {
    Serial.println("[sniffer] LittleFS mount failed; not formatted; API/fallback available");
  }

  g_ev_loaded_boot = events_load();   // S4: load persisted events (missing/corrupt -> empty)

  g_sess_last_closed = sess_read_idx();  // S5: session id counter (LittleFS /sess.idx)

  g_oui_sorted_bad = oui_table_check();  // S6: generated-table contract (sorted keys)
  if (!g_oui_sorted_bad) Serial.printf("oui table ok (N=%lu)\n", (unsigned long)OUI_TABLE_N);
  else Serial.printf("oui table SORT FAULT at #%lu\n", (unsigned long)g_oui_sorted_bad);
  oui_overlay_load();                    // S6: optional /oui.csv override (loop-side, boot only)
  presets_load();                        // S9: load /presets.json into static preset struct (factory defaults if absent)

  server.on("/", HTTP_GET, handle_index);
  server.on("/api/stats", HTTP_GET, handle_stats);
  server.on("/api/packets", HTTP_GET, handle_packets);
  server.on("/api/ssids", HTTP_GET, handle_ssids);
  server.on("/api/rssi", HTTP_GET, handle_rssi);
  server.on("/api/rate", HTTP_GET, handle_rate);
  server.on("/api/frames", HTTP_GET, handle_frames);
  server.on("/api/events", HTTP_GET, handle_events);
  server.on("/api/clients", HTTP_GET, handle_clients);
  server.on("/api/beacons", HTTP_GET, handle_beacons);
  server.on("/api/sweep", HTTP_GET, handle_sweep);
  server.on("/api/sweep/start", HTTP_GET, handle_sweep_start);
  server.on("/api/sweep/stop", HTTP_GET, handle_sweep_stop);
  server.on("/api/session", HTTP_GET, handle_session);
  server.on("/api/session/start", HTTP_GET, handle_session_start);
  server.on("/api/session/stop", HTTP_GET, handle_session_stop);
  server.on("/api/session/list", HTTP_GET, handle_session_list);
  server.on("/api/session/export", HTTP_GET, handle_session_export);
  server.on("/api/device", HTTP_GET, handle_device);      // S9: device panel
  server.on("/api/presets", HTTP_GET, handle_presets);    // S9: channel presets
  server.onNotFound(handle_404);
  server.begin();

  wifi_promiscuous_filter_t pfilter;
  pfilter.filter_mask = WIFI_PROMIS_FILTER_MASK_ALL;
  esp_err_t e1 = esp_wifi_set_promiscuous_filter(&pfilter);
  esp_err_t e2 = esp_wifi_set_promiscuous_rx_cb(promiscuous_cb);
  esp_err_t e3 = esp_wifi_set_promiscuous(true);
  g_promisc = (e1==ESP_OK && e2==ESP_OK && e3==ESP_OK);

  g_rate_bucket_start = millis();

  banner();
  Serial.printf("capture=promiscuous channel=%d filter=ALL enabled=%s (e1=%d e2=%d e3=%d)\n",
                 (int)g_channel, g_promisc?"yes":"no", (int)e1, (int)e2, (int)e3);
}
void loop(){
  server.handleClient();
  led_tick();                                     // S9: GPIO8 status LED, loop-driven only
  button_check();
  serial_console();
  sweep_tick();
  uint32_t now = millis();
  uint32_t elapsed = now - g_rate_bucket_start;
  if (elapsed >= 1000){
    portENTER_CRITICAL(&g_mux);
    uint64_t pps = (uint64_t)g_rate_in_progress * 1000ULL / elapsed;
    if (pps > 65535) pps = 65535;
    g_rate[g_rate_idx] = (uint16_t)pps;
    g_rate_window_ms = elapsed;
    // S4: snapshot the trailing baseline (the EVENT_SPIKE_BASE_S buckets
    // before the one just committed) for the RATE_SPIKE check.
    static uint16_t ev_base[EVENT_SPIKE_BASE_S];
    uint32_t ev_bn = 0;
    for (int i = 0; i < EVENT_SPIKE_BASE_S && i + 1 < (int)g_rate_idx; i++){
      ev_base[ev_bn++] = g_rate[g_rate_idx - 1 - i];
    }
    g_rate_idx = (g_rate_idx + 1) % RATE_SLOTS;
    g_rate_in_progress = 0;
    g_rate_bucket_start = now;
    portEXIT_CRITICAL(&g_mux);
    ev_rate_check((uint16_t)pps, ev_base, ev_bn);
    // S9: rate_burst LED edge (pps > 100 rising edge -> one flash, >=2 s cooldown)
    bool high = (uint16_t)pps > PPS_BURST_EDGE;
    if (high && !g_led_pps_high) g_led_burst_armed = 1;
    g_led_pps_high = high;
    g_led_last_pps = (uint16_t)pps;
  }
  // S4: debounced write-through of the event ring to LittleFS.
  if (g_ev_pending && (millis() - g_ev_last_flush_ms) >= EVENT_FLUSH_DEBOUNCE_MS){
    portENTER_CRITICAL(&g_mux); g_ev_pending = 0; portEXIT_CRITICAL(&g_mux);
    events_flush();
    g_ev_last_flush_ms = millis();
  }
  // S5: debounced crash-safe rewrite of the OPEN session snapshot (loop-side
  // LittleFS writes only; same gate pattern as the events flush above).
  if (g_sess_active && (millis() - g_sess_last_flush_ms) >= SESSION_FLUSH_DEBOUNCE_MS){
    g_sess_last_flush_ms = millis();
    session_flush_open();
  }
  delay(2);
}
