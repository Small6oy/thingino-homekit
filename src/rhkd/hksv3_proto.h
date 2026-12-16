// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 (iOS/tvOS 27) values without HomeKitADK: the live-view tier table, the TLV8 values of the new
// characteristics, the hub's commands, and the provisioning state (client key, certificate, Camera Key,
// publishing point, clip folder counter, switches) over a small key-value interface. Port of umfula
// src/homekit/hksv3.rs; list encodings (0x00 delimiter between list entries) as HAP-NodeJS beta-2.4.0 writes them.
// Host-testable: tools/hksv3-test.
#ifndef RHKD_HKSV3_PROTO_H
#define RHKD_HKSV3_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "ingest.h"

#ifdef __cplusplus
extern "C" {
#endif

#define HKSV3_SPEC_VERSION "17.99" // Camera Capabilities' Version: what hubs look for
#define HKSV3_VIDEO_PT 99
#define HKSV3_AUDIO_PT 110
#define HKSV3_AUDIO_TIER 1
#define HKSV3_AUDIO_BPS 24000 // Opus, reported at 48 kHz, 20 ms, mono
#define HKSV3_MAX_TIERS 3
#define HKSV3_RENEW_AFTER_S (53u * 24 * 3600) // certificates last 60 days: ask for new credentials a week before

// Tier ids are fixed per ring, so a tier keeps its id when another ring comes or goes.
enum { HKSV3_TIER_MAIN = 1, HKSV3_TIER_SUB = 2, HKSV3_TIER_AUX = 3 };
// Video quality: 1 Highest, 2 High, 3 Medium, 4 Low.

typedef struct {
    uint32_t id;
    uint8_t quality;
    uint16_t width, height;
    uint8_t fps;
    uint32_t avgKbps, peakKbps;
    const char* ring; // raptor ring the tier is sent from
} hksv3_tier_t;

// A raptor video ring as the tier table sees it.
typedef struct {
    bool present;    // the ring exists and is H.265
    uint16_t width, height;
    uint8_t fps;     // 0: unknown (25)
    uint32_t kbps;   // its encoder's configured bitrate, 0 if unknown
} hksv3_ring_t;

// The guide's bitrates by picture height (kbit/s): 2160+ 4500/5000, 1440+ 2800/3000, 1080+ 1700/1800,
// 720+ 768/800, else 180/190.
void hksv3_bitrates(uint16_t height, uint32_t* avgKbps, uint32_t* peakKbps);

// main (High) always (1920x1080 when absent), then aux (Medium) and sub (Low) when present and smaller than main
// (aux also not the same height as sub). A ring whose encoder runs above the guide's average states its own rate
// (peak = rate + 10%): raptor's encoders pass through, nothing caps them. Returns the count (<= HKSV3_MAX_TIERS).
size_t hksv3_tiers(const hksv3_ring_t* mainRing, const hksv3_ring_t* sub, const hksv3_ring_t* aux,
                   hksv3_tier_t out[HKSV3_MAX_TIERS]);
const hksv3_tier_t* hksv3_tier_find(const hksv3_tier_t* tiers, size_t n, uint32_t id);

// A stable UUID (version 4 / variant bits set) from a seed (the accessory's device id) and a label.
void hksv3_uuid(const char* seed, const char* label, uint8_t out[16]);

// TLV8 values. Each returns the length written, 0 if @cap is too small.
size_t hksv3_video_tiers_tlv(const hksv3_tier_t* tiers, size_t n, uint8_t* out, size_t cap);   // 8043
size_t hksv3_audio_tiers_tlv(uint8_t* out, size_t cap);                                        // 8044
size_t hksv3_capabilities_tlv(const char* seed, uint16_t sensorW, uint16_t sensorH, const hksv3_tier_t* tiers,
                              size_t n, uint8_t* out, size_t cap);                             // 8011
size_t hksv3_control_answer(const uint8_t sid[16], uint8_t status, uint8_t* out, size_t cap); // 8045 response
size_t hksv3_u64_tlv(uint8_t type, uint64_t v, uint8_t* out, size_t cap);                      // Clip ID, Key ID

// A little-endian number of 1 to 8 bytes.
bool hksv3_get_uint(const uint8_t* tlv, size_t len, uint8_t type, uint64_t* v);

// Buffer Upload Command: command 1 Start, 2 StartAndStop, 3 Stop; stop action 1 Pause, 2 Finalize.
typedef struct {
    uint64_t session;
    uint8_t command;
    bool hasStart, hasStop, hasAction;
    uint64_t start, stop; // 64-bit NTP
    uint8_t action;
} hksv3_upload_t;
bool hksv3_parse_upload(const uint8_t* tlv, size_t len, hksv3_upload_t* out);

// Buffer Activity Command: start (NTP), duration (ms), activity (1 Should Record, 2 Should Not Record).
bool hksv3_parse_activity(const uint8_t* tlv, size_t len, uint64_t* start, uint64_t* durMs, bool* record);

// RTP Streaming Control: command 1 End, 2 Start. Answer status 0 Success, 1 Unknown Session Identifier,
// 2 No Such Stream, 3 Busy, 4 Error.
enum { HKSV3_CTL_END = 1, HKSV3_CTL_START = 2 };
enum { HKSV3_CTL_OK = 0, HKSV3_CTL_UNKNOWN_SESSION = 1, HKSV3_CTL_NO_STREAM = 2, HKSV3_CTL_BUSY = 3, HKSV3_CTL_ERROR = 4 };
typedef struct {
    uint8_t sid[16];
    uint8_t command;
    bool hasVideoTier, hasAudioTier;
    uint32_t videoTier, videoSsrc, audioTier, audioSsrc;
} hksv3_control_t;
bool hksv3_parse_control(const uint8_t* tlv, size_t len, hksv3_control_t* out);

// --- Provisioning ----------------------------------------------------------------------------------------------------
// Not thread safe (static scratch buffers): callers serialize every hksv3_prov_* call.

// Key-value interface (one store domain). get returns true if found (*len may exceed nothing: values larger than
// cap are refused, false).
typedef struct {
    void* ctx;
    bool (*get)(void* ctx, uint8_t key, uint8_t* buf, size_t cap, size_t* len);
    bool (*set)(void* ctx, uint8_t key, const uint8_t* buf, size_t len);
    void (*del)(void* ctx, uint8_t key);
} hksv3_kv_t;

enum {
    HKSV3_KEY_PRIVATE = 0x10,     // SEC1 DER of the key the certificate is for
    HKSV3_KEY_CERT = 0x11,        // Camera Client Certificate as written (TLV: 1 cert DER, 2 CA DER)
    HKSV3_KEY_CAMERA_KEY = 0x12,  // 32-byte Camera Key + its 64-bit number (LE)
    HKSV3_KEY_POINT = 0x13,       // Camera Recording Publishing Point as written (TLV: 1 URL, 2 server CAs)
    HKSV3_KEY_FOLDER = 0x14,      // last session_<N> number used (u64 LE); only ever climbs, never cleared
    HKSV3_KEY_PROVISIONED = 0x15, // Unix seconds the certificate arrived (u64 LE)
    HKSV3_KEY_SWITCHES = 0x16,    // Streaming Enabled (GOM), Streaming Enabled (multi-tier), Motion Enabled
    HKSV3_KEY_PENDING = 0x17,     // key of the last CSR, waiting for its certificate
    HKSV3_KEY_AUTH_FAILED = 0x18, // the service answered 401: Needs Update until new credentials arrive
};
#define HKSV3_POINT_MAX 16384

// Why the stored credentials can't be used, or NULL when they can.
const char* hksv3_prov_problem(const hksv3_kv_t* kv, uint64_t nowS);

// For the log: item types and lengths, and the URL's host (never its path).
void hksv3_point_describe(const uint8_t* val, size_t len, char* out, size_t cap);
#define HKSV3_CERT_MAX 8192
#define HKSV3_KEY_MAX 256

// Camera Client CSR write {1 nonce (32)}: a fresh P-256 key (kept as pending), the response
// {1 CSR DER, 2 raw r||s signature of the nonce}. 0 ok, -1 bad request, -2 failure.
int hksv3_prov_csr(const hksv3_kv_t* kv, const uint8_t* req, size_t reqLen, const char* subject, uint8_t* out,
                   size_t cap, size_t* outLen);
// Camera Client Certificate write. Empty: clears the certificate and the Camera Key. Otherwise needs item 1 and a
// key (pending from the CSR, or the current one); stores it, records @nowS. 0 ok, -1 refused.
int hksv3_prov_set_cert(const hksv3_kv_t* kv, const uint8_t* val, size_t len, uint64_t nowS);
// Camera Key write {1 key (32), 2 number}. 0 ok, -1 refused.
int hksv3_prov_set_camera_key(const hksv3_kv_t* kv, const uint8_t* val, size_t len, uint64_t* number);
// Publishing Point write. Empty clears it; else item 1 must be an https URL ending in '/'. 0 ok, -1 refused.
int hksv3_prov_set_point(const hksv3_kv_t* kv, const uint8_t* val, size_t len);
// Stored value (certificate, publishing point) for reads; 0 when there is none.
size_t hksv3_prov_get(const hksv3_kv_t* kv, uint8_t key, uint8_t* out, size_t cap);
// Camera Key ID {1 number (8 bytes)}, or empty without a key.
size_t hksv3_prov_key_id_tlv(const hksv3_kv_t* kv, uint8_t* out, size_t cap);
// Needs Update: something is missing, the certificate is in its last week, or uploads were refused (401).
bool hksv3_prov_needs_update(const hksv3_kv_t* kv, uint64_t nowS);
size_t hksv3_prov_status_tlv(bool needsUpdate, uint8_t* out, size_t cap); // {1 needs update (u8)}
void hksv3_prov_set_auth_failed(const hksv3_kv_t* kv);
#define HKSV3_CREDS_STORE (HKSV3_KEY_MAX + HKSV3_CERT_MAX + HKSV3_POINT_MAX)
// Everything an upload needs. @store (>= HKSV3_CREDS_STORE bytes) holds what c points into.
bool hksv3_prov_credentials(const hksv3_kv_t* kv, ingest_creds_t* c, uint8_t* store, size_t storeCap);
// The next clip folder number (stored before it is returned).
uint64_t hksv3_prov_next_folder(const hksv3_kv_t* kv);
// Switches: bit 0 Streaming Enabled (GOM), bit 1 Streaming Enabled (multi-tier), bit 2 Motion Enabled; all on
// when never written.
uint8_t hksv3_prov_switches(const hksv3_kv_t* kv);
void hksv3_prov_set_switches(const hksv3_kv_t* kv, uint8_t sw);
#define HKSV3_SW_STREAMING 1
#define HKSV3_SW_RTP 2
#define HKSV3_SW_MOTION 4
// Unpaired: the hub's credentials go (the folder counter stays: numbers must never repeat).
void hksv3_prov_clear(const hksv3_kv_t* kv);

#ifdef __cplusplus
}
#endif

#endif
