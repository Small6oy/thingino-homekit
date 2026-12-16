// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests: hksv3_proto.c (tiers, TLV8 values, commands, provisioning) and fmp4.c (H.264 unchanged, hvc1, prft).
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmp4.h"
#include "hksv3_proto.h"
#include "tlvb.h"

static int failures, checks;

#define CHECK(c)                                                                     \
    do {                                                                             \
        checks++;                                                                    \
        if (!(c)) {                                                                  \
            failures++;                                                              \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);             \
        }                                                                            \
    } while (0)

static void hex(const char* what, const uint8_t* b, size_t n) {
    fprintf(stderr, "  %s (%zu):", what, n);
    for (size_t i = 0; i < n; i++)
        fprintf(stderr, " %02x", b[i]);
    fprintf(stderr, "\n");
}

static void CHECK_BYTES(int line, const uint8_t* got, size_t gn, const uint8_t* want, size_t wn) {
    checks++;
    if (gn != wn || memcmp(got, want, wn)) {
        failures++;
        fprintf(stderr, "FAIL line %d: bytes differ\n", line);
        hex("got ", got, gn);
        hex("want", want, wn);
    }
}
#define BYTES(g, gn, ...)                                                            \
    do {                                                                             \
        const uint8_t w_[] = { __VA_ARGS__ };                                        \
        CHECK_BYTES(__LINE__, g, gn, w_, sizeof w_);                                 \
    } while (0)

// --- tiers -----------------------------------------------------------------------------------------------------------

static void test_bitrates(void) {
    uint32_t a, p;
    hksv3_bitrates(2160, &a, &p);
    CHECK(a == 4500 && p == 5000);
    hksv3_bitrates(1440, &a, &p);
    CHECK(a == 2800 && p == 3000);
    hksv3_bitrates(1080, &a, &p);
    CHECK(a == 1700 && p == 1800);
    hksv3_bitrates(1079, &a, &p);
    CHECK(a == 768 && p == 800);
    hksv3_bitrates(720, &a, &p);
    CHECK(a == 768 && p == 800);
    hksv3_bitrates(360, &a, &p);
    CHECK(a == 180 && p == 190);
}

static void test_tiers(void) {
    hksv3_tier_t t[HKSV3_MAX_TIERS];
    hksv3_ring_t m = { .present = true, .width = 2560, .height = 1440, .fps = 20, .kbps = 2000 };
    hksv3_ring_t s = { .present = true, .width = 640, .height = 360, .fps = 20, .kbps = 500 };
    hksv3_ring_t a = { .present = true, .width = 1280, .height = 720, .fps = 20 };
    size_t n = hksv3_tiers(&m, &s, &a, t);
    CHECK(n == 3);
    CHECK(t[0].id == 1 && t[0].quality == 2 && t[0].width == 2560 && t[0].height == 1440 && t[0].fps == 20);
    CHECK(t[0].avgKbps == 2800 && t[0].peakKbps == 3000 && !strcmp(t[0].ring, "main")); // 2000 < guide: guide
    CHECK(t[1].id == 3 && t[1].quality == 3 && t[1].height == 720 && t[1].avgKbps == 768 && !strcmp(t[1].ring, "aux"));
    CHECK(t[2].id == 2 && t[2].quality == 4 && t[2].height == 360 && t[2].avgKbps == 500 && t[2].peakKbps == 550);
    CHECK(hksv3_tier_find(t, n, 2) == &t[2] && hksv3_tier_find(t, n, 7) == NULL);

    // No rings: one 1080p tier; a sub as large as main is left out; aux the size of sub is left out.
    n = hksv3_tiers(NULL, NULL, NULL, t);
    CHECK(n == 1 && t[0].width == 1920 && t[0].height == 1080 && t[0].fps == 25 && t[0].avgKbps == 1700);
    hksv3_ring_t big = { .present = true, .width = 1920, .height = 1080, .fps = 60 };
    hksv3_ring_t m1080 = { .present = true, .width = 1920, .height = 1080, .fps = 25 };
    n = hksv3_tiers(&m1080, &big, NULL, t);
    CHECK(n == 1);
    hksv3_ring_t a360 = { .present = true, .width = 640, .height = 360 };
    n = hksv3_tiers(&m1080, &s, &a360, t);
    CHECK(n == 2 && t[1].id == 2);
    hksv3_ring_t m4k = { .present = true, .width = 3840, .height = 2160, .fps = 60, .kbps = 8000 };
    n = hksv3_tiers(&m4k, NULL, NULL, t);
    CHECK(n == 1 && t[0].fps == 30 && t[0].avgKbps == 8000 && t[0].peakKbps == 8800);
}

static void test_tier_tlvs(void) {
    hksv3_tier_t t[HKSV3_MAX_TIERS];
    hksv3_ring_t m = { .present = true, .width = 1920, .height = 1080, .fps = 25 };
    hksv3_ring_t s = { .present = true, .width = 640, .height = 360, .fps = 25 };
    size_t n = hksv3_tiers(&m, &s, NULL, t);
    uint8_t b[512];
    size_t l = hksv3_video_tiers_tlv(t, n, b, sizeof b);
    BYTES(b, l, 0x01, 0x01, 0x02, 0x02, 0x01, 0x63,
          0x03, 0x1A, 0x01, 0x04, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x02, 0x03, 0x04, 0xA4, 0x06, 0x00, 0x00,
          0x04, 0x02, 0x80, 0x07, 0x05, 0x02, 0x38, 0x04, 0x06, 0x01, 0x19,
          0x00, 0x00,
          0x03, 0x1A, 0x01, 0x04, 0x02, 0x00, 0x00, 0x00, 0x02, 0x01, 0x04, 0x03, 0x04, 0xB4, 0x00, 0x00, 0x00,
          0x04, 0x02, 0x80, 0x02, 0x05, 0x02, 0x68, 0x01, 0x06, 0x01, 0x19);
    l = hksv3_audio_tiers_tlv(b, sizeof b);
    BYTES(b, l, 0x01, 0x01, 0x03, 0x02, 0x01, 0x6E,
          0x03, 0x18, 0x01, 0x04, 0x01, 0x00, 0x00, 0x00, 0x02, 0x04, 0xC0, 0x5D, 0x00, 0x00, 0x03, 0x01, 0x04,
          0x04, 0x01, 0x02, 0x05, 0x01, 0x14, 0x06, 0x01, 0x01);
    CHECK(hksv3_video_tiers_tlv(t, n, b, 10) == 0); // too small: 0

    // Capabilities: {1 version 1, 2 {1 sensor {1 dims, 2 uuid, 3 type, 4 intent, 5 tier, 0 sep, 5 tier}}}
    l = hksv3_capabilities_tlv("AA:BB:CC:DD:EE:FF", 1920, 1080, t, n, b, sizeof b);
    CHECK(l > 0);
    uint8_t v = 0, sensors[400], cfg[400], dims[16], u[16], ent[64];
    size_t sl, cl, dl, ul, el;
    CHECK(tlv_get_u8(b, l, 1, &v) && v == 1);
    CHECK(tlv_get(b, l, 2, sensors, sizeof sensors, &sl));
    CHECK(tlv_get(sensors, sl, 1, cfg, sizeof cfg, &cl));
    uint16_t w = 0, hh = 0;
    CHECK(tlv_get(cfg, cl, 1, dims, sizeof dims, &dl) && tlv_get_u16(dims, dl, 1, &w) && tlv_get_u16(dims, dl, 2, &hh));
    CHECK(w == 1920 && hh == 1080);
    uint8_t want[16];
    hksv3_uuid("AA:BB:CC:DD:EE:FF", "sensor", want);
    CHECK(tlv_get(cfg, cl, 2, u, sizeof u, &ul) && ul == 16 && !memcmp(u, want, 16));
    CHECK((want[6] & 0xF0) == 0x40 && (want[8] & 0xC0) == 0x80);
    uint8_t ty = 0, in = 0;
    CHECK(tlv_get_u8(cfg, cl, 3, &ty) && ty == 1 && tlv_get_u8(cfg, cl, 4, &in) && in == 1);
    // two tier entries, separated
    size_t pos = 0, nl;
    uint8_t type, val[400];
    int tiers = 0, seps = 0;
    while (tlv_next(cfg, cl, &pos, &type, val, sizeof val, &nl)) {
        if (type == 5) {
            tiers++;
            uint32_t avg = 0, peak = 0;
            CHECK(tlv_get_u32(val, nl, 6, &avg) && tlv_get_u32(val, nl, 7, &peak));
            CHECK(avg == t[tiers - 1].avgKbps && peak == t[tiers - 1].peakKbps);
        }
        if (type == 0)
            seps++;
    }
    CHECK(tiers == 2 && seps == 1);
    (void) ent;
    (void) el;
    // the same seed always gives the same UUIDs; another seed others
    uint8_t again[16], other[16];
    hksv3_uuid("AA:BB:CC:DD:EE:FF", "sensor", again);
    hksv3_uuid("AA:BB:CC:DD:EE:00", "sensor", other);
    CHECK(!memcmp(again, want, 16) && memcmp(other, want, 16));
}

// --- commands --------------------------------------------------------------------------------------------------------

static void test_commands(void) {
    // Buffer Upload Command Start with a 2-byte session id and an 8-byte NTP start
    const uint8_t up[] = { 0x01, 0x02, 0x34, 0x12, 0x02, 0x01, 0x01, 0x03, 0x08, 1, 2, 3, 4, 5, 6, 7, 8 };
    hksv3_upload_t u;
    CHECK(hksv3_parse_upload(up, sizeof up, &u));
    CHECK(u.session == 0x1234 && u.command == 1 && u.hasStart && u.start == 0x0807060504030201ull && !u.hasStop &&
          !u.hasAction);
    const uint8_t stop[] = { 0x01, 0x01, 0x07, 0x02, 0x01, 0x03, 0x04, 0x04, 0xFF, 0, 0, 0, 0x05, 0x01, 0x02 };
    CHECK(hksv3_parse_upload(stop, sizeof stop, &u));
    CHECK(u.session == 7 && u.command == 3 && u.hasStop && u.stop == 0xFF && u.hasAction && u.action == 2);
    const uint8_t bad[] = { 0x02, 0x01, 0x01 }; // no session
    CHECK(!hksv3_parse_upload(bad, sizeof bad, &u));

    uint64_t start, dur;
    bool rec;
    const uint8_t act[] = { 0x01, 0x08, 1, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x02, 0xA0, 0x0F, 0x03, 0x01, 0x01 };
    CHECK(hksv3_parse_activity(act, sizeof act, &start, &dur, &rec) && start == 1 && dur == 4000 && rec);
    const uint8_t act2[] = { 0x01, 0x01, 9, 0x02, 0x01, 1, 0x03, 0x01, 0x02 };
    CHECK(hksv3_parse_activity(act2, sizeof act2, &start, &dur, &rec) && !rec);

    uint8_t ctl[64];
    tlvb_t b;
    tlvb_init(&b, ctl, sizeof ctl);
    uint8_t sid[16];
    for (int i = 0; i < 16; i++)
        sid[i] = (uint8_t) i;
    tlvb_put(&b, 1, sid, 16);
    tlvb_u8(&b, 2, 2);
    tlvb_u32(&b, 3, 2);
    tlvb_u32(&b, 4, 0xDEADBEEF);
    tlvb_u8(&b, 5, 1);
    hksv3_control_t c;
    CHECK(hksv3_parse_control(ctl, b.len, &c));
    CHECK(!memcmp(c.sid, sid, 16) && c.command == 2 && c.hasVideoTier && c.videoTier == 2 &&
          c.videoSsrc == 0xDEADBEEF && c.hasAudioTier && c.audioTier == 1 && c.audioSsrc == 0);
    CHECK(!hksv3_parse_control(ctl, 10, &c)); // cut short: no 16-byte session id

    uint8_t o[64];
    size_t l = hksv3_control_answer(sid, HKSV3_CTL_BUSY, o, sizeof o);
    BYTES(o, l, 0x01, 0x10, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x02, 0x01, 0x03);
    l = hksv3_u64_tlv(1, 0x0102030405060708ull, o, sizeof o);
    BYTES(o, l, 0x01, 0x08, 8, 7, 6, 5, 4, 3, 2, 1);
    l = hksv3_prov_status_tlv(true, o, sizeof o);
    BYTES(o, l, 0x01, 0x01, 0x01);
    uint64_t v;
    const uint8_t nine[] = { 0x01, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    CHECK(!hksv3_get_uint(nine, sizeof nine, 1, &v)); // more than 8 bytes is no number
}

// --- provisioning ----------------------------------------------------------------------------------------------------

typedef struct {
    uint8_t* val[256];
    size_t len[256];
    int sets;
} memkv_t;

static bool mget(void* ctx, uint8_t key, uint8_t* buf, size_t cap, size_t* len) {
    memkv_t* m = ctx;
    if (!m->val[key] || m->len[key] > cap)
        return false;
    memcpy(buf, m->val[key], m->len[key]);
    *len = m->len[key];
    return true;
}
static bool mset(void* ctx, uint8_t key, const uint8_t* buf, size_t len) {
    memkv_t* m = ctx;
    free(m->val[key]);
    m->val[key] = malloc(len ? len : 1);
    memcpy(m->val[key], buf, len);
    m->len[key] = len;
    m->sets++;
    return true;
}
static void mdel(void* ctx, uint8_t key) {
    memkv_t* m = ctx;
    free(m->val[key]);
    m->val[key] = NULL;
    m->len[key] = 0;
}

static size_t cert_tlv(uint8_t* out, size_t cap, size_t certLen, size_t caLen) {
    static uint8_t blob[2000];
    memset(blob, 0x30, sizeof blob);
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_put(&b, 1, blob, certLen); // > 255: fragmented
    if (caLen)
        tlvb_put(&b, 2, blob, caLen);
    return b.len;
}

static size_t point_tlv(uint8_t* out, size_t cap, const char* url) {
    uint8_t ca[300], e[310];
    memset(ca, 0x30, sizeof ca);
    tlvb_t b, c;
    tlvb_init(&c, e, sizeof e);
    tlvb_put(&c, 1, ca, sizeof ca);
    tlvb_init(&b, out, cap);
    tlvb_put(&b, 1, url, strlen(url));
    tlvb_put(&b, 2, e, c.len);
    tlvb_sep(&b);
    tlvb_put(&b, 2, e, c.len);
    return b.len;
}

static void test_provisioning(void) {
    memkv_t m = { 0 };
    hksv3_kv_t kv = { .ctx = &m, .get = mget, .set = mset, .del = mdel };
    const uint64_t day = 24 * 3600, t0 = 1800000000;
    uint8_t buf[4096], resp[1024];
    size_t rl = 0, l;
    ingest_creds_t c;
    static uint8_t store[HKSV3_KEY_MAX + HKSV3_CERT_MAX];

    CHECK(hksv3_prov_needs_update(&kv, t0));
    CHECK(hksv3_prov_switches(&kv) == (HKSV3_SW_STREAMING | HKSV3_SW_RTP | HKSV3_SW_MOTION));
    hksv3_prov_set_switches(&kv, HKSV3_SW_RTP);
    CHECK(hksv3_prov_switches(&kv) == HKSV3_SW_RTP);
    CHECK(hksv3_prov_key_id_tlv(&kv, buf, sizeof buf) == 0);

    // A certificate before any CSR is refused (no key waits for it).
    l = cert_tlv(buf, sizeof buf, 600, 500);
    CHECK(hksv3_prov_set_cert(&kv, buf, l, t0) == -1);

    // CSR: a nonce of the wrong size is refused; a good one leaves a pending key.
    const uint8_t shortNonce[] = { 0x01, 0x02, 1, 2 };
    CHECK(hksv3_prov_csr(&kv, shortNonce, sizeof shortNonce, "AA:BB", resp, sizeof resp, &rl) == -1);
    uint8_t nreq[34] = { 0x01, 0x20 };
    for (int i = 0; i < 32; i++)
        nreq[2 + i] = (uint8_t) i;
    CHECK(hksv3_prov_csr(&kv, nreq, sizeof nreq, "AA:BB:CC:DD:EE:FF", resp, sizeof resp, &rl) == 0);
    uint8_t csr[600], sig[80];
    size_t csrLen = 0, sigLen = 0;
    CHECK(tlv_get(resp, rl, 1, csr, sizeof csr, &csrLen) && csrLen > 100 && csr[0] == 0x30);
    CHECK(tlv_get(resp, rl, 2, sig, sizeof sig, &sigLen) && sigLen == 64);
    CHECK(m.val[HKSV3_KEY_PENDING] && !m.val[HKSV3_KEY_PRIVATE]);

    CHECK(hksv3_prov_set_cert(&kv, buf, l, t0) == 0);
    CHECK(m.val[HKSV3_KEY_PRIVATE] && !m.val[HKSV3_KEY_PENDING]);
    CHECK(hksv3_prov_get(&kv, HKSV3_KEY_CERT, resp, sizeof resp) == 0); // larger than resp: refused, 0
    static uint8_t big[HKSV3_CERT_MAX];
    CHECK(hksv3_prov_get(&kv, HKSV3_KEY_CERT, big, sizeof big) == l && !memcmp(big, buf, l));
    CHECK(hksv3_prov_needs_update(&kv, t0)); // no key, no point yet

    uint8_t key[50] = { 0x01, 0x20 };
    memset(key + 2, 0xAB, 32);
    key[34] = 0x02;
    key[35] = 0x08;
    for (int i = 0; i < 8; i++)
        key[36 + i] = (uint8_t) (i + 1);
    uint64_t number = 0;
    CHECK(hksv3_prov_set_camera_key(&kv, key, 44, &number) == 0 && number == 0x0807060504030201ull);
    CHECK(hksv3_prov_set_camera_key(&kv, key, 20, &number) == -1); // key cut short
    l = hksv3_prov_key_id_tlv(&kv, resp, sizeof resp);
    BYTES(resp, l, 0x01, 0x08, 1, 2, 3, 4, 5, 6, 7, 8);

    l = point_tlv(buf, sizeof buf, "http://x.example/p/");
    CHECK(hksv3_prov_set_point(&kv, buf, l) == -1); // not https
    l = point_tlv(buf, sizeof buf, "https://x.example/p");
    CHECK(hksv3_prov_set_point(&kv, buf, l) == 0); // no trailing slash: taken, the uploader adds it
    l = point_tlv(buf, sizeof buf, "https:///p/");
    CHECK(hksv3_prov_set_point(&kv, buf, l) == -1); // no host
    {
        // Seen from a real Home hub (2026-12-16): a server CA list of several KB may come before the URL, and the
        // URL may end in a NUL.
        static uint8_t big[8192], cas[6000], one[1200];
        memset(one, 0x30, sizeof one);
        tlvb_t cb, pb;
        tlvb_init(&cb, cas, sizeof cas);
        for (int i = 0; i < 4; i++) {
            if (i)
                tlvb_sep(&cb);
            tlvb_put(&cb, 1, one, sizeof one);
        }
        tlvb_init(&pb, big, sizeof big);
        tlvb_put(&pb, 2, cas, cb.len);
        tlvb_put(&pb, 1, "https://x.example/q/\0", 21);
        CHECK(cb.len > 4800 && pb.len > cb.len);
        CHECK(hksv3_prov_set_point(&kv, big, pb.len) == 0);
        char d[256];
        hksv3_point_describe(big, pb.len, d, sizeof d);
        CHECK(strstr(d, " 2:") && strstr(d, " 1:21") && strstr(d, "host x.example") && strstr(d, "ends 0x00"));
        uint8_t u[64];
        size_t ul = 0;
        CHECK(tlv_get(big, pb.len, 1, u, sizeof u, &ul) && ul == 21 && !memcmp(u, "https://x.example/q/", 20));

        // Apple's layout (2026-12-16): a ~770-byte URL first, then each server CA as its own type-2 item.
        static char lu[800];
        memcpy(lu, "https://ingest.example/", 23);
        memset(lu + 23, 'a', 769 - 24);
        lu[768] = '/';
        lu[769] = 0;
        tlvb_init(&pb, big, sizeof big);
        tlvb_put(&pb, 1, lu, 769);
        tlvb_init(&cb, cas, sizeof cas);
        tlvb_put(&cb, 1, one, 920);
        tlvb_put(&pb, 2, cas, cb.len);
        tlvb_sep(&pb);
        tlvb_init(&cb, cas, sizeof cas);
        tlvb_put(&cb, 1, one, 580);
        tlvb_put(&pb, 2, cas, cb.len);
        CHECK(hksv3_prov_set_point(&kv, big, pb.len) == 0);
        hksv3_point_describe(big, pb.len, d, sizeof d);
        CHECK(strstr(d, " 1:769 2:") && strstr(d, "host ingest.example") && strstr(d, "ends 0x2f"));
        CHECK(hksv3_prov_credentials(&kv, &c, store, sizeof store) && strlen(c.url) == 769 && c.serverCaLen == 1500);
    }
    l = point_tlv(buf, sizeof buf, "https://x.example/p/");
    CHECK(hksv3_prov_set_point(&kv, buf, l) == 0);

    CHECK(!hksv3_prov_needs_update(&kv, t0));
    CHECK(!hksv3_prov_needs_update(&kv, t0 + 53 * day));
    CHECK(hksv3_prov_needs_update(&kv, t0 + 53 * day + 1)); // the certificate's last week
    CHECK(hksv3_prov_credentials(&kv, &c, store, sizeof store));
    CHECK(c.keyLen > 100 && c.certLen == 600 && c.caLen == 500 && c.keyNumber == 0x0807060504030201ull &&
          c.cameraKey[0] == 0xAB && !strcmp(c.url, "https://x.example/p/"));

    // 401: Needs Update until new credentials arrive.
    hksv3_prov_set_auth_failed(&kv);
    CHECK(hksv3_prov_needs_update(&kv, t0));
    CHECK(hksv3_prov_set_camera_key(&kv, key, 44, NULL) == 0);
    CHECK(!hksv3_prov_needs_update(&kv, t0));

    // A renewal re-uses the CSR flow; a certificate without a new CSR keeps the current key.
    l = cert_tlv(buf, sizeof buf, 700, 0);
    CHECK(hksv3_prov_set_cert(&kv, buf, l, t0 + 54 * day) == 0);
    CHECK(!hksv3_prov_needs_update(&kv, t0 + 54 * day));
    CHECK(hksv3_prov_credentials(&kv, &c, store, sizeof store) && c.certLen == 700 && c.caLen == 0);

    // Folder numbers climb, through clears too.
    CHECK(hksv3_prov_next_folder(&kv) == 1);
    CHECK(hksv3_prov_next_folder(&kv) == 2);

    // Empty certificate: certificate and Camera Key go; the point stays.
    CHECK(hksv3_prov_set_cert(&kv, NULL, 0, t0) == 0);
    CHECK(!m.val[HKSV3_KEY_CERT] && !m.val[HKSV3_KEY_CAMERA_KEY] && m.val[HKSV3_KEY_POINT]);
    CHECK(hksv3_prov_key_id_tlv(&kv, resp, sizeof resp) == 0);
    CHECK(hksv3_prov_needs_update(&kv, t0));
    CHECK(hksv3_prov_set_point(&kv, NULL, 0) == 0 && !m.val[HKSV3_KEY_POINT]);

    hksv3_prov_clear(&kv);
    CHECK(!m.val[HKSV3_KEY_PRIVATE] && m.val[HKSV3_KEY_SWITCHES]);
    CHECK(hksv3_prov_next_folder(&kv) == 3);
    for (int i = 0; i < 256; i++)
        free(m.val[i]);
}

// --- fmp4 ------------------------------------------------------------------------------------------------------------

// The previous fmp4.c (H.264 only), renamed old_*.
void old_fmp4_buf_free(fmp4_buf_t* o);
bool old_fmp4_init_segment(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* sps, size_t spsLen,
                           const uint8_t* pps, size_t ppsLen, const uint8_t* asc, size_t ascLen, uint32_t audioRate);
bool old_fmp4_fragment(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                       const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase);

static const uint8_t kSps264[] = { 0x67, 0x64, 0x00, 0x33, 0xAD, 0x00, 0xCE, 0x80, 0x28, 0x00, 0xB5, 0xA6, 0xE0,
                                   0x20, 0x20, 0xDE, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x00, 0x03, 0x00, 0x64,
                                   0x60, 0x40, 0x00, 0x2D, 0xC6, 0xC0, 0x00, 0x11, 0x2A, 0x8F, 0xFF, 0xF8, 0x14 };
static const uint8_t kPps264[] = { 0x68, 0xEE, 0x3C, 0xB0 };
// x265, 640x360 Main (umfula src/h264.rs test vector)
static const uint8_t kSps265[] = { 0x42, 0x01, 0x01, 0x04, 0x08, 0x00, 0x00, 0x03, 0x00, 0x9e, 0x08, 0x00, 0x00, 0x03,
                                   0x00, 0x00, 0x3f, 0x90, 0x00, 0xa0, 0x40, 0x2d, 0x2c, 0xb2, 0xb3, 0x49, 0x26, 0x57,
                                   0x80, 0xb7, 0x02, 0x02, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03,
                                   0x00, 0x14, 0x20 };
static const uint8_t kVps265[] = { 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90,
                                   0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x5d, 0x95, 0x98, 0x09 };
static const uint8_t kPps265[] = { 0x44, 0x01, 0xc1, 0x72, 0xb4, 0x62, 0x40 };

static size_t annexb(uint8_t* out, const uint8_t* const* nals, const size_t* lens, size_t n) {
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        out[o++] = 0;
        out[o++] = 0;
        out[o++] = 0;
        out[o++] = 1;
        memcpy(out + o, nals[i], lens[i]);
        o += lens[i];
    }
    return o;
}

static bool find_box(const uint8_t* b, size_t n, const char* type) {
    for (size_t i = 0; i + 4 <= n; i++)
        if (!memcmp(b + i, type, 4))
            return true;
    return false;
}

static void test_fmp4_h264_unchanged(void) {
    uint8_t aud[] = { 0x09, 0x10 }, idr[300], p1[120];
    memset(idr, 0x5A, sizeof idr);
    idr[0] = 0x65;
    memset(p1, 0x3C, sizeof p1);
    p1[0] = 0x41;
    const uint8_t* knals[] = { aud, kSps264, kPps264, idr };
    size_t klens[] = { sizeof aud, sizeof kSps264, sizeof kPps264, sizeof idr };
    const uint8_t* pnals[] = { aud, p1 };
    size_t plens[] = { sizeof aud, sizeof p1 };
    uint8_t key[600], pf[200];
    size_t kl = annexb(key, knals, klens, 4), pl = annexb(pf, pnals, plens, 2);
    const uint8_t *sps, *pps;
    size_t sl, ppl;
    CHECK(fmp4_find_params(key, kl, &sps, &sl, &pps, &ppl) && sl == sizeof kSps264 && ppl == sizeof kPps264);
    const uint8_t asc[] = { 0x14, 0x08 };
    for (int withAudio = 0; withAudio < 2; withAudio++) {
        fmp4_buf_t a = { 0 }, b = { 0 };
        CHECK(fmp4_init_segment(&a, 2560, 1440, sps, sl, pps, ppl, withAudio ? asc : NULL, withAudio ? 2 : 0, 16000));
        CHECK(old_fmp4_init_segment(&b, 2560, 1440, sps, sl, pps, ppl, withAudio ? asc : NULL, withAudio ? 2 : 0, 16000));
        CHECK_BYTES(__LINE__, a.b, a.len, b.b, b.len);
        fmp4_buf_free(&a);
        old_fmp4_buf_free(&b);
        fmp4_sample_t s[3] = { { key, kl, 3600, true }, { pf, pl, 3600, false }, { pf, pl, 3000, false } };
        uint8_t aac[2][20];
        memset(aac, 0x21, sizeof aac);
        fmp4_audio_t au[2] = { { aac[0], 20 }, { aac[1], 18 } };
        CHECK(fmp4_fragment(&a, 3, 123456, s, 3, withAudio ? au : NULL, withAudio ? 2 : 0, 777));
        CHECK(old_fmp4_fragment(&b, 3, 123456, s, 3, withAudio ? au : NULL, withAudio ? 2 : 0, 777));
        CHECK_BYTES(__LINE__, a.b, a.len, b.b, b.len);
        fmp4_buf_free(&a);
        old_fmp4_buf_free(&b);
    }
}

static void test_fmp4_hevc(void) {
    fmp4_hevc_sps_t info;
    CHECK(fmp4_hevc_parse_sps(kSps265, sizeof kSps265, &info));
    // The vector is RExt 4:4:4 8-bit (profile 4).
    CHECK(info.width == 640 && info.height == 360 && info.chromaFormat == 3 && info.lumaBits == 8 &&
          info.chromaBits == 8 && info.subLayers == 0 && info.temporalIdNesting);
    char codec[32];
    fmp4_hvc1_codec(info.ptl, codec, sizeof codec);
    CHECK(!strcmp(codec, "hvc1.4.10.L63.9E.8"));
    // umfula ingest.rs codec_names
    const uint8_t mainPtl[12] = { 0x01, 0x60, 0, 0, 0, 0x90, 0, 0, 0, 0, 0, 120 };
    const uint8_t highPtl[12] = { 0x21, 0x40, 0, 0, 0, 0xb0, 0, 0, 0, 0, 0, 153 };
    fmp4_hvc1_codec(mainPtl, codec, sizeof codec);
    CHECK(!strcmp(codec, "hvc1.1.6.L120.90"));
    fmp4_hvc1_codec(highPtl, codec, sizeof codec);
    CHECK(!strcmp(codec, "hvc1.1.2.H153.B0"));

    uint8_t aud[] = { 0x46, 0x01, 0x10 }, idr[200], trail[90];
    memset(idr, 0x77, sizeof idr);
    idr[0] = 0x26; // IDR_W_RADL (19 << 1)
    idr[1] = 0x01;
    memset(trail, 0x11, sizeof trail);
    trail[0] = 0x02; // TRAIL_R
    trail[1] = 0x01;
    const uint8_t* knals[] = { aud, kVps265, kSps265, kPps265, idr };
    size_t klens[] = { sizeof aud, sizeof kVps265, sizeof kSps265, sizeof kPps265, sizeof idr };
    uint8_t key[600];
    size_t kl = annexb(key, knals, klens, 5);
    const uint8_t *vps, *sps, *pps;
    size_t vl, sl, pl;
    CHECK(fmp4_find_params_hevc(key, kl, &vps, &vl, &sps, &sl, &pps, &pl));
    CHECK(vl == sizeof kVps265 && sl == sizeof kSps265 && pl == sizeof kPps265);
    fmp4_buf_t o = { 0 };
    CHECK(fmp4_init_segment_hevc(&o, 640, 360, vps, vl, sps, sl, pps, pl, &info, NULL, 0, 16000) && !o.failed);
    CHECK(find_box(o.b, o.len, "hvc1") && find_box(o.b, o.len, "hvcC") && !find_box(o.b, o.len, "avc1"));
    fmp4_buf_free(&o);

    // prft (32 bytes, version 1, flags 0) then the fragment; the sample holds only the IDR (VPS/SPS/PPS/AUD out).
    fmp4_prft(&o, 1, 0x1122334455667788ull, 90000);
    BYTES(o.b, o.len, 0x00, 0x00, 0x00, 0x20, 'p', 'r', 'f', 't', 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
          0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x5F, 0x90);
    fmp4_sample_t s[1] = { { key, kl, 3600, true } };
    CHECK(fmp4_fragment_hevc(&o, 1, 90000, s, 1, NULL, 0, 0) && !o.failed);
    CHECK(o.len > 32 && !memcmp(o.b + 36, "moof", 4));
    // mdat payload = one 4-byte-length NAL: the IDR
    size_t mdat = 0;
    for (size_t i = 32; i + 8 <= o.len; i++)
        if (!memcmp(o.b + i, "mdat", 4)) {
            mdat = i - 4;
            break;
        }
    CHECK(mdat && o.len - mdat == 8 + 4 + sizeof idr);
    if (mdat && o.len - mdat >= 12)
        CHECK(o.b[mdat + 8] == 0 && o.b[mdat + 9] == 0 && o.b[mdat + 10] == 0 && o.b[mdat + 11] == sizeof idr &&
              o.b[mdat + 12] == 0x26);
    fmp4_buf_free(&o);
}

int main(void) {
    test_bitrates();
    test_tiers();
    test_tier_tlvs();
    test_commands();
    test_provisioning();
    test_fmp4_h264_unchanged();
    test_fmp4_hevc();
    printf("hksv3_test: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
