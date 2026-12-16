// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 values without HomeKitADK (port of umfula src/homekit/hksv3.rs). See hksv3_proto.h.
#include "hksv3_proto.h"

#include <stdio.h>
#include <string.h>

#include "hksv3_crypto.h"
#include "mbedtls/sha256.h"
#include "tlvb.h"

void hksv3_bitrates(uint16_t height, uint32_t* avgKbps, uint32_t* peakKbps) {
    uint32_t a, p;
    if (height >= 2160)
        a = 4500, p = 5000;
    else if (height >= 1440)
        a = 2800, p = 3000;
    else if (height >= 1080)
        a = 1700, p = 1800;
    else if (height >= 720)
        a = 768, p = 800;
    else
        a = 180, p = 190;
    *avgKbps = a;
    *peakKbps = p;
}

static hksv3_tier_t make_tier(uint32_t id, uint8_t quality, const hksv3_ring_t* r, const char* ring) {
    hksv3_tier_t t = { .id = id, .quality = quality, .ring = ring };
    t.width = r->width && r->height ? r->width : 1920;
    t.height = r->width && r->height ? r->height : 1080;
    hksv3_bitrates(t.height, &t.avgKbps, &t.peakKbps);
    if (r->kbps > t.avgKbps) { // raptor passes its own rate through: say so, so a viewer budgets for it
        t.avgKbps = r->kbps;
        t.peakKbps = r->kbps + r->kbps / 10;
    }
    t.fps = r->fps ? (r->fps > 30 ? 30 : r->fps) : 25;
    return t;
}

size_t hksv3_tiers(const hksv3_ring_t* mainRing, const hksv3_ring_t* sub, const hksv3_ring_t* aux,
                   hksv3_tier_t out[HKSV3_MAX_TIERS]) {
    static const hksv3_ring_t none = { 0 };
    const hksv3_ring_t* m = mainRing && mainRing->present ? mainRing : &none;
    size_t n = 0;
    out[n++] = make_tier(HKSV3_TIER_MAIN, 2, m, "main");
    uint16_t mh = out[0].height;
    bool haveSub = sub && sub->present && sub->height && sub->height < mh;
    if (aux && aux->present && aux->height && aux->height < mh && !(haveSub && aux->height == sub->height))
        out[n++] = make_tier(HKSV3_TIER_AUX, 3, aux, "aux");
    if (haveSub)
        out[n++] = make_tier(HKSV3_TIER_SUB, 4, sub, "sub");
    return n;
}

const hksv3_tier_t* hksv3_tier_find(const hksv3_tier_t* tiers, size_t n, uint32_t id) {
    for (size_t i = 0; i < n; i++)
        if (tiers[i].id == id)
            return &tiers[i];
    return NULL;
}

void hksv3_uuid(const char* seed, const char* label, uint8_t out[16]) {
    char s[160];
    int l = snprintf(s, sizeof s, "rhkd hksv3 %s %s", seed ? seed : "", label);
    uint8_t h[32];
    mbedtls_sha256_ret((const unsigned char*) s, (size_t)(l < 0 ? 0 : l >= (int) sizeof s ? (int) sizeof s - 1 : l), h, 0);
    memcpy(out, h, 16);
    out[6] = (uint8_t)((out[6] & 0x0F) | 0x40);
    out[8] = (uint8_t)((out[8] & 0x3F) | 0x80);
}

size_t hksv3_video_tiers_tlv(const hksv3_tier_t* tiers, size_t n, uint8_t* out, size_t cap) {
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_u8(&b, 1, 2); // H.265
    tlvb_u8(&b, 2, HKSV3_VIDEO_PT);
    for (size_t i = 0; i < n; i++) {
        uint8_t e[64];
        tlvb_t t;
        tlvb_init(&t, e, sizeof e);
        tlvb_u32(&t, 1, tiers[i].id);
        tlvb_u8(&t, 2, tiers[i].quality);
        tlvb_u32(&t, 3, tiers[i].avgKbps);
        tlvb_u16(&t, 4, tiers[i].width);
        tlvb_u16(&t, 5, tiers[i].height);
        tlvb_u8(&t, 6, tiers[i].fps);
        if (i)
            tlvb_sep(&b);
        tlvb_put(&b, 3, e, t.len);
    }
    return b.overflow ? 0 : b.len;
}

size_t hksv3_audio_tiers_tlv(uint8_t* out, size_t cap) {
    uint8_t e[32];
    tlvb_t t, b;
    tlvb_init(&t, e, sizeof e);
    tlvb_u32(&t, 1, HKSV3_AUDIO_TIER);
    tlvb_u32(&t, 2, HKSV3_AUDIO_BPS);
    tlvb_u8(&t, 3, 4);  // 48 kHz as reported
    tlvb_u8(&t, 4, 2);  // 16-bit
    tlvb_u8(&t, 5, 20); // ms per packet
    tlvb_u8(&t, 6, 1);  // mono
    tlvb_init(&b, out, cap);
    tlvb_u8(&b, 1, 3); // Opus
    tlvb_u8(&b, 2, HKSV3_AUDIO_PT);
    tlvb_put(&b, 3, e, t.len);
    return b.overflow ? 0 : b.len;
}

size_t hksv3_capabilities_tlv(const char* seed, uint16_t sensorW, uint16_t sensorH, const hksv3_tier_t* tiers,
                              size_t n, uint8_t* out, size_t cap) {
    uint8_t dims[16], cfg[400], sensors[420], u[16];
    tlvb_t d, c, s, b;
    tlvb_init(&d, dims, sizeof dims);
    tlvb_u16(&d, 1, sensorW);
    tlvb_u16(&d, 2, sensorH);
    tlvb_init(&c, cfg, sizeof cfg);
    tlvb_put(&c, 1, dims, d.len);
    hksv3_uuid(seed, "sensor", u);
    tlvb_put(&c, 2, u, 16);
    tlvb_u8(&c, 3, 1); // Primary
    tlvb_u8(&c, 4, 1); // Main
    for (size_t i = 0; i < n; i++) {
        uint8_t e[64];
        char label[24];
        tlvb_t t;
        snprintf(label, sizeof label, "tier %u", (unsigned) tiers[i].id);
        hksv3_uuid(seed, label, u);
        tlvb_init(&t, e, sizeof e);
        tlvb_put(&t, 1, u, 16);
        tlvb_u8(&t, 2, tiers[i].quality);
        tlvb_u16(&t, 3, tiers[i].width);
        tlvb_u16(&t, 4, tiers[i].height);
        tlvb_u8(&t, 5, tiers[i].fps);
        tlvb_u32(&t, 6, tiers[i].avgKbps);
        tlvb_u32(&t, 7, tiers[i].peakKbps);
        if (i)
            tlvb_sep(&c);
        tlvb_put(&c, 5, e, t.len);
    }
    tlvb_init(&s, sensors, sizeof sensors);
    tlvb_put(&s, 1, cfg, c.len);
    tlvb_init(&b, out, cap);
    tlvb_u8(&b, 1, 1);
    tlvb_put(&b, 2, sensors, s.len);
    return d.overflow || c.overflow || s.overflow || b.overflow ? 0 : b.len;
}

size_t hksv3_control_answer(const uint8_t sid[16], uint8_t status, uint8_t* out, size_t cap) {
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_put(&b, 1, sid, 16);
    tlvb_u8(&b, 2, status);
    return b.overflow ? 0 : b.len;
}

size_t hksv3_u64_tlv(uint8_t type, uint64_t v, uint8_t* out, size_t cap) {
    uint8_t x[8];
    for (int i = 0; i < 8; i++)
        x[i] = (uint8_t)(v >> (8 * i));
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_put(&b, type, x, 8);
    return b.overflow ? 0 : b.len;
}

bool hksv3_get_uint(const uint8_t* tlv, size_t len, uint8_t type, uint64_t* v) {
    uint8_t x[8];
    size_t n;
    if (!tlv_get(tlv, len, type, x, sizeof x, &n) || n < 1 || n > 8)
        return false;
    uint64_t r = 0;
    for (size_t i = 0; i < n; i++)
        r |= (uint64_t) x[i] << (8 * i);
    *v = r;
    return true;
}

bool hksv3_parse_upload(const uint8_t* tlv, size_t len, hksv3_upload_t* out) {
    memset(out, 0, sizeof *out);
    if (!hksv3_get_uint(tlv, len, 1, &out->session) || !tlv_get_u8(tlv, len, 2, &out->command))
        return false;
    out->hasStart = hksv3_get_uint(tlv, len, 3, &out->start);
    out->hasStop = hksv3_get_uint(tlv, len, 4, &out->stop);
    out->hasAction = tlv_get_u8(tlv, len, 5, &out->action);
    return true;
}

bool hksv3_parse_activity(const uint8_t* tlv, size_t len, uint64_t* start, uint64_t* durMs, bool* record) {
    uint8_t a;
    if (!hksv3_get_uint(tlv, len, 1, start) || !hksv3_get_uint(tlv, len, 2, durMs) || !tlv_get_u8(tlv, len, 3, &a))
        return false;
    *record = a == 1;
    return true;
}

bool hksv3_parse_control(const uint8_t* tlv, size_t len, hksv3_control_t* out) {
    memset(out, 0, sizeof *out);
    size_t n;
    uint64_t v;
    if (!tlv_get(tlv, len, 1, out->sid, sizeof out->sid, &n) || n != 16 || !tlv_get_u8(tlv, len, 2, &out->command))
        return false;
    if ((out->hasVideoTier = hksv3_get_uint(tlv, len, 3, &v)))
        out->videoTier = (uint32_t) v;
    if (hksv3_get_uint(tlv, len, 4, &v))
        out->videoSsrc = (uint32_t) v;
    if ((out->hasAudioTier = hksv3_get_uint(tlv, len, 5, &v)))
        out->audioTier = (uint32_t) v;
    if (hksv3_get_uint(tlv, len, 6, &v))
        out->audioSsrc = (uint32_t) v;
    return true;
}

// --- Provisioning ----------------------------------------------------------------------------------------------------

static bool kv_u64(const hksv3_kv_t* kv, uint8_t key, uint64_t* v) {
    uint8_t x[8];
    size_t n = 0;
    if (!kv->get(kv->ctx, key, x, sizeof x, &n) || n != 8)
        return false;
    uint64_t r = 0;
    for (int i = 0; i < 8; i++)
        r |= (uint64_t) x[i] << (8 * i);
    *v = r;
    return true;
}

static bool kv_set_u64(const hksv3_kv_t* kv, uint8_t key, uint64_t v) {
    uint8_t x[8];
    for (int i = 0; i < 8; i++)
        x[i] = (uint8_t)(v >> (8 * i));
    return kv->set(kv->ctx, key, x, 8);
}

int hksv3_prov_csr(const hksv3_kv_t* kv, const uint8_t* req, size_t reqLen, const char* subject, uint8_t* out,
                   size_t cap, size_t* outLen) {
    uint8_t nonce[32];
    size_t n;
    if (!tlv_get(req, reqLen, 1, nonce, sizeof nonce, &n) || n != 32)
        return -1;
    uint8_t key[HKSV3_KEY_MAX], csr[512], sig[64];
    size_t keyLen = 0, csrLen = 0;
    if (!hksv3_csr(nonce, subject, key, sizeof key, &keyLen, csr, sizeof csr, &csrLen, sig))
        return -2;
    if (!kv->set(kv->ctx, HKSV3_KEY_PENDING, key, keyLen))
        return -2;
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_put(&b, 1, csr, csrLen);
    tlvb_put(&b, 2, sig, 64);
    if (b.overflow)
        return -2;
    *outLen = b.len;
    return 0;
}

int hksv3_prov_set_cert(const hksv3_kv_t* kv, const uint8_t* val, size_t len, uint64_t nowS) {
    if (len == 0) {
        kv->del(kv->ctx, HKSV3_KEY_CERT);
        kv->del(kv->ctx, HKSV3_KEY_CAMERA_KEY);
        return 0;
    }
    static uint8_t cert[HKSV3_CERT_MAX];
    size_t n;
    if (len > HKSV3_CERT_MAX || !tlv_get(val, len, 1, cert, sizeof cert, &n) || n == 0)
        return -1;
    uint8_t key[HKSV3_KEY_MAX];
    size_t keyLen = 0;
    if (!kv->get(kv->ctx, HKSV3_KEY_PENDING, key, sizeof key, &keyLen) &&
        !kv->get(kv->ctx, HKSV3_KEY_PRIVATE, key, sizeof key, &keyLen))
        return -1; // no key waits for a certificate (no CSR was asked for)
    if (!kv->set(kv->ctx, HKSV3_KEY_PRIVATE, key, keyLen))
        return -1;
    kv->del(kv->ctx, HKSV3_KEY_PENDING);
    if (!kv->set(kv->ctx, HKSV3_KEY_CERT, val, len))
        return -1;
    kv->del(kv->ctx, HKSV3_KEY_AUTH_FAILED);
    kv_set_u64(kv, HKSV3_KEY_PROVISIONED, nowS);
    return 0;
}

int hksv3_prov_set_camera_key(const hksv3_kv_t* kv, const uint8_t* val, size_t len, uint64_t* number) {
    uint8_t v[40];
    size_t n;
    uint64_t num;
    if (!tlv_get(val, len, 1, v, 32, &n) || n != 32 || !hksv3_get_uint(val, len, 2, &num))
        return -1;
    for (int i = 0; i < 8; i++)
        v[32 + i] = (uint8_t)(num >> (8 * i));
    if (!kv->set(kv->ctx, HKSV3_KEY_CAMERA_KEY, v, sizeof v))
        return -1;
    kv->del(kv->ctx, HKSV3_KEY_AUTH_FAILED);
    if (number)
        *number = num;
    return 0;
}

static bool point_url(const uint8_t* val, size_t len, char* url, size_t cap) {
    size_t n;
    if (!tlv_get(val, len, 1, url, cap - 1, &n))
        return false;
    while (n && url[n - 1] == '\0')
        n--;
    url[n] = '\0';
    return strlen(url) == n && n > 8 && strncmp(url, "https://", 8) == 0 && url[8] != '/';
}

void hksv3_point_describe(const uint8_t* val, size_t len, char* out, size_t cap) {
    size_t o = (size_t) snprintf(out, cap, "%zu bytes, items", len);
    for (size_t i = 0; i + 2 <= len && o < cap;) {
        uint8_t t = val[i];
        size_t n = 0;
        while (i + 2 <= len && val[i] == t) {
            uint8_t l = val[i + 1];
            if (i + 2 + l > len) {
                i = len;
                break;
            }
            n += l;
            i += 2 + l;
            if (l != 255)
                break;
        }
        o += (size_t) snprintf(out + o, cap - o, " %u:%zu", t, n);
    }
    char url[INGEST_URL_MAX];
    size_t ul = 0;
    if (o < cap && tlv_get(val, len, 1, url, sizeof url - 1, &ul)) {
        url[ul] = '\0';
        size_t sl = strnlen(url, ul);
        const char* h = strstr(url, "://");
        size_t hl = h ? strcspn(h + 3, "/:") : 0;
        snprintf(out + o, cap - o, "; type 1: %zu bytes (%zu before a NUL), host %.*s, ends 0x%02x", ul, sl,
                 (int) (h ? hl : 0), h ? h + 3 : "", ul ? (unsigned) (uint8_t) url[ul - 1] : 0u);
    }
}

int hksv3_prov_set_point(const hksv3_kv_t* kv, const uint8_t* val, size_t len) {
    if (len == 0) {
        kv->del(kv->ctx, HKSV3_KEY_POINT);
        return 0;
    }
    char url[INGEST_URL_MAX];
    if (len > HKSV3_POINT_MAX || !point_url(val, len, url, sizeof url))
        return -1;
    if (!kv->set(kv->ctx, HKSV3_KEY_POINT, val, len))
        return -1;
    kv->del(kv->ctx, HKSV3_KEY_AUTH_FAILED);
    return 0;
}

size_t hksv3_prov_get(const hksv3_kv_t* kv, uint8_t key, uint8_t* out, size_t cap) {
    size_t n = 0;
    return kv->get(kv->ctx, key, out, cap, &n) ? n : 0;
}

static bool camera_key(const hksv3_kv_t* kv, uint8_t key[32], uint64_t* number) {
    uint8_t v[40];
    size_t n = 0;
    if (!kv->get(kv->ctx, HKSV3_KEY_CAMERA_KEY, v, sizeof v, &n) || n != 40)
        return false;
    if (key)
        memcpy(key, v, 32);
    uint64_t r = 0;
    for (int i = 0; i < 8; i++)
        r |= (uint64_t) v[32 + i] << (8 * i);
    *number = r;
    return true;
}

size_t hksv3_prov_key_id_tlv(const hksv3_kv_t* kv, uint8_t* out, size_t cap) {
    uint64_t n;
    return camera_key(kv, NULL, &n) ? hksv3_u64_tlv(1, n, out, cap) : 0;
}

// The publishing point's server CAs: type 2 holds a list of type-1 DER certificates (TLV8 fragments and 0x00
// separators). DER is self-delimiting, so the type-1 values are simply joined. Returns the bytes written.
static size_t point_server_cas(const uint8_t* val, size_t len, uint8_t* out, size_t cap) {
    // Outer: every type-2 fragment, joined (a value over 255 bytes comes as consecutive fragments).
    static uint8_t list[HKSV3_POINT_MAX];
    size_t ll = 0;
    for (size_t i = 0; i + 2 <= len;) {
        uint8_t t = val[i], l = val[i + 1];
        if (i + 2 + l > len)
            break;
        if (t == 2 && ll + l <= sizeof list) {
            memcpy(list + ll, val + i + 2, l);
            ll += l;
        }
        i += 2 + l;
    }
    // Inner: the type-1 values (fragments and separate certificates alike) joined; DER is self-delimiting.
    size_t total = 0;
    for (size_t j = 0; j + 2 <= ll;) {
        uint8_t it = list[j], il = list[j + 1];
        if (j + 2 + il > ll)
            break;
        if (it == 1) {
            if (total + il > cap)
                return 0;
            memcpy(out + total, list + j + 2, il);
            total += il;
        }
        j += 2 + il;
    }
    return total;
}

bool hksv3_prov_credentials(const hksv3_kv_t* kv, ingest_creds_t* c, uint8_t* store, size_t storeCap) {
    memset(c, 0, sizeof *c);
    static uint8_t tmp[HKSV3_POINT_MAX > HKSV3_CERT_MAX ? HKSV3_POINT_MAX : HKSV3_CERT_MAX];
    size_t keyLen = 0, n = 0;
    if (storeCap < HKSV3_KEY_MAX + HKSV3_CERT_MAX)
        return false;
    if (!kv->get(kv->ctx, HKSV3_KEY_PRIVATE, store, HKSV3_KEY_MAX, &keyLen))
        return false;
    c->key = store;
    c->keyLen = keyLen;
    if (!kv->get(kv->ctx, HKSV3_KEY_CERT, tmp, HKSV3_CERT_MAX, &n))
        return false;
    uint8_t* p = store + keyLen;
    size_t left = storeCap - keyLen, cl = 0, al = 0;
    if (!tlv_get(tmp, n, 1, p, left, &cl) || !cl)
        return false;
    c->cert = p;
    c->certLen = cl;
    p += cl;
    left -= cl;
    if (tlv_get(tmp, n, 2, p, left, &al) && al) {
        c->ca = p;
        c->caLen = al;
    }
    else
        al = 0;
    if (!camera_key(kv, c->cameraKey, &c->keyNumber))
        return false;
    if (!kv->get(kv->ctx, HKSV3_KEY_POINT, tmp, HKSV3_POINT_MAX, &n))
        return false;
    p += al;
    left -= al;
    size_t sl = point_server_cas(tmp, n, p, left);
    if (sl) {
        c->serverCa = p;
        c->serverCaLen = sl;
    }
    return point_url(tmp, n, c->url, sizeof c->url);
}

const char* hksv3_prov_problem(const hksv3_kv_t* kv, uint64_t nowS) {
    static uint8_t store[HKSV3_CREDS_STORE];
    static uint8_t tmp[HKSV3_POINT_MAX > HKSV3_CERT_MAX ? HKSV3_POINT_MAX : HKSV3_CERT_MAX];
    size_t n = 0;
    if (!kv->get(kv->ctx, HKSV3_KEY_PRIVATE, tmp, HKSV3_KEY_MAX, &n))
        return "no private key";
    if (!kv->get(kv->ctx, HKSV3_KEY_CERT, tmp, HKSV3_CERT_MAX, &n))
        return "no certificate";
    if (!kv->get(kv->ctx, HKSV3_KEY_CAMERA_KEY, tmp, 40, &n) || n != 40)
        return "no Camera Key";
    if (!kv->get(kv->ctx, HKSV3_KEY_POINT, tmp, HKSV3_POINT_MAX, &n))
        return "no publishing point";
    ingest_creds_t c;
    if (!hksv3_prov_credentials(kv, &c, store, sizeof store))
        return "stored credentials unreadable";
    uint8_t f;
    n = 0;
    if (kv->get(kv->ctx, HKSV3_KEY_AUTH_FAILED, &f, 1, &n) && n == 1 && f)
        return "the service refused them (401)";
    uint64_t at = 0;
    kv_u64(kv, HKSV3_KEY_PROVISIONED, &at);
    if (nowS > at && nowS - at > HKSV3_RENEW_AFTER_S)
        return "certificate due for renewal";
    return NULL;
}

bool hksv3_prov_needs_update(const hksv3_kv_t* kv, uint64_t nowS) {
    return hksv3_prov_problem(kv, nowS) != NULL;
}

size_t hksv3_prov_status_tlv(bool needsUpdate, uint8_t* out, size_t cap) {
    tlvb_t b;
    tlvb_init(&b, out, cap);
    tlvb_u8(&b, 1, needsUpdate ? 1 : 0);
    return b.overflow ? 0 : b.len;
}

void hksv3_prov_set_auth_failed(const hksv3_kv_t* kv) {
    uint8_t one = 1;
    kv->set(kv->ctx, HKSV3_KEY_AUTH_FAILED, &one, 1);
}

uint64_t hksv3_prov_next_folder(const hksv3_kv_t* kv) {
    uint64_t n = 0;
    kv_u64(kv, HKSV3_KEY_FOLDER, &n);
    n++;
    kv_set_u64(kv, HKSV3_KEY_FOLDER, n);
    return n;
}

uint8_t hksv3_prov_switches(const hksv3_kv_t* kv) {
    uint8_t s[3];
    size_t n = 0;
    if (!kv->get(kv->ctx, HKSV3_KEY_SWITCHES, s, sizeof s, &n) || n != 3)
        return HKSV3_SW_STREAMING | HKSV3_SW_RTP | HKSV3_SW_MOTION;
    return (uint8_t)((s[0] ? HKSV3_SW_STREAMING : 0) | (s[1] ? HKSV3_SW_RTP : 0) | (s[2] ? HKSV3_SW_MOTION : 0));
}

void hksv3_prov_set_switches(const hksv3_kv_t* kv, uint8_t sw) {
    uint8_t s[3] = { (sw & HKSV3_SW_STREAMING) ? 1 : 0, (sw & HKSV3_SW_RTP) ? 1 : 0, (sw & HKSV3_SW_MOTION) ? 1 : 0 };
    kv->set(kv->ctx, HKSV3_KEY_SWITCHES, s, sizeof s);
}

void hksv3_prov_clear(const hksv3_kv_t* kv) {
    static const uint8_t keys[] = { HKSV3_KEY_PRIVATE, HKSV3_KEY_PENDING, HKSV3_KEY_CERT, HKSV3_KEY_CAMERA_KEY,
                                    HKSV3_KEY_POINT, HKSV3_KEY_PROVISIONED, HKSV3_KEY_AUTH_FAILED };
    for (size_t i = 0; i < sizeof keys; i++)
        kv->del(kv->ctx, keys[i]);
}
