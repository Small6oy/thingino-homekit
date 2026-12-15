// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 provisioning and clip crypto, see hksv3_crypto.h. mbedTLS 2.28.
#include "hksv3_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/base64.h>
#include <mbedtls/bignum.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/gcm.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha256.h>

// ---- random ----

static int g_urandom = -1;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void open_urandom(void) {
    g_urandom = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
}

int hksv3_random(void* buf, size_t n) {
    pthread_once(&g_once, open_urandom);
    if (g_urandom < 0)
        return -1;
    uint8_t* p = buf;
    while (n) {
        ssize_t r = read(g_urandom, p, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        p += r;
        n -= (size_t) r;
    }
    return 0;
}

static int rng(void* ctx, unsigned char* out, size_t n) {
    return hksv3_random(out, n) ? MBEDTLS_ERR_ECP_RANDOM_FAILED : 0;
}

// ---- DER for the certificate request ----

typedef struct {
    uint8_t* p;
    size_t len, cap;
    bool bad;
} dbuf;

static void put(dbuf* b, const void* d, size_t n) {
    if (b->bad || b->len + n > b->cap) {
        b->bad = true;
        return;
    }
    memcpy(b->p + b->len, d, n);
    b->len += n;
}

// tag + length header for n content bytes.
static void hdr(dbuf* b, uint8_t tag, size_t n) {
    uint8_t h[6] = { tag };
    size_t k = 1;
    if (n < 0x80)
        h[k++] = (uint8_t) n;
    else if (n < 0x100) {
        h[k++] = 0x81;
        h[k++] = (uint8_t) n;
    } else {
        h[k++] = 0x82;
        h[k++] = (uint8_t) (n >> 8);
        h[k++] = (uint8_t) n;
    }
    put(b, h, k);
}

static size_t hdrlen(size_t n) {
    return n < 0x80 ? 2 : n < 0x100 ? 3 : 4;
}

static const uint8_t kOidEcPublicKey[] = { 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01 };
static const uint8_t kOidP256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
static const uint8_t kOidCN[] = { 0x06, 0x03, 0x55, 0x04, 0x03 };
static const uint8_t kOidEcdsaSha256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };

// CertificationRequestInfo: version 0, subject CN=<subject> (UTF8String), SPKI (P-256), attributes [0] empty.
static size_t request_info(dbuf* b, const char* subject, const uint8_t pub[65]) {
    size_t sl = strlen(subject);
    size_t atv = sizeof kOidCN + hdrlen(sl) + sl; // AttributeTypeAndValue content
    size_t rdn = hdrlen(atv) + atv;               // SET content
    size_t name = hdrlen(rdn) + rdn;              // SEQUENCE content
    size_t alg = sizeof kOidEcPublicKey + sizeof kOidP256;
    size_t spki = hdrlen(alg) + alg + hdrlen(66) + 66;
    size_t info = 3 + hdrlen(name) + name + hdrlen(spki) + spki + 2;
    size_t start = b->len;
    hdr(b, 0x30, info);
    put(b, "\x02\x01\x00", 3);
    hdr(b, 0x30, name);
    hdr(b, 0x31, rdn);
    hdr(b, 0x30, atv);
    put(b, kOidCN, sizeof kOidCN);
    hdr(b, 0x0c, sl);
    put(b, subject, sl);
    hdr(b, 0x30, spki);
    hdr(b, 0x30, alg);
    put(b, kOidEcPublicKey, sizeof kOidEcPublicKey);
    put(b, kOidP256, sizeof kOidP256);
    hdr(b, 0x03, 66);
    put(b, "\x00", 1);
    put(b, pub, 65);
    put(b, "\xa0\x00", 2);
    return b->len - start;
}

bool hksv3_csr(const uint8_t nonce[32], const char* subject, uint8_t* keyDer, size_t keyCap, size_t* keyLen,
               uint8_t* csr, size_t csrCap, size_t* csrLen, uint8_t sig[64]) {
    bool ok = false;
    mbedtls_pk_context pk;
    mbedtls_mpi r, s;
    mbedtls_pk_init(&pk);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    uint8_t info[400], der_sig[MBEDTLS_ECDSA_MAX_LEN], hash[32], pub[65];
    if (!subject || strlen(subject) > 200)
        goto out;
    if (mbedtls_pk_setup(&pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY)) ||
        mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pk), rng, NULL))
        goto out;
    mbedtls_ecp_keypair* ec = mbedtls_pk_ec(pk);
    size_t pl = 0;
    if (mbedtls_ecp_point_write_binary(&ec->grp, &ec->Q, MBEDTLS_ECP_PF_UNCOMPRESSED, &pl, pub, sizeof pub) ||
        pl != 65)
        goto out;

    // Private key, SEC1 DER (mbedTLS writes it at the end of the buffer).
    int kl = mbedtls_pk_write_key_der(&pk, keyDer, keyCap);
    if (kl <= 0)
        goto out;
    memmove(keyDer, keyDer + keyCap - kl, (size_t) kl);
    *keyLen = (size_t) kl;

    // The request: SEQUENCE { info, AlgorithmIdentifier ecdsa-with-SHA256, BIT STRING signature(DER) }.
    dbuf ib = { info, 0, sizeof info, false };
    size_t il = request_info(&ib, subject, pub);
    if (ib.bad)
        goto out;
    mbedtls_sha256_ret(info, il, hash, 0);
    size_t sl = 0;
    if (mbedtls_ecdsa_write_signature(ec, MBEDTLS_MD_SHA256, hash, 32, der_sig, &sl, rng, NULL))
        goto out;
    size_t algl = sizeof kOidEcdsaSha256;
    size_t body = il + hdrlen(algl) + algl + hdrlen(sl + 1) + sl + 1;
    dbuf cb = { csr, 0, csrCap, false };
    hdr(&cb, 0x30, body);
    put(&cb, info, il);
    hdr(&cb, 0x30, algl);
    put(&cb, kOidEcdsaSha256, algl);
    hdr(&cb, 0x03, sl + 1);
    put(&cb, "\x00", 1);
    put(&cb, der_sig, sl);
    if (cb.bad)
        goto out;
    *csrLen = cb.len;

    // The nonce, signed: raw r || s, 32 bytes each.
    mbedtls_sha256_ret(nonce, 32, hash, 0);
    if (mbedtls_ecdsa_sign(&ec->grp, &r, &s, &ec->d, hash, 32, rng, NULL) || mbedtls_mpi_write_binary(&r, sig, 32) ||
        mbedtls_mpi_write_binary(&s, sig + 32, 32))
        goto out;
    ok = true;
out:
    if (!ok && keyDer && keyCap)
        mbedtls_platform_zeroize(keyDer, keyCap);
    mbedtls_pk_free(&pk);
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    return ok;
}

// ---- content key, sealing ----

void hksv3_content_key(const uint8_t cameraKey[32], uint8_t out[32]) {
    static const char info[] = "HomeKit 1.0 CMAF Content";
    mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), NULL, 0, cameraKey, 32, (const uint8_t*) info,
                 sizeof info - 1, out, 32);
}

void hksv3_key_identifier(uint64_t keyNumber, char out[24]) {
    snprintf(out, 24, "%llx", (unsigned long long) ((keyNumber << 16) | 0x4000));
}

int hksv3_seal_iv(const uint8_t key[32], const uint8_t iv[16], const uint8_t* plain, size_t n, uint8_t* ct,
                  uint8_t tag[16]) {
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    int ret = mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!ret)
        ret = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, n, iv, 16, NULL, 0, plain, ct, 16, tag);
    mbedtls_gcm_free(&g);
    return ret;
}

size_t hksv3_seal(const uint8_t key[32], const uint8_t* plain, size_t n, uint8_t* out) {
    if (hksv3_random(out, 16))
        return 0;
    if (hksv3_seal_iv(key, out, plain, n, out + 16, out + 16 + n))
        return 0;
    return n + 32;
}

// ---- the date line ----

void hksv3_iso8601(uint64_t unixMs, char out[25]) {
    time_t secs = (time_t) (unixMs / 1000);
    struct tm tm;
    gmtime_r(&secs, &tm);
    char t[80]; // the compiler cannot know the fields' ranges
    snprintf(t, sizeof t, "%04d-%02d-%02dT%02d:%02d:%02d.%03uZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec, (unsigned) (unixMs % 1000));
    snprintf(out, 25, "%.24s", t);
}

static size_t b64(const uint8_t* in, size_t n, char* out, size_t cap) {
    size_t ol = 0;
    if (mbedtls_base64_encode((unsigned char*) out, cap, &ol, in, n))
        return 0;
    return ol;
}

size_t hksv3_sealed_date(const uint8_t key[32], const char* identifier, uint64_t unixMs, char* out, size_t cap) {
    char iso[25];
    hksv3_iso8601(unixMs, iso);
    size_t n = strlen(iso);
    uint8_t iv[16], ct[32], tag[16];
    if (hksv3_random(iv, 16) || hksv3_seal_iv(key, iv, (const uint8_t*) iso, n, ct, tag))
        return 0;
    char biv[32], bct[48], btag[32], json[200];
    if (!b64(iv, 16, biv, sizeof biv) || !b64(ct, n, bct, sizeof bct) || !b64(tag, 16, btag, sizeof btag))
        return 0;
    int jl = snprintf(json, sizeof json,
                      "{\"method\":\"AES-256-GCM\",\"iv\":\"%s\",\"ciphertext\":\"%s\",\"tag\":\"%s\",\"kid\":\"%s\"}", biv,
                      bct, btag, identifier);
    if (jl <= 0 || (size_t) jl >= sizeof json)
        return 0;
    return b64((const uint8_t*) json, (size_t) jl, out, cap);
}

// ---- NTP ----

#define NTP_UNIX_OFFSET 2208988800ull

uint64_t hksv3_ntp_to_unix_ms(uint64_t ntp) {
    uint64_t secs = ntp >> 32;
    secs = secs > NTP_UNIX_OFFSET ? secs - NTP_UNIX_OFFSET : 0;
    uint64_t ms = (((ntp & 0xffffffffull) * 1000) + (1ull << 31)) >> 32;
    return secs * 1000 + ms;
}

uint64_t hksv3_unix_ms_to_ntp(uint64_t ms) {
    return ((ms / 1000 + NTP_UNIX_OFFSET) << 32) | (((ms % 1000) << 32) / 1000);
}
