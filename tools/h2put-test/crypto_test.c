// SPDX-License-Identifier: GPL-3.0-or-later
// Host unit test for src/rhkd/hksv3_crypto.c. Writes out/csr/{csr.der,key.der,nonce.bin,sig.bin} for the
// openssl checks in run.sh. Exit 0 = all checks passed.
#include "hksv3_crypto.h"

#include <mbedtls/base64.h>
#include <mbedtls/gcm.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...)                         \
    do {                                         \
        if (cond)                                \
            printf("ok   " __VA_ARGS__);         \
        else {                                   \
            printf("FAIL " __VA_ARGS__);         \
            fails++;                             \
        }                                        \
        printf("\n");                            \
    } while (0)

static void hex(const uint8_t* b, size_t n, char* out) {
    for (size_t i = 0; i < n; i++)
        sprintf(out + 2 * i, "%02x", b[i]);
}

static void save(const char* path, const void* d, size_t n) {
    FILE* f = fopen(path, "wb");
    fwrite(d, 1, n, f);
    fclose(f);
}

// Pulls "name":"value" out of the JSON.
static size_t field(const char* json, const char* name, char* out, size_t cap) {
    char key[32];
    snprintf(key, sizeof key, "\"%s\":\"", name);
    const char* p = strstr(json, key);
    if (!p)
        return 0;
    p += strlen(key);
    const char* e = strchr(p, '"');
    size_t n = (size_t) (e - p);
    if (n >= cap)
        return 0;
    memcpy(out, p, n);
    out[n] = 0;
    return n;
}

int main(int argc, char** argv) {
    char h[200];

    // GCM with a 16-byte IV against Python's cryptography (umfula's reference vector).
    uint8_t k11[32], iv22[16], ct[5], tag[16];
    memset(k11, 0x11, 32);
    memset(iv22, 0x22, 16);
    hksv3_seal_iv(k11, iv22, (const uint8_t*) "HKSV3", 5, ct, tag);
    hex(ct, 5, h);
    CHECK(!strcmp(h, "54f84279ad"), "GCM ct  %s", h);
    hex(tag, 16, h);
    CHECK(!strcmp(h, "e07d833af62fa2ba4331634dbc39fe56"), "GCM tag %s", h);

    char kid[24];
    hksv3_key_identifier(0x3a94c1f07be2ull, kid);
    CHECK(!strcmp(kid, "3a94c1f07be24000"), "key identifier %s", kid);

    // Content key: printed for run.sh to compare with openssl's HKDF (camera key 0x07 * 32).
    uint8_t ck7[32], key[32];
    memset(ck7, 7, 32);
    hksv3_content_key(ck7, key);
    hex(key, 32, h);
    printf("CONTENTKEY %s\n", h);

    char iso[25];
    hksv3_iso8601(1768501805321ull, iso);
    CHECK(!strcmp(iso, "2026-01-15T18:30:05.321Z"), "iso8601 %s", iso);
    hksv3_iso8601(951782400000ull, iso);
    CHECK(!strcmp(iso, "2000-02-29T00:00:00.000Z"), "iso8601 leap day %s", iso);
    uint64_t n = hksv3_unix_ms_to_ntp(1768501805321ull);
    CHECK((n >> 32) == 1768501805ull + 2208988800ull && hksv3_ntp_to_unix_ms(n) == 1768501805321ull,
          "NTP round trip %llu ms", (unsigned long long) hksv3_ntp_to_unix_ms(n));

    // Seal + open.
    uint8_t sealed[13 + 32], plain[13];
    size_t sl = hksv3_seal(key, (const uint8_t*) "segment bytes", 13, sealed);
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    int r = mbedtls_gcm_auth_decrypt(&g, 13, sealed, 16, NULL, 0, sealed + 29, 16, sealed + 16, plain);
    CHECK(sl == 45 && r == 0 && !memcmp(plain, "segment bytes", 13), "seal: IV|ct|tag, %zu bytes, opens", sl);

    // The sealed date line.
    char line[300], json[300], b[80];
    uint8_t raw[64], ivb[16], tagb[16];
    size_t ll = hksv3_sealed_date(key, kid, 1768501805321ull, line, sizeof line), jl = 0, bl;
    mbedtls_base64_decode((unsigned char*) json, sizeof json - 1, &jl, (const unsigned char*) line, ll);
    json[jl] = 0;
    printf("     date line JSON %s\n", json);
    CHECK(!strncmp(json, "{\"method\":\"AES-256-GCM\",\"iv\":\"", 30) && strstr(json, ",\"kid\":\"3a94c1f07be24000\"}"),
          "date line form");
    field(json, "iv", b, sizeof b);
    mbedtls_base64_decode(ivb, 16, &bl, (unsigned char*) b, strlen(b));
    field(json, "tag", b, sizeof b);
    mbedtls_base64_decode(tagb, 16, &bl, (unsigned char*) b, strlen(b));
    field(json, "ciphertext", b, sizeof b);
    size_t cl = 0;
    mbedtls_base64_decode(raw, sizeof raw, &cl, (unsigned char*) b, strlen(b));
    char dec[64] = { 0 };
    r = mbedtls_gcm_auth_decrypt(&g, cl, ivb, 16, NULL, 0, tagb, 16, raw, (uint8_t*) dec);
    CHECK(r == 0 && !strcmp(dec, "2026-01-15T18:30:05.321Z"), "date line opens to %s", dec);
    mbedtls_gcm_free(&g);

    // The certificate request and the nonce signature (checked with openssl by run.sh).
    uint8_t nonce[32], keyDer[160], csr[512], sig[64];
    for (int i = 0; i < 32; i++)
        nonce[i] = (uint8_t) (i * 7 + 5);
    size_t kl = 0, csl = 0;
    bool ok = hksv3_csr(nonce, argc > 1 ? argv[1] : "AA:BB:CC:DD:EE:FF", keyDer, sizeof keyDer, &kl, csr, sizeof csr,
                        &csl, sig);
    CHECK(ok, "hksv3_csr: key %zu bytes, CSR %zu bytes", kl, csl);
    save("out/csr/csr.der", csr, csl);
    save("out/csr/key.der", keyDer, kl);
    save("out/csr/nonce.bin", nonce, 32);
    save("out/csr/sig.bin", sig, 64);

    printf("%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
    return fails != 0;
}
