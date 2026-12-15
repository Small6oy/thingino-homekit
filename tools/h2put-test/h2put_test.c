// SPDX-License-Identifier: GPL-3.0-or-later
// Host test for src/rhkd/h2put.c: PUTs a deterministic body N times on one HTTP/2 connection.
// Usage: h2put_test HOST PORT CA|- CERT|- KEY|- SIZE COUNT
//   "-" for CA skips server verification, "-" for CERT/KEY sends no client certificate.
// Each PUT carries x-content-sha256 (the body's hash); the test server answers 201 only when it matches.
// Environment: H2PUT_PREFIX (path prefix, default /ingest), H2PUT_EXPECT (status counted as success, default 201).
#include "h2put.h"

#include <mbedtls/sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint8_t* slurp(const char* path, size_t* len) {
    FILE* f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* b = malloc(n);
    *len = fread(b, 1, n, f);
    fclose(f);
    return b;
}

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

int main(int argc, char** argv) {
    if (argc != 8) {
        fprintf(stderr, "usage: %s HOST PORT CA|- CERT|- KEY|- SIZE COUNT\n", argv[0]);
        return 2;
    }
    const char* host = argv[1];
    int port = atoi(argv[2]);
    const char* ca = strcmp(argv[3], "-") ? argv[3] : NULL;
    size_t cl = 0, kl = 0;
    uint8_t *cert = NULL, *key = NULL;
    if (strcmp(argv[4], "-")) {
        cert = slurp(argv[4], &cl);
        key = slurp(argv[5], &kl);
        if (!cert || !key) {
            fprintf(stderr, "cannot read cert/key\n");
            return 2;
        }
    }
    size_t size = strtoul(argv[6], NULL, 0);
    int count = atoi(argv[7]);
    const char* prefix = getenv("H2PUT_PREFIX") ? getenv("H2PUT_PREFIX") : "/ingest";
    int expect = getenv("H2PUT_EXPECT") ? atoi(getenv("H2PUT_EXPECT")) : 201;

    double t0 = now();
    h2put_t* c = h2put_open(host, (uint16_t) port, ca, cert, cl, key, kl, 5000);
    if (!c) {
        printf("RESULT open failed\n");
        return 1;
    }
    printf("open ok in %.0f ms\n", (now() - t0) * 1000);

    int fails = 0;
    for (int i = 0; i < count; i++) {
        uint8_t* body = malloc(size ? size : 1);
        uint32_t x = 0x9e3779b9u * (i + 1);
        for (size_t j = 0; j < size; j++) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            body[j] = (uint8_t) x;
        }
        uint8_t h[32];
        char hex[65];
        mbedtls_sha256_ret(body, size, h, 0);
        for (int j = 0; j < 32; j++)
            sprintf(hex + 2 * j, "%02x", h[j]);
        char path[128];
        snprintf(path, sizeof path, "%s/session_1/high/segment_%d.m4s", prefix, 1001 + i);
        const char* names[] = { "User-Agent", "Content-Type", "x-content-sha256" };
        const char* values[] = { "HKSV/3.0 rhkd-test (Thingino; Test; 1.0)", "video/iso.segment", hex };
        double t1 = now();
        int st = h2put_put(c, path, names, values, 3, body, size);
        double ms = (now() - t1) * 1000;
        printf("PUT %s %zu bytes sha256 %.16s… -> %d in %.0f ms\n", path, size, hex, st, ms);
        if (st != expect)
            fails++;
        free(body);
        if (st < 0)
            break;
    }
    h2put_close(c);
    printf("RESULT %d/%d PUTs answered %d\n", count - fails, count, expect);
    return fails ? 1 : 0;
}
