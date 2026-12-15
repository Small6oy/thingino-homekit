// SPDX-License-Identifier: GPL-3.0-or-later
// Host test for src/rhkd/ingest.c against the test server (server.py, ingest mode: it stores every object in
// out/recv/NNNN and logs "NNNN status path content-type extinf" to out/recv/log.txt).
// Usage: ingest_test PORT PKI_DIR
#include "hksv3_crypto.h"
#include "ingest.h"

#include <malloc.h>
#include <mbedtls/gcm.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(cond, ...)                 \
    do {                                 \
        if (cond)                        \
            printf("ok   " __VA_ARGS__); \
        else {                           \
            printf("FAIL " __VA_ARGS__); \
            fails++;                     \
        }                                \
        printf("\n");                    \
    } while (0)

static uint8_t* slurp(const char* path, size_t* len) {
    FILE* f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* b = malloc(n + 1);
    *len = fread(b, 1, n, f);
    b[*len] = 0;
    fclose(f);
    return b;
}

static uint8_t* rnd(size_t n, uint32_t seed) {
    uint8_t* b = malloc(n);
    uint32_t x = seed * 2654435761u + 1;
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        b[i] = (uint8_t) x;
    }
    return b;
}

static void msleep(int ms) {
    struct timespec ts = { ms / 1000, (long) (ms % 1000) * 1000000 };
    nanosleep(&ts, NULL);
}

// ---- heap sampling (glibc mallinfo2) ----
static volatile int sampling;
static size_t heapPeak;
static void* sampler(void* a) {
    while (sampling) {
        struct mallinfo2 mi = mallinfo2();
        size_t u = mi.uordblks + mi.hblkhd; // + mmapped blocks (big fragments)
        if (u > heapPeak)
            heapPeak = u;
        msleep(2);
    }
    return NULL;
}

static int authFailures;
static void on_auth(void) {
    authFailures++;
}
static uint64_t folderNext = 9;
static uint64_t next_folder(void) {
    return folderNext++;
}

// ---- what the server got ----
typedef struct {
    int n, status;
    char path[256], ctype[64], extinf[32];
} obj_t;
static obj_t objs[200];
static int nobj;

static void read_log(void) {
    nobj = 0;
    FILE* f = fopen("out/recv/log.txt", "r");
    if (!f)
        return;
    while (nobj < 200 && fscanf(f, "%d %d %255s %63s %31s", &objs[nobj].n, &objs[nobj].status, objs[nobj].path,
                                objs[nobj].ctype, objs[nobj].extinf) == 5)
        nobj++;
    fclose(f);
}

static uint8_t* object(int n, size_t* len) {
    char p[64];
    snprintf(p, sizeof p, "out/recv/%04d", n);
    return slurp(p, len);
}

// Opens a sealed object (IV | ct | tag) with the content key and compares with the original.
static bool opens_to(const uint8_t key[32], int n, const uint8_t* orig, size_t olen) {
    size_t len;
    uint8_t* s = object(n, &len);
    if (!s || len != olen + 32) {
        free(s);
        return false;
    }
    uint8_t* p = malloc(olen ? olen : 1);
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    int r = mbedtls_gcm_auth_decrypt(&g, olen, s, 16, NULL, 0, s + 16 + olen, 16, s + 16, p);
    mbedtls_gcm_free(&g);
    bool ok = r == 0 && !memcmp(p, orig, olen);
    free(p);
    free(s);
    return ok;
}

static bool wait_idle(int ms) {
    for (int t = 0; t < ms; t += 50) {
        if (ingest_idle())
            return true;
        msleep(50);
    }
    return false;
}

// Checks the objects from index `from` against the expected path list (under prefix); returns the next index.
static int expect(int from, const char* prefix, const char* const* paths, int n, const char* what) {
    int ok = 1;
    for (int i = 0; i < n; i++) {
        char want[300];
        snprintf(want, sizeof want, "%s%s", prefix, paths[i]);
        if (from + i >= nobj || objs[from + i].status != 201 || strcmp(objs[from + i].path, want)) {
            printf("     expected %s, got %s\n", want, from + i < nobj ? objs[from + i].path : "(nothing)");
            ok = 0;
        }
    }
    CHECK(ok, "%s: %d objects in the expected order", what, n);
    return from + n;
}

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s PORT PKI_DIR\n", argv[0]);
        return 2;
    }
    const char* port = argv[1];
    char p[512];
    size_t certLen, keyLen, caLen;
    snprintf(p, sizeof p, "%s/client.der", argv[2]);
    uint8_t* cert = slurp(p, &certLen);
    snprintf(p, sizeof p, "%s/client.p8.der", argv[2]);
    uint8_t* key = slurp(p, &keyLen);
    snprintf(p, sizeof p, "%s/ca.der", argv[2]);
    uint8_t* ca = slurp(p, &caLen);
    snprintf(p, sizeof p, "%s/ca.pem", argv[2]);
    setenv("RHKD_INGEST_CA", p, 1);
    if (!cert || !key || !ca) {
        fprintf(stderr, "PKI files missing\n");
        return 2;
    }
    ingest_creds_t cr = { .key = key, .keyLen = keyLen, .cert = cert, .certLen = certLen, .ca = ca, .caLen = caLen,
                          .keyNumber = 0x3a94c1f07be2ull };
    memset(cr.cameraKey, 7, 32);
    uint8_t ck[32];
    hksv3_content_key(cr.cameraKey, ck);

    const size_t FRAG = 400 * 1024;
    uint8_t* init = rnd(1500, 99);
    uint8_t* frag[5];
    for (int i = 0; i < 5; i++)
        frag[i] = rnd(FRAG, 1 + i);
    uint8_t* small[7];
    for (int i = 0; i < 7; i++)
        small[i] = rnd(50000, 100 + i);
    uint8_t* tiny[2] = { rnd(20000, 200), rnd(20000, 201) };

    ingest_init("HKSV/3.0 rhkd-test (Thingino; Test; 1.0)", on_auth, next_folder);
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    uint64_t base = hksv3_unix_ms_to_ntp((uint64_t) now.tv_sec * 1000 - 600000);
    const uint64_t S4 = (4000ull << 32) / 1000;

    // ---- A: 5 fragments of 400 KB, Start at fragment 2 (1 ms inside it), Stop at the end of fragment 4 ----
    printf("== A: start at fragment 2, stop after 4 (fragments of 400 KB, keep %d KB)\n", RHKD_INGEST_KEEP_KB);
    snprintf(cr.url, sizeof cr.url, "https://localhost:%s/pp/tok123/", port);
    struct mallinfo2 mi0 = mallinfo2();
    size_t heapBase = mi0.uordblks + mi0.hblkhd;
    sampling = 1;
    pthread_t st;
    pthread_create(&st, NULL, sampler, NULL);
    ingest_rendition(1, init, 1500, "hvc1.1.6.L120.b0,mp4a.40.2", 1920, 1080, 1800000, 1700000);
    ingest_fragment(1, base, 4000, frag[0], FRAG);
    ingest_fragment(1, base + S4, 4000, frag[1], FRAG);
    CHECK(ingest_start(77, base + S4 + ((1ull << 32) / 1000), 5, &cr), "Start accepted");
    msleep(100);
    ingest_fragment(1, base + 2 * S4, 4000, frag[2], FRAG);
    msleep(100);
    ingest_fragment(1, base + 3 * S4, 4000, frag[3], FRAG);
    msleep(100);
    ingest_stop(77, base + 4 * S4);
    ingest_fragment(1, base + 4 * S4, 4000, frag[4], FRAG);
    ingest_recording_ended(1);
    CHECK(wait_idle(30000), "clip A done");
    sampling = 0;
    pthread_join(st, NULL);
    printf("     heap peak during clip A: %zu KB above the baseline (store holds up to %d KB of fragments)\n",
           (heapPeak - heapBase) / 1024, RHKD_INGEST_KEEP_KB);

    read_log();
    const char* pa[] = { "index.m3u8",          "high/index.m3u8",          "high/high.init",
                         "high/segment_1001.m4s", "high/segment_1002.m4s", "high/segment_1003.m4s",
                         "high/index.m3u8" };
    int at = expect(0, "/pp/tok123/session_5/", pa, 7, "A");
    if (nobj >= 7) {
        CHECK(opens_to(ck, objs[2].n, init, 1500), "A: high.init decrypts to the init segment");
        bool segs = opens_to(ck, objs[3].n, frag[1], FRAG) && opens_to(ck, objs[4].n, frag[2], FRAG) &&
                    opens_to(ck, objs[5].n, frag[3], FRAG);
        CHECK(segs, "A: segments 1001-1003 decrypt to fragments 2, 3, 4");
        CHECK(!strcmp(objs[3].extinf, "4.000000") && !strcmp(objs[3].ctype, "video/iso.segment") &&
              !strcmp(objs[0].ctype, "application/vnd.apple.mpegurl") && !strcmp(objs[2].ctype, "video/mp4"),
              "A: content types and x-extinf-duration %s", objs[3].extinf);
        size_t l;
        char* mv = (char*) object(objs[0].n, &l);
        CHECK(mv && strstr(mv, "#EXT-X-SESSION-KEY:METHOD=AES-256-GCM,URI=\"hksv3:3a94c1f07be24000.key\"\n") &&
              strstr(mv, "DATA-ID=\"com.apple.encrypted-datetime.timestamp\",VALUE=\"") &&
              strstr(mv, "#EXT-X-STREAM-INF:BANDWIDTH=1800000,AVERAGE-BANDWIDTH=1700000,RESOLUTION=1920x1080,"
                         "CODECS=\"hvc1.1.6.L120.b0,mp4a.40.2\"\nhigh/index.m3u8\n"),
              "A: multivariant playlist");
        printf("---- A multivariant\n%s", mv);
        free(mv);
        char* open = (char*) object(objs[1].n, &l);
        CHECK(open && strstr(open, "#EXT-X-MAP:URI=\"high.init\"\n") && !strstr(open, "#EXTINF") &&
              !strstr(open, "ENDLIST"), "A: opening media playlist has no segments");
        free(open);
        char* closing = (char*) object(objs[6].n, &l);
        CHECK(closing && strstr(closing, "#EXTINF:4.000000,\nsegment_1001.m4s\n#EXTINF:4.000000,\nsegment_1002.m4s\n"
                                         "#EXTINF:4.000000,\nsegment_1003.m4s\n#EXT-X-ENDLIST\n"),
              "A: closing playlist lists 3 segments + ENDLIST");
        printf("---- A closing playlist\n%s----\n", closing);
        free(closing);
    }

    // ---- B: the camera's own 300 s cut: 7 fragments of 60 s, start at 0, stop at the end ----
    printf("== B: 7 x 60 s fragments, cut at 300 s into the next folder\n");
    uint64_t b0 = base + (2000ull << 32);
    const uint64_t S60 = 60ull << 32;
    ingest_rendition(2, init, 1500, "hvc1.1.6.L120.b0,mp4a.40.2", 1920, 1080, 1800000, 1700000);
    ingest_fragment(2, b0, 60000, small[0], 50000);
    CHECK(ingest_start(78, b0, 8, &cr), "Start accepted");
    for (int i = 1; i < 7; i++) {
        msleep(50);
        ingest_fragment(2, b0 + i * S60, 60000, small[i], 50000);
    }
    ingest_stop(78, b0 + 7 * S60);
    CHECK(wait_idle(30000), "clip B done");
    read_log();
    const char* pb1[] = { "index.m3u8", "high/index.m3u8", "high/high.init", "high/segment_1001.m4s",
                          "high/segment_1002.m4s", "high/segment_1003.m4s", "high/segment_1004.m4s",
                          "high/segment_1005.m4s", "high/index.m3u8" };
    const char* pb2[] = { "index.m3u8", "high/index.m3u8", "high/high.init", "high/segment_1001.m4s",
                          "high/segment_1002.m4s", "high/index.m3u8" };
    int b1 = at;
    at = expect(at, "/pp/tok123/session_8/", pb1, 9, "B first clip (0-300 s)");
    int b2 = at;
    at = expect(at, "/pp/tok123/session_9/", pb2, 6, "B continuation (300-420 s, folder from nextFolder)");
    if (nobj >= b2 + 6)
        CHECK(opens_to(ck, objs[b1 + 7].n, small[4], 50000) && opens_to(ck, objs[b2 + 3].n, small[5], 50000) &&
              opens_to(ck, objs[b2 + 4].n, small[6], 50000), "B: segments at the cut decrypt to fragments 5, 6, 7");

    // ---- C: 503 on the first try of every object ----
    printf("== C: every object answered 503 once\n");
    uint64_t c0 = base + (4000ull << 32);
    snprintf(cr.url, sizeof cr.url, "https://localhost:%s/flaky/tok/", port);
    ingest_rendition(3, init, 1500, "hvc1.1.6.L120.b0,mp4a.40.2", 1920, 1080, 1800000, 1700000);
    ingest_fragment(3, c0, 4000, tiny[0], 20000);
    ingest_fragment(3, c0 + S4, 4000, tiny[1], 20000);
    CHECK(ingest_start(79, c0, 11, &cr), "Start accepted");
    ingest_stop(79, c0 + 2 * S4);
    CHECK(wait_idle(30000), "clip C done");
    read_log();
    const char* pc[] = { "index.m3u8", "index.m3u8", "high/index.m3u8", "high/index.m3u8", "high/high.init",
                         "high/high.init", "high/segment_1001.m4s", "high/segment_1001.m4s",
                         "high/segment_1002.m4s", "high/segment_1002.m4s", "high/index.m3u8", "high/index.m3u8" };
    int ok = 1;
    for (int i = 0; i < 12; i++) {
        char want[200];
        snprintf(want, sizeof want, "/flaky/tok/session_11/%s", pc[i]);
        if (at + i >= nobj || strcmp(objs[at + i].path, want) || objs[at + i].status != (i % 2 ? 201 : 503))
            ok = 0;
    }
    CHECK(ok, "C: each object 503 then 201 on the retry, in order");
    at += 12;

    // ---- D: 401 ----
    printf("== D: credentials refused (401)\n");
    uint64_t d0 = base + (6000ull << 32);
    snprintf(cr.url, sizeof cr.url, "https://localhost:%s/deny/tok/", port);
    ingest_rendition(4, init, 1500, "hvc1.1.6.L120.b0,mp4a.40.2", 1920, 1080, 1800000, 1700000);
    ingest_fragment(4, d0, 4000, tiny[0], 20000);
    CHECK(ingest_start(80, d0, 12, &cr), "Start accepted");
    ingest_stop(80, d0 + S4);
    CHECK(wait_idle(30000), "clip D done");
    read_log();
    CHECK(authFailures == 1 && nobj == at + 1 && objs[at].status == 401, "D: onAuthFailed called once, clip given up after "
          "the first object (%d objects)", nobj - at);

    // ---- E: the store stays bounded: 20 x 400 KB fragments, no clip ----
    printf("== E: 20 fragments of 400 KB with no clip running\n");
    struct mallinfo2 m1 = mallinfo2();
    size_t before = m1.uordblks + m1.hblkhd;
    for (int i = 0; i < 20; i++)
        ingest_fragment(5, base + (8000ull << 32) + i * S4, 4000, frag[i % 5], FRAG);
    struct mallinfo2 m2 = mallinfo2();
    size_t held = m2.uordblks + m2.hblkhd - before;
    CHECK(held <= (RHKD_INGEST_KEEP_KB + 64) * 1024ull, "E: store holds %zu KB after 8000 KB fed (limit %d KB)",
          held / 1024, RHKD_INGEST_KEEP_KB);

    ingest_shutdown();
    printf("%s: %d failure(s)\n", fails ? "FAILED" : "PASSED", fails);
    return fails != 0;
}
