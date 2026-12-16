// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 clip uploads, see ingest.h. Forms from umfula ingest.rs / HAP-NodeJS (guides/HKSV3Protocol.md section 8).
#include "ingest.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/platform_util.h>

#include "h2put.h"
#include "hksv3_crypto.h"

#ifdef H2PUT_STANDALONE
#define LOGE(...) (fprintf(stderr, "ingest E: " __VA_ARGS__), fputc('\n', stderr))
#define LOGI(...) (fprintf(stderr, "ingest I: " __VA_ARGS__), fputc('\n', stderr))
#define LOGD(...) ((void) 0)
#else
#include "HAP.h"
static const HAPLogObject logObject = { .subsystem = "rhkd", .category = "Ingest" };
#define LOGE(...) HAPLogError(&logObject, __VA_ARGS__)
#define LOGI(...) HAPLogInfo(&logObject, __VA_ARGS__)
#define LOGD(...) HAPLogDebug(&logObject, __VA_ARGS__)
#endif

#define FIRST_SEGMENT 1001
#define TARGET_DURATION 15           // HLS target duration, the same in opening and closing playlists
#define CLIP_MAX_MS 300000ull        // a clip ends where its next fragment would end past 300 s
#define START_WAIT_MS 20000          // the fragment a Start names may not exist yet
#define STOP_GRACE_MS 1500           // a Stop waits this long for a joining Start (the hub's 300 s cut)
#define LINGER_MS 30000              // a clip with no Stop ends this long after its last fragment
#define H2_TIMEOUT_MS 15000
#define MAX_NODES 600                // fragment records kept (metadata; data is bounded by bytes)
#define NTP_MS(ms) (((uint64_t) (ms) << 32) / 1000)
#define NTP_TOL NTP_MS(5)

static const char kPlaylist[] = "application/vnd.apple.mpegurl";

typedef struct {
    int refs;
    size_t len;
    uint8_t d[];
} blob_t;

typedef struct frag {
    struct frag* next;
    uint64_t seq, recording, ntp;
    uint32_t durMs;
    blob_t* data; // NULL once evicted (the record stays, for gaps)
} frag_t;

typedef struct {
    uint64_t recording;
    blob_t* init;
    char codecs[96];
    uint32_t width, height, peak, avg;
} rend_t;

enum { CLIP_QUEUED, CLIP_RUNNING, CLIP_FINISHING };

typedef struct {
    uint64_t sessions[8];
    int nsess;
    uint64_t startNtp, folder;
    uint64_t stopNtp; // UINT64_MAX: none
    int64_t stopAtMs;
    int state;
    uint64_t recording, firstNtp, nextSeq;
    // Credentials, copied.
    uint8_t* key;
    size_t keyLen;
    uint8_t* chain; // cert DER + CA DER
    size_t chainLen;
    uint8_t* serverCa; // the publishing point's server CAs (DER), may be NULL
    size_t serverCaLen;
    uint8_t cameraKey[32];
    uint64_t keyNumber;
    char host[256];
    uint16_t port;
    char base[INGEST_URL_MAX]; // path, starts and ends with '/'
} clip_t;

static struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t thread;
    bool started, shutdown;
    char ua[256];
    void (*onAuthFailed)(void);
    uint64_t (*nextFolder)(void);
    frag_t *head, *tail;
    int nodes, withData;
    size_t bytes;
    uint64_t seq;
    rend_t rends[4];
    int rendNext;
    uint64_t ended[16];
    int endedNext;
    size_t keep; // RHKD_INGEST_KEEP_KB in bytes
    clip_t* queue[2];
    int qn;
} g = { .mu = PTHREAD_MUTEX_INITIALIZER };

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wait_ms(int ms) { // with g.mu held
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec += ms / 1000;
    ts.tv_nsec += (long) (ms % 1000) * 1000000;
    if (ts.tv_nsec >= 1000000000) {
        ts.tv_sec++;
        ts.tv_nsec -= 1000000000;
    }
    pthread_cond_timedwait(&g.cv, &g.mu, &ts);
}

static blob_t* blob_new(const uint8_t* d, size_t n) {
    blob_t* b = malloc(sizeof *b + (n ? n : 1));
    if (!b)
        return NULL;
    b->refs = 1;
    b->len = n;
    if (n)
        memcpy(b->d, d, n);
    return b;
}

static void blob_put(blob_t* b) { // with g.mu held
    if (b && --b->refs == 0)
        free(b);
}

static uint64_t dur_ntp(const frag_t* f) {
    return NTP_MS(f->durMs);
}

// ---- the fragment store ----

// The oldest fragment sequence number a clip still needs (its data is kept, up to the hard limit).
static uint64_t protected_seq(void) {
    uint64_t p = UINT64_MAX;
    for (int i = 0; i < g.qn; i++) {
        clip_t* c = g.queue[i];
        if (c->state == CLIP_RUNNING && c->nextSeq < p)
            p = c->nextSeq;
        else if (c->state == CLIP_QUEUED) {
            for (frag_t* f = g.head; f; f = f->next)
                if (f->ntp + dur_ntp(f) + NTP_TOL > c->startNtp) {
                    if (f->seq < p)
                        p = f->seq;
                    break;
                }
        }
    }
    return p;
}

static void evict(void) {
    const size_t keep = g.keep ? g.keep : (size_t) RHKD_INGEST_KEEP_KB * 1024;
    // While a clip uploads: up to twice that, and at least three fragments of the newest size.
    size_t hard = 2 * keep;
    if (g.tail && g.tail->data && 3 * g.tail->data->len > hard)
        hard = 3 * g.tail->data->len;
    uint64_t prot = protected_seq();
    for (frag_t* f = g.head; f && g.bytes > keep && g.withData > 2; f = f->next) {
        if (!f->data)
            continue;
        if (f->seq >= prot && g.bytes <= hard)
            break;
        if (f->seq >= prot)
            LOGE("store over %zu KB: dropping fragment %" PRIu64 " a clip still needs (it becomes a gap)", hard / 1024,
                 f->seq);
        g.bytes -= f->data->len;
        blob_put(f->data);
        f->data = NULL;
        g.withData--;
    }
    while (g.nodes > MAX_NODES && !g.head->data) {
        frag_t* f = g.head;
        g.head = f->next;
        if (!g.head)
            g.tail = NULL;
        free(f);
        g.nodes--;
    }
}

// The fragment whose [ntp, ntp + duration) holds t (a few ms either way), newest first; else the one starting
// nearest to t within a second.
static frag_t* find_start(uint64_t t) {
    frag_t *hit = NULL, *near = NULL;
    uint64_t best = NTP_MS(1000);
    for (frag_t* f = g.head; f; f = f->next) {
        if (t + NTP_TOL >= f->ntp && t < f->ntp + dur_ntp(f))
            hit = f; // the later one wins where two touch (t within 5 ms of a boundary)
        uint64_t d = f->ntp > t ? f->ntp - t : t - f->ntp;
        if (d <= best) {
            best = d;
            near = f;
        }
    }
    return hit ? hit : near;
}

static bool recording_ended(uint64_t r) {
    for (int i = 0; i < 16; i++)
        if (g.ended[i] == r && r)
            return true;
    return false;
}

// ---- public calls ----

static void* worker(void* arg);

void ingest_init(const char* userAgent, void (*onAuthFailed)(void), uint64_t (*nextFolder)(void)) {
    pthread_mutex_lock(&g.mu);
    snprintf(g.ua, sizeof g.ua, "%s", userAgent ? userAgent : "HKSV/3.0 rhkd (Thingino; Camera; 0)");
    g.onAuthFailed = onAuthFailed;
    g.nextFolder = nextFolder;
    const char* e = getenv("RHKD_INGEST_KEEP_KB");
    unsigned long kb = e && *e ? strtoul(e, NULL, 10) : 0;
    if (kb && kb < 256)
        kb = 256;
    g.keep = (size_t) (kb ? kb : RHKD_INGEST_KEEP_KB) * 1024;
    if (!g.started) {
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
        pthread_cond_init(&g.cv, &ca);
        pthread_condattr_destroy(&ca);
        pthread_attr_t at;
        pthread_attr_init(&at);
        pthread_attr_setstacksize(&at, 256 * 1024);
        g.shutdown = false;
        if (pthread_create(&g.thread, &at, worker, NULL) == 0)
            g.started = true;
        else
            LOGE("cannot start the upload thread");
        pthread_attr_destroy(&at);
    }
    pthread_mutex_unlock(&g.mu);
}

void ingest_rendition(uint64_t recording, const uint8_t* init, size_t len, const char* codecs, uint32_t width,
                      uint32_t height, uint32_t peakBps, uint32_t avgBps) {
    blob_t* b = blob_new(init, len);
    if (!b)
        return;
    pthread_mutex_lock(&g.mu);
    rend_t* r = NULL;
    for (int i = 0; i < 4; i++)
        if (g.rends[i].init && g.rends[i].recording == recording)
            r = &g.rends[i];
    if (!r) {
        r = &g.rends[g.rendNext];
        g.rendNext = (g.rendNext + 1) % 4;
    }
    blob_put(r->init);
    r->recording = recording;
    r->init = b;
    snprintf(r->codecs, sizeof r->codecs, "%s", codecs ? codecs : "");
    r->width = width;
    r->height = height;
    r->peak = peakBps;
    r->avg = avgBps;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
}

void ingest_fragment(uint64_t recording, uint64_t ntp, uint32_t durMs, const uint8_t* data, size_t len) {
    frag_t* f = calloc(1, sizeof *f);
    blob_t* b = blob_new(data, len);
    if (!f || !b) {
        free(f);
        free(b);
        return;
    }
    f->recording = recording;
    f->ntp = ntp;
    f->durMs = durMs;
    f->data = b;
    pthread_mutex_lock(&g.mu);
    f->seq = ++g.seq;
    if (g.tail)
        g.tail->next = f;
    else
        g.head = f;
    g.tail = f;
    g.nodes++;
    g.withData++;
    g.bytes += len;
    evict();
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
}

void ingest_recording_ended(uint64_t recording) {
    pthread_mutex_lock(&g.mu);
    g.ended[g.endedNext] = recording;
    g.endedNext = (g.endedNext + 1) % 16;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
}

static bool parse_url(clip_t* c, const char* url) {
    if (strncmp(url, "https://", 8) != 0)
        return false;
    const char* h = url + 8;
    const char* slash = strchr(h, '/');
    const char* end = h + strlen(h);
    const char* hostEnd = slash ? slash : end;
    size_t pl = slash ? strlen(slash) : 0;
    bool addSlash = pl == 0 || slash[pl - 1] != '/';
    if (pl + (addSlash ? 1 : 0) >= sizeof c->base)
        return false;
    const char* colon = memchr(h, ':', (size_t) (hostEnd - h));
    size_t hl = (size_t) ((colon ? colon : hostEnd) - h);
    if (hl == 0 || hl >= sizeof c->host)
        return false;
    memcpy(c->host, h, hl);
    c->host[hl] = 0;
    c->port = colon ? (uint16_t) atoi(colon + 1) : 443;
    snprintf(c->base, sizeof c->base, "%s%s", slash ? slash : "", addSlash ? "/" : "");
    return c->port != 0;
}

static void clip_free(clip_t* c) {
    if (!c)
        return;
    if (c->key) {
        mbedtls_platform_zeroize(c->key, c->keyLen);
        free(c->key);
    }
    free(c->chain);
    free(c->serverCa);
    mbedtls_platform_zeroize(c->cameraKey, sizeof c->cameraKey);
    free(c);
}

bool ingest_start(uint64_t session, uint64_t ntpStart, uint64_t folder, const ingest_creds_t* cr) {
    if (!cr || !cr->key || !cr->keyLen || !cr->cert || !cr->certLen)
        return false;
    pthread_mutex_lock(&g.mu);
    // Inside the newest clip, of the same recording: join it.
    if (g.qn) {
        clip_t* c = g.queue[g.qn - 1];
        frag_t* f = find_start(ntpStart);
        uint64_t first = c->state == CLIP_QUEUED ? c->startNtp : c->firstNtp;
        bool sameRec = !f || !c->recording || f->recording == c->recording;
        if (c->state != CLIP_FINISHING && sameRec && ntpStart + NTP_TOL >= first &&
            (c->stopNtp == UINT64_MAX || ntpStart <= c->stopNtp + NTP_TOL) && c->nsess < 8) {
            c->sessions[c->nsess++] = session;
            c->stopNtp = UINT64_MAX;
            LOGI("Start %" PRIu64 " joins the running clip (session_%" PRIu64 ")", session, c->folder);
            pthread_cond_broadcast(&g.cv);
            pthread_mutex_unlock(&g.mu);
            return true;
        }
    }
    if (g.qn == 2 || !g.started) {
        LOGE("Start %" PRIu64 ": %s", session, g.started ? "two clips are queued already" : "not initialised");
        pthread_mutex_unlock(&g.mu);
        return false;
    }
    pthread_mutex_unlock(&g.mu);

    clip_t* c = calloc(1, sizeof *c);
    if (!c)
        return false;
    if (!parse_url(c, cr->url)) {
        LOGE("Start %" PRIu64 ": the publishing point is not https://host/path/", session);
        free(c);
        return false;
    }
    c->key = malloc(cr->keyLen);
    c->chain = malloc(cr->certLen + cr->caLen);
    if (!c->key || !c->chain) {
        clip_free(c);
        return false;
    }
    memcpy(c->key, cr->key, cr->keyLen);
    c->keyLen = cr->keyLen;
    memcpy(c->chain, cr->cert, cr->certLen);
    if (cr->ca && cr->caLen)
        memcpy(c->chain + cr->certLen, cr->ca, cr->caLen);
    c->chainLen = cr->certLen + (cr->ca ? cr->caLen : 0);
    if (cr->serverCa && cr->serverCaLen) {
        if (!(c->serverCa = malloc(cr->serverCaLen))) {
            clip_free(c);
            return false;
        }
        memcpy(c->serverCa, cr->serverCa, cr->serverCaLen);
        c->serverCaLen = cr->serverCaLen;
    }
    memcpy(c->cameraKey, cr->cameraKey, 32);
    c->keyNumber = cr->keyNumber;
    c->sessions[0] = session;
    c->nsess = 1;
    c->startNtp = ntpStart;
    c->folder = folder;
    c->stopNtp = UINT64_MAX;
    c->state = CLIP_QUEUED;

    pthread_mutex_lock(&g.mu);
    bool ok = g.qn < 2;
    if (ok) {
        g.queue[g.qn++] = c;
        pthread_cond_broadcast(&g.cv);
    }
    pthread_mutex_unlock(&g.mu);
    if (!ok)
        clip_free(c);
    else
        LOGI("Start %" PRIu64 ": clip queued for session_%" PRIu64, session, folder);
    return ok;
}

void ingest_stop(uint64_t session, uint64_t ntpStop) {
    pthread_mutex_lock(&g.mu);
    bool found = false;
    for (int i = 0; i < g.qn && !found; i++) {
        clip_t* c = g.queue[i];
        for (int k = 0; k < c->nsess; k++) {
            if (c->sessions[k] != session)
                continue;
            c->sessions[k] = c->sessions[--c->nsess];
            if (c->nsess == 0) {
                c->stopNtp = ntpStop;
                c->stopAtMs = now_ms();
            }
            found = true;
            break;
        }
    }
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
    if (!found)
        LOGI("Stop for %" PRIu64 ", which is not running", session);
}

bool ingest_idle(void) {
    pthread_mutex_lock(&g.mu);
    bool idle = g.qn == 0;
    pthread_mutex_unlock(&g.mu);
    return idle;
}

void ingest_shutdown(void) {
    pthread_mutex_lock(&g.mu);
    if (!g.started) {
        pthread_mutex_unlock(&g.mu);
        return;
    }
    g.shutdown = true;
    pthread_cond_broadcast(&g.cv);
    pthread_mutex_unlock(&g.mu);
    pthread_join(g.thread, NULL);
    pthread_mutex_lock(&g.mu);
    g.started = false;
    while (g.head) {
        frag_t* f = g.head;
        g.head = f->next;
        blob_put(f->data);
        free(f);
    }
    g.tail = NULL;
    g.nodes = g.withData = 0;
    g.bytes = 0;
    for (int i = 0; i < 4; i++) {
        blob_put(g.rends[i].init);
        g.rends[i].init = NULL;
    }
    pthread_mutex_unlock(&g.mu);
}

// ---- the upload of one clip ----

typedef struct {
    clip_t* c;
    h2put_t* h2;
    const char* ca;
    uint8_t key[32];
    char kid[24];
    uint64_t folder;
    uint64_t firstNtp;
    rend_t rend; // copy; rend.init holds a reference
    struct seg {
        uint32_t durMs;
        bool gap;
    }* segs;
    size_t nseg, segCap;
    bool authFailed;
} up_t;

// One PUT under the clip folder; once more after a 503 or a broken connection. 0 ok, -1 failed, -2 auth refused.
static int put_obj(up_t* u, const char* rel, const char* ctype, const uint8_t* body, size_t len, const char* extinf) {
    char path[INGEST_URL_MAX + 128];
    snprintf(path, sizeof path, "%ssession_%" PRIu64 "/%s", u->c->base, u->folder, rel);
    const char* names[] = { "user-agent", "content-type", "x-extinf-duration" };
    const char* values[] = { g.ua, ctype, extinf };
    for (int attempt = 0; attempt < 2; attempt++) {
        if (attempt)
            sleep(1);
        if (!u->h2) {
            u->h2 = h2put_open_ca(u->c->host, u->c->port, u->ca, u->c->serverCa, u->c->serverCaLen, u->c->chain,
                                  u->c->chainLen, u->c->key, u->c->keyLen, H2_TIMEOUT_MS);
            if (!u->h2)
                continue;
        }
        int st = h2put_put(u->h2, path, names, values, extinf ? 3 : 2, body, len);
        if (st >= 200 && st < 300)
            return 0;
        if (st == 401) {
            LOGE("session_%" PRIu64 "/%s: 401, the credentials were refused", u->folder, rel);
            u->authFailed = true;
            return -2;
        }
        if (st < 0 || !h2put_usable(u->h2)) {
            h2put_close(u->h2);
            u->h2 = NULL;
        }
        if (st >= 0 && st != 503) {
            LOGE("session_%" PRIu64 "/%s answered %d", u->folder, rel, st);
            return -1;
        }
    }
    LOGE("session_%" PRIu64 "/%s: failed twice", u->folder, rel);
    return -1;
}

static int put_sealed(up_t* u, const char* rel, const char* ctype, const uint8_t* plain, size_t n, const char* extinf) {
    uint8_t* sealed = malloc(n + 32);
    if (!sealed || !hksv3_seal(u->key, plain, n, sealed)) {
        free(sealed);
        return -1;
    }
    int r = put_obj(u, rel, ctype, sealed, n + 32, extinf);
    free(sealed);
    return r;
}

static char* media_playlist(up_t* u, bool closed) {
    size_t cap = 512 + u->nseg * 64;
    char* s = malloc(cap);
    if (!s)
        return NULL;
    size_t o = (size_t) snprintf(s, cap,
                                 "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:%d\n#EXT-X-MEDIA-SEQUENCE:%d\n"
                                 "#EXT-X-PLAYLIST-TYPE:EVENT\n#EXT-X-INDEPENDENT-SEGMENTS\n"
                                 "#EXT-X-KEY:METHOD=AES-256-GCM,URI=\"hksv3:%s.key\"\n#EXT-X-MAP:URI=\"high.init\"\n",
                                 TARGET_DURATION, FIRST_SEGMENT, u->kid);
    for (size_t i = 0; i < u->nseg && o < cap; i++)
        o += (size_t) snprintf(s + o, cap - o, "#EXTINF:%u.%06u,\n%ssegment_%zu.m4s\n", u->segs[i].durMs / 1000,
                               (u->segs[i].durMs % 1000) * 1000, u->segs[i].gap ? "#EXT-X-GAP\n" : "",
                               FIRST_SEGMENT + i);
    if (closed && o < cap)
        snprintf(s + o, cap - o, "#EXT-X-ENDLIST\n");
    return s;
}

static int put_playlist(up_t* u, const char* rel, char* text) {
    if (!text)
        return -1;
    int r = put_obj(u, rel, kPlaylist, (const uint8_t*) text, strlen(text), NULL);
    free(text);
    return r;
}

// The multivariant playlist, the opening media playlist and the sealed init segment of a new folder.
static int clip_open(up_t* u) {
    u->nseg = 0;
    char date[300];
    if (!hksv3_sealed_date(u->key, u->kid, hksv3_ntp_to_unix_ms(u->firstNtp), date, sizeof date))
        return -1;
    char attrs[256];
    int o = snprintf(attrs, sizeof attrs, "BANDWIDTH=%u,AVERAGE-BANDWIDTH=%u", u->rend.peak ? u->rend.peak : 1,
                     u->rend.avg ? u->rend.avg : 1);
    if (u->rend.width && u->rend.height)
        o += snprintf(attrs + o, sizeof attrs - o, ",RESOLUTION=%ux%u", u->rend.width, u->rend.height);
    if (u->rend.codecs[0])
        snprintf(attrs + o, sizeof attrs - o, ",CODECS=\"%s\"", u->rend.codecs);
    char* mv = malloc(1024);
    if (!mv)
        return -1;
    snprintf(mv, 1024,
             "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-INDEPENDENT-SEGMENTS\n"
             "#EXT-X-SESSION-KEY:METHOD=AES-256-GCM,URI=\"hksv3:%s.key\"\n"
             "#EXT-X-SESSION-DATA:DATA-ID=\"com.apple.encrypted-datetime.timestamp\",VALUE=\"%s\"\n\n"
             "#EXT-X-STREAM-INF:%s\nhigh/index.m3u8\n",
             u->kid, date, attrs);
    char iso[25];
    hksv3_iso8601(hksv3_ntp_to_unix_ms(u->firstNtp), iso);
    LOGI("clip to https://%s/…/session_%" PRIu64 "/ from %s", u->c->host, u->folder, iso);
    int r = put_playlist(u, "index.m3u8", mv);
    if (!r)
        r = put_playlist(u, "high/index.m3u8", media_playlist(u, false));
    if (!r)
        r = put_sealed(u, "high/high.init", "video/mp4", u->rend.init->d, u->rend.init->len, NULL);
    return r;
}

static int clip_close(up_t* u) {
    uint32_t ms = 0;
    for (size_t i = 0; i < u->nseg; i++)
        ms += u->segs[i].durMs;
    int r = put_playlist(u, "high/index.m3u8", media_playlist(u, true));
    if (!r)
        LOGI("session_%" PRIu64 " closed: %zu segment(s), %" PRIu64 " ms", u->folder, u->nseg, (uint64_t) ms);
    return r;
}

static bool seg_add(up_t* u, uint32_t durMs, bool gap) {
    if (u->nseg == u->segCap) {
        size_t n = u->segCap ? u->segCap * 2 : 128;
        void* p = realloc(u->segs, n * sizeof *u->segs);
        if (!p)
            return false;
        u->segs = p;
        u->segCap = n;
    }
    u->segs[u->nseg].durMs = durMs;
    u->segs[u->nseg].gap = gap;
    u->nseg++;
    return true;
}

static void run_clip(clip_t* c) {
    up_t u = { .c = c, .folder = c->folder };
    const char* ca = getenv("RHKD_INGEST_CA");
    u.ca = ca && *ca ? ca : (access("/etc/ssl/certs/ca-certificates.crt", R_OK) == 0 ? "/etc/ssl/certs/ca-certificates.crt" : NULL);
    hksv3_content_key(c->cameraKey, u.key);
    hksv3_key_identifier(c->keyNumber, u.kid);

    // The first fragment: the one the Start names (it may not have been made yet).
    pthread_mutex_lock(&g.mu);
    int64_t deadline = now_ms() + START_WAIT_MS;
    frag_t* f;
    while (!(f = find_start(c->startNtp)) || !f->data) {
        if (f && !f->data) { // already evicted: begin at the next one still held
            frag_t* n = f->next;
            while (n && (!n->data || n->recording != f->recording))
                n = n->next;
            if (n) {
                LOGE("the fragment the Start names is gone; starting one later");
                f = n;
                break;
            }
        }
        if (g.shutdown || now_ms() > deadline) {
            pthread_mutex_unlock(&g.mu);
            LOGE("no fragment near the start the hub named");
            goto out;
        }
        wait_ms(250);
    }
    c->recording = f->recording;
    c->firstNtp = f->ntp;
    c->nextSeq = f->seq;
    c->state = CLIP_RUNNING;
    rend_t* r = NULL;
    for (int i = 0; i < 4; i++)
        if (g.rends[i].init && g.rends[i].recording == c->recording)
            r = &g.rends[i];
    if (r) {
        u.rend = *r;
        u.rend.init->refs++;
    }
    pthread_mutex_unlock(&g.mu);
    if (!r) {
        LOGE("the recording's initialization segment is missing");
        goto out;
    }
    u.firstNtp = c->firstNtp;
    if (clip_open(&u))
        goto out;

    int64_t lastUp = now_ms();
    for (;;) {
        pthread_mutex_lock(&g.mu);
        frag_t* n = g.head;
        while (n && (n->seq < c->nextSeq || n->recording != c->recording))
            n = n->next;
        if (n && n->ntp < c->stopNtp && !g.shutdown) {
            // The camera's own cut: this fragment would end past 300 s of the clip.
            if (n->ntp + dur_ntp(n) > u.firstNtp + NTP_MS(CLIP_MAX_MS)) {
                uint64_t cutNtp = n->ntp;
                pthread_mutex_unlock(&g.mu);
                if (clip_close(&u))
                    goto out;
                uint64_t next = g.nextFolder ? g.nextFolder() : 0;
                if (!next) {
                    LOGI("clip at 300 s; no folder for a continuation");
                    goto out;
                }
                pthread_mutex_lock(&g.mu);
                u.folder = c->folder = next;
                u.firstNtp = c->firstNtp = cutNtp;
                pthread_mutex_unlock(&g.mu);
                if (u.h2) { // one connection per clip
                    h2put_close(u.h2);
                    u.h2 = NULL;
                }
                LOGI("300 s: the recording carries on in session_%" PRIu64, next);
                if (clip_open(&u))
                    goto out;
                continue;
            }
            blob_t* b = n->data;
            if (b)
                b->refs++;
            uint32_t durMs = n->durMs;
            c->nextSeq = n->seq + 1;
            pthread_mutex_unlock(&g.mu);
            if (!b) {
                LOGE("session_%" PRIu64 ": segment %zu was dropped before its upload (gap)", u.folder,
                     FIRST_SEGMENT + u.nseg);
                if (!seg_add(&u, durMs, true))
                    goto out;
                continue;
            }
            char rel[64], extinf[24];
            snprintf(rel, sizeof rel, "high/segment_%zu.m4s", FIRST_SEGMENT + u.nseg);
            snprintf(extinf, sizeof extinf, "%u.%06u", durMs / 1000, (durMs % 1000) * 1000);
            int pr = put_sealed(&u, rel, "video/iso.segment", b->d, b->len, extinf);
            pthread_mutex_lock(&g.mu);
            blob_put(b);
            pthread_mutex_unlock(&g.mu);
            if (pr || !seg_add(&u, durMs, false))
                goto out;
            lastUp = now_ms();
            continue;
        }
        // Nothing to upload now.
        int64_t t = now_ms();
        bool done = false;
        if (g.shutdown)
            done = true;
        else if (c->stopNtp != UINT64_MAX)
            done = t - c->stopAtMs >= STOP_GRACE_MS;
        else if (t - lastUp > LINGER_MS && (!n || recording_ended(c->recording)))
            done = true; // no Stop came
        if (done) {
            c->state = CLIP_FINISHING;
            pthread_mutex_unlock(&g.mu);
            clip_close(&u);
            break;
        }
        wait_ms(250);
        pthread_mutex_unlock(&g.mu);
    }
out:
    if (u.h2)
        h2put_close(u.h2);
    if (u.rend.init) {
        pthread_mutex_lock(&g.mu);
        blob_put(u.rend.init);
        pthread_mutex_unlock(&g.mu);
    }
    free(u.segs);
    mbedtls_platform_zeroize(u.key, sizeof u.key);
    if (u.authFailed && g.onAuthFailed)
        g.onAuthFailed();
}

static void* worker(void* arg) {
    pthread_mutex_lock(&g.mu);
    for (;;) {
        while (!g.qn && !g.shutdown)
            pthread_cond_wait(&g.cv, &g.mu);
        if (!g.qn)
            break;
        clip_t* c = g.queue[0];
        pthread_mutex_unlock(&g.mu);
        run_clip(c);
        pthread_mutex_lock(&g.mu);
        g.queue[0] = g.queue[1];
        g.qn--;
        clip_free(c);
        pthread_cond_broadcast(&g.cv);
    }
    pthread_mutex_unlock(&g.mu);
    return NULL;
}
