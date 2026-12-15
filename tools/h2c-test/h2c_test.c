// SPDX-License-Identifier: GPL-3.0-or-later
// Host tests for h2c.c (the HTTP/2 client engine behind h2put): HPACK decoding (RFC 7541 examples, Huffman edge
// cases, differential vectors from python-hyper's hpack encoder), the frames a server may send (good and bad),
// flow control, CONTINUATION, GOAWAY, and the request encoding (decoded back by h2c's own decoder).
//   h2c_test [vectors.txt]
#include "h2c.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define CHECK(cond, ...)                                  \
    do {                                                  \
        checks++;                                         \
        if (!(cond)) {                                    \
            fails++;                                      \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);   \
            printf(__VA_ARGS__);                          \
            printf("\n");                                 \
        }                                                 \
    } while (0)

// ---- collected header fields ----
typedef struct {
    char n[64][700];
    char v[64][700];
    size_t nl[64], vl[64];
    int count;
    uint32_t sid;
} fields_t;

static void on_header(void* ud, uint32_t sid, const char* n, size_t nl, const char* v, size_t vl) {
    fields_t* f = ud;
    if (f->count < 64 && nl < 700 && vl < 700) {
        memcpy(f->n[f->count], n, nl);
        memcpy(f->v[f->count], v, vl);
        f->nl[f->count] = nl;
        f->vl[f->count] = vl;
    }
    f->count++;
    f->sid = sid;
}

static int has(const fields_t* f, int i, const char* n, const char* v) {
    return i < f->count && f->nl[i] == strlen(n) && !memcmp(f->n[i], n, f->nl[i]) && f->vl[i] == strlen(v) &&
           !memcmp(f->v[i], v, f->vl[i]);
}

// ---- frames from the "server" ----
static size_t fr(uint8_t* o, uint8_t type, uint8_t flags, uint32_t sid, const void* p, size_t n) {
    o[0] = (uint8_t) (n >> 16);
    o[1] = (uint8_t) (n >> 8);
    o[2] = (uint8_t) n;
    o[3] = type;
    o[4] = flags;
    o[5] = (uint8_t) (sid >> 24);
    o[6] = (uint8_t) (sid >> 16);
    o[7] = (uint8_t) (sid >> 8);
    o[8] = (uint8_t) sid;
    if (n)
        memcpy(o + 9, p, n);
    return 9 + n;
}

static int feed(h2c_t* c, uint8_t type, uint8_t flags, uint32_t sid, const void* p, size_t n) {
    static uint8_t b[20000];
    size_t l = fr(b, type, flags, sid, p, n);
    return h2c_recv(c, b, l);
}

static int unhex(const char* h, uint8_t* o) {
    int n = 0;
    if (h[0] == '-')
        return 0;
    while (h[0] && h[1] && h[0] != '\n' && h[0] != ' ') {
        unsigned x;
        sscanf(h, "%2x", &x);
        o[n++] = (uint8_t) x;
        h += 2;
    }
    return n;
}

// The connection after the server's (empty) SETTINGS, with the output (preface etc.) taken away.
static void connected(h2c_t* c, fields_t* f) {
    h2c_init(c);
    c->on_header = on_header;
    c->ud = f;
    feed(c, 4, 0, 0, NULL, 0);
    size_t n;
    h2c_out(c, &n);
    h2c_sent(c, n);
}

// Parses the frames h2c queued into (type, flags, sid, payload) calls; returns how many.
typedef struct {
    uint8_t type, flags;
    uint32_t sid;
    size_t len;
    const uint8_t* p;
} oframe;
static int out_frames(h2c_t* c, oframe* of, int max, int skip_preface) {
    size_t n;
    const uint8_t* p = h2c_out(c, &n);
    size_t i = 0;
    int k = 0;
    if (skip_preface) {
        if (n < 24 || memcmp(p, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24))
            return -1;
        i = 24;
    }
    while (i + 9 <= n && k < max) {
        size_t len = (size_t) p[i] << 16 | (size_t) p[i + 1] << 8 | p[i + 2];
        of[k].type = p[i + 3];
        of[k].flags = p[i + 4];
        of[k].sid = (uint32_t) (p[i + 5] & 0x7f) << 24 | (uint32_t) p[i + 6] << 16 | (uint32_t) p[i + 7] << 8 | p[i + 8];
        of[k].len = len;
        of[k].p = p + i + 9;
        i += 9 + len;
        k++;
    }
    return i == n ? k : -1;
}

static void consume(h2c_t* c) {
    size_t n;
    h2c_out(c, &n);
    h2c_sent(c, n);
}

static const h2c_nv kReq[] = { { ":method", "PUT" },        { ":scheme", "https" },
                               { ":authority", "ingest.example.com" },
                               { ":path", "/a/b/session_1/high/segment_1001.m4s" },
                               { "content-length", "100" }, { "user-agent", "HKSV/3.0 rhkd/0.11.0 (Thingino; T; 1)" },
                               { "content-type", "video/mp4" }, { "x-extinf-duration", "4.000000" } };

static void test_huffman(void) {
    char o[64];
    // "www.example.com" (RFC 7541 C.4.1)
    const uint8_t a[] = { 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff };
    long n = h2c_huff_decode(a, sizeof a, o);
    CHECK(n == 15 && !memcmp(o, "www.example.com", 15), "huffman www.example.com (%ld)", n);
    // "no-cache" (C.4.2)
    const uint8_t b[] = { 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf };
    n = h2c_huff_decode(b, sizeof b, o);
    CHECK(n == 8 && !memcmp(o, "no-cache", 8), "huffman no-cache");
    CHECK(h2c_huff_decode(NULL, 0, o) == 0, "huffman empty");
    // '0' is 00000 (5 bits): 0x07 = 00000 111 -> "0" + 3 bits of padding (ones): fine
    const uint8_t c1[] = { 0x07 };
    CHECK(h2c_huff_decode(c1, 1, o) == 1 && o[0] == '0', "huffman 0 + 3 bit padding");
    // padding that is not all ones
    const uint8_t c2[] = { 0x00 };
    CHECK(h2c_huff_decode(c2, 1, o) < 0, "huffman zero padding refused");
    // 8 or more bits of padding: '0' then 0xff
    const uint8_t c3[] = { 0x07, 0xff };
    CHECK(h2c_huff_decode(c3, 2, o) < 0, "huffman 11 bits of padding refused");
    // EOS (30 ones) inside the string
    const uint8_t c4[] = { 0xff, 0xff, 0xff, 0xff };
    CHECK(h2c_huff_decode(c4, 4, o) < 0, "huffman EOS refused");
    // every byte value: the 8-bit '\0' code is 1111111111000 (13 bits) -> 0xff 0xc7 (with 3 padding ones)
    const uint8_t c5[] = { 0xff, 0xc7 };
    n = h2c_huff_decode(c5, 2, o);
    CHECK(n == 1 && o[0] == 0, "huffman NUL byte");
}

static void test_rfc_blocks(void) {
    h2c_t c;
    fields_t f;
    memset(&f, 0, sizeof f);
    connected(&c, &f);
    // RFC 7541 C.4: three requests with Huffman, one connection (dynamic table carries over).
    const char* blk[] = { "828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf",
                          "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf" };
    for (int i = 0; i < 3; i++) {
        uint8_t b[64];
        int n = unhex(blk[i], b);
        int32_t sid = h2c_request(&c, kReq, 2, 0);
        CHECK(sid == 1 + 2 * i, "sid %d", sid);
        memset(&f, 0, sizeof f);
        CHECK(feed(&c, 1, 0x5, (uint32_t) sid, b, (size_t) n) == 0, "C.4.%d decodes (%s)", i + 1, c.err);
        if (i == 0)
            CHECK(f.count == 4 && has(&f, 0, ":method", "GET") && has(&f, 1, ":scheme", "http") &&
                          has(&f, 2, ":path", "/") && has(&f, 3, ":authority", "www.example.com"),
                  "C.4.1 fields");
        if (i == 1)
            CHECK(f.count == 5 && has(&f, 3, ":authority", "www.example.com") && has(&f, 4, "cache-control", "no-cache"),
                  "C.4.2 fields");
        if (i == 2)
            CHECK(f.count == 5 && has(&f, 1, ":scheme", "https") && has(&f, 2, ":path", "/index.html") &&
                          has(&f, 4, "custom-key", "custom-value"),
                  "C.4.3 fields");
        CHECK(c.remote_end, "END_STREAM on HEADERS ends the response");
        h2c_end_request(&c, H2C_CANCEL);
        consume(&c);
    }
    CHECK(c.tab_size == 164 && c.tab_count == 3, "C.4.3 table size %u entries %u", c.tab_size, c.tab_count);
    h2c_free(&c);
}

// Differential vectors (gen_vectors.py). Each block arrives as HEADERS, or HEADERS + CONTINUATION pieces.
static void test_vectors(const char* path) {
    FILE* fp = fopen(path, "r");
    if (!fp) {
        printf("skip vectors (%s missing)\n", path);
        return;
    }
    static char line[300000];
    static uint8_t blk[150000], nb[1000], vb[1000];
    static fields_t f, want;
    h2c_t c;
    int have = 0, blocks = 0, conns = 0, nfields = 0;
    size_t blen = 0;
    while (fgets(line, sizeof line, fp)) {
        if (line[0] == 'C') {
            if (have)
                h2c_free(&c);
            connected(&c, &f);
            have = 1;
            conns++;
        } else if (line[0] == 'B') {
            blen = (size_t) unhex(line + 2, blk);
            memset(&want, 0, sizeof want);
        } else if (line[0] == 'H') {
            char* sp = strchr(line + 2, ' ');
            int nl = unhex(line + 2, nb), vl = unhex(sp + 1, vb);
            int i = want.count++;
            if (i < 64) {
                memcpy(want.n[i], nb, nl);
                memcpy(want.v[i], vb, vl);
                want.nl[i] = nl;
                want.vl[i] = vl;
            }
        } else if (line[0] == 'E') {
            int32_t sid = h2c_request(&c, kReq, 2, 0);
            memset(&f, 0, sizeof f);
            int rc = 0;
            size_t piece = blocks % 3 == 0 ? blen : (size_t) (blocks % 7 + 1) * 37; // also CONTINUATION
            if (piece >= blen || blen == 0) {
                rc = feed(&c, 1, 0x5, (uint32_t) sid, blk, blen);
            } else {
                for (size_t off = 0; off < blen && rc == 0; off += piece) {
                    size_t k = blen - off < piece ? blen - off : piece;
                    uint8_t fl = (uint8_t) (off + k == blen ? 0x4 : 0) | (off == 0 ? 0x1 : 0);
                    rc = feed(&c, off == 0 ? 1 : 9, fl, (uint32_t) sid, blk + off, k);
                }
            }
            int ok = rc == 0 && f.count == want.count;
            for (int i = 0; ok && i < want.count && i < 64; i++)
                ok = f.nl[i] == want.nl[i] && f.vl[i] == want.vl[i] && !memcmp(f.n[i], want.n[i], f.nl[i]) &&
                     !memcmp(f.v[i], want.v[i], f.vl[i]);
            if (!ok)
                printf("vector block %d (conn %d): rc %d (%s), %d fields vs %d\n", blocks, conns, rc,
                       c.err ? c.err : "", f.count, want.count);
            CHECK(ok, "vector block %d", blocks);
            nfields += want.count;
            blocks++;
            h2c_end_request(&c, H2C_CANCEL);
            consume(&c);
        }
    }
    if (have)
        h2c_free(&c);
    fclose(fp);
    printf("     differential vectors: %d connections, %d blocks, %d fields\n", conns, blocks, nfields);
}

static void test_connection(void) {
    h2c_t c;
    fields_t f;
    oframe of[16];

    // Preface + SETTINGS(ENABLE_PUSH 0)
    h2c_init(&c);
    int k = out_frames(&c, of, 16, 1);
    CHECK(k == 1 && of[0].type == 4 && of[0].len == 6 && of[0].p[1] == 2, "preface + SETTINGS");
    CHECK(!h2c_can_request(&c), "no request before the server's SETTINGS");
    consume(&c);
    // A PING before SETTINGS is a protocol error
    CHECK(feed(&c, 6, 0, 0, "12345678", 8) < 0 && c.err_code == H2C_PROTOCOL_ERROR, "first frame must be SETTINGS");
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 7 && of[0].p[7] == H2C_PROTOCOL_ERROR, "GOAWAY(PROTOCOL_ERROR) queued");
    h2c_free(&c);

    memset(&f, 0, sizeof f);
    connected(&c, &f);
    CHECK(h2c_can_request(&c), "can request after SETTINGS");
    // SETTINGS with values: frame size 32768, window 10, max streams 5 -> ACK
    uint8_t s[18] = { 0, 5, 0, 0, 0x80, 0, 0, 4, 0, 0, 0, 10, 0, 3, 0, 0, 0, 5 };
    CHECK(feed(&c, 4, 0, 0, s, 18) == 0, "SETTINGS");
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 4 && of[0].flags == 1 && of[0].len == 0, "SETTINGS ACK");
    CHECK(c.peer_max_frame == 32768 && c.peer_init_window == 10 && c.peer_max_streams == 5, "settings applied");
    consume(&c);
    // PING -> PING ACK with the same payload; a PING ACK gets no answer
    CHECK(feed(&c, 6, 0, 0, "abcdefgh", 8) == 0, "PING");
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 6 && of[0].flags == 1 && !memcmp(of[0].p, "abcdefgh", 8), "PING ACK");
    consume(&c);
    feed(&c, 6, 1, 0, "abcdefgh", 8);
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 0, "no answer to a PING ACK");

    // Request with a 100-byte body; stream window 10 (from SETTINGS) limits the first DATA
    int32_t sid = h2c_request(&c, kReq, sizeof kReq / sizeof kReq[0], 1);
    CHECK(sid == 1, "first stream id 1");
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 1 && of[0].flags == 0x4 && of[0].sid == 1, "HEADERS without END_STREAM");
    // Decode our own header block with a second engine
    {
        h2c_t d;
        fields_t g;
        memset(&g, 0, sizeof g);
        connected(&d, &g);
        h2c_request(&d, kReq, 1, 0);
        feed(&d, 1, 0x5, 1, of[0].p, of[0].len);
        int ok = g.count == (int) (sizeof kReq / sizeof kReq[0]);
        for (int i = 0; ok && i < g.count; i++)
            ok = has(&g, i, kReq[i].name, kReq[i].value);
        CHECK(ok, "request header block decodes to what was sent (%d fields)", g.count);
        h2c_free(&d);
    }
    consume(&c);
    uint8_t body[100];
    memset(body, 'x', sizeof body);
    CHECK(h2c_data_room(&c, 100) == 10, "room = stream window 10 (%zu)", h2c_data_room(&c, 100));
    CHECK(h2c_data(&c, body, 10, 0) == 0 && h2c_data_room(&c, 100) == 0, "window used up");
    CHECK(h2c_data(&c, body, 1, 0) < 0, "no DATA beyond the window");
    // WINDOW_UPDATE on the stream +50: room 50; on connection is not the limit
    uint8_t wu[4] = { 0, 0, 0, 50 };
    CHECK(feed(&c, 8, 0, 1, wu, 4) == 0 && h2c_data_room(&c, 100) == 50, "stream WINDOW_UPDATE");
    // SETTINGS INITIAL_WINDOW_SIZE 1000 changes the open stream's window by +990
    uint8_t s2[6] = { 0, 4, 0, 0, 0x03, 0xe8 };
    feed(&c, 4, 0, 0, s2, 6);
    CHECK(h2c_data_room(&c, 2000) == 1040, "INITIAL_WINDOW_SIZE applies to the open stream (%zu)",
          h2c_data_room(&c, 2000));
    CHECK(h2c_data(&c, body, 90, 1) == 0 && c.local_end, "last DATA with END_STREAM");
    consume(&c);
    // Response: HEADERS :status 201 (indexed :status 200? no: literal 201) then DATA with padding + END_STREAM
    const uint8_t st201[] = { 0x08, 0x03, '2', '0', '1' }; // literal without indexing, name index 8
    CHECK(feed(&c, 1, 0x4, 1, st201, sizeof st201) == 0 && c.status == 201 && !c.remote_end, "HEADERS 201");
    uint8_t pd[1 + 5 + 3] = { 3, 'h', 'e', 'l', 'l', 'o', 0, 0, 0 };
    CHECK(feed(&c, 0, 0x9, 1, pd, sizeof pd) == 0 && c.remote_end && c.errlen == 5 && !memcmp(c.errbody, "hello", 5),
          "padded DATA + END_STREAM");
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 8 && of[0].sid == 0 && of[0].p[3] == 9, "connection WINDOW_UPDATE for 9 bytes");
    h2c_end_request(&c, H2C_CANCEL);
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1, "no RST_STREAM after a normal close");
    consume(&c);

    // 1xx then final; HEADERS with priority + padding
    sid = h2c_request(&c, kReq, 4, 0);
    CHECK(sid == 3, "second stream id 3");
    const uint8_t st100[] = { 0x08, 0x03, '1', '0', '0' };
    feed(&c, 1, 0x4, 3, st100, sizeof st100);
    CHECK(c.status == 100, "1xx seen");
    uint8_t hp[1 + 5 + 1 + 2] = { 2, 0, 0, 0, 1, 16, 0x8d, 0, 0 }; // pad 2, priority, indexed 13 = :status 404
    CHECK(feed(&c, 1, 0x4 | 0x1 | 0x8 | 0x20, 3, hp, sizeof hp) == 0 && c.status == 404 && c.remote_end,
          "final 404 replaces 100 (padded, priority)");
    h2c_end_request(&c, H2C_CANCEL);
    consume(&c);

    // Answer before the body is complete: remote_end with local_end 0 -> RST_STREAM(CANCEL)
    sid = h2c_request(&c, kReq, 4, 1);
    uint8_t st401[] = { 0x08, 0x03, '4', '0', '1' };
    feed(&c, 1, 0x5, 5, st401, sizeof st401);
    CHECK(c.status == 401 && c.remote_end && !c.local_end, "early 401");
    consume(&c);
    h2c_end_request(&c, H2C_CANCEL);
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 1 && of[0].type == 3 && of[0].sid == 5 && of[0].p[3] == H2C_CANCEL, "RST_STREAM(CANCEL)");
    consume(&c);

    // CONTINUATION interrupted by another frame -> PROTOCOL_ERROR
    sid = h2c_request(&c, kReq, 4, 0);
    feed(&c, 1, 0x0, 7, st401, 2);
    CHECK(feed(&c, 6, 0, 0, "abcdefgh", 8) < 0 && c.err_code == H2C_PROTOCOL_ERROR, "interrupted header block");
    h2c_free(&c);

    // GOAWAY with last stream below ours -> refused
    connected(&c, &f);
    sid = h2c_request(&c, kReq, 4, 1);
    uint8_t ga[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(feed(&c, 7, 0, 0, ga, 8) == 0 && c.goaway && c.reset && c.rst_code == H2C_REFUSED_STREAM,
          "GOAWAY(last 0) refuses stream 1");
    CHECK(!h2c_can_request(&c), "no requests after GOAWAY");
    h2c_free(&c);
    // GOAWAY with last stream = ours: the request goes on
    connected(&c, &f);
    sid = h2c_request(&c, kReq, 4, 1);
    uint8_t ga1[8] = { 0, 0, 0, 1, 0, 0, 0, 0 };
    CHECK(feed(&c, 7, 0, 0, ga1, 8) == 0 && c.goaway && !c.reset, "GOAWAY(last 1) keeps stream 1");
    h2c_free(&c);

    // Large header block -> HEADERS + CONTINUATION
    connected(&c, &f);
    static char longpath[40000];
    memset(longpath, 'p', sizeof longpath - 1);
    longpath[0] = '/';
    h2c_nv big[] = { { ":method", "PUT" }, { ":path", longpath } };
    sid = h2c_request(&c, big, 2, 0);
    k = out_frames(&c, of, 16, 0);
    CHECK(k == 3 && of[0].type == 1 && of[0].flags == 0x1 && of[1].type == 9 && of[1].flags == 0 && of[2].type == 9 &&
                  of[2].flags == 0x4 && of[0].len == 16384,
          "40 KB header block -> HEADERS + 2 CONTINUATION (%d frames)", k);
    h2c_free(&c);
}

typedef struct {
    const char* what;
    uint8_t type, flags;
    uint32_t sid;
    const char* hex;
    uint32_t code;
} bad_t;

static void test_errors(void) {
    static const bad_t bad[] = {
        { "WINDOW_UPDATE 0", 8, 0, 0, "00000000", H2C_PROTOCOL_ERROR },
        { "WINDOW_UPDATE overflow", 8, 0, 0, "7fffffff", H2C_FLOW_CONTROL_ERROR },
        { "WINDOW_UPDATE length 3", 8, 0, 0, "000001", H2C_FRAME_SIZE_ERROR },
        { "WINDOW_UPDATE idle stream", 8, 0, 9, "00000001", H2C_PROTOCOL_ERROR },
        { "PUSH_PROMISE", 5, 4, 1, "0000000288", H2C_PROTOCOL_ERROR },
        { "DATA on stream 0", 0, 0, 0, "00", H2C_PROTOCOL_ERROR },
        { "DATA on an idle stream", 0, 0, 3, "00", H2C_PROTOCOL_ERROR },
        { "DATA on an even stream", 0, 0, 2, "00", H2C_PROTOCOL_ERROR },
        { "DATA bad padding", 0, 8, 1, "05aa", H2C_PROTOCOL_ERROR },
        { "HEADERS on stream 0", 1, 4, 0, "88", H2C_PROTOCOL_ERROR },
        { "HEADERS bad index 0", 1, 4, 1, "80", H2C_COMPRESSION_ERROR },
        { "HEADERS index beyond the table", 1, 4, 1, "be", H2C_COMPRESSION_ERROR },
        { "HEADERS literal :status 201 (accepted)", 1, 4, 1, "0803323031", 0 },
        { "HEADERS string past the end", 1, 4, 1, "08093230", H2C_COMPRESSION_ERROR },
        { "HEADERS size update > 4096", 1, 4, 1, "3fe21f", H2C_COMPRESSION_ERROR },
        { "HEADERS size update after a field", 1, 4, 1, "8820", H2C_COMPRESSION_ERROR },
        { "HEADERS integer overflow", 1, 4, 1, "ffffffffffff7f", H2C_COMPRESSION_ERROR },
        { "HEADERS bad Huffman", 1, 4, 1, "088100", H2C_COMPRESSION_ERROR },
        { "HEADERS priority too short", 1, 0x24, 1, "0000", H2C_FRAME_SIZE_ERROR },
        { "CONTINUATION alone", 9, 4, 1, "88", H2C_PROTOCOL_ERROR },
        { "SETTINGS on a stream", 4, 0, 1, "", H2C_PROTOCOL_ERROR },
        { "SETTINGS length 5", 4, 0, 0, "0004000000", H2C_FRAME_SIZE_ERROR },
        { "SETTINGS ACK with payload", 4, 1, 0, "000400000001", H2C_FRAME_SIZE_ERROR },
        { "SETTINGS ENABLE_PUSH 1", 4, 0, 0, "000200000001", H2C_PROTOCOL_ERROR },
        { "SETTINGS window > 2^31-1", 4, 0, 0, "000480000000", H2C_FLOW_CONTROL_ERROR },
        { "SETTINGS frame size 100", 4, 0, 0, "000500000064", H2C_PROTOCOL_ERROR },
        { "PING length 7", 6, 0, 0, "00000000000000", H2C_FRAME_SIZE_ERROR },
        { "PING on a stream", 6, 0, 1, "0000000000000000", H2C_PROTOCOL_ERROR },
        { "GOAWAY short", 7, 0, 0, "0000", H2C_FRAME_SIZE_ERROR },
        { "RST_STREAM length", 3, 0, 1, "00", H2C_FRAME_SIZE_ERROR },
        { "RST_STREAM idle", 3, 0, 5, "00000000", H2C_PROTOCOL_ERROR },
        { "PRIORITY length", 2, 0, 1, "00", H2C_FRAME_SIZE_ERROR },
        { "unknown frame type (ignored)", 0xfa, 0, 0, "0102", 0 },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        h2c_t c;
        fields_t f;
        memset(&f, 0, sizeof f);
        connected(&c, &f);
        h2c_request(&c, kReq, 4, 1);
        uint8_t p[64];
        int n = unhex(bad[i].hex[0] ? bad[i].hex : "-", p);
        int rc = feed(&c, bad[i].type, bad[i].flags, bad[i].sid, p, (size_t) n);
        if (bad[i].code == 0)
            CHECK(rc == 0, "%s accepted", bad[i].what);
        else
            CHECK(rc < 0 && c.err_code == bad[i].code, "%s -> %s (got rc %d, %s)", bad[i].what,
                  h2c_strerror(bad[i].code), rc, h2c_strerror(c.err_code));
        h2c_free(&c);
    }
    // Frame larger than 16384
    h2c_t c;
    fields_t f;
    connected(&c, &f);
    uint8_t hdr[9] = { 0, 0x40, 0x01, 0, 0, 0, 0, 0, 0 };
    CHECK(h2c_recv(&c, hdr, 9) < 0 && c.err_code == H2C_FRAME_SIZE_ERROR, "16385-byte frame refused");
    h2c_free(&c);
    // DATA beyond the receive windows (h2c gives them back at once, so only a server that ignores the
    // windows gets here): connection window, then stream window
    connected(&c, &f);
    h2c_request(&c, kReq, 4, 0);
    static uint8_t big[300];
    c.recv_window = 200;
    CHECK(feed(&c, 0, 0, 1, big, sizeof big) < 0 && c.err_code == H2C_FLOW_CONTROL_ERROR,
          "DATA beyond the connection window refused");
    h2c_free(&c);
    connected(&c, &f);
    h2c_request(&c, kReq, 4, 0);
    c.s_recv_window = 200;
    CHECK(feed(&c, 0, 0, 1, big, sizeof big) < 0 && c.err_code == H2C_FLOW_CONTROL_ERROR,
          "DATA beyond the stream window refused");
    h2c_free(&c);
    // Byte-by-byte delivery gives the same result as one piece
    connected(&c, &f);
    h2c_request(&c, kReq, 4, 0);
    uint8_t buf[64];
    const uint8_t st[] = { 0x08, 0x03, '2', '0', '4' };
    size_t l = fr(buf, 1, 0x5, 1, st, sizeof st);
    for (size_t i = 0; i < l; i++)
        h2c_recv(&c, buf + i, 1);
    CHECK(c.status == 204 && c.remote_end, "byte-by-byte HEADERS");
    h2c_free(&c);
}

int main(int argc, char** argv) {
    test_huffman();
    test_rfc_blocks();
    test_connection();
    test_errors();
    test_vectors(argc > 1 ? argv[1] : "out/vectors.txt");
    printf("h2c_test: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
