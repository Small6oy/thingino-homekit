// SPDX-License-Identifier: GPL-3.0-or-later
// h2c: small HTTP/2 client protocol engine for h2put (see h2c.h). Everything the server sends is untrusted:
// every length is checked before use, and anything malformed ends the connection with GOAWAY.
#include "h2c.h"

#include <stdlib.h>
#include <string.h>

enum { T_DATA, T_HEADERS, T_PRIORITY, T_RST, T_SETTINGS, T_PUSH, T_PING, T_GOAWAY, T_WINUP, T_CONT };
enum { F_END_STREAM = 0x1, F_ACK = 0x1, F_END_HEADERS = 0x4, F_PADDED = 0x8, F_PRIORITY = 0x20 };
#define MAX_WINDOW 0x7fffffffLL

static const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

// ---- HPACK static table (RFC 7541 appendix A) ----
static const char* const kStatic[61][2] = {
    { ":authority", "" },
    { ":method", "GET" },
    { ":method", "POST" },
    { ":path", "/" },
    { ":path", "/index.html" },
    { ":scheme", "http" },
    { ":scheme", "https" },
    { ":status", "200" },
    { ":status", "204" },
    { ":status", "206" },
    { ":status", "304" },
    { ":status", "400" },
    { ":status", "404" },
    { ":status", "500" },
    { "accept-charset", "" },
    { "accept-encoding", "gzip, deflate" },
    { "accept-language", "" },
    { "accept-ranges", "" },
    { "accept", "" },
    { "access-control-allow-origin", "" },
    { "age", "" },
    { "allow", "" },
    { "authorization", "" },
    { "cache-control", "" },
    { "content-disposition", "" },
    { "content-encoding", "" },
    { "content-language", "" },
    { "content-length", "" },
    { "content-location", "" },
    { "content-range", "" },
    { "content-type", "" },
    { "cookie", "" },
    { "date", "" },
    { "etag", "" },
    { "expect", "" },
    { "expires", "" },
    { "from", "" },
    { "host", "" },
    { "if-match", "" },
    { "if-modified-since", "" },
    { "if-none-match", "" },
    { "if-range", "" },
    { "if-unmodified-since", "" },
    { "last-modified", "" },
    { "link", "" },
    { "location", "" },
    { "max-forwards", "" },
    { "proxy-authenticate", "" },
    { "proxy-authorization", "" },
    { "range", "" },
    { "referer", "" },
    { "refresh", "" },
    { "retry-after", "" },
    { "server", "" },
    { "set-cookie", "" },
    { "strict-transport-security", "" },
    { "transfer-encoding", "" },
    { "user-agent", "" },
    { "vary", "" },
    { "via", "" },
    { "www-authenticate", "" },
};

// ---- HPACK Huffman (RFC 7541 appendix B) ----
// The code is canonical (codes of one length are consecutive, in symbol order), so the code lengths are enough:
// kHuffCount[l - 5] = how many symbols have an l-bit code, kHuffSyms = the symbols ordered by (length, symbol);
// EOS (256) is the last one.
static const uint8_t kHuffCount[26] = { 10, 26, 32, 6, 0, 5, 3, 2, 6,  2,  3,  0,  0,
                                        0,  3,  8,  13, 26, 29, 12, 4, 15, 19, 29, 0, 4 };
static const uint8_t kHuffSyms[256] = {
    48,  49,  50,  97,  99,  101, 105, 111, 115, 116, 32,  37,  45,  46,  47,  51,  52,  53,  54,  55,  56,  57,
    61,  65,  95,  98,  100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58,  66,  67,  68,  69,  70,  71,  72,
    73,  74,  75,  76,  77,  78,  79,  80,  81,  82,  83,  84,  85,  86,  87,  89,  106, 107, 113, 118, 119, 120,
    121, 122, 38,  42,  44,  59,  88,  90,  33,  34,  40,  41,  63,  39,  43,  124, 35,  62,  0,   36,  64,  91,
    93,  126, 94,  125, 60,  96,  123, 92,  195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172,
    176, 177, 179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170,
    173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232, 233, 1,   135, 137, 138, 139, 140, 141, 143, 147,
    149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191, 197, 231, 239, 9,   142,
    144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193, 200, 201, 202, 205, 210, 213,
    218, 219, 238, 240, 242, 243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250,
    251, 252, 253, 254, 2,   3,   4,   5,   6,   7,   8,   11,  12,  14,  15,  16,  17,  18,  19,  20,  21,  23,
    24,  25,  26,  27,  28,  29,  30,  31,  127, 220, 249, 10,  13,  22,
};

long h2c_huff_decode(const uint8_t* in, size_t n, char* out) {
    long o = 0;
    uint32_t code = 0; // bits of the symbol being read
    int len = 0;       // how many
    for (size_t i = 0; i < n; i++) {
        for (int b = 7; b >= 0; b--) {
            code = (code << 1) | ((in[i] >> b) & 1);
            len++;
            if (len < 5)
                continue;
            // Canonical decode: walk the lengths up to len, tracking the first code and symbol index of each.
            uint32_t first = 0;
            unsigned idx = 0;
            for (int l = 5; l <= len; l++) {
                unsigned cnt = kHuffCount[l - 5];
                if (l == len) {
                    if (code - first < cnt) {
                        unsigned s = idx + (code - first);
                        if (s >= 256)
                            return -1; // EOS inside the string
                        out[o++] = (char) kHuffSyms[s];
                        code = 0;
                        len = 0;
                    }
                    break;
                }
                first = (first + cnt) << 1;
                idx += cnt;
            }
            if (len > 30)
                return -1;
        }
    }
    // Padding: fewer than 8 bits, all ones (the start of EOS).
    if (len > 7 || code != (1u << len) - 1)
        return -1;
    return o;
}

// ---- output queue ----

static int out_reserve(h2c_t* c, size_t n) {
    if (c->out_off && c->out_off == c->out_len) {
        c->out_off = c->out_len = 0;
    }
    if (c->out_len + n <= c->out_cap)
        return 0; // (no compaction: h2c_request keeps offsets into the queue while it writes)
    size_t cap = c->out_cap ? c->out_cap : 1024;
    while (cap < c->out_len + n)
        cap *= 2;
    uint8_t* p = realloc(c->out, cap);
    if (!p)
        return -1;
    c->out = p;
    c->out_cap = cap;
    return 0;
}

static uint8_t* frame(h2c_t* c, uint8_t type, uint8_t flags, uint32_t sid, size_t len) {
    if (out_reserve(c, 9 + len))
        return NULL;
    uint8_t* h = c->out + c->out_len;
    h[0] = (uint8_t) (len >> 16);
    h[1] = (uint8_t) (len >> 8);
    h[2] = (uint8_t) len;
    h[3] = type;
    h[4] = flags;
    h[5] = (uint8_t) ((sid >> 24) & 0x7f);
    h[6] = (uint8_t) (sid >> 16);
    h[7] = (uint8_t) (sid >> 8);
    h[8] = (uint8_t) sid;
    c->out_len += 9 + len;
    return h + 9;
}

static void put32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static uint32_t get32(const uint8_t* p) {
    return (uint32_t) p[0] << 24 | (uint32_t) p[1] << 16 | (uint32_t) p[2] << 8 | p[3];
}

static void window_update(h2c_t* c, uint32_t sid, uint32_t inc) {
    uint8_t* p = frame(c, T_WINUP, 0, sid, 4);
    if (p)
        put32(p, inc);
}

void h2c_goaway(h2c_t* c, uint32_t code) {
    uint8_t* p = frame(c, T_GOAWAY, 0, 0, 8);
    if (p) {
        put32(p, 0); // we accept no server-initiated streams
        put32(p + 4, code);
    }
}

static int conn_error(h2c_t* c, uint32_t code, const char* why) {
    if (!c->dead) {
        c->dead = 1;
        c->err = why;
        c->err_code = code;
        h2c_goaway(c, code);
    }
    return -1;
}

const char* h2c_strerror(uint32_t code) {
    static const char* const k[] = { "NO_ERROR",         "PROTOCOL_ERROR",      "INTERNAL_ERROR",
                                     "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT",  "STREAM_CLOSED",
                                     "FRAME_SIZE_ERROR", "REFUSED_STREAM",      "CANCEL",
                                     "COMPRESSION_ERROR", "CONNECT_ERROR",      "ENHANCE_YOUR_CALM",
                                     "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED" };
    return code < sizeof k / sizeof k[0] ? k[code] : "unknown error";
}

// ---- setup ----

int h2c_init(h2c_t* c) {
    memset(c, 0, sizeof *c);
    c->peer_max_frame = 16384;
    c->peer_init_window = 65535;
    c->peer_max_streams = 0xffffffffu;
    c->send_window = 65535;
    c->recv_window = H2C_RECV_WINDOW;
    c->next_sid = 1;
    c->tab_max = H2C_TABLE_SIZE;
    c->rx_buf = malloc(H2C_MAX_FRAME);
    if (!c->rx_buf || out_reserve(c, 64))
        return -1;
    memcpy(c->out, kPreface, 24);
    c->out_len = 24;
    // SETTINGS: no push. Everything else stays at its default (table 4096, window 65535, frame 16384).
    uint8_t* p = frame(c, T_SETTINGS, 0, 0, 6);
    if (!p)
        return -1;
    p[0] = 0;
    p[1] = 2; // SETTINGS_ENABLE_PUSH
    put32(p + 2, 0);
    return 0;
}

static void tab_clear(h2c_t* c) {
    for (uint32_t i = 0; i < c->tab_count; i++)
        free(c->tab[(c->tab_head + i) % H2C_TABLE_ENTRIES].name);
    c->tab_count = 0;
    c->tab_size = 0;
}

void h2c_free(h2c_t* c) {
    if (!c)
        return;
    tab_clear(c);
    free(c->rx_buf);
    free(c->hb);
    free(c->sbuf[0]);
    free(c->sbuf[1]);
    free(c->out);
    memset(c, 0, sizeof *c);
}

const uint8_t* h2c_out(h2c_t* c, size_t* len) {
    *len = c->out_len - c->out_off;
    return c->out + c->out_off;
}

void h2c_sent(h2c_t* c, size_t n) {
    c->out_off += n;
    if (c->out_off >= c->out_len)
        c->out_off = c->out_len = 0;
}

// ---- HPACK decoder ----

// Integer with an n-bit prefix. 0 ok, -1 truncated or too large.
static int hp_int(const uint8_t** p, const uint8_t* end, int n, uint32_t* v) {
    uint32_t mask = (1u << n) - 1, x = **p & mask;
    (*p)++;
    if (x < mask) {
        *v = x;
        return 0;
    }
    for (int shift = 0;; shift += 7) {
        if (*p >= end || shift > 21)
            return -1;
        uint8_t b = *(*p)++;
        x += (uint32_t) (b & 0x7f) << shift;
        if (!(b & 0x80))
            break;
    }
    if (x > 0x7fffffffu)
        return -1;
    *v = x;
    return 0;
}

// String literal into *s/*l (points into the block, or into c->sbuf[which] when Huffman coded).
static int hp_str(h2c_t* c, const uint8_t** p, const uint8_t* end, int which, const char** s, uint32_t* l) {
    if (*p >= end)
        return -1;
    int huff = **p & 0x80;
    uint32_t n;
    if (hp_int(p, end, 7, &n) || n > (size_t) (end - *p))
        return -1;
    if (!huff) {
        *s = (const char*) *p;
        *l = n;
    } else {
        size_t need = (size_t) n * 8 / 5 + 1;
        if (need > c->scap[which]) {
            char* b = realloc(c->sbuf[which], need);
            if (!b)
                return -1;
            c->sbuf[which] = b;
            c->scap[which] = need;
        }
        long o = h2c_huff_decode(*p, n, c->sbuf[which]);
        if (o < 0)
            return -1;
        *s = c->sbuf[which];
        *l = (uint32_t) o;
    }
    *p += n;
    return 0;
}

static void tab_evict(h2c_t* c, uint32_t max) {
    while (c->tab_count && c->tab_size > max) {
        h2c_entry* e = &c->tab[(c->tab_head + c->tab_count - 1) % H2C_TABLE_ENTRIES]; // the oldest
        c->tab_size -= e->nl + e->vl + 32;
        free(e->name);
        e->name = e->value = NULL;
        c->tab_count--;
    }
}

static int tab_add(h2c_t* c, const char* n, uint32_t nl, const char* v, uint32_t vl) {
    uint64_t sz = (uint64_t) nl + vl + 32;
    if (sz > c->tab_max) { // too big for the table: it ends up empty (RFC 7541 4.4)
        tab_evict(c, 0);
        return 0;
    }
    // Copy first: the name may point into an entry that the eviction below frees (RFC 7541 4.4).
    char* b = malloc((size_t) nl + vl + 1);
    if (!b)
        return -1;
    memcpy(b, n, nl);
    memcpy(b + nl, v, vl);
    tab_evict(c, c->tab_max - (uint32_t) sz);
    c->tab_head = (c->tab_head + H2C_TABLE_ENTRIES - 1) % H2C_TABLE_ENTRIES;
    h2c_entry* e = &c->tab[c->tab_head];
    e->name = b;
    e->value = b + nl;
    e->nl = nl;
    e->vl = vl;
    c->tab_count++;
    c->tab_size += (uint32_t) sz;
    return 0;
}

// Header field by index (1-based, static then dynamic). 0 ok, -1 no such index.
static int tab_get(const h2c_t* c, uint32_t i, const char** n, uint32_t* nl, const char** v, uint32_t* vl) {
    if (i == 0)
        return -1;
    if (i <= 61) {
        *n = kStatic[i - 1][0];
        *v = kStatic[i - 1][1];
        *nl = (uint32_t) strlen(*n);
        *vl = (uint32_t) strlen(*v);
        return 0;
    }
    i -= 62;
    if (i >= c->tab_count)
        return -1;
    const h2c_entry* e = &c->tab[(c->tab_head + i) % H2C_TABLE_ENTRIES];
    *n = e->name;
    *nl = e->nl;
    *v = e->value;
    *vl = e->vl;
    return 0;
}

static void emit(h2c_t* c, uint32_t sid, const char* n, uint32_t nl, const char* v, uint32_t vl) {
    if (c->on_header)
        c->on_header(c->ud, sid, n, nl, v, vl);
    if (sid != c->sid || sid == 0 || nl != 7 || memcmp(n, ":status", 7) != 0)
        return;
    int st = -1;
    if (vl == 3 && v[0] >= '1' && v[0] <= '9' && v[1] >= '0' && v[1] <= '9' && v[2] >= '0' && v[2] <= '9')
        st = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
    if (st < 0 || st >= 200 || c->status <= 0) // a 1xx answer is replaced by the final one
        c->status = st;
}

static int hpack_decode(h2c_t* c, uint32_t sid, const uint8_t* p, size_t len) {
    const uint8_t* end = p + len;
    int fields = 0;
    while (p < end) {
        uint8_t b = *p;
        const char *n, *v;
        uint32_t nl, vl, idx;
        if (b & 0x80) { // indexed field
            if (hp_int(&p, end, 7, &idx) || tab_get(c, idx, &n, &nl, &v, &vl))
                return -1;
            emit(c, sid, n, nl, v, vl);
            fields++;
        } else if ((b & 0xe0) == 0x20) { // dynamic table size update: only before the first field
            if (fields || hp_int(&p, end, 5, &idx) || idx > H2C_TABLE_SIZE)
                return -1;
            c->tab_max = idx;
            tab_evict(c, idx);
        } else { // literal: with incremental indexing (01), without (0000) or never indexed (0001)
            int incr = (b & 0xc0) == 0x40;
            if (hp_int(&p, end, incr ? 6 : 4, &idx))
                return -1;
            if (idx) {
                const char* sv;
                uint32_t svl;
                if (tab_get(c, idx, &n, &nl, &sv, &svl))
                    return -1;
            } else if (hp_str(c, &p, end, 0, &n, &nl)) {
                return -1;
            }
            if (hp_str(c, &p, end, 1, &v, &vl))
                return -1;
            emit(c, sid, n, nl, v, vl);
            if (incr && tab_add(c, n, nl, v, vl))
                return -1;
            fields++;
        }
    }
    return 0;
}

// ---- receiving ----

// A stream id the server talks about: ours (odd, opened by us) or not.
static int idle_stream(const h2c_t* c, uint32_t sid) {
    return sid > c->last_sid || !(sid & 1);
}

static int header_block_done(h2c_t* c) {
    c->in_headers = 0;
    if (c->hb_len && hpack_decode(c, c->hb_sid, c->hb, c->hb_len))
        return conn_error(c, H2C_COMPRESSION_ERROR, "bad HPACK header block");
    if (c->hb_sid == c->sid && c->sid) {
        if (c->hb_end_stream)
            c->remote_end = 1;
    }
    c->hb_len = 0;
    return 0;
}

static int hb_append(h2c_t* c, const uint8_t* p, size_t n) {
    if (c->hb_len + n > H2C_MAX_HBLOCK)
        return conn_error(c, H2C_ENHANCE_YOUR_CALM, "header block too large");
    if (c->hb_len + n > c->hb_cap) {
        size_t cap = c->hb_cap ? c->hb_cap : 1024;
        while (cap < c->hb_len + n)
            cap *= 2;
        uint8_t* b = realloc(c->hb, cap);
        if (!b)
            return conn_error(c, H2C_INTERNAL_ERROR, "out of memory");
        c->hb = b;
        c->hb_cap = cap;
    }
    if (n)
        memcpy(c->hb + c->hb_len, p, n);
    c->hb_len += n;
    return 0;
}

// Strips the padding of a DATA/HEADERS payload. 0 ok, -1 bad padding.
static int unpad(uint8_t flags, const uint8_t** p, size_t* n) {
    if (!(flags & F_PADDED))
        return 0;
    if (*n < 1)
        return -1;
    size_t pad = (*p)[0];
    if (pad > *n - 1)
        return -1;
    (*p)++;
    *n -= 1 + pad;
    return 0;
}

static int on_settings(h2c_t* c, uint8_t flags, const uint8_t* p, size_t n) {
    if (flags & F_ACK) {
        if (n)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "SETTINGS ack with a payload");
        return 0;
    }
    if (n % 6)
        return conn_error(c, H2C_FRAME_SIZE_ERROR, "SETTINGS length not a multiple of 6");
    for (size_t i = 0; i < n; i += 6) {
        uint16_t id = (uint16_t) (p[i] << 8 | p[i + 1]);
        uint32_t v = get32(p + i + 2);
        switch (id) {
        case 2: // ENABLE_PUSH: a server may only send 0
            if (v != 0)
                return conn_error(c, H2C_PROTOCOL_ERROR, "server sent ENABLE_PUSH != 0");
            break;
        case 3:
            c->peer_max_streams = v;
            break;
        case 4: // INITIAL_WINDOW_SIZE: applies to open streams by the difference
            if (v > MAX_WINDOW)
                return conn_error(c, H2C_FLOW_CONTROL_ERROR, "INITIAL_WINDOW_SIZE too large");
            if (c->sid) {
                c->s_send_window += (int64_t) v - c->peer_init_window;
                if (c->s_send_window > MAX_WINDOW)
                    return conn_error(c, H2C_FLOW_CONTROL_ERROR, "stream window overflow");
            }
            c->peer_init_window = v;
            break;
        case 5:
            if (v < 16384 || v > 16777215)
                return conn_error(c, H2C_PROTOCOL_ERROR, "bad MAX_FRAME_SIZE");
            c->peer_max_frame = v;
            break;
        default: // HEADER_TABLE_SIZE (our encoder uses no table), MAX_HEADER_LIST_SIZE, unknown: ignored
            break;
        }
    }
    c->got_settings = 1;
    frame(c, T_SETTINGS, F_ACK, 0, 0);
    return 0;
}

static int on_frame(h2c_t* c) {
    const uint8_t* h = c->rx_hdr;
    uint8_t type = h[3], flags = h[4];
    uint32_t sid = get32(h + 5) & 0x7fffffffu;
    const uint8_t* p = c->rx_buf;
    size_t n = c->rx_len;

    if (c->in_headers && (type != T_CONT || sid != c->hb_sid))
        return conn_error(c, H2C_PROTOCOL_ERROR, "header block interrupted");
    if (!c->got_settings && (type != T_SETTINGS || (flags & F_ACK)))
        return conn_error(c, H2C_PROTOCOL_ERROR, "first frame is not SETTINGS");

    switch (type) {
    case T_DATA: {
        if (sid == 0 || idle_stream(c, sid))
            return conn_error(c, H2C_PROTOCOL_ERROR, "DATA on an idle stream");
        if ((int64_t) n > c->recv_window)
            return conn_error(c, H2C_FLOW_CONTROL_ERROR, "DATA beyond the connection window");
        c->recv_window -= n;
        int ours = sid == c->sid && !c->remote_end && !c->reset;
        if (ours) {
            if ((int64_t) n > c->s_recv_window)
                return conn_error(c, H2C_FLOW_CONTROL_ERROR, "DATA beyond the stream window");
            c->s_recv_window -= n;
        }
        size_t flow = n;
        if (unpad(flags, &p, &n))
            return conn_error(c, H2C_PROTOCOL_ERROR, "bad DATA padding");
        if (ours) {
            size_t k = H2C_ERRBODY - c->errlen;
            if (k > n)
                k = n;
            memcpy(c->errbody + c->errlen, p, k);
            c->errlen += k;
            if (flags & F_END_STREAM)
                c->remote_end = 1;
        }
        // Give the window back at once (responses are small; this keeps the server from ever stalling).
        if (flow) {
            window_update(c, 0, (uint32_t) flow);
            c->recv_window += flow;
            if (ours && !c->remote_end) {
                window_update(c, sid, (uint32_t) flow);
                c->s_recv_window += flow;
            }
        }
        return 0;
    }
    case T_HEADERS:
        if (sid == 0 || idle_stream(c, sid))
            return conn_error(c, H2C_PROTOCOL_ERROR, "HEADERS on an idle stream");
        if (unpad(flags, &p, &n))
            return conn_error(c, H2C_PROTOCOL_ERROR, "bad HEADERS padding");
        if (flags & F_PRIORITY) {
            if (n < 5)
                return conn_error(c, H2C_FRAME_SIZE_ERROR, "HEADERS too short for its priority");
            p += 5;
            n -= 5;
        }
        c->hb_sid = sid;
        c->hb_end_stream = flags & F_END_STREAM;
        c->hb_len = 0;
        if (hb_append(c, p, n))
            return -1;
        if (flags & F_END_HEADERS)
            return header_block_done(c);
        c->in_headers = 1;
        return 0;
    case T_CONT:
        if (!c->in_headers)
            return conn_error(c, H2C_PROTOCOL_ERROR, "CONTINUATION without HEADERS");
        if (hb_append(c, p, n))
            return -1;
        return (flags & F_END_HEADERS) ? header_block_done(c) : 0;
    case T_PRIORITY:
        if (sid == 0)
            return conn_error(c, H2C_PROTOCOL_ERROR, "PRIORITY on stream 0");
        if (n != 5)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "PRIORITY length");
        return 0;
    case T_RST:
        if (sid == 0 || idle_stream(c, sid))
            return conn_error(c, H2C_PROTOCOL_ERROR, "RST_STREAM on an idle stream");
        if (n != 4)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "RST_STREAM length");
        if (sid == c->sid) {
            c->reset = 1;
            c->rst_code = get32(p);
        }
        return 0;
    case T_SETTINGS:
        if (sid != 0)
            return conn_error(c, H2C_PROTOCOL_ERROR, "SETTINGS on a stream");
        return on_settings(c, flags, p, n);
    case T_PUSH:
        return conn_error(c, H2C_PROTOCOL_ERROR, "PUSH_PROMISE with push turned off");
    case T_PING:
        if (sid != 0)
            return conn_error(c, H2C_PROTOCOL_ERROR, "PING on a stream");
        if (n != 8)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "PING length");
        if (!(flags & F_ACK)) {
            uint8_t* o = frame(c, T_PING, F_ACK, 0, 8);
            if (o)
                memcpy(o, p, 8);
        }
        return 0;
    case T_GOAWAY:
        if (sid != 0)
            return conn_error(c, H2C_PROTOCOL_ERROR, "GOAWAY on a stream");
        if (n < 8)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "GOAWAY length");
        c->goaway = 1;
        c->goaway_last = get32(p) & 0x7fffffffu;
        c->err_code = get32(p + 4);
        if (c->sid > c->goaway_last && !c->remote_end) { // not processed: safe to send again elsewhere
            c->reset = 1;
            c->rst_code = H2C_REFUSED_STREAM;
        }
        return 0;
    case T_WINUP: {
        if (n != 4)
            return conn_error(c, H2C_FRAME_SIZE_ERROR, "WINDOW_UPDATE length");
        uint32_t inc = get32(p) & 0x7fffffffu;
        if (inc == 0)
            return conn_error(c, H2C_PROTOCOL_ERROR, "WINDOW_UPDATE of 0");
        if (sid == 0) {
            c->send_window += inc;
            if (c->send_window > MAX_WINDOW)
                return conn_error(c, H2C_FLOW_CONTROL_ERROR, "connection window overflow");
        } else if (idle_stream(c, sid)) {
            return conn_error(c, H2C_PROTOCOL_ERROR, "WINDOW_UPDATE on an idle stream");
        } else if (sid == c->sid) {
            c->s_send_window += inc;
            if (c->s_send_window > MAX_WINDOW)
                return conn_error(c, H2C_FLOW_CONTROL_ERROR, "stream window overflow");
        }
        return 0;
    }
    default: // unknown frame types are ignored (RFC 9113 4.1)
        return 0;
    }
}

int h2c_recv(h2c_t* c, const uint8_t* p, size_t n) {
    while (n) {
        if (c->dead)
            return -1;
        if (c->rx_hn < 9) {
            size_t k = 9 - c->rx_hn;
            if (k > n)
                k = n;
            memcpy(c->rx_hdr + c->rx_hn, p, k);
            c->rx_hn += k;
            p += k;
            n -= k;
            if (c->rx_hn < 9)
                break;
            c->rx_len = (uint32_t) c->rx_hdr[0] << 16 | (uint32_t) c->rx_hdr[1] << 8 | c->rx_hdr[2];
            c->rx_n = 0;
            if (c->rx_len > H2C_MAX_FRAME)
                return conn_error(c, H2C_FRAME_SIZE_ERROR, "frame larger than 16384 bytes");
        }
        size_t k = c->rx_len - c->rx_n;
        if (k > n)
            k = n;
        memcpy(c->rx_buf + c->rx_n, p, k);
        c->rx_n += k;
        p += k;
        n -= k;
        if (c->rx_n == c->rx_len) {
            c->rx_hn = 0;
            if (on_frame(c))
                return -1;
        }
    }
    return c->dead ? -1 : 0;
}

// ---- sending ----

int h2c_can_request(const h2c_t* c) {
    return !c->dead && !c->goaway && c->got_settings && c->sid == 0 && c->next_sid <= 0x7fffffffu &&
           c->peer_max_streams > 0;
}

static int hp_put_int(h2c_t* c, uint8_t first, int n, uint32_t v) {
    if (out_reserve(c, 6))
        return -1;
    uint8_t* o = c->out + c->out_len;
    uint32_t mask = (1u << n) - 1;
    size_t k = 0;
    if (v < mask) {
        o[k++] = first | (uint8_t) v;
    } else {
        o[k++] = first | (uint8_t) mask;
        v -= mask;
        while (v >= 128) {
            o[k++] = (uint8_t) (v | 0x80);
            v >>= 7;
        }
        o[k++] = (uint8_t) v;
    }
    c->out_len += k;
    return 0;
}

static int hp_put_str(h2c_t* c, const char* s) {
    size_t l = strlen(s);
    if (l > 0x7fffffff || hp_put_int(c, 0, 7, (uint32_t) l) || out_reserve(c, l))
        return -1;
    memcpy(c->out + c->out_len, s, l);
    c->out_len += l;
    return 0;
}

// The header block goes straight into the output queue after a HEADERS frame header, which is filled in
// afterwards; a block larger than the peer's frame size is then cut into HEADERS + CONTINUATION frames.
int32_t h2c_request(h2c_t* c, const h2c_nv* nv, size_t n, int has_body) {
    if (!h2c_can_request(c))
        return -1;
    uint32_t sid = c->next_sid;
    if (out_reserve(c, 9))
        return -1;
    size_t hpos = c->out_len;
    c->out_len += 9;
    for (size_t i = 0; i < n; i++) {
        const char* name = nv[i].name;
        if (!strcmp(name, ":scheme") && !strcmp(nv[i].value, "https")) {
            if (hp_put_int(c, 0x80, 7, 7)) // indexed: :scheme https
                goto fail;
            continue;
        }
        uint32_t idx = 0;
        for (uint32_t k = 0; k < 61 && !idx; k++)
            if (!strcmp(kStatic[k][0], name))
                idx = k + 1;
        // Literal without indexing; name by index when the static table has it.
        if (hp_put_int(c, 0x00, 4, idx) || (!idx && hp_put_str(c, name)) || hp_put_str(c, nv[i].value))
            goto fail;
    }
    size_t blen = c->out_len - hpos - 9;
    size_t fmax = c->peer_max_frame < H2C_MAX_FRAME ? c->peer_max_frame : H2C_MAX_FRAME;
    uint8_t* h = c->out + hpos;
    uint8_t endst = has_body ? 0 : F_END_STREAM;
    if (blen <= fmax) {
        h[0] = (uint8_t) (blen >> 16);
        h[1] = (uint8_t) (blen >> 8);
        h[2] = (uint8_t) blen;
        h[3] = T_HEADERS;
        h[4] = F_END_HEADERS | endst;
        put32(h + 5, sid);
    } else { // rare: re-frame the block in fmax pieces
        uint8_t* blk = malloc(blen);
        if (!blk)
            goto fail;
        memcpy(blk, h + 9, blen);
        c->out_len = hpos;
        for (size_t off = 0; off < blen;) {
            size_t k = blen - off < fmax ? blen - off : fmax;
            int last = off + k == blen;
            uint8_t fl = (uint8_t) ((last ? F_END_HEADERS : 0) | (off == 0 ? endst : 0));
            uint8_t* o = frame(c, off == 0 ? T_HEADERS : T_CONT, fl, sid, k);
            if (!o) {
                free(blk);
                goto fail;
            }
            memcpy(o, blk + off, k);
            off += k;
        }
        free(blk);
    }
    c->next_sid += 2;
    c->last_sid = sid;
    c->sid = sid;
    c->local_end = !has_body;
    c->remote_end = 0;
    c->reset = 0;
    c->rst_code = 0;
    c->s_send_window = c->peer_init_window;
    c->s_recv_window = H2C_RECV_WINDOW;
    c->status = 0;
    c->errlen = 0;
    return (int32_t) sid;
fail:
    c->out_len = hpos;
    return -1;
}

size_t h2c_data_room(const h2c_t* c, size_t max) {
    if (!c->sid || c->local_end || c->reset || c->dead)
        return 0;
    int64_t w = c->send_window < c->s_send_window ? c->send_window : c->s_send_window;
    if (w <= 0)
        return 0;
    size_t r = max;
    if ((uint64_t) w < r)
        r = (size_t) w;
    size_t fmax = c->peer_max_frame < H2C_MAX_FRAME ? c->peer_max_frame : H2C_MAX_FRAME;
    return r < fmax ? r : fmax;
}

int h2c_data(h2c_t* c, const uint8_t* p, size_t n, int end) {
    if (!c->sid || c->local_end || n > h2c_data_room(c, n) || (n == 0 && !end))
        return -1;
    uint8_t* o = frame(c, T_DATA, end ? F_END_STREAM : 0, c->sid, n);
    if (!o)
        return -1;
    if (n)
        memcpy(o, p, n);
    c->send_window -= n;
    c->s_send_window -= n;
    if (end)
        c->local_end = 1;
    return 0;
}

void h2c_end_request(h2c_t* c, uint32_t code) {
    if (!c->sid)
        return;
    if (!c->dead && !c->reset && !(c->local_end && c->remote_end)) {
        uint8_t* o = frame(c, T_RST, 0, c->sid, 4);
        if (o)
            put32(o, code);
    }
    c->sid = 0;
}
