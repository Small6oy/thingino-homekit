// SPDX-License-Identifier: GPL-3.0-or-later
// h2c: a small HTTP/2 client protocol engine (RFC 9113, HPACK RFC 7541) for h2put's uploads. No I/O of its own:
// the caller feeds received bytes in (h2c_recv) and sends what h2c queues (h2c_out). One request at a time.
//
// What it does: connection preface and SETTINGS, request HEADERS (+CONTINUATION) with literal header fields
// (no Huffman, no dynamic table on the sending side), request DATA within the peer's flow-control windows,
// WINDOW_UPDATE for what the server sends, PING answers, RST_STREAM and GOAWAY both ways, and a full HPACK
// decoder (static + dynamic table, Huffman) for the server's header blocks, whose input is untrusted.
// Server push is turned off (SETTINGS_ENABLE_PUSH 0); a PUSH_PROMISE is a connection error.
#ifndef RHKD_H2C_H
#define RHKD_H2C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// HTTP/2 error codes (RFC 9113 section 7).
enum {
    H2C_NO_ERROR = 0x0,
    H2C_PROTOCOL_ERROR = 0x1,
    H2C_INTERNAL_ERROR = 0x2,
    H2C_FLOW_CONTROL_ERROR = 0x3,
    H2C_SETTINGS_TIMEOUT = 0x4,
    H2C_STREAM_CLOSED = 0x5,
    H2C_FRAME_SIZE_ERROR = 0x6,
    H2C_REFUSED_STREAM = 0x7,
    H2C_CANCEL = 0x8,
    H2C_COMPRESSION_ERROR = 0x9,
    H2C_CONNECT_ERROR = 0xa,
    H2C_ENHANCE_YOUR_CALM = 0xb,
    H2C_INADEQUATE_SECURITY = 0xc,
    H2C_HTTP_1_1_REQUIRED = 0xd,
};

#define H2C_MAX_FRAME 16384u     // what we accept (the default SETTINGS_MAX_FRAME_SIZE, never raised)
#define H2C_MAX_HBLOCK 65536u    // largest header block (HEADERS + CONTINUATION) we take in
#define H2C_TABLE_SIZE 4096u     // our HPACK decoder table (the default SETTINGS_HEADER_TABLE_SIZE)
#define H2C_TABLE_ENTRIES 128u   // H2C_TABLE_SIZE / 32: the most entries it can hold
#define H2C_RECV_WINDOW 65535u   // our receive windows (the default; topped up as data arrives)
#define H2C_ERRBODY 160u         // how much of a response body is kept (for the log of a refusal)

typedef struct {
    const char* name; // lowercase; pseudo-headers (":method" ...) first
    const char* value;
} h2c_nv;

typedef struct {
    char* name; // name and value share one allocation
    char* value;
    uint32_t nl, vl;
} h2c_entry;

typedef struct h2c h2c_t;
struct h2c {
    // Connection
    int dead;                  // connection error: GOAWAY queued, nothing more to do
    const char* err;           // why (static string), for the log
    uint32_t err_code;         // error code we sent, or that the peer's GOAWAY carried
    int got_settings;          // the server's first SETTINGS arrived
    int goaway;                // the server sent GOAWAY
    uint32_t goaway_last;      // its last-stream-id
    uint32_t peer_max_frame;   // SETTINGS_MAX_FRAME_SIZE
    uint32_t peer_init_window; // SETTINGS_INITIAL_WINDOW_SIZE
    uint32_t peer_max_streams; // SETTINGS_MAX_CONCURRENT_STREAMS (default: unlimited)
    int64_t send_window;       // connection send window
    int64_t recv_window;       // connection receive window
    uint32_t next_sid;         // next stream id (odd)
    uint32_t last_sid;         // highest stream id opened

    // The request in flight (sid 0: none)
    uint32_t sid;
    int local_end;          // END_STREAM sent
    int remote_end;         // END_STREAM received
    int reset;              // RST_STREAM received (or refused by GOAWAY)
    uint32_t rst_code;
    int64_t s_send_window;  // stream send window
    int64_t s_recv_window;  // stream receive window
    int status;             // final :status (0: none yet, -1: malformed)
    uint8_t errbody[H2C_ERRBODY];
    size_t errlen;

    // Optional: every decoded header field (tests). sid is the stream the header block belongs to.
    void (*on_header)(void* ud, uint32_t sid, const char* name, size_t nl, const char* value, size_t vl);
    void* ud;

    // Receiving: frame reassembly
    uint8_t rx_hdr[9];
    size_t rx_hn;
    uint32_t rx_len;
    size_t rx_n;
    uint8_t* rx_buf; // H2C_MAX_FRAME
    // Header block being collected (HEADERS then CONTINUATION)
    uint8_t* hb;
    size_t hb_len, hb_cap;
    uint32_t hb_sid;
    int hb_end_stream;
    int in_headers;

    // HPACK decoder
    h2c_entry tab[H2C_TABLE_ENTRIES]; // ring: tab[head] is the newest entry (index 62)
    uint32_t tab_head, tab_count, tab_size, tab_max;
    char* sbuf[2]; // Huffman output for name and value
    size_t scap[2];

    // Sending: bytes queued for the wire
    uint8_t* out;
    size_t out_len, out_cap, out_off;
};

// Sets up a connection and queues the client preface + SETTINGS. 0 ok, -1 out of memory.
int h2c_init(h2c_t* c);
void h2c_free(h2c_t* c);

// Takes in bytes from the server. 0 ok, -1 connection error (c->err says why; a GOAWAY is queued: send it).
int h2c_recv(h2c_t* c, const uint8_t* p, size_t n);

// Bytes waiting to be sent (*len of them), and how many of those went out.
const uint8_t* h2c_out(h2c_t* c, size_t* len);
void h2c_sent(h2c_t* c, size_t n);

// 1 when a new request may start (settings in, no GOAWAY, no error, stream ids left, no request in flight).
int h2c_can_request(const h2c_t* c);

// Queues a request's HEADERS (END_STREAM too when has_body is 0). Returns its stream id, or -1.
int32_t h2c_request(h2c_t* c, const h2c_nv* nv, size_t n, int has_body);

// How many body bytes may go in the next DATA frame now (<= max, <= the windows, <= the peer's frame size).
size_t h2c_data_room(const h2c_t* c, size_t max);

// Queues one DATA frame for the request in flight (n <= h2c_data_room), END_STREAM if end. 0 ok, -1 error.
int h2c_data(h2c_t* c, const uint8_t* p, size_t n, int end);

// The request is over: sends RST_STREAM(code) if the stream is still open on our side or theirs, forgets it.
void h2c_end_request(h2c_t* c, uint32_t code);

// Queues GOAWAY(code) (nothing more may be sent after it).
void h2c_goaway(h2c_t* c, uint32_t code);

// Name of an HTTP/2 error code.
const char* h2c_strerror(uint32_t code);

// HPACK Huffman decode (exposed for tests): returns the output length, or -1 on a bad code / padding / EOS.
// out must hold at least n * 8 / 5 + 1 bytes.
long h2c_huff_decode(const uint8_t* in, size_t n, char* out);

#ifdef __cplusplus
}
#endif

#endif
