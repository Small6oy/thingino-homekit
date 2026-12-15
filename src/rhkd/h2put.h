// SPDX-License-Identifier: GPL-3.0-or-later
// h2put: HTTP/2 PUT over mutual TLS (mbedTLS 2.28, TLS 1.2, ALPN "h2"), HTTP/2 framing by h2c.c.
// For HKSV3 clip uploads to Apple's ingest service, which answers HTTP/1.1 with 426.
//
// One connection, one request at a time (streams one after another). Blocking calls; every network wait is
// bounded by the timeout given to h2put_open (an inactivity limit: a slow link that still moves bytes goes on).
// Not thread safe: one thread per connection.
#ifndef RHKD_H2PUT_H
#define RHKD_H2PUT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct h2put h2put_t;

// Connects and completes the TLS handshake and the HTTP/2 preface.
// host:      DNS name (also used for SNI and certificate name checks), port: usually 443.
// ca_file:   PEM bundle that verifies the server; NULL skips verification (tests only, logged as a warning).
// cert, key: client certificate (PEM, possibly a bundle with its CA chain, or DER, possibly several DER
//            certificates back to back) and its private key (PEM or DER, SEC1 or PKCS#8). cert NULL = no client cert.
// timeout_ms: limit for each network wait (connect, handshake, each read/write). <= 0 means 15000.
// Returns NULL on failure (logged: DNS, connect, TLS alert, certificate, server did not pick h2).
// h2put_open with extra trust anchors: ca_der = DER certificates back to back (e.g. the server CAs an HKSV3
// publishing point names), trusted next to ca_file. Either may be absent; with neither, no verification.
h2put_t* h2put_open_ca(
        const char* host,
        uint16_t port,
        const char* ca_file,
        const uint8_t* ca_der,
        size_t ca_der_len,
        const uint8_t* cert,
        size_t cert_len,
        const uint8_t* key,
        size_t key_len,
        int timeout_ms);

h2put_t* h2put_open(
        const char* host,
        uint16_t port,
        const char* ca_file,
        const uint8_t* cert,
        size_t cert_len,
        const uint8_t* key,
        size_t key_len,
        int timeout_ms);

// One PUT of body[0..len) to path (absolute, e.g. "/a/b/session_3/index.m3u8"). The body is sent straight from
// the caller's buffer, which must stay valid until the call returns. Extra headers: name/value pairs (names are
// lowercased; pass user-agent and content-type here). :method, :scheme, :authority, :path and content-length are
// added. Returns the HTTP status (e.g. 201), or < 0 on error, after which the connection is dead: close and reopen.
int h2put_put(
        h2put_t* c,
        const char* path,
        const char* const* hdr_names,
        const char* const* hdr_values,
        size_t nhdr,
        const uint8_t* body,
        size_t len);

// 1 while the connection can take another request (no GOAWAY, no error), else 0.
int h2put_usable(const h2put_t* c);

// Sends GOAWAY (best effort), closes TLS and the socket, frees everything. NULL is fine.
void h2put_close(h2put_t* c);

#ifdef __cplusplus
}
#endif

#endif
