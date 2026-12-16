// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 clip uploads (port of umfula src/homekit/ingest.rs, sized for the camera).
//
// The hub pulls the recording over the data stream and judges each fragment; at the first one worth keeping it
// writes Buffer Upload Command Start (the NTP start of the fragment BEFORE that one), later Stop. The camera
// uploads those fragments itself as an HLS clip over CMAF, sealed with AES-256-GCM, over HTTP/2 + mutual TLS
// (h2put.c), into session_<N>/ under the publishing point:
//   index.m3u8 (multivariant, session key + sealed date line), high/index.m3u8 (opening), high/high.init,
//   high/segment_1001.m4s ... (each as soon as it exists), high/index.m3u8 (closing, #EXT-X-ENDLIST).
//
// Memory: the last RHKD_INGEST_KEEP_KB of fragments (environment, else the default below; at least the newest 2
// fragments, which is what a Start needs: the fragment the hub judged plus the one before it) are kept. Fragments a
// running clip has not uploaded yet are kept up to twice that, and never fewer than 3 fragments (one being
// uploaded, one waiting, one being made), so a short upload stall costs no gap; past that the oldest become
// #EXT-X-GAP. Default 1024 KB: 2.5 fragments of 4 s at 800 kbit/s idle, a 2 MB backlog while a clip uploads.
// One worker thread, one clip at a time, one HTTP/2 connection per clip; a sealed copy of one object at a time.
// All functions are thread safe and return quickly (the worker does the network).
#ifndef RHKD_INGEST_H
#define RHKD_INGEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef RHKD_INGEST_KEEP_KB
#define RHKD_INGEST_KEEP_KB 1024
#endif

// Apple's publishing point URLs are ~770 bytes (seen 2026-12-16); 512 refused them.
#define INGEST_URL_MAX 2048

typedef struct {
    const uint8_t* key;
    size_t keyLen; // private key DER from hksv3_csr (SEC1 or PKCS#8)
    const uint8_t* cert;
    size_t certLen; // client certificate DER
    const uint8_t* ca;
    size_t caLen; // issuing CA DER (may be 0; sent as the chain if given)
    const uint8_t* serverCa;
    size_t serverCaLen; // server CAs the publishing point names (DER back to back; may be 0), trusted for the upload
    uint8_t cameraKey[32];
    uint64_t keyNumber;
    char url[INGEST_URL_MAX]; // publishing point, https://host/path/ (Apple's are ~770 bytes)
} ingest_creds_t;

// userAgent: "HKSV/3.0 <software> (<vendor>; <model>; <firmware>)".
// onAuthFailed: the service answered 401 (credentials refused): raise Needs Update. Called on the worker thread.
// nextFolder: the next session_<N> number (persisted, only ever climbs), for the camera's own cut at 300 s;
//   NULL = no own cut (the clip then just ends at 300 s and the hub's next Start opens a new one).
// Server verification uses the publishing point's server CAs plus the PEM bundle in $RHKD_INGEST_CA, else
// /etc/ssl/certs/ca-certificates.crt.
void ingest_init(const char* userAgent, void (*onAuthFailed)(void), uint64_t (*nextFolder)(void));

// A recording's initialization segment and what the multivariant playlist says about it (copied).
// codecs e.g. "hvc1.1.6.L120.b0,mp4a.40.2" (one track holds video and audio).
void ingest_rendition(uint64_t recording, const uint8_t* init, size_t len, const char* codecs, uint32_t width,
                      uint32_t height, uint32_t peakBps, uint32_t avgBps);

// Every fragment sent to the hub (prft + moof + mdat), copied. ntp: its prft time (64-bit NTP).
void ingest_fragment(uint64_t recording, uint64_t ntp, uint32_t durMs, const uint8_t* data, size_t len);

// Buffer Upload Command Start. folder = the session_<N> number to use (the Clip ID the camera answers).
// Copies creds. A Start inside a running clip of the same recording joins it (the hub's own 300 s cut,
// Stop then Start 12 ms later). false if it cannot (no fragments yet and none can come, bad URL, queue full).
bool ingest_start(uint64_t session, uint64_t ntpStart, uint64_t folder, const ingest_creds_t* creds);

// Buffer Upload Command Stop (Finalize): fragments that start before ntpStop go up, then the closing playlist.
void ingest_stop(uint64_t session, uint64_t ntpStop);

// No more fragments come for this recording (a clip without a Stop is finished 30 s later).
void ingest_recording_ended(uint64_t recording);

// true when no clip is queued or running.
bool ingest_idle(void);

// Stops the worker (a running clip is closed at once) and frees the store (tests).
void ingest_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif
