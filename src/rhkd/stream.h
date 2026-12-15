// RTP/SRTP H.264 or H.265 (+ Opus audio) sender fed from raptor rings.
// SPDX-License-Identifier: GPL-3.0-or-later (links raptor-ipc)
#ifndef RHKD_STREAM_H
#define RHKD_STREAM_H
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

typedef struct {
    // From SetupEndpoints
    struct sockaddr_storage videoDst; // controller address + video port
    socklen_t videoDstLen;
    int videoSock;                    // bound local UDP socket (RTP + RTCP mux)
    int audioSock;
    uint8_t videoKey[16], videoSalt[14];
    uint32_t videoSSRC;               // our SSRC
    // From SelectedRTPStreamConfiguration
    uint8_t payloadType;
    bool hevc;                        // H.265 (RFC 7798; HKSV3 mode): ring codec must be 1
    uint16_t width, height, fps;
    uint16_t maxBitrateKbps;
    uint16_t mtu;
    const char* ringName;             // "main" or "sub"

    // Audio (camera -> controller). Opus from rad's "audio" ring.
    bool audioEnabled;
    struct sockaddr_storage audioDst; // controller address + audio port
    socklen_t audioDstLen;
    uint8_t audioKey[16], audioSalt[14];
    uint32_t audioSSRC;               // our SSRC
    uint8_t audioPayloadType;
    uint8_t audioPacketMs;            // negotiated packet time (rtp time), ms
    uint32_t audioClockHz;            // RTP clock for audio timestamps (negotiated rate, or 48000)
    const char* audioRingName;        // "audio"

    // HKSV3: the camera sends under its own keys (above) and the viewer under the keys it gave in Setup Endpoints;
    // its RTCP and talk-back are checked and decrypted with these. Also honours RTCP PLI/FIR (keyframe requests).
    bool rxKeys;
    uint8_t videoRxKey[16], videoRxSalt[14];
    uint8_t audioRxKey[16], audioRxSalt[14];
} stream_params_t;

typedef struct stream stream_t;

stream_t* stream_start(const stream_params_t* p);
void stream_stop(stream_t* s);           // joins the thread and closes sockets
bool stream_finished(const stream_t* s); // true if the thread ended on its own (timeout/error)
void stream_request_idr(stream_t* s);
void stream_set_paused(stream_t* s, bool paused); // Suspend/Resume: no media while paused, IDR on resume
void stream_set_audio_muted(stream_t* s, bool muted); // muted: audio packets are not sent
int stream_ring_codec(const char* ringName);          // rss codec of a ring (0 = H.264, 111 = Opus), -1 if unavailable
typedef struct {
    uint32_t streamId; // rvd channel for video rings
    uint32_t codec;
    uint32_t width, height;
    uint32_t fps; // rounded frame rate, 0 if unknown
} stream_ring_info_t;
bool stream_ring_info(const char* ringName, stream_ring_info_t* info); // false if the ring is absent
#endif
