// SPDX-License-Identifier: GPL-3.0-or-later
//
// HomeKit Secure Video 3 services (RHKD_MODE=hksv3). See hksv3.h for the instance IDs.
//
// Behaviour ported from umfula src/homekit/camera.rs and hksv3.rs (the HKSV3 camera), with characteristic types,
// permissions and value layouts as HAP-NodeJS beta-2.4.0 defines them (guides/HKSV3Protocol.md):
//  - Live view: the viewer writes Setup Endpoints on the multi-tier service; the camera answers with keys and SSRCs
//    of its own (the viewer keeps sending, RTCP and talk-back, under the keys it gave), then RTP Streaming Control
//    Start names a video tier and the audio tier. Video is H.265 (RFC 7798, payload type 99) from the tier's
//    raptor ring as it is; audio Opus 20 ms at a 48 kHz RTP clock (payload type 110). Up to six views at once.
//  - Provisioning: CSR (fresh P-256 key), Certificate, Camera Key, Publishing Point, kept in key-value store domain
//    0x01. Needs Update when something is missing, in the certificate's last week (53 days), or after a 401.
//  - Recording: the hub pulls fMP4 over the data stream as before (recorder.c adds prft and hvc1); its Buffer Upload
//    Command Start/Stop make the camera upload the named fragments as an HLS clip (ingest.c).
//  - Writes with a write response (RTP Streaming Control, Buffer Upload Command, CSR): HomeKitADK reads the
//    characteristic right after the write, so the answer is kept for that one read.

#include "hksv3.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "HAPUUID.h"
#include "hksv3_crypto.h"
#include "hksv3_proto.h"
#include "ingest.h"
#include "opmode.h"
#include "rss_ipc.h"
#include "stream.h"
#include "tlvb.h"
#include "version.h"

static const HAPLogObject logObject = { .subsystem = "rhkd", .category = "HKSV3" };

extern const HAPAccessory* AppGetAccessoryInfo(void);

#define kKVSDomain ((HAPPlatformKeyValueStoreDomain) 0x01) // hksv3_proto.h keys 0x10..0x18
#define kMtSessions 6
#define kStatusRecheckMs (60 * 1000)

enum { kSetup_Success = 0, kSetup_Busy = 1, kSetup_Error = 2 };

typedef struct {
    bool used;
    uint8_t sid[16];
    stream_params_t pending; // sockets, keys, addresses from Setup Endpoints (owned until the stream starts)
    stream_t* stream;
    HAPSessionRef* session;
} mt_t;

static struct {
    bool mode, modeKnown;
    HAPAccessoryServerRef* server;
    HAPPlatformKeyValueStoreRef kvs;
    pthread_mutex_t kvLock; // provisioning: the HAP run loop and the uploader's thread (folder numbers, 401)
    hksv3_kv_t kv;
    uint8_t switches;
    hksv3_tier_t tiers[HKSV3_MAX_TIERS];
    size_t ntiers;
    uint16_t sensorW, sensorH;
    char seed[24]; // the accessory's device ID: UUIDs of the sensor and the tiers
    bool micMuted;
    mt_t mt[kMtSessions];
    uint8_t setupResponse[512];
    size_t setupResponseLen;
    // write responses, read once right after their write
    uint8_t controlResponse[64];
    size_t controlResponseLen;
    uint8_t uploadResponse[16];
    size_t uploadResponseLen;
    uint8_t csrResponse[768];
    size_t csrResponseLen;
    bool needsUpdate;
    HAPTime lastStatusCheck;
} h = { .kvLock = PTHREAD_MUTEX_INITIALIZER };

static const HAPCharacteristic* const kStatusActiveChar;
static const HAPCharacteristic* const kCertStatusChar;
static const HAPCharacteristic* const kKeyIdChar;

// ---------------------------------------------------------------------------------------------------------------------
// Key-value store (domain 0x01)

static bool KvGet(void* ctx HAP_UNUSED, uint8_t key, uint8_t* buf, size_t cap, size_t* len) {
    bool found = false;
    size_t n = 0;
    if (HAPPlatformKeyValueStoreGet(h.kvs, kKVSDomain, key, buf, cap, &n, &found) || !found)
        return false;
    *len = n;
    return true;
}

static bool KvSet(void* ctx HAP_UNUSED, uint8_t key, const uint8_t* buf, size_t len) {
    if (HAPPlatformKeyValueStoreSet(h.kvs, kKVSDomain, key, buf, len)) {
        HAPLogError(&logObject, "could not store key 0x%02X", key);
        return false;
    }
    return true;
}

static void KvDel(void* ctx HAP_UNUSED, uint8_t key) {
    if (HAPPlatformKeyValueStoreRemove(h.kvs, kKVSDomain, key))
        HAPLogError(&logObject, "could not remove key 0x%02X", key);
}

static uint64_t NowS(void) {
    return (uint64_t) time(NULL);
}

// ---------------------------------------------------------------------------------------------------------------------
// Helpers

bool hksv3_mode(void) {
    if (!h.modeKnown) {
        const char* m = getenv("RHKD_MODE");
        h.mode = m && strcmp(m, "hksv3") == 0;
        h.modeKnown = true;
    }
    return h.mode;
}

static bool MtActive(void) {
    return (h.switches & HKSV3_SW_STREAMING) && (h.switches & HKSV3_SW_RTP) && opmode_homekit_active();
}

static void Raise(const HAPCharacteristic* c, const HAPService* s) {
    if (h.server)
        HAPAccessoryServerRaiseEvent(h.server, c, s, AppGetAccessoryInfo());
}

// Appends a flat TLV8 buffer to an ADK writer. Consecutive items of one type get a 0x00 separator between them
// (the ADK writer refuses them, and as a list they need one).
static HAPError Emit(HAPTLVWriterRef* w, const uint8_t* buf, size_t len) {
    static uint8_t val[HKSV3_POINT_MAX];
    size_t pos = 0, n;
    uint8_t type;
    int last = -1;
    while (pos < len) {
        if (!tlv_next(buf, len, &pos, &type, val, sizeof val, &n))
            return kHAPError_Unknown;
        if ((int) type == last && type != 0) {
            HAPError err = HAPTLVWriterAppend(w, &(const HAPTLV) { .type = 0, .value = { .bytes = NULL, .numBytes = 0 } });
            if (err)
                return err;
        } else if ((int) type == last) {
            continue; // two separators in a row: one is enough
        }
        HAPError err = HAPTLVWriterAppend(w, &(const HAPTLV) { .type = type, .value = { .bytes = n ? val : NULL, .numBytes = n } });
        if (err)
            return err;
        last = type;
    }
    return kHAPError_None;
}

// Takes a write's TLV items into a flat buffer.
static bool Collect(HAPTLVReaderRef* r, uint8_t* out, size_t cap, size_t* len) {
    tlvb_t b;
    tlvb_init(&b, out, cap);
    for (;;) {
        bool found;
        HAPTLV tlv;
        if (HAPTLVReaderGetNext(r, &found, &tlv))
            return false;
        if (!found)
            break;
        tlvb_put(&b, tlv.type, tlv.value.bytes, tlv.value.numBytes);
    }
    *len = b.len;
    return !b.overflow;
}

// The accessory's device ID ("AA:BB:CC:DD:EE:FF"), the subject of certificate requests and the UUID seed. Read
// once the server has made it.
static const char* DeviceId(void) {
    if (h.seed[0])
        return h.seed;
    uint8_t id[6];
    size_t n = 0;
    bool found = false;
    if (h.kvs && !HAPPlatformKeyValueStoreGet(h.kvs, (HAPPlatformKeyValueStoreDomain) 0x90,
                                              (HAPPlatformKeyValueStoreKey) 0x00, id, sizeof id, &n, &found) &&
        found && n == 6) {
        snprintf(h.seed, sizeof h.seed, "%02X:%02X:%02X:%02X:%02X:%02X", id[0], id[1], id[2], id[3], id[4], id[5]);
        return h.seed;
    }
    return "rhkd";
}

static int BindUdp(int family, uint16_t* port) {
    int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    socklen_t sl;
    if (family == AF_INET) {
        ((struct sockaddr_in*) &ss)->sin_family = AF_INET;
        sl = sizeof(struct sockaddr_in);
    } else {
        ((struct sockaddr_in6*) &ss)->sin6_family = AF_INET6;
        sl = sizeof(struct sockaddr_in6);
    }
    if (bind(fd, (struct sockaddr*) &ss, sl) < 0) {
        close(fd);
        return -1;
    }
    int sndbuf = 512 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
    sl = sizeof ss;
    getsockname(fd, (struct sockaddr*) &ss, &sl);
    *port = ntohs(family == AF_INET ? ((struct sockaddr_in*) &ss)->sin_port : ((struct sockaddr_in6*) &ss)->sin6_port);
    return fd;
}

static bool LocalAddressFor(const struct sockaddr_storage* dst, socklen_t dl, char* out, size_t cap) {
    int fd = socket(dst->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    bool ok = false;
    struct sockaddr_storage me;
    socklen_t ml = sizeof me;
    if (connect(fd, (const struct sockaddr*) dst, dl) == 0 && getsockname(fd, (struct sockaddr*) &me, &ml) == 0) {
        const void* a = dst->ss_family == AF_INET ? (const void*) &((struct sockaddr_in*) &me)->sin_addr :
                                                     (const void*) &((struct sockaddr_in6*) &me)->sin6_addr;
        ok = inet_ntop(dst->ss_family, a, out, (socklen_t) cap) != NULL;
    }
    close(fd);
    return ok;
}

// The rad ring carrying Opus (as camera.c chooses it).
static const char* OpusRing(void) {
    static const char* const names[] = { "audio2", "audio3", "audio" };
    for (unsigned i = 0; i < 3; i++) {
        rss_ring_t* ring = rss_ring_open(names[i]);
        if (!ring)
            continue;
        bool opus = rss_ring_version_ok(ring, NULL) && rss_ring_get_header(ring)->codec == 111;
        rss_ring_close(ring);
        if (opus)
            return names[i];
    }
    return "audio";
}

// ---------------------------------------------------------------------------------------------------------------------
// Tiers

static void RingFacts(const char* name, hksv3_ring_t* out) {
    memset(out, 0, sizeof *out);
    stream_ring_info_t info;
    if (!stream_ring_info(name, &info) || info.codec != 1)
        return;
    out->present = true;
    out->width = (uint16_t) info.width;
    out->height = (uint16_t) info.height;
    out->fps = (uint8_t) (info.fps > 255 ? 255 : info.fps);
    out->kbps = 0;
}

extern unsigned bitrate_configured_kbps(const char* ringName);

static void LoadTiers(void) {
    hksv3_ring_t m, s, a;
    RingFacts("main", &m);
    RingFacts("sub", &s);
    RingFacts("aux", &a);
    m.kbps = m.present ? bitrate_configured_kbps("main") : 0;
    s.kbps = s.present ? bitrate_configured_kbps("sub") : 0;
    a.kbps = a.present ? bitrate_configured_kbps("aux") : 0;
    if (!m.present)
        HAPLogError(&logObject, "the main ring is not H.265: HKSV3 live view needs codec = h265 on the streams");
    h.ntiers = hksv3_tiers(&m, &s, &a, h.tiers);
    h.sensorW = h.tiers[0].width;
    h.sensorH = h.tiers[0].height;
    for (size_t i = 0; i < h.ntiers; i++)
        HAPLogInfo(&logObject, "tier %u: %s %ux%u@%u, %u/%u kbit/s, quality %u", (unsigned) h.tiers[i].id,
                   h.tiers[i].ring, h.tiers[i].width, h.tiers[i].height, h.tiers[i].fps, (unsigned) h.tiers[i].avgKbps,
                   (unsigned) h.tiers[i].peakKbps, h.tiers[i].quality);
}

uint16_t hksv3_db_fingerprint(void) {
    // FNV-1a over what the tiers announce: a different tier set is a different database.
    uint32_t x = 2166136261u;
    for (size_t i = 0; i < h.ntiers; i++) {
        uint32_t v[5] = { h.tiers[i].id, h.tiers[i].width, h.tiers[i].height, h.tiers[i].fps, h.tiers[i].avgKbps };
        for (size_t k = 0; k < 5; k++)
            for (int b = 0; b < 4; b++)
                x = (x ^ ((v[k] >> (8 * b)) & 0xFF)) * 16777619u;
    }
    return (uint16_t) (x ^ (x >> 16));
}

// ---------------------------------------------------------------------------------------------------------------------
// Multi-tier views

static void CloseSockets(stream_params_t* p) {
    if (p->videoSock >= 0)
        close(p->videoSock);
    if (p->audioSock >= 0)
        close(p->audioSock);
    p->videoSock = p->audioSock = -1;
}

static bool AnyMtStreaming(void) {
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && h.mt[i].stream)
            return true;
    return false;
}

static void EndMt(mt_t* m, const char* why) {
    if (!m->used)
        return;
    if (m->stream) {
        HAPLogInfo(&logObject, "live view %d ended (%s).", (int) (m - h.mt), why);
        stream_stop(m->stream);
        m->stream = NULL;
        if (!AnyMtStreaming())
            opmode_stream_ended();
    } else {
        CloseSockets(&m->pending);
    }
    memset(m, 0, sizeof *m);
    m->pending.videoSock = m->pending.audioSock = -1;
}

static void EndAllMt(const char* why) {
    for (int i = 0; i < kMtSessions; i++)
        EndMt(&h.mt[i], why);
}

static mt_t* FindMt(const uint8_t sid[16]) {
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && memcmp(h.mt[i].sid, sid, 16) == 0)
            return &h.mt[i];
    return NULL;
}

static void SetupAnswer(const uint8_t sid[16], uint8_t status) {
    tlvb_t b;
    tlvb_init(&b, h.setupResponse, sizeof h.setupResponse);
    tlvb_put(&b, 1, sid, 16);
    tlvb_u8(&b, 2, status);
    h.setupResponseLen = b.len;
}

static HAPError HandleSetupRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    return h.setupResponseLen ? Emit(w, h.setupResponse, h.setupResponseLen) : kHAPError_None;
}

static HAPError HandleSetupWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[512], sid[16], addr[128], vsrtp[64], asrtp[64];
    size_t reqLen, sidLen, addrLen, vLen, aLen;
    if (!Collect(r, req, sizeof req, &reqLen) || !tlv_get(req, reqLen, 1, sid, sizeof sid, &sidLen) || sidLen != 16)
        return kHAPError_InvalidData;
    if (!MtActive()) {
        HAPLogInfo(&logObject, "live view refused: streaming is off.");
        SetupAnswer(sid, kSetup_Error);
        return kHAPError_None;
    }
    if (!tlv_get(req, reqLen, 3, addr, sizeof addr, &addrLen) || !tlv_get(req, reqLen, 4, vsrtp, sizeof vsrtp, &vLen) ||
        !tlv_get(req, reqLen, 5, asrtp, sizeof asrtp, &aLen))
        return kHAPError_InvalidData;

    // Views whose thread ended, and an earlier setup under this session id, go first.
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && ((h.mt[i].stream && stream_finished(h.mt[i].stream)) || !memcmp(h.mt[i].sid, sid, 16)))
            EndMt(&h.mt[i], "replaced");
    mt_t* m = NULL;
    for (int i = 0; i < kMtSessions && !m; i++)
        if (!h.mt[i].used)
            m = &h.mt[i];
    for (int i = 0; i < kMtSessions && !m; i++) // full: a setup that never started goes
        if (!h.mt[i].stream) {
            EndMt(&h.mt[i], "set up, never started");
            m = &h.mt[i];
        }
    if (!m) {
        HAPLogInfo(&logObject, "live view refused: %d views running.", kMtSessions);
        SetupAnswer(sid, kSetup_Busy);
        return kHAPError_None;
    }

    uint8_t ver = 0;
    uint16_t vport = 0, aport = 0;
    char ip[64] = { 0 };
    size_t ipLen = 0;
    tlv_get_u8(addr, addrLen, 1, &ver);
    tlv_get(addr, addrLen, 2, ip, sizeof ip - 1, &ipLen);
    tlv_get_u16(addr, addrLen, 3, &vport);
    tlv_get_u16(addr, addrLen, 4, &aport);
    ip[ipLen] = '\0';

    stream_params_t p;
    memset(&p, 0, sizeof p);
    p.videoSock = p.audioSock = -1;
    int family = ver == 1 ? AF_INET6 : AF_INET;
    if (family == AF_INET) {
        struct sockaddr_in* sin = (struct sockaddr_in*) &p.videoDst;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(vport);
        if (inet_pton(AF_INET, ip, &sin->sin_addr) != 1)
            return kHAPError_InvalidData;
        p.videoDstLen = sizeof *sin;
    } else {
        struct sockaddr_in6* sin6 = (struct sockaddr_in6*) &p.videoDst;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(vport);
        if (inet_pton(AF_INET6, ip, &sin6->sin6_addr) != 1)
            return kHAPError_InvalidData;
        p.videoDstLen = sizeof *sin6;
    }
    memcpy(&p.audioDst, &p.videoDst, sizeof p.audioDst);
    p.audioDstLen = p.videoDstLen;
    if (family == AF_INET)
        ((struct sockaddr_in*) &p.audioDst)->sin_port = htons(aport);
    else
        ((struct sockaddr_in6*) &p.audioDst)->sin6_port = htons(aport);

    // The viewer's keys: its RTCP and talk-back come under them.
    size_t kl = 0, sl = 0;
    uint8_t suite = 0;
    tlv_get_u8(vsrtp, vLen, 1, &suite);
    if (suite != 0 || !tlv_get(vsrtp, vLen, 2, p.videoRxKey, 16, &kl) || kl != 16 ||
        !tlv_get(vsrtp, vLen, 3, p.videoRxSalt, 14, &sl) || sl != 14) {
        HAPLogError(&logObject, "Setup Endpoints: unsupported SRTP suite %u.", suite);
        return kHAPError_InvalidData;
    }
    tlv_get(asrtp, aLen, 2, p.audioRxKey, 16, NULL);
    tlv_get(asrtp, aLen, 3, p.audioRxSalt, 14, NULL);
    p.rxKeys = true;
    // The camera's own keys and SSRCs.
    if (hksv3_random(p.videoKey, 16) || hksv3_random(p.videoSalt, 14) || hksv3_random(p.audioKey, 16) ||
        hksv3_random(p.audioSalt, 14) || hksv3_random(&p.videoSSRC, 4) || hksv3_random(&p.audioSSRC, 4))
        return kHAPError_Unknown;

    uint16_t myVport = 0, myAport = 0;
    p.videoSock = BindUdp(family, &myVport);
    p.audioSock = BindUdp(family, &myAport);
    char myIp[64];
    if (p.videoSock < 0 || p.audioSock < 0 || !LocalAddressFor(&p.videoDst, p.videoDstLen, myIp, sizeof myIp)) {
        CloseSockets(&p);
        return kHAPError_Unknown;
    }

    uint8_t aaddr[96], vs[64], as[64];
    tlvb_t t, b;
    tlvb_init(&t, aaddr, sizeof aaddr);
    tlvb_u8(&t, 1, ver);
    tlvb_put(&t, 2, myIp, strlen(myIp));
    tlvb_u16(&t, 3, myVport);
    tlvb_u16(&t, 4, myAport);
    size_t aaddrLen = t.len;
    tlvb_init(&t, vs, sizeof vs);
    tlvb_u8(&t, 1, 0);
    tlvb_put(&t, 2, p.videoKey, 16);
    tlvb_put(&t, 3, p.videoSalt, 14);
    size_t vsLen = t.len;
    tlvb_init(&t, as, sizeof as);
    tlvb_u8(&t, 1, 0);
    tlvb_put(&t, 2, p.audioKey, 16);
    tlvb_put(&t, 3, p.audioSalt, 14);
    size_t asLen = t.len;
    tlvb_init(&b, h.setupResponse, sizeof h.setupResponse);
    tlvb_put(&b, 1, sid, 16);
    tlvb_u8(&b, 2, kSetup_Success);
    tlvb_put(&b, 3, aaddr, aaddrLen);
    tlvb_put(&b, 4, vs, vsLen);
    tlvb_put(&b, 5, as, asLen);
    tlvb_u32(&b, 6, p.videoSSRC);
    tlvb_u32(&b, 7, p.audioSSRC);
    h.setupResponseLen = b.len;

    memset(m, 0, sizeof *m);
    m->used = true;
    memcpy(m->sid, sid, 16);
    m->pending = p;
    m->session = request->session;
    HAPLogInfo(&logObject, "live view %d set up: viewer %s:%u (video) -> us %s:%u.", (int) (m - h.mt), ip, vport, myIp,
               myVport);
    return kHAPError_None;
}

static uint8_t ControlStart(mt_t* m, const hksv3_control_t* c) {
    if (m->stream)
        return HKSV3_CTL_BUSY;
    if (!MtActive() || !c->hasVideoTier)
        return HKSV3_CTL_ERROR;
    const hksv3_tier_t* tier = hksv3_tier_find(h.tiers, h.ntiers, c->videoTier);
    if (!tier) {
        HAPLogError(&logObject, "Start for an unknown tier %u.", (unsigned) c->videoTier);
        return HKSV3_CTL_ERROR;
    }
    stream_params_t* p = &m->pending;
    p->ringName = tier->ring;
    if (stream_ring_codec(p->ringName) != 1 && strcmp(p->ringName, "main") != 0 && stream_ring_codec("main") == 1) {
        HAPLogInfo(&logObject, "ring %s is not H.265 now; using main.", p->ringName);
        p->ringName = "main";
    }
    p->hevc = true;
    p->payloadType = HKSV3_VIDEO_PT;
    p->width = tier->width;
    p->height = tier->height;
    p->fps = tier->fps;
    p->maxBitrateKbps = (uint16_t) (tier->peakKbps > 65535 ? 65535 : tier->peakKbps);
    p->mtu = p->videoDst.ss_family == AF_INET6 ? 1228 : 1378;
    uint16_t aport = p->audioDst.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6*) &p->audioDst)->sin6_port)
                                                       : ntohs(((struct sockaddr_in*) &p->audioDst)->sin_port);
    p->audioEnabled = c->hasAudioTier && c->audioTier == HKSV3_AUDIO_TIER && aport != 0;
    p->audioPayloadType = HKSV3_AUDIO_PT;
    p->audioPacketMs = 20;
    p->audioClockHz = 48000;
    p->audioRingName = OpusRing();
    HAPLogInfo(&logObject, "live view %d start: tier %u (%s %ux%u@%u, %u kbit/s), audio %s.", (int) (m - h.mt),
               (unsigned) tier->id, p->ringName, tier->width, tier->height, tier->fps, (unsigned) tier->avgKbps,
               p->audioEnabled ? "Opus 48 kHz" : "off");
    m->stream = stream_start(p); // takes the sockets
    if (!m->stream) {
        EndMt(m, "could not start");
        return HKSV3_CTL_ERROR;
    }
    p->videoSock = p->audioSock = -1;
    stream_set_audio_muted(m->stream, h.micMuted);
    opmode_stream_started();
    return HKSV3_CTL_OK;
}

static HAPError HandleControlRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    size_t n = h.controlResponseLen;
    h.controlResponseLen = 0;
    return n ? Emit(w, h.controlResponse, n) : kHAPError_None;
}

static HAPError HandleControlWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[256];
    size_t reqLen;
    hksv3_control_t c;
    h.controlResponseLen = 0;
    if (!Collect(r, req, sizeof req, &reqLen) || !hksv3_parse_control(req, reqLen, &c))
        return kHAPError_InvalidData;
    mt_t* m = FindMt(c.sid);
    uint8_t status;
    if (!m) {
        status = HKSV3_CTL_UNKNOWN_SESSION;
    } else if (c.command == HKSV3_CTL_END) {
        status = m->stream ? HKSV3_CTL_OK : HKSV3_CTL_NO_STREAM;
        EndMt(m, "the viewer ended it");
    } else if (c.command == HKSV3_CTL_START) {
        status = ControlStart(m, &c);
    } else {
        status = HKSV3_CTL_ERROR;
    }
    HAPLogInfo(&logObject, "RTP Streaming Control %s: status %u.",
               c.command == HKSV3_CTL_START ? "Start" : c.command == HKSV3_CTL_END ? "End" : "?", status);
    h.controlResponseLen = hksv3_control_answer(c.sid, status, h.controlResponse, sizeof h.controlResponse);
    return kHAPError_None;
}

static HAPError HandleStatusActiveRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPBoolCharacteristicReadRequest* request HAP_UNUSED,
        bool* value,
        void* _Nullable context HAP_UNUSED) {
    *value = MtActive();
    return kHAPError_None;
}

static HAPError HandleVideoTiersRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t buf[256];
    size_t n = hksv3_video_tiers_tlv(h.tiers, h.ntiers, buf, sizeof buf);
    return n ? Emit(w, buf, n) : kHAPError_Unknown;
}

static HAPError HandleAudioTiersRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t buf[64];
    size_t n = hksv3_audio_tiers_tlv(buf, sizeof buf);
    return n ? Emit(w, buf, n) : kHAPError_Unknown;
}

static HAPError HandleRtpConfigRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t suite = 0; // AES_CM_128_HMAC_SHA1_80
    return HAPTLVWriterAppend(w, &(const HAPTLV) { .type = 0x02, .value = { .bytes = &suite, .numBytes = 1 } });
}

static HAPError HandleSensorUuidRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPDataCharacteristicReadRequest* request HAP_UNUSED,
        void* valueBytes,
        size_t maxValueBytes,
        size_t* numValueBytes,
        void* _Nullable context HAP_UNUSED) {
    if (maxValueBytes < 16)
        return kHAPError_OutOfResources;
    hksv3_uuid(DeviceId(), "sensor", valueBytes);
    *numValueBytes = 16;
    return kHAPError_None;
}

static HAPError HandleCapabilitiesRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t buf[512];
    size_t n = hksv3_capabilities_tlv(DeviceId(), h.sensorW, h.sensorH, h.tiers, h.ntiers, buf, sizeof buf);
    return n ? Emit(w, buf, n) : kHAPError_Unknown;
}

static HAPError HandleVersionRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPStringCharacteristicReadRequest* request HAP_UNUSED,
        char* value,
        size_t maxValueBytes,
        void* _Nullable context HAP_UNUSED) {
    if (maxValueBytes <= strlen(HKSV3_SPEC_VERSION))
        return kHAPError_OutOfResources;
    strcpy(value, HKSV3_SPEC_VERSION);
    return kHAPError_None;
}

// ---------------------------------------------------------------------------------------------------------------------
// Switches: Streaming Enabled (Global Operating Mode, multi-tier) and Motion Enabled

static void SetSwitch(uint8_t bit, bool on, const HAPBoolCharacteristicWriteRequest* request) {
    uint8_t before = h.switches;
    h.switches = (uint8_t) (on ? h.switches | bit : h.switches & ~bit);
    if (h.switches == before)
        return;
    pthread_mutex_lock(&h.kvLock);
    hksv3_prov_set_switches(&h.kv, h.switches);
    pthread_mutex_unlock(&h.kvLock);
    HAPAccessoryServerRaiseEvent(h.server, request->characteristic, request->service, request->accessory);
    if (bit != HKSV3_SW_MOTION) {
        Raise(kStatusActiveChar, &multiTierStreamService);
        if (!MtActive())
            EndAllMt("streaming switched off");
    }
}

HAPError opmode_hksv3_streaming_read(HAPAccessoryServerRef* server HAP_UNUSED,
                                     const HAPBoolCharacteristicReadRequest* request HAP_UNUSED, bool* value,
                                     void* _Nullable context HAP_UNUSED) {
    *value = (h.switches & HKSV3_SW_STREAMING) != 0;
    return kHAPError_None;
}

HAPError opmode_hksv3_streaming_write(HAPAccessoryServerRef* server HAP_UNUSED,
                                      const HAPBoolCharacteristicWriteRequest* request, bool value,
                                      void* _Nullable context HAP_UNUSED) {
    HAPLogInfo(&logObject, "Streaming Enabled (camera) <- %d", value);
    SetSwitch(HKSV3_SW_STREAMING, value, request);
    return kHAPError_None;
}

static HAPError HandleMtStreamingRead(HAPAccessoryServerRef* server HAP_UNUSED,
                                      const HAPBoolCharacteristicReadRequest* request HAP_UNUSED, bool* value,
                                      void* _Nullable context HAP_UNUSED) {
    *value = (h.switches & HKSV3_SW_RTP) != 0;
    return kHAPError_None;
}

static HAPError HandleMtStreamingWrite(HAPAccessoryServerRef* server HAP_UNUSED,
                                       const HAPBoolCharacteristicWriteRequest* request, bool value,
                                       void* _Nullable context HAP_UNUSED) {
    HAPLogInfo(&logObject, "Streaming Enabled (multi-tier) <- %d", value);
    SetSwitch(HKSV3_SW_RTP, value, request);
    return kHAPError_None;
}

static HAPError HandleMotionEnabledRead(HAPAccessoryServerRef* server HAP_UNUSED,
                                        const HAPBoolCharacteristicReadRequest* request HAP_UNUSED, bool* value,
                                        void* _Nullable context HAP_UNUSED) {
    *value = (h.switches & HKSV3_SW_MOTION) != 0;
    return kHAPError_None;
}

static HAPError HandleMotionEnabledWrite(HAPAccessoryServerRef* server HAP_UNUSED,
                                         const HAPBoolCharacteristicWriteRequest* request, bool value,
                                         void* _Nullable context HAP_UNUSED) {
    HAPLogInfo(&logObject, "Motion Enabled <- %d", value);
    SetSwitch(HKSV3_SW_MOTION, value, request);
    return kHAPError_None;
}

bool hksv3_motion_enabled(void) {
    return (h.switches & HKSV3_SW_MOTION) != 0;
}

// ---------------------------------------------------------------------------------------------------------------------
// Provisioning

static void StatusMaybeChanged(void) {
    pthread_mutex_lock(&h.kvLock);
    bool nu = hksv3_prov_needs_update(&h.kv, NowS());
    pthread_mutex_unlock(&h.kvLock);
    if (nu != h.needsUpdate) {
        h.needsUpdate = nu;
        HAPLogInfo(&logObject, "Camera Client Certificate Status: %s.", nu ? "Needs Update" : "provisioned");
    }
    // Hubs re-read the status after each write anyway; an event is cheap.
    Raise(kCertStatusChar, &clientCertificateService);
}

static HAPError HandleCsrRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    size_t n = h.csrResponseLen;
    h.csrResponseLen = 0;
    return n ? Emit(w, h.csrResponse, n) : kHAPError_None;
}

static HAPError HandleCsrWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[128];
    size_t reqLen;
    h.csrResponseLen = 0;
    if (!Collect(r, req, sizeof req, &reqLen))
        return kHAPError_InvalidData;
    pthread_mutex_lock(&h.kvLock);
    int rc = hksv3_prov_csr(&h.kv, req, reqLen, DeviceId(), h.csrResponse, sizeof h.csrResponse, &h.csrResponseLen);
    pthread_mutex_unlock(&h.kvLock);
    if (rc) {
        HAPLogError(&logObject, "certificate request %s.", rc == -1 ? "malformed" : "failed");
        h.csrResponseLen = 0;
        return rc == -1 ? kHAPError_InvalidData : kHAPError_Unknown;
    }
    HAPLogInfo(&logObject, "certificate request made (P-256, subject %s).", DeviceId());
    return kHAPError_None;
}

static uint8_t gBig[HKSV3_POINT_MAX]; // write and read scratch (HAP run loop only)

static HAPError HandleCertRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    pthread_mutex_lock(&h.kvLock);
    size_t n = hksv3_prov_get(&h.kv, HKSV3_KEY_CERT, gBig, sizeof gBig);
    pthread_mutex_unlock(&h.kvLock);
    return n ? Emit(w, gBig, n) : kHAPError_None;
}

static HAPError HandleCertWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    size_t n;
    if (!Collect(r, gBig, sizeof gBig, &n))
        return kHAPError_InvalidData;
    pthread_mutex_lock(&h.kvLock);
    int rc = hksv3_prov_set_cert(&h.kv, gBig, n, NowS());
    pthread_mutex_unlock(&h.kvLock);
    if (rc) {
        HAPLogError(&logObject, "client certificate refused (no certificate, or no key asked for).");
        return kHAPError_InvalidData;
    }
    HAPLogInfo(&logObject, "%s.", n ? "client certificate received" : "certificate cleared");
    if (!n)
        Raise(kKeyIdChar, &cameraKeyService);
    StatusMaybeChanged();
    return kHAPError_None;
}

static HAPError HandleCameraKeyWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[128];
    size_t n;
    uint64_t number = 0;
    if (!Collect(r, req, sizeof req, &n))
        return kHAPError_InvalidData;
    pthread_mutex_lock(&h.kvLock);
    int rc = hksv3_prov_set_camera_key(&h.kv, req, n, &number);
    pthread_mutex_unlock(&h.kvLock);
    HAPRawBufferZero(req, sizeof req);
    if (rc) {
        HAPLogError(&logObject, "Camera Key refused (no 32-byte key or no number).");
        return kHAPError_InvalidData;
    }
    HAPLogInfo(&logObject, "Camera Key received (number %llu).", (unsigned long long) number);
    Raise(kKeyIdChar, &cameraKeyService);
    StatusMaybeChanged();
    return kHAPError_None;
}

static HAPError HandleKeyIdRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t buf[16];
    pthread_mutex_lock(&h.kvLock);
    size_t n = hksv3_prov_key_id_tlv(&h.kv, buf, sizeof buf);
    pthread_mutex_unlock(&h.kvLock);
    return n ? Emit(w, buf, n) : kHAPError_None;
}

static HAPError HandleCertStatusRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    uint8_t buf[8];
    pthread_mutex_lock(&h.kvLock);
    h.needsUpdate = hksv3_prov_needs_update(&h.kv, NowS());
    pthread_mutex_unlock(&h.kvLock);
    size_t n = hksv3_prov_status_tlv(h.needsUpdate, buf, sizeof buf);
    return Emit(w, buf, n);
}

static HAPError HandlePointRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    pthread_mutex_lock(&h.kvLock);
    size_t n = hksv3_prov_get(&h.kv, HKSV3_KEY_POINT, gBig, sizeof gBig);
    pthread_mutex_unlock(&h.kvLock);
    return n ? Emit(w, gBig, n) : kHAPError_None;
}

static HAPError HandlePointWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    size_t n;
    if (!Collect(r, gBig, sizeof gBig, &n))
        return kHAPError_InvalidData;
    pthread_mutex_lock(&h.kvLock);
    int rc = hksv3_prov_set_point(&h.kv, gBig, n);
    pthread_mutex_unlock(&h.kvLock);
    char what[256];
    hksv3_point_describe(gBig, n, what, sizeof what);
    if (rc) {
        HAPLogError(&logObject, "publishing point refused (no https URL in type 1): %s.", what);
        return kHAPError_InvalidData;
    }
    if (n)
        HAPLogInfo(&logObject, "publishing point received: %s.", what);
    else
        HAPLogInfo(&logObject, "publishing point cleared.");
    StatusMaybeChanged();
    return kHAPError_None;
}

// The uploader's thread.
static uint64_t NextFolder(void) {
    pthread_mutex_lock(&h.kvLock);
    uint64_t n = hksv3_prov_next_folder(&h.kv);
    pthread_mutex_unlock(&h.kvLock);
    return n;
}

static void AuthFailedOnRunLoop(void* _Nullable context HAP_UNUSED, size_t contextSize HAP_UNUSED) {
    StatusMaybeChanged();
}

// The uploader's thread: the service refused the credentials (401).
static void AuthFailed(void) {
    pthread_mutex_lock(&h.kvLock);
    hksv3_prov_set_auth_failed(&h.kv);
    pthread_mutex_unlock(&h.kvLock);
    HAPLogError(&logObject, "the clip service refused the credentials (401): asking for new ones.");
    if (HAPPlatformRunLoopScheduleCallback(AuthFailedOnRunLoop, NULL, 0))
        HAPLogError(&logObject, "could not schedule the status update");
}

// ---------------------------------------------------------------------------------------------------------------------
// Buffer Management

static HAPError HandleUploadRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w,
        void* _Nullable context HAP_UNUSED) {
    size_t n = h.uploadResponseLen;
    h.uploadResponseLen = 0;
    return n ? Emit(w, h.uploadResponse, n) : kHAPError_None;
}

static HAPError HandleUploadWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[128];
    size_t n;
    hksv3_upload_t u;
    h.uploadResponseLen = 0;
    if (!Collect(r, req, sizeof req, &n) || !hksv3_parse_upload(req, n, &u))
        return kHAPError_InvalidData;
    if (u.command == 1 || u.command == 2) {
        static uint8_t store[HKSV3_CREDS_STORE];
        ingest_creds_t creds;
        if (!u.hasStart)
            return kHAPError_InvalidData;
        pthread_mutex_lock(&h.kvLock);
        bool have = hksv3_prov_credentials(&h.kv, &creds, store, sizeof store);
        uint64_t folder = have ? hksv3_prov_next_folder(&h.kv) : 0;
        pthread_mutex_unlock(&h.kvLock);
        if (!have) {
            HAPLogError(&logObject, "the hub asked for clip %llu, but the camera has no upload credentials yet.",
                        (unsigned long long) u.session);
            return kHAPError_Unknown;
        }
        char at[25];
        hksv3_iso8601(hksv3_ntp_to_unix_ms(u.start), at);
        HAPLogInfo(&logObject, "upload clip %llu from %s into session_%llu.", (unsigned long long) u.session, at,
                   (unsigned long long) folder);
        bool ok = ingest_start(u.session, u.start, folder, &creds);
        HAPRawBufferZero(&creds, sizeof creds);
        if (!ok)
            HAPLogError(&logObject, "clip %llu could not start.", (unsigned long long) u.session);
    }
    if (u.command == 2 || u.command == 3) {
        if (!u.hasStop)
            return kHAPError_InvalidData;
        char at[25];
        hksv3_iso8601(hksv3_ntp_to_unix_ms(u.stop), at);
        HAPLogInfo(&logObject, "stop clip %llu at %s (%s).", (unsigned long long) u.session, at,
                   u.hasAction && u.action == 1 ? "pause" : "finalize");
        ingest_stop(u.session, u.stop);
    }
    if (u.command < 1 || u.command > 3)
        return kHAPError_InvalidData;
    h.uploadResponseLen = hksv3_u64_tlv(1, u.session, h.uploadResponse, sizeof h.uploadResponse);
    return kHAPError_None;
}

static HAPError HandleActivityWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r,
        void* _Nullable context HAP_UNUSED) {
    uint8_t req[64];
    size_t n;
    uint64_t start, dur;
    bool record;
    if (!Collect(r, req, sizeof req, &n))
        return kHAPError_InvalidData;
    if (hksv3_parse_activity(req, n, &start, &dur, &record)) {
        char at[25];
        hksv3_iso8601(hksv3_ntp_to_unix_ms(start), at);
        HAPLogInfo(&logObject, "verdict %s for %llu ms from %s.", record ? "record" : "do not record",
                   (unsigned long long) dur, at);
    }
    return kHAPError_None;
}

// Buffer Event Command: no events are queued here (hubs have not been seen to read the queue; as umfula).
static HAPError HandleEventRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicReadRequest* request HAP_UNUSED,
        HAPTLVWriterRef* w HAP_UNUSED,
        void* _Nullable context HAP_UNUSED) {
    return kHAPError_None;
}

static HAPError HandleEventWrite(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPTLV8CharacteristicWriteRequest* request HAP_UNUSED,
        HAPTLVReaderRef* r HAP_UNUSED,
        void* _Nullable context HAP_UNUSED) {
    return kHAPError_None;
}

static HAPError HandleEventSeqRead(
        HAPAccessoryServerRef* server HAP_UNUSED,
        const HAPUInt32CharacteristicReadRequest* request HAP_UNUSED,
        uint32_t* value,
        void* _Nullable context HAP_UNUSED) {
    *value = 0;
    return kHAPError_None;
}

// ---------------------------------------------------------------------------------------------------------------------
// Public API

void hksv3_init(HAPAccessoryServerRef* server, HAPPlatformKeyValueStoreRef kvs) {
    h.server = server;
    h.kvs = kvs;
    h.kv = (hksv3_kv_t) { .ctx = NULL, .get = KvGet, .set = KvSet, .del = KvDel };
    for (int i = 0; i < kMtSessions; i++)
        h.mt[i].pending.videoSock = h.mt[i].pending.audioSock = -1;
    h.switches = hksv3_prov_switches(&h.kv);
    const char* problem = hksv3_prov_problem(&h.kv, NowS());
    h.needsUpdate = problem != NULL;
    h.lastStatusCheck = HAPPlatformClockGetCurrent();
    LoadTiers();
    HAPLogInfo(&logObject, "HKSV3 mode (experimental): streaming %s, multi-tier %s, motion %s; %s%s.",
               h.switches & HKSV3_SW_STREAMING ? "on" : "off", h.switches & HKSV3_SW_RTP ? "on" : "off",
               h.switches & HKSV3_SW_MOTION ? "on" : "off", h.needsUpdate ? "not provisioned: " : "provisioned",
               problem ? problem : "");

    // User-Agent: HKSV/3.0 rhkd/<version> (Thingino; <image>; <build>), from /etc/os-release where it has them.
    char model[64] = "camera", fw[64] = "unknown", line[160];
    FILE* f = fopen("/etc/os-release", "r");
    while (f && fgets(line, sizeof line, f)) {
        char* v = strchr(line, '=');
        if (!v)
            continue;
        *v++ = '\0';
        char* dst = !strcmp(line, "IMAGE_ID") ? model : (!strcmp(line, "BUILD_ID") || (!strcmp(line, "VERSION_ID") && !strcmp(fw, "unknown"))) ? fw : NULL;
        if (!dst)
            continue;
        size_t k = 0;
        for (char* c = v; *c && *c != '\n' && k < 63; c++) {
            if (*c == '"')
                continue;
            dst[k++] = (strchr(";()\\", *c) || (unsigned char) *c < 0x20 || (unsigned char) *c > 0x7E) ? '_' : *c;
        }
        dst[k] = '\0';
        if (!k)
            strcpy(dst, dst == model ? "camera" : "unknown");
    }
    if (f)
        fclose(f);
    static char ua[200];
    snprintf(ua, sizeof ua, "HKSV/3.0 rhkd/%s (Thingino; %s; %s)", RHKD_VERSION, model, fw);
    HAPLogInfo(&logObject, "clip uploads as \"%s\".", ua);
    ingest_init(ua, AuthFailed, NextFolder);
}

void hksv3_set_mic_muted(bool muted) {
    h.micMuted = muted;
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && h.mt[i].stream)
            stream_set_audio_muted(h.mt[i].stream, muted);
}

void hksv3_camera_active_changed(bool active) {
    if (!active)
        EndAllMt("camera turned off in Home");
    Raise(kStatusActiveChar, &multiTierStreamService);
}

void hksv3_tick(void) {
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && h.mt[i].stream && stream_finished(h.mt[i].stream))
            EndMt(&h.mt[i], "stream thread ended");
    HAPTime now = HAPPlatformClockGetCurrent();
    if (now - h.lastStatusCheck >= kStatusRecheckMs) { // the certificate ages: raise Needs Update when due
        h.lastStatusCheck = now;
        pthread_mutex_lock(&h.kvLock);
        bool nu = hksv3_prov_needs_update(&h.kv, NowS());
        pthread_mutex_unlock(&h.kvLock);
        if (nu != h.needsUpdate)
            StatusMaybeChanged();
    }
}

void hksv3_session_invalidated(HAPSessionRef* session) {
    for (int i = 0; i < kMtSessions; i++)
        if (h.mt[i].used && h.mt[i].session == session)
            EndMt(&h.mt[i], "HAP session closed");
}

void hksv3_shutdown(void) {
    EndAllMt("shutdown");
}

// ---------------------------------------------------------------------------------------------------------------------
// Attribute database

#define kIID_Capabilities        ((uint64_t) 0x0013)
#define kIID_CapabilitiesVersion ((uint64_t) 0x0014)
#define kIID_CapabilitiesValue   ((uint64_t) 0x0015)
#define kIID_MT                  ((uint64_t) 0x0026)
#define kIID_MTStreaming         ((uint64_t) 0x0027)
#define kIID_MTStatusActive      ((uint64_t) 0x0028)
#define kIID_MTVideoTiers        ((uint64_t) 0x0029)
#define kIID_MTAudioTiers        ((uint64_t) 0x002A)
#define kIID_MTRtpConfig         ((uint64_t) 0x002B)
#define kIID_MTSetup             ((uint64_t) 0x002C)
#define kIID_MTControl           ((uint64_t) 0x002D)
#define kIID_MTSensor            ((uint64_t) 0x002E)
#define kIID_MotionEnabled       ((uint64_t) 0x0055)
#define kIID_Buffer              ((uint64_t) 0x00C0)
#define kIID_BufferUpload        ((uint64_t) 0x00C1)
#define kIID_BufferActivity      ((uint64_t) 0x00C2)
#define kIID_BufferEvent         ((uint64_t) 0x00C3)
#define kIID_BufferEventSeq      ((uint64_t) 0x00C4)
#define kIID_BufferPoint         ((uint64_t) 0x00C5)
#define kIID_Keys                ((uint64_t) 0x00C8)
#define kIID_CameraKey           ((uint64_t) 0x00C9)
#define kIID_CameraKeyId         ((uint64_t) 0x00CA)
#define kIID_Certs               ((uint64_t) 0x00D0)
#define kIID_CertCsr             ((uint64_t) 0x00D1)
#define kIID_Cert                ((uint64_t) 0x00D2)
#define kIID_CertStatus          ((uint64_t) 0x00D3)

static const HAPUUID kServiceType_CameraCapabilities = HAPUUIDCreateAppleDefined(0x8010);
static const HAPUUID kCharType_CameraCapabilities = HAPUUIDCreateAppleDefined(0x8011);
static const HAPUUID kServiceType_MultiTier = HAPUUIDCreateAppleDefined(0x8031);
static const HAPUUID kCharType_StreamingEnabled = HAPUUIDCreateAppleDefined(0x8041);
static const HAPUUID kCharType_VideoTiers = HAPUUIDCreateAppleDefined(0x8043);
static const HAPUUID kCharType_AudioTiers = HAPUUIDCreateAppleDefined(0x8044);
static const HAPUUID kCharType_StreamingControl = HAPUUIDCreateAppleDefined(0x8045);
static const HAPUUID kCharType_SensorUuid = HAPUUIDCreateAppleDefined(0x805B);
static const HAPUUID kCharType_SupportedRTPConfiguration = HAPUUIDCreateAppleDefined(0x116);
static const HAPUUID kCharType_SetupEndpoints = HAPUUIDCreateAppleDefined(0x118);
static const HAPUUID kCharType_MotionEnabled = HAPUUIDCreateAppleDefined(0x8087);
static const HAPUUID kServiceType_Buffer = HAPUUIDCreateAppleDefined(0x8000);
static const HAPUUID kCharType_BufferUpload = HAPUUIDCreateAppleDefined(0x8013);
static const HAPUUID kCharType_BufferActivity = HAPUUIDCreateAppleDefined(0x8017);
static const HAPUUID kCharType_BufferEvent = HAPUUIDCreateAppleDefined(0x8014);
static const HAPUUID kCharType_BufferEventSeq = HAPUUIDCreateAppleDefined(0x8015);
static const HAPUUID kCharType_PublishingPoint = HAPUUIDCreateAppleDefined(0x8016);
static const HAPUUID kServiceType_Keys = HAPUUIDCreateAppleDefined(0x8050);
static const HAPUUID kCharType_CameraKey = HAPUUIDCreateAppleDefined(0x8051);
static const HAPUUID kCharType_CameraKeyId = HAPUUIDCreateAppleDefined(0x8052);
static const HAPUUID kServiceType_Certs = HAPUUIDCreateAppleDefined(0x8080);
static const HAPUUID kCharType_Csr = HAPUUIDCreateAppleDefined(0x8081);
static const HAPUUID kCharType_Cert = HAPUUIDCreateAppleDefined(0x8082);
static const HAPUUID kCharType_CertStatus = HAPUUIDCreateAppleDefined(0x8083);

// readable, writable, events, timed write, write response
#define PROPS(r, w, ev, tw, wr) \
    { .readable = r, \
      .writable = w, \
      .supportsEventNotification = ev, \
      .hidden = false, \
      .requiresTimedWrite = tw, \
      .supportsAuthorizationData = false, \
      .ip = { .controlPoint = false, .supportsWriteResponse = wr }, \
      .ble = { .supportsBroadcastNotification = false, \
               .supportsDisconnectedNotification = false, \
               .readableWithoutSecurity = false, \
               .writableWithoutSecurity = false } }

#define TLV_CHAR(var, iidv, type, desc, props, rd, wr)                                                              \
    static const HAPTLV8Characteristic var = {                                                                      \
        .format = kHAPCharacteristicFormat_TLV8,                                                                    \
        .iid = iidv,                                                                                                \
        .characteristicType = &type,                                                                                \
        .debugDescription = desc,                                                                                   \
        .properties = props,                                                                                        \
        .callbacks = { .handleRead = rd, .handleWrite = wr },                                                       \
    };

#define BOOL_CHAR(var, iidv, type, desc, props, rd, wr)                                                             \
    static const HAPBoolCharacteristic var = {                                                                      \
        .format = kHAPCharacteristicFormat_Bool,                                                                    \
        .iid = iidv,                                                                                                \
        .characteristicType = &type,                                                                                \
        .debugDescription = desc,                                                                                   \
        .properties = props,                                                                                        \
        .callbacks = { .handleRead = rd, .handleWrite = wr },                                                       \
    };

// Camera Capabilities
static const HAPStringCharacteristic capsVersionCharacteristic = {
    .format = kHAPCharacteristicFormat_String,
    .iid = kIID_CapabilitiesVersion,
    .characteristicType = &kHAPCharacteristicType_Version,
    .debugDescription = kHAPCharacteristicDebugDescription_Version,
    .properties = PROPS(true, false, false, false, false),
    .constraints = { .maxLength = 64 },
    .callbacks = { .handleRead = HandleVersionRead },
};
TLV_CHAR(capsValueCharacteristic, kIID_CapabilitiesValue, kCharType_CameraCapabilities, "camera-capabilities",
         PROPS(true, false, false, false, false), HandleCapabilitiesRead, NULL)

const HAPService cameraCapabilitiesService = {
    .iid = kIID_Capabilities,
    .serviceType = &kServiceType_CameraCapabilities,
    .debugDescription = "camera-capabilities",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &capsVersionCharacteristic, &capsValueCharacteristic, NULL },
};

// Camera Multi-Tier RTP Stream Management
BOOL_CHAR(mtStreamingCharacteristic, kIID_MTStreaming, kCharType_StreamingEnabled, "streaming-enabled",
          PROPS(true, true, true, true, false), HandleMtStreamingRead, HandleMtStreamingWrite)
BOOL_CHAR(mtStatusActiveCharacteristic, kIID_MTStatusActive, kHAPCharacteristicType_StatusActive,
          kHAPCharacteristicDebugDescription_StatusActive, PROPS(true, false, true, false, false),
          HandleStatusActiveRead, NULL)
TLV_CHAR(mtVideoTiersCharacteristic, kIID_MTVideoTiers, kCharType_VideoTiers, "supported-video-stream-tiers",
         PROPS(true, false, true, false, false), HandleVideoTiersRead, NULL)
TLV_CHAR(mtAudioTiersCharacteristic, kIID_MTAudioTiers, kCharType_AudioTiers, "supported-audio-stream-tiers",
         PROPS(true, false, true, false, false), HandleAudioTiersRead, NULL)
TLV_CHAR(mtRtpConfigCharacteristic, kIID_MTRtpConfig, kCharType_SupportedRTPConfiguration,
         "supported-rtp-configuration", PROPS(true, false, false, false, false), HandleRtpConfigRead, NULL)
TLV_CHAR(mtSetupCharacteristic, kIID_MTSetup, kCharType_SetupEndpoints, "setup-endpoints",
         PROPS(true, true, false, false, false), HandleSetupRead, HandleSetupWrite)
TLV_CHAR(mtControlCharacteristic, kIID_MTControl, kCharType_StreamingControl, "rtp-streaming-control",
         PROPS(true, true, false, false, true), HandleControlRead, HandleControlWrite)
static const HAPDataCharacteristic mtSensorCharacteristic = {
    .format = kHAPCharacteristicFormat_Data,
    .iid = kIID_MTSensor,
    .characteristicType = &kCharType_SensorUuid,
    .debugDescription = "sensor-uuid",
    .properties = PROPS(true, false, false, false, false),
    .constraints = { .maxLength = 16 },
    .callbacks = { .handleRead = HandleSensorUuidRead },
};

const HAPService multiTierStreamService = {
    .iid = kIID_MT,
    .serviceType = &kServiceType_MultiTier,
    .debugDescription = "camera-multi-tier-rtp-stream-management",
    .name = NULL,
    .properties = { .primaryService = true, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &mtStreamingCharacteristic,
                                                            &mtStatusActiveCharacteristic,
                                                            &mtVideoTiersCharacteristic,
                                                            &mtAudioTiersCharacteristic,
                                                            &mtRtpConfigCharacteristic,
                                                            &mtSetupCharacteristic,
                                                            &mtControlCharacteristic,
                                                            &mtSensorCharacteristic,
                                                            NULL },
};

// Motion Enabled (on the motion sensor, camera.c)
const HAPBoolCharacteristic motionEnabledCharacteristic = {
    .format = kHAPCharacteristicFormat_Bool,
    .iid = kIID_MotionEnabled,
    .characteristicType = &kCharType_MotionEnabled,
    .debugDescription = "motion-enabled",
    .properties = PROPS(true, true, true, true, false),
    .callbacks = { .handleRead = HandleMotionEnabledRead, .handleWrite = HandleMotionEnabledWrite },
};

// Camera Buffer Management
TLV_CHAR(bufUploadCharacteristic, kIID_BufferUpload, kCharType_BufferUpload, "buffer-upload-command",
         PROPS(true, true, false, false, true), HandleUploadRead, HandleUploadWrite)
TLV_CHAR(bufActivityCharacteristic, kIID_BufferActivity, kCharType_BufferActivity, "buffer-activity-command",
         PROPS(false, true, false, false, false), NULL, HandleActivityWrite)
TLV_CHAR(bufEventCharacteristic, kIID_BufferEvent, kCharType_BufferEvent, "buffer-event-command",
         PROPS(true, true, false, false, true), HandleEventRead, HandleEventWrite)
static const HAPUInt32Characteristic bufEventSeqCharacteristic = {
    .format = kHAPCharacteristicFormat_UInt32,
    .iid = kIID_BufferEventSeq,
    .characteristicType = &kCharType_BufferEventSeq,
    .debugDescription = "buffer-event-sequence-number",
    .properties = PROPS(true, false, true, false, false),
    .units = kHAPCharacteristicUnits_None,
    .constraints = { .minimumValue = 0, .maximumValue = UINT32_MAX, .stepValue = 0 },
    .callbacks = { .handleRead = HandleEventSeqRead },
};
TLV_CHAR(bufPointCharacteristic, kIID_BufferPoint, kCharType_PublishingPoint, "camera-recording-publishing-point",
         PROPS(true, true, false, false, false), HandlePointRead, HandlePointWrite)

const HAPService bufferManagementService = {
    .iid = kIID_Buffer,
    .serviceType = &kServiceType_Buffer,
    .debugDescription = "camera-buffer-management",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &bufUploadCharacteristic,
                                                            &bufActivityCharacteristic,
                                                            &bufEventCharacteristic,
                                                            &bufEventSeqCharacteristic,
                                                            &bufPointCharacteristic,
                                                            NULL },
};

// Camera Key Management
TLV_CHAR(cameraKeyCharacteristic, kIID_CameraKey, kCharType_CameraKey, "camera-key",
         PROPS(false, true, false, true, false), NULL, HandleCameraKeyWrite)
TLV_CHAR(cameraKeyIdCharacteristic, kIID_CameraKeyId, kCharType_CameraKeyId, "camera-key-id",
         PROPS(true, false, true, false, false), HandleKeyIdRead, NULL)

const HAPService cameraKeyService = {
    .iid = kIID_Keys,
    .serviceType = &kServiceType_Keys,
    .debugDescription = "camera-key-management",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &cameraKeyCharacteristic, &cameraKeyIdCharacteristic, NULL },
};

// Camera Client Certificate Management
TLV_CHAR(csrCharacteristic, kIID_CertCsr, kCharType_Csr, "camera-client-csr", PROPS(true, true, false, false, true),
         HandleCsrRead, HandleCsrWrite)
TLV_CHAR(certCharacteristic, kIID_Cert, kCharType_Cert, "camera-client-certificate",
         PROPS(true, true, false, true, false), HandleCertRead, HandleCertWrite)
TLV_CHAR(certStatusCharacteristic, kIID_CertStatus, kCharType_CertStatus, "camera-client-certificate-status",
         PROPS(true, false, true, false, false), HandleCertStatusRead, NULL)

const HAPService clientCertificateService = {
    .iid = kIID_Certs,
    .serviceType = &kServiceType_Certs,
    .debugDescription = "camera-client-certificate-management",
    .name = NULL,
    .properties = { .primaryService = false, .hidden = false, .ble = { .supportsConfiguration = false } },
    .linkedServices = NULL,
    .characteristics = (const HAPCharacteristic* const[]) { &csrCharacteristic,
                                                            &certCharacteristic,
                                                            &certStatusCharacteristic,
                                                            NULL },
};

static const HAPCharacteristic* const kStatusActiveChar = (const HAPCharacteristic*) &mtStatusActiveCharacteristic;
static const HAPCharacteristic* const kCertStatusChar = (const HAPCharacteristic*) &certStatusCharacteristic;
static const HAPCharacteristic* const kKeyIdChar = (const HAPCharacteristic*) &cameraKeyIdCharacteristic;

// rhkd --hksv3-status: the stored credentials' state, read-only, for a camera whose rhkd keeps running.
int hksv3_status_main(HAPPlatformKeyValueStoreRef kvs) {
    h.kvs = kvs;
    h.kv = (hksv3_kv_t) { .ctx = NULL, .get = KvGet, .set = KvSet, .del = KvDel };
    const char* problem = hksv3_prov_problem(&h.kv, NowS());
    printf("hksv3: %s%s\n", problem ? "not provisioned: " : "provisioned", problem ? problem : "");
    return problem ? 1 : 0;
}
