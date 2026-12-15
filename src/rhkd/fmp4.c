// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal fragmented MP4 writer (see fmp4.h). Box layouts follow ISO/IEC 14496-12 and 14496-15 (avcC, hvcC).
#include "fmp4.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---------------------------------------------------------------------------------------------------------------------
// Buffer helpers

void fmp4_buf_free(fmp4_buf_t* o) {
    free(o->b);
    o->b = NULL;
    o->len = o->cap = 0;
}

static void need(fmp4_buf_t* o, size_t n) {
    if (o->failed || o->len + n <= o->cap)
        return;
    size_t cap = o->cap ? o->cap : 4096;
    while (cap < o->len + n)
        cap *= 2;
    uint8_t* b = realloc(o->b, cap);
    if (!b) {
        o->failed = true;
        return;
    }
    o->b = b;
    o->cap = cap;
}

static void put(fmp4_buf_t* o, const void* p, size_t n) {
    need(o, n);
    if (o->failed)
        return;
    memcpy(o->b + o->len, p, n);
    o->len += n;
}

static void u8(fmp4_buf_t* o, uint8_t v) {
    put(o, &v, 1);
}

static void u16(fmp4_buf_t* o, uint16_t v) {
    uint8_t b[2] = { (uint8_t) (v >> 8), (uint8_t) v };
    put(o, b, 2);
}

static void u32(fmp4_buf_t* o, uint32_t v) {
    uint8_t b[4] = { (uint8_t) (v >> 24), (uint8_t) (v >> 16), (uint8_t) (v >> 8), (uint8_t) v };
    put(o, b, 4);
}

static void u64(fmp4_buf_t* o, uint64_t v) {
    u32(o, (uint32_t) (v >> 32));
    u32(o, (uint32_t) v);
}

static void zeros(fmp4_buf_t* o, size_t n) {
    need(o, n);
    if (o->failed)
        return;
    memset(o->b + o->len, 0, n);
    o->len += n;
}

// Opens a box: writes a size placeholder and the type, returns the offset to patch.
static size_t box(fmp4_buf_t* o, const char* type) {
    size_t at = o->len;
    u32(o, 0);
    put(o, type, 4);
    return at;
}

static size_t fullbox(fmp4_buf_t* o, const char* type, uint8_t version, uint32_t flags) {
    size_t at = box(o, type);
    u32(o, ((uint32_t) version << 24) | (flags & 0xFFFFFF));
    return at;
}

static void end(fmp4_buf_t* o, size_t at) {
    if (o->failed)
        return;
    uint32_t n = (uint32_t) (o->len - at);
    o->b[at] = (uint8_t) (n >> 24);
    o->b[at + 1] = (uint8_t) (n >> 16);
    o->b[at + 2] = (uint8_t) (n >> 8);
    o->b[at + 3] = (uint8_t) n;
}

static void matrix(fmp4_buf_t* o) {
    static const uint32_t m[9] = { 0x00010000, 0, 0, 0, 0x00010000, 0, 0, 0, 0x40000000 };
    for (int i = 0; i < 9; i++)
        u32(o, m[i]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Annex B

typedef struct {
    const uint8_t* p;
    size_t n;
} nal_t;

// Splits an Annex B buffer into NAL units (without start codes). Returns the count.
static size_t split(const uint8_t* d, size_t len, nal_t* out, size_t max) {
    size_t count = 0, i = 0, start = (size_t) -1;
    while (i + 3 <= len) {
        if (d[i] == 0 && d[i + 1] == 0 && (d[i + 2] == 1 || (i + 4 <= len && d[i + 2] == 0 && d[i + 3] == 1))) {
            size_t sc = d[i + 2] == 1 ? 3 : 4;
            if (start != (size_t) -1 && count < max) {
                size_t e = i;
                while (e > start && d[e - 1] == 0)
                    e--;
                out[count++] = (nal_t) { d + start, e - start };
            }
            i += sc;
            start = i;
        } else {
            i++;
        }
    }
    if (start != (size_t) -1 && start < len && count < max)
        out[count++] = (nal_t) { d + start, len - start };
    return count;
}

bool fmp4_find_params(const uint8_t* au, size_t len, const uint8_t** sps, size_t* spsLen, const uint8_t** pps,
                      size_t* ppsLen) {
    nal_t n[32];
    size_t c = split(au, len, n, 32);
    *sps = *pps = NULL;
    for (size_t i = 0; i < c; i++) {
        uint8_t t = n[i].p[0] & 0x1F;
        if (t == 7 && !*sps) {
            *sps = n[i].p;
            *spsLen = n[i].n;
        } else if (t == 8 && !*pps) {
            *pps = n[i].p;
            *ppsLen = n[i].n;
        }
    }
    return *sps && *pps && *spsLen >= 4;
}

// ---------------------------------------------------------------------------------------------------------------------
// Init segment

static void audio_trak(fmp4_buf_t* o, const uint8_t* asc, size_t ascLen, uint32_t rate) {
    size_t trak = box(o, "trak");
    size_t b = fullbox(o, "tkhd", 0, 0x000003);
    u32(o, 0);
    u32(o, 0);
    u32(o, 2); // track_ID
    u32(o, 0);
    u32(o, 0);
    zeros(o, 8);
    u16(o, 0);
    u16(o, 1);      // alternate_group
    u16(o, 0x0100); // volume
    u16(o, 0);
    matrix(o);
    u32(o, 0);
    u32(o, 0);
    end(o, b);
    size_t mdia = box(o, "mdia");
    b = fullbox(o, "mdhd", 0, 0);
    u32(o, 0);
    u32(o, 0);
    u32(o, rate);
    u32(o, 0);
    u16(o, 0x55C4);
    u16(o, 0);
    end(o, b);
    b = fullbox(o, "hdlr", 0, 0);
    u32(o, 0);
    put(o, "soun", 4);
    zeros(o, 12);
    put(o, "SoundHandler", 13);
    end(o, b);
    size_t minf = box(o, "minf");
    b = fullbox(o, "smhd", 0, 0);
    u32(o, 0);
    end(o, b);
    size_t dinf = box(o, "dinf");
    size_t dref = fullbox(o, "dref", 0, 0);
    u32(o, 1);
    b = fullbox(o, "url ", 0, 1);
    end(o, b);
    end(o, dref);
    end(o, dinf);
    size_t stbl = box(o, "stbl");
    size_t stsd = fullbox(o, "stsd", 0, 0);
    u32(o, 1);
    size_t mp4a = box(o, "mp4a");
    zeros(o, 6);
    u16(o, 1); // data_reference_index
    zeros(o, 8);
    u16(o, 1);  // channelcount
    u16(o, 16); // samplesize
    u16(o, 0);
    u16(o, 0);
    u32(o, rate << 16);
    size_t esds = fullbox(o, "esds", 0, 0);
    // ES_Descriptor { ES_ID 2, DecoderConfigDescriptor { mp4a, audio, DecoderSpecificInfo = ASC }, SLConfig }
    u8(o, 0x03);
    u8(o, (uint8_t) (3 + 2 + 13 + 2 + ascLen + 3));
    u16(o, 2);
    u8(o, 0);
    u8(o, 0x04);
    u8(o, (uint8_t) (13 + 2 + ascLen));
    u8(o, 0x40); // MPEG-4 audio
    u8(o, 0x15); // audio stream
    u8(o, 0);
    u16(o, 0); // bufferSizeDB
    u32(o, 0); // maxBitrate
    u32(o, 0); // avgBitrate
    u8(o, 0x05);
    u8(o, (uint8_t) ascLen);
    put(o, asc, ascLen);
    u8(o, 0x06);
    u8(o, 1);
    u8(o, 2);
    end(o, esds);
    end(o, mp4a);
    end(o, stsd);
    b = fullbox(o, "stts", 0, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stsc", 0, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stsz", 0, 0);
    u32(o, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stco", 0, 0);
    u32(o, 0);
    end(o, b);
    end(o, stbl);
    end(o, minf);
    end(o, mdia);
    end(o, trak);
}

typedef struct {
    const uint8_t *vps, *sps, *pps;
    size_t vpsLen, spsLen, ppsLen;
    const fmp4_hevc_sps_t* info;
} hevc_cfg_t;

static void hvcC(fmp4_buf_t* o, const hevc_cfg_t* hv) {
    // HEVCDecoderConfigurationRecord (ISO/IEC 14496-15, 8.3.3.1), as umfula's outputs/fmp4.rs writes it.
    const fmp4_hevc_sps_t* i = hv->info;
    size_t b = box(o, "hvcC");
    u8(o, 1);
    put(o, i->ptl, 12);
    u16(o, 0xF000); // min_spatial_segmentation_idc 0
    u8(o, 0xFC);    // parallelismType 0
    u8(o, (uint8_t) (0xFC | (i->chromaFormat & 3)));
    u8(o, (uint8_t) (0xF8 | ((i->lumaBits - 8) & 7)));
    u8(o, (uint8_t) (0xF8 | ((i->chromaBits - 8) & 7)));
    u16(o, 0); // avgFrameRate unknown
    // constantFrameRate 0, numTemporalLayers, temporalIdNested, lengthSizeMinusOne 3
    u8(o, (uint8_t) ((((i->subLayers + 1) & 7) << 3) | (i->temporalIdNesting ? 4 : 0) | 3));
    u8(o, 3); // numOfArrays
    const uint8_t* nal[3] = { hv->vps, hv->sps, hv->pps };
    size_t len[3] = { hv->vpsLen, hv->spsLen, hv->ppsLen };
    for (int k = 0; k < 3; k++) {
        u8(o, (uint8_t) (0x80 | (32 + k))); // array_completeness 1, VPS/SPS/PPS
        u16(o, 1);
        u16(o, (uint16_t) len[k]);
        put(o, nal[k], len[k]);
    }
    end(o, b);
}

static bool init_segment(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* sps, size_t spsLen,
                         const uint8_t* pps, size_t ppsLen, const hevc_cfg_t* hv, const uint8_t* asc, size_t ascLen,
                         uint32_t audioRate) {
    bool audio = asc && ascLen && ascLen < 64 && audioRate;
    size_t b = box(o, "ftyp");
    put(o, "iso5", 4);
    u32(o, 512);
    put(o, "iso5iso6mp41", 12);
    end(o, b);

    size_t moov = box(o, "moov");
    b = fullbox(o, "mvhd", 0, 0);
    u32(o, 0);    // creation
    u32(o, 0);    // modification
    u32(o, 1000); // timescale
    u32(o, 0);    // duration (fragmented)
    u32(o, 0x00010000);
    u16(o, 0x0100);
    zeros(o, 10);
    matrix(o);
    zeros(o, 24); // pre_defined
    u32(o, audio ? 3 : 2); // next_track_ID
    end(o, b);

    size_t trak = box(o, "trak");
    b = fullbox(o, "tkhd", 0, 0x000003); // enabled, in movie
    u32(o, 0);
    u32(o, 0);
    u32(o, 1); // track_ID
    u32(o, 0);
    u32(o, 0); // duration
    zeros(o, 8);
    u16(o, 0); // layer
    u16(o, 0); // alternate_group
    u16(o, 0); // volume (video)
    u16(o, 0);
    matrix(o);
    u32(o, (uint32_t) width << 16);
    u32(o, (uint32_t) height << 16);
    end(o, b);

    size_t mdia = box(o, "mdia");
    b = fullbox(o, "mdhd", 0, 0);
    u32(o, 0);
    u32(o, 0);
    u32(o, FMP4_TIMESCALE);
    u32(o, 0);
    u16(o, 0x55C4); // "und"
    u16(o, 0);
    end(o, b);
    b = fullbox(o, "hdlr", 0, 0);
    u32(o, 0);
    put(o, "vide", 4);
    zeros(o, 12);
    put(o, "VideoHandler", 13); // with NUL
    end(o, b);

    size_t minf = box(o, "minf");
    b = fullbox(o, "vmhd", 0, 1);
    zeros(o, 8);
    end(o, b);
    size_t dinf = box(o, "dinf");
    size_t dref = fullbox(o, "dref", 0, 0);
    u32(o, 1);
    b = fullbox(o, "url ", 0, 1); // self-contained
    end(o, b);
    end(o, dref);
    end(o, dinf);

    size_t stbl = box(o, "stbl");
    size_t stsd = fullbox(o, "stsd", 0, 0);
    u32(o, 1);
    size_t avc1 = box(o, hv ? "hvc1" : "avc1");
    zeros(o, 6);
    u16(o, 1); // data_reference_index
    zeros(o, 16);
    u16(o, width);
    u16(o, height);
    u32(o, 0x00480000); // 72 dpi
    u32(o, 0x00480000);
    u32(o, 0);
    u16(o, 1); // frame_count
    zeros(o, 32); // compressorname
    u16(o, 0x0018);
    u16(o, 0xFFFF);
    if (hv) {
        hvcC(o, hv);
    } else {
        size_t avcC = box(o, "avcC");
        u8(o, 1);
        u8(o, sps[1]); // profile
        u8(o, sps[2]); // compatibility
        u8(o, sps[3]); // level
        u8(o, 0xFF);   // 4-byte NAL lengths
        u8(o, 0xE1);   // 1 SPS
        u16(o, (uint16_t) spsLen);
        put(o, sps, spsLen);
        u8(o, 1); // 1 PPS
        u16(o, (uint16_t) ppsLen);
        put(o, pps, ppsLen);
        end(o, avcC);
    }
    end(o, avc1);
    end(o, stsd);
    b = fullbox(o, "stts", 0, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stsc", 0, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stsz", 0, 0);
    u32(o, 0);
    u32(o, 0);
    end(o, b);
    b = fullbox(o, "stco", 0, 0);
    u32(o, 0);
    end(o, b);
    end(o, stbl);
    end(o, minf);
    end(o, mdia);
    end(o, trak);
    if (audio)
        audio_trak(o, asc, ascLen, audioRate);

    size_t mvex = box(o, "mvex");
    for (uint32_t t = 1; t <= (audio ? 2u : 1u); t++) {
        b = fullbox(o, "trex", 0, 0);
        u32(o, t); // track_ID
        u32(o, 1); // default_sample_description_index
        u32(o, 0);
        u32(o, 0);
        u32(o, 0);
        end(o, b);
    }
    end(o, mvex);
    end(o, moov);
    return !o->failed;
}

bool fmp4_init_segment(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* sps, size_t spsLen,
                       const uint8_t* pps, size_t ppsLen, const uint8_t* asc, size_t ascLen, uint32_t audioRate) {
    return init_segment(o, width, height, sps, spsLen, pps, ppsLen, NULL, asc, ascLen, audioRate);
}

bool fmp4_init_segment_hevc(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* vps, size_t vpsLen,
                            const uint8_t* sps, size_t spsLen, const uint8_t* pps, size_t ppsLen,
                            const fmp4_hevc_sps_t* info, const uint8_t* asc, size_t ascLen, uint32_t audioRate) {
    if (!vps || !sps || !pps || !info || vpsLen > 0xFFFF || spsLen > 0xFFFF || ppsLen > 0xFFFF)
        return false;
    hevc_cfg_t hv = { .vps = vps, .sps = sps, .pps = pps, .vpsLen = vpsLen, .spsLen = spsLen, .ppsLen = ppsLen,
                      .info = info };
    return init_segment(o, width, height, sps, spsLen, pps, ppsLen, &hv, asc, ascLen, audioRate);
}

// ---------------------------------------------------------------------------------------------------------------------
// H.265 parameter sets

bool fmp4_find_params_hevc(const uint8_t* au, size_t len, const uint8_t** vps, size_t* vpsLen, const uint8_t** sps,
                           size_t* spsLen, const uint8_t** pps, size_t* ppsLen) {
    nal_t n[32];
    size_t c = split(au, len, n, 32);
    *vps = *sps = *pps = NULL;
    *vpsLen = *spsLen = *ppsLen = 0;
    for (size_t i = 0; i < c; i++) {
        if (n[i].n < 3)
            continue;
        uint8_t t = (n[i].p[0] >> 1) & 0x3F;
        if (t == 32 && !*vps) {
            *vps = n[i].p;
            *vpsLen = n[i].n;
        } else if (t == 33 && !*sps) {
            *sps = n[i].p;
            *spsLen = n[i].n;
        } else if (t == 34 && !*pps) {
            *pps = n[i].p;
            *ppsLen = n[i].n;
        }
    }
    return *vps && *sps && *pps;
}

// Bit reader over an RBSP (emulation prevention bytes removed).
typedef struct {
    const uint8_t* d;
    size_t n, pos; // pos in bits
    bool bad;
} bits_t;

static uint32_t rd(bits_t* b, unsigned k) {
    uint32_t v = 0;
    while (k--) {
        if (b->pos >= b->n * 8) {
            b->bad = true;
            return 0;
        }
        v = (v << 1) | ((b->d[b->pos / 8] >> (7 - b->pos % 8)) & 1);
        b->pos++;
    }
    return v;
}

static uint32_t ue(bits_t* b) {
    unsigned zeros = 0;
    while (!b->bad && rd(b, 1) == 0)
        if (++zeros > 31) {
            b->bad = true;
            return 0;
        }
    return zeros ? ((1u << zeros) - 1) + rd(b, zeros) : 0;
}

bool fmp4_hevc_parse_sps(const uint8_t* nal, size_t len, fmp4_hevc_sps_t* out) {
    if (len < 15 || ((nal[0] >> 1) & 0x3F) != 33)
        return false;
    uint8_t rbsp[256];
    size_t n = 0, zeros = 0;
    for (size_t i = 2; i < len && n < sizeof rbsp; i++) { // skip the 2-byte NAL header
        if (zeros >= 2 && nal[i] == 3) {
            zeros = 0;
            continue;
        }
        zeros = nal[i] == 0 ? zeros + 1 : 0;
        rbsp[n++] = nal[i];
    }
    if (n < 13)
        return false;
    memset(out, 0, sizeof *out);
    memcpy(out->ptl, rbsp + 1, 12); // general profile_tier_level (after vps id, sub layers, nesting: 1 byte)
    bits_t b = { rbsp, n, 0, false };
    rd(&b, 4); // sps_video_parameter_set_id
    uint32_t subLayers = rd(&b, 3);
    out->subLayers = subLayers;
    out->temporalIdNesting = rd(&b, 1) == 1;
    rd(&b, 32); // general profile: space, tier, idc, compatibility flags...
    rd(&b, 32);
    rd(&b, 32); // ... constraint flags, general_level_idc
    bool prof[8] = { 0 }, lvl[8] = { 0 };
    for (uint32_t i = 0; i < subLayers; i++) {
        prof[i] = rd(&b, 1);
        lvl[i] = rd(&b, 1);
    }
    if (subLayers > 0)
        for (uint32_t i = subLayers; i < 8; i++)
            rd(&b, 2);
    for (uint32_t i = 0; i < subLayers; i++) {
        if (prof[i]) {
            rd(&b, 32);
            rd(&b, 32);
            rd(&b, 24);
        }
        if (lvl[i])
            rd(&b, 8);
    }
    ue(&b); // sps_seq_parameter_set_id
    uint32_t chroma = ue(&b);
    if (chroma == 3)
        rd(&b, 1);
    uint32_t w = ue(&b), h = ue(&b);
    uint32_t cl = 0, cr = 0, ct = 0, cb = 0;
    if (rd(&b, 1)) {
        cl = ue(&b);
        cr = ue(&b);
        ct = ue(&b);
        cb = ue(&b);
    }
    uint32_t subW = chroma == 1 || chroma == 2 ? 2 : 1, subH = chroma == 1 ? 2 : 1;
    out->chromaFormat = chroma;
    out->lumaBits = ue(&b) + 8;
    out->chromaBits = ue(&b) + 8;
    if (b.bad || chroma > 3 || (cl + cr) * subW >= w || (ct + cb) * subH >= h)
        return false;
    out->width = w - (cl + cr) * subW;
    out->height = h - (ct + cb) * subH;
    return true;
}

void fmp4_hvc1_codec(const uint8_t ptl[12], char* out, size_t cap) {
    static const char* const space[] = { "", "A", "B", "C" };
    uint32_t compat = (uint32_t) ptl[1] << 24 | (uint32_t) ptl[2] << 16 | (uint32_t) ptl[3] << 8 | ptl[4], rev = 0;
    for (int i = 0; i < 32; i++)
        if (compat & (1u << i))
            rev |= 1u << (31 - i);
    int n = snprintf(out, cap, "hvc1.%s%u.%X.%c%u", space[ptl[0] >> 6], ptl[0] & 0x1F, rev,
                     (ptl[0] & 0x20) ? 'H' : 'L', ptl[11]);
    int last = 10; // constraint bytes 5..10, trailing zero bytes left out
    while (last >= 5 && ptl[last] == 0)
        last--;
    for (int i = 5; i <= last && n > 0 && (size_t) n < cap; i++)
        n += snprintf(out + n, cap - (size_t) n, ".%X", ptl[i]);
}

void fmp4_prft(fmp4_buf_t* o, uint32_t track, uint64_t ntp, uint64_t mediaTime) {
    size_t b = fullbox(o, "prft", 1, 0);
    u32(o, track);
    u64(o, ntp);
    u64(o, mediaTime);
    end(o, b);
}

// ---------------------------------------------------------------------------------------------------------------------
// Fragments

// Whether a NAL unit goes into the sample: H.264 drops AUDs; H.265 (hvc1) also drops VPS/SPS/PPS, which live
// in the hvcC box.
static bool keep_nal(const nal_t* n, bool hevc) {
    if (!n->n)
        return false;
    if (!hevc)
        return (n->p[0] & 0x1F) != 9;
    uint8_t t = (n->p[0] >> 1) & 0x3F;
    return t < 32 || t > 35;
}

// Size of a sample once converted to AVCC/HVCC (4-byte lengths), without the NALs keep_nal drops.
static size_t avcc_size(const fmp4_sample_t* s, bool hevc) {
    nal_t n[64];
    size_t c = split(s->data, s->len, n, 64), total = 0;
    for (size_t i = 0; i < c; i++)
        if (keep_nal(&n[i], hevc))
            total += 4 + n[i].n;
    return total;
}

static void put_avcc(fmp4_buf_t* o, const fmp4_sample_t* s, bool hevc) {
    nal_t n[64];
    size_t c = split(s->data, s->len, n, 64);
    for (size_t i = 0; i < c; i++)
        if (keep_nal(&n[i], hevc)) {
            u32(o, (uint32_t) n[i].n);
            put(o, n[i].p, n[i].n);
        }
}

static void patch32(fmp4_buf_t* o, size_t at, uint32_t v) {
    if (o->failed)
        return;
    o->b[at] = (uint8_t) (v >> 24);
    o->b[at + 1] = (uint8_t) (v >> 16);
    o->b[at + 2] = (uint8_t) (v >> 8);
    o->b[at + 3] = (uint8_t) v;
}

static bool fragment(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                     const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase, bool hevc) {
    size_t* sizes = malloc(count * sizeof *sizes);
    if (!sizes)
        return false;
    for (size_t i = 0; i < count; i++)
        sizes[i] = avcc_size(&samples[i], hevc);

    size_t moofAt = box(o, "moof");
    size_t b = fullbox(o, "mfhd", 0, 0);
    u32(o, seq);
    end(o, b);
    size_t traf = box(o, "traf");
    b = fullbox(o, "tfhd", 0, 0x020000); // default-base-is-moof
    u32(o, 1);
    end(o, b);
    b = fullbox(o, "tfdt", 1, 0);
    u64(o, baseTime);
    end(o, b);
    // data offset, per-sample duration, size and flags
    size_t trun = fullbox(o, "trun", 0, 0x000001 | 0x000100 | 0x000200 | 0x000400);
    u32(o, (uint32_t) count);
    size_t dataOffsetAt = o->len;
    u32(o, 0);
    for (size_t i = 0; i < count; i++) {
        u32(o, samples[i].duration);
        u32(o, (uint32_t) sizes[i]);
        // sync: depends_on = 2 (no other); non-sync: depends_on = 1, sample_is_non_sync_sample
        u32(o, samples[i].key ? 0x02000000 : 0x01010000);
    }
    end(o, trun);
    end(o, traf);

    size_t audioOffsetAt = 0, audioTotal = 0;
    if (audioCount) {
        size_t atraf = box(o, "traf");
        b = fullbox(o, "tfhd", 0, 0x020000);
        u32(o, 2);
        end(o, b);
        b = fullbox(o, "tfdt", 1, 0);
        u64(o, audioBase);
        end(o, b);
        size_t atrun = fullbox(o, "trun", 0, 0x000001 | 0x000100 | 0x000200);
        u32(o, (uint32_t) audioCount);
        audioOffsetAt = o->len;
        u32(o, 0);
        for (size_t i = 0; i < audioCount; i++) {
            u32(o, 1024);
            u32(o, (uint32_t) audio[i].len);
            audioTotal += audio[i].len;
        }
        end(o, atrun);
        end(o, atraf);
    }
    end(o, moofAt);

    size_t total = 0;
    for (size_t i = 0; i < count; i++)
        total += sizes[i];
    free(sizes);
    // data_offset: from the start of moof to the sample bytes (after the 8-byte mdat header); audio follows video.
    size_t moofLen = o->len - moofAt;
    patch32(o, dataOffsetAt, (uint32_t) (moofLen + 8));
    if (audioCount)
        patch32(o, audioOffsetAt, (uint32_t) (moofLen + 8 + total));
    u32(o, (uint32_t) (8 + total + audioTotal));
    put(o, "mdat", 4);
    for (size_t i = 0; i < count; i++)
        put_avcc(o, &samples[i], hevc);
    for (size_t i = 0; i < audioCount; i++)
        put(o, audio[i].data, audio[i].len);
    return !o->failed;
}

bool fmp4_fragment(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                   const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase) {
    return fragment(o, seq, baseTime, samples, count, audio, audioCount, audioBase, false);
}

bool fmp4_fragment_hevc(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                        const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase) {
    return fragment(o, seq, baseTime, samples, count, audio, audioCount, audioBase, true);
}
