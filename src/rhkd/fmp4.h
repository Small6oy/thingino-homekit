// SPDX-License-Identifier: GPL-3.0-or-later
// Minimal fragmented MP4 (ISO BMFF) writer for one H.264 (avc1) or H.265 (hvc1) video track, for HomeKit Secure Video.
// Layout as ffmpeg's -movflags frag_keyframe+empty_moov+default_base_moof: an init segment (ftyp + moov with
// mvex) and fragments of moof (mfhd, traf: tfhd default-base-is-moof, tfdt, trun) + mdat.
#ifndef RHKD_FMP4_H
#define RHKD_FMP4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FMP4_TIMESCALE 90000

typedef struct {
    const uint8_t* data; // Annex B access unit (start codes), as raptor publishes it
    size_t len;
    uint32_t duration;   // in FMP4_TIMESCALE units
    bool key;
} fmp4_sample_t;

typedef struct {
    const uint8_t* data; // one raw AAC frame (1024 samples)
    size_t len;
} fmp4_audio_t;

// Growable output buffer.
typedef struct {
    uint8_t* b;
    size_t len, cap;
    bool failed;
} fmp4_buf_t;

void fmp4_buf_free(fmp4_buf_t* o);

// Finds SPS and PPS in an Annex B keyframe. Returns false if either is missing.
bool fmp4_find_params(const uint8_t* au, size_t len, const uint8_t** sps, size_t* spsLen, const uint8_t** pps,
                      size_t* ppsLen);

// Init segment: track 1 = H.264 (width x height); track 2 = mono AAC at @audioRate if @asc is not NULL.
bool fmp4_init_segment(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* sps, size_t spsLen,
                       const uint8_t* pps, size_t ppsLen, const uint8_t* asc, size_t ascLen, uint32_t audioRate);

// One fragment (moof + mdat). @seq starts at 1; @baseTime is the decode time of the first video sample (90 kHz);
// @audioBase that of the first AAC frame (in audioRate units). Pass audioCount 0 for none.
bool fmp4_fragment(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                   const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase);

// --- H.265 (HKSV3) ---------------------------------------------------------------------------------------------------

// What an hvcC box repeats from an H.265 SPS.
typedef struct {
    uint8_t ptl[12]; // general profile_tier_level as in the SPS (profile space/tier/idc .. general_level_idc)
    uint32_t chromaFormat, lumaBits, chromaBits, subLayers;
    bool temporalIdNesting;
    uint32_t width, height; // cropped picture size
} fmp4_hevc_sps_t;

// Finds VPS, SPS and PPS in an Annex B H.265 keyframe.
bool fmp4_find_params_hevc(const uint8_t* au, size_t len, const uint8_t** vps, size_t* vpsLen, const uint8_t** sps,
                           size_t* spsLen, const uint8_t** pps, size_t* ppsLen);
// Parses an H.265 SPS NAL unit (with its 2-byte header).
bool fmp4_hevc_parse_sps(const uint8_t* nal, size_t len, fmp4_hevc_sps_t* out);
// RFC 6381 codecs string, e.g. "hvc1.1.6.L120.B0".
void fmp4_hvc1_codec(const uint8_t ptl[12], char* out, size_t cap);

// Init segment with an hvc1 sample entry (parameter sets in hvcC); audio as fmp4_init_segment.
bool fmp4_init_segment_hevc(fmp4_buf_t* o, uint16_t width, uint16_t height, const uint8_t* vps, size_t vpsLen,
                            const uint8_t* sps, size_t spsLen, const uint8_t* pps, size_t ppsLen,
                            const fmp4_hevc_sps_t* info, const uint8_t* asc, size_t ascLen, uint32_t audioRate);
// Fragment of H.265 samples (VPS/SPS/PPS/AUD NAL units left out of the samples, as hvc1 wants).
bool fmp4_fragment_hevc(fmp4_buf_t* o, uint32_t seq, uint64_t baseTime, const fmp4_sample_t* samples, size_t count,
                        const fmp4_audio_t* audio, size_t audioCount, uint64_t audioBase);
// Appends a ProducerReferenceTimeBox (version 1, flags 0, 32 bytes): @ntp = 64-bit NTP wall-clock time of the
// fragment's first sample, @mediaTime = its decode time in the track's timescale. HKSV3 hubs judge nothing without it.
void fmp4_prft(fmp4_buf_t* o, uint32_t track, uint64_t ntp, uint64_t mediaTime);

#endif
