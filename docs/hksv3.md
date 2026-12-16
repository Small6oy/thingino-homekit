# HKSV3 in rhkd (HomeKit Secure Video 3, iOS/tvOS 27)

**Experimental.** Since 0.12.1 it records to iCloud with a real Home hub (iOS 27, two cameras: Wyze Cam v3 / T31
and Wyze Cam v4 / T41). Classic mode stays the default.

Opt-in: `RHKD_MODE=hksv3` in `/etc/default/rhkd`, set with `rhkd-setup setmode hksv3` or the **HomeKit Secure Video 3**
switch on the HomeKit page. HKSV3 needs H.265, so turning it on switches **every** video stream (main, sub, aux) to
H.265 and audio to Opus, for every viewer of the camera; turning it off switches them back to H.264. Classic mode
behaves exactly as before (same accessory database, same configuration number).

## What is in it

| Part | Files |
|---|---|
| Services, characteristics, provisioning, uploads | `src/rhkd/hksv3.c`, `hksv3_proto.c` (no ADK dependency, host-tested) |
| H.265 live view (RFC 7798: FU 49, VPS/SPS/PPS aggregation 48), camera-chosen SRTP keys, Opus 48 kHz 20 ms | `stream.c` |
| H.265 recordings (hvc1/hvcC), `prft` before every `moof` | `fmp4.c`, `recorder.c` |
| Snapshots over HomeKit Data Stream (`ipcamera.snapshot`) | `recording.c` |
| Clip upload: HLS over CMAF, AES-256-GCM sealed, HTTP/2 + mutual TLS | `ingest.c`, `h2put.c` + `h2c.c` (own HTTP/2 client), `hksv3_crypto.c` |
| Web UI switch, `rhkd-setup setmode` | `files/` |

IIDs (hksv3 mode): Capabilities 0x13, Global Operating Mode 0x16, Multi-Tier RTP 0x26 (primary), Motion sensor
0x50 (+ Motion Enabled 0x55), Data Stream 0x70, Recording 0x80 (Active + Audio Active only), Buffer 0xC0,
Camera Key 0xC8, Certificates 0xD0, Doorbell 0xE0 (with `RHKD_DOORBELL=true`; classic keeps it on 0xC0); no legacy
stream services. rhkd checks at start that no IID is used twice (`rhkd --check-db`, `tools/db-check`).

## Tested (2026-12-15, Wyze v3 test instance next to the live rhkd, umfula's hapctl as the controller)

- Accessory database accepted at start; pairing; capabilities, tiers (H.265 PT 99), Opus tier (PT 110).
- Provisioning: CSR (P-256, `CN=<device id>`, raw r||s nonce signature) verifies with openssl; certificate, camera key,
  publishing point; certificate status.
- Snapshot over the data stream: 39 KB JPEG in ~1.1 s.
- Recording pull: fragments with `prft`, H.264 (main) and **H.265 hvc1** (aux switched to H.265 for the test), FFprobe
  clean.
- Upload: 9 objects in order (`index.m3u8`, `high/index.m3u8`, `high.init`, `segment_1001..`, closing playlist), each
  over HTTP/2 with the client certificate, User-Agent `HKSV/3.0 rhkd/0.10.4 (Thingino; <image>; <build>)`; the clip
  decrypts with the content key and plays (H.264 and H.265). TLS 1.2 handshake 370-490 ms on the T31.
- **H.265 multi-tier live view**: 1799 SRTP packets, 0 failed tags, VPS/SPS/PPS in AP packets, FFmpeg decodes
  236 frames 1280x720 HEVC with no complaints; Opus 20 ms steps at 48 kHz.
- Host tests: `tools/hksv3-test/run.sh` 116/116, `tools/h2put-test/run.sh`.

## Tested again for 0.12.0 (2026-12-16)

- Same hapctl run on the v3 test instance with 0.12.0 (own mbedTLS config, h2c, 1 MB fragment store): capabilities,
  CSR, provisioning, snapshot, recording pull, upload of 8-15 objects; the sealed clip decrypts and plays (H.264 +
  AAC, no errors). TLS 1.2 ECDHE-ECDSA AES-256-GCM, handshake ~320 ms.
- Doorbell in HKSV3 mode: two rings, each an event on 1.225 (Programmable Switch Event, single press).
- h2c: `tools/h2c-test` 890 checks (HPACK against Python `hpack`: 798 blocks, 7778 fields), libFuzzer 900 s
  (8.5 M runs, no crash); `tools/h2put-test/interop.sh` against nginx, h2o and Caddy (mutual TLS, early 401):
  60/60 bodies byte-identical; TLS + h2 to Apple, iCloud, Google and Cloudflare front ends.

- With a real Home hub (0.12.1, 2026-12-16): pairing in HKSV3 mode, H.265 live view (tiers 1 and 2) with Opus,
  snapshots over the data stream, provisioning (CSR, certificate, Camera Key, publishing point), motion-triggered
  recordings with the hub's record / do-not-record verdicts, uploads to Apple's ingest over TLS 1.2 + HTTP/2
  (ECDHE-ECDSA ChaCha20-Poly1305), clips play in the Home app. Provisioning survives an rhkd restart.
- Apple's publishing point: a ~770-byte https URL (type 1), then each server CA as its own type-2 item. 0.12.0 read
  the URL into 512 bytes and refused it ("error updating the setting" in Home); 0.12.1 takes up to 2 KB.

## Limits seen with a real hub

- Every stream is H.265 in this mode, so anything that only takes H.264 shows no picture: raptor's WebRTC page
  (`/preview.html`) and a Matter camera bridge, for example.
- A weak Wi-Fi uplink: Home's live view (even behind the settings screen) and the recording setup share it with
  every other reader of the camera. With the main stream above what the link can send, the setup times out and Home
  shows "error updating the setting". Keep the main stream's bitrate well under the uplink (one camera needed
  3 Mbit/s -> 1.5 Mbit/s, keyframe every 2 s).
- `rhkd --hksv3-status` and the start-up log name why a camera is not provisioned.

## Not tested / not built

- Talk-back in hksv3 mode, Needs Update renewal (53 days).
- Not built: WebRTC Stream Management (needed for viewing from away), Buffer Event queue, Motion Zones,
  Contributing Sensors.
- mbedTLS 2.28 speaks TLS 1.2 only (Apple's ingest answers TLS 1.2 today) and does not match IP addresses in
  certificates (IP-literal hosts get chain checks only; Apple's are DNS names).
- The camera needs `/etc/ssl/certs/ca-certificates.crt` (or `RHKD_INGEST_CA`) plus the publishing point's CAs, and
  NTP time.

## Cost

| | classic 0.10.4 | hksv3 branch before 0.12 | 0.12.0 |
|---|---|---|---|
| rhkd T31, stripped | 853,508 B | 1,380,332 B | 1,056,348 B |
| rhkd T41, stripped | 860,112 B | 1,322,024 B | 992,740 B |

0.12.0 saves ~320 KB on both: mbedTLS built with rhkd's own configuration (`src/config/rhkd_mbedtls_config.h`,
-215 KB on the T31: TLS 1.2 client only, P-256/P-384/X25519, AES-GCM/ChaCha20, no error strings, no self tests)
and a small HTTP/2 client (`h2c.c`, ~860 lines) instead of nghttp2 (-112 KB). RSA stays: www.apple.com and
www.icloud.com serve RSA chains.

RSS on the v3 (T31) during the 60 s hapctl HKSV3 run (record + upload, 800 kbit/s), sampled every second; runs vary
by about 1 MB:

| | median | max |
|---|---|---|
| hksv3 branch before 0.12 (nghttp2, 3 MB store) | 7.2 MB | 10.1 MB |
| 0.12.0, `RHKD_INGEST_KEEP_KB=3072` | 6.6-7.2 MB | 9.2-9.6 MB |
| 0.12.0, default 1 MB store | 5.2-6.6 MB | 8.1-9.3 MB |
| classic 0.12.0 (live view + HKSV recording) | 3.2 MB | 5.4 MB |

On the host (`tools/h2put-test`, clip A) the heap peak drops from 2093 KB to 1296 KB with the 1 MB store.

### Fragment store size (`RHKD_INGEST_KEEP_KB`, default 1024)

A clip starts at the fragment the hub judged plus the one before it, and the store always keeps the newest two
fragments whatever the limit. At the v3's 800 kbit/s a 4-6 s fragment is 0.4-0.6 MB, so 1 MB holds two; on the v4
main stream (3-4 Mbit/s, 1.5-2 MB fragments) the two-fragment floor decides. The store is only trimmed past
max(2 x limit, 3 x newest fragment), so one slow upload does not drop the fragment being sent. Raise the limit for
pre-roll longer than two fragments.
