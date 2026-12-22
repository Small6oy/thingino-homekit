# thingino-homekit (rhkd)

Native Apple HomeKit for [Thingino](https://github.com/themactep/thingino-firmware) cameras. `rhkd` runs on the
camera and appears in the Home app as an IP camera. It needs no Homebridge, Scrypted or hub add-on.

It is built on Apple's open-source [HomeKit ADK](https://github.com/apple/HomeKitADK). The camera streaming
logic is ported from [HAP-NodeJS](https://github.com/homebridge/HAP-NodeJS). Video and audio come straight
from Thingino's raptor streamer (`rvd`, `rad`) through its shared-memory rings, so video is never re-encoded on
the camera. Recording audio is AAC-LC from one of rad's AAC outputs, or, if rad only has Opus, converted from Opus
on the camera.

**Architecture:** an interactive diagram of how rhkd connects Apple Home to raptor's rings and daemons is at
<https://small6oy.github.io/thingino-homekit/>.

## What works

- **Pairing:** with the setup code or QR code from the camera's web UI (**Services → HomeKit**). Pairings are
  stored on flash.
- **Live view:** H.264 video and Opus audio over SRTP, for **two viewers** at once. With an on-demand `aux`
  video stream in raptor (`[stream2]`), each viewer gets a stream sized and bitrate-matched to what iOS asks for;
  without it, rhkd picks `main` or `sub` as before. While Home is viewing, the bitrate of `sub` or `aux` follows
  iOS and the configured value is restored afterwards. Pause and resume from iOS are handled.
- **Two-way audio:** the talk button in Home plays through the camera speaker (Opus from iOS, decoded to PCM for
  rad's `speaker` ring). An **Echo Cancellation** switch in Home turns rad's echo canceller on while talking.
- **Snapshots** for the Home tile, from raptor's JPEG channel.
- **Motion sensor,** fed by raptor's motion detection (IVS), with a debounce.
- **One motion sensor per detection class** (Person, Pet, Package, Vehicle…) when raptor runs a YOLO model that
  reports classes (`[motion] algorithm = yolo`, and rvd `ivs-status` returning `class_mask`). Names come from
  `[motion] class_names`, else from the model's own conf (`X.conf` beside `model = X.bin`, as rvd reads it), and can
  be renamed in Home. The main Motion sensor stays the one HKSV records on,
  and counts only the classes in `[motion] record_classes` (unset: every class; `none`: never). Without such a
  model nothing changes.
- **Microphone mute.**
- **Video doorbell** (`RHKD_DOORBELL=true`): the camera is added to Home as a video doorbell, and a press of the
  camera's button (`rhkd-setup ring`, wired to the button by the firmware) rings it: a doorbell notification in Home
  and a trigger for automations. Off by default.
- **Privacy sync** (`RHKD_PRIVACY_SYNC=true`, or the switch on the web UI page): turning the camera off in the Home
  app turns Thingino's privacy mode on (every stream covered; a pan/tilt camera with a park position turns its lens
  away), turning it on turns privacy off. Privacy switched anywhere else (web UI, Home Assistant, MQTT) shows the
  camera as off/on in Home. Off by default: without it, off in Home only stops HomeKit.
- **HomeKit Secure Video:** recordings on motion, with a 4 s prebuffer, in the Home timeline (needs an
  iCloud+ plan and a home hub). Video is raptor's main H.264 stream as is, in fragmented MP4 over the HomeKit
  Data Stream. Audio is AAC-LC 16 kHz: taken as is from a rad output that carries it (`audio3`, `audio` or
  `audio2`, picked by codec), otherwise rad's Opus stream converted on the camera (libopus + faac). Audio is
  aligned to the video clock with raptor's media clock estimator, and recording data is paced by what the hub has
  acknowledged, so a weak uplink isn't flooded.
- **HomeKit Secure Video 3 (experimental, off by default):** `RHKD_MODE=hksv3` (`rhkd-setup setmode hksv3` or the
  switch on the web UI page) presents the camera the iOS/tvOS 27 way: H.265 multi-tier live view, Opus 48 kHz,
  snapshots over the data stream, and recordings the camera itself uploads to iCloud as sealed HLS/CMAF clips over
  HTTP/2 with mutual TLS. It needs every video stream in H.265, which `setmode` switches for you. Since 0.12.1 it
  records to iCloud with a real Home hub (two Wyze cameras, T31 and T41); it stays experimental while it gets more
  use. Details and limits in [docs/hksv3.md](docs/hksv3.md). Classic mode stays the default and is unchanged.
- **Camera settings in Home:** camera on/off, night vision (raptor's IR-cut daemon), status light, snapshot
  policy (Camera Operating Mode).
- **Web UI page:**
  - pairing status, setup code and QR;
  - restart, unpair and new code;
  - a codec compatibility check with a one-click fix.


Tested on a **Wyze Cam v4** (T41NQ) and a **Wyze Cam v3** (T31X).

## Requirements on the camera

- Thingino with the raptor streamer: `rvd` (video), `rad` (audio, also plays talk-back), and optionally `rmd`
  (motion). A raptor with an on-demand `aux` video stream enables per-viewer live view; rhkd uses it when present.
- For HKSV3 mode only: a CA bundle at `/etc/ssl/certs/ca-certificates.crt` (or `RHKD_INGEST_CA`) and NTP time.
- troglobit `mdnsd` for discovery. rhkd writes `/run/hap.service` and sends `mdnsd` a SIGHUP.
- **Codecs:** at least one video stream (main or sub) set to `codec = h264`, and Opus on one of rad's audio
  outputs in `/etc/raptor.conf`: `[audio] codec = opus`, or, with a rad that has extra outputs, for example
  `[audio2] codec = opus` (`on_demand = true` encodes it only while Home is viewing). HomeKit live view only
  takes H.264 and Opus or AAC-ELD, and raptor's AAC encoder can't produce AAC-ELD. For recordings, an AAC output
  at 16 kHz (for example `[audio3] codec = aac`, `bitrate = 32000`, on demand) saves converting Opus on the
  camera.

  `rhkd-setup fixcodecs`, or the **Make compatible** button in the web UI, sets these for you. If the
  codecs are wrong anyway, rhkd logs the reason instead of sending a stream iOS can't play.

## Build

In a Thingino firmware build, enable `BR2_PACKAGE_THINGINO_RHKD`.

Stand-alone, as a static musl mipsel binary:

```sh
./deps.sh                       # fetch HomeKitADK, mbedTLS 2.28, raptor-ipc, Opus and faac at pinned commits, apply patches/
make -C build CROSS=mipsel-linux-musl-
```

The output is `build/out/rhkd` and `build/out/hap-setupgen` (setup code generator).

mbedTLS is built with rhkd's own configuration (`src/config/rhkd_mbedtls_config.h`: the TLS 1.2 client, curves
and ciphers HomeKit and the HKSV3 upload need, nothing else). The HTTP/2 client for HKSV3 uploads is rhkd's own
(`src/rhkd/h2c.c`), with host tests and a fuzzer in `tools/h2c-test`.

**Audio options** (make variables):

| Variable | Default | |
|---|---|---|
| `TRANSCODE` | `1` | Include the Opus -> AAC fallback for recordings. `0` leaves out libopus and faac (~180 KB); recordings then need an AAC-LC 16 kHz rad output. |
| `SYSTEM_AUDIO` | `0` | `1` links the system libopus and libfaac instead of building the bundled copies. faac 1.30 and faac >= 3.0 (the `faac_encoder_*` ABI 3) work; a faac 2.x header stops the build with an error. |
| `AUDIO_CFLAGS` | | Include flags for the system headers, e.g. `-I$(SYSROOT)/usr/include/opus`. |

**Match the SoC's floating-point ABI.** Thingino builds T31 (XBurst1) code FP32 with legacy NaN, and T41
(XBurst2) code **FP64 with NAN2008**. A generic FP32 toolchain works on the T31, but on the T41 its
double-precision code (the AAC encoder) breaks on worker threads. Firmware builds get this right through the
Thingino toolchain. For stand-alone builds, `build/docker-build.sh` keeps an incremental tree on a (remote)
Docker host and picks the toolchain per SoC:

```sh
docker build -t thingino-hap-build build/                                     # T31: musl.cc, FP32
docker build -t thingino-hap-build-xburst2 -f build/Dockerfile.xburst2 build/ # T41: Thingino xburst2 toolchain, FP64
build/docker-build.sh                   # -> build/out/
SOC=xburst2 build/docker-build.sh       # -> build/out-xburst2/
TRANSCODE=1 build/docker-build.sh       # docker-build.sh defaults to TRANSCODE=0
```

`docker-build.sh` needs `BUILD_HOST=user@docker-host` (SSH access to the machine your docker context points at): the build tree lives there, so only changed sources are sent and object files are kept between builds.

## Install on a running camera (development)

```sh
./install.sh <camera-ip>        # set SSHPASS to use password SSH via sshpass
```

This installs the binary, the init script `S98rhkd`, the settings file `/etc/default/rhkd`, the `rhkd-setup`
helper and the web UI page. If there is no pairing store yet, it creates one. It also runs
`rhkd-setup fixcodecs`. Logs go to syslog: `logread | grep rhkd`.

## Settings (`/etc/default/rhkd`)

| Variable | Default | Meaning |
|---|---|---|
| `RHKD_ENABLED` | `true` | Start at boot |
| `RHKD_NAME` | hostname | Name shown when adding the camera |
| `RHKD_STORE` | `/etc/homekit/store` | Pairing store (keys and pairings) |
| `RHKD_LOG_LEVEL` | `2` | 0 none, 1 default, 2 info, 3 debug |
| `RHKD_MODE` | `classic` | `hksv3`: HomeKit Secure Video 3, **experimental** (set with `rhkd-setup setmode`, which also switches the codecs) |
| `RHKD_DOORBELL` | `false` | `true`: a video doorbell (Doorbell service, rung by `rhkd-setup ring`). Remove the camera from Home and add it again after changing it |
| `RHKD_PRIVACY_SYNC` | `false` | `true`: camera on/off in Home follows Thingino privacy mode and the other way round (`rhkd-setup privacysync on\|off`) |
| `RHKD_VIDEO_RING` | `auto` | `auto` (`aux` when present, else by requested bitrate), `main`, `sub` or `aux` |
| `RHKD_SNAPSHOT_RING` | `jpeg1` | JPEG channel used for snapshots |
| `RHKD_MOTION_MIN_HITS` / `_WINDOW_MS` / `_HOLD_SEC` | `2` / `3000` / `10` | Motion debounce |
| `RHKD_AUDIO_CLOCK` | negotiated rate | Opus RTP clock; `48000` for RFC 7587 (HomeKit stutters with it) |
| `RHKD_ADAPT_BITRATE` | `true` | `sub`/`aux` bitrate follows iOS during live view |
| `RHKD_MIN_BITRATE_KBPS` | `300` | Lower limit on `sub` (shared with other readers, e.g. an NVR's detect stream) |
| `RHKD_MIN_AUX_BITRATE_KBPS` | `100` | Lower limit on `aux` (only HomeKit reads it) |
| `RHKD_HDS_MAX_UNACKED_KB` | `256` | Recording back-pressure: unacknowledged data allowed before the next chunk; `0` turns pacing off |
| `RHKD_RECORD_RING` | `main` | Ring recorded for HKSV; `sub` gives small clips with far less memory and Wi-Fi load |
| `RHKD_PREBUFFER_MAX_KB` | `4096` | Memory for the recording prebuffer; oldest GOPs are dropped above it |
| `RHKD_BACKLOG_MAX_KB` | `6144` | Memory for the backlog while a recording is sent over a slow link |
| `RHKD_BACKLOG_PACE_PCT` | `200` | From the open, a recording is sent at most this % of the stream's bit rate; `0` = as fast as the hub acknowledges |
| `RHKD_INGEST_KEEP_KB` | `1024` | HKSV3: recent recording fragments kept for clip uploads (at least 256; never fewer than the newest 2 fragments) |

## Pairing helper

```sh
rhkd-setup status      # JSON: running, paired, people with access, setup code, codecs
rhkd-setup unpair      # forget all pairings (keeps the setup code)
rhkd-setup newcode     # new setup code (also unpairs)
rhkd-setup codecs      # current codecs and whether HomeKit can use them
rhkd-setup fixcodecs   # if no audio output is Opus, switch [audio] to Opus; if no stream is H.264, the substream to H.264
rhkd-setup ring        # ring the doorbell (RHKD_DOORBELL=true): sends rhkd SIGUSR1
rhkd-setup setmode hksv3|classic   # HKSV3 (experimental) or classic; switches every video stream to H.265 / H.264
rhkd-setup privacysync on|off      # camera on/off in Home <-> Thingino privacy mode (RHKD_PRIVACY_SYNC)
```

`rhkd --hksv3-status` prints whether the stored HKSV3 credentials are usable, and why not (read-only, next to
a running rhkd).

`rhkd --check-db` checks the accessory database for the current `RHKD_MODE` and `RHKD_DOORBELL` (unique IIDs,
attribute count) without starting; rhkd runs the same check at start. `tools/db-check` runs it under qemu-user for
both modes with the doorbell on and off.

## Matter

Matter support (`rmtd`) lives in its own repository: <https://github.com/Small6oy/thingino-matter>.

## Notes

- Accessories built with the open-source ADK aren't MFi-certified, so the Home app shows an "uncertified
  accessory" warning when you add the camera. The ADK is intended for non-commercial use.
- `src/rhkd/version.h` is reported as the accessory firmware revision. It must only ever go up: the ADK refuses to
  start after a downgrade.
- `patches/HomeKitADK/` holds our changes to the archived ADK:
  - camera snapshot support (`POST /resource`);
  - a `/dev/urandom` fallback on kernels without `getrandom` (T31, kernel 3.10).

## License

- rhkd: **GPL-3.0-or-later** ([LICENSE](LICENSE)). It links raptor-ipc (GPL-3.0).
- Apache-2.0, marked per file: the files adapted from HomeKit ADK and HAP-NodeJS, and the
  `pal-thingino` platform layer.
- MIT: `files/var/www/a/vendor/qrcode.js` (qrcode-generator 1.4.4).
- Fetched by `deps.sh`: HomeKit ADK and mbedTLS (Apache-2.0), raptor-ipc (GPL-3.0).
