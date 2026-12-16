# Changelog

Release notes for each version, with resource tables, are on the
[GitHub releases page](https://github.com/Small6oy/thingino-homekit/releases). This file lists the changes from
0.12.0 on.

## 0.12.1

- **HKSV3 works with a real Home hub.** Apple's publishing point is a ~770-byte URL; 0.12.0 read it into 512 bytes and
  refused it, so Home showed "error updating the setting" for Stream & Allow Recording. URLs up to 2 KB are taken now,
  and the TLV reader skips large items before the one it wants (a server CA list of several KB). Tested on two
  cameras with a real hub: recordings upload to iCloud and play in the Home app.
- **Why not provisioned:** the start-up log says why the stored HKSV3 credentials can't be used, and
  `rhkd --hksv3-status` prints it without stopping rhkd.
- Tests: `tools/hksv3-test` adds Apple's publishing point layout (124 checks).

## 0.12.0

- **HomeKit Secure Video 3 (experimental, off by default).** `RHKD_MODE=hksv3` (`rhkd-setup setmode hksv3`, or the
  switch on the web UI page) presents the camera the iOS/tvOS 27 way: H.265 multi-tier live view, Opus 48 kHz,
  snapshots over the data stream, and clips the camera uploads itself (HLS over CMAF, AES-256-GCM sealed, HTTP/2 with
  mutual TLS). Tested with a test controller and test HTTP/2 servers, not yet with a real Home hub and iCloud. Classic
  mode stays the default and is unchanged. See [docs/hksv3.md](docs/hksv3.md).
- **Smaller:** mbedTLS is built with rhkd's own configuration (`src/config/rhkd_mbedtls_config.h`), and the HKSV3
  uploads use rhkd's own small HTTP/2 client (`src/rhkd/h2c.c`, host tests and a fuzzer in `tools/h2c-test`).
- **Video doorbell in HKSV3 mode:** the Doorbell service uses IIDs 0xE0/0xE1 there (classic keeps 0xC0/0xC1).
- **Accessory database check:** rhkd checks at start that no IID is used twice and that every attribute fits;
  `rhkd --check-db` runs the check alone, and `tools/db-check` runs it for both modes with the doorbell on and off.
- `RHKD_INGEST_KEEP_KB` (HKSV3 fragment store, default 1 MB).
- `tools/rhkd-stats.sh`: `RHKD_PID` / `RHKD_BIN` measure a test instance.
