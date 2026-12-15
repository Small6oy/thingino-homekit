# h2put / hksv3_crypto / ingest host tests

Host (x86) builds of `src/rhkd/h2put.c` (HTTP/2 PUT over mutual TLS, mbedTLS 2.28 + `h2c.c`),
`src/rhkd/hksv3_crypto.c` (HKSV3 CSR, content key, sealing, date line) and `src/rhkd/ingest.c` (the HKSV3 clip
uploader), with the same mbedTLS sources and configuration (`src/config`) rhkd builds (`deps.sh` must have
fetched them). `h2c.c` itself has unit tests and a fuzz target in `../h2c-test`.

```sh
./run.sh            # everything
./run.sh crypto     # hksv3_crypto only (no server)
./run.sh h2put      # h2put cases
./run.sh ingest     # ingest cases
./interop.sh        # h2put against nginx, h2o and Caddy (after ./run.sh)
```

`interop.sh` puts real HTTP/2 servers in front of `server.py` (which then speaks HTTP/1.1 on 127.0.0.1:18446 and
checks each body's SHA-256): nginx (ECDSA and RSA server certificates, client certificate required), h2o 2.2.6
(RSA), Caddy (client certificate required; `/deny/` answered 401 before the body is read, so h2put sees an answer
while it still sends). Each: one 2 MB PUT, 12 x 300 KB on one connection, two empty bodies.

Needs the host `cc`, `openssl`, `python3` and Docker. `run.sh` builds `out/{h2put,crypto,ingest}_test`, makes a
throwaway P-256 PKI in `out/pki` (CA, server cert for `localhost`, client cert as PEM and as DER + PKCS#8 DER),
starts `server.py` under hypercorn in a `python:3.12-slim` container (`h2put-test-server`, host network, ports 18443
= h2 + ALPN h2/http1.1, 18444 = ALPN http/1.1 only; both REQUIRE a client certificate) and removes the
container on exit. Port 18445 is a local socket that accepts TCP and never answers (dead link).

## Cases

h2put (`h2put_test HOST PORT CA|- CERT|- KEY|- SIZE COUNT`; each PUT carries `x-content-sha256`, the server answers
201 only when the body's hash matches, 422 otherwise):

1. one 2 MB PUT (needs WINDOW_UPDATEs: the server's window is 64 KB) -> 201, server hash matches
2. eight 300 KB PUTs on one connection (server log shows one client port) -> 201 each
3. no client certificate -> TLS failure reported
4. HTTP/1.1-only server (ALPN http/1.1) -> "did not pick HTTP/2 in ALPN" error
5. server certificate from an unknown CA -> verification error
6. dead link -> handshake times out after the 5000 ms timeout
7. empty bodies

hksv3_crypto (`crypto_test`): GCM with a 16-byte IV against umfula's reference vector, key identifier, content
key vs `openssl kdf ... HKDF`, ISO 8601 (incl. a leap day), NTP round trip, seal/open, the sealed date line
(decoded and opened), the CSR (`openssl req -verify`), the key DER holding the CSR's public key, and the nonce's
raw r||s signature (converted to DER, `openssl dgst -verify`).

ingest (`ingest_test PORT PKI_DIR`; the server stores every object in `out/recv/NNNN` + `out/recv/log.txt`):

- A: 5 fragments of 400 KB, Start 1 ms inside fragment 2, Stop at the end of fragment 4 -> exactly
  `session_5/{index.m3u8, high/index.m3u8, high/high.init, high/segment_1001..1003.m4s, high/index.m3u8}`,
  init + segments decrypt with the content key to the original bytes, playlists in the tested form; heap peak.
- B: 7 fragments of 60 s -> the camera's own cut: session_8 holds 0-300 s (5 segments), session_9 (from the
  `nextFolder` callback) 300-420 s.
- C: every object answered 503 once -> each sent again, clip complete.
- D: 401 -> `onAuthFailed` called once, the clip given up.
- E: 20 x 400 KB fragments with no clip -> the store stays within `RHKD_INGEST_KEEP_KB`.

## Results (2026-12-16, h2c instead of nghttp2, rhkd's mbedTLS configuration)

All `run.sh` cases pass. `interop.sh`: nginx, h2o, Caddy and nginx-RSA 15/15 PUTs each, 60 bodies with a matching
SHA-256, 0 mismatches; the early 401 from Caddy comes back after 37-123 KB of a 4 MB body (RST_STREAM CANCEL,
the connection carries on). Public servers (system CA bundle, empty PUT, any answer): www.apple.com (RSA chain),
gateway.icloud.com (ECDSA chain), www.google.com, cloudflare.com: TLS 1.2 + h2 fine, answers 301-501.

## Results (2026-12-15, build host .5)

All cases pass; see the coordinator report for the exact output. Heap peak during clip A: about 2.1 MB above the
baseline (2 MB of fragments in the store + one sealed object + TLS/HTTP/2 state).
