// SPDX-License-Identifier: GPL-3.0-or-later
// HKSV3 provisioning and clip crypto (port of umfula src/homekit/hksv3.rs): the client key and its certificate
// request, the clip content key and its identifier, AES-256-GCM sealing with 16-byte IVs, the sealed date line.
#ifndef RHKD_HKSV3_CRYPTO_H
#define RHKD_HKSV3_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Fresh P-256 key; CSR DER (subject CN=<subject>, ECDSA-SHA256, RFC 2986); the nonce (32 bytes) signed
// ECDSA-SHA256 as raw r||s (64 bytes, NOT DER: hubs refuse DER). keyDer receives the private key as SEC1
// DER ("EC PRIVATE KEY", with the public key); h2put/mbedTLS read it as it is. keyCap 160 and csrCap 512 are plenty.
bool hksv3_csr(
        const uint8_t nonce[32],
        const char* subject,
        uint8_t* keyDer,
        size_t keyCap,
        size_t* keyLen,
        uint8_t* csr,
        size_t csrCap,
        size_t* csrLen,
        uint8_t sig[64]);

// HKDF-SHA256 of the Camera Key, empty salt, info "HomeKit 1.0 CMAF Content", 32 bytes.
void hksv3_content_key(const uint8_t cameraKey[32], uint8_t out[32]);

// Lowercase hex of (keyNumber << 16) | 0x4000, no prefix (as the playlists' hksv3:<id>.key names it).
void hksv3_key_identifier(uint64_t keyNumber, char out[24]);

// out = fresh random 16-byte IV | AES-256-GCM ciphertext | 16-byte tag, no AAD. out must hold n + 32.
// Returns n + 32, or 0 on failure. plain and out must not overlap.
size_t hksv3_seal(const uint8_t key[32], const uint8_t* plain, size_t n, uint8_t* out);

// The same with a given IV, writing the ciphertext and tag apart (tests, the date line). 0 ok.
int hksv3_seal_iv(const uint8_t key[32], const uint8_t iv[16], const uint8_t* plain, size_t n, uint8_t* ct,
                  uint8_t tag[16]);

// "YYYY-MM-DDThh:mm:ss.mmmZ" (UTC). out holds 25 bytes with the NUL.
void hksv3_iso8601(uint64_t unixMs, char out[25]);

// The multivariant playlist's date line value: base64 of
// {"method":"AES-256-GCM","iv":b64,"ciphertext":b64,"tag":b64,"kid":identifier} over hksv3_iso8601(unixMs).
// Returns the length written (NUL-terminated), 0 if cap is too small (256 is enough).
size_t hksv3_sealed_date(const uint8_t key[32], const char* identifier, uint64_t unixMs, char* out, size_t cap);

// 64-bit NTP time (seconds since 1900 above, fraction below) <-> Unix milliseconds.
uint64_t hksv3_ntp_to_unix_ms(uint64_t ntp);
uint64_t hksv3_unix_ms_to_ntp(uint64_t ms);

// Random bytes (/dev/urandom; works on kernels without getrandom). 0 ok.
int hksv3_random(void* buf, size_t n);

#ifdef __cplusplus
}
#endif

#endif
