/* SPDX-License-Identifier: GPL-3.0-or-later */
/* mbedTLS 2.28 configuration for rhkd. build/Makefile passes MBEDTLS_CONFIG_FILE: every object that includes an
 * mbedTLS header (mbedTLS itself, the ADK crypto PAL, rhkd) must see it, because structure layouts depend on it.
 *
 * Only what rhkd uses:
 *  - the HomeKitADK crypto PAL (PAL/Crypto/MbedTLS): SHA-1/256/512, HMAC, HKDF, PBKDF2, ChaCha20-Poly1305,
 *    AES-CTR (also SRTP), X25519 (ECDH on Curve25519), bignum (SRP). Ed25519 is ADK code, not mbedTLS.
 *  - HKSV3 (hksv3_crypto.c): P-256 keys and ECDSA (CSR, nonce signature), AES-256-GCM sealing, base64, PK write.
 *  - the HKSV3 upload (h2put.c): a TLS 1.2 client with ECDHE + AEAD suites only (what HTTP/2 allows), ALPN, SNI,
 *    a client certificate, X.509 chain checks with ECDSA and RSA signatures (the CA bundle and the chain of a
 *    publishing point may use either), PEM and DER input.
 * Left out: the TLS server, TLS 1.0/1.1, DTLS, renegotiation, session tickets, CBC/MAC suites, RSA/DHE/PSK key
 * exchanges, DES, Camellia, Blowfish, ARIA, ARC4, XTEA, CCM, CMAC, MD5, RIPEMD-160, DHM, curves other than P-256,
 * P-384 and Curve25519, the built-in test certificates, error strings (mbedtls_strerror gives an empty string;
 * rhkd logs the code), debug, self tests, PSA, timing and net_sockets. */
#ifndef RHKD_MBEDTLS_CONFIG_H
#define RHKD_MBEDTLS_CONFIG_H

/* System */
#define MBEDTLS_HAVE_ASM
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_FS_IO

/* Features */
#define MBEDTLS_CIPHER_MODE_CTR
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDH_LEGACY_CONTEXT
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_ERROR_STRERROR_DUMMY
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_ALPN
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_X509_CHECK_KEY_USAGE
#define MBEDTLS_X509_CHECK_EXTENDED_KEY_USAGE
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT

/* Modules */
#define MBEDTLS_AES_C
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_CTR_DRBG_C
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_GCM_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_MD_C
#define MBEDTLS_OID_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C
#define MBEDTLS_PKCS5_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_RSA_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C

/* Sizes */
#define MBEDTLS_MPI_MAX_SIZE 512 /* RSA up to 4096 bits (CA roots) */
#define MBEDTLS_ECP_MAX_BITS 384
/* A server may send full 16 KB records; what we send can go out in smaller ones (12 KB less RAM per connection). */
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
#define MBEDTLS_SSL_CIPHERSUITES                                                                               \
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,    \
            MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, \
            MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384

#include "mbedtls/check_config.h"

#endif
