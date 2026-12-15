// SPDX-License-Identifier: GPL-3.0-or-later
// h2put: HTTP/2 PUT over mutual TLS for the HKSV3 clip upload (see h2put.h).
//
// TLS: mbedTLS 2.28 (TLS 1.2 only, ALPN "h2", AEAD ECDHE suites as RFC 9113 9.2.2 wants). HTTP/2: h2c.c.
// I/O: a non-blocking socket behind blocking mbedTLS BIO callbacks that poll() with the inactivity timeout,
// so a dead link ends the call after timeout_ms instead of hanging. The request body goes out of the
// caller's buffer one DATA frame at a time (sized to one TLS record), no more than the server's flow-control
// windows allow; when they are used up the loop reads, which takes in the WINDOW_UPDATEs.
#define _GNU_SOURCE // memmem
#include "h2put.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include "h2c.h"
#include <stdbool.h>
#include <arpa/inet.h>

#ifdef H2PUT_STANDALONE
#define LOGE(...) (fprintf(stderr, "h2put E: " __VA_ARGS__), fputc('\n', stderr))
#define LOGI(...) (fprintf(stderr, "h2put I: " __VA_ARGS__), fputc('\n', stderr))
#ifdef H2PUT_DEBUG
#define LOGD(...) (fprintf(stderr, "h2put D: " __VA_ARGS__), fputc('\n', stderr))
#else
#define LOGD(...) ((void) 0)
#endif
#else
#include "HAP.h"
static const HAPLogObject logObject = { .subsystem = "rhkd", .category = "H2Put" };
#define LOGE(...) HAPLogError(&logObject, __VA_ARGS__)
#define LOGI(...) HAPLogInfo(&logObject, __VA_ARGS__)
#define LOGD(...) HAPLogDebug(&logObject, __VA_ARGS__)
#endif

struct h2put {
    int fd;
    int timeout_ms;
    int dead; // transport/protocol error: no more requests
    char* authority;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ssl_config conf;
    mbedtls_ssl_context ssl;
    mbedtls_x509_crt ca;
    mbedtls_x509_crt own;
    mbedtls_pk_context key;
    int h2_ok; // h2c set up
    h2c_t h2;
    uint8_t rbuf[4096];
};

// One TLS record per DATA frame (9-byte frame header + payload).
#define DATA_CHUNK (MBEDTLS_SSL_OUT_CONTENT_LEN - 9)

// mbedTLS error text, or just its code when the build leaves the strings out (rhkd's mbedTLS configuration).
static const char* tls_err(int ret, char* buf, size_t n) {
    char s[96] = "";
    mbedtls_strerror(ret, s, sizeof s);
    if (s[0])
        snprintf(buf, n, "%s (-0x%04x)", s, (unsigned) -ret);
    else
        snprintf(buf, n, "mbedTLS error -0x%04x", (unsigned) -ret);
    return buf;
}

// AEAD + ECDHE only: HTTP/2 forbids the rest on TLS 1.2. ChaCha20 first: no AES hardware on the camera.
static const int kSuites[] = {
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,       MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,         MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    0
};
// P-256 first: the cheapest ECDHE on the camera (mbedTLS's own list starts at P-521).
static const mbedtls_ecp_group_id kCurves[] = { MBEDTLS_ECP_DP_SECP256R1, MBEDTLS_ECP_DP_SECP384R1,
                                                MBEDTLS_ECP_DP_CURVE25519, MBEDTLS_ECP_DP_NONE };
static const char* kAlpn[] = { "h2", NULL };

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t) ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

// poll() for one event, EINTR-safe. 1 ready, 0 timeout, -1 error.
static int wait_fd(int fd, short ev, int timeout_ms) {
    int64_t end = now_ms() + timeout_ms;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = ev };
        int left = (int) (end - now_ms());
        if (left < 0)
            left = 0;
        int r = poll(&p, 1, left);
        if (r > 0)
            return 1;
        if (r == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static int bio_send(void* ctx, const unsigned char* buf, size_t len) {
    h2put_t* c = ctx;
    for (;;) {
        ssize_t n = send(c->fd, buf, len, MSG_NOSIGNAL);
        if (n >= 0)
            return (int) n;
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int r = wait_fd(c->fd, POLLOUT, c->timeout_ms);
            if (r > 0)
                continue;
            if (r == 0)
                LOGE("send: no progress in %d ms", c->timeout_ms);
            return MBEDTLS_ERR_NET_SEND_FAILED;
        }
        if (errno == EPIPE || errno == ECONNRESET)
            return MBEDTLS_ERR_NET_CONN_RESET;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
}

static int bio_recv_timeout(void* ctx, unsigned char* buf, size_t len, uint32_t timeout) {
    h2put_t* c = ctx;
    for (;;) {
        ssize_t n = recv(c->fd, buf, len, 0);
        if (n >= 0)
            return (int) n; // 0 = EOF
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            int r = wait_fd(c->fd, POLLIN, timeout ? (int) timeout : c->timeout_ms);
            if (r > 0)
                continue;
            return r == 0 ? MBEDTLS_ERR_SSL_TIMEOUT : MBEDTLS_ERR_NET_RECV_FAILED;
        }
        if (errno == ECONNRESET)
            return MBEDTLS_ERR_NET_CONN_RESET;
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
}

static int tcp_connect(const char* host, uint16_t port, int timeout_ms) {
    char ports[8];
    snprintf(ports, sizeof ports, "%u", port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
    int r = getaddrinfo(host, ports, &hints, &res); // musl: bounded by its resolver timeouts
    if (r != 0) {
        LOGE("resolve %s: %s", host, gai_strerror(r));
        return -1;
    }
    int fd = -1, lasterr = 0;
    for (struct addrinfo* a = res; a; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0)
            continue;
        fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
        int err = 0;
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
            err = errno;
            if (err == EINPROGRESS) {
                int w = wait_fd(fd, POLLOUT, timeout_ms);
                socklen_t sl = sizeof err;
                if (w <= 0)
                    err = w == 0 ? ETIMEDOUT : errno;
                else if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &sl) != 0)
                    err = errno;
            }
        }
        if (err == 0)
            break;
        lasterr = err; // try the next address (e.g. ::1, then 127.0.0.1)
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0)
        LOGE("connect %s:%u: %s", host, port, strerror(lasterr ? lasterr : EADDRNOTAVAIL));
    if (fd >= 0) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    }
    return fd;
}

// PEM wants a NUL-terminated buffer (length including the NUL). Returns buf itself or a terminated copy in *tmp;
// *pem tells which form it is.
static const uint8_t* pem_terminated(const uint8_t* buf, size_t* len, uint8_t** tmp, int* pem) {
    *tmp = NULL;
    *pem = *len >= 10 && memmem(buf, *len, "-----BEGIN", 10) != NULL;
    if (!*pem || buf[*len - 1] == 0)
        return buf;
    *tmp = malloc(*len + 1);
    if (!*tmp)
        return NULL;
    memcpy(*tmp, buf, *len);
    (*tmp)[(*len)++] = 0;
    return *tmp;
}

// DER length of the ASN.1 element at p (SEQUENCE header + content), 0 if malformed.
static size_t der_len(const uint8_t* p, size_t n) {
    if (n < 2 || p[0] != 0x30)
        return 0;
    if (p[1] < 0x80)
        return 2 + (size_t) p[1] <= n ? 2 + (size_t) p[1] : 0;
    size_t nb = p[1] & 0x7f, l = 0;
    if (nb == 0 || nb > 4 || n < 2 + nb)
        return 0;
    for (size_t i = 0; i < nb; i++)
        l = (l << 8) | p[2 + i];
    return 2 + nb + l <= n ? 2 + nb + l : 0;
}

static int load_cert(mbedtls_x509_crt* crt, const uint8_t* buf, size_t len) {
    uint8_t* tmp;
    int pem;
    const uint8_t* b = pem_terminated(buf, &len, &tmp, &pem);
    if (!b)
        return MBEDTLS_ERR_X509_ALLOC_FAILED;
    int ret;
    if (pem) { // PEM, may hold the chain
        ret = mbedtls_x509_crt_parse(crt, b, len);
    } else { // DER, possibly several back to back
        ret = 0;
        for (size_t off = 0; off < len && ret == 0;) {
            size_t l = der_len(b + off, len - off);
            if (!l)
                return MBEDTLS_ERR_X509_INVALID_FORMAT;
            ret = mbedtls_x509_crt_parse_der(crt, b + off, l);
            off += l;
        }
    }
    free(tmp);
    return ret;
}

static int load_key(mbedtls_pk_context* pk, const uint8_t* buf, size_t len) {
    uint8_t* tmp;
    int pem;
    const uint8_t* b = pem_terminated(buf, &len, &tmp, &pem);
    if (!b)
        return MBEDTLS_ERR_PK_ALLOC_FAILED;
    int ret = mbedtls_pk_parse_key(pk, b, len, NULL, 0);
    if (tmp) {
        mbedtls_platform_zeroize(tmp, len);
        free(tmp);
    }
    return ret;
}

// What the log shows of a path: from "session_" on, else the last part (the path carries the hub's token).
static const char* shown(const char* path) {
    const char* s = strstr(path, "session_");
    if (s)
        return s;
    s = strrchr(path, '/');
    return s ? s + 1 : path;
}

// ---- HTTP/2 over TLS ----

// Writes everything h2c has queued. 0 ok, -1 dead.
static int flush(h2put_t* c) {
    size_t n;
    const uint8_t* p;
    while ((p = h2c_out(&c->h2, &n)) && n) {
        int ret = mbedtls_ssl_write(&c->ssl, p, n);
        if (ret == MBEDTLS_ERR_SSL_WANT_WRITE || ret == MBEDTLS_ERR_SSL_WANT_READ)
            continue;
        if (ret < 0) {
            char e[96];
            LOGE("TLS write: %s", tls_err(ret, e, sizeof e));
            c->dead = 1;
            return -1;
        }
        h2c_sent(&c->h2, (size_t) ret);
    }
    return 0;
}

// One TLS read (waits up to read_timeout) into h2c, then sends what it queued (acks, window updates).
// 1 data handled, 0 timeout, -1 dead.
static int pump_recv(h2put_t* c) {
    int ret = mbedtls_ssl_read(&c->ssl, c->rbuf, sizeof c->rbuf);
    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        return 1;
    if (ret == MBEDTLS_ERR_SSL_TIMEOUT)
        return 0;
    if (ret == 0 || ret == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        LOGI("the server closed the connection");
        c->dead = 1;
        return -1;
    }
    if (ret < 0) {
        char e[96];
        LOGE("TLS read: %s", tls_err(ret, e, sizeof e));
        c->dead = 1;
        return -1;
    }
    int bad = h2c_recv(&c->h2, c->rbuf, (size_t) ret);
    int fl = flush(c); // also the GOAWAY after a protocol error
    if (bad) {
        LOGE("HTTP/2 from %s: %s (%s)", c->authority, c->h2.err ? c->h2.err : "error",
             h2c_strerror(c->h2.err_code));
        c->dead = 1;
        return -1;
    }
    return fl ? -1 : 1;
}

static int handshake(h2put_t* c, const char* host, int have_cert) {
    int ret;
    do
        ret = mbedtls_ssl_handshake(&c->ssl);
    while (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE);
    if (ret == 0)
        return 0;
    char e[128];
    if (ret == MBEDTLS_ERR_SSL_TIMEOUT) {
        LOGE("TLS handshake with %s: no answer in %d ms", host, c->timeout_ms);
    } else if (ret == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED) {
        char info[256];
        mbedtls_x509_crt_verify_info(info, sizeof info, "", mbedtls_ssl_get_verify_result(&c->ssl));
        for (char* p = info; *p; p++)
            if (*p == '\n')
                *p = ' ';
        LOGE("TLS handshake with %s: server certificate not trusted: %s", host, info);
    } else if (ret == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        unsigned alert = c->ssl.in_msg ? c->ssl.in_msg[1] : 0;
        const char* why = "";
        if (alert == MBEDTLS_SSL_ALERT_MSG_NO_APPLICATION_PROTOCOL)
            why = ": the server does not speak HTTP/2 (no_application_protocol)";
        else if (c->ssl.client_auth && !have_cert)
            why = ": the server wants a client certificate and none is set";
        else if (c->ssl.client_auth)
            why = ": the server asked for a client certificate; it may have refused ours";
        else if (alert == MBEDTLS_SSL_ALERT_MSG_PROTOCOL_VERSION)
            why = ": the server refuses TLS 1.2";
        LOGE("TLS handshake with %s: fatal alert %u from the server%s", host, alert, why);
    } else {
        LOGE("TLS handshake with %s: %s%s", host, tls_err(ret, e, sizeof e),
             c->ssl.client_auth && !have_cert ? " (the server asked for a client certificate, none is set)" : "");
    }
    return -1;
}

h2put_t* h2put_open(const char* host, uint16_t port, const char* ca_file, const uint8_t* cert, size_t cert_len,
                    const uint8_t* key, size_t key_len, int timeout_ms) {
    return h2put_open_ca(host, port, ca_file, NULL, 0, cert, cert_len, key, key_len, timeout_ms);
}

h2put_t* h2put_open_ca(const char* host, uint16_t port, const char* ca_file, const uint8_t* ca_der, size_t ca_der_len,
                       const uint8_t* cert, size_t cert_len, const uint8_t* key, size_t key_len, int timeout_ms) {
    if (!host || !*host)
        return NULL;
    h2put_t* c = calloc(1, sizeof *c);
    if (!c)
        return NULL;
    c->fd = -1;
    c->timeout_ms = timeout_ms > 0 ? timeout_ms : 15000;
    mbedtls_entropy_init(&c->entropy);
    mbedtls_ctr_drbg_init(&c->drbg);
    mbedtls_ssl_config_init(&c->conf);
    mbedtls_ssl_init(&c->ssl);
    mbedtls_x509_crt_init(&c->ca);
    mbedtls_x509_crt_init(&c->own);
    mbedtls_pk_init(&c->key);

    size_t al = strlen(host) + 8;
    c->authority = malloc(al);
    if (!c->authority)
        goto fail;
    if (port == 443)
        snprintf(c->authority, al, "%s", host);
    else
        snprintf(c->authority, al, "%s:%u", host, port);

    char e[128];
    int ret = mbedtls_ctr_drbg_seed(&c->drbg, mbedtls_entropy_func, &c->entropy, (const unsigned char*) "rhkd-h2put", 10);
    if (ret) {
        LOGE("random seed: %s", tls_err(ret, e, sizeof e));
        goto fail;
    }
    ret = mbedtls_ssl_config_defaults(&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret)
        goto tlsfail;
    mbedtls_ssl_conf_rng(&c->conf, mbedtls_ctr_drbg_random, &c->drbg);
    mbedtls_ssl_conf_min_version(&c->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
    mbedtls_ssl_conf_max_version(&c->conf, MBEDTLS_SSL_MAJOR_VERSION_3, MBEDTLS_SSL_MINOR_VERSION_3);
    mbedtls_ssl_conf_ciphersuites(&c->conf, kSuites);
    mbedtls_ssl_conf_curves(&c->conf, kCurves);
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t) c->timeout_ms);
    if ((ret = mbedtls_ssl_conf_alpn_protocols(&c->conf, kAlpn)))
        goto tlsfail;
    bool haveCa = false;
    if (ca_file) {
        if ((ret = mbedtls_x509_crt_parse_file(&c->ca, ca_file)) < 0) {
            LOGE("CA bundle %s: %s", ca_file, tls_err(ret, e, sizeof e));
            goto fail;
        }
        haveCa = true;
    }
    if (ca_der && ca_der_len) {
        if ((ret = load_cert(&c->ca, ca_der, ca_der_len))) {
            LOGE("server CA from the publishing point: %s", tls_err(ret, e, sizeof e));
            goto fail;
        }
        haveCa = true;
    }
    if (haveCa) {
        mbedtls_ssl_conf_ca_chain(&c->conf, &c->ca, NULL);
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    } else {
        LOGI("server certificate NOT verified (no CA bundle)");
        mbedtls_ssl_conf_authmode(&c->conf, MBEDTLS_SSL_VERIFY_NONE);
    }
    if (cert && cert_len) {
        if ((ret = load_cert(&c->own, cert, cert_len))) {
            LOGE("client certificate: %s", tls_err(ret, e, sizeof e));
            goto fail;
        }
        if (!key || !key_len || (ret = load_key(&c->key, key, key_len))) {
            LOGE("client key: %s", key && key_len ? tls_err(ret, e, sizeof e) : "missing");
            goto fail;
        }
        if ((ret = mbedtls_pk_check_pair(&c->own.pk, &c->key))) {
            LOGE("the client key does not match the client certificate");
            goto fail;
        }
        if ((ret = mbedtls_ssl_conf_own_cert(&c->conf, &c->own, &c->key)))
            goto tlsfail;
    }
    // mbedTLS 2.28 matches DNS names only, not IP addresses in subjectAltName: for an IP-literal host (tests;
    // Apple's publishing points are DNS names) the name is not checked, the chain still is.
    struct in6_addr ip6;
    bool ipHost = inet_pton(AF_INET, host, &ip6) == 1 || inet_pton(AF_INET6, host, &ip6) == 1;
    if (ipHost)
        LOGI("%s is an IP address: server certificate chain checked, name not checked", host);
    if ((ret = mbedtls_ssl_setup(&c->ssl, &c->conf)) || (ret = mbedtls_ssl_set_hostname(&c->ssl, ipHost ? NULL : host)))
        goto tlsfail;

    int64_t t0 = now_ms();
    c->fd = tcp_connect(host, port, c->timeout_ms);
    if (c->fd < 0)
        goto fail;
    mbedtls_ssl_set_bio(&c->ssl, c, bio_send, NULL, bio_recv_timeout);
    if (handshake(c, host, cert && cert_len))
        goto fail;
    const char* alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
    if (!alpn || strcmp(alpn, "h2") != 0) {
        LOGE("%s did not pick HTTP/2 in ALPN (got %s): it would speak HTTP/1.1 only", c->authority,
             alpn ? alpn : "none");
        goto fail;
    }
    int64_t t1 = now_ms();

    if (h2c_init(&c->h2)) {
        h2c_free(&c->h2);
        goto fail;
    }
    c->h2_ok = 1;
    if (flush(c)) // preface + SETTINGS
        goto fail;
    // Wait for the server's SETTINGS: proves it really speaks HTTP/2 before the first PUT.
    while (!c->h2.got_settings) {
        int r = pump_recv(c);
        if (r == 0)
            LOGE("%s: no HTTP/2 SETTINGS in %d ms", c->authority, c->timeout_ms);
        if (r <= 0)
            goto fail;
    }
    LOGI("connected to %s: %s %s, ALPN h2, handshake %lld ms", c->authority, mbedtls_ssl_get_version(&c->ssl),
         mbedtls_ssl_get_ciphersuite(&c->ssl), (long long) (t1 - t0));
    return c;

tlsfail:
    LOGE("TLS setup: %s", tls_err(ret, e, sizeof e));
fail:
    h2put_close(c);
    return NULL;
}

int h2put_usable(const h2put_t* c) {
    return c && !c->dead && c->h2_ok && h2c_can_request(&c->h2);
}

// Take in what the server sent while idle (GOAWAY, PING, SETTINGS, close) without waiting.
static void drain_idle(h2put_t* c) {
    mbedtls_ssl_conf_read_timeout(&c->conf, 1);
    for (int i = 0; i < 16 && !c->dead; i++) {
        if (mbedtls_ssl_get_bytes_avail(&c->ssl) == 0 && wait_fd(c->fd, POLLIN, 0) <= 0)
            break;
        if (pump_recv(c) <= 0)
            break;
    }
    mbedtls_ssl_conf_read_timeout(&c->conf, (uint32_t) c->timeout_ms);
}

// Something to read right now (TLS bytes buffered or the socket readable)?
static int readable(h2put_t* c) {
    return mbedtls_ssl_get_bytes_avail(&c->ssl) > 0 || wait_fd(c->fd, POLLIN, 0) > 0;
}

int h2put_put(h2put_t* c, const char* path, const char* const* hdr_names, const char* const* hdr_values,
              size_t nhdr, const uint8_t* body, size_t len) {
    if (!c || !path || (len && !body))
        return -1;
    if (!c->dead && c->h2_ok)
        drain_idle(c);
    if (!h2put_usable(c)) {
        LOGE("PUT %s: connection no longer usable%s%s", shown(path), c->h2.goaway ? ", server GOAWAY " : "",
             c->h2.goaway ? h2c_strerror(c->h2.err_code) : "");
        return -1;
    }
    char clen[24];
    snprintf(clen, sizeof clen, "%zu", len);
    h2c_nv* nva = calloc(5 + nhdr, sizeof *nva);
    char** lower = calloc(nhdr ? nhdr : 1, sizeof *lower);
    if (!nva || !lower) {
        free(nva);
        free(lower);
        return -1;
    }
    size_t nv = 0;
    nva[nv++] = (h2c_nv) { ":method", "PUT" };
    nva[nv++] = (h2c_nv) { ":scheme", "https" };
    nva[nv++] = (h2c_nv) { ":authority", c->authority };
    nva[nv++] = (h2c_nv) { ":path", path };
    nva[nv++] = (h2c_nv) { "content-length", clen };
    for (size_t i = 0; i < nhdr; i++) {
        if (!hdr_names[i] || !hdr_values[i] || hdr_names[i][0] == ':' || !strcasecmp(hdr_names[i], "content-length") ||
            !strcasecmp(hdr_names[i], "host") || !strcasecmp(hdr_names[i], "connection"))
            continue; // set above, or not allowed in HTTP/2
        lower[i] = strdup(hdr_names[i]);
        if (!lower[i])
            continue;
        for (char* p = lower[i]; *p; p++)
            if (*p >= 'A' && *p <= 'Z')
                *p += 'a' - 'A';
        nva[nv++] = (h2c_nv) { lower[i], hdr_values[i] };
    }
    int32_t sid = h2c_request(&c->h2, nva, nv, len > 0);
    for (size_t i = 0; i < nhdr; i++)
        free(lower[i]);
    free(lower);
    free(nva); // the header block is in h2c's queue now
    if (sid < 0) {
        LOGE("PUT %s: could not start the request", shown(path));
        return -1;
    }

    int64_t t0 = now_ms();
    (void) t0; // LOGD only
    int result = -1;
    size_t off = 0;
    h2c_t* h = &c->h2;
    if (flush(c))
        goto out;
    while (!h->remote_end && !h->reset) {
        size_t room = h->local_end ? 0 : h2c_data_room(h, len - off < DATA_CHUNK ? len - off : DATA_CHUNK);
        if (room > 0) {
            int end = off + room == len;
            if (h2c_data(h, body + off, room, end) || flush(c)) {
                c->dead = 1;
                goto out;
            }
            off += room;
            if (!readable(c)) // keep sending; take in what the server says when there is something
                continue;
        }
        // Waiting on window updates or the answer (or something is there to read).
        int r = pump_recv(c);
        if (r == 0) {
            LOGE("PUT %s: no answer in %d ms (%zu of %zu bytes sent)", shown(path), c->timeout_ms, off, len);
            c->dead = 1;
        }
        if (r <= 0)
            goto out;
    }
    if (h->remote_end && h->status > 0) {
        result = h->status;
        if (h->status >= 300) {
            char eb[H2C_ERRBODY + 1];
            memcpy(eb, h->errbody, h->errlen);
            eb[h->errlen] = 0;
            for (size_t i = 0; i < h->errlen; i++)
                if (eb[i] < ' ' || eb[i] > '~')
                    eb[i] = ' ';
            LOGI("PUT %s: %d %s", shown(path), h->status, eb);
        } else {
            LOGD("PUT %s: %d, %zu bytes in %lld ms", shown(path), h->status, len, (long long) (now_ms() - t0));
        }
        if (!h->local_end) // answered before the whole body went out: stop the rest
            LOGI("PUT %s: answered after %zu of %zu bytes", shown(path), off, len);
    } else if (h->reset) {
        LOGE("PUT %s: stream reset without an answer: %s", shown(path), h2c_strerror(h->rst_code));
        c->dead = 1;
    } else {
        LOGE("PUT %s: answer without a valid :status", shown(path));
        c->dead = 1;
    }
out:
    if (c->h2_ok) {
        h2c_end_request(h, H2C_CANCEL);
        if (!c->dead)
            flush(c);
    }
    return result;
}

void h2put_close(h2put_t* c) {
    if (!c)
        return;
    if (c->h2_ok) {
        if (!c->dead && c->fd >= 0) {
            c->timeout_ms = 1000; // best effort
            mbedtls_ssl_conf_read_timeout(&c->conf, 1000);
            h2c_goaway(&c->h2, H2C_NO_ERROR);
            flush(c);
        }
        h2c_free(&c->h2);
    }
    if (c->fd >= 0) {
        if (!c->dead)
            mbedtls_ssl_close_notify(&c->ssl);
        close(c->fd);
    }
    mbedtls_ssl_free(&c->ssl);
    mbedtls_ssl_config_free(&c->conf);
    mbedtls_x509_crt_free(&c->ca);
    mbedtls_x509_crt_free(&c->own);
    mbedtls_pk_free(&c->key);
    mbedtls_ctr_drbg_free(&c->drbg);
    mbedtls_entropy_free(&c->entropy);
    free(c->authority);
    free(c);
}
