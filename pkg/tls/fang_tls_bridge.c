// AWS-LC client bridge for fang verified TLS 1.3/1.2 transport, TDS 7.4
// STARTTLS upgrade, HTTPS/1.1 requests and RS256/SHA-256 crypto.
//
// Statically linked against pinned, symbol-prefixed AWS-LC archives
// (`anomalyco/awslc` v5.19.0-1) with zero system OpenSSL dependency.
//
// Design:
//   - Blood's std.sys.Net/Dns/Clock dial TCP with deadlines and pass the owned
//     socket descriptor and remaining handshake budget to this bridge.
//   - AWS-LC performs chain, CA:FALSE leaf, hostname (SAN-only, no CN
//     fallback), SNI and ALPN verification. TLS 1.3 with hybrid post-quantum
//     key exchange (X25519MLKEM768 / SecP256r1MLKEM768) is preferred; TLS 1.2
//     is restricted to forward-secret AEAD suites only (no CBC, no static RSA),
//     and callers can enforce TLS 1.3-only via `tls_1_3_only=1`. There is no
//     trust bypass, no plaintext fallback and no protocol downgrade option.
//   - Memory BIOs plus explicit non-blocking recv/send keep every socket write
//     inside our deadline loop and avoid SIGPIPE on Linux (`MSG_NOSIGNAL`).
//   - Each handle is a single connection. Fatal errors fail closed and release
//     the TLS session and descriptor immediately; close() sends close_notify
//     best-effort under a bounded deadline and frees the handle.

#define _GNU_SOURCE

#include "socket_platform.h"

#include <openssl/base.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>

#ifdef _WIN32
#include <wincrypt.h>
#endif

#ifndef OPENSSL_IS_AWSLC
#error "pkg/tls requires AWS-LC headers"
#endif
#ifdef OPENSSL_NO_THREADS
#error "pkg/tls requires AWS-LC built with thread support"
#endif

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char FTLS_TLS13_CIPHERSUITES[] =
    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";

/* Forward-secret AEAD-only TLS 1.2 cipher list (no CBC, no static RSA). */
static const char FTLS_TLS12_CIPHERS[] =
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256";

/* Hybrid post-quantum ML-KEM preferred for TLS 1.3, with classical ECDHE fallback. */
static const uint16_t FTLS_PQ_GROUPS[] = {
    SSL_GROUP_X25519_MLKEM768,
    SSL_GROUP_SECP256R1_MLKEM768,
    SSL_GROUP_X25519,
    SSL_GROUP_SECP256R1,
    SSL_GROUP_SECP384R1,
};

/* Classical forward-secret groups for TLS 1.2-capped TDS 7.4 STARTTLS. */
static const uint16_t FTLS_TLS12_GROUPS[] = {
    SSL_GROUP_X25519,
    SSL_GROUP_SECP256R1,
    SSL_GROUP_SECP384R1,
};


#define FTLS_MAGIC 0x46544c53u /* "FTLS" */
#define FTLS_IO_CHUNK 16384u
#define FTLS_CLOSE_GRACE_MS 1000u
#define FTLS_TDS_PRELOGIN_TYPE 0x12u
#define FTLS_TDS_HEADER_LEN 8u
#define FTLS_TDS_MAX_PACKET 32767u

enum {
    FTLS_OK = 0,
    FTLS_INVALID = 1,
    FTLS_TIMEOUT = 2,
    FTLS_CLOSED = 3,
    FTLS_TLS = 4,
    FTLS_PROTOCOL = 5,
    FTLS_IO = 6,
    FTLS_OOM = 7,
    FTLS_CRYPTO = 8
};

typedef struct ftls_conn {
    uint64_t magic;
    ftls_socket fd;
    int fd_open;
    int failed;
    int eof;
    uint64_t io_timeout_ms;
    int tds_framing;
    uint32_t tds_packet_id;
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    uint8_t *out;
    size_t out_cap;
    size_t out_len;
    size_t out_off;
} ftls_conn;

static void set_err(uint8_t *err, size_t cap, const char *fmt, ...) {
    if (err && cap > 0) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf((char *)err, cap, fmt, ap);
        va_end(ap);
        err[cap - 1] = '\0';
    }
}

static void clear_err(uint8_t *err, size_t cap) {
    if (err && cap > 0) {
        err[0] = '\0';
    }
}

static void set_kind(uint8_t *kind, size_t cap, int code) {
    if (kind && cap >= 1) {
        kind[0] = (uint8_t)(code < 0 ? -code : code);
    }
}

static uint64_t deadline_after(uint64_t timeout_ms) {
    uint64_t now = mono_ms();
    if (timeout_ms > UINT64_MAX - now) {
        return UINT64_MAX;
    }
    return now + timeout_ms;
}

// Waits for readiness or deadline. Returns 0 ready, -1 deadline, -2 poll error.
static int wait_fd(ftls_socket fd, short events, uint64_t deadline_ms) {
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline_ms) {
            return -1;
        }
        uint64_t rem = deadline_ms - now;
        int timeout = rem > (uint64_t)INT32_MAX ? INT32_MAX : (int)rem;
        ftls_pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int r = ftls_poll(&pfd, 1, timeout);
        if (r > 0) {
            return 0;
        }
        if (r == 0) {
            return -1;
        }
        if (interrupted()) {
            continue;
        }
        return -2;
    }
}

static void describe_ssl_error(SSL *ssl, int ssl_error, char *buf, size_t cap) {
    unsigned long e = ERR_peek_last_error();
    if (e != 0UL) {
        ERR_error_string_n(e, buf, cap);
        ERR_clear_error();
        return;
    }
    if (ssl) {
        long vr = SSL_get_verify_result(ssl);
        if (vr != X509_V_OK) {
            snprintf(buf, cap, "certificate verification failed: %s", X509_verify_cert_error_string(vr));
            return;
        }
    }
    snprintf(buf, cap, "AWS-LC TLS error %d", ssl_error);
}

static void conn_release(ftls_conn *c) {
    if (c->ssl) {
        SSL_free(c->ssl);
        c->ssl = NULL;
        c->rbio = NULL;
        c->wbio = NULL;
    }
    if (c->fd_open) {
        ftls_close(c->fd);
        c->fd = FTLS_BAD_SOCKET;
        c->fd_open = 0;
    }
    if (c->out) {
        OPENSSL_cleanse(c->out, c->out_cap);
        free(c->out);
        c->out = NULL;
    }
    c->out_cap = 0;
    c->out_len = 0;
    c->out_off = 0;
}

static void conn_fail(ftls_conn *c) {
    c->failed = 1;
    conn_release(c);
}

static int out_append(ftls_conn *c, const uint8_t *data, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (c->out_off > 0 && (c->out_len == c->out_cap || c->out_off >= 4096u)) {
        size_t live = c->out_len - c->out_off;
        if (live > 0) {
            memmove(c->out, c->out + c->out_off, live);
        }
        c->out_len = live;
        c->out_off = 0;
    }
    if (len > SIZE_MAX - c->out_len) {
        return -1;
    }
    size_t need = c->out_len + len;
    if (need > c->out_cap) {
        size_t cap = c->out_cap ? c->out_cap : 4096u;
        while (cap < need) {
            if (cap > SIZE_MAX / 2u) {
                cap = need;
                break;
            }
            cap *= 2u;
        }
        uint8_t *next = (uint8_t *)realloc(c->out, cap);
        if (!next) {
            return -1;
        }
        c->out = next;
        c->out_cap = cap;
    }
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
    return 0;
}

static int out_append_tds(ftls_conn *c, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        size_t max_payload = (size_t)FTLS_TDS_MAX_PACKET - (size_t)FTLS_TDS_HEADER_LEN;
        if (chunk > max_payload) {
            chunk = max_payload;
        }
        size_t packet_len = (size_t)FTLS_TDS_HEADER_LEN + chunk;
        uint8_t hdr[FTLS_TDS_HEADER_LEN];
        hdr[0] = (uint8_t)FTLS_TDS_PRELOGIN_TYPE;
        hdr[1] = 0x01u; /* EOM */
        hdr[2] = (uint8_t)((packet_len >> 8) & 0xffu);
        hdr[3] = (uint8_t)(packet_len & 0xffu);
        hdr[4] = 0u;
        hdr[5] = 0u;
        hdr[6] = (uint8_t)(c->tds_packet_id & 0xffu);
        hdr[7] = 0u;
        c->tds_packet_id++;
        if (out_append(c, hdr, sizeof(hdr)) != 0) {
            return -1;
        }
        if (out_append(c, data + off, chunk) != 0) {
            return -1;
        }
        off += chunk;
    }
    return 0;
}

static int recv_exact_deadline(ftls_conn *c, uint8_t *buf, size_t len, uint64_t deadline_ms) {
    size_t got = 0;
    while (got < len) {
        if (mono_ms() >= deadline_ms) {
            return -FTLS_TIMEOUT;
        }
        int64_t n = recv(c->fd, (char *)buf + got, (int)(len - got), 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) {
            return -FTLS_CLOSED;
        }
        if (interrupted()) {
            continue;
        }
        if (would_block()) {
            int w = wait_fd(c->fd, POLLIN, deadline_ms);
            if (w == -1) {
                return -FTLS_TIMEOUT;
            }
            if (w == -2) {
                return -FTLS_IO;
            }
            continue;
        }
        return -FTLS_IO;
    }
    return FTLS_OK;
}

static int tds_read_framed(ftls_conn *c, uint64_t deadline_ms) {
    for (;;) {
        if (mono_ms() >= deadline_ms) {
            return -FTLS_TIMEOUT;
        }
        uint8_t hdr[FTLS_TDS_HEADER_LEN];
        int rc = recv_exact_deadline(c, hdr, sizeof(hdr), deadline_ms);
        if (rc != FTLS_OK) {
            return rc;
        }
        if (hdr[0] != (uint8_t)FTLS_TDS_PRELOGIN_TYPE) {
            return -FTLS_PROTOCOL;
        }
        uint16_t length = (uint16_t)(((uint16_t)hdr[2] << 8) | (uint16_t)hdr[3]);
        if (length < (uint16_t)FTLS_TDS_HEADER_LEN || length > (uint16_t)FTLS_TDS_MAX_PACKET) {
            return -FTLS_PROTOCOL;
        }
        size_t payload_len = (size_t)length - (size_t)FTLS_TDS_HEADER_LEN;
        if (payload_len == 0) {
            continue;
        }
        uint8_t *payload = (uint8_t *)malloc(payload_len);
        if (!payload) {
            return -FTLS_OOM;
        }
        rc = recv_exact_deadline(c, payload, payload_len, deadline_ms);
        if (rc != FTLS_OK) {
            free(payload);
            return rc;
        }
        int w = BIO_write(c->rbio, payload, (int)payload_len);
        free(payload);
        if (w != (int)payload_len) {
            return -FTLS_TLS;
        }
        return FTLS_OK;
    }
}

// Drains OpenSSL's memory write BIO to the socket under one deadline.
static int pump_out(ftls_conn *c, uint64_t deadline_ms) {
    for (;;) {
        uint8_t tmp[FTLS_IO_CHUNK];
        int n = BIO_read(c->wbio, tmp, (int)sizeof(tmp));
        if (n > 0) {
            int appended = c->tds_framing
                ? out_append_tds(c, tmp, (size_t)n)
                : out_append(c, tmp, (size_t)n);
            if (appended != 0) {
                return -FTLS_OOM;
            }
            continue;
        }
        if (n < 0 && BIO_ctrl_pending(c->wbio) > 0) {
            return -FTLS_TLS;
        }
        break;
    }
    while (c->out_off < c->out_len) {
        int64_t n = send(c->fd, (const char *)c->out + c->out_off, (int)(c->out_len - c->out_off), FTLS_SEND_FLAGS);
        if (n > 0) {
            c->out_off += (size_t)n;
            if (c->out_off == c->out_len) {
                c->out_off = 0;
                c->out_len = 0;
            }
            continue;
        }
        if (n < 0 && interrupted()) {
            continue;
        }
        if (n < 0 && (would_block())) {
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w == -1) {
                return -FTLS_TIMEOUT;
            }
            if (w == -2) {
                return -FTLS_IO;
            }
            continue;
        }
        return -FTLS_IO;
    }
    return FTLS_OK;
}

// Reads ciphertext into OpenSSL's memory read BIO. Returns 0 or negative code.
static int pump_in(ftls_conn *c, uint64_t deadline_ms) {
    if (c->tds_framing) {
        return tds_read_framed(c, deadline_ms);
    }
    for (;;) {
        uint8_t tmp[FTLS_IO_CHUNK];
        int64_t n = recv(c->fd, (char *)tmp, sizeof(tmp), 0);
        if (n > 0) {
            int w = BIO_write(c->rbio, tmp, (int)n);
            if (w != (int)n) {
                return -FTLS_TLS;
            }
            return FTLS_OK;
        }
        if (n == 0) {
            return -FTLS_CLOSED;
        }
        if (interrupted()) {
            continue;
        }
        if (would_block()) {
            int w = wait_fd(c->fd, POLLIN, deadline_ms);
            if (w == -1) {
                return -FTLS_TIMEOUT;
            }
            if (w == -2) {
                return -FTLS_IO;
            }
            continue;
        }
        return -FTLS_IO;
    }
}

static int fail_with(ftls_conn *c, int code, uint8_t *err, size_t err_cap, const char *msg) {
    set_err(err, err_cap, "%s", msg);
    conn_fail(c);
    return -code;
}

static const char *code_message(int code, const char *timeout_msg, const char *closed_msg) {
    switch (code) {
    case FTLS_TIMEOUT:
        return timeout_msg;
    case FTLS_CLOSED:
        return closed_msg;
    case FTLS_OOM:
        return "out of memory in TLS transport";
    case FTLS_TLS:
        return "AWS-LC TLS failure";
    case FTLS_PROTOCOL:
        return "TLS protocol failure";
    case FTLS_INVALID:
        return "invalid TLS transport argument";
    default:
        return "TLS socket I/O failure";
    }
}

// Runs the TLS handshake (either role) under deadline_ms. On success returns 0.
static int tls_handshake(ftls_conn *c, uint64_t deadline_ms, uint8_t *err, size_t err_cap) {
    for (;;) {
        ERR_clear_error();
        int r = SSL_do_handshake(c->ssl);
        int se = (r == 1) ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
        int p = pump_out(c, deadline_ms);
        if (p != 0) {
            int code = -p;
            return fail_with(c, code, err, err_cap,
                             code_message(code, "TLS handshake timed out", "TLS handshake closed"));
        }
        if (r == 1) {
            return FTLS_OK;
        }
        if (se == SSL_ERROR_WANT_READ) {
            int in = pump_in(c, deadline_ms);
            if (in != 0) {
                int code = -in;
                if (code == FTLS_CLOSED) {
                    return fail_with(c, FTLS_CLOSED, err, err_cap,
                                     "connection closed during TLS handshake");
                }
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS handshake timed out", "TLS handshake closed"));
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            if (c->out_off < c->out_len) {
                continue;
            }
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w != 0) {
                int code = (w == -1) ? FTLS_TIMEOUT : FTLS_IO;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS handshake timed out", "TLS handshake closed"));
            }
            continue;
        }
        char msg[512];
        describe_ssl_error(c->ssl, se, msg, sizeof(msg));
        int code = (se == SSL_ERROR_SYSCALL && errno != 0) ? FTLS_IO : FTLS_TLS;
        return fail_with(c, code, err, err_cap, msg);
    }
}

static int64_t read_some_impl(ftls_conn *c, uint8_t *out, size_t out_len, uint64_t limit_ms,
                              uint8_t *err, size_t err_cap) {
    if (out_len == 0) {
        return 0;
    }
    if (c->failed) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    if (c->eof) {
        return 0;
    }
    if (!c->ssl || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    uint64_t deadline_ms = deadline_after(limit_ms < c->io_timeout_ms ? limit_ms : c->io_timeout_ms);
    size_t want = out_len > FTLS_IO_CHUNK ? FTLS_IO_CHUNK : out_len;
    for (;;) {
        ERR_clear_error();
        int r = SSL_read(c->ssl, out, (int)want);
        int se = (r > 0) ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
        int p = pump_out(c, deadline_ms);
        if (p != 0) {
            int code = -p;
            return fail_with(c, code, err, err_cap,
                             code_message(code, "TLS read timed out", "TLS connection closed"));
        }
        if (r > 0) {
            return (int64_t)r;
        }
        if (se == SSL_ERROR_ZERO_RETURN) {
            // Reply with our own close_notify best-effort, then release. The peer's
            // close_notify is a clean EOF; later reads return 0 and writes fail.
            uint64_t grace = c->io_timeout_ms < FTLS_CLOSE_GRACE_MS ? c->io_timeout_ms : FTLS_CLOSE_GRACE_MS;
            uint64_t close_deadline = deadline_after(grace);
            ERR_clear_error();
            (void)SSL_shutdown(c->ssl);
            (void)pump_out(c, close_deadline);
            conn_release(c);
            c->eof = 1;
            return 0;
        }
        if (se == SSL_ERROR_WANT_READ) {
            int in = pump_in(c, deadline_ms);
            if (in == -FTLS_CLOSED) {
                return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                                 "unexpected EOF without TLS close_notify");
            }
            if (in != 0) {
                int code = -in;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS read timed out", "TLS read closed"));
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w != 0) {
                int code = (w == -1) ? FTLS_TIMEOUT : FTLS_IO;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS read timed out", "TLS read closed"));
            }
            continue;
        }
        char msg[512];
        describe_ssl_error(c->ssl, se, msg, sizeof(msg));
        int code = (se == SSL_ERROR_SYSCALL && errno != 0) ? FTLS_IO : FTLS_TLS;
        return fail_with(c, code, err, err_cap, msg);
    }
}

static int64_t read_exact_impl(ftls_conn *c, uint8_t *out, size_t out_len, uint8_t *err, size_t err_cap) {
    if (out_len == 0) {
        return 0;
    }
    if (c->failed || c->eof || !c->ssl || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    uint64_t deadline_ms = deadline_after(c->io_timeout_ms);
    size_t got = 0;
    while (got < out_len) {
        size_t chunk = out_len - got;
        if (chunk > FTLS_IO_CHUNK) {
            chunk = FTLS_IO_CHUNK;
        }
        ERR_clear_error();
        int r = SSL_read(c->ssl, out + got, (int)chunk);
        int se = (r > 0) ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
        int p = pump_out(c, deadline_ms);
        if (p != 0) {
            int code = -p;
            return fail_with(c, code, err, err_cap,
                             code_message(code, "TLS read timed out", "TLS connection closed"));
        }
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (se == SSL_ERROR_ZERO_RETURN) {
            return fail_with(c, FTLS_CLOSED, err, err_cap,
                             "peer closed TLS connection before all bytes were read");
        }
        if (se == SSL_ERROR_WANT_READ) {
            int in = pump_in(c, deadline_ms);
            if (in == -FTLS_CLOSED) {
                return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                                 "unexpected EOF without TLS close_notify");
            }
            if (in != 0) {
                int code = -in;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS read timed out", "TLS read closed"));
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w != 0) {
                int code = (w == -1) ? FTLS_TIMEOUT : FTLS_IO;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS read timed out", "TLS read closed"));
            }
            continue;
        }
        char msg[512];
        describe_ssl_error(c->ssl, se, msg, sizeof(msg));
        int code = (se == SSL_ERROR_SYSCALL && errno != 0) ? FTLS_IO : FTLS_TLS;
        return fail_with(c, code, err, err_cap, msg);
    }
    return 0;
}

static int64_t write_all_impl(ftls_conn *c, const uint8_t *data, size_t len, uint8_t *err, size_t err_cap) {
    if (len == 0) {
        return 0;
    }
    if (c->failed || c->eof || !c->ssl || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    uint64_t deadline_ms = deadline_after(c->io_timeout_ms);
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > FTLS_IO_CHUNK) {
            chunk = FTLS_IO_CHUNK;
        }
        ERR_clear_error();
        int r = SSL_write(c->ssl, data + sent, (int)chunk);
        int se = (r > 0) ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
        int p = pump_out(c, deadline_ms);
        if (p != 0) {
            int code = -p;
            return fail_with(c, code, err, err_cap,
                             code_message(code, "TLS write timed out", "TLS connection closed"));
        }
        if (r > 0) {
            sent += (size_t)r;
            continue;
        }
        if (se == SSL_ERROR_ZERO_RETURN) {
            return fail_with(c, FTLS_CLOSED, err, err_cap,
                             "peer closed TLS connection before all bytes were written");
        }
        if (se == SSL_ERROR_WANT_READ) {
            int in = pump_in(c, deadline_ms);
            if (in == -FTLS_CLOSED) {
                return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                                 "unexpected EOF without TLS close_notify");
            }
            if (in != 0) {
                int code = -in;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS write timed out", "TLS write closed"));
            }
            continue;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w != 0) {
                int code = (w == -1) ? FTLS_TIMEOUT : FTLS_IO;
                return fail_with(c, code, err, err_cap,
                                 code_message(code, "TLS write timed out", "TLS write closed"));
            }
            continue;
        }
        char msg[512];
        describe_ssl_error(c->ssl, se, msg, sizeof(msg));
        int code = (se == SSL_ERROR_SYSCALL && errno != 0) ? FTLS_IO : FTLS_TLS;
        return fail_with(c, code, err, err_cap, msg);
    }
    return 0;
}

static int64_t close_impl(ftls_conn *c) {
    if (c->ssl && !c->failed && !c->eof) {
        uint64_t grace = c->io_timeout_ms < FTLS_CLOSE_GRACE_MS ? c->io_timeout_ms : FTLS_CLOSE_GRACE_MS;
        uint64_t deadline_ms = deadline_after(grace);
        for (;;) {
            ERR_clear_error();
            int r = SSL_shutdown(c->ssl);
            int se = (r >= 0) ? SSL_ERROR_NONE : SSL_get_error(c->ssl, r);
            int p = pump_out(c, deadline_ms);
            if (p != 0) {
                break;
            }
            if (r == 1) {
                break;
            }
            if (r == 0) {
                int w = wait_fd(c->fd, POLLIN, deadline_ms);
                if (w != 0) {
                    break;
                }
                int in = pump_in(c, deadline_ms);
                if (in != 0) {
                    break;
                }
                continue;
            }
            if (se == SSL_ERROR_WANT_READ) {
                int w = wait_fd(c->fd, POLLIN, deadline_ms);
                if (w != 0) {
                    break;
                }
                int in = pump_in(c, deadline_ms);
                if (in != 0) {
                    break;
                }
                continue;
            }
            if (se == SSL_ERROR_WANT_WRITE) {
                int w = wait_fd(c->fd, POLLOUT, deadline_ms);
                if (w != 0) {
                    break;
                }
                continue;
            }
            break;
        }
    }
    conn_release(c);
    return 0;
}

static ftls_conn *conn_of(uint64_t handle) {
    if (handle == 0) {
        return NULL;
    }
    ftls_conn *c = (ftls_conn *)(uintptr_t)handle;
    if (c->magic != FTLS_MAGIC) {
        return NULL;
    }
    return c;
}

static int valid_host_bytes(const uint8_t *host, size_t len) {
    if (!host || len == 0 || len > 253) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        uint8_t ch = host[i];
        if (ch == 0 || ch <= 0x20 || ch >= 0x7f || ch == '/' || ch == '\\' || ch == ':' ||
            ch == '@' || ch == '[' || ch == ']' || ch == '%') {
            return 0;
        }
    }
    return 1;
}

static int load_ca_pem(SSL_CTX *ctx, const uint8_t *pem, size_t len) {
    if (len > (size_t)INT32_MAX) {
        return -1;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return -1;
    }
    STACK_OF(X509_INFO) *infos = PEM_X509_INFO_read_bio(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!infos) {
        return -1;
    }
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    int added = 0;
    int failed = 0;
    size_t count = sk_X509_INFO_num(infos);
    for (size_t i = 0; i < count; i++) {
        X509_INFO *info = sk_X509_INFO_value(infos, i);
        if (!info || !info->x509) {
            continue;
        }
        if (X509_STORE_add_cert(store, info->x509) == 1) {
            added++;
            continue;
        }
        unsigned long e = ERR_peek_last_error();
        if (ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
            ERR_clear_error();
            added++;
        } else {
            failed = 1;
            break;
        }
    }
    sk_X509_INFO_pop_free(infos, X509_INFO_free);
    return (failed == 0 && added > 0) ? 0 : -1;
}

static int verify_chain_cb(int preverify_ok, X509_STORE_CTX *xctx) {
    if (!preverify_ok || !xctx) {
        return preverify_ok;
    }
    int depth = X509_STORE_CTX_get_error_depth(xctx);
    X509 *cert = X509_STORE_CTX_get_current_cert(xctx);
    if (!cert) {
        return 0;
    }
    uint32_t ex_flags = X509_get_extension_flags(cert);
    if ((ex_flags & EXFLAG_INVALID) != 0u) {
        X509_STORE_CTX_set_error(xctx, X509_V_ERR_INVALID_EXTENSION);
        return 0;
    }
    int is_ca = X509_check_ca(cert);
    if (depth == 0) {
        if (is_ca == 1 || (ex_flags & EXFLAG_CA) != 0u) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_INVALID_CA);
            return 0;
        }
    } else {
        if (is_ca != 1 || (ex_flags & EXFLAG_CA) == 0u) {
            X509_STORE_CTX_set_error(xctx, X509_V_ERR_INVALID_CA);
            return 0;
        }
    }
    return 1;
}

static int check_client_post_handshake(
    ftls_conn *c,
    const uint8_t *expected_alpn,
    size_t expected_alpn_len,
    uint64_t require_alpn,
    uint64_t tls_1_3_only,
    uint8_t *err,
    size_t err_cap) {
    if (expected_alpn_len > 0) {
        const unsigned char *alpn = NULL;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
        if (alpn_len > 0) {
            if (alpn_len != expected_alpn_len || !alpn ||
                CRYPTO_memcmp(alpn, expected_alpn, expected_alpn_len) != 0) {
                return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                                 "server negotiated an unexpected ALPN protocol");
            }
        } else if (require_alpn != 0) {
            return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                             "server did not negotiate the required ALPN protocol");
        }
    }
    long vr = SSL_get_verify_result(c->ssl);
    if (vr != X509_V_OK) {
        char msg[512];
        snprintf(msg, sizeof(msg), "certificate verification failed: %s",
                 X509_verify_cert_error_string(vr));
        return fail_with(c, FTLS_TLS, err, err_cap, msg);
    }
    int min_ver = (tls_1_3_only != 0) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_version(c->ssl) < min_ver) {
        return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                         (tls_1_3_only != 0)
                             ? "server negotiated a TLS version below 1.3"
                             : "server negotiated a TLS version below 1.2");
    }
    return FTLS_OK;
}

#if defined(_WIN32)
static int win_cert_is_disallowed(HCERTSTORE disallowed, const uint8_t *der, DWORD len) {
    if (!disallowed || !der || len == 0) {
        return 0;
    }
    PCCERT_CONTEXT item = NULL;
    while ((item = CertEnumCertificatesInStore(disallowed, item)) != NULL) {
        if ((item->dwCertEncodingType & X509_ASN_ENCODING) != 0 &&
            item->cbCertEncoded == len &&
            CRYPTO_memcmp(item->pbCertEncoded, der, len) == 0) {
            CertFreeCertificateContext(item);
            return 1;
        }
    }
    return 0;
}

static int default_roots(SSL_CTX *ctx) {
    HCERTSTORE root_store = CertOpenSystemStoreW(0, L"ROOT");
    if (!root_store) {
        return 0;
    }
    HCERTSTORE disallowed = CertOpenSystemStoreW(0, L"Disallowed");
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    int added = 0;
    PCCERT_CONTEXT item = NULL;
    while ((item = CertEnumCertificatesInStore(root_store, item)) != NULL) {
        if ((item->dwCertEncodingType & X509_ASN_ENCODING) == 0 ||
            !item->pbCertEncoded || item->cbCertEncoded == 0) {
            continue;
        }
        if (win_cert_is_disallowed(disallowed, item->pbCertEncoded, item->cbCertEncoded)) {
            continue;
        }
        const unsigned char *p = item->pbCertEncoded;
        X509 *cert = d2i_X509(NULL, &p, (long)item->cbCertEncoded);
        if (!cert) {
            ERR_clear_error();
            continue;
        }
        if (X509_check_ca(cert) == 1) {
            if (X509_STORE_add_cert(store, cert) == 1) {
                added++;
            } else {
                unsigned long e = ERR_peek_last_error();
                if (ERR_GET_REASON(e) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                    added++;
                }
                ERR_clear_error();
            }
        }
        X509_free(cert);
    }
    if (disallowed) {
        CertCloseStore(disallowed, 0);
    }
    CertCloseStore(root_store, 0);
    return added > 0 ? 1 : 0;
}
#elif defined(__APPLE__)
static int default_roots(SSL_CTX *ctx) {
    return SSL_CTX_load_verify_locations(ctx, "/etc/ssl/cert.pem", NULL);
}
#else
static int default_roots(SSL_CTX *ctx) {
    static const char *const paths[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        if (access(paths[i], R_OK) == 0) {
            if (SSL_CTX_load_verify_locations(ctx, paths[i], NULL) == 1) {
                return 1;
            }
            ERR_clear_error();
        }
    }
    return SSL_CTX_set_default_verify_paths(ctx);
}
#endif

static int prepare_ssl(
    ftls_conn *c,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint64_t tls_1_3_only,
    int cap_tls12,
    uint8_t *err,
    size_t err_cap) {
    ERR_clear_error();
    if (host_len == 0 || host_len > 253 || alpn_len > 255 || (alpn_len > 0 && !alpn)) {
        set_err(err, err_cap, "invalid TLS arguments");
        return -FTLS_INVALID;
    }
    char host_c[256];
    memcpy(host_c, host, host_len);
    host_c[host_len] = '\0';

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        char msg[512];
        describe_ssl_error(NULL, SSL_ERROR_SSL, msg, sizeof(msg));
        set_err(err, err_cap, "failed to create TLS context: %s", msg);
        return -FTLS_TLS;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, verify_chain_cb);
    SSL_CTX_set_verify_depth(ctx, 10);

    uint16_t min_proto = (tls_1_3_only != 0) ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (SSL_CTX_set_min_proto_version(ctx, min_proto) != 1) {
        set_err(err, err_cap, "failed to set minimum TLS protocol version");
        SSL_CTX_free(ctx);
        return -FTLS_TLS;
    }
    if (cap_tls12) {
        if (SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) != 1) {
            set_err(err, err_cap, "failed to cap TDS 7.4 TLS upgrade at TLS 1.2");
            SSL_CTX_free(ctx);
            return -FTLS_TLS;
        }
    }
    if (SSL_CTX_set_ciphersuites(ctx, FTLS_TLS13_CIPHERSUITES) != 1) {
        set_err(err, err_cap, "failed to configure TLS 1.3 cipher suites");
        SSL_CTX_free(ctx);
        return -FTLS_TLS;
    }
    if (SSL_CTX_set_strict_cipher_list(ctx, FTLS_TLS12_CIPHERS) != 1) {
        set_err(err, err_cap, "failed to configure forward-secret AEAD TLS 1.2 ciphers");
        SSL_CTX_free(ctx);
        return -FTLS_TLS;
    }
    int groups_ok = cap_tls12
        ? SSL_CTX_set1_group_ids(ctx, FTLS_TLS12_GROUPS, sizeof(FTLS_TLS12_GROUPS) / sizeof(FTLS_TLS12_GROUPS[0]))
        : SSL_CTX_set1_group_ids(ctx, FTLS_PQ_GROUPS, sizeof(FTLS_PQ_GROUPS) / sizeof(FTLS_PQ_GROUPS[0]));
    if (groups_ok != 1) {
        set_err(err, err_cap, "failed to configure TLS key exchange groups");
        SSL_CTX_free(ctx);
        return -FTLS_TLS;
    }
    if (ca_pem_len > 0) {
        if (load_ca_pem(ctx, ca_pem, ca_pem_len) != 0) {
            set_err(err, err_cap, "invalid CA PEM trust bundle");
            SSL_CTX_free(ctx);
            return -FTLS_TLS;
        }
    } else if (default_roots(ctx) != 1) {
        char msg[512];
        describe_ssl_error(NULL, SSL_ERROR_SSL, msg, sizeof(msg));
        set_err(err, err_cap, "failed to load system trust store: %s", msg);
        SSL_CTX_free(ctx);
        return -FTLS_TLS;
    }
    if (alpn_len > 0) {
        unsigned char alpn_protos[1u + 255u];
        alpn_protos[0] = (unsigned char)alpn_len;
        memcpy(alpn_protos + 1u, alpn, alpn_len);
        if (SSL_CTX_set_alpn_protos(ctx, alpn_protos, (unsigned int)(1u + alpn_len)) != 0) {
            set_err(err, err_cap, "failed to configure ALPN protocol");
            SSL_CTX_free(ctx);
            return -FTLS_TLS;
        }
    }

    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!ssl) {
        char msg[512];
        describe_ssl_error(NULL, SSL_ERROR_SSL, msg, sizeof(msg));
        set_err(err, err_cap, "failed to create TLS connection: %s", msg);
        return -FTLS_TLS;
    }
    if (SSL_set_tlsext_host_name(ssl, host_c) != 1) {
        set_err(err, err_cap, "failed to set SNI hostname");
        SSL_free(ssl);
        return -FTLS_TLS;
    }
    X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
    if (!param || X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_TRUSTED_FIRST) != 1) {
        set_err(err, err_cap, "failed to configure TLS verification flags");
        SSL_free(ssl);
        return -FTLS_TLS;
    }
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    if (SSL_set1_host(ssl, host_c) != 1) {
        set_err(err, err_cap, "failed to set TLS hostname verification");
        SSL_free(ssl);
        return -FTLS_TLS;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        set_err(err, err_cap, "out of memory creating TLS BIOs");
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        return -FTLS_OOM;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    SSL_set_connect_state(ssl);
    c->ssl = ssl;
    c->rbio = rbio;
    c->wbio = wbio;
    ERR_clear_error();
    return FTLS_OK;
}

static uint64_t connect_impl(
    uint64_t raw_fd,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint64_t require_alpn,
    uint64_t tls_1_3_only,
    uint64_t handshake_timeout_ms,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    ftls_socket fd = (ftls_socket)raw_fd;
    ftls_conn *c = (ftls_conn *)calloc(1, sizeof(*c));
    if (!c) {
        if (fd != FTLS_BAD_SOCKET) {
            ftls_close(fd);
        }
        set_err(err, err_cap, "out of memory");
        set_kind(err_kind, err_kind_cap, FTLS_OOM);
        return 0;
    }
    c->magic = FTLS_MAGIC;
    c->fd = fd;
    c->fd_open = fd != FTLS_BAD_SOCKET;
    c->io_timeout_ms = io_timeout_ms;
    if (err_kind_cap < 1) {
        set_err(err, err_cap, "missing error kind buffer");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    if (fd == FTLS_BAD_SOCKET || !valid_host_bytes(host, host_len) || handshake_timeout_ms == 0 ||
        io_timeout_ms == 0 || (ca_pem_len > 0 && !ca_pem) || alpn_len > 255 ||
        (alpn_len > 0 && !alpn) || require_alpn > 1u || tls_1_3_only > 1u) {
        set_err(err, err_cap, "invalid TLS connect arguments");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    if (set_nonblocking(fd) != 0) {
        set_err(err, err_cap, "failed to make TLS socket non-blocking");
        set_kind(err_kind, err_kind_cap, FTLS_IO);
        conn_fail(c);
        free(c);
        return 0;
    }
    int prc = prepare_ssl(c, host, host_len, ca_pem, ca_pem_len, alpn, alpn_len,
                          tls_1_3_only, 0, err, err_cap);
    if (prc != FTLS_OK) {
        set_kind(err_kind, err_kind_cap, -prc);
        conn_fail(c);
        free(c);
        return 0;
    }
    c->tds_framing = 0;
    uint64_t deadline_ms = deadline_after(handshake_timeout_ms);
    int rc = tls_handshake(c, deadline_ms, err, err_cap);
    if (rc != 0) {
        set_kind(err_kind, err_kind_cap, -rc);
        free(c);
        return 0;
    }
    int post = check_client_post_handshake(c, alpn, alpn_len, require_alpn, tls_1_3_only, err, err_cap);
    if (post != 0) {
        set_kind(err_kind, err_kind_cap, -post);
        free(c);
        return 0;
    }
    ERR_clear_error();
    set_kind(err_kind, err_kind_cap, FTLS_OK);
    return (uint64_t)(uintptr_t)c;
}

static uint64_t upgrade_impl(
    uint64_t handle,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint64_t require_alpn,
    uint64_t handshake_timeout_ms,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    ftls_conn *c = conn_of(handle);
    if (!c) {
        set_err(err, err_cap, "invalid TCP stream handle");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        return 0;
    }
    if (err_kind_cap < 1) {
        set_err(err, err_cap, "missing error kind buffer");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    if (c->ssl || !c->fd_open || c->failed || !valid_host_bytes(host, host_len) ||
        handshake_timeout_ms == 0 || io_timeout_ms == 0 || (ca_pem_len > 0 && !ca_pem) ||
        alpn_len > 255 || (alpn_len > 0 && !alpn) || require_alpn > 1u) {
        set_err(err, err_cap, "invalid TLS upgrade arguments");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    c->io_timeout_ms = io_timeout_ms;
    // MS-TDS 7.x STARTTLS upgrade uses TLS 1.2 maximum; TLS 1.3
    // post-handshake session tickets are not part of TDS-framed handshakes.
    int prc = prepare_ssl(c, host, host_len, ca_pem, ca_pem_len, alpn, alpn_len,
                          0u, 1, err, err_cap);
    if (prc != FTLS_OK) {
        set_kind(err_kind, err_kind_cap, -prc);
        conn_fail(c);
        free(c);
        return 0;
    }
    c->tds_framing = 1;
    c->tds_packet_id = 1u;
    uint64_t deadline_ms = deadline_after(handshake_timeout_ms);
    int rc = tls_handshake(c, deadline_ms, err, err_cap);
    if (rc != 0) {
        set_kind(err_kind, err_kind_cap, -rc);
        free(c);
        return 0;
    }
    c->tds_framing = 0;
    int post = check_client_post_handshake(c, alpn, alpn_len, require_alpn, 0u, err, err_cap);
    if (post != 0) {
        set_kind(err_kind, err_kind_cap, -post);
        free(c);
        return 0;
    }
    ERR_clear_error();
    set_kind(err_kind, err_kind_cap, FTLS_OK);
    return handle;
}

uint64_t fang_tls_connect(
    uint64_t raw_fd,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint64_t require_alpn,
    uint64_t tls_1_3_only,
    uint64_t handshake_timeout_ms,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    return connect_impl(
        raw_fd,
        host,
        host_len,
        ca_pem,
        ca_pem_len,
        alpn,
        alpn_len,
        require_alpn,
        tls_1_3_only,
        handshake_timeout_ms,
        io_timeout_ms,
        err,
        err_cap,
        err_kind,
        err_kind_cap);
}

uint64_t fang_tls_upgrade(
    uint64_t handle,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint64_t require_alpn,
    uint64_t handshake_timeout_ms,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    return upgrade_impl(
        handle,
        host,
        host_len,
        ca_pem,
        ca_pem_len,
        alpn,
        alpn_len,
        require_alpn,
        handshake_timeout_ms,
        io_timeout_ms,
        err,
        err_cap,
        err_kind,
        err_kind_cap);
}

int64_t fang_tls_read_exact(
    uint64_t handle,
    uint8_t *out,
    size_t out_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c) {
        set_err(err, err_cap, "invalid TLS connection handle");
        return -FTLS_INVALID;
    }
    if (out_len > 0 && !out) {
        set_err(err, err_cap, "null read buffer");
        return -FTLS_INVALID;
    }
    if (out_len == 0) {
        return 0;
    }
    return read_exact_impl(c, out, out_len, err, err_cap);
}

int64_t fang_tls_read_some_within(
    uint64_t handle,
    uint64_t limit_ms,
    uint8_t *out,
    size_t out_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c) {
        set_err(err, err_cap, "invalid TLS connection handle");
        return -FTLS_INVALID;
    }
    if (out_len > 0 && !out) {
        set_err(err, err_cap, "null read buffer");
        return -FTLS_INVALID;
    }
    return read_some_impl(c, out, out_len, limit_ms, err, err_cap);
}

int64_t fang_tls_write_all(
    uint64_t handle,
    const uint8_t *data,
    size_t data_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c) {
        set_err(err, err_cap, "invalid TLS connection handle");
        return -FTLS_INVALID;
    }
    if (data_len > 0 && !data) {
        set_err(err, err_cap, "null write buffer");
        return -FTLS_INVALID;
    }
    if (data_len == 0) {
        return 0;
    }
    return write_all_impl(c, data, data_len, err, err_cap);
}

int64_t fang_tls_close(uint64_t handle) {
    ftls_conn *c = conn_of(handle);
    if (!c) {
        return 0;
    }
    (void)close_impl(c);
    c->magic = 0;
    free(c);
    return 0;
}

static int64_t raw_read_some_impl(ftls_conn *c, uint8_t *out, size_t out_len, uint64_t limit_ms,
                                  uint8_t *err, size_t err_cap) {
    if (out_len == 0) {
        return 0;
    }
    if (c->failed || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    if (c->eof) {
        return 0;
    }
    if (limit_ms == 0) {
        set_err(err, err_cap, "read deadline elapsed");
        return -FTLS_TIMEOUT;
    }
    uint64_t budget = limit_ms < c->io_timeout_ms ? limit_ms : c->io_timeout_ms;
    uint64_t deadline_ms = deadline_after(budget);
    for (;;) {
        int64_t n = recv(c->fd, (char *)out, (int)(out_len > FTLS_IO_CHUNK ? FTLS_IO_CHUNK : out_len), 0);
        if (n > 0) {
            return n;
        }
        if (n == 0) {
            c->eof = 1;
            return 0;
        }
        if (interrupted()) {
            continue;
        }
        if (would_block()) {
            int w = wait_fd(c->fd, POLLIN, deadline_ms);
            if (w == -1) {
                return fail_with(c, FTLS_TIMEOUT, err, err_cap, "TCP read timed out");
            }
            if (w == -2) {
                return fail_with(c, FTLS_IO, err, err_cap, "TCP read failed");
            }
            continue;
        }
        return fail_with(c, FTLS_IO, err, err_cap, "TCP read failed");
    }
}

static int64_t raw_read_exact_impl(ftls_conn *c, uint8_t *out, size_t out_len,
                                   uint8_t *err, size_t err_cap) {
    if (out_len == 0) {
        return 0;
    }
    if (c->failed || c->eof || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    uint64_t deadline_ms = deadline_after(c->io_timeout_ms);
    size_t got = 0;
    while (got < out_len) {
        size_t chunk = out_len - got;
        if (chunk > FTLS_IO_CHUNK) {
            chunk = FTLS_IO_CHUNK;
        }
        int64_t n = recv(c->fd, (char *)out + got, (int)chunk, 0);
        if (n > 0) {
            got += (size_t)n;
            continue;
        }
        if (n == 0) {
            return fail_with(c, FTLS_CLOSED, err, err_cap,
                             "connection closed before all bytes were read");
        }
        if (interrupted()) {
            continue;
        }
        if (would_block()) {
            int w = wait_fd(c->fd, POLLIN, deadline_ms);
            if (w == -1) {
                return fail_with(c, FTLS_TIMEOUT, err, err_cap, "TCP read timed out");
            }
            if (w == -2) {
                return fail_with(c, FTLS_IO, err, err_cap, "TCP read failed");
            }
            continue;
        }
        return fail_with(c, FTLS_IO, err, err_cap, "TCP read failed");
    }
    return 0;
}

static int64_t raw_write_all_impl(ftls_conn *c, const uint8_t *data, size_t len,
                                  uint8_t *err, size_t err_cap) {
    if (len == 0) {
        return 0;
    }
    if (c->failed || !c->fd_open) {
        set_err(err, err_cap, "connection is closed");
        return -FTLS_CLOSED;
    }
    uint64_t deadline_ms = deadline_after(c->io_timeout_ms);
    size_t sent = 0;
    while (sent < len) {
        size_t chunk = len - sent;
        if (chunk > FTLS_IO_CHUNK) {
            chunk = FTLS_IO_CHUNK;
        }
        int64_t n = send(c->fd, (const char *)data + sent, (int)chunk, FTLS_SEND_FLAGS);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && interrupted()) {
            continue;
        }
        if (n < 0 && would_block()) {
            int w = wait_fd(c->fd, POLLOUT, deadline_ms);
            if (w == -1) {
                return fail_with(c, FTLS_TIMEOUT, err, err_cap, "TCP write timed out");
            }
            if (w == -2) {
                return fail_with(c, FTLS_IO, err, err_cap, "TCP write failed");
            }
            continue;
        }
        return fail_with(c, FTLS_IO, err, err_cap, "TCP write failed");
    }
    return 0;
}

uint64_t fang_tls_tcp_open(
    uint64_t raw_fd,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    clear_err(err, err_cap);
    ftls_socket fd = (ftls_socket)raw_fd;
    ftls_conn *c = (ftls_conn *)calloc(1, sizeof(*c));
    if (!c) {
        if (fd != FTLS_BAD_SOCKET) {
            ftls_close(fd);
        }
        set_err(err, err_cap, "out of memory");
        set_kind(err_kind, err_kind_cap, FTLS_OOM);
        return 0;
    }
    c->magic = FTLS_MAGIC;
    c->fd = fd;
    c->fd_open = fd != FTLS_BAD_SOCKET;
    c->io_timeout_ms = io_timeout_ms;
    if (err_kind_cap < 1 || fd == FTLS_BAD_SOCKET || io_timeout_ms == 0) {
        set_err(err, err_cap, "invalid TCP stream arguments");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    if (set_nonblocking(fd) != 0) {
        set_err(err, err_cap, "failed to make TCP socket non-blocking");
        set_kind(err_kind, err_kind_cap, FTLS_IO);
        conn_fail(c);
        free(c);
        return 0;
    }
    set_kind(err_kind, err_kind_cap, FTLS_OK);
    return (uint64_t)(uintptr_t)c;
}

int64_t fang_tls_tcp_read_exact(
    uint64_t handle,
    uint8_t *out,
    size_t out_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c || c->ssl) {
        set_err(err, err_cap, "invalid TCP stream handle");
        return -FTLS_INVALID;
    }
    if (out_len > 0 && !out) {
        set_err(err, err_cap, "null read buffer");
        return -FTLS_INVALID;
    }
    return raw_read_exact_impl(c, out, out_len, err, err_cap);
}

int64_t fang_tls_tcp_read_some_within(
    uint64_t handle,
    uint64_t limit_ms,
    uint8_t *out,
    size_t out_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c || c->ssl) {
        set_err(err, err_cap, "invalid TCP stream handle");
        return -FTLS_INVALID;
    }
    if (out_len > 0 && !out) {
        set_err(err, err_cap, "null read buffer");
        return -FTLS_INVALID;
    }
    return raw_read_some_impl(c, out, out_len, limit_ms, err, err_cap);
}

int64_t fang_tls_tcp_write_all(
    uint64_t handle,
    const uint8_t *data,
    size_t data_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ftls_conn *c = conn_of(handle);
    if (!c || c->ssl) {
        set_err(err, err_cap, "invalid TCP stream handle");
        return -FTLS_INVALID;
    }
    if (data_len > 0 && !data) {
        set_err(err, err_cap, "null write buffer");
        return -FTLS_INVALID;
    }
    return raw_write_all_impl(c, data, data_len, err, err_cap);
}

int64_t fang_tls_tcp_close(uint64_t handle) {
    ftls_conn *c = conn_of(handle);
    if (!c) {
        return 0;
    }
    conn_release(c);
    c->magic = 0;
    free(c);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Crypto helpers: RS256 signing/verification, SHA-256, RSA public DER. */

static int no_password_cb(char *buf, int size, int rwflag, void *userdata) {
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)userdata;
    return 0;
}

static EVP_PKEY *load_private_key_pem(const uint8_t *pem, size_t len) {
    if (!pem || len == 0 || len > (size_t)INT32_MAX) {
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return NULL;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, no_password_cb, NULL);
    BIO_free(bio);
    return key;
}

static EVP_PKEY *load_public_key_pem(const uint8_t *pem, size_t len) {
    if (!pem || len == 0 || len > (size_t)INT32_MAX) {
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return NULL;
    }
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

static int64_t crypto_fail(uint8_t *err, size_t err_cap, int code, const char *msg) {
    set_err(err, err_cap, "%s", msg);
    return -code;
}

int64_t fang_tls_rs256_sign(
    const uint8_t *key_pem,
    size_t key_len,
    const uint8_t *message,
    size_t message_len,
    uint8_t *out,
    size_t out_cap,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    if (!key_pem || key_len == 0 || (message_len > 0 && !message) || !out || out_cap == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RS256 signing arguments");
    }
    EVP_PKEY *pkey = load_private_key_pem(key_pem, key_len);
    if (!pkey) {
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA private key PEM");
    }
    if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "private key is not RSA");
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_OOM, "out of memory");
    }
    const uint8_t *msg = message_len > 0 ? message : (const uint8_t *)"";
    size_t sig_len = 0;
    int64_t result = -FTLS_CRYPTO;
    if (EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pkey) != 1) {
        set_err(err, err_cap, "RS256 signing initialization failed");
    } else if (EVP_DigestSign(ctx, NULL, &sig_len, msg, message_len) != 1) {
        set_err(err, err_cap, "RS256 signature size query failed");
    } else if (sig_len > out_cap) {
        set_err(err, err_cap, "RS256 output buffer too small");
    } else if (EVP_DigestSign(ctx, out, &sig_len, msg, message_len) != 1) {
        OPENSSL_cleanse(out, out_cap);
        set_err(err, err_cap, "RS256 signing failed");
    } else {
        result = (int64_t)sig_len;
    }
    ERR_clear_error();
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return result;
}

int64_t fang_tls_rs256_verify(
    const uint8_t *pub_pem,
    size_t pub_len,
    const uint8_t *message,
    size_t message_len,
    const uint8_t *signature,
    size_t sig_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    if (!pub_pem || pub_len == 0 || (message_len > 0 && !message) || !signature || sig_len == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RS256 verification arguments");
    }
    EVP_PKEY *pkey = load_public_key_pem(pub_pem, pub_len);
    if (!pkey) {
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA public key PEM");
    }
    if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "public key is not RSA");
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_OOM, "out of memory");
    }
    const uint8_t *msg = message_len > 0 ? message : (const uint8_t *)"";
    int64_t result = -FTLS_CRYPTO;
    if (EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pkey) != 1) {
        set_err(err, err_cap, "RS256 verification initialization failed");
    } else {
        int r = EVP_DigestVerify(ctx, signature, sig_len, msg, message_len);
        if (r == 1) {
            result = 1;
        } else if (r == 0) {
            result = 0;
        } else {
            set_err(err, err_cap, "RS256 verification failed");
        }
    }
    ERR_clear_error();
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return result;
}

int64_t fang_tls_sha256(
    const uint8_t *data,
    size_t data_len,
    uint8_t *out,
    size_t out_cap,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    if ((data_len > 0 && !data) || !out || out_cap < 32u) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid SHA-256 arguments");
    }
    const uint8_t *input = data_len > 0 ? data : (const uint8_t *)"";
    unsigned int md_len = 0;
    if (EVP_Digest(input, data_len, out, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32u) {
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_CRYPTO, "SHA-256 digest failed");
    }
    ERR_clear_error();
    return (int64_t)md_len;
}

int64_t fang_tls_rsa_public_key_der(
    const uint8_t *key_pem,
    size_t key_len,
    uint8_t *out,
    size_t out_cap,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    ERR_clear_error();
    if (!key_pem || key_len == 0 || !out || out_cap == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA public key DER arguments");
    }
    EVP_PKEY *pkey = load_private_key_pem(key_pem, key_len);
    if (!pkey) {
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA private key PEM");
    }
    if (EVP_PKEY_base_id(pkey) != EVP_PKEY_RSA) {
        EVP_PKEY_free(pkey);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "private key is not RSA");
    }
    unsigned char *der = NULL;
    int len = i2d_PUBKEY(pkey, &der);
    EVP_PKEY_free(pkey);
    if (len <= 0 || !der) {
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_CRYPTO, "failed to encode RSA public key DER");
    }
    if ((size_t)len > out_cap) {
        OPENSSL_free(der);
        ERR_clear_error();
        return crypto_fail(err, err_cap, FTLS_INVALID, "RSA public key output buffer too small");
    }
    memcpy(out, der, (size_t)len);
    OPENSSL_free(der);
    ERR_clear_error();
    return (int64_t)len;
}
