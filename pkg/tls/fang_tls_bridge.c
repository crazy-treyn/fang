// OpenSSL 3/4 client bridge for fang verified TLS transport, TDS 7.4 upgrade,
// HTTPS/1.1 requests and RS256 signing.
//
// Production calls only use the `fang_tls_*` client API below. The
// `fang_tls_test_server_*` helpers are local synthetic test support:
// they bind loopback port 0, never contact the network, and are only called by
// the package tests.
//
// Design:
//   - Blood's std.sys.Net/Dns/Clock dial TCP with deadlines and pass the owned
//     socket descriptor and remaining handshake budget to this bridge.
//   - OpenSSL performs chain, hostname (SAN, no CN fallback), SNI and ALPN
//     verification. The TDS entry point requires ALPN "tds/8.0"; the separate
//     HTTPS entry point requires ALPN "http/1.1". There is no trust bypass,
//     no plaintext fallback and no downgrade option.
//   - Memory BIOs plus explicit non-blocking recv/send keep every socket write
//     inside our deadline loop and avoid SIGPIPE on Linux (`MSG_NOSIGNAL`).
//   - Each handle is a single connection. Fatal errors fail closed and release
//     the TLS session and descriptor immediately; close() sends close_notify
//     best-effort under a bounded deadline and frees the handle.

#define _GNU_SOURCE

#include "socket_platform.h"

#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "pkg/tls requires OpenSSL 3.0 or newer"
#endif

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


#define FTLS_MAGIC 0x46544c53u /* "FTLS" */
#define FTLS_IO_CHUNK 16384u
#define FTLS_CLOSE_GRACE_MS 1000u
#define FTLS_TEST_SERVER_TIMEOUT_MS 3000u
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
    snprintf(buf, cap, "OpenSSL TLS error %d", ssl_error);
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

static int send_all_deadline(ftls_conn *c, const uint8_t *data, size_t len, uint64_t deadline_ms) {
    size_t sent = 0;
    while (sent < len) {
        int64_t n = send(c->fd, (const char *)data + sent, (int)(len - sent), FTLS_SEND_FLAGS);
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
        return "OpenSSL TLS failure";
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
    int count = sk_X509_INFO_num(infos);
    for (int i = 0; i < count; i++) {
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

static int check_client_post_handshake(
    ftls_conn *c,
    const uint8_t *expected_alpn,
    size_t expected_alpn_len,
    uint8_t *err,
    size_t err_cap) {
    if (expected_alpn_len > 0) {
        const unsigned char *alpn = NULL;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
        if (alpn_len != expected_alpn_len || !alpn ||
            CRYPTO_memcmp(alpn, expected_alpn, expected_alpn_len) != 0) {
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
    if (SSL_version(c->ssl) < TLS1_2_VERSION) {
        return fail_with(c, FTLS_PROTOCOL, err, err_cap,
                         "server negotiated a TLS version below 1.2");
    }
    return FTLS_OK;
}

static int default_roots(SSL_CTX *ctx) {
#if defined(_WIN32) && OPENSSL_VERSION_NUMBER >= 0x30200000L
    return SSL_CTX_load_verify_store(ctx, "org.openssl.winstore:");
#elif defined(__APPLE__)
    return SSL_CTX_load_verify_file(ctx, "/etc/ssl/cert.pem");
#else
    return SSL_CTX_set_default_verify_paths(ctx);
#endif
}

static int prepare_ssl(
    ftls_conn *c,
    const uint8_t *host,
    size_t host_len,
    const uint8_t *ca_pem,
    size_t ca_pem_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint8_t *err,
    size_t err_cap) {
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
        set_err(err, err_cap, "failed to create OpenSSL context: %s", msg);
        return -FTLS_TLS;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(ctx, 10);
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        set_err(err, err_cap, "failed to require TLS 1.2 or newer");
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
        set_err(err, err_cap, "failed to create OpenSSL connection: %s", msg);
        return -FTLS_TLS;
    }
    if (SSL_set_tlsext_host_name(ssl, host_c) != 1) {
        set_err(err, err_cap, "failed to set SNI hostname");
        SSL_free(ssl);
        return -FTLS_TLS;
    }
    SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
#if OPENSSL_VERSION_MAJOR >= 4
    int host_ok = SSL_set1_dnsname(ssl, host_c);
#else
    int host_ok = SSL_set1_host(ssl, host_c);
#endif
    if (host_ok != 1) {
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
    uint64_t handshake_timeout_ms,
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
    if (err_kind_cap < 1) {
        set_err(err, err_cap, "missing error kind buffer");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    if (fd == FTLS_BAD_SOCKET || !valid_host_bytes(host, host_len) || handshake_timeout_ms == 0 ||
        io_timeout_ms == 0 || (ca_pem_len > 0 && !ca_pem) || alpn_len > 255 ||
        (alpn_len > 0 && !alpn)) {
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
    int prc = prepare_ssl(c, host, host_len, ca_pem, ca_pem_len, alpn, alpn_len, err, err_cap);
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
    int post = check_client_post_handshake(c, alpn, alpn_len, err, err_cap);
    if (post != 0) {
        set_kind(err_kind, err_kind_cap, -post);
        free(c);
        return 0;
    }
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
    uint64_t handshake_timeout_ms,
    uint64_t io_timeout_ms,
    uint8_t *err,
    size_t err_cap,
    uint8_t *err_kind,
    size_t err_kind_cap) {
    clear_err(err, err_cap);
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
        alpn_len > 255 || (alpn_len > 0 && !alpn)) {
        set_err(err, err_cap, "invalid TLS upgrade arguments");
        set_kind(err_kind, err_kind_cap, FTLS_INVALID);
        conn_fail(c);
        free(c);
        return 0;
    }
    c->io_timeout_ms = io_timeout_ms;
    int prc = prepare_ssl(c, host, host_len, ca_pem, ca_pem_len, alpn, alpn_len, err, err_cap);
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
    int post = check_client_post_handshake(c, alpn, alpn_len, err, err_cap);
    if (post != 0) {
        set_kind(err_kind, err_kind_cap, -post);
        free(c);
        return 0;
    }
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

static EVP_PKEY *load_private_key_pem(const uint8_t *pem, size_t len) {
    if (!pem || len == 0 || len > (size_t)INT32_MAX) {
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return NULL;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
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
    if (!key_pem || key_len == 0 || (message_len > 0 && !message) || !out || out_cap == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RS256 signing arguments");
    }
    EVP_PKEY *pkey = load_private_key_pem(key_pem, key_len);
    if (!pkey) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA private key PEM");
    }
    if (EVP_PKEY_is_a(pkey, "RSA") != 1) {
        EVP_PKEY_free(pkey);
        return crypto_fail(err, err_cap, FTLS_INVALID, "private key is not RSA");
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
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
    if (!pub_pem || pub_len == 0 || (message_len > 0 && !message) || !signature || sig_len == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RS256 verification arguments");
    }
    EVP_PKEY *pkey = load_public_key_pem(pub_pem, pub_len);
    if (!pkey) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA public key PEM");
    }
    if (EVP_PKEY_is_a(pkey, "RSA") != 1) {
        EVP_PKEY_free(pkey);
        return crypto_fail(err, err_cap, FTLS_INVALID, "public key is not RSA");
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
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
    if ((data_len > 0 && !data) || !out || out_cap < 32u) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid SHA-256 arguments");
    }
    const uint8_t *input = data_len > 0 ? data : (const uint8_t *)"";
    unsigned int md_len = 0;
    if (EVP_Digest(input, data_len, out, &md_len, EVP_sha256(), NULL) != 1 || md_len != 32u) {
        return crypto_fail(err, err_cap, FTLS_CRYPTO, "SHA-256 digest failed");
    }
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
    if (!key_pem || key_len == 0 || !out || out_cap == 0) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA public key DER arguments");
    }
    EVP_PKEY *pkey = load_private_key_pem(key_pem, key_len);
    if (!pkey) {
        return crypto_fail(err, err_cap, FTLS_INVALID, "invalid RSA private key PEM");
    }
    if (EVP_PKEY_is_a(pkey, "RSA") != 1) {
        EVP_PKEY_free(pkey);
        return crypto_fail(err, err_cap, FTLS_INVALID, "private key is not RSA");
    }
    unsigned char *der = NULL;
    int len = i2d_PUBKEY(pkey, &der);
    EVP_PKEY_free(pkey);
    if (len <= 0 || !der) {
        return crypto_fail(err, err_cap, FTLS_CRYPTO, "failed to encode RSA public key DER");
    }
    if ((size_t)len > out_cap) {
        OPENSSL_free(der);
        return crypto_fail(err, err_cap, FTLS_INVALID, "RSA public key output buffer too small");
    }
    memcpy(out, der, (size_t)len);
    OPENSSL_free(der);
    return (int64_t)len;
}

/* -------------------------------------------------------------------------- */
/* Local synthetic loopback test server used only by pkg/tls tests. */
/* -------------------------------------------------------------------------- */

typedef struct ftls_test_server {
#ifdef _WIN32
    HANDLE thread;
#else
    pthread_t thread;
#endif
    ftls_socket listen_fd;
    uint8_t *cert_pem;
    size_t cert_len;
    uint8_t *key_pem;
    size_t key_len;
    char alpn[32];
    size_t alpn_len;
    uint8_t mode;
    int result;
} ftls_test_server;

enum {
    FTLS_TEST_ECHO = 0,
    FTLS_TEST_STALL_HANDSHAKE = 1,
    FTLS_TEST_STALL_READ = 2,
    FTLS_TEST_ECHO_TLS12 = 3,
    FTLS_TEST_CLOSE_AFTER_HANDSHAKE = 4,
    FTLS_TEST_ABORT_AFTER_HANDSHAKE = 5,
    FTLS_TEST_TDS_UPGRADE = 6,
    FTLS_TEST_HTTP_TLS = 7,
    FTLS_TEST_HTTP_PLAIN = 8
};

static int wait_for_hangup(ftls_socket fd, uint64_t timeout_ms) {
    uint64_t deadline_ms = deadline_after(timeout_ms);
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline_ms) {
            return 0;
        }
        uint64_t rem = deadline_ms - now;
        int timeout = rem > (uint64_t)INT32_MAX ? INT32_MAX : (int)rem;
        ftls_pollfd pfd;
        pfd.fd = fd;
        pfd.events = 0;
        pfd.revents = 0;
        int r = ftls_poll(&pfd, 1, timeout);
        if (r > 0) {
            return 1;
        }
        if (r == 0) {
            return 0;
        }
        if (interrupted()) {
            continue;
        }
        return 0;
    }
}

static int test_sni_callback(SSL *ssl, int *al, void *arg) {
    (void)al;
    (void)arg;
    const char *name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!name || name[0] == '\0') {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

static int test_alpn_select(
    SSL *ssl,
    const unsigned char **out,
    unsigned char *outlen,
    const unsigned char *in,
    unsigned int inlen,
    void *arg) {
    (void)ssl;
    ftls_test_server *s = (ftls_test_server *)arg;
    if (s->alpn_len == 0) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    unsigned int pos = 0;
    while (pos < inlen) {
        unsigned int n = in[pos];
        if (n == 0 || pos + 1u + n > inlen) {
            break;
        }
        if ((size_t)n == s->alpn_len && memcmp(in + pos + 1u, s->alpn, s->alpn_len) == 0) {
            *out = in + pos + 1u;
            *outlen = (unsigned char)n;
            return SSL_TLSEXT_ERR_OK;
        }
        pos += 1u + n;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static X509 *parse_first_cert(const uint8_t *pem, size_t len) {
    if (len > (size_t)INT32_MAX) {
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return NULL;
    }
    X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return cert;
}

static EVP_PKEY *parse_private_key(const uint8_t *pem, size_t len) {
    if (len > (size_t)INT32_MAX) {
        return NULL;
    }
    BIO *bio = BIO_new_mem_buf(pem, (int)len);
    if (!bio) {
        return NULL;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return key;
}

static ftls_socket accept_with_timeout(ftls_socket listen_fd, uint64_t timeout_ms) {
    uint64_t deadline_ms = deadline_after(timeout_ms);
    for (;;) {
        int w = wait_fd(listen_fd, POLLIN, deadline_ms);
        if (w != 0) {
            return -1;
        }
        ftls_socket fd = accept(listen_fd, NULL, NULL);
        if (fd != FTLS_BAD_SOCKET) {
            return fd;
        }
        if (interrupted()) {
            continue;
        }
        if (would_block()) {
            continue;
        }
        return -1;
    }
}

static char test_lower_char(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c - 'A' + 'a');
    }
    return c;
}

static int test_ieq(const uint8_t *a, size_t alen, const char *b) {
    size_t blen = strlen(b);
    if (alen != blen) {
        return 0;
    }
    for (size_t i = 0; i < alen; i++) {
        if (test_lower_char((char)a[i]) != test_lower_char(b[i])) {
            return 0;
        }
    }
    return 1;
}

static int http_parse_request(
    const uint8_t *req,
    size_t len,
    char *method_out,
    size_t method_cap,
    char *target_out,
    size_t target_cap,
    size_t *body_off,
    size_t *body_len) {
    size_t line_end = 0;
    int found = 0;
    for (size_t i = 0; i + 1u < len; i++) {
        if (req[i] == '\r' && req[i + 1u] == '\n') {
            line_end = i;
            found = 1;
            break;
        }
    }
    if (!found) {
        return -1;
    }
    size_t m_start = 0;
    while (m_start < line_end && req[m_start] == ' ') {
        m_start++;
    }
    size_t m_end = m_start;
    while (m_end < line_end && req[m_end] != ' ') {
        m_end++;
    }
    size_t t_start = m_end;
    while (t_start < line_end && req[t_start] == ' ') {
        t_start++;
    }
    size_t t_end = t_start;
    while (t_end < line_end && req[t_end] != ' ') {
        t_end++;
    }
    if (m_end == m_start || t_end == t_start || m_end - m_start >= method_cap ||
        t_end - t_start >= target_cap) {
        return -1;
    }
    memcpy(method_out, req + m_start, m_end - m_start);
    method_out[m_end - m_start] = '\0';
    memcpy(target_out, req + t_start, t_end - t_start);
    target_out[t_end - t_start] = '\0';

    size_t pos = line_end + 2u;
    size_t content_length = 0;
    int has_cl = 0;
    for (;;) {
        if (pos + 1u >= len) {
            return -1;
        }
        if (req[pos] == '\r' && req[pos + 1u] == '\n') {
            pos += 2u;
            break;
        }
        size_t lend = pos;
        while (lend + 1u < len && !(req[lend] == '\r' && req[lend + 1u] == '\n')) {
            lend++;
        }
        if (lend + 1u >= len) {
            return -1;
        }
        size_t colon = pos;
        while (colon < lend && req[colon] != ':') {
            colon++;
        }
        if (colon < lend) {
            size_t name_len = colon - pos;
            while (name_len > 0 && (req[pos + name_len - 1u] == ' ' || req[pos + name_len - 1u] == '\t')) {
                name_len--;
            }
            if (test_ieq(req + pos, name_len, "content-length")) {
                size_t v = colon + 1u;
                while (v < lend && (req[v] == ' ' || req[v] == '\t')) {
                    v++;
                }
                size_t value = 0;
                int digits = 0;
                while (v < lend && req[v] >= '0' && req[v] <= '9') {
                    if (value > 100000u) {
                        return -1;
                    }
                    value = value * 10u + (size_t)(req[v] - '0');
                    digits = 1;
                    v++;
                }
                if (!digits) {
                    return -1;
                }
                content_length = value;
                has_cl = 1;
            }
        }
        pos = lend + 2u;
    }
    if (has_cl) {
        if (content_length > 65536u || pos + content_length > len) {
            return -1;
        }
    }
    *body_off = pos;
    *body_len = has_cl ? content_length : 0u;
    return 0;
}

static int http_request_complete(const uint8_t *buf, size_t len) {
    size_t header_end = 0;
    int found = 0;
    for (size_t i = 0; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            header_end = i + 4u;
            found = 1;
            break;
        }
    }
    if (!found) {
        return 0;
    }
    char method[32];
    char target[256];
    size_t body_off = 0;
    size_t body_len = 0;
    if (http_parse_request(buf, len, method, sizeof(method), target, sizeof(target), &body_off, &body_len) != 0) {
        // Headers may be present but body not yet complete; determine content-length separately.
        size_t pos = 0;
        while (pos + 1u < header_end && !(buf[pos] == '\r' && buf[pos + 1u] == '\r')) {
            size_t lend = pos;
            while (lend + 1u < header_end && !(buf[lend] == '\r' && buf[lend + 1u] == '\n')) {
                lend++;
            }
            if (lend + 1u >= header_end) {
                return 0;
            }
            size_t colon = pos;
            while (colon < lend && buf[colon] != ':') {
                colon++;
            }
            if (colon < lend) {
                size_t name_len = colon - pos;
                while (name_len > 0 && (buf[pos + name_len - 1u] == ' ' || buf[pos + name_len - 1u] == '\t')) {
                    name_len--;
                }
                if (test_ieq(buf + pos, name_len, "content-length")) {
                    size_t v = colon + 1u;
                    while (v < lend && (buf[v] == ' ' || buf[v] == '\t')) {
                        v++;
                    }
                    size_t value = 0;
                    while (v < lend && buf[v] >= '0' && buf[v] <= '9') {
                        value = value * 10u + (size_t)(buf[v] - '0');
                        v++;
                    }
                    if (value > 65536u) {
                        return -1;
                    }
                    return (len >= header_end + value) ? 1 : 0;
                }
            }
            pos = lend + 2u;
        }
        return 1;
    }
    return (len >= body_off + body_len) ? 1 : 0;
}

static int http_build_response(
    const uint8_t *req,
    size_t req_len,
    uint8_t **out,
    size_t *out_len) {
    char method[32];
    char target[256];
    size_t body_off = 0;
    size_t body_len = 0;
    if (http_parse_request(req, req_len, method, sizeof(method), target, sizeof(target), &body_off, &body_len) != 0) {
        return -1;
    }
    if (strcmp(target, "/chunked") == 0) {
        const char *chunked_resp =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Method: GET\r\n"
            "X-Target: /chunked\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            "7\r\nchunked\r\n5\r\n-body\r\n0\r\n\r\n";
        size_t total = strlen(chunked_resp);
        uint8_t *resp = (uint8_t *)malloc(total);
        if (!resp) {
            return -1;
        }
        memcpy(resp, chunked_resp, total);
        *out = resp;
        *out_len = total;
        return 0;
    }
    char fallback[300];
    snprintf(fallback, sizeof(fallback), "%s %s", method, target);
    const uint8_t *resp_body = body_len > 0 ? req + body_off : (const uint8_t *)fallback;
    size_t resp_body_len = body_len > 0 ? body_len : strlen(fallback);
    char prefix[768];
    int plen = snprintf(prefix, sizeof(prefix),
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Method: %s\r\n"
                        "X-Target: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                        method, target, resp_body_len);
    if (plen <= 0 || (size_t)plen >= sizeof(prefix)) {
        return -1;
    }
    size_t total = (size_t)plen + resp_body_len;
    uint8_t *resp = (uint8_t *)malloc(total);
    if (!resp) {
        return -1;
    }
    memcpy(resp, prefix, (size_t)plen);
    if (resp_body_len > 0) {
        memcpy(resp + plen, resp_body, resp_body_len);
    }
    *out = resp;
    *out_len = total;
    return 0;
}

static int http_serve_plain(ftls_socket fd) {
    ftls_conn c;
    memset(&c, 0, sizeof(c));
    c.magic = FTLS_MAGIC;
    c.fd = fd;
    c.fd_open = 1;
    c.io_timeout_ms = FTLS_TEST_SERVER_TIMEOUT_MS;
    uint8_t err[256];
    uint8_t *request = (uint8_t *)malloc(65536u);
    if (!request) {
        conn_release(&c);
        return -11;
    }
    size_t got = 0;
    int result = 0;
    for (;;) {
        if (got >= 65536u) {
            result = -12;
            break;
        }
        int64_t n = raw_read_some_impl(&c, request + got, 65536u - got, c.io_timeout_ms, err, sizeof(err));
        if (n > 0) {
            got += (size_t)n;
            int complete = http_request_complete(request, got);
            if (complete == 1) {
                break;
            }
            if (complete < 0) {
                result = -13;
                break;
            }
            continue;
        }
        if (n == 0 && got > 0) {
            if (http_request_complete(request, got) == 1) {
                break;
            }
        }
        result = -14;
        break;
    }
    if (result == 0) {
        uint8_t *resp = NULL;
        size_t resp_len = 0;
        if (http_build_response(request, got, &resp, &resp_len) != 0) {
            result = -15;
        } else {
            if (raw_write_all_impl(&c, resp, resp_len, err, sizeof(err)) != 0) {
                result = -16;
            }
            free(resp);
        }
    }
    free(request);
    if (c.fd_open) {
        conn_release(&c);
    }
    return result;
}

static int http_serve_tls(ftls_conn *c) {
    uint8_t err[256];
    uint8_t *request = (uint8_t *)malloc(65536u);
    if (!request) {
        return -11;
    }
    size_t got = 0;
    int result = 0;
    for (;;) {
        if (got >= 65536u) {
            result = -12;
            break;
        }
        int64_t n = read_some_impl(c, request + got, 65536u - got, c->io_timeout_ms, err, sizeof(err));
        if (n > 0) {
            got += (size_t)n;
            int complete = http_request_complete(request, got);
            if (complete == 1) {
                break;
            }
            if (complete < 0) {
                result = -13;
                break;
            }
            continue;
        }
        if (n == 0 && got > 0 && http_request_complete(request, got) == 1) {
            break;
        }
        result = -14;
        break;
    }
    if (result == 0) {
        uint8_t *resp = NULL;
        size_t resp_len = 0;
        if (http_build_response(request, got, &resp, &resp_len) != 0) {
            result = -15;
        } else {
            if (write_all_impl(c, resp, resp_len, err, sizeof(err)) != 0) {
                result = -16;
            }
            free(resp);
        }
    }
    free(request);
    return result;
}

#ifdef _WIN32
static unsigned __stdcall test_server_thread(void *arg) {
#else
static void *test_server_thread(void *arg) {
#endif
    ftls_test_server *s = (ftls_test_server *)arg;
    ftls_socket fd = accept_with_timeout(s->listen_fd, FTLS_TEST_SERVER_TIMEOUT_MS);
    ftls_close(s->listen_fd);
    s->listen_fd = FTLS_BAD_SOCKET;
    if (fd == FTLS_BAD_SOCKET) {
        s->result = -1;
        return 0;
    }
    if (set_nonblocking(fd) != 0) {
        ftls_close(fd);
        s->result = -2;
        return 0;
    }
    if (s->mode == FTLS_TEST_STALL_HANDSHAKE) {
        (void)wait_for_hangup(fd, FTLS_TEST_SERVER_TIMEOUT_MS);
        ftls_close(fd);
        s->result = 0;
        return 0;
    }
    if (s->mode == FTLS_TEST_HTTP_PLAIN) {
        s->result = http_serve_plain(fd);
        return 0;
    }
    if (s->mode == FTLS_TEST_TDS_UPGRADE) {
        ftls_conn rawc;
        memset(&rawc, 0, sizeof(rawc));
        rawc.magic = FTLS_MAGIC;
        rawc.fd = fd;
        rawc.fd_open = 1;
        rawc.io_timeout_ms = FTLS_TEST_SERVER_TIMEOUT_MS;
        uint8_t hdr[FTLS_TDS_HEADER_LEN];
        uint64_t deadline = deadline_after(FTLS_TEST_SERVER_TIMEOUT_MS);
        int rc = recv_exact_deadline(&rawc, hdr, sizeof(hdr), deadline);
        if (rc != FTLS_OK) {
            ftls_close(fd);
            s->result = -17;
            return 0;
        }
        uint16_t plen = (uint16_t)(((uint16_t)hdr[2] << 8) | (uint16_t)hdr[3]);
        if (plen < (uint16_t)FTLS_TDS_HEADER_LEN || plen > (uint16_t)FTLS_TDS_MAX_PACKET) {
            ftls_close(fd);
            s->result = -18;
            return 0;
        }
        uint8_t *packet = (uint8_t *)malloc((size_t)plen);
        if (!packet) {
            ftls_close(fd);
            s->result = -19;
            return 0;
        }
        memcpy(packet, hdr, sizeof(hdr));
        rc = recv_exact_deadline(&rawc, packet + sizeof(hdr), (size_t)plen - sizeof(hdr), deadline);
        if (rc == FTLS_OK) {
            rc = send_all_deadline(&rawc, packet, (size_t)plen, deadline);
        }
        free(packet);
        if (rc != FTLS_OK) {
            ftls_close(fd);
            s->result = -20;
            return 0;
        }
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        ftls_close(fd);
        s->result = -3;
        return 0;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_TICKET);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    if (s->mode == FTLS_TEST_ECHO_TLS12) {
        SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    }
    X509 *cert = parse_first_cert(s->cert_pem, s->cert_len);
    EVP_PKEY *key = parse_private_key(s->key_pem, s->key_len);
    if (!cert || !key || SSL_CTX_use_certificate(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey(ctx, key) != 1 || SSL_CTX_check_private_key(ctx) != 1) {
        X509_free(cert);
        EVP_PKEY_free(key);
        SSL_CTX_free(ctx);
        ftls_close(fd);
        s->result = -4;
        return 0;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    SSL_CTX_set_tlsext_servername_callback(ctx, test_sni_callback);
    if (s->alpn_len > 0) {
        SSL_CTX_set_alpn_select_cb(ctx, test_alpn_select, s);
    }
    SSL *ssl = SSL_new(ctx);
    SSL_CTX_free(ctx);
    if (!ssl) {
        ftls_close(fd);
        s->result = -5;
        return 0;
    }
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    if (!rbio || !wbio) {
        BIO_free(rbio);
        BIO_free(wbio);
        SSL_free(ssl);
        ftls_close(fd);
        s->result = -6;
        return 0;
    }
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_mode(ssl, SSL_MODE_ENABLE_PARTIAL_WRITE);
    SSL_set_accept_state(ssl);

    ftls_conn c;
    memset(&c, 0, sizeof(c));
    c.magic = FTLS_MAGIC;
    c.fd = fd;
    c.fd_open = 1;
    c.io_timeout_ms = FTLS_TEST_SERVER_TIMEOUT_MS;
    c.tds_framing = (s->mode == FTLS_TEST_TDS_UPGRADE) ? 1 : 0;
    c.tds_packet_id = 1u;
    c.ssl = ssl;
    c.rbio = rbio;
    c.wbio = wbio;

    uint8_t err[512];
    int rc = tls_handshake(&c, deadline_after(FTLS_TEST_SERVER_TIMEOUT_MS), err, sizeof(err));
    if (rc != 0) {
        close_impl(&c);
        s->result = -7;
        return 0;
    }
    c.tds_framing = 0;
    if (s->mode == FTLS_TEST_STALL_READ) {
        (void)wait_for_hangup(c.fd, FTLS_TEST_SERVER_TIMEOUT_MS);
        close_impl(&c);
        s->result = 0;
        return 0;
    }
    if (s->mode == FTLS_TEST_CLOSE_AFTER_HANDSHAKE) {
        close_impl(&c);
        s->result = 0;
        return 0;
    }
    if (s->mode == FTLS_TEST_ABORT_AFTER_HANDSHAKE) {
        conn_release(&c);
        s->result = 0;
        return 0;
    }
    if (s->mode == FTLS_TEST_HTTP_TLS) {
        int http_result = http_serve_tls(&c);
        close_impl(&c);
        s->result = http_result;
        return 0;
    }

    int result = 0;
    for (;;) {
        uint8_t buf[FTLS_IO_CHUNK];
        int64_t n = read_some_impl(&c, buf, sizeof(buf), c.io_timeout_ms, err, sizeof(err));
        if (n > 0) {
            int64_t wrote = write_all_impl(&c, buf, (size_t)n, err, sizeof(err));
            if (wrote != 0) {
                result = -8;
                break;
            }
            continue;
        }
        if (n < 0) {
            result = -9;
        }
        break;
    }
    close_impl(&c);
    s->result = result;
    return 0;
}

uint64_t fang_tls_test_server_start(
    const uint8_t *cert_pem,
    size_t cert_len,
    const uint8_t *key_pem,
    size_t key_len,
    const uint8_t *alpn,
    size_t alpn_len,
    uint8_t mode,
    uint8_t *port_out,
    size_t port_out_len,
    uint8_t *err,
    size_t err_cap) {
    clear_err(err, err_cap);
    int needs_cert = mode != FTLS_TEST_HTTP_PLAIN;
    if ((needs_cert && (!cert_pem || cert_len == 0 || !key_pem || key_len == 0)) ||
        !port_out || port_out_len < 2 ||
        alpn_len > sizeof(((ftls_test_server *)0)->alpn) || (alpn_len > 0 && !alpn) ||
        mode > FTLS_TEST_HTTP_PLAIN) {
        set_err(err, err_cap, "invalid test server arguments");
        return 0;
    }
    ftls_socket lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd == FTLS_BAD_SOCKET) {
        set_err(err, err_cap, "test server socket() failed");
        return 0;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
#ifdef __APPLE__
    addr.sin_len = sizeof(addr);
#endif
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 1) != 0) {
        set_err(err, err_cap, "test server bind/listen failed");
        ftls_close(lfd);
        return 0;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        set_err(err, err_cap, "test server getsockname failed");
        ftls_close(lfd);
        return 0;
    }
    uint16_t port = ntohs(addr.sin_port);
    port_out[0] = (uint8_t)(port & 0xffu);
    port_out[1] = (uint8_t)((port >> 8) & 0xffu);
    if (set_nonblocking(lfd) != 0) {
        set_err(err, err_cap, "test server nonblocking failed");
        ftls_close(lfd);
        return 0;
    }

    ftls_test_server *s = (ftls_test_server *)calloc(1, sizeof(*s));
    if (!s) {
        set_err(err, err_cap, "out of memory");
        ftls_close(lfd);
        return 0;
    }
    s->listen_fd = lfd;
    s->mode = mode;
    if (cert_len > 0) {
        s->cert_pem = (uint8_t *)malloc(cert_len);
        if (!s->cert_pem) {
            free(s);
            ftls_close(lfd);
            set_err(err, err_cap, "out of memory");
            return 0;
        }
        memcpy(s->cert_pem, cert_pem, cert_len);
        s->cert_len = cert_len;
    }
    if (key_len > 0) {
        s->key_pem = (uint8_t *)malloc(key_len);
        if (!s->key_pem) {
            free(s->cert_pem);
            free(s);
            ftls_close(lfd);
            set_err(err, err_cap, "out of memory");
            return 0;
        }
        memcpy(s->key_pem, key_pem, key_len);
        s->key_len = key_len;
    }
    if (alpn_len > 0) {
        memcpy(s->alpn, alpn, alpn_len);
    }
    s->alpn_len = alpn_len;
#ifdef _WIN32
    s->thread = (HANDLE)_beginthreadex(NULL, 0, test_server_thread, s, 0, NULL);
    if (!s->thread) {
#else
    if (pthread_create(&s->thread, NULL, test_server_thread, s) != 0) {
#endif
        free(s->cert_pem);
        free(s->key_pem);
        free(s);
        ftls_close(lfd);
        set_err(err, err_cap, "test server thread creation failed");
        return 0;
    }
    return (uint64_t)(uintptr_t)s;
}

int64_t fang_tls_test_server_wait(uint64_t handle) {
    if (handle == 0) {
        return -1;
    }
    ftls_test_server *s = (ftls_test_server *)(uintptr_t)handle;
#ifdef _WIN32
    WaitForSingleObject(s->thread, INFINITE);
    CloseHandle(s->thread);
#else
    (void)pthread_join(s->thread, NULL);
#endif
    int result = s->result;
    free(s->cert_pem);
    free(s->key_pem);
    free(s);
    return (int64_t)result;
}
