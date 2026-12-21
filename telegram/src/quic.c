/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_quic.h"

#include <openssl/opensslv.h>
#include <openssl/opensslconf.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L || defined(OPENSSL_NO_QUIC)
#ifdef D2K_REQUIRE_QUIC
#error "The router build requires OpenSSL 3.5+ with QUIC enabled"
#endif
int tg_quic_connect(const char *ipv4, uint16_t port, const char *server_name,
                    const char *ca_bundle) {
    (void)ipv4;
    (void)port;
    (void)server_name;
    (void)ca_bundle;
    return -1;
}
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/quic.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Wire contract from z2k mtproxy-client/internal/relayquic/stream.go,
 * revision 81d65f72. TLS 1.3 negotiates this ALPN on the outer connection. */
static const unsigned char alpn[] = "\x12" "z2k-relay-stream/1";
enum { handshake_ms = 5000, chunk = 16384 };

struct bridge {
    SSL *conn, *stream;
    int udp, local;
    unsigned char tx[chunk], rx[chunk];
};

static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Drive OpenSSL timers as well as socket readiness (loss recovery, keepalive). */
static int wait_io(struct bridge *b, short local_events, int limit) {
    struct timeval tv;
    int infinite;
    if (!SSL_get_event_timeout(b->conn, &tv, &infinite)) return 0;
    if (!infinite && tv.tv_sec < INT_MAX / 1000 - 1) {
        int due = (int)tv.tv_sec * 1000 + (int)(tv.tv_usec + 999) / 1000;
        if (limit < 0 || due < limit) limit = due;
    }
    struct pollfd fds[] = {
        {b->udp, SSL_net_read_desired(b->conn) ? POLLIN : 0, 0},
        {b->local, local_events, 0}
    };
    if (SSL_net_write_desired(b->conn)) fds[0].events |= POLLOUT;
    int rc = poll(fds, 2, limit);
    if (rc < 0) return errno == EINTR;
    if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLNVAL)) return 0;
    if (fds[1].revents & POLLHUP) return 0;
    return SSL_handle_events(b->conn) == 1;
}

static int ssl_retry(SSL *s, int rc) {
    int e = SSL_get_error(s, rc);
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE;
}

static int socket_retry(void) {
    return errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK;
}

static void destroy(struct bridge *b) {
    SSL_free(b->stream);
    SSL_free(b->conn);
    if (b->udp >= 0) close(b->udp);
    if (b->local >= 0) close(b->local);
    free(b);
}

static void *pump(void *arg) {
    struct bridge *b = arg;
    size_t tx_len = 0, tx_off = 0, rx_len = 0, rx_off = 0;
    for (;;) {
        int progress = 0;
        if (tx_off == tx_len) {
            ssize_t n = recv(b->local, b->tx, sizeof(b->tx), 0);
            if (n == 0 || (n < 0 && !socket_retry())) break;
            if (n > 0) { tx_off = 0; tx_len = (size_t)n; }
        }
        if (tx_off < tx_len) {
            size_t n;
            ERR_clear_error();
            int rc = SSL_write_ex(b->stream, b->tx + tx_off, tx_len - tx_off, &n);
            if (rc == 1) { tx_off += n; progress = 1; }
            else if (!ssl_retry(b->stream, rc)) break;
        }
        if (rx_off == rx_len) {
            size_t n;
            ERR_clear_error();
            int rc = SSL_read_ex(b->stream, b->rx, sizeof(b->rx), &n);
            if (rc == 1) { rx_off = 0; rx_len = n; }
            else if (!ssl_retry(b->stream, rc)) break;
        }
        if (rx_off < rx_len) {
            ssize_t n = send(b->local, b->rx + rx_off, rx_len - rx_off, MSG_NOSIGNAL);
            if (n > 0) { rx_off += (size_t)n; progress = 1; }
            else if (n == 0 || !socket_retry()) break;
        }
        short events = tx_off == tx_len ? POLLIN : 0;
        if (rx_off < rx_len) events |= POLLOUT;
        if (!progress && !wait_io(b, events, -1)) break;
    }
    (void)SSL_shutdown_ex(b->conn, SSL_SHUTDOWN_FLAG_RAPID | SSL_SHUTDOWN_FLAG_NO_STREAM_FLUSH, NULL, 0);
    destroy(b);
    return NULL;
}

static int handshake(struct bridge *b) {
    int64_t end = now_ms() + handshake_ms;
    for (;;) {
        ERR_clear_error();
        int rc = SSL_connect(b->conn);
        if (rc == 1) break;
        if (!ssl_retry(b->conn, rc))
            return SSL_get_verify_result(b->conn) == X509_V_OK ? -1 : -2;
        int remaining = (int)(end - now_ms());
        if (remaining <= 0 || !wait_io(b, 0, remaining)) return -1;
    }
    const unsigned char *selected;
    unsigned int len;
    SSL_get0_alpn_selected(b->conn, &selected, &len);
    if (SSL_get_verify_result(b->conn) != X509_V_OK) return -2;
    return len == alpn[0] && memcmp(selected, alpn + 1, len) == 0 ? 0 : -1;
}

int tg_quic_connect(const char *ipv4, uint16_t port, const char *server_name,
                    const char *ca_bundle) {
    struct sockaddr_in dest = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (!ipv4 || !port || !server_name || !*server_name ||
        inet_pton(AF_INET, ipv4, &dest.sin_addr) != 1) return -1;
    if (!ca_bundle || !*ca_bundle) return -2;

    struct bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    b->local = b->udp = -1;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    BIO_ADDR *peer = BIO_ADDR_new();
    int result = -1, app = -1;
    if (!ctx || !peer) goto fail;
    if (!SSL_CTX_load_verify_locations(ctx, ca_bundle, NULL)) { result = -2; goto fail; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    b->conn = SSL_new(ctx);
    b->udp = socket(AF_INET, SOCK_DGRAM, 0);
    if (!b->conn || b->udp < 0 || !nonblocking(b->udp) ||
        connect(b->udp, (struct sockaddr *)&dest, sizeof(dest)) < 0 ||
        !BIO_ADDR_rawmake(peer, AF_INET, &dest.sin_addr, sizeof(dest.sin_addr), dest.sin_port))
        goto fail;
    BIO *bio = BIO_new_dgram(b->udp, BIO_NOCLOSE);
    if (!bio) goto fail;
    SSL_set_bio(b->conn, bio, bio);
    struct in_addr ip;
    if (inet_pton(AF_INET, server_name, &ip) == 1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(b->conn), server_name)) goto fail;
    } else if (!X509_VERIFY_PARAM_set1_host(SSL_get0_param(b->conn), server_name, 0) ||
               !SSL_set_tlsext_host_name(b->conn, server_name)) goto fail;
    if (!SSL_set1_initial_peer_addr(b->conn, peer) ||
        !SSL_set_blocking_mode(b->conn, 0) ||
        SSL_set_alpn_protos(b->conn, alpn, sizeof(alpn) - 1) != 0 ||
        !SSL_set_default_stream_mode(b->conn, SSL_DEFAULT_STREAM_MODE_NONE) ||
        !SSL_set_incoming_stream_policy(b->conn, SSL_INCOMING_STREAM_POLICY_REJECT, 0) ||
        !SSL_set_feature_request_uint(b->conn, SSL_VALUE_QUIC_IDLE_TIMEOUT, 60000)) goto fail;
    result = handshake(b);
    if (result < 0) goto fail;
    result = -1;
    b->stream = SSL_new_stream(b->conn, 0);
    int pair[2];
    if (!b->stream || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) goto fail;
    b->local = pair[0];
    app = pair[1];
    struct timeval tv = {.tv_sec = handshake_ms / 1000};
    if (!nonblocking(b->local) ||
        setsockopt(app, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(app, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) goto fail;
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) != 0) goto fail;
    int started = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0 &&
                  pthread_create(&thread, &attr, pump, b) == 0;
    pthread_attr_destroy(&attr);
    if (!started) goto fail;
    BIO_ADDR_free(peer);
    SSL_CTX_free(ctx);
    return app;
fail:
    if (app >= 0) close(app);
    destroy(b);
    BIO_ADDR_free(peer);
    SSL_CTX_free(ctx);
    return result;
}
#endif
