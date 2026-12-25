/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _POSIX_C_SOURCE 200809L
#include "d2k_httpdeliver.h"
#include "d2k_httprange.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define LEN 41111u
static volatile int fail_tag, delay_first;
static volatile int range_queries, plain_queries;
static volatile int hold_plain_ms, plain_started;
static volatile int hold_range, range_started;
static volatile unsigned off_delay_at, off_tag_at, off_hold_at;
static volatile int off_delay_ms, off_delay_hits, off_tag_hits;
static volatile int off_hold_hit, off_hold_release, off_tag_sent;
static volatile int accept_inject_err, accept_inject_hits;
static int origin_fd;
static uint16_t origin_port;

static uint8_t at_byte(uint64_t n) { return (uint8_t)((n >> 8) + n * 31); }

static int write_all(int fd, const void *data, size_t n) {
    const char *p = data;
    while (n) {
        ssize_t w = send(fd, p, n, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += (size_t)w; n -= (size_t)w;
    }
    return 0;
}

static int header_end(const char *b, size_t n) {
    for (size_t i = 3; i < n; i++)
        if (!memcmp(b + i - 3, "\r\n\r\n", 4)) return (int)(i + 1);
    return 0;
}

static void origin_conn(int c) {
    char req[4096];
    size_t used = 0;
    int he = 0;
    while (!he && used < sizeof req - 1) {
        struct pollfd p = {c, POLLIN, 0};
        if (poll(&p, 1, 5000) <= 0) break;
        ssize_t n = recv(c, req + used, sizeof req - 1 - used, 0);
        if (n <= 0) break;
        used += (size_t)n; req[used] = 0;
        he = header_end(req, used);
    }
    if (!he) { close(c); return; }
    const char *rg = strstr(req, "\r\nRange: bytes=");
    const char *cl = strstr(req, "\r\nContent-Length: ");
    if (cl) { close(c); return; } /* the client body must never be forwarded here */
    if (rg) {
        unsigned long long a = 0, b = 0;
        assert(sscanf(rg, "\r\nRange: bytes=%llu-%llu", &a, &b) == 2);
        __atomic_add_fetch(&range_queries, 1, __ATOMIC_SEQ_CST);
        if (__atomic_exchange_n(&delay_first, 0, __ATOMIC_SEQ_CST)) {
            struct timespec ts = {0, 200000000L};
            nanosleep(&ts, NULL);
        }
        unsigned off_delay = __atomic_load_n(&off_delay_at, __ATOMIC_SEQ_CST);
        if (off_delay && a == off_delay) {
            __atomic_add_fetch(&off_delay_hits, 1, __ATOMIC_SEQ_CST);
            int dm = __atomic_load_n(&off_delay_ms, __ATOMIC_SEQ_CST);
            if (dm > 0) {
                struct timespec ts = {dm / 1000, (long)(dm % 1000) * 1000000L};
                nanosleep(&ts, NULL);
            }
        }
        unsigned off_tag = __atomic_load_n(&off_tag_at, __ATOMIC_SEQ_CST);
        int tag_off = off_tag && a == off_tag;
        if (tag_off) __atomic_add_fetch(&off_tag_hits, 1, __ATOMIC_SEQ_CST);
        unsigned off_hold = __atomic_load_n(&off_hold_at, __ATOMIC_SEQ_CST);
        if (off_hold && a == off_hold) {
            __atomic_store_n(&off_hold_hit, 1, __ATOMIC_SEQ_CST);
            while (!__atomic_load_n(&off_hold_release, __ATOMIC_SEQ_CST)) {
                struct timespec hs = {0, 5000000L};
                nanosleep(&hs, NULL);
            }
        }
        if (__atomic_load_n(&hold_range, __ATOMIC_SEQ_CST)) {
            __atomic_store_n(&range_started, 1, __ATOMIC_SEQ_CST);
            while (__atomic_load_n(&hold_range, __ATOMIC_SEQ_CST)) {
                struct timespec ts = {0, 5000000L};
                nanosleep(&ts, NULL);
            }
        }
        size_t bytes = (size_t)(b - a + 1);
        char head[320];
        int n = snprintf(head, sizeof head,
            "HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n"
            "Content-Range: bytes %llu-%llu/%u\r\nETag: \"part%d\"\r\n"
            "Connection: close\r\n\r\n",
            bytes, a, b, LEN,
            (__atomic_load_n(&fail_tag, __ATOMIC_SEQ_CST) || tag_off) ? 2 : 1);
        char buf[D2K_RANGE_SPAN];
        for (size_t i = 0; i < bytes; i++) buf[i] = (char)at_byte(a + i);
        (void)write_all(c, head, (size_t)n);
        (void)write_all(c, buf, bytes);
        if (tag_off) __atomic_add_fetch(&off_tag_sent, 1, __ATOMIC_SEQ_CST);
        close(c);
        return;
    }
    __atomic_add_fetch(&plain_queries, 1, __ATOMIC_SEQ_CST);
    int hold = __atomic_load_n(&hold_plain_ms, __ATOMIC_SEQ_CST);
    if (hold > 0) {
        __atomic_store_n(&plain_started, 1, __ATOMIC_SEQ_CST);
        while (hold > 0 && __atomic_load_n(&hold_plain_ms, __ATOMIC_SEQ_CST) > 0) {
            struct timespec ts = {0, 20000000L};
            nanosleep(&ts, NULL);
            hold -= 20;
        }
    }
    char head[256];
    int n = snprintf(head, sizeof head,
        "HTTP/1.1 200 OK\r\nContent-Length: %u\r\nETag: \"part1\"\r\n"
        "Connection: close\r\n\r\n", LEN);
    (void)write_all(c, head, (size_t)n);
    char buf[4096];
    for (unsigned off = 0; off < LEN;) {
        size_t sz = LEN - off > sizeof buf ? sizeof buf : (size_t)(LEN - off);
        for (size_t i = 0; i < sz; i++) buf[i] = (char)at_byte(off + i);
        (void)write_all(c, buf, sz);
        off += (unsigned)sz;
    }
    close(c);
}

static void *origin_worker(void *arg) {
    int fd = (int)(intptr_t)arg;
    origin_conn(fd);
    return NULL;
}

static void *origin_listener(void *arg) {
    (void)arg;
    for (;;) {
        int c = accept(origin_fd, NULL, NULL);
        if (c < 0) { if (errno == EINTR) continue; break; }
        pthread_t th;
        if (pthread_create(&th, NULL, origin_worker, (void *)(intptr_t)c) == 0)
            pthread_detach(th);
        else
            close(c);
    }
    return NULL;
}

typedef struct {
    uint16_t port;
    uint8_t family;
    uint8_t ip[4];
} origin_ctx;

static int origin_of(int fd, d2k_httpdeliver_origin *out, void *ctx) {
    (void)fd;
    origin_ctx *o = ctx;
    memset(out, 0, sizeof *out);
    out->family = o->family;
    memcpy(out->ip, o->ip, 4);
    out->port = o->port;
    return 1;
}

static int64_t mono_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void mk_binding(d2k_hs_delivery *b, int64_t now) {
    memset(b, 0, sizeof *b);
    b->family = 4;
    b->client[0] = 127; b->client[3] = 1;
    b->server[0] = 127; b->server[3] = 1;
    b->client_port = 50001;
    snprintf(b->host, sizeof b->host, "media.example");
    snprintf(b->path, sizeof b->path, "/test.bin");
    b->object.length = LEN;
    b->object.span = D2K_RANGE_SPAN;
    snprintf(b->object.etag, sizeof b->object.etag, "\"part1\"");
    b->boundary = 16384; b->verified = 16384;
    b->experience = 42;
    b->expires_ms = now + 300000;
}

typedef struct {
    char log[8192];
    size_t len;
    int hook[2];
    int rule;       /* compatibility alias: whether one rule is installed */
    int rule_count;
    int fail_probe, fail_add, fail_del;
    int add_calls, del_calls;
    uint16_t poke_port; /* optional receiver request triggered during -A */
    int poked;
    size_t poke_got;
} rule_mock;

static int get_response(uint16_t port, const char *req, size_t reqlen,
                        char *resp, size_t cap, size_t *got);

static void rlog(rule_mock *m, const char *s) {
    int n = snprintf(m->log + m->len, sizeof m->log - m->len, "%s\n", s);
    if (n > 0 && (size_t)n < sizeof m->log - m->len) m->len += (size_t)n;
}

static int mock_rule(char *const args[], void *ctx) {
    rule_mock *m = ctx;
    char line[512] = "";
    size_t used = 0;
    for (int i = 0; args[i]; i++) {
        int n = snprintf(line + used, sizeof line - used, "%s%s", i ? " " : "", args[i]);
        if (n <= 0 || (size_t)n >= sizeof line - used) break;
        used += (size_t)n;
    }
    rlog(m, line);
    const char *op = args[4] && args[5] && args[6] ? args[4] : "";
    int hook = args[5] && !strcmp(args[5], "PREROUTING") ? 0 :
               args[5] && !strcmp(args[5], "OUTPUT") ? 1 : -1;
    if (!strcmp(op, "-A") && m->poke_port && !m->poked) {
        m->poked = 1;
        const char *req = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
        char resp[LEN + 1024];
        size_t got = 0;
        if (!get_response(m->poke_port, req, strlen(req), resp, sizeof resp, &got))
            m->poke_got = got;
    }
    if (!strcmp(op, "-C") && hook >= 0) return m->hook[hook] ? 0 : 1;
    if (!strcmp(op, "-I") && hook >= 0) { m->hook[hook] = 1; return 0; }
    if (!strcmp(op, "-D") && hook >= 0) { m->hook[hook] = 0; return 0; }
    if (!strcmp(op, "-C")) {
        if (m->fail_probe) { int rc = m->fail_probe; m->fail_probe = 0; return rc; }
        return m->rule_count > 0 ? 0 : 1;
    }
    if (!strcmp(op, "-A")) {
        m->add_calls++;
        if (m->fail_add) { int rc = m->fail_add; m->fail_add = 0; return rc; }
        m->rule_count++;
        m->rule = m->rule_count > 0;
        return 0;
    }
    if (!strcmp(op, "-D")) {
        m->del_calls++;
        if (m->fail_del) { int rc = m->fail_del; m->fail_del = 0; return rc; }
        if (m->rule_count > 0) m->rule_count--;
        m->rule = m->rule_count > 0;
        return 0;
    }
    return 0;
}

static int port_accepts(uint16_t port);
static int wait_listener_stopped(d2k_httpdeliver *d, int ms);
static int mock_accept_fail(void *ctx) {
    (void)ctx;
    int e = __atomic_exchange_n(&accept_inject_err, 0, __ATOMIC_SEQ_CST);
    if (e) __atomic_add_fetch(&accept_inject_hits, 1, __ATOMIC_SEQ_CST);
    return e;
}

static void check_rule_recovery(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .mark = 0, .install_rules = 1, .origin = origin_of,
        .origin_ctx = &oc, .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_hs_delivery b;
    int64_t now = 1000;
    mk_binding(&b, now);
    d2k_httpdeliver *d;

    /* Error from -C is not "absent": do not blindly add on an unknown state. */
    memset(&m, 0, sizeof m);
    d = d2k_httpdeliver_new(&cfg);
    assert(d);
    m.fail_probe = 4;
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 0 && m.add_calls == 0);
    d2k_httpdeliver_sync(d, &b, 1, now + 1);
    assert(m.rule_count == 1);
    d2k_httpdeliver_free(d);

    /* One failed delete must be retried on later syncs, must keep the record
       and must keep the receiver listening while REDIRECT may still exist. */
    memset(&m, 0, sizeof m);
    d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 1 && d2k_httpdeliver_pending(d));
    assert(port_accepts(lp));
    m.fail_del = 4;
    d2k_httpdeliver_sync(d, NULL, 0, now + 2);
    assert(m.rule_count == 1 && d2k_httpdeliver_pending(d));
    assert(port_accepts(lp));
    for (int i = 0; i < 5; i++) d2k_httpdeliver_sync(d, NULL, 0, now + 3 + i);
    assert(m.rule_count == 0 && m.del_calls >= 2 && !d2k_httpdeliver_pending(d));
    assert(wait_listener_stopped(d, 2000));
    assert(!port_accepts(lp));
    d2k_httpdeliver_free(d);

    /* One failed add must be retried without creating a second rule. */
    memset(&m, 0, sizeof m);
    d = d2k_httpdeliver_new(&cfg);
    assert(d);
    m.fail_add = 4;
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 0 && m.add_calls == 1);
    for (int i = 0; i < 5; i++) d2k_httpdeliver_sync(d, &b, 1, now + 1 + i);
    assert(m.rule_count == 1 && m.add_calls == 2);
    d2k_httpdeliver_free(d);

    /* Error from -C during delete must not drop the record before removal. */
    memset(&m, 0, sizeof m);
    d = d2k_httpdeliver_new(&cfg);
    assert(d);
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 1);
    m.fail_probe = 4;
    d2k_httpdeliver_sync(d, NULL, 0, now + 2);
    assert(m.rule_count == 1);
    for (int i = 0; i < 5; i++) d2k_httpdeliver_sync(d, NULL, 0, now + 3 + i);
    assert(m.rule_count == 0);
    d2k_httpdeliver_free(d);

    printf("HTTP delivery rules: transient check/add/delete recovery PASS\n");
}

static int check_rules(void) {
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .mark = 0, .install_rules = 1, .origin = origin_of,
        .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t port = d2k_httpdeliver_port(d);
    int64_t now = 1000;
    d2k_hs_delivery b;
    mk_binding(&b, now);
    d2k_httpdeliver_sync(d, &b, 1, now);
    char want[400];
    snprintf(want, sizeof want,
        "iptables -w -t nat -A D2K_HD -p tcp -s 127.0.0.1 -d 127.0.0.1 "
        "--dport 80 -j REDIRECT --to-ports %u\n", (unsigned)port);
    assert(strstr(m.log, "iptables -w -t nat -I PREROUTING 1 -j D2K_HD\n"));
    assert(strstr(m.log, "iptables -w -t nat -I OUTPUT 1 -j D2K_HD\n"));
    assert(strstr(m.log, want));
    d2k_httpdeliver_sync(d, NULL, 0, now + 1);
    snprintf(want, sizeof want,
        "iptables -w -t nat -D D2K_HD -p tcp -s 127.0.0.1 -d 127.0.0.1 "
        "--dport 80 -j REDIRECT --to-ports %u\n", (unsigned)port);
    assert(strstr(m.log, want));
    d2k_httpdeliver_free(d);
    assert(strstr(m.log, "iptables -w -t nat -X D2K_HD\n"));
    printf("HTTP delivery rules: exact client/server redirect and cleanup PASS\n");
    return 0;
}

static int get_response(uint16_t port, const char *req, size_t reqlen,
                        char *resp, size_t cap, size_t *got) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
#ifdef SO_NOSIGPIPE
    int on = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u),
                            .sin_port = htons(port)};
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0 ||
        write_all(s, req, reqlen) != 0) { close(s); return -1; }
    size_t used = 0;
    for (;;) {
        struct pollfd p = {s, POLLIN, 0};
        int rc = poll(&p, 1, 12000);
        if (rc <= 0) break;
        ssize_t n = recv(s, resp + used, cap - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        if (used == cap) break;
    }
    close(s);
    *got = used;
    return 0;
}

static void check_body(const char *resp, size_t used, int expect_prefix) {
    int he = header_end(resp, used);
    assert(he > 0);
    const char *cl = strstr(resp, "\r\nContent-Length: ");
    assert(cl);
    unsigned long long v = 0;
    assert(sscanf(cl, "\r\nContent-Length: %llu", &v) == 1 && v == LEN);
    assert(strstr(resp, "\r\nETag: \"part1\"\r\n"));
    assert(used - (size_t)he == LEN);
    for (unsigned i = 0; i < LEN; i++)
        assert((unsigned char)resp[he + i] == at_byte(i));
    (void)expect_prefix;
}

static int get_response_paused(uint16_t port, const char *first, size_t firstlen,
                               const char *rest, size_t restlen, int delay_ms,
                               char *resp, size_t cap, size_t *got) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
#ifdef SO_NOSIGPIPE
    int on = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u),
                            .sin_port = htons(port)};
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0 ||
        write_all(s, first, firstlen) != 0) { close(s); return -1; }
    struct timespec ts = {delay_ms / 1000, (long)(delay_ms % 1000) * 1000000L};
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
    if (write_all(s, rest, restlen) != 0) { close(s); return -1; }
    size_t used = 0;
    for (;;) {
        struct pollfd p = {s, POLLIN, 0};
        int rc = poll(&p, 1, 12000);
        if (rc <= 0) break;
        ssize_t n = recv(s, resp + used, cap - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        if (used == cap) break;
    }
    close(s);
    *got = used;
    return 0;
}

static int get_response_shutwr(uint16_t port, const char *req, size_t reqlen,
                               char *resp, size_t cap, size_t *got) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
#ifdef SO_NOSIGPIPE
    int on = 1;
    (void)setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on);
#endif
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u),
                            .sin_port = htons(port)};
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0 ||
        write_all(s, req, reqlen) != 0 || shutdown(s, SHUT_WR) != 0) {
        close(s);
        return -1;
    }
    size_t used = 0;
    for (;;) {
        struct pollfd p = {s, POLLIN, 0};
        int rc = poll(&p, 1, 12000);
        if (rc <= 0) break;
        ssize_t n = recv(s, resp + used, cap - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        if (used == cap) break;
    }
    close(s);
    *got = used;
    return 0;
}

static void check_half_close(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .mark = 0, .install_rules = 0, .origin = origin_of,
        .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    d2k_hs_delivery b;
    int64_t t = mono_now();
    mk_binding(&b, t);
    b.expires_ms = t + 30000;
    d2k_httpdeliver_sync(d, &b, 1, t);
    char resp[LEN + 1024];
    size_t used = 0;
    assert(!get_response_shutwr(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    /* A client that actually closes right after sending the request must not
       be counted as delivered, and must not block the next connection. */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    assert(s >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
    assert(connect(s, (struct sockaddr *)&a, sizeof a) == 0);
    assert(write_all(s, plain, strlen(plain)) == 0);
    struct linger lg = {1, 0};
    assert(setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg) == 0);
    close(s);
    struct timespec pause = {0, 80000000L};
    nanosleep(&pause, NULL);
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    d2k_httpdeliver_sync(d, NULL, 0, mono_now());
    d2k_httpdeliver_free(d);
}

static void check_expiry_and_change(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .mark = 0, .install_rules = 0, .origin = origin_of,
        .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    d2k_hs_delivery b;
    int64_t t = mono_now();
    mk_binding(&b, t);
    b.expires_ms = t + 30000;
    d2k_httpdeliver_sync(d, &b, 1, t);

    int rq = range_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq + 4);

    /* The receiver snapshot is not re-synced yet, but the binding has expired. */
    b.expires_ms = t + 30;
    d2k_httpdeliver_sync(d, &b, 1, t);
    struct timespec wait = {0, 70000000L};
    nanosleep(&wait, NULL);
    rq = range_queries;
    int pq = plain_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq && plain_queries == pq + 1);

    /* A version change is reported, and the stale binding is not reused. */
    t = mono_now();
    mk_binding(&b, t);
    b.expires_ms = t + 30000;
    d2k_httpdeliver_sync(d, &b, 1, t);
    __atomic_store_n(&fail_tag, 1, __ATOMIC_SEQ_CST);
    rq = range_queries;
    pq = plain_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq + 1 && plain_queries == pq + 1);
    d2k_hs_delivery chg[D2K_HTTPDELIVER_MAX];
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 1);
    assert(chg[0].experience == b.experience);
    assert(!strcmp(chg[0].host, "media.example"));
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 0);
    rq = range_queries;
    pq = plain_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq && plain_queries == pq + 1);
    __atomic_store_n(&fail_tag, 0, __ATOMIC_SEQ_CST);
    d2k_httpdeliver_sync(d, NULL, 0, mono_now());
    d2k_httpdeliver_free(d);
}

static void check_stale_sync(int drain_late) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    int64_t t = mono_now();
    d2k_hs_delivery old, fresh, chg[D2K_HTTPDELIVER_MAX];
    mk_binding(&old, t);
    fresh = old;
    fresh.experience++;
    /* The origin already serves part1 when the first range arrives. */
    snprintf(old.object.etag, sizeof old.object.etag, "\"part0\"");
    d2k_httpdeliver_sync(d, &old, 1, t);
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 0);
    int rq = range_queries, pq = plain_queries;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq + 1 && plain_queries == pq + 1);

    d2k_httpdeliver_sync(d, &old, 1, t);
    if (drain_late) d2k_httpdeliver_sync(d, &fresh, 1, mono_now());
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 1);
    assert(chg[0].experience == old.experience);
    assert(!strcmp(chg[0].object.etag, old.object.etag));
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 0);
    if (!drain_late) {
        rq = range_queries;
        pq = plain_queries;
        used = 0;
        assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
        check_body(resp, used, 0);
        fprintf(stderr, "R8 stale sync: second request range=%d plain=%d\n",
                range_queries - rq, plain_queries - pq);
        assert(range_queries == rq && plain_queries == pq + 1);
        /* Even after draining, only the fresh entry in a mixed snapshot matches. */
        d2k_hs_delivery both[] = {old, fresh};
        d2k_httpdeliver_sync(d, both, 2, mono_now());
    }
    rq = range_queries;
    pq = plain_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == rq + 4 && plain_queries == pq);
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 0);
    d2k_httpdeliver_free(d);
}

static void check_changed_burst(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    int rq = range_queries, pq = plain_queries;
    const int N = 26;
    for (int i = 0; i < N; i++) {
        int64_t now = mono_now();
        d2k_hs_delivery b;
        mk_binding(&b, now);
        b.experience = 1000u + (uint64_t)i;
        snprintf(b.object.etag, sizeof b.object.etag, "\"part0\"");
        d2k_httpdeliver_sync(d, &b, 1, now);
        used = 0;
        assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
        check_body(resp, used, 0);
        assert(range_queries == rq + i + 1 && plain_queries == pq + i + 1);
    }
    int total = 0, seen[N];
    memset(seen, 0, sizeof seen);
    for (int k = 0; k < N; k++) {
        d2k_hs_delivery chg[D2K_HTTPDELIVER_MAX];
        size_t n = d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX);
        if (!n) break;
        for (size_t j = 0; j < n; j++) {
            assert(chg[j].experience >= 1000u && chg[j].experience < 1000u + (uint64_t)N);
            int idx = (int)(chg[j].experience - 1000u);
            assert(!seen[idx]);
            seen[idx] = 1;
            total++;
        }
    }
    assert(total == N);
    for (int i = 0; i < N; i++) assert(seen[i]);
    /* The oldest invalidated binding must not return from a stale snapshot
       after many later invalidations, even after draining changed. */
    int64_t now = mono_now();
    d2k_hs_delivery old;
    mk_binding(&old, now);
    old.experience = 1000u;
    snprintf(old.object.etag, sizeof old.object.etag, "\"part0\"");
    d2k_httpdeliver_sync(d, &old, 1, now);
    rq = range_queries;
    pq = plain_queries;
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    fprintf(stderr, "R8 burst: changed=%d stale_range=%d stale_plain=%d\n",
            total, range_queries - rq, plain_queries - pq);
    assert(range_queries == rq && plain_queries == pq + 1);
    d2k_httpdeliver_free(d);
}

static void check_sync_reconcile(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc, .install_rules = 1,
        .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    m.poke_port = lp;
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    snprintf(b.object.etag, sizeof b.object.etag, "\"part0\"");
    int rq = range_queries, pq = plain_queries;
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.poked && m.poke_got > LEN);
    assert(range_queries == rq + 1 && plain_queries == pq + 1);
    assert(m.rule_count == 0);
    assert(strstr(m.log, " -D D2K_HD "));
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    d2k_httpdeliver_sync(d, &b, 1, now);
    used = 0;
    /* In rule mode the receiver no longer listens once every binding is
       invalidated and the rule is removed: no REDIRECT and no idle port. */
    assert(wait_listener_stopped(d, 2000));
    assert(get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    assert(range_queries == rq + 1 && plain_queries == pq + 1);
    d2k_hs_delivery chg[D2K_HTTPDELIVER_MAX];
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 1);
    fprintf(stderr, "R8 reconcile: rule_removed=1 listener_stopped=1\n");
    d2k_httpdeliver_free(d);
}

static void check_pending_expiry(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    snprintf(b.object.etag, sizeof b.object.etag, "\"part0\"");
    b.expires_ms = now + 300000;
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    /*
       The pending notification must survive expiry pruning: pass a future
       now_ms to sync, so pruning sees the expired binding without waiting.
    */
    d2k_httpdeliver_sync(d, NULL, 0, b.expires_ms + 1000);
    d2k_hs_delivery chg[D2K_HTTPDELIVER_MAX];
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 1);
    assert(chg[0].experience == b.experience);
    assert(!strcmp(chg[0].object.etag, "\"part0\""));
    d2k_httpdeliver_sync(d, NULL, 0, b.expires_ms + 1000);
    assert(d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX) == 0);
    fprintf(stderr, "R8 pending expiry: delivered_late=1\n");
    d2k_httpdeliver_free(d);
}

static void check_free_active(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    int64_t free_now = mono_now();
    d2k_hs_delivery free_b;
    mk_binding(&free_b, free_now);
    d2k_httpdeliver_sync(d, &free_b, 1, free_now);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    assert(s >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
    assert(connect(s, (struct sockaddr *)&a, sizeof a) == 0);
    __atomic_store_n(&plain_started, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&hold_plain_ms, 2000, __ATOMIC_SEQ_CST);
    const char *other = "GET /other.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    assert(write_all(s, other, strlen(other)) == 0);
    for (int i = 0; i < 200 && !__atomic_load_n(&plain_started, __ATOMIC_SEQ_CST); i++) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    assert(__atomic_load_n(&plain_started, __ATOMIC_SEQ_CST) == 1);
    int64_t start = mono_now();
    d2k_httpdeliver_free(d);
    int64_t waited = mono_now() - start;
    __atomic_store_n(&hold_plain_ms, 0, __ATOMIC_SEQ_CST);
    close(s);
    fprintf(stderr, "R8 free active: wait_ms=%lld\n", (long long)waited);
    assert(waited < 1000);
}

typedef struct {
    uint16_t lp;
    const char *req;
    char *resp;
    size_t cap, used;
    int rc;
} async_get;

static void *async_get_thread(void *arg) {
    async_get *a = arg;
    a->rc = get_response(a->lp, a->req, strlen(a->req), a->resp, a->cap, &a->used);
    return NULL;
}

static void check_pick_replace_reserve(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.probe_port = origin_port, .probe_ms = 1500,
        .origin = origin_of, .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    int64_t now = mono_now();
    __atomic_store_n(&fail_tag, 1, __ATOMIC_SEQ_CST);
    /* Fill the 16-slot initial capacity with 15 invalidations, leaving one
       slot for A. */
    for (int i = 0; i < 15; i++) {
        d2k_hs_delivery b;
        mk_binding(&b, now);
        b.experience = (uint64_t)(2000 + i);
        d2k_httpdeliver_sync(d, &b, 1, now);
        used = 0;
        assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
        check_body(resp, used, 0);
    }
    d2k_hs_delivery a;
    mk_binding(&a, now);
    a.experience = 3000;
    d2k_httpdeliver_sync(d, &a, 1, now);
    __atomic_store_n(&range_started, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&hold_range, 1, __ATOMIC_SEQ_CST);
    async_get *ag = calloc(1, sizeof *ag);
    assert(ag);
    ag->resp = resp; ag->cap = sizeof resp; ag->lp = lp; ag->req = plain;
    pthread_t th;
    assert(pthread_create(&th, NULL, async_get_thread, ag) == 0);
    for (int i = 0; i < 400 && !__atomic_load_n(&range_started, __ATOMIC_SEQ_CST); i++) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    assert(__atomic_load_n(&range_started, __ATOMIC_SEQ_CST) == 1);
    /* Replace A with B while the worker still holds its copy of A. */
    d2k_hs_delivery b2;
    mk_binding(&b2, now);
    b2.experience = 3001;
    d2k_httpdeliver_sync(d, &b2, 1, now);
    __atomic_store_n(&hold_range, 0, __ATOMIC_SEQ_CST);
    pthread_join(th, NULL);
    assert(ag->rc == 0);
    check_body(ag->resp, ag->used, 0);
    free(ag);
    used = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &used));
    int found_a = 0, found_b = 0;
    for (;;) {
        d2k_hs_delivery chg[D2K_HTTPDELIVER_MAX];
        size_t n = d2k_httpdeliver_take_changed(d, chg, D2K_HTTPDELIVER_MAX);
        if (!n) break;
        for (size_t i = 0; i < n; i++) {
            if (chg[i].experience == 3000) found_a = 1;
            if (chg[i].experience == 3001) found_b = 1;
        }
    }
    assert(found_a && found_b);
    __atomic_store_n(&fail_tag, 0, __ATOMIC_SEQ_CST);
    fprintf(stderr, "R8 pick replace: lateA_reserved=1\n");
    d2k_httpdeliver_free(d);
}

static int port_accepts(uint16_t port) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return 0;
    struct sockaddr_in a = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(port)};
    int rc = connect(s, (struct sockaddr *)&a, sizeof a);
    close(s);
    return rc == 0;
}

static int wait_listener_stopped(d2k_httpdeliver *d, int ms) {
    for (int i = 0; i < ms; i += 5) {
        if (!d2k_httpdeliver_is_listening(d)) return 1;
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    return !d2k_httpdeliver_is_listening(d);
}

static void check_lazy_listener(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .install_rules = 1, .origin = origin_of,
        .origin_ctx = &oc, .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    /* No REDIRECT and no port 18080 listener before the first live binding. */
    assert(!port_accepts(lp));
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    m.poke_port = lp;
    d2k_httpdeliver_sync(d, &b, 1, now);
    /* The receiver was listening before the rule was installed, so the
       request triggered from the rule hook is served rather than refused. */
    assert(m.poked && m.poke_got > LEN && m.rule_count == 1);
    /* Expiring/removing the binding removes the rule and stops listening,
       without aborting the already accepted delivery. */
    __atomic_store_n(&fail_tag, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&range_started, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&hold_range, 1, __ATOMIC_SEQ_CST);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    async_get *ag = calloc(1, sizeof *ag);
    assert(ag);
    ag->resp = resp; ag->cap = sizeof resp; ag->lp = lp; ag->req = plain;
    pthread_t th;
    assert(pthread_create(&th, NULL, async_get_thread, ag) == 0);
    for (int i = 0; i < 400 && !__atomic_load_n(&range_started, __ATOMIC_SEQ_CST); i++) {
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    assert(__atomic_load_n(&range_started, __ATOMIC_SEQ_CST) == 1);
    d2k_httpdeliver_sync(d, NULL, 0, now + 1000);
    assert(m.rule_count == 0);
    assert(wait_listener_stopped(d, 2000));
    assert(!port_accepts(lp));
    __atomic_store_n(&hold_range, 0, __ATOMIC_SEQ_CST);
    pthread_join(th, NULL);
    assert(ag->rc == 0);
    check_body(ag->resp, ag->used, 0);
    free(ag);
    fprintf(stderr, "R91 lazy listener: ready_before_rule=1 idle_closed=1 active_kept=1\n");
    d2k_httpdeliver_free(d);
    range_queries = 0;
    plain_queries = 0;
}

typedef struct { d2k_httpdeliver *d; int64_t now; } sync_stop_arg;
static void *sync_stop_thread(void *arg) {
    sync_stop_arg *a = arg;
    d2k_httpdeliver_sync(a->d, NULL, 0, a->now);
    return NULL;
}

static void check_capacity_drain(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .install_rules = 1, .origin = origin_of,
        .origin_ctx = &oc, .rule_exec = mock_rule, .rule_ctx = &m,
        .accept_fail = mock_accept_fail};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 1);
    int block[16];
    const char *partial = "GET /test.bin HTTP/1.1\r\n";
    for (int i = 0; i < 16; i++) {
        block[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(block[i] >= 0);
        struct sockaddr_in a = {.sin_family = AF_INET,
            .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
        assert(connect(block[i], (struct sockaddr *)&a, sizeof a) == 0);
        assert(write_all(block[i], partial, strlen(partial)) == 0);
    }
    struct timespec hold = {0, 300000000L};
    nanosleep(&hold, NULL);
    /* A valid request that completed TCP before rule removal and waits in the
       accept backlog while all workers are busy. */
    const char *other = "GET /other.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    int q = socket(AF_INET, SOCK_STREAM, 0);
    assert(q >= 0);
    struct sockaddr_in qa = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
    assert(connect(q, (struct sockaddr *)&qa, sizeof qa) == 0);
    assert(write_all(q, other, strlen(other)) == 0);
    sync_stop_arg sa = {d, now + 1000};
    pthread_t st;
    assert(pthread_create(&st, NULL, sync_stop_thread, &sa) == 0);
    nanosleep(&hold, NULL);
    __atomic_store_n(&accept_inject_hits, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&accept_inject_err, EMFILE, __ATOMIC_SEQ_CST);
    close(block[0]);
    assert(pthread_join(st, NULL) == 0);
    assert(m.rule_count == 0 && !d2k_httpdeliver_pending(d));
    char resp[LEN + 1024];
    size_t used = 0;
    for (;;) {
        struct pollfd p = {q, POLLIN, 0};
        int rc = poll(&p, 1, 5000);
        if (rc <= 0) break;
        ssize_t n = recv(q, resp + used, sizeof resp - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        if (used == sizeof resp) break;
    }
    close(q);
    check_body(resp, used, 0);
    for (int i = 1; i < 16; i++) close(block[i]);
    assert(__atomic_load_n(&accept_inject_hits, __ATOMIC_SEQ_CST) == 1);
    assert(wait_listener_stopped(d, 2000));
    assert(!port_accepts(lp));
    fprintf(stderr, "R91 capacity drain: queued_served=1 accept_retry=1 listener_closed=1\n");
    d2k_httpdeliver_free(d);
    plain_queries = 0;
}

static void check_stop_no_backlog(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .install_rules = 1, .origin = origin_of,
        .origin_ctx = &oc, .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    d2k_httpdeliver_sync(d, &b, 1, now);
    assert(m.rule_count == 1);
    int block[16];
    const char *partial = "GET /test.bin HTTP/1.1\r\n";
    for (int i = 0; i < 16; i++) {
        block[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(block[i] >= 0);
        struct sockaddr_in a = {.sin_family = AF_INET,
            .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
        assert(connect(block[i], (struct sockaddr *)&a, sizeof a) == 0);
        assert(write_all(block[i], partial, strlen(partial)) == 0);
    }
    struct timespec hold = {0, 300000000L};
    nanosleep(&hold, NULL);
    /* All 16 workers stay busy and the backlog is empty: stopping the
       listener must not block sync waiting for a worker to finish. */
    int64_t t0 = mono_now();
    d2k_httpdeliver_sync(d, NULL, 0, now + 1000);
    int64_t elapsed = mono_now() - t0;
    assert(elapsed < 500);
    assert(m.rule_count == 0 && !d2k_httpdeliver_pending(d));
    assert(wait_listener_stopped(d, 2000));
    assert(!port_accepts(lp));
    for (int i = 0; i < 16; i++) close(block[i]);
    fprintf(stderr, "R91 stop no backlog: sync_ms=%lld closed=1\n", (long long)elapsed);
    plain_queries = 0;
    d2k_httpdeliver_free(d);
}

static void check_stop_last_slot(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    rule_mock m;
    memset(&m, 0, sizeof m);
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .install_rules = 1, .origin = origin_of,
        .origin_ctx = &oc, .rule_exec = mock_rule, .rule_ctx = &m};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    d2k_httpdeliver_sync(d, &b, 1, now);
    int block[16];
    const char *partial = "GET /test.bin HTTP/1.1\r\n";
    for (int i = 0; i < 16; i++) {
        block[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(block[i] >= 0);
        struct sockaddr_in a = {.sin_family = AF_INET,
            .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
        assert(connect(block[i], (struct sockaddr *)&a, sizeof a) == 0);
        assert(write_all(block[i], partial, strlen(partial)) == 0);
    }
    struct timespec hold = {0, 300000000L};
    nanosleep(&hold, NULL);
    const char *qreq = "GET /other.bin HTTP/1.1\r\n";
    int q = socket(AF_INET, SOCK_STREAM, 0);
    assert(q >= 0);
    struct sockaddr_in qa = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
    assert(connect(q, (struct sockaddr *)&qa, sizeof qa) == 0);
    assert(write_all(q, qreq, strlen(qreq)) == 0);
    d2k_httpdeliver_sync(d, NULL, 0, now + 1000);
    nanosleep(&hold, NULL);
    close(block[0]);
    /* The queued connection occupies the last worker slot; the backlog is now
       empty, so the listener must close while all 16 workers stay busy. */
    assert(wait_listener_stopped(d, 1000));
    assert(m.rule_count == 0 && !d2k_httpdeliver_pending(d));
    assert(!port_accepts(lp));
    /* Prove the queued connection was accepted before the listener closed:
       finish its header and receive the relayed origin response. */
    assert(write_all(q, "Host: media.example\r\n\r\n", 23) == 0);
    char resp[LEN + 1024];
    size_t used = 0;
    for (;;) {
        struct pollfd p = {q, POLLIN, 0};
        int rc = poll(&p, 1, 5000);
        if (rc <= 0) break;
        ssize_t n = recv(q, resp + used, sizeof resp - used, 0);
        if (n <= 0) break;
        used += (size_t)n;
        if (used == sizeof resp) break;
    }
    check_body(resp, used, 0);
    for (int i = 1; i < 16; i++) close(block[i]);
    close(q);
    fprintf(stderr, "R91 stop last slot: empty_backlog_closed=1 queued_served=1\n");
    plain_queries = 0;
    d2k_httpdeliver_free(d);
}

static void check_changed_on_client_stop(void) {
    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .install_rules = 0, .origin = origin_of,
        .origin_ctx = &oc};
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t lp = d2k_httpdeliver_port(d);
    assert(lp);
    int64_t now = mono_now();
    d2k_hs_delivery b;
    mk_binding(&b, now);
    b.object.length = LEN;
    b.object.span = D2K_RANGE_SPAN;
    snprintf(b.object.etag, sizeof b.object.etag, "\"part1\"");
    d2k_httpdeliver_sync(d, &b, 1, now);
    __atomic_store_n(&delay_first, 1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_hold_at, (unsigned)D2K_RANGE_SPAN, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_hold_hit, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_hold_release, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_tag_at, (unsigned)2 * D2K_RANGE_SPAN, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_tag_hits, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_tag_sent, 0, __ATOMIC_SEQ_CST);
    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    int s = socket(AF_INET, SOCK_STREAM, 0);
    assert(s >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(lp)};
    assert(connect(s, (struct sockaddr *)&a, sizeof a) == 0);
    assert(write_all(s, plain, strlen(plain)) == 0);
    char buf[LEN + 2048];
    size_t used = 0;
    int he = 0;
    for (int i = 0; i < 400; i++) {
        struct pollfd p = {s, POLLIN, 0};
        if (poll(&p, 1, 100) > 0) {
            ssize_t n = recv(s, buf + used, sizeof buf - used, 0);
            if (n <= 0) break;
            used += (size_t)n;
            he = header_end(buf, used);
            if (he > 0 && used >= (size_t)he + D2K_RANGE_SPAN) break;
        }
    }
    assert(he > 0 && used >= (size_t)he + D2K_RANGE_SPAN);
    /* The slow earlier part is held at the origin until the changed parallel
       part has completed and the client aborted: the result must be STOP
       while changed is still recorded. */
    for (int i = 0; i < 600; i++) {
        if (__atomic_load_n(&off_tag_sent, __ATOMIC_SEQ_CST) >= 1 &&
            __atomic_load_n(&off_hold_hit, __ATOMIC_SEQ_CST) >= 1) break;
        struct timespec ts = {0, 5000000L};
        nanosleep(&ts, NULL);
    }
    assert(__atomic_load_n(&off_tag_sent, __ATOMIC_SEQ_CST) >= 1);
    assert(__atomic_load_n(&off_hold_hit, __ATOMIC_SEQ_CST) >= 1);
    struct timespec settle = {0, 50000000L};
    nanosleep(&settle, NULL);
    struct linger lg = {1, 0};
    assert(setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof lg) == 0);
    close(s);
    __atomic_store_n(&off_hold_release, 1, __ATOMIC_SEQ_CST);
    int found = 0;
    int64_t until = mono_now() + 3000;
    while (mono_now() < until && !found) {
        d2k_hs_delivery ev[D2K_HTTPDELIVER_MAX];
        size_t n = d2k_httpdeliver_take_changed(d, ev, D2K_HTTPDELIVER_MAX);
        for (size_t i = 0; i < n; i++)
            if (ev[i].experience == b.experience) found = 1;
        if (!found) {
            struct timespec ts = {0, 10000000L};
            nanosleep(&ts, NULL);
        }
    }
    assert(found);
    assert(__atomic_load_n(&off_hold_hit, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&off_tag_sent, __ATOMIC_SEQ_CST) == 1);
    assert(__atomic_load_n(&off_tag_hits, __ATOMIC_SEQ_CST) == 1);
    /* The old binding must be gone: a later matching request is direct. */
    int rq = range_queries, pq = plain_queries;
    char resp[LEN + 1024];
    size_t ru = 0;
    assert(!get_response(lp, plain, strlen(plain), resp, sizeof resp, &ru));
    check_body(resp, ru, 0);
    assert(range_queries == rq && plain_queries == pq + 1);
    fprintf(stderr, "R91 changed on client stop: take_changed=1 stale_range=0\n");
    __atomic_store_n(&fail_tag, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&delay_first, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_hold_at, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_hold_release, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_tag_at, 0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&off_tag_sent, 0, __ATOMIC_SEQ_CST);
    range_queries = 0;
    plain_queries = 0;
    d2k_httpdeliver_free(d);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    origin_fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(origin_fd >= 0);
    int on = 1;
    assert(!setsockopt(origin_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on));
    struct sockaddr_in oa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7f000001u)};
    socklen_t ol = sizeof oa;
    assert(!bind(origin_fd, (struct sockaddr *)&oa, sizeof oa) &&
           !listen(origin_fd, 16) && !getsockname(origin_fd, (struct sockaddr *)&oa, &ol));
    origin_port = ntohs(oa.sin_port);
    pthread_t oth;
    assert(!pthread_create(&oth, NULL, origin_listener, NULL));
    check_rules();
    check_rule_recovery();
    check_lazy_listener();
    check_capacity_drain();
    check_stop_no_backlog();
    check_stop_last_slot();
    check_changed_on_client_stop();

    origin_ctx oc = {.family = 4, .ip = {127, 0, 0, 1}, .port = origin_port};
    d2k_httpdeliver_cfg cfg = {.listen_port = 0, .probe_port = origin_port,
        .probe_ms = 1500, .mark = 0, .install_rules = 0, .origin = origin_of};
    cfg.origin_ctx = &oc;
    d2k_httpdeliver *d = d2k_httpdeliver_new(&cfg);
    assert(d);
    uint16_t listen_port = d2k_httpdeliver_port(d);
    assert(listen_port);

    d2k_hs_delivery b;
    int64_t now = mono_now();
    mk_binding(&b, now);
    d2k_httpdeliver_sync(d, &b, 1, now);

    const char *plain = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    char resp[LEN + 1024];
    size_t used = 0;
    assert(!get_response(listen_port, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 1);
    assert(range_queries == 4 && plain_queries == 0);

    /* Unknown path: receiver relays the request to the origin unchanged. */
    const char *other = "GET /other.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    used = 0;
    assert(!get_response(listen_port, other, strlen(other), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == 4 && plain_queries == 1);

    /* Same unknown path with a 2.3 s pause before the final header line. */
    used = 0;
    const char *other_first = "GET /other.bin HTTP/1.1\r\n";
    const char *other_rest = "Host: media.example\r\n\r\n";
    assert(!get_response_paused(listen_port, other_first, strlen(other_first),
                                other_rest, strlen(other_rest), 2300,
                                resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == 4 && plain_queries == 2);

    /* Version changed before first byte: direct fallback with same request. */
    __atomic_store_n(&fail_tag, 1, __ATOMIC_SEQ_CST);
    used = 0;
    assert(!get_response(listen_port, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == 5 && plain_queries == 3);
    __atomic_store_n(&fail_tag, 0, __ATOMIC_SEQ_CST);

    /* Cookie is not forwarded to Range and stays on the direct path. */
    const char *cookie = "GET /test.bin HTTP/1.1\r\nHost: media.example\r\nCookie: a=b\r\n\r\n";
    used = 0;
    assert(!get_response(listen_port, cookie, strlen(cookie), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == 5 && plain_queries == 4);

    /* Expired/removed binding removes the redirect scope. */
    d2k_httpdeliver_sync(d, NULL, 0, now + 10);
    used = 0;
    assert(!get_response(listen_port, plain, strlen(plain), resp, sizeof resp, &used));
    check_body(resp, used, 0);
    assert(range_queries == 5 && plain_queries == 5);

    /* More than HD_WORKERS open requests must queue rather than drop a valid
       other-path request before it is matched. */
    int block[16];
    const char *partial = "GET /test.bin HTTP/1.1\r\n";
    for (int i = 0; i < 16; i++) {
        block[i] = socket(AF_INET, SOCK_STREAM, 0);
        assert(block[i] >= 0);
        struct sockaddr_in a = {.sin_family = AF_INET,
            .sin_addr.s_addr = htonl(0x7f000001u), .sin_port = htons(listen_port)};
        assert(connect(block[i], (struct sockaddr *)&a, sizeof a) == 0);
        assert(write_all(block[i], partial, strlen(partial)) == 0);
    }
    struct timespec hold = {0, 300000000L};
    nanosleep(&hold, NULL);
    used = 0;
    assert(!get_response(listen_port, other, strlen(other), resp, sizeof resp, &used));
    for (int i = 0; i < 16; i++) close(block[i]);
    check_body(resp, used, 0);
    assert(range_queries == 5 && plain_queries == 6);

    d2k_httpdeliver_free(d);
    check_half_close();
    check_expiry_and_change();
    check_stale_sync(0);
    check_stale_sync(1);
    check_changed_burst();
    check_sync_reconcile();
    check_pending_expiry();
    check_free_active();
    check_pick_replace_reserve();
    close(origin_fd);
    pthread_cancel(oth);
    printf("HTTP delivery receiver: exact binding, direct fallback and expiry PASS\n");
    return 0;
}
