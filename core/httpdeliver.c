/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
#ifdef __linux__
#include <linux/netfilter_ipv4.h>
#endif

#include "d2k_httpdeliver.h"

#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#ifndef IP6T_SO_ORIGINAL_DST
#define IP6T_SO_ORIGINAL_DST 80
#endif

#define HD_CHAIN "D2K_HD"
#define HD_WORKERS 16
#define HD_BACKLOG 64
#define HD_IDLE_MS 120000

typedef struct {
    uint8_t family, client[16], server[16];
    int installed;
} hd_rule;

typedef struct {
    d2k_hs_delivery d;
    int pending; /* still needs to be returned by take_changed */
} hd_invalid_entry;

struct d2k_httpdeliver {
    d2k_httpdeliver_cfg cfg;
    int lfd, lfd6;
    pthread_t thread;
    int stop;
    volatile int active;
    pthread_mutex_t mu;
    d2k_hs_delivery binds[D2K_HTTPDELIVER_MAX];
    size_t nb;
    /* Independent of notification draining: a controller snapshot may lag.
       Entries live until their binding expires; no active entry is evicted. */
    hd_invalid_entry *invalid;
    size_t ninvalid, cap_invalid;
    /* Allocation failure fallback; independent bindings are not blocked. */
    hd_invalid_entry fallback[HD_WORKERS];
    size_t nfallback;
    uint64_t gen; /* changed by binds/invalidation, guards rule reconciliation */
    int cfds[HD_WORKERS]; /* active connection fds for teardown */
    int ufds[HD_WORKERS]; /* active upstream relay fds for teardown */
    hd_rule rules[D2K_HTTPDELIVER_MAX];
    size_t nr;
    int rules_ok[2]; /* -1 unavailable, 1 ready */
    int wake[2];     /* listener wake pipe, no periodic poll timeout */
    int want_listen, listening; /* 0 stopped, 1 listening, -1 failed */
    pthread_cond_t cond; /* handshake: listener ready/stopped before rules */
};

static int64_t mono_ms(void);

static int hd_same_version(const d2k_hs_delivery *a, const d2k_hs_delivery *b) {
    size_t n = a->family == 6 ? 16 : 4;
    return a->experience == b->experience && a->family == b->family &&
        !memcmp(a->server, b->server, n) && !memcmp(a->client, b->client, n) &&
        !strcmp(a->host, b->host) && !strcmp(a->path, b->path) &&
        a->object.length == b->object.length && !strcmp(a->object.etag, b->object.etag);
}

/* Caller holds mu.  An expired notification still pending delivery is kept
   until take_changed returns it once. */
static void hd_prune_array(hd_invalid_entry *a, size_t *n, int64_t now) {
    for (size_t i = 0; i < *n;) {
        if (a[i].d.expires_ms <= now && !a[i].pending) {
            a[i] = a[--*n];
        } else {
            i++;
        }
    }
}

static void hd_prune_invalid(d2k_httpdeliver *d, int64_t now) {
    hd_prune_array(d->invalid, &d->ninvalid, now);
    hd_prune_array(d->fallback, &d->nfallback, now);
}

/* Caller holds mu. */
static int hd_invalid(const d2k_httpdeliver *d, const d2k_hs_delivery *p) {
    for (size_t i = 0; i < d->ninvalid; i++)
        if (hd_same_version(&d->invalid[i].d, p)) return 1;
    for (size_t i = 0; i < d->nfallback; i++)
        if (hd_same_version(&d->fallback[i].d, p)) return 1;
    return 0;
}

/* Caller holds mu.  The pending flag belongs to the exact invalid entry, and
   sync reserves one slot per accepted binding before publishing it; fallback
   is used first, then the pre-reserved dynamic array. */
static int hd_mark_invalid(d2k_httpdeliver *d, const d2k_hs_delivery *p) {
    if (d->nfallback < HD_WORKERS) {
        d->fallback[d->nfallback].d = *p;
        d->fallback[d->nfallback].pending = 1;
        d->nfallback++;
        return 1;
    }
    if (d->ninvalid < d->cap_invalid) {
        d->invalid[d->ninvalid].d = *p;
        d->invalid[d->ninvalid].pending = 1;
        d->ninvalid++;
        return 1;
    }
    return 0;
}

static void hd_note_changed(d2k_httpdeliver *d, const d2k_hs_delivery *p) {
    pthread_mutex_lock(&d->mu);
    int64_t now = mono_ms();
    hd_prune_invalid(d, now);
    int known = hd_invalid(d, p);
    int recorded = 0;
    if (!known && p->expires_ms > now)
        recorded = hd_mark_invalid(d, p);
    if (!known && p->expires_ms > now && !recorded) {
        /* Out of storage: keep the local binding. Its next delivery attempt
           observes the changed ETag and takes the direct path; unrelated
           bindings stay usable. */
        pthread_mutex_unlock(&d->mu);
        return;
    }
    /* Stop using this exact experience right away; a newer binding with a
       different experience is untouched and remains selectable. */
    size_t kept = 0;
    int dropped = 0;
    for (size_t i = 0; i < d->nb; i++) {
        if (hd_same_version(&d->binds[i], p)) { dropped = 1; continue; }
        if (kept != i) d->binds[kept] = d->binds[i];
        kept++;
    }
    d->nb = kept;
    if (recorded || dropped) d->gen++;
    pthread_mutex_unlock(&d->mu);
}

static size_t hd_take_array(hd_invalid_entry *a, size_t n, d2k_hs_delivery *out,
                            size_t max) {
    size_t got = 0;
    for (size_t i = 0; i < n && got < max; i++) {
        if (!a[i].pending) continue;
        out[got++] = a[i].d;
        a[i].pending = 0;
    }
    return got;
}

size_t d2k_httpdeliver_take_changed(d2k_httpdeliver *d, d2k_hs_delivery *out,
                                    size_t max) {
    if (!d || !out || !max) return 0;
    pthread_mutex_lock(&d->mu);
    size_t n = hd_take_array(d->invalid, d->ninvalid, out, max);
    if (n < max)
        n += hd_take_array(d->fallback, d->nfallback, out + n, max - n);
    pthread_mutex_unlock(&d->mu);
    return n;
}

static int64_t mono_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static int write_all(int fd, const void *data, size_t len) {
    const char *p = data;
    while (len) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int hd_listener_nonblock(int fd);

static void hd_wake_listener(d2k_httpdeliver *d) {
    if (d->wake[1] >= 0) {
        char c = 1;
        ssize_t n = write(d->wake[1], &c, 1);
        (void)n;
    }
}

static int hd_bind_sockets(d2k_httpdeliver *d, uint16_t port) {
    int on = 1;
    d->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (d->lfd >= 0) {
        (void)setsockopt(d->lfd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_ANY);
        a.sin_port = htons(port);
        socklen_t al = sizeof a;
        if (bind(d->lfd, (struct sockaddr *)&a, sizeof a) != 0 ||
            getsockname(d->lfd, (struct sockaddr *)&a, &al) != 0) {
            close(d->lfd); d->lfd = -1;
        } else {
            d->cfg.listen_port = ntohs(a.sin_port);
        }
    }
    d->lfd6 = socket(AF_INET6, SOCK_STREAM, 0);
    if (d->lfd6 >= 0 && d->lfd >= 0) {
        (void)setsockopt(d->lfd6, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        (void)setsockopt(d->lfd6, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_addr = in6addr_any;
        a.sin6_port = htons(d->cfg.listen_port);
        if (bind(d->lfd6, (struct sockaddr *)&a, sizeof a) != 0) {
            close(d->lfd6); d->lfd6 = -1;
        }
    } else if (d->lfd6 >= 0) {
        close(d->lfd6); d->lfd6 = -1;
    }
    return (d->lfd < 0 && d->lfd6 < 0) ? -1 : 0;
}

static int hd_listen_activate(d2k_httpdeliver *d) {
    if (d->lfd < 0 && d->lfd6 < 0) {
        if (hd_bind_sockets(d, d->cfg.listen_port) != 0) return -1;
    }
    int any = 0;
    if (d->lfd >= 0) {
        if (hd_listener_nonblock(d->lfd) != 0 || listen(d->lfd, HD_BACKLOG) != 0) {
            close(d->lfd); d->lfd = -1;
            if (d->lfd6 >= 0) { close(d->lfd6); d->lfd6 = -1; }
            return -1;
        }
        any = 1;
    }
    if (d->lfd6 >= 0) {
        if (hd_listener_nonblock(d->lfd6) != 0 || listen(d->lfd6, HD_BACKLOG) != 0) {
            close(d->lfd6); d->lfd6 = -1;
            if (d->lfd >= 0) { close(d->lfd); d->lfd = -1; }
            return -1;
        }
        any = 1;
    }
    return any ? 0 : -1;
}

static void hd_listen_deactivate(d2k_httpdeliver *d) {
    if (d->lfd >= 0) { close(d->lfd); d->lfd = -1; }
    if (d->lfd6 >= 0) { close(d->lfd6); d->lfd6 = -1; }
}

/* Wait until the listener thread has opened or closed the listening sockets.
   Rules are installed only after readiness and removed before stopping. */
static int hd_set_listen(d2k_httpdeliver *d, int want) {
    pthread_mutex_lock(&d->mu);
    if (d->want_listen == want &&
        ((want && d->listening == 1) || (!want && d->listening == 0))) {
        pthread_mutex_unlock(&d->mu);
        return 0;
    }
    if (want && d->listening < 0) d->listening = 0; /* allow a retry */
    d->want_listen = want;
    pthread_mutex_unlock(&d->mu);
    hd_wake_listener(d);
    if (!want) {
        /* Stopping is asynchronous: rules are already removed, the listener
           drains its backlog without blocking the controller and a new
           binding can cancel the stop before the sockets are closed. */
        return 0;
    }
    pthread_mutex_lock(&d->mu);
    for (;;) {
        if (d->listening == 1) break;
        if (d->listening < 0) { pthread_mutex_unlock(&d->mu); return -1; }
        if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
            pthread_mutex_unlock(&d->mu);
            return -1;
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 100000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&d->cond, &d->mu, &ts);
    }
    pthread_mutex_unlock(&d->mu);
    return 0;
}

static int run_rule(char *const args[]) {
    posix_spawn_file_actions_t fa;
    if (posix_spawn_file_actions_init(&fa) != 0) return -1;
    (void)posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
    (void)posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    pid_t pid = 0;
    int rc = posix_spawnp(&pid, args[0], &fa, NULL, args, environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0) return rc == ENOENT ? 127 : -1;
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int exec_rule(d2k_httpdeliver *d, char *const args[]) {
    return d->cfg.rule_exec ? d->cfg.rule_exec(args, d->cfg.rule_ctx) : run_rule(args);
}

static int chain_ready(d2k_httpdeliver *d, uint8_t family) {
    int idx = family == 6 ? 1 : 0;
    if (d->rules_ok[idx] == 1) return 1;
    if (d->rules_ok[idx] < 0) return 0;
    const char *tool = family == 6 ? "ip6tables" : "iptables";
    char *n_args[] = {(char *)tool, "-w", "-t", "nat", "-N", HD_CHAIN, NULL};
    int rc = exec_rule(d, n_args);
    if (rc == 127) { d->rules_ok[idx] = -1; return 0; }
    char *f_args[] = {(char *)tool, "-w", "-t", "nat", "-F", HD_CHAIN, NULL};
    rc = exec_rule(d, f_args);
    if (rc == 127) { d->rules_ok[idx] = -1; return 0; }
    if (rc != 0) return 0;
    const char *hooks[] = {"PREROUTING", "OUTPUT"};
    for (size_t i = 0; i < 2; i++) {
        char *c_args[] = {(char *)tool, "-w", "-t", "nat", "-C", (char *)hooks[i],
                          "-j", HD_CHAIN, NULL};
        rc = exec_rule(d, c_args);
        if (rc == 0) continue;
        if (rc == 127) { d->rules_ok[idx] = -1; return 0; }
        if (rc != 1) return 0;
        char *i_args[] = {(char *)tool, "-w", "-t", "nat", "-I", (char *)hooks[i], "1",
                          "-j", HD_CHAIN, NULL};
        rc = exec_rule(d, i_args);
        if (rc == 127) { d->rules_ok[idx] = -1; return 0; }
        if (rc != 0) return 0;
    }
    d->rules_ok[idx] = 1;
    return 1;
}

static void chain_close(d2k_httpdeliver *d, uint8_t family) {
    int idx = family == 6 ? 1 : 0;
    if (d->rules_ok[idx] <= 0) return;
    const char *tool = family == 6 ? "ip6tables" : "iptables";
    char *f_args[] = {(char *)tool, "-w", "-t", "nat", "-F", HD_CHAIN, NULL};
    (void)exec_rule(d, f_args);
    const char *hooks[] = {"PREROUTING", "OUTPUT"};
    for (size_t i = 0; i < 2; i++) {
        for (int k = 0; k < 8; k++) {
            char *c_args[] = {(char *)tool, "-w", "-t", "nat", "-C", (char *)hooks[i],
                              "-j", HD_CHAIN, NULL};
            if (exec_rule(d, c_args) != 0) break;
            char *d_args[] = {(char *)tool, "-w", "-t", "nat", "-D", (char *)hooks[i],
                              "-j", HD_CHAIN, NULL};
            if (exec_rule(d, d_args) != 0) break;
        }
    }
    char *x_args[] = {(char *)tool, "-w", "-t", "nat", "-X", HD_CHAIN, NULL};
    (void)exec_rule(d, x_args);
    d->rules_ok[idx] = 0;
}

static void fill_rule_args(const hd_rule *r, d2k_httpdeliver *d, const char *op,
                           char *tool, char *srcb, char *dstb, char *portb,
                           char *args[20]) {
    snprintf(tool, 16, "%s", r->family == 6 ? "ip6tables" : "iptables");
    snprintf(portb, 8, "%u", (unsigned)d->cfg.listen_port);
    args[0] = tool; args[1] = "-w"; args[2] = "-t"; args[3] = "nat";
    args[4] = (char *)op; args[5] = HD_CHAIN;
    args[6] = "-p"; args[7] = "tcp"; args[8] = "-s"; args[9] = srcb;
    args[10] = "-d"; args[11] = dstb; args[12] = "--dport"; args[13] = "80";
    args[14] = "-j"; args[15] = "REDIRECT"; args[16] = "--to-ports"; args[17] = portb;
    args[18] = NULL;
}

static void chain_purge(d2k_httpdeliver *d, uint8_t family) {
    const char *tool = family == 6 ? "ip6tables" : "iptables";
    char *f_args[] = {(char *)tool, "-w", "-t", "nat", "-F", HD_CHAIN, NULL};
    (void)exec_rule(d, f_args);
    const char *hooks[] = {"PREROUTING", "OUTPUT"};
    for (size_t i = 0; i < 2; i++) {
        for (int k = 0; k < 4; k++) {
            char *d_args[] = {(char *)tool, "-w", "-t", "nat", "-D", (char *)hooks[i],
                              "-j", HD_CHAIN, NULL};
            if (exec_rule(d, d_args) != 0) break;
        }
    }
    char *x_args[] = {(char *)tool, "-w", "-t", "nat", "-X", HD_CHAIN, NULL};
    (void)exec_rule(d, x_args);
}

/* Returns 1 present, 0 absent, -1 when the command failed (state unknown). */
static int rule_probe(d2k_httpdeliver *d, const hd_rule *r) {
    char tool[16], srcb[INET6_ADDRSTRLEN], dstb[INET6_ADDRSTRLEN], portb[8];
    char *args[20];
    if (!inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->client, srcb, sizeof srcb) ||
        !inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->server, dstb, sizeof dstb))
        return -1;
    fill_rule_args(r, d, "-C", tool, srcb, dstb, portb, args);
    int rc = exec_rule(d, args);
    if (rc == 0) return 1;
    if (rc == 1) return 0;
    return -1;
}

/* Returns 1 when the rule is confirmed present (or not needed), 0 to retry. */
static int rule_install(d2k_httpdeliver *d, hd_rule *r) {
    if (!d->cfg.install_rules) return 1;
    if (r->family == 4 && d->lfd < 0) return 1;
    if (r->family == 6 && d->lfd6 < 0) return 1;
    if (r->family != 4 && r->family != 6) return 1;
    if (!chain_ready(d, r->family)) return 0;
    int present = rule_probe(d, r);
    if (present < 0) return 0;
    if (present > 0) return 1;
    char tool[16], srcb[INET6_ADDRSTRLEN], dstb[INET6_ADDRSTRLEN], portb[8];
    char *args[20];
    if (!inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->client, srcb, sizeof srcb) ||
        !inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->server, dstb, sizeof dstb))
        return 0;
    fill_rule_args(r, d, "-A", tool, srcb, dstb, portb, args);
    return exec_rule(d, args) == 0;
}

/* Returns 1 only when absence is confirmed (or not needed), 0 to keep and retry. */
static int rule_remove(d2k_httpdeliver *d, const hd_rule *r) {
    if (!d->cfg.install_rules || (r->family == 6 && d->lfd6 < 0)) return 1;
    if (r->family != 4 && r->family != 6) return 1;
    if (!chain_ready(d, r->family)) return 0;
    int present = rule_probe(d, r);
    if (present < 0) return 0;
    if (present == 0) return 1;
    char tool[16], srcb[INET6_ADDRSTRLEN], dstb[INET6_ADDRSTRLEN], portb[8];
    char *args[20];
    if (!inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->client, srcb, sizeof srcb) ||
        !inet_ntop(r->family == 6 ? AF_INET6 : AF_INET, r->server, dstb, sizeof dstb))
        return 0;
    fill_rule_args(r, d, "-D", tool, srcb, dstb, portb, args);
    return exec_rule(d, args) == 0;
}

static int pair_equal(const hd_rule *r, uint8_t family, const uint8_t *client,
                      const uint8_t *server) {
    size_t n = family == 6 ? 16 : 4;
    return r->family == family && !memcmp(r->client, client, n) &&
           !memcmp(r->server, server, n);
}

void d2k_httpdeliver_sync(d2k_httpdeliver *d, const d2k_hs_delivery *list,
                          size_t count, int64_t now_ms) {
    if (!d) return;
    if (count > D2K_HTTPDELIVER_MAX) count = D2K_HTTPDELIVER_MAX;
    int apply_list = 1;
    /* Worker invalidation can change binds while the rules are being
       reconciled outside mu. Retry until the pair snapshot used for the rules
       matches the live binds, so a removed pair never keeps its redirect. */
    for (;;) {
        d2k_hs_delivery copy[D2K_HTTPDELIVER_MAX];
        size_t nc = 0;
        uint64_t gen;
        pthread_mutex_lock(&d->mu);
        hd_prune_invalid(d, now_ms);
        if (apply_list) {
            d2k_hs_delivery cand[D2K_HTTPDELIVER_MAX];
            size_t ncan = 0;
            for (size_t i = 0; i < count; i++) {
                if (list[i].expires_ms <= now_ms) continue;
                if (list[i].family != 4 && list[i].family != 6) continue;
                size_t bl = list[i].family == 6 ? 16 : 4;
                int any = 0;
                for (size_t k = 0; k < bl; k++) any |= list[i].client[k] | list[i].server[k];
                if (!any || hd_invalid(d, &list[i])) continue;
                cand[ncan++] = list[i];
            }
            /* Reserve one invalidation slot per accepted binding and for every
               active worker (it may hold an old pick replaced by this sync).
               If the dynamic array cannot grow, skip only this list update and
               keep the existing bindings; no accepted binding loses its slot. */
            size_t inv = d->ninvalid + d->nfallback;
            size_t inflight = (size_t)__atomic_load_n(&d->active, __ATOMIC_SEQ_CST);
            int reserve_ok = 1;
            if (inv + ncan + inflight > d->cap_invalid + HD_WORKERS) {
                size_t need = inv + ncan + inflight - HD_WORKERS;
                size_t nc2 = d->cap_invalid ? d->cap_invalid : 8;
                while (nc2 < need) nc2 *= 2;
                hd_invalid_entry *nv = realloc(d->invalid, nc2 * sizeof *nv);
                if (nv) {
                    d->invalid = nv;
                    d->cap_invalid = nc2;
                } else if (inv + ncan + inflight > d->cap_invalid + HD_WORKERS) {
                    reserve_ok = 0;
                }
            }
            if (reserve_ok) {
                memcpy(copy, cand, ncan * sizeof *cand);
                nc = ncan;
            } else {
                for (size_t i = 0; i < d->nb; i++) {
                    if (d->binds[i].expires_ms <= now_ms) continue;
                    if (hd_invalid(d, &d->binds[i])) continue;
                    copy[nc++] = d->binds[i];
                }
            }
            apply_list = 0;
        } else {
            for (size_t i = 0; i < d->nb; i++) {
                if (d->binds[i].expires_ms <= now_ms) continue;
                if (hd_invalid(d, &d->binds[i])) continue;
                copy[nc++] = d->binds[i];
            }
        }
        memcpy(d->binds, copy, nc * sizeof *copy);
        d->nb = nc;
        d->gen++;
        gen = d->gen;
        pthread_mutex_unlock(&d->mu);

        /* A redirect must never exist without a ready receiver. Activate the
           listener before any rule install; on activation failure reconcile
           rules as if the live set were empty and retry on the next sync. */
        size_t rule_nc = nc;
        if (nc > 0 && hd_set_listen(d, 1) != 0) rule_nc = 0;

        /* Remove rules whose pair is no longer live. Keep the record until the
           delete succeeds, because a failed delete leaves the rule in the kernel. */
        for (size_t i = 0; i < d->nr;) {
            int keep = 0;
            for (size_t k = 0; k < rule_nc; k++)
                if (pair_equal(&d->rules[i], copy[k].family, copy[k].client, copy[k].server)) { keep = 1; break; }
            if (keep) { i++; continue; }
            if (rule_remove(d, &d->rules[i])) {
                d->rules[i] = d->rules[--d->nr];
            } else {
                d->rules[i].installed = 0;
                i++;
            }
        }
        /* One distinct record per live pair; retry an unconfirmed install on the
           next sync without duplicating a rule that already exists. */
        for (size_t k = 0; k < rule_nc; k++) {
            hd_rule *found = NULL;
            for (size_t i = 0; i < d->nr; i++)
                if (pair_equal(&d->rules[i], copy[k].family, copy[k].client, copy[k].server)) {
                    found = &d->rules[i];
                    break;
                }
            if (found) {
                if (!found->installed && rule_install(d, found)) found->installed = 1;
                continue;
            }
            if (d->nr >= D2K_HTTPDELIVER_MAX) continue;
            hd_rule r = {.family = copy[k].family, .installed = 0};
            memcpy(r.client, copy[k].client, 16);
            memcpy(r.server, copy[k].server, 16);
            if (rule_install(d, &r)) r.installed = 1;
            d->rules[d->nr++] = r;
        }
        pthread_mutex_lock(&d->mu);
        int stable = d->gen == gen;
        pthread_mutex_unlock(&d->mu);
        if (stable) {
            /* Keep listening while any rule record remains, including a
               failed delete that will be retried: a kernel REDIRECT must
               never point at a closed port. */
            if (nc == 0 && d->cfg.install_rules && d->nr == 0)
                (void)hd_set_listen(d, 0);
            break;
        }
    }
}

uint16_t d2k_httpdeliver_port(const d2k_httpdeliver *d) {
    return d ? d->cfg.listen_port : 0;
}

int d2k_httpdeliver_pending(const d2k_httpdeliver *d) {
    return d && d->nr > 0;
}

int d2k_httpdeliver_is_listening(d2k_httpdeliver *d) {
    if (!d) return 0;
    pthread_mutex_lock(&d->mu);
    int v = d->listening == 1;
    pthread_mutex_unlock(&d->mu);
    return v;
}

int d2k_httpdeliver_original_dst(int fd, d2k_httpdeliver_origin *out, void *ctx) {
    (void)ctx;
    (void)out;
#ifdef __linux__
    if (!out) return 0;
    memset(out, 0, sizeof *out);
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &pl) != 0) return 0;
    if (peer.ss_family == AF_INET) {
        struct sockaddr_in a;
        socklen_t l = sizeof a;
        if (getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &a, &l) != 0) return 0;
        if (ntohs(a.sin_port) != 80) return 0;
        out->family = 4;
        memcpy(out->ip, &a.sin_addr, 4);
        out->port = 80;
        return 1;
    }
    if (peer.ss_family == AF_INET6) {
        struct sockaddr_in6 a;
        socklen_t l = sizeof a;
        if (getsockopt(fd, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &a, &l) != 0) return 0;
        if (ntohs(a.sin6_port) != 80) return 0;
        out->family = 6;
        memcpy(out->ip, &a.sin6_addr, 16);
        out->port = 80;
        return 1;
    }
#else
    (void)fd;
#endif
    return 0;
}

static int hd_open_port(void *ctx, uint8_t family, int *fd_out, uint16_t *sport_be) {
    d2k_httpdeliver *d = ctx;
    (void)d;
    int fd = socket(family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
#ifdef SO_MARK
    if (d->cfg.mark && setsockopt(fd, SOL_SOCKET, SO_MARK, &d->cfg.mark,
                                  sizeof d->cfg.mark) != 0) {
        close(fd);
        return -1;
    }
#endif
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    socklen_t sl;
    if (family == 6) {
        ((struct sockaddr_in6 *)&ss)->sin6_family = AF_INET6;
        sl = sizeof(struct sockaddr_in6);
    } else {
        ((struct sockaddr_in *)&ss)->sin_family = AF_INET;
        sl = sizeof(struct sockaddr_in);
    }
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0 ||
        getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) {
        close(fd);
        return -1;
    }
    *sport_be = family == 6 ? ((struct sockaddr_in6 *)&ss)->sin6_port
                            : ((struct sockaddr_in *)&ss)->sin_port;
    *fd_out = fd;
    return 0;
}

static void hd_close_port(void *ctx, int fd) { (void)ctx; close(fd); }

static int read_request(int fd, char *buf, size_t cap, size_t *used) {
    *used = 0;
    int64_t until = mono_ms() + 5000;
    while (*used < cap) {
        int64_t left = until - mono_ms();
        if (left <= 0) return -1;
        struct pollfd p = {fd, POLLIN, 0};
        int rc = poll(&p, 1, left > 2000 ? 2000 : (int)left);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (rc == 0) continue;
        ssize_t n = recv(fd, buf + *used, cap - *used, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        *used += (size_t)n;
        for (size_t i = 3; i < *used; i++)
            if (buf[i - 3] == '\r' && buf[i - 2] == '\n' &&
                buf[i - 1] == '\r' && buf[i] == '\n') return 0;
    }
    return -1;
}

static void hd_unregister_u(d2k_httpdeliver *d, int slot, int u) {
    if (slot < 0) return;
    pthread_mutex_lock(&d->mu);
    if (d->ufds[slot] == u) d->ufds[slot] = -1;
    pthread_mutex_unlock(&d->mu);
}

static int relay_direct(int cfd, const d2k_httpdeliver_origin *o,
                        const char *req, size_t reqlen,
                        d2k_httpdeliver *d, int slot) {
    if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) return -1;
    int u = socket(o->family == 6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (u < 0) return -1;
    /* Register under mu with a stop re-check so free either sees this fd or
       prevents it from being created/connected after teardown began. */
    if (slot >= 0) {
        pthread_mutex_lock(&d->mu);
        if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
            pthread_mutex_unlock(&d->mu);
            close(u);
            return -1;
        }
        d->ufds[slot] = u;
        pthread_mutex_unlock(&d->mu);
    }
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    socklen_t sl;
    if (o->family == 6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        a->sin6_family = AF_INET6; a->sin6_port = htons(o->port);
        memcpy(&a->sin6_addr, o->ip, 16); sl = sizeof *a;
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET; a->sin_port = htons(o->port);
        memcpy(&a->sin_addr, o->ip, 4); sl = sizeof *a;
    }
    int flags = fcntl(u, F_GETFL, 0);
    if (flags < 0 || fcntl(u, F_SETFL, flags | O_NONBLOCK) != 0) {
        hd_unregister_u(d, slot, u);
        close(u);
        return -1;
    }
    int connected = 1;
    if (connect(u, (struct sockaddr *)&ss, sl) != 0) {
        connected = 0;
        if (errno == EINPROGRESS) {
            int64_t deadline = mono_ms() + 10000;
            for (;;) {
                if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) break;
                int64_t left = deadline - mono_ms();
                if (left <= 0) break;
                struct pollfd cp = {u, POLLOUT, 0};
                int prc = poll(&cp, 1, left > INT_MAX ? INT_MAX : (int)left);
                if (prc < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (prc == 0) break;
                int err = 0;
                socklen_t el = sizeof err;
                if (getsockopt(u, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err)
                    break;
                connected = 1;
                break;
            }
        }
    }
    if (!connected || __atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
        hd_unregister_u(d, slot, u);
        close(u);
        return -1;
    }
    if (fcntl(u, F_SETFL, flags) != 0) {
        hd_unregister_u(d, slot, u);
        close(u);
        return -1;
    }
    if (write_all(u, req, reqlen) != 0) {
        hd_unregister_u(d, slot, u);
        close(u);
        return -1;
    }
    int c_open = 1, u_open = 1;
    int64_t idle_until = mono_ms() + HD_IDLE_MS;
    char buf[16384];
    while (c_open || u_open) {
        if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) break;
        int64_t left = idle_until - mono_ms();
        if (left <= 0) break;
        struct pollfd p[2] = {
            {c_open ? cfd : -1, POLLIN, 0},
            {u_open ? u : -1, POLLIN, 0}
        };
        int rc = poll(p, 2, left > INT_MAX ? INT_MAX : (int)left);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) break;
        idle_until = mono_ms() + HD_IDLE_MS;
        for (int i = 0; i < 2; i++) {
            if (!p[i].revents) continue;
            int src = i == 0 ? cfd : u;
            int dst = i == 0 ? u : cfd;
            ssize_t n = recv(src, buf, sizeof buf, 0);
            if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (n <= 0) {
                if (i == 0) { c_open = 0; shutdown(u, SHUT_WR); }
                else { u_open = 0; shutdown(cfd, SHUT_WR); }
                continue;
            }
            if (write_all(dst, buf, (size_t)n) != 0) { c_open = u_open = 0; break; }
        }
    }
    hd_unregister_u(d, slot, u);
    close(u);
    return 0;
}

typedef struct {
    d2k_httpdeliver *d;
    int fd;
    int slot;
} hd_conn;

static void *hd_worker(void *arg) {
    hd_conn *c = arg;
    d2k_httpdeliver *d = c->d;
    int fd = c->fd;
    int slot = c->slot;
    free(c);
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &pl) != 0) goto done;
    uint8_t family = peer.ss_family == AF_INET6 ? 6 : peer.ss_family == AF_INET ? 4 : 0;
    if (!family) goto done;
    uint8_t client[16] = {0};
    uint16_t cport = 0;
    if (family == 4) {
        struct sockaddr_in *a = (struct sockaddr_in *)&peer;
        memcpy(client, &a->sin_addr, 4); cport = ntohs(a->sin_port);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&peer;
        memcpy(client, &a->sin6_addr, 16); cport = ntohs(a->sin6_port);
    }
    d2k_httpdeliver_origin origin;
    if (!d->cfg.origin || !d->cfg.origin(fd, &origin, d->cfg.origin_ctx)) goto done;
    if (origin.family != family) goto done;
    char *req = malloc(65536);
    if (!req) goto done;
    size_t reqlen = 0;
    if (read_request(fd, req, 65536, &reqlen) != 0) { free(req); goto done; }
    d2k_hs_delivery pick;
    int matches = 0;
    size_t blen = family == 6 ? 16 : 4;
    int64_t now = mono_ms();
    pthread_mutex_lock(&d->mu);
    for (size_t i = 0; i < d->nb; i++) {
        const d2k_hs_delivery *b = &d->binds[i];
        if (b->expires_ms <= now) continue;
        if (b->family != family || memcmp(b->client, client, blen) ||
            memcmp(b->server, origin.ip, blen)) continue;
        if (!d2k_httpsearch_request_matches(b, req, reqlen)) continue;
        pick = *b; matches++;
    }
    pthread_mutex_unlock(&d->mu);
    if (matches == 1) {
        d2k_hs_tuple t = {0};
        t.family = family; memcpy(t.client, client, blen); memcpy(t.server, origin.ip, blen);
        t.client_port = cport; t.server_port = 80;
        d2k_hs_deliver_io io = {hd_open_port, hd_close_port, d};
        d2k_hs_deliver_stats st;
        int changed = 0;
        now = mono_ms();
        d2k_deliver_result r = d2k_httpsearch_deliver_ready(&pick, &t, req, reqlen,
            fd, now, &io, d->cfg.probe_port, d->cfg.probe_ms, &st, &changed);
        if (changed) hd_note_changed(d, &pick);
        fprintf(stderr, "d2kc: HTTP доставка %s: %s, байт %llu из %llu, запросов %u, "
                "первый %lld мс, всего %lld мс%s\n",
            pick.host, r == D2K_DELIVER_OK ? "выдано" :
            r == D2K_DELIVER_DIRECT ? "прямой путь" :
            r == D2K_DELIVER_CLIENT_STOP ? "клиент закрыл" : "прервано",
            (unsigned long long)st.bytes, (unsigned long long)st.length,
            st.requests, (long long)st.first_byte_ms, (long long)st.total_ms,
            changed ? ", версия изменилась" : "");
        if (r != D2K_DELIVER_DIRECT) { free(req); goto done; }
        /* The request buffer is intact for the direct fallback. */
        (void)relay_direct(fd, &origin, req, reqlen, d, slot);
        free(req);
        goto done;
    }
    (void)relay_direct(fd, &origin, req, reqlen, d, slot);
    free(req);
done:
    pthread_mutex_lock(&d->mu);
    if (slot >= 0) {
        if (d->cfds[slot] == fd) d->cfds[slot] = -1;
        d->ufds[slot] = -1;
    }
    pthread_mutex_unlock(&d->mu);
    close(fd);
    /* Publish the freed worker slot before waking the listener; hold mu
       across both so teardown cannot close the wake pipe until every worker
       has finished using d. */
    pthread_mutex_lock(&d->mu);
    __atomic_sub_fetch(&d->active, 1, __ATOMIC_SEQ_CST);
    hd_wake_listener(d);
    pthread_cond_broadcast(&d->cond);
    pthread_mutex_unlock(&d->mu);
    return NULL;
}

static int hd_spawn_client(d2k_httpdeliver *d, int c) {
    int cf = fcntl(c, F_GETFL, 0);
    if (cf < 0 || fcntl(c, F_SETFL, cf & ~O_NONBLOCK) != 0) {
        close(c);
        return 0;
    }
    if (__atomic_add_fetch(&d->active, 1, __ATOMIC_SEQ_CST) > HD_WORKERS) {
        __atomic_sub_fetch(&d->active, 1, __ATOMIC_SEQ_CST);
        close(c);
        return 0;
    }
    int slot = -1;
    pthread_mutex_lock(&d->mu);
    for (int k = 0; k < HD_WORKERS; k++)
        if (d->cfds[k] < 0) { slot = k; d->cfds[k] = c; break; }
    pthread_mutex_unlock(&d->mu);
    if (slot < 0) {
        __atomic_sub_fetch(&d->active, 1, __ATOMIC_SEQ_CST);
        close(c);
        return 0;
    }
    hd_conn *a = malloc(sizeof *a);
    if (!a) {
        pthread_mutex_lock(&d->mu);
        d->cfds[slot] = -1;
        pthread_mutex_unlock(&d->mu);
        __atomic_sub_fetch(&d->active, 1, __ATOMIC_SEQ_CST);
        close(c);
        return 0;
    }
    a->d = d; a->fd = c; a->slot = slot;
    pthread_t th;
    if (pthread_create(&th, NULL, hd_worker, a) != 0) {
        pthread_mutex_lock(&d->mu);
        d->cfds[slot] = -1;
        pthread_mutex_unlock(&d->mu);
        __atomic_sub_fetch(&d->active, 1, __ATOMIC_SEQ_CST);
        free(a); close(c);
        return 0;
    }
    pthread_detach(th);
    return 1;
}

/* Drain connections already accepted into the listen backlog before closing
   the listener after the last rule was removed. Returns 1 only when every
   active listening socket reported EAGAIN/EWOULDBLOCK (backlog empty), 0 when
   all worker slots are busy, -1 on a transient accept error (retry later
   without closing the sockets). */
static int hd_drain_backlog(d2k_httpdeliver *d) {
    pthread_mutex_lock(&d->mu);
    int fds[2] = {d->lfd, d->lfd6};
    pthread_mutex_unlock(&d->mu);
    int empty = 1;
    for (int i = 0; i < 2; i++) {
        int fd = fds[i];
        if (fd < 0) continue;
        int fd_empty = 0;
        for (;;) {
            if (__atomic_load_n(&d->active, __ATOMIC_SEQ_CST) >= HD_WORKERS) return 0;
            int inj = d->cfg.accept_fail ? d->cfg.accept_fail(d->cfg.accept_ctx) : 0;
            int c;
            if (inj) { errno = inj; c = -1; }
            else c = accept(fd, NULL, NULL);
            if (c < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) { fd_empty = 1; break; }
                if (errno == ECONNABORTED || errno == EPROTO) continue;
                break; /* EMFILE/ENFILE/etc: queue state unknown, do not close */
            }
            (void)hd_spawn_client(d, c);
        }
        if (!fd_empty) empty = 0;
    }
    return empty ? 1 : -1;
}

/* Returns 1 if a queued connection is readable, 0 if the backlog is
   confirmed empty, -1 when poll itself failed and the state is unknown. */
static int hd_backlog_pending(d2k_httpdeliver *d) {
    pthread_mutex_lock(&d->mu);
    int f4 = d->lfd, f6 = d->lfd6;
    pthread_mutex_unlock(&d->mu);
    struct pollfd p[2] = {{f4, POLLIN, 0}, {f6, POLLIN, 0}};
    int n = 0;
    if (f4 >= 0) n++;
    if (f6 >= 0) { if (f4 < 0) p[0] = p[1]; n++; }
    if (!n) return 0;
    for (;;) {
        int rc = poll(p, (nfds_t)n, 0);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        return rc > 0 && ((p[0].revents & POLLIN) ||
                          (n > 1 && (p[1].revents & POLLIN)));
    }
}

static int hd_listener_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) return -1;
    return 0;
}

static void hd_drain_wake(d2k_httpdeliver *d) {
    char tmp[64];
    while (read(d->wake[0], tmp, sizeof tmp) > 0) {}
}

static void *hd_listener(void *arg) {
    d2k_httpdeliver *d = arg;
    for (;;) {
        pthread_mutex_lock(&d->mu);
        if (__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
            pthread_mutex_unlock(&d->mu);
            break;
        }
        if (d->want_listen && d->listening == 0) {
            int rc = hd_listen_activate(d);
            d->listening = rc == 0 ? 1 : -1;
            pthread_cond_broadcast(&d->cond);
            pthread_mutex_unlock(&d->mu);
            continue;
        }
        if (!d->want_listen && d->listening < 0) {
            hd_listen_deactivate(d);
            d->listening = 0;
            pthread_cond_broadcast(&d->cond);
            pthread_mutex_unlock(&d->mu);
            continue;
        }
        int listening = d->listening == 1;
        int stopping = listening && !d->want_listen;
        int capacity = __atomic_load_n(&d->active, __ATOMIC_SEQ_CST) < HD_WORKERS;
        int l4 = d->lfd, l6 = d->lfd6;
        pthread_mutex_unlock(&d->mu);
        if (stopping) {
            /* Rules are already removed; serve connections that completed
               TCP into the backlog before the listener is closed. With no
               pending connection it is safe to close even if all workers
               are busy; a transient accept error is retried without closing. */
            int dr = 1;
            if (!capacity) {
                int pending = hd_backlog_pending(d);
                if (pending < 0) dr = -1;
                else if (pending) dr = 0;
            } else {
                dr = hd_drain_backlog(d);
                if (dr == 0) {
                    /* The last free worker may have taken the last queued
                       connection; close only after confirming queue empty. */
                    int pending = hd_backlog_pending(d);
                    if (pending < 0) dr = -1;
                    else if (pending == 0) dr = 1;
                }
            }
            if (dr != 1) {
                struct pollfd p = {d->wake[0], POLLIN, 0};
                int prc = poll(&p, 1, dr < 0 ? 100 : -1);
                if (prc < 0 && errno == EINTR) continue;
                if (prc > 0) hd_drain_wake(d);
                continue;
            }
            pthread_mutex_lock(&d->mu);
            if (!d->want_listen && d->listening == 1 &&
                !__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST)) {
                hd_listen_deactivate(d);
                d->listening = 0;
                pthread_cond_broadcast(&d->cond);
            }
            pthread_mutex_unlock(&d->mu);
            continue;
        }

        /* No periodic poll wakeups: idle or failed activation waits on the
           wake pipe only. Capacity waits too; workers wake when they finish. */
        if (!listening || !capacity) {
            struct pollfd p = {d->wake[0], POLLIN, 0};
            int rc = poll(&p, 1, -1);
            if (rc < 0 && errno == EINTR) continue;
            hd_drain_wake(d);
            continue;
        }
        struct pollfd p[3] = {
            {d->wake[0], POLLIN, 0},
            {l4, POLLIN, 0},
            {l6, POLLIN, 0}
        };
        int n = (l4 >= 0 ? 1 : 0) + (l6 >= 0 ? 1 : 0) + 1;
        if (l4 >= 0 && l6 >= 0) {
            p[1].fd = l4; p[2].fd = l6;
        } else if (l4 >= 0) {
            p[1].fd = l4;
        } else if (l6 >= 0) {
            p[1].fd = l6;
        }
        int rc = poll(p, n, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (p[0].revents) {
            hd_drain_wake(d);
            continue;
        }
        pthread_mutex_lock(&d->mu);
        int still = d->listening == 1 && d->want_listen &&
            !__atomic_load_n(&d->stop, __ATOMIC_SEQ_CST);
        pthread_mutex_unlock(&d->mu);
        if (!still) continue;
        for (int i = 1; i < n; i++) {
            if (!(p[i].revents & POLLIN)) continue;
            if (__atomic_load_n(&d->active, __ATOMIC_SEQ_CST) >= HD_WORKERS) break;
            int c = accept(p[i].fd, NULL, NULL);
            if (c < 0) continue;
            (void)hd_spawn_client(d, c);
        }
    }
    return NULL;
}

d2k_httpdeliver *d2k_httpdeliver_new(const d2k_httpdeliver_cfg *cfg) {
    if (!cfg || !cfg->origin) return NULL;
    d2k_httpdeliver *d = calloc(1, sizeof *d);
    if (!d) return NULL;
    d->cfg = *cfg;
    d->lfd = d->lfd6 = -1;
    d->wake[0] = d->wake[1] = -1;
    for (int i = 0; i < HD_WORKERS; i++) {
        d->cfds[i] = -1;
        d->ufds[i] = -1;
    }
    pthread_mutex_init(&d->mu, NULL);
    pthread_cond_init(&d->cond, NULL);
    if (pipe(d->wake) < 0 || d->wake[0] < 0 || d->wake[1] < 0 || fcntl(d->wake[0], F_SETFL,
            fcntl(d->wake[0], F_GETFL, 0) | O_NONBLOCK) != 0 ||
        fcntl(d->wake[1], F_SETFL, fcntl(d->wake[1], F_GETFL, 0) | O_NONBLOCK) != 0 ||
        fcntl(d->wake[0], F_SETFD, FD_CLOEXEC) != 0 ||
        fcntl(d->wake[1], F_SETFD, FD_CLOEXEC) != 0) {
        if (d->wake[0] >= 0) close(d->wake[0]);
        if (d->wake[1] >= 0) close(d->wake[1]);
        pthread_cond_destroy(&d->cond);
        pthread_mutex_destroy(&d->mu);
        free(d);
        return NULL;
    }
    if (hd_bind_sockets(d, cfg->listen_port) != 0) {
        close(d->wake[0]); close(d->wake[1]);
        pthread_cond_destroy(&d->cond);
        pthread_mutex_destroy(&d->mu);
        free(d);
        return NULL;
    }
    if (d->cfg.install_rules) {
        chain_purge(d, 4);
        if (d->lfd6 >= 0) chain_purge(d, 6);
    }
    if (pthread_create(&d->thread, NULL, hd_listener, d) != 0) {
        if (d->lfd >= 0) close(d->lfd);
        if (d->lfd6 >= 0) close(d->lfd6);
        close(d->wake[0]); close(d->wake[1]);
        pthread_cond_destroy(&d->cond);
        pthread_mutex_destroy(&d->mu);
        free(d);
        return NULL;
    }
    return d;
}

void d2k_httpdeliver_free(d2k_httpdeliver *d) {
    if (!d) return;
    pthread_mutex_lock(&d->mu);
    __atomic_store_n(&d->stop, 1, __ATOMIC_SEQ_CST);
    d->want_listen = 0;
    pthread_cond_broadcast(&d->cond);
    pthread_mutex_unlock(&d->mu);
    hd_wake_listener(d);
    pthread_join(d->thread, NULL);
    /* Wake all workers (client and upstream relay sockets) and only free the
       receiver after the last one has finished. */
    pthread_mutex_lock(&d->mu);
    for (int i = 0; i < HD_WORKERS; i++) {
        if (d->cfds[i] >= 0) (void)shutdown(d->cfds[i], SHUT_RDWR);
        if (d->ufds[i] >= 0) (void)shutdown(d->ufds[i], SHUT_RDWR);
    }
    while (__atomic_load_n(&d->active, __ATOMIC_SEQ_CST) > 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 10000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&d->cond, &d->mu, &ts);
    }
    pthread_mutex_unlock(&d->mu);
    for (size_t i = 0; i < d->nr; i++) (void)rule_remove(d, &d->rules[i]);
    chain_close(d, 4);
    chain_close(d, 6);
    if (d->lfd >= 0) close(d->lfd);
    if (d->lfd6 >= 0) close(d->lfd6);
    if (d->wake[0] >= 0) close(d->wake[0]);
    if (d->wake[1] >= 0) close(d->wake[1]);
    pthread_cond_destroy(&d->cond);
    pthread_mutex_destroy(&d->mu);
    free(d->invalid);
    free(d);
}
