/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "d2k_lowport.h"
#include "d2k_lwexec.h"
#include "d2k_lwrules.h"
#include "d2k_lowport_rules.h"

static unsigned child_timeout_s = 2;

#define CHAIN "D2K_LSP"

static int chain_op(const char *tool, const char *op) {
    char *args[] = {(char *)tool, "-w", "-t", "nat", (char *)op, CHAIN, NULL};
    return d2k_lwrules_spawn(&child_timeout_s, args);
}

static int jump(const char *tool, const char *op) {
    char *args[] = {(char *)tool, "-w", "-t", "nat", (char *)op,
                    "POSTROUTING", "-j", CHAIN, NULL};
    return d2k_lwrules_spawn(&child_timeout_s, args);
}

/* An unavailable IPv6 NAT table must not disable IPv4. */
static int rules_open(const char *tool) {
    int created = chain_op(tool, "-N");
    if (created != 0 && created != 1) return 0;
    if (chain_op(tool, "-F")) return 0;
    int rc = jump(tool, "-C");
    if (!rc || (rc == 1 && !jump(tool, "-I"))) return 1;
    (void)chain_op(tool, "-X");
    return 0;
}

static int rule(const d2k_ct_tuple *orig, uint16_t port, const char *op) {
    if (!orig || orig->proto != 17 || (orig->family != 4 && orig->family != 6) ||
        port == 0) {
        return -1;
    }
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], sport[8], dport[8], map[8];
    int af = orig->family == 4 ? AF_INET : AF_INET6;
    if (!inet_ntop(af, orig->src, src, sizeof src) ||
        !inet_ntop(af, orig->dst, dst, sizeof dst)) {
        return -1;
    }
    snprintf(sport, sizeof sport, "%u",
             (unsigned)(((unsigned)orig->sport_be[0] << 8) | orig->sport_be[1]));
    snprintf(dport, sizeof dport, "%u",
             (unsigned)(((unsigned)orig->dport_be[0] << 8) | orig->dport_be[1]));
    snprintf(map, sizeof map, "%u", (unsigned)port);
    char *args[] = {
        orig->family == 4 ? "iptables" : "ip6tables", "-w", "-t", "nat",
        (char *)op, CHAIN, "-p", "udp", "-s", src, "-d", dst,
        "--sport", sport, "--dport", dport,
        "-j", "MASQUERADE", "--to-ports", map, NULL
    };
    return d2k_lwrules_spawn(&child_timeout_s, args);
}

static int rules_add(const d2k_ct_tuple *orig, uint16_t port) {
    int rc = rule(orig, port, "-C");
    if (rc != 1) { return rc == 0 ? 0 : -1; }
    return rule(orig, port, "-A") == 0 ? 0 : -1;
}

static int rules_remove(const d2k_ct_tuple *orig, uint16_t port) {
    int rc = rule(orig, port, "-C");
    return rc == 0 ? rule(orig, port, "-D") : rc == 1 ? 0 : -1;
}

static void rules_close(unsigned families) {
    const char *tools[] = {"iptables", "ip6tables"};
    for (size_t i = 0; i < 2; i++) {
        if (!(families & (1u << i))) continue;
        (void)chain_op(tools[i], "-F");
        for (unsigned attempt = 0; attempt < 16 && jump(tools[i], "-C") == 0; attempt++) {
            if (jump(tools[i], "-D")) { break; }
        }
        (void)chain_op(tools[i], "-X");
    }
}

enum rule_state { ADDING, READY, ORPHAN, REMOVING };
struct rule_entry {
    d2k_ct_tuple orig;
    uint16_t port;
    uint64_t gen;
    enum rule_state state;
    uint64_t expires;
};

struct d2k_lowport_rules {
    d2k_lwexec *worker;
    d2k_lowport *ports; /* Owned by the worker until join. */
    int opened;
    int worker_ready;
    size_t used, limit;
    struct rule_entry entries[];
};

static void execute(void *ctx, const d2k_lw_req *req, d2k_lw_done *done) {
    d2k_lowport_rules *r = ctx;
    switch (req->op) {
    case D2K_LWOP_INIT:
        r->worker_ready = rules_open("iptables");
        r->worker_ready |= rules_open("ip6tables") << 1;
        done->rc = r->worker_ready ? 0 : -1;
        break;
    case D2K_LWOP_INSTALL:
        if (!(r->worker_ready & (req->t.family == 4 ? 1 : 2))) { done->rc = -1; break; }
        if (!req->port && d2k_lowport_claim(r->ports, &req->t, req->gen, 0,
                &done->port, NULL, NULL, 0) != 0) { done->rc = -1; break; }
        done->rc = rules_add(&req->t, done->port);
        if (done->rc) d2k_lowport_release(r->ports, &req->t, NULL, NULL);
        break;
    case D2K_LWOP_CLEAR:
        done->rc = rules_remove(&req->t, req->port);
        if (!done->rc) d2k_lowport_release(r->ports, &req->t, NULL, NULL);
        break;
    }
}

d2k_lowport_rules *d2k_lowport_rules_start(size_t flows, size_t capacity) {
    if (!flows || flows > (SIZE_MAX - sizeof(d2k_lowport_rules)) / sizeof(struct rule_entry)) {
        return NULL;
    }
    d2k_lowport_rules *r = calloc(1, sizeof *r + flows * sizeof *r->entries);
    if (!r) { return NULL; }
    r->limit = flows;
    r->ports = d2k_lowport_new(flows);
    if (!r->ports) { free(r); return NULL; }
    r->worker = d2k_lwexec_start(execute, r, capacity);
    if (!r->worker) { d2k_lowport_free(r->ports); free(r); return NULL; }
    /* Initialize in parallel with startup, outside the first UDP hold window. */
    d2k_lw_req init = {.op=D2K_LWOP_INIT};
    if (d2k_lwexec_submit(r->worker,&init)) {
        d2k_lowport_rules_stop(r);
        return NULL;
    }
    return r;
}

static struct rule_entry *find_entry(d2k_lowport_rules *r, const d2k_ct_tuple *t) {
    if (!r) { return NULL; }
    for (size_t i = 0; i < r->used; i++) {
        if (!memcmp(&r->entries[i].orig, t, sizeof *t)) { return &r->entries[i]; }
    }
    return NULL;
}

static int prepare_rule(d2k_lowport_rules *r, const d2k_ct_tuple *t,
                        uint16_t port, uint64_t gen, uint64_t now) {
    if (!r || !gen || r->opened < 0 || r->used == r->limit) return 0;
    d2k_lw_req add = {.op=D2K_LWOP_INSTALL, .t=*t, .gen=gen, .port=port};
    if (d2k_lwexec_submit(r->worker, &add)) return 0;
    r->entries[r->used++] = (struct rule_entry){*t, port, gen, ADDING, now + D2K_LOWPORT_TTL_NS};
    return -1; /* queued, never report success before the worker replies */
}

static void remove_entry(d2k_lowport_rules *r, struct rule_entry *e) {
    *e = r->entries[--r->used];
    memset(&r->entries[r->used],0,sizeof *e);
}

size_t d2k_lowport_rules_poll(d2k_lowport_rules *r) {
    d2k_lw_done d;
    size_t completed = 0;
    while (r && d2k_lwexec_poll(r->worker, &d)) {
        completed++;
        if (d.op == D2K_LWOP_INIT) {
            r->opened = d.rc == 0 ? 2 : -1;
            if (r->opened < 0) {
                fprintf(stderr, "d2kd: cannot prepare low source port NAT chain\n");
            }
            continue;
        }
        struct rule_entry *e = find_entry(r, &d.t);
        if (!e || e->gen != d.gen || (e->port && e->port != d.port)) continue;
        if (d.op == D2K_LWOP_INSTALL && e->state == ADDING) {
            if (d.rc || !d.port) { remove_entry(r,e); continue; }
            e->port = d.port;
            e->state = READY;
            if (!e->expires) d2k_lowport_rules_forget(r,&e->orig,e->port,e->gen);
        } else if (d.op == D2K_LWOP_CLEAR && e->state == REMOVING) {
            if (!d.rc) remove_entry(r,e);
            else e->state = ORPHAN;
        }
    }
    return completed;
}

void d2k_lowport_rules_forget(void *ctx, const d2k_ct_tuple *flow,
                              uint16_t port, uint64_t gen) {
    d2k_lowport_rules *r = ctx;
    struct rule_entry *e = find_entry(r, flow);
    if (!e || e->gen != gen || (port && e->port != port)) return;
    if (e->state == ADDING) { e->expires = 0; return; }
    if (e->state == REMOVING) return;
    d2k_lw_req clear = {.op=D2K_LWOP_CLEAR, .t=*flow, .gen=gen, .port=e->port};
    if (!d2k_lwexec_submit(r->worker,&clear)) e->state = REMOVING;
    else e->state = ORPHAN;
}

int d2k_lowport_rules_request(void *ctx, const d2k_ct_tuple *flow,
                               uint64_t gen, uint64_t now, int prepare, uint16_t *port) {
    d2k_lowport_rules *r = ctx;
    if (!r || !flow || !port || !gen) return 0;
    d2k_lowport_rules_poll(r);
    struct rule_entry *e = find_entry(r,flow);
    if (!e) return prepare ? prepare_rule(r, flow, *port, gen, now) : 0;
    if (e->gen != gen) {
        if (prepare) d2k_lowport_rules_forget(r, flow, e->port, e->gen);
        return 0;
    }
    if (e->expires <= now) {
        d2k_lowport_rules_forget(r,flow,e->port,gen);
        return 0;
    }
    if (*port && *port != e->port) return 0;
    if (e->state == ADDING) return -1;
    if (e->state != READY) return 0;
    e->expires = now + D2K_LOWPORT_TTL_NS;
    *port = e->port;
    return 1;
}

void d2k_lowport_rules_tick(d2k_lowport_rules *r, uint64_t now) {
    if (!r) return;
    d2k_lowport_rules_poll(r);
    for (size_t i=0; i<r->used; i++) {
        struct rule_entry *e = &r->entries[i];
        if (e->expires <= now || e->state == ORPHAN)
            d2k_lowport_rules_forget(r,&e->orig,e->port,e->gen);
    }
}

void d2k_lowport_rules_stop(d2k_lowport_rules *r) {
    if (!r || d2k_lwexec_stop(r->worker, 18000)) return;
    if (r->worker_ready) rules_close((unsigned)r->worker_ready);
    d2k_lowport_free(r->ports);
    free(r);
}
