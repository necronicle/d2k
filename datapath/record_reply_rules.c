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
#include "d2k_lwexec.h"
#include <string.h>
#include "d2k_lwrules.h"
#include "d2k_record_reply_rules.h"

static unsigned child_timeout_s = 2;

#define CHAIN "D2K_RSH_PRE"

static int run(const char *tool, const char *op, const char *chain) {
    char *args[] = {(char *)tool,"-w","-t","raw",(char *)op,(char *)chain,NULL};
    return d2k_lwrules_spawn(&child_timeout_s,args);
}

static int jump(const char *tool, const char *op) {
    char *args[] = {(char *)tool,"-w","-t","raw",(char *)op,"PREROUTING",
                    "-j",CHAIN,NULL};
    return d2k_lwrules_spawn(&child_timeout_s,args);
}

static int rules_open(void) {
    const char *tools[] = {"iptables","ip6tables"};
    for (size_t i=0; i<2; ++i) {
        int created = run(tools[i],"-N",CHAIN);
        if (created != 0 && created != 1) return -1;
        if (run(tools[i],"-F",CHAIN)) return -1;
        int rc = jump(tools[i],"-C");
        if (rc && (rc != 1 || jump(tools[i],"-I"))) return -1;
    }
    return 0;
}

static int rule(const d2k_ct_tuple *reply, uint16_t queue, const char *op) {
    if (!reply || reply->proto!=6 || (reply->family!=4 && reply->family!=6)) return -1;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN], sport[8], dport[8], q[8];
    int af=reply->family==4?AF_INET:AF_INET6;
    if (!inet_ntop(af,reply->src,src,sizeof src) ||
        !inet_ntop(af,reply->dst,dst,sizeof dst)) return -1;
    snprintf(sport,sizeof sport,"%u",(unsigned)reply->sport_be[0]<<8|reply->sport_be[1]);
    snprintf(dport,sizeof dport,"%u",(unsigned)reply->dport_be[0]<<8|reply->dport_be[1]);
    snprintf(q,sizeof q,"%u",queue);
    char *args[] = {reply->family==4?"iptables":"ip6tables","-w","-t","raw",
                    (char *)op,CHAIN,"-p","tcp","-s",src,"-d",dst,
                    "--sport",sport,"--dport",dport,"--tcp-flags","SYN,ACK","ACK",
                    "-j","NFQUEUE","--queue-num",q,NULL};
    return d2k_lwrules_spawn(&child_timeout_s,args);
}

static int rules_add(const d2k_ct_tuple *reply, uint16_t queue) {
    int rc = rule(reply,queue,"-C");
    if (rc != 1) return rc == 0 ? 0 : -1;
    return rule(reply,queue,"-A")==0 ? 0 : -1;
}

static int rules_remove(const d2k_ct_tuple *reply, uint16_t queue) {
    int rc=rule(reply,queue,"-C");
    return rc==0 ? rule(reply,queue,"-D") : rc==1 ? 0 : -1;
}

static void rules_close(void) {
    const char *tools[] = {"iptables","ip6tables"};
    for (size_t i=0; i<2; ++i) {
        (void)run(tools[i],"-F",CHAIN);
        for (unsigned attempt=0; attempt<16 && jump(tools[i],"-C")==0; ++attempt)
            if (jump(tools[i],"-D")) break;
        (void)run(tools[i],"-X",CHAIN);
    }
}

enum rule_state { ADDING, READY, ORPHAN, REMOVING };
struct rule_entry {
    d2k_ct_tuple reply;
    uint64_t gen;
    enum rule_state state;
};

struct d2k_record_rules {
    d2k_lwexec *worker;
    uint16_t queue; /* Immutable for the lifetime of the worker. */
    int opened;
    size_t used, limit;
    struct rule_entry entries[];
};

static void execute(void *ctx, const d2k_lw_req *req, d2k_lw_done *done) {
    d2k_record_rules *rules = ctx;
    switch (req->op) {
    case D2K_LWOP_INIT:
        done->rc = rules_open();
        if (done->rc) rules_close();
        break;
    case D2K_LWOP_INSTALL: done->rc = rules_add(&req->t, rules->queue); break;
    case D2K_LWOP_CLEAR: done->rc = rules_remove(&req->t, rules->queue); break;
    }
}

d2k_record_rules *d2k_record_rules_start(uint16_t queue, size_t flows, size_t capacity) {
    if (!flows || flows > (SIZE_MAX - sizeof(d2k_record_rules)) / sizeof(struct rule_entry))
        return NULL;
    d2k_record_rules *r = calloc(1, sizeof *r + flows * sizeof *r->entries);
    if (!r) return NULL;
    r->limit = flows;
    r->queue = queue;
    r->worker = d2k_lwexec_start(execute, r, capacity);
    d2k_lw_req init = {.op = D2K_LWOP_INIT};
    if (d2k_lwexec_submit(r->worker, &init)) {
        if (!d2k_lwexec_stop(r->worker, 1000)) free(r);
        return NULL;
    }
    return r;
}

static struct rule_entry *find_entry(d2k_record_rules *r, const d2k_ct_tuple *t) {
    if (r) for (size_t i = 0; i < r->used; ++i)
        if (!memcmp(&r->entries[i].reply, t, sizeof *t)) return &r->entries[i];
    return NULL;
}

static int prepare_rule(d2k_record_rules *r, const d2k_ct_tuple *t, uint64_t gen) {
    if (!r || !r->opened || !gen || r->used == r->limit || find_entry(r, t)) return 0;
    d2k_lw_req add = {.op = D2K_LWOP_INSTALL, .t = *t, .gen = gen};
    if (d2k_lwexec_submit(r->worker, &add)) return 0;
    r->entries[r->used++] = (struct rule_entry){*t, gen, ADDING};
    return 1;
}

size_t d2k_record_rules_poll(d2k_record_rules *r) {
    d2k_lw_done d;
    size_t completed = 0;
    while (r && d2k_lwexec_poll(r->worker, &d)) {
        completed++;
        if (d.op == D2K_LWOP_INIT) {
            r->opened = d.rc == 0;
            if (!r->opened) fprintf(stderr, "d2kd: cannot prepare raw reply chains\n");
            continue;
        }
        struct rule_entry *e = find_entry(r, &d.t);
        if (!e || e->gen != d.gen) continue;
        if (d.op == D2K_LWOP_INSTALL && e->state == ADDING)
            e->state = d.rc == 0 ? READY : ORPHAN;
        if (d.op == D2K_LWOP_CLEAR && e->state == REMOVING) {
            if (d.rc == 0) *e = r->entries[--r->used];
            else e->state = ORPHAN;
        }
    }
    return completed;
}

static int rule_ready(d2k_record_rules *r, const d2k_ct_tuple *t, uint64_t gen) {
    struct rule_entry *e = find_entry(r, t);
    return e && e->state == READY && e->gen == gen;
}

int d2k_record_rules_gate(void *ctx, const d2k_ct_tuple *t, uint64_t gen, int prepare) {
    d2k_record_rules_poll(ctx);
    if (prepare) return prepare_rule(ctx, t, gen);
    return rule_ready(ctx, t, gen);
}

void d2k_record_rules_sweep(d2k_record_rules *r, d2k_record_owner_fn owner, void *ctx) {
    if (!r) return;
    for (size_t i = 0; i < r->used; ++i) {
        struct rule_entry *e = &r->entries[i];
        if (e->state == READY && owner(ctx, &e->reply) != e->gen) e->state = ORPHAN;
        if (e->state != ORPHAN) continue;
        d2k_lw_req clear = {.op = D2K_LWOP_CLEAR, .gen = e->gen, .t = e->reply};
        if (d2k_lwexec_submit(r->worker, &clear)) break;
        e->state = REMOVING;
    }
}

/* Called only after packet processing has stopped. Serialize final teardown
 * after the last worker invocation (including a partly successful init). */
void d2k_record_rules_stop(d2k_record_rules *r) {
    if (!r || d2k_lwexec_stop(r->worker, 18000)) return;
    rules_close();
    free(r);
}
