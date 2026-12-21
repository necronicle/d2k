/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "d2k_lowport.h"

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static int same_flow(const d2k_ct_tuple *a, const d2k_ct_tuple *b) {
    if (!a || !b || a->family != b->family || a->proto != b->proto ||
        memcmp(a->sport_be, b->sport_be, 2) != 0 ||
        memcmp(a->dport_be, b->dport_be, 2) != 0) {
        return 0;
    }
    size_t n = a->family == 6 ? 16 : 4;
    return memcmp(a->src, b->src, n) == 0 && memcmp(a->dst, b->dst, n) == 0;
}

static int valid_flow(const d2k_ct_tuple *f) {
    if (!f || (f->family != 4 && f->family != 6) || f->proto != 17) { return 0; }
    return rd16(f->sport_be) != 0 && rd16(f->dport_be) != 0;
}

/* One scan per allocation. A procfs row starts with a slot number,
   followed by local_address:port. Only exact decimal conntrack fields count. */
static void occupied(const char *root, uint8_t *bits) {
    static const char *const files[] = {"udp","udp6","tcp","tcp6","nf_conntrack"};
    memset(bits, 0, 8192);
    for (size_t i=0; i<sizeof files / sizeof *files; ++i) {
        char path[512], line[2048];
        if (snprintf(path,sizeof path,"%s/%s",root ? root : "/proc/net",files[i]) >= (int)sizeof path) {
            memset(bits, 255, 8192);
            return;
        }
        FILE *fp=fopen(path,"r");
        if (!fp) continue;
        while (fgets(line,sizeof line,fp)) {
            if (i<4) {
                unsigned port;
                if (sscanf(line," %*u: %*[a-fA-F0-9]:%4x",&port)==1)
                    bits[port >> 3] |= (uint8_t)(1u << (port & 7));
            } else {
                for (char *p=line; *p;) {
                    p += strspn(p," \t\r\n");
                    size_t n=strcspn(p," \t\r\n");
                    if (!n) break;
                    if (n>6 && (!strncmp(p,"sport=",6) || !strncmp(p,"dport=",6))) {
                        char *end;
                        unsigned long port=strtoul(p+6,&end,10);
                        if (end==p+n && port<=65535)
                            bits[port >> 3] |= (uint8_t)(1u << (port & 7));
                    }
                    p+=n;
                }
            }
        }
        fclose(fp);
    }
}

int d2k_lowport_proc_busy(void *ctx, uint8_t family, uint16_t port) {
    (void)family;
    uint8_t bits[8192];
    occupied(ctx,bits);
    return !port || (bits[port>>3] & (1u << (port&7))) != 0;
}

d2k_lowport *d2k_lowport_new(size_t slots) {
    if (slots == 0 || slots > D2K_LOWPORT_SLOTS) { slots = D2K_LOWPORT_SLOTS; }
    if (slots > (SIZE_MAX - sizeof(d2k_lowport)) / sizeof(d2k_lowport_entry)) {
        return NULL;
    }
    d2k_lowport *t = calloc(1, sizeof *t + slots * sizeof(d2k_lowport_entry));
    if (!t) { return NULL; }
    t->limit = slots;
    t->busy = d2k_lowport_proc_busy;
    return t;
}

void d2k_lowport_free(d2k_lowport *t) { free(t); }

void d2k_lowport_set_busy(d2k_lowport *t, d2k_lowport_busy_fn fn, void *ctx) {
    if (!t) { return; }
    t->busy = fn;
    t->busy_ctx = ctx;
}

static d2k_lowport_entry *find_entry(d2k_lowport *t, const d2k_ct_tuple *flow) {
    if (!t || !flow) { return NULL; }
    for (size_t i = 0; i < t->limit; i++) {
        if (t->entries[i].used && same_flow(&t->entries[i].flow, flow)) {
            return &t->entries[i];
        }
    }
    return NULL;
}

int d2k_lowport_claim(d2k_lowport *t, const d2k_ct_tuple *flow, uint64_t gen,
                      uint64_t now_ns, uint16_t *port_out, int *is_new,
                      char *why, size_t why_cap) {
    if (why && why_cap) { why[0] = '\0'; }
    if (is_new) { *is_new = 0; }
    if (!t || !flow || !port_out || !valid_flow(flow)) {
        if (why && why_cap) { snprintf(why, why_cap, "неверная четвёрка потока"); }
        return -1;
    }
    d2k_lowport_entry *e = find_entry(t, flow);
    if (e) {
        if (gen) { e->gen = gen; }
        e->expires_ns = now_ns + D2K_LOWPORT_TTL_NS;
        *port_out = e->port;
        return 0;
    }
    if (t->used == t->limit) {
        if (why && why_cap) { snprintf(why, why_cap, "таблица низких портов заполнена"); }
        return -1;
    }
    uint16_t dport = rd16(flow->dport_be);
    if (dport <= 1) {
        if (why && why_cap) { snprintf(why, why_cap, "порт назначения не оставляет порта ниже"); }
        return -1;
    }
    uint8_t bits[8192];
    if (t->busy == d2k_lowport_proc_busy) occupied(t->busy_ctx,bits);
    for (uint32_t p = (uint32_t)dport - 1; p >= 1; p--) {
        uint16_t cand = (uint16_t)p;
        int taken = 0;
        for (size_t i = 0; i < t->limit; i++) {
            if (t->entries[i].used && t->entries[i].port == cand) { taken = 1; break; }
        }
        if (!taken && t->busy) {
            taken = t->busy == d2k_lowport_proc_busy
                ? (bits[cand>>3] & (1u << (cand&7))) != 0
                : t->busy(t->busy_ctx, flow->family, cand);
        }
        if (taken) { continue; }
        size_t slot = t->used++;
        e = &t->entries[slot];
        memset(e, 0, sizeof *e);
        e->used = 1;
        e->flow = *flow;
        e->port = cand;
        e->gen = gen;
        e->expires_ns = now_ns + D2K_LOWPORT_TTL_NS;
        *port_out = cand;
        if (is_new) { *is_new = 1; }
        return 0;
    }
    if (why && why_cap) { snprintf(why, why_cap, "нет свободного порта ниже порта назначения"); }
    return -1;
}

int d2k_lowport_lookup(const d2k_lowport *t, const d2k_ct_tuple *flow,
                       uint16_t *port_out, uint64_t *gen_out) {
    if (!t || !flow || !port_out) { return -1; }
    for (size_t i = 0; i < t->limit; i++) {
        if (t->entries[i].used && same_flow(&t->entries[i].flow, flow)) {
            *port_out = t->entries[i].port;
            if (gen_out) { *gen_out = t->entries[i].gen; }
            return 0;
        }
    }
    return -1;
}

int d2k_lowport_release(d2k_lowport *t, const d2k_ct_tuple *flow,
                        uint16_t *port_out, uint64_t *gen_out) {
    d2k_lowport_entry *e = find_entry(t, flow);
    if (!e) { return -1; }
    if (port_out) { *port_out = e->port; }
    if (gen_out) { *gen_out = e->gen; }
    size_t idx = (size_t)(e - t->entries);
    memset(e, 0, sizeof *e);
    if (idx + 1 != t->used) {
        t->entries[idx] = t->entries[t->used - 1];
        memset(&t->entries[t->used - 1], 0, sizeof t->entries[t->used - 1]);
    }
    if (t->used) { t->used--; }
    return 0;
}

size_t d2k_lowport_sweep(d2k_lowport *t, uint64_t now_ns,
                         d2k_lowport_expire_fn fn, void *ctx) {
    if (!t) { return 0; }
    size_t removed = 0;
    for (size_t i = 0; i < t->used; ) {
        d2k_lowport_entry *e = &t->entries[i];
        if (e->expires_ns && now_ns >= e->expires_ns) {
            d2k_ct_tuple flow = e->flow;
            uint16_t port = e->port;
            uint64_t gen = e->gen;
            if (fn) { fn(ctx, &flow, port, gen); }
            memset(e, 0, sizeof *e);
            if (i + 1 != t->used) {
                t->entries[i] = t->entries[t->used - 1];
                memset(&t->entries[t->used - 1], 0, sizeof t->entries[t->used - 1]);
            }
            t->used--;
            removed++;
            continue;
        }
        i++;
    }
    return removed;
}
