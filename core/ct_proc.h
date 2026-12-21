/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_CT_PROC_INC
#define D2K_CT_PROC_INC
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include "d2k_ctq.h"

static int ct_proc_decimal(const char **cursor, const char *key, uint64_t *value) {
    const char *p = *cursor;
    size_t len = strlen(key);
    if (strncmp(p, key, len)) return 0;
    p += len;
    if (*p < '0' || *p > '9') return 0;
    uint64_t n = 0;
    do {
        unsigned digit = (unsigned)(*p++ - '0');
        if (n > (UINT64_MAX - digit) / 10) return 0;
        n = n * 10 + digit;
    } while (*p >= '0' && *p <= '9');
    size_t space = strspn(p, " \t\r\n");
    if (*p && !space) return 0;
    *cursor = p + space;
    *value = n;
    return 1;
}

typedef struct {
    d2k_ct_tuple side[2];
    uint64_t pkts[2], bytes[2];
} ct_proc_row;

static int ct_proc_parse(const char *line, ct_proc_row *row) {
    char family[8], proto[8];
    unsigned proto_id;
    if (sscanf(line, "%7s %*s %7s %u", family, proto, &proto_id) != 3 ||
        !((proto_id == 6 && !strcmp(proto,"tcp")) || (proto_id == 17 && !strcmp(proto,"udp"))))
        return 0;
    int af;
    if (!strcmp(family,"ipv4")) af = AF_INET;
    else if (!strcmp(family,"ipv6")) af = AF_INET6;
    else return 0;
    memset(row, 0, sizeof *row);
    const char *p = line;
    for (int i = 0; i < 2; i++) {
        /* TCP state and flags such as [UNREPLIED] can precede each group. */
        p = strstr(p, "src=");
        char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
        d2k_ct_tuple *t = &row->side[i];
        uint64_t sp, dp;
        int consumed = 0;
        if (!p || sscanf(p, "src=%45s dst=%45s %n", src, dst, &consumed) != 2 ||
            inet_pton(af, src, t->src) != 1 || inet_pton(af, dst, t->dst) != 1)
            return 0;
        p += consumed;
        if (!ct_proc_decimal(&p, "sport=", &sp) || sp > UINT16_MAX ||
            !ct_proc_decimal(&p, "dport=", &dp) || dp > UINT16_MAX ||
            !ct_proc_decimal(&p, "packets=", &row->pkts[i]) || !ct_proc_decimal(&p, "bytes=", &row->bytes[i]))
            return 0;
        t->family = af == AF_INET ? 4 : 6;
        t->proto = (uint8_t)proto_id;
        t->sport_be[0] = (uint8_t)(sp >> 8);
        t->sport_be[1] = (uint8_t)sp;
        t->dport_be[0] = (uint8_t)(dp >> 8);
        t->dport_be[1] = (uint8_t)dp;
    }
    return 1;
}

static int ct_server_equal(const d2k_ct_tuple *a, const d2k_ct_tuple *b) {
    return a->family == b->family && a->proto == b->proto &&
           !memcmp(a->dst, b->dst, a->family == 4 ? 4 : 16) &&
           !memcmp(a->dport_be, b->dport_be, 2);
}

static int ct_tuple_equal(const d2k_ct_tuple *a, const d2k_ct_tuple *b) {
    return ct_server_equal(a, b) && !memcmp(a->src, b->src, a->family == 4 ? 4 : 16) &&
           !memcmp(a->sport_be, b->sport_be, 2);
}

static void ct_row_info(const ct_proc_row *row, unsigned i, d2k_ct_info *out) {
    *out = (d2k_ct_info){.orig_pkts=row->pkts[i], .reply_pkts=row->pkts[1-i],
                         .orig_bytes=row->bytes[i], .reply_bytes=row->bytes[1-i],
                         .counters_known=1};
}

static inline int d2k_ct_proc_line_match(const char *line, const d2k_ct_tuple *t, d2k_ct_info *out) {
    ct_proc_row row;
    if (ct_proc_parse(line, &row)) {
        for (unsigned i = 0; i < 2; i++) {
            if (ct_tuple_equal(&row.side[i], t)) { ct_row_info(&row, i, out); return 1; }
        }
    }
    return 0;
}

static inline int ct_proc_server_reply(const char *line, const d2k_ct_tuple *server) {
    ct_proc_row row;
    return ct_proc_parse(line, &row) && ct_server_equal(&row.side[0], server) && row.pkts[1];
}
#endif
