/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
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

static int ct_proc_match(const char *line, const d2k_ct_tuple *t, int server_only, d2k_ct_info *out) {
    char family[8], proto[8];
    unsigned proto_id;
    if (sscanf(line, "%7s %*s %7s %u", family, proto, &proto_id) != 3 ||
        proto_id != t->proto ||
        !((t->family == 4 && !strcmp(family, "ipv4")) || (t->family == 6 && !strcmp(family, "ipv6"))) ||
        !((t->proto == 6 && !strcmp(proto, "tcp")) || (t->proto == 17 && !strcmp(proto, "udp"))))
        return 0;

    int af = t->family == 4 ? AF_INET : AF_INET6;
    size_t addr_len = t->family == 4 ? 4 : 16;
    unsigned sport = (t->sport_be[0] << 8) | t->sport_be[1];
    unsigned dport = (t->dport_be[0] << 8) | t->dport_be[1];
    uint64_t pkts[2], bytes[2];
    int orig = -1;
    const char *p = line;
    for (int i = 0; i < 2; i++) {
        /* TCP state and flags such as [UNREPLIED] can precede each group. */
        p = strstr(p, "src=");
        char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
        uint8_t src_addr[16], dst_addr[16];
        uint64_t sp, dp;
        int consumed = 0;
        if (!p || sscanf(p, "src=%45s dst=%45s %n", src, dst, &consumed) != 2 ||
            inet_pton(af, src, src_addr) != 1 || inet_pton(af, dst, dst_addr) != 1)
            return 0;
        p += consumed;
        if (!ct_proc_decimal(&p, "sport=", &sp) || sp > UINT16_MAX ||
            !ct_proc_decimal(&p, "dport=", &dp) || dp > UINT16_MAX ||
            !ct_proc_decimal(&p, "packets=", &pkts[i]) || !ct_proc_decimal(&p, "bytes=", &bytes[i]))
            return 0;
        if (orig < 0 && dp == dport && !memcmp(dst_addr, t->dst, addr_len) &&
            (server_only ? i == 0 : (sp == sport && !memcmp(src_addr, t->src, addr_len))))
            orig = i;
    }
    if (orig < 0) return 0;
    out->orig_pkts = pkts[orig];
    out->orig_bytes = bytes[orig];
    out->reply_pkts = pkts[1 - orig];
    out->reply_bytes = bytes[1 - orig];
    out->counters_known = 1;
    return 1;
}
static int d2k_ct_proc_line_match(const char *line, const d2k_ct_tuple *t, d2k_ct_info *out) {
    return ct_proc_match(line, t, 0, out);
}

/* 03.12.2026: Discord меняет порт клиента. Сервер — назначение исходной
   стороны записи, пакеты ответа считаются на второй стороне даже при NAT. */
static int ct_proc_server_reply(const char *line, const d2k_ct_tuple *server) {
    d2k_ct_info info;
    return ct_proc_match(line, server, 1, &info) && info.reply_pkts > 0;
}
#endif
