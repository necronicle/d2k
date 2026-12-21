/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include "http_compose.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* Приманка — целый запрос с чужим именем (как у заготовок и TLS-поиска):
   сервер её отбросит по сумме/номеру, коробка без проверки прочтёт. */
static const char decoy_request[] =
    "GET / HTTP/1.1\r\nHost: " D2K_HTTP_DECOY "\r\n\r\n";

static int addf(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
    if (*pos >= cap) { return -1; }
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos) { return -1; }
    *pos += (size_t)n;
    return 0;
}

/* Допустимые для HTTP якоря разреза. record_end — только TLS. */
static int anchor_ok(const char *a) {
    return !strcmp(a, "payload_start") || !strcmp(a, "sni_start") ||
           !strcmp(a, "sni_end") || !strcmp(a, "hello_middle") ||
           !strcmp(a, "sni_middle") || !strcmp(a, "sld_middle");
}

static int add_why(char *why, size_t whycap, const char *s) {
    if (!why || !whycap) { return 0; }
    size_t n = strlen(why);
    if (n >= whycap - 1) { return 0; }
    snprintf(why + n, whycap - n, "%s%s", n ? "; " : "", s);
    return 0;
}

int d2k_http_compose_plan(const d2k_http_props *p, const uint8_t id[16],
                          char *buf, size_t cap, char *why, size_t whycap) {
    if (!p || !id || !buf || !cap) { return -1; }
    if (why && whycap) { why[0] = '\0'; }

    int h1 = p->host_single_segment == D2K_HTTP_PROP_YES;
    int h2 = p->arrival_order       == D2K_HTTP_PROP_YES;
    int h3 = p->no_checksum_check   == D2K_HTTP_PROP_YES;
    int h4 = p->ignores_seq         == D2K_HTTP_PROP_YES;

    /* Разрез нужен, если Host читается одним сегментом (H1) или если коробка
       склеивает по порядку прихода (H2) — тогда без разреза нечего
       переставлять. Приманка (H3/H4) применяется к целому или разрезанному
       запросу по тем же свойствам. */
    int use_split = h1 || h2;
    int use_reverse = h2;
    const char *poison = NULL;
    if (h3) { poison = "badsum"; }
    else if (h4) { poison = "seqshift=-66000"; }
    int use_fake = poison != NULL;

    if (!use_split && !use_reverse && !use_fake) { return 0; }

    const char *anchor = p->winning_anchor[0] ? p->winning_anchor : "sni_middle";
    if (!anchor_ok(anchor)) { return -1; }

    size_t pos = 0;
    char idhex[33];
    for (int i = 0; i < 16; i++) { snprintf(idhex + 2 * i, 3, "%02x", id[i]); }

    if (addf(buf, cap, &pos, "d2k-plan 1 11\nid %s\nproto tcp http\n", idhex) != 0) { return -1; }

    if (use_fake) {
        if (addf(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
        for (size_t i = 0; i < sizeof decoy_request - 1; i++) {
            if (addf(buf, cap, &pos, "%02x", (unsigned char)decoy_request[i]) != 0) { return -1; }
        }
        if (addf(buf, cap, &pos, "\npoison 1 %s\n", poison) != 0) { return -1; }
        if (addf(buf, cap, &pos,
                 "fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n") != 0) { return -1; }
    }
    if (use_split) {
        if (addf(buf, cap, &pos, "split %s +0\n", anchor) != 0) { return -1; }
    }
    if (use_reverse) {
        /* Та же пауза между кусками, что у вопроса порядка в TLS-поиске. */
        if (addf(buf, cap, &pos, "order reverse\npace 12000\n") != 0) { return -1; }
    }

    /* Происхождение: только то, что реально вошло в план. */
    if (h1) { add_why(why, whycap, "H1 host_single_segment -> split"); }
    if (h2) { add_why(why, whycap, "H2 arrival_order -> order reverse"); }
    if (h3) { add_why(why, whycap, "H3 no_checksum_check -> fake badsum"); }
    if (h4) { add_why(why, whycap, "H4 ignores_seq -> fake seqshift"); }
    /* H5 не меняет байты плана (план действует на каждый запрос), но
       объясняет, почему одного плана на имя достаточно: переинспекция
       каждого keep-alive подзапроса — тоже измеренное свойство. */
    if (p->keepalive_reinspect == D2K_HTTP_PROP_YES) {
        add_why(why, whycap, "H5 keepalive_reinspect -> каждый подзапрос защищён");
    }
    return 1;
}

size_t d2k_http_compose_candidates(const d2k_http_props *p,
                                   char keys[][40], size_t max) {
    if (!p || !keys || !max) { return 0; }
    size_t n = 0;
#define PUT(...) do { if (n < max) { snprintf(keys[n++], 40, __VA_ARGS__); } } while (0)
    const char *anchor = p->winning_anchor[0] ? p->winning_anchor : "sni_middle";
    int h1 = p->host_single_segment == D2K_HTTP_PROP_YES;
    int h2 = p->arrival_order       == D2K_HTTP_PROP_YES;
    int h3 = p->no_checksum_check   == D2K_HTTP_PROP_YES;
    int h4 = p->ignores_seq         == D2K_HTTP_PROP_YES;

    if (!h1) {
        /* H1 не подтверждён: очередь начинается с замера на середине имени
           (те же свободные формы, что задаёт зонд), затем — ещё не
           проверенные якоря и их сочетания. Всё из модели свойств, а не из
           фиксированной лестницы. */
        PUT("split");
        PUT("disorder");
        PUT("fake-badsum");
        PUT("fake-seqshift");
        PUT("split:sld_middle");
        PUT("disorder:sld_middle");
        PUT("split:hello_middle");
        PUT("fake-badsum:sld_middle");
        PUT("fake-seqshift:sld_middle");
    } else {
        /* H1 подтверждён на winning_anchor: собираем из подтверждённых
           свойств на этом якоре, от простого к составному. */
        if (h2) { PUT("disorder:%s", anchor); }
        if (h3) { PUT("fake-badsum:%s", anchor); }
        if (h4) { PUT("fake-seqshift:%s", anchor); }
    }
#undef PUT
    return n;
}
