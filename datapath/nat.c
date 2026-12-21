/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* nat.c — контракт и все обоснования в d2k_nat.h.
 *
 * Разбор текстовый и намеренно грубый: строка conntrack — это набор полей
 * `ключ=значение` через пробел, и ПОРЯДОК полей в ней зависит от версии ядра
 * и включённых расширений. Опираться на позицию нельзя; опираемся на имена и
 * на одно свойство, которое держится во всех виденных ядрах: сперва идёт
 * ПРЯМОЙ кортеж, потом ОБРАТНЫЙ, и каждое имя (src/dst/sport/dport)
 * встречается в строке дважды — первый раз прямое, второй обратное.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "d2k_nat.h"
d2k_nat_family_fn d2k_nat_family_hook = d2k_nat_outside_family;

/* "192.168.1.117" -> адрес в сетевом порядке. 0 — не разобралось. */
static int parse_ip4(const char *s, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        if (*s < '0' || *s > '9') { return -1; }
        unsigned b = 0;
        while (*s >= '0' && *s <= '9') {
            b = b * 10 + (unsigned)(*s - '0');
            if (b > 255) { return -1; }
            s++;
        }
        v = (v << 8) | b;
        if (i < 3) {
            if (*s != '.') { return -1; }
            s++;
        }
    }
    if (*s != '\0') { return -1; }
    /* Строка собиралась старшим байтом вперёд — это и есть сетевой порядок. */
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    memcpy(out, b, 4);
    return 0;
}

/* Значение поля `name=` из строки, начиная с позиции from. Возвращает
   указатель на значение внутри копии строки (строка режется на месте) либо
   NULL. *next — откуда продолжать поиск следующего вхождения того же имени. */
static char *field_after(char *s, const char *name, char **next) {
    size_t nl = strlen(name);
    char *p = s;
    while ((p = strstr(p, name)) != NULL) {
        /* Имя обязано начинаться на границе слова: иначе `dport=` нашлось бы
           внутри `sport=` и наоборот. */
        if (p != s && p[-1] != ' ') { p += nl; continue; }
        if (p[nl] != '=') { p += nl; continue; }
        char *v = p + nl + 1;
        char *e = v;
        while (*e && *e != ' ' && *e != '\n') { e++; }
        char saved = *e;
        *e = '\0';
        *next = (saved == '\0') ? e : e + 1;
        return v;
    }
    return NULL;
}

d2k_nat_fn d2k_nat_hook = d2k_nat_outside;

int d2k_nat_outside(const char *path, uint8_t proto,
                    uint32_t src_ip, uint16_t src_port,
                    uint32_t dst_ip, uint16_t dst_port,
                    uint32_t *out_src, uint16_t *out_sport) {
    return d2k_nat_outside_family(path, proto, (const uint8_t *)&src_ip, src_port,
        (const uint8_t *)&dst_ip, dst_port, 4, (uint8_t *)out_src, out_sport);
}

static int parse_address(const char *text, uint8_t family, uint8_t out[16]) {
    memset(out, 0, 16);
    if (family == 6) { return inet_pton(AF_INET6, text, out) == 1 ? 0 : -1; }
    uint32_t v;
    if (parse_ip4(text, &v) != 0) { return -1; }
    memcpy(out, &v, 4);
    return 0;
}

static int parse_port(const char *s, uint8_t bytes[2]) {
    unsigned port = 0;
    if (!s || !*s) return 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return 0;
        port = port * 10 + (unsigned)(*s - '0');
        if (port > 65535) return 0;
    }
    bytes[0] = (uint8_t)(port >> 8);
    bytes[1] = (uint8_t)port;
    return 1;
}

static int take_tuple(char **cursor, d2k_ct_tuple *tuple) {
    char *src = field_after(*cursor, "src", cursor);
    if (!src || parse_address(src,tuple->family,tuple->src)) return 0;
    char *dst = field_after(*cursor, "dst", cursor);
    if (!dst || parse_address(dst,tuple->family,tuple->dst)) return 0;
    char *sport = field_after(*cursor, "sport", cursor);
    if (!parse_port(sport,tuple->sport_be)) return 0;
    char *dport = field_after(*cursor, "dport", cursor);
    return parse_port(dport,tuple->dport_be);
}

static int scan_nat(const char *path, const d2k_ct_tuple *client, d2k_ct_tuple *reply,
                    int require_established) {
    FILE *f = fopen(path, "r");
    if (!f) return 1;
    d2k_ct_tuple best = {0};
    /* Строка conntrack с расширениями на Keenetic доходит до ~400 байт;
       берём с запасом и ДЛИННЫЕ строки пропускаем целиком, а не режем:
       обрезок разобрался бы как другой поток. */
    char line[1024];
    int found = -1;
    /* ЛУЧШАЯ ЗАПИСЬ, А НЕ ПЕРВАЯ. Клиент переиспользует местные порты, а
       conntrack держит закрытые записи ещё десятки секунд — и у старой
       записи того же кортежа внешний порт ДРУГОЙ. Первая попавшаяся давала
       посылку с чужим портом: замерено на роутере Марка 13.09.2026 (клиент
       ушёл с 60639, наша посылка — с 37741, сервер ответил сбросом).
       Выбираем запись с наибольшим ОСТАТКОМ ЖИЗНИ: у живого соединения он
       близок к полному, у закрывающегося — секунды. */
    long best_ttl = -1;
    const char *pname = client->proto == 6 ? "tcp" : client->proto == 17 ? "udp" : NULL;
    if (!pname) { fclose(f); return -1; }

    while (fgets(line, sizeof line, f)) {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] != '\n' && !feof(f)) {
            int c;
            while ((c = fgetc(f)) != EOF && c != '\n') { }
            continue;
        }
        if (!strstr(line, pname)) { continue; }

        char work[1024];
        memcpy(work, line, len + 1);

        char *next = work;
        d2k_ct_tuple orig = {.family=client->family, .proto=client->proto};
        d2k_ct_tuple reverse = orig;
        size_t n = client->family == 4 ? 4 : 16;
        if (!take_tuple(&next, &orig) || memcmp(orig.src,client->src,n) ||
            memcmp(orig.dst,client->dst,n) || memcmp(orig.sport_be,client->sport_be,2) ||
            memcmp(orig.dport_be,client->dport_be,2)) continue;
        if (require_established) {
            unsigned af, proto, ttl;
            char net[8], transport[8], state[16];
            if (sscanf(line,"%7s %u %7s %u %u %15s",net,&af,transport,&proto,&ttl,state)!=6 ||
                strcmp(net,client->family == 4 ? "ipv4" : "ipv6") ||
                af != (client->family == 4 ? 2u : 10u) ||
                strcmp(transport,"tcp") || proto != 6 || strcmp(state,"ESTABLISHED")) continue;
        }
        if (!take_tuple(&next, &reverse)) { found = -1; break; }
        if (require_established) {
            /* A raw reply arrives before zone selection. A second live
             * match or a nondefault zone cannot identify a unique socket. */
            char *zone = strstr(line," zone=");
            if (found == 0 || (zone && strcspn(zone+6," \n") != 1) ||
                (zone && zone[6] != '0') ||
                memcmp(reverse.src,client->dst,n) ||
                memcmp(reverse.sport_be,client->dport_be,2)) {
                found = -1;
                break;
            }
            best = reverse;
            found = 0;
            continue;
        }
        /* Остаток жизни — третье число строки: «ipv4 2 tcp 6 1194 ...».
           Разбираем по позиции ЧИСЕЛ, а не по имени: имени у этого поля в
           строке нет вовсе. */
        long ttl = -1;
        {
            const char *q = line;
            int nums = 0;
            while (*q) {
                while (*q == ' ') { q++; }
                if (*q >= '0' && *q <= '9') {
                    long v = strtol(q, (char **)&q, 10);
                    nums++;
                    if (nums == 3) { ttl = v; break; }
                } else {
                    while (*q && *q != ' ') { q++; }
                }
            }
        }
        if (ttl <= best_ttl && found == 0) { continue; }
        best_ttl = ttl;
        best = reverse;
        found = 0;
    }
    if (ferror(f)) found = -1;
    fclose(f);
    if (!found) *reply = best;
    return found;
}

int d2k_nat_tcp_reply(const char *path, const d2k_ct_tuple *client, d2k_ct_tuple *reply) {
    if (!path || !client || !reply || client->proto != 6 ||
        (client->family != 4 && client->family != 6)) return -1;
    return scan_nat(path, client, reply, 1);
}
d2k_nat_reply_fn d2k_nat_reply_hook = d2k_nat_tcp_reply;

int d2k_nat_outside_family(const char *path, uint8_t proto,
    const uint8_t *src_ip, uint16_t src_port, const uint8_t *dst_ip, uint16_t dst_port,
    uint8_t family, uint8_t *out_src, uint16_t *out_sport) {
    if (!path || !src_ip || !dst_ip || !out_src || !out_sport ||
        (family != 4 && family != 6)) return -1;
    size_t n = family == 4 ? 4 : 16;
    d2k_ct_tuple client = {.family=family, .proto=proto}, reply;
    memcpy(client.src,src_ip,n); memcpy(client.dst,dst_ip,n);
    memcpy(client.sport_be,&src_port,2); memcpy(client.dport_be,&dst_port,2);
    int status = scan_nat(path,&client,&reply,0);
    if (!status) {
        memcpy(out_src,reply.dst,n);
        memcpy(out_sport,reply.dport_be,2);
    }
    return status;
}
