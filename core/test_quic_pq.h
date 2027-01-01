/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_quic_pq.h — клиентский Initial размера Chrome с постквантовым
 * key_share: ClientHello не помещается в одну датаграмму, и server_name
 * (перестановка расширений Chrome) лежит во ВТОРОЙ. Задача 40, круг 1:
 * исполнитель разреза CRYPTO обязан отказать на первой датаграмме — имени
 * в ней нет, а такой разрез никто не мерил.
 *
 * Только для тестов: собирается модулем провода (d2k_quicwire.h) с общим
 * DCID, номера пакетов 0 и 1, каждая датаграмма добита до 1200 байт. */
#ifndef D2K_TEST_QUIC_PQ_H
#define D2K_TEST_QUIC_PQ_H

#include <stdint.h>
#include <string.h>
#include "d2k_quicwire.h"

#define D2K_TEST_PQ_CUT 1000u /* где кончается CRYPTO первой датаграммы */

/* sni_first — server_name ПЕРВЫМ, key_share последним: Chrome переставляет
   расширения, и имя бывает в первой датаграмме при неполном приветствии. */
static inline size_t d2k_test_pq_hello_order(uint8_t *ch, size_t cap, const char *name,
                                      int sni_first);
static inline size_t d2k_test_pq_hello(uint8_t *ch, size_t cap, const char *name) {
    return d2k_test_pq_hello_order(ch, cap, name, 0);
}
static inline size_t d2k_test_pq_hello_order(uint8_t *ch, size_t cap, const char *name,
                                      int sni_first) {
    size_t m = strlen(name), n = 0;
    size_t ks = 1220; /* key_share X25519MLKEM768: 1216 байт ключа + заголовки */
    size_t sni_ext = 2 + 2 + 2 + 1 + 2 + m;
    size_t exts = 4 + ks + sni_ext;
    size_t body = 2 + 32 + 1 + 4 + 2 + 2 + exts;
    if (cap < 4 + body) return 0;
    ch[n++] = 0x01;
    ch[n++] = (uint8_t)(body >> 16); ch[n++] = (uint8_t)(body >> 8); ch[n++] = (uint8_t)body;
    ch[n++] = 0x03; ch[n++] = 0x03;
    for (int i = 0; i < 32; i++) ch[n++] = (uint8_t)(0x40 + i);
    ch[n++] = 0;                                        /* session id */
    ch[n++] = 0; ch[n++] = 2; ch[n++] = 0x13; ch[n++] = 0x01; /* cipher suites */
    ch[n++] = 1; ch[n++] = 0;                           /* compression */
    ch[n++] = (uint8_t)(exts >> 8); ch[n++] = (uint8_t)exts;
    for (int pass = 0; pass < 2; pass++) {
        if ((pass == 0) != (sni_first != 0)) {
            ch[n++] = 0x00; ch[n++] = 0x33;                 /* key_share */
            ch[n++] = (uint8_t)(ks >> 8); ch[n++] = (uint8_t)ks;
            memset(ch + n, 0x5a, ks); n += ks;
        } else {
            ch[n++] = 0x00; ch[n++] = 0x00;                 /* server_name */
            ch[n++] = (uint8_t)((sni_ext - 4) >> 8); ch[n++] = (uint8_t)(sni_ext - 4);
            ch[n++] = (uint8_t)((m + 3) >> 8); ch[n++] = (uint8_t)(m + 3);
            ch[n++] = 0;
            ch[n++] = (uint8_t)(m >> 8); ch[n++] = (uint8_t)m;
            memcpy(ch + n, name, m); n += m;
        }
    }
    return n;
}

/* A synthetic ECH offer. Optional TLS padding moves the last extension
   across the per-flow prefix without changing the datagram sizes. */
static inline size_t d2k_test_pq_ech_hello(uint8_t *ch, size_t cap, const char *name,
                                           size_t total, int sni_first) {
    static const uint8_t ech[] = {0xfe,0x0d,0,11, 0,0,1,0,1,42,0,0,0,1,0};
    const size_t off = 4 + 2 + 32 + 1 + 4 + 2; /* extension length in fixture */
    size_t n = d2k_test_pq_hello_order(ch, cap, name, sni_first);
    if (!n) return 0;
    if (!total) total = n + sizeof ech;
    if (total > cap || total > 65535 || total < n + sizeof ech) return 0;
    size_t extra = total - n - sizeof ech;
    if (extra && extra < 4) return 0;
    uint8_t *p = ch + off + 2;
    memmove(p + (total - n), p, n - off - 2);
    memcpy(p, ech, sizeof ech);
    if (extra) {
        p += sizeof ech;
        p[0] = 0; p[1] = 21;
        p[2] = (uint8_t)((extra-4) >> 8); p[3] = (uint8_t)(extra-4);
        memset(p+4, 0, extra-4);
    }
    ch[2] = (uint8_t)((total-4) >> 8); ch[3] = (uint8_t)(total-4);
    ch[off] = (uint8_t)((total-off-2) >> 8); ch[off+1] = (uint8_t)(total-off-2);
    return total;
}

/* Одна Initial-датаграмма с кадром CRYPTO [off, off+len), добитая до 1200. */
static inline size_t d2k_test_pq_dgram(const uint8_t dcid[8], uint64_t pn, uint64_t off,
                                const uint8_t *data, size_t len, uint8_t *out, size_t cap) {
    uint8_t sec[32], body[1200], hdr[64];
    d2k_qw_keys k;
    if (d2k_qw_initial_secret(D2K_QW_V1, dcid, 8, D2K_QW_CLIENT, sec) != 0 ||
        d2k_qw_keys_from_secret(D2K_QW_V1, sec, &k) != 0) return 0;
    size_t b = 0;
    memset(body, 0, sizeof body);
    body[b++] = 0x06;
    b += d2k_qw_varint_write(body + b, sizeof body - b, off);
    b += d2k_qw_varint_write(body + b, sizeof body - b, len);
    if (b + len > sizeof body) return 0;
    memcpy(body + b, data, len);
    b += len;
    /* 1 + 4 + 1 + 8 (DCID) + 1 + 8 (SCID) + 1 (токен) + 2 (длина) + 4 (номер)
       + 16 (тег) = 46 байт сверх тела. */
    size_t plain = 1200 - 46;
    if (b > plain) return 0;
    static const uint8_t scid[8] = {7, 7, 7, 7, 7, 7, 7, 7};
    size_t hl = d2k_qw_long_hdr(hdr, sizeof hdr, D2K_QW_V1, D2K_QW_LT_INITIAL, dcid, 8,
                                scid, 8, 4, plain);
    if (!hl) return 0;
    return d2k_qw_seal(&k, 1, hdr, hl, pn, 4, body, plain, out, cap);
}

static inline int d2k_test_pq_initials_order(const char *name, int sni_first,
                                      uint8_t *d1, size_t *l1,
                                      uint8_t *d2, size_t *l2);
/* Normal browser QUIC flight with an explicit ALPN, including the length
   prefix of the protocol list and of each protocol. */
static inline int d2k_test_pq_alpn(const char *name, const char *proto, int sni_first,
                                  uint8_t *a, size_t *na, uint8_t *b, size_t *nb) {
    static const uint8_t dcid[8]={0xd1,0x2a,3,4,5,6,7,8};
    uint8_t ch[2048];
    const size_t off=4+2+32+1+4+2;
    size_t n=d2k_test_pq_hello_order(ch,sizeof ch,name,sni_first), len=strlen(proto);
    if (n<=D2K_TEST_PQ_CUT || !len || len>251 || n+7+len>sizeof ch) return -1;
    ch[n++]=0;ch[n++]=16;ch[n++]=0;ch[n++]=(uint8_t)(len+3);
    ch[n++]=0;ch[n++]=(uint8_t)(len+1);ch[n++]=(uint8_t)len;
    memcpy(ch+n,proto,len);n+=len;
    ch[off]=(uint8_t)((n-off-2)>>8);ch[off+1]=(uint8_t)(n-off-2);
    ch[2]=(uint8_t)((n-4)>>8);ch[3]=(uint8_t)(n-4);
    *na=d2k_test_pq_dgram(dcid,0,0,ch,D2K_TEST_PQ_CUT,a,1500);
    *nb=d2k_test_pq_dgram(dcid,1,D2K_TEST_PQ_CUT,ch+D2K_TEST_PQ_CUT,n-D2K_TEST_PQ_CUT,b,1500);
    return (*na && *nb) ? 0 : -1;
}
/* Обе датаграммы: первая без имени, вторая с ним. 0 — собрано. */
static inline int d2k_test_pq_initials(const char *name, uint8_t *d1, size_t *l1,
                                uint8_t *d2, size_t *l2) {
    return d2k_test_pq_initials_order(name, 0, d1, l1, d2, l2);
}
/* Имя в ПЕРВОЙ датаграмме, приветствие целиком — только с обеими. */
static inline int d2k_test_pq_initials_sni_first(const char *name, uint8_t *d1, size_t *l1,
                                          uint8_t *d2, size_t *l2) {
    return d2k_test_pq_initials_order(name, 1, d1, l1, d2, l2);
}
static inline int d2k_test_pq_initials_order(const char *name, int sni_first,
                                      uint8_t *d1, size_t *l1,
                                      uint8_t *d2, size_t *l2) {
    static const uint8_t dcid[8] = {0xd1, 0x2a, 3, 4, 5, 6, 7, 8};
    uint8_t ch[2048];
    size_t chl = d2k_test_pq_hello_order(ch, sizeof ch, name, sni_first);
    if (chl <= D2K_TEST_PQ_CUT) return -1;
    *l1 = d2k_test_pq_dgram(dcid, 0, 0, ch, D2K_TEST_PQ_CUT, d1, 1500);
    *l2 = d2k_test_pq_dgram(dcid, 1, D2K_TEST_PQ_CUT, ch + D2K_TEST_PQ_CUT,
                            chl - D2K_TEST_PQ_CUT, d2, 1500);
    return (*l1 && *l2) ? 0 : -1;
}

#endif
