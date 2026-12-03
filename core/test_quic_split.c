/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_quic_split.c — разрез ClientHello на кадры CRYPTO внутри Initial
 * (задача 40): одна функция ядра, которой пользуются и вопрос замера, и
 * исполнитель датапата.
 *
 * Проверяется настоящим пакетом RFC 9001 A.2 (общий test_quic_vector.h) и
 * собственными Initial, запечатанными модулем провода (кадры, которых в
 * векторе нет: PING, ACK, нехватка добивки).
 *
 * Что обязано выполняться:
 *   - длина датаграммы та же, номер пакета тот же, DCID/SCID/токен те же;
 *   - ClientHello, собранный по смещениям, побайтно тот же, имя то же;
 *   - первым кадром идёт ХВОСТ (смещение > 0), имя не лежит целиком ни в одном
 *     кадре — коробка, читающая кадры по одному, его не находит;
 *   - склеенный хвост датаграммы (следующий пакет) переносится как есть;
 *   - не Initial, мусор, кадр, который разбор не знает, нехватка добивки — -1.
 */
#include <stdio.h>
#include <string.h>
#include "d2k_quic.h"
#include "d2k_quicwire.h"
#include "test_quic_vector.h"
#include "test_quic_pq.h"

static int fails;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s (line %d)\n", msg, __LINE__); fails++; } \
                              else { printf("ok   %s\n", msg); } } while (0)

typedef struct { uint64_t off, len; const uint8_t *data; } frame;

/* Расшифровать первый пакет датаграммы и разложить кадры. */
static int open_frames(const uint8_t *p, size_t n, uint8_t *plain, size_t *plain_len,
                       uint64_t *pn, frame *fr, size_t *nfr, size_t *pad, size_t *ping,
                       d2k_qw_hdr *h) {
    if (d2k_qw_hdr_parse(p, n, 0, h) != 0) return -1;
    uint8_t sec[32];
    d2k_qw_keys k;
    if (d2k_qw_initial_secret(h->version, p + h->dcid_off, h->dcid_len, D2K_QW_CLIENT, sec) != 0 ||
        d2k_qw_keys_from_secret(h->version, sec, &k) != 0) return -1;
    if (d2k_qw_open(&k, h, p, 0, plain, plain_len, pn) != 0) return -1;
    *nfr = *pad = *ping = 0;
    for (size_t i = 0; i < *plain_len;) {
        if (plain[i] == 0x00) { (*pad)++; i++; continue; }
        if (plain[i] == 0x01) { (*ping)++; i++; continue; }
        if (plain[i] != 0x06) return -1;
        i++;
        uint64_t off, len; size_t w;
        if (d2k_qw_varint_read(plain + i, *plain_len - i, &off, &w) != 0) return -1;
        i += w;
        if (d2k_qw_varint_read(plain + i, *plain_len - i, &len, &w) != 0) return -1;
        i += w;
        if (len > *plain_len - i) return -1;
        fr[*nfr].off = off; fr[*nfr].len = len; fr[*nfr].data = plain + i;
        (*nfr)++;
        i += (size_t)len;
    }
    return 0;
}

static int name_in_one_frame(const frame *fr, size_t nfr, const char *name) {
    size_t m = strlen(name);
    for (size_t f = 0; f < nfr; f++) {
        for (size_t i = 0; i + m <= fr[f].len; i++) {
            if (memcmp(fr[f].data + i, name, m) == 0) return 1;
        }
    }
    return 0;
}

static void check_v1_vector(void) {
    const uint8_t *in = d2k_test_v1_initial;
    size_t n = sizeof d2k_test_v1_initial;
    uint8_t out[1500];
    size_t out_len = 0;
    CHECK(d2k_quic_initial_split_crypto(in, n, out, sizeof out, &out_len) == 0,
          "RFC 9001 A.2: разрез собрался");
    CHECK(out_len == n, "длина датаграммы та же");

    char a[256], b[256];
    CHECK(d2k_quic_sni(in, n, a, sizeof a) == 0 && d2k_quic_sni(out, out_len, b, sizeof b) == 0 &&
          strcmp(a, b) == 0 && strcmp(b, "example.com") == 0, "имя по смещениям то же");
    uint8_t ch1[1500], ch2[1500];
    size_t l1 = 0, l2 = 0;
    CHECK(d2k_quic_client_hello(in, n, ch1, sizeof ch1, &l1) == 0 &&
          d2k_quic_client_hello(out, out_len, ch2, sizeof ch2, &l2) == 0 &&
          l1 == l2 && memcmp(ch1, ch2, l1) == 0, "ClientHello побайтно тот же");

    uint8_t p1[1500], p2[1500];
    size_t pl1 = 0, pl2 = 0, nf1 = 0, nf2 = 0, pad1 = 0, pad2 = 0, ping1 = 0, ping2 = 0;
    uint64_t pn1 = 99, pn2 = 98;
    frame f1[16], f2[16];
    d2k_qw_hdr h1, h2;
    CHECK(open_frames(in, n, p1, &pl1, &pn1, f1, &nf1, &pad1, &ping1, &h1) == 0 &&
          open_frames(out, out_len, p2, &pl2, &pn2, f2, &nf2, &pad2, &ping2, &h2) == 0,
          "обе датаграммы раскрываются ключами из своего DCID");
    CHECK(pn1 == pn2 && pl1 == pl2, "номер пакета и длина тела те же");
    CHECK(h1.pn_offset == h2.pn_offset && memcmp(in + 1, out + 1, h1.pn_offset - 1) == 0,
          "заголовок до номера пакета тот же (версия, DCID, SCID, токен, длина)");
    CHECK(nf1 == 1 && nf2 == 2, "один кадр CRYPTO стал двумя");
    CHECK(nf2 == 2 && f2[0].off > 0 && f2[1].off == 0 && f2[1].len == f2[0].off &&
          f2[0].off + f2[0].len == f1[0].len, "хвост первым, голова вторым, без дыр и наложений");
    CHECK(name_in_one_frame(f1, nf1, "example.com") && !name_in_one_frame(f2, nf2, "example.com"),
          "имя целиком не лежит ни в одном кадре");
    /* Добивка отдала РОВНО столько, сколько выросли заголовки кадров:
       было 1 + varint(0) + varint(len); стало два таких заголовка. */
    if (nf1 == 1 && nf2 == 2) {
        size_t was = 1 + d2k_qw_varint_len(f1[0].off) + d2k_qw_varint_len(f1[0].len);
        size_t now = 1 + d2k_qw_varint_len(f2[0].off) + d2k_qw_varint_len(f2[0].len) +
                     1 + d2k_qw_varint_len(f2[1].off) + d2k_qw_varint_len(f2[1].len);
        CHECK(ping1 == 0 && ping2 == 0 && pad2 + now == pad1 + was,
              "добивка уменьшилась ровно на рост заголовков кадров");
    }
}

static void check_coalesced_tail(void) {
    uint8_t in[1300];
    memcpy(in, d2k_test_v1_initial, 1200);
    for (size_t i = 1200; i < sizeof in; i++) in[i] = (uint8_t)(i * 7);
    uint8_t out[1500];
    size_t out_len = 0;
    CHECK(d2k_quic_initial_split_crypto(in, sizeof in, out, sizeof out, &out_len) == 0 &&
          out_len == sizeof in && memcmp(out + 1200, in + 1200, 100) == 0,
          "склеенный хвост датаграммы перенесён как есть");
}

static void check_refusals(void) {
    uint8_t out[1500], junk[1200] = {0};
    size_t out_len = 7;
    CHECK(d2k_quic_initial_split_crypto(junk, sizeof junk, out, sizeof out, &out_len) == -1,
          "мусор — отказ");
    CHECK(d2k_quic_initial_split_crypto(d2k_test_v1_initial, 600, out, sizeof out, &out_len) == -1,
          "обрезанная датаграмма — отказ");
    CHECK(d2k_quic_initial_split_crypto(d2k_test_v1_initial, sizeof d2k_test_v1_initial,
                                        out, 1199, &out_len) == -1, "мал буфер — отказ");
    uint8_t bad[1200];
    memcpy(bad, d2k_test_v1_initial, sizeof bad);
    bad[600] ^= 1;
    CHECK(d2k_quic_initial_split_crypto(bad, sizeof bad, out, sizeof out, &out_len) == -1,
          "тег AEAD не сошёлся — отказ, пакет не трогается");
    CHECK(d2k_quic_initial_split_crypto(NULL, 0, out, sizeof out, &out_len) == -1, "NULL — отказ");
}

/* Свой Initial: CRYPTO, затем кадр, который разбор не знает (ACK). */
static void check_unknown_frame(void) {
    uint8_t dcid[8] = {1, 2, 3, 4, 5, 6, 7, 8}, sec[32];
    d2k_qw_keys k;
    CHECK(d2k_qw_initial_secret(D2K_QW_V1, dcid, 8, D2K_QW_CLIENT, sec) == 0 &&
          d2k_qw_keys_from_secret(D2K_QW_V1, sec, &k) == 0, "ключи");
    uint8_t body[1100];
    memset(body, 0, sizeof body);
    size_t b = 0;
    body[b++] = 0x06; body[b++] = 0x00; body[b++] = 0x40; body[b++] = 40;
    for (int i = 0; i < 40; i++) body[b++] = (uint8_t)i;
    body[b++] = 0x02; body[b++] = 0; body[b++] = 0; body[b++] = 0; body[b++] = 0; /* ACK */
    uint8_t hdr[64], pkt[1500], out[1500];
    size_t hl = d2k_qw_long_hdr(hdr, sizeof hdr, D2K_QW_V1, D2K_QW_LT_INITIAL, dcid, 8, NULL, 0,
                                2, sizeof body);
    size_t pl = d2k_qw_seal(&k, 1, hdr, hl, 0, 2, body, sizeof body, pkt, sizeof pkt);
    size_t out_len = 0;
    CHECK(pl > 0 && d2k_quic_initial_split_crypto(pkt, pl, out, sizeof out, &out_len) == -1,
          "кадр, который разбор не знает, — отказ (не выбрасываем чужое)");
    /* Имя есть, но без добивки места под второй кадр нет. ClientHello —
       настоящий, из вектора RFC 9001 A.2. */
    uint8_t ch[1500], tight[1500];
    size_t chl = 0, t = 0;
    CHECK(d2k_quic_client_hello(d2k_test_v1_initial, sizeof d2k_test_v1_initial, ch, sizeof ch,
                                &chl) == 0, "ClientHello вектора");
    tight[t++] = 0x06; tight[t++] = 0x00;
    t += d2k_qw_varint_write(tight + t, sizeof tight - t, chl);
    memcpy(tight + t, ch, chl); t += chl;
    hl = d2k_qw_long_hdr(hdr, sizeof hdr, D2K_QW_V1, D2K_QW_LT_INITIAL, dcid, 8, NULL, 0, 2, t);
    pl = d2k_qw_seal(&k, 1, hdr, hl, 0, 2, tight, t, pkt, sizeof pkt);
    CHECK(pl > 0 && d2k_quic_initial_split_crypto(pkt, pl, out, sizeof out, &out_len) == -1,
          "имя есть, добивки под заголовок второго кадра нет — отказ, а не датаграмма длиннее");
    /* С добивкой, но без имени: резать нечего — разрез вне имени никто не
       мерил (задача 40, круг 1, I1). Отказ «имени нет», а не догадка. */
    uint8_t roomy[200];
    memset(roomy, 0, sizeof roomy);
    roomy[0] = 0x06; roomy[1] = 0x00; roomy[2] = 56; /* 56 байт без ClientHello */
    for (int i = 0; i < 56; i++) roomy[3 + i] = (uint8_t)(i + 1);
    roomy[59] = 0x01; /* PING */
    hl = d2k_qw_long_hdr(hdr, sizeof hdr, D2K_QW_V1, D2K_QW_LT_INITIAL, dcid, 8, NULL, 0, 2,
                         sizeof roomy);
    pl = d2k_qw_seal(&k, 1, hdr, hl, 5, 2, roomy, sizeof roomy, pkt, sizeof pkt);
    CHECK(pl > 0 && d2k_quic_initial_split_crypto(pkt, pl, out, sizeof out, &out_len) ==
          D2K_QUIC_SPLIT_NO_NAME, "без имени в датаграмме — отказ «имени нет»");
}

/* ClientHello размера Chrome с ML-KEM: две датаграммы, имя во второй. */
static void check_name_in_second_datagram(void) {
    uint8_t d1[1500], d2[1500], out[1500];
    size_t l1 = 0, l2 = 0, out_len = 0;
    CHECK(d2k_test_pq_initials("example.com", d1, &l1, d2, &l2) == 0 && l1 == 1200 && l2 == 1200,
          "fixture: две Initial-датаграммы по 1200");
    char name[64];
    CHECK(d2k_quic_sni(d1, l1, name, sizeof name) != 0, "в первой датаграмме имени нет");
    d2k_quic_assembly a;
    d2k_quic_assembly_init(&a);
    int r1 = d2k_quic_assembly_feed(&a, d1, l1, name, sizeof name);
    int r2 = d2k_quic_assembly_feed(&a, d2, l2, name, sizeof name);
    CHECK(r1 == 0 && r2 == 1 && !strcmp(name, "example.com"),
          "fixture настоящий: имя собирается только из обеих датаграмм");
    /* ЦЕЛОЕ ПРИВЕТСТВИЕ — НЕ ТО ЖЕ, ЧТО ИМЯ (задача 66). Chrome переставляет
       расширения: имя бывает в первой датаграмме, а приветствие кончается во
       второй. Снимок по имени уходил обрывком (поле 15.10.2026: пачка из
       одной датаграммы в 1206 байт «не складывается»). */
    {
        uint8_t f1[1500], f2[1500];
        size_t fl1 = 0, fl2 = 0;
        CHECK(d2k_test_pq_initials_sni_first("example.com", f1, &fl1, f2, &fl2) == 0,
              "fixture: имя в первой датаграмме");
        d2k_quic_assembly b;
        d2k_quic_assembly_init(&b);
        char nm[64];
        int q1 = d2k_quic_assembly_feed(&b, f1, fl1, nm, sizeof nm);
        CHECK(q1 == 1 && !strcmp(nm, "example.com"), "имя собралось из первой датаграммы");
        CHECK(!d2k_quic_assembly_complete(&b), "приветствие объявлено целым по одному имени");
        int q2 = d2k_quic_assembly_feed(&b, f2, fl2, nm, sizeof nm);
        CHECK(q2 == 1 && d2k_quic_assembly_complete(&b),
              "приветствие не объявлено целым после последней датаграммы");
        CHECK(d2k_quic_assembly_complete(&a), "целое приветствие (имя во второй) не признано целым");
    }
    CHECK(d2k_quic_initial_split_crypto(d1, l1, out, sizeof out, &out_len) ==
          D2K_QUIC_SPLIT_NO_NAME, "первая датаграмма без имени: разрез отказан");
    CHECK(d2k_quic_initial_split_crypto(d2, l2, out, sizeof out, &out_len) != 0,
          "вторая датаграмма (поток не с нуля): разрез не выдумывается");
}

int main(void) {
    check_v1_vector();
    check_coalesced_tail();
    check_refusals();
    check_unknown_frame();
    check_name_in_second_datagram();
    if (fails) { printf("ПРОВАЛОВ: %d\n", fails); return 1; }
    puts("QUIC split CRYPTO: passed");
    return 0;
}
