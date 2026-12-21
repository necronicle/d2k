/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_tls12.c — проверка клиента TLS 1.2 без сети.
 *
 * Сетевую часть проверяет лаборатория: там есть настоящий сервер и настоящая
 * коробка. Здесь проверяется то, что на живом сервере проявляется ОДНОЙ
 * строкой «метка не сошлась» и ищется потом часами: развёртка ключей.
 */
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/socket.h>

#include "d2k_tls12.h"
#include "d2k_tls13core.h"

static int fails;

static void check(int ok, const char *what) {
    if (!ok) { printf("ПРОВАЛ: %s\n", what); fails++; }
}

/* ВЕКТОР ИЗ ПЕРВОИСТОЧНИКА, А НЕ ИЗ СВОЕГО ЖЕ ВЫВОДА.
 *
 * PRF на SHA-256 (RFC 5246 §5) проверяется опубликованным вектором для
 * TLS 1.2: если сверять с тем, что напечатала своя же реализация, тест
 * подтвердит любую ошибку, лишь бы она была устойчивой. */
static void test_prf_vector(void) {
    static const unsigned char secret[16] = {
        0x9b,0xbe,0x43,0x6b,0xa9,0x40,0xf0,0x17,0xb1,0x76,0x52,0x84,0x9a,0x71,0xdb,0x35
    };
    static const unsigned char seed[16] = {
        0xa0,0xba,0x9f,0x93,0x6c,0xda,0x31,0x18,0x27,0xa6,0xf7,0x96,0xff,0xd5,0x19,0x8c
    };
    static const unsigned char want[100] = {
        0xe3,0xf2,0x29,0xba,0x72,0x7b,0xe1,0x7b,0x8d,0x12,0x26,0x20,0x55,0x7c,0xd4,0x53,
        0xc2,0xaa,0xb2,0x1d,0x07,0xc3,0xd4,0x95,0x32,0x9b,0x52,0xd4,0xe6,0x1e,0xdb,0x5a,
        0x6b,0x30,0x17,0x91,0xe9,0x0d,0x35,0xc9,0xc9,0xa4,0x6b,0x4e,0x14,0xba,0xf9,0xaf,
        0x0f,0xa0,0x22,0xf7,0x07,0x7d,0xef,0x17,0xab,0xfd,0x37,0x97,0xc0,0x56,0x4b,0xab,
        0x4f,0xbc,0x91,0x66,0x6e,0x9d,0xef,0x9b,0x97,0xfc,0xe3,0x4f,0x79,0x67,0x89,0xba,
        0xa4,0x80,0x82,0xd1,0x22,0xee,0x42,0xc5,0xa7,0x2e,0x5a,0x51,0x10,0xff,0xf7,0x01,
        0x87,0x34,0x7b,0x66
    };
    unsigned char got[100];
    d2k_tls12_prf_for_test(secret, sizeof secret, "test label", seed, sizeof seed,
                           got, sizeof got);
    check(memcmp(got, want, sizeof want) == 0,
          "PRF не сошёлся с опубликованным вектором — ключи будут неверны, "
          "а проявится это «меткой, которая не сошлась» на живом сервере");
}

/* Длина запрашивается любая, а не кратная блоку хеша: последний блок
   обрезается, и ошибка здесь дала бы верные первые 32 байта и мусор дальше —
   то есть верный client_write_key при неверной соли. */
static void test_prf_partial_block(void) {
    static const unsigned char secret[4] = {1, 2, 3, 4};
    static const unsigned char seed[4] = {5, 6, 7, 8};
    unsigned char full[64], part[40];
    d2k_tls12_prf_for_test(secret, sizeof secret, "key expansion", seed, sizeof seed,
                           full, sizeof full);
    d2k_tls12_prf_for_test(secret, sizeof secret, "key expansion", seed, sizeof seed,
                           part, sizeof part);
    check(memcmp(full, part, sizeof part) == 0,
          "короткая развёртка PRF не совпала с началом длинной");
}

/* Два соединения одновременно собирают ClientHello с разными SNI; барьер
 * между сборкой и отправкой заставляет обе сборки закончиться до первой
 * отправки. Общий статический буфер дал бы обоим одно и то же приветствие. */
static pthread_mutex_t bar_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t bar_cv = PTHREAD_COND_INITIALIZER;
static int bar_n;

static void test_barrier(void) {
    pthread_mutex_lock(&bar_mu);
    bar_n++;
    if (bar_n >= 2) {
        pthread_cond_broadcast(&bar_cv);
    } else {
        while (bar_n < 2) { pthread_cond_wait(&bar_cv, &bar_mu); }
    }
    pthread_mutex_unlock(&bar_mu);
}

struct conn_arg { int fd; const char *sni; };

static void *conn_thread(void *p) {
    struct conn_arg *a = p;
    d2k_tls12 *t = NULL;
    char err[128];
    if (d2k_tls12_connect(a->fd, a->sni, 3000, 0, &t, err, sizeof err) == 0) {
        d2k_tls12_free(t);
    }
    return NULL;
}

static int has_str(const unsigned char *b, size_t n, const char *s) {
    size_t m = strlen(s);
    for (size_t i = 0; i + m <= n; i++) {
        if (memcmp(b + i, s, m) == 0) { return 1; }
    }
    return 0;
}

static void test_clienthello_not_shared(void) {
    const char *snia = "alpha-aaaa.example.com", *snib = "bravo-b.example.org";
    d2k_tls12_test_barrier = test_barrier;
    for (int it = 0; it < 200; it++) {
        int sa[2], sb[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sa) != 0 ||
            socketpair(AF_UNIX, SOCK_STREAM, 0, sb) != 0) {
            check(0, "socketpair");
            return;
        }
        bar_n = 0;
        struct conn_arg aa = { sa[0], snia }, ab = { sb[0], snib };
        pthread_t ta, tb;
        pthread_create(&ta, NULL, conn_thread, &aa);
        pthread_create(&tb, NULL, conn_thread, &ab);
        unsigned char ba[2048], bb[2048];
        ssize_t na = recv(sa[1], ba, sizeof ba, 0);
        ssize_t nb = recv(sb[1], bb, sizeof bb, 0);
        int ok = na > 5 && nb > 5 &&
                 has_str(ba, (size_t)na, snia) && !has_str(ba, (size_t)na, snib) &&
                 has_str(bb, (size_t)nb, snib) && !has_str(bb, (size_t)nb, snia);
        close(sa[1]); close(sb[1]);
        pthread_join(ta, NULL);
        pthread_join(tb, NULL);
        close(sa[0]); close(sb[0]);
        if (!ok) {
            check(0, "ClientHello двух параллельных соединений общий: SNI чужого соединения");
            break;
        }
    }
    d2k_tls12_test_barrier = NULL;
}

/* ОБЕ ВЕРСИИ В ОДНОМ ПРИВЕТСТВИИ (поле 07.10.2026: сервера «только 1.2»
 * отвечали зонду 1.3 тревогой 70). С offer_tls12 приветствие предлагает
 * 0304 и 0303, шифры 1.2 и secp256r1; без него — прежнее, только 1.3. По
 * ServerHello версия определяется supported_versions, а без него — 1.2. */
static int has_bytes(const uint8_t *b, size_t n, const uint8_t *pat, size_t pn) {
    for (size_t i = 0; i + pn <= n; i++) { if (!memcmp(b + i, pat, pn)) return 1; }
    return 0;
}

static void test_offer_tls12(void) {
    uint8_t pub[32] = {1}, rnd[32] = {2}, ch[2048];
    d2k_t13_ch_opts o;
    memset(&o, 0, sizeof o);
    o.sni = "example.test"; o.pub = pub; o.random = rnd; o.session_id_len = 32;
    static const uint8_t v13only[] = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04};
    static const uint8_t vboth[] = {0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03};
    static const uint8_t suites12[] = {0x00, 0x06, 0x13, 0x01, 0xc0, 0x2b, 0xc0, 0x2f};
    static const uint8_t groups[] = {0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17};
    size_t n = d2k_t13_ch_build(&o, ch, sizeof ch);
    check(n > 0 && has_bytes(ch, n, v13only, sizeof v13only) && !has_bytes(ch, n, vboth, sizeof vboth),
          "без offer_tls12 приветствие изменилось");
    o.offer_tls12 = 1;
    n = d2k_t13_ch_build(&o, ch, sizeof ch);
    check(n > 0 && has_bytes(ch, n, vboth, sizeof vboth), "offer_tls12: нет 0304+0303 в supported_versions");
    check(has_bytes(ch, n, suites12, sizeof suites12), "offer_tls12: нет шифров c02b/c02f");
    check(has_bytes(ch, n, groups, sizeof groups), "offer_tls12: нет secp256r1 в группах");

    /* ServerHello: тип, длина, версия 0303, random, sid 0, шифр, сжатие. */
    uint8_t sh[64];
    size_t q = 0;
    sh[q++] = 2; sh[q++] = 0; sh[q++] = 0; sh[q++] = 0;
    sh[q++] = 3; sh[q++] = 3; memset(sh + q, 7, 32); q += 32;
    sh[q++] = 0; sh[q++] = 0xc0; sh[q++] = 0x2f; sh[q++] = 0;
    size_t bare = q;
    check(d2k_t13_sh_version(sh, bare) == 0x0303, "ServerHello без расширений не прочитан как 1.2");
    sh[q++] = 0; sh[q++] = 6;                            /* расширения: 6 байт */
    sh[q++] = 0; sh[q++] = 0x2b; sh[q++] = 0; sh[q++] = 2; sh[q++] = 3; sh[q++] = 4;
    check(d2k_t13_sh_version(sh, q) == 0x0304, "supported_versions 0304 не прочитан как 1.3");
    check(d2k_t13_sh_version(sh, 10) == 0, "обрезанный ServerHello не отвергнут");
}

int main(void) {
    printf("TLS 1.2: проверки без сети\n");
    test_prf_vector();
    test_offer_tls12();
    test_prf_partial_block();
    test_clienthello_not_shared();
    if (fails) { printf("TLS 1.2: ПРОВАЛОВ %d\n", fails); return 1; }
    printf("TLS 1.2: все проверки прошли\n");
    return 0;
}
