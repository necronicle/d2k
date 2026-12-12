/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_wireplan.c — что утверждается про программу отправки.
 *
 * Утверждение одно: программа описывает ПРОВОД, а не приём. Значит проверяем
 * не «работает ли split», а то, что можно сказать про любой поток байтов:
 * байты возвращаются ровно те, что в программе; диапазон не может выйти за
 * присланное; перекрытие выразимо и названо; дыра названа дырой.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include "d2k_wireplan.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

/* (1) Литерал отдаётся ровно своими байтами, и его нет в потоке клиента. */
static void test_literal_exact(void) {
    static const uint8_t fake[] = {0x16, 0x03, 0x01, 0xde, 0xad};
    d2k_wire_program p;
    CHECK(d2k_wire_reset(&p, "литерал") == 0, "программа не сбросилась");
    CHECK(d2k_wire_literal(&p, fake, sizeof fake, 0) == 0, "литерал не добавился");
    CHECK(p.n == 1, "сегментов не столько, сколько добавили");
    size_t len = 0; int32_t off = 0;
    const uint8_t *b = d2k_wire_bytes(&p, 0, NULL, 0, &len, &off);
    CHECK(b != NULL && len == sizeof fake, "литерал не отдался");
    CHECK(b && memcmp(b, fake, sizeof fake) == 0, "байты литерала изменились");
    CHECK(off == -1, "литерал получил место в потоке клиента");
    /* Пустой и слишком длинный литерал — отказ, а не тихая обрезка. */
    CHECK(d2k_wire_literal(&p, fake, 0, 0) < 0, "пустой литерал принят");
}

/* (2) Диапазон потока не может выйти за присланное: иначе мы «читаем» байты,
 * которых клиент не отправлял. */
static void test_stream_bounds(void) {
    static const uint8_t stream[100] = {0};
    d2k_wire_program p;
    d2k_wire_reset(&p, "границы");
    CHECK(d2k_wire_stream(&p, 10, 40, 0) == 0, "диапазон не добавился");
    size_t len = 0; int32_t off = 0;
    CHECK(d2k_wire_bytes(&p, 0, stream, sizeof stream, &len, &off) == stream + 10,
          "диапазон отдался не с той позиции");
    CHECK(len == 40 && off == 10, "границы диапазона искажены");
    d2k_wire_reset(&p, "за пределами");
    d2k_wire_stream(&p, 90, 40, 0);
    CHECK(d2k_wire_bytes(&p, 0, stream, sizeof stream, &len, &off) == NULL,
          "диапазон за пределами потока отдан как настоящий");
}

/* (3) ПЕРЕКРЫТИЕ ВЫРАЗИМО: второй сегмент начинается левее конца первого. Это
 * и есть перезапись — то, чего «датапат не умел». Здесь проверяется, что форма
 * это описывает и что покрытие при этом сплошное, а перекрытие названо числом. */
static void test_overlap_expressible(void) {
    static const uint8_t stream[100] = {0};
    d2k_wire_program p;
    d2k_wire_reset(&p, "перезапись: второй сегмент перекрывает хвост первого");
    CHECK(d2k_wire_stream(&p, 0, 60, 0) == 0, "первый сегмент не добавился");
    CHECK(d2k_wire_stream(&p, 40, 60, 1000) == 0, "перекрывающий сегмент не добавился");
    size_t cov = 0, ovl = 0;
    int rc = d2k_wire_coverage(&p, sizeof stream, &cov, &ovl);
    /* Перекрытие при возрастающих началах — НЕ нарушение порядка: это и есть
       подстановка. Полное покрытие обязано дать ровно 1. */
    CHECK(rc == 1, "перекрытие при возрастающих началах принято за нарушение порядка");
    CHECK(cov == sizeof stream, "покрытие при перекрытии посчитано неверно");
    CHECK(ovl == 20, "перекрытие не названо числом (ждали 20)");
}

/* (3b) Обратный порядок назван отдельно от дыры. */
static void test_order_named(void) {
    static const uint8_t stream[100] = {0};
    d2k_wire_program p;
    d2k_wire_reset(&p, "обратный порядок");
    d2k_wire_stream(&p, 50, 50, 0);
    d2k_wire_stream(&p, 0, 50, 0);
    size_t cov = 0, ovl = 0;
    CHECK(d2k_wire_coverage(&p, sizeof stream, &cov, &ovl) == -1,
          "обратный порядок не назван отдельно");
    CHECK(cov == sizeof stream, "покрытие при обратном порядке посчитано неверно");
}

/* (4) Дыра — это дыра: программа, не покрывающая поток, не выдаётся за полную. */
static void test_gap_named(void) {
    static const uint8_t stream[100] = {0};
    d2k_wire_program p;
    d2k_wire_reset(&p, "дыра");
    d2k_wire_stream(&p, 0, 50, 0);
    size_t cov = 0, ovl = 0;
    CHECK(d2k_wire_coverage(&p, sizeof stream, &cov, &ovl) == 0, "дыра не названа дырой");
    CHECK(cov == 50, "покрытие при дыре посчитано неверно");
}

/* (5) Поля заголовка ставятся на конкретный сегмент, а не на программу целиком:
 * иначе TTL одного сегмента задел бы все. */
static void test_headers_per_segment(void) {
    d2k_wire_program p;
    d2k_wire_reset(&p, "поля");
    d2k_wire_literal(&p, (const uint8_t *)"x", 1, 0);
    d2k_wire_literal(&p, (const uint8_t *)"y", 1, 0);
    CHECK(d2k_wire_set_ttl(&p, 0, 3) == 0, "TTL не поставился");
    CHECK(d2k_wire_set_urg(&p, 1, 1) == 0, "срочность не поставилась");
    CHECK(d2k_wire_set_bad_checksum(&p, 1) == 0, "битая сумма не поставилась");
    CHECK(p.seg[0].ttl == 3 && p.seg[1].ttl == 0, "TTL задел соседний сегмент");
    CHECK(p.seg[0].urg == 0 && p.seg[1].urg == 1, "срочность задела соседний сегмент");
    CHECK(p.seg[0].bad_checksum == 0 && p.seg[1].bad_checksum == 1, "сумма задела соседний");
}

int main(void) {
    test_literal_exact();
    test_stream_bounds();
    test_overlap_expressible();
    test_order_named();
    test_gap_named();
    test_headers_per_segment();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("программа отправки: все проверки прошли\n");
    return 0;
}
