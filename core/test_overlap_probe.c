/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_overlap_probe.c — что утверждается про измерение перекрытия.
 *
 * Утверждается: исход опыта бывает ТРИ, а не два. Ответил сервер — «да»,
 * промолчал — «нет», опыт не состоялся — «не измерено», и последнее нельзя
 * записать как «нет». Диапазон берётся из координат имени, длина подстановки
 * обязана совпасть, а отправляемая программа обязана нести приставку той же
 * длины и настоящий поток.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include "d2k_overlap_probe.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

static int answer;                  /* что вернёт «отправка» */
static d2k_wire_program seen;       /* что именно отправили */
static int sent;
static int stub_send(const d2k_wire_program *p, const uint8_t *stream, size_t len, void *ctx) {
    (void)stream; (void)len; (void)ctx;
    seen = *p; sent++;
    return answer;
}

int main(void) {
    uint8_t hello[200];
    memset(hello, 0x41, sizeof hello);
    const uint8_t decoy[] = "benign.example";
    const size_t name_off = 0, name_len = sizeof decoy;   /* имя ровно этой длины */
    char why[256];

    /* (1) Ответ сервера — перекрытие измерено как допустимое. */
    answer = 1; sent = 0;
    CHECK(d2k_overlap_probe(hello, sizeof hello, name_off, name_len, decoy,
                            sizeof decoy, stub_send, NULL, why, sizeof why) == D2K_OVL_YES,
          "ответ сервера не дал «перекрытие проходит»");
    CHECK(sent == 1, "опыт не дошёл до отправки");
    CHECK(seen.n == 2 && seen.seg[0].src == D2K_WIRE_LITERAL &&
          seen.seg[0].len == sizeof decoy, "подстановка не той длины в программе");
    CHECK(seen.seg[1].src == D2K_WIRE_FROM_STREAM && seen.seg[1].off == 0,
          "настоящий поток в программе не начинается с нуля");
    char expect[64];
    snprintf(expect, sizeof expect, "диапазон решения %zu..%zu", name_off, name_off + name_len);
    CHECK(strstr(why, expect) != NULL, "в обосновании нет измеренного диапазона");

    /* (2) Тишина сервера — «не проходит», и это ИЗМЕРЕНИЕ, а не отсутствие. */
    answer = 0;
    CHECK(d2k_overlap_probe(hello, sizeof hello, name_off, name_len, decoy,
                            sizeof decoy, stub_send, NULL, why, sizeof why) == D2K_OVL_NO,
          "тишина сервера не дала «не проходит»");

    /* (3) Опыт не состоялся — «не измерено», а не «нет». */
    answer = -1;
    CHECK(d2k_overlap_probe(hello, sizeof hello, name_off, name_len, decoy,
                            sizeof decoy, stub_send, NULL, why, sizeof why) == D2K_OVL_UNMEASURED,
          "несостоявшийся опыт записан как «нет»");

    /* (4) Длины разошлись — опыт запрещён, и причина названа. */
    CHECK(d2k_overlap_probe(hello, sizeof hello, name_off, name_len, decoy,
                            sizeof decoy - 1, stub_send, NULL, why, sizeof why) == D2K_OVL_UNMEASURED,
          "подстановка другой длины принята");
    CHECK(strstr(why, "длины полей поедут") != NULL, "причина отказа не названа");

    /* (5) Диапазон не с начала потока — опыт пока не выражается: честное
       «не измерено», а не ложное измерение не того участка. */
    CHECK(d2k_overlap_probe(hello, sizeof hello, 40, name_len, decoy, sizeof decoy,
                            stub_send, NULL, why, sizeof why) == D2K_OVL_UNMEASURED,
          "опыт со смещением записан как измерение");
    CHECK(strstr(why, "с начала потока") != NULL, "причина отказа не названа");

    /* (6) Имени нет — мерить нечего. */
    CHECK(d2k_overlap_probe(hello, sizeof hello, 0, 0, decoy, sizeof decoy,
                            stub_send, NULL, why, sizeof why) == D2K_OVL_UNMEASURED,
          "опыт без имени записан как измерение");

    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("измерение перекрытия: все проверки прошли\n");
    return 0;
}
