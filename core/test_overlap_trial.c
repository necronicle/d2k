/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_overlap_trial.c — что утверждается про тройной опыт.
 *
 * Утверждается: контроль главнее наблюдения. Если повтор с одинаковым
 * содержимым сам меняет успех, эффект различию приписать нельзя — это
 * «недостаточно данных», а не вывод. И несостоявшийся прогон тоже не вывод.
 */
#include <stdio.h>
#include <string.h>

#include "d2k_overlap_trial.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

static int r_single, r_same, r_diff;
static int f1(void *c) { (void)c; return r_single; }
static int f2(void *c) { (void)c; return r_same; }
static int f3(void *c) { (void)c; return r_diff; }

static d2k_trial_res run(int a, int b, int c, char *why) {
    r_single = a; r_same = b; r_diff = c;
    return d2k_overlap_trial(f1, f2, f3, NULL, why, 256);
}

/* ПРОГРАММЫ ОПЫТА РАЗЛИЧАЮТСЯ РОВНО ОДНИМ.
 * Если прогоны разойдутся ещё и по длине, смещению или порядку, любая разница
 * в успехе будет принадлежать неизвестно чему. Утверждаем одинаковость всего,
 * кроме содержимого второго отправления участка. */
static void test_programs_differ_only_in_content(void) {
    uint8_t stream[64];
    for (size_t i = 0; i < sizeof stream; i++) { stream[i] = (uint8_t)(i + 1); }
    const uint8_t decoy[] = {0xEE, 0xEE, 0xEE, 0xEE};
    d2k_trial_programs t;
    char why[256];
    CHECK(d2k_trial_build(stream, sizeof stream, 20, sizeof decoy, decoy, sizeof decoy,
                          &t, why, sizeof why) == 0, why);
    CHECK(t.once.n == 2 && t.same.n == 3 && t.differ.n == 3,
          "программы опыта собраны не той формы");
    /* Общая часть до участка одинакова. */
    CHECK(t.once.seg[0].off == t.same.seg[0].off && t.same.seg[0].off == t.differ.seg[0].off &&
          t.once.seg[0].len == t.same.seg[0].len && t.same.seg[0].len == t.differ.seg[0].len,
          "срез до участка различается между прогонами");
    /* ПОДСТАНОВКА ВСТАЁТ НА УЖЕ ОТПРАВЛЕННЫЕ НОМЕРА УЧАСТКА, А НЕ ПЕРЕД НИМ.
       Иначе конец видит новые байты, подмену не видит никто, и опыт ничего не
       проверяет. Проверяем арифметику: начало литерала + длина == конец участка. */
    /* Литерал идёт приставкой к следующему срезу и занимает
       [off - pre_len, off) — это и должен быть участок [20, 24). */
    CHECK((int32_t)t.differ.seg[2].off - (int32_t)t.differ.seg[1].len == 20,
          "подстановка встаёт не на участок, а в другие позиции");
    CHECK(t.differ.seg[0].len == 20 + sizeof decoy,
          "срез до участка не доходит до его конца");
    /* Контроль несёт НАСТОЯЩИЕ байты участка, наблюдение — подстановку. */
    CHECK(!memcmp(t.same.seg[1].literal, stream + 20, sizeof decoy),
          "контроль несёт не те байты участка");
    CHECK(memcmp(t.differ.seg[1].literal, stream + 20, sizeof decoy) != 0,
          "наблюдение не отличается от настоящих байтов");
    /* Длина подстановки у обоих одинакова — разница только в содержимом. */
    CHECK(t.same.seg[1].len == t.differ.seg[1].len, "длины подстановок разошлись");
    /* Хвост одинаков. */
    CHECK(t.same.seg[2].off == t.differ.seg[2].off && t.same.seg[2].len == t.differ.seg[2].len,
          "хвост различается между прогонами");
    /* Участок вне потока — отказ, а не тихая обрезка. */
    CHECK(d2k_trial_build(stream, sizeof stream, 60, 16, decoy, 4, &t, why, sizeof why) == -1,
          "участок за концом потока принят");
}

int main(void) {
    char why[256];

    /* Различие помогло: без него не было, с ним есть. */
    CHECK(run(0, 0, 1, why) == D2K_TRIAL_CHANGED, "помощь различия не названа");
    CHECK(strstr(why, "есть предмет") != NULL, "обоснование не названо");

    /* Не помогло: одинаково в обоих прогонах — предмета нет. */
    CHECK(run(1, 1, 1, why) == D2K_TRIAL_UNCHANGED, "отсутствие эффекта не названо");

    /* Стало хуже. */
    CHECK(run(1, 1, 0, why) == D2K_TRIAL_HURT, "ухудшение не названо");

    /* КОНТРОЛЬ: повтор с одинаковым содержимым сам меняет успех — приписывать
       эффект различию нельзя. Это ключевое утверждение всего опыта. */
    CHECK(run(0, 1, 1, why) == D2K_TRIAL_NO_DATA, "эффект контроля принят за вывод");
    CHECK(strstr(why, "одинаковым содержимым") != NULL, "причина не названа");

    /* Несостоявшийся прогон — не измерение. */
    CHECK(run(0, 0, -1, why) == D2K_TRIAL_NO_DATA, "несостоявшийся прогон записан как ответ");
    CHECK(strstr(why, "недостаточно данных") != NULL, "причина не названа");

    test_programs_differ_only_in_content();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("тройной опыт: все проверки прошли\n");
    return 0;
}
