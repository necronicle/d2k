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

    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("тройной опыт: все проверки прошли\n");
    return 0;
}
