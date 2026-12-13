/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* overlap_trial.c — сравнение трёх прогонов. */
#include <stdio.h>

#include "d2k_overlap_trial.h"

static const char *name(int rc) {
    return rc < 0 ? "не состоялся" : rc ? "успех" : "нет";
}

d2k_trial_res d2k_overlap_trial(d2k_trial_run_fn single,
                                d2k_trial_run_fn same_twice,
                                d2k_trial_run_fn diff_twice,
                                void *ctx, char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!single || !same_twice || !diff_twice) {
        if (why && whycap) { snprintf(why, whycap, "опыт не состоялся: нет прогонов"); }
        return D2K_TRIAL_NO_DATA;
    }
    const int a = single(ctx);
    const int b = same_twice(ctx);
    const int c = diff_twice(ctx);

    /* Любой несостоявшийся прогон делает сравнение бессмысленным: разница
       между «нет успеха» и «прогон не шёл» — это не измерение. */
    if (a < 0 || b < 0 || c < 0) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "недостаточно данных: прогоны %s/%s/%s (один раз/дважды "
                     "одинаково/дважды разное)", name(a), name(b), name(c));
        }
        return D2K_TRIAL_NO_DATA;
    }
    /* Контроль обязан вести себя как исходная точка. Если повтор с одинаковым
       содержимым сам по себе меняет успех, различие содержимого тут ни при чём —
       и приписывать ему эффект нельзя. */
    if (b != a) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "недостаточно данных: повтор с одинаковым содержимым уже "
                     "меняет успех (%s против %s)", name(b), name(a));
        }
        return D2K_TRIAL_NO_DATA;
    }
    if (c == b) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "различие содержимого не изменило успех (%s в обоих прогонах) — "
                     "подстановка в таком виде не даёт ничего", name(c));
        }
        return D2K_TRIAL_UNCHANGED;
    }
    if (c > b) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "различие содержимого дало успех там, где без него его не было "
                     "(%s против %s) — есть предмет для примитива", name(c), name(b));
        }
        return D2K_TRIAL_CHANGED;
    }
    if (why && whycap) {
        snprintf(why, whycap,
                 "различие содержимого ухудшило исход (%s против %s)", name(c), name(b));
    }
    return D2K_TRIAL_HURT;
}
