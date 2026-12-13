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
#include "d2k_wireplan.h"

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

int d2k_trial_build(const uint8_t *stream, size_t stream_len, size_t off, size_t len,
                    const uint8_t *decoy, size_t decoy_len,
                    d2k_trial_programs *out, char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!out || !decoy || !stream) {
        if (why && whycap) { snprintf(why, whycap, "программы опыта не собраны: нет данных"); }
        return -1;
    }
    if (!len || off + len > stream_len) {
        if (why && whycap) { snprintf(why, whycap, "участок выходит за снятые байты"); }
        return -1;
    }
    if (decoy_len != len) {
        if (why && whycap) {
            snprintf(why, whycap, "подстановка %zu байт при участке %zu — длины разойдутся",
                     decoy_len, len);
        }
        return -1;
    }
    if (stream_len > UINT16_MAX || off > UINT16_MAX) {
        if (why && whycap) { snprintf(why, whycap, "поток не помещается в программу"); }
        return -1;
    }
    d2k_wire_reset(&out->once, "опыт: один раз");
    d2k_wire_reset(&out->same, "опыт: дважды, содержимое одинаково");
    d2k_wire_reset(&out->differ, "опыт: дважды, содержимое разное");

    /* Общая часть всех трёх программ: срез до участка и срез после участка.
       Одинакова до последнего байта — иначе разница успеха не будет следствием
       различия содержимого. */
    if (off > 0) {
        if (d2k_wire_stream(&out->once, 0, (uint16_t)off, 0) ||
            d2k_wire_stream(&out->same, 0, (uint16_t)off, 0) ||
            d2k_wire_stream(&out->differ, 0, (uint16_t)off, 0)) {
            if (why && whycap) { snprintf(why, whycap, "срез до участка не собран"); }
            return -1;
        }
    }
    /* Контроль: то же самое содержимое, что лежит в потоке на участке. Берётся
       байтами самого потока — это и есть «одинаково». */
    /* Контроль берёт БАЙТЫ САМОГО ПОТОКА на участке: только так «одинаково»
       значит «то же содержимое», а не «какие-то байты той же длины». */
    if (d2k_wire_literal(&out->same, stream + off, (uint16_t)len, 0)) {
        if (why && whycap) { snprintf(why, whycap, "контрольный литерал не собран"); }
        return -1;
    }
    if (d2k_wire_literal(&out->differ, decoy, (uint16_t)decoy_len, 0)) {
        if (why && whycap) { snprintf(why, whycap, "подстановка не собрана"); }
        return -1;
    }
    if (d2k_wire_stream(&out->same, (int32_t)off, (uint16_t)(stream_len - off), 0) ||
        d2k_wire_stream(&out->differ, (int32_t)off, (uint16_t)(stream_len - off), 0) ||
        d2k_wire_stream(&out->once, (int32_t)off, (uint16_t)(stream_len - off), 0)) {
        if (why && whycap) { snprintf(why, whycap, "срез после участка не собран"); }
        return -1;
    }
    return 0;
}
