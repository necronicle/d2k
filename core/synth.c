/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* synth.c — РАСКЛАДКА ПОТОКА, ВЫЧИСЛЕННАЯ ИЗ ЗАМЕРА.
 *
 * ЧТО ЗДЕСЬ ГЛАВНОЕ. На выходе — числа: где режется полезная нагрузка, какой
 * длины сегменты, сколько выждать перед следующим. Никакого списка приёмов и
 * никакого выбора по имени: прежняя версия была таблицей «свойство → приём»,
 * то есть перебором, спрятанным в данные, и владелец назвал это правильно.
 *
 * ОТКУДА ЧИСЛА. Из двух источников, и только из них:
 *   1) измеренный порог пересборки (d2k_boxprops.h): двоичный поиск дерева
 *      (detect/classify.c) нашёл первую позицию разреза, которая уже не
 *      проходит, — значит проходящая точка на байт левее. Это факт замера,
 *      а не подобранная константа;
 *   2) форма снятых байтов клиента: длина, положение сигнатуры, начало
 *      нагрузки. Точка разреза по форме — середина остатка за сигнатурой,
 *      то есть арифметика по самим байтам.
 *
 * ЧЕГО НЕ ХВАТАЕТ — ТАК И ГОВОРИМ. Нет ни того, ни другого числа: раскладки
 * нет, `why` называет, какого замера не хватает. Пауза между сегментами
 * назначается только из измеренной задержки; её у движка пока нет, поэтому
 * пауза не выдумывается и об этом сказано вслух.
 */
#include <stdio.h>
#include <string.h>

#include "d2k_synth.h"

static void why_append(d2k_syn_plan *out, const char *line) {
    size_t used = strlen(out->why);
    if (used && used + 2 < sizeof out->why) {
        out->why[used++] = ';';
        out->why[used++] = ' ';
        out->why[used] = '\0';
    }
    if (used + 1 >= sizeof out->why) { return; }
    snprintf(out->why + used, sizeof out->why - used, "%s", line);
}

/* Раскладка из двух сегментов по точке разреза. Числа только те, что дали
 * замер и форма байтов. */
static int layout_two(d2k_syn_plan *out, long start, long bytes_len, long cut) {
    long first = cut - start;
    long second = bytes_len - cut;
    if (first <= 0 || second <= 0) { return -1; }
    out->seg[0].off = 0;
    out->seg[0].len = first;
    out->seg[0].gap_us = 0;
    out->seg[1].off = first;
    out->seg[1].len = second;
    out->seg[1].gap_us = 0;
    out->n = 2;
    out->cut_abs = cut;
    return 0;
}

int d2k_syn_compose(const d2k_syn_in *in, d2k_syn_plan *out) {
    if (!out) { return -1; }
    memset(out, 0, sizeof *out);
    if (!in || !in->box) {
        why_append(out, "замера нет: вектор коробки не измерен");
        return -1;
    }
    if (in->bytes_len == 0) {
        why_append(out, "формы байтов нет: снятых байтов клиента нет");
        return -1;
    }
    const long start = (long)in->payload_start_off;
    const long total = (long)in->bytes_len;
    if (total - start <= 1) {
        why_append(out, "полезной нагрузки нет: начало нагрузки на последнем байте");
        return -1;
    }

    long cut = -1;
    char line[240];

    /* (1) Измеренный порог пересборки. Значение осмысленно только при
       измеренном «поток не собирает»: иначе порог говорит о другом. */
    if (in->box->reassembles == D2K_PROP_NO && in->box->reasm_boundary > 0) {
        const long b = (long)in->box->reasm_boundary;
        if (b > start + 1 && b <= total) {
            cut = b - 1;              /* проходящая точка: на байт левее порога */
            snprintf(line, sizeof line,
                     "порог пересборки %ld (первая непроходящая позиция) → "
                     "режу перед байтом %ld, т.е. через %ld байт от начала нагрузки",
                     b, cut, cut - start);
            why_append(out, line);
        } else {
            snprintf(line, sizeof line,
                     "порог пересборки %ld вне снятых байтов (%ld..%ld) — по нему "
                     "не разрезать", b, start, total);
            why_append(out, line);
        }
    }

    /* (2) Форма байтов: сигнатура известна — режем по середине остатка. */
    if (cut < 0 && in->signature_off > (size_t)start &&
        (long)in->signature_off < total) {
        const long off = (long)in->signature_off;
        const long rest = total - off;
        if (rest >= 2) {
            cut = off + rest / 2;
            snprintf(line, sizeof line,
                     "сигнатура с байта %ld, остаток %ld → середина остатка %ld "
                     "(арифметика по снятым байтам)", off, rest, cut);
            why_append(out, line);
        }
    }

    if (cut < 0) {
        why_append(out, "числа для разреза нет: порог пересборки не измерен и "
                        "сигнатура в снятых байтах не найдена");
        return -1;
    }

    if (layout_two(out, start, total, cut) < 0) {
        why_append(out, "разрез попал на край нагрузки — раскладки нет");
        return -1;
    }
    why_append(out, "пауза не назначалась: измеренной задержки между сегментами нет");
    return 0;
}

/* РАСКЛАДКА В ТЕКСТ ИСПОЛНИТЕЛЯ.
 *
 * Слова split/order появляются только здесь — как перевод чисел в формат
 * plantlv.c, а не как выбор приёма. Нет начала нагрузки — нечем выразить
 * смещение, и план не выдаётся вовсе: половина плана выглядит рабочей. */
int d2k_syn_emit(const d2k_syn_in *in, const d2k_syn_plan *plan,
                 char *buf, size_t cap, char *err, size_t errcap) {
    if (err && errcap) { err[0] = '\0'; }
    if (!plan || !buf || !cap) { return -1; }
    buf[0] = '\0';
    if (plan->n < 2) {
        if (err && errcap) { snprintf(err, errcap, "плана нет: нечего переводить"); }
        return -1;
    }
    if (!in || in->payload_start_off == 0) {
        if (err && errcap) {
            snprintf(err, errcap, "начало нагрузки не измерено — смещение от якоря "
                                  "payload_start не выразить");
        }
        return -1;
    }
    size_t used = 0;
    {
        const char *hdr = "d2k-plan 1 1\n"
                          "id 00000000000000000000000000000000\n"
                          "proto tcp tls\n";
        size_t n = strlen(hdr);
        if (n + 1 > cap) {
            if (err && errcap) { snprintf(err, errcap, "план не помещается в буфер"); }
            return -1;
        }
        memcpy(buf, hdr, n); used = n; buf[used] = '\0';
    }
    /* Каждая граница между сегментами — разрез по якорю payload_start. */
    for (size_t i = 1; i < plan->n; i++) {
        const long off = plan->seg[i].off;
        if (off < -32768 || off > 32767) {
            if (err && errcap) { snprintf(err, errcap, "смещение разреза вне int16"); }
            buf[0] = '\0';
            return -1;
        }
        char line[80];
        int n = snprintf(line, sizeof line, "split payload_start %+ld\n", off);
        if (n <= 0 || used + (size_t)n + 1 > cap) {
            if (err && errcap) { snprintf(err, errcap, "план не помещается в буфер"); }
            return -1;
        }
        memcpy(buf + used, line, (size_t)n); used += (size_t)n; buf[used] = '\0';
    }
    return 0;
}
