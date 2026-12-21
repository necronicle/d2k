/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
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
#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "d2k_synth.h"

static void why_append(d2k_wire_program *out, const char *line) {
    size_t used = strlen(out->why);
    if (used && used + 2 < sizeof out->why) {
        out->why[used++] = ';';
        out->why[used++] = ' ';
        out->why[used] = '\0';
    }
    if (used + 1 >= sizeof out->why) { return; }
    snprintf(out->why + used, sizeof out->why - used, "%s", line);
}

int d2k_syn_program(const d2k_syn_in *in, d2k_wire_program *out) {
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
    if (in->bytes_len > LONG_MAX || in->payload_start_off >= in->bytes_len) {
        why_append(out, "длина или начало нагрузки вне снятых байтов");
        return -1;
    }
    const long start = (long)in->payload_start_off;
    const long total = (long)in->bytes_len;
    if (total - start <= 1) {
        why_append(out, "полезной нагрузки нет: начало нагрузки на последнем байте");
        return -1;
    }

    long cut = -1;
    char line[512];

    /* (1) Измеренный порог пересборки. Значение осмысленно только при
       измеренном «поток не собирает»: иначе порог говорит о другом. */
    if (in->box->reassembles == D2K_PROP_NO && in->box->reasm_boundary > 0) {
        const long b = (long)in->box->reasm_boundary;
        if (b > start + 1 && b <= total) {
            cut = b - 1;              /* проходящая точка: на байт левее порога */
            snprintf(line, sizeof line,
                     "порог пересборки %ld, граница %ld, от начала нагрузки %ld",
                     b, cut, cut - start);
            why_append(out, line);
        } else {
            snprintf(line, sizeof line, "порог %ld вне снятых байтов", b);
            why_append(out, line);
        }
    }

    /* (2) Форма байтов: сигнатура известна — режем по середине остатка. */
    if (cut < 0 && in->signature_off > (size_t)start &&
        in->signature_off < in->bytes_len) {
        const long off = (long)in->signature_off;
        const long rest = total - off;
        if (rest >= 2) {
            cut = off + rest / 2;
            snprintf(line, sizeof line,
                     "сигнатура %ld, остаток %ld, середина остатка %ld", off, rest, cut);
            why_append(out, line);
        }
    }

    if (cut < 0) {
        why_append(out, "числа для разреза нет: нужен применимый порог пересборки "
                        "или положение сигнатуры с остатком от двух байт");
        return -1;
    }

    /* До сужения проверяем обе длины: полпрограммы нельзя отдавать как целую. */
    if (cut > UINT16_MAX || total - cut > UINT16_MAX) {
        why_append(out, "длина сегмента не помещается в программу");
        return -1;
    }
    out->seg[0] = (d2k_wire_seg){.src = D2K_WIRE_FROM_STREAM, .len = (uint16_t)cut};
    out->seg[1] = (d2k_wire_seg){.src = D2K_WIRE_FROM_STREAM, .off = (int32_t)cut,
                                 .len = (uint16_t)(total - cut)};
    out->n = 2;
    why_append(out, "пауза не назначалась: задержка не измерена");
    return 0;
}

/* Временный переходник: старый исполнитель отсчитывает координаты от
   нагрузки, поэтому только здесь исключаем заголовок первой записи. */
int d2k_syn_compose(const d2k_syn_in *in, d2k_syn_plan *out) {
    if (!out) return -1;
    memset(out, 0, sizeof *out);
    d2k_wire_program p;
    int rc = d2k_syn_program(in, &p);
    snprintf(out->why, sizeof out->why, "%s", p.why);
    if (rc != 0) return -1;
    const long first = p.seg[1].off - (long)in->payload_start_off;
    out->cut_abs = p.seg[1].off;
    out->seg[0].len = first;
    out->seg[1].off = first;
    out->seg[1].len = p.seg[1].len;
    out->n = p.n;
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
    if (!in || (!in->payload_start_known && in->payload_start_off == 0)) {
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

/* ПРОГРАММА ОТПРАВКИ, ВЫЧИСЛЕННАЯ ИЗ ЧИСЕЛ (второй слой).
 *
 * Ни одного имени действия: есть два числа (где коробка смотрит и сколько байт
 * читает) и признак того, что перекрытие на этом пути допустимо. Из них
 * считается поток: сначала байты, которые увидит коробка, затем настоящие байты
 * клиента поверх них. Сервер собирает последнее, читающий первое — ровно то,
 * что нужно, когда решение принимается по диапазону внутри записи.
 */
int d2k_syn_program_replace(const d2k_syn_in *in, const d2k_syn_model *m,
                    const uint8_t *decoy, size_t decoy_len,
                    d2k_wire_program *out) {
    if (!out) { return -1; }
    d2k_wire_reset(out, "");
    if (!in || !m || !in->box) { d2k_wire_reset(out, "числа модели не переданы"); return -1; }
    if (in->bytes_len == 0) { d2k_wire_reset(out, "формы байтов нет"); return -1; }
    if (m->decision_off < 0 || m->decision_len <= 0) {
        d2k_wire_reset(out, "не измерено: где коробка принимает решение и сколько "
                            "байт при этом читает");
        return -1;
    }
    if (m->tolerates_overlap != 1) {
        d2k_wire_reset(out, m->tolerates_overlap == 0
            ? "не вычисляется: перекрытие на этом пути не проходит (измерено)"
            : "не измерено: терпит ли путь перекрытие");
        return -1;
    }
    if ((size_t)m->decision_off + (size_t)m->decision_len > in->bytes_len) {
        d2k_wire_reset(out, "решение коробки выходит за снятые байты — подстановку "
                            "не с чем совместить");
        return -1;
    }
    if (!decoy || decoy_len != (size_t)m->decision_len) {
        d2k_wire_reset(out, "длина подстановки не равна измеренному диапазону: "
                            "длины полей записи поедут");
        return -1;
    }
    char line[512];
    snprintf(line, sizeof line,
             "решение коробки: байты %ld..%ld (%ld шт.), перекрытие допустимо → "
             "подставляю %zu байт и отдаю настоящие %zu байт потока поверх",
             m->decision_off, m->decision_off + m->decision_len, m->decision_len,
             decoy_len, in->bytes_len);
    d2k_wire_reset(out, line);
    /* Представимость длин проверяется ДО приведения к ширине поля сегмента:
       иначе программа «собрана», а длины в ней уже другие. */
    if (in->bytes_len > UINT16_MAX || decoy_len > UINT16_MAX) {
        d2k_wire_reset(out, "длина сегмента не помещается в программу");
        return -1;
    }
    /* ПОДСТАНОВКА СТАВИТСЯ В ИЗМЕРЕННЫЙ ДИАПАЗОН, а не в начало потока: до
       диапазона идёт обычный срез, затем литерал (он станет приставкой к
       следующему срезу), затем остаток потока. Именно поэтому программа
       РАЗЛИЧАЕТСЯ при разных decision_off: раньше она не различалась, и
       подстановка ложилась не туда. */
    if (m->decision_off > 0 &&
        d2k_wire_stream(out, 0, (uint16_t)m->decision_off, 0) != 0) {
        d2k_wire_reset(out, "срез до диапазона не помещается в программу"); return -1;
    }
    if (d2k_wire_literal(out, decoy, (uint16_t)decoy_len, 0) != 0) {
        d2k_wire_reset(out, "подстановка не помещается в программу"); return -1;
    }
    if (d2k_wire_stream(out, (int32_t)m->decision_off,
                        (uint16_t)(in->bytes_len - (size_t)m->decision_off), 0) != 0) {
        d2k_wire_reset(out, "поток клиента не помещается в программу"); return -1;
    }
    return 0;
}
