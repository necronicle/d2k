/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* synth.c — правила «расхождение → преобразование» и сборка плана по замеру.
 *
 * ЧТО ЗДЕСЬ ГЛАВНОЕ. Правило не спрашивает «что бы попробовать»; оно спрашивает
 * «что замер РАЗРЕШАЕТ». Поэтому таблица не является списком приёмов: приёмы, у
 * которых нет поля в измеренном векторе, сюда не попадают вовсе.
 *
 * ОПОРА — d2k_box_props, то есть ТО ЖЕ знание, что лежит в каталоге коробок и
 * сливается при повторной проверке (core/boxprops.c). Своей копии модели у
 * синтеза нет: иначе он решал бы по устаревшей тени замера.
 *
 * ПАРАМЕТР БЕРЁТСЯ ИЗ ЧИСЛА ЗАМЕРА, А НЕ ИЗ КОНСТАНТЫ. Где замер дал величину —
 * порог пересборки (reasm_boundary) или расстояние до коробки (hops) — параметр
 * приёма это ровно она. Где величины нет (форма байтов), точка разреза
 * вычисляется из самих байтов клиента. Вычислить не из чего — шаг не
 * добавляется, и причина называется вслух: молча подставить «разумное» число
 * значило бы вернуть таблицу констант.
 */
#include <stdio.h>
#include <string.h>

#include "d2k_synth.h"

/* ПОРЯДОК — ПРИОРИТЕТ. `requires` читается так: «замер сказал NO — значит
 * коробка этого не делает, и приём допустим».
 *
 * ЧЕГО ЗДЕСЬ НЕТ И ПОЧЕМУ: wssize (окно получателя) и подмена содержимого
 * подделки (fake-TTL с чужим именем) пока не имеют ни поля в векторе, ни
 * исполнителя формы, которая примет вычисленный параметр. Их место —
 * docs/synthesis-primitives.md, как инвентарь возможного. */
const d2k_syn_rule d2k_syn_rules[] = {
    /* ПОРОГ ПЕРЕСБОРКИ ИЗМЕРЕН — резать ровно по нему. Это первый приём, у
       которого параметр не вычисляется нами, а ИЗМЕРЕН: reasm_boundary — первая
       позиция разреза, которая уже не проходит (d2k_boxprops.h). */
    {"split-at-measured-boundary", D2K_SYN_OP_SPLIT, D2K_SYN_BASIS_REASSEMBLES,
     D2K_PROP_NO, D2K_SYN_PARAM_REASM_BOUNDARY, "reasm_boundary"},
    /* Порога нет, но L7 не разбирается — резать можно внутри сигнатуры; точку
       даёт форма байтов клиента. */
    {"split-inside-signature", D2K_SYN_OP_SPLIT, D2K_SYN_BASIS_L7,
     D2K_PROP_NO, D2K_SYN_PARAM_FORM_CUT, "cut"},
    /* Не держит порядок — перестановка допустима. */
    {"reorder", D2K_SYN_OP_REORDER, D2K_SYN_BASIS_REORDER,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не держит перекрытие слева — можно перезаписать её видение. */
    {"overlap-rewrite", D2K_SYN_OP_OVERLAP, D2K_SYN_BASIS_LEFT_OVERLAP,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не сверяет контрольную сумму — можно положить мусор поверх диапазона. */
    {"garbage-rewrite", D2K_SYN_OP_GARBAGE, D2K_SYN_BASIS_CHECKSUM,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не считает разнесённые копии — можно навязать копией. */
    {"duplicate-impose", D2K_SYN_OP_DUPLICATE, D2K_SYN_BASIS_DUPLICATES,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не смотрит данные в SYN — сигнатуру можно спрятать там. */
    {"syndata", D2K_SYN_OP_SYNDATA, D2K_SYN_BASIS_SYN,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не учитывает срочный байт — байт вне полосы попадёт серверу, а не её
       разбору (полевой промах классификатора 23.10.2026: 111 целей из 124). */
    {"oob-urgent", D2K_SYN_OP_OOB, D2K_SYN_BASIS_URGENT,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* Не сверяет TCP-MD5 — можно добавить опцию, которой у клиента нет. */
    {"md5-option", D2K_SYN_OP_MD5OPT, D2K_SYN_BASIS_MD5,
     D2K_PROP_NO, D2K_SYN_PARAM_NONE, NULL},
    /* РАССТОЯНИЕ ИЗМЕРЕНО — подделка с TTL, который до коробки дойдёт, а до
       сервера нет. Параметр — hops из замера, а не перебор 1..16. */
    {"fake-ttl-at-hops", D2K_SYN_OP_FAKETTL, D2K_SYN_BASIS_HOPS,
     D2K_PROP_YES, D2K_SYN_PARAM_HOPS, "hops"},
};
const size_t d2k_syn_rule_count = sizeof d2k_syn_rules / sizeof d2k_syn_rules[0];

int d2k_syn_basis_value(const d2k_box_props *box, d2k_syn_basis basis) {
    if (!box) { return D2K_PROP_UNKNOWN; }
    switch (basis) {
    case D2K_SYN_BASIS_REASSEMBLES:  return box->reassembles;
    case D2K_SYN_BASIS_REORDER:      return box->tolerates_reorder;
    case D2K_SYN_BASIS_LEFT_OVERLAP: return box->tolerates_left_overlap;
    case D2K_SYN_BASIS_CHECKSUM:     return box->validates_checksum;
    case D2K_SYN_BASIS_L7:           return box->parses_l7;
    case D2K_SYN_BASIS_DUPLICATES:   return box->counts_duplicates;
    case D2K_SYN_BASIS_SYN:          return box->inspects_syn;
    case D2K_SYN_BASIS_URGENT:       return box->handles_urgent;
    case D2K_SYN_BASIS_MD5:          return box->validates_md5;
    case D2K_SYN_BASIS_HOPS:
        /* Величина: ноль — «не измерено» (d2k_boxprops.h). Признак из неё не
           делаем: смысл у правила другой — «расстояние известно». */
        return box->hops > 0 ? D2K_PROP_YES : D2K_PROP_UNKNOWN;
    case D2K_SYN_BASIS_NONE:         break;
    }
    return D2K_PROP_UNKNOWN;
}

static const char *basis_name(d2k_syn_basis basis) {
    switch (basis) {
    case D2K_SYN_BASIS_REASSEMBLES:  return "сборка потока";
    case D2K_SYN_BASIS_REORDER:      return "порядок";
    case D2K_SYN_BASIS_LEFT_OVERLAP: return "перекрытие слева";
    case D2K_SYN_BASIS_CHECKSUM:     return "контрольная сумма";
    case D2K_SYN_BASIS_L7:           return "разбор L7";
    case D2K_SYN_BASIS_DUPLICATES:   return "повторы";
    case D2K_SYN_BASIS_SYN:          return "данные в SYN";
    case D2K_SYN_BASIS_URGENT:       return "срочный байт";
    case D2K_SYN_BASIS_MD5:          return "подпись TCP-MD5";
    case D2K_SYN_BASIS_HOPS:         return "расстояние до коробки";
    case D2K_SYN_BASIS_NONE:         break;
    }
    return "опора не названа";
}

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

/* Точка разреза из ФОРМЫ байтов: середина остатка за сигнатурой.
 * Возврат: >0 — точка, 0 — вычислить нечем. */
static int compute_form_cut(const d2k_syn_in *in) {
    if (!in || in->bytes_len < 2) { return 0; }
    size_t off = in->signature_off < in->bytes_len ? in->signature_off : 0;
    size_t rest = in->bytes_len - off;
    if (rest < 2) { return 0; }
    size_t cut = off + rest / 2;
    if (cut == 0 || cut >= in->bytes_len) { return 0; }
    return (int)cut;
}

/* Параметр правила. 0 — вычислить не из чего (тогда шаг не появляется). */
static int rule_param(const d2k_syn_rule *rule, const d2k_syn_in *in) {
    switch (rule->param) {
    case D2K_SYN_PARAM_REASM_BOUNDARY:
        return in->box->reasm_boundary > 0 ? (int)in->box->reasm_boundary : 0;
    case D2K_SYN_PARAM_HOPS:
        return in->box->hops > 0 ? (int)in->box->hops : 0;
    case D2K_SYN_PARAM_FORM_CUT:
        return compute_form_cut(in);
    case D2K_SYN_PARAM_NONE:
        return 0;
    }
    return 0;
}

int d2k_syn_compose(const d2k_syn_in *in, d2k_syn_plan *out) {
    if (!out) { return -1; }
    memset(out, 0, sizeof *out);
    if (!in || !in->box) {
        why_append(out, "опоры нет: вектор коробки не измерен");
        return -1;
    }
    int unknown_seen = 0, param_refused = 0;
    for (size_t i = 0; i < d2k_syn_rule_count && out->n < D2K_SYN_MAX_STEPS; i++) {
        const d2k_syn_rule *rule = &d2k_syn_rules[i];
        int v = d2k_syn_basis_value(in->box, rule->basis);
        if (v == D2K_PROP_UNKNOWN) {
            /* «Не измерено» — не «нет»: права применить приём это не даёт. */
            if (!unknown_seen) {
                char line[200];
                snprintf(line, sizeof line, "нет опоры: %s не измерен",
                         basis_name(rule->basis));
                why_append(out, line);
                unknown_seen = 1;
            }
            continue;
        }
        if (v != rule->requires) { continue; }
        int value = 0;
        if (rule->param != D2K_SYN_PARAM_NONE) {
            value = rule_param(rule, in);
            if (value <= 0) {
                if (!param_refused) {
                    char line[240];
                    snprintf(line, sizeof line,
                             "параметр %s не измерен — шаг не собираю",
                             rule->param_name ? rule->param_name : "приёма");
                    why_append(out, line);
                    param_refused = 1;
                }
                continue;
            }
        }
        out->steps[out->n].rule = rule;
        out->steps[out->n].value = value;
        out->steps[out->n].from_measure = 1;
        out->n++;
        {
            char line[240];
            snprintf(line, sizeof line, "%s по замеру (%s: нет%s)", rule->name,
                     basis_name(rule->basis),
                     value > 0 ? ", параметр из замера" : "");
            why_append(out, line);
        }
    }
    if (!out->n) {
        if (!out->why[0]) { why_append(out, "опоры нет: вектор не разрешает ни одного приёма"); }
        return -1;
    }
    return 0;
}

/* ПЛАН В ТЕКСТ ИСПОЛНИТЕЛЯ.
 *
 * ЧЕСТНОЕ СОСТОЯНИЕ НА 12.12.2026: НИ ОДИН приём ещё не выдаётся, и это не
 * недоделка, а найденная разбором плана (plantlv.c) граница. Исполнитель ждёт
 * ПОЛНЫЙ план: заголовок d2k-plan, разрез по якорю, порядок. Перестановка без
 * разрезов — не план, а слово: кусков, которые можно переставить, нет.
 *
 * Значит синтезу для любого приёма нужна ещё ГЕОМЕТРИЯ: где резать
 * ОТНОСИТЕЛЬНО ЯКОРЯ, который датапат вычисляет по текущему пакету. Знаний
 * «коробка не держит порядок» для этого мало — иначе смещение пришлось бы
 * взять константой, то есть вернуть таблицу приёмов.
 *
 * Поэтому функция отказывает ЦЕЛИКОМ и называет, чего не хватает. Половина
 * плана опаснее отсутствующего: она выглядит рабочей. */
int d2k_syn_emit(const d2k_syn_plan *plan, char *buf, size_t cap,
                 char *err, size_t errcap) {
    if (err && errcap) { err[0] = '\0'; }
    if (!plan || !buf || !cap) { return -1; }
    buf[0] = '\0';
    if (!plan->n) {
        if (err && errcap) { snprintf(err, errcap, "плана нет: нечего переводить"); }
        return -1;
    }
    const d2k_syn_step *st = &plan->steps[0];
    if (err && errcap) {
        snprintf(err, errcap,
                 "приём %s: нужна геометрия разреза относительно якоря — её даёт "
                 "отдельный замер, а не константа",
                 st->rule ? st->rule->name : "(без имени)");
    }
    return -1;
}
