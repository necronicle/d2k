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
 * «что замер РАЗРЕШАЕТ». Нет измеренного свойства — нет и шага. Поэтому таблица
 * не является списком приёмов: половина приёмов из docs/synthesis-primitives.md
 * сюда не попала именно потому, что у них пока нет опоры в замере или нет
 * вычисляемого параметра.
 *
 * ПАРАМЕТР ВЫЧИСЛЯЕТСЯ, А НЕ ВЫБИРАЕТСЯ. Точка разреза берётся из формы байтов
 * клиента (середина остатка за сигнатурой), а не из таблицы констант: таблица
 * констант — это ровно тот перебор, от которого уходим. Если параметр вычислить
 * не из чего (нет длины, сигнатура упирается в конец), шаг НЕ добавляется, а
 * причина называется вслух.
 */
#include <stdio.h>
#include <string.h>

#include "d2k_synth.h"

/* ПОРЯДОК — ПРИОРИТЕТ. Каждое правило опирается на ОДНО свойство коробки и
 * срабатывает только при его определённом значении. `requires` читается так:
 * «замер сказал NO — значит коробка этого не делает, и приём допустим».
 *
 * ipfrag, oob, syndata, wssize, fake-ttl, опции TCP, имитация ретрансмита в
 * таблице ОТСУТСТВУЮТ сознательно: у них нет ни измеряемого свойства в текущем
 * векторе, ни вычисляемого параметра. Они появятся, когда появится замер,
 * который их разрешает, — иначе это заготовки. */
const d2k_syn_rule d2k_syn_rules[] = {
    /* Коробка не собирает поток и не разбирает L7 — резать можно ВНУТРИ
       сигнатуры; точку даёт форма байтов клиента. */
    {"split-inside-signature", D2K_SYN_OP_SPLIT,   D2K_SYN_BASIS_L7,          D2K_P_NO, 1, "cut"},
    /* Коробка не держит порядок — перестановка допустима. */
    {"reorder",                D2K_SYN_OP_REORDER, D2K_SYN_BASIS_REORDER,     D2K_P_NO, 0, NULL},
    /* Не держит перекрытие слева — можно перезаписать её видение. */
    {"overlap-rewrite",        D2K_SYN_OP_OVERLAP, D2K_SYN_BASIS_LEFT_OVERLAP, D2K_P_NO, 0, NULL},
    /* Не сверяет контрольную сумму — можно положить мусор поверх диапазона. */
    {"garbage-rewrite",        D2K_SYN_OP_GARBAGE, D2K_SYN_BASIS_CHECKSUM,    D2K_P_NO, 0, NULL},
    /* Не считает разнесённые копии — можно навязать копией. */
    {"duplicate-impose",       D2K_SYN_OP_DUPLICATE, D2K_SYN_BASIS_DUPLICATES, D2K_P_NO, 0, NULL},
};
const size_t d2k_syn_rule_count = sizeof d2k_syn_rules / sizeof d2k_syn_rules[0];

d2k_pval d2k_syn_basis_value(const d2k_props *box, d2k_syn_basis basis) {
    if (!box) { return D2K_P_UNKNOWN; }
    switch (basis) {
    case D2K_SYN_BASIS_LEFT_OVERLAP: return box->tolerates_left_overlap;
    case D2K_SYN_BASIS_REORDER:      return box->tolerates_reorder;
    case D2K_SYN_BASIS_CHECKSUM:     return box->validates_checksum;
    case D2K_SYN_BASIS_L7:           return box->parses_l7;
    case D2K_SYN_BASIS_DUPLICATES:   return box->counts_duplicates;
    case D2K_SYN_BASIS_NONE:         break;
    }
    return D2K_P_UNKNOWN;
}

static const char *basis_name(d2k_syn_basis basis) {
    switch (basis) {
    case D2K_SYN_BASIS_LEFT_OVERLAP: return "перекрытие слева";
    case D2K_SYN_BASIS_REORDER:      return "порядок";
    case D2K_SYN_BASIS_CHECKSUM:     return "контрольная сумма";
    case D2K_SYN_BASIS_L7:           return "разбор L7";
    case D2K_SYN_BASIS_DUPLICATES:   return "повторы";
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

/* Параметр разреза из ФОРМЫ, а не из таблицы: середина остатка за сигнатурой.
 * Возврат: >0 — точка, 0 — вычислить нечем. */
static int compute_cut(const d2k_syn_in *in) {
    if (!in || in->bytes_len < 2) { return 0; }
    size_t off = in->signature_off < in->bytes_len ? in->signature_off : 0;
    size_t rest = in->bytes_len - off;
    if (rest < 2) { return 0; }
    size_t cut = off + rest / 2;
    if (cut == 0 || cut >= in->bytes_len) { return 0; }
    return (int)cut;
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
        d2k_pval v = d2k_syn_basis_value(in->box, rule->basis);
        if (v == D2K_P_UNKNOWN) {
            /* «Не измерено» — не «нет»: права применить приём это не даёт. */
            if (!unknown_seen) {
                char line[160];
                snprintf(line, sizeof line, "нет опоры: %s не измерен", basis_name(rule->basis));
                why_append(out, line);
                unknown_seen = 1;
            }
            continue;
        }
        if (v != rule->requires) { continue; }
        int value = 0;
        if (rule->needs_param) {
            if (rule->op == D2K_SYN_OP_SPLIT) { value = compute_cut(in); }
            if (value <= 0) {
                if (!param_refused) {
                    char line[192];
                    snprintf(line, sizeof line,
                             "параметр %s вычислить не из чего: форма байтов не измерена",
                             rule->param_name ? rule->param_name : "");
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
            char line[192];
            snprintf(line, sizeof line, "%s по замеру (%s: нет)", rule->name,
                     basis_name(rule->basis));
            why_append(out, line);
        }
    }
    if (!out->n) {
        if (!out->why[0]) { why_append(out, "опоры нет: вектор не разрешает ни одного приёма"); }
        return -1;
    }
    return 0;
}
