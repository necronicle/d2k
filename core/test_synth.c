/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_synth.c — что именно утверждается про синтез.
 *
 * Не «план работает» (это проверяет провод), а главное свойство: правило без
 * опоры в замере не срабатывает НИКОГДА, «не измерено» не превращается в право
 * применить приём, а параметр берётся из формы байтов, а не из константы.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include "d2k_synth.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

static const d2k_syn_step *find_step(const d2k_syn_plan *p, const char *name) {
    for (size_t i = 0; i < p->n; i++) {
        if (p->steps[i].rule && !strcmp(p->steps[i].rule->name, name)) { return &p->steps[i]; }
    }
    return NULL;
}

/* (1) Таблица правил обязана быть проверяемой: у каждого правила названа опора,
 *     и она не «не измерено»; у правила с параметром назван сам параметр. */
static void test_table_invariants(void) {
    CHECK(d2k_syn_rule_count > 0, "таблица правил пуста");
    CHECK(d2k_syn_rule_count <= D2K_SYN_MAX_STEPS, "правил больше, чем шагов в плане");
    for (size_t i = 0; i < d2k_syn_rule_count; i++) {
        const d2k_syn_rule *r = &d2k_syn_rules[i];
        CHECK(r->name && r->name[0], "у правила нет имени");
        CHECK(r->basis != D2K_SYN_BASIS_NONE, "правило без опоры в замере");
        CHECK(r->requires == D2K_P_YES || r->requires == D2K_P_NO,
              "правило требует «не измерено» — так опора подделывается");
        CHECK(!r->needs_param || (r->param_name && r->param_name[0]),
              "правило с параметром не назвало параметр");
        for (size_t j = i + 1; j < d2k_syn_rule_count; j++) {
            CHECK(strcmp(r->name, d2k_syn_rules[j].name) != 0, "имена правил повторяются");
        }
    }
}

/* (2) Вектор не измерен — ни одного шага, и причина названа. */
static void test_unknown_vector_gives_nothing(void) {
    d2k_props box;
    memset(&box, 0, sizeof box);      /* все свойства D2K_P_UNKNOWN */
    d2k_syn_in in = {&box, 300, 0, 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) < 0, "синтез собрал план по неизмеренному вектору");
    CHECK(plan.n == 0, "в плане появились шаги без опоры");
    CHECK(strstr(plan.why, "нет опоры") != NULL, "отсутствие опоры не названо словами");
    d2k_syn_in none = {NULL, 0, 0, 0};
    CHECK(d2k_syn_compose(&none, &plan) < 0, "синтез собрал план без вектора вовсе");
}

/* (3) Измеренное «нет» разрешает приём; измеренное «да» — не разрешает. */
static void test_measured_no_allows_yes_forbids(void) {
    d2k_props box;
    memset(&box, 0, sizeof box);
    box.tolerates_reorder = D2K_P_NO;
    d2k_syn_in in = {&box, 300, 40, 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "замер «порядок не держит» не дал плана");
    const d2k_syn_step *st = find_step(&plan, "reorder");
    CHECK(st != NULL, "шага перестановки нет");
    CHECK(st && st->from_measure == 1, "шаг помечен как не выведенный из замера");
    CHECK(strstr(plan.why, "по замеру") != NULL, "обоснование шага не записано");

    memset(&box, 0, sizeof box);
    box.tolerates_reorder = D2K_P_YES;   /* держит порядок — переставлять нельзя */
    CHECK(d2k_syn_compose(&in, &plan) < 0, "приём применён вопреки замеру");
    CHECK(find_step(&plan, "reorder") == NULL, "перестановка попала в план при «держит»");
}

/* (4) Параметр разреза ВЫЧИСЛЯЕТСЯ из формы: середина остатка за сигнатурой. */
static void test_cut_is_computed(void) {
    d2k_props box;
    memset(&box, 0, sizeof box);
    box.parses_l7 = D2K_P_NO;          /* не разбирает L7 — резать внутри можно */
    d2k_syn_in in = {&box, 300, 100, 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "разрез не собран по измеренной опоре");
    const d2k_syn_step *st = find_step(&plan, "split-inside-signature");
    CHECK(st != NULL, "шага разреза нет");
    CHECK(st && st->value == 200, "точка разреза не вычислена из формы (ждали 200)");
    CHECK(st && st->value > 100 && st->value < 300, "точка разреза вне байтов");

    /* Другой формы — другая точка: параметр следует за байтами, а не за таблицей. */
    d2k_syn_in in2 = {&box, 500, 100, 6};
    CHECK(d2k_syn_compose(&in2, &plan) == 0, "второй формы разрез не собран");
    st = find_step(&plan, "split-inside-signature");
    CHECK(st && st->value == 300, "точка разреза не следует за формой");

    /* Формы нет — параметра нет, шаг не появляется и причина названа. */
    d2k_syn_in in3 = {&box, 0, 0, 6};
    CHECK(d2k_syn_compose(&in3, &plan) < 0, "разрез собран без формы байтов");
    CHECK(find_step(&plan, "split-inside-signature") == NULL, "разрез без параметра попал в план");
    CHECK(strstr(plan.why, "вычислить не из чего") != NULL,
          "невозможность вычислить параметр не названа");
}

/* (5) Каждое правило срабатывает ТОЛЬКО по своей опоре. */
static void test_rules_use_own_basis(void) {
    d2k_props box;
    memset(&box, 0, sizeof box);
    box.validates_checksum = D2K_P_NO;
    d2k_syn_in in = {&box, 300, 100, 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "замер «сумму не сверяет» не дал плана");
    CHECK(find_step(&plan, "garbage-rewrite") != NULL, "мусор поверх диапазона не разрешён");
    CHECK(find_step(&plan, "reorder") == NULL, "чужое правило сработало по чужой опоре");
    CHECK(plan.n == 1, "по одной опоре собралось больше одного шага");
}

int main(void) {
    test_table_invariants();
    test_unknown_vector_gives_nothing();
    test_measured_no_allows_yes_forbids();
    test_cut_is_computed();
    test_rules_use_own_basis();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("синтез по замеру: все проверки прошли\n");
    return 0;
}
