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
 * применить приём, а параметр берётся ИЗ ЗАМЕРА (порог пересборки, расстояние до
 * коробки) либо из формы байтов клиента — но не из таблицы констант.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include "d2k_plan.h"
#include "d2k_plantlv.h"
#include "d2k_synth.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

static const d2k_syn_step *find_step(const d2k_syn_plan *p, const char *name) {
    for (size_t i = 0; i < p->n; i++) {
        if (p->steps[i].rule && !strcmp(p->steps[i].rule->name, name)) { return &p->steps[i]; }
    }
    return NULL;
}

/* (1) Таблица обязана быть проверяемой: у правила названа опора и значение, при
 *     котором приём допустим; у параметрического — имя параметра. */
static void test_table_invariants(void) {
    CHECK(d2k_syn_rule_count > 0, "таблица правил пуста");
    CHECK(d2k_syn_rule_count <= D2K_SYN_MAX_STEPS, "правил больше, чем шагов в плане");
    for (size_t i = 0; i < d2k_syn_rule_count; i++) {
        const d2k_syn_rule *r = &d2k_syn_rules[i];
        CHECK(r->name && r->name[0], "у правила нет имени");
        CHECK(r->basis != D2K_SYN_BASIS_NONE, "правило без опоры в замере");
        CHECK(r->requires == D2K_PROP_YES || r->requires == D2K_PROP_NO,
              "правило требует «не измерено» — так опора подделывается");
        CHECK(r->param == D2K_SYN_PARAM_NONE || (r->param_name && r->param_name[0]),
              "правило с параметром не назвало параметр");
        for (size_t j = i + 1; j < d2k_syn_rule_count; j++) {
            CHECK(strcmp(r->name, d2k_syn_rules[j].name) != 0, "имена правил повторяются");
        }
    }
}

/* (2) Вектор не измерен — ни одного шага, причина названа. */
static void test_unknown_vector_gives_nothing(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);            /* всё D2K_PROP_UNKNOWN */
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 0, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) < 0, "синтез собрал план по неизмеренному вектору");
    CHECK(plan.n == 0, "в плане появились шаги без опоры");
    CHECK(strstr(plan.why, "нет опоры") != NULL, "отсутствие опоры не названо словами");
    d2k_syn_in none = {.box = NULL, .bytes_len = 0, .signature_off = 0, .transport = 0};
    CHECK(d2k_syn_compose(&none, &plan) < 0, "синтез собрал план без вектора вовсе");
}

/* (3) Измеренное «нет» разрешает; измеренное «да» — запрещает. */
static void test_measured_no_allows_yes_forbids(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.tolerates_reorder = D2K_PROP_NO;
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 40, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "замер «порядок не держит» не дал плана");
    const d2k_syn_step *st = find_step(&plan, "reorder");
    CHECK(st != NULL, "шага перестановки нет");
    CHECK(st && st->from_measure == 1, "шаг помечен как не выведенный из замера");
    CHECK(strstr(plan.why, "по замеру") != NULL, "обоснование шага не записано");

    memset(&box, 0, sizeof box);
    box.tolerates_reorder = D2K_PROP_YES;   /* держит порядок — переставлять нельзя */
    CHECK(d2k_syn_compose(&in, &plan) < 0, "приём применён вопреки замеру");
    CHECK(find_step(&plan, "reorder") == NULL, "перестановка попала в план при «держит»");
}

/* (4) ПОРОГ ПЕРЕСБОРКИ: параметр — измеренная величина, а не перебор. */
static void test_boundary_comes_from_measure(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 1400;
    d2k_syn_in in = {.box = &box, .bytes_len = 3000, .signature_off = 0, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "измеренный порог пересборки не дал плана");
    const d2k_syn_step *st = find_step(&plan, "split-at-measured-boundary");
    CHECK(st != NULL, "разреза по измеренному порогу нет");
    CHECK(st && st->value == 1400, "точка разреза не равна измеренному порогу");

    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;          /* порог не измерен */
    CHECK(d2k_syn_compose(&in, &plan) < 0, "разрез собран без измеренного порога");
    CHECK(find_step(&plan, "split-at-measured-boundary") == NULL,
          "разрез без параметра попал в план");
    CHECK(strstr(plan.why, "не измерен") != NULL, "неизмеренный параметр не назван");
}

/* (5) РАССТОЯНИЕ: TTL подделки — измеренные хопы, а не перебор 1..16. */
static void test_ttl_comes_from_hops(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.hops = 7;
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 0, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "измеренное расстояние не дало плана");
    const d2k_syn_step *st = find_step(&plan, "fake-ttl-at-hops");
    CHECK(st != NULL, "подделки с TTL нет");
    CHECK(st && st->value == 7, "TTL не равен измеренному расстоянию");

    box.hops = 0;                            /* не измерено */
    CHECK(d2k_syn_compose(&in, &plan) < 0, "TTL взят без измерения расстояния");
    CHECK(find_step(&plan, "fake-ttl-at-hops") == NULL, "TTL появился без замера");
}

/* (6) Форма байтов: точка разреза следует за байтами, а не за таблицей. */
static void test_form_cut_follows_bytes(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.parses_l7 = D2K_PROP_NO;
    d2k_syn_in a = {.box = &box, .bytes_len = 300, .signature_off = 100, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&a, &plan) == 0, "разрез внутри сигнатуры не собран");
    const d2k_syn_step *st = find_step(&plan, "split-inside-signature");
    CHECK(st && st->value == 200, "точка разреза не вычислена из формы (ждали 200)");
    d2k_syn_in b = {.box = &box, .bytes_len = 500, .signature_off = 100, .transport = 6};
    CHECK(d2k_syn_compose(&b, &plan) == 0, "второй формы разрез не собран");
    st = find_step(&plan, "split-inside-signature");
    CHECK(st && st->value == 300, "точка разреза не следует за формой");

    d2k_syn_in c = {.box = &box, .bytes_len = 0, .signature_off = 0, .transport = 6};          /* формы нет */
    CHECK(d2k_syn_compose(&c, &plan) < 0, "разрез собран без формы байтов");
    CHECK(find_step(&plan, "split-inside-signature") == NULL, "разрез без формы попал в план");
}

/* (7) Чужое правило не срабатывает по чужой опоре. */
static void test_rules_use_own_basis(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.validates_checksum = D2K_PROP_NO;
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 100, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "замер «сумму не сверяет» не дал плана");
    CHECK(find_step(&plan, "garbage-rewrite") != NULL, "мусор поверх диапазона не разрешён");
    CHECK(find_step(&plan, "reorder") == NULL, "чужое правило сработало по чужой опоре");
    CHECK(find_step(&plan, "oob-urgent") == NULL, "срочный байт разрешён без замера");
    CHECK(plan.n == 1, "по одной опоре собралось больше одного шага");
}

/* (8) Опоры, которых раньше в таблице не было: срочный байт и данные в SYN. */
static void test_new_bases(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.handles_urgent = D2K_PROP_NO;
    box.inspects_syn = D2K_PROP_NO;
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 0, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "опоры SYN/URGENT не дали плана");
    CHECK(find_step(&plan, "oob-urgent") != NULL, "срочный байт не разрешён своим замером");
    CHECK(find_step(&plan, "syndata") != NULL, "сигнатура в SYN не разрешена своим замером");

    box.handles_urgent = D2K_PROP_YES;       /* учитывает — приём запрещён */
    d2k_syn_compose(&in, &plan);
    CHECK(find_step(&plan, "oob-urgent") == NULL, "срочный байт применён при «учитывает»");
}


/* (9) ГЕОМЕТРИЯ ИЗ ЗАМЕРА: порог пересборки переводится в якорь, и такой план
 * ИСПОЛНИТЕЛЬ ПРИНИМАЕТ. Точка — на байт левее порога: bisection доказал, что
 * она проходит; это факт замера, а не константа. */
static void test_emit_split_from_measure(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 517;                 /* первая непроходящая позиция */
    d2k_syn_in in = {.box = &box, .bytes_len = 1200, .signature_off = 0, .transport = 6};
    in.payload_start_off = 9;                 /* начало нагрузки в снятых байтах */
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "разрез по порогу не собран");
    char text[512], err[240];
    CHECK(d2k_syn_emit(&in, &plan, text, sizeof text, err, sizeof err) == 0,
          "план с измеренной геометрией не собран в текст");
    CHECK(strstr(text, "split payload_start +507") != NULL,
          "смещение не переведено из абсолютного порога в якорь (ждали +507)");
    static uint8_t tlv[D2K_PLAN_TLV_MAX];
    size_t tlv_len = 0;
    int rc = d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err);
    CHECK(rc == 0, "исполнитель не принял план синтеза");
    CHECK(tlv_len > 0, "план синтеза разобрался в пустой TLV");
    /* ПОСЛЕДНЯЯ ДВЕРЬ: план синтеза обязан загрузиться в ТОТ ЖЕ объект плана,
       с которым работает датапат (d2k_plan_load). Иначе «принят разбором» и
       «исполним» — разные утверждения. */
    d2k_plan *pl = NULL;
    int lrc = d2k_plan_load(tlv, tlv_len, &pl, err, sizeof err);
    CHECK(lrc == 0 && pl != NULL, "датапат не загрузил план синтеза");
    d2k_plan_free(pl);

    /* Начало нагрузки не измерено — переводить нечем, плана нет. */
    d2k_syn_in no_geom = in;
    no_geom.payload_start_off = 0;
    CHECK(d2k_syn_emit(&no_geom, &plan, text, sizeof text, err, sizeof err) < 0,
          "план выдан без геометрии якоря");
    CHECK(text[0] == '\0', "выдана половина плана");
    CHECK(strstr(err, "не измерено") != NULL, "причина отказа не названа");
}

/* (9b) Порог не измерен — плана нет вовсе. */
static void test_no_boundary_no_plan(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.parses_l7 = D2K_PROP_NO;             /* есть лишь форма разреза */
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 100, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "разрез по форме не собран");
    char text[512], err[240];
    CHECK(d2k_syn_emit(&in, &plan, text, sizeof text, err, sizeof err) < 0,
          "план без порога всё равно выдан");
    /* Пустой план — тоже отказ, а не пустая строка «успеха». */
    d2k_syn_plan empty;
    memset(&empty, 0, sizeof empty);
    CHECK(d2k_syn_emit(&in, &empty, text, sizeof text, err, sizeof err) < 0,
          "пустой план выдан как готовый");
}

/* (10) Исполнитель принимает план, собранный ПО ЯКОРЯМ, — это проверка того,
 * что форма текста существует; синтез пока её не заполняет (блок 9). */
static void test_executor_accepts_anchor_plan(void) {
    const char *text =
        "d2k-plan 1 1\n"
        "id 00000000000000000000000000000000\n"
        "proto tcp tls\n"
        "split payload_start +1\n"
        "split sni_middle +0\n"
        "order reverse\n";
    static uint8_t tlv[D2K_PLAN_TLV_MAX];
    size_t tlv_len = 0;
    char err[240];
    int rc = d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err);
    CHECK(rc == 0, "исполнитель не принял план по якорям");
    CHECK(tlv_len > 0, "план по якорям разобрался в пустой TLV");
}

int main(void) {
    test_table_invariants();
    test_unknown_vector_gives_nothing();
    test_measured_no_allows_yes_forbids();
    test_boundary_comes_from_measure();
    test_ttl_comes_from_hops();
    test_form_cut_follows_bytes();
    test_rules_use_own_basis();
    test_new_bases();
    test_emit_split_from_measure();
    test_no_boundary_no_plan();
    test_executor_accepts_anchor_plan();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("синтез по замеру: все проверки прошли\n");
    return 0;
}
