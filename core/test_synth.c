/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_synth.c — что утверждается про синтез.
 *
 * Утверждается ровно одно и то же свойство с двух сторон:
 *   1) на выходе синтеза ЧИСЛА (где режется нагрузка, длины сегментов), а не
 *      названия приёмов — иначе это перебор, спрятанный в данные;
 *   2) числа берутся только из замера и формы байтов; нет числа — нет плана,
 *      и причина названа вслух.
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>

#include "d2k_plan.h"
#include "d2k_plantlv.h"
#include "d2k_synth.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

/* Имена приёмов, которых в раскладке быть не должно: их присутствие означало бы,
 * что синтез снова выбирает из готового набора, а не считает. */
static const char *const kForbidden[] = {
    "split", "overlap", "reorder", "garbage", "fake", "syndata", "oob", "md5",
    "duplicate", "wssize", "autottl", "tlsrec", "ipfrag",
};

static void check_no_technique_names(const d2k_syn_plan *p, const char *where) {
    for (size_t i = 0; i < sizeof kForbidden / sizeof kForbidden[0]; i++) {
        if (strstr(p->why, kForbidden[i])) {
            fprintf(stderr, "FAIL: в раскладке (%s) назван приём «%s»\n", where, kForbidden[i]);
            fails++;
        }
    }
}

/* (1) Замера нет — раскладки нет, причина названа. */
static void test_no_measure_no_layout(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);                 /* всё D2K_PROP_UNKNOWN */
    d2k_syn_in in = {.box = &box, .bytes_len = 300, .signature_off = 0, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) < 0, "раскладка собрана по неизмеренному вектору");
    CHECK(plan.n == 0, "в раскладке появились сегменты без опоры");
    CHECK(strstr(plan.why, "нет") != NULL, "отсутствие опоры не названо словами");

    d2k_syn_in none = {.box = NULL, .bytes_len = 0, .signature_off = 0, .transport = 0};
    CHECK(d2k_syn_compose(&none, &plan) < 0, "раскладка собрана без вектора вовсе");
}

/* (2) ПОРОГ ПЕРЕСБОРКИ ИЗМЕРЕН — из него считается раскладка. Порог 517 значит:
 * первая непроходящая позиция 517, значит режем через 516 байт от начала
 * нагрузки. Никакого имени приёма в обосновании нет. */
static void test_layout_from_measured_boundary(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 517;
    d2k_syn_in in = {.box = &box, .bytes_len = 1200, .signature_off = 0, .transport = 6};
    in.payload_start_off = 9;
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "измеренный порог не дал раскладки");
    CHECK(plan.n == 2, "раскладка по одной границе должна дать два сегмента");
    CHECK(plan.cut_abs == 516, "точка разреза не на байт левее порога");
    CHECK(plan.seg[0].off == 0 && plan.seg[0].len == 507,
          "первый сегмент не той длины (ждали 516-9=507)");
    CHECK(plan.seg[1].off == 507 && plan.seg[1].len == 1200 - 516,
          "второй сегмент не той длины");
    CHECK(plan.seg[0].len + plan.seg[1].len == 1200 - 9, "сегменты не покрывают нагрузку");
    CHECK(plan.seg[0].gap_us == 0, "пауза назначена без измерения задержки");
    CHECK(strstr(plan.why, "517") != NULL, "число, из которого выведена раскладка, не названо");
    CHECK(strstr(plan.why, "507") != NULL, "вывод в байтах от начала нагрузки не назван");
    check_no_technique_names(&plan, "порог");

    /* Порог вне снятых байтов — резать по нему нечего. */
    box.reasm_boundary = 5000;
    CHECK(d2k_syn_compose(&in, &plan) < 0, "раскладка собрана по порогу вне байтов");
    CHECK(strstr(plan.why, "вне снятых байтов") != NULL, "причина отказа не названа");
}

/* (3) Вектор говорит «собирает поток» — его порог годится для другого вопроса,
 * и по нему не режем: числа для разреза у нас нет. */
static void test_boundary_ignored_when_reassembles(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_YES;
    box.reasm_boundary = 517;
    d2k_syn_in in = {.box = &box, .bytes_len = 1200, .signature_off = 0, .transport = 6};
    in.payload_start_off = 9;
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) < 0, "раскладка собрана по порогу при «собирает поток»");
    CHECK(strstr(plan.why, "числа для разреза нет") != NULL, "причина не названа");
}

/* (4) ФОРМА БАЙТОВ: сигнатура известна — точка разреза считается из самих
 * байтов (середина остатка), а не берётся из таблицы. */
static void test_layout_from_bytes_shape(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    d2k_syn_in a = {.box = &box, .bytes_len = 300, .signature_off = 100, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&a, &plan) == 0, "раскладка по форме байтов не собрана");
    CHECK(plan.cut_abs == 200, "середина остатка посчитана неверно (ждали 200)");

    d2k_syn_in b = {.box = &box, .bytes_len = 500, .signature_off = 100, .transport = 6};
    CHECK(d2k_syn_compose(&b, &plan) == 0, "вторая форма не дала раскладки");
    CHECK(plan.cut_abs == 300, "точка разреза не следует за формой");
    check_no_technique_names(&plan, "форма");

    d2k_syn_in c = {.box = &box, .bytes_len = 0, .signature_off = 0, .transport = 6};
    CHECK(d2k_syn_compose(&c, &plan) < 0, "раскладка собрана без формы байтов");
}

/* (5) ПЕРЕВОД В ТЕКСТ ИСПОЛНИТЕЛЯ: раскладка переводится в якорь payload_start,
 * и исполнитель принимает результат — вплоть до объекта плана датапата. */
static void test_emit_from_layout(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 517;
    d2k_syn_in in = {.box = &box, .bytes_len = 1200, .signature_off = 0, .transport = 6};
    in.payload_start_off = 9;
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "раскладка по порогу не собрана");
    char text[512], err[240];
    CHECK(d2k_syn_emit(&in, &plan, text, sizeof text, err, sizeof err) == 0,
          "раскладка не переведена в текст исполнителя");
    CHECK(strstr(text, "split payload_start +507") != NULL,
          "смещение не переведено в якорь (ждали +507)");
    static uint8_t tlv[D2K_PLAN_TLV_MAX];
    size_t tlv_len = 0;
    CHECK(d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err) == 0,
          "исполнитель не принял план синтеза");
    CHECK(tlv_len > 0, "план синтеза разобрался в пустой TLV");
    /* ПОСЛЕДНЯЯ ДВЕРЬ: «принят разбором» и «исполним» — разные утверждения. */
    d2k_plan *pl = NULL;
    CHECK(d2k_plan_load(tlv, tlv_len, &pl, err, sizeof err) == 0 && pl != NULL,
          "датапат не загрузил план синтеза");
    d2k_plan_free(pl);
}

/* (6) Начало нагрузки не измерено — переводить нечем: плана нет вовсе, а не
 * половина плана, которая выглядит рабочей. */
static void test_emit_refused_without_anchor(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 517;
    d2k_syn_in in = {.box = &box, .bytes_len = 1200, .signature_off = 0, .transport = 6};
    in.payload_start_off = 0;
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "раскладка от начала байтов не собрана");
    char text[512], err[240];
    CHECK(d2k_syn_emit(&in, &plan, text, sizeof text, err, sizeof err) < 0,
          "план выдан без измеренного начала нагрузки");
    CHECK(text[0] == '\0', "выдана половина плана");
    CHECK(strstr(err, "не измерено") != NULL, "причина отказа не названа");

    d2k_syn_plan empty;
    memset(&empty, 0, sizeof empty);
    CHECK(d2k_syn_emit(&in, &empty, text, sizeof text, err, sizeof err) < 0,
          "пустая раскладка выдана как готовая");
}

/* (7) Исполнитель принимает план по якорям — форма текста существует. */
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
    CHECK(d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err) == 0,
          "исполнитель не принял план по якорям");
    CHECK(tlv_len > 0, "план по якорям разобрался в пустой TLV");
}

int main(void) {
    test_no_measure_no_layout();
    test_layout_from_measured_boundary();
    test_boundary_ignored_when_reassembles();
    test_layout_from_bytes_shape();
    test_emit_from_layout();
    test_emit_refused_without_anchor();
    test_executor_accepts_anchor_plan();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("синтез по замеру: все проверки прошли\n");
    return 0;
}
