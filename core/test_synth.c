/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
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
    "duplicate", "wssize", "autottl", "tlsrec", "ipfrag", "reverse", "disorder", "fooling",
};

static void check_no_technique_names(const char *why, const char *where) {
    for (size_t i = 0; i < sizeof kForbidden / sizeof kForbidden[0]; i++) {
        if (strstr(why, kForbidden[i])) {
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
    check_no_technique_names(plan.why, "порог");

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
    check_no_technique_names(plan.why, "форма");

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

/* (6а) СЫРОЙ ПРОТОКОЛ БЕЗ ЗАГОЛОВКА ЗАПИСИ: начало нагрузки измерено и равно
 * нулю — это число, а не «не измерено». Из порога пересборки 2 (первый байт
 * разрез проходит, со второго блок возвращается) синтез обязан вывести разрез
 * через 1 байт от начала нагрузки, не зная имени протокола и не имея списка. */
static void test_raw_payload_start_zero(void) {
    d2k_box_props box;
    memset(&box, 0, sizeof box);
    box.reassembles = D2K_PROP_NO;
    box.reasm_boundary = 2;
    d2k_syn_in in = {.box = &box, .bytes_len = 4, .transport = 6};
    in.payload_start_off = 0;
    in.payload_start_known = 1;
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "раскладка сырого входа не собрана");
    CHECK(plan.n == 2 && plan.cut_abs == 1, "разрез сырого входа не на байт левее порога");
    char text[512], err[240];
    CHECK(d2k_syn_emit(&in, &plan, text, sizeof text, err, sizeof err) == 0,
          "сырой план не переведён в текст исполнителя");
    CHECK(strstr(text, "split payload_start +1") != NULL,
          "сырой разрез не переведён в якорь payload_start +1");
    static uint8_t tlv[D2K_PLAN_TLV_MAX];
    size_t tlv_len = 0;
    CHECK(d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err) == 0,
          "исполнитель не принял сырой план синтеза");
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

/* Усечение длины при переходе к проводу оставило бы хвост потока за программой. */
static void test_wire_limits(void) {
    d2k_box_props box = {.reassembles = D2K_PROP_NO, .reasm_boundary = 517};
    d2k_syn_in in = {.box = &box, .bytes_len = 516u + UINT16_MAX, .transport = 6};
    d2k_syn_plan plan;
    CHECK(d2k_syn_compose(&in, &plan) == 0, "допустимая длина потеряна");
    in.bytes_len++;
    CHECK(d2k_syn_compose(&in, &plan) < 0 && plan.n == 0 && strstr(plan.why, "длин"),
          "непредставимая длина выдана как готовый план");
}

/* Наблюдение зависимости от имени не измеряет ни порог, ни координаты.
 * Нельзя выдавать сохранённую программу предыдущего опыта за новый вывод. */
static void test_missing_geometry(void) {
    d2k_box_props box = {0};
    d2k_syn_in in = {.box = &box, .bytes_len = 269, .transport = 6};
    d2k_wire_program p = {.n = 1};
    CHECK(d2k_syn_program(&in, &p) < 0 && !p.n && strstr(p.why, "порог") &&
          strstr(p.why, "сигнатур"), "не названы недостающие координаты");
    check_no_technique_names(p.why, "нет измерений");
    in.signature_off = SIZE_MAX;
    CHECK(d2k_syn_program(&in, &p) < 0 && !p.n, "координата вне снимка принята");
}

/* Сравниваем байты из интерфейса провода, а не текст переходника:
 * потеря заголовка не видна в смещениях от начала нагрузки. */
static void test_wire_program(void) {
    uint8_t bytes[1200];
    for (size_t i = 0; i < sizeof bytes; i++) bytes[i] = (uint8_t)i;
    d2k_box_props box = {.reassembles = D2K_PROP_NO, .reasm_boundary = 517};
    d2k_syn_in in = {.box = &box, .bytes_len = sizeof bytes,
                     .payload_start_off = 9, .transport = 6};
    d2k_wire_program p;
    CHECK(d2k_syn_program(&in, &p) == 0 && p.n == 2, "нет программы по измеренной границе");
    CHECK(p.seg[0].off == 0 && p.seg[0].len == 516 && p.seg[1].off == 516 &&
          p.seg[1].len == sizeof bytes - 516, "смещения провода не от начала потока");
    CHECK(!p.seg[0].delay_us && !p.seg[1].delay_us && strstr(p.why, "не измерена"),
          "задержка не измерялась");
    check_no_technique_names(p.why, "программа");
    size_t covered, repeated;
    CHECK(d2k_wire_coverage(&p, sizeof bytes, &covered, &repeated) == 1 &&
          covered == sizeof bytes && !repeated, "поток покрыт не ровно один раз");
    for (size_t i = 0; i < 2; i++) {
        size_t n;
        int32_t off;
        const uint8_t *b = d2k_wire_bytes(&p, i, bytes, sizeof bytes, &n, &off);
        CHECK(b && off == p.seg[i].off && n == p.seg[i].len &&
              b == bytes + off, "исполнитель получил не исходные байты");
    }
    box.reasm_boundary = 0;
    in.signature_off = 100;
    CHECK(d2k_syn_program(&in, &p) == 0 && p.seg[1].off == 650,
          "не учтена форма снятого потока");
    check_no_technique_names(p.why, "координаты");
}

/* ПОДСТАНОВКА ИДЁТ В ИЗМЕРЕННЫЙ ДИАПАЗОН, А НЕ В НАЧАЛО.
 * Ревью нашло блокер: decision_off проверялся и назывался в обосновании, но не
 * влиял на программу — при любом смещении получались одинаковые сегменты, то
 * есть опыт измерил бы не тот участок. Утверждаем обратное: разные смещения —
 * разные программы, и литерал стоит ровно перед диапазоном. */
static void test_decoy_at_measured_offset(void) {
    uint8_t hello[300]; memset(hello, 0x16, sizeof hello);
    d2k_box_props box; memset(&box, 0, sizeof box);
    d2k_syn_in in; memset(&in, 0, sizeof in);
    in.box = &box; in.bytes_len = sizeof hello; in.transport = 6;
    const uint8_t decoy[] = "same-length-name";
    const size_t dl = sizeof decoy;
    d2k_syn_model a, b;
    memset(&a, 0, sizeof a); memset(&b, 0, sizeof b);
    a.tolerates_overlap = b.tolerates_overlap = 1;
    a.decision_off = 40; a.decision_len = (long)dl;
    b.decision_off = 90; b.decision_len = (long)dl;
    d2k_wire_program pa, pb;
    CHECK(d2k_syn_program_replace(&in, &a, decoy, dl, &pa) == 0, "программа со смещением 40 не собрана");
    CHECK(d2k_syn_program_replace(&in, &b, decoy, dl, &pb) == 0, "программа со смещением 90 не собрана");
    /* Литерал — второй сегмент, и перед ним ровно измеренный срез. */
    CHECK(pa.n == 3 && pa.seg[0].src == D2K_WIRE_FROM_STREAM && pa.seg[0].len == 40,
          "перед подстановкой нет среза до диапазона");
    CHECK(pa.seg[1].src == D2K_WIRE_LITERAL && pa.seg[1].len == dl,
          "подстановка не в измеренном диапазоне");
    CHECK(pa.seg[2].src == D2K_WIRE_FROM_STREAM && pa.seg[2].off == 40,
          "поток после подстановки начинается не с конца диапазона");
    CHECK(pb.seg[2].off == 90 && pb.seg[0].len == 90,
          "смещение не влияет на программу — подстановка легла не туда");
    /* Покрытие тем же объёмом: до диапазона + остаток = весь поток. */
    size_t cov = 0, ovl = 0;
    CHECK(d2k_wire_coverage(&pa, sizeof hello, &cov, &ovl) == 1 && cov == sizeof hello,
          "программа с подстановкой не покрывает поток целиком");
}

int main(void) {
    test_missing_geometry();
    test_wire_program();
    test_no_measure_no_layout();
    test_wire_limits();
    test_layout_from_measured_boundary();
    test_boundary_ignored_when_reassembles();
    test_layout_from_bytes_shape();
    test_emit_from_layout();
    test_emit_refused_without_anchor();
    test_raw_payload_start_zero();
    test_executor_accepts_anchor_plan();
    test_decoy_at_measured_offset();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("синтез по замеру: все проверки прошли\n");
    return 0;
}
