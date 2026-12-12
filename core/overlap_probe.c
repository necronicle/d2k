/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* overlap_probe.c — один опыт: терпит ли путь перекрытие. */
#include <stdio.h>
#include <string.h>

#include "d2k_overlap_probe.h"
#include "d2k_synth.h"

d2k_ovl_res d2k_overlap_probe(const uint8_t *hello, size_t hello_len,
                              size_t name_off, size_t name_len,
                              const uint8_t *decoy, size_t decoy_len,
                              d2k_overlap_send_fn send, void *ctx,
                              char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!hello || !hello_len || !decoy || !send) {
        if (why && whycap) { snprintf(why, whycap, "опыт не состоялся: нет байтов, подстановки или отправки"); }
        return D2K_OVL_UNMEASURED;
    }
    /* Диапазон решения — координаты имени в снятых байтах. Это факт байтов:
       имя найдено разбором, а не назначено нами. */
    if (!name_len || name_off + name_len > hello_len) {
        if (why && whycap) { snprintf(why, whycap, "не измерено: имени в снятых байтах нет"); }
        return D2K_OVL_UNMEASURED;
    }
    /* Длина подстановки обязана совпасть: иначе поедут длины полей записи, и
       опыт измерит порчу, а не перекрытие. */
    if (decoy_len != name_len) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "опыт не состоялся: подстановка %zu байт при имени %zu — длины полей поедут",
                     decoy_len, name_len);
        }
        return D2K_OVL_UNMEASURED;
    }
    /* Подстановка ложится приставкой ПЕРЕД нагрузкой, то есть в начало
       потока. Значит опыт осмыслен только когда диапазон решения начинается с
       нуля; иначе он измерил бы не тот участок. Врать «измерено» нельзя. */
    if (name_off != 0) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "не измерено: диапазон решения начинается с %zu, а подстановка "
                     "пока выражается только с начала потока", name_off);
        }
        return D2K_OVL_UNMEASURED;
    }
    d2k_syn_in in;
    memset(&in, 0, sizeof in);
    static d2k_box_props box;                 /* для синтеза нужен вектор; здесь он не источник чисел */
    memset(&box, 0, sizeof box);
    in.box = &box;
    in.bytes_len = hello_len;
    in.payload_start_off = 0;
    in.transport = 6;
    d2k_syn_model m;
    m.decision_off = (long)name_off;
    m.decision_len = (long)name_len;
    m.tolerates_overlap = 1;                  /* гипотеза опыта: проверяем её ответом */
    d2k_wire_program prog;
    if (d2k_syn_program_replace(&in, &m, decoy, decoy_len, &prog) != 0) {
        if (why && whycap) { snprintf(why, whycap, "опыт не состоялся: %s", prog.why); }
        return D2K_OVL_UNMEASURED;
    }
    const int rc = send(&prog, hello, hello_len, ctx);
    if (rc < 0) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "опыт не состоялся: отправка не удалась (диапазон %zu..%zu)",
                     name_off, name_off + name_len);
        }
        return D2K_OVL_UNMEASURED;
    }
    if (why && whycap) {
        snprintf(why, whycap,
                 "диапазон решения %zu..%zu (%zu байт), подстановка %zu байт, сервер %s",
                 name_off, name_off + name_len, name_len, decoy_len,
                 rc == 1 ? "ответил — перекрытие проходит" : "промолчал — перекрытие не проходит");
    }
    return rc == 1 ? D2K_OVL_YES : D2K_OVL_NO;
}
