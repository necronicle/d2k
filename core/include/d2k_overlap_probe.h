/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_overlap_probe.h — ИЗМЕРЕНИЕ: ТЕРПИТ ЛИ ПУТЬ ПЕРЕКРЫТИЕ.
 *
 * ЗАЧЕМ. Синтез умеет построить программу, где сторона, читающая поток по
 * порядку прихода, видит одни байты, а собирающая по номерам — другие. Но
 * применять её можно только если это свойство ПУТИ ИЗМЕРЕНО: на одном пути
 * перекрытие проходит, на другом нет. Владелец 12.12.2026: «не измерено» не
 * должно превращаться ни в «да», ни в «нет».
 *
 * КАК МЕРЯЕТСЯ. Один опыт: диапазон решения берётся из координат имени в
 * снятом приветствии (это факт байтов, а не догадка), подстановка той же длины,
 * программа собирается d2k_syn_program_replace и отправляется вызывающим.
 * Ответил сервер — перекрытие на этом пути проходит. Не ответил — не проходит.
 * Опыт не состоялся — «не измерено», и это отдельный исход, а не «нет».
 *
 * ЧЕГО ЗДЕСЬ НЕТ. Здесь нет ни отправки, ни сети: отправку даёт вызывающий
 * (в движке — испытание плана, в тесте — заглушка). Поэтому проверяется само
 * измерение, а не провод.
 */
#ifndef D2K_OVERLAP_PROBE_H
#define D2K_OVERLAP_PROBE_H

#include <stddef.h>
#include <stdint.h>

#include "d2k_wireplan.h"

typedef enum {
    D2K_OVL_YES = 1,        /* сервер ответил — перекрытие проходит */
    D2K_OVL_NO = 0,         /* сервер промолчал — не проходит */
    D2K_OVL_UNMEASURED = -1 /* опыт не состоялся: числа нет или отправка не удалась */
} d2k_ovl_res;

/* Отправка программы. 1 — сервер ответил, 0 — промолчал, <0 — опыт не
 * состоялся (нет сокета, отказ исполнителя и т.п.). */
typedef int (*d2k_overlap_send_fn)(const d2k_wire_program *prog,
                                   const uint8_t *stream, size_t stream_len,
                                   void *ctx);

/* Провести опыт. hello/hello_len — снятые байты клиента; name_off/name_len —
 * координаты имени в них; decoy/decoy_len — подстановка (длина обязана
 * совпадать с name_len); send/ctx — отправка.
 *
 * why — обоснование с числами: диапазон, длина подстановки, исход. */
d2k_ovl_res d2k_overlap_probe(const uint8_t *hello, size_t hello_len,
                              size_t name_off, size_t name_len,
                              const uint8_t *decoy, size_t decoy_len,
                              d2k_overlap_send_fn send, void *ctx,
                              char *why, size_t whycap);

#endif /* D2K_OVERLAP_PROBE_H */
