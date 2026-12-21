/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* http_compose.h — сборка плана обхода открытого HTTP из измеренных свойств.
 *
 * В отличие от фиксированной лестницы (core/httpsearch.c CANDS), здесь план
 * СОБИРАЕТСЯ из подтверждённых свойств коробки (http_props.h) и свобод
 * протокола (разрез по якорю, порядок, пауза, приманка с порчей). Каждый
 * параметр имеет записанное происхождение — какой замер его выбрал.
 *
 * План — текст d2k_plantlv (schema 1, minexec 11), как у заготовок, поэтому
 * ставится теми же ops.set_probe/set_plan без нового провода.
 */
#ifndef D2K_HTTP_COMPOSE_H
#define D2K_HTTP_COMPOSE_H

#include <stddef.h>
#include <stdint.h>

#include "http_props.h"

/* Имя приманки HTTP-поиска (та же, что у TLS-поиска и заготовок). */
#define D2K_HTTP_DECOY "disk.rzd.ru"

/* Собрать один текст плана из подтверждённых свойств.
 *
 * Возвращает:
 *    1 — buf заполнен планом; why — происхождение (какое свойство → что);
 *    0 — текущие свойства не обосновывают плана (нет ни одного YES среди
 *        H1..H4), вызывающий уходит в явный резервный подбор;
 *   -1 — ошибка аргументов/переполнение буфера.
 *
 * Используются ТОЛЬКО свойства, подтверждённые YES. Якорь разреза берётся из
 * p->winning_anchor (что реально победило в опыте), иначе середина имени.
 */
int d2k_http_compose_plan(const d2k_http_props *p, const uint8_t id[16],
                          char *buf, size_t cap, char *why, size_t whycap);

/* Из модели свойств собрать ОЧЕРЕДЬ кандидатов-ключей (коротких, восстановимых
 * d2k_hs_candidate_text) для резервного подбора. Возвращает число ключей.
 *
 * Порядок — от простого к составному, только по тому, что замер ещё не покрыл:
 *   • H1 не подтверждён (разрез по середине имени не взял) — очередь меряет
 *     другие свободные якоря разреза (sld_middle, hello_middle) и их сочетания
 *     со свободой порядка и приманки;
 *   • H1 подтверждён — очередь собирает план на победившем якоре из
 *     подтверждённых H2 (порядок), H3 (сумма), H4 (номер).
 *
 * H5 (переинспекция keep-alive) не меняет план: он применяется к каждому
 * запросу, а замер H5 — это два полных ответа подряд в зонде.
 */
size_t d2k_http_compose_candidates(const d2k_http_props *p,
                                   char keys[][40], size_t max);

#endif /* D2K_HTTP_COMPOSE_H */
