/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* http_props.h — измеренные свойства HTTP-коробки на одной линии/цели.
 *
 * ЗАЧЕМ. Обход открытого HTTP сейчас — фиксированный список заготовок
 * (core/httpsearch.c CANDS). Нужен синтез по замеру (ТЗ §3, AGENTS.md):
 * измерить ДОСТАТОЧНЫЕ свойства коробки и собрать план из свобод протокола.
 *
 * ЧТО ЗДЕСЬ. Только модель: какие свойства подтверждены замером. Никакого
 * ввода-вывода. Каждое значение — «подтверждено на этой линии», а не факт об
 * устройстве DPI. UNKNOWN — ещё не измерено.
 *
 * СВОЙСТВА (каждое — один дифференциальный опыт своим зондом, свой порт):
 *   H1 host_single_segment — Host читается, только когда он целиком в одном
 *      сегменте. Подтверждается, если разрез Host посередине даёт настоящий
 *      ответ, а база — вставку/обрыв/тишину.
 *   H2 arrival_order — сегменты склеиваются по порядку прихода, не по seq.
 *      Подтверждается, если тот же разрез даёт ответ только с хвостом первым
 *      (order reverse).
 *   H3 no_checksum_check — коробка читает приманку с испорченной суммой TCP
 *      (badsum) вместо настоящего запроса. Подтверждается, если приманка
 *      перед целым запросом даёт настоящий ответ.
 *   H4 ignores_seq — коробка читает приманку с номером вне окна
 *      (seqshift), не сверяя seq. Подтверждается тем же приёмом.
 *   H5 keepalive_reinspect — коробка переинспектирует КАЖДЫЙ keep-alive
 *      подзапрос (поле 11.10.2026). Тогда обход обязан защищать каждый.
 *   H6 have_cut/cut_body_bytes — где оборвался ответ живого клиента (код 4).
 *      Это про ответ; задаёт путь ресурса и то, что «успех» = полное тело.
 */
#ifndef D2K_HTTP_PROPS_H
#define D2K_HTTP_PROPS_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    D2K_HTTP_PROP_UNKNOWN = 0,
    D2K_HTTP_PROP_NO      = 1,
    D2K_HTTP_PROP_YES     = 2
} d2k_http_prop;

typedef struct {
    d2k_http_prop host_single_segment;   /* H1 */
    d2k_http_prop arrival_order;         /* H2 */
    d2k_http_prop no_checksum_check;     /* H3 */
    d2k_http_prop ignores_seq;           /* H4 */
    d2k_http_prop keepalive_reinspect;   /* H5 */
    int      have_cut;                   /* H6 */
    uint32_t cut_body_bytes;             /* H6 */
    /* H1 detail: which split anchor actually defeated the box in the winning
       experiment (plan anchor name, "" = not measured). */
    char     winning_anchor[16];
} d2k_http_props;

void d2k_http_props_init(d2k_http_props *p);

/* 1 if at least one property is measured (YES or NO), else 0. */
int d2k_http_props_measured(const d2k_http_props *p);

/* Number of properties confirmed YES (provenance strength). */
int d2k_http_props_yes_count(const d2k_http_props *p);

#endif /* D2K_HTTP_PROPS_H */
