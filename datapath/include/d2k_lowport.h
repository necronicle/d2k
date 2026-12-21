/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_LOWPORT_H
#define D2K_LOWPORT_H

#include <stddef.h>
#include <stdint.h>
#include "d2k_ctq.h"

/* ВЫБОР НИЗКОГО ИСХОДНОГО ПОРТА ДЛЯ КОНКРЕТНОГО ПОТОКА (свойство
 * low_source_port). Таблицей владеет рабочий поток NAT в d2kd. Он
 * выбирает свободный порт строго ниже порта назначения, помнит его за
 * исходной четвёркой (клиент -> сервер), не трогает соседние соединения и
 * не выдаёт занятый порт. Обратная трансляция ответов делается ядром по
 * точному NAT-правилу (d2k_lowport_rules.h), а не подменой соседних потоков.
 *
 * Занятыми считаются: порты, уже выданные этой таблицей; порты локальных
 * сокетов и существующих записей conntrack (d2k_lowport_proc_busy) и всё,
 * что скажет подменяемый крючок в тестах. */

#define D2K_LOWPORT_SLOTS 64
#define D2K_LOWPORT_TTL_NS (300ull * 1000000000ull)

typedef struct {
    uint8_t used;
    d2k_ct_tuple flow;       /* orig: клиент -> сервер, порты в сетевом порядке */
    uint16_t port;           /* выбранный исходный порт, host order */
    uint64_t gen;            /* incarnation потока/правила */
    uint64_t expires_ns;
} d2k_lowport_entry;

typedef int (*d2k_lowport_busy_fn)(void *ctx, uint8_t family, uint16_t port);
typedef void (*d2k_lowport_expire_fn)(void *ctx, const d2k_ct_tuple *flow,
                                      uint16_t port, uint64_t gen);

typedef struct d2k_lowport {
    size_t limit, used;
    d2k_lowport_busy_fn busy;
    void *busy_ctx;
    d2k_lowport_entry entries[];
} d2k_lowport;

d2k_lowport *d2k_lowport_new(size_t slots);
void d2k_lowport_free(d2k_lowport *t);
void d2k_lowport_set_busy(d2k_lowport *t, d2k_lowport_busy_fn fn, void *ctx);

/* Занятость по /proc/net/{udp,udp6,tcp,tcp6} и /proc/net/nf_conntrack:
 * локальные сокеты и уже существующие NAT-кортежи не должны совпасть с
 * выбранным портом. Возвращает 1 — занят, 0 — свободен. */
int d2k_lowport_proc_busy(void *ctx, uint8_t family, uint16_t port);

/* Выбирает (или возвращает уже выбранный для этой четвёрки) порт ниже dport.
 * 0 — успех; -1 — нет свободного порта или неверный вход, why называет
 * причину. is_new = 1, если запись создана этим вызовом. */
int d2k_lowport_claim(d2k_lowport *t, const d2k_ct_tuple *flow, uint64_t gen,
                      uint64_t now_ns, uint16_t *port_out, int *is_new,
                      char *why, size_t why_cap);
int d2k_lowport_lookup(const d2k_lowport *t, const d2k_ct_tuple *flow,
                       uint16_t *port_out, uint64_t *gen_out);
/* Снимает запись потока; при успехе отдаёт её порт и поколение. */
int d2k_lowport_release(d2k_lowport *t, const d2k_ct_tuple *flow,
                        uint16_t *port_out, uint64_t *gen_out);
/* Убирает истёкшие записи, сообщая вызывающему о каждой для снятия правила. */
size_t d2k_lowport_sweep(d2k_lowport *t, uint64_t now_ns,
                         d2k_lowport_expire_fn fn, void *ctx);

#endif
