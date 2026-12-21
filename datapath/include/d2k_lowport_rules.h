/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_LOWPORT_RULES_H
#define D2K_LOWPORT_RULES_H

#include <stddef.h>
#include <stdint.h>
#include "d2k_ctq.h"

/* Точные NAT-правила для низкого исходного порта (d2k_lowport.h).
 *
 * Для КАЖДОГО потока в nat POSTROUTING своей семьи ставится правило точной
 * исходной четвёрки:
 *   -p udp -s CLIENT -d SERVER --sport PORT --dport DPORT
 *   -j MASQUERADE --to-ports P
 * Оно меняет исходный порт только этому потоку; обратную трансляцию
 * ответов делает conntrack по тому же правилу, поэтому соседние соединения
 * не меняются. Порт P выбран таблицей d2k_lowport свободным ниже dport.
 * Операции идут через lwexec (не блокируют цикл пакетов). */
typedef struct d2k_lowport_rules d2k_lowport_rules;

d2k_lowport_rules *d2k_lowport_rules_start(size_t flows, size_t capacity);
/* prepare starts async installation. 1 ready, -1 pending, 0 unavailable.
 * port=0 delegates allocation to the worker. */
int d2k_lowport_rules_request(void *, const d2k_ct_tuple *, uint64_t gen,
                              uint64_t now, int prepare, uint16_t *port);
void d2k_lowport_rules_tick(d2k_lowport_rules *, uint64_t now);
size_t d2k_lowport_rules_poll(d2k_lowport_rules *r);
/* Отменить установку или снять правило указанного поколения потока. */
void d2k_lowport_rules_forget(void *ctx, const d2k_ct_tuple *flow,
                              uint16_t port, uint64_t gen);
void d2k_lowport_rules_stop(d2k_lowport_rules *r);

#endif
