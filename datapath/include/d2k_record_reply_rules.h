/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_RECORD_REPLY_RULES_H
#define D2K_RECORD_REPLY_RULES_H
#include <stdint.h>
#include <stddef.h>
#include "d2k_ctq.h"

/* One private raw chain for exact pre-conntrack replies of shifted streams. */
typedef struct d2k_record_rules d2k_record_rules;
d2k_record_rules *d2k_record_rules_start(uint16_t queue, size_t flows, size_t capacity);
/* prepare reserves the tuple until CLEAR completes. Otherwise check readiness
 * for this incarnation. Both paths poll once and never wait for a child. */
int d2k_record_rules_gate(void *ctx, const d2k_ct_tuple *reply, uint64_t gen, int prepare);
size_t d2k_record_rules_poll(d2k_record_rules *rules);
typedef uint64_t (*d2k_record_owner_fn)(void *ctx, const d2k_ct_tuple *reply);
void d2k_record_rules_sweep(d2k_record_rules *rules, d2k_record_owner_fn owner, void *ctx);
void d2k_record_rules_stop(d2k_record_rules *rules);
#endif
