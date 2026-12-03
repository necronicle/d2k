/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#ifndef D2K_RECORD_REPLY_RULES_H
#define D2K_RECORD_REPLY_RULES_H
#include <stdint.h>
#include "d2k_ctq.h"

/* One private raw chain for exact pre-conntrack replies of shifted streams. */
int d2k_record_reply_rules_open(void);
int d2k_record_reply_rules_add(const d2k_ct_tuple *reply, uint16_t queue);
int d2k_record_reply_rules_remove(const d2k_ct_tuple *reply, uint16_t queue);
void d2k_record_reply_rules_close(void);
#endif
