/* SPDX-FileCopyrightText: 2026 D2O contributors
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/t0fox/d2o (f7636f01f69861701b7f5a7412de967a77e5650f)
 * Keep the MIT notice in THIRD_PARTY_NOTICES.md when redistributing. */
#ifndef D2K_TG_MTPROTO_DISCOVERY_H
#define D2K_TG_MTPROTO_DISCOVERY_H

#include "tg_dc_map.h"

#include <stddef.h>
#include <stdint.h>

/* После успеха endpoints принадлежат snapshot; освобождаются destroy-функцией. */
int tg_mtproto_config_parse(const uint8_t *data, size_t len, int64_t now,
                            tg_dc_snapshot *out);
/* 0 — найден rpc_result, 1 — только допустимое service-сообщение, -1 — ошибка. */
int tg_mtproto_parse_rpc_result(const uint8_t *body, size_t body_len,
                                uint64_t request_message_id,
                                uint32_t outer_seqno, const uint8_t **result,
                                size_t *result_len);
/* При local_relay исходный IPv4-сокет привязывается к loopback. */
int tg_mtproto_discover_config(const char *numeric_address, uint16_t port,
                               uint32_t dc_id, uint32_t timeout_ms,
                               int local_relay, int64_t now,
                               tg_dc_snapshot *out);

#endif
