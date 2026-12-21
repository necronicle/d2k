/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_PLAN_BRIDGE_H
#define D2K_PLAN_BRIDGE_H

#include "d2k_plan.h"
#include "d2k_wireplan.h"

/* Локальный план для одного входа TCP. План хранит копию программы и
 * контрольных байтов, поскольку синтез может закончиться до применения.
 * Посылки заимствуют литералы у плана, срезы — у пакета: оба должны жить
 * до d2k_actions_free. Освобождение плана — d2k_plan_free.
 * При отказе возвращает -1, обнуляет *out и сообщает причину в err. */
int d2k_plan_from_stream(const d2k_wire_program *program,
                         const uint8_t *stream, size_t len,
                         d2k_plan **out, char *err, size_t errlen);

#endif
