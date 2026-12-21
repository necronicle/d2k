/* SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md. */
#ifndef D2K_TG_GENERAL_MAP_H
#define D2K_TG_GENERAL_MAP_H

#include "tg_dc_map.h"

int tg_general_map_publish(const char *path, const tg_dc_snapshot *snapshot, int64_t now);
int tg_general_map_refresh(const char *path);

#endif
