/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Necronicle */
#ifndef D2K_TG_GENERAL_MAP_H
#define D2K_TG_GENERAL_MAP_H

#include "tg_dc_map.h"

int tg_general_map_publish(const char *path, const tg_dc_snapshot *snapshot, int64_t now);
int tg_general_map_refresh(const char *path);
int tg_general_map_local_request(int fd);

#endif
