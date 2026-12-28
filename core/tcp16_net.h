/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_NET_H
#define D2K_TCP16_NET_H
#include "d2k_link.h"
struct t16_history;
typedef struct n16_service n16_service;
n16_service *n16_start(const struct t16_history *,int fd,uint32_t measure_mark,
    uint32_t probe_mark,size_t send_cap,const char *catalog,int64_t now_ms);
void n16_stop(n16_service *);
int n16_wake_fd(const n16_service *);
void n16_tick(n16_service *,int64_t now_ms);
int n16_event(n16_service *,const d2k_ev *);
#endif
