/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_LISTENER_H
#define D2K_TG_LISTENER_H

#include <stddef.h>
#include <stdint.h>

#define TG_LISTEN_PORT 1443u
#define TG_SO_ORIGINAL_DST 80

int tg_listener_decode_original_dst(const uint8_t *raw, size_t len,
                                    uint16_t *port, uint8_t ipv4[4]);
int tg_listener_is_self_dial(const uint8_t ipv4[4], uint16_t port,
                             const uint16_t *listen_ports, size_t port_count);
int tg_listener_get_original_dst(int fd, uint16_t *port, uint8_t ipv4[4]);

int tg_listener_decode6(const void *raw,size_t len,uint8_t ip[16]);
int tg_listener_original6(int fd,uint16_t *port,uint8_t ip[16]);

#endif
