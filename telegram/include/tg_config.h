/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_CONFIG_H
#define D2K_TG_CONFIG_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int enabled;
    char relay_url[512];
    char relay_connect_ip[64];
    char relay_secret[512];
    char identity_path[512];
    char ca_bundle[512];
    char status_path[512];
    uint16_t listen_port;
    uint16_t enroll_port;
} tg_config;

typedef struct {
    char host[256];
    char path[128];
    char connect_ip[64];   /* TG_RELAY_IP: адрес подключения при прежнем имени */
    uint16_t port;
} tg_relay_url;

/* Strictly reads only Telegram-owned keys; unknown D2K config keys are ignored. */
int tg_config_read(const char *path, tg_config *out);
int tg_relay_url_parse(const char *url, tg_relay_url *out);
void tg_config_clean(tg_config *config);

#endif
