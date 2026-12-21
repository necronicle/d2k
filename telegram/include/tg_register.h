/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_REGISTER_H
#define D2K_TG_REGISTER_H

#include "tg_identity.h"
#include <stdint.h>

#define TG_REGISTER_ID_CONFLICT (-2)

/* connect_ip may be an IPv4 literal to bypass broken DNS while hostname is
 * retained for TLS SNI, certificate checks and the HTTP Host header. */
const char *tg_register_last_error(void);
int tg_register_identity(const char *hostname, uint16_t port,
                         const char *connect_ip, const char *ca_bundle,
                         const char *secret, const tg_identity *identity);

#endif
