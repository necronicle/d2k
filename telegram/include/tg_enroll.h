/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_ENROLL_H
#define D2K_TG_ENROLL_H
#include "tg_identity.h"
#include "tg_tls.h"
#define TG_ENROLL_SIZE 120
int tg_enroll_proof(const tg_identity *identity, uint8_t out[TG_ENROLL_SIZE]);
int tg_enroll_attempt(const char *hostname, uint16_t port, const char *connect_ip,
                      SSL_CTX *ctx, enum tg_tls_mode mode, const uint8_t proof[TG_ENROLL_SIZE]);
int tg_enroll_identity(const char *hostname, uint16_t port,
                       const char *connect_ip, const char *ca_bundle,
                       const tg_identity *identity);
#endif
