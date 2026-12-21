/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef TG_QUIC_H
#define TG_QUIC_H

#include <stdint.h>

/* One bidirectional stream per QUIC connection, carrying the existing inner
 * TLS session. Close the returned socket to release the stream and connection.
 * Returns -2 on certificate/trust failure, -1 on other errors. */
int tg_quic_connect(const char *ipv4, uint16_t port, const char *server_name,
                    const char *ca_bundle);
#endif
