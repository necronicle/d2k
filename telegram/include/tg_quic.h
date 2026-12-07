/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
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
