/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_TLS_H
#define D2K_TG_TLS_H

#include <openssl/ssl.h>

enum tg_tls_mode { TG_TLS_DEFAULT, TG_TLS_SHORT13, TG_TLS_12, TG_TLS_QUIC };
#define TG_NETWORK_ERROR (-1)
#define TG_SECURITY_ERROR (-3)
int tg_tls_handshake(SSL_CTX *ctx, int fd, const char *host, const char *sni,
                     enum tg_tls_mode mode, SSL **result);
SSL_CTX *tg_tls_client_context(const char *ca_bundle);
/* The fd must already be connected to the chosen direct or resolved IP.
 * hostname is still used for SNI and certificate verification. */
SSL *tg_tls_connect_fd(SSL_CTX *ctx, int fd, const char *hostname);
/* Diagnostic control: authenticate hostname even when the wire SNI differs. */
SSL *tg_tls_connect_fd_sni(SSL_CTX *ctx, int fd, const char *hostname, const char *sni);

#endif
