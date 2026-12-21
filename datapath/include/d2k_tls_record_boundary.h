/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TLS_RECORD_BOUNDARY_H
#define D2K_TLS_RECORD_BOUNDARY_H
#include <stddef.h>
#include <stdint.h>

/* Repack one complete, single-record ClientHello into two TLS handshake
 * records without changing any handshake byte. split is the byte offset in
 * the original record, at or after the four-byte handshake header. The caller
 * owns TCP length accounting and must never put this result on a transparent
 * flow without it. Zero means success; refusal leaves output untouched. */
int d2k_tls_record_boundary(const uint8_t *in,size_t len,size_t split,
    uint8_t *out,size_t cap,size_t *written,const char **why);

#endif
