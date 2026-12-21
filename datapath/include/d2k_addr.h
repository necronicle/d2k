/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_ADDR_H
#define D2K_ADDR_H
#include <stddef.h>
#include <stdint.h>
/* Network bytes; IPv4 uses bytes[0..3], with a zero tail. */
typedef struct { uint8_t family; uint8_t bytes[16]; } d2k_addr;
/* Literal addresses only. Failure leaves out unchanged; no DNS or scope IDs. */
int d2k_addr_parse(const char *text, d2k_addr *out);
size_t d2k_addr_text(const d2k_addr *addr, char *out, size_t cap);
int d2k_addr_equal(const d2k_addr *a, const d2k_addr *b);
#endif
