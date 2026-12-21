/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_PROVIDER_IPS_H
#define D2K_PROVIDER_IPS_H
#include <stddef.h>
#include <stdint.h>
#include "d2k_dns_capture.h"

typedef struct {
    uint8_t family, address[16];
} d2k_provider_ip;
typedef struct {
    d2k_provider_ip *entries;
    size_t count, cap;
    int dirty;
    uint64_t device, inode, size, mtime_sec, mtime_nsec;
    int cached;
} d2k_provider_ips;

int d2k_provider_ips_observe(d2k_provider_ips *, const d2k_dns_answer *, uint64_t now);
int d2k_provider_ips_has(const d2k_provider_ips *, const uint8_t *, int family, uint64_t now);
void d2k_provider_ips_free(d2k_provider_ips *);
int d2k_provider_ips_load(d2k_provider_ips *, const char *, uint64_t now);
int d2k_provider_ips_refresh(d2k_provider_ips *, const char *, uint64_t now);
int d2k_provider_ips_save(d2k_provider_ips *, const char *, uint64_t now);
#endif
