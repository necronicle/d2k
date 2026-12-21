/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_RST_LOG_H
#define D2K_RST_LOG_H

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include "d2k_track.h"
#include "../../runtime/d2k_rst_trace.h"

static inline __attribute__((format(printf, 6, 7)))
void d2k_rst_log(d2k_rst_trace_budget *budget, uint64_t at_ns,
                               const char *stage, const char *reason,
                               const d2k_key *key, const char *fmt, ...) {
    unsigned suppressed;
    if (!d2k_rst_trace_take(budget, at_ns / 1000000, &suppressed)) return;
    unsigned family = key && key->family == 6 ? 6 : 4;
    uint32_t tag = key ? d2k_rst_trace_tag(family,
        family == 6 ? key->low_ip6 : (const uint8_t *)&key->low_ip,
        family == 6 ? key->high_ip6 : (const uint8_t *)&key->high_ip,
        ntohs(key->low_port), ntohs(key->high_port)) : 0;
    int saved_errno = errno;
    char detail[224];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(detail, sizeof detail, fmt, ap);
    va_end(ap);
    fprintf(stderr, "d2kd: rst-trace stage=%s reason=%s flow=%08x ms=%llu suppressed=%u %s\n",
            stage, reason, (unsigned)tag, (unsigned long long)(at_ns / 1000000),
            suppressed, detail);
    errno = saved_errno;
}

#endif
