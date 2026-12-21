/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_RST_TRACE_H
#define D2K_RST_TRACE_H

#include <stdint.h>

/* Fixed-size, independent budgets for each stage. Report suppression with
 * the first line in the next window. Callers use their existing monotonic clock. */
typedef struct {
    uint64_t window;
    unsigned printed, suppressed;
} d2k_rst_trace_budget;

static inline int d2k_rst_trace_take(d2k_rst_trace_budget *b, uint64_t ms,
                                     unsigned *suppressed) {
    uint64_t window = ms / 60000;
    *suppressed = 0;
    if (window > b->window) {
        b->window = window;
        b->printed = 0;
        *suppressed = b->suppressed;
        b->suppressed = 0;
    }
    if (b->printed == 32) {
        if (b->suppressed < UINT32_MAX) b->suppressed++;
        return 0;
    }
    b->printed++;
    return 1;
}

/* Correlate the canonical TCP tuple at all stages without printing addresses,
 * names, packet bytes or execution tokens. This tag is only a diagnostic hint. */
static inline uint32_t d2k_rst_trace_tag(unsigned family,
                                        const uint8_t *low, const uint8_t *high,
                                        uint16_t low_port, uint16_t high_port) {
    uint32_t h = (2166136261u ^ family) * 16777619u;
    unsigned len = family == 6 ? 16 : 4;
    for (unsigned i = 0; i < len; i++) h = (h ^ low[i]) * 16777619u;
    for (unsigned i = 0; i < len; i++) h = (h ^ high[i]) * 16777619u;
    h = (h ^ low_port) * 16777619u;
    return (h ^ high_port) * 16777619u;
}

#endif
