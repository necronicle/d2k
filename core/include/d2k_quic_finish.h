/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */
#ifndef D2K_QUIC_FINISH_H
#define D2K_QUIC_FINISH_H
#include <string.h>
#include "d2k_tls13core.h"

static inline size_t qc_finish(const uint8_t secret[32], uint8_t *tr, size_t n,
                               size_t cap, int requested, uint8_t out[44]) {
    size_t off = 0;
    /* RFC 8446 §4.4.2. No client identity in a measurement. */
    if (n > cap) return 0;
    if (requested) {
        static const uint8_t empty[] = {D2K_T13_CERTIFICATE,0,0,4,0,0,0,0};
        if (cap-n < sizeof empty) return 0;
        memcpy(tr+n, empty, sizeof empty);
        memcpy(out, empty, sizeof empty);
        n += sizeof empty;
        off = sizeof empty;
    }
    out[off] = D2K_T13_FINISHED;
    out[off+1] = out[off+2] = 0;
    out[off+3] = 32;
    if (d2k_t13_finished_mac(secret, tr, n, out+off+4)) return 0;
    return off+36;
}
#endif
