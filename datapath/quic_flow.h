/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_QUIC_FLOW_H
#define D2K_QUIC_FLOW_H

#include "d2k_track.h"

static int flow_quic_feed(d2k_flow *f, const uint8_t *payload, size_t len,
                          char name[256], int *complete) {
    if (!f->quic_assembly) {
        f->quic_assembly = &f->storage->udp.quic;
        d2k_quic_assembly_init(f->quic_assembly);
    }
    int named = d2k_quic_assembly_feed(f->quic_assembly, payload, len, name, 256);
    if (named >= 1) {
        uint64_t mid = 0;
        if (d2k_quic_assembly_sni_mid(f->quic_assembly, &mid) == 0) {
            f->quic_split_mid = mid;
            f->quic_split_mid_valid = 1;
        }
    }
    *complete = named >= 0 && d2k_quic_assembly_complete(f->quic_assembly);
    return named;
}
#endif
