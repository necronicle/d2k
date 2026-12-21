/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include "http_props.h"

#include <string.h>

void d2k_http_props_init(d2k_http_props *p) {
    if (!p) { return; }
    memset(p, 0, sizeof *p);
    p->host_single_segment = D2K_HTTP_PROP_UNKNOWN;
    p->arrival_order       = D2K_HTTP_PROP_UNKNOWN;
    p->no_checksum_check   = D2K_HTTP_PROP_UNKNOWN;
    p->ignores_seq         = D2K_HTTP_PROP_UNKNOWN;
    p->keepalive_reinspect = D2K_HTTP_PROP_UNKNOWN;
}

static int confirmed(d2k_http_prop v) {
    return v == D2K_HTTP_PROP_YES || v == D2K_HTTP_PROP_NO;
}

int d2k_http_props_measured(const d2k_http_props *p) {
    if (!p) { return 0; }
    return confirmed(p->host_single_segment) || confirmed(p->arrival_order) ||
           confirmed(p->no_checksum_check) || confirmed(p->ignores_seq) ||
           confirmed(p->keepalive_reinspect) || p->have_cut;
}

int d2k_http_props_yes_count(const d2k_http_props *p) {
    if (!p) { return 0; }
    int n = 0;
    n += p->host_single_segment == D2K_HTTP_PROP_YES;
    n += p->arrival_order       == D2K_HTTP_PROP_YES;
    n += p->no_checksum_check   == D2K_HTTP_PROP_YES;
    n += p->ignores_seq         == D2K_HTTP_PROP_YES;
    n += p->keepalive_reinspect == D2K_HTTP_PROP_YES;
    return n;
}
