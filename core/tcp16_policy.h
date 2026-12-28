/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_POLICY_H
#define D2K_TCP16_POLICY_H
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
#include "d2k_resource.h"
#include "d2k_volume.h"
#include "../datapath/tcp16_map.h"

typedef struct {
    uint32_t asn;
    const char *ip,*host,*path;
} n16_point;

static const n16_point n16_points[]={
#include "profiles/tcp16_controls.inc"
};
#define N16_NPOINTS (sizeof n16_points/sizeof n16_points[0])

enum { N16_UNKNOWN,N16_PASS,N16_CUT };
enum { N16_WINDOW=65536 };
typedef struct {
    int code;
    uint64_t bytes;
    uint16_t tls;
    int status;
    int wire_basis,partial;
    uint64_t wire;
} n16_reading;

/* A public test file has known volume. Measure only progress up to the
 * requested boundary, never report an entire object as downloaded. */
static inline n16_reading n16_read_rx(const d2k_ver_result *r) {
    n16_reading v={.bytes=r->body_bytes,.tls=r->negotiated_tls,.status=r->status,
                   .wire=r->rx_tls_wire_bytes};
    if(!r->http_request_sent || r->name_ok!=1 || r->peer_auth_failed ||
       r->cloudflare_challenge || r->unsupported || r->local_refusal ||
       r->rx_tls_alert || r->header_eof || r->replay_proof ||
       (v.tls!=0x304 && v.tls!=0x303) || r->http_outcome==D2K_HTTP_BLOCKED)return v;
    if(!r->status && r->rx_tls_record_missing && !r->local_limit) {
        /* No plaintext yet. Never compare ciphertext to an HTTP byte count. */
        v.wire_basis=1;
        v.bytes=v.wire;
        if(v.bytes>=D2K_VOL_MIN_KB*1024 && v.bytes<N16_WINDOW)v.code=N16_CUT;
        else if(v.bytes && v.bytes<D2K_VOL_MIN_KB*1024)v.partial=1;
        return v;
    }
    if(!r->body_framing_valid || r->body_encoding || !r->body_has_length ||
       (r->status!=200 && r->status!=206) || r->body_expected<N16_WINDOW ||
       v.bytes>r->body_expected)return v;
    if(r->status==206 && (!r->has_content_range || r->range_start ||
       r->range_end!=N16_WINDOW-1 || r->body_expected!=N16_WINDOW ||
       !r->range_total_known || r->range_total<N16_WINDOW))return v;
    if(v.bytes>=N16_WINDOW && (r->body_complete || r->status==200))v.code=N16_PASS;
    else if(!r->local_limit && !r->body_complete && v.bytes<N16_WINDOW) {
        /* A partly received TLS record may hold the rest of the plaintext.
         * Use one consistent unit for both observations and the trial. */
        if(v.bytes<D2K_VOL_MIN_KB*1024 && r->rx_tls_record_missing) {
            v.wire_basis=1;
            v.bytes=v.wire;
        }
        if(v.wire>=D2K_VOL_MIN_KB*1024 && v.bytes>=D2K_VOL_MIN_KB*1024 &&
           v.bytes<N16_WINDOW)v.code=N16_CUT;
        else if(r->body_bytes && r->rx_tls_wire_bytes)v.partial=1;
    }
    return v;
}

static inline int n16_repeated(n16_reading a,n16_reading b) {
    if(a.code!=N16_CUT || b.code!=N16_CUT || !a.tls || b.tls!=a.tls ||
       a.status!=b.status || a.wire_basis!=b.wire_basis || a.bytes<D2K_VOL_MIN_KB*1024 ||
       b.bytes<D2K_VOL_MIN_KB*1024)return 0;
    uint64_t diff=a.bytes>b.bytes?a.bytes-b.bytes:b.bytes-a.bytes;
    return diff<=D2K_VOL_CHUNK;
}
#endif
