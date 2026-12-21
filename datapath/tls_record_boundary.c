/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <string.h>
#include "d2k_tls_record_boundary.h"

static size_t rd16(const uint8_t *p) { return ((size_t)p[0]<<8)|p[1]; }
static size_t rd24(const uint8_t *p) {
    return ((size_t)p[0]<<16)|((size_t)p[1]<<8)|p[2];
}
static void wr16(uint8_t *p,size_t n) { p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n; }

int d2k_tls_record_boundary(const uint8_t *in,size_t len,size_t split,
    uint8_t *out,size_t cap,size_t *written,const char **why) {
    if(written)*written=0;
    if(why)*why=NULL;
    if(!in || !out || !written || !why) return -1;
    if(len<10 || in[0]!=0x16 || in[1]!=0x03 ||
       (in[2]!=0x01 && in[2]!=0x03) || in[5]!=0x01) {
        *why="not one supported TLS ClientHello record";return -1;
    }
    if(len-5>16384 || rd16(in+3)!=len-5 || rd24(in+6)!=len-9) {
        *why="ClientHello record and handshake lengths do not match";return -1;
    }
    if(split<9 || split>=len) {
        *why="TLS record boundary leaves an empty handshake fragment";return -1;
    }
    if(cap<len+5) {
        *why="TLS record boundary exceeds output capacity";return -1;
    }
    /* No in-place operation: the second header shifts the remaining bytes. */
    if((uintptr_t)out<(uintptr_t)in+len &&
       (uintptr_t)in<(uintptr_t)out+cap) {
        *why="TLS record boundary buffers overlap";return -1;
    }
    memcpy(out,in,split);
    wr16(out+3,split-5);
    out[split]=0x16;out[split+1]=in[1];out[split+2]=in[2];
    wr16(out+split+3,len-split);
    memcpy(out+split+5,in+split,len-split);
    *written=len+5;
    return 0;
}
