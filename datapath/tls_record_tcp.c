/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <string.h>
#include "d2k_capture.h"
#include "d2k_tls_record_boundary.h"
#include "d2k_tls_record_tcp.h"

int d2k_tls_record_tcp_init(d2k_tls_record_tcp *m,const uint8_t *hello,
    size_t len,uint32_t first_seq,size_t split,const char **why) {
    if(why)*why=NULL;
    if(!m || !hello || !why) return -1;
    /* The capture path owns the complete record before this map is made.
       The packet sender splits the transformed bytes by route MTU. */
    if(len>D2K_CAPTURE_BYTES) { *why="ClientHello exceeds capture capacity";return -1; }
    uint8_t transformed[D2K_CAPTURE_BYTES+5];size_t produced=0;
    if(d2k_tls_record_boundary(hello,len,split,transformed,
        sizeof transformed,&produced,why)!=0) return -1;
    (void)produced;
    d2k_tls_record_tcp next={0};
    next.first_seq=first_seq;
    next.split_seq=first_seq+(uint32_t)split;
    next.hello_end=first_seq+(uint32_t)len;
    next.highest_client_end=next.hello_end;
    next.first_len_hi=transformed[3];next.first_len_lo=transformed[4];
    memcpy(next.second_header,transformed+split,5);
    *m=next;
    return 0;
}

uint32_t d2k_tls_record_tcp_seq(const d2k_tls_record_tcp *m,uint32_t seq) {
    if(!m) return seq;
    if(m->past_hello_window) return seq+5u;
    return (int32_t)(seq-m->split_seq)>0?seq+5u:seq;
}

uint32_t d2k_tls_record_tcp_ack(const d2k_tls_record_tcp *m,uint32_t ack) {
    if(!m) return ack;
    if(m->past_hello_window) return ack-5u;
    if((int32_t)(ack-m->split_seq)<=0) return ack;
    return (int32_t)(ack-(m->split_seq+5u))<=0?m->split_seq:ack-5u;
}

int d2k_tls_record_tcp_payload(const d2k_tls_record_tcp *m,uint32_t seq,
    const uint8_t *in,size_t len,uint8_t *out,size_t cap,
    uint32_t *wire_seq,size_t *wire_len,const char **why) {
    if(wire_len)*wire_len=0;
    if(why)*why=NULL;
    if(!m || (!in&&len) || !out || !wire_seq || !wire_len || !why) return -1;
    if(m->past_hello_window) {
        if(len>cap) {
            *why="TCP segment exceeds output capacity";
            return -1;
        }
        if(len) memcpy(out,in,len);
        *wire_seq=seq+5u;
        *wire_len=len;
        return 0;
    }
    uint32_t gap=m->split_seq-seq;
    int insert=(size_t)gap<len;
    if(len>cap || (insert && cap-len<5)) {
        *why="TCP segment exceeds output capacity after record boundary";
        return -1;
    }
    *wire_seq=d2k_tls_record_tcp_seq(m,seq);
    for(size_t i=0,o=0;i<len;i++) {
        if(insert && i==gap) {memcpy(out+o,m->second_header,5);o+=5;}
        uint32_t pos=seq+(uint32_t)i-m->first_seq;
        out[o++]=pos==3?m->first_len_hi:pos==4?m->first_len_lo:in[i];
    }
    *wire_len=len+(insert?5u:0u);
    return 0;
}
