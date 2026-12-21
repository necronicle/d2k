/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <string.h>
#include "d2k_packet.h"
#include "d2k_tls_record_tcp.h"

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];
}
static void put16(uint8_t *p,size_t n) {p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
static void put32(uint8_t *p,uint32_t n) {
    p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);
    p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n;
}
static uint32_t add_words(const uint8_t *p,size_t n,uint32_t sum) {
    size_t i=0;
    for(;i+1<n;i+=2)sum+=((uint32_t)p[i]<<8)|p[i+1];
    if(i<n)sum+=(uint32_t)p[i]<<8;
    return sum;
}
static uint16_t finish_sum(uint32_t sum) {
    while(sum>>16)sum=(sum&0xffffu)+(sum>>16);
    return (uint16_t)~sum;
}
static uint16_t tcp_checksum(const uint8_t *p,size_t total,size_t ip) {
    uint32_t sum=0;
    size_t tcp_len=total-ip;
    if(ip==40) {
        sum=add_words(p+8,32,sum);
        uint8_t tail[8]={0};put32(tail,(uint32_t)tcp_len);tail[7]=6;
        sum=add_words(tail,sizeof tail,sum);
    } else {
        sum=add_words(p+12,8,sum);
        uint8_t tail[4]={0};tail[1]=6;put16(tail+2,tcp_len);
        sum=add_words(tail,sizeof tail,sum);
    }
    return finish_sum(add_words(p+ip,tcp_len,sum));
}

static int translate_options(const d2k_tls_record_tcp *m,uint8_t *tcp,size_t thl,
    int reply_ack, const char **why) {
    for(size_t at=20;at<thl;) {
        uint8_t kind=tcp[at];
        if(kind==0)break;
        if(kind==1){at++;continue;}
        if(at+2>thl || tcp[at+1]<2 || tcp[at+1]>thl-at) {
            *why="malformed TCP option on record-shifted flow";return -1;
        }
        size_t size=tcp[at+1];
        if(kind!=5 && !(kind==8 && size==10)) {
            *why="unsupported TCP option on record-shifted flow";return -1;
        }
        if(kind==5) {
            if(size<10 || (size-2)%8) {
                *why="malformed TCP SACK option on record-shifted flow";return -1;
            }
            if (!reply_ack) { at+=size; continue; }
            int collapse=0;
            for(size_t o=at+2;o<at+size;o+=8) {
                uint32_t lo=d2k_tls_record_tcp_ack(m,get32(tcp+o));
                uint32_t hi=d2k_tls_record_tcp_ack(m,get32(tcp+o+4));
                if((int32_t)(hi-lo)<=0)collapse=1;
                put32(tcp+o,lo);put32(tcp+o+4,hi);
            }
            /* SACK is advisory. A block covering only the synthetic header
             * has no original byte range, so erase the option as NOPs. */
            if(collapse)memset(tcp+at,1,size);
        }
        at+=size;
    }
    return 0;
}

int d2k_tls_record_tcp_packet(d2k_tls_record_tcp *m,int reply,
    const uint8_t *in,size_t len,uint8_t *out,size_t cap,
    size_t *wire_len,const char **why) {
    if(wire_len)*wire_len=0;
    if(why)*why=NULL;
    if(!m || !in || !out || !wire_len || !why || (reply!=0 && reply!=1))return -1;
    d2k_packet_view v;
    if(!d2k_packet_parse(in,len,&v) || v.protocol!=6 || v.total!=len ||
       (v.family==4 && (v.l4!=20 || (v.fragment&0x3fffu))) ||
       (v.family==6 && v.l4!=40)) {
        *why="unsupported or fragmented IP packet on record-shifted flow";
        return -1;
    }
    size_t ip=v.l4;
    const uint8_t *src_tcp=in+ip;
    size_t tcp_header=(size_t)(src_tcp[12]>>4)*4;
    if(tcp_header<20 || tcp_header>len-ip) {
        *why="malformed TCP header on record-shifted flow";return -1;
    }
    size_t payload=len-ip-tcp_header;
    uint32_t cut=m->split_seq-get32(src_tcp+4);
    int insert=!reply && !m->past_hello_window && (size_t)cut<payload;
    if(len>cap || (insert && cap-len<5) || len+(insert?5u:0u)>65535u) {
        *why="IP packet exceeds capacity after TLS record boundary";return -1;
    }
    if((uintptr_t)out<(uintptr_t)in+len &&
       (uintptr_t)in<(uintptr_t)out+cap) {
        *why="IP packet buffers overlap";return -1;
    }
    uint8_t translated_tcp[60];
    memcpy(translated_tcp,src_tcp,tcp_header);
    int reply_ack=reply && (src_tcp[13]&0x10);
    if(translate_options(m,translated_tcp,tcp_header,reply_ack,why)!=0)return -1;
    if(reply_ack) {
        put32(translated_tcp+8,d2k_tls_record_tcp_ack(m,get32(src_tcp+8)));
    }
    memcpy(out,in,ip+tcp_header);
    uint8_t *tcp=out+ip;
    size_t body=payload;
    if(reply) {
        if(tcp[13]&0x10)memcpy(tcp,translated_tcp,tcp_header);
        memcpy(tcp + tcp_header, src_tcp + tcp_header, payload);
    } else {
        uint32_t new_seq=0;
        if(d2k_tls_record_tcp_payload(m,get32(src_tcp+4),
            src_tcp+tcp_header,payload,out+ip+tcp_header,
            cap-ip-tcp_header,&new_seq,&body,why)!=0)return -1;
        put32(tcp+4,new_seq);
    }
    size_t total=ip+tcp_header+body;
    if(v.family==4) {
        put16(out+2,total);
        out[10]=out[11]=0;
        put16(out+10,finish_sum(add_words(out,ip,0)));
    } else put16(out+4,total-40);
    tcp[16]=tcp[17]=0;
    put16(tcp+16,tcp_checksum(out,total,ip));
    *wire_len=total;
    if(!m->past_hello_window) {
        if(!reply && payload) {
            uint32_t end=get32(src_tcp+4)+(uint32_t)payload;
            if((int32_t)(end-m->highest_client_end)>0) m->highest_client_end=end;
        } else if(reply_ack) {
            /* RFC 7323 limits the scaled receive window to < 2^30 bytes.
             * Once that much observed data beyond the hello is cumulatively
             * acknowledged, an admissible retransmission cannot include it.
             * Never interpret the reused sequence space as handshake bytes. */
            uint32_t ack=get32(translated_tcp+8);
            if((int32_t)(ack-m->hello_end)>=INT32_C(1073741824) &&
               (int32_t)(m->highest_client_end-ack)>=0)
                m->past_hello_window=1;
        }
    }
    return 0;
}
