/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* Original quicprobe/frag.go C port; see THIRD_PARTY_NOTICES.md. */
#include <string.h>
#include "d2k_ipfrag.h"

int d2k_ipfrag_shape(int shape, d2k_ipfrag_plan *p) {
    if (!p || shape<1 || shape>4) return -1;
    memset(p,0,sizeof *p);
    p->pos1=8;
    p->reverse=shape>1;
    if(shape>=3) {
        p->three=1;p->overlap12=p->overlap23=8;
        p->pos1=shape==3?8:16;
        p->pos2=shape==3?32:48;
    }
    return 0;
}

size_t d2k_ipfrag_cuts(size_t total, const d2k_ipfrag_plan *p, d2k_ipfrag_span cuts[3]) {
    if(!p || !cuts || total>65515 || p->three>1 || p->reverse>1) return 0;
    size_t pos1=p->pos1 & ~(size_t)7;
    if(pos1<8)pos1=8;
    if(pos1>=total)return 0;
    if(!p->three) {
        cuts[0]=(d2k_ipfrag_span){0,pos1};
        cuts[1]=(d2k_ipfrag_span){pos1,total-pos1};
        return 2;
    }
    if(total<=24)return 0;
    size_t pos2=p->pos2?p->pos2:pos1+24;
    pos2&=~(size_t)7;
    size_t ov12=p->overlap12&~(size_t)7,ov23=p->overlap23&~(size_t)7;
    if(pos2<=pos1)pos2=pos1+8;
    if(pos2>=total)pos2=(total-8)&~(size_t)7;
    if(pos2<=pos1)return 0;
    if(ov12>pos1-8)ov12=pos1-8;
    if(ov23>pos2-8)ov23=pos2-8;
    size_t off2=pos1-ov12,off3=pos2-ov23;
    if(off3<=off2)off3=off2+8;
    if(off3>=total)off3=(total-8)&~(size_t)7;
    if(off3<=off2 || off3>=total)return 0;
    cuts[0]=(d2k_ipfrag_span){0,pos1};
    cuts[1]=(d2k_ipfrag_span){off2,pos2-off2};
    cuts[2]=(d2k_ipfrag_span){off3,total-off3};
    return 3;
}
static void wr16(uint8_t *p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void wr32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static uint32_t sum16(const uint8_t *p,size_t n,uint32_t sum) {
    for(size_t i=0;i<n;i+=2)sum+=(uint32_t)p[i]*256+(i+1<n?p[i+1]:0);
    return sum;
}
static uint16_t fold(uint32_t s){while(s>>16)s=(s&65535)+(s>>16);return (uint16_t)~s;}
size_t d2k_udpfrag_build_ex(const uint8_t src[4],const uint8_t dst[4],
    uint16_t sport,uint16_t dport,const uint8_t *payload,size_t len,
    const d2k_ipfrag_plan *p,uint16_t id,uint8_t ttl,uint8_t tos,
    uint8_t *out,size_t cap,d2k_ipfrag_span spans[3]) {
    if(!src || !dst || (!payload && len) || !out || !spans || !id || !ttl || len>65507)return 0;
    d2k_ipfrag_span cuts[3];
    size_t n=d2k_ipfrag_cuts(len+8,p,cuts),needed=0;
    if(!n)return 0;
    for(size_t i=0;i<n;i++)needed+=20+cuts[i].len;
    if(needed>cap)return 0;
    uint8_t udp[8]={0},ph[12]={0};
    wr16(udp,sport);wr16(udp+2,dport);wr16(udp+4,(uint16_t)(len+8));
    memcpy(ph,src,4);memcpy(ph+4,dst,4);ph[9]=17;wr16(ph+10,(uint16_t)(len+8));
    uint16_t checksum=fold(sum16(payload,len,sum16(udp,8,sum16(ph,12,0))));
    wr16(udp+6,checksum?checksum:0xffff);
    size_t used=0;
    for(size_t i=0;i<n;i++) {
        size_t ci=p->reverse?n-1-i:i;
        d2k_ipfrag_span c=cuts[ci];
        uint8_t *f=out+used;
        memset(f,0,20);f[0]=0x45;wr16(f+2,(uint16_t)(20+c.len));wr16(f+4,id);
        wr16(f+6,(uint16_t)(c.off/8 | (ci+1<n?0x2000:0)));
        f[1]=tos;f[8]=ttl;f[9]=17;memcpy(f+12,src,4);memcpy(f+16,dst,4);
        wr16(f+10,fold(sum16(f,20,0)));
        for(size_t j=0;j<c.len;j++) {
            size_t logical=c.off+j;
            f[20+j]=logical<8?udp[logical]:payload[logical-8];
        }
        spans[i]=(d2k_ipfrag_span){used,20+c.len};used+=20+c.len;
    }
    return n;
}

size_t d2k_udpfrag_build(const uint8_t src[4],const uint8_t dst[4],
    uint16_t sport,uint16_t dport,const uint8_t *payload,size_t len,
    const d2k_ipfrag_plan *p,uint16_t id,uint8_t *out,size_t cap,d2k_ipfrag_span spans[3]) {
    return d2k_udpfrag_build_ex(src,dst,sport,dport,payload,len,p,id,64,0,out,cap,spans);
}

size_t d2k_udpfrag6_build_ex(const uint8_t src[16], const uint8_t dst[16],
    uint16_t sport, uint16_t dport, const uint8_t *payload, size_t len,
    const d2k_ipfrag_plan *p, uint32_t id, uint8_t hop, uint8_t tc,
    uint32_t flow, uint8_t *out, size_t cap, d2k_ipfrag_span spans[3]) {
    if (!src || !dst || (!payload && len) || !out || !spans || !id || !hop ||
        flow > 0xfffff || len > 65507) return 0;
    d2k_ipfrag_span cuts[3];
    size_t n = d2k_ipfrag_cuts(len + 8, p, cuts), needed = 0;
    if (!n) return 0;
    for (size_t i = 0; i < n; i++) needed += 48 + cuts[i].len;
    if (needed > cap) return 0;
    uint8_t udp[8] = {0}, pseudo[40] = {0};
    wr16(udp, sport); wr16(udp + 2, dport); wr16(udp + 4, (uint16_t)(len + 8));
    memcpy(pseudo, src, 16); memcpy(pseudo + 16, dst, 16);
    wr16(pseudo + 34, (uint16_t)(len + 8)); pseudo[39] = 17;
    uint16_t cs = fold(sum16(payload, len, sum16(udp, 8, sum16(pseudo, 40, 0))));
    wr16(udp + 6, cs ? cs : 0xffff);
    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        size_t ci = p->reverse ? n - 1 - i : i;
        d2k_ipfrag_span c = cuts[ci];
        uint8_t *f = out + used;
        memset(f, 0, 48);
        f[0] = (uint8_t)(0x60 | (tc >> 4));
        f[1] = (uint8_t)((tc << 4) | (flow >> 16));
        wr16(f + 2, (uint16_t)flow);
        wr16(f + 4, (uint16_t)(8 + c.len)); f[6] = 44; f[7] = hop;
        memcpy(f + 8, src, 16); memcpy(f + 24, dst, 16);
        f[40] = 17;
        wr16(f + 42, (uint16_t)(c.off | (ci + 1 < n ? 1 : 0)));
        wr16(f + 44, (uint16_t)(id >> 16)); wr16(f + 46, (uint16_t)id);
        for (size_t j = 0; j < c.len; j++) {
            size_t logical = c.off + j;
            f[48 + j] = logical < 8 ? udp[logical] : payload[logical - 8];
        }
        spans[i] = (d2k_ipfrag_span){used, 48 + c.len}; used += 48 + c.len;
    }
    return n;
}

/* ---- TCP over IPv6 ----------------------------------------------------
 *
 * Same wire shape as d2k_udpfrag6_build_ex, but the fragmentable part is a
 * TCP segment instead of a UDP datagram. The reason this exists at all is
 * the field case of 05.12.2026: on IPv6 the box reassembles TCP and judges
 * the whole TLS record, so every TCP-level cut (seqovl, disorder, oob,
 * badsum) fails. IP fragments arrive as separate IPv6 packets; a box that
 * decides on the first one never sees the SNI because the first cut ends
 * before it, while the server reassembles the segment and its checksum.
 *
 * The first cut is the largest multiple of 8 strictly below the name. It is
 * NOT the MTU-sized chunk: the whole point is that fragment one is short.
 * Only the tail is chunked by the path MTU, because the name is normally
 * within the first 1.4 KiB of a ClientHello.
 */
size_t d2k_tcpfrag6_cuts(size_t seg_len, size_t tcp_hdr, size_t sni_abs,
                         size_t mtu, d2k_ipfrag_span cuts[], size_t max_cuts) {
    if (!cuts || !max_cuts || mtu < 1280 || mtu > 65535) return 0;
    if (tcp_hdr < 20 || tcp_hdr > seg_len || (tcp_hdr & 3)) return 0;
    if (sni_abs <= tcp_hdr || sni_abs >= seg_len) return 0;
    /* 40-byte IPv6 header + 8-byte Fragment header; every fragment but the
       last must be a multiple of 8 octets (RFC 8200 §4.5). */
    size_t chunk = (mtu - 48) & ~(size_t)7;
    if (chunk < 8) return 0;
    size_t cut = sni_abs & ~(size_t)7;
    /* The TCP header must not be split and the first fragment must carry at
       least one 8-byte unit. A name that close to the header is not a
       ClientHello this technique can hide. */
    if (cut < tcp_hdr) return 0;
    size_t n = 0, pos = 0;
    while (pos < cut) {
        size_t len = cut - pos;
        if (len > chunk) len = chunk;
        if (n >= max_cuts) return 0;
        cuts[n].off = pos; cuts[n].len = len; n++; pos += len;
    }
    while (pos < seg_len) {
        size_t len = seg_len - pos;
        if (len > chunk) len = chunk;
        if (n >= max_cuts) return 0;
        cuts[n].off = pos; cuts[n].len = len; n++; pos += len;
    }
    return n;
}

size_t d2k_ip6_tcpfrag_build(const uint8_t src[16], const uint8_t dst[16],
    uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint16_t window,
    const uint8_t *opts, size_t opt_len, uint8_t hop, uint8_t tc,
    uint32_t flow, const uint8_t *payload, size_t len, size_t sni_off,
    size_t mtu, uint32_t id, uint8_t *out, size_t cap,
    d2k_ipfrag_span spans[], size_t max_spans) {
    if (!src || !dst || (!payload && len) || (!opts && opt_len) || !out ||
        !spans || !id || !hop || flow > 0xfffff) return 0;
    /* The wire builder emits at most 40 bytes of TCP options and the header
       length field is 4-bit in 4-byte units. */
    if (opt_len > 40 || (opt_len & 3)) return 0;
    size_t hdr = 20 + opt_len;
    if (len > 65535u - hdr) return 0;
    size_t seg_len = hdr + len;
    if (sni_off > len) return 0;
    d2k_ipfrag_span cuts[D2K_TCPFRAG_MAX];
    size_t n = d2k_tcpfrag6_cuts(seg_len, hdr, hdr + sni_off, mtu,
                                 cuts, max_spans < D2K_TCPFRAG_MAX
                                       ? max_spans : D2K_TCPFRAG_MAX);
    if (!n) return 0;
    size_t needed = 0;
    for (size_t i = 0; i < n; i++) needed += 48 + cuts[i].len;
    if (needed > cap) return 0;

    uint8_t th[60] = {0}, pseudo[40] = {0};
    wr16(th, sport); wr16(th + 2, dport);
    wr32(th + 4, seq); wr32(th + 8, ack);
    th[12] = (uint8_t)((hdr / 4) << 4);
    th[13] = 0x18;                      /* PSH | ACK, as d2k_wire_build */
    wr16(th + 14, window);
    if (opt_len) memcpy(th + 20, opts, opt_len);
    memcpy(pseudo, src, 16); memcpy(pseudo + 16, dst, 16);
    wr16(pseudo + 34, (uint16_t)seg_len); pseudo[39] = 6;
    uint16_t ck = fold(sum16(payload, len,
                    sum16(th, hdr, sum16(pseudo, 40, 0))));
    wr16(th + 16, ck);                  /* same value d2k_wire_build writes */

    size_t used = 0;
    for (size_t i = 0; i < n; i++) {
        d2k_ipfrag_span c = cuts[i];
        uint8_t *f = out + used;
        memset(f, 0, 48);
        wr32(f, 0x60000000u | ((uint32_t)tc << 20) | (flow & 0xfffffu));
        wr16(f + 4, (uint16_t)(8 + c.len));
        f[6] = 44; f[7] = hop;
        memcpy(f + 8, src, 16); memcpy(f + 24, dst, 16);
        f[40] = 6;                      /* fragmentable part is TCP */
        /* Offset is in 8-octet units; cuts are 8-aligned, so the byte offset
           itself is the shifted field. */
        wr16(f + 42, (uint16_t)(c.off | (i + 1 < n ? 1 : 0)));
        wr16(f + 44, (uint16_t)(id >> 16)); wr16(f + 46, (uint16_t)id);
        for (size_t j = 0; j < c.len; j++) {
            size_t logical = c.off + j;
            f[48 + j] = logical < hdr ? th[logical] : payload[logical - hdr];
        }
        spans[i] = (d2k_ipfrag_span){used, 48 + c.len}; used += 48 + c.len;
    }
    return n;
}
