/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#include <stdio.h>
#include <string.h>
#include "d2k_ipfrag.h"
static int fails;
#define CHECK(x) do {if(!(x)){printf("FAIL %d %s\n",__LINE__,#x);fails++;}}while(0)
static unsigned rd16(const uint8_t *p){return (unsigned)p[0]*256+p[1];}
static unsigned long rd32(const uint8_t *p) {
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
           ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}
static unsigned sum(const uint8_t *p,size_t n) {
    unsigned s=0;for(size_t i=0;i<n;i+=2)s+=(unsigned)p[i]*256+(i+1<n?p[i+1]:0);
    while(s>>16)s=(s&65535)+(s>>16);
    return s;
}
int main(void) {
    uint8_t src[4]={10,0,0,1},dst[4]={93,184,216,34},payload[1200],out[4096];
    for(size_t i=0;i<sizeof payload;i++)payload[i]=(uint8_t)i;
    const size_t off[][3]={{0,8,0},{0,8,0},{0,8,24},{0,8,40}};
    const size_t len[][3]={{8,1200,0},{8,1200,0},{8,24,1184},{16,40,1168}};
    for(int shape=1;shape<=4;shape++) {
        d2k_ipfrag_plan p;d2k_ipfrag_span cuts[3],spans[3];
        CHECK(d2k_ipfrag_shape(shape,&p)==0);
        size_t n=d2k_ipfrag_cuts(1208,&p,cuts);
        CHECK(n==(shape<3?2u:3u));
        for(size_t i=0;i<n;i++)CHECK(cuts[i].off==off[shape-1][i] && cuts[i].len==len[shape-1][i]);
        n=d2k_udpfrag_build(src,dst,51234,443,payload,sizeof payload,&p,0x1234,out,sizeof out,spans);
        CHECK(n==(shape<3?2u:3u));
        uint8_t restored[1208]={0};
        for(size_t i=0;i<n;i++) {
            const uint8_t *f=out+spans[i].off;
            size_t logical=p.reverse?n-1-i:i;
            CHECK(f[0]==0x45 && f[8]==64 && f[9]==17 && rd16(f+4)==0x1234);
            CHECK(rd16(f+2)==spans[i].len && sum(f,20)==65535);
            CHECK((rd16(f+6)&8191)*8==cuts[logical].off);
            CHECK(!!(rd16(f+6)&8192)==(logical+1<n));
            memcpy(restored+cuts[logical].off,f+20,spans[i].len-20);
        }
        if(n) {
            CHECK(rd16(restored)==51234 && rd16(restored+2)==443 && rd16(restored+4)==1208);
            CHECK(!memcmp(restored+8,payload,sizeof payload));
            uint8_t pseudo[1220]={0};
            memcpy(pseudo,src,4);memcpy(pseudo+4,dst,4);pseudo[9]=17;pseudo[10]=4;pseudo[11]=184;
            memcpy(pseudo+12,restored,1208);CHECK(sum(pseudo,sizeof pseudo)==65535);
        }
        CHECK(d2k_udpfrag_build(src,dst,1,2,payload,sizeof payload,&p,0,out,sizeof out,spans)==0);
        memset(out,0xab,sizeof out);
        CHECK(d2k_udpfrag_build(src,dst,1,2,payload,sizeof payload,&p,1,out,27,spans)==0);
        CHECK(out[0]==0xab); /* no partial output on insufficient capacity */
    }
    d2k_ipfrag_plan p={.pos1=30};d2k_ipfrag_span cuts[3];
    {
        uint8_t s6[16] = {0x20,1}, d6[16] = {0x20,1};
        s6[15] = 1; d6[15] = 2;
        for (int shape = 1; shape <= 4; shape++) {
            d2k_ipfrag_plan plan;
            d2k_ipfrag_span spans[3], logical[3];
            CHECK(d2k_ipfrag_shape(shape, &plan) == 0);
            size_t count = d2k_ipfrag_cuts(1208, &plan, logical);
            size_t n = d2k_udpfrag6_build_ex(s6, d6, 51234, 443, payload, sizeof payload,
                &plan, 0x12345678, 57, 0xa5, 0xabcde, out, sizeof out, spans);
            CHECK(n == count);
            uint8_t restored[1208] = {0};
            for (size_t i = 0; i < n; i++) {
                const uint8_t *f = out + spans[i].off;
                size_t ci = plan.reverse ? n - 1 - i : i;
                CHECK(f[0] == 0x6a && f[1] == 0x5a && f[2] == 0xbc && f[3] == 0xde);
                CHECK(f[6] == 44 && f[7] == 57 && f[40] == 17 && f[41] == 0);
                CHECK(rd16(f + 4) + 40 == spans[i].len);
                CHECK((rd16(f + 42) & 0xfff8) == logical[ci].off);
                CHECK((rd16(f + 42) & 1) == (ci + 1 < n));
                CHECK(rd16(f + 44) == 0x1234 && rd16(f + 46) == 0x5678);
                CHECK(!memcmp(f + 8, s6, 16) && !memcmp(f + 24, d6, 16));
                memcpy(restored + logical[ci].off, f + 48, spans[i].len - 48);
            }
            uint8_t pseudo[1248] = {0};
            memcpy(pseudo, s6, 16); memcpy(pseudo + 16, d6, 16);
            pseudo[34] = 4; pseudo[35] = 184; pseudo[39] = 17;
            memcpy(pseudo + 40, restored, sizeof restored);
            CHECK(sum(pseudo, sizeof pseudo) == 65535);
            CHECK(!memcmp(restored + 8, payload, sizeof payload));
            memset(out, 0xab, sizeof out);
            CHECK(!d2k_udpfrag6_build_ex(s6, d6, 1, 2, payload, sizeof payload,
                &plan, 1, 64, 0, 0, out, 48, spans) && out[0] == 0xab);
        }
    }
    CHECK(d2k_ipfrag_cuts(1208,&p,cuts)==2 && cuts[0].len==24);
    p.three=1;p.pos1=8;p.pos2=0;
    CHECK(d2k_ipfrag_cuts(1208,&p,cuts)==3 && cuts[1].len==24);
    CHECK(d2k_ipfrag_cuts(20,&p,cuts)==0);

    /* --- TCP over IPv6: первый фрагмент кончается ДО имени ---------------- */
    {
        uint8_t s6[16] = {0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1};
        uint8_t d6[16] = {0x26,0x07,0xf8,0xb0,0,0,0,0,0,0,0,0,0,0,0,2};
        uint8_t payload[3000], out6[4096];
        /* Настоящие опции клиента: метка времени (NOP,NOP,8,10,TSval,TSecr). */
        uint8_t opts[12] = {1,1,8,10, 0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88};
        static const char name[] = "rutracker.org";
        const size_t sni_off = 100, hdr = 20 + sizeof opts;
        for (size_t i = 0; i < sizeof payload; i++) payload[i] = (uint8_t)(i * 7);
        payload[0] = 0x16; payload[1] = 3; payload[2] = 1;
        memcpy(payload + sni_off, name, sizeof name - 1);
        size_t seg_len = hdr + sizeof payload;
        size_t sni_abs = hdr + sni_off;

        d2k_ipfrag_span c1492[D2K_TCPFRAG_MAX], c1280[D2K_TCPFRAG_MAX];
        size_t n1492 = d2k_tcpfrag6_cuts(seg_len, hdr, sni_abs, 1492,
                                         c1492, D2K_TCPFRAG_MAX);
        CHECK(n1492 >= 2 && n1492 <= D2K_TCPFRAG_MAX);
        CHECK(c1492[0].off == 0 && c1492[0].len <= sni_abs &&
              c1492[0].len >= hdr && c1492[0].len % 8 == 0);
        size_t prev = 0;
        for (size_t i = 0; i < n1492; i++) {
            CHECK(c1492[i].off == prev);
            CHECK(c1492[i].off % 8 == 0);
            CHECK(i + 1 == n1492 || c1492[i].len % 8 == 0);
            CHECK(48 + c1492[i].len <= 1492);
            prev += c1492[i].len;
        }
        CHECK(prev == seg_len);
        /* Первый фрагмент кончается ДО имени (и не больше чем на 8 байт
           раньше: смещение выравнивается вниз). */
        CHECK(c1492[0].len <= sni_abs && c1492[0].len + 8 > sni_abs);
        /* MTU 1492 (ppp0): ни один фрагмент не длиннее канала, включая
           заголовки IPv6 и Fragment. Пол на 1280 тоже держится. */
        size_t n1280 = d2k_tcpfrag6_cuts(seg_len, hdr, sni_abs, 1280,
                                         c1280, D2K_TCPFRAG_MAX);
        CHECK(n1280 >= n1492);
        for (size_t i = 0; i < n1280; i++) {
            CHECK(c1280[i].off % 8 == 0);
            CHECK(48 + c1280[i].len <= 1280);
        }
        CHECK(d2k_tcpfrag6_cuts(seg_len, hdr, sni_abs, 1200, c1492,
                                D2K_TCPFRAG_MAX) == 0);
        {
            d2k_ipfrag_span small[2];
            CHECK(d2k_tcpfrag6_cuts(seg_len, hdr, sni_abs, 1492, small, 2) == 0);
        }

        d2k_ipfrag_span spans[D2K_TCPFRAG_MAX];
        size_t count = d2k_ip6_tcpfrag_build(s6, d6, 51234, 443, 0x11223344u,
            0x55667788u, 65535, opts, sizeof opts, 57, 0xa5, 0xabcde,
            payload, sizeof payload, sni_off, 1492, 0x0badf00du,
            out6, sizeof out6, spans, D2K_TCPFRAG_MAX);
        CHECK(count == n1492);
        uint8_t restored[20 + sizeof opts + sizeof payload] = {0};
        for (size_t i = 0; i < count; i++) {
            const uint8_t *f = out6 + spans[i].off;
            size_t off = rd16(f + 42) & 0xfff8;
            CHECK((f[0] >> 4) == 6 && f[6] == 44 && f[7] == 57);
            CHECK(f[40] == 6 && f[41] == 0);
            CHECK(rd16(f + 4) + 40 == spans[i].len);
            CHECK(off == c1492[i].off);
            CHECK((rd16(f + 42) & 1) == (i + 1 < count));
            CHECK(rd16(f + 44) == 0x0bad && rd16(f + 46) == 0xf00d);
            CHECK(!memcmp(f + 8, s6, 16) && !memcmp(f + 24, d6, 16));
            memcpy(restored + off, f + 48, spans[i].len - 48);
        }
        /* Собранный сегмент — ровно тот, что описывает сборщик провода. */
        CHECK(rd16(restored) == 51234 && rd16(restored + 2) == 443);
        CHECK(rd32(restored + 4) == 0x11223344ul);
        CHECK(rd32(restored + 8) == 0x55667788ul);
        CHECK(restored[12] == 0x80 && restored[13] == 0x18);
        CHECK(rd16(restored + 14) == 65535);
        CHECK(!memcmp(restored + 20, opts, sizeof opts));
        CHECK(!memcmp(restored + hdr, payload, sizeof payload));
        /* Сумма TCP по целому сегменту верна (свёртка с суммой даёт ноль). */
        {
            uint8_t pseudo[40 + sizeof restored];
            memset(pseudo, 0, sizeof pseudo);
            memcpy(pseudo, s6, 16); memcpy(pseudo + 16, d6, 16);
            pseudo[34] = (uint8_t)(seg_len >> 8); pseudo[35] = (uint8_t)seg_len;
            pseudo[39] = 6;
            memcpy(pseudo + 40, restored, sizeof restored);
            CHECK(sum(pseudo, sizeof pseudo) == 65535);
        }
        /* SNI В ПЕРВОМ ФРАГМЕНТЕ ОТСУТСТВУЕТ — ради этого всё и делается. */
        {
            const uint8_t *f = out6 + spans[0].off;
            size_t flen = spans[0].len - 48;
            int found = 0;
            CHECK(flen <= sni_abs);
            for (size_t i = 0; i + sizeof name - 1 <= flen; i++) {
                if (!memcmp(f + 48 + i, name, sizeof name - 1)) { found = 1; }
            }
            CHECK(!found);
            CHECK(!memcmp(restored + sni_abs, name, sizeof name - 1));
        }
        /* Отказы: без имени, без места, без вместимости — ноль, не половина. */
        memset(out6, 0xab, sizeof out6);
        CHECK(d2k_ip6_tcpfrag_build(s6, d6, 1, 2, 1, 1, 1, NULL, 0, 64, 0, 0,
            payload, sizeof payload, sizeof payload, 1492, 7, out6, sizeof out6,
            spans, D2K_TCPFRAG_MAX) == 0 && out6[0] == 0xab);
        CHECK(d2k_ip6_tcpfrag_build(s6, d6, 1, 2, 1, 1, 1, NULL, 0, 64, 0, 0,
            payload, sizeof payload, sni_off, 1200, 7, out6, sizeof out6,
            spans, D2K_TCPFRAG_MAX) == 0);
        CHECK(d2k_ip6_tcpfrag_build(s6, d6, 1, 2, 1, 1, 1, NULL, 0, 64, 0, 0,
            payload, sizeof payload, sni_off, 1492, 0, out6, sizeof out6,
            spans, D2K_TCPFRAG_MAX) == 0);
        CHECK(d2k_ip6_tcpfrag_build(s6, d6, 1, 2, 1, 1, 1, NULL, 0, 64, 0, 0,
            payload, sizeof payload, sni_off, 1492, 7, out6, 100,
            spans, D2K_TCPFRAG_MAX) == 0);
    }
    if(fails)return 1;
    puts("original IP fragments: passed");return 0;
}
