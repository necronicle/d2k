/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <stdio.h>
#include <string.h>
#include "d2k_hold.h"
static int fails;
#define CHECK(x) do { if (!(x)) { printf("hold:%d: %s\n", __LINE__, #x); fails++; } } while (0)
static uint32_t released[256];
static size_t nreleased;
static d2k_hold_exit exits[256];
static void release(void *ctx, uint32_t id, const uint8_t *p, size_t n,
                    const d2k_hold_exit *info) {
    if (id < 256 && info) exits[id] = *info;
    uint8_t expected = ctx ? *(const uint8_t *)ctx : 0x45;
    CHECK(n >= 40 && n <= D2K_HOLD_PACKET && p[0] == expected);
    CHECK(nreleased < 256);
    if (nreleased < 256) { released[nreleased++] = id; }
}
static void w16(uint8_t *p, size_t n) { p[0]=(uint8_t)(n>>8); p[1]=(uint8_t)n; }
static void w32(uint8_t *p, uint32_t n) { p[0]=(uint8_t)(n>>24); p[1]=(uint8_t)(n>>16); p[2]=(uint8_t)(n>>8); p[3]=(uint8_t)n; }
static size_t packet(uint8_t *p, unsigned port, uint32_t seq, const uint8_t *b, size_t n) {
    memset(p, 0, 40); p[0]=0x45; w16(p+2, n+40); p[8]=64; p[9]=6;
    p[12]=10; p[15]=1; p[16]=1; p[19]=2; w16(p+20, port); w16(p+22, 443);
    w32(p+24, seq); w32(p+28, 12345); p[32]=0x50; p[33]=0x18;
    if (n) { memcpy(p+40, b, n); }
    return n+40;
}
static uint32_t sent[8], verdicts[8]; static size_t nsent;
static int verdict(void *ctx, uint32_t id, uint32_t v) {
    (void)ctx; sent[nsent]=id; verdicts[nsent++]=v;
    return id == 2 ? -1 : 0;
}
static void exact_request(void) {
    d2k_hold *h=d2k_hold_new();CHECK(h!=NULL);if(!h)return;
    uint8_t p[1600],bytes[]={99,88,77,66,55,44,33,22,11};
    d2k_hold_batch batch;uint32_t anchor=UINT32_MAX-3;
    size_t n=packet(p,2400,anchor+4,bytes+4,4);
    CHECK(d2k_hold_feed(h,100,p,n,1,1,D2K_HOLD_EXACT(8),anchor,1,release,NULL,&batch)==1);
    n=packet(p,2400,anchor,bytes,4);
    CHECK(d2k_hold_feed(h,101,p,n,2,1,0,anchor,1,release,NULL,&batch)==2);
    CHECK(batch.count==2 && batch.len==48 && !memcmp(batch.packet+40,bytes,8));
    CHECK(batch.orig_count==2 && batch.orig[0][40]==99 && batch.orig[1][40]==55);
    n=packet(p,2401,anchor,bytes,4);
    CHECK(d2k_hold_feed(h,102,p,n,3,1,D2K_HOLD_EXACT(8),anchor,1,release,NULL,&batch)==1);
    n=packet(p,2401,anchor+4,bytes+4,5);
    CHECK(d2k_hold_feed(h,103,p,n,4,1,0,anchor,1,release,NULL,&batch)==1);
    CHECK(!batch.count && nreleased==2);
    n=packet(p,2402,anchor,bytes,4);
    CHECK(d2k_hold_feed(h,104,p,n,5,1,D2K_HOLD_EXACT(8),anchor,0,release,NULL,&batch)==1);
    CHECK(!batch.count && nreleased==3);
    d2k_hold_flush(h,6,1,1,release,NULL);d2k_hold_free(h);nreleased=0;
}
/* Keenetic, 22.12: a single IPv6 segment covered bytes [82,1510).
 * Distinguish a late first segment from one missing at the deadline. */
static void ipv6_segment_gap(void) {
    d2k_hold *h=d2k_hold_new();
    CHECK(h!=NULL);
    if (!h) return;
    d2k_hold_batch batch;
    uint8_t hello[1510]={22,3,1,0,0,1};
    w16(hello+3,sizeof hello-5);
    w16(hello+7,sizeof hello-9);
    uint8_t ipv6=0x60, p[1500]={0x60};
    p[6]=6; p[7]=64; p[8]=p[24]=0x20; p[23]=1; p[39]=2;
    w16(p+40,59189); w16(p+42,443); p[52]=0x50; p[53]=0x18;
    for (int missing=0;missing<2;missing++) {
        uint64_t start=1000+missing*D2K_HOLD_WAIT_NS;
        w16(p+4,20+1428); w32(p+44,1001+82);
        memcpy(p+60,hello+82,1428);
        CHECK(d2k_hold_feed(h,201,p,60+1428,start,1,D2K_HOLD_TLS,1001,1,
                            release,&ipv6,&batch)==1);
        if (missing) {
            d2k_hold_flush(h,start+100324000,1,0,release,&ipv6);
            CHECK(nreleased==1 && released[0]==201 && exits[201].packets==1 &&
                  exits[201].waited_ns==100324000 && exits[201].reason &&
                  !strcmp(exits[201].reason,"timeout"));
        } else {
            w16(p+4,20+82); w32(p+44,1001);
            memcpy(p+60,hello,82);
            CHECK(d2k_hold_feed(h,202,p,60+82,start+1,1,0,1001,1,
                                release,&ipv6,&batch)==2);
            CHECK(!nreleased && batch.count==2 && batch.len==60+sizeof hello &&
                  !memcmp(batch.packet+60,hello,sizeof hello));
        }
    }
    d2k_hold_free(h);
    nreleased=0;
}

int main(void) {
    ipv6_segment_gap();
    exact_request();
    {
        uint8_t pkt6[64] = {0x60};
        pkt6[5]=24; pkt6[6]=6; pkt6[7]=64;
        pkt6[8]=pkt6[24]=0x20; pkt6[23]=1; pkt6[39]=2;
        w16(pkt6+40, 2000); w16(pkt6+42, 443);
        w32(pkt6+44, 1000); pkt6[52]=0x50; pkt6[53]=0x18;
        d2k_hold_info info;
        CHECK(d2k_hold_parse(pkt6, sizeof pkt6, &info) == 1);
        CHECK(info.key.family == 6 && info.ihl == 40 && info.header == 60 && info.payload == 4);
        CHECK(info.dst.family == 6 && info.dst.bytes[15] == 2);
        pkt6[6]=44;
        CHECK(d2k_hold_parse(pkt6, sizeof pkt6, &info) == 0);
    }
    uint8_t hello[1544], p[1600], old[1600];
    memset(hello, 0x42, sizeof hello);
    hello[0]=22; hello[1]=3; hello[2]=1; w16(hello+3, sizeof hello-5);
    hello[5]=1; hello[6]=0; w16(hello+7, sizeof hello-9);
    d2k_hold *h = d2k_hold_new(); CHECK(h != NULL); if (!h) { return 1; }
    d2k_hold_batch batch;
    size_t n = packet(p, 2000, 1000, hello, 1448); memcpy(old,p,n);
    CHECK(d2k_hold_feed(h, 1, p, n, 1, 1, 0, 0, 0, release, NULL, &batch)==0);
    CHECK(d2k_hold_feed(h, 1, p, n, 1, 1, 1, 0, 0, release, NULL, &batch)==1);
    CHECK(!memcmp(p,old,n) && nreleased==0);
    CHECK(d2k_hold_next(h)==1+D2K_HOLD_WAIT_NS);
    n = packet(p, 2000, 2448, hello+1448, sizeof hello-1448);
    CHECK(d2k_hold_feed(h, 2, p, n, 2, 1, 0, 0, 0, release, NULL, &batch)==2);
    CHECK(batch.count==2 && batch.ids[0]==1 && batch.ids[1]==2);
    CHECK(batch.len==40+sizeof hello && !memcmp(batch.packet+40,hello,sizeof hello));
    /* Оригиналы — байт в байт и по порядку потока: голова, затем хвост. */
    CHECK(batch.orig_count==2 && batch.orig_len[0]==1448+40 && batch.orig_len[1]==n);
    CHECK(batch.orig[0] && !memcmp(batch.orig[0], old, 1448+40));
    CHECK(batch.orig[1] && !memcmp(batch.orig[1], p, n));
    CHECK(!memcmp(batch.packet+24, old+24, 12)); /* seq/ACK/window from head */
    CHECK(d2k_hold_next(h)==0 && nreleased==0);
    /* Matching retransmit, reordering after head, wrap, tiny initial piece. */
    uint32_t seq = UINT32_MAX-40;
    n=packet(p,2001,seq,hello,1);
    CHECK(d2k_hold_feed(h,3,p,n,3,1,1, 0, 0,release,NULL,&batch)==1);
    CHECK(d2k_hold_feed(h,4,p,n,4,1,0, 0, 0,release,NULL,&batch)==1);
    n=packet(p,2001,seq+100,hello+100,sizeof hello-100);
    CHECK(d2k_hold_feed(h,5,p,n,5,1,0, 0, 0,release,NULL,&batch)==1);
    n=packet(p,2001,seq+1,hello+1,99);
    CHECK(d2k_hold_feed(h,6,p,n,6,1,0, 0, 0,release,NULL,&batch)==2);
    CHECK(batch.count==4 && !memcmp(batch.packet+40,hello,sizeof hello));
    /* Пришли: голова, её повтор, большой хвост (seq+100), кусок seq+1. Порядок
       потока: голова, повтор (равное смещение — порядок прихода), seq+1, seq+100.
       Перенос номера через ноль (seq = UINT32_MAX-40) учтён. */
    CHECK(batch.orig_count==4 && batch.orig_len[0]==41 && batch.orig_len[1]==41 &&
          batch.orig_len[2]==99+40 && batch.orig_len[3]==(sizeof hello-100)+40);
    CHECK(batch.orig[2] && batch.orig[2][40]==hello[1] && !memcmp(batch.orig[2]+40, hello+1, 99));
    CHECK(batch.orig[3] && !memcmp(batch.orig[3]+40, hello+100, sizeof hello-100));
    /* Timeout releases exact originals, not reconstructed bytes. */
    n=packet(p,2002,1000,hello,100);
    CHECK(d2k_hold_feed(h,7,p,n,7,1,1, 0, 0,release,NULL,&batch)==1);
    d2k_hold_flush(h,7+D2K_HOLD_WAIT_NS,1,0,release,NULL);
    CHECK(nreleased==1 && released[0]==7);
    /* Revision invalidation, reset, conflict and incompatible ACK. */
    CHECK(d2k_hold_feed(h,8,p,n,8,1,1, 0, 0,release,NULL,&batch)==1);
    d2k_hold_flush(h,9,2,0,release,NULL);
    CHECK(nreleased==2 && released[1]==8);
    CHECK(d2k_hold_feed(h,9,p,n,10,2,1, 0, 0,release,NULL,&batch)==1);
    p[33]=0x14;
    CHECK(d2k_hold_feed(h,10,p,n,11,2,0, 0, 0,release,NULL,&batch)==0);
    CHECK(nreleased==3 && released[2]==9); /* caller owns RST */
    p[33]=0x18;
    CHECK(d2k_hold_feed(h,11,p,n,12,2,1, 0, 0,release,NULL,&batch)==1);
    p[60]^=1;
    CHECK(d2k_hold_feed(h,12,p,n,13,2,0, 0, 0,release,NULL,&batch)==1);
    CHECK(nreleased==5 && released[3]==11 && released[4]==12);
    p[60]^=1;
    CHECK(d2k_hold_feed(h,13,p,n,14,2,1, 0, 0,release,NULL,&batch)==1);
    p[31]^=1;
    CHECK(d2k_hold_feed(h,14,p,n,15,2,0, 0, 0,release,NULL,&batch)==1);
    CHECK(nreleased==7 && released[5]==13 && released[6]==14);
    /* Per-group capacity: ninth ID released along with eight originals. */
    n=packet(p,2003,1000,hello,100);
    for (uint32_t i=0; i<D2K_HOLD_IDS; i++) {
        CHECK(d2k_hold_feed(h,20+i,p,n,20+i,2,1, 0, 0,release,NULL,&batch)==1);
    }
    CHECK(d2k_hold_feed(h,28,p,n,29,2,0, 0, 0,release,NULL,&batch)==1);
    CHECK(nreleased==16 && released[15]==28);
    /* Slot pressure refuses only the new head; shutdown releases all slots. */
    for (unsigned i=0; i<D2K_HOLD_SLOTS; i++) {
        n=packet(p,3000+i,1000,hello,100);
        CHECK(d2k_hold_feed(h,40+i,p,n,40,2,1, 0, 0,release,NULL,&batch)==1);
    }
    n=packet(p,4000,1000,hello,100);
    CHECK(d2k_hold_feed(h,60,p,n,41,2,1, 0, 0,release,NULL,&batch)==0);
    d2k_hold_flush(h,42,2,1,release,NULL);
    CHECK(nreleased==32 && d2k_hold_next(h)==0);
    CHECK(exits[7].reason && !strcmp(exits[7].reason,"timeout") &&
          exits[7].waited_ns==D2K_HOLD_WAIT_NS && exits[7].packets==1);
    CHECK(exits[8].reason && !strcmp(exits[8].reason,"revision") && exits[8].waited_ns==1);
    CHECK(exits[9].reason && !strcmp(exits[9].reason,"tcp-control"));
    CHECK(exits[11].reason && !strcmp(exits[11].reason,"capture") && exits[11].packets==2);
    CHECK(exits[13].reason && !strcmp(exits[13].reason,"ack") && exits[13].packets==2);
    CHECK(exits[14].reason && !strcmp(exits[14].reason,"ack"));
    CHECK(exits[28].reason && !strcmp(exits[28].reason,"capacity") &&
          exits[28].packets==D2K_HOLD_IDS+1);
    CHECK(exits[40].reason && !strcmp(exits[40].reason,"flush"));
    d2k_hold_stats stats; d2k_hold_get_stats(h,&stats);
    CHECK(stats.pending==0 && stats.ready==2 && stats.full==2 && stats.timed_out==1);
    /* ПРИЧИНА ОТПУСКАНИЯ НАЗЫВАЕТСЯ, А НЕ УГАДЫВАЕТСЯ. Общее «отпущено» не
       отличает истёкший срок от смены плана и от сброса очереди, а на живой
       линии это три разных диагноза: ждали и не дождались, план переставили
       под носом, ядро потеряло пакеты. */
    /* Куски, дошедшие до ОТКРЫТОГО слота, считаются отдельно от начатых. */
    CHECK(stats.joined==12);     /* все куски, попавшие к УЖЕ открытой группе */
    CHECK(stats.mismatched==2);  /* несовместимый ack и девятый сверх ёмкости */
    CHECK(stats.sided==0);       /* обратной стороны в этом наборе нет */
    CHECK(stats.plan_changed==1);   /* d2k_hold_flush(h,9,2,...) */
    CHECK(stats.dropped_all==D2K_HOLD_SLOTS); /* завершающий flush all=1 */
    /* One failed verdict cannot stop remaining releases or become success. */
    uint32_t ids[]={1,2,3};
    CHECK(d2k_hold_verdicts(ids,3,0,verdict,NULL)==1);
    CHECK(nsent==3 && sent[2]==3 && verdicts[0]==0 && verdicts[2]==0);
    d2k_hold_free(h);
    if (fails) { return 1; } puts("hold: ownership, bounds and release checks passed"); return 0;
}
