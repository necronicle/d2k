/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "d2k_tls_record_tcp.h"

static int failures;
#define CHECK(x,msg) do {if(!(x)){fprintf(stderr,"FAIL: %s\n",msg);failures++;}}while(0)
static uint16_t rd16(const uint8_t *p){return (uint16_t)((p[0]<<8)|p[1]);}
static uint32_t rd32(const uint8_t *p){return (uint32_t)p[0]<<24|(uint32_t)p[1]<<16|(uint32_t)p[2]<<8|p[3];}
static void wr16(uint8_t *p,uint16_t n){p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
static void wr32(uint8_t *p,uint32_t n){p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n;}
static const uint8_t hello[52]={
    0x16,0x03,0x01,0,0x2f,1,0,0,0x2b,3,3,
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    0,0,2,0,0x2f,1,0,0,0
};

static size_t packet(uint8_t *p,int family,int reply,int sack) {
    memset(p,0,128);
    size_t ip=family==4?20:40;
    size_t tcp=sack?32:20;
    size_t payload=reply?0:sizeof hello;
    size_t total=ip+tcp+payload;
    if(family==4) {
        p[0]=0x45;p[8]=64;p[9]=6;wr16(p+2,(uint16_t)total);
        uint8_t client[4]={10,0,0,2},server[4]={203,0,113,1};
        memcpy(p+12,reply?server:client,4);
        memcpy(p+16,reply?client:server,4);
    } else {
        p[0]=0x60;wr16(p+4,(uint16_t)(total-40));p[6]=6;p[7]=64;
        p[8]=0x20;p[9]=1;p[24]=0x20;p[25]=1;
        p[23]=reply?1:2;p[39]=reply?2:1;
    }
    uint8_t *t=p+ip;
    wr16(t,reply?443:40000);wr16(t+2,reply?40000:443);
    wr32(t+4,reply?9000:1000);wr32(t+8,reply?1057:9000);
    t[12]=(uint8_t)((tcp/4)<<4);t[13]=reply?0x10:0x18;
    wr16(t+14,4096);
    if(sack) {
        t[20]=1;t[21]=1;t[22]=5;t[23]=10;
        wr32(t+24,1023);wr32(t+28,1061);
    }
    if(payload)memcpy(t+tcp,hello,payload);
    return total;
}

/* Independent checksum invariant: RFC 1071 sum including checksum is all 1s. */
static unsigned sum(const uint8_t *p,size_t n,unsigned acc) {
    for(size_t i=0;i<n;i+=2)acc+=((unsigned)p[i]<<8)|(i+1<n?p[i+1]:0);
    while(acc>>16)acc=(acc&0xffff)+(acc>>16);
    return acc;
}
static int checksums_ok(const uint8_t *p,size_t n) {
    int v=p[0]>>4;size_t ip=v==4?20:40;
    if(v==4 && sum(p,ip,0)!=0xffff)return 0;
    uint8_t pseudo[40]={0};size_t pn;
    if(v==4){memcpy(pseudo,p+12,8);pseudo[9]=6;wr16(pseudo+10,(uint16_t)(n-ip));pn=12;}
    else{memcpy(pseudo,p+8,32);wr32(pseudo+32,(uint32_t)(n-ip));pseudo[39]=6;pn=40;}
    return sum(p+ip,n-ip,sum(pseudo,pn,0))==0xffff;
}

static void test_family(int family) {
    d2k_tls_record_tcp m={0};const char *why=NULL;
    CHECK(d2k_tls_record_tcp_init(&m,hello,sizeof hello,1000,20,&why)==0,
          "map initialized for packet test");
    uint8_t in[128],out[160];size_t n=packet(in,family,0,0),written=0;
    int rc=d2k_tls_record_tcp_packet(&m,0,in,n,out,sizeof out,&written,&why);
    CHECK(rc==0,"client packet rewritten");
    if(rc)return;
    size_t ip=family==4?20:40;
    CHECK(written==n+5 && rd32(out+ip+4)==1000 &&
          out[ip+20+20]==0x16 && out[ip+20+24]==32,
          "client record header inserted without changing first SEQ");
    CHECK((family==4?rd16(out+2):rd16(out+4))==
          (family==4?written:written-40),"IP length follows five added bytes");
    CHECK(checksums_ok(out,written),"IP and TCP checksums valid after insertion");
    n=packet(in,family,1,1);written=0;
    rc=d2k_tls_record_tcp_packet(&m,1,in,n,out,sizeof out,&written,&why);
    CHECK(rc==0,"server ACK/SACK packet rewritten");
    if(rc)return;
    CHECK(written==n && rd32(out+ip+4)==9000 && rd32(out+ip+8)==1052 &&
          rd32(out+ip+24)==1020 && rd32(out+ip+28)==1056,
          "server ACK and both SACK edges map back to client coordinates");
    CHECK(checksums_ok(out,written),"TCP checksum valid after reverse ACK/SACK");
    /* Missing middle of the inserted header collapses the SACK block; it
     * must not advertise a false zero-length range to the client. */
    wr32(in+ip+24,1021);wr32(in+ip+28,1024);
    CHECK(d2k_tls_record_tcp_packet(&m,1,in,n,out,sizeof out,&written,&why)==0 &&
          out[ip+22]==1 && out[ip+31]==1,
          "collapsed SACK option is replaced by NOPs");
    CHECK(checksums_ok(out,written),"checksum valid after SACK removal");
}

static void test_reply_body(int family) {
    d2k_tls_record_tcp map;
    const char *why = NULL;
    uint8_t in[128], out[160];
    size_t written = 0;
    size_t ip = family == 4 ? 20 : 40;
    size_t header = packet(in, family, 1, 0);
    const uint8_t body[] = {0x17, 3, 3, 0, 4, 0, 0xff, 0x5a, 0x42};
    memcpy(in + header, body, sizeof body);
    size_t total = header + sizeof body;
    wr16(in + (family == 4 ? 2 : 4), (uint16_t)(family == 4 ? total : total - ip));
    memset(out, 0xa5, sizeof out);
    CHECK(d2k_tls_record_tcp_init(&map, hello, sizeof hello, 1000, 20, &why) == 0,
          "map prepared for server data");
    CHECK(d2k_tls_record_tcp_packet(&map, 1, in, total, out, sizeof out, &written, &why) == 0 &&
          written == total && memcmp(out + header, body, sizeof body) == 0 &&
          rd32(out + ip + 8) == 1052 && checksums_ok(out, total),
          "server TLS record remains byte-identical while its TCP ACK is translated");
}

static void test_long_upload(int family) {
    /* Advance in chunks smaller than a scaled TCP window. ACKed data can
     * eventually reuse every sequence number from the original handshake. */
    const uint32_t start = 0xfffffd00u;
    d2k_tls_record_tcp map;
    const char *why = NULL;
    uint8_t in[128], out[160];
    const size_t ip = family == 4 ? 20 : 40;
    size_t written = 0;
    CHECK(d2k_tls_record_tcp_init(&map, hello, sizeof hello, start, 20, &why) == 0,
          "map prepared for a long upload");
    for (unsigned i = 1; i <= 16; i++) {
        uint32_t seq = start + i * 0x10000000u;
        size_t total = packet(in, family, 0, 0);
        wr32(in + ip + 4, seq);
        memset(in + ip + 20, 0xdb, sizeof hello);
        CHECK(d2k_tls_record_tcp_packet(&map, 0, in, total, out, sizeof out, &written, &why) == 0 &&
              written == total && rd32(out + ip + 4) == seq + 5 &&
              memcmp(out + ip + 20, in + ip + 20, sizeof hello) == 0,
              "established data keeps a fixed offset across half-space and wrap");
        total = packet(in, family, 1, 1);
        uint32_t ack = seq + (uint32_t)sizeof hello;
        wr32(in + ip + 8, ack + 5);
        wr32(in + ip + 24, seq + 6);
        wr32(in + ip + 28, ack + 5);
        CHECK(d2k_tls_record_tcp_packet(&map, 1, in, total, out, sizeof out, &written, &why) == 0 &&
              rd32(out + ip + 8) == ack && rd32(out + ip + 24) == seq + 1 &&
              rd32(out + ip + 28) == ack,
              "ACK and SACK remain in the client coordinate after a sequence cycle");
    }
}

static void test_ipv4_options_refused_until_verified(void) {
    d2k_tls_record_tcp m={0};const char *why=NULL;
    CHECK(d2k_tls_record_tcp_init(&m,hello,sizeof hello,1000,20,&why)==0,
          "IPv4-options refusal test map initialized");
    uint8_t in[128],out[160];size_t n=packet(in,4,0,0);
    memmove(in+24,in+20,n-20);memset(in+20,1,4);
    in[0]=0x46;n+=4;wr16(in+2,(uint16_t)n);
    size_t written=123;
    CHECK(d2k_tls_record_tcp_packet(&m,0,in,n,out,sizeof out,&written,&why)!=0 &&
          written==0 && why,
          "unverified IPv4 options get explicit refusal before rewrite");
}

static void test_bad_sack_does_not_write_output(void) {
    d2k_tls_record_tcp m={0};const char *why=NULL;
    CHECK(d2k_tls_record_tcp_init(&m,hello,sizeof hello,1000,20,&why)==0,
          "malformed SACK test map initialized");
    uint8_t in[128],out[160];size_t n=packet(in,4,1,1),written=123;
    in[20+23]=9;memset(out,0xa5,sizeof out);
    CHECK(d2k_tls_record_tcp_packet(&m,1,in,n,out,sizeof out,&written,&why)!=0 &&
          written==0 && why,"malformed SACK explicitly rejected");
    int untouched=1;for(size_t i=0;i<sizeof out;i++)if(out[i]!=0xa5)untouched=0;
    CHECK(untouched,"refusal must not leak a partially rewritten packet");
}

static void test_unsupported_client_options(void) {
    d2k_tls_record_tcp map = {0};
    uint8_t in[128], out[160];
    size_t n = packet(in, 4, 0, 1), written;
    const char *why;
    CHECK(d2k_tls_record_tcp_init(&map, hello, sizeof hello, 1000, 20, &why) == 0,
          "map prepared for TCP options");
    in[42] = 29; /* TCP authentication cannot survive a payload rewrite */
    CHECK(d2k_tls_record_tcp_packet(&map, 0, in, n, out, sizeof out, &written, &why) < 0 &&
          written == 0 && why, "unsupported TCP option refused before first rewrite");
}

static void test_ip_fragments_and_extensions_refused(void) {
    d2k_tls_record_tcp map = {0};
    const char *why = NULL;
    uint8_t in[128], out[160];
    size_t n, written;
    CHECK(d2k_tls_record_tcp_init(&map, hello, sizeof hello, 1000, 20, &why) == 0,
          "map prepared for unsupported IP forms");

    n = packet(in, 4, 0, 0);
    in[6] = 0x20; /* More Fragments: TCP coordinates cannot be verified here. */
    written = 123;
    memset(out, 0xa5, sizeof out);
    why = NULL;
    CHECK(d2k_tls_record_tcp_packet(&map, 0, in, n, out, sizeof out,
                                    &written, &why) < 0 && written == 0 && why &&
          out[0] == 0xa5, "IPv4 fragment refused before rewrite");

    for (int kind = 0; kind < 2; kind++) {
        n = packet(in, 6, 0, 0);
        memmove(in + 48, in + 40, n - 40);
        memset(in + 40, 0, 8);
        in[6] = kind ? 44 : 0; /* Fragment or Hop-by-Hop extension. */
        in[40] = 6;             /* Followed by TCP. */
        n += 8;
        wr16(in + 4, (uint16_t)(n - 40));
        written = 123;
        memset(out, 0xa5, sizeof out);
        why = NULL;
        CHECK(d2k_tls_record_tcp_packet(&map, 0, in, n, out, sizeof out,
                                        &written, &why) < 0 && written == 0 && why &&
              out[0] == 0xa5,
              kind ? "IPv6 fragment refused before rewrite" :
                     "IPv6 extension refused before rewrite");
    }
}

int main(void){test_long_upload(4);test_long_upload(6);test_reply_body(4);test_reply_body(6);test_family(4);test_family(6);test_ipv4_options_refused_until_verified();test_bad_sack_does_not_write_output();test_unsupported_client_options();test_ip_fragments_and_extensions_refused();
    if(!failures)puts("TLS TCP packet: IPv4/IPv6, ACK/SACK, checksums OK");
    return failures?1:0;}
