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
#define CHECK(x,msg) do { if(!(x)) { fprintf(stderr,"FAIL: %s\n",msg);failures++; } } while(0)
static const uint8_t hello[52] = {
    0x16,0x03,0x01,0x00,0x2f,0x01,0x00,0x00,0x2b,0x03,0x03,
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    0,0,2,0,0x2f,1,0,0,0
};

static void test_sequence_and_retransmission(void) {
    d2k_tls_record_tcp m={0};const char *why=NULL;
    CHECK(d2k_tls_record_tcp_init(&m,hello,sizeof hello,1000,20,&why)==0,
          "valid one-record ClientHello creates TCP map");
    uint8_t out[64];uint32_t seq=0;size_t n=0;
    CHECK(d2k_tls_record_tcp_payload(&m,1000,hello,sizeof hello,out,sizeof out,
          &seq,&n,&why)==0,"initial complete ClientHello can be transformed");
    CHECK(seq==1000 && n==57 && out[3]==0 && out[4]==15 &&
          out[20]==0x16 && out[24]==32,"initial wire bytes and SEQ match split");
    CHECK(d2k_tls_record_tcp_payload(&m,1000,hello,sizeof hello,out,sizeof out,
          &seq,&n,&why)==0 && seq==1000 && n==57,
          "same full retransmission produces identical extent");
    CHECK(d2k_tls_record_tcp_payload(&m,1020,hello+20,8,out,sizeof out,
          &seq,&n,&why)==0 && seq==1020 && n==13 &&
          memcmp(out,(const uint8_t[]){0x16,0x03,0x01,0,32},5)==0,
          "retransmission beginning at split resends inserted header");
    CHECK(d2k_tls_record_tcp_payload(&m,1021,hello+21,8,out,sizeof out,
          &seq,&n,&why)==0 && seq==1026 && n==8 &&
          memcmp(out,hello+21,8)==0,
          "retransmission after split uses shifted coordinate");
    CHECK(d2k_tls_record_tcp_payload(&m,1003,hello+3,2,out,sizeof out,
          &seq,&n,&why)==0 && seq==1003 && n==2 &&
          out[0]==0 && out[1]==15,
          "partial retransmission of first record header carries patched length");
    CHECK(d2k_tls_record_tcp_payload(&m,1052,(const uint8_t *)"NEXT",4,
          out,sizeof out,&seq,&n,&why)==0 && seq==1057 && n==4 &&
          memcmp(out,"NEXT",4)==0,"later client message follows shifted stream");
    CHECK(d2k_tls_record_tcp_ack(&m,1019)==1019 &&
          d2k_tls_record_tcp_ack(&m,1023)==1020 &&
          d2k_tls_record_tcp_ack(&m,1057)==1052 &&
          d2k_tls_record_tcp_ack(&m,1061)==1056,
          "reverse ACK maps inserted bytes to one client coordinate");
    CHECK(d2k_tls_record_tcp_seq(&m,1052)==1057,
          "FIN or data after ClientHello starts five bytes later");
}

static void test_assembled_browser_size(void) {
    uint8_t long_hello[2214]={0},out[1405];
    long_hello[0]=0x16;long_hello[1]=0x03;long_hello[2]=0x01;
    long_hello[3]=0x08;long_hello[4]=0xa1; /* record: 2209 bytes */
    long_hello[5]=0x01;long_hello[6]=0;long_hello[7]=0x08;
    long_hello[8]=0x9d; /* handshake: 2205 bytes */
    d2k_tls_record_tcp map={0};const char *why=NULL;
    CHECK(d2k_tls_record_tcp_init(&map,long_hello,sizeof long_hello,
          9000,107,&why)==0,"assembled 2214-byte ClientHello has a record map");
    uint32_t seq=0;size_t n=0;
    CHECK(d2k_tls_record_tcp_payload(&map,9000,long_hello,1400,out,sizeof out,
          &seq,&n,&why)==0 && seq==9000 && n==1405 &&
          out[107]==0x16 && out[110]==0x08 && out[111]==0x3b,
          "first TCP piece carries the inserted record header");
    CHECK(d2k_tls_record_tcp_payload(&map,10400,long_hello+1400,
          sizeof long_hello-1400,out,sizeof out,&seq,&n,&why)==0 &&
          seq==10405 && n==814 &&
          d2k_tls_record_tcp_ack(&map,11219)==11214,
          "remaining TCP piece and ACK use shifted coordinates");
}

int main(void) {test_sequence_and_retransmission();test_assembled_browser_size();
    if(!failures)puts("TLS TCP record map: later bytes, ACK, retransmission OK");
    return failures?1:0;}
