/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* A TLS peer reconstructs exactly one unchanged ClientHello handshake from
 * two nonempty records (RFC 5246 6.2.1 / RFC 8446 5.1). */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "d2k_tls_record_boundary.h"

static int failures;
#define CHECK(x, reason) do { if (!(x)) { fprintf(stderr, "FAIL: %s\n", reason); failures++; } } while (0)

/* 43-byte minimal TLS 1.2 ClientHello body, independent of the transformer. */
static const uint8_t hello[52] = {
    0x16,0x03,0x01,0x00,0x2f, 0x01,0x00,0x00,0x2b,
    0x03,0x03,
    0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,
    16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,
    0x00, 0x00,0x02,0x00,0x2f, 0x01,0x00, 0x00,0x00
};

static void test_two_records_preserve_handshake(void) {
    uint8_t out[64]={0}; size_t n=0; const char *why=NULL;
    int rc=d2k_tls_record_boundary(hello,sizeof hello,20,out,sizeof out,&n,&why);
    CHECK(rc==0,"valid ClientHello must be repacked");
    if(rc) return;
    CHECK(n==57,"second record header adds exactly five bytes");
    CHECK(memcmp(out,(const uint8_t[]){0x16,0x03,0x01,0x00,0x0f},5)==0,
          "first record length is split minus five");
    CHECK(memcmp(out+20,(const uint8_t[]){0x16,0x03,0x01,0x00,0x20},5)==0,
          "second record length is remaining handshake bytes");
    CHECK(memcmp(out+5,hello+5,15)==0 && memcmp(out+25,hello+20,32)==0,
          "TLS handshake transcript remains byte identical");
}

static void test_refusals_before_modification(void) {
    uint8_t out[64]; size_t n=123; const char *why=NULL;
    uint8_t bad[sizeof hello];
    memset(out,0xa5,sizeof out);
    CHECK(d2k_tls_record_boundary(hello,sizeof hello,8,out,sizeof out,&n,&why)!=0 && why,
          "split inside handshake header is refused with reason");
    CHECK(n==0 && out[0]==0xa5,"refusal emits no bytes");
    n=123; why=NULL;
    CHECK(d2k_tls_record_boundary(hello,sizeof hello,sizeof hello,out,sizeof out,&n,&why)!=0 && why,
          "empty second record is refused");
    memcpy(bad,hello,sizeof bad); bad[4]--;
    n=123; why=NULL;
    CHECK(d2k_tls_record_boundary(bad,sizeof bad,20,out,sizeof out,&n,&why)!=0 && why,
          "trailing bytes beyond declared record are refused");
    n=123; why=NULL;
    CHECK(d2k_tls_record_boundary(hello,sizeof hello,20,out,sizeof hello,&n,&why)!=0 && why,
          "insufficient output capacity is refused");
}

int main(void) {
    test_two_records_preserve_handshake();
    test_refusals_before_modification();
    if(!failures) puts("TLS record boundary: handshake preserved, refusals explicit");
    return failures?1:0;
}
