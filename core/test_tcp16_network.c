/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Offline regression for the cold-start and network decision state machine. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <assert.h>
#include <stdio.h>
#include "tcp16_policy.h"
#include "tcp16_program.h"
#include "d2k_plan.h"

static void check_map(void) {
    uint8_t ip[16]={0};
    size_t v4=0,v6=0;
    for(unsigned family=4;family<=6;family+=2) {
        size_t n=family==4?sizeof t16_ids4:sizeof t16_ids6;
        uint64_t prev=0;
        for(size_t i=0;i<n;i++) {
            uint64_t lo=family==4?t16_bounds4[i][0]:t16_bounds6[i][0];
            uint64_t hi=family==4?t16_bounds4[i][1]:t16_bounds6[i][1];
            unsigned idx=family==4?t16_ids4[i]:t16_ids6[i];
            assert(lo<=hi && (!i || prev<lo) && idx && idx<=D2K_TCP16_COUNT);
            assert(t16_net_for_asn(t16_asns[idx])==idx);
            for(int edge=0;edge<3;edge++) {
                if(edge==2 && (!i || lo==prev+1))continue;
                uint64_t k=edge==2?lo-1:edge?hi:lo;
                memset(ip,edge==1?255:0,sizeof ip);
                unsigned len=family==4?4:8;
                for(unsigned j=0;j<len;j++)ip[len-j-1]=(uint8_t)(k>>(8*j));
                assert(t16_net_for_ip(ip,family)==(edge==2?0:idx));
            }
            prev=hi;
        }
        if(family==4)v4=n;
        else v6=n;
    }
    unsigned available=0;
    for(unsigned k=1;k<=D2K_TCP16_COUNT;k++) {
        unsigned controls=0;
        for(unsigned i=0;i<N16_NPOINTS;i++) {
            const n16_point *p=n16_points+i;
            if(p->asn!=t16_asns[k])continue;
            controls++;
            if(p->ip[0]) {
                assert(inet_pton(AF_INET,p->ip,ip)==1 && t16_net_for_ip(ip,4)==k);
            } else assert(p->host[0] && p->path[0] && d2k_resource_contract_ok(p->path));
        }
        if(controls)available++;
    }
    assert(available>=52);
    printf("routes v4=%zu v6=%zu, controls=%zu AS=%u\n",v4,v6,(size_t)N16_NPOINTS,available);
}

static void check_decisions(void) {
    n16_reading a={.code=N16_CUT,.bytes=16600,.tls=0x304,.status=206};
    n16_reading b=a;
    assert(n16_repeated(a,b));
    b.bytes=6800;
    assert(!n16_repeated(a,b));
    b=a;b.code=N16_PASS;
    assert(!n16_repeated(a,b));
    b=a;b.tls=0x303;
    assert(!n16_repeated(a,b));
    b=a;b.status=403;
    assert(!n16_repeated(a,b));
    d2k_ver_result r={.negotiated_tls=0x0304,.http_request_sent=1,.status=206,
        .body_framing_valid=1,.body_bytes=65536,.body_expected=65536,.body_has_length=1,
        .body_complete=1,.has_content_range=1,.range_total_known=1,.range_end=65535,
        .range_total=1000000,.name_ok=1,.rx_tls_wire_bytes=66500};
    assert(n16_read_rx(&r).code==N16_PASS);
    r.range_end=127;
    assert(!n16_read_rx(&r).code);
    r.range_end=65535;r.body_bytes=16384;r.body_complete=0;r.rx_tls_wire_bytes=17110;
    assert(n16_read_rx(&r).code==N16_CUT);
    r.body_bytes=12158;r.rx_tls_wire_bytes=12320;
    assert(!n16_read_rx(&r).code || !n16_repeated(n16_read_rx(&r),n16_read_rx(&r)));
    r.rx_tls_record_missing=1;r.rx_tls_wire_bytes=16790;
    n16_reading wire=n16_read_rx(&r);
    assert(n16_repeated(wire,wire));
    r.rx_tls_record_missing=0;r.body_bytes=16384;r.rx_tls_wire_bytes=17110;
    assert(!n16_repeated(wire,n16_read_rx(&r)));
    r.cloudflare_challenge=1;
    assert(!n16_read_rx(&r).code);
    r.cloudflare_challenge=0;r.status=403;
    assert(!n16_read_rx(&r).code);
    r.status=206;r.local_limit=1;
    assert(!n16_read_rx(&r).code);
    r.local_limit=0;r.rx_tls_alert=1;
    assert(!n16_read_rx(&r).code);
    r.rx_tls_alert=0;r.name_ok=0;
    assert(!n16_read_rx(&r).code);
    r.name_ok=1;r.status=0;r.body_bytes=0;r.rx_tls_record_missing=1;
    r.rx_tls_wire_bytes=12158;
    assert(!n16_read_rx(&r).code && n16_read_rx(&r).partial);
    r.rx_tls_wire_bytes=0;
    assert(!n16_read_rx(&r).partial);
    r.rx_tls_record_missing=0;r.rx_tls_wire_bytes=76000;
    r.name_ok=1;r.status=200;r.has_content_range=0;r.body_bytes=72000;
    r.body_expected=100000000;r.local_limit=1;
    assert(n16_read_rx(&r).code==N16_PASS);
}

static void check_program(void) {
    n16_program p,q;
    for(unsigned sh=1;sh<=2;sh++) {
        assert(n16_program_make(&p,"hcaptcha.com",sh,1500));
        assert(n16_program_make(&q,"mail.ru",sh,1500) && memcmp(p.id,q.id,16));
        d2k_plan *plan=NULL;
        char err[128];
        assert(!d2k_plan_load(p.bytes,p.length,&plan,err,sizeof err));
        assert(d2k_plan_transport(plan)==6);
        d2k_plan_free(plan);
        assert(!n16_program_make(&q,"hcaptcha.com",sh,200));
    }
    assert(n16_program_make(&q,"mail.ru",D2K_PLAN_SHAPE_ECH_TCP,1500));
    assert(!n16_program_make(&q,"mail.ru",D2K_PLAN_SHAPE_QUIC,1500));
}

int main(void) {
    check_program();
    check_map();
    check_decisions();
    puts("TCP16 cold start, volume and origin boundaries: OK");
    return 0;
}
