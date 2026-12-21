/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include "d2k_dns_cache.h"
#include "d2k_dns_message.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while(0)

int main(void) {
    d2k_dns_cache *c=d2k_dns_cache_new();
    uint8_t q[512],out[512],ips[]={172,240,41,64,172,240,41,96};
    const char *name="FaFdUtFuFmA.in";
    size_t n=d2k_dns_question(name,1,0x8dbc,q,sizeof q);
    CHECK(c && n && d2k_dns_cache_bytes()<=96*1024);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,50));
    CHECK(d2k_dns_cache_store(c,"fafdutfufma.in.",ips,2,30,50));
    size_t m=d2k_dns_cache_reply(c,q,n,out,sizeof out,56);
    struct d2k_dns_address records[2];
    size_t count=0;
    CHECK(m==n+32 && out[2]==0x81 && out[3]==0x80 && !memcmp(q+12,out+12,n-12));
    CHECK(!d2k_dns_answer_addresses(q,n,out,m,records,2,&count,8));
    CHECK(count==2 && records[0].ttl==24 && records[1].ttl==24);
    CHECK(!memcmp(records[0].address,ips,4) && !memcmp(records[1].address,ips+4,4));
    memset(out,0xa5,sizeof out);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,m-1,56) && out[0]==0xa5);
    for(size_t i=0;i<n;i++) CHECK(!d2k_dns_cache_reply(c,q,i,out,sizeof out,56));
    q[3]=0x10; CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,56)); q[3]=0;
    q[2]=0x81; CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,56)); q[2]=1;
    /* Plain EDNS0 is allowed. DO or extra options are forwarded instead. */
    uint8_t opt[]={0,0,41,4,208,0,0,0,0,0,0};
    memcpy(q+n,opt,sizeof opt); q[11]=1;
    CHECK(d2k_dns_cache_reply(c,q,n+11,out,sizeof out,56)==n+43);
    CHECK(out[11]==1 && out[n+34]==41);
    q[n+7]=128; CHECK(!d2k_dns_cache_reply(c,q,n+11,out,sizeof out,56));
    q[n+7]=0; q[n+10]=1; CHECK(!d2k_dns_cache_reply(c,q,n+12,out,sizeof out,56));
    q[11]=0;
    uint8_t bad[][4]={{0,1,2,3},{10,1,2,3},{100,64,1,1},{127,0,0,1},{169,254,1,1},
        {172,31,0,1},{192,168,1,1},{198,18,1,1},{203,0,113,1},{224,1,1,1},{255,255,255,255}};
    for(size_t i=0;i<sizeof bad/4;i++) CHECK(!d2k_dns_cache_store(c,name,bad[i],1,120,60));
    CHECK(!d2k_dns_cache_store(c,name,ips,1,0,60));
    CHECK(!d2k_dns_cache_store(c,name,ips,3,60,60));
    CHECK(!d2k_dns_cache_store(c,name,ips,1,10,UINT64_MAX-1));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,79)==n+32);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,80));
    CHECK(d2k_dns_cache_store(c,name,ips,1,60,80));
    CHECK(d2k_dns_cache_store(c,name,ips+4,1,60,81));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,81)==n+16 && !memcmp(out+n+12,ips+4,4));
    n=d2k_dns_question("www.fafdutfufma.in",1,7,q,sizeof q);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,82));
    for(int type=28;type<=65;type+=37) {
        n=d2k_dns_question(name,type,8,q,sizeof q);
        CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,82));
    }
    /* A private address in a mixed update must not displace a good RRset. */
    uint8_t mixed[]={172,240,41,64,192,168,1,1};
    CHECK(!d2k_dns_cache_store(c,name,mixed,2,60,83));
    n=d2k_dns_question(name,1,9,q,sizeof q);
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,83)==n+16 && !memcmp(out+n+12,ips+4,4));
    q[12]=0xc0; q[13]=12;
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,83));
    n=d2k_dns_question("fa.fd.example",1,10,q,sizeof q);
    CHECK(d2k_dns_cache_store(c,"fa.fd.example",ips,1,30,83));
    q[12]=5; q[15]='.';
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,84));
    CHECK(d2k_dns_cache_store(c,"i.instagram.com",ips,1,30,84));
    n=d2k_dns_question("i.instagram.com.example",1,11,q,sizeof q);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,84));
    char host[64];
    for(unsigned i=0;i<10000;i++) {
        snprintf(host,sizeof host,"media-%u.example",i);
        n=d2k_dns_question(host,1,9,q,sizeof q);
        CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,90));
        CHECK(d2k_dns_cache_store(c,host,ips,1,60,90));
        CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,90)==n+16);
    }
    printf("dns_cache OK, %zu bytes\n",d2k_dns_cache_bytes());
    d2k_dns_cache_free(c);
    return 0;
}
