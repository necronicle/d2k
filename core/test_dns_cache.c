/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include "d2k_dns_cache.h"
#include "d2k_dns_message.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while(0)

static void short_lived_aaaa(void) {
    d2k_dns_cache *c=d2k_dns_cache_new();
    const char *name="www.instagram.com";
    d2k_dns_origin old={.width=16,.port=443,.ip={0x2a,3,0x28,0x80,1}},due={0};
    uint8_t ip[16]={0x2a,3,0x28,0x80,2},q[512],out[512];
    char host[254];
    size_t n=d2k_dns_question(name,28,7,q,sizeof q);
    CHECK(c && n && d2k_dns_store(c,name,ip,1,1,100,&old));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,100)==n+28 && out[n+9]==1);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,101));
    /* No same-tick loop or stale answer. A retry still uses the failed IPv6. */
    uint64_t tick=d2k_dns_cache_timer(c,100,host,&due);
    CHECK(tick>100 && !due.width);
    uint64_t retry=d2k_dns_cache_timer(c,tick,host,&due);
    CHECK(retry>tick && due.width==16 && due.port==443 && !strcmp(host,name));
    CHECK(!memcmp(due.ip,old.ip,16));
    due.width=0;
    CHECK(d2k_dns_cache_timer(c,tick,host,&due)==retry && !due.width);
    CHECK(!d2k_dns_cache_timer(c,retry,host,&due) && due.width==16);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,retry));
    /* A delayed worker for an older origin cannot replace a newer one. */
    d2k_dns_origin newer=old;
    newer.ip[4]=3;
    CHECK(d2k_dns_store(c,name,ip,1,30,retry,&newer));
    due.renewal=1;
    CHECK(!d2k_dns_store(c,name,old.ip,1,30,retry+1,&due));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,retry+1)==n+28);
    CHECK(!memcmp(out+n+12,ip,16) && out[n+9]==29);
    d2k_dns_cache_free(c);
}

/* An active second AAAA can schedule verification of this name only. */
static void client_aaaa(void) {
    d2k_dns_cache *c=d2k_dns_cache_new();
    d2k_dns_origin old={.width=16,.port=443,.ip={0x2a,3,0x28,0x80,1}},due={0};
    const uint8_t ips[32]={0x2a,3,0x28,0x80,2,[16]=0x2a,3,0x28,0x80,3};
    uint8_t q[512],out[512];
    const char *name="edge.example";
    char host[254];
    size_t n=d2k_dns_question(name,28,7,q,sizeof q);
    CHECK(c && n && d2k_dns_store(c,name,ips,2,90,100,&old));
    d2k_dns_cache_client(c,name,old.ip,16,160);
    d2k_dns_cache_client(c,name,ips,4,160);
    CHECK(!d2k_dns_cache_timer(c,160,host,&due) && !due.width);
    d2k_dns_cache_client(c,"EDGE.example.",ips+16,16,160);
    CHECK(d2k_dns_cache_timer(c,160,host,&due)==175 && !due.width);
    CHECK(d2k_dns_cache_timer(c,175,host,&due)==178 && due.width==16);
    CHECK(!memcmp(due.ip,old.ip,16) && !strcmp(host,name));
    memset(&due,0,sizeof due);
    CHECK(!d2k_dns_cache_timer(c,178,host,&due) && due.width==16);
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,189)==n+56 && out[n+9]==1);
    d2k_dns_cache_client(c,name,ips,16,190);
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,190));
    memset(&due,0,sizeof due);
    CHECK(!d2k_dns_cache_timer(c,200,host,&due) && !due.width);
    old.port=0;
    CHECK(d2k_dns_store(c,name,ips,1,30,200,&old));
    d2k_dns_cache_client(c,name,ips,16,201);
    CHECK(!d2k_dns_cache_timer(c,201,host,&due) && !due.width);
    d2k_dns_cache_free(c);
}

int main(void) {
    short_lived_aaaa();
    client_aaaa();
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
