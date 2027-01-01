/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include "d2k_dns_refresh.h"
#include "d2k_dns_message.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while(0)

static void service_zones(void) {
    static const char *const names[]={"whatsapp.com","Web.WhatsApp.Com.","mmg.whatsapp.net",
        "whatsapp.net","facebook.com","graph.facebook.com","instagram.com","static.xx.fbcdn.net"};
    uint8_t buf[512],old[4]={157,240,224,60};
    d2k_dns_refresh j;
    for(size_t i=0;i<sizeof names/sizeof *names;i++){
        d2k_dns_pending *p=d2k_dns_pending_new();
        CHECK(p);
        d2k_dns_pending_failed(p,names[i],"157.240.224.60",443);
        CHECK(d2k_dns_pending_take(p,1,&j,buf,sizeof buf) && j.meta);
        CHECK(!d2k_dns_refresh_start(&j,names[i],old,1,1,buf,sizeof buf));
        d2k_dns_pending_free(p);
    }
    CHECK(!d2k_dns_meta_start(&j,"notwhatsapp.com",old,1,1,buf,sizeof buf));
    CHECK(!d2k_dns_meta_start(&j,"facebook.com.example",old,1,1,buf,sizeof buf));
    CHECK(!d2k_dns_meta_start(&j,"x-netseer-ipaddr-assoc.xx.fbcdn.net",old,1,1,buf,sizeof buf));
    CHECK(!d2k_dns_refresh_start(&j,"x-netseer-ipaddr-assoc.xx.fbcdn.net",old,1,1,buf,sizeof buf));
}

/* A resolver may keep a CNAME much longer than its address and refresh the
 * terminal RRset by its own name. Echo a compressed A owner in the ECS reply. */
static void cname_lease(const char *target,int same_zone) {
    const char *host="www.instagram.com";
    uint8_t query[512],reply[512],key[512],answer[512],old[]={157,240,224,60};
    d2k_dns_cache *c=d2k_dns_cache_new();
    d2k_dns_refresh j;
    d2k_meta_ranges ranges;
    CHECK(c && d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    size_t q=d2k_dns_meta_start(&j,host,old,17,33,query,sizeof query);
    size_t k=d2k_dns_question(target,1,51,key,sizeof key);
    CHECK(q>22 && k>16);
    size_t n=q-22, offset=n+12;
    uint8_t cname[]={192,12,0,5,0,1,0,0,0,18,0,(uint8_t)(k-16)};
    uint8_t rr[]={192,(uint8_t)offset,0,1,0,1,0,0,0,60,0,4,57,144,34,192};
    memcpy(answer,query,n);answer[2]=0x81;answer[3]=0x80;answer[7]=2;
    memcpy(answer+n,cname,sizeof cname);memcpy(answer+offset,key+12,k-16);
    size_t pos=offset+k-16;
    memcpy(answer+pos,rr,sizeof rr);memcpy(answer+pos+sizeof rr,query+n,22);
    size_t len=pos+sizeof rr+22;
    CHECK(!d2k_dns_meta_answer(&j,18,answer,len,10,&ranges));
    CHECK(d2k_dns_meta_answer(&j,17,answer,len,10,&ranges));
    CHECK(!d2k_dns_refresh_confirm(&j,17,target,rr+12,20,100));
    CHECK(!d2k_dns_refresh_commit(&j,17,c,11));
    CHECK(!d2k_dns_cache_reply(c,key,k,reply,sizeof reply,12));
    CHECK(d2k_dns_refresh_confirm(&j,17,host,rr+12,20,100));
    CHECK(d2k_dns_refresh_commit(&j,17,c,12));
    query[11]=0;
    CHECK(d2k_dns_cache_reply(c,query,n,reply,sizeof reply,13)==n+16 && reply[n+9]==15);
    if(same_zone) {
        char name[254];
        d2k_dns_origin due={0};
        key[k-3]=28;
        CHECK(!d2k_dns_cache_reply(c,key,k,reply,sizeof reply,14));
        key[k-3]=1;
        size_t other=d2k_dns_question("sibling.instagram.com",1,51,query,sizeof query);
        CHECK(!d2k_dns_cache_reply(c,query,other,reply,sizeof reply,14));
        CHECK(d2k_dns_cache_lookup(c,key,k,reply,sizeof reply,22,name,&due,NULL)==k+16);
        CHECK(!memcmp(reply+12,key+12,k-12) && reply[k+9]==6 && !memcmp(reply+k+12,rr+12,4));
        CHECK(due.port==443 && !strcmp(name,host) && !memcmp(due.ip,old,4));
        CHECK(d2k_dns_cache_reply(c,key,k,reply,sizeof reply,27)==k+16 && reply[k+9]==1);
        CHECK(!d2k_dns_cache_reply(c,key,k,reply,sizeof reply,28));
    }else{
        CHECK(!d2k_dns_cache_reply(c,key,k,reply,sizeof reply,14));
    }
    d2k_dns_cache_free(c);
}

static void cname_replacement(void) {
    const char *host="www.instagram.com",*alias="edge.c10r.instagram.com";
    const d2k_dns_origin origin={.ip={157,240,224,60},.width=4,.port=443,.source=3};
    const uint8_t ip[]={57,144,34,192},other[]={57,144,34,193};
    uint8_t q[512],out[512];
    size_t n=d2k_dns_question(alias,1,1,q,sizeof q);
    d2k_dns_cache *c=d2k_dns_cache_new();
    CHECK(c && n && d2k_dns_store_answer(c,host,ip,1,60,1,&origin,alias));
    CHECK(d2k_dns_cache_source(c,host,origin.ip)==3);
    CHECK(!d2k_dns_cache_source(c,alias,origin.ip) && !d2k_dns_cache_source(c,host,other));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,2)==n+16);
    CHECK(d2k_dns_store(c,host,other,1,60,3,&origin));
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,4));
    CHECK(d2k_dns_store_answer(c,host,ip,1,60,5,&origin,alias));
    CHECK(d2k_dns_cache_store(c,alias,other,1,60,6));
    CHECK(d2k_dns_store_answer(c,host,ip,1,60,7,&origin,alias));
    CHECK(d2k_dns_cache_reply(c,q,n,out,sizeof out,8)==n+16 && !memcmp(out+n+12,other,4));
    d2k_dns_cache_clear(c);
    CHECK(!d2k_dns_cache_source(c,host,origin.ip));
    /* Four other names in the original's bucket force slot reuse. */
    CHECK(d2k_dns_store_answer(c,host,ip,1,60,9,&origin,alias));
    const char *const occupied[]={"f47.instagram.com","f116.instagram.com",
                                 "f163.instagram.com","f220.instagram.com"};
    for(size_t i=0;i<4;i++)CHECK(d2k_dns_cache_store(c,occupied[i],other,1,60,10));
    CHECK(!d2k_dns_cache_source(c,host,origin.ip));
    CHECK(!d2k_dns_cache_reply(c,q,n,out,sizeof out,11));
    d2k_dns_cache_free(c);
}

/* The stub resolver kept the CNAME after the address and both verification
 * windows expired. Only the terminal A and failed SYN were observed again. */
static void terminal_after_idle(void) {
    const char *host="www.instagram.com",*alias="z-p42-instagram.c10r.instagram.com";
    const char *dead="157.240.205.174";
    const uint8_t ip[4]={57,144,252,34};
    enum { EXACT, MOVED, NO_ALIAS, NO_TLS, OTHER_IP, DIRECT, RESET, MERGE, REAL_FIRST };
    for(int mode=EXACT;mode<=REAL_FIRST;mode++) {
        d2k_dns_pending *p=d2k_dns_pending_new();
        d2k_dns_refresh j;
        uint8_t q[512],query[512],out[512];
        size_t n=d2k_dns_question(alias,1,15,q,sizeof q);
        CHECK(p && n);
        d2k_dns_pending_failed(p,host,dead,443);
        CHECK(d2k_dns_pending_take(p,41,&j,query,sizeof query));
        strcpy(j.canonical,alias);j.count=1;j.choices[0].until=31;
        memcpy(j.choices[0].ip,ip,4);
        CHECK(d2k_dns_refresh_confirm(&j,j.generation,host,ip,30,31));
        CHECK(d2k_dns_pending_finish(p,&j,1));
        CHECK(d2k_dns_pending_reply(p,q,n,out,sizeof out,2)==n+16);
        CHECK(!d2k_dns_pending_reply(p,q,n,out,sizeof out,301));
        if(mode==RESET)d2k_dns_pending_reset(p);
        if(mode==REAL_FIRST)d2k_dns_pending_failed(p,host,dead,443);
        if(mode==DIRECT)d2k_dns_pending_failed(p,alias,dead,443);
        else d2k_dns_pending_syn_failed(p,alias,mode==OTHER_IP?"157.240.205.175":dead,443);
        if(mode==MERGE)d2k_dns_pending_failed(p,host,dead,443);
        CHECK(d2k_dns_pending_take(p,42,&j,query,sizeof query));
        if(mode==OTHER_IP || mode==DIRECT || mode==RESET){
            CHECK(!strcmp(j.name,alias));
            d2k_dns_pending_free(p);continue;
        }
        CHECK(!strcmp(j.name,host));
        CHECK(!d2k_dns_pending_reply(p,q,n,out,sizeof out,302));
        if(mode!=NO_ALIAS && mode!=MERGE && mode!=REAL_FIRST)
            strcpy(j.canonical,mode==MOVED?"other.c10r.instagram.com":alias);
        j.count=1;j.choices[0].until=331;
        memcpy(j.choices[0].ip,ip,4);
        CHECK(!d2k_dns_refresh_confirm(&j,j.generation,alias,ip,30,331));
        if(mode!=NO_TLS)CHECK(d2k_dns_refresh_confirm(&j,j.generation,host,ip,30,331));
        int ok=mode==EXACT || mode==MERGE || mode==REAL_FIRST;
        CHECK(d2k_dns_pending_finish(p,&j,303)==ok);
        CHECK(d2k_dns_pending_reply(p,q,n,out,sizeof out,304)==(mode==EXACT?n+16:0));
        n=d2k_dns_question(host,1,15,q,sizeof q);
        CHECK(d2k_dns_pending_reply(p,q,n,out,sizeof out,304)==(ok?n+16:0));
        CHECK(!d2k_dns_pending_reply(p,q,n,out,sizeof out,331));
        CHECK(!d2k_dns_pending_take(p,43,&j,query,sizeof query));
        d2k_dns_pending_free(p);
    }
}

int main(void) {
    terminal_after_idle();
    cname_lease("Edge.c10r.Instagram.com",1);
    cname_lease("not_a_hostname.instagram.com",0);
    cname_lease("edge.facebook.com",0);
    cname_lease("edge.instagram.com.example",0);
    cname_lease("x-netseer-ipaddr-assoc.instagram.com",0);
    cname_replacement();
    service_zones();
    {
        d2k_dns_pending *p=d2k_dns_pending_new();
        d2k_dns_refresh j;
        uint8_t q[512];
        const char *ip="2a03:2880:f265:c6:face:b00c:0:7260";
        d2k_dns_pending_failed(p,"notwhatsapp.net",ip,5222);
        d2k_dns_pending_failed(p,"g.whatsapp.net","fc00::1",5222);
        CHECK(!d2k_dns_pending_take(p,1,&j,q,sizeof q));
        d2k_dns_pending_failed(p,"g.whatsapp.net",ip,5222);
        size_t len=d2k_dns_pending_take(p,1,&j,q,sizeof q);
        CHECK(len>26 && q[len-25]==28 && j.meta && j.port==5222);
        uint8_t ans[512],plain[256],reply[512];
        size_t n=d2k_dns_question("g.whatsapp.net",28,1,plain,sizeof plain);
        memcpy(ans,q,n);ans[2]=0x81;ans[3]=0x80;ans[7]=1;
        uint8_t rr[]={0xc0,12,0,28,0,1,0,0,0,60,0,16,
                      0x2a,3,0x28,0x80,0xf3,0x7e,1,0x21,0xfa,0xce,0xb0,12,0,0,0x72,0x60};
        memcpy(ans+n,rr,sizeof rr);memcpy(ans+n+sizeof rr,q+n,22);
        d2k_meta_ranges ranges={.count=1};
        ans[n+12]=0x26;
        CHECK(!d2k_dns_meta_answer(&j,j.generation,ans,len+sizeof rr,1,&ranges));
        ans[n+12]=0x2a;
        CHECK(d2k_dns_meta_answer(&j,j.generation,ans,len+sizeof rr,1,&ranges));
        CHECK(d2k_dns_refresh_confirm(&j,j.generation,j.name,rr+12,40,16));
        CHECK(d2k_dns_pending_finish(p,&j,2));
        CHECK(d2k_dns_pending_reply(p,plain,n,reply,sizeof reply,4)==n+28);
        CHECK(!memcmp(reply+n+12,rr+12,16));
        plain[n-3]=1;
        CHECK(!d2k_dns_pending_reply(p,plain,n,reply,sizeof reply,4));
        plain[n-3]=28;
        CHECK(!d2k_dns_pending_reply(p,plain,n,reply,sizeof reply,16));
        d2k_dns_pending_free(p);
    }
    CHECK(d2k_dns_http_reachable("graph.whatsapp.net","403"));
    CHECK(d2k_dns_http_reachable("mmg.whatsapp.net","404"));
    CHECK(d2k_dns_http_reachable("graph.facebook.com","403"));
    CHECK(d2k_dns_http_reachable("www.example.com","301"));
    CHECK(!d2k_dns_http_reachable("notwhatsapp.com","403"));
    CHECK(!d2k_dns_http_reachable("i.ytimg.com","404"));
    CHECK(d2k_dns_http_reachable("static.wikia.nocookie.net","404"));
    CHECK(!d2k_dns_http_reachable("static.wikia.nocookie.net","403"));
    CHECK(!d2k_dns_http_reachable("static.wikia.nocookie.net","451"));
    CHECK(!d2k_dns_http_reachable("static.wikia.nocookie.net","522"));
    CHECK(!d2k_dns_http_reachable("wikia.nocookie.net","404"));
    CHECK(!d2k_dns_http_reachable("static.wikia.nocookie.net.example.org","404"));
    CHECK(!d2k_dns_http_reachable("www.example.com","404"));
    CHECK(!d2k_dns_http_reachable("web.whatsapp.com","000"));
    CHECK(!d2k_dns_http_reachable("web.whatsapp.com","429"));
    CHECK(!d2k_dns_http_reachable("web.whatsapp.com","522"));
    uint8_t query[512],plain[512],answer[512],out[512];
    const char *name="media.example";
    const uint8_t old[]={94,242,247,32};
    const uint8_t ips[][4]={{172,240,41,32},{172,240,41,64},{172,240,41,96},{94,242,247,32},{10,0,0,1}};
    d2k_dns_refresh job={0};
    d2k_dns_cache *cache=d2k_dns_cache_new();
    CHECK(cache && d2k_dns_cache_store(cache,name,old,1,100,0));
    size_t p=d2k_dns_question(name,1,42,plain,sizeof plain);
    CHECK(!d2k_dns_refresh_start(&job,"I.Instagram.com.",old,1,42,query,sizeof query));
    CHECK(!d2k_dns_refresh_start(&job,"static.xx.fbcdn.net",old,1,42,query,sizeof query));
    CHECK(!d2k_dns_refresh_start(&job,"test.local",old,1,42,query,sizeof query));
    CHECK(!d2k_dns_refresh_start(&job,name,old,1,42,query,p+21));
    size_t n=d2k_dns_refresh_start(&job,name,old,1,42,query,sizeof query);
    CHECK(n==p+22 && query[11]==1 && !memcmp(query+n-3,"\x08\x08\x08",3));
    memcpy(answer,query,p);
    answer[2]=0x81; answer[3]=0x80; answer[7]=5;
    size_t m=p;
    for(size_t i=0;i<5;i++) {
        uint8_t rr[]={0xc0,12,0,1,0,1,0,0,0,30,0,4};
        memcpy(answer+m,rr,12);memcpy(answer+m+12,ips[i],4);m+=16;
    }
    memcpy(answer+m,query+p,22);m+=22;
    CHECK(!d2k_dns_refresh_answer(&job,2,answer,m,10));
    for(size_t i=0;i<m;i++) CHECK(!d2k_dns_refresh_answer(&job,1,answer,i,10));
    size_t pos[]={1,12,m-1,m-5,m-10,m-16};
    for(size_t i=0;i<sizeof pos/sizeof pos[0];i++) {
        answer[pos[i]]^=1;
        CHECK(!d2k_dns_refresh_answer(&job,1,answer,m,10));
        answer[pos[i]]^=1;
    }
    CHECK(d2k_dns_refresh_answer(&job,1,answer,m,10) && job.count==3);
    CHECK(!d2k_dns_refresh_answer(&job,1,answer,m,15));
    CHECK(!d2k_dns_refresh_confirm(&job,1,name,old,10,200));
    CHECK(!d2k_dns_refresh_confirm(&job,1,"other.example",ips[0],1,100));
    CHECK(!d2k_dns_refresh_confirm(&job,2,name,ips[1],1,100));
    CHECK(!d2k_dns_refresh_commit(&job,1,cache,12));
    CHECK(d2k_dns_cache_reply(cache,plain,p,out,sizeof out,13)==p+16 &&
          !memcmp(out+p+12,old,4) && out[p+9]==87);
    CHECK(d2k_dns_refresh_confirm(&job,1,name,ips[0],90,100));
    CHECK(d2k_dns_refresh_confirm(&job,1,name,ips[1],60,39));
    CHECK(d2k_dns_refresh_confirm(&job,1,name,ips[2],70,100));
    CHECK(!d2k_dns_refresh_commit(&job,2,cache,15));
    CHECK(d2k_dns_refresh_commit(&job,1,cache,15));
    CHECK(!d2k_dns_refresh_commit(&job,1,cache,16));
    CHECK(d2k_dns_cache_reply(cache,plain,p,out,sizeof out,16)==p+32 &&
          !memcmp(out+p+12,ips[1],4) && !memcmp(out+p+28,ips[2],4) && out[p+9]==23);
    CHECK(!d2k_dns_cache_reply(cache,plain,p,out,sizeof out,39));
    CHECK(d2k_dns_refresh_start(&job,name,old,3,42,query,sizeof query));
    CHECK(d2k_dns_refresh_answer(&job,3,answer,m,10));
    CHECK(d2k_dns_refresh_confirm(&job,3,name,ips[0],90,100));
    CHECK(!d2k_dns_refresh_commit(&job,3,cache,40));
    d2k_meta_ranges ranges={0};
    CHECK(!d2k_dns_meta_ranges_load(&ranges,"/dev/null"));
    CHECK(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    CHECK(!d2k_dns_meta_start(&job,"instagram.com.example",old,4,42,query,sizeof query));
    CHECK(!d2k_dns_meta_start(&job,"x-netseer-ipaddr-assoc.xx.fbcdn.net",old,4,42,query,sizeof query));
    n=d2k_dns_meta_start(&job,"i.Instagram.com.",old,4,42,query,sizeof query);
    CHECK(n>22 && query[11]==1 && !memcmp(query+n-3,"\x08\x08\x08",3));
    n-=22;
    memcpy(answer,query,n);answer[2]=0x81;answer[3]=0x80;answer[7]=2;
    const uint8_t arr[]={0xc0,12,0,1,0,1,0,0,0,45,0,4,57,144,34,192,
                         0xc0,12,0,1,0,1,0,0,0,45,0,4,172,240,41,64};
    memcpy(answer+n,arr,sizeof arr);
    CHECK(!d2k_dns_refresh_answer(&job,4,answer,n+sizeof arr,10));
    CHECK(!d2k_dns_meta_answer(&job,4,answer,n+sizeof arr,10,NULL));
    CHECK(!d2k_dns_meta_answer(&job,4,answer,n+sizeof arr,10,&ranges));
    memcpy(answer+n+sizeof arr,query+n,22);
    answer[n+sizeof arr+21]^=1;
    CHECK(!d2k_dns_meta_answer(&job,4,answer,n+sizeof arr+22,10,&ranges));
    answer[n+sizeof arr+21]^=1;
    CHECK(d2k_dns_meta_answer(&job,4,answer,n+sizeof arr+22,10,&ranges));
    query[11]=0;
    CHECK(job.count==1 && !memcmp(job.choices[0].ip,arr+12,4) && job.choices[0].until==55);
    CHECK(!d2k_dns_refresh_confirm(&job,4,"i.instagram.com",arr+28,1,100));
    CHECK(d2k_dns_refresh_confirm(&job,4,"i.instagram.com",arr+12,1,100));
    CHECK(d2k_dns_refresh_commit(&job,4,cache,20));
    CHECK(d2k_dns_cache_reply(cache,query,n,out,sizeof out,30)==n+16 && out[n+9]==25);
    d2k_dns_pending *owner=d2k_dns_pending_new();
    CHECK(owner);
    d2k_dns_pending_failed(owner,name,"94.242.247.32",80);
    d2k_dns_pending_failed(owner,name,"192.168.1.1",443);
    CHECK(!d2k_dns_pending_take(owner,42,&job,query,sizeof query));
    d2k_dns_pending_failed(owner,"i.instagram.com","94.242.247.32",443);
    d2k_dns_pending_failed(owner,"I.Instagram.Com.","94.242.247.32",443);
    CHECK(d2k_dns_pending_take(owner,42,&job,query,sizeof query)==n+22 && job.meta);
    CHECK(d2k_dns_meta_answer(&job,job.generation,answer,n+sizeof arr+22,10,&ranges));
    query[11]=0;
    CHECK(d2k_dns_refresh_confirm(&job,job.generation,job.name,arr+12,3,100));
    d2k_dns_refresh late=job;
    CHECK(d2k_dns_pending_finish(owner,&job,15));
    CHECK(!d2k_dns_pending_take(owner,42,&job,query,sizeof query));
    CHECK(d2k_dns_pending_reply(owner,query,n,out,sizeof out,16)==n+16);
    CHECK(!d2k_dns_pending_take(owner,42,&job,plain,sizeof plain));
    CHECK(d2k_dns_pending_reply(owner,query,n,out,sizeof out,53)==n+16);
    CHECK(d2k_dns_pending_take(owner,42,&job,plain,sizeof plain) && job.meta);
    CHECK(!memcmp(job.failed,old,4));
    CHECK(!d2k_dns_pending_finish(owner,&job,54));
    CHECK(!d2k_dns_pending_reply(owner,query,n,out,sizeof out,55));
    CHECK(!d2k_dns_pending_take(owner,42,&job,plain,sizeof plain));
    d2k_dns_pending_failed(owner,name,"94.242.247.32",443);
    CHECK(d2k_dns_pending_take(owner,42,&job,plain,sizeof plain)==p+22 && !job.meta);
    CHECK(!d2k_dns_pending_finish(owner,&late,17));
    d2k_dns_pending_reset(owner);
    CHECK(!d2k_dns_pending_reply(owner,query,n,out,sizeof out,17));
    CHECK(!d2k_dns_pending_finish(owner,&job,18));
    d2k_dns_pending_free(owner);
    d2k_dns_cache_free(cache);
    printf("dns_refresh OK, job %zu bytes\n",sizeof job);
    return 0;
}
