/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */
#include "d2k_dns_refresh.h"
#include "d2k_dns_message.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x); exit(1); } } while(0)

int main(void) {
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
