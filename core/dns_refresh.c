/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */
#include "d2k_dns_refresh.h"
#include "d2k_dns_message.h"
#include "../runtime/d2k_meta_names.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>

/* Public reference network used for the field comparison. Do not infer
 * a prefix from client traffic or propagate client EDNS options. */
static const uint8_t ecs[]={0,0,41,4,208,0,0,0,0,0,11,0,8,0,7,0,1,24,0,8,8,8};

static int in_zone(const char *host,const char *zone) {
    size_t n=strlen(host),z=strlen(zone);
    return n>=z && (n==z || host[n-z-1]=='.') && !strcmp(host+n-z,zone);
}

static size_t start(int meta,d2k_dns_refresh *j,const char *host,const uint8_t failed[4],
                             uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    size_t extra=sizeof ecs;
    if(!j || !host || !failed || !gen || !query || cap<extra ||
       !d2k_dns_cache_public_v4(failed)) return 0;
    size_t n=strlen(host);
    if(n && host[n-1]=='.') n--;
    if(!n || n>=sizeof j->name || host[n-1]=='.') return 0;
    char name[254];
    for(size_t i=0;i<n;i++) {
        char ch=host[i];
        name[i]=(ch>='A' && ch<='Z')?(char)(ch+'a'-'A'):ch;
        if(ch=='_' || (ch=='-' && (!i || i+1==n || host[i-1]=='.' || host[i+1]=='.'))) return 0;
    }
    name[n]=0;
    if(!strchr(name,'.')) return 0;
    /* Meta additionally requires the project range check. Do not export local names. */
    static const char *const zones[]={"instagram.com","cdninstagram.com","fbcdn.net",
        "facebook.com","whatsapp.com","whatsapp.net","localhost","local","lan","home.arpa",
        "internal","invalid","onion","in-addr.arpa","ip6.arpa"};
    if(meta) {
        if(!d2k_meta_observed_name(name)) return 0;
    } else for(size_t i=0;i<sizeof zones/sizeof zones[0];i++) if(in_zone(name,zones[i])) return 0;
    size_t q=d2k_dns_question(name,1,id,query,cap-extra);
    if(!q) return 0;
    query[11]=1; memcpy(query+q,ecs,extra);
    memset(j,0,sizeof *j);
    memcpy(j->name,name,n+1);
    memcpy(j->failed,failed,4);
    j->id=id;
    j->meta=(uint8_t)meta;
    j->generation=gen;
    return q+extra;
}

size_t d2k_dns_refresh_start(d2k_dns_refresh *j,const char *host,const uint8_t failed[4],
                             uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    return start(0,j,host,failed,gen,id,query,cap);
}
size_t d2k_dns_meta_start(d2k_dns_refresh *j,const char *host,const uint8_t failed[4],
                          uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    return start(1,j,host,failed,gen,id,query,cap);
}

int d2k_dns_meta_ranges_load(d2k_meta_ranges *ranges,const char *path) {
    if(!ranges || !path) return 0;
    FILE *f=fopen(path,"r");
    if(!f) return 0;
    d2k_meta_ranges tmp={0};
    char line[256];
    int ok=1;
    while(fgets(line,sizeof line,f)) {
        if(!strchr(line,'\n') && !feof(f)) { ok=0; break; }
        line[strcspn(line,"#\r\n")]=0;
        char *p=line+strspn(line," \t");
        if(!*p) continue;
        char *slash=strchr(p,'/');
        if(!slash || tmp.count>=sizeof tmp.nets/sizeof tmp.nets[0]) { ok=0; break; }
        *slash++=0;
        struct in_addr addr;
        if(inet_pton(AF_INET,p,&addr)!=1 || !*slash) { ok=0; break; }
        unsigned bits=0;
        while(*slash>='0' && *slash<='9' && bits<=32)
            bits=bits*10+(unsigned)(*slash++-'0');
        if(!bits || bits>32 || slash[strspn(slash," \t")]) { ok=0; break; }
        uint32_t mask=UINT32_MAX<<(32-bits);
        uint32_t net=ntohl(addr.s_addr);
        if(net & ~mask) { ok=0; break; }
        tmp.masks[tmp.count]=mask;
        tmp.nets[tmp.count++]=net;
    }
    if(ferror(f)) ok=0;
    fclose(f);
    if(!ok || !tmp.count) return 0;
    *ranges=tmp;
    return 1;
}

static int allowed(const d2k_meta_ranges *ranges,const uint8_t *ip) {
    uint32_t value;
    memcpy(&value,ip,4);
    value=ntohl(value);
    for(size_t i=0;i<ranges->count;i++)
        if((value&ranges->masks[i])==ranges->nets[i]) return 1;
    return 0;
}

static int accept_answer(d2k_dns_refresh *j,uint64_t gen,const uint8_t *b,size_t n,
                         uint64_t now,const d2k_meta_ranges *ranges) {
    if(!j || !gen || gen!=j->generation || j->count || !b || n>1232) return 0;
    if(j->meta!=(ranges!=NULL)) return 0;
    uint8_t plain[271];
    size_t len=d2k_dns_question(j->name,1,j->id,plain,sizeof plain);
    struct d2k_dns_address rr[D2K_DNS_CHOICES];
    size_t count=0;
    if(!len || !d2k_dns_ecs_matches(b,n,ecs+sizeof ecs-3) ||
       d2k_dns_answer_addresses(plain,len,b,n,rr,D2K_DNS_CHOICES,&count,64)!=D2K_DNS_ADDRESS_OK)
        return 0;
    for(size_t i=0;i<count;i++) {
        if(!rr[i].ttl || rr[i].ttl>UINT64_MAX-now ||
           !d2k_dns_cache_public_v4(rr[i].address) || !memcmp(j->failed,rr[i].address,4)) continue;
        if(ranges && !allowed(ranges,rr[i].address)) continue;
        d2k_dns_choice *candidate=&j->choices[j->count++];
        memcpy(candidate->ip,rr[i].address,4);
        candidate->until=now+rr[i].ttl;
    }
    return j->count!=0;
}

int d2k_dns_refresh_answer(d2k_dns_refresh *j,uint64_t gen,const uint8_t *b,size_t n,uint64_t now) {
    return accept_answer(j,gen,b,n,now,NULL);
}
int d2k_dns_meta_answer(d2k_dns_refresh *j,uint64_t gen,const uint8_t *b,size_t n,uint64_t now,
                        const d2k_meta_ranges *ranges) {
    if(!ranges || !ranges->count || ranges->count>sizeof ranges->nets/sizeof ranges->nets[0]) return 0;
    return accept_answer(j,gen,b,n,now,ranges);
}

int d2k_dns_refresh_confirm(d2k_dns_refresh *j,uint64_t gen,const char *name,
                             const uint8_t ip[4],uint32_t ms,uint64_t until) {
    if(!j || !gen || gen!=j->generation || !name || !ip || !until || strcmp(name,j->name)) return 0;
    for(size_t i=0;i<j->count;i++) {
        d2k_dns_choice *a=&j->choices[i];
        if(memcmp(ip,a->ip,4) || a->verified) continue;
        if(a->until>until) a->until=until;
        a->elapsed_ms=ms;
        a->verified=1;
        return 1;
    }
    return 0;
}

int d2k_dns_refresh_commit(d2k_dns_refresh *j,uint64_t gen,d2k_dns_cache *cache,uint64_t now) {
    if(!j || !gen || gen!=j->generation || !cache) return 0;
    const d2k_dns_choice *first=NULL,*second=NULL;
    for(size_t i=0;i<j->count;i++) {
        const d2k_dns_choice *a=&j->choices[i];
        if(!a->verified || a->until<=now) continue;
        if(!first || a->elapsed_ms<first->elapsed_ms) { second=first; first=a; }
        else if(!second || a->elapsed_ms<second->elapsed_ms) second=a;
    }
    if(!first) return 0;
    uint8_t ips[8];
    memcpy(ips,first->ip,4);
    uint64_t until=first->until;
    if(second) {
        memcpy(ips+4,second->ip,4);
        if(until>second->until) until=second->until;
    }
    if(until-now>INT32_MAX || !d2k_dns_cache_store(cache,j->name,ips,second?2:1,
                                                   (uint32_t)(until-now),now)) return 0;
    d2k_dns_cache_watch(cache,j->name,j->failed,now);
    j->committed_until=until;
    j->generation=0;
    return 1;
}

/* Keep the event loop independent of DNS and TLS latency. On saturation,
 * retain the current cache and let subsequent scheduler observations retry. */
enum { QUEUE_SIZE=8 };
typedef struct { char name[254]; uint8_t failed[4],meta; } pending_name;
struct d2k_dns_pending {
    d2k_dns_cache *cache;
    uint64_t serial,active;
    pending_name current,queue[QUEUE_SIZE];
    unsigned head,count;
};

d2k_dns_pending *d2k_dns_pending_new(void) {
    d2k_dns_pending *p=calloc(1,sizeof *p);
    if(p && !(p->cache=d2k_dns_cache_new())) { free(p); return NULL; }
    return p;
}

void d2k_dns_pending_free(d2k_dns_pending *p) {
    if(p) { d2k_dns_cache_free(p->cache); free(p); }
}

void d2k_dns_pending_reset(d2k_dns_pending *p) {
    if(!p) return;
    /* Preserve the serial so a late worker can never match a later lookup. */
    p->active=0;
    p->count=p->head=0;
    d2k_dns_cache_clear(p->cache);
}

void d2k_dns_pending_failed(void *ctx,const char *name,const char *ip,uint16_t port) {
    d2k_dns_pending *p=ctx;
    uint8_t addr[4],wire[D2K_DNS_ECS_MAX];
    d2k_dns_refresh j;
    if(!p || !ip || port!=443 || inet_pton(AF_INET,ip,addr)!=1) return;
    if(!start(0,&j,name,addr,1,0,wire,sizeof wire) &&
       !start(1,&j,name,addr,1,0,wire,sizeof wire)) return;
    if(p->active && !strcmp(p->current.name,j.name) && !memcmp(p->current.failed,addr,4)) return;
    for(unsigned i=0;i<p->count;i++) {
        pending_name *slot=&p->queue[(p->head+i)%QUEUE_SIZE];
        if(!strcmp(slot->name,j.name) && !memcmp(slot->failed,addr,4)) return;
    }
    if(p->count>=QUEUE_SIZE) return;
    pending_name *slot=&p->queue[(p->head+p->count)%QUEUE_SIZE];
    memcpy(slot->name,j.name,strlen(j.name)+1);
    memcpy(slot->failed,addr,4);
    slot->meta=j.meta;
    p->count++;
}

size_t d2k_dns_pending_take(d2k_dns_pending *p,uint16_t id,d2k_dns_refresh *job,
                            uint8_t *query,size_t cap) {
    if(!p || p->active || !p->count || p->serial==UINT64_MAX) return 0;
    pending_name *q=&p->queue[p->head];
    size_t n=start(q->meta,job,q->name,q->failed,p->serial+1,id,query,cap);
    if(!n) return 0;
    p->current=*q;
    p->active=++p->serial;
    p->head=(p->head+1)%QUEUE_SIZE;
    p->count--;
    return n;
}

int d2k_dns_pending_finish(d2k_dns_pending *p,d2k_dns_refresh *j,uint64_t now) {
    if(!p || !j || !p->active || j->generation!=p->active ||
       strcmp(j->name,p->current.name) || memcmp(j->failed,p->current.failed,4) ||
       j->meta!=p->current.meta) return 0;
    uint64_t generation=p->active;
    p->active=0;
    return d2k_dns_refresh_commit(j,generation,p->cache,now);
}

uint64_t d2k_dns_pending_timer(d2k_dns_pending *p,uint64_t now) {
    if(p->active || p->count)return 0;
    char name[254],addr[16];uint8_t failed[4]={0};
    uint64_t next=d2k_dns_cache_timer(p->cache,now,name,failed);
    if(failed[0] && inet_ntop(AF_INET,failed,addr,sizeof addr))
        d2k_dns_pending_failed(p,name,addr,443);
    return next;
}
size_t d2k_dns_pending_reply(d2k_dns_pending *p,const uint8_t *q,size_t n,
                             uint8_t *out,size_t cap,uint64_t now) {
    if(!p)return 0;
    char name[254],addr[16];uint8_t failed[4]={0};
    size_t hit=d2k_dns_cache_lookup(p->cache,q,n,out,cap,now,name,failed);
    if(failed[0] &&
       inet_ntop(AF_INET,failed,addr,sizeof addr))
        d2k_dns_pending_failed(p,name,addr,443);
    return hit;
}
