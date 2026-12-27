/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include "d2k_dns_refresh.h"
#include "d2k_dns_message.h"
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

/* Local ECS is independent of the legacy VPS resolver's name list.
 * Classify once so a protected zone cannot fall between the two paths. */
static int meta_zone(const char *host) {
    static const char *const zones[]={"instagram.com","cdninstagram.com","fbcdn.net",
        "facebook.com","whatsapp.com","whatsapp.net"};
    for(size_t i=0;i<sizeof zones/sizeof *zones;i++)
        if(in_zone(host,zones[i]))return (int)i+1;
    return 0;
}

int d2k_dns_http_reachable(const char *name,const char code[3]) {
    /* Authenticated HEAD / is address evidence, not application success. */
    if(code[1]<'0'||code[1]>'9'||code[2]<'0'||code[2]>'9')return 0;
    if(code[0]=='2'||code[0]=='3')return 1;
    /* Fandom serves images but has no root resource (#75). Keep the
     * exception on the requested TLS name, never its CNAME target. */
    if(!memcmp(code,"404",3) && !strcmp(name,"static.wikia.nocookie.net"))return 1;
    return code[0]=='4' && code[1]=='0' && (code[2]=='3'||code[2]=='4') && meta_zone(name);
}

size_t d2k_dns_begin(int meta,d2k_dns_refresh *j,const char *host,const uint8_t *failed,unsigned w,uint16_t port,
                             uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    size_t extra=sizeof ecs;
    if(!j || !host || !failed || !gen || !query || cap<extra ||
       !d2k_dns_public(failed,w)) return 0;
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
    if(port!=443 && !(port==5222 && (!strcmp(name,"g.whatsapp.net") ||
       !strcmp(name,"chat.cdn.whatsapp.net"))))return 0;
    if(!strchr(name,'.')) return 0;
    static const char *const local[]={"localhost","local","lan","home.arpa",
        "internal","invalid","onion","in-addr.arpa","ip6.arpa"};
    for(size_t i=0;i<sizeof local/sizeof *local;i++) if(in_zone(name,local[i]))return 0;
    if(meta!=(meta_zone(name)!=0) || (meta && strstr(name,"-netseer-ipaddr-assoc.")))return 0;
    if(meta) for(size_t i=0;i<n;i++) {
        char ch=name[i];
        if(!((ch>='a'&&ch<='z')||(ch>='0'&&ch<='9')||ch=='.'||ch=='-'))return 0;
    }
    size_t q=d2k_dns_question(name,w==16?28:1,id,query,cap-extra);
    if(!q) return 0;
    query[11]=1; memcpy(query+q,ecs,extra);
    memset(j,0,sizeof *j);
    memcpy(j->name,name,n+1);
    memcpy(j->failed,failed,w);
    j->width=w;j->port=port;
    j->id=id;
    j->meta=(uint8_t)meta;
    j->generation=gen;
    return q+extra;
}

size_t d2k_dns_refresh_start(d2k_dns_refresh *j,const char *host,const uint8_t failed[4],
                             uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    return d2k_dns_begin(0,j,host,failed,4,443,gen,id,query,cap);
}
size_t d2k_dns_meta_start(d2k_dns_refresh *j,const char *host,const uint8_t failed[4],
                          uint64_t gen,uint16_t id,uint8_t *query,size_t cap) {
    return d2k_dns_begin(1,j,host,failed,4,443,gen,id,query,cap);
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
    size_t len=d2k_dns_question(j->name,j->width==16?28:1,j->id,plain,sizeof plain);
    struct d2k_dns_address rr[D2K_DNS_CHOICES];
    size_t count=0;
    if(!len || !d2k_dns_ecs_matches(b,n,ecs+sizeof ecs-3) ||
       d2k_dns_answer_addresses_owner(plain,len,b,n,rr,D2K_DNS_CHOICES,&count,64,
                                      j->canonical)!=D2K_DNS_ADDRESS_OK)
        return 0;
    /* Only link the terminal A actually supplied for this name, inside
     * the same service zone. TLS verification always uses j->name. */
    if(!ranges || j->width!=4 || j->port!=443 || meta_zone(j->name)!=meta_zone(j->canonical) ||
       strstr(j->canonical,"-netseer-ipaddr-assoc."))j->canonical[0]=0;
    for(size_t i=0;i<count;i++) {
        if(!rr[i].ttl || rr[i].ttl>UINT64_MAX-now ||
           !d2k_dns_public(rr[i].address,j->width) || !memcmp(j->failed,rr[i].address,j->width)) continue;
        /* Keep Meta AAAA inside its global 2a03:2880::/32 allocation. */
        if(ranges && (j->width==16 ? memcmp(rr[i].address,"\x2a\x03\x28\x80",4)!=0 :
                       !allowed(ranges,rr[i].address)))continue;
        d2k_dns_choice *candidate=&j->choices[j->count++];
        memcpy(candidate->ip,rr[i].address,j->width);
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
                             const uint8_t *ip,uint32_t ms,uint64_t until) {
    if(!j || !gen || gen!=j->generation || !name || !ip || !until || strcmp(name,j->name)) return 0;
    for(size_t i=0;i<j->count;i++) {
        d2k_dns_choice *a=&j->choices[i];
        if(memcmp(ip,a->ip,j->width) || a->verified) continue;
        if(a->until>until) a->until=until;
        a->elapsed_ms=ms;
        a->verified=1;
        return 1;
    }
    return 0;
}

static int commit(d2k_dns_refresh *j,uint64_t gen,d2k_dns_cache *cache,uint64_t now,int renewal) {
    if(!j || !gen || gen!=j->generation || !cache) return 0;
    const d2k_dns_choice *first=NULL,*second=NULL;
    for(size_t i=0;i<j->count;i++) {
        const d2k_dns_choice *a=&j->choices[i];
        if(!a->verified || a->until<=now) continue;
        if(!first || a->elapsed_ms<first->elapsed_ms) { second=first; first=a; }
        else if(!second || a->elapsed_ms<second->elapsed_ms) second=a;
    }
    if(!first) return 0;
    uint8_t ips[32];
    unsigned w=j->width;
    if(w!=4 && w!=16)return 0;
    memcpy(ips,first->ip,w);
    uint64_t until=first->until;
    if(second) {
        memcpy(ips+w,second->ip,w);
        if(until>second->until) until=second->until;
    }
    /* A 5222 connect is only a short trial, never evidence for renewal. */
    d2k_dns_origin origin={.width=w,.port=j->port==5222?0:j->port,.renewal=renewal};
    memcpy(origin.ip,j->failed,w);
    if(until-now>INT32_MAX || !d2k_dns_store_answer(cache,j->name,ips,second?2:1,
                                (uint32_t)(until-now),now,&origin,j->canonical))return 0;
    j->committed_until=until;
    j->generation=0;
    return 1;
}

int d2k_dns_refresh_commit(d2k_dns_refresh *j,uint64_t gen,d2k_dns_cache *cache,uint64_t now) {
    return commit(j,gen,cache,now,0);
}

/* Keep the event loop independent of DNS and TLS latency. On saturation,
 * retain the current cache and let subsequent scheduler observations retry. */
enum { QUEUE_SIZE=8 };
typedef struct { char name[254]; uint8_t failed[16],meta,width,renewal; uint16_t port; } pending_name;
static int same(const pending_name *a,const pending_name *b) {
    return a->width==b->width && a->port==b->port && !strcmp(a->name,b->name) &&
           !memcmp(a->failed,b->failed,a->width);
}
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

static void enqueue(d2k_dns_pending *p,const char *name,const char *ip,uint16_t port,int renewal) {
    uint8_t addr[16]={0},wire[D2K_DNS_ECS_MAX];
    d2k_dns_refresh j;
    if(!p || !ip)return;
    unsigned w=inet_pton(AF_INET,ip,addr)==1?4:16;
    if(w==16 && inet_pton(AF_INET6,ip,addr)!=1)return;
    if(!d2k_dns_begin(0,&j,name,addr,w,port,1,0,wire,sizeof wire) &&
       !d2k_dns_begin(1,&j,name,addr,w,port,1,0,wire,sizeof wire))return;
    pending_name item={.width=w,.port=port,.meta=j.meta,.renewal=renewal};
    strcpy(item.name,j.name);
    memcpy(item.failed,addr,w);
    /* Coalesce work, but retain a real failure observed during a refresh. */
    if(p->active && same(&p->current,&item)){
        if(!renewal)p->current.renewal=0;
        return;
    }
    for(unsigned i=0;i<p->count;i++){
        pending_name *queued=&p->queue[(p->head+i)%QUEUE_SIZE];
        if(same(queued,&item)){
            if(!renewal)queued->renewal=0;
            return;
        }
    }
    if(p->count<QUEUE_SIZE)p->queue[(p->head+p->count++)%QUEUE_SIZE]=item;
}

void d2k_dns_pending_failed(void *ctx,const char *name,const char *ip,uint16_t port) {
    enqueue(ctx,name,ip,port,0);
}

size_t d2k_dns_pending_take(d2k_dns_pending *p,uint16_t id,d2k_dns_refresh *job,
                            uint8_t *query,size_t cap) {
    if(!p || p->active || !p->count || p->serial==UINT64_MAX) return 0;
    pending_name *q=&p->queue[p->head];
    size_t n=d2k_dns_begin(q->meta,job,q->name,q->failed,q->width,q->port,p->serial+1,id,query,cap);
    if(!n) return 0;
    p->current=*q;
    p->active=++p->serial;
    p->head=(p->head+1)%QUEUE_SIZE;
    p->count--;
    return n;
}

int d2k_dns_pending_finish(d2k_dns_pending *p,d2k_dns_refresh *j,uint64_t now) {
    if(!p || !j || !p->active || j->generation!=p->active ||
       strcmp(j->name,p->current.name) || j->width!=p->current.width || j->port!=p->current.port ||
       memcmp(j->failed,p->current.failed,j->width) ||
       j->meta!=p->current.meta) return 0;
    uint64_t generation=p->active;
    p->active=0;
    return commit(j,generation,p->cache,now,p->current.renewal);
}

uint64_t d2k_dns_pending_timer(d2k_dns_pending *p,uint64_t now) {
    if(p->active || p->count)return 0;
    char name[254],addr[INET6_ADDRSTRLEN];d2k_dns_origin failed={0};
    uint64_t next=d2k_dns_cache_timer(p->cache,now,name,&failed);
    if(failed.width && inet_ntop(failed.width==16?AF_INET6:AF_INET,failed.ip,addr,sizeof addr))
        enqueue(p,name,addr,failed.port,1);
    return next;
}
size_t d2k_dns_pending_reply(d2k_dns_pending *p,const uint8_t *q,size_t n,
                             uint8_t *out,size_t cap,uint64_t now) {
    if(!p)return 0;
    char name[254],addr[INET6_ADDRSTRLEN];d2k_dns_origin failed={0};
    size_t hit=d2k_dns_cache_lookup(p->cache,q,n,out,cap,now,name,&failed);
    if(failed.width &&
       inet_ntop(failed.width==16?AF_INET6:AF_INET,failed.ip,addr,sizeof addr))
        enqueue(p,name,addr,failed.port,1);
    return hit;
}
