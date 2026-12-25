/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#include "d2k_dns_cache.h"
#include "d2k_dns_message.h"
#include <stdlib.h>
#include <string.h>

/* Each lookup inspects at most four entries. Keep wire labels to avoid
 * confusing a dot inside a DNS label with a label boundary. */
enum { BUCKETS=64, WAYS=4, MAX_WIRE=255, MAX_Q=12+MAX_WIRE+4 };
typedef struct {
    uint64_t expires, used, refresh, renew_until;
    uint8_t key[MAX_WIRE], ip[32], width, length, count, attempts;
    d2k_dns_origin origin;
} entry;
struct d2k_dns_cache {
    uint64_t tick, next;
    entry slots[BUCKETS][WAYS];
};

d2k_dns_cache *d2k_dns_cache_new(void) { return calloc(1,sizeof(d2k_dns_cache)); }
void d2k_dns_cache_free(d2k_dns_cache *c) { free(c); }
size_t d2k_dns_cache_bytes(void) { return sizeof(d2k_dns_cache); }

int d2k_dns_cache_public_v4(const uint8_t ip[4]) {
    unsigned a=ip[0], b=ip[1], d=ip[2];
    return a && a!=10 && a!=127 && a<224 &&
        !(a==100 && b>=64 && b<=127) && !(a==169 && b==254) &&
        !(a==172 && b>=16 && b<=31) &&
        !(a==192 && (b==168 || (!b && (d==0 || d==2)) || (b==88 && d==99))) &&
        !(a==198 && (b==18 || b==19 || (b==51 && d==100))) &&
        !(a==203 && !b && d==113);
}

int d2k_dns_public(const uint8_t *ip,unsigned width) {
    if(width==4)return d2k_dns_cache_public_v4(ip);
    if(width!=16 || (ip[0]&0xe0)!=0x20)return 0;
    unsigned prefix=(ip[0]<<8)|ip[1], next=(ip[2]<<8)|ip[3];
    return prefix!=0x2002 && !(prefix==0x2001 && (next<0x200 || next==0xdb8)) &&
           !(prefix==0x3fff && next<0x1000);
}

static entry *slot(d2k_dns_cache *c,const uint8_t *key,size_t n,unsigned width,uint64_t now,int create) {
    uint32_t hash=2166136261u^width;
    for(size_t i=0;i<n;i++) hash=(hash^key[i])*16777619u;
    entry *row=c->slots[hash%BUCKETS], *victim=row;
    for(int i=0;i<WAYS;i++) {
        entry *e=row+i;
        if(e->width==width && e->length==n && !memcmp(e->key,key,n))
            return create || e->expires>now ? e : NULL;
        if(e->expires<=now || (victim->expires>now && e->used<victim->used)) victim=e;
    }
    return create ? victim : NULL;
}

static void lower(uint8_t *key,size_t n) {
    /* Wire label lengths are <=63, below ASCII 'A'. */
    for(size_t i=0;i<n;i++) if(key[i]>='A' && key[i]<='Z') key[i]+='a'-'A';
}

int d2k_dns_cache_store(d2k_dns_cache *c,const char *name,const uint8_t *ipv4,
                        size_t count,uint32_t ttl,uint64_t now) {
    const d2k_dns_origin plain={.width=4};
    return d2k_dns_store(c,name,ipv4,count,ttl,now,&plain);
}

/* A client in the field still held the old address for 68 s. Allow three
 * 30 s HTTPS verification periods after real demand. This deadline only
 * schedules checks. DNS/CNAME TTL and HTTPS evidence still bound every reply. */
enum { CLIENT_WAIT=90, REFRESH_LEAD=15, RETRY_DELAY=3 };
static void schedule_refresh(d2k_dns_cache *c,entry *e,uint64_t now,int demand,int wait_ttl) {
    if(e->origin.port!=443)return;
    if(demand)e->renew_until=UINT64_MAX-now<CLIENT_WAIT?UINT64_MAX:now+CLIENT_WAIT;
    if(e->refresh || e->attempts || e->expires>=e->renew_until)return;
    /* The resolver can return the same expiration on each lookup. Ask it
     * again at rollover instead of repeatedly halving the remaining TTL. */
    uint64_t delay=e->expires-now;
    if(!wait_ttl)delay-=delay>2*REFRESH_LEAD?REFRESH_LEAD:delay/2;
    if(delay<RETRY_DELAY)delay=RETRY_DELAY;
    if(delay>=e->renew_until-now)return;
    e->refresh=now+delay;
    if(!c->next || e->refresh<c->next)c->next=e->refresh;
}

int d2k_dns_store(d2k_dns_cache *c,const char *name,const uint8_t *ips,
                  size_t count,uint32_t ttl,uint64_t now,const d2k_dns_origin *origin) {
    unsigned w=origin->width;
    if(!c || !name || !ips || !count || count>2 || !ttl || ttl>INT32_MAX ||
       now>UINT64_MAX-ttl) return 0;
    for(size_t i=0;i<count;i++) if(!d2k_dns_public(ips+w*i,w)) return 0;
    if(count==2 && !memcmp(ips,ips+w,w)) count=1;
    uint8_t q[MAX_Q];
    size_t len=d2k_dns_question(name,w==16?28:1,0,q,sizeof q);
    if(!len) return 0;
    size_t n=len-16;
    lower(q+12,n);
    entry *e=slot(c,q+12,n,w,now,1);
    /* A late refresh must not revive an evicted or superseded origin.
     * A lookup while the worker was busy may have moved renew_until. */
    if(origin->renewal && (e->width!=w || e->length!=n || memcmp(e->key,q+12,n) ||
       e->origin.port!=origin->port || memcmp(e->origin.ip,origin->ip,w)))return 0;
    int wait_ttl=origin->renewal && now+ttl<=e->expires;
    memcpy(e->key,q+12,n);
    memcpy(e->ip,ips,w*count);
    e->length=(uint8_t)n;
    e->count=(uint8_t)count;
    e->width=w;
    e->origin=*origin;
    e->refresh=0;
    e->attempts=0;
    e->expires=now+ttl;
    if(!origin->renewal)e->renew_until=0;
    schedule_refresh(c,e,now,!origin->renewal,wait_ttl);
    e->used=++c->tick;
    return 1;
}

static int due(entry *,uint64_t,char [254],d2k_dns_origin *);
size_t d2k_dns_cache_lookup(d2k_dns_cache *c,const uint8_t *q,size_t len,
                           uint8_t *out,size_t cap,uint64_t now,char name[254],d2k_dns_origin *failed) {
    static const uint8_t opt[]={0,0,41,2,0,0,0,0,0,0,0};
    if(!c || !q || !out || len<17 || len>MAX_Q+sizeof opt || q[2]!=1 ||
       (q[3]&~0x20) || q[4] || q[5]!=1 || q[6] || q[7] || q[8] || q[9] ||
       q[10] || q[11]>1) return 0;
    size_t extra=q[11]?sizeof opt:0;
    if(len<17+extra || len-extra>MAX_Q) return 0;
    size_t end=len-extra;
    /* Pass signed, versioned and option-bearing EDNS queries through. */
    if(extra && (memcmp(q+end,opt,3) || memcmp(q+end+5,opt+5,6))) return 0;
    unsigned w=q[end-3]==28?16:4;
    if(q[end-4] || (q[end-3]!=1 && w!=16) || q[end-2] || q[end-1]!=1)return 0;
    size_t n=end-16;
    uint8_t key[MAX_WIRE];
    for(size_t p=0;;) {
        if(p>=n) return 0;
        unsigned l=q[12+p++];
        if(!l) { if(p!=n) return 0; break; }
        if(l>63 || l>n-p) return 0;
        p+=l;
    }
    memcpy(key,q+12,n);
    lower(key,n);
    entry *e=slot(c,key,n,w,now,0);
    if(!e)return 0;
    if(e->expires<=now || cap<len+(12+w)*e->count) return 0;
    if(name && failed){
        schedule_refresh(c,e,now,1,0);
        (void)due(e,now,name,failed);
    }
    e->used=++c->tick;
    uint32_t ttl=(uint32_t)(e->expires-now);
    memcpy(out,q,end);
    out[2]=0x81; out[3]=0x80; out[7]=e->count;
    for(unsigned i=0;i<e->count;i++) {
        const uint8_t rr[]={0xc0,12,0,w==16?28:1,0,1,(uint8_t)(ttl>>24),(uint8_t)(ttl>>16),
                            (uint8_t)(ttl>>8),(uint8_t)ttl,0,w};
        memcpy(out+end,rr,sizeof rr);
        memcpy(out+end+sizeof rr,e->ip+w*i,w);
        end+=12+w;
    }
    if(extra) memcpy(out+end,opt,extra);
    return end+extra;
}

void d2k_dns_cache_clear(d2k_dns_cache *c) {
    if(c) memset(c,0,sizeof *c);
}

static int due(entry *e,uint64_t now,char name[254],d2k_dns_origin *failed) {
    /* A timer may still request new evidence after expiry. The lookup
     * path independently refuses to serve an expired address. */
    if(!e->refresh || now<e->refresh || now>=e->renew_until)return 0;
    const uint8_t *key=e->key;
    size_t n=e->length;
    size_t k=0;
    for(size_t i=0;i<n && key[i];){
        size_t l=key[i++];
        if(l>63 || l>n-i || k+l+(k!=0)>253)return 0;
        if(k)name[k++]='.';
        memcpy(name+k,key+i,l);k+=l;i+=l;
    }
    name[k]=0;
    *failed=e->origin;
    e->refresh=(++e->attempts==1 && e->renew_until-now>RETRY_DELAY)?now+RETRY_DELAY:0;
    return 1;
}
/* The common path is one comparison. Only inspect slots on a timer tick. */
uint64_t d2k_dns_cache_timer(d2k_dns_cache *c,uint64_t now,char name[254],d2k_dns_origin *failed) {
    if(!c->next || c->next>now)return c->next;
    c->next=0;
    for(unsigned i=0;i<BUCKETS;i++)for(unsigned k=0;k<WAYS;k++){
        entry *e=&c->slots[i][k];
        if(!e->refresh)continue;
        if(e->renew_until<=now){e->refresh=0;continue;}
        if(!failed->width)(void)due(e,now,name,failed);
        if(e->refresh && (!c->next || e->refresh<c->next))c->next=e->refresh;
    }
    return c->next;
}
size_t d2k_dns_cache_reply(d2k_dns_cache *c,const uint8_t *q,size_t len,
                           uint8_t *out,size_t cap,uint64_t now) {
    return d2k_dns_cache_lookup(c,q,len,out,cap,now,NULL,NULL);
}
