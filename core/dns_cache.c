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
    uint8_t key[MAX_WIRE], ip[32], length, count, attempts;
    d2k_dns_origin origin;
    uint16_t peer; /* 1-based, between the original and its optional count=0 key */
} entry;
struct d2k_dns_cache {
    uint64_t tick, next;
    entry slots[BUCKETS*WAYS];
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
    entry *row=c->slots+(hash%BUCKETS)*WAYS, *victim=row;
    for(int i=0;i<WAYS;i++) {
        entry *e=row+i;
        if(e->origin.width==width && e->length==n && !memcmp(e->key,key,n))
            return create || e->expires>now ? e : NULL;
        if(!create)continue;
        /* Reclaim expired slots, then optional keys, then the oldest lease. */
        if(e->expires<=now)victim=e;
        else if(victim->expires>now) {
            if(!e->count && victim->count)victim=e;
            else if((!e->count)==(!victim->count) && e->used<victim->used)victim=e;
        }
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

void d2k_dns_cache_client(d2k_dns_cache *c,const char *name,const uint8_t *ip,unsigned w,uint64_t now) {
    if(!c || !c->tick || !name || !ip || (w!=4 && w!=16))return;
    uint8_t q[MAX_Q];
    size_t len=d2k_dns_question(name,w==16?28:1,0,q,sizeof q);
    if(!len)return;
    lower(q+12,len-16);
    entry *e=slot(c,q+12,len-16,w,now,0);
    /* Only a current HTTPS answer for the original identity counts. An
     * optional CNAME key has no addresses of its own. */
    if(!e || e->origin.port!=443)return;
    for(unsigned i=0;i<e->count;i++)if(!memcmp(e->ip+i*w,ip,w)){
        schedule_refresh(c,e,now,1,0);
        return;
    }
}

int d2k_dns_store(d2k_dns_cache *c,const char *name,const uint8_t *ips,
                  size_t count,uint32_t ttl,uint64_t now,const d2k_dns_origin *origin) {
    return d2k_dns_store_answer(c,name,ips,count,ttl,now,origin,NULL);
}

static void detach(d2k_dns_cache *c,entry *e) {
    if(!e->peer)return;
    entry *other=&c->slots[e->peer-1];
    if(e->count)memset(other,0,sizeof *other);
    else other->peer=0;
    e->peer=0;
}

static void link_owner(d2k_dns_cache *c,entry *e,const char *owner,uint64_t now) {
    uint8_t q[MAX_Q];
    size_t len=d2k_dns_question(owner,1,0,q,sizeof q);
    if(!len)return;
    size_t n=len-16;
    lower(q+12,n);
    entry *key=slot(c,q+12,n,4,now,1);
    /* An optional second key cannot replace a live answer or a pending
     * renewal. If its bucket is full, keep using the native resolver. */
    if(key->expires>now || key->renew_until>now)return;
    detach(c,key);
    memset(key,0,sizeof *key);
    memcpy(key->key,q+12,n);
    key->length=(uint8_t)n;
    key->origin.width=4;
    key->expires=e->expires;
    key->used=e->used;
    key->peer=(uint16_t)(e-c->slots+1);
    e->peer=(uint16_t)(key-c->slots+1);
}

int d2k_dns_store_answer(d2k_dns_cache *c,const char *name,const uint8_t *ips,
                         size_t count,uint32_t ttl,uint64_t now,const d2k_dns_origin *origin,
                         const char *canonical) {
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
    if(origin->renewal && (!e->count || e->origin.width!=w || e->length!=n || memcmp(e->key,q+12,n) ||
       e->origin.port!=origin->port || memcmp(e->origin.ip,origin->ip,w)))return 0;
    int wait_ttl=origin->renewal && now+ttl<=e->expires;
    detach(c,e);
    memcpy(e->key,q+12,n);
    memcpy(e->ip,ips,w*count);
    e->length=(uint8_t)n;
    e->count=(uint8_t)count;
    e->origin=*origin;
    e->refresh=0;
    e->attempts=0;
    e->expires=now+ttl;
    if(!origin->renewal)e->renew_until=0;
    schedule_refresh(c,e,now,!origin->renewal,wait_ttl);
    e->used=++c->tick;
    if(canonical && *canonical && w==4 && origin->port==443)link_owner(c,e,canonical,now);
    return 1;
}

static const uint8_t opt[]={0,0,41,2,0,0,0,0,0,0,0};
unsigned d2k_dns_cache_question(const uint8_t *q,size_t len) {
    if(!q || len<17 || len>MAX_Q+sizeof opt || q[2]!=1 ||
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
    for(size_t p=0;;) {
        if(p>=n) return 0;
        unsigned l=q[12+p++];
        if(!l) { if(p!=n) return 0; break; }
        if(l>63 || l>n-p) return 0;
        p+=l;
    }
    return w;
}

int d2k_dns_question_name(const uint8_t *q,size_t n,char name[254]) {
    size_t p=12,k=0;
    while(p<n && q[p]) {
        unsigned l=q[p++];
        if(l>63 || l>n-p || k+l+(k!=0)>253) return 0;
        if(k) name[k++]='.';
        for(unsigned i=0;i<l;i++) {
            unsigned c=q[p++];
            if(!c || c=='.') return 0;
            name[k++]=(char)(c>='A' && c<='Z'?c+'a'-'A':c);
        }
    }
    name[k]=0;
    return k && p<n && n-p>=5;
}

static size_t render(const uint8_t *q,size_t end,size_t extra,unsigned w,const uint8_t *ips,
                     unsigned count,uint32_t ttl,uint8_t *out) {
    memcpy(out,q,end);
    out[2]=0x81; out[3]=0x80; out[7]=count;
    for(unsigned i=0;i<count;i++) {
        const uint8_t rr[]={0xc0,12,0,w==16?28:1,0,1,(uint8_t)(ttl>>24),(uint8_t)(ttl>>16),
                            (uint8_t)(ttl>>8),(uint8_t)ttl,0,w};
        memcpy(out+end,rr,sizeof rr);
        memcpy(out+end+sizeof rr,ips+w*i,w);
        end+=12+w;
    }
    if(extra) memcpy(out+end,opt,extra);
    return end+extra;
}

/* A local address selection has its own short client TTL. Never replay the
 * old DNS message, its authority data or an expired CNAME chain. */
size_t d2k_dns_selected_reply(const uint8_t *q,size_t len,uint8_t *out,size_t cap,
                              const uint8_t *ip,unsigned w,uint32_t ttl) {
    if(!out || !ip || !ttl || (w!=4 && w!=16) || d2k_dns_cache_question(q,len)!=w ||
       cap<len+12+w)return 0;
    size_t extra=q[11]?sizeof opt:0;
    return render(q,len-extra,extra,w,ip,1,ttl,out);
}

static int due(entry *,uint64_t,char [254],d2k_dns_origin *);
size_t d2k_dns_cache_lookup(d2k_dns_cache *c,const uint8_t *q,size_t len,
                           uint8_t *out,size_t cap,uint64_t now,char name[254],d2k_dns_origin *failed,
                           d2k_dns_origin *expired) {
    if(expired)expired->width=0;
    unsigned w=d2k_dns_cache_question(q,len);
    if(!c || !out || !w)return 0;
    size_t extra=q[11]?sizeof opt:0,end=len-extra,n=end-16;
    uint8_t key[MAX_WIRE];
    memcpy(key,q+12,n);
    lower(key,n);
    entry *e=slot(c,key,n,w,expired?0:now,0);
    if(!e)return 0;
    if(e->expires<=now){
        if(expired && e->count && e->origin.port==443)*expired=e->origin;
        return 0;
    }
    if(!e->count) {
        if(!e->peer)return 0;
        entry *source=&c->slots[e->peer-1];
        if(!source->count || source->origin.width!=w || source->peer!=e-c->slots+1)return 0;
        e=source;
    }
    if(e->expires<=now || cap<len+(12+w)*e->count) return 0;
    if(name && failed){
        schedule_refresh(c,e,now,1,0);
        (void)due(e,now,name,failed);
    }
    e->used=++c->tick;
    uint32_t ttl=(uint32_t)(e->expires-now);
    return render(q,end,extra,w,e->ip,e->count,ttl,out);
}

void d2k_dns_cache_clear(d2k_dns_cache *c) {
    if(c) memset(c,0,sizeof *c);
}

static int entry_name(const entry *e,char name[254]) {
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
    return k!=0;
}

static entry *hint_entry(d2k_dns_cache *c,const char *name) {
    if(!c || !name)return NULL;
    uint8_t q[MAX_Q];
    size_t len=d2k_dns_question(name,1,0,q,sizeof q);
    if(!len)return NULL;
    lower(q+12,len-16);
    return slot(c,q+12,len-16,4,0,0);
}

uint8_t d2k_dns_cache_source(d2k_dns_cache *c,const char *name,const uint8_t failed[4]) {
    const entry *e=hint_entry(c,name);
    return failed && e && e->count && e->origin.port==443 && !memcmp(e->origin.ip,failed,4)
        ?e->origin.source:0;
}

int d2k_dns_cache_owner_hint(d2k_dns_cache *c,const char *terminal,
                             const uint8_t failed[4],char original[254]) {
    if(!failed || !original)return 0;
    entry *key=hint_entry(c,terminal);
    if(!key || key->count || !key->peer)return 0;
    entry *e=&c->slots[key->peer-1];
    if(!e->count || e->peer!=key-c->slots+1 || e->origin.width!=4 ||
       e->origin.port!=443 || memcmp(e->origin.ip,failed,4))return 0;
    return entry_name(e,original);
}

static int due(entry *e,uint64_t now,char name[254],d2k_dns_origin *failed) {
    /* A timer may still request new evidence after expiry. The lookup
     * path independently refuses to serve an expired address. */
    if(!e->refresh || now<e->refresh || now>=e->renew_until || !entry_name(e,name))return 0;
    *failed=e->origin;
    e->refresh=(++e->attempts==1 && e->renew_until-now>RETRY_DELAY)?now+RETRY_DELAY:0;
    return 1;
}
/* The common path is one comparison. Only inspect slots on a timer tick. */
uint64_t d2k_dns_cache_timer(d2k_dns_cache *c,uint64_t now,char name[254],d2k_dns_origin *failed) {
    if(!c->next || c->next>now)return c->next;
    c->next=0;
    for(unsigned i=0;i<BUCKETS*WAYS;i++){
        entry *e=&c->slots[i];
        if(!e->refresh)continue;
        if(e->renew_until<=now){e->refresh=0;continue;}
        if(!failed->width)(void)due(e,now,name,failed);
        if(e->refresh && (!c->next || e->refresh<c->next))c->next=e->refresh;
    }
    return c->next;
}
size_t d2k_dns_cache_reply(d2k_dns_cache *c,const uint8_t *q,size_t len,
                           uint8_t *out,size_t cap,uint64_t now) {
    return d2k_dns_cache_lookup(c,q,len,out,cap,now,NULL,NULL,NULL);
}
