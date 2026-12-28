/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_H
#define D2K_TCP16_H

/* Owned exclusively by the scheduler thread. Hints order independent checks.
 * Neither a prefix nor a pass through conntrack can create a binding. */
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
#include "d2k_domain.h"
#include "d2k_hello.h"
#include "d2k_volume.h"

enum {
    T16_CAP = 256,             /* history slots, never a limit on synthesis */
    T16_RETRY = 10*60,         /* same initial delay as incomplete measurements */
    T16_REFRESH = 6*3600,
    T16_MAX_AGE = 7*86400,
    T16_RX = 1, T16_TX = 2
};
enum t16_signal { T16_SEEN, T16_STALL, T16_PASS, T16_CONTINUED, T16_PROGRESS };
typedef struct {
    uint64_t line;
    char name[256];
    uint8_t addr[16];
    uint16_t port;
    uint8_t family, shape;
} t16_key;

typedef struct {
    t16_key key;
    int64_t seen, stall, direct, checked, retry, progress;
    int64_t rx_pass, rx_cut, tx_pass, tx_cut;
    int64_t confirmed, pair_pass, pair_silent, mixed;
    char plan[40], resource[512];
    uint8_t last_rx;
    uint8_t uses, strikes, side;
} t16_row;

typedef struct t16_history {
    t16_row rows[T16_CAP];
    size_t count;
    uint64_t line[2];
    unsigned generation[2];
    int dirty;
} t16_history;

static inline void t16_lines(t16_history *h,uint64_t v4,uint64_t v6) {
    for(int i=0;i<2;i++) {
        uint64_t id=i?v6:v4;
        if(h->line[i]!=id) {
            h->line[i]=id;
            h->generation[i]++;
        }
    }
}

/* A background request may only revisit a named, public HTTPS endpoint
 * actually seen on this WAN. Never resolve a user name to pick a new IP. */
static inline int t16_public(const uint8_t *ip,uint8_t family) {
    if(family==6) {
        return (ip[0]&0xe0)==0x20 && !(ip[0]==0x20 && ip[1]==1 &&
            ((ip[2]==0x0d && ip[3]==0xb8) || ip[2]<2)) &&
            !(ip[0]==0x20 && ip[1]==2) && !(ip[0]==0x3f && (ip[1]&0xf0)==0xf0);
    }
    return family==4 && ip[0]!=0 && ip[0]!=10 && ip[0]!=127 && ip[0]<224 &&
        !(ip[0]==169 && ip[1]==254) && !(ip[0]==172 && (ip[1]&240)==16) &&
        !(ip[0]==100 && (ip[1]&192)==64) &&
        !(ip[0]==192 && (ip[1]==168 || (ip[1]==0 && (ip[2]==0 || ip[2]==2)) ||
                          (ip[1]==88 && ip[2]==99))) &&
        !(ip[0]==198 && ((ip[1]&254)==18 || (ip[1]==51 && ip[2]==100))) &&
        !(ip[0]==203 && ip[1]==0 && ip[2]==113);
}

static inline int t16_name(const char *name,char out[256]) {
    if(d2k_domain_normalize(name,out))return 0;
    const char *suffix=strrchr(out,'.');
    return suffix && strcmp(suffix,".local") && strcmp(suffix,".localhost") &&
        strcmp(suffix,".internal") && strcmp(suffix,".invalid") && strcmp(suffix,".arpa") &&
        strcmp(suffix,".onion") && strcmp(suffix,".test") && strcmp(suffix,".lan") &&
        strcmp(suffix,".home");
}

static inline int t16_key_make(const t16_history *h,t16_key *k,const char *name,
    const char *ip,uint16_t port,uint8_t transport,uint8_t family,uint8_t shape,int ech) {
    if(!h || !name || !ip || transport!=6 || port!=443 || ech ||
       (family!=4 && family!=6) || !h->line[family==6] ||
       (shape!=D2K_SHAPE_MODERN && shape!=D2K_SHAPE_LEGACY))return 0;
    memset(k,0,sizeof *k);
    k->family=family; k->shape=shape; k->port=port; k->line=h->line[family==6];
    return t16_name(name,k->name) && inet_pton(family==6?AF_INET6:AF_INET,ip,k->addr)==1 &&
           t16_public(k->addr,family);
}

static inline int t16_same_context(const t16_key *a,const t16_key *b) {
    return a->family==b->family && a->line==b->line && a->port==b->port && a->shape==b->shape;
}

static inline int t16_equal(const t16_key *a,const t16_key *b) {
    return t16_same_context(a,b) && !memcmp(a->addr,b->addr,16) && !strcmp(a->name,b->name);
}

/* Conservative neighbourhood for scheduling only. It carries no ASN claim. */
static inline int t16_near(const t16_key *a,const t16_key *b) {
    return t16_same_context(a,b) && !memcmp(a->addr,b->addr,a->family==6?6:3);
}

static inline int t16_recent(int64_t stamp,int64_t now,int64_t age) {
    return stamp>0 && now>=stamp && now-stamp<age;
}

static inline int t16_live(const t16_history *h,const t16_row *r,int64_t now) {
    return r->key.line && r->key.line==h->line[r->key.family==6] &&
        t16_recent(r->seen,now,T16_MAX_AGE) && r->checked<=now && r->confirmed<=now;
}

static inline const t16_row *t16_find(const t16_history *h,const t16_key *k) {
    for(size_t i=0;i<h->count;i++)if(t16_equal(&h->rows[i].key,k))return h->rows+i;
    return NULL;
}

static inline int t16_affected(const t16_row *r,int64_t now) {
    return t16_recent(r->stall,now,T16_MAX_AGE) || t16_recent(r->rx_cut,now,T16_MAX_AGE) ||
        t16_recent(r->tx_cut,now,T16_MAX_AGE) || t16_recent(r->confirmed,now,T16_MAX_AGE) ||
        t16_recent(r->pair_silent,now,T16_MAX_AGE);
}

static inline t16_row *t16_get(t16_history *h,const t16_key *k,int64_t now,int important) {
    if(!k->line || k->line!=h->line[k->family==6] || now<1)return NULL;
    t16_row *pick=NULL;
    int lowest=4;
    for(size_t i=0;i<h->count;i++) {
        t16_row *r=h->rows+i;
        if(t16_equal(&r->key,k)) {
            if(t16_recent(r->seen,now,T16_MAX_AGE))return r;
            pick=r;
            break;
        }
        int quality=!t16_recent(r->seen,now,T16_MAX_AGE)?0:
            !t16_affected(r,now)?1:t16_recent(r->confirmed,now,T16_MAX_AGE)?3:2;
        if(quality<lowest || (quality==lowest && pick && r->seen<pick->seen)) {
            lowest=quality;
            pick=r;
        }
    }
    if(h->count<T16_CAP && (!pick || !t16_equal(&pick->key,k)))pick=h->rows+h->count++;
    else if(!important && lowest>1 && !t16_equal(&pick->key,k))return NULL;
    memset(pick,0,sizeof *pick);
    pick->key=*k; pick->seen=now;
    return pick;
}

static inline void t16_client(t16_history *h,const t16_key *k,int64_t now,enum t16_signal signal) {
    t16_row *r=t16_get(h,k,now,signal==T16_STALL);
    if(!r)return;
    r->seen=now;
    if(signal!=T16_CONTINUED && r->uses<255)r->uses++;
    if(signal==T16_PASS || signal==T16_CONTINUED)r->direct=now;
    if(signal==T16_PROGRESS)r->progress=now;
    if(signal==T16_STALL)r->stall=now;
    h->dirty=1;
}

static inline void t16_measure_resource(t16_history *h,const t16_key *k,const d2k_vol_result *v,
                                        int64_t now,const char *path,int contract) {
    int rx_cut=v->rx_cut && !v->rx_silent_after_handshake && !v->rx_from_client &&
               !v->rx_challenge && !v->rx_unmeasured;
    int rx_ok=v->rx_direct_complete && !v->rx_challenge && !v->rx_short &&
              !v->rx_unmeasured && !v->rx_cut;
    int tx_cut=v->verdict==D2K_VOL_CUT;
    t16_row *r=t16_get(h,k,now,rx_cut || tx_cut);
    if(!r)return;
    if(rx_ok || rx_cut) {
        const char *resource=!contract && d2k_resource_path_ok(path)?path:"";
        unsigned result=rx_ok?1:2;
        if(!*resource || strcmp(r->resource,resource)) {
            memset(r->resource,0,sizeof r->resource);
            strcpy(r->resource,resource);
            r->mixed=0;
        } else if(r->last_rx && r->last_rx!=result && t16_recent(r->checked,now,T16_REFRESH))
            r->mixed=now;
        r->last_rx=(uint8_t)result;
    }
    r->checked=now;
    if(v->tcp_pair==D2K_PAIR_PASS)r->pair_pass=now;
    if(v->tcp_pair==D2K_PAIR_SILENT) {
        r->pair_silent=now;
        if(rx_ok && r->resource[0])r->mixed=now;
    }
    if(rx_cut)r->rx_cut=now;
    if(rx_ok)r->rx_pass=now;
    if(tx_cut)r->tx_cut=now;
    if(v->verdict==D2K_VOL_PASSED)r->tx_pass=now;
    if(rx_ok && !tx_cut && v->tcp_pair!=D2K_PAIR_SILENT && v->tcp_pair!=D2K_PAIR_UNKNOWN) {
        r->strikes=0;
        r->retry=now+T16_REFRESH;
    } else {
        if(r->strikes<7)r->strikes++;
        int wait=T16_RETRY << (r->strikes-1);
        r->retry=now+(wait<T16_REFRESH?wait:T16_REFRESH);
    }
    h->dirty=1;
}

static inline void t16_measure(t16_history *h,const t16_key *k,const d2k_vol_result *v,int64_t now) {
    t16_measure_resource(h,k,v,now,NULL,0);
}

static inline void t16_confirm(t16_history *h,const t16_key *k,const char *id,
                               unsigned side,int64_t now) {
    if(!id || !id[0] || strlen(id)>=sizeof h->rows[0].plan ||
       (side!=T16_RX && side!=T16_TX))return;
    t16_row *r=t16_get(h,k,now,1);
    if(!r)return;
    strcpy(r->plan,id);
    r->side=(uint8_t)side; r->confirmed=now;
    r->strikes=0; r->retry=now+T16_REFRESH;
    h->dirty=1;
}

/* Match a still-verified source binding as well as the plan ID. */
static inline int t16_rank(const t16_history *h,const t16_key *dest,const char *source,
                           const char *id,unsigned side,int64_t now) {
    int rank=0;
    for(size_t i=0;i<h->count;i++) {
        const t16_row *r=h->rows+i;
        if(!r->confirmed || (side && r->side!=side) || !t16_live(h,r,now) ||
           !t16_recent(r->confirmed,now,T16_REFRESH) || !t16_near(dest,&r->key) ||
           strcmp(source,r->key.name) || strcmp(id,r->plan))continue;
        if(t16_equal(dest,&r->key))return 2;
        rank=1;
    }
    return rank;
}

/* Progress under a client trial answers only the sampling question. It is
 * not a direct pass and is never consulted by t16_rank. */
static inline int t16_sampled(const t16_row *r,int64_t now) {
    return (r->direct>=r->stall && t16_recent(r->direct,now,T16_REFRESH)) ||
           (r->progress>=r->stall && t16_recent(r->progress,now,T16_REFRESH));
}

static inline int t16_fresh(const t16_row *r,int64_t now) {
    return t16_sampled(r,now) ||
        (r->checked>=r->stall && t16_recent(r->checked,now,T16_REFRESH)) ||
        (r->confirmed>=r->stall && t16_recent(r->confirmed,now,T16_REFRESH));
}

static inline const t16_row *t16_alternate(const t16_history *h,const t16_row *r,int64_t now) {
    const t16_row *best=NULL;
    for(size_t i=0;i<h->count;i++) {
        const t16_row *x=h->rows+i;
        if(!x->resource[0] || !t16_recent(x->mixed,now,T16_REFRESH) || x->mixed<=r->checked ||
           !t16_live(h,x,now) || !t16_same_context(&x->key,&r->key) ||
           !memcmp(x->key.addr,r->key.addr,16) || strcmp(x->key.name,r->key.name))continue;
        if(!best || x->mixed>best->mixed)best=x;
    }
    return best;
}

/* Prefer the same resource on a different observed address for conflicting
 * outcomes. Otherwise two distinct addresses are the initial sample for
 * an affected neighbourhood visited repeatedly. Never invent a destination. */
static inline const t16_row *t16_next(const t16_history *h,int64_t now) {
    const t16_row *best=NULL;
    int priority=0;
    size_t active=0;
    while(active<h->count && (!t16_live(h,h->rows+active,now) ||
          !t16_affected(h->rows+active,now)))active++;
    if(active==h->count)return NULL;
    for(size_t i=0;i<h->count;i++) {
        const t16_row *r=h->rows+i;
        if(!t16_live(h,r,now) || r->retry>now || t16_sampled(r,now))continue;
        int p=t16_affected(r,now)?(r->stall>r->checked?4:2):0;
        if(!p && !t16_fresh(r,now)) {
            unsigned uses=r->uses;
            const t16_key *first=NULL;
            int covered=0, affected=0;
            for(size_t j=0;j<h->count;j++) {
                const t16_row *x=h->rows+j;
                if(i==j || !t16_live(h,x,now) || !t16_same_context(&r->key,&x->key) ||
                   !memcmp(x->key.addr,r->key.addr,16))continue;
                if(!t16_near(&x->key,&r->key))continue;
                uses+=x->uses;
                if(t16_affected(x,now))affected=1;
                if(!t16_fresh(x,now))continue;
                if(first && memcmp(first->addr,x->key.addr,16))covered=1;
                first=&x->key;
            }
            if(t16_alternate(h,r,now))p=3;
            else if(affected && first && !covered && uses>=3)p=1;
        }
        if(p && (p>priority || (p==priority && best && r->seen>best->seen))) {
            priority=p; best=r;
        }
    }
    return best;
}

#endif
