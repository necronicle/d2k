/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Private to plans.c. Slots are independent of the exact-plan LRU. No
 * allocation, cache updates or I/O in the ClientHello lookup. */
#define NET_TRIAL_COUNT(a) (sizeof (a)->trials/sizeof (a)->trials[0])

static int net_shape(uint8_t shape) {
    if(shape==D2K_PLAN_SHAPE_MODERN)return 0;
    if(shape==D2K_PLAN_SHAPE_LEGACY)return 1;
    if(shape==D2K_PLAN_SHAPE_ECH_TCP)return 2;
    return -1;
}

static void net_clear(d2k_plantab *t) {
    if(!t->nets)return;
    for(unsigned f=0;f<2;f++)for(unsigned s=0;s<3;s++)
        for(unsigned i=1;i<=D2K_TCP16_COUNT;i++)
            d2k_plan_free(t->nets->by_net[f][s][i].plan);
    for(size_t i=0;i<NET_TRIAL_COUNT(t->nets);i++)
        d2k_plan_free(t->nets->trials[i].lease.plan);
    free(t->nets);
    t->nets=NULL;
    t->revision++;
}

static int net_match(const d2k_tcp16_scope *s,uint8_t family,uint16_t sport,
                     const uint8_t *src,const uint8_t *dst) {
    size_t n=family==4?4u:16u;
    return s->family==family && s->sport_be==sport && src && dst &&
        !memcmp(s->src,src,n) && !memcmp(s->dst,dst,n);
}

int d2k_tcp16_install(d2k_plantab *t,const d2k_tcp16_scope *s,uint64_t now,
                      uint32_t ms,const uint8_t id[16],d2k_plan *p) {
    const uint8_t zero[16]={0};
    int err=-2;
    if(!t || !s || !id || !memcmp(id,zero,16) || (s->family!=4 && s->family!=6) ||
       (s->family==4 && (memcmp(s->src+4,zero,12) || memcmp(s->dst+4,zero,12))) ||
       (!!p!=!!ms) || ms>(s->sport_be?120000u:86400000u) ||
       now>UINT64_MAX-(uint64_t)ms*1000000u ||
       (p && (p->transport!=6 || p->proto!=1 || p->preflight ||
        p->input_len || p->input_tls || p->has_stream_offset || p->after_length)))goto bad;
    unsigned idx=t16_net_for_asn(s->asn);
    int shape=net_shape(s->shape);
    if(!idx || shape<0)goto bad;
    if(s->sport_be) {
        if(!memcmp(s->src,zero,16) || t16_net_for_ip(s->dst,s->family)!=idx)goto bad;
    } else if(memcmp(s->src,zero,16) || memcmp(s->dst,zero,16))goto bad;
    if(!t->nets) {
        if(!ms)return 0;
        t->nets=calloc(1,sizeof *t->nets);
        if(!t->nets){err=-1;goto bad;}
    }
    net_lease *e=NULL;
    if(s->sport_be) {
        net_trial *slot=NULL;
        for(size_t i=0;i<NET_TRIAL_COUNT(t->nets);i++) {
            net_trial *a=&t->nets->trials[i];
            if(a->lease.plan && net_match(&a->scope,s->family,s->sport_be,s->src,s->dst) &&
               a->scope.shape==s->shape) {
                slot=a;
                break;
            }
            if(!slot && (!a->lease.plan || a->lease.until<=now))slot=a;
        }
        if(!slot) {
            if(!ms)return 0;
            err=-1;
            goto bad;
        }
        if(!ms && (!net_match(&slot->scope,s->family,s->sport_be,s->src,s->dst) ||
                   slot->scope.shape!=s->shape))return 0;
        if(ms)slot->scope=*s;
        e=&slot->lease;
    } else e=&t->nets->by_net[s->family==6][shape][idx];
    if(!ms && (!e->plan || memcmp(e->id,id,16)))return 0;
    d2k_plan_free(e->plan);
    memset(e,0,sizeof *e);
    if(ms) {
        e->plan=p;
        e->until=now+(uint64_t)ms*1000000u;
        memcpy(e->id,id,16);
        bind_context(t,p,D2K_BIND_TCP16,s->family,s->shape,!!s->sport_be);
        if(s->sport_be)memcpy(p->binding_trial_id,id,16);
    }
    t->revision++;
    return 0;
bad:
    d2k_plan_free(p);
    return err;
}

static const d2k_plan *net_by_binding(const d2k_plantab *t,const d2k_binding_context *b,
                                      uint64_t now) {
    int shape=net_shape(b->shape);
    if(!t->nets || shape<0 || (b->family!=4 && b->family!=6))return NULL;
    size_t n=b->temporary?NET_TRIAL_COUNT(t->nets):D2K_TCP16_COUNT;
    for(size_t i=0;i<n;i++) {
        const net_lease *e=b->temporary?&t->nets->trials[i].lease:
            &t->nets->by_net[b->family==6][shape][i+1];
        d2k_binding_context current;
        if(e->until>now && d2k_plantab_binding(t,e->plan,&current) &&
           d2k_binding_equal(b,&current))return e->plan;
    }
    return NULL;
}

static const d2k_plan *net_lookup(const d2k_plantab *t,const uint8_t *name,size_t len,
        const uint8_t *src,const uint8_t *dst,uint8_t family,uint8_t shape,
        uint16_t sport,uint16_t port,uint64_t now,int collect) {
    if(!t || !t->nets || !dst || (family!=4 && family!=6) || port!=htons(443))return NULL;
    int form=net_shape(shape);
    if(!collect && form<0)return NULL;
    if(sport) {
        for(size_t i=0;i<NET_TRIAL_COUNT(t->nets);i++) {
            const net_trial *a=&t->nets->trials[i];
            if(a->lease.until>now && (collect || shape==a->scope.shape) &&
               net_match(&a->scope,family,sport,src,dst))return a->lease.plan;
        }
        return NULL;
    }
    unsigned idx=t16_net_for_ip(dst,family);
    if(!idx)return NULL;
    if(!collect && area_bypassed(t,name,len,shape,family))return NULL;
    for(int k=collect?0:form;k<(collect?3:form+1);k++) {
        const net_lease *e=&t->nets->by_net[family==6][k][idx];
        if(e->until>now)return e->plan;
    }
    return NULL;
}

const d2k_plan *d2k_tcp16_find(const d2k_plantab *t,const uint8_t *name,size_t len,
    const uint8_t *src,const uint8_t *dst,uint8_t family,uint8_t shape,
    uint16_t sport,uint16_t port,uint64_t now) {
    return net_lookup(t,name,len,src,dst,family,shape,sport,port,now,0);
}

int d2k_tcp16_collect(const d2k_plantab *t,const uint8_t *src,const uint8_t *dst,
                      uint8_t family,uint16_t sport,uint16_t port,uint64_t now) {
    return net_lookup(t,NULL,0,src,dst,family,0,sport,port,now,1)!=NULL;
}

#undef NET_TRIAL_COUNT
