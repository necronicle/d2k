/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_DNS_SYN_H
#define D2K_DNS_SYN_H
#include "d2k_dns_capture.h"
#include <string.h>
#include <strings.h>
#include <arpa/inet.h>

/* One LAN. Only correlate an unanswered TCP opening with the same
 * client's recent A reply. Never infer an SNI or start a plan. */
struct dns_syn_entry {
    uint8_t client[4],ip[4],seq[4],port[2];
    uint8_t terminal; /* optional second string in name, exact CNAME owner */
    unsigned via6; /* 0 for native IPv4, otherwise the matching A reply generation */
    int64_t until,first,last,quiet;
    unsigned attempts,ambiguous;
    int64_t answered_until,chain_until;
    char name[256];
};
/* AAAA can arrive over IPv4 DNS and the client can use a privacy IPv6.
 * Join on the LAN source MAC of the matching DNS question, never on IP alone. */
struct dns_client {
    uint8_t addr[16],mac[6];
    int family;
    int64_t until;
};
struct dns_retry {
    uint8_t mac[6],ip[16],client[16],seq[4],sport[2];
    unsigned via6;
    unsigned width,port,attempts;
    int64_t until,first,last,quiet;
    char name[256];
};
struct dns_syn_table {
    struct dns_syn_entry row[64][4];
    struct dns_client clients[32];
    struct dns_retry recent[64];
    unsigned next_client,next,serial;
    int64_t via6_until;
    d2k_syn_timeout_fn on_timeout;
    void *timeout_ctx;
};

static inline struct dns_client *dns_client_get(struct dns_syn_table *t,int family,
        const uint8_t *addr,int64_t now) {
    for(unsigned i=0;i<32;i++){
        struct dns_client *c=&t->clients[i];
        if(c->until>now && c->family==family && !memcmp(c->addr,addr,family==6?16:4))return c;
    }
    return NULL;
}
static inline void dns_client_seen(struct dns_syn_table *t,int family,const uint8_t *addr,
                                   const uint8_t *mac,int64_t now) {
    struct dns_client *c=dns_client_get(t,family,addr,now);
    if(!c)c=&t->clients[t->next_client++%32];
    memcpy(c->addr,addr,family==6?16:4);
    memcpy(c->mac,mac,6);
    c->family=family;c->until=now+10000;
}
static inline int dns_chat_name(const char *name) {
    return !strcasecmp(name,"g.whatsapp.net") || !strcasecmp(name,"chat.cdn.whatsapp.net");
}
/* Refreshing a live answer preserves its SYNs. An evicted or withdrawn
 * address that reappears, even under the same name, starts a new series. */
static inline void dns_retry_refresh(struct dns_syn_table *t,struct dns_retry *e,
                                      int via6,int64_t until) {
    e->until=until;
    if(!via6){e->via6=0;return;}
    if(!e->via6){
        if(++t->serial==0)++t->serial;
        e->via6=t->serial;
    }
    if(t->via6_until<until)t->via6_until=until;
}
static inline void dns_retry_answer(struct dns_syn_table *t,const d2k_dns_answer *a,int64_t now) {
    unsigned w=a->type==28?16:4;
    if(!a->question[0] || (a->type!=1 && a->type!=28))return;
    int via6=w==4 && a->family==6;
    int keep=via6 || w==16 || dns_chat_name(a->question);
    if(!keep && now>=t->via6_until)return;
    struct dns_client *c=dns_client_get(t,a->family,a->client,now);
    if(!c)return;
    int64_t until=now+1000*(a->ttl<60?a->ttl:60);
    unsigned present=0;
    for(unsigned i=0;i<64;i++){
        struct dns_retry *e=&t->recent[i];
        if(e->until<=now || e->width!=w || memcmp(e->mac,c->mac,6) ||
           strcasecmp(e->name,a->question))continue;
        size_t k=0;
        while(k<a->count && memcmp(a->addresses[k],e->ip,w))k++;
        if(!keep || k==a->count || !a->ttl)e->until=0;
        else {present|=1u<<k;dns_retry_refresh(t,e,via6,until);}
    }
    if(!keep || !a->ttl)return;
    for(size_t k=0;k<a->count;k++){
        if(present&(1u<<k))continue;
        struct dns_retry *e=&t->recent[t->next++%64];
        memset(e,0,sizeof *e);e->width=w;
        dns_retry_refresh(t,e,via6,until);
        memcpy(e->mac,c->mac,6);memcpy(e->ip,a->addresses[k],w);
        strcpy(e->name,a->question);
    }
}
/* Observe only headers. A repeated data sequence on 5222 catches a stall
 * after SYN-ACK. Never classify an established socket as working by itself. */
static inline void dns_retry_packet(struct dns_syn_table *t,const uint8_t *p,size_t n,
        const uint8_t *mac,int64_t now,d2k_dns_failure_fn fail,void *ctx) {
    if(n<40)return;
    int v6=p[0]>>4==6;
    if(v6 ? n<60 || p[6]!=6 : p[0]>>4!=4 || p[9]!=6 || (p[6]&63) || p[7])return;
    unsigned h=v6?40:(p[0]&15)*4,w=v6?16:4;
    if(h<20 || n<h+20)return;
    const uint8_t *tcp=p+h,*src=p+(v6?8:12),*dst=src+w;
    unsigned total=v6?40+p[4]*256u+p[5]:p[2]*256u+p[3];
    unsigned port=tcp[2]*256u+tcp[3],head=h+4*(tcp[12]>>4);
    if(head<h+20 || head>total || head>n || (tcp[13]&5))return;
    int syn=(tcp[13]&0x12)==2;
    if(port==443){if(!v6 || !syn)return;}
    else if(port!=5222 || (!syn && (total==head || !(tcp[13]&16))))return;
    struct dns_retry *hit=NULL,*alias=NULL;
    for(unsigned i=0;i<64;i++){
        struct dns_retry *e=&t->recent[i];
        if(e->until<=now || e->width!=w || memcmp(e->ip,dst,w) || memcmp(e->mac,mac,6))continue;
        if(port==5222 && !dns_chat_name(e->name))continue;
        if(hit){
            if(port!=5222 || alias)return;
            alias=e;
        }else hit=e;
    }
    if(!hit || now<hit->quiet)return;
    if(!hit->attempts || now-hit->last>8000 || port!=hit->port ||
       memcmp(hit->sport,tcp,2) || memcmp(hit->seq,tcp+4,4) || memcmp(hit->client,src,w)){
        memcpy(hit->client,src,w);memcpy(hit->sport,tcp,2);memcpy(hit->seq,tcp+4,4);
        hit->port=port;hit->first=hit->last=now;hit->attempts=1;
    }else if(now-hit->last>=200){
        hit->last=now;
        if(++hit->attempts>=3 && now-hit->first>=1500){
            char addr[INET6_ADDRSTRLEN];
            hit->quiet=now+20000;hit->attempts=0;
            if(inet_ntop(v6?AF_INET6:AF_INET,dst,addr,sizeof addr)){
                fail(ctx,hit->name,addr,port);
                if(alias)fail(ctx,alias->name,addr,port);
            }
        }
    }
}

static inline int dns_syn_whatsapp(const char *name) {
    size_t n=strlen(name);
    return n>=12 && (n==12 || name[n-13]=='.') &&
           (!strcasecmp(name+n-12,"whatsapp.net") || !strcasecmp(name+n-12,"whatsapp.com"));
}
static inline struct dns_syn_entry *dns_syn_row(struct dns_syn_table *t,
        const uint8_t *client,const uint8_t *ip) {
    unsigned h=0;
    for(unsigned i=0;i<4;i++)h=h*31+client[i]*17+ip[i];
    return t->row[h%64];
}
static inline int dns_syn_matches(const struct dns_syn_entry *e,
        const uint8_t *client,const uint8_t *ip,int64_t now) {
    return e->until>now && !memcmp(e->client,client,4) && !memcmp(e->ip,ip,4);
}
/* Several WhatsApp services share an unreachable edge. A SYN timeout
 * concerns the address only. Keep separate, expiring DNS evidence per name,
 * never infer which service initiated the connection. */
static inline struct dns_syn_entry *dns_syn_find(struct dns_syn_table *t,
        const uint8_t *client,const uint8_t *ip,int64_t now,const char *name) {
    struct dns_syn_entry *row=dns_syn_row(t,client,ip),*empty=NULL,*match=NULL;
    for(unsigned i=0;i<4;i++) {
        struct dns_syn_entry *e=row+i;
        if(e->until<=now){if(!empty)empty=e;continue;}
        if(!dns_syn_matches(e,client,ip,now))continue;
        if(e->ambiguous)return e;
        if(!name || !strcasecmp(name,e->name)) {if(!match)match=e;continue;}
        if(!dns_syn_whatsapp(name)||!dns_syn_whatsapp(e->name)){
            for(unsigned k=0;k<4;k++)
                if(dns_syn_matches(row+k,client,ip,now))row[k].ambiguous=1;
            return e;
        }
    }
    if(match || !name || !empty)return match;
    memset(empty,0,sizeof *empty);
    memcpy(empty->client,client,4);memcpy(empty->ip,ip,4);
    return empty;
}
static inline unsigned dns_syn_names(struct dns_syn_table *t,const uint8_t *packet,
                                     int64_t now,const char *out[4]) {
    const uint8_t *client=packet+12,*ip=packet+16;
    struct dns_syn_entry *row=dns_syn_row(t,client,ip);
    unsigned n=0;
    for(unsigned i=0;i<4;i++){
        struct dns_syn_entry *e=row+i;
        if(!dns_syn_matches(e,client,ip,now))continue;
        if(e->ambiguous)return 0;
        out[n++]=e->name;
    }
    return n;
}
static inline void dns_syn_answer(struct dns_syn_table *t,const d2k_dns_answer *a,int64_t now) {
    if(a->family!=4||a->type!=1||!a->question[0])return;
    /* A resolver may refresh the terminal RRset under its own name.
       Only join a chain actually observed for this client and address.
       A second origin remains ambiguous, even with the same CNAME. Long
       pairs keep the conservative behaviour without growing the table. */
    size_t off=strlen(a->question)+1;
    int chain=a->name[0] && strcasecmp(a->name,a->question);
    int remember=chain && !dns_syn_whatsapp(a->question) && !dns_syn_whatsapp(a->name) &&
                 off+strlen(a->name)+1<=sizeof t->row[0][0].name;
    int64_t until=now+1000*(a->ttl<60?a->ttl:60);
    unsigned linked=0;
    /* An updated RRset supersedes previous addresses for this question. */
    for(unsigned i=0;i<64;i++)for(unsigned k=0;k<4;k++) {
        struct dns_syn_entry *e=&t->row[i][k];
        if(e->until<=now||e->ambiguous||memcmp(e->client,a->client,4))continue;
        int owner=!e->via6 && e->terminal && !strcasecmp(e->name+e->terminal,a->question);
        int reverse=remember && !e->via6 && !e->terminal && !strcasecmp(e->name,a->name);
        if(!owner && !reverse && strcasecmp(e->name,a->question))continue;
        size_t j=0;
        while(j<a->count&&memcmp(e->ip,a->addresses[j],4))j++;
        if(j==a->count||!a->ttl) {
            if(!reverse)e->until=0;
        } else if(owner) {
            if(chain)e->until=0;
            else {
                /* A new A for the same client and terminal replaces the
                 * old A lifetime. The original CNAME chain still bounds it. */
                e->until=until<e->chain_until?until:e->chain_until;
                linked|=1u<<j;
            }
        } else if(reverse) {
            /* This question supplies the original HTTPS name. Do not
               attribute earlier SYNs to a name learned afterwards. */
            e->attempts=0;e->answered_until=0;
            strcpy(e->name,a->question);
        }
    }
    if(!a->ttl)return;
    for(size_t i=0;i<a->count;i++) {
        if(linked&(1u<<i))continue;
        struct dns_syn_entry *e=dns_syn_find(t,a->client,a->addresses[i],now,a->question);
        if(!e)continue;
        if(e->via6){e->attempts=0;e->via6=0;}
        if(!e->name[0])strcpy(e->name,a->question);
        else if(strcasecmp(e->name,a->question))e->ambiguous=1;
        e->terminal=0;
        if(remember && !e->ambiguous) {
            e->terminal=(uint8_t)off;
            strcpy(e->name+off,a->name);
            unsigned ttl=a->cname_ttl?a->cname_ttl:a->ttl;
            e->chain_until=now+1000*(ttl<60?ttl:60);
        }
        e->until=until;
    }
}
/* #98: an A record received over IPv6 has no client IPv4 in its envelope.
 * Bind the first SYN using the MAC seen on this LAN's DNS request. Recheck
 * that evidence on retries, without extending the lifetime of a DNS answer.
 * The normal IPv4 tuple remains responsible for SYN-ACK and RST handling. */
static inline struct dns_syn_entry *dns_syn_origin(struct dns_syn_table *t,
        const uint8_t *client,const uint8_t *ip,int64_t now,const uint8_t *mac) {
    struct dns_syn_entry *e=dns_syn_find(t,client,ip,now,NULL);
    if(e && e->ambiguous)return NULL;
    const struct dns_retry *hit=NULL;
    if(mac && now<t->via6_until)for(unsigned i=0;i<64;i++) {
        const struct dns_retry *r=t->recent+i;
        if(!r->via6 || r->until<=now || memcmp(r->mac,mac,6) || memcmp(r->ip,ip,4))continue;
        if(hit)return NULL;
        hit=r;
    }
    if(e && !e->via6)return hit && strcasecmp(e->name,hit->name) ? NULL:e;
    if(!hit)return NULL;
    if(e && e->via6!=hit->via6) {
        e->until=0;
        e=NULL;
    }
    if(!e) {
        e=dns_syn_find(t,client,ip,now,hit->name);
        if(!e)return NULL;
        e->via6=hit->via6;
        strcpy(e->name,hit->name);
    }
    e->until=hit->until;
    return e;
}
static inline const char *dns_syn_packet_from(struct dns_syn_table *t,const uint8_t *p,
                                        size_t n,int reply,int64_t now,const uint8_t *mac) {
    if(n<40||p[0]>>4!=4||p[9]!=6||(p[6]&63)||p[7])return NULL;
    unsigned h=(p[0]&15)*4,total=p[2]*256u+p[3];
    if(h<20||h+20>n||total>n)return NULL;
    const uint8_t *tcp=p+h,*service=tcp+(reply?0:2),*port=tcp+(reply?2:0);
    if(service[0]!=1||service[1]!=187||tcp[12]>>4<5||
       total!=h+4u*(tcp[12]>>4))return NULL;
    if(!reply && (tcp[13]&0x3f)!=2)return NULL;
    struct dns_syn_entry *e=reply ? dns_syn_find(t,p+16,p+12,now,NULL)
                                  : dns_syn_origin(t,p+12,p+16,now,mac);
    if(!e||e->ambiguous||now<e->quiet)return NULL;
    if(reply) {
        /* A delayed reply belongs to the original opening, even when
           a new connection reused its port. ACK advances SYN by one. */
        if(!e->attempts || memcmp(e->port,port,2))return NULL;
        if((tcp[13]&0x16)==0x12||(tcp[13]&4)){
            if(tcp[13]&0x10) {
                uint32_t initial=0,ack=0;
                for(unsigned i=0;i<4;i++){
                    initial=(initial<<8)|e->seq[i];
                    ack=(ack<<8)|tcp[8+i];
                }
                if(ack!=initial+1u)return NULL;
            }
            e->attempts=0;e->answered_until=now+10000;
        }
        return NULL;
    }
    int same_open=!memcmp(e->port,port,2)&&!memcmp(e->seq,tcp+4,4);
    if(same_open && now<e->answered_until)return NULL;
    if(!e->attempts||now-e->last>8000) {
        e->answered_until=0;
        memcpy(e->port,port,2);memcpy(e->seq,tcp+4,4);
        e->first=e->last=now;e->attempts=1;
    } else if(same_open&&now-e->last>=250) {
        e->last=now;
        if(++e->attempts>=3&&now-e->first>=1500) {
            e->attempts=0;e->quiet=now+30000;
            const char *names[4];
            if(t->on_timeout && dns_syn_names(t,p,now,names)==1) {
                d2k_syn_attempt a={.sport=(uint16_t)(port[0]*256u+port[1]),
                                   .expires_ms=e->until};
                memcpy(a.client,e->client,4);
                memcpy(a.server,e->ip,4);
                for(unsigned i=0;i<4;i++)a.seq=(a.seq<<8)|e->seq[i];
                t->on_timeout(t->timeout_ctx,&a);
            }
            return e->name;
        }
    }
    return NULL;
}
#endif
