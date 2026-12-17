/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#ifndef D2K_DNS_SYN_H
#define D2K_DNS_SYN_H
#include "d2k_dns_capture.h"
#include <string.h>
#include <strings.h>

/* One LAN. Only correlate an unanswered TCP opening with the same
 * client's recent A reply. Never infer an SNI or start a plan. */
struct dns_syn_entry {
    uint8_t client[4],ip[4],seq[4],port[2];
    int64_t until,first,last,quiet;
    unsigned attempts,ambiguous;
    char name[256];
};
struct dns_syn_table { struct dns_syn_entry row[64][4]; };

static inline struct dns_syn_entry *dns_syn_find(struct dns_syn_table *t,
        const uint8_t *client,const uint8_t *ip,int64_t now,int create) {
    unsigned h=0;
    for(unsigned i=0;i<4;i++)h=h*31+client[i]*17+ip[i];
    struct dns_syn_entry *empty=NULL;
    for(unsigned i=0;i<4;i++) {
        struct dns_syn_entry *e=&t->row[h%64][i];
        if(e->until<=now)empty=e;
        else if(!memcmp(e->client,client,4)&&!memcmp(e->ip,ip,4))return e;
    }
    if(!create||!empty)return NULL;
    memset(empty,0,sizeof *empty);
    memcpy(empty->client,client,4);memcpy(empty->ip,ip,4);
    return empty;
}
static inline void dns_syn_answer(struct dns_syn_table *t,const d2k_dns_answer *a,int64_t now) {
    if(a->family!=4||a->type!=1||!a->question[0])return;
    /* An updated RRset supersedes previous addresses for this question. */
    for(unsigned i=0;i<64;i++)for(unsigned k=0;k<4;k++) {
        struct dns_syn_entry *e=&t->row[i][k];
        if(e->until<=now||e->ambiguous||memcmp(e->client,a->client,4)||
           strcasecmp(e->name,a->question))continue;
        size_t j=0;
        while(j<a->count&&memcmp(e->ip,a->addresses[j],4))j++;
        if(j==a->count||!a->ttl)e->until=0;
    }
    if(!a->ttl)return;
    for(size_t i=0;i<a->count;i++) {
        struct dns_syn_entry *e=dns_syn_find(t,a->client,a->addresses[i],now,1);
        if(!e)continue;
        if(!e->name[0])strcpy(e->name,a->question);
        else if(strcasecmp(e->name,a->question))e->ambiguous=1;
        e->until=now+1000*(a->ttl<60?a->ttl:60);
    }
}
static inline const char *dns_syn_packet(struct dns_syn_table *t,const uint8_t *p,
                                        size_t n,int reply,int64_t now) {
    if(n<40||p[0]>>4!=4||p[9]!=6||(p[6]&63)||p[7])return NULL;
    unsigned h=(p[0]&15)*4,total=p[2]*256u+p[3];
    if(h<20||h+20>n||total>n)return NULL;
    const uint8_t *tcp=p+h,*service=tcp+(reply?0:2),*port=tcp+(reply?2:0);
    if(service[0]!=1||service[1]!=187||tcp[12]>>4<5||
       total!=h+4u*(tcp[12]>>4))return NULL;
    struct dns_syn_entry *e=dns_syn_find(t,p+(reply?16:12),p+(reply?12:16),now,0);
    if(!e||e->ambiguous||now<e->quiet)return NULL;
    if(reply) {
        if((tcp[13]&0x16)==0x12||(tcp[13]&4)){
            e->attempts=0;e->quiet=now+10000;
        }
        return NULL;
    }
    if((tcp[13]&0x3f)!=2)return NULL;
    if(!e->attempts||now-e->last>8000) {
        memcpy(e->port,port,2);memcpy(e->seq,tcp+4,4);
        e->first=e->last=now;e->attempts=1;
    } else if(!memcmp(e->port,port,2)&&!memcmp(e->seq,tcp+4,4)&&now-e->last>=250) {
        e->last=now;
        if(++e->attempts>=3&&now-e->first>=1500) {
            e->attempts=0;e->quiet=now+30000;
            return e->name;
        }
    }
    return NULL;
}
#endif
