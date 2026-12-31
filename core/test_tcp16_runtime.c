/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* An isolated network controller. No outside DNS, connections or files.
 * Loopback sockets supply getsockname() only. The exact execution event and
 * the transfer evidence are fed independently, including delayed events. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include <unistd.h>
#include <errno.h>
/* glibc can raise the requested POSIX level when _DEFAULT_SOURCE is set.
 * Let the included tcp16_net.c declare both macros again. */
#undef _POSIX_C_SOURCE
#undef _DEFAULT_SOURCE

/* The router's MIPS libc can return the read descriptor on success. */
static int wake_mode;
static int wake_pipe(int fd[2]) {
    if(wake_mode<0){errno=EMFILE;return -1;}
    int rc=pipe(fd);
    return rc<0 || !wake_mode ? rc : fd[0];
}
#define pipe wake_pipe
#define getaddrinfo offline_no_dns
#include "tcp16_net.c"
#undef getaddrinfo
#undef pipe
#include <assert.h>
#include <poll.h>

int offline_no_dns(const char *name,const char *service,const struct addrinfo *hints,
                   struct addrinfo **result) {
    (void)name;(void)service;(void)hints;(void)result;
    return EAI_FAIL;
}

static unsigned volume_calls,trial_calls,offer_calls;
static int pass_direct,omit_proof,partial_left;
static struct {
    d2k_tcp16_scope scope;
    uint8_t id[16];
    uint32_t lease;
} sent[96];
static unsigned sent_n,handled,generation;

size_t d2k_net_whitelist_count(void){return 2;}
const char *d2k_net_whitelist_name(size_t i) {return i?"yandex.net":"mail.ru";}
void d2k_volume_set_cancel(const int *stop){(void)stop;}
void d2k_cpuquota_gate(void){}
void d2k_verify_close(d2k_ver_result *r){(void)r;}
d2k_ver_result d2k_verify_range_control(const char *ip,const char *sni,const char *path,
    d2k_control_tls tls12,uint32_t mark,int bytes,d2k_tls_ready_fn ready,void *context) {
    (void)ip;(void)sni;(void)path;(void)tls12;(void)mark;(void)bytes;(void)ready;(void)context;
    assert(0);
    return (d2k_ver_result){.fd=-1};
}
d2k_vol_result d2k_volume_probe_tx(const char *ip,uint16_t port,const char *sni,d2k_control_tls form,
    size_t wire,uint32_t mark,d2k_tls_ready_fn ready,void *context) {
    assert(ip && *ip && port==443 && !*sni && form!=D2K_CHECK_TLS12 && !wire);
    if(form==D2K_CHECK_GREASE)offer_calls++;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    assert(fd>=0 && !bind(fd,(struct sockaddr *)&a,sizeof a));
    int ok=ready(context,fd);
    close(fd);
    if(!ok)return (d2k_vol_result){0};
    if(mark==2)trial_calls++;
    else { assert(mark==1);volume_calls++; }
    if(mark==2 && partial_left) {
        partial_left--;
        return (d2k_vol_result){.verdict=D2K_VOL_SHORT,.tx_request_bytes=8288,.tx_tls=0x304,.tx_reply_missing=1};
    }
    int good=mark==2 || pass_direct;
    return (d2k_vol_result){.verdict=good?D2K_VOL_PASSED:D2K_VOL_CUT,
        .tx_tls=0x304,.tx_request_bytes=good?37100:16500};
}
int d2k_link_tcp16(int fd,const d2k_tcp16_scope *s,uint32_t ms,const uint8_t id[16],
                     const uint8_t *tlv,size_t len,char *err,size_t cap) {
    (void)err;(void)cap;
    assert(fd==777 && s->asn==213230 && s->family==4 && (s->shape==1 || s->shape==D2K_PLAN_SHAPE_ECH_TCP));
    assert(ms?(len>0 && tlv):!len);
    assert(sent_n<sizeof sent/sizeof sent[0]);
    sent[sent_n].scope=*s;
    memcpy(sent[sent_n].id,id,16);
    sent[sent_n++].lease=ms;
    return 0;
}

static void ack_all(n16_service *n) {
    while(handled<sent_n) {
        unsigned i=handled++;
        d2k_tcp16_scope *s=&sent[i].scope;
        d2k_ev e={.kind=D2K_EV_ACK,.code=D2K_CMD_TCP16,.num=0x100};
        memcpy(e.trial_id,sent[i].id,16);
        if(sent[i].lease)e.execution_binding=(d2k_binding_context){
            .epoch={2},.generation=++generation,.kind=D2K_BIND_TCP16,
            .family=s->family,.shape=s->shape,.temporary=!!s->sport_be};
        assert(n16_event(n,&e));
        if(!sent[i].lease || !s->sport_be)continue;
        e.kind=D2K_EV_APPLIED;e.family=4;e.transport=6;
        memcpy(e.low_ip,s->src,4);memcpy(e.high_ip,s->dst,4);
        e.low_port=ntohs(s->sport_be);e.high_port=443;e.execution_id=1234;
        n16_worker *w=&n->workers[0];
        memcpy(e.plan_id,w->job.program.id,16);
        e.high_ip[3]^=1;
        assert(n16_event(n,&e) && !w->applied);e.high_ip[3]^=1;
        e.execution_binding.generation++;
        assert(n16_event(n,&e) && !w->applied);e.execution_binding.generation--;
        e.trial_id[0]^=1;
        assert(!n16_event(n,&e) && !w->applied);e.trial_id[0]^=1;
        e.plan_id[2]^=1;
        assert(n16_event(n,&e) && !w->applied);e.plan_id[2]^=1;
        if(!omit_proof)assert(n16_event(n,&e) && w->applied);
    }
}

static n16_lane *start_line(n16_service *n,t16_history *h) {
    t16_lines(h,12345,0);
    n16_reline(n,0,time(NULL));
    unsigned as=t16_net_for_asn(213230);
    for(unsigned i=1;i<=D2K_TCP16_COUNT;i++)if(i!=as)
        n->lanes[0][0][i].enabled=0;
    /* A second network whose measurements cannot finish in this test. */
    n16_lane *slow=&n->lanes[0][0][t16_net_for_asn(13335)];
    slow->enabled=slow->busy=1;
    /* A confirmed modern proof requeues an unfinished legacy control even
     * on a cold controller. It does not authorize that shape. */
    n16_lane *legacy=&n->lanes[0][1][as];
    if(n->lanes[0][0][as].proof->verdict==N16_CUT)
        assert(legacy->enabled && !legacy->binding.generation && !legacy->done);
    n16_lane *offer=&n->lanes[0][2][as];
    if(n->lanes[0][0][as].proof->verdict==N16_CUT)
        assert(offer->enabled && !offer->binding.generation && !offer->done);
    offer->enabled=offer->busy=1;
    /* Prevent a real legacy trial in this isolated fixture. */
    n->lanes[0][1][as].enabled=n->lanes[0][1][as].busy=1;
    ack_all(n);
    return &n->lanes[0][0][as];
}

static void advance(n16_service *n,n16_lane *l) {
    struct pollfd f={.fd=n16_wake_fd(n),.events=POLLIN};
    for(unsigned k=0;k<80 && !l->done;k++) {
        n16_tick(n,10000+k*500);
        ack_all(n);
        if(!l->done)(void)poll(&f,1,100);
    }
    assert(l->done);
}

/* Model the end of a measurement window without waiting ten minutes. */
static void retry_progress(n16_service *n,n16_lane *l) {
    int64_t now=n16_next_check(time(NULL));
    n16_lane saved=*l;
    n16_proof record=*l->proof;
    assert(!l->cut && !l->busy && !l->binding.generation);
    *l->proof=(n16_proof){0};
    n16_begin(l,now);
    n16_worker w={.owner=n,.job={.lane=l,.generation=n->generation[0],
                    .line=n->line[0],.scope=l->scope}};
    assert(n16_next_point(n,l,&w.job.target,now) && w.job.target.control);
    w.result.matched=1;
    w.result.reading=(n16_reading){.code=N16_CUT,.tls=0x304,.bytes=16486};
    n16_accept(n,&w,now);
    assert(l->cut);
    const char *a=n16_choose(n,l,now);
    strcpy(w.job.name,a);
    w.applied=1;
    w.result.matched=0;
    w.result.reading.bytes=12600;
    n16_accept(n,&w,now);
    n16_begin(l,now+T16_RETRY);
    w.job.name[0]=0;
    w.result.matched=1;
    w.result.reading.bytes=16486;
    n16_accept(n,&w,now+T16_RETRY);
    assert(l->cut && strcmp(n16_choose(n,l,now+T16_RETRY),a));
    free(l->cut);
    l->cut=NULL;
    /* Do not send the same traffic forever to a silent control. A
     * cooldown is not a direct pass. The next day starts a fresh round. */
    now=n16_next_check(now);
    n16_defer(n,l,now);
    assert(l->due>now && l->due<=now+T16_RETRY);
    int64_t retry=l->due;
    n16_begin(l,retry);n16_defer(n,l,retry);
    assert(l->due>retry+T16_RETRY || l->due==n16_next_check(retry));
    assert(l->proof->verdict==N16_UNKNOWN && l->proof->check_at==l->due &&
           n16_valid_proof(l->proof,n->line[0],l->scope.asn,4,1,retry));
    *l=saved;
    *l->proof=record;
}

/* Two missing forms become due together after a modern result. Do not
 * consume two simultaneous connections to the very same control. */
static void parallel_controls(void) {
    const int64_t now=time(NULL);
    t16_history *h=calloc(1,sizeof *h);
    n16_service *n=calloc(1,sizeof *n);
    assert(h && n && !pthread_cond_init(&n->cond,NULL));
    n->history=h;
    t16_lines(h,12345,0);
    n16_reline(n,0,now);
    for(unsigned k=1;k<=D2K_TCP16_COUNT;k++)n->lanes[0][0][k].enabled=0;
    unsigned slot=t16_net_for_asn(9009);
    n16_lane *a=&n->lanes[0][1][slot],*b=&n->lanes[0][2][slot];
    n16_begin(a,now);
    n16_begin(b,now);
    n16_worker *first=n->workers,*next=first+1;
    n16_dispatch(n,first,now);
    assert(first->state==ASSIGNED && first->job.lane==a && first->job.target.host[0]);
    n16_dispatch(n,next,now);
    assert(next->state==IDLE && !b->busy && b->cursor==-1 && !b->hit_history);
    assert(!b->done && b->due==now && !b->proof->measured && !n->commands);
    /* An independent network and another control on the same AS still run. */
    n16_lane *other=&n->lanes[0][0][t16_net_for_asn(213230)];
    n16_begin(other,now);
    first->state=RUNNING;
    n16_dispatch(n,next,now);
    assert(next->state==ASSIGNED && next->job.lane==other);
    n16_lane *different=&n->lanes[0][0][slot];
    n16_begin(different,now);
    /* An expired cut was still aimed at the busy control. Once its lease
       expires, the next point is independent and must run immediately. */
    n16_target independent;
    different->cursor=a->cursor;
    assert(n16_next_point(n,different,&independent,now) && independent.control);
    different->proof->control=independent.control;
    different->cut=calloc(1,sizeof *different->cut);
    assert(different->cut);
    different->cut->time=now-T16_RETRY;
    different->cut->target=first->job.target;
    n16_dispatch(n,first+2,now);
    assert(first[2].state==ASSIGNED && first[2].job.lane==different &&
           !different->cut && first[2].job.target.control==independent.control &&
           first[2].job.target.control!=first->job.target.control);
    /* Completion releases the waiting form immediately, without a retry
     * timer and without transferring a verdict across forms. */
    first->result.reading.code=N16_PASS;
    n16_accept(n,first,now);
    first->state=IDLE;
    n16_dispatch(n,first+3,now);
    assert(first[3].state==ASSIGNED && first[3].job.lane==b &&
           first[3].job.target.control==first->job.target.control);
    assert(!b->passed && !b->proof->measured && !n->commands);
    /* A late success from the old line cannot own the replacement. */
    t16_lines(h,98765,0);
    n16_reline(n,0,now);
    for(unsigned k=1;k<=D2K_TCP16_COUNT;k++)n->lanes[0][0][k].enabled=0;
    n16_begin(b,now);
    n16_dispatch(n,first,now);
    assert(first->state==ASSIGNED && first->job.lane==b);
    first[3].result.reading.code=N16_PASS;
    n16_accept(n,first+3,now);
    assert(b->busy && !b->passed && !b->done);
    pthread_cond_destroy(&n->cond);
    free(n);free(h);
}

int main(void) {
    parallel_controls();
    char dir[]="/tmp/d2k-n16-XXXXXX",cat[512],file[600];
    assert(mkdtemp(dir));snprintf(cat,sizeof cat,"%s/catalog.json",dir);
    t16_history *h=calloc(1,sizeof *h);
    assert(h && !n16_start(h,777,1,1,1500,cat,0));
    wake_mode=-1;
    assert(!n16_start(h,777,1,2,1500,cat,0));
    wake_mode=1;
    n16_service *n=n16_start(h,777,1,2,1500,cat,0);
    wake_mode=0;
    assert(n);
    n16_lane *l=start_line(n,h);
    assert(l->enabled && !l->busy && !l->done && !sent_n && !h->count);
    advance(n,l);
    assert(volume_calls==2 && trial_calls==1 && n->published==1 && l->binding.generation);
    assert(l->proof->control && l->proof->verdict==N16_CUT && !strcmp(l->proof->name,"hcaptcha.com"));
    assert(n->lanes[0][0][t16_net_for_asn(13335)].busy);
    assert(!h->count);
    n16_stop(n);
    assert(n16_cache_path(file,sizeof file,cat,0));
    struct stat st;
    assert(!stat(file,&st) && !(st.st_mode&077));
    memset(h,0,sizeof *h);
    n=n16_start(h,777,1,2,1500,cat,0);
    assert(n);l=start_line(n,h);
    assert(l->done && l->binding.generation && n->published==1 && volume_calls==2 && trial_calls==1);
    /* A confirmed recovery revokes only this measured network. */
    pass_direct=1;
    n16_begin(l,time(NULL));
    advance(n,l);
    assert(l->done && volume_calls==4 && trial_calls==1 && !l->binding.generation);
    assert(l->proof->verdict==N16_PASS && !sent[sent_n-1].lease);
    /* Missing execution proof must not install the candidate. */
    retry_progress(n,l);
    pass_direct=0;omit_proof=1;
    n16_begin(l,time(NULL));
    advance(n,l);
    assert(!l->binding.generation && n->published==1 && trial_calls==3);
    omit_proof=0;
    /* Field: repeated 16486, then two executed trials end early around
     * 8288. This is neither a direct pass nor loss of reachability. The
     * next name can work without repeating the two baseline requests. */
    unsigned trials=trial_calls,controls=volume_calls;
    partial_left=2;
    n16_begin(l,time(NULL));
    advance(n,l);
    assert(l->binding.generation && n->published==2 && trial_calls==trials+3);
    assert(!partial_left && volume_calls==controls+2);
    assert(strcmp(l->proof->name,"hcaptcha.com") && strcmp(l->proof->name,"mail.ru"));
    n16_lane *offer=&n->lanes[0][2][l->slot];
    uint64_t old=l->binding.generation;
    assert(!offer_calls && !offer->binding.generation);
    offer->busy=0;
    n16_begin(offer,time(NULL));
    advance(n,offer);
    assert(offer_calls==3 && n->published==3 && old==l->binding.generation);
    assert(offer->binding.shape==D2K_PLAN_SHAPE_ECH_TCP && offer->binding.generation!=old &&
           l->binding.shape==D2K_PLAN_SHAPE_MODERN);
    t16_lines(h,0,0);
    n16_tick(n,60000);
    assert(!offer->binding.generation && !offer->enabled);
    assert(!l->binding.generation && !sent[sent_n-1].lease && !l->enabled);
    n16_stop(n);
    n16_cache *c=calloc(1,sizeof *c);
    assert(c && n16_cache_read(c,cat)==1);
    assert(!n16_valid_proof(&c->entry[0][0][t16_net_for_asn(213230)],987,213230,4,1,time(NULL)));
    unsigned idx=t16_net_for_asn(213230);
    assert(c->offer[0][idx].verdict==N16_CUT);
    /* Upgrade the local two-form cache without lending it a third proof. */
    FILE *legacy=fopen(file,"wb");
    t16_header header={N16_V1,sizeof c->entry,1,t16_checksum(c,sizeof c->entry)};
    assert(legacy && fwrite(&header,sizeof header,1,legacy)==1 &&
           fwrite(c->entry,sizeof c->entry,1,legacy)==1 && !fclose(legacy));
    assert(n16_cache_read(c,cat)==1 && c->entry[0][0][idx].verdict==N16_CUT &&
           !c->offer[0][idx].measured);
    assert(!chmod(file,0644) && n16_cache_read(c,cat)<0);
    assert(!chmod(file,0600));
    FILE *f=fopen(file,"ab");assert(f && fputc(1,f)!=EOF && !fclose(f));
    assert(n16_cache_read(c,cat)<0);
    assert(!unlink(file));
    *strrchr(file,'/')=0;
    assert(!rmdir(file) && !rmdir(dir));
    free(h);free(c);
    puts("TCP16 workers: cold start, scoped trials, independent publish, restore and revoke OK");
    return 0;
}
