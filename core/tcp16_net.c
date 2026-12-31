/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* One controller thread owns all network decisions, serialization and
 * commands. Workers do only bounded public transfer controls, never client
 * TLS replay. Only a committed execution on that same socket can promote a
 * control. A public control is not an assertion about any client's file. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#include "tcp16_net.h"
#include "tcp16_program.h"
#include "tcp16_policy.h"
#include "tcp16_cache.h"
#include "d2k_cpuquota.h"
#include <netdb.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>

enum { N16_THREADS=4, N16_TRIAL_MS=60000 };
enum { IDLE, ASSIGNED, RUNNING, ARM, PENDING, READY, REJECTED, FINISHED };
/* Preserve a measured failure while trying names, without redoing baseline
 * in each round. Never persist private control endpoints. */
typedef struct {
    char ip[INET6_ADDRSTRLEN],host[256],path[512];
    unsigned control;
} n16_target;

typedef struct {
    n16_target target;
    n16_reading first;
    int64_t time;
    unsigned failed,unknown;
    uint8_t attempted[512/8];
} n16_cut;

typedef struct {
    d2k_tcp16_scope scope;
    int enabled,busy,done,priority,cursor,passed,hit_history;
    int64_t due,ack_due,installed_until,backoff_until;
    unsigned delay;
    uint8_t id[16];
    d2k_binding_context binding;
    char first_pass[INET6_ADDRSTRLEN];
    n16_cut *cut;
    n16_proof *proof;
    unsigned slot;
    /* Only for one already measured public endpoint, on this exact line.
     * No private URL, client identity or network verdict is cached here. */
    struct {
        unsigned control;
        int64_t until;
        char ip[INET6_ADDRSTRLEN];
        uint8_t checked[512/8];
    } resume;
} n16_lane;
typedef struct {
    n16_lane *lane; /* dereferenced by controller only */
    unsigned generation;
    uint64_t line;
    n16_target target;
    d2k_tcp16_scope scope;
    uint8_t id[16];
    char name[N16_NAME];
    int check_recovery;
    n16_program program;
} n16_job;

typedef struct {
    n16_reading reading;
    uint64_t bytes;
    int probes,matched,pass_twice;
} n16_result;

typedef struct {
    pthread_t thread;
    n16_service *owner;
    int state,started,active_fd,sent,applied,refused;
    n16_job job;
    n16_result result;
    d2k_binding_context binding;
    int64_t wait_until;
} n16_worker;

struct n16_service {
    const t16_history *history;
    const char *catalog;
    int fd,wake[2],stop;
    uint32_t measure_mark,probe_mark;
    size_t send_cap;
    pthread_mutex_t lock;
    pthread_cond_t cond;
    n16_worker workers[N16_THREADS];
    n16_cache cache;
    n16_lane lanes[2][N16_FORMS][D2K_TCP16_COUNT+1];
    uint64_t line[2];
    unsigned generation[2];
    unsigned commands,published,applied,probes;
    uint64_t bytes;
    int dirty,announced;
    int64_t save_at,scan_at,last_log,started;
    uint64_t nonce,counter;
};

/* Rank by previous success on this line before falling back to the existing
 * D2K candidates. These are inputs to individual measurements, not rules. */
static const char *const initial_names[]={"hcaptcha.com","mail.ru","300.ya.ru","yandex.net"};
#define N16_INITIAL (sizeof initial_names/sizeof initial_names[0])
static const char *n16_name(size_t index) {
    return index<N16_INITIAL?initial_names[index]:d2k_net_whitelist_name(index-N16_INITIAL);
}

static int n16_index(const char *s) {
    for(size_t i=0;i<N16_INITIAL+d2k_net_whitelist_count();i++)
        if(!strcmp(n16_name(i),s))return (int)i;
    return -1;
}

static void n16_token(n16_service *n,uint8_t out[16]) {
    n->counter++;
    memcpy(out,&n->nonce,8);
    memcpy(out+8,&n->counter,8);
}

static int n16_stopping(n16_service *n) {
    return __atomic_load_n(&n->stop,__ATOMIC_RELAXED);
}

static void n16_notify(n16_service *n) {
    uint8_t c=1;
    ssize_t r;
    do r=write(n->wake[1],&c,1);while(r<0 && errno==EINTR);
}

/* The worker must wait for the installation ACK before writing the greeting.
 * Ownership of the actual socket never crosses threads. */
static int n16_connected(void *opaque,int fd) {
    n16_worker *w=opaque;
    n16_service *n=w->owner;
    n16_job *j=&w->job;
    struct sockaddr_storage sa;
    socklen_t sz=sizeof sa;
    if(getsockname(fd,(struct sockaddr *)&sa,&sz))return 0;
    if(sa.ss_family==AF_INET && j->scope.family==4) {
        const struct sockaddr_in *a=(const struct sockaddr_in *)&sa;
        memcpy(j->scope.src,&a->sin_addr,4);
        j->scope.sport_be=a->sin_port;
    } else if(sa.ss_family==AF_INET6 && j->scope.family==6) {
        const struct sockaddr_in6 *a=(const struct sockaddr_in6 *)&sa;
        memcpy(j->scope.src,&a->sin6_addr,16);
        j->scope.sport_be=a->sin6_port;
    } else return 0;
    int saved=dup(fd);
    if(saved<0)return 0;
    (void)fcntl(saved,F_SETFD,FD_CLOEXEC);
    pthread_mutex_lock(&n->lock);
    w->active_fd=saved;
    if(!n16_stopping(n) && j->name[0]) {
        w->state=ARM;
        n16_notify(n);
        struct timespec limit;
        clock_gettime(CLOCK_REALTIME,&limit);
        limit.tv_sec+=5;
        while(!n16_stopping(n) && (w->state==ARM || w->state==PENDING)) {
            if(pthread_cond_timedwait(&n->cond,&n->lock,&limit)) {
                w->state=REJECTED;
                break;
            }
        }
    }
    int ok=!n16_stopping(n) && (!j->name[0] || w->state==READY);
    w->state=RUNNING;
    pthread_mutex_unlock(&n->lock);
    return ok;
}

/* A DNS response cannot redirect a scheduled test to a different network,
 * to a LAN address or to a different address family. */
static int n16_resolve(n16_job *j) {
    int af=j->scope.family==6?AF_INET6:AF_INET;
    unsigned idx=t16_net_for_asn(j->scope.asn);
    uint8_t *dst=j->scope.dst;
    if(!idx)return 0;
    if(j->target.ip[0])
        return inet_pton(af,j->target.ip,dst)==1 && t16_public(dst,j->scope.family) &&
            t16_net_for_ip(dst,j->scope.family)==idx;
    struct addrinfo *list=NULL,hints={.ai_family=af,.ai_socktype=SOCK_STREAM};
    if(!j->target.host[0] || getaddrinfo(j->target.host,NULL,&hints,&list))return 0;
    int ok=0;
    for(const struct addrinfo *p=list;p;p=p->ai_next) {
        if(p->ai_family!=af)continue;
        const void *ip=af==AF_INET6?
            (const void *)&((const struct sockaddr_in6 *)p->ai_addr)->sin6_addr:
            (const void *)&((const struct sockaddr_in *)p->ai_addr)->sin_addr;
        if(!t16_public(ip,j->scope.family) || t16_net_for_ip(ip,j->scope.family)!=idx)continue;
        memcpy(dst,ip,af==AF_INET?4:16);
        ok=inet_ntop(af,ip,j->target.ip,sizeof j->target.ip)!=NULL;
        break;
    }
    freeaddrinfo(list);
    return ok;
}

static n16_reading n16_measure(n16_worker *w) {
    n16_job *j=&w->job;
    n16_service *n=w->owner;
    n16_target *p=&j->target;
    int legacy=j->scope.shape==D2K_PLAN_SHAPE_LEGACY;
    d2k_control_tls form=legacy?D2K_CHECK_TLS12:
        j->scope.shape==D2K_PLAN_SHAPE_ECH_TCP?D2K_CHECK_GREASE:D2K_CHECK_TLS13;
    uint32_t mark=j->name[0]?n->probe_mark:n->measure_mark;
    n16_reading v={0};
    w->result.probes++;
    if(p->path[0]) {
        d2k_ver_result r=d2k_verify_range_control(p->ip,p->host,p->path,form,
            mark,N16_WINDOW,n16_connected,w);
        v=n16_read_rx(&r);
        if(v.tls!=(legacy?0x303:0x304))v.code=N16_UNKNOWN;
        w->result.bytes+=r.rx_tls_wire_bytes;
        d2k_verify_close(&r);
    } else {
        d2k_vol_result r=d2k_volume_probe_tx(p->ip,443,p->host,form,0,mark,n16_connected,w);
        v.tls=r.tx_tls;
        v.bytes=r.tx_request_bytes;
        w->result.bytes+=v.bytes;
        if(r.verdict==D2K_VOL_PASSED)v.code=N16_PASS;
        v.partial=r.verdict==D2K_VOL_SHORT && r.tx_reply_missing && v.bytes>0;
        if(r.verdict==D2K_VOL_CUT && v.bytes>=D2K_VOL_MIN_KB*1024)v.code=N16_CUT;
        if(v.tls!=0x304 && v.tls!=0x303)v.code=N16_UNKNOWN;
    }
    pthread_mutex_lock(&n->lock);
    if(w->active_fd>=0)close(w->active_fd);
    w->active_fd=-1;
    pthread_mutex_unlock(&n->lock);
    return v;
}

static void *n16_run(void *ctx) {
    n16_worker *w=ctx;
    n16_service *n=w->owner;
    d2k_volume_set_cancel(&n->stop);
    pthread_mutex_lock(&n->lock);
    while(!n16_stopping(n)) {
        if(w->state!=ASSIGNED) {
            pthread_cond_wait(&n->cond,&n->lock);
            continue;
        }
        w->state=RUNNING;
        pthread_mutex_unlock(&n->lock);
        d2k_cpuquota_gate();
        n16_result *r=&w->result;
        if(!n16_stopping(n) && n16_resolve(&w->job)) {
            r->reading=n16_measure(w);
            if(!n16_stopping(n) && !w->job.name[0] && (r->reading.code==N16_CUT ||
               (r->reading.code==N16_PASS && w->job.check_recovery))) {
                n16_reading again=n16_measure(w);
                r->matched=n16_repeated(r->reading,again);
                r->pass_twice=r->reading.code==N16_PASS && again.code==N16_PASS;
            }
        }
        pthread_mutex_lock(&n->lock);
        w->state=FINISHED;
        n16_notify(n);
    }
    pthread_mutex_unlock(&n->lock);
    d2k_volume_set_cancel(NULL);
    return NULL;
}

static int n16_command(n16_service *n,const d2k_tcp16_scope *scope,const uint8_t id[16],
                        uint32_t lease,const n16_program *p) {
    char why[160]="";
    if(d2k_link_tcp16(n->fd,scope,lease,id,p?p->bytes:NULL,p?p->length:0,why,sizeof why)) {
        fprintf(stderr,"TCP16 command failed as=%u %s\n",scope->asn,why);
        return 0;
    }
    n->commands++;
    return 1;
}

static int n16_current(const n16_service *n,const n16_job *j) {
    unsigned f=j->scope.family==6;
    return j->line && j->line==n->history->line[f] && j->generation==n->history->generation[f];
}

static void n16_withdraw(n16_service *n,n16_lane *l) {
    if(l->installed_until || l->ack_due)n16_command(n,&l->scope,l->id,0,NULL);
    l->installed_until=l->ack_due=0;
    memset(&l->binding,0,sizeof l->binding);
    memset(l->id,0,sizeof l->id);
}

static int n16_publish(n16_service *n,n16_lane *l,int64_t now) {
    n16_program p;
    int64_t until=l->proof->measured+N16_LIFETIME;
    if(until<=now || until-now>N16_LIFETIME || !l->proof->name[0] ||
       !n16_program_make(&p,l->proof->name,l->scope.shape,n->send_cap))return 0;
    uint8_t id[16];
    n16_token(n,id);
    if(!n16_command(n,&l->scope,id,(uint32_t)(until-now)*1000,&p))return 0;
    memcpy(l->id,id,16);
    l->ack_due=now+5;
    l->installed_until=until;
    memset(&l->binding,0,sizeof l->binding);
    return 1;
}

static int n16_flow(const d2k_ev *e,const d2k_tcp16_scope *s) {
    if(e->family!=s->family || e->transport!=6 || !s->sport_be)return 0;
    size_t z=s->family==6?16:4;
    unsigned port=ntohs(s->sport_be);
    return (e->low_port==port && e->high_port==443 &&
            !memcmp(e->low_ip,s->src,z) && !memcmp(e->high_ip,s->dst,z)) ||
           (e->high_port==port && e->low_port==443 &&
            !memcmp(e->high_ip,s->src,z) && !memcmp(e->low_ip,s->dst,z));
}

static int n16_ack(const d2k_ev *e,const d2k_tcp16_scope *s) {
    const d2k_binding_context *b=&e->execution_binding;
    return e->num==0x100 && d2k_binding_known(b) && b->kind==D2K_BIND_TCP16 &&
           b->family==s->family && b->shape==s->shape && b->temporary==!!s->sport_be;
}

/* APPLIED is a necessary precondition for accepting the independent transfer.
 * It never supplies that transfer result or creates a host catalogue entry. */
int n16_event(n16_service *n,const d2k_ev *e) {
    if(!n || !e)return 0;
    int ack=e->kind==D2K_EV_ACK && e->code==D2K_CMD_TCP16;
    if(!ack && e->execution_binding.kind!=D2K_BIND_TCP16)return 0;
    if(!ack && !e->execution_binding.temporary) {
        if(e->kind==D2K_EV_APPLIED && e->execution_id)n->applied++;
        return 0;
    }
    if(!ack && e->kind!=D2K_EV_APPLIED && e->kind!=D2K_EV_REFUSED)return 0;
    int found=0;
    pthread_mutex_lock(&n->lock);
    for(unsigned i=0;i<N16_THREADS;i++) {
        n16_worker *w=&n->workers[i];
        const n16_job *j=&w->job;
        if(!w->sent || memcmp(j->id,e->trial_id,16))continue;
        found=1;
        if(ack && w->state==PENDING) {
            if(n16_current(n,j) && n16_ack(e,&j->scope)) {
                w->binding=e->execution_binding;
                w->state=READY;
            } else w->state=REJECTED;
            pthread_cond_broadcast(&n->cond);
        } else if(!ack && n16_flow(e,&j->scope) &&
                  d2k_binding_equal(&w->binding,&e->execution_binding) &&
                  !memcmp(j->program.id,e->plan_id,16)) {
            if(e->kind==D2K_EV_REFUSED)w->refused=1;
            else if(e->execution_id)w->applied=1;
        }
        break;
    }
    pthread_mutex_unlock(&n->lock);
    if(found || !ack)return found;
    for(unsigned f=0;f<2;f++)for(unsigned sh=0;sh<N16_FORMS;sh++)
        for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
            n16_lane *l=&n->lanes[f][sh][i];
            if(!l->ack_due || memcmp(l->id,e->trial_id,16))continue;
            if(n16_ack(e,&l->scope)) {
                l->binding=e->execution_binding;
                l->ack_due=0;
                n->published++;
                fprintf(stderr,"TCP16 network active as=%u ipv%u form=%u sni=%s generation=%llu\n",
                    l->scope.asn,l->scope.family,l->scope.shape,l->proof->name,
                    (unsigned long long)l->binding.generation);
            } else {
                l->ack_due=(int64_t)time(NULL)+60;
                fprintf(stderr,"TCP16 network rejected as=%u reason=%u\n",l->scope.asn,e->num&255u);
            }
            return 1;
        }
    return 1; /* late ACK or an idempotent withdrawal */
}

static int n16_available(const n16_point *c,const n16_lane *l) {
    return c->asn==l->scope.asn && (!c->ip[0] ||
           (l->scope.family==6)==(strchr(c->ip,':')!=NULL));
}

static int n16_builtin(n16_target *dst,const n16_lane *l,unsigned i) {
    if(i>=N16_NPOINTS || !n16_available(n16_points+i,l))return 0;
    const n16_point *p=n16_points+i;
    *dst=(n16_target){.control=i+1};
    snprintf(dst->host,sizeof dst->host,"%s",p->host);
    snprintf(dst->path,sizeof dst->path,"%s",p->path);
    snprintf(dst->ip,sizeof dst->ip,"%s",p->ip);
    return 1;
}

/* For a route with no usable public control, only an existing measured
 * failure for that particular client endpoint can provide another address.
 * Never synthesize an IP from an interval or invent a name for a bare IP. */
static int n16_history_point(const n16_service *n,const n16_lane *l,
                             n16_target *dst,int64_t now) {
    const t16_history *h=n->history;
    const t16_row *best=NULL;
    if(l->scope.shape==D2K_PLAN_SHAPE_ECH_TCP)return 0;
    for(size_t k=0;k<h->count;k++) {
        const t16_row *r=h->rows+k;
        if(!t16_live(h,r,now) || !t16_affected(r,now) || r->retry>now ||
           r->key.family!=l->scope.family || r->key.shape!=l->scope.shape ||
           t16_net_for_ip(r->key.addr,r->key.family)!=l->slot ||
           (!r->tx_cut && (!r->resource[0] || !r->rx_cut)) ||
           (best && best->seen>=r->seen))continue;
        best=r;
    }
    if(!best)return 0;
    memset(dst,0,sizeof *dst);
    if(!inet_ntop(l->scope.family==6?AF_INET6:AF_INET,best->key.addr,dst->ip,sizeof dst->ip))return 0;
    strcpy(dst->host,best->key.name);
    if(best->rx_cut && best->resource[0] && d2k_resource_path_ok(best->resource))
        strcpy(dst->path,best->resource);
    return 1;
}

static int n16_next_point(const n16_service *n,n16_lane *l,n16_target *dst,int64_t now) {
    unsigned prior=l->resume.until>now?l->resume.control:l->proof->control;
    if(l->cursor<0) {
        l->cursor=0;
        if(prior && n16_builtin(dst,l,prior-1))return 1;
    }
    while((unsigned)l->cursor<N16_NPOINTS) {
        unsigned i=(unsigned)l->cursor++;
        if(i+1!=prior && n16_builtin(dst,l,i))return 1;
    }
    if(!l->hit_history) {
        l->hit_history=1;
        return n16_history_point(n,l,dst,now);
    }
    return 0;
}

static int n16_tried(const n16_cut *c,int k) {
    return k<0 || (size_t)k>=8*sizeof c->attempted ||
           (c->attempted[k/8]&(1u<<(k%8)));
}

static const char *n16_choose(n16_service *n,n16_lane *l,int64_t now) {
    n16_cut *c=l->cut;
    int best=l->proof->name[0]?n16_index(l->proof->name):-1;
    if(n16_tried(c,best)) {
        best=-1;
        unsigned score[512]={0};
        unsigned f=l->scope.family==6;
        for(unsigned sh=0;sh<N16_FORMS;sh++)for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
            const n16_proof *r=n16_cached(&n->cache,f,sh,i);
            if(!r->name[0] || r->line!=n->line[f] ||
               !t16_recent(r->measured,now,N16_LIFETIME))continue;
            int k=n16_index(r->name);
            if(n16_tried(c,k))continue;
            score[k]+=r->asn==l->scope.asn?D2K_TCP16_COUNT*2:1;
            if(best<0 || score[k]>score[best])best=k;
        }
    }
    if(best<0) {
        for(size_t k=0;k<N16_INITIAL+d2k_net_whitelist_count();k++) {
            if(!n16_tried(c,(int)k) && n16_index(n16_name(k))==(int)k) {
                best=(int)k;break;
            }
        }
    }
    if(best<0)return NULL;
    c->attempted[best/8]|=(uint8_t)(1u<<(best%8));
    return n16_name((size_t)best);
}

static void n16_begin(n16_lane *l,int64_t now) {
    free(l->cut);
    l->cut=NULL;
    l->hit_history=l->passed=0;
    l->cursor=-1;
    l->first_pass[0]=0;
    l->done=0;
    l->enabled=1;
    l->due=now;
}

static void n16_reline(n16_service *n,unsigned f,int64_t now) {
    const t16_history *h=n->history;
    n->generation[f]=h->generation[f];
    n->line[f]=h->line[f];
    unsigned restored=0,ready=0,available=0,cooling=0;
    for(unsigned sh=0;sh<N16_FORMS;sh++)for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
        n16_lane *l=&n->lanes[f][sh][i];
        n16_withdraw(n,l);
        free(l->cut);
        static const uint8_t shapes[N16_FORMS]={
            D2K_PLAN_SHAPE_MODERN,D2K_PLAN_SHAPE_LEGACY,D2K_PLAN_SHAPE_ECH_TCP
        };
        *l=(n16_lane){.slot=i,.scope={.family=f?6:4,.shape=shapes[sh],
            .asn=t16_asns[i]},.proof=n16_cached(&n->cache,f,sh,i)};
        n16_proof *r=l->proof;
        if(!n->line[f])continue;
        int has=0;
        for(unsigned k=0;k<N16_NPOINTS;k++)if(n16_available(n16_points+k,l)){has=1;break;}
        if(!sh && has)available++;
        int ok=n16_valid_proof(r,n->line[f],l->scope.asn,l->scope.family,l->scope.shape,now) &&
               (r->verdict!=N16_CUT || n16_index(r->name)>=0);
        if(!ok)memset(r,0,sizeof *r);
        /* All forms are independent. A successful restored modern
         * result can schedule the missing check, never grant its lease. */
        int try_other=sh && n->cache.entry[f][0][i].verdict==N16_CUT;
        if(ok || (has && (!sh || try_other)))n16_begin(l,now);
        if(!ok)continue;
        if(r->verdict==N16_UNKNOWN) {
            if(!has && !try_other)l->enabled=0;
            l->backoff_until=n16_next_check(r->measured);
            l->delay=(unsigned)(r->check_at-r->measured);
            if(r->check_at>now)cooling++;
        } else restored++;
        if(r->verdict==N16_CUT) {
            if(n16_publish(n,l,now))ready++;
            else l->ack_due=now+30;
        }
        if(r->check_at>now) { l->done=1;l->due=r->check_at; }
    }
    n->announced=0;
    fprintf(stderr,"TCP16 startup ipv%u line=%s controls=%u map=%u restored=%u sent=%u cooling=%u\n",
        f?6:4,n->line[f]?"active":"inactive",available,D2K_TCP16_COUNT,restored,ready,cooling);
}

static void n16_refresh_hints(n16_service *n,int64_t now) {
    const t16_history *h=n->history;
    for(size_t k=0;k<h->count;k++) {
        const t16_row *r=h->rows+k;
        if(!t16_live(h,r,now))continue;
        unsigned f=r->key.family==6,sh=r->key.shape==D2K_SHAPE_LEGACY;
        unsigned i=t16_net_for_ip(r->key.addr,r->key.family);
        if(!i || !n->line[f])continue;
        n16_lane *l=&n->lanes[f][sh][i];
        int affected=t16_affected(r,now);
        if(affected && r->retry<=now && (r->tx_cut || (r->rx_cut && r->resource[0]))) {
            if(!l->enabled)n16_begin(l,now);
            else if(l->done && !l->busy && l->proof->measured &&
                    (r->tx_cut>l->proof->measured || r->rx_cut>l->proof->measured) &&
                    now-l->proof->measured>=T16_RETRY)n16_begin(l,now);
        }
        if(l->priority<(affected?2:1))l->priority=affected?2:1;
    }
}

static void n16_defer(n16_service *n,n16_lane *l,int64_t now) {
    /* An unavailable witness cannot revoke a successful installation. */
    free(l->cut);
    l->cut=NULL;
    int64_t daily=n16_next_check(now);
    if(now>=l->backoff_until || l->backoff_until!=daily)l->delay=0;
    l->delay=l->delay<N16_LIFETIME/2?(l->delay?2*l->delay:T16_RETRY):N16_LIFETIME;
    l->backoff_until=daily;
    l->due=now+l->delay<daily?now+l->delay:daily;
    l->done=1;
    /* Preserve the next due time through restart, separately from a pass.
     * Never extend the validity of a previously measured working strategy. */
    n16_proof *r=l->proof;
    if(r->verdict!=N16_CUT) {
        *r=(n16_proof){.line=n->line[l->scope.family==6],.measured=now,
            .check_at=l->due,.asn=l->scope.asn,.family=l->scope.family,
            .shape=l->scope.shape,.verdict=N16_UNKNOWN};
    } else {
        int64_t expires=r->measured+N16_LIFETIME;
        r->check_at=l->due<expires?l->due:expires;
    }
    n->dirty=1;
}

static void n16_complete(n16_service *n,n16_lane *l,int64_t now,unsigned control,
                         const char *name) {
    unsigned f=l->scope.family==6;
    n16_proof *r=l->proof;
    if(!name)n16_withdraw(n,l);
    *r=(n16_proof){.line=n->line[f],.measured=now,.check_at=n16_next_check(now),
        .asn=l->scope.asn,.control=(uint16_t)control,.family=l->scope.family,
        .shape=l->scope.shape,.verdict=name?N16_CUT:N16_PASS};
    l->delay=0;
    memset(&l->resume,0,sizeof l->resume);
    if(name) {
        snprintf(r->name,sizeof r->name,"%s",name);
        if(!n16_publish(n,l,now))l->ack_due=now+30;
        if(l->scope.shape==D2K_PLAN_SHAPE_MODERN) {
            for(unsigned sh=1;sh<N16_FORMS;sh++) {
                n16_lane *other=&n->lanes[f][sh][l->slot];
                if(!other->enabled)n16_begin(other,now);
            }
        }
    }
    n->dirty=1;
    free(l->cut);
    l->cut=NULL;
    l->done=1;
    l->due=r->check_at;
}

/* A passing candidate alone is not enough. Distinguish execution, positive
 * transfer, terminal server policies, lack of a measurement and stale work. */
static void n16_accept(n16_service *n,n16_worker *w,int64_t now) {
    const n16_job *j=&w->job;
    const n16_result *r=&w->result;
    n16_lane *l=j->lane;
    n->bytes+=r->bytes;
    n->probes+=(unsigned)r->probes;
    if(w->sent)n16_command(n,&j->scope,j->id,0,NULL);
    if(!n16_current(n,j))return;
    l->busy=0;
    if(j->name[0]) {
        n16_cut *c=l->cut;
        if(!c)return;
        uint64_t trial=c->first.wire_basis?r->reading.wire:r->reading.bytes;
        int executed=w->applied && !w->refused && r->reading.tls==c->first.tls;
        if(executed && r->reading.code==N16_PASS && trial>c->first.bytes) {
            fprintf(stderr,"TCP16 verified as=%u ipv%u form=%u point=%u direction=%s "
                "baseline=%llu trial=%llu attempts=%u\n",l->scope.asn,l->scope.family,
                l->scope.shape,j->target.control,j->target.path[0]?"rx":"tx",
                (unsigned long long)c->first.bytes,(unsigned long long)trial,c->failed+1);
            n16_complete(n,l,now,j->target.control,j->name);
            return;
        }
        if(executed && j->target.control &&
           (r->reading.code==N16_CUT || r->reading.partial)) {
            int k=n16_index(j->name);
            if(k>=0 && (size_t)k<sizeof l->resume.checked*8)
                l->resume.checked[k/8]|=(uint8_t)(1u<<(k%8));
        }
        c->failed++;
        if(c->failed==1 || c->failed==2 || !(c->failed%16))
            fprintf(stderr,"TCP16 pending as=%u ipv%u form=%u point=%u attempts=%u "
                "armed=%d applied=%d refused=%d result=%d partial=%d bytes=%llu\n",l->scope.asn,
                l->scope.family,l->scope.shape,j->target.control,c->failed,
                d2k_binding_known(&w->binding),w->applied,w->refused,r->reading.code,r->reading.partial,
                (unsigned long long)r->reading.bytes);
        /* An early stop after real replies cannot establish the baseline.
         * On an already established cut it keeps the search live. */
        if(!executed || (!r->reading.code && !r->reading.partial)) {
            /* No evidence about this name. Revisit the control after a pause
             * rather than running through the list on a dead connection. */
            if(++c->unknown>=2) { n16_defer(n,l,now);return; }
        } else c->unknown=0;
        l->due=now+(c->failed<3?0:c->failed<8?3:30);
        return;
    }
    if(r->matched) {
        l->cut=calloc(1,sizeof *l->cut);
        if(!l->cut) { n16_defer(n,l,now);return; }
        l->cut->target=j->target;
        l->cut->first=r->reading;
        l->cut->time=now;
        if(j->target.control) {
            if(l->resume.until<=now || l->resume.control!=j->target.control ||
               strcmp(l->resume.ip,j->target.ip)) {
                memset(&l->resume,0,sizeof l->resume);
                l->resume.control=j->target.control;
                strcpy(l->resume.ip,j->target.ip);
                l->resume.until=n16_next_check(now);
            }
            memcpy(l->cut->attempted,l->resume.checked,sizeof l->cut->attempted);
        }
        l->due=now;
        fprintf(stderr,"TCP16 measured as=%u ipv%u form=%u point=%u direction=%s "
            "bytes=%llu repeated=1\n",l->scope.asn,l->scope.family,l->scope.shape,
            j->target.control,j->target.path[0]?"rx":"tx",(unsigned long long)r->reading.bytes);
    } else if(r->reading.code==N16_PASS) {
        /* Retire a previously working result only after two direct passes on
         * its own control. A pass elsewhere cannot erase an unresolved cut. */
        if(j->check_recovery && r->pass_twice) {
            n16_complete(n,l,now,j->target.control,NULL);
            return;
        }
        if(!l->passed || strcmp(l->first_pass,j->target.ip))l->passed++;
        if(l->passed==1)snprintf(l->first_pass,sizeof l->first_pass,"%s",j->target.ip);
        if(l->passed>=2 && l->proof->verdict!=N16_CUT)
            n16_complete(n,l,now,j->target.control,NULL);
    }
}

/* A restored network can make several forms due at once. Preview the next
 * point only for siblings of an active measurement. The worker resolves the
 * address outside the lock, so compare immutable control IDs, never read a
 * concurrently resolved IP. History points already have a fixed address. */
static int n16_point_busy(const n16_service *n,const n16_lane *l,int64_t now) {
    n16_target next;
    const n16_target *p=l->cut?&l->cut->target:NULL;
    for(unsigned k=0;k<N16_THREADS;k++) {
        const n16_worker *w=n->workers+k;
        const n16_job *j=&w->job;
        if(w->state==IDLE || w->state==FINISHED || j->scope.family!=l->scope.family ||
           j->scope.asn!=l->scope.asn || !n16_current(n,j))continue;
        if(!p) {
            n16_lane preview=*l;
            if(!n16_next_point(n,&preview,&next,now))return 0;
            p=&next;
        }
        if(p->control==j->target.control && (p->control || !strcmp(p->ip,j->target.ip)))return 1;
    }
    return 0;
}

static n16_lane *n16_pick(n16_service *n,int64_t now) {
    n16_lane *best=NULL;
    int score=-100000;
    for(unsigned f=0;f<2;f++)if(n->line[f])
        for(unsigned sh=0;sh<N16_FORMS;sh++)for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
            n16_lane *l=&n->lanes[f][sh][i];
            if(!l->enabled || l->busy || l->due>now)continue;
            /* Rank and compare the point that will actually be dispatched. */
            if(l->done || (l->cut && (now<l->cut->time || now-l->cut->time>=T16_RETRY)))
                n16_begin(l,now);
            int rank=10*l->priority+(l->proof->verdict==N16_CUT?25:0)-
                (l->cursor>0?4:0)-(int)sh;
            if(l->cut)rank=l->cut->failed<2?100:-10;
            if((!best || rank>score) && !n16_point_busy(n,l,now)) { best=l;score=rank; }
        }
    return best;
}

static void n16_dispatch(n16_service *n,n16_worker *w,int64_t now) {
    for(;;) {
        n16_lane *l=n16_pick(n,now);
        if(!l)return;
        n16_job *j=&w->job;
        unsigned f=l->scope.family==6;
        *j=(n16_job){.lane=l,.scope=l->scope,.generation=n->generation[f],.line=n->line[f]};
        if(l->cut) {
            const char *name=n16_choose(n,l,now);
            if(!name || !n16_program_make(&j->program,name,l->scope.shape,n->send_cap)) {
                n16_defer(n,l,now);
                continue;
            }
            j->target=l->cut->target;
            snprintf(j->name,sizeof j->name,"%s",name);
            n16_token(n,j->id);
        } else if(!n16_next_point(n,l,&j->target,now)) {
            if(l->passed && l->proof->verdict!=N16_CUT)n16_complete(n,l,now,0,NULL);
            else n16_defer(n,l,now);
            continue;
        } else j->check_recovery=l->proof->verdict==N16_CUT &&
                    j->target.control && j->target.control==l->proof->control;
        w->result=(n16_result){0};
        w->binding=(d2k_binding_context){0};
        w->wait_until=0;
        w->refused=w->applied=w->sent=0;
        l->busy=1;
        w->state=ASSIGNED;
        pthread_cond_broadcast(&n->cond);
        return;
    }
}

static void n16_report(n16_service *n,int64_t now,int64_t ms) {
    unsigned pass=0,unknown=0,active=0,pending=0,scheduled=0;
    for(unsigned f=0;f<2;f++)for(unsigned sh=0;sh<N16_FORMS;sh++)
        for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
            n16_lane *l=&n->lanes[f][sh][i];
            if(!l->enabled)continue;
            scheduled++;
            if(d2k_binding_known(&l->binding) && l->installed_until>now)active++;
            else if(l->proof->verdict==N16_PASS && l->done)pass++;
            else if(!l->done || l->ack_due)pending++;
            else unknown++;
        }
    if(!scheduled || (n->announced && n->last_log+300>now) ||
       (pending && n->last_log+60>now))return;
    fprintf(stderr,"TCP16 coverage scheduled=%u active=%u direct=%u pending=%u inconclusive=%u "
        "probes=%u measured_bytes=%llu client_applied=%u uptime_ms=%lld\n",
        scheduled,active,pass,pending,unknown,n->probes,(unsigned long long)n->bytes,
        n->applied,(long long)(ms-n->started));
    n->last_log=now;
    n->announced=!pending;
}

static void n16_save(n16_service *n,int64_t now) {
    if(!n->dirty)return;
    if(n16_cache_store(&n->cache,n->catalog))n->dirty=0;
    else fprintf(stderr,"TCP16 could not save network measurements\n");
    n->save_at=now+300;
}

void n16_tick(n16_service *n,int64_t ms) {
    if(!n)return;
    uint8_t buf[64];
    while(read(n->wake[0],buf,sizeof buf)>0) {}
    int64_t now=(int64_t)time(NULL);
    pthread_mutex_lock(&n->lock);
    for(unsigned f=0;f<2;f++)
        if(n->generation[f]!=n->history->generation[f] || n->line[f]!=n->history->line[f])
            n16_reline(n,f,now);
    if(ms>=n->scan_at) {
        n16_refresh_hints(n,now);
        n->scan_at=ms+30000;
    }
    for(unsigned i=0;i<N16_THREADS;i++) {
        n16_worker *w=&n->workers[i];
        n16_job *j=&w->job;
        if(w->state==ARM) {
            if(n16_current(n,j) && n16_command(n,&j->scope,j->id,N16_TRIAL_MS,&j->program)) {
                w->sent=1;
                w->state=PENDING;
            } else {
                w->state=REJECTED;
                pthread_cond_broadcast(&n->cond);
            }
        } else if(w->state==FINISHED) {
            if(w->sent && !w->applied && !w->refused && w->result.reading.code==N16_PASS) {
                if(!w->wait_until)w->wait_until=ms+1000;
                if(ms<w->wait_until)continue;
            }
            n16_accept(n,w,now);
            w->sent=0;
            w->state=IDLE;
        }
    }
    for(unsigned f=0;f<2;f++)for(unsigned sh=0;sh<N16_FORMS;sh++)
        for(unsigned i=1;i<=D2K_TCP16_COUNT;i++) {
            n16_lane *l=&n->lanes[f][sh][i];
            if(!l->enabled)continue;
            if(l->installed_until && (l->installed_until<=now || l->proof->measured>now)) {
                n16_withdraw(n,l);
                if(!l->busy)n16_begin(l,now);
                memset(l->proof,0,sizeof *l->proof);
                n->dirty=1;
            }
            if(l->ack_due && l->ack_due<=now && !n16_publish(n,l,now))l->ack_due=now+60;
        }
    for(unsigned i=0;i<N16_THREADS;i++) {
        n16_worker *w=&n->workers[i];
        if(w->started && w->state==IDLE)n16_dispatch(n,w,now);
    }
    pthread_mutex_unlock(&n->lock);
    if(n->dirty && now>=n->save_at)n16_save(n,now);
    n16_report(n,now,ms);
}

int n16_wake_fd(const n16_service *n) {return n?n->wake[0]:-1;}

void n16_stop(n16_service *n) {
    if(!n)return;
    pthread_mutex_lock(&n->lock);
    __atomic_store_n(&n->stop,1,__ATOMIC_RELAXED);
    for(unsigned i=0;i<N16_THREADS;i++) {
        n16_worker *w=&n->workers[i];
        if(w->started && w->active_fd>=0)shutdown(w->active_fd,SHUT_RDWR);
    }
    pthread_cond_broadcast(&n->cond);
    pthread_mutex_unlock(&n->lock);
    for(unsigned i=0;i<N16_THREADS;i++)if(n->workers[i].started)
        pthread_join(n->workers[i].thread,NULL);
    n16_save(n,(int64_t)time(NULL));
    for(unsigned f=0;f<2;f++)for(unsigned sh=0;sh<N16_FORMS;sh++)
        for(unsigned i=1;i<=D2K_TCP16_COUNT;i++)free(n->lanes[f][sh][i].cut);
    pthread_cond_destroy(&n->cond);
    pthread_mutex_destroy(&n->lock);
    if(n->wake[0]>=0)close(n->wake[0]);
    if(n->wake[1]>=0)close(n->wake[1]);
    free(n);
}

n16_service *n16_start(const struct t16_history *h,int fd,uint32_t direct,uint32_t probe,
                        size_t send_cap,const char *catalog,int64_t ms) {
    if(!h || fd<0 || !catalog || !*catalog || !direct || !probe || direct==probe)return NULL;
    n16_service *n=calloc(1,sizeof *n);
    if(!n)return NULL;
    n->wake[0]=n->wake[1]=-1;
    n->history=h;
    n->catalog=catalog;
    n->measure_mark=direct;
    n->probe_mark=probe;
    n->fd=fd;
    n->send_cap=send_cap;
    n->started=ms;
    int64_t now=(int64_t)time(NULL);
    n->save_at=now+60;
    if(pthread_mutex_init(&n->lock,NULL)) { free(n);return NULL; }
    if(pthread_cond_init(&n->cond,NULL)) { pthread_mutex_destroy(&n->lock);free(n);return NULL; }
    if(pipe(n->wake)<0)goto fail;
    for(unsigned i=0;i<2;i++) {
        int flags=fcntl(n->wake[i],F_GETFL,0);
        if(flags<0 || fcntl(n->wake[i],F_SETFL,flags|O_NONBLOCK) ||
           fcntl(n->wake[i],F_SETFD,FD_CLOEXEC))goto fail;
    }
    int rnd=open("/dev/urandom",O_RDONLY|O_CLOEXEC);
    if(rnd<0)goto fail;
    ssize_t got=read(rnd,&n->nonce,sizeof n->nonce);
    close(rnd);
    if(got!=(ssize_t)sizeof n->nonce || !n->nonce)goto fail;
    if(n16_cache_read(&n->cache,catalog)<0)fprintf(stderr,"TCP16 invalid network cache ignored\n");
    unsigned started=0;
    pthread_attr_t attr;
    if(pthread_attr_init(&attr))goto fail;
    if(pthread_attr_setstacksize(&attr,1024*1024)) {
        pthread_attr_destroy(&attr);
        goto fail;
    }
    for(unsigned i=0;i<N16_THREADS;i++) {
        n16_worker *w=&n->workers[i];
        w->owner=n;
        w->active_fd=-1;
        if(!pthread_create(&w->thread,&attr,n16_run,w)) {
            w->started=1;started++;
        }
    }
    pthread_attr_destroy(&attr);
    if(!started)goto fail;
    for(unsigned f=0;f<2;f++)n16_reline(n,f,now);
    n16_tick(n,ms);
    return n;
fail:
    n16_stop(n);
    return NULL;
}
