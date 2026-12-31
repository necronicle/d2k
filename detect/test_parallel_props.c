/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Same property engine as d2kc. Substitute only the per-connection transport,
 * so the ordering, retries, cache, cancellation and selection are real. */
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <errno.h>
static __thread int refuse_creation;
static int fixture_create(pthread_t *id,const pthread_attr_t *attr,
                          void *(*run)(void *),void *arg) {
    if(refuse_creation && !--refuse_creation)return EAGAIN;
    return pthread_create(id,attr,run,arg);
}
#define pthread_create fixture_create
#define d2k_raw_probe_poison_family scripted_connection
#define d2k_raw_rst_fail_count fixture_rst_count
#define d2k_raw_dial_count fixture_dial_count
#include "props.c"
#undef pthread_create
#undef d2k_raw_probe_poison_family
#undef d2k_raw_rst_fail_count
#undef d2k_raw_dial_count
#include <assert.h>
#include <stdlib.h>

enum { NAMES=4 };
static const char *const names[NAMES]={"seqovl-1","disorder","oob","badsum"};
static const char *const later[NAMES]={"md5","seq-out-of-window","ts","badsum-x7"};
static __thread unsigned long rules_failed,dial_count;
unsigned long fixture_rst_count(void){return rules_failed;}
unsigned long fixture_dial_count(void){return dial_count;}
typedef struct {
    int slots, used, peak, active, running[NAMES], calls[NAMES], delay[NAMES];
    int later_group, stop, stop_on_obs, obs, broken_rule, same_endpoint;
    int64_t deadline;
    const char *tape[NAMES];
    pthread_t owner;
    d2k_trigger trigger;
    d2k_opts opt;
    d2k_result res;
    d2k_poison hit;
} fixture;
static fixture trials[2];
static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;

static int slot(void *ctx,int take) {
    fixture *f=ctx;
    assert(pthread_equal(f->owner,pthread_self()));
    if(take && f->used==f->slots)return 0;
    f->used+=take?1:-1;
    assert(f->used>=0 && f->used<=f->slots);
    return 1;
}

int scripted_connection(const uint8_t *ip,uint8_t family,uint16_t port,
    const d2k_trigger *tr,const d2k_poison *p,int timeout,uint32_t mark,
    const d2k_detect_stop *cancel,char *err,size_t cap) {
    assert(port==41000 || port==41001);
    fixture *f=tr==&trials[0].trigger?trials:trials+1;
    assert(port==41000+(f->same_endpoint?0:f-trials));
    assert(ip[3]==port-41000 && family==4 && tr==&f->trigger);
    assert(timeout==f->opt.timeout_ms && mark==f->opt.mark);
    int i=0;
    const char *const *labels=f->later_group?later:names;
    while(i<NAMES && strcmp(p->name,labels[i]))i++;
    assert(i<NAMES);
    dial_count++;
    if(f->broken_rule && i==1)rules_failed++;
    pthread_mutex_lock(&lock);
    assert(!f->running[i] && f->calls[i]<3);
    f->running[i]=1;
    int sample=f->calls[i]++;
    if(++f->active>f->peak)f->peak=f->active;
    pthread_mutex_unlock(&lock);
    int64_t until=d2k_now_ms()+f->delay[i];
    while(d2k_now_ms()<until && !d2k_detect_stopped(cancel))d2k_sleep_ms(1);
    pthread_mutex_lock(&lock);
    f->active--;f->running[i]=0;
    pthread_mutex_unlock(&lock);
    char c=f->tape[i][sample];
    if(d2k_detect_stopped(cancel))c='!';
    if(c=='!')snprintf(err,cap,"fixture error");
    return c=='!'?-1:c=='+';
}

static int cancelled(void *ctx) {
    fixture *f=ctx;
    return __atomic_load_n(&f->stop,__ATOMIC_RELAXED);
}

static void observe(void *ctx,const d2k_obs *o) {
    fixture *f=ctx;
    assert(pthread_equal(f->owner,pthread_self()) && o==&f->res.trace[f->obs]);
    if(++f->obs==f->stop_on_obs)__atomic_store_n(&f->stop,1,__ATOMIC_RELAXED);
}

static void prepare(fixture *f,int slots,int delay) {
    memset(f,0,sizeof *f);
    f->slots=slots;
    f->trigger.len=16;
    f->opt=(d2k_opts){.repeats=3,.timeout_ms=160,.mark=42+(unsigned)(f-trials)};
    f->opt.on_obs=observe;
    f->opt.on_obs_ctx=f;
    f->opt.cancel=(d2k_detect_stop){cancelled,f};
    if(slots>=0) {
        f->opt.property_slot=slot;
        f->opt.property_slot_ctx=f;
    }
    for(int i=0;i<NAMES;i++) {
        f->tape[i]=i==3?"+++":"---";
        f->delay[i]=i==3?0:delay;
    }
}

static int64_t measure_case(fixture *f,const char *expected) {
    uint8_t ip[4]={127,0,0,f->same_endpoint?0:(uint8_t)(f-trials)};
    f->owner=pthread_self();
    int64_t start=d2k_now_ms();
    int found=d2k_run_properties_family(ip,4,41000+ip[3],&f->trigger,
                                        &f->opt,&f->res,&f->hit,f->deadline);
    int64_t elapsed=d2k_now_ms()-start;
    assert(!f->used && !f->active && found==!!expected);
    if(expected)assert(!strcmp(f->hit.name,expected));
    int count=0;
    for(int i=0;i<NAMES;i++)count+=f->calls[i];
    assert(f->res.probes==count);
    return elapsed;
}

static void skip(fixture *f,const char *name) {
    strcpy(f->opt.skip[f->opt.nskip++],name);
}

static void independent_questions(void) {
    fixture *f=trials;
    int delay=80;
    prepare(f,-1,delay);
    int64_t before=measure_case(f,"badsum");
    assert(f->peak==1 && f->res.probes==8);
    d2k_dprops reference=f->res.props;
    prepare(f,2,delay);
    int64_t after=measure_case(f,"badsum");
    fprintf(stderr,"three independent questions: serial=%lld ms parallel=%lld ms peak=%d probes=%d\n",
            (long long)before,(long long)after,f->peak,f->res.probes);
    assert(f->peak==3 && f->res.probes==8 && f->res.nanswered==4);
    assert(!memcmp(&reference,&f->res.props,sizeof reference));
    for(int i=0;i<NAMES;i++) {
        assert(f->calls[i]==2 && !strcmp(f->res.answered[i].name,names[i]));
        assert(f->res.trace[i].pass==(i==3?2:0) && f->res.trace[i].fail==(i==3?0:2));
    }
}
static void later_questions(void) {
    fixture *f=trials;
    for(int ts=0;ts<2;ts++) {
        prepare(f,2,30);
        f->later_group=1;
        for(int i=0;i<4;i++)skip(f,names[i]);
        skip(f,"badsum+hello");skip(f,"badsum-x2-g20");
        f->trigger.client_tcp_known=1;
        if(ts) {
            f->trigger.client_tcp_options[0]=8;f->trigger.client_tcp_options[1]=10;
            f->trigger.client_tcp_options_len=10;
        }
        measure_case(f,later[3]);
        assert(f->peak==2+ts && f->calls[2]==2*ts && f->res.probes==6+2*ts);
    }
}

static int refuse_first(const d2k_poison *p,void *ctx) {
    fixture *f=ctx;
    assert(pthread_equal(f->owner,pthread_self()));
    return strcmp(p->name,names[0])!=0;
}

static void priority_and_cache(void) {
    fixture *f=trials;
    prepare(f,2,40);
    f->tape[0]=f->tape[1]=f->tape[2]="+++";
    f->delay[1]=0;f->delay[2]=400;
    int64_t fast=measure_case(f,names[0]);
    fprintf(stderr,"fast first: ms=%lld probes=%d extra=%d\n",
            (long long)fast,f->res.probes,f->res.probes-2);
    assert(f->res.probes==2 && !f->calls[1] && !f->calls[2]);
    d2k_run_cache cache={0};
    assert(d2k_run_cache_bind(&cache,"A",1));
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    f->tape[0]=f->tape[1]=f->tape[2]="+++";
    f->opt.timeout_ms=1000;
    f->delay[0]=240;
    f->delay[2]=700;
    int64_t ms=measure_case(f,names[0]);
    assert(f->res.nanswered==1 && f->obs==1 && f->calls[1]==2);
    assert(!f->res.props.tolerates_reorder && f->calls[2]<=1);
    fprintf(stderr,"early priority: selected=%s ms=%lld probes=%d extra=%d\n",
            f->hit.name,(long long)ms,f->res.probes,f->res.probes-2);
    /* The faster second result is not published, but after the first
       candidate is refuted the same task must not repeat it. */
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    skip(f,names[0]);
    f->tape[1]="+++";
    measure_case(f,names[1]);
    assert(!f->res.probes && f->res.trace[0].seeded);
    /* A cancellation on replay must not promote the cached result. */
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    f->stop_on_obs=1;
    skip(f,names[0]);
    measure_case(f,NULL);
    assert(!f->res.probes && f->res.trace[0].seeded && !f->res.props.tolerates_reorder);
    assert(d2k_run_cache_bind(&cache,"B",1));
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    f->tape[0]=f->tape[1]="+++";
    f->opt.accept=refuse_first;f->opt.accept_ctx=f;
    measure_case(f,names[1]);
    assert(f->res.probes>=4 && !f->res.trace[0].seeded && f->res.nanswered==2);
    d2k_run_cache_clear(&cache);
}

static void local_and_stop(void) {
    fixture *f=trials;
    d2k_run_cache cache={0};
    assert(d2k_run_cache_bind(&cache,"session",7));
    prepare(f,2,8);
    f->opt.run_cache=&cache;
    f->tape[1]="!--";f->broken_rule=1;
    f->tape[2]="+-+";
    measure_case(f,names[2]);
    assert(f->res.raw_probes_err==1 && f->res.raw_probes_ok==5);
    assert(f->res.nanswered==2 && f->res.trace[1].err[0] && f->res.helper_rule_failed);
    assert(f->res.helper_dialled && !f->res.props.tolerates_reorder);
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    measure_case(f,names[2]);
    assert(f->calls[0]==0 && f->calls[1]==2 && f->calls[2]==0 && !f->res.helper_rule_failed);
    assert(f->res.trace[0].seeded && f->res.trace[2].seeded);
    assert(d2k_run_cache_bind(&cache,"new",3));
    prepare(f,2,300);
    f->opt.run_cache=&cache;
    f->delay[0]=20;f->stop_on_obs=1;
    f->tape[1]=f->tape[2]="+++";
    measure_case(f,NULL);
    assert(f->res.nanswered==1 && f->calls[1]<=1 && f->calls[2]<=1);
    assert(cache.entries && !cache.entries->next && !f->res.raw_probes_err);
    d2k_run_cache_clear(&cache);
    prepare(f,2,0);
    f->deadline=d2k_now_ms()-1;
    measure_case(f,NULL);
    assert(!f->res.probes);
    /* An admitted question can finish its normal repetitions. A helper
       still waiting for its first connection cannot start after expiry. */
    prepare(f,2,80);
    f->tape[1]="+++";
    f->deadline=d2k_now_ms()+40;
    measure_case(f,NULL);
    assert(f->res.probes==2 && !f->calls[1] && !f->calls[2]);
    assert(f->res.nanswered==1 && f->res.trace[1].err[0]);
}

static void local_rule_failure(void) {
    fixture *f=trials;
    d2k_run_cache cache={0};
    assert(d2k_run_cache_bind(&cache,"local",5));
    prepare(f,2,5);
    f->opt.run_cache=&cache;
    f->broken_rule=1;
    measure_case(f,names[3]);
    /* Silence is inconclusive if a local rule failed. Do not save it as
       a negative answer, even when the other questions worked. */
    assert(f->res.helper_rule_failed && f->res.trace[1].err[0] && f->res.nanswered==3);
    prepare(f,2,0);
    f->opt.run_cache=&cache;
    f->tape[1]="+++";
    measure_case(f,names[1]);
    assert(f->calls[0]==0 && f->calls[1]==2 && !f->res.trace[1].seeded);
    d2k_run_cache_clear(&cache);
}

static void unavailable_helpers(void) {
    fixture *f=trials;
    for(int slots=0;slots<=2;slots++) {
        prepare(f,slots,15);
        measure_case(f,names[3]);
        assert(f->peak==1+slots && f->res.probes==8);
    }
    for(int failure=1;failure<=2;failure++) {
        prepare(f,2,8);
        refuse_creation=failure;
        measure_case(f,names[3]);
        assert(!refuse_creation && f->res.probes==8 && f->peak<=2);
    }
}

static void measurement_context(void) {
    fixture *f=trials;
    prepare(f,2,1);
    skip(f,names[1]);
    measure_case(f,names[3]);
    assert(!f->calls[1] && f->res.nanswered==3);
    prepare(f,2,1);
    f->opt.known.tolerates_reorder=D2K_PROP_YES;
    measure_case(f,names[3]);
    assert(!f->calls[1] && f->res.trace[1].from_known);
    prepare(f,2,1);
    f->opt.nknown=1;f->opt.known_repeats=3;
    strcpy(f->opt.known_answers[0].label,"порядок сегментов");
    f->opt.known_answers[0].pass=2;
    measure_case(f,names[1]);
    assert(!f->calls[1] && !f->calls[2] && f->res.trace[1].seeded);
    prepare(f,2,1);
    f->opt.repeats=1;
    measure_case(f,names[3]);
    assert(f->peak==1 && f->res.probes==4);
}

/* All terminal paths for one majority of three, including a local failure
   at any still-undecided sample. Compare the ordered observations as well
   as the winning name. Speculative connection counts can differ. */
static void answer_matrix(void) {
    const char *const paths[]={"++","+-+","-++","--","+--","-+-","!","+!","-!","+-!","-+!"};
    enum { n=sizeof paths/sizeof paths[0] };
    fixture *a=trials,*b=trials+1;
    for(int k=0;k<n*n*n;k++) {
        prepare(a,-1,0);prepare(b,2,0);
        int selected=3;
        for(int i=0,v=k;i<3;i++,v/=n) {
            a->tape[i]=b->tape[i]=paths[v%n];
            if(v%n<3 && selected==3)selected=i;
        }
        measure_case(a,names[selected]);measure_case(b,names[selected]);
        assert(a->res.ntrace==b->res.ntrace && a->obs==b->obs);
        assert(a->res.nanswered==b->res.nanswered && a->res.probes<=b->res.probes);
        assert(a->res.raw_probes_err==b->res.raw_probes_err);
        assert(a->res.raw_probes_ok==b->res.raw_probes_ok);
        assert(!memcmp(&a->res.props,&b->res.props,sizeof a->res.props));
        assert(!memcmp(a->res.trace,b->res.trace,a->res.ntrace*sizeof a->res.trace[0]));
        for(int i=0;i<a->res.nanswered;i++)
            assert(!strcmp(a->res.answered[i].name,b->res.answered[i].name));
    }
    fprintf(stderr,"ordered answer matrix: %d cases matched\n",n*n*n);
}

static void *second_case(void *arg) {
    measure_case(arg,names[2]);
    return NULL;
}

static void separate_owners(int same_endpoint) {
    fixture *a=trials,*b=trials+1;
    prepare(a,2,15);prepare(b,2,15);
    a->same_endpoint=b->same_endpoint=same_endpoint;
    a->stop_on_obs=1;b->tape[2]="+++";
    pthread_t other;
    assert(!pthread_create(&other,NULL,second_case,b));
    measure_case(a,NULL);
    assert(!pthread_join(other,NULL));
    assert(a->obs==1 && b->obs==3 && b->res.probes==6);
}

int main(void) {
    independent_questions();
    later_questions();
    local_and_stop();
    unavailable_helpers();
    local_rule_failure();
    measurement_context();
    separate_owners(0);
    separate_owners(1);
    priority_and_cache();
    answer_matrix();
    puts("parallel properties: selection, lease, cancellation and replay OK");
    return 0;
}
