/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Real scheduler lifecycle; no network. Inject both a post-join error and a
 * failed join before the worker has even read its argument. */
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdlib.h>

static unsigned char *dirty_byte;
static int refuse_allocation;
static void *test_calloc(size_t count, size_t size) {
    return refuse_allocation ? NULL : calloc(count, size);
}
#include <sys/mman.h>
#include <errno.h>
static int refuse_mapping;
#ifdef __linux__
static size_t mapped_bytes;
static int test_munmap(void *address, size_t size) {
    int rc = munmap(address, size);
    if (!rc) mapped_bytes -= size;
    return rc;
}
#define munmap test_munmap
#endif
static void *test_mmap(void *address, size_t size, int prot, int flags, int fd, off_t offset) {
    if (refuse_mapping) { errno=ENOMEM; return MAP_FAILED; }
    void *p = mmap(address,size,prot,flags,fd,offset);
#ifdef __linux__
    if (p != MAP_FAILED) mapped_bytes += size;
#endif
    return p;
}
int accounting_join(pthread_t, void **);
int accounting_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
int accounting_madvise(void *,size_t,int);
#define D2K_TEST_PAGE_RELEASE 1
#define pthread_create accounting_create
#define pthread_join accounting_join
#define madvise accounting_madvise
#define mmap test_mmap
#define calloc test_calloc
#include "sched.c"
#undef mmap
#undef munmap
#undef calloc
#include "test_task_slots.h"
#undef pthread_create
#undef pthread_join
#undef madvise
#include <assert.h>
static int join_error, page_error, hold_arg, release_arg;
static pthread_mutex_t arg_mu=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t arg_cv=PTHREAD_COND_INITIALIZER;
static void *(*held_entry)(void *);
static void *last_arg;
static void *held_worker(void *arg) {
    pthread_mutex_lock(&arg_mu);
    while(!release_arg)pthread_cond_wait(&arg_cv,&arg_mu);
    pthread_mutex_unlock(&arg_mu);
    return held_entry(arg);
}
int accounting_create(pthread_t *th,const pthread_attr_t *attr,void *(*entry)(void *),void *arg) {
    last_arg=arg;
    if(!hold_arg)return pthread_create(th,attr,entry,arg);
    held_entry=entry;
    return pthread_create(th,attr,held_worker,arg);
}
int accounting_join(pthread_t th, void **value) {
    if (join_error == EBUSY) {
        pthread_mutex_lock(&arg_mu);
        release_arg=1;
        pthread_cond_signal(&arg_cv);
        pthread_mutex_unlock(&arg_mu);
        return EBUSY;
    }
    int rc=pthread_join(th,value);
    return rc ? rc : join_error;
}
int accounting_madvise(void *addr,size_t bytes,int advice) {
    assert(addr && bytes && advice==MADV_DONTNEED);
    assert((uintptr_t)addr%(size_t)sysconf(_SC_PAGESIZE)==0);
    if (dirty_byte) {
        assert(dirty_byte >= (unsigned char *)addr && dirty_byte < (unsigned char *)addr + bytes);
        assert(*dirty_byte == 0x5a); /* no eager clear before discard */
    }
    if(page_error){errno=page_error;return -1;}
#ifdef __linux__
    return madvise(addr,bytes,advice);
#else
    memset(addr,0,bytes); /* emulate Linux private anonymous discard */
    return 0;
#endif
}
static d2k_stun_probe_res no_network(const d2k_stun_probe_opt *opt) {
    (void)opt; d2k_stun_probe_res r={0};return r;
}
static int refuse_spawn(void) {return -1;}
static d2k_diag_counts counts(d2k_sched *s) {
    d2k_diag_counts c={0};d2k_sched_diagnostic_counts(s,&c);return c;
}
#ifdef __linux__
static void *fill_checkpoint(void *arg) {
    d2k_run_cache *cache = arg;
    unsigned char input[4800] = {1};
    assert(d2k_run_cache_bind(cache, input, sizeof input));
    for (int i = 0; i < 24; i++)
        d2k_run_cache_put(cache, &i, sizeof i, input, 1700, 1, 0);
    return NULL;
}
static void checkpoint_lifetime(void) {
    d2k_run_cache cache = {0};
    unsigned char input[4800] = {1};
    for (int n = 0; n < 16; n++) {
        pthread_t worker;
        assert(!pthread_create(&worker, NULL, fill_checkpoint, &cache));
        assert(!pthread_join(worker, NULL));
        assert(mapped_bytes >= sizeof input + 24 * 1700);
        for (int i = 0; i < 24; i++)
            assert(d2k_run_cache_get(&cache, &i, sizeof i, input, 1700));
        refuse_mapping = 1;
        assert(d2k_run_cache_bind(&cache, input, sizeof input));
        assert(!d2k_run_cache_bind(&cache, "changed", 7));
        assert(!cache.context && !cache.entries && !mapped_bytes);
        refuse_mapping = 0;
    }
}
#endif
int main(void) {
#ifdef __linux__
    checkpoint_lifetime();
#endif
    d2k_catalog cat={0};
    refuse_mapping=1;
    assert(!d2k_sched_new(&cat,-1,0) && errno==ENOMEM);
    refuse_mapping=0;
    d2k_sched *s=d2k_sched_new(&cat,-1,0);assert(s);
    assert(sizeof s->tasks <= SCHED_MAX_TASKS * sizeof(void *));
    assert(s->task_count == 0 && measure_slots(s) == SCHED_MEASURE_SLOTS);
    /* Keep the complete EXCHANGE identity and skip unrelated SHAPE data. */
    d2k_ev exchange={0}, replay;
    saved_exchange saved;
    memset(&exchange,0xa5,offsetof(d2k_ev,shape));
    exchange.kind=D2K_EV_EXCHANGE;
    exchange.server_hello=1;
    save_exchange(&saved,&exchange);
    memset(&replay,0x5a,sizeof replay);
    restore_exchange(&replay,&saved);
    assert(!memcmp(&exchange,&replay,sizeof replay));
    assert(sizeof *s < 2*1024*1024);
    assert(sizeof(task_slot) < 180*1024);
    char overlong[sizeof s->shadow.path + 1];
    memset(overlong,'x',sizeof overlong-1); overlong[sizeof overlong-1]=0;
    for (int i=0; i<3; i++) {
        assert(!d2k_sched_set_shadow(s,"/nonexistent/scheduler-test"));
        shadow_flow_state *previous=s->shadow_flows;
        assert(d2k_sched_set_shadow(s,overlong)==-1 && errno==ENAMETOOLONG);
        assert(previous && previous==s->shadow_flows);
        assert(!d2k_sched_set_shadow(s,NULL) && !s->shadow_flows);
    }
    refuse_allocation = 1;
    errno=0;
    assert(d2k_sched_set_shadow(s,"unused") == -1 && errno==ENOMEM && !s->shadow_flows);
    assert(!d2k_sched_set_shadow(s,NULL));
    for (size_t i = 0; i < SCHED_MAX_TASKS; i++) {
        task *t = task_free_slot(s);
        assert(t && s->task_count == i + 1);
        t->state = T_WATCHING;
    }
    assert(!task_free_slot(s) && !measure_slots(s));
    s->tasks[3]->state = T_FREE;
    assert(task_free_slot(s) == s->tasks[3] && measure_slots(s) == 1);
    refuse_allocation = 0;
    d2k_sched_stun_hook=no_network;
    for(int batch=0;batch<3;batch++) {
        for(int i=0;i<SCHED_MAX_TASKS;i++) {
            task *t=test_task_at(s, i); task_reset(s,t);
            strcpy(t->ip,"192.0.2.1");t->family=4;t->port=3478;
            assert(start_worker(s,t,JOB_STUN)==0);
            /* Аргумент — постоянный слот задачи, а не выделение на каждый
               поток: память не переходит между потоками через malloc/free. */
            assert(last_arg==(void *)&((task_slot *)t)->worker);
        }
        for(int i=0;i<SCHED_MAX_TASKS;i++) join_worker(test_task_at(s, i));
        d2k_diag_counts c=counts(s);
        assert(c.memory.workers_started==(uint64_t)(batch+1)*SCHED_MAX_TASKS);
        assert(c.memory.workers_joined==c.memory.workers_started);
        assert(c.memory.worker_args_allocated==c.memory.worker_args_freed);
        assert(c.memory.worker_args_live==0 && c.memory.worker_args_live_bytes==0);
        assert(c.memory.worker_join_errors==0);
    }
    /* Delay entry of one real pthread to measure an owned, not yet freed,
       argument deterministically. */
    hold_arg=1;assert(!start_worker(s,test_task_at(s, 0),JOB_STUN));
    d2k_diag_counts held=counts(s);
    assert(held.memory.worker_args_live==1);
    assert(held.memory.worker_args_live_bytes==sizeof(worker_arg));
    pthread_mutex_lock(&arg_mu);release_arg=1;pthread_cond_signal(&arg_cv);pthread_mutex_unlock(&arg_mu);
    join_worker(test_task_at(s, 0));hold_arg=0;
    held=counts(s);assert(held.memory.worker_args_live==0 && held.memory.worker_args_live_bytes==0);
    /* Повторный запуск на задаче с живым (завершившимся, но не присоединённым)
       потоком сначала присоединяет прежний: иначе его стек и слот остаются
       навсегда, а аргумент нового потока затирает ещё не прочитанный. */
    release_arg=0;hold_arg=1;
    assert(!start_worker(s,test_task_at(s, 1),JOB_STUN));
    pthread_mutex_lock(&arg_mu);release_arg=1;pthread_cond_signal(&arg_cv);pthread_mutex_unlock(&arg_mu);
    hold_arg=0;
    d2k_diag_counts ov=counts(s);
    assert(!start_worker(s,test_task_at(s, 1),JOB_STUN));
    held=counts(s);
    assert(held.memory.workers_joined==ov.memory.workers_joined+1);
    assert(held.memory.worker_start_while_live==ov.memory.worker_start_while_live+1);
    join_worker(test_task_at(s, 1));
    held=counts(s);
    assert(held.memory.workers_started==held.memory.workers_joined);
    assert(held.memory.worker_args_live==0);
    d2k_diag_counts before=counts(s);
    d2k_sched_spawn_hook=refuse_spawn;
    assert(start_worker(s,test_task_at(s, 0),JOB_STUN)==-1);
    d2k_sched_spawn_hook=NULL;
    d2k_diag_counts after=counts(s);
    assert(after.memory.workers_started==before.memory.workers_started);
    assert(after.memory.worker_args_allocated==before.memory.worker_args_allocated+1);
    assert(after.memory.worker_args_freed==before.memory.worker_args_freed+1);
    assert(after.memory.worker_args_live==0);
    assert(start_worker(s,test_task_at(s, 0),JOB_STUN)==0);
    join_error=EINVAL; join_worker(test_task_at(s, 0)); join_error=0;
    after=counts(s);
    assert(after.memory.worker_join_errors==1);
    assert(after.memory.workers_started==after.memory.workers_joined+1);
    /* The pre-existing behavior clears th_live even on join failure. */
    assert(!test_task_at(s, 0)->th_live);
    hold_arg=1;release_arg=0;
    task *held_task=test_task_at(s,0);
    assert(!start_worker(s,held_task,JOB_STUN));
    pthread_t pending=held_task->th;
    join_error=EBUSY;join_worker(held_task);join_error=0;
    assert(counts(s).memory.worker_args_live==0);
    assert(!pthread_join(pending,NULL));
    hold_arg=0;
    /* Reset must not repopulate cold buffers just to mark descriptors idle. */
    assert(offsetof(task,prop_fd)<4096 && offsetof(task,prop_q)<4096 &&
           offsetof(task,probe_fd)<4096 && offsetof(task,c_fd)<4096 &&
           offsetof(task,ver)+offsetof(d2k_ver_result,fd)<4096);
    task_slot *first=(task_slot *)test_task_at(s,0);
    dirty_byte=&first->worker.trig[0];
    *dirty_byte=0x5a;
    test_task_at(s,1)->port=8080;
    before=counts(s); task_reset(s,test_task_at(s, 0)); after=counts(s);
    assert(!*dirty_byte && test_task_at(s,1)->port==8080);
    *dirty_byte=0x5a;
    assert(after.memory.task_madvise_calls==before.memory.task_madvise_calls+1);
    assert(after.memory.task_madvise_successes==before.memory.task_madvise_successes+1);
    assert(after.memory.task_madvise_requested_bytes>before.memory.task_madvise_requested_bytes);
    assert(after.memory.task_madvise_last_errno==0);
    before=after;page_error=ENOMEM;task_reset(s,test_task_at(s, 0));after=counts(s);
    assert(after.memory.task_madvise_calls==before.memory.task_madvise_calls+1);
    assert(after.memory.task_madvise_successes==before.memory.task_madvise_successes);
    assert(after.memory.task_madvise_requested_bytes>before.memory.task_madvise_requested_bytes);
    assert(after.memory.task_madvise_last_errno==ENOMEM);
    assert(!*dirty_byte && test_task_at(s,1)->port==8080);
    dirty_byte=NULL;
    page_error=0;
    /* Loader allocation is geometric; logical count alone undercounts it.
       Duplicate keys deliberately keep the original local-cap growth policy. */
    char file[]="/tmp/d2k-accounting-catalog-XXXXXX",err[160];
    int fd=mkstemp(file);assert(fd>=0);FILE *f=fdopen(fd,"w");assert(f);
    fputs("{\"boxes\":[{\"id\":\"memory-box\",\"plans\":[{\"id\":\"p\",\"text\":\"x\"}],\"bindings\":[{\"target\":\"a.example\"}],\"bindings\":[{\"target\":\"b.example\"}]}]}",f);
    assert(!fclose(f));assert(!d2k_catalog_load(file,&cat,err,sizeof err));unlink(file);
    after=counts(s);
    assert(cat.cap_boxes==4 && cat.boxes[0].cap_plans==4 && cat.boxes[0].cap_binds==2);
    assert(after.memory.catalog_boxes_bytes==4*sizeof(d2k_cat_box));
    assert(after.memory.catalog_plans_bytes==4*sizeof(d2k_cat_plan));
    assert(after.memory.catalog_bindings_bytes==2*sizeof(d2k_cat_binding));
    cat.boxes[0].n_binds--; /* removal retains the allocation */
    after=counts(s);assert(after.bindings==1);
    assert(after.memory.catalog_bindings_bytes==2*sizeof(d2k_cat_binding));
    assert(box_ensure(&cat,"second-box"));after=counts(s);
    assert(cat.cap_boxes==2 && after.memory.catalog_boxes_bytes==2*sizeof(d2k_cat_box));
    d2k_sched_free(s);d2k_catalog_free(&cat);
    assert(cat.cap_boxes==0);
    puts("worker ownership, join errors, task pages and catalog capacity PASS");
    return 0;
}
