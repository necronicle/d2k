/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Private to sched.c. One low-priority control is independent of the task
 * table. No client has to join it or wait for its slot. The worker receives
 * a copy of its inputs, and never touches history or the catalogue. */
static void *tcp16_run(void *arg) {
    tcp16_job *j=arg;
    d2k_cpuquota_gate();
    d2k_volume_set_cancel(&j->cancel);
    d2k_verify_tcp_pair_set(j->pair?D2K_VOL_MIN_KB*1024u:0);
    if(!__atomic_load_n(&j->cancel,__ATOMIC_ACQUIRE)) {
        int legacy=j->key.shape==D2K_SHAPE_LEGACY;
        j->result=j->path[0]
            ? d2k_sched_vol_path_hook(j->ip,j->key.port,j->key.name,0,legacy,j->hello_wire,
                                      j->mark,j->path)
            : d2k_sched_vol_hook(j->ip,j->key.port,j->key.name,0,legacy,j->hello_wire,j->mark);
    }
    d2k_verify_tcp_pair_set(0);
    d2k_volume_set_cancel(NULL);
    __atomic_store_n(&j->ready,1,__ATOMIC_RELEASE);
    ssize_t ignored=write(j->wake_fd,"w",1);
    (void)ignored;
    return NULL;
}

static int tcp16_busy(d2k_sched *s) {
    return !s->cat || s->synthesis_only || s->sync_active || s->sync_pending ||
        (s->limiter&(MEAS_LIM_CPU|MEAS_LIM_MEM|MEAS_LIM_CT)) ||
        measurements_in_flight(s) || queued_measurements(s) || deferred_pick(s);
}

/* Only the ordinary verifier can change a binding. Never allow a stale direct
 * control to evict an existing solution, including one awaiting recheck. */
static int tcp16_has_solution(d2k_sched *s,const task *t) {
    for(size_t i=0;i<s->cat->n_boxes;i++) {
        const d2k_cat_box *b=s->cat->boxes+i;
        for(size_t k=0;k<b->n_binds;k++) {
            const d2k_cat_binding *bd=b->binds+k;
            if(bd->enabled && !strcmp(bd->kind,"name") && !strcmp(t->name,bd->target) &&
               (bd->transport?bd->transport:6)==6 && (bd->family?bd->family:4)==t->family &&
               d2k_cat_shape_fits(bd->shape,t->trigger_shape))return 1;
        }
    }
    return installed_family_ready(s,t,0,1);
}

/* A control never borrows a live ClientHello from another connection and
 * never resolves a new destination. Re-read local contracts at promotion. */
static task *tcp16_prepare(d2k_sched *s,const tcp16_job *j) {
    const t16_key *k=&j->key;
    if(doh_find(s,k->name) || task_of(s,k->name,6,k->family) ||
       d2k_sched_newchain_owned(s,k->name,6,k->family,k->shape))return NULL;
    task *t=task_free_slot(s);
    if(!t)return NULL;
    task_reset(s,t);
    t->transport=6; t->family=k->family; t->port=k->port; t->trigger_shape=k->shape;
    t->tcp16_generation=j->generation;
    strcpy(t->name,k->name);
    strcpy(t->ip,j->ip);
    if(d2k_hello_from_profile((d2k_shape)k->shape,k->name,t->trig,sizeof t->trig,&t->trig_len) ||
       tcp_hello_kind(t->trig,t->trig_len)!=k->shape) {
        task_reset(s,t);return NULL;
    }
    select_resource_path(s,t);
    /* The same query-free, previously measured path must also be used by
     * the subsequent classifier. A current contract has precedence. */
    if(!t->measure_path[0]) {
        const t16_row *r=t16_find(&s->tcp16->history,k);
        if(r && d2k_resource_path_ok(r->resource))strcpy(t->measure_path,r->resource);
    }
    return t;
}

static int tcp16_promote(d2k_sched *s,const tcp16_job *j) {
    const d2k_vol_result *v=&j->result;
    if(!j->unresolved || v->rx_challenge || v->rx_alert ||
       v->rx_silent_after_handshake || v->rx_from_client)return 0;
    /* A first failure on the opposite leg is not a repeat. A complete
     * response likewise says nothing about an independent outbound ladder. */
    if(v->rx_cut) {
        if(!(j->unresolved&T16_RX) || v->rx_unmeasured || v->rx_direct_complete)return 0;
    } else if(!(j->unresolved&T16_TX) || v->verdict!=D2K_VOL_CUT)return 0;
    task *t=tcp16_prepare(s,j);
    if(!t)return 0;
    /* A short index can supply a public resource during the same volume
     * measurement. Carry its actual path and range, not the initial index.
     * A signed contract cannot switch paths or survive its expiration. */
    const char *measured=v->measured_path[0]?v->measured_path:j->path;
    int changed=strcmp(j->path,measured)!=0;
    if(tcp16_has_solution(s,t) || j->contract!=t->measure_contract ||
       (changed && (j->contract || !d2k_resource_path_ok(measured))) ||
       (strcmp(j->path,t->measure_path) && strcmp(measured,t->measure_path)) ||
       j->hello_wire!=t->trig_len) {
        task_reset(s,t);
        return 0;
    }
    if(changed)strcpy(t->measure_path,measured);
    if(v->range_len)t->measure_range=v->range_len;
    /* The ordinary path consumes the exact measured input once. Neither the
     * control nor its network hint is a successful candidate trial. */
    t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
    t->trigger_planned=D2K_LINK_PLANNED_NO;
    t->fp.method=D2K_FP_METHOD;
    t->rx_volume_only=1;
    t->shape_armed=1;
    t->tcp16_background=1; t->tcp16_measured=1;
    t->vol_measured=*v; t->vol_done=1;
    t->vol_tls12=t->trigger_shape==D2K_SHAPE_LEGACY;
    t->vol_wire=t->trig_len; t->vol_port=t->port;
    strcpy(t->vol_ip,t->ip);
    strcpy(t->vol_path,t->measure_path);
    t->report_id=++s->report_sequence;
    t->report_admitted_ms=s->now_ms;
    say(s,"TCP16 confirmed again, ordinary measurement search=%llu family=%u",
        (unsigned long long)t->report_id,(unsigned)t->family);
    return dispatch_measurement(s,t,s->now_ms);
}

static int tcp16_tick(d2k_sched *s,int64_t now_ms) {
    tcp16_state *st=s->tcp16;
    if(!st)return 0;
    t16_history *h=&st->history;
    tcp16_job *j=&st->job;
    int64_t now=wall_s(s,now_ms);
    if(j->running) {
        if(st->routes_at && __atomic_load_n(&j->ready,__ATOMIC_ACQUIRE))tcp16_refresh(s,now_ms);
        const t16_row *r=t16_find(h,&j->key);
        if(!r || !t16_live(h,r,now) || j->generation!=h->generation[j->key.family==6] ||
           (r->direct && r->direct>=wall_s(s,j->started_ms)) ||
           (r->progress && r->progress>=wall_s(s,j->started_ms)) ||
           (r->checked && r->checked>=wall_s(s,j->started_ms)) || tcp16_busy(s) ||
           task_of(s,j->key.name,6,j->key.family))
            __atomic_store_n(&j->cancel,1,__ATOMIC_RELEASE);
        if(!__atomic_load_n(&j->ready,__ATOMIC_ACQUIRE))return 0;
        pthread_join(j->thread,NULL);
        j->running=0;
        int cancelled=__atomic_load_n(&j->cancel,__ATOMIC_ACQUIRE);
        st->checks++;
        if(cancelled)st->cancelled++;
        if(j->alternate || j->result.tcp_pair!=D2K_PAIR_NONE)st->compared++;
        st->tx_requests+=j->result.tx_request_bytes;
        st->rx_bodies+=j->result.rx_body_bytes;
        if(j->result.probes>0)st->probes+=(unsigned)j->result.probes;
        say(s,"TCP16 control family=%u elapsed_ms=%lld probes=%d cancelled=%d tx=%d rx=%s "
              "pair=%d alternate=%d tx_requests_bytes=%llu rx_bodies_bytes=%llu",
            (unsigned)j->key.family,(long long)(now_ms-j->started_ms),j->result.probes,
            cancelled,j->result.verdict,j->result.rx_challenge?"challenge":
            j->result.rx_silent_after_handshake?"silent":j->result.rx_direct_complete?"passed":
            j->result.rx_cut?"cut":"unknown",j->result.tcp_pair,j->alternate,
            (unsigned long long)j->result.tx_request_bytes,
            (unsigned long long)j->result.rx_body_bytes);
        if(cancelled)return 0;
        const char *path=j->result.measured_path[0]?j->result.measured_path:j->path;
        t16_measure_resource(h,&j->key,&j->result,now,path,j->contract);
        int promoted=tcp16_promote(s,j);
        if(promoted)st->promoted++;
        return promoted;
    }
    if(!h->count || st->poll_at>now_ms || tcp16_busy(s))return 0;
    st->poll_at=now_ms+10000;
    const t16_row *next=t16_next(h,now);
    if(!next)return 0;
    if(st->routes_at) {
        tcp16_refresh(s,now_ms);
        if(!t16_live(h,next,now))return 0;
    }
    memset(j,0,sizeof *j);
    j->key=next->key;
    j->generation=h->generation[j->key.family==6];
    j->started_ms=now_ms;
    j->mark=s->measure_mark;
    j->wake_fd=s->wake[1];
    /* Lease this endpoint, including over a clean restart. A skipped
     * endpoint must never monopolise the queue on the next tick. */
    h->rows[next-h->rows].retry=now+T16_RETRY;
    h->dirty=1;
    if(!inet_ntop(j->key.family==6?AF_INET6:AF_INET,j->key.addr,j->ip,sizeof j->ip))return 0;
    task *t=tcp16_prepare(s,j);
    if(!t)return 0;
    if(!tcp16_has_solution(s,t)) {
        if(t16_recent(next->stall,now,T16_MAX_AGE) ||
           t16_recent(next->rx_cut,now,T16_MAX_AGE))j->unresolved|=T16_RX;
        if(t16_recent(next->tx_cut,now,T16_MAX_AGE))j->unresolved|=T16_TX;
    }
    j->hello_wire=t->trig_len;
    j->contract=t->measure_contract;
    const t16_row *alt=t16_alternate(h,next,now);
    if(alt && !j->contract) {
        j->alternate=1;
        j->unresolved=0;
        strcpy(j->path,alt->resource);
    } else strcpy(j->path,t->measure_path);
    j->pair=j->alternate || next->mixed || next->pair_silent ||
        (next->stall && (next->rx_pass || next->direct)) || next->rx_cut;
    task_reset(s,t);
    pthread_attr_t attr;
    if(pthread_attr_init(&attr))return 0;
    int rc=pthread_attr_setstacksize(&attr,(size_t)1u<<20);
    if(!rc)rc=pthread_create(&j->thread,&attr,tcp16_run,j);
    pthread_attr_destroy(&attr);
    if(rc) { say(s,"TCP16 control unavailable errno=%d",rc); return 0; }
    j->running=1;
    return 1;
}
