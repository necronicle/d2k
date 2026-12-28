/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Private to sched.c. All history updates run in the scheduler after worker
 * completion or from the existing flow sampler, never in packet processing. */
static void tcp16_sample(d2k_sched *s,flow_watch *w,const d2k_ct_info *ci) {
    tcp16_state *st=s->tcp16;
    if(!st || !w->tcp16_shape || w->tcp16_seen==2 || w->passive || w->port ||
       !w->direct_tls || w->execution_id || w->planned==D2K_LINK_PLANNED_YES ||
       w->direct_dropped!=s->dropped_seen || !ci->orig_pkts || !ci->orig_bytes ||
       !ci->tcp_state_known || ci->tcp_state!=D2K_CT_TCP_ESTABLISHED ||
       !ci->counters_known || !counter_reply(6,w->family,ci->reply_bytes,ci->reply_pkts) ||
       w->tcp16_generation!=st->history.generation[w->family==6])return;
    /* Conntrack counts headers and repeats. Require substantial progress past
     * both boundaries. This only replaces a sample, never an application proof. */
    int passed=ci->reply_pkts>=2*D2K_TCP_STALL_FIELD_BUDGET &&
        ci->reply_pkts<=ci->reply_bytes/120u &&
        ci->reply_bytes-ci->reply_pkts*120u>=2*D2K_VOL_MIN_KB*1024u;
    if(!passed && w->tcp16_seen)return;
    uint16_t port=(uint16_t)(w->tuple.dport_be[0]<<8 | w->tuple.dport_be[1]);
    char addr[INET6_ADDRSTRLEN];
    t16_key key;
    if(!inet_ntop(w->family==6?AF_INET6:AF_INET,w->tuple.dst,addr,sizeof addr) ||
       !t16_key_make(&st->history,&key,w->target,addr,port,w->transport,w->family,w->tcp16_shape,0) ||
       doh_find(s,key.name))return;
    int64_t now=wall_s(s,s->now_ms);
    if(passed) {
        const t16_row *r=t16_find(&st->history,&key);
        if(r && t16_affected(r,now) && r->retry<=now)st->suppressed++;
        st->observations++;
    }
    t16_client(&st->history,&key,now,!passed?T16_SEEN:w->tcp16_seen?T16_CONTINUED:T16_PASS);
    w->tcp16_seen=passed?2:1;
}

static void tcp16_refresh(d2k_sched *s,int64_t now_ms) {
    tcp16_state *st=s->tcp16;
    uint64_t id[2];
    t16_read_lines(id);
    if(st->history.line[0]!=id[0] || st->history.line[1]!=id[1]) {
        t16_lines(&st->history,id[0],id[1]);
        size_t live=0;
        int64_t now=(int64_t)time(NULL);
        for(size_t i=0;i<st->history.count;i++)
            if(t16_live(&st->history,&st->history.rows[i],now))live++;
        say(s,"TCP16 line v4=%d v6=%d active=%zu stored=%zu",
            !!id[0],!!id[1],live,st->history.count);
    }
    st->routes_at=now_ms+30000;
}

/* A fresh or read-only controller must not create an empty measurements
 * directory just because the service started. Recheck ownership on write. */
static int tcp16_dir_ready(const char *dir,int create) {
    struct stat info;
    if(lstat(dir,&info)) {
        if(errno!=ENOENT)return 0;
        if(!create)return 1;
        if(mkdir(dir,0700) && errno!=EEXIST)return 0;
        if(lstat(dir,&info))return 0;
    }
    return S_ISDIR(info.st_mode) && info.st_uid==geteuid() && !(info.st_mode&022);
}

void d2k_sched_tcp16_open(d2k_sched *s,const char *catalog,int64_t now_ms) {
    if(!s || s->synthesis_only || s->tcp16 || !catalog || !*catalog)return;
    const char *slash=strrchr(catalog,'/');
    size_t len=slash?(size_t)(slash-catalog+1):0;
    char dir[512];
    if(len+sizeof "measurements/tcp16.v1">sizeof dir)return;
    memcpy(dir,catalog,len);
    strcpy(dir+len,"measurements");
    tcp16_state *st=calloc(1,sizeof *st);
    if(!st) { say(s,"TCP16 history unavailable (memory)"); return; }
    s->tcp16=st;
    if(tcp16_dir_ready(dir,0)) {
        memcpy(st->file,catalog,len);
        strcpy(st->file+len,"measurements/tcp16.v1");
        int count=t16_load(&st->history,st->file,(int64_t)time(NULL));
        if(count<0)say(s,"TCP16 invalid history ignored");
        else st->restored=(unsigned)count;
    } else say(s,"TCP16 in-memory history only");
    tcp16_refresh(s,now_ms);
    st->save_at=now_ms+60000;
}

const t16_history *d2k_sched_tcp16_history(const d2k_sched *s) {
    return s && s->tcp16?&s->tcp16->history:NULL;
}

static void tcp16_flush(d2k_sched *s,int64_t now_ms,int force) {
    tcp16_state *st=s->tcp16;
    if(!st || !st->file[0] || !st->history.dirty || (!force && now_ms<st->save_at))return;
    char dir[sizeof st->file];
    strcpy(dir,st->file);
    char *slash=strrchr(dir,'/');
    if(slash)*slash=0;
    if(slash && tcp16_dir_ready(dir,1) && !t16_save(&st->history,st->file))st->history.dirty=0;
    else if(!st->failures++)say(s,"TCP16 could not save history");
    st->save_at=now_ms+300000;
}

static int tcp16_task_key(const d2k_sched *s,const task *t,t16_key *k) {
    if(!s->tcp16 || t->transport!=6 || t->by_addr || encrypted_dns_task(t) ||
       t->ech_offer || t->ech_replay || t->ech_origin[0] || t->ech_grease ||
       !t->tcp16_generation || t->tcp16_generation!=s->tcp16->history.generation[t->family==6] ||
       (t->trig_len && tcp_hello_kind(t->trig,t->trig_len)!=t->trigger_shape))return 0;
    return t16_key_make(&s->tcp16->history,k,t->name,t->ip,t->port,t->transport,
                        t->family,t->trigger_shape,0);
}

static void tcp16_client_result(d2k_sched *s,const task *t,enum t16_signal result) {
    t16_key k;
    if(!tcp16_task_key(s,t,&k))return;
    if(result==T16_STALL)s->tcp16->stalls++;
    if(result==T16_PROGRESS)s->tcp16->progress++;
    t16_client(&s->tcp16->history,&k,wall_s(s,s->now_ms),result);
}

static void tcp16_measured(d2k_sched *s,task *t,int64_t now_ms) {
    t16_key k;
    if(!s->tcp16 || !t->vol_done || t->tcp16_measured || t->stop || t->snap_stop ||
       strcmp(t->ip,t->vol_ip) || t->vol_port!=t->port || !tcp16_task_key(s,t,&k) ||
       (t->trigger_shape==D2K_SHAPE_LEGACY)!=t->vol_tls12)return;
    t->tcp16_measured=1;
    t16_history *h=&s->tcp16->history;
    int64_t now=wall_s(s,now_ms);
    /* A normal FIN/RST, a challenge or a missing control response alone
     * cannot turn a client endpoint into a failed download. A measured TX
     * cutoff is tracked separately, never as a client RX stall. */
    const d2k_vol_result *v=&t->vol_measured;
    if(!t->tcp16_background && !t->plan_retry && is_late_volume_suspicion(t->trigger_code) &&
       !v->rx_direct_complete && !v->rx_challenge && !v->rx_alert &&
       ((v->rx_cut && !v->rx_silent_after_handshake && !v->rx_unmeasured) ||
        (t->flow_cut_kb>=D2K_VOL_MIN_KB && t->flow_data_retry)))
        tcp16_client_result(s,t,T16_STALL);
    const char *path=t->vol_measured.measured_path[0]?t->vol_measured.measured_path:t->vol_path;
    t16_measure_resource(h,&k,&t->vol_measured,now,path,t->measure_contract);
}

static void tcp16_verified(d2k_sched *s,const task *t,const char *id,int64_t now_ms) {
    t16_key k;
    if(!s->tcp16 || !t->ver_ok || t->partial_finishing || t->ver.budget==D2K_BUDGET_CUT ||
       t->ver.level!=D2K_VER_APPLICATION || t->ver.replay_proof || !t->ver.body_complete ||
       t->ver.name_ok!=1 || t->ver.status<200 || t->ver.status>=300 ||
       t->ver.cloudflare_challenge || t->ver.peer_auth_failed || t->ver.local_limit ||
       t->ver.local_refusal || t->ver.unsupported ||
       !tcp16_task_key(s,t,&k))return;
    unsigned side=t->vol.rx_cut && !t->vol.rx_silent_after_handshake?T16_RX:
        t->vol.verdict==D2K_VOL_CUT && t->ver.budget==D2K_BUDGET_PASSED?T16_TX:0;
    if(side)t16_confirm(&s->tcp16->history,&k,id,side,wall_s(s,now_ms));
}

/* Only aggregate counters go to the live snapshot. Counts are per process,
 * request/body bytes exclude TLS, TCP and protocol framing. */
static void tcp16_write_live(const tcp16_state *st,FILE *f) {
    fprintf(f,"  \"tcp16\":{\"v4\":%d,\"v6\":%d,\"restored\":%u,\"rows\":%zu,"
              "\"direct\":%u,\"stalls\":%u,\"progress\":%u,\"suppressed\":%u,"
              "\"running\":%d,\"checks\":%u,\"probes\":%u,\"cancelled\":%u,"
              "\"comparisons\":%u,\"preferred\":%u,\"promoted\":%u,"
              "\"tx_requests_bytes\":%llu,\"rx_bodies_bytes\":%llu,\"save_errors\":%u},\n",
        !!st->history.line[0],!!st->history.line[1],st->restored,st->history.count,
        st->observations,st->stalls,st->progress,st->suppressed,st->job.running,st->checks,
        st->probes,st->cancelled,st->compared,st->preferred,st->promoted,
        (unsigned long long)st->tx_requests,(unsigned long long)st->rx_bodies,st->failures);
}
