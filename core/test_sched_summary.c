/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Most cases capture a launch. The HTTP retry uses a real thread with stub I/O. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#if defined(__linux__) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include <pthread.h>
#include <poll.h>
static int summary_thread_create(pthread_t *,const pthread_attr_t *,void *(*)(void *),void *);
#define pthread_create summary_thread_create
#define d2k_verify_probe_ech_origin_on summary_ech_probe
#define d2k_verify_doh_on summary_doh_probe
#define d2k_verify_family_page_on summary_doh_confirmation_page
#include "sched.c"
#include "test_task_slots.h"
#undef d2k_verify_doh_on
#undef d2k_verify_family_page_on
#undef d2k_verify_probe_ech_origin_on
#undef pthread_create
#include "d2k_quic_arms.h"
#include "d2k_plantlv.h"

static int capture_spawn, real_spawn;
static worker_arg *captured_worker;
int summary_thread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg) {
    if (real_spawn) return pthread_create(thread,attr,start,arg);
    /* Аргумент — слот задачи (task_slot.worker): не освобождается. */
    if (capture_spawn) { captured_worker = arg; return 0; }
    return EAGAIN;
}

/* Без сети (стенд Astra, ревью rx6): ECH-зонд свидетеля и HTTPS RR подменены. */
static char probed_origin[256];
static int probe_calls;
d2k_ver_result summary_ech_probe(int use_fd, const char *ip, uint16_t port,
    const char *outer, const char *origin, int deadline, size_t wire,
    uint32_t mark, const char *path) {
    (void)use_fd; (void)ip; (void)port; (void)outer;
    (void)deadline; (void)wire; (void)mark; (void)path;
    probe_calls++;
    snprintf(probed_origin, sizeof probed_origin, "%s", origin ? origin : "");
    d2k_ver_result r = {0}; r.fd = -1; return r;
}
static int rr_queries;
static int summary_resolve(const char *name, uint32_t mark, d2k_ech_config *cfg) {
    (void)mark;
    rr_queries++;
    if (!strcmp(name, "bad1.example") || !strcmp(name, "bad2.example")) return -1;
    memset(cfg, 0, sizeof *cfg);
    strcpy(cfg->public_name, "cloudflare-ech.com"); return 0;
}

static int fails;
static char rows[8192];
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"summary:%d: %s\n",__LINE__,#x); fails++; } } while (0)
static void collect(void *ctx, const char *line);
static task *fixture(d2k_sched *s);
static void remember(d2k_sched *s, const d2k_ev *ev);

/* T012 (early-tcp): временное слепое ожидание клиента не должно держать
   задачу праздной все 120 с. Проверяем продолжение исходной классификации
   по свободным ресурсам, приоритет настоящего обмена, отказ запуска,
   истечение, очистку и явное отключение раннего замера. */
static void summary_task_init(task *t, d2k_sched *s, size_t idx,
                              const char *name, uint16_t family) {
    (void)idx;
    memset(t, 0, sizeof *t);
    t->prop_fd = t->prop_q = t->probe_fd = t->ver.fd = t->c_fd = -1;
    snprintf(t->name, sizeof t->name, "%s", name);
    snprintf(t->ip, sizeof t->ip, "%s", family == 6 ? "2001:db8::1" : "10.0.0.1");
    t->port = 443; t->transport = 6; t->family = family;
    t->shape_armed = 1;
    t->trigger_shape = D2K_SHAPE_MODERN;
    t->trigger_planned = D2K_LINK_PLANNED_NO;
    (void)d2k_hello_from_profile(D2K_SHAPE_MODERN, t->name, t->trig,
                                 sizeof t->trig, &t->trig_len);
    t->report_id = ++s->report_sequence;
    t->report_admitted_ms = 100;
    t->started_ms = s->now_ms;
    t->state = T_ASKING;
}

/* Read the actual command. The receiver acknowledges its token, independently
   of what the scheduler kept in its task slot. */
static int early_lease_frame(int fd, const d2k_pf_scope *scope, int cmd, uint8_t *token) {
    uint8_t buf[8192];
    ssize_t n = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
    size_t off = 6 + D2K_PREFLIGHT_LEASE_SCOPE_WIRE_LEN + strlen(scope->name);
    if (n < (ssize_t)(off+16) || (buf[4]*256+buf[5]) != cmd ||
        buf[6]!=scope->family || buf[39]!=scope->shape ||
        memcmp(buf+7,scope->client,16) || memcmp(buf+23,scope->server,16) ||
        memcmp(buf+44,&scope->server_port,2) || memcmp(buf+52,scope->name,strlen(scope->name))) return 0;
    if (cmd == D2K_CMD_DEL_PREFLIGHT_LEASE)
        return n==(ssize_t)(off+16) && !memcmp(buf+off,token,16);
    if(cmd==D2K_CMD_SET_RX_TRIAL && scope->shape==D2K_SHAPE_LEGACY &&
       (n<(ssize_t)(off+22) || buf[off+16]*256+buf[off+17]!=scope->legacy_record_len ||
        memcmp(buf+off+18,"D2KP",4)))return 0;
    memcpy(token,buf+off,16);
    return n>(ssize_t)(off+16) && memcmp(token,(uint8_t[16]){0},16) &&
           (((uint32_t)buf[46]<<24)|((uint32_t)buf[47]<<16)|(buf[48]<<8)|buf[49])==
           (cmd==D2K_CMD_SET_RX_TRIAL && scope->shape==D2K_SHAPE_LEGACY?600000:SCHED_BLIND_CLIENT_WAIT_MS);
}

static const char early_text[] =
    "d2k-plan 1 5\nid 11111111111111111111111111111111\n"
    "proto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n";

static int early_client_fixture(d2k_sched *s,task *t,int peer,d2k_ev *event,int ack) {
    char plan[40]; uint8_t id[D2K_PLAN_ID_LEN];
    plan_ident(early_text,plan,sizeof plan,id);
    t->state=T_CLIENT_WAIT; t->family_reuse=2;
    t->trigger_flow=(d2k_flowkey){.family=t->family,.transport=6,.a_port=49100,.b_port=443};
    int v6=t->family==6;
    inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8::2":"10.0.0.2",t->trigger_flow.a_ip);
    inet_pton(v6?AF_INET6:AF_INET,t->ip,t->trigger_flow.b_ip);
    d2k_pf_scope scope;
    if(!trigger_scope(t,&scope))return 0;
    scope.shape=D2K_SHAPE_MODERN;
    if(blind_bind_install(s,t,early_text,plan,scope.shape,s->now_ms))return 0;
    t->blind_bind_tries=1;
    *event=(d2k_ev){.kind=D2K_EV_EXCHANGE,.transport=6,.family=t->family,
        .low_port=55111,.high_port=443,.planned=D2K_LINK_PLANNED_YES,.seen_types=8,
        .client_side=D2K_CLIENT_SIDE_LOW,.client_shape=scope.shape,.execution_id=901,
        .execution_binding={.kind=D2K_BIND_NAME,.temporary=1,.generation=123,.epoch={8},
                            .family=t->family,.shape=scope.shape}};
    memcpy(event->low_ip,t->trigger_flow.a_ip,16);
    memcpy(event->high_ip,t->trigger_flow.b_ip,16);
    memcpy(event->plan_id,id,sizeof id);
    strcpy(event->name,t->name);
    if(!early_lease_frame(peer,&scope,D2K_CMD_SET_PREFLIGHT_LEASE,event->trial_id))return 0;
    d2k_ev a={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_PREFLIGHT_LEASE,
              .num=ack<0?0:256,.execution_binding=event->execution_binding};
    memcpy(a.trial_id,event->trial_id,16);
    if(ack)d2k_sched_event(s,&a);
    return 1;
}

static void early_tcp_client_wait_cases(void) {
    const char *p=getenv("D2K_PARALLEL_PROPERTIES"), *e=getenv("D2K_EARLY_TCP");
    char *saved_p=p?strdup(p):NULL,*saved_e=e?strdup(e):NULL;
    enum { OFF, OK, V6, BUSY, SPAWN_FAIL, CANCEL, EXPIRE, FAILED_EARLY,
           FAILED_LATE, REPLACED, NO_ACK, BAD_ACK, NO_SLOT, WORKER_DONE,
           LATE_REPLY, NO_REPLY, DIRECT, OLD_SHAPE, NO_SCOPE };
    for(int mode=OFF;mode<=NO_SCOPE;mode++) {
        if(mode==OK) {
            unsetenv("D2K_PARALLEL_PROPERTIES");
            unsetenv("D2K_EARLY_TCP");
        } else {
            setenv("D2K_PARALLEL_PROPERTIES","1",1);
            setenv("D2K_EARLY_TCP",mode==OFF?"0":"1",1);
        }
        int pair[2];
        if(socketpair(AF_UNIX,SOCK_DGRAM,0,pair)){CHECK(0);break;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,pair[0],0x2d);
        CHECK(s && s->parallel_properties && !!early_tcp_active(s)==(mode!=OFF));
        d2k_sched_set_say(s,collect,NULL);rows[0]=0;
        d2k_sched_event_time(s,900);
        task *t=fixture(s);
        summary_task_init(t,s,0,"early-wait.example",mode==V6?6:4);
        d2k_ev ev={0};
        s->meas_limit=3;s->measure_start_seen=0;
        capture_spawn=1;captured_worker=NULL;
        if(mode==OFF || mode==NO_SCOPE) {
            t->state=T_CLIENT_WAIT;
            int rc=blind_bind_install(s,t,early_text,"early-off-plan",D2K_SHAPE_MODERN,s->now_ms);
            CHECK(!t->blind_wait);
            if(mode==OFF) {
                CHECK(!rc && binding_for(s,t->name,6,4));
                t->blind_until_ms=1001;
                (void)d2k_sched_tick(s,1000);
                CHECK(t->state==T_CLIENT_WAIT && !captured_worker);
                (void)d2k_sched_tick(s,1001);
                CHECK(t->state==T_ASKING && captured_worker && !binding_for(s,t->name,6,4));
            } else CHECK(rc && !cat.n_boxes);
            goto finish;
        }
        if(mode==OLD_SHAPE)t->trigger_shape=0;
        if(!early_client_fixture(s,t,pair[1],&ev,mode==NO_ACK?0:mode==BAD_ACK?-1:1)) {
            CHECK(0 && "missing scoped lease");
            goto finish;
        }
        int64_t until=900+SCHED_BLIND_CLIENT_WAIT_MS;
        d2k_pf_scope scope;
        CHECK(trigger_scope(t,&scope));
        scope.shape=D2K_SHAPE_MODERN;
        CHECK(!binding_for(s,t->name,6,t->family));
        if(mode==BUSY) {
            for(size_t i=1;i<=3;i++) {
                task *o=test_task_at(s,i);summary_task_init(o,s,i,"busy.example",4);o->th_live=1;
            }
        }
        if(mode==NO_SLOT)s->measure_start_seen=1,s->last_measure_start_ms=999;
        if(mode==SPAWN_FAIL)capture_spawn=0;
        (void)d2k_sched_tick(s,1000);
        if(mode==BUSY || mode==SPAWN_FAIL || mode==NO_SLOT) {
            CHECK(t->state==T_CLIENT_WAIT && t->blind_wait && !captured_worker);
            CHECK(t->blind_until_ms==until);
            for(size_t i=1;i<=3 && mode==BUSY;i++)test_task_at(s,i)->th_live=0;
            capture_spawn=1;
            /* NO_SLOT exercises the gap between starts. A second sample
               of real runner load could change it to 45 s mid-test. */
            d2k_sched_cpu_fn saved_cpu=d2k_sched_cpu_hook;
            if(mode==NO_SLOT)d2k_sched_cpu_hook=NULL;
            (void)d2k_sched_tick(s,mode==BUSY?until:4000);
            d2k_sched_cpu_hook=saved_cpu;
            CHECK(t->state==T_ASKING && captured_worker && captured_worker->t==t);
            CHECK(!!t->blind_wait==(mode!=BUSY));
            goto finish;
        }
        CHECK(t->state==T_ASKING && t->job==JOB_CLASSIFY && t->th_live && captured_worker);
        CHECK(t->family_reuse==3 && t->skip_volume_once==1);
        captured_worker=NULL;
        (void)d2k_sched_tick(s,1005);
        CHECK(!captured_worker);
        if(mode==BAD_ACK) {CHECK(!t->blind_wait && !s->confirms);goto finish;}
        CHECK(t->blind_wait && t->blind_until_ms==until);
        if(mode==CANCEL || mode==EXPIRE) {
            if(mode==EXPIRE) {
                (void)d2k_sched_tick(s,until);
                CHECK(!captured_worker && t->state==T_ASKING && t->job==JOB_CLASSIFY);
            } else { t->th_live=0;task_reset(s,t); }
            CHECK(!t->blind_wait && !s->confirms);
            CHECK(early_lease_frame(pair[1],&scope,D2K_CMD_DEL_PREFLIGHT_LEASE,ev.trial_id));
            goto finish;
        }
        if(mode==LATE_REPLY || mode==NO_REPLY || mode==DIRECT) {
            t->th_live=0; t->res_ready=1;
            t->res.verdict=mode==DIRECT?D2K_V_CLEAR:D2K_V_INCONCLUSIVE;
            (void)d2k_sched_tick(s,1006);
            if(mode==DIRECT) {
                CHECK(!t->blind_wait && !s->confirms && t->state!=T_CLIENT_WAIT);
                goto finish;
            }
            CHECK(t->state==T_CLIENT_WAIT && t->blind_wait && !t->report_closed);
            CHECK(!cooldown_find(s,t->name,6,t->family));
            if(mode==NO_REPLY) {
                (void)d2k_sched_tick(s,until);
                CHECK(!captured_worker && !t->blind_wait && t->state==T_RESTING);
                CHECK(t->report_closed && cooldown_find(s,t->name,6,t->family));
                goto finish;
            }
        }
        if(mode==FAILED_EARLY || mode==FAILED_LATE) {
            t->th_live=0;
            task_finish_unsuccessful(s,t,1006,1);
            CHECK(t->state==T_CLIENT_WAIT && t->blind_wait && !t->report_closed);
            if(mode==FAILED_LATE) {
                (void)d2k_sched_tick(s,until);
                CHECK(!captured_worker && !t->blind_wait && t->state!=T_CLIENT_WAIT);
                goto finish;
            }
        }
        if(mode==REPLACED) {
            CHECK(!bind_confirmed(&cat,"new-box","other",early_text,"tls",t->name,"name",
                6,t->family,t->trigger_shape,0,D2K_VERBY_PROBE,D2K_INPUT_CLIENT,999,NULL,NULL,NULL));
        }
        if(mode==WORKER_DONE)t->th_live=0;
        s->now_ms=1007;
        remember(s,&ev);
        ev.name[0]=0;
        if(mode==OK) {
            for(int i=0;i<10;i++) {
                d2k_ev bad=ev;
                if(i==0) bad.execution_binding.generation++;
                if(i==1) bad.execution_binding.epoch[0]++;
                if(i==2) bad.trial_id[0]^=1;
                if(i==3) bad.plan_id[0]^=1;
                if(i==4) bad.high_port++;
                if(i==5) bad.client_shape=D2K_SHAPE_LEGACY;
                if(i==6) bad.low_ip[3]++;
                if(i==7) bad.family=6;
                if(i==8) bad.execution_id=0;
                if(i==9) bad.high_ip[3]++;
                d2k_sched_event(s,&bad);
                CHECK(!s->confirms && t->blind_wait && !t->stop);
            }
        }
        d2k_sched_event(s,&ev);
        if(mode==REPLACED || mode==NO_ACK) {
            CHECK(!s->confirms && !t->stop);
            if(mode==REPLACED) {
                const d2k_cat_binding *b=binding_for(s,t->name,6,t->family);
                CHECK(b && !strcmp(b->plan_id,"other") && b->successes==1);
            }
            goto finish;
        }
        CHECK(s->confirms==1 && !t->blind_wait);
        CHECK(early_lease_frame(pair[1],&scope,D2K_CMD_DEL_PREFLIGHT_LEASE,ev.trial_id));
        if(t->th_live)CHECK(t->state==T_RX_DRAIN && t->blind_drain && t->stop);
        d2k_sched_event(s,&ev);
        t->th_live=0;
        (void)d2k_sched_tick(s,1010);
        CHECK(s->confirms==1 && t->state==T_WATCHING && !t->blind_drain);
        const d2k_cat_binding *b=binding_for(s,t->name,6,t->family);
        CHECK(b && b->successes==1 && b->verified_by==D2K_VERBY_CLIENT);
        task_reset(s,t);
        CHECK(binding_for(s,"early-wait.example",6,mode==V6?6:4));
finish:
        t->th_live=0;capture_spawn=0;captured_worker=NULL;
        d2k_sched_free(s);d2k_catalog_free(&cat);
        close(pair[0]);close(pair[1]);
    }
    if(saved_p){setenv("D2K_PARALLEL_PROPERTIES",saved_p,1);free(saved_p);}
    else unsetenv("D2K_PARALLEL_PROPERTIES");
    if(saved_e){setenv("D2K_EARLY_TCP",saved_e,1);free(saved_e);}
    else unsetenv("D2K_EARLY_TCP");
}

/* T013 (early-tcp): кандидат, подтверждённый на другом семействе, рано
   передаётся только в уже идущий поиск того же имени/формы/порта и только
   проверяется на своём адресе. Общий own_first_plans не расширяется. */
static void early_tcp_candidate_cases(void) {
    const char *old_p = getenv("D2K_PARALLEL_PROPERTIES");
    const char *old_e = getenv("D2K_EARLY_TCP");
    char *saved_p = old_p ? strdup(old_p) : NULL;
    char *saved_e = old_e ? strdup(old_e) : NULL;
    setenv("D2K_PARALLEL_PROPERTIES", "1", 1);
    setenv("D2K_EARLY_TCP", "1", 1);
    const char *plan_text =
        "d2k-plan 1 5\nid 22222222222222222222222222222222\n"
        "proto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n";

    /* (1) Положительный ход: IPv6 подтвердил план, идущий поиск IPv4
       прерывается и проверяет только кандидата на своём адресе. */
    for (int withdrawn = 0; withdrawn <= 2; withdrawn++) {
        d2k_catalog cat = {0};
        d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
        d2k_sched_set_say(s, collect, NULL);
        rows[0] = '\0';
        task *src = fixture(s);
        summary_task_init(src, s, 0, "early-cand.example", 6);
        src->state = T_VERIFY; src->trial_installed = 1;
        src->next_plan = src->n_plans = 1;
        snprintf(src->plans[0], sizeof src->plans[0], "%s", plan_text);
        src->ver.fd = -1; src->ver.level = D2K_VER_APPLICATION;
        src->ver.status = 200; src->ver.body_complete = 1;
        src->ver.name_ok = 1; src->ver.negotiated_tls = 1;
        src->ver.budget = D2K_BUDGET_PASSED;
        src->ver_ok = 1; src->trial_shape = D2K_SHAPE_MODERN;
        src->trial_ack_id[0] = 1; src->verify_ack_seen = 1;
        task *dst = test_task_at(s, 1);
        summary_task_init(dst, s, 1, "early-cand.example", 4);
        dst->th_live = 1; dst->job = JOB_CLASSIFY;
        dst->report_id = 501; dst->started_ms = 900;
        dst->own_first = 0;
        verify_confirm(s, src, 1000);
        CHECK(src->state == T_WATCHING && cat.n_boxes == 1);
        CHECK(dst->early_cand_valid);
        CHECK(!dst->yield_to_own_plan && !dst->stop);
        g_progress_sink = (progress_sink){s, dst};
        note_early_silence();
        g_progress_sink = (progress_sink){0};
        (void)d2k_sched_tick(s, 1000);
        CHECK(dst->yield_to_own_plan == 1 && dst->stop == 1);
        /* Общий фильтр собственных планов не расширен на другое семейство. */
        CHECK(own_first_plans(s, dst, 0) == 0);
        CHECK(binding_for(s, "early-cand.example", 6, 4) == NULL);
        /* Останавливаем «воркер» и отдаём результат: кандидат уходит в
           планирование, но подтверждения на своём семействе ещё нет. */
        dst->th_live = 0;
        dst->res_ready = 1;
        dst->res.verdict = D2K_V_INCONCLUSIVE;
        strcpy(dst->res.reason, "обрыв");
        dst->res.repeats = 1;
        dst->res.qtrace[0].label[0] = 'q';
        dst->res.qtrace[0].answered = 1;
        dst->res.qtrace[0].sent = 1;
        if (withdrawn) {
            /* Catalog synchronization may retire a candidate between the
               stop request and the worker publishing its partial answer. */
            if (withdrawn == 1) cat.boxes[0].plans[0].enabled = 0;
            else dst->early_cand_until_ms = 1001;
            capture_spawn = 1; captured_worker = NULL;
            (void)d2k_sched_tick(s, 1001);
            CHECK(dst->state == T_ASKING && dst->job == JOB_CLASSIFY && captured_worker);
            CHECK(dst->report_id == 501 && !dst->report_closed && !dst->early_cand_valid);
            CHECK(!dst->n_plans && dst->seed.props_valid && dst->seed_use);
            dst->th_live = 0; capture_spawn = 0; captured_worker = NULL;
            task_reset(s, src); task_reset(s, dst);
            d2k_sched_free(s); d2k_catalog_free(&cat);
            continue;
        }
        (void)d2k_sched_tick(s, 1001);
        CHECK(dst->state == T_PLANNING && dst->own_first == 2);
        CHECK(dst->n_plans == 1 && !strcmp(dst->plans[0], plan_text));
        CHECK(!dst->early_cand_valid && dst->early_cand_search == 0);
        CHECK(binding_for(s, "early-cand.example", 6, 4) == NULL);
        CHECK(dst->plan_boxes[0][0] != '\0');
        /* Ответы вопросов прерванного прогона сохранены для продолжения. */
        CHECK(dst->seed.props_valid == 1 && dst->seed.props_repeats == 1);
        /* При неудаче кандидата полный замер продолжается тем же входом. */
        dst->own_probed = 1;
        uint64_t input = dst->seed_input;
        capture_spawn = 1; captured_worker = NULL;
        own_first_continue(s, dst);
        CHECK(dst->seed_use == 1 && dst->seed_input == input);
        CHECK(dst->seed.props_valid == 1 && dst->seed.props_repeats == 1);
        CHECK(dst->own_first == 3);
        dst->th_live = 0; capture_spawn = 0; captured_worker = NULL;
        task_reset(s, src); task_reset(s, dst);
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }

    /* (2) Изоляция опытов и явное отключение раннего замера. */
    enum { DIFF_NAME, DIFF_PORT, DIFF_SHAPE, SAME_FAMILY, OLD_DEADLINE, FLAG_OFF, QUIC, PARTIAL, CUT };
    for (int mode = DIFF_NAME; mode <= CUT; mode++) {
        d2k_catalog cat = {0};
        d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
        d2k_sched_set_say(s, collect, NULL);
        task *src = fixture(s);
        summary_task_init(src, s, 0, "early-neg.example", 6);
        src->state = T_VERIFY; src->trial_installed = 1;
        src->next_plan = src->n_plans = 1;
        snprintf(src->plans[0], sizeof src->plans[0], "%s", plan_text);
        src->ver.fd = -1; src->ver.level = D2K_VER_APPLICATION;
        src->ver.status = 200; src->ver.body_complete = 1;
        src->ver.name_ok = 1; src->ver.negotiated_tls = 1;
        src->ver.budget = D2K_BUDGET_PASSED;
        src->ver_ok = 1; src->trial_shape = D2K_SHAPE_MODERN;
        src->trial_ack_id[0] = 1; src->verify_ack_seen = 1;
        if (mode == QUIC) {
            src->transport = 17; src->family = 6;
            src->trigger_shape = D2K_LINK_SHAPE_QUIC;
        }
        task *dst = test_task_at(s, 1);
        summary_task_init(dst, s, 1, "early-neg.example", 4);
        dst->th_live = 1; dst->job = JOB_CLASSIFY;
        dst->report_id = 502; dst->started_ms = 900;
        if (mode == DIFF_NAME) strcpy(dst->name, "other-neg.example");
        if (mode == DIFF_PORT) dst->port = 8443;
        if (mode == DIFF_SHAPE) {
            (void)d2k_hello_from_profile(D2K_SHAPE_LEGACY, dst->name,
                                         dst->trig, sizeof dst->trig, &dst->trig_len);
            dst->trigger_shape = D2K_SHAPE_LEGACY;
        }
        if (mode == SAME_FAMILY) {
            dst->family = 6;
            snprintf(dst->ip, sizeof dst->ip, "2001:db8::1");
            dst->started_ms = 900;
        }
        if (mode == OLD_DEADLINE) {
            dst->started_ms = 1000 - SCHED_TASK_LIFE_MS - 1;
        }
        if (mode == FLAG_OFF) { s->early_tcp = 0; }
        if (mode == PARTIAL) src->partial_finishing = 1;
        if (mode == CUT) src->ver.budget = D2K_BUDGET_CUT;
        verify_confirm(s, src, 1000);
        CHECK(src->state == T_WATCHING);
        CHECK(!dst->early_cand_valid);
        if (mode == SAME_FAMILY) {
            /* Своё семейство идёт прежним путём own_first_plans, не T013. */
            CHECK(dst->yield_to_own_plan == 1 && dst->stop == 1);
            CHECK(own_first_plans(s, dst, 0) > 0);
        } else {
            CHECK(dst->yield_to_own_plan == 0 && dst->stop == 0);
            CHECK(own_first_plans(s, dst, 0) == 0);
        }
        task_reset(s, src); task_reset(s, dst);
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }

    /* (3) Прямая база ответила «рукопожатие режется» — кандидат с другого
       семейства проверяется; без основания — не проверяется. */
    enum { DIRECT_CLEAR, DIRECT_BLOCKED, DISABLED, RECHECK, EXPIRED, NEW_SEARCH };
    for (int mode = DIRECT_CLEAR; mode <= NEW_SEARCH; mode++) {
        int blocked = mode != DIRECT_CLEAR;
        d2k_catalog cat = {0};
        d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
        d2k_sched_set_say(s, collect, NULL);
        task *src = fixture(s);
        summary_task_init(src, s, 0, "early-base.example", 6);
        src->state = T_VERIFY; src->trial_installed = 1;
        src->next_plan = src->n_plans = 1;
        snprintf(src->plans[0], sizeof src->plans[0], "%s", plan_text);
        src->ver.fd = -1; src->ver.level = D2K_VER_APPLICATION;
        src->ver.status = 200; src->ver.body_complete = 1;
        src->ver.name_ok = 1; src->ver.negotiated_tls = 1;
        src->ver.budget = D2K_BUDGET_PASSED;
        src->ver_ok = 1; src->trial_shape = D2K_SHAPE_MODERN;
        src->trial_ack_id[0] = 1; src->verify_ack_seen = 1;
        task *dst = test_task_at(s, 1);
        summary_task_init(dst, s, 1, "early-base.example", 4);
        dst->th_live = 1; dst->job = JOB_CLASSIFY;
        dst->report_id = 503; dst->started_ms = 900;
        dst->own_first = 1;
        verify_confirm(s, src, 1000);
        CHECK(dst->early_cand_valid && !dst->yield_to_own_plan);
        if (mode == DISABLED) cat.boxes[0].plans[0].enabled = 0;
        if (mode == RECHECK) cat.boxes[0].binds[0].recheck_since = 1;
        if (mode == EXPIRED) dst->early_cand_until_ms = 1001;
        if (mode == NEW_SEARCH) dst->report_id++;
        dst->th_live = 0;
        dst->res_ready = 1;
        dst->res.verdict = D2K_V_INCONCLUSIVE;
        dst->res.base_blocked = blocked;
        dst->res.base.valid = 1;
        dst->res.base.pass = blocked ? 0 : 3;
        dst->res.base.fail = blocked ? 3 : 0;
        capture_spawn = 1; captured_worker = NULL;
        (void)d2k_sched_tick(s, 1001);
        if (mode == DIRECT_BLOCKED) {
            CHECK(dst->state == T_PLANNING && dst->own_first == 2);
            CHECK(dst->n_plans == 1 && !strcmp(dst->plans[0], plan_text));
            CHECK(!dst->early_cand_valid);
        } else {
            CHECK(!dst->early_cand_valid);
            CHECK(dst->state != T_PLANNING || dst->own_first != 2 ||
                  dst->n_plans == 0 || strcmp(dst->plans[0], plan_text));
        }
        if (dst->th_live) dst->th_live = 0;
        capture_spawn = 0; captured_worker = NULL;
        task_reset(s, src); task_reset(s, dst);
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }

    if (saved_p) { setenv("D2K_PARALLEL_PROPERTIES", saved_p, 1); free(saved_p); }
    else unsetenv("D2K_PARALLEL_PROPERTIES");
    if (saved_e) { setenv("D2K_EARLY_TCP", saved_e, 1); free(saved_e); }
    else unsetenv("D2K_EARLY_TCP");
}

static void collect(void *ctx, const char *line) {
    (void)ctx;
    size_t used = strlen(rows);
    snprintf(rows + used, sizeof rows - used, "%s\n", line);
}
/* ЗАДАЧА 26: подменённая проба объёма. Мерить по «/» (или по устаревшему
   свидетелю привязки) нечем — завершённый 403 на 243 байта; обрыв даёт ТОЛЬКО
   путь, который уже наблюдался у этой цели (vol_cut_path). Проба в сеть не
   ходит: предмет проверки — какой путь спрашивает планировщик. */
static const char *vol_cut_path;
static const char *vol_challenge_path;
static const char *vol_silent_path;
static char vol_asked[4][512];
static int vol_asks;
static d2k_vol_result vol_answer_for(const char *path) {
    d2k_vol_result r;
    memset(&r, 0, sizeof r);
    if (vol_asks < 4) snprintf(vol_asked[vol_asks], sizeof vol_asked[0], "%s", path ? path : "");
    vol_asks++;
    r.verdict = D2K_VOL_PASSED;
    r.at_kb = 40;
    if (path && vol_silent_path && !strcmp(path, vol_silent_path)) {
        r.rx_cut = r.rx_wire_basis = r.rx_silent_after_handshake = 1;
    } else if (path && vol_challenge_path && !strcmp(path, vol_challenge_path)) {
        r.rx_challenge=1;
        r.rx_unmeasured=1;
        snprintf(r.rx_reason, sizeof r.rx_reason, "identity-1 HTTP 403 challenge 3251/5164 complete=0");
    } else if (path && vol_cut_path && !strcmp(path, vol_cut_path)) {
        r.rx_cut = 1; r.rx_compressed_complete = 1; r.rx_at_kb = 15;
        r.range_len = d2k_volume_range_for_path(path);
        snprintf(r.measured_path, sizeof r.measured_path, "%s", path);
        snprintf(r.rx_reason, sizeof r.rx_reason, "обрыв 15985/15968, gzip завершился");
    } else {
        /* МЕРИТЬ БЫЛО НЕЧЕМ: ответ завершён и меньше полосы. Это НЕ парное
           отрицательное измерение (см. rx_short в d2k_volume.h). */
        r.rx_short = 1; r.rx_short_bytes = 243;
        snprintf(r.rx_reason, sizeof r.rx_reason, "HTTP 403, тело 243/243, complete=1");
    }
    return r;
}
static d2k_vol_result stub_vol_path(const char *ip, uint16_t port, const char *sni,
    int plain, int tls12, size_t wire, uint32_t mark, const char *path) {
    (void)ip; (void)port; (void)sni; (void)plain; (void)tls12; (void)wire; (void)mark;
    return vol_answer_for(path);
}
static d2k_vol_result stub_vol_root(const char *ip, uint16_t port, const char *sni,
    int plain, int tls12, size_t wire, uint32_t mark) {
    (void)ip; (void)port; (void)sni; (void)plain; (void)tls12; (void)wire; (void)mark;
    return vol_answer_for("");
}

static task *fixture(d2k_sched *s) {
    task *t = test_task_at(s, 0);
    memset(t, 0, sizeof *t);
    t->prop_fd = t->prop_q = t->probe_fd = t->ver.fd = t->c_fd = -1;
    strcpy(t->name, "summary.example");
    strcpy(t->ip, "127.0.0.1");
    t->port = 443; t->transport = 6; t->family = 4;
    t->shape_armed = 1;
    t->report_id = ++s->report_sequence;
    t->report_admitted_ms = 100;
    t->state = T_QUEUED;
    t->queued_ms = 800;
    t->report_queue_ms = 50; /* an earlier queue, then shape wait */
    s->now_ms = 900; s->clock_seen = 1;
    rows[0] = 0;
    return t;
}
/* Поле 17.10.2026, router-round RR3-fix2-1: свидетель ECH romfea.gr стоит за
   Cloudflare challenge. Под планом рукопожатие с принятым ECH прошло, сервер
   свидетеля ответил своей challenge-страницей — и cloudflare-ech.com получил
   60-минутную антибот-паузу: Chrome с ECH не открыл ни одного CF-сайта.
   Свидетель доказывает только проход ECH через коробку; полный HTTP-ответ его
   сервера через принятый ECH — это доказательство, а не антибот цели. */
static void ech_witness_challenge_is_transport_proof(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "romfea.gr");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.level = D2K_VER_CHALLENGE; t->ver.cloudflare_challenge = 1;
    t->ver.ech_accepted = 1; t->ver.name_ok = 1; t->ver.body_complete = 1; t->ver.status = 403;
    CHECK(ech_witness_transport_proof(t) == 1);
    t->ver.ech_accepted = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* ECH не принят — прохода нет */
    t->ver.ech_accepted = 1; t->ver.body_complete = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* ответ не полный */
    t->ver.body_complete = 1; t->ver.name_ok = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* чужое имя сертификата */
    t->ver.name_ok = 1; strcpy(t->ech_origin, "cloudflare-ech.com");
    CHECK(ech_witness_transport_proof(t) == 0);  /* без свидетеля challenge — цели */
    strcpy(t->ech_origin, "romfea.gr"); t->ech_offer = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* не ECH — обычный challenge */
    t->ech_offer = 1; t->ech_replay = 1;
    CHECK(ech_witness_transport_proof(t) == 0);  /* повтор байтов клиента — иной путь */
    t->ech_replay = 0; t->ver.level = D2K_VER_HANDSHAKE; t->ver.cloudflare_challenge = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* рукопожатие без ответа — не проход */
    task_reset(s, t);
}

/* Поле 17.10.2026, RR3-ech1-1: под планами из перебора рукопожатие с принятым
   ECH проходит, свидетель kinozal.me отвечает 200, а тело обрывается около
   21 КБ — объёмный обрыв. Его надо считать измеренным RX-обрывом и включать
   лестницу белого имени, иначе кандидаты кончаются без плана. */
static void ech_witness_body_cut_is_rx_cut(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "kinozal.me");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.level = D2K_VER_TRANSPORT; t->ver.ech_accepted = 1; t->ver.name_ok = 1;
    t->ver.status = 200; t->ver.body_bytes = 21300; t->ver.body_expected = 0;
    t->ver.body_complete = 0; t->ver.body_framing_valid = 1;
    CHECK(ech_witness_rx_cut(t) == 1);
    t->ver.local_limit = 1;
    CHECK(ech_witness_rx_cut(t) == 0);
    t->ver.local_limit = 0;
    t->ver.body_complete = 1;
    CHECK(ech_witness_rx_cut(t) == 0);   /* тело целиком — обрыва нет */
    t->ver.body_complete = 0; t->ver.body_bytes = 900;
    CHECK(ech_witness_rx_cut(t) == 0);   /* 900 байт — не объёмный обрыв */
    t->ver.body_bytes = 21300; t->ver.ech_accepted = 0;
    CHECK(ech_witness_rx_cut(t) == 0);   /* ECH не принят */
    t->ver.ech_accepted = 1; t->ver.status = 0;
    CHECK(ech_witness_rx_cut(t) == 0);   /* HTTP не разобран */
    t->ver.status = 200; strcpy(t->ech_origin, "cloudflare-ech.com");
    CHECK(ech_witness_rx_cut(t) == 0);   /* без свидетеля */
    task_reset(s, t);
}

/* The same 16 KiB prefix can end at the peer or at the reader's chunk
   extension limit. Only the former may change the next measurement. */
static void ech_witness_reader_limit(d2k_sched *s) {
    for (int limited = 0; limited <= 1; limited++) {
        task *t = fixture(s);
        strcpy(t->name, "cover.test");
        strcpy(t->ech_origin, "echo.test");
        t->ech_offer = 1;
        strcpy(t->plans[0], "tcp split pos=1");
        t->n_plans = t->next_plan = 1;
        t->ver.level = D2K_VER_HANDSHAKE;
        t->ver.negotiated_tls = 0x0304;
        t->ver.ech_accepted = t->ver.name_ok = 1;
        t->ver.status = 200;
        t->ver.body_bytes = 16384;
        t->ver.body_framing_valid = 1;
        t->ver.body_chunked = t->ver.local_limit = limited;
        t->ver.body_has_length = !limited;
        t->ver.body_expected = limited ? 0 : 32768;
        t->ver.local_port = 55001;
        inet_pton(AF_INET, "127.0.0.2", t->ver.local_ip4);
        t->ver_seen = 1;
        d2k_flowkey *f = &t->ver_early[0];
        f->family = 4; f->transport = 6;
        f->a_port = t->ver.local_port; f->b_port = t->port;
        memcpy(f->a_ip, t->ver.local_ip4, 4);
        inet_pton(AF_INET, t->ip, f->b_ip);
        t->state = T_VERIFY; t->res_ready = 1;
        (void)d2k_sched_tick(s, 900);
        CHECK(!t->ver_ok);
        CHECK(t->vol.rx_cut == !limited);
        CHECK(t->vol.rx_at_kb == (limited ? 0 : 16));
        if (limited) CHECK(!t->rx_volume_candidate_pending);
        task_reset(s, t);
    }
}

/* Поле 17.10.2026, LR-rx4-1: свидетель romfea.gr отвечает через принятый ECH
   страницей проверки Cloudflare (403, 3,6 КБ). Проход ECH она доказывает, а
   обрыв на ~16 КБ на ней не случится: план перебора, снимающий только
   рукопожатие, подтверждался, и Chrome резался у шести сайтов.
   mode 0 — в списке есть другой свидетель (kinozal.me): тот же кандидат,
   следующего свидетеля выберет рабочий поток VERIFY; отчёт поиска открыт,
   список и курсор кандидатов те же (ревью Astra п.1, п.3);
   mode 1 — другого нет; mode 2 — другой тоже отвечал проверкой: ни
   подтверждения, ни паузы, кандидат не измерен (ревью Astra п.2). */
static void ech_challenge_witness(d2k_sched *s, int mode) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "romfea.gr");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    strcpy(t->ech_witnesses[t->ech_witness_count++], "romfea.gr");
    ech_rr_store(s, "romfea.gr", 1, "cloudflare-ech.com");
    if (mode != 1) {
        strcpy(t->ech_witnesses[t->ech_witness_count++], "kinozal.me");
        ech_rr_store(s, "kinozal.me", 1, "cloudflare-ech.com");
    }
    if (mode == 2) ech_chal_add(s, "kinozal.me");
    snprintf(t->plans[0], sizeof t->plans[0], "%s", "tcp split pos=1");
    snprintf(t->plans[1], sizeof t->plans[1], "%s", "tcp split pos=2");
    t->n_plans = 2; t->next_plan = 1;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.fd = -1;
    t->ver.level = D2K_VER_CHALLENGE; t->ver.cloudflare_challenge = 1;
    t->ver.ech_accepted = 1; t->ver.name_ok = 1; t->ver.body_complete = 1; t->ver.status = 403;
    t->state = T_VERIFY; t->res_ready = 1;
    s->sync_pending = 0;
    capture_spawn = 1;
    (void)d2k_sched_tick(s, 900);
    capture_spawn = 0;
    t->th_live = 0; /* подменённое создание: потока нет, не присоединять */
    CHECK(strstr(rows, "ПОДТВЕРЖДЕНО") == NULL);
    CHECK(strstr(rows, "проход ECH через коробку доказан") == NULL);
    CHECK(strstr(rows, "антибот-ответ") == NULL);
    CHECK(ech_chal_has(s, "romfea.gr"));
    if (mode == 0) {
        CHECK(strstr(rows, "тот же кандидат проверяю через другого свидетеля") != NULL);
        CHECK(t->ech_reselect == 1);
        /* Тот же кандидат: курсор вернулся на него, установка — следующим тактом. */
        CHECK(t->n_plans == 2 && t->next_plan == 0 && t->state == T_PLANNING);
        CHECK(!strcmp(t->plans[0], "tcp split pos=1") && !strcmp(t->plans[1], "tcp split pos=2"));
        CHECK(!t->report_closed);
        rows[0] = 0;
        search_report(s, t, 901, "probe-confirmed", "property",
                      "кандидат подтверждён собственным зондом на проводе");
        CHECK(strstr(rows, "outcome=probe-confirmed") != NULL);
    } else {
        CHECK(strstr(rows, "через другого свидетеля") == NULL);
        /* Проверять объём нечем: кандидаты не оцениваются, поиск закрыт
           неубедительным (ревью Astra R2), без паузы антибота. */
        CHECK(strstr(rows, "объём ответа измерить нечем") != NULL);
        CHECK(strstr(rows, "outcome=inconclusive") != NULL);
        CHECK(!t->ech_reselect);
    }
    if (fails) fprintf(stderr, "%s\n", rows);
    memset(s->ech_chal, 0, sizeof s->ech_chal);
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

/* Ревью Astra rx6: следующего свидетеля выбирает рабочий поток VERIFY по
   необходимости; исключение — по результату (RR не та, страница проверки),
   не по счёту. mode 0 — подходящий третий после двух неподходящих; mode 1 —
   подходящих не осталось: зонда нет, кандидат не измерен. */
static void verify_reselects_witness(d2k_sched *s, int mode) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "primary.example");
    t->transport = 6; t->ech_offer = 1; t->ech_reselect = 1; t->job = JOB_VERIFY;
    strcpy(t->ech_witnesses[t->ech_witness_count++], "primary.example");
    ech_rr_store(s, "primary.example", 1, t->name);
    ech_chal_add(s, "primary.example");
    strcpy(t->ech_witnesses[t->ech_witness_count++], "bad1.example");
    strcpy(t->ech_witnesses[t->ech_witness_count++], "bad2.example");
    if (mode == 0) strcpy(t->ech_witnesses[t->ech_witness_count++], "third.example");
    rr_queries = 0; probe_calls = 0; probed_origin[0] = 0;
    d2k_sched_ech_resolve_hook = summary_resolve;
    worker_arg *arg = calloc(1, sizeof *arg);
    arg->s = s; arg->t = t; arg->use_fd = -1;
    worker_run(arg);free(arg);
    CHECK(!t->ech_reselect);
    if (mode == 0) {
        CHECK(probe_calls == 1 && !strcmp(probed_origin, "third.example"));
        CHECK(!strcmp(t->ech_origin, "third.example"));
        CHECK(rr_queries == 3);
    } else {
        CHECK(probe_calls == 0);
        CHECK(!strcmp(t->ech_origin, "primary.example"));
        CHECK(t->ver.level == D2K_VER_HANDSHAKE && strstr(t->ver.reason, "не осталось"));
        /* The next candidate has the same task but no reselect flag. */
        worker_arg *next = calloc(1, sizeof *next);
        next->s = s; next->t = t; next->use_fd = -1;
        worker_run(next);free(next);
        CHECK(probe_calls == 0);
        fprintf(stderr, "after exhaustion: probe_calls=%d origin=%s\n", probe_calls, probed_origin);
    }
    if (fails) fprintf(stderr, "reselect mode=%d origin=%s probed=%s rr=%d\n%s\n",
        mode, t->ech_origin, probed_origin, rr_queries, rows);
    d2k_sched_ech_resolve_hook = d2k_ech_resolve;
    memset(s->ech_chal, 0, sizeof s->ech_chal);
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

/* Поле 17.10.2026, LR-rx5-2/rx6-1/rx6-2: у spzh.eu RX-проба получает 403
   (4540 Б), измерен только обрыв ИСХОДЯЩЕЙ лестницы ~19 КБ. Лестница белого
   имени открывалась только RX-обрывом: если spzh искался раньше, чем сеть
   подобрала 9gag.com на соседнем сайте, — перебор и «лучший частичный» план по
   403, Safari стоял; позже — свой план коробки, Safari открывался (rx5-1).
   Обрыв той же коробки в другую сторону — тот же вопрос имени. */
static void tx_cut_opens_white_ladder(d2k_sched *s, int known) {
    task *t = fixture(s);
    strcpy(t->name, "spzh.eu");
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, "spzh.eu", t->trig, sizeof t->trig,
                                 &t->trig_len) == 0);
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19; t->vol.rx_cut = 0;
    snprintf(s->cat->net.name, sizeof s->cat->net.name, "%s", known ? "9gag.com" : "");
    s->cat->net.searched = known;
    d2k_vres r; memset(&r, 0, sizeof r); r.verdict = D2K_V_INCONCLUSIVE;
    verdict_to_plans(s, t, &r);
    char want[sizeof t->plans[0]];
    CHECK(d2k_rx_volume_plan_named(0, D2K_SHAPE_MODERN, s->send_cap,
                                   known ? "9gag.com" : d2k_net_whitelist_name(0),
                                   want, sizeof want) == 0);
    CHECK(t->n_plans > 0 && !strcmp(t->plans[0], want));
    if (!known) CHECK(t->net_probing);
    if (fails) fprintf(stderr, "%s\n", rows);
    s->cat->net.name[0] = 0; s->cat->net.searched = 0;
    task_reset(s, t);
}

static void challenge_exclusions_survive_cache_eviction(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com");
    int seen[10] = {0};
    for (int i = 0; i < 10; i++) {
        snprintf(t->ech_witnesses[i], sizeof t->ech_witnesses[i], "w%d.example", i);
        ech_rr_store(s, t->ech_witnesses[i], 1, t->name);
    }
    t->ech_witness_count = 10;
    for (int step = 0; step < 10; step++) {
        t->ech_origin[0] = 0;
        CHECK(ech_pick_witness(s, t, 1, 0));
        int chosen = -1;
        CHECK(sscanf(t->ech_origin, "w%d.example", &chosen) == 1);
        CHECK(chosen >= 0 && chosen < 10);
        if (chosen < 0 || chosen >= 10) break;
        fprintf(stderr, "challenge step=%d chosen=%s already_seen=%d\n", step, t->ech_origin, seen[chosen]);
        CHECK(!seen[chosen]);
        seen[chosen] = 1;
        ech_witness_reject(s, t); /* главный поток при ответе-проверке */
    }
    memset(s->ech_chal, 0, sizeof s->ech_chal); s->ech_chal_next = 0;
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

extern int pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static void *finished_worker(void *arg) { return arg; }

static void tx_ladder_requires_volume_proof(int passed) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    d2k_sched_set_say(s, collect, NULL);
    task *t = fixture(s);
    strcpy(t->name, "spzh.eu");
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, t->name, t->trig,
        sizeof t->trig, &t->trig_len) == 0);
    t->trig_snapped = 1;
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19;
    d2k_vres r = {0}; r.verdict = D2K_V_INCONCLUSIVE;
    verdict_to_plans(s, t, &r);
    CHECK(t->n_plans > 0 && t->net_probing);
    t->next_plan = 1;
    t->state = T_VERIFY; t->res_ready = 1;
    memset(&t->ver, 0, sizeof t->ver); t->ver.fd = -1;
    t->ver.level = D2K_VER_APPLICATION; t->ver.name_ok = 1;
    /* Синтетический короткий 403 идёт через состоявшуюся TLS-сессию:
       иначе правило TCP-по-имени закрывает задачу до проверки бюджета. */
    t->ver.negotiated_tls = 1;
    t->ver.status = 403; t->ver.body_bytes = t->ver.body_expected = 4540;
    t->ver.body_complete = t->ver.body_framing_valid = 1;
    t->ver.budget = passed ? D2K_BUDGET_PASSED : D2K_BUDGET_NOT_APPLICABLE;
    t->ver.conn_close = !passed;
    t->ver.budget_packets = passed ? 51 : 6; t->ver.budget_need = 50;
    t->ver.local_port = 55001;
    inet_pton(AF_INET, "127.0.0.2", t->ver.local_ip4);
    /* Already validated APPLIED retained for this exact verifier flow. */
    t->ver_seen = 1;
    t->ver_early[0].family = 4; t->ver_early[0].transport = 6;
    memcpy(t->ver_early[0].a_ip, t->ver.local_ip4, 4);
    inet_pton(AF_INET, t->ip, t->ver_early[0].b_ip);
    t->ver_early[0].a_port = t->ver.local_port; t->ver_early[0].b_port = t->port;
    task *direct = test_task_at(s, 1);
    if (passed) {
        memset(direct, 0, sizeof *direct);
        direct->prop_fd = direct->prop_q = direct->probe_fd = direct->ver.fd = direct->c_fd = -1;
        strcpy(direct->name, "direct.example"); strcpy(direct->ip, "127.0.0.3");
        direct->transport=6; direct->family=4; direct->port=443;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, direct->name, direct->trig,
            sizeof direct->trig, &direct->trig_len)==0);
        direct->trig_snapped=1; direct->own_first=3; direct->state=T_ASKING;
        direct->res.verdict=D2K_V_CLEAR; direct->res_ready=1;
        direct->vol.verdict=D2K_VOL_PASSED; direct->vol.rx_direct_complete=1;
        /* Result published after an earlier yield request. A complete short
           RX answer is not a measured cut; TX ladder and handshake passed. */
        if (getenv("REVIEW_SHORT_RX")) {
            direct->vol.rx_short=1;
            direct->vol.rx_short_bytes=243;
            direct->vol.rx_direct_complete=0;
        }
        if (getenv("REVIEW_PENDING_YIELD")) {
            direct->yield_to_own_plan=1;
            direct->stop=1;
        }
        direct->report_id=++s->report_sequence; direct->report_admitted_ms=100;
        direct->started_ms=100;
        CHECK(pthread_create(&direct->th, NULL, finished_worker, NULL)==0);
        if (getenv("REVIEW_NO_YIELD")) pthread_join(direct->th, NULL);
        else direct->th_live=1;
    }
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    if(passed) {
        fprintf(stderr, "READY CLEAR after neighbour confirm: state=%d own_first=%d plans=%zu\n", direct->state,direct->own_first,direct->n_plans);
        CHECK(direct->state != T_PLANNING);
        CHECK(strstr(rows,"outcome=probe-direct") != NULL);
    }
    fprintf(stderr, "TX cut + short403: budget_passed=%d net=%s searched=%d\n%s\n", passed, cat.net.name, cat.net.searched, rows);
    CHECK((cat.net.name[0] != 0) == passed);
    /* ДОКАЗАТЕЛЬСТВО СВЯЗАНО С ТИПОМ ОБРЫВА (поле 23.10.2026, правка 8ba945d).
     * Здесь обрыв ИСХОДЯЩЕЙ лестницы, а не RX: имя запоминается — находка для
     * этой цели настоящая, — но подбор остаётся ОТКРЫТЫМ (`searched == 0`) и
     * имя помечено `tx_only`. Прежде оба доказательства закрывали подбор, и
     * цели с ВХОДЯЩИМ обрывом наследовали имя, против их обрыва не
     * проверенное: семь целей отдавали тела 13–17 КБ при ответе 200.
     * Поэтому утверждение здесь не «перевёрнуто», а усилено: проверяются и
     * открытость подбора, и сама пометка. */
    CHECK(cat.net.searched == 0);
    CHECK((cat.net.tx_only != 0) == passed);
    CHECK((strstr(rows, "outcome=probe-confirmed") != NULL) == passed);
    d2k_sched_free(s); d2k_catalog_free(&cat);
}

static int diag_calls;
static void diag_observe(void *ctx,const d2k_diag_event *e) {
    (void)ctx; CHECK(!strcmp(e->outcome,"failed")); CHECK(e->id==999);
    /* ПРИЧИНА ИТОГА — СВОЯ, А НЕ ПОСЛЕДНЯЯ ФРАЗА КЛАССИФИКАТОРА. В диагностике
       владельца 23.10 они противоречили друг другу в 18 событиях из 61:
       «probe-confirmed» с текстом «замер брошен», «failed» с текстом
       «дальнейшие вопросы не нужны». Здесь итог объясняет себя сам. */
    CHECK(e->outcome_reason && strstr(e->outcome_reason, "кандидаты кончились") != NULL);
    /* Идентичность решения едет рядом: пусто, когда решения нет. */
    CHECK(e->plan_id != NULL && e->box_id != NULL);
    diag_calls++;
}

#define REPORT_OBSERVE_MAX 4
static int report_calls;
static uint64_t report_ids[REPORT_OBSERVE_MAX];
static int64_t report_units[REPORT_OBSERVE_MAX], report_elapsed[REPORT_OBSERVE_MAX];
static char report_outcomes[REPORT_OBSERVE_MAX][32];
static void report_observe(void *ctx, const d2k_diag_event *e) {
    (void)ctx;
    if (report_calls < REPORT_OBSERVE_MAX) {
        int i = report_calls;
        report_ids[i] = e->id;
        report_units[i] = e->probe_units;
        report_elapsed[i] = e->elapsed_ms;
        snprintf(report_outcomes[i], sizeof report_outcomes[i], "%s", e->outcome);
    }
    report_calls++;
}

static void rx_short_reports_only_final_cumulative(d2k_sched *s) {
    task *t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->trigger_code = D2K_SUSPECT_FIN_RETRY;
    t->res.verdict = D2K_V_INCONCLUSIVE;
    t->vol.verdict = D2K_VOL_PASSED; t->vol.rx_short = 1; t->vol.rx_short_bytes = 243;
    t->probes = 2; t->ask_probes = 3;
    uint64_t id = t->report_id;
    report_calls = 0;
    d2k_sched_diagnostics(s, report_observe, NULL);
    s->sync_pending = 0; s->measure_start_seen = 0;
    capture_spawn = 1;
    (void)d2k_sched_tick(s, 900);
    capture_spawn = 0;
    CHECK(t->state == T_RESTING && !t->th_live);
    CHECK(t->report_closed && t->report_id == id);
    CHECK(report_calls == 1);
    search_report(s, t, 1000, "unknown", "none", "fixture");
    CHECK(report_calls == 1);
    if (report_calls > 0) {
        CHECK(report_ids[0] == id);
        CHECK(!strcmp(report_outcomes[0], "inconclusive"));
        CHECK(report_units[0] == 5);
        CHECK(report_elapsed[0] == 800);
    }
    if (fails) fprintf(stderr, "RX-short reports=%d closed=%d id=%llu/%llu\n%s\n",
        report_calls, t->report_closed, (unsigned long long)id,
        (unsigned long long)t->report_id, rows);
    d2k_sched_diagnostics(s, NULL, NULL);
    task_reset(s, t);
}

static int doh_calls, doh_mode, doh_classify_calls;
static int doh_protocol_response;
static int doh_force_local;
static int doh_second_mode=-1;
static int doh_trial_result, doh_trial_fd=-1;
static const char *doh_candidate;
static uint32_t doh_last_mark;
static d2k_vres doh_classify(const char *ip,uint16_t port,d2k_hello a,d2k_hello b,
    uint32_t mark,int repeats,uint32_t gap,uint32_t wait,const volatile sig_atomic_t *stop,const d2k_sched_tcp_extra *extra) {
    (void)extra;
    (void)ip;(void)port;(void)a;(void)b;(void)mark;(void)repeats;(void)gap;(void)wait;(void)stop;
    doh_classify_calls++; d2k_vres r={0};
    r.verdict=doh_protocol_response?D2K_V_INCONCLUSIVE:D2K_V_CLEAR;
    r.protocol_response=doh_protocol_response;
    if (doh_candidate) {
        r.verdict=D2K_V_INCONCLUSIVE;
        r.owns_search=1;
        snprintf(r.program,sizeof r.program,"%s",doh_candidate);
        r.program_len=strlen(r.program);
    }
    return r;
}
d2k_ver_result summary_doh_probe(int fd,const char *ip,uint16_t port,const char *name,
    int wait,size_t wire,int tls12,uint32_t mark,const char *path) {
    (void)ip;(void)port;(void)name;(void)wait;(void)wire;(void)tls12;(void)mark;
    CHECK(!strcmp(path,"/dns-query")); doh_calls++;doh_last_mark=mark;
    d2k_ver_result r={0};r.fd=fd;
    if (fd>=0) {
        CHECK(fd==doh_trial_fd && !mark && !tls12 && port==443);
        CHECK(!strcmp(ip,"127.0.0.1") && !strcmp(name,"summary.example") && wire);
        r.level=D2K_VER_APPLICATION;
        r.status=200;
        r.body_complete=doh_trial_result!=2 && doh_trial_result!=3;
        r.body_framing_valid=1;
        r.peer_authenticated=1;
        r.name_ok=1;
        r.doh_http_version=2;
        r.budget=doh_trial_result==3?D2K_BUDGET_CUT:D2K_BUDGET_PASSED;
        r.budget_requests=20;
        r.doh_replies=doh_trial_result==3?19:20;
        r.local_port=55001;
        if(doh_trial_result==3)strcpy(r.reason,"DoH HTTP/2 query 20: TLS read timeout");
        inet_pton(AF_INET,"127.0.0.2",r.local_ip4);
        return r;
    }
    int mode=doh_calls>1 && doh_second_mode>=0?doh_second_mode:doh_mode;
    r.level=mode==0 ? D2K_VER_APPLICATION : D2K_VER_HANDSHAKE;
    r.status=mode==0 ? 200 : mode==2 ? 503 : 0;
    r.body_complete=mode==0 || mode==2;
    r.peer_authenticated=1;
    if(mode==0){r.budget=D2K_BUDGET_PASSED;r.doh_replies=20;}
    if(mode>=3){r.level=D2K_VER_APPLICATION;r.status=200;r.budget=D2K_BUDGET_CUT;r.budget_packets=mode==4?40:24;}
    if(mode==6){r.status=0;r.budget_requests=5;r.doh_replies=4;}
    if(mode==7){r.status=0;r.budget_packets=32;r.budget_requests=6;r.doh_replies=5;}
    if(mode==8) {
        r.level=D2K_VER_TRANSPORT;r.peer_authenticated=0;r.doh_transport_failed=1;
        r.budget_uncountable=1;
        strcpy(r.reason,"DoH TLS connection interrupted");
    }
    if(mode==9) {
        r.status=200;r.body_complete=1;r.dns_reply_rejected=1;
        strcpy(r.reason,"DoH: пустой ответ DNS");
    }
    if(mode==10) {
        r.status=0;r.budget_requests=5;r.doh_replies=4;r.doh_transport_failed=1;
        strcpy(r.reason,"DoH HTTP/2 query 5 failed: TLS read timeout");
    }
    r.local_refusal=doh_force_local || mode==5;
    return r;
}
static int doh_page_calls;
d2k_ver_result summary_doh_confirmation_page(int fd,const char *ip,uint16_t port,
    const char *name,int wait,size_t wire,int tls12) {
    CHECK(fd==-1 && !strcmp(ip,"127.0.0.1") && port==443);
    CHECK(!strcmp(name,"summary.example") && wait>0 && wire && !tls12);
    doh_page_calls++;
    d2k_ver_result r={.fd=-1,.level=D2K_VER_APPLICATION,.status=200,
        .peer_authenticated=1,.body_complete=1,.body_framing_valid=1,.body_bytes=42};
    strcpy(r.reason,"HTTPS response");
    return r;
}

static int doh_bind_trial(uint8_t transport,uint8_t family,int *fd,uint16_t *port) {
    CHECK(transport==6 && family==4);
    *fd=doh_trial_fd=open("/dev/null",O_RDONLY);
    *port=htons(55001);
    return *fd<0?-1:0;
}

static void collect_doh_outcome(void *ctx,const char *line) {
    if(strstr(line,"итог поиска:") || strstr(line,"отказ транспорта опроса"))
        collect(ctx,line);
}

static void doh_transport_confirmation(void) {
    d2k_sched_tcp_fn old_classify=d2k_sched_tcp_hook;
    d2k_sched_bind_fn old_bind=d2k_sched_bind_hook;
    d2k_sched_tcp_hook=doh_classify;
    d2k_sched_bind_hook=doh_bind_trial;
    for(int variant=0;variant<7;variant++) {
        int sockets[2];
        int socket_result=socketpair(AF_UNIX,SOCK_STREAM,0,sockets);
        CHECK(!socket_result);
        if(socket_result)break;
        int nonblocking=fcntl(sockets[1],F_SETFL,O_NONBLOCK);
        CHECK(!nonblocking);
        if(nonblocking) {
            close(sockets[0]);close(sockets[1]);
            break;
        }
        int before=fails;
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,sockets[0],0);
        d2k_sched_set_say(s,collect_doh_outcome,NULL);
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");
        t->trig_snapped=t->researched=1;
        t->dns_expected_http=2;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        doh_mode=variant==5?9:variant==6?10:8;
        doh_second_mode=variant==6?8:-1;
        doh_candidate=variant>0 && variant<5?
            "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n":"";
        doh_trial_result=variant;
        doh_calls=doh_page_calls=doh_classify_calls=0;
        worker_arg a={.s=s,.t=t,.use_fd=-1,.trig_len=t->trig_len};
        memcpy(a.trig,t->trig,t->trig_len);
        worker_run(&a);
        CHECK(t->res_ready && t->res.verdict==D2K_V_INCONCLUSIVE && !t->vol.rx_direct_complete);
        CHECK(doh_calls==(variant==6?2:1) && !doh_page_calls);
        CHECK(doh_classify_calls==(variant!=5));
        d2k_sched_tick(s,901);

        if(doh_candidate[0])CHECK(t->state==T_TRIAL_SETTLE);
        for(int attempt=0;attempt<sched_probe_cap(t) && t->state==T_TRIAL_SETTLE;attempt++) {
            /* Consume commands sent to the simulated datapath. */
            char discarded[4096];
            while(read(sockets[1],discarded,sizeof discarded)>0) {}
            CHECK(t->trial_installed && t->next_plan>0 && t->next_plan<=t->n_plans);
            CHECK(t->probe_fd==doh_trial_fd && t->probe_sport_be==htons(55001));
            int calls_before=doh_calls;
            d2k_ev receipt={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_NAME_PROBE,.num=0x100};
            memcpy(receipt.trial_id,t->trial_ack_id,sizeof receipt.trial_id);
            d2k_sched_event(s,&receipt);
            captured_worker=NULL;capture_spawn=1;
            d2k_sched_tick(s,s->now_ms+1);
            capture_spawn=0;
            CHECK(t->state==T_VERIFY && captured_worker && !t->ver_ok);
            if(!captured_worker)break;
            t->th_live=0; /* The worker is run synchronously by the fixture. */
            worker_run(captured_worker);
            CHECK(doh_calls==calls_before+1 && t->ver.fd==doh_trial_fd);

            receipt.kind=D2K_EV_APPLIED;receipt.code=0;receipt.family=4;receipt.transport=6;
            receipt.low_port=variant==4?55002:55001;receipt.high_port=t->port;
            memcpy(receipt.low_ip,t->ver.local_ip4,4);
            inet_pton(AF_INET,t->ip,receipt.high_ip);
            memcpy(receipt.plan_id,t->ver_plan_id,sizeof receipt.plan_id);
            if(variant==1) {
                receipt.trial_id[0]^=1;
                d2k_sched_event(s,&receipt);
                receipt.trial_id[0]^=1;
                receipt.plan_id[0]^=1;
                d2k_sched_event(s,&receipt);
                receipt.plan_id[0]^=1;
                CHECK(!t->ver_seen);
            }
            d2k_sched_event(s,&receipt);
            d2k_sched_tick(s,s->now_ms+1);
            if(variant==4) {
                CHECK(t->state==T_VERIFY_WAIT && !t->ver_ok && !t->report_closed);
                d2k_sched_tick(s,t->ver_until_ms);
            }
            d2k_sched_tick(s,s->now_ms+1);
        }

        CHECK(t->report_closed && !strstr(rows,"outcome=probe-direct"));
        CHECK((strstr(rows,"outcome=probe-confirmed")!=NULL)==(variant==1));
        CHECK((strstr(rows,"outcome=inconclusive")!=NULL)==(variant!=1));
        size_t bindings=0;
        for(size_t i=0;i<cat.n_boxes;i++) {
            for(size_t j=0;j<cat.boxes[i].n_binds;j++) {
                CHECK(dns_binding_matches_task(&cat.boxes[i].binds[j],t));
                bindings++;
            }
        }
        CHECK(bindings==(size_t)(variant==1));
        if(variant!=5)CHECK(strstr(rows,"отказ транспорта опроса"));
        if(variant!=1 && variant!=5)CHECK(strstr(rows,"нет подтверждения кандидата"));
        if(variant==5)CHECK(strstr(rows,"why=DoH: пустой ответ DNS") &&
            !strstr(rows,"отказ транспорта опроса"));
        if(fails!=before)fprintf(stderr,"DoH variant %d: %s\n",variant,rows);
        d2k_sched_free(s);
        close(sockets[0]);close(sockets[1]);
        d2k_catalog_free(&cat);
    }
    doh_candidate=NULL;doh_trial_fd=-1;doh_second_mode=-1;
    d2k_sched_bind_hook=old_bind;
    d2k_sched_tcp_hook=old_classify;
}
static void doh_service_gate(d2k_sched *s) {
    d2k_ver_result late={0};late.level=D2K_VER_APPLICATION;
    late.budget=D2K_BUDGET_CUT;late.budget_packets=24;late.budget_requests=5;late.doh_replies=4;
    CHECK(doh_measured_cut(&late));
    late.doh_replies=0;CHECK(!doh_measured_cut(&late));
    late.doh_replies=4;late.local_refusal=1;CHECK(!doh_measured_cut(&late));
    d2k_sched_tcp_fn old=d2k_sched_tcp_hook;
    d2k_sched_tcp_hook=doh_classify;
    for (doh_mode=0;doh_mode<4;doh_mode++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");t->skip_volume_once=1;
        doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==(doh_mode==3?2:1) && t->res_ready);
        if (doh_mode==0) {
            CHECK(t->res.verdict==D2K_V_CLEAR && t->vol.rx_direct_complete);
            CHECK(!doh_classify_calls && !t->doh_trial);
        } else if (doh_mode==1) {
            CHECK(doh_classify_calls==1 && t->doh_trial);
            d2k_vres r={0};r.verdict=D2K_V_CLEAR;
            verdict_to_plans(s,t,&r);
            CHECK(t->n_plans>0);
        } else if(doh_mode==3) {
            CHECK(!doh_classify_calls && t->vol.rx_cut && t->vol.rx_cut_packets==24);
            CHECK(t->res.verdict==D2K_V_INCONCLUSIVE);
        } else CHECK(!doh_classify_calls && !t->doh_trial);
        task_reset(s,t);
    }
    for(int second=0;second<6;second++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");t->skip_volume_once=1;
        doh_mode=3;doh_second_mode=second;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && t->res_ready);
        CHECK(t->vol.rx_cut==(second==3));
        if(second==5)CHECK(t->res.verdict==D2K_V_INCONCLUSIVE && !doh_classify_calls);
        task_reset(s,t);
    }
    doh_second_mode=-1;
    {
        task *late_task=fixture(s);late_task->state=T_ASKING;late_task->job=JOB_CLASSIFY;
        strcpy(late_task->doh_path,"/dns-query");late_task->skip_volume_once=1;
        doh_mode=6;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=late_task;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && !doh_classify_calls && late_task->vol.rx_cut && late_task->res_ready);
        task_reset(s,late_task);
    }
    {
        task *late_task=fixture(s);late_task->state=T_ASKING;late_task->job=JOB_CLASSIFY;
        strcpy(late_task->doh_path,"/dns-query");late_task->skip_volume_once=1;
        doh_mode=6;doh_second_mode=7;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=late_task;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && !doh_classify_calls && late_task->vol.rx_cut);
        CHECK(late_task->doh_failure_query==6);
        CHECK(!late_task->vol.rx_wire_basis && !late_task->vol.rx_cut_packets);
        CHECK(late_task->res.verdict==D2K_V_INCONCLUSIVE);
        task_reset(s,late_task);doh_second_mode=-1;
    }
    d2k_sched_tcp_hook=old;
    task *health=fixture(s);health->job=JOB_DOH_HEALTH;
    strcpy(health->doh_path,"/dns-query");
    uint32_t saved_mark=s->mark;s->mark=0x72f;
    doh_calls=0;doh_mode=0;
    worker_arg *health_arg=calloc(1,sizeof *health_arg);
    health_arg->s=s;health_arg->t=health;health_arg->use_fd=-1;
    worker_run(health_arg);free(health_arg);
    CHECK(doh_calls==1 && doh_last_mark==0 && health->res_ready);
    s->mark=saved_mark;task_reset(s,health);
    strcpy(s->doh[0].host,"summary.example");s->doh[0].port=443;s->n_doh=1;
    task *t=fixture(s);t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
    cooldown_record(s,t,3);
    int64_t left=0;
    CHECK(!cooldown_blocks(s,t->name,6,4,t->trigger_code,NULL,&left));
    s->n_doh=0;
    CHECK(cooldown_blocks(s,t->name,6,4,t->trigger_code,NULL,&left));
    cooldown_clear(s,t->name,6,4);task_reset(s,t);    t=fixture(s);t->state=T_DOH_HEALTH;t->res_ready=1;
    strcpy(t->doh_path,"/dns-query");
    strcpy(s->doh[0].host,t->name);strcpy(s->doh[0].ip,t->ip);strcpy(s->doh[0].path,t->doh_path);
    s->doh[0].port=t->port;s->n_doh=1;
    t->ver.level=D2K_VER_APPLICATION;t->ver.budget=D2K_BUDGET_PASSED;
    t->ver.peer_authenticated=1;t->ver.body_complete=1;t->ver.doh_replies=20;
    CHECK(doh_health_complete(s,t)==1 && t->state==T_WATCHING);
    t->state=T_DOH_HEALTH;t->res_ready=1;t->ver.budget=D2K_BUDGET_CUT;
    capture_spawn=1;
    CHECK(doh_health_complete(s,t)==1 && t->state==T_ASKING && t->job==JOB_CLASSIFY);
    capture_spawn=0;t->th_live=0;t->worker_owner=NULL;s->n_doh=0;task_reset(s,t);
    strcpy(s->doh[0].host,"startup-dns.example");
    strcpy(s->doh[0].ip,"192.0.2.55");strcpy(s->doh[0].path,"/dns-query");
    s->doh[0].port=443;s->doh[0].next_ms=0;s->n_doh=1;
    int saved_sync_active=s->sync_active,saved_sync_pending=s->sync_pending;
    s->sync_active=0;s->sync_pending=1;capture_spawn=1;
    doh_health_tick(s);
    CHECK(!task_of(s,"startup-dns.example",6,4));
    s->sync_pending=0;
    doh_health_tick(s);
    task *startup=task_of(s,"startup-dns.example",6,4);
    CHECK(startup && startup->state==T_DOH_HEALTH && startup->job==JOB_DOH_HEALTH);
    CHECK(startup && !strcmp(startup->ip,"192.0.2.55") && !strcmp(startup->doh_path,"/dns-query"));
    capture_spawn=0;
    if(startup){startup->th_live=0;startup->worker_owner=NULL;task_reset(s,startup);}
    s->sync_active=saved_sync_active;s->sync_pending=saved_sync_pending;s->n_doh=0;
    t=fixture(s);strcpy(t->doh_path,"/dns-query");t->vol.rx_cut=1;
    t->n_plans=2;t->next_plan=1;t->ver.level=D2K_VER_APPLICATION;
    t->ver.budget=D2K_BUDGET_CUT;t->ver.budget_packets=24;t->ver.budget_need=50;
    snprintf(t->plans[0],sizeof t->plans[0],"proto tcp tls\nsplit payload_start +1\norder forward\n");
    budget_cut_reject(s,t,900);
    CHECK(t->state==T_PLANNING && !t->partial_valid && t->next_plan==1);
    CHECK(!partial_finish(s,t,900));task_reset(s,t);

}
static void protocol_response_reaches_application(d2k_sched *s) {
    d2k_sched_tcp_fn old=d2k_sched_tcp_hook;
    d2k_sched_tcp_hook=doh_classify;doh_protocol_response=1;
    for(int mode=0;mode<7;mode++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        if(mode!=4)strcpy(t->doh_path,"/dns-query");
        t->doh_checked=1;t->doh_trial=mode!=4;t->skip_volume_once=1;t->stop=mode==6;
        doh_mode=mode==5?0:mode;doh_force_local=mode==5;
        doh_calls=doh_classify_calls=0;doh_last_mark=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(t->res_ready && t->res.protocol_response==(mode!=3) && doh_classify_calls==1);
        CHECK(doh_calls==(mode==3?2:mode<4 || mode==5?1:0));
        CHECK(t->vol.rx_cut==(mode==3));
        if(mode==3)CHECK(t->vol.rx_wire_basis && t->vol.rx_cut_packets==24);
        if(doh_calls)CHECK(doh_last_mark==s->measure_mark);
        CHECK(t->res.verdict==(mode==0?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==(mode==0));
        CHECK(!t->res.program_len && !t->res.have_arm);
        task_reset(s,t);
    }
    for(int second=0;second<6;second++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");
        t->doh_checked=1;t->doh_trial=1;t->skip_volume_once=1;
        doh_mode=3;doh_second_mode=second;doh_force_local=0;
        doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && doh_classify_calls==1 && t->res_ready);
        CHECK(t->vol.rx_cut==(second==3));
        CHECK(t->res.verdict==(second==0?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==(second==0));
        CHECK(!t->res.program_len && !t->res.have_arm);
        task_reset(s,t);
    }
    doh_second_mode=-1;
    doh_protocol_response=doh_force_local=0;d2k_sched_tcp_hook=old;
}
static int direct_http_calls,direct_http_mode,direct_http_tls12;
static uint32_t direct_http_mark;
static d2k_ver_result direct_http_probe(int fd,const char *ip,uint16_t port,const char *name,
    int wait,size_t wire,int tls12,int encoding,uint32_t mark,const char *path) {
    (void)ip;(void)port;(void)name;(void)wait;(void)wire;
    CHECK(fd==-1 && !encoding && !strcmp(path,"/observed-resource"));
    direct_http_calls++;direct_http_tls12=tls12;direct_http_mark=mark;
    d2k_ver_result r={0};r.fd=-1;r.level=D2K_VER_APPLICATION;r.status=200;r.body_complete=1;
    if(direct_http_mode==1)r.body_complete=0;
    if(direct_http_mode==2)r.local_refusal=1;
    if(direct_http_mode==3)r.level=D2K_VER_CHALLENGE;
    if(direct_http_mode==4)r.budget=D2K_BUDGET_CUT;
    if(direct_http_mode==9)r.budget=D2K_BUDGET_PASSED;
    if(direct_http_mode==10)r.status=404;
    return r;
}
static void protocol_response_http_context(d2k_sched *s) {
    d2k_sched_path_ver_fn old=d2k_sched_path_ver_hook;d2k_sched_path_ver_hook=direct_http_probe;
    for(int legacy=0;legacy<2;legacy++)for(int mode=0;mode<12;mode++) {
        task *t=fixture(s);strcpy(t->measure_path,"/observed-resource");
        uint8_t hello[4096];size_t n=0;
        CHECK(d2k_hello_from_profile(legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,t->name,hello,sizeof hello,&n)==0);
        d2k_hello trigger={hello,n,NULL,0,0,0};
        if(mode==5)t->measure_path[0]=0;
        if(mode==6)t->by_addr=1;
        if(mode==7)t->ech_offer=1;
        if(mode==8 || mode==9)t->trigger_code=5;
        if(mode==11)trigger.len=0;
        direct_http_mode=mode;direct_http_calls=0;direct_http_mark=0;
        d2k_vres result={0};result.protocol_response=1;result.verdict=D2K_V_INCONCLUSIVE;
        worker_protocol_response(s,t,trigger,&result);
        int asked=mode!=5 && mode!=6 && mode!=7 && mode!=11;
        CHECK(direct_http_calls==asked);
        if(asked)CHECK(direct_http_tls12==legacy && direct_http_mark==s->measure_mark);
        int success=mode==0 || mode==9;
        CHECK(result.verdict==(success?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==success);
        CHECK(!result.program_len && !result.have_arm);task_reset(s,t);
    }
    d2k_sched_path_ver_hook=old;
}

static void exact_program_candidate(d2k_sched *s)
{
    task *t=fixture(s);
    d2k_vres *r=calloc(1,sizeof *r);CHECK(r!=NULL);if(!r)return;
    r->verdict=D2K_V_INCONCLUSIVE;r->owns_search=1;
    snprintf(r->program,sizeof r->program,
        "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +13\nsplit payload_start +37\norder forward\n");
    r->program_len=strlen(r->program);
    verdict_to_plans(s,t,r);
    CHECK(t->n_plans==1 && !strcmp(t->plans[0],r->program));
    CHECK(t->next_plan==0 && t->n_known==0);
    r->verdict=D2K_V_CLEAR;verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->verdict=D2K_V_OPAQUE;r->program_len--;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->program_len++;
    uint8_t transport=t->transport;t->transport=17;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);t->transport=transport;
    r->program[10]=0;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    strcpy(r->program,"invalid program");r->program_len=strlen(r->program);
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->program_len=sizeof r->program;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    free(r);task_reset(s,t);
}


static int synthesis_feedback_calls;
static void synthesis_feedback_observe(void *ctx,const d2k_synthesis_feedback *e) {
    int *applied=ctx;
    CHECK(e->generation==77 && e->search_id!=0);
    CHECK(!strcmp(e->target,"summary.example") && !strcmp(e->ip,"127.0.0.1"));
    CHECK(e->port==443 && e->transport==6 && e->family==4 && !e->by_addr);
    CHECK(!strcmp(e->program,"exact candidate"));
    if(e->trial_id[0]==10) {
        CHECK(!e->verification_available && !e->applied && !e->flow.transport);
        synthesis_feedback_calls++;return;
    }
    CHECK(e->trial_id[0]==9 && e->flow.transport==6);
    CHECK(e->verification_available && e->level==D2K_VER_APPLICATION);
    CHECK(e->status==200 && e->body_complete && e->applied==*applied);
    synthesis_feedback_calls++;
}
static void synthesis_retirement_feedback(d2k_sched *s) {
    int applied=0;
    d2k_sched_synthesis_observer(s,synthesis_feedback_observe,&applied);
    for(applied=0;applied<2;applied++) {
        task *t=fixture(s);
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=77};
        snprintf(r.program,sizeof r.program,"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);
        strcpy(r.arm_path,"fallback");
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_generation==77 && t->n_plans==1);
        CHECK(!strcmp(t->arm_path,"fallback"));
        t->next_plan=1;
        CHECK(!strcmp(candidate_path(t),"fallback"));
        strcpy(t->plans[0],"exact candidate");
        t->trial_installed=1;t->trial_ack_id[0]=9;
        t->synthesis_ver_trial_id[0]=9;
        t->ver_flow.transport=6;t->ver.local_port=1234;
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;t->ver.body_complete=1;
        t->ver_ok=applied;
        candidate_retire(s,t);candidate_retire(s,t);
        CHECK(synthesis_feedback_calls==applied+1);
        task_reset(s,t);
    }
    task *stale=fixture(s);
    stale->synthesis_generation=77;stale->next_plan=stale->n_plans=1;
    strcpy(stale->plans[0],"exact candidate");
    stale->trial_installed=1;stale->trial_ack_id[0]=10;
    stale->synthesis_ver_trial_id[0]=9;
    stale->ver.local_port=1234;stale->ver.level=D2K_VER_APPLICATION;
    stale->ver.status=200;stale->ver.body_complete=1;stale->ver_ok=1;
    stale->ver_flow.transport=6;
    candidate_retire(s,stale);
    CHECK(synthesis_feedback_calls==3);
    stale->synthesis_generation=0;stale->trial_installed=1;
    candidate_retire(s,stale);
    CHECK(synthesis_feedback_calls==3);
    task_reset(s,stale);
    d2k_sched_synthesis_observer(s,NULL,NULL);
}
static int retained_feedback_calls;
static int retained_feedback(void *ctx,const d2k_synthesis_feedback *e,d2k_verification_status outcome) {
    (void)ctx;CHECK(e->generation==7);CHECK(outcome==D2K_VF_UNKNOWN);retained_feedback_calls++;return 0;
}
static void retained_release(void *ctx) {(*(int *)ctx)++;}
static void synthesis_continuation_lifetime(d2k_sched *s)
{
    int released=0;
    CHECK(!d2k_sched_synthesis_retain(7,&released,retained_release,NULL));
    task *t=fixture(s);
    progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
    CHECK(d2k_sched_synthesis_retain(7,&released,retained_release,retained_feedback)==1);
    CHECK(!d2k_sched_synthesis_retain(8,&released,retained_release,NULL));
    g_progress_sink=saved;
    CHECK(!released);
    uint64_t generation=0;
    g_progress_sink=(progress_sink){s,t};
    CHECK(d2k_sched_synthesis_take(NULL,&generation)==NULL);
    CHECK(d2k_sched_synthesis_take(retained_release,&generation)==&released && generation==7);
    CHECK(!released);
    CHECK(d2k_sched_synthesis_retain(7,&released,retained_release,retained_feedback)==1);
    g_progress_sink=saved;
    t->synthesis_generation=7;
t->n_plans=t->next_plan=1;
    strcpy(t->plans[0],"pending candidate");t->trial_installed=1;
    candidate_retire(s,t);candidate_retire(s,t);
    CHECK(retained_feedback_calls==1);
    t->synthesis_generation=8;t->trial_installed=1;candidate_retire(s,t);
    CHECK(retained_feedback_calls==1);
    task_reset(s,t);CHECK(released==1);
    task_reset(s,t);CHECK(released==1);
    d2k_catalog other_catalog={0};
    d2k_sched *other=d2k_sched_new(&other_catalog,-1,0x2d);CHECK(other!=NULL);
    if(other) {
        g_progress_sink=(progress_sink){other,test_task_at(other, 0)};
        CHECK(d2k_sched_synthesis_retain(9,&released,retained_release,NULL)==1);
        g_progress_sink=saved;
        d2k_sched_free(other);CHECK(released==2);
    }
}
static void synthesis_resume_launch(d2k_sched *s)
{
    int released=0;task *t=fixture(s);t->state=T_PLANNING;
    progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
    strcpy(t->measure_path,"/resource");
    CHECK(d2k_sched_synthesis_retain(17,&released,retained_release,NULL)==1);
    g_progress_sink=saved;
    CHECK(!synthesis_resume(s,t));
    t->synthesis_resume_pending=1;t->n_plans=t->next_plan=1;
    capture_spawn=1;
    CHECK(synthesis_resume(s,t)==1);
    CHECK(t->state==T_ASKING && t->job==JOB_CLASSIFY && t->th_live);
    CHECK(t->skip_volume_once && !t->synthesis_resume_pending && !t->n_plans);
    CHECK(t->synthesis_context==&released && !released);
    t->th_live=0;capture_spawn=0;
    strcpy(t->measure_path,"/other");g_progress_sink=(progress_sink){s,t};
    uint64_t generation=0;
    CHECK(d2k_sched_synthesis_take(retained_release,&generation)==NULL);
    CHECK(released==1 && !t->synthesis_context);
    g_progress_sink=saved;task_reset(s,t);CHECK(released==1);
}
static int resume_feedback_calls;
static int request_resume_after_failure(void *ctx,const d2k_synthesis_feedback *e,d2k_verification_status result)
{
    (void)ctx;CHECK(e->generation==92 && e->status==403);
    CHECK(result==D2K_VF_APP_NOT_MET);resume_feedback_calls++;return 0;
}
static void synthesis_owned_results(d2k_sched *s) {
    for(int mode=0;mode<17;mode++) {
        task *t=fixture(s);
        strcpy(t->measure_path,"/measured-resource");
        if(mode>=7 && mode<15)strcpy(t->doh_path,"/dns-query");
        if(mode>=15)t->measure_path[0]=0;
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=92};
        snprintf(r.program,sizeof r.program,"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_owner!=NULL);
        int released=0;
        if(mode==5) {
            progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
            CHECK(d2k_sched_synthesis_retain(92,&released,retained_release,request_resume_after_failure)==1);
            g_progress_sink=saved;
        }
        t->next_plan=1;t->trial_installed=1;t->trial_shape=probe_shape(t);
        t->trial_ack_id[0]=1;t->synthesis_ver_trial_id[0]=1;t->ver_plan_id[0]=2;
        t->ver.local_port=1234;t->ver_flow.a_port=1234;t->ver_flow.b_port=443;
        t->ver_flow.family=4;t->ver_flow.transport=6;
        inet_pton(AF_INET,"127.0.0.1",t->ver_flow.b_ip);
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;t->ver.body_complete=1;
        t->ver_ok=1;
        if(mode>=8) {
            t->ver.budget=D2K_BUDGET_PASSED;t->ver.budget_need=50;
            t->ver.budget_packets=52;t->ver.budget_requests=11;
        }
        if(mode>=9 && mode<15) {
            t->ver.budget=D2K_BUDGET_CUT;t->ver.body_complete=0;t->ver.budget_packets=24;
            if(mode==9)t->ver.budget_need=0;
            if(mode==10)t->ver.budget_packets=0;
            if(mode==11)t->ver.budget_requests=0;
            if(mode==12)t->ver.status=0;
            if(mode==13)t->ver.status=503;
        }
        if(mode==1)t->synthesis_ver_trial_id[0]=2;
        if(mode==2)t->ver_ok=0;
        if(mode==3)t->ver.body_complete=0;
        if(mode==4)strcpy(t->measure_path,"/other-resource");
        if(mode==5)t->ver.status=403;
        if(mode==6)t->synthesis_generation=93;
        if(mode==16)t->ver.status=302;
        d2k_verification_status expected=mode==14?D2K_VF_NOT_MET:(mode==0 || mode==8 || mode==15)?D2K_VF_OBSERVED:
            (mode==4 || mode==6)?D2K_VF_FOREIGN:(mode==5 || mode==16)?D2K_VF_APP_NOT_MET:D2K_VF_UNKNOWN;
        CHECK(synthesis_report(s,t,0)==expected);
        if(mode==0)CHECK(synthesis_report(s,t,0)==D2K_VF_OBSERVED);
        candidate_retire(s,t);
        CHECK(t->synthesis_result==expected);
        if(mode==5)CHECK(t->synthesis_resume_pending==0 && resume_feedback_calls==1);
        /* A new verdict must discard evidence even for identical plan text. */
        r.synthesis_generation=94;
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_result==D2K_VF_UNKNOWN);
        task_reset(s,t);
        CHECK(t->synthesis_owner==NULL);
        CHECK(released==(mode==5));
    }
}
static void synthesis_missing_owner_cannot_confirm(d2k_sched *s) {
    task *t=fixture(s);
    t->synthesis_generation=91;t->next_plan=t->n_plans=1;
    strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
    t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;
    t->ver.body_complete=1;t->ver_ok=1;
    /* Иначе правило состоявшейся TLS-сессии по имени закрывает задачу
       раньше проверки синтеза, и тест проверял бы не отсутствие владельца. */
    t->ver.name_ok=1; t->ver.negotiated_tls=1;
    verify_confirm(s,t,1000);
    CHECK(t->state==T_PLANNING);
    CHECK(!t->bound_plan_id[0]);
    task_reset(s,t);
}
/* A known failed catalog plan must not return just because another plan
   appeared. Also cover a fresh plan beyond the first catalog batch. */
static void retry_remembers_failed_plans(int failed_count, int spawn_failure) {
    d2k_catalog cat;
    d2k_cat_box box;
    memset(&cat, 0, sizeof cat);
    memset(&box, 0, sizeof box);
    d2k_cat_plan plans[9];
    d2k_cat_binding binds[9];
    memset(plans, 0, sizeof plans);
    memset(binds, 0, sizeof binds);
    char texts[9][80];
    size_t n = (size_t)failed_count + 1;
    cat.boxes = &box; cat.n_boxes = 1;
    box.plans = plans; box.n_plans = n; box.binds = binds; box.n_binds = n;
    strcpy(box.id, "box-retry");
    for (size_t i = 0; i < n; i++) {
        snprintf(texts[i], sizeof texts[i], "d2k-plan 1 %zu\nproto tcp tls\n", i + 1);
        snprintf(plans[i].id, sizeof plans[i].id, "plan-%zu", i);
        strcpy(plans[i].proto, "tls"); plans[i].enabled = 1; plans[i].text = texts[i];
        strcpy(binds[i].plan_id, plans[i].id); strcpy(binds[i].kind, "name");
        snprintf(binds[i].target, sizeof binds[i].target, "donor%zu.example", i);
        binds[i].enabled = 1; binds[i].level = 3;
        binds[i].transport = 6; binds[i].family = 4; binds[i].shape = SCHED_PROBE_SHAPE;
        binds[i].confirmed = 100 - (int64_t)i;
    }
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    CHECK(s != NULL);
    if (!s) return;
    s->now_ms = 1000;
    target_cooldown *c = &s->cooldowns[0];
    c->used = c->exhausted = 1; c->transport = 6; c->family = 4;
    c->port = 443; c->until_ms = 600000;
    strcpy(c->name, "retry.example"); strcpy(c->ip, "192.0.2.1");
    for (int i = 0; i < failed_count; i++) c->failed_plans[c->n_failed_plans++] = fnv1a(texts[i]);
    d2k_sched_tcp_fn saved = d2k_sched_tcp_base_hook;
    d2k_sched_tcp_base_hook = d2k_sched_tcp_hook;
    capture_spawn = 1; /* capture launch only; no network or real worker */
    int started = plan_news_recheck(s, c, 1000);
    capture_spawn = 0;
    CHECK(started == 1);
    task *t = task_of(s, c->name, 6, 4);
    if (t) {
        t->th_live = 0; /* captured pthread_create did not create a thread */
        size_t offered = own_first_plans(s, t, 1);
        CHECK(offered == 1);
        CHECK(!strcmp(t->plans[0], texts[failed_count]));
        if (spawn_failure) {
            t->own_first = 2; t->n_plans = t->n_known = t->next_plan = 1;
            t->state = T_TRIAL_SETTLE; t->trial_acked = 1;
            /* summary_thread_create returns EAGAIN: no verifier exists. */
            d2k_sched_tick(s, 1010);
            CHECK(t->state == T_PLANNING);
            d2k_sched_tick(s, 1020);
            CHECK(c->n_failed_plans == 0);
            CHECK(c->until_ms == 600000);
            /* The unmeasured plan must still be eligible next time. */
            capture_spawn = 1;
            CHECK(plan_news_recheck(s, c, 1030) == 1);
            capture_spawn = 0;
            t = task_of(s, c->name, 6, 4);
            if (t) t->th_live = 0;
        }
    }
    d2k_sched_tcp_base_hook = saved;
    d2k_sched_free(s); /* catalog entries are stack-owned */
}

static int retry_offer(const char *name, size_t payload, uint8_t *out,
                                 size_t cap, size_t *len) {
    size_t n = 0;
    if (d2k_hello_from_profile(D2K_SHAPE_MODERN, name, out, cap, &n) != 0) return -1;
    size_t p = 9 + 2 + 32;
    p += 1 + out[p];
    p += 2 + ((size_t)out[p] << 8 | out[p + 1]);
    p += 1 + out[p];
    size_t ext_len_off = p;
    const size_t enc = 32, elen = 10 + enc + payload;
    if (n + 4 + elen > cap) return -1;
    uint8_t *e = out + n;
    e[0] = 0xfe; e[1] = 0x0d; e[2] = (uint8_t)(elen >> 8); e[3] = (uint8_t)elen;
    e[4] = 0; e[5] = 0; e[6] = 1; e[7] = 0; e[8] = 1; e[9] = 0x5a;
    e[10] = 0; e[11] = (uint8_t)enc;
    for (size_t i = 0; i < enc; i++) e[12 + i] = (uint8_t)(i * 7 + 3);
    e[12 + enc] = (uint8_t)(payload >> 8); e[13 + enc] = (uint8_t)payload;
    for (size_t i = 0; i < payload; i++) e[14 + enc + i] = (uint8_t)(i * 13 + 1);
    n += 4 + elen;
    size_t ext = ((size_t)out[ext_len_off] << 8 | out[ext_len_off + 1]) + 4 + elen;
    out[ext_len_off] = (uint8_t)(ext >> 8); out[ext_len_off + 1] = (uint8_t)ext;
    size_t hs = n - 9, rec = n - 5;
    out[6] = (uint8_t)(hs >> 16); out[7] = (uint8_t)(hs >> 8); out[8] = (uint8_t)hs;
    out[3] = (uint8_t)(rec >> 8); out[4] = (uint8_t)rec;
    *len = n;
    return 0;
}

/* Field 08.11: recheck must retain the form and resolved GREASE context. */
static void retry_keeps_client_context(int completed_retry) {
    for (int legacy=0;legacy<2;legacy++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP;
        t->ech_grease=!legacy;t->trigger_code=D2K_SUSPECT_RST;
        if(!legacy) {
            CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
            t->trig_snapped=1;
            strcpy(s->ech_inputs[0].name,t->name);s->ech_inputs[0].family=4;
            s->ech_inputs[0].observed_ms=s->now_ms;
            memcpy(s->ech_inputs[0].bytes,t->trig,t->trig_len);
            s->ech_inputs[0].len=t->trig_len;
        }
        d2k_cat_box *b=box_ensure(&cat,"retry-box");
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(bind_confirmed(&cat,b->id,"retry-plan",text,"tls","donor.example","name",6,4,
            legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL)==0);
        cooldown_record(s,t,2);target_cooldown *c=cooldown_find(s,t->name,6,4);
        t->state=T_RESTING;
        d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
        d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
        capture_spawn=1;
        if(completed_retry) {
            task *watch=test_task_at(s, 1);task_reset(s,watch);
            watch->state=T_WATCHING;watch->plan_retry=1;
            strcpy(watch->name,"already-confirmed.example");
            s->plan_news=1;s->plan_gen=1;
            plan_news_tick(s,1000);
            CHECK(test_task_at(s, 0)->state==T_ASKING);
        } else CHECK(plan_news_recheck(s,c,1000)==1);
        capture_spawn=0;
        t=task_of(s,"summary.example",6,4);
        CHECK(t && t->trigger_shape==(legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP));
        CHECK(t && t->ech_grease==!legacy);
        CHECK(t && t->own_first==1 && !t->ech_offer);
        CHECK(t && d2k_hello_shape(t->trig,t->trig_len)==(legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN));
        if(t)t->th_live=0;
        if(t && completed_retry) {
            t->res.verdict=D2K_V_CLEAR;
            t->res.base.valid=1;t->res.base.repeats=t->res.base.pass=3;
            t->res_ready=1;
            int64_t until=c->until_ms;
            d2k_sched_tick(s,1010);
            CHECK(!d2k_sched_sync_pending(s));
            CHECK(c->until_ms==until && !c->n_failed_plans);
            capture_spawn=1;
            /* The field log contained 15 successful baseline checks for
               the same host after unrelated targets gained a plan. */
            for(int i=1;i<15;i++) {
                s->plan_news=1;s->plan_gen++;
                plan_news_tick(s,1010+i*1000);
                t=task_of(s,"summary.example",6,4);
                CHECK(!t || t->state!=T_ASKING);
                if(t)t->th_live=0;
                CHECK(!d2k_sched_sync_pending(s));
            }
            t=fixture(s);
            t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP;
            t->ech_grease=!legacy;t->trigger_code=D2K_SUSPECT_RST;
            s->now_ms=until+1;
            cooldown_record(s,t,2);t->state=T_RESTING;
            s->plan_news=1;s->plan_gen++;
            plan_news_tick(s,s->now_ms);
            t=task_of(s,"summary.example",6,4);
            CHECK(t && t->state==T_ASKING);
            if(t)t->th_live=0;
            capture_spawn=0;
        }
        d2k_sched_tcp_base_hook=saved;d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static int rx_worker_calls, generic_worker_calls;
static d2k_ver_result rx_worker_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)fd;(void)ip;(void)port;(void)transport;(void)name;(void)deadline;(void)wire;(void)shape;
    rx_worker_calls++;return (d2k_ver_result){.fd=-1};
}
static d2k_ver_result generic_worker_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)fd;(void)ip;(void)port;(void)transport;(void)name;(void)deadline;(void)wire;(void)shape;
    generic_worker_calls++;return (d2k_ver_result){.fd=-1};
}
/* #86: repeat the application question in the actual classifier worker. */
static int retry_volume_calls;
static d2k_vol_result retry_answer;
static d2k_vol_result retry_volume(const char *ip,uint16_t port,const char *name,
    int plain,int legacy,size_t wire,uint32_t mark) {
    (void)ip;(void)name;(void)legacy;(void)wire;(void)mark;
    CHECK(!plain && port==443);
    retry_volume_calls++;
    return retry_answer;
}
static d2k_vres retry_clear(const char *ip,uint16_t port,d2k_hello a,d2k_hello b,
    uint32_t mark,int repeats,uint32_t gap,uint32_t wait,const volatile sig_atomic_t *stop,const d2k_sched_tcp_extra *extra) {
    (void)ip;(void)port;(void)a;(void)b;(void)mark;(void)repeats;(void)gap;(void)wait;(void)stop;(void)extra;
    d2k_vres r={0};
    r.verdict=D2K_V_CLEAR;r.base.valid=1;r.base.repeats=r.base.pass=3;
    return r;
}
static void silent_http_log(void) {
    for(int known=0;known<2;known++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
        if(known) { strcpy(cat.net.name,"9gag.com");cat.net.searched=1; }
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE};
        verdict_to_plans(s,t,&r);
        CHECK(strstr(rows,"HTTP-ответа нет") && !strstr(rows,"около 0 КБ"));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}
static void refusal_context(void) {
    for(int exhausted=0;exhausted<2;exhausted++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->state=T_VERIFY_WAIT;t->n_plans=t->next_plan=1;
        strcpy(t->plans[0],"test-plan");
        t->report_id=385;t->ver.local_port=49589;t->probe_sport_be=htons(44333);
        t->unsent_code=D2K_REFUSE_QUEUE;
        if(exhausted) t->unsent_tries=SCHED_UNSENT_RETRIES;
        CHECK(local_refusal_verdict(s,t)==(exhausted?2:1));
        CHECK(strstr(rows,"причина 2") && strstr(rows,"очередь отложенной отправки"));
        CHECK(strstr(rows,"id=385") && strstr(rows,"plan-") && strstr(rows,"порт зонда 49589"));
        CHECK(!t->unsent_code && !t->n_pending_rank && !t->n_own_tried);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void retry_http_after_tls(void) {
    d2k_sched_tcp_fn base=d2k_sched_tcp_base_hook;
    d2k_sched_vol_fn volume=d2k_sched_vol_hook;
    d2k_sched_tcp_base_hook=retry_clear;d2k_sched_vol_hook=retry_volume;
    d2k_sched_ver_fn rx=d2k_sched_rx_ver_hook,generic=d2k_sched_ver_hook;
    d2k_sched_rx_ver_hook=rx_worker_probe;d2k_sched_ver_hook=generic_worker_probe;
    for(int form=0;form<3;form++) for(int mode=0;mode<8;mode++) {
        int legacy=form==1;
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        rows[0]=0;d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
        if(form==2) {
            t->trigger_shape=D2K_LINK_SHAPE_ECH_TCP;t->ech_grease=1;
            CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
            t->trig_snapped=1;
            strcpy(s->ech_inputs[0].name,t->name);s->ech_inputs[0].family=4;
            s->ech_inputs[0].observed_ms=s->now_ms;
            memcpy(s->ech_inputs[0].bytes,t->trig,t->trig_len);
            s->ech_inputs[0].len=t->trig_len;
        }
        t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
        retry_answer=t->vol;
        if(mode==1)retry_answer=(d2k_vol_result){.rx_direct_complete=1};
        if(mode==2)retry_answer=(d2k_vol_result){.rx_unmeasured=1};
        if(mode==3)retry_answer=(d2k_vol_result){.rx_short=1,.rx_short_status=403};
        if(mode==4)strcpy(t->measure_path,"/other");
        if(mode==5)memset(&t->vol,0,sizeof t->vol);
        if(mode==6)retry_answer=(d2k_vol_result){.rx_cut=1,.rx_at_kb=16};
        cooldown_record(s,t,2);t->state=T_RESTING;
        target_cooldown *c=cooldown_find(s,t->name,6,4);
        int64_t until=c->until_ms;
        d2k_cat_box *b=box_ensure(&cat,"retry-box");
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(!bind_confirmed(&cat,b->id,"retry-plan",text,"tls","donor.example","name",6,4,
            legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        retry_volume_calls=0;real_spawn=1;
        s->plan_news=1;s->plan_gen++;plan_news_tick(s,1000);
        real_spawn=0;
        t=task_of(s,"summary.example",6,4);
        CHECK(t && t->th_live && t->own_first==1);
        if(t && t->th_live) {
            progress_sink saved=g_progress_sink;
            struct pollfd p={d2k_sched_wake_fd(s),POLLIN,0};
            CHECK(poll(&p,1,5000)==1);
            pthread_mutex_lock(&s->mu);
            CHECK(t->res_ready && !t->stop);
            if(mode==7) t->stop=1; /* genuine cancellation after publication */
            pthread_mutex_unlock(&s->mu);
            d2k_sched_tick(s,1010);
            CHECK(!t->th_live && s->memory.workers_joined==1 && !s->memory.worker_join_errors);
            CHECK(retry_volume_calls==(mode<4 || mode>=6));
            CHECK(c->until_ms==until && !c->n_failed_plans);
            if(!mode) {
                CHECK(t->state==T_PLANNING && t->own_first==2 && t->n_plans==1);
            }
            if(!mode && t->state==T_PLANNING) {
                CHECK(t->vol.rx_silent_after_handshake && !t->vol.rx_tls_unavailable);
                CHECK(!c->retry_base_clear);
                /* Exercise the candidate verifier too. A handshake alone
                   cannot verify a plan that was asked to restore HTTP. */
                t->job=JOB_VERIFY;
                worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
                memcpy(a->trig,t->trig,t->trig_len);a->trig_len=t->trig_len;
                rx_worker_calls=generic_worker_calls=0;
                worker_run(a);free(a);g_progress_sink=saved;
                CHECK(rx_worker_calls==1 && !generic_worker_calls && !t->ver_ok);
            } else if(mode==7) {
                CHECK(!c->retry_base_clear && t->state!=T_PLANNING);
                CHECK(strstr(rows,"фоновая проверка отменена"));
            } else if(mode) {
                CHECK(c->retry_base_clear && t->state!=T_PLANNING);
                if(mode==4) CHECK(strstr(rows,"ресурс изменился"));
                if(mode==1) CHECK(strstr(rows,"ответ получен полностью"));
                if(mode==3) CHECK(strstr(rows,"короткий ответ HTTP 403"));
            }
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_rx_ver_hook=rx;d2k_sched_ver_hook=generic;
    d2k_sched_tcp_base_hook=base;d2k_sched_vol_hook=volume;
}

/* Real TCP handshake up to the ClientHello. The listener never holds a
   credential or sends a TLS response, and it is confined to loopback. */
typedef struct { int listener; uint8_t bytes[4096];size_t n;uint16_t source; } hello_peer;
static void *read_probe_hello(void *p) {
    hello_peer *peer=p;
    struct pollfd wait={peer->listener,POLLIN,0};
    if(poll(&wait,1,2000)<=0)return NULL;
    struct sockaddr_in source={0};socklen_t len=sizeof source;
    int fd=accept(peer->listener,(struct sockaddr *)&source,&len);
    if(fd<0)return NULL;
    peer->source=source.sin_port;
    size_t need=5;
    while(peer->n<need && need<=sizeof peer->bytes) {
        wait.fd=fd;
        if(poll(&wait,1,2000)<=0)break;
        ssize_t n=read(fd,peer->bytes+peer->n,need-peer->n);
        if(n<=0)break;
        peer->n+=(size_t)n;
        if(peer->n==5)need=5u+((size_t)peer->bytes[3]<<8)+peer->bytes[4];
    }
    close(fd);return NULL;
}
static d2k_vol_result actual_rx_get(const char *ip,uint16_t port,const char *name,
    int plain,int legacy,size_t wire,uint32_t mark) {
    (void)plain;(void)mark;
    d2k_ver_result r=d2k_verify_probe_path_range_on(-1,ip,port,name,1000,wire,legacy,0,0,NULL,0);
    d2k_verify_close(&r);return (d2k_vol_result){.probes=1};
}
/* With no flow key, the probe still uses its profile. Switching to or
 * from a client's own form changes the probe even at the same length. */
static void snapshot_volume_reuse(void) {
    d2k_sched_vol_fn saved=d2k_sched_vol_hook;
    d2k_sched_vol_hook=stub_vol_root;
    enum { PROFILE_AGAIN, ADOPT_CLIENT, DROP_CLIENT };
    for(int mode=PROFILE_AGAIN;mode<=DROP_CLIENT;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0);
        task *t=fixture(s);
        s->meas_limit=0; /* keep the remeasurement queued, no worker */
        t->trigger_flow=(d2k_flowkey){.family=4,.transport=6,.a_port=48001,.b_port=443};
        inet_pton(AF_INET,"192.0.2.25",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        if(mode==ADOPT_CLIENT)s->tcp_shape_flow[0]=t->trigger_flow;
        if(mode==DROP_CLIENT)t->trig_own=t->trig_snapped=1;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,s->tcp_shape[0],
                                      sizeof s->tcp_shape[0],&s->tcp_shape_len[0]));
        vol_asks=0;
        worker_volume(s,t,(d2k_hello){.bytes=s->tcp_shape[0],.len=s->tcp_shape_len[0]});
        CHECK(vol_asks==1);
        remeasure_snapped(s,t,s->tcp_shape[0],s->tcp_shape_len[0]);
        CHECK(!!t->trig_own==(mode==ADOPT_CLIENT));
        worker_volume(s,t,(d2k_hello){.bytes=t->trig,.len=t->trig_len});
        CHECK(vol_asks==(mode==PROFILE_AGAIN ? 1 : 2));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_vol_hook=saved;
}

static void cached_client_form(void) {
    for(int i=0;i<5;i++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0);
        task *t=fixture(s);
        t->trigger_flow=(d2k_flowkey){.a_port=48001,.b_port=443,.family=4,.transport=6};
        inet_pton(AF_INET,"192.0.2.25",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        d2k_ev e={.family=4,.transport=6,.low_port=48001,.high_port=443};
        memcpy(e.low_ip,t->trigger_flow.a_ip,4);memcpy(e.high_ip,t->trigger_flow.b_ip,4);
        if(i==1)e.low_port++;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,e.shape,sizeof e.shape,&e.shape_len));
        if(i!=2) {
            e.kind=D2K_EV_CLIENT_TCP;e.tcp_options_len=1;e.tcp_options[0]=1;
            d2k_sched_event(s,&e);
            e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
        }
        /* ARM_SHAPE returns an unkeyed reply on wire 34. It may be
           byte-identical, for a different port, unavailable, or replaced. */
        memset(e.low_ip,0,16);memset(e.high_ip,0,16);e.low_port=e.high_port=0;
        if(i==3)e.shape[11]^=1;
        if(i==4)s->now_ms+=601000;
        e.kind=D2K_EV_CLIENT_TCP;e.tcp_options[0]=0;
        d2k_sched_event(s,&e);
        e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
        CHECK(!fill_hellos(s,t));
        CHECK(!!t->trig_own==(i==0));
        if(!i)CHECK(t->client_opts_known && t->client_opts_len==1 && t->client_opts[0]==1);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}
/* #86. The first and last Chrome connections had equally long records.
 * A request for the latest shape by name returned the third, without a key. */
static void parallel_client_forms(void) {
    enum { FIRST, MIDDLE, LAST, QUEUED, V6, PLAIN, NO_OPTS, LONG_HELLO,
           OTHER_CLIENT, OTHER_ADDR, OTHER_PORT, OTHER_NAME, EXPIRED, REUSED, NEW_FLOW,
           STALE_LAST, REUSED_LAST, EVICTED };
    for(int mode=FIRST;mode<=EVICTED;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        task *t=fixture(s);
        int v6=mode==V6,plain=mode==PLAIN;
        uint8_t family=v6?6:4;
        int which=mode==MIDDLE?1:(mode==LAST || mode==STALE_LAST || mode==REUSED_LAST)?2:0;
        t->family=family;
        if(v6)strcpy(t->ip,"2001:db8::2");
        t->trigger_flow=(d2k_flowkey){.family=family,.transport=6,.a_port=48001+which,.b_port=443};
        inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8::1":"192.0.2.25",t->trigger_flow.a_ip);
        inet_pton(v6?AF_INET6:AF_INET,t->ip,t->trigger_flow.b_ip);
        t->trigger_code=D2K_SUSPECT_TCP_STALL;t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trigger_shape=plain?D2K_SHAPE_MODERN:D2K_LINK_SHAPE_ECH_TCP;
        t->rx_volume_only=1;
        d2k_ev e={.family=family,.transport=6,.high_port=443};
        memcpy(e.low_ip,t->trigger_flow.a_ip,16);memcpy(e.high_ip,t->trigger_flow.b_ip,16);
        uint8_t wanted[4096];size_t wanted_len=0;
        for(int i=0;i<3;i++) {
            e.low_port=48001+i;
            if(i==0 && mode==OTHER_CLIENT)e.low_ip[3]++;
            if(i==0 && mode==OTHER_ADDR)e.high_ip[3]++;
            if(i==0 && mode==OTHER_PORT)e.high_port++;
            const char *name=i==0 && mode==OTHER_NAME?"other.example":t->name;
            if(plain) {
                CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,name,e.shape,sizeof e.shape,&e.shape_len));
            } else {
                size_t base=0, size=i==1?1932:(mode==LONG_HELLO?4096:1964);
                CHECK(!retry_offer(name,0,e.shape,sizeof e.shape,&base) && base<size);
                CHECK(!retry_offer(name,size-base,e.shape,sizeof e.shape,&e.shape_len) && e.shape_len==size);
            }
            e.shape[14]=(uint8_t)(42+i);
            if(i==which) { wanted_len=e.shape_len;memcpy(wanted,e.shape,wanted_len); }
            e.tcp_options_len=i+1;memset(e.tcp_options,1,e.tcp_options_len);
            if(mode!=NO_OPTS || i!=which) { e.kind=D2K_EV_CLIENT_TCP;d2k_sched_event(s,&e); }
            e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
            if(i==0) {
                memcpy(e.low_ip,t->trigger_flow.a_ip,16);memcpy(e.high_ip,t->trigger_flow.b_ip,16);
                e.high_port=443;
            }
        }
        if(mode==EVICTED) {
            for(int i=0;i<80;i++) {
                e.low_port=49000+i;
                e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
            }
        }
        s->now_ms+=(mode==EXPIRED || mode==STALE_LAST)?600001:2000;
        if(mode==REUSED || mode==NEW_FLOW || mode==REUSED_LAST) {
            d2k_ev fresh=e;fresh.low_port=48001+which;
            fresh.kind=mode==REUSED?D2K_EV_HELLO:D2K_EV_FLOW;
            strcpy(fresh.name,t->name);d2k_sched_event(s,&fresh);
        }
        s->meas_limit=0;
        if(mode==QUEUED || mode==STALE_LAST || mode==REUSED_LAST) {
            t->shape_armed=0;
            (void)launch_or_queue(s,t);
            if(mode==QUEUED)s->now_ms+=600001; /* A queued measurement keeps its own copy. */
        } else {
            t->state=T_SHAPE_WAIT;t->shape_request_pending=1;
            e.low_port=e.high_port=0;memset(e.low_ip,0,16);memset(e.high_ip,0,16);
            e.kind=D2K_EV_CLIENT_TCP;d2k_sched_event(s,&e);
            e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
        }
        CHECK(t->state==T_QUEUED && !t->shape_request_pending);
        CHECK(!fill_hellos(s,t));
        int match=mode<OTHER_CLIENT;
        if(!!t->trig_own!=match)fprintf(stderr,"parallel forms case=%d owned=%d\n",mode,t->trig_own);
        CHECK(!!t->trig_own==match);
        if(match) {
            CHECK(t->trig_snapped && t->trig_len==wanted_len && !memcmp(t->trig,wanted,wanted_len));
            if(mode==NO_OPTS)CHECK(!t->client_opts_known && !t->client_opts_len);
            else CHECK(t->client_opts_known && t->client_opts_len==(size_t)which+1 &&
                       !memcmp(t->client_opts,"\1\1\1",which+1));
        }
        t->state=T_PLANNING;t->researched=1;t->rx_volume_only=0;t->ech_grease=!plain;
        t->n_plans=1;t->vol.rx_cut=t->vol.rx_silent_after_handshake=1;t->flow_cut_kb=22;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        CHECK(rx_client_after_cut(s,t,s->now_ms)==match);
        CHECK(t->rx_client_goal==(match?45056u:0u));
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

static void ordinary_client_form(void) {
    d2k_sched_vol_fn saved=d2k_sched_vol_hook;
    d2k_sched_vol_hook=actual_rx_get;
    for (int mode=0;mode<4;mode++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0);
        task *t=fixture(s);
        hello_peer peer={.listener=socket(AF_INET,SOCK_STREAM,0)};
        struct sockaddr_in addr={0};socklen_t alen=sizeof addr;
        addr.sin_family=AF_INET;CHECK(inet_pton(AF_INET,"127.0.0.1",&addr.sin_addr)==1);
        CHECK(peer.listener>=0 && !bind(peer.listener,(struct sockaddr *)&addr,alen) &&
              !listen(peer.listener,1) && !getsockname(peer.listener,(struct sockaddr *)&addr,&alen));
        t->port=ntohs(addr.sin_port);
        t->trigger_flow=(d2k_flowkey){.a_port=48001,.b_port=t->port,.family=4,.transport=6};
        inet_pton(AF_INET,"192.0.2.25",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        s->tcp_shape_flow[0]=t->trigger_flow;
        if(mode==2)s->tcp_shape_flow[0].a_port++;
        strcpy(s->tcp_shape_name[0],t->name);
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,mode==3?"another.example":t->name,
                s->tcp_shape[0],sizeof s->tcp_shape[0],&s->tcp_shape_len[0]));
        CHECK(!fill_hellos(s,t));
        pthread_t th;
        CHECK(!pthread_create(&th,NULL,read_probe_hello,&peer));
        uint16_t reserved=0;
        if(mode==1) {
            worker_volume(s,t,(d2k_hello){t->trig,t->trig_len,NULL,0,0,t->trig_snapped});
        } else {
            worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;
            CHECK(!d2k_props_bind_family(4,&a->use_fd,&reserved));
            t->job=JOB_VERIFY;t->vol.rx_cut=1;
            memcpy(a->trig,t->trig,t->trig_len);a->trig_len=t->trig_len;
            a->trig_snapped=t->trig_snapped;
            worker_run(a);free(a);
            d2k_verify_close(&t->ver);
        }
        pthread_join(th,NULL);close(peer.listener);
        uint8_t list[128];size_t n=0,so=0,sl=0;
        CHECK(peer.n && (!reserved || peer.source==reserved));
        CHECK(!d2k_hello_sni(peer.bytes,peer.n,&so,&sl) && sl==strlen(t->name) &&
              !memcmp(peer.bytes+so,t->name,sl));
        CHECK(d2k_hello_alpn(peer.bytes,peer.n,list,sizeof list,&n)==1);
        if(mode<2) {
            CHECK(peer.n==t->trig_len && n==12 && !memcmp(list,"\2h2\10http/1.1",12));
            CHECK(peer.n>43 && memcmp(peer.bytes+11,t->trig+11,32));
        } else CHECK(n==9 && !memcmp(list,"\10http/1.1",9));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_vol_hook=saved;
}

static void synthesis_worker_measures_identity(void) {
    d2k_sched_ver_fn rx=d2k_sched_rx_ver_hook,generic=d2k_sched_ver_hook;
    d2k_sched_rx_ver_hook=rx_worker_probe;d2k_sched_ver_hook=generic_worker_probe;
    for(int mode=0;mode<3;mode++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->trigger_shape=mode==2?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        CHECK(!fill_hellos(s,t));t->res.verdict=D2K_V_INCONCLUSIVE;
        t->res.program_len=mode!=1;t->job=JOB_VERIFY;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        memcpy(a->trig,t->trig,t->trig_len);a->trig_len=t->trig_len;
        rx_worker_calls=generic_worker_calls=0;worker_run(a);free(a);
        CHECK(t->res_ready && rx_worker_calls==(mode==0) && generic_worker_calls==(mode!=0));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_rx_ver_hook=rx;d2k_sched_ver_hook=generic;
}

/* A ServerHello synthesis candidate exposes the same residual RX question
   as an opaque-handshake candidate. One cut is not yet an RX fingerprint. */
static void synthesis_candidate_opens_rx_ladder(void) {
    for(int negative=0;negative<5;negative++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        cat.net.searched=1;strcpy(cat.net.name,"white.example");
        if(negative==4) {cat.net.searched=0;cat.net.name[0]=0;}
        task *t=fixture(s);t->trigger_shape=D2K_SHAPE_MODERN;
        CHECK(fill_hellos(s,t)==0);
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=98,.owns_search=1};
        strcpy(r.program,"d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);t->res=r;
        verdict_to_plans(s,t,&r);t->next_plan=1;
        if(negative==3) {
            t->own_first=2;t->plan_retry=1;t->vol.rx_tls_unavailable=1;
            t->res.program_len=0;t->res.verdict=D2K_V_OPAQUE;
        }
        for(int phase=0;phase<3;phase++) {
            t->ver=(d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,.status=200,
                .body_framing_valid=1,.body_has_length=1,.body_expected=30000,
                .body_bytes=20000,.data_packets=24};
            if(phase==2) {
                t->ver.body_encoding=1;t->ver.body_bytes=4000;
                t->ver.body_complete=negative!=1;t->ver.data_packets=0;
            }
            t->ver_seen=negative==2?0:1;
            t->ver_flow.family=4;t->ver_flow.transport=6;
            t->ver_flow.a_port=1234;t->ver_flow.b_port=443;
            t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=1234,.b_port=443};
            if(!layered_rx_result(s,t,1000+phase*1000)) {
                CHECK(negative==2);break;
            }
            if(phase<2) {CHECK(!t->vol.rx_cut);CHECK(t->rx_phase==(unsigned)phase+1);t->next_plan=1;}
        }
        if(!negative || negative==3 || negative==4) {
            CHECK(!t->plan_retry && t->own_first!=2);
            CHECK(t->vol.rx_cut && t->vol.rx_at_kb==19);
            CHECK(t->n_plans>0 && strcmp(t->plans[0],r.program));
            CHECK(!t->synthesis_generation && !t->synthesis_owner);
            if(negative==4) {
                CHECK(t->rx_volume_candidate_pending);
                size_t before=t->net_probe_next;
                t->n_plans=t->next_plan=0;
                CHECK(refill_from_fallback(s,t)>0 && t->net_probe_next>before);
                CHECK(!t->fb_next);
            } else CHECK(t->rx_volume_next_variant>0);
        } else CHECK(!t->vol.rx_cut);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A failed continuation must leave the target discoverable by plan news.
   Catalog compatibility is tested by a new baseline/trial, across boxes. */
static void failed_synthesis_waits_for_new_own_plan(void) {
    d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);t->trigger_shape=D2K_SHAPE_MODERN;
    t->trigger_code=D2K_SUSPECT_RST;t->state=T_PLANNING;
    strcpy(t->box_id,"box-old-measurement");
    int context=0;t->synthesis_context=&context;t->synthesis_resume_pending=-1;
    CHECK(synthesis_resume(s,t)==1);
    target_cooldown *c=cooldown_find(s,"summary.example",6,4);
    CHECK(c && c->exhausted);
    d2k_cat_box *b=box_ensure(&cat,"box-new-measurement");
    const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
    CHECK(!bind_confirmed(&cat,b->id,"new-plan",text,"tls","donor.example","name",6,4,
        D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
    d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
    d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
    capture_spawn=1;s->plan_news=1;s->plan_gen=1;plan_news_tick(s,1000);capture_spawn=0;
    t=task_of(s,"summary.example",6,4);
    CHECK(t && t->state==T_ASKING && t->own_first==1);
    if(t)t->th_live=0;
    d2k_sched_tcp_base_hook=saved;d2k_sched_free(s);d2k_catalog_free(&cat);
}

static int family_ack_status,family_ack_calls;
static int family_ack_probe(const char *ip,uint16_t port,uint32_t mark,
                            const volatile sig_atomic_t *stop,int *probes,int pair_allowed) {
    CHECK(pair_allowed==(family_ack_status==0));
    CHECK(!strcmp(ip,"127.0.0.1") && port==443 && mark==0x2d && !*stop);
    family_ack_calls++;
    *probes=family_ack_status==0?3:1;
    return family_ack_status;
}
static void family_endpoint_failed(void *ctx,const char *name,const char *ip,uint16_t port) {
    CHECK(!strcmp(name,"new.example.com") && !strcmp(ip,"127.0.0.1") && port==443);
    (*(int *)ctx)++;
}
/* Searches 9 and 10 entered the installed family's verifier before the
 * neutral question. Neither the inherited rule nor a reset proves silence. */
static void family_endpoint_first(d2k_catalog *cat,const installed_area *area) {
    enum { DEAD, LIVE, LOCAL, REPEAT, SNAPSHOT, DEAD_SNAPSHOT, WITHDRAWN,
           RST, NO_DNS, NO_CHECK, SILENCE, OTHER_PORT };
    d2k_sched_tcp_ack_fn saved=d2k_sched_tcp_ack_hook;
    for(int mode=DEAD;mode<=OTHER_PORT;mode++){
        d2k_sched *s=d2k_sched_new(cat,-1,0x2d);
        task *t=fixture(s);
        CHECK(!area_reserve(s,1));
        s->areas[0]=*area;s->n_areas=1;
        strcpy(t->name,"new.example.com");
        t->trigger_code=mode==REPEAT?D2K_SUSPECT_REPEAT:mode==RST?D2K_SUSPECT_RST:
                        mode==SILENCE?D2K_SUSPECT_SILENT:D2K_SUSPECT_RST_CUT;
        t->trigger_planned=D2K_LINK_PLANNED_YES;
        t->trigger_shape=D2K_SHAPE_MODERN;
        if(mode==OTHER_PORT)t->port=8443;
        int failures=0;
        if(mode!=NO_DNS)d2k_sched_on_address_failure(s,family_endpoint_failed,&failures);
        d2k_sched_tcp_ack_hook=mode==NO_CHECK?NULL:family_ack_probe;
        family_ack_calls=0;
        family_ack_status=(mode==LIVE || mode==SNAPSHOT || mode==WITHDRAWN)?1:mode==LOCAL?-1:0;
        s->cpu_valid=s->mem_valid=s->ct_valid=1;
        s->meas_limit=family_ack_status==0?4:1;
        captured_worker=NULL;capture_spawn=1;
        CHECK(start_search(s,t));
        CHECK(t->family_fast==1 && t->n_plans==1 && !t->next_plan);
        if(mode<=RST){
            CHECK(t->state==T_ASKING && t->addr_recheck && captured_worker && !failures);
            if(captured_worker && t->addr_recheck){
                if(mode==SNAPSHOT || mode==DEAD_SNAPSHOT){
                    t->snap_stop=1;t->snap_len=t->trig_len;
                    memcpy(t->snap,t->trig,t->snap_len);
                }
                progress_sink previous=g_progress_sink;
                worker_run(captured_worker);g_progress_sink=previous;
                t->th_live=0;captured_worker=NULL;
                CHECK(family_ack_calls==1 && !failures && t->res_ready);
                if(mode==WITHDRAWN)s->areas[0].confirmed=0;
                d2k_sched_tick(s,1100);
                CHECK(!s->confirms);
                if(mode==SNAPSHOT)CHECK(t->reasked && t->trig_snapped);
                if(mode!=WITHDRAWN)CHECK(!captured_worker);
                if(family_ack_status==0) {
                    CHECK(failures==1 && dead_find(s,"new.example.com",6,4,"127.0.0.1"));
                    CHECK(t->state!=T_PLANNING && cat->boxes[0].binds[0].enabled);
                }else if(mode==WITHDRAWN){
                    CHECK(!failures && t->state==T_ASKING && captured_worker &&
                          !t->n_plans && !t->addr_recheck && t->family_fast!=1);
                }else CHECK(!failures && t->state==T_PLANNING && t->family_fast==1 &&
                           t->n_plans==1 && !t->next_plan && !t->addr_recheck);
            }
        }else CHECK(!failures && !captured_worker && t->state==T_PLANNING && !family_ack_calls);
        capture_spawn=0;t->th_live=0;captured_worker=NULL;
        d2k_sched_free(s);
    }
    d2k_sched_tcp_ack_hook=saved;
}

static void installed_family_skips_plan_news(void) {
    d2k_catalog cat={0};
    d2k_group_state *groups=calloc(1,sizeof *groups);
    d2k_cat_box box={0};d2k_cat_plan plan={0};d2k_cat_binding bind={0};
    CHECK(groups!=NULL);
    if(!groups)return;
    cat.groups=groups;cat.boxes=&box;cat.n_boxes=1;
    box.plans=&plan;box.n_plans=1;box.binds=&bind;box.n_binds=1;
    strcpy(box.id,"family-box");
    strcpy(plan.id,"plan-family");strcpy(plan.proto,"tls");plan.enabled=1;
    plan.text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
    strcpy(bind.kind,"name");strcpy(bind.target,"a.example.com");
    strcpy(bind.plan_id,plan.id);bind.enabled=1;bind.level=3;
    bind.transport=6;bind.family=4;bind.shape=D2K_SHAPE_MODERN;
    for(int i=0;i<3;i++) {
        d2k_group_observation o={0};
        snprintf(o.name,sizeof o.name,"%c.example.com",'a'+i);
        strcpy(o.plan_id,plan.id);
        CHECK(!d2k_group_key_make(&o.key,6,4,D2K_SHAPE_MODERN,"/",""));
        o.evidence=D2K_GROUP_BLOCKED_CONFIRMED;o.at=1000+i;
        CHECK(d2k_group_learn(groups,&o)>0);
    }
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    CHECK(s!=NULL);
    if(s) {
        d2k_group_key key={0};d2k_domain_group group;
        CHECK(!d2k_group_key_make(&key,6,4,D2K_SHAPE_MODERN,"/",""));
        CHECK(d2k_group_match(groups,"new.example.com",&key,&group)!=NULL);
        CHECK(!area_reserve(s,1));
        int installed=0;
        for(size_t i=0;i<d2k_group_slots(groups);i++)
            if(desired_area(s,i,&s->areas[0])){installed=1;break;}
        CHECK(installed);
        if(installed) {
            s->areas[0].confirmed=1;s->areas[0].confirmed_event=1;
            s->n_areas=1;s->now_ms=1000;
            family_endpoint_first(&cat,s->areas);
            target_cooldown *c=&s->cooldowns[0];
            c->used=c->exhausted=1;c->transport=6;c->family=4;
            c->port=443;c->trigger_shape=D2K_SHAPE_MODERN;c->until_ms=61000;
            strcpy(c->name,"new.example.com");strcpy(c->ip,"192.0.2.1");
            task probe={0};
            strcpy(probe.name,c->name);probe.transport=6;probe.family=4;
            probe.trigger_shape=D2K_SHAPE_MODERN;
            CHECK(installed_family_ready(s,&probe,0,0));
            d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
            d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;capture_spawn=1;
            CHECK(!plan_news_recheck(s,c,1000));
            capture_spawn=0;d2k_sched_tcp_base_hook=saved;
            task *t=task_of(s,c->name,6,4);
            if(t)t->th_live=0;
            CHECK(!d2k_sched_active(s));
        }
        d2k_sched_free(s);
    }
    free(groups);
}

static void ipv6_late_silence_checks_verified_ipv4(void) {
    for(int complete=0;complete<2;complete++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        CHECK(s!=NULL);
        if(!s)continue;
        d2k_sched_family_path(s,"/tmp/d2k-family-summary-test");
        task *t=fixture(s);
        strcpy(t->name,"ru.numista.com");
        strcpy(t->ip,"2a06:98c1:3122:8000::");
        t->family=6;t->state=T_ASKING;t->res_ready=1;
        t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
        t->res.verdict=D2K_V_CLEAR;
        t->vol.rx_direct_complete=complete;
        capture_spawn=1;
        d2k_sched_tick(s,1000);
        capture_spawn=0;
        if(!complete) {
            CHECK(t->state==T_FAMILY_PROBE && t->job==JOB_FAMILY_PROBE);
            CHECK(cooldown_find(s,t->name,6,6)==NULL);
        } else CHECK(t->state!=T_FAMILY_PROBE);
        t->th_live=0;
        d2k_sched_free(s);
        d2k_catalog_free(&cat);
    }
}

static void failed_http_is_not_a_direct_success(void) {
    for (int complete = 0; complete < 2; complete++) {
        d2k_catalog cat = {0};
        d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
        task *t = fixture(s);
        t->state = T_ASKING;
        t->trigger_code = D2K_SUSPECT_RST;
        t->res_ready = 1;
        t->res.verdict = D2K_V_CLEAR;
        t->vol.verdict = D2K_VOL_PASSED;
        t->vol.rx_direct_complete = complete;
        t->vol.rx_unmeasured = !complete;
        d2k_sched_set_say(s, collect, NULL);
        d2k_sched_tick(s, 1000);
        CHECK((strstr(rows, "outcome=probe-direct") != NULL) == complete);
        CHECK((strstr(rows, "outcome=inconclusive") != NULL) == !complete);
        if (!complete) CHECK(strstr(rows, "объём ответа измерить не удалось"));
        d2k_sched_free(s);
        d2k_catalog_free(&cat);
    }
}

static void direct_cooldown_is_endpoint_local(void) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    task *t = fixture(s);
    t->trigger_code = D2K_SUSPECT_RST;
    strcpy(t->ip, "192.0.2.21");
    cooldown_record(s, t, 0);
    task_reset(s, t);
    d2k_ev e = {.kind = D2K_EV_SUSPECT, .transport = 6, .family = 4,
        .code = D2K_SUSPECT_RST, .low_port = 443, .high_port = 46231,
        .client_side = D2K_CLIENT_SIDE_HIGH, .planned = D2K_LINK_PLANNED_NO};
    inet_pton(AF_INET, "192.0.2.21", e.low_ip);
    inet_pton(AF_INET, "198.51.100.5", e.high_ip);
    CHECK(cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));

    inet_pton(AF_INET, "192.0.2.22", e.low_ip);
    CHECK(!cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));
    inet_pton(AF_INET, "192.0.2.21", e.low_ip);
    e.low_port = 8443;
    CHECK(!cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

static void measurement_timeout_does_not_cooldown(void) {
    for(int mode=0;mode<3;mode++) {
        int typed=mode!=0;
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->state=T_ASKING;t->res_ready=1;
        strcpy(t->ip,mode==1?"192.0.2.22":"192.0.2.21");
        t->res.verdict=typed?D2K_V_FLAKY:D2K_V_INCONCLUSIVE;
        t->res.dial_deadline=typed;
        d2k_sched_tick(s,1000);
        CHECK((cooldown_find(s,"summary.example",6,4)!=NULL)==!typed);
        CHECK(!cat.n_boxes && !t->n_plans);
        CHECK(t->state==(typed?T_FREE:T_RESTING));
        /* New RST on the same or another A record during the old rest. */
        d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=6,.family=4,
            .code=D2K_SUSPECT_RST,.low_port=443,.high_port=46232,
            .client_side=D2K_CLIENT_SIDE_HIGH,.planned=D2K_LINK_PLANNED_NO};
        inet_pton(AF_INET,"192.0.2.22",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        s->now_ms=1500;
        s->measure_start_seen=1;s->last_measure_start_ms=1500;
        uint64_t before=s->report_sequence;
        on_suspect_as(s,&e,"summary.example",0);
        task *next=task_of(s,"summary.example",6,4);
        CHECK(s->report_sequence==before+(uint64_t)typed);
        if(typed) CHECK(next && next->state==T_QUEUED && !strcmp(next->ip,"192.0.2.22") &&
                        next->trigger_flow.b_port==46232);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #75: the full direct check of a late reset returned a short challenge.
   A later confirmed retransmission must still reach the scheduler. */
static void short_probe_then_late_repeat(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    t->state=T_ASKING; t->res_ready=1;
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    t->res.verdict=D2K_V_INCONCLUSIVE;
    t->vol.verdict=D2K_VOL_SHORT; t->vol.rx_short=1;
    t->vol.rx_short_bytes=5000; t->vol.rx_short_status=403;
    (void)d2k_sched_tick(s,900);
    CHECK(t->state==T_RESTING);
    d2k_ev ev={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,
               .low_port=51001,.high_port=443,.client_side=1,
               .code=D2K_SUSPECT_LATE_SILENCE};
    strcpy(ev.name,"summary.example");
    inet_pton(AF_INET,"127.0.0.1",ev.high_ip);
    CHECK(cooldown_blocks(s,ev.name,6,4,ev.code,&ev,NULL));
    ev.num=1;
    CHECK(!cooldown_blocks(s,ev.name,6,4,ev.code,&ev,NULL));
    s->pending_flow_cut_kb=16;
    captured_worker=NULL;capture_spawn=1;
    (void)on_suspect_as(s,&ev,ev.name,0);
    capture_spawn=0;
    t=task_of(s,ev.name,6,4);
    CHECK(t && t->state!=T_RESTING && t->trigger_code==ev.code && t->flow_cut_kb==16);
    if(t && captured_worker) t->th_live=0; /* no real thread in this fixture */
    captured_worker=NULL;
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* A short refusal on the probe cannot decide the client's transfer.
   Carry the measured cut through the worker boundary and into planning. */
static void client_cut_after_clear_handshake(int volume_only, int short_bytes, int direct_status,
                                             int status, int complete, int defer) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    task *t = fixture(s);
    t->trigger_code = volume_only ? D2K_SUSPECT_RST_AFTER_APP : D2K_SUSPECT_TCP_STALL;
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, t->name, t->trig,
                                 sizeof t->trig, &t->trig_len) == 0);
    t->vol.verdict = D2K_VOL_SHORT;
    t->vol.rx_short = 1;
    t->vol.rx_short_bytes = short_bytes;
    t->vol.rx_short_status = direct_status;
    CHECK(!worker_volume_cut(s, t) && !t->vol.rx_cut && !t->res_ready);
    t->flow_cut_kb = d2k_flow_cut_kb(16384, 3100, 2, 1, 1);
    t->vol.rx_direct_complete = 1;
    CHECK(!worker_volume_cut(s, t) && !t->vol.rx_cut && !t->res_ready);
    t->vol.rx_direct_complete = 0;
    t->rx_volume_only = volume_only;
    d2k_vres handshake = {.verdict = D2K_V_CLEAR};
    int done = worker_volume_cut(s, t);
    CHECK(done && t->res_ready && t->res.verdict == D2K_V_INCONCLUSIVE);
    CHECK(!t->rx_volume_only && t->vol.rx_cut && t->vol.rx_at_kb == 16);
    strcpy(cat.net.name,"example.org");
    d2k_sched_set_say(s,collect,NULL);
    verdict_to_plans(s, t, done ? &t->res : &handshake);
    CHECK(t->n_plans > 0 && !cat.n_boxes);
    /* #78: only the client's counters stalled. The anonymous resource
       returns a complete error page, even with a plan. */
    CHECK(strstr(rows,"остановка потока клиента") && !strstr(rows,"повторяемый обрыв входящего"));
    t->state=T_VERIFY; t->next_plan=1;
    t->ver.level=D2K_VER_APPLICATION; t->ver.name_ok=1; t->ver.negotiated_tls=1;
    t->ver.status=status;
    t->ver.body_complete=complete;
    t->ver.body_bytes=short_bytes;
    verify_confirm(s,t,900);
    CHECK(!cat.n_boxes && !s->confirms && strstr(rows,"outcome=inconclusive"));
    CHECK(cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_TCP_STALL,NULL,NULL)==defer);
    CHECK(cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST_AFTER_APP,NULL,NULL)==defer);
    CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST,NULL,NULL));
    /* A confirmed retransmission after the initial window is fresh evidence,
       but the same one repeated after another short denial is not. */
    d2k_ev late={.code=D2K_SUSPECT_LATE_SILENCE,.family=4,.transport=6,.num=2};
    CHECK(!cooldown_blocks(s,"summary.example",6,4,late.code,&late,NULL));
    if(defer) {
        target_cooldown *cd=cooldown_find(s,"summary.example",6,4);
        CHECK(cd!=NULL);
        if(cd) cd->signal_code=late.code;
        CHECK(cooldown_blocks(s,"summary.example",6,4,late.code,&late,NULL));
    }
    CHECK(!cooldown_blocks(s,"summary.example",6,6,D2K_SUSPECT_TCP_STALL,NULL,NULL));
    s->now_ms+=SCHED_INCOMPLETE_BACKOFF_MS;
    CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_TCP_STALL,NULL,NULL));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

/* Two different server datagrams may arrive before the same scheduler tick. */
static void queued_udp_endpoints(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.client_side=D2K_CLIENT_SIDE_LOW,
              .low_port=52827,.high_port=7784,.shape_len=29,.shape={1}};
    inet_pton(AF_INET,"100.64.0.2",e.low_ip);
    inet_pton(AF_INET,"192.0.2.8",e.high_ip);
    on_shape(s,&e);
    e.shape[0]=2;
    inet_pton(AF_INET,"192.0.2.9",e.high_ip);
    on_shape(s,&e);
    e.high_port=7796;e.shape[0]=3;
    on_shape(s,&e);
    capture_spawn=1;
    CHECK(udp_ask_drain(s)==3);
    capture_spawn=0;
    task *a=NULL,*b=NULL,*c=NULL;
    for(size_t i=0;i<s->task_count;i++) {
        task *t=s->tasks[i];
        if(t->state==T_FREE)continue;
        if(!strcmp(t->ip,"192.0.2.8"))a=t;
        else if(t->port==7784)b=t;
        else if(t->port==7796)c=t;
    }
    CHECK(c && c->trig_len==29 && c->trig[0]==3);
    if(c)c->th_live=0;
    CHECK(a && a->trig_len==29 && a->trig[0]==1);
    CHECK(b && b->trig_len==29 && b->trig[0]==2);
    if(a)a->th_live=0;
    if(b)b->th_live=0;
    captured_worker=NULL;
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static d2k_ct_tuple pending_peer;
static d2k_ct_info pending_sample;
static unsigned pending_reads;
static int pending_gone;
static int pending_query(const d2k_ct_tuple *q,d2k_ct_info *sample) {
    pending_reads++;
    if(memcmp(q,&pending_peer,sizeof *q))return 1;
    *sample=pending_sample;
    return pending_gone?1:0; /* a miss must not reuse old counters */
}

static int pending_timed_query(const d2k_ct_tuple *q,int64_t since,d2k_ct_info *sample) {
    CHECK(since==1000); /* original snapshot, even when the queue drains later */
    return pending_query(q,sample);
}

/* #93–94. Only a synthetic silence question can be answered early.
   The hook records decisions without sending a client datagram. */
static void pending_udp_answer(void) {
    enum { QUIET, EMPTY, PAYLOAD, UNKNOWN, OTHER_PORT, OTHER_CLIENT, EXPIRED, CASES };
    for(int v6=0;v6<2;v6++)for(int queue=0;queue<2;queue++)for(int mode=0;mode<CASES;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        CHECK(s!=NULL);
        if(!s)continue;
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_set_ct_query(s,pending_query);
        d2k_sched_set_udp_snapshot_query(s,pending_timed_query);
        d2k_sched_event_time(s,1000);
        d2k_ev e={.kind=D2K_EV_SHAPE,.family=v6?6:4,.transport=17,.shape_len=48,.shape={1},
                  .low_port=v6?50104:48131,.high_port=v6?48131:50104,
                  .client_side=v6?D2K_CLIENT_SIDE_HIGH:D2K_CLIENT_SIDE_LOW};
        int af=v6?AF_INET6:AF_INET;
        inet_pton(af,v6?"2001:db8::9":"192.168.8.7",e.low_ip);
        inet_pton(af,v6?"fd00::7":"192.0.2.9",e.high_ip);
        pending_peer=(d2k_ct_tuple){.family=e.family,.proto=17,
            .sport_be={48131>>8,48131&255},.dport_be={50104>>8,50104&255}};
        memcpy(pending_peer.src,v6?e.high_ip:e.low_ip,16);
        memcpy(pending_peer.dst,v6?e.low_ip:e.high_ip,16);
        if(mode==OTHER_CLIENT)pending_peer.src[v6?15:3]++;
        if(mode==OTHER_PORT)pending_peer.sport_be[1]++;
        pending_reads=0;
        pending_sample=(d2k_ct_info){.orig_pkts=3,.orig_bytes=372,.counters_known=mode!=UNKNOWN};
        pending_gone=!queue && mode==EXPIRED;
        d2k_ct_info after=pending_sample;
        if(mode!=QUIET) {
            after.reply_pkts=1;
            after.reply_bytes=mode==EMPTY?(v6?48:28):157;
        }
        if(!queue)pending_sample=after;
        if(queue)s->meas_limit=0;
        captured_worker=NULL;capture_spawn=1;rows[0]=0;
        d2k_sched_event(s,&e);
        (void)udp_ask_drain(s);
        if(queue) {
            CHECK(queued_measurements(s)==1 && !captured_worker);
            pending_gone=mode==EXPIRED;
            pending_sample=after;
            s->meas_limit=1;
            d2k_sched_tick(s,2000);
        }
        CHECK(!queued_measurements(s) && !cat.n_boxes && !s->confirms);
        CHECK(pending_reads==(unsigned)(1+queue));
        CHECK((captured_worker==NULL)==(mode==PAYLOAD));
        CHECK(!!s->measure_start_seen==(mode!=PAYLOAD));
        if(mode==PAYLOAD) {
            CHECK(!strstr(rows,"запускаю поиск") && !strstr(rows,"мерю байтами клиента"));
            /* A new connection reusing that port starts with zero replies. */
            pending_sample.reply_pkts=pending_sample.reply_bytes=0;
            d2k_sched_set_udp_snapshot_query(s,NULL);
            d2k_sched_event(s,&e);
            (void)udp_ask_drain(s);
            CHECK(captured_worker!=NULL);
        }
        for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
        capture_spawn=0;captured_worker=NULL;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* Same UDP endpoint behind NAT. A late reply for the first socket must
   not remove the still unanswered second socket from a busy queue. */
static void pending_udp_pair(void) {
    for(int other_ip=0;other_ip<2;other_ip++)for(int reply=0;reply<2;reply++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        CHECK(s!=NULL);
        if(!s)continue;
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_set_ct_query(s,pending_query);
        d2k_sched_event_time(s,1000);
        d2k_ev a={.kind=D2K_EV_SHAPE,.family=4,.transport=17,.shape_len=48,.shape={1},
                  .low_port=48131,.high_port=50104,.client_side=D2K_CLIENT_SIDE_LOW,
                  .low_ip={192,168,8,7},.high_ip={192,0,2,9}};
        d2k_ev b=a;
        if(other_ip)b.low_ip[3]++;else b.low_port++;
        b.shape[0]=2;
        pending_peer=(d2k_ct_tuple){.family=4,.proto=17,
            .sport_be={48131>>8,48131&255},.dport_be={50104>>8,50104&255},
            .src={192,168,8,7},.dst={192,0,2,9}};
        pending_sample=(d2k_ct_info){.orig_pkts=3,.orig_bytes=372,.counters_known=1};
        pending_gone=0;pending_reads=0;
        captured_worker=NULL;capture_spawn=1;rows[0]=0;s->meas_limit=0;
        d2k_sched_event(s,&a);
        d2k_sched_event(s,&b);
        (void)udp_ask_drain(s);
        CHECK(queued_measurements(s)==2 && !captured_worker);
        if(reply) {
            pending_sample.reply_pkts=1;
            pending_sample.reply_bytes=128;
        }
        s->meas_limit=1;
        d2k_sched_tick(s,2000);
        d2k_sched_tick(s,2100);
        CHECK(captured_worker && queued_measurements(s)==(size_t)!reply && !s->confirms && !cat.n_boxes);
        if(captured_worker) {
            const worker_arg *w=captured_worker;
            CHECK(w->trig_len==48 && w->trig[0]==(reply?2:1));
            CHECK(ev_matches_flow(reply?&b:&a,&w->t->trigger_flow));
        }
        for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
        capture_spawn=0;captured_worker=NULL;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static d2k_ct_tuple game_tuple;
static d2k_ct_info game_counters;
static int game_ct(const d2k_ct_tuple *tuple,d2k_ct_info *info) {
    CHECK(!memcmp(tuple,&game_tuple,sizeof game_tuple));
    *info=game_counters;
    return 0;
}

static d2k_ct_tuple silent_game_tuple;
static int game_pair_ct(const d2k_ct_tuple *tuple,d2k_ct_info *info) {
    if(memcmp(tuple,&silent_game_tuple,sizeof silent_game_tuple))return game_ct(tuple,info);
    *info=(d2k_ct_info){.counters_known=1,.orig_bytes=1064};
    return 0;
}

/* #109. A reply to one client must leave the other client's datagram
   queued, even when both use the same UDP server during the start gap. */
static void same_server_udp_flows(void) {
    for(int v6=0;v6<2;v6++)
    for(int change_ip=0;change_ip<2;change_ip++)
    for(int use_ct=0;use_ct<2;use_ct++)
    for(int answered=0;answered<2;answered++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_event_time(s,1000);
        s->measure_start_seen=1;s->last_measure_start_ms=1000;
        d2k_ev flow[2]={{.kind=D2K_EV_SHAPE,.transport=17,.family=v6?6:4,
            .low_port=v6?3001:52827,.high_port=v6?52827:3001,.shape_len=131,.shape={1}}};
        inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8::8":"100.64.0.2",flow[0].low_ip);
        inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8:1::2":"192.0.2.8",flow[0].high_ip);
        flow[1]=flow[0];
        flow[1].shape[130]=2;
        if(change_ip) {
            uint8_t *client=v6?flow[1].high_ip:flow[1].low_ip;
            client[v6?15:3]++;
        } else if(v6)flow[1].high_port++;
        else flow[1].low_port++;
        const d2k_ev *silent=&flow[1-answered];
        flow_tuple_from_ev(silent,&silent_game_tuple);
        flow_tuple_from_ev(&flow[answered],&game_tuple);
        game_counters=(d2k_ct_info){.counters_known=1,.orig_bytes=1064};
        if(use_ct)d2k_sched_set_ct_query(s,game_pair_ct);
        rows[0]=0;captured_worker=NULL;capture_spawn=1;
        for(int i=0;i<2;i++) {
            int now=1050+50*i;
            d2k_sched_event_time(s,now);
            d2k_sched_event(s,&flow[i]);
            d2k_sched_tick(s,now);
        }
        if(answered==1) {
            /* A repeated SHAPE must find the second task, not create a third. */
            d2k_sched_event_time(s,1125);
            d2k_sched_event(s,&flow[1]);
            d2k_sched_tick(s,1125);
        }
        CHECK(!captured_worker && queued_measurements(s)==2);
        d2k_sched_event_time(s,1150);
        if(use_ct) {
            game_counters.reply_pkts=1;game_counters.reply_bytes=659;
        } else {
            d2k_ev *reply=&flow[answered];
            reply->kind=D2K_EV_EXCHANGE;reply->num=48;reply->planned=D2K_LINK_PLANNED_NO;
            d2k_sched_event(s,reply);
        }
        const int ticks[]={1300,1600,5000};
        int launches=0;
        for(size_t i=0;i<sizeof ticks/sizeof ticks[0];i++) {
            captured_worker=NULL;
            d2k_sched_tick(s,ticks[i]);
            if(!captured_worker)continue;
            launches++;
            CHECK(ev_matches_flow(silent,&captured_worker->t->trigger_flow));
            CHECK(captured_worker->trig_len==silent->shape_len &&
                  !memcmp(captured_worker->trig,silent->shape,silent->shape_len));
        }
        capture_spawn=0;
        CHECK(launches==1 && !queued_measurements(s) && measurements_in_flight(s)==1);
        for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
        captured_worker=NULL;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static unsigned startup_queries;
static int64_t startup_since;
static int startup_snapshot(const d2k_ct_tuple *tuple,int64_t since,d2k_ct_info *ci) {
    CHECK(since==startup_since);
    startup_since+=2000;
    startup_queries++;
    return game_ct(tuple,ci);
}

/* #108. With counters visible past packet 31, the first exchange
   still received data after sample one. The second started sampling
   just past five seconds. Both clients kept sending for ~12 s. */
static void udp_startup_burst(void) {
    enum { FIRST, SECOND, HEALTHY, IDLE, MISSING, RESET, REUSED, FEW, PLANNED, OLD, LATE_CHECK };
    for(int mode=FIRST;mode<=LATE_CHECK;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_set_ct_query(s,game_ct);
        d2k_sched_set_udp_snapshot_query(s,startup_snapshot);
        startup_queries=0;
        d2k_sched_event_time(s,1000);
        d2k_ev e={.kind=D2K_EV_FLOW,.transport=17,.family=4,.client_side=D2K_CLIENT_SIDE_LOW,
            .low_port=52827,.high_port=mode==FIRST?3000:41234,.flow_incarnation=8,.flow_epoch={42}};
        inet_pton(AF_INET,"100.64.0.2",e.low_ip);
        inet_pton(AF_INET,"192.0.2.8",e.high_ip);
        flow_tuple_from_ev(&e,&game_tuple);
        rows[0]=0;
        d2k_sched_event(s,&e);
        e.kind=D2K_EV_SHAPE;e.shape_len=131;e.shape[0]=1;
        d2k_sched_event(s,&e);
        e.kind=D2K_EV_EXCHANGE;e.code=D2K_UDP_PROOF_NONE;e.num=48;
        e.planned=D2K_LINK_PLANNED_NO;e.client_side=0;
        d2k_sched_event(s,&e);
        CHECK(!udp_ask_drain(s));
        flow_watch *w=&s->flowwatch[0];
        /* Intermediate counters approximate the two-second checkpoints
           from adjacent router snapshots, not exact packet timestamps. */
        int64_t first=1000+(mode==FIRST?1516:mode==OLD?6001:5187);
        startup_since=first;
        game_counters=mode==FIRST?
            (d2k_ct_info){.counters_known=1,.orig_pkts=5,.reply_pkts=9,.orig_bytes=1141,.reply_bytes=5121}:
            (d2k_ct_info){.counters_known=1,.orig_pkts=99,.reply_pkts=19,.orig_bytes=46855,.reply_bytes=15096};
        d2k_sched_event_time(s,first);
        flowwatch_tick(s,first);
        CHECK(!w->obs_asked_ms && w->samples==1);
        CHECK(d2k_sched_queue_wait_ms(s,first)==(mode==OLD?-1:2000));
        if(mode==FIRST) {
            s->receipt_wakeup_ms=first+120;
            CHECK(d2k_sched_queue_wait_ms(s,first)==120);
            s->receipt_wakeup_ms=0;
        }
        flowwatch_tick(s,first+1999);
        CHECK(!startup_queries);
        if(mode!=IDLE)game_counters=mode==FIRST?
            (d2k_ct_info){.counters_known=1,.orig_pkts=49,.reply_pkts=20,.orig_bytes=22282,.reply_bytes=16930}:
            (d2k_ct_info){.counters_known=1,.orig_pkts=183,.reply_pkts=19,.orig_bytes=87530,.reply_bytes=15096};
        if(mode==MISSING)game_counters.counters_known=0;
        d2k_sched_event_time(s,first+2000);
        flowwatch_tick(s,first+2000);
        CHECK(!w->obs_asked_ms && w->samples==1);
        CHECK(startup_queries==(mode==OLD?0u:1u));
        int again=mode!=OLD && mode!=IDLE && mode!=MISSING;
        CHECK(d2k_sched_queue_wait_ms(s,first+2000)==(again?2000:-1));
        game_counters=mode==FIRST?
            (d2k_ct_info){.counters_known=1,.orig_pkts=112,.reply_pkts=20,.orig_bytes=53113,.reply_bytes=16930}:
            (d2k_ct_info){.counters_known=1,.orig_pkts=248,.reply_pkts=19,.orig_bytes=109106,.reply_bytes=15096};
        if(mode==HEALTHY){game_counters.reply_pkts++;game_counters.reply_bytes+=400;}
        if(mode==FEW)game_counters.orig_pkts=185;
        if(mode==RESET)game_counters.orig_bytes=123;
        if(mode==PLANNED)w->execution_id=123;
        if(mode==REUSED) {
            e.kind=D2K_EV_FLOW;e.client_side=D2K_CLIENT_SIDE_LOW;e.flow_incarnation++;
            d2k_sched_event(s,&e);
        }
        int64_t now=first+(mode==LATE_CHECK?4900:4000);
        d2k_sched_event_time(s,now);
        flowwatch_tick(s,now);
        if(mode==FIRST || mode==SECOND) {
            CHECK(w->obs_asked_ms==now && w->escalated && w->samples==1);
            task *owner=task_of(s,"192.0.2.8",17,4);
            CHECK(owner && owner->state==T_RAW_MEASURE_ACK && !owner->trial_installed &&
                  owner->raw_measure_request.generation==8 &&
                  !memcmp(owner->raw_measure_request.token,w->obs_token,16));
            CHECK(strstr(rows,mode==FIRST?"elapsed_ms=5516 silent_tx=63":"elapsed_ms=9187 silent_tx=65"));
            CHECK(d2k_sched_queue_wait_ms(s,now)==(mode==FIRST?1000:-1));
            d2k_sched_event_time(s,first+5000);
            flowwatch_tick(s,first+5000);
            CHECK(w->obs_asked_ms==now && w->samples==2 && startup_queries==2);
        } else CHECK(!w->obs_asked_ms && !w->escalated);
        CHECK(!s->confirms && !queued_measurements(s));
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* A direct UDP reply cancels replay. Only a continued exchange gets
   follow-up samples. Never report counters for a replacement tuple. */
static void udp_after_reply(void) {
    enum { SINGLE, REPLACED, QUIET, MOVING, RESET_LATE, EARLY, DELAYED, FEW, ACTIVE, NO_ID, NO_COUNTERS, LATE };
    for(int mode=SINGLE;mode<=LATE;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_set_ct_query(s,game_ct);
        d2k_sched_event_time(s,1000);
        d2k_ev e={.kind=D2K_EV_FLOW,.transport=17,.family=4,.client_side=D2K_CLIENT_SIDE_LOW,
            .low_port=52827,.high_port=3001,.flow_incarnation=8,.flow_epoch={42}};
        inet_pton(AF_INET,"100.64.0.2",e.low_ip);
        inet_pton(AF_INET,"192.0.2.8",e.high_ip);
        flow_tuple_from_ev(&e,&game_tuple);
        rows[0]=0;
        d2k_sched_event(s,&e);
        e.kind=D2K_EV_SHAPE;e.shape_len=131;e.shape[0]=1;
        d2k_sched_event(s,&e);
        e.kind=D2K_EV_EXCHANGE;e.code=D2K_UDP_PROOF_NONE;e.num=48;
        e.planned=D2K_LINK_PLANNED_NO;e.client_side=0;
        if(mode==NO_ID)e.flow_incarnation=0;
        d2k_sched_event(s,&e);
        CHECK(strstr(rows,"ответ UDP 48 Б") && !udp_ask_drain(s));
        if(mode>=EARLY) {
            /* #108. Disconnect at +10 s. Two ordinary silence steps
               only asked for observation at +14 s. No port-specific rule. */
            game_counters=(d2k_ct_info){.counters_known=1,.orig_pkts=35,.orig_bytes=16000,
                .reply_pkts=20,.reply_bytes=14165};
            /* The field samples were at +2645 and +10512 ms. A normal
               tick between them must not discard the earlier deadline. */
            int64_t first=mode==DELAYED?3645:4000;
            if(mode==DELAYED)game_counters=(d2k_ct_info){.counters_known=1,
                .orig_pkts=6,.orig_bytes=1588,.reply_pkts=18,.reply_bytes=15424};
            d2k_sched_event_time(s,first);
            flowwatch_tick(s,first);
            CHECK(!s->flowwatch[0].obs_asked_ms);
            if(mode==NO_ID)CHECK(d2k_sched_queue_wait_ms(s,first)==-1);
            else CHECK(strstr(rows,"flow=8 sample=1") &&
                       strstr(rows,mode==DELAYED?"rx_bytes=15424":"rx_bytes=14165"));
            game_counters.orig_pkts=mode==FEW?37:46;game_counters.orig_bytes=20753;
            if(mode==ACTIVE){game_counters.reply_pkts++;game_counters.reply_bytes+=400;}
            if(mode==NO_COUNTERS)game_counters.counters_known=0;
            int64_t now=mode==LATE?15000:9000;
            if(mode==DELAYED) {
                game_counters.orig_pkts=31;game_counters.orig_bytes=13472;
                CHECK(d2k_sched_queue_wait_ms(s,first)==5000);
                d2k_sched_set_ct_query(s,NULL);
                CHECK(d2k_sched_queue_wait_ms(s,first)==-1);
                d2k_sched_set_ct_query(s,game_ct);
                s->receipt_wakeup_ms=first+7000;
                CHECK(d2k_sched_queue_wait_ms(s,first)==5000);
                s->receipt_wakeup_ms=first+120;
                CHECK(d2k_sched_queue_wait_ms(s,first)==120);
                s->receipt_wakeup_ms=0;
                flowwatch_tick(s,first+3000);
                int wait=d2k_sched_queue_wait_ms(s,first+3000);
                CHECK(wait==2000);
                now=wait>=0?first+3000+wait:11512;
                CHECK(d2k_sched_queue_wait_ms(s,now)==0);
            }
            d2k_sched_event_time(s,now);
            flowwatch_tick(s,now);
            flow_watch *w=&s->flowwatch[0];
            if(mode==EARLY || mode==DELAYED) {
                CHECK(w->obs_asked_ms==now && w->escalated && strstr(rows,"flow=8 sample=2"));
                CHECK(d2k_sched_queue_wait_ms(s,now)==-1);
                if(mode==DELAYED)CHECK(strstr(rows,"elapsed_ms=7645 silent_tx=25"));
                else CHECK(strstr(rows,"tx_packets=46 rx_packets=20") && strstr(rows,"silent_tx=11"));
                task *owner=task_of(s,"192.0.2.8",17,4);
                CHECK(owner && owner->state==T_RAW_MEASURE_ACK && !owner->trial_installed &&
                      owner->raw_measure_request.generation==8 &&
                      !memcmp(owner->raw_measure_request.token,w->obs_token,16));
                d2k_sched_event_time(s,15000);
                flowwatch_tick(s,15000);
                CHECK(w->obs_asked_ms==now && strstr(rows,"flow=8 sample=3"));
            } else CHECK(!w->obs_asked_ms && !w->escalated);
            CHECK(!s->confirms && !queued_measurements(s));
            d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
            continue;
        }
        game_counters=(d2k_ct_info){.counters_known=1,.orig_bytes=159,.orig_pkts=1,.reply_bytes=76,.reply_pkts=1};
        flowwatch_tick(s,2000);
        if(mode==REPLACED) {
            e.kind=D2K_EV_FLOW;e.client_side=D2K_CLIENT_SIDE_LOW;e.flow_incarnation++;
            d2k_sched_event(s,&e);
        }
        game_counters.orig_pkts=9;game_counters.orig_bytes=1800;
        if(mode>=QUIET)game_counters=(d2k_ct_info){.counters_known=1,
            .orig_pkts=40,.orig_bytes=18125,.reply_pkts=20,.reply_bytes=16785};
        flowwatch_tick(s,7000);
        CHECK(!!strstr(rows,"UDP после ответа")==(mode>=QUIET));
        if(mode==RESET_LATE) {
            e.kind=D2K_EV_FLOW;e.client_side=D2K_CLIENT_SIDE_LOW;e.flow_incarnation++;
            d2k_sched_event(s,&e);
        }
        flowwatch_tick(s,12000);
        const char *report=strstr(rows,"UDP после ответа");
        if(mode==REPLACED)CHECK(!report);
        else if(mode==SINGLE)CHECK(report && strstr(report,"tx_packets=9 rx_packets=1"));
        else CHECK(report && strstr(report,"tx_packets=40 rx_packets=20"));
        game_counters.orig_pkts+=4;game_counters.orig_bytes+=432;
        if(mode==MOVING){game_counters.reply_pkts++;game_counters.reply_bytes+=400;}
        flowwatch_tick(s,17000);
        flowwatch_tick(s,22000);
        flowwatch_tick(s,32000);
        flowwatch_tick(s,42000);
        const char *next=report?strstr(report+1,"UDP после ответа"):NULL;
        if(mode==QUIET || mode==MOVING) {
            CHECK(next && strstr(next,mode==QUIET?"tx_packets=44 rx_packets=20":"tx_packets=44 rx_packets=21"));
            const char *last=next?strstr(next+1,"UDP после ответа"):NULL;
            CHECK(last && strstr(last,"flow=8 sample=3") && !strstr(last+1,"UDP после ответа"));
        } else CHECK(!next);
        CHECK(!s->report_sequence && !queued_measurements(s));
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* A full queue has just one deferred slot. Different flows compete for it
   under the usual freshness rule instead of adding weight to each other. */
static void deferred_udp_flows(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_event_time(s,1000);
    s->measure_start_seen=1;s->last_measure_start_ms=1000;
    for(size_t i=0;i<SCHED_MAX_QUEUED_MEASUREMENTS;i++)test_task_at(s,i)->state=T_QUEUED;
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,
              .low_port=52827,.high_port=3001,.shape_len=131,.shape={1}};
    inet_pton(AF_INET,"100.64.0.2",e.low_ip);
    inet_pton(AF_INET,"192.0.2.8",e.high_ip);
    for(int i=0;i<2;i++) {
        e.low_port=52827+i;
        d2k_sched_event(s,&e);
        CHECK(udp_ask_drain(s)==1);
        task *t=deferred_pick(s);
        CHECK(t && t->hot_count==1 && ev_matches_flow(&e,&t->trigger_flow));
    }
    CHECK(queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS);
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static d2k_udpreplay_res endpoint_reply(const d2k_udpreplay_opt *o) {
    CHECK(o->port==3001 && o->len==131 && o->bytes[130]==1);
    return (d2k_udpreplay_res){.status=D2K_UDPREPLAY_ANSWERED,.reply_len=48,.attempted=1,.answered=1};
}

/* #111. Client replies cancel one flow, but a replay occupies the server
   endpoint. A second client must not delay the next eligible endpoint. */
static void udp_endpoint_admission(void) {
    for(int v6=0;v6<2;v6++)
    for(int finished=0;finished<2;finished++)
    for(int deferred=0;deferred<2;deferred++)
    for(int change_port=0;change_port<2;change_port++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_say(s,collect,NULL);
        d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=v6?6:4,
            .client_side=D2K_CLIENT_SIDE_LOW,.low_port=52827,.high_port=3001,
            .shape_len=131,.shape={1}};
        inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8::8":"100.64.0.2",e.low_ip);
        inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8:1::2":"192.0.2.8",e.high_ip);
        rows[0]=0;captured_worker=NULL;capture_spawn=1;
        d2k_ev sibling=e;
        for(int i=0;i<3;i++) {
            e.low_port=52827+i;e.shape[130]=1+i;
            if(i==1)sibling=e;
            if(i==2) {
                if(change_port)e.high_port++;
                else e.high_ip[v6?15:3]++;
            }
            d2k_sched_event_time(s,1100+400*i);
            d2k_sched_event(s,&e);
        }
        d2k_sched_tick(s,4000);
        CHECK(captured_worker && captured_worker->trig[130]==1 && queued_measurements(s)==2);
        task *first=captured_worker?captured_worker->t:NULL;
        task *second=udp_replay_for_flow(s,&sibling);
        CHECK(second && second->state==T_QUEUED);
        if(deferred && second) {
            second->hot_count=2;
            CHECK(defer_suspicion(s,second));
        }
        if(finished && first) {
            first->th_live=0;
            progress_sink saved=g_progress_sink;
            d2k_sched_udpreplay_hook=endpoint_reply;
            worker_run(captured_worker);
            d2k_sched_udpreplay_hook=d2k_udpreplay;
            g_progress_sink=saved;
            captured_worker=NULL;
            d2k_sched_tick(s,4050);
            CHECK(!captured_worker && first->state==T_RESTING);
        }
        captured_worker=NULL;
        d2k_sched_tick(s,4250);
        CHECK(captured_worker && ev_matches_flow(&e,&captured_worker->t->trigger_flow) &&
              captured_worker->trig_len==131 && !memcmp(captured_worker->trig,e.shape,131));
        if(finished && first) {
            int64_t left=0;
            CHECK(cooldown_blocks(s,first->name,17,e.family,D2K_SUSPECT_SILENT,NULL,&left) &&
                  left==SCHED_INCOMPLETE_BACKOFF_MS-200);
        }
        CHECK(queued_measurements(s)==(size_t)(!finished && !deferred));
        CHECK(deferred_pick(s)==(!finished && deferred?second:NULL));
        capture_spawn=0;captured_worker=NULL;
        for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A later SHAPE may arrive after the global start gap. Even a full
   queue of siblings must not take a second slot or force a busy poll. */
static void busy_udp_endpoint(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,
              .low_port=52827,.high_port=3001,.shape_len=131,.shape={1}};
    inet_pton(AF_INET,"100.64.0.2",e.low_ip);
    inet_pton(AF_INET,"192.0.2.8",e.high_ip);
    rows[0]=0;captured_worker=NULL;capture_spawn=1;
    d2k_sched_event_time(s,1000);
    d2k_sched_event(s,&e);d2k_sched_tick(s,1000);
    CHECK(captured_worker && measurements_in_flight(s)==1);
    captured_worker=NULL;
    d2k_sched_event_time(s,1100);
    for(int i=0;i<SCHED_MAX_QUEUED_MEASUREMENTS;i++) {
        e.low_port++;
        d2k_sched_event(s,&e);
        CHECK(udp_ask_drain(s)==1);
    }
    d2k_ev other=e;other.high_port++;
    d2k_sched_event(s,&other);d2k_sched_tick(s,1100);
    CHECK(queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS && deferred_pick(s));
    CHECK(d2k_sched_queue_wait_ms(s,1100)==150);
    other.kind=D2K_EV_EXCHANGE;other.num=48;other.planned=D2K_LINK_PLANNED_NO;
    d2k_sched_event(s,&other);
    CHECK(!deferred_pick(s));
    d2k_sched_event_time(s,1500);
    e.low_port++;
    d2k_sched_event(s,&e);
    d2k_sched_tick(s,1500);
    CHECK(!captured_worker && d2k_sched_queue_wait_ms(s,1500)==-1);
    CHECK(queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS && deferred_pick(s));
    e.kind=D2K_EV_EXCHANGE;e.num=48;e.planned=D2K_LINK_PLANNED_NO;
    d2k_sched_event(s,&e);
    CHECK(!deferred_pick(s) && measurements_in_flight(s)==1);
    CHECK(queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS);
    capture_spawn=0;captured_worker=NULL;
    for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static d2k_sched *overflow_setup(d2k_catalog *cat,d2k_ev *last,int v6,int running,int count) {
    d2k_sched *s=d2k_sched_new(cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=v6?6:4,
              .client_side=D2K_CLIENT_SIDE_LOW,
              .low_port=52827,.high_port=3001,.shape_len=131,.shape={1}};
    inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8::8":"100.64.0.2",e.low_ip);
    inet_pton(v6?AF_INET6:AF_INET,v6?"2001:db8:1::2":"192.0.2.8",e.high_ip);
    rows[0]=0;captured_worker=NULL;capture_spawn=1;
    d2k_sched_event_time(s,1000);
    if(running) {
        d2k_sched_event(s,&e);d2k_sched_tick(s,1000);
        CHECK(captured_worker && measurements_in_flight(s)==1);
    } else {
        s->measure_start_seen=1;s->last_measure_start_ms=1000;
    }
    captured_worker=NULL;
    d2k_sched_event_time(s,1100);
    for(int i=0;i<count;i++) {
        e.low_port++;
        d2k_sched_event(s,&e);
        CHECK(udp_ask_drain(s)==1);
    }
    *last=e;
    return s;
}

static void overflow_free(d2k_sched *s,d2k_catalog *cat) {
    capture_spawn=0;captured_worker=NULL;
    for(size_t i=0;i<s->task_count;i++)s->tasks[i]->th_live=0;
    d2k_sched_free(s);d2k_catalog_free(cat);
}

static void overflow_event(d2k_sched *s,d2k_ev e,int now,int answer) {
    if(answer) {
        e.kind=D2K_EV_EXCHANGE;e.num=48;e.planned=D2K_LINK_PLANNED_NO;
    }
    d2k_sched_event_time(s,now);
    d2k_sched_event(s,&e);
    d2k_sched_tick(s,now);
    CHECK(queued_measurements(s)<=SCHED_MAX_QUEUED_MEASUREMENTS);
    int deferred=0;
    for(size_t i=0;i<s->task_count;i++)deferred+=s->tasks[i]->deferred;
    CHECK(deferred<=1);
}

static int overflow_ct(const d2k_ct_tuple *tuple,d2k_ct_info *info) {
    *info=(d2k_ct_info){.counters_known=1,.orig_bytes=1064};
    if(!memcmp(tuple,&game_tuple,sizeof game_tuple)) {
        info->reply_pkts=1;info->reply_bytes=659;
    }
    return 0;
}

static void check_overflow_launch(const d2k_ev *e) {
    CHECK(captured_worker && ev_matches_flow(e,&captured_worker->t->trigger_flow) &&
          captured_worker->trig_len==e->shape_len &&
          !memcmp(captured_worker->trig,e->shape,e->shape_len));
}

/* Two additional snapshots must survive together until either client
   answers. Vary only the client port, client IP or server port. */
static void overflow_pair(void) {
    for(int v6=0;v6<2;v6++)
    for(int running=0;running<2;running++)
    for(int n=14;n<=16;n++)
    for(int change=0;change<3;change++)
    for(int ct=0;ct<2;ct++)
    for(int answered=0;answered<2;answered++) {
        d2k_catalog cat={0};
        d2k_ev a;
        d2k_sched *s=overflow_setup(&cat,&a,v6,running,n);
        d2k_ev b=a;b.low_port=52927;b.high_port=3002;b.shape[130]=42;
        d2k_ev c=b;c.shape[130]=43;
        if(!change)c.low_port++;
        else if(change==1)c.low_ip[v6?15:3]++;
        else c.high_port++;
        overflow_event(s,b,1100,0);
        overflow_event(s,c,1150,0);
        CHECK(udp_replay_for_flow(s,&b) && udp_replay_for_flow(s,&c));
        d2k_ev *reply=answered?&c:&b,*silent=answered?&b:&c;
        if(ct) {
            flow_tuple_from_ev(reply,&game_tuple);
            d2k_sched_set_ct_query(s,overflow_ct);
            d2k_sched_tick(s,1175);
        } else overflow_event(s,*reply,1175,1);
        CHECK(!captured_worker && d2k_sched_queue_wait_ms(s,1175)==75);
        d2k_sched_tick(s,1250);
        if(!running) {
            CHECK(captured_worker && captured_worker->t->port==3001);
            captured_worker=NULL;
            d2k_sched_tick(s,1500);
        }
        check_overflow_launch(silent);
        overflow_free(s,&cat);
    }
}

/* Preserve both clients of B under pressure from A. A late response to
   either client must leave the exact bytes of the other one available. */
static void overflow_independent_clients(void) {
    enum { MORE_A, THIRD, PRIORITY_TLS };
    for (int mode=MORE_A; mode<=PRIORITY_TLS; ++mode)
    for (int v6=0; v6<2; ++v6)
    for (int full=0; full<2; ++full)
    for (int ct=0; ct<2; ++ct)
    for (int second=0; second<2; ++second) {
        if (mode==PRIORITY_TLS && !preflight_family_enabled(4)) continue;
        d2k_catalog cat={0};
        d2k_ev a;
        d2k_sched *s=overflow_setup(&cat,&a,v6,1,15);
        d2k_ev b=a; b.low_port=52927; b.high_port=3002; b.shape[130]=42;
        d2k_ev c=b; c.low_port++; c.shape[130]=43;
        overflow_event(s,b,1100,0);
        overflow_event(s,c,1150,0);
        while (full && s->task_count<SCHED_MAX_TASKS) {
            task *old=test_task_at(s,s->task_count);
            old->state=T_RESTING; old->rest_until_ms=600000;
        }
        if (mode==PRIORITY_TLS) {
            d2k_ev h={.kind=D2K_EV_HELLO,.transport=6,.family=4,.low_port=443,
                .high_port=52929,.client_side=D2K_CLIENT_SIDE_HIGH,
                .client_shape=D2K_SHAPE_MODERN,.planned=D2K_LINK_PLANNED_NO};
            strcpy(h.name,"tls.example");
            inet_pton(AF_INET,"192.0.2.22",h.low_ip);
            inet_pton(AF_INET,"192.168.1.3",h.high_ip);
            d2k_sched_event_time(s,1154); d2k_sched_event(s,&h);
            h.kind=D2K_EV_SUSPECT; h.code=D2K_SUSPECT_SILENT; h.name[0]=0;
            overflow_event(s,h,1154,0);
            task *tls=task_of(s,"tls.example",6,4);
            CHECK(tls && tls->queued_response_priority && queued_pick(s)==tls);
            if (tls) task_done(s,tls);
        } else {
            d2k_ev next=a; next.low_port+=20;
            if (mode==THIRD) next.high_port=3003;
            overflow_event(s,next,1154,0);
            if (mode==THIRD) CHECK(udp_replay_for_flow(s,&next));
        }
        CHECK(udp_replay_for_flow(s,&b) && udp_replay_for_flow(s,&c));
        const d2k_ev *reply=second?&c:&b,*silent=second?&b:&c;
        if (ct) {
            flow_tuple_from_ev(reply,&game_tuple);
            d2k_sched_set_ct_query(s,overflow_ct);
            d2k_sched_tick(s,1175);
        } else overflow_event(s,*reply,1175,1);
        int launches=0;
        for (int now=1250;now<=1750;now+=250) {
            captured_worker=NULL;
            d2k_sched_tick(s,now);
            if (!captured_worker) continue;
            if (captured_worker->t->port==3003) {
                task *other=captured_worker->t;
                other->th_live=0; task_done(s,other);
                continue;
            }
            check_overflow_launch(silent);
            launches++;
        }
        CHECK(launches==1 && !s->confirms && !cat.n_boxes);
        overflow_free(s,&cat);
    }
}

static void overflow_targets(void) {
    enum { BOTH, REVERSE, HOT, FREED, TLS, POOL, WATCH };
    for(int mode=BOTH;mode<=WATCH;mode++)
    for(int protocol=0;protocol<=(mode>=HOT && mode<=TLS?3:0);protocol++) {
        if(mode==TLS && !preflight_family_enabled(4))continue;
        d2k_catalog cat={0};
        d2k_ev a;
        d2k_sched *s=overflow_setup(&cat,&a,0,1,mode<=REVERSE || mode==WATCH?16:15);
        d2k_ev b=a;b.low_port=52927;b.high_port=mode==REVERSE?3003:3002;b.shape[130]=42;
        d2k_ev c=b;c.low_port++;c.high_port=mode==REVERSE?3002:3003;c.shape[130]=43;
        if(mode==POOL || mode==WATCH) {
            int rests=mode==POOL?48:45;
            while(rests--) {
                task *t=test_task_at(s,s->task_count);
                t->state=T_RESTING;t->rest_until_ms=600000;
            }
        }
        /* Seed the independent queue entry for TCP, QUIC or STUN.
           Only the generic replay case dispatches an actual worker. */
        task *independent=NULL;
        if(protocol) {
            independent=test_task_at(s,s->task_count);
            independent->state=T_QUEUED;
            independent->queued_event=s->event_sequence+1;
            independent->family=4;independent->transport=protocol==1?6:17;
            independent->stun_target=protocol==3;
            independent->port=independent->stun_target?3478:443;
            strcpy(independent->name,"other.example");
        } else overflow_event(s,b,1100,0);
        if(mode==WATCH) {
            task *watch=test_task_at(s,s->task_count);
            watch->state=T_WATCHING;strcpy(watch->name,"keep.example");
            CHECK(s->task_count==SCHED_MAX_TASKS);
            a.low_port++;
            overflow_event(s,a,1150,0);
            CHECK(watch->state==T_WATCHING && !strcmp(watch->name,"keep.example"));
        } else if(mode==TLS) {
            d2k_ev h={.kind=D2K_EV_HELLO,.transport=6,.family=4,.low_port=443,
                .high_port=52929,.client_side=D2K_CLIENT_SIDE_HIGH,
                .client_shape=D2K_SHAPE_MODERN,.planned=D2K_LINK_PLANNED_NO};
            strcpy(h.name,"tls.example");
            inet_pton(AF_INET,"192.0.2.22",h.low_ip);
            inet_pton(AF_INET,"192.168.1.3",h.high_ip);
            d2k_sched_event_time(s,1150);d2k_sched_event(s,&h);
            h.kind=D2K_EV_SUSPECT;h.code=D2K_SUSPECT_SILENT;h.name[0]=0;
            overflow_event(s,h,1150,0);
            task *tls=task_of(s,"tls.example",6,4);
            CHECK(tls && tls->queued_response_priority && queued_pick(s)==tls);
            CHECK(independent ? independent->state==T_QUEUED : udp_replay_for_flow(s,&b)!=NULL);
            overflow_free(s,&cat);
            continue;
        } else if(mode!=POOL) {
            overflow_event(s,c,1150,0);
            if(mode==HOT || mode==FREED) {
                if(mode==FREED)overflow_event(s,a,1153,1);
                overflow_event(s,c,1160,0);
                CHECK(queued_measurements(s)==16);
                overflow_event(s,c,1175,1);
            }
        }
        CHECK(d2k_sched_queue_wait_ms(s,1175)==75);
        if(independent) {
            CHECK(independent->state==T_QUEUED && queued_pick(s)==independent);
            overflow_free(s,&cat);
            continue;
        }
        d2k_sched_tick(s,1250);
        check_overflow_launch(&b);
        if(mode<=REVERSE && captured_worker) {
            task *first=captured_worker->t;
            first->th_live=0;task_done(s,first);captured_worker=NULL;
            d2k_sched_tick(s,1500);
            check_overflow_launch(&c);
        }
        overflow_free(s,&cat);
    }
}

/* #111. One independent endpoint competes with an extra flow to a
   server already represented by the entire queue. */
static void udp_overflow_order(void) {
    for(int v6=0;v6<2;v6++)
    for(int running=0;running<2;running++)
    for(int other_first=0;other_first<2;other_first++) {
        d2k_catalog cat={0};
        d2k_ev e;
        d2k_sched *s=overflow_setup(&cat,&e,v6,running,SCHED_MAX_QUEUED_MEASUREMENTS);
        d2k_ev other=e;other.high_port++;other.shape[130]=42;
        e.low_port++;
        d2k_sched_event(s,other_first?&other:&e);d2k_sched_tick(s,1100);
        if(!other_first) {
            d2k_sched_event_time(s,1125);
            d2k_sched_event(s,&e);d2k_sched_tick(s,1125);
            CHECK(deferred_pick(s) && deferred_pick(s)->hot_count==2);
        }
        d2k_sched_event_time(s,1150);
        d2k_sched_event(s,other_first?&e:&other);d2k_sched_tick(s,1150);
        CHECK(!captured_worker && queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS);
        CHECK(deferred_pick(s) && ev_matches_flow(&other,&deferred_pick(s)->trigger_flow));
        CHECK(d2k_sched_queue_wait_ms(s,1150)==100);
        d2k_sched_tick(s,1250);
        if(!running) {
            CHECK(captured_worker && captured_worker->t->port==3001);
            captured_worker=NULL;
            d2k_sched_tick(s,1500);
        }
        CHECK(captured_worker && ev_matches_flow(&other,&captured_worker->t->trigger_flow) &&
              captured_worker->trig_len==131 && captured_worker->trig[130]==42);
        CHECK(!deferred_pick(s) && measurements_in_flight(s)==2);
        overflow_free(s,&cat);
    }
}

/* Exercise the shared overflow policy without launching network workers.
   The independent task arrives first, last, or already heads the queue. */
static void mixed_udp_overflow(void) {
    for(int protocol=0;protocol<3;protocol++)
    for(int order=0;order<3;order++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_event_time(s,1100);
        s->measure_start_seen=1;s->last_measure_start_ms=1000;
        task *other=test_task_at(s,0);
        other->family=4;other->transport=protocol==0?6:17;
        other->stun_target=protocol==2;other->port=other->stun_target?3478:443;
        strcpy(other->name,"other.example");
        if(order==2)other->state=T_QUEUED;
        size_t last=SCHED_MAX_QUEUED_MEASUREMENTS+(order!=2);
        for(size_t i=1;i<=last;i++) {
            task *t=test_task_at(s,i);
            t->family=4;t->transport=17;t->udp_snapshot_tuple.proto=17;
            t->udp_snapshot_tuple.sport_be[1]=(uint8_t)i;
            strcpy(t->name,"udp/[192.0.2.8]:3001");
            if(i<last)t->state=T_QUEUED;
        }
        task *extra=test_task_at(s,last);
        if(order==0)CHECK(defer_suspicion(s,other));
        extra->hot_count=2;
        CHECK(defer_suspicion(s,extra));
        if(order==1)CHECK(defer_suspicion(s,other));
        CHECK(queued_measurements(s)==SCHED_MAX_QUEUED_MEASUREMENTS);
        if(order==2) {
            CHECK(queued_pick(s)==other);
            CHECK(!queued_release(s,1100));
            CHECK(other->state==T_QUEUED && deferred_pick(s)==extra);
        } else CHECK(deferred_pick(s)==other && extra->state==T_FREE);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void game_flow_report(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    task *t=fixture(s);
    strcpy(t->ip,"192.0.2.8");t->transport=17;t->port=7784;
    t->state=T_RAW_MEASURE_OBSERVE;t->raw=1;t->report_id=0;
    t->raw_measure_request=(struct d2k_rawmeasure_request){
        .tuple={.family=4,.proto=17,.src={100,64,0,2},.dst={192,0,2,8},
                .sport_be={206,91},.dport_be={30,104}},
        .generation=1,.epoch={1},.token={2},.seconds=120};
    d2k_ev ev={.kind=D2K_EV_RAW_MEASURE};
    ev.raw_measure.request=t->raw_measure_request;
    ev.raw_measure.code=D2K_RM_SERVER_PRESENT;
    ev.raw_measure.server_packets=3;
    ev.raw_measure.client_data=2;
    ev.raw_measure.smallest_data=ev.raw_measure.largest_data=64;
    raw_measure_result(s,&ev);
    CHECK(strstr(rows,"flow=1 client_data=2"));
    CHECK(t->state==T_FREE && !s->confirms);
    CHECK(strstr(rows,"192.0.2.8:7784") && strstr(rows,"подключение приложения не подтверждено"));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static d2k_udpreplay_res game_reply(const d2k_udpreplay_opt *o) {
    CHECK(o->port==7784 && o->len==29);
    return (d2k_udpreplay_res){.status=D2K_UDPREPLAY_ANSWERED,.reply_len=29,.attempted=1,.answered=1};
}

static void unknown_udp_endpoint(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    task *t=fixture(s);
    strcpy(t->name,"udp/[192.0.2.8]:7784");strcpy(t->ip,"192.0.2.8");
    t->transport=17;t->port=7784;t->by_addr=1;
    t->state=T_ASKING;t->trigger_code=D2K_SUSPECT_SILENT;
    t->trig_len=29;t->trig[0]=1;
    worker_arg a={.s=s,.t=t,.use_fd=-1,.trig_len=29,.trig={1}};
    d2k_sched_udpreplay_hook=game_reply;
    worker_run(&a);
    d2k_sched_udpreplay_hook=d2k_udpreplay;
    CHECK(t->res_ready && t->res.verdict==D2K_V_INCONCLUSIVE);
    d2k_sched_tick(s,900);
    CHECK(strstr(rows,"protocol=udp ") && strstr(rows,"outcome=inconclusive"));
    CHECK(!strstr(rows,"probe-direct") && !cat.n_boxes);
    d2k_ev ev={.family=4,.transport=17,.low_port=52827,.high_port=7784,
               .client_side=D2K_CLIENT_SIDE_LOW,.code=D2K_SUSPECT_SILENT};
    inet_pton(AF_INET,"192.0.2.8",ev.high_ip);
    CHECK(cooldown_blocks(s,"udp/[192.0.2.8]:7784",17,4,ev.code,&ev,NULL));
    ev.high_port=7796;
    CHECK(!cooldown_blocks(s,"udp/[192.0.2.8]:7796",17,4,ev.code,&ev,NULL));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* #78: a new handshake cannot measure an interrupted download.
 * #79: coverage is per TLS form, even for the same name and family. */
static void plan_news_scope(void) {
    enum { LATE_ONLY, HAVE_LEGACY, HAVE_MODERN, COVERED };
    for(int mode=LATE_ONLY;mode<=COVERED;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        int late=mode==LATE_ONLY;
        uint8_t shape=mode==HAVE_MODERN?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        t->trigger_shape=shape;
        t->trigger_code=late?D2K_SUSPECT_FIN_RETRY:D2K_SUSPECT_RST;
        cooldown_record(s,t,late?3:2);
        target_cooldown *c=cooldown_find(s,t->name,6,4);
        int64_t until=c->until_ms;
        t->state=T_RESTING;
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(!bind_confirmed(&cat,"new-box","new-plan",text,"tls","donor.example","name",6,4,
            shape,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        if(!late) {
            uint8_t existing=mode==HAVE_LEGACY?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
            CHECK(!bind_confirmed(&cat,"old-box","old-plan",text,"tls",t->name,"name",6,4,
                existing,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        }
        d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
        d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
        capture_spawn=1;s->plan_news=1;s->plan_gen=1;
        if(mode==HAVE_LEGACY || mode==HAVE_MODERN) {
            task *live=test_task_at(s,1);
            s->meas_limit=1;
            live->state=mode==HAVE_LEGACY?T_ASKING:T_QUEUED;
            strcpy(live->name,"busy.example");
            plan_news_tick(s,990);
            CHECK(s->plan_news && c->plan_gen!=s->plan_gen && t->state==T_RESTING);
            live->state=T_FREE;
            s->measure_start_seen=1;s->last_measure_start_ms=990;
            plan_news_tick(s,999);
            CHECK(c->plan_gen!=s->plan_gen && t->state==T_RESTING);
            s->measure_start_seen=0;
        }
        plan_news_tick(s,1000);
        capture_spawn=0;d2k_sched_tcp_base_hook=saved;
        t=task_of(s,"summary.example",6,4);
        if(late) {
            CHECK(!t || t->state!=T_ASKING);
            CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST,NULL,NULL));
        } else {
            const d2k_cat_binding *old=binding_for(s,"summary.example",6,4);
            CHECK(old && old->enabled && !old->recheck_since && !strcmp(old->plan_id,"old-plan"));
            if(mode==COVERED)CHECK(!t || t->state!=T_ASKING);
            else CHECK(t && t->state==T_ASKING && t->trigger_shape==shape && t->plan_retry &&
                       s->measure_start_seen && s->last_measure_start_ms==1000);
        }
        CHECK(c->until_ms==until);
        if(t)t->th_live=0;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #75: same small refusal before and after an applied, known plan.
 * No observation from a real browser yet. */
static int queue_no_counters(const d2k_ct_tuple *,d2k_ct_info *);
static int client_at_close(const d2k_ct_tuple *,d2k_ct_info *);
static d2k_ct_info close_counters;
static void short_cdn_reply(void) {
    enum { SHORT_403, SHORT_404, UNKNOWN_PLAN, NON_CLIENT, PARTIAL_BODY,
           MISSING_RECEIPT, PLANNED_TRIGGER, LATE_404, LATE_503, TIMEOUT_503,
           LEGACY_FIN, LEGACY_STALL, LEGACY_VERSION, LEGACY_SHAPE, LEGACY_SNAPSHOT,
           LEGACY_NAME, LEGACY_STATUS, LEGACY_IP, LEGACY_PATH, LEGACY_NO_ACK, LEGACY_MOVE, LEGACY_TIMEOUT, XBOX_403, CDN_MOVE,
           RX_UNFIT, RX_UNFIT_LAST, CASES };
    for (int mode=0; mode<CASES; ++mode) {
        const int legacy=mode>=LEGACY_FIN && mode<=LEGACY_TIMEOUT;
        const int measured=mode==LEGACY_FIN || mode==LEGACY_STALL || mode==LEGACY_MOVE || mode==LEGACY_TIMEOUT;
        const int challenge=mode==SHORT_403 || mode==LATE_503 || mode==TIMEOUT_503;
        const int delayed=mode==LATE_404 || mode==LATE_503 || mode==TIMEOUT_503;
        int fd[2]; if (socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        strcpy(t->ip,"192.0.2.8");
        t->state=T_VERIFY; t->res_ready=t->trial_installed=1;
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
        t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trigger_shape=D2K_LINK_SHAPE_ECH_TCP;
        t->trial_shape=D2K_SHAPE_MODERN;
        t->trigger_flow=(d2k_flowkey){.family=4,.transport=6,.a_port=64690,.b_port=443};
        inet_pton(AF_INET,"100.64.0.2",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        t->n_plans=t->next_plan=1;
        t->n_known=mode!=UNKNOWN_PLAN;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        t->vol.rx_cut=t->vol.rx_short=1;
        t->vol.rx_from_client=mode!=NON_CLIENT;
        t->vol.rx_at_kb=t->flow_cut_kb=mode?16:15;
        t->vol.rx_short_status=mode==SHORT_403?403:(challenge?503:404);
        t->vol.rx_short_bytes=mode?9:5000;
        t->ver.level=challenge?D2K_VER_CHALLENGE:D2K_VER_APPLICATION;
        t->ver.cloudflare_challenge=challenge;
        t->ver.status=t->vol.rx_short_status;
        t->ver.body_complete=mode!=PARTIAL_BODY;
        t->ver.body_bytes=t->vol.rx_short_bytes;
        t->ver.name_ok=1;t->ver.negotiated_tls=0x0304;
        t->ver.local_port=55001;t->ver_seen=mode!=MISSING_RECEIPT;
        t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=55001,.b_port=443};
        inet_pton(AF_INET,t->ip,t->ver_early[0].b_ip);
        /* #78: the second saved plan received a complete, non-challenge
           403 after the client's FIN retry at 23 KiB. */
        if(mode>=XBOX_403) {
            t->trigger_code=D2K_SUSPECT_FIN_RETRY;
            t->trigger_shape=D2K_SHAPE_MODERN;
            t->vol.rx_at_kb=t->flow_cut_kb=23;
            t->vol.rx_short_status=t->ver.status=403;
            t->vol.rx_short_bytes=t->ver.body_bytes=111;
            t->n_plans=7;t->next_plan=t->n_known=2;
            strcpy(t->plans[1],t->plans[0]);
            if(mode>=RX_UNFIT) {
                t->next_plan=1;
                t->n_known=mode==RX_UNFIT ? 3 : 2;
                strcpy(t->plans[2],t->plans[0]);
                for(int i=0;i<2;i++)
                    CHECK(!d2k_rx_volume_plan_client(i,D2K_SHAPE_MODERN,1492,"example.org",1,
                                                     t->plans[i],sizeof t->plans[i]));
            }
        }
        /* #108. The game gateway returns nine bytes at / even when
           the original TLS 1.2 transfer stopped at 16 or 18 KiB. */
        if(legacy) {
            t->trigger_shape=t->trial_shape=D2K_SHAPE_LEGACY;
            t->vol_done=t->vol_tls12=1;t->vol_port=t->port;
            strcpy(t->vol_ip,mode==LEGACY_IP?"192.0.2.9":t->ip);
            if(mode==LEGACY_PATH)strcpy(t->vol_path,"/other");
            if(mode==LEGACY_NO_ACK){t->ver_seen=0;t->receipt_due_ms=899;}
            t->trigger_code=mode==LEGACY_FIN?D2K_SUSPECT_FIN_RETRY:D2K_SUSPECT_TCP_STALL;
            t->vol.rx_at_kb=t->flow_cut_kb=mode==LEGACY_FIN?18:16;
            t->trig_own=mode!=LEGACY_SNAPSHOT;t->trig_snapped=1;
            CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,t->trig,sizeof t->trig,&t->trig_len));
            t->ver.negotiated_tls=mode==LEGACY_VERSION?0x0304:0x0303;
            if(mode==LEGACY_SHAPE)t->trial_shape=D2K_SHAPE_MODERN;
            if(mode==LEGACY_NAME)t->ver.name_ok=0;
            if(mode==LEGACY_STATUS)t->vol.rx_short_status=t->ver.status=403;
        }
        if(mode==PLANNED_TRIGGER)t->trigger_planned=D2K_LINK_PLANNED_YES;
        if(mode==MISSING_RECEIPT || mode==LATE_404)t->receipt_due_ms=899;
        if(delayed) {
            t->ver_seen=0;
            t->trial_ack_id[0]=1;
            t->ver_plan_id[0]=2;
        }
        d2k_sched_tick(s,900);
        if(delayed && challenge) {
            CHECK(t->state==T_VERIFY && t->receipt_due_ms>900);
            if(mode==TIMEOUT_503) {
                d2k_sched_tick(s,t->receipt_due_ms+1);
                CHECK(t->state==T_RESTING && !t->rx_client_wait && strstr(rows,"outcome=inconclusive"));
            }
        }
        if(mode==LATE_404 || mode==LATE_503) {
            if(mode==LATE_404)CHECK(t->state==T_VERIFY_WAIT);
            d2k_ev late={.kind=D2K_EV_APPLIED,.family=4,.transport=6,.low_port=55001,
                         .high_port=443,.trial_id={1},.plan_id={2},.execution_id=1};
            inet_pton(AF_INET,t->ip,late.high_ip);
            d2k_sched_event(s,&late);
            if(mode==LATE_404)CHECK(t->ver_ok);
            d2k_sched_tick(s,901);
        }
        CHECK((t->state==T_CLIENT_WAIT)==(measured || mode==SHORT_403 || mode==SHORT_404 || mode==LATE_404 || mode==LATE_503 || mode>=XBOX_403));
        if(t->state==T_CLIENT_WAIT) {
            CHECK(t->rx_client_wait && !t->challenge_wait);
            d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_PREFLIGHT_LEASE,.num=256};
            ack.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=t->trigger_shape,.generation=8,.temporary=1,.epoch={1}};
            if(measured) {
                CHECK(!t->trial_installed && t->rx_client_goal==(mode==LEGACY_FIN?36864u:32768u));
                ack.code=D2K_CMD_SET_RX_TRIAL;
            }
            memcpy(ack.trial_id,t->challenge_token,16);
            d2k_sched_event(s,&ack);
            CHECK(t->challenge_binding.generation==8);
            if(mode==LEGACY_MOVE) {
                d2k_pf_scope sent={0};
                uint8_t token[16]={0};
                CHECK(rx_client_scope(t,&sent));
                sent.legacy_record_len=(uint16_t)t->trig_len;
                CHECK(early_lease_frame(fd[1],&sent,D2K_CMD_SET_RX_TRIAL,token));
                CHECK(!memcmp(token,t->challenge_token,16));
                d2k_sched_set_ct_query(s,queue_no_counters);
                d2k_ev move={.kind=D2K_EV_HELLO,.family=4,.transport=6,.low_port=58187,.high_port=443,
                    .client_side=D2K_CLIENT_SIDE_LOW,.client_shape=D2K_SHAPE_LEGACY,
                    .planned=D2K_LINK_PLANNED_NO,.flow_incarnation=8,.flow_epoch={42}};
                strcpy(move.name,t->name);
                inet_pton(AF_INET,"192.0.2.9",move.high_ip);
                memcpy(move.low_ip,t->trigger_flow.a_ip,16);
                flowwatch_add(s,&move,move.name,0);
                flow_watch *w=flowwatch_find_ev(s,&move,NULL);
                CHECK(w!=NULL);
                if(w) {
                    w->orig_bytes=8903;w->reply_bytes=12127;w->sil_steps=4;w->had_reply=1;
                    move.kind=D2K_EV_SUSPECT;move.code=D2K_SUSPECT_FIN_RETRY;
                    CHECK(!rx_endpoint_change(s,t,&move));
                    w->reply_bytes=14*1024;
                    /* #108. A sibling on another IP closed after 28 KiB.
                       Only a fresh hello for that exact socket can replace
                       the unused trial for a matching record length. */
                    CHECK(!rx_endpoint_change(s,t,&move));
                    d2k_ev snap=move;
                    snap.kind=D2K_EV_SHAPE;
                    snap.shape_len=t->trig_len;
                    memcpy(snap.shape,t->trig,t->trig_len);
                    snap.low_port++;
                    on_shape(s,&snap);
                    CHECK(!rx_endpoint_change(s,t,&move));
                    snap.low_port--;
                    size_t off=0,namelen=0;
                    CHECK(!d2k_hello_sni(snap.shape,snap.shape_len,&off,&namelen));
                    snap.shape[off]^=1;
                    on_shape(s,&snap);
                    CHECK(!rx_endpoint_change(s,t,&move));
                    snap.shape[off]^=1;
                    on_shape(s,&snap);
                    move.flow_incarnation++;
                    CHECK(!rx_endpoint_change(s,t,&move));
                    move.flow_incarnation--;
                    CHECK(rx_endpoint_change(s,t,&move));
                    /* Ordinary TLS HELLO and FIN_RETRY omit the flow identity. */
                    w->flow_incarnation=move.flow_incarnation=0;
                    memset(w->flow_epoch,0,16);memset(move.flow_epoch,0,16);
                    CHECK(!rx_endpoint_change(s,t,&move));
                    w->reply_pkts=12;w->orig_pkts=17;
                    close_counters=(d2k_ct_info){.counters_known=1,.reply_bytes=w->reply_bytes,
                        .reply_pkts=13,.orig_bytes=w->orig_bytes,.orig_pkts=w->orig_pkts};
                    d2k_sched_set_ct_query(s,client_at_close);
                    CHECK(!rx_endpoint_change(s,t,&move));
                    close_counters.reply_pkts=12;
                    CHECK(rx_endpoint_change(s,t,&move));
                    int64_t expiry=t->blind_until_ms;
                    /* Add 170 bytes of TLS padding (226 -> 396 in the field)
                       without changing the SNI or the TLS version. */
                    uint8_t *b=snap.shape;
                    size_t p=43;
                    p+=1+b[p];
                    p+=2+((size_t)b[p]<<8 | b[p+1]);
                    p+=1+b[p];
                    memcpy(b+snap.shape_len,(uint8_t[170]){0,21,0,166},170);
                    snap.shape_len+=170;
                    size_t offsets[]={3,7,p};
                    for(size_t j=0;j<3;j++) {
                        size_t k=offsets[j],len=((size_t)b[k]<<8 | b[k+1])+170;
                        b[k]=(uint8_t)(len>>8);b[k+1]=(uint8_t)len;
                    }
                    CHECK(tcp_hello_kind(b,snap.shape_len)==D2K_SHAPE_LEGACY);
                    w->reply_bytes=close_counters.reply_bytes=28*1024;
                    on_shape(s,&snap);
                    CHECK(!rx_endpoint_change(s,t,&move));
                    captured_worker=NULL;capture_spawn=1;
                    on_suspect_as(s,&move,move.name,0);
                    CHECK(t->state==T_CLIENT_WAIT && t->blind_until_ms==expiry &&
                          !memcmp(token,t->challenge_token,16) && !t->rx_endpoint_changed);
                    w->reply_bytes=close_counters.reply_bytes=14*1024;
                    snap.shape_len=t->trig_len;
                    memcpy(snap.shape,t->trig,t->trig_len);
                    on_shape(s,&snap);
                    CHECK(rx_endpoint_change(s,t,&move));
                    on_suspect_as(s,&move,move.name,0);
                    capture_spawn=0;
                    t=task_of(s,move.name,6,4);
                    CHECK(t && t->rx_endpoint_changed && !t->rx_client_wait && !t->rx_client_goal &&
                          !strcmp(t->ip,"192.0.2.9") && t->flow_cut_kb==14 && !s->confirms);
                    if(t && captured_worker)t->th_live=0;
                    captured_worker=NULL;
                }
                d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
                continue;
            }
            if(mode==CDN_MOVE) {
                d2k_ev move={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,.low_port=58187,.high_port=443,
                             .client_side=D2K_CLIENT_SIDE_LOW,.client_shape=D2K_SHAPE_MODERN,
                             .planned=D2K_LINK_PLANNED_NO,.code=D2K_SUSPECT_TCP_STALL,.num=25};
                strcpy(move.name,t->name);
                inet_pton(AF_INET,"192.0.2.9",move.high_ip);
                inet_pton(AF_INET,"100.64.0.3",move.low_ip);
                on_suspect_as(s,&move,move.name,0);
                CHECK(t->rx_client_wait);
                memcpy(move.low_ip,t->trigger_flow.a_ip,16);
                CHECK(rx_endpoint_change(s,t,&move));
                t->rx_endpoint_changed=1;
                CHECK(!rx_endpoint_change(s,t,&move));
                t->rx_endpoint_changed=0;
                t->rx_client_applied=1;
                CHECK(!rx_endpoint_change(s,t,&move));
                t->rx_client_applied=0;
                move.high_port=8443;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.high_port=443;
                move.client_shape=D2K_SHAPE_LEGACY;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.client_shape=D2K_SHAPE_MODERN;
                move.planned=D2K_LINK_PLANNED_YES;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.planned=D2K_LINK_PLANNED_NO;
                s->pending_flow_cut_kb=24;
                captured_worker=NULL;capture_spawn=1;
                on_suspect_as(s,&move,move.name,0);
                capture_spawn=0;
                t=task_of(s,move.name,6,4);
                CHECK(t && !t->rx_client_wait && t->rx_endpoint_changed &&
                      !strcmp(t->ip,"192.0.2.9") && t->flow_cut_kb==24);
                CHECK(strstr(rows,"outcome=inconclusive") && !s->confirms);
                if(t && captured_worker)t->th_live=0;
                captured_worker=NULL;
                d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
                continue;
            }

            d2k_ev ev={.family=4,.transport=6,.low_port=55111,.high_port=443,
                       .planned=D2K_LINK_PLANNED_YES,.seen_types=8,.execution_id=9,
                       .execution_binding=ack.execution_binding};
            memcpy(ev.low_ip,t->trigger_flow.a_ip,16);
            memcpy(ev.high_ip,t->trigger_flow.b_ip,16);
            memcpy(ev.plan_id,t->blind_plan_id,strlen(t->blind_plan_id));
            memcpy(ev.trial_id,ack.trial_id,16);
            strcpy(ev.name,t->name);
            remember(s,&ev);
            if(mode>=RX_UNFIT) {
                d2k_ev refusal={.kind=D2K_EV_REFUSED,.code=D2K_REFUSE_FLOW_UNFIT,
                    .family=4,.transport=6,.low_port=55111,.high_port=443};
                memcpy(refusal.low_ip,ev.low_ip,16);
                memcpy(refusal.high_ip,ev.high_ip,16);
                memcpy(refusal.plan_id,ev.plan_id,16);
                memcpy(refusal.trial_id,ev.trial_id,16);
                for(int i=0;i<12;i++) {
                    d2k_ev other=refusal;
                    if(i==0)other.trial_id[0]^=1;
                    if(i==1)other.plan_id[0]^=1;
                    if(i==2)other.low_ip[3]++;
                    if(i==3)other.high_ip[3]++;
                    if(i==4)other.high_port++;
                    if(i==5)other.transport=17;
                    if(i==6)other.family=6;
                    if(i==7)other.code=D2K_REFUSE_NOT_APPLIED;
                    if(i==8)other.client_shape=D2K_SHAPE_LEGACY;
                    if(i==9){other.execution_binding=ack.execution_binding;other.execution_binding.generation++;}
                    if(i==10)t->rx_client_applied=1;
                    if(i==11)s->now_ms=t->blind_until_ms;
                    d2k_sched_event(s,&other);
                    t->rx_client_applied=0;
                    s->now_ms=900;
                    CHECK(t->state==T_CLIENT_WAIT && t->rx_client_wait && t->next_plan==1);
                }
                d2k_sched_event(s,&refusal);
                CHECK(!t->rx_client_wait && !cat.n_boxes && !s->confirms);
                if(mode==RX_UNFIT) {
                    CHECK(t->state==T_PLANNING && t->next_plan==2 && !t->probes);
                    CHECK(!d2k_binding_known(&t->challenge_binding));
                    s->mark=0; /* local socket only, no SO_MARK on macOS */
                    d2k_sched_tick(s,901);
                    CHECK(t->state==T_TRIAL_SETTLE && t->next_plan==3 && t->probes==1);
                    d2k_sched_event(s,&refusal);
                    CHECK(t->state==T_TRIAL_SETTLE && !t->unsent_code && !t->ver_unsent_seen);
                    trial_retire(s,t);
                    t->state=T_PLANNING;
                    strcpy(t->plans[3],t->plans[2]);
                    d2k_sched_tick(s,902);
                    CHECK(t->state==T_FREE && !s->confirms && strstr(rows,"outcome=inconclusive"));
                } else CHECK(t->state==T_FREE && strstr(rows,"outcome=inconclusive"));
                d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
                continue;
            }
            if(mode==LEGACY_STALL) {
                /* Claiming the trial in its last second cannot extend it. */
                d2k_sched_event_time(s,t->blind_until_ms-1000);
            }
            if(mode==LEGACY_FIN) {
                /* #108. Another IP answered in between. The original socket
                   target returned 278 seconds after its trial was armed. */
                CHECK(strstr(task_phase(t),"нового соединения"));
                CHECK(t->blind_until_ms==900+600000);
                d2k_sched_tick(s,900+278000);
                CHECK(t->state==T_CLIENT_WAIT && !t->rx_client_applied);
                d2k_sched_set_ct_query(s,queue_no_counters);
                ev.client_side=D2K_CLIENT_SIDE_LOW;
                ev.flow_epoch[0]=1;ev.flow_incarnation=17;
                ev.kind=D2K_EV_HELLO;remember(s,&ev);
            }
            ev.kind=D2K_EV_APPLIED;
            ev.trial_id[0]^=1;
            d2k_sched_event(s,&ev);
            CHECK(!strstr(rows,"порту клиента 55111"));
            ev.trial_id[0]^=1;
            d2k_sched_event(s,&ev);
            CHECK(strstr(rows,"порту клиента 55111") && t->rx_client_applied);
            if(mode==LEGACY_STALL)CHECK(t->blind_until_ms==s->now_ms+1000);
            if(mode==LEGACY_FIN) {
                CHECK(strstr(task_phase(t),"подтверждения передачи"));
                CHECK(t->blind_until_ms==s->now_ms+120000);
                /* #108. Replaying a ClientHello produces a second APPLIED on
                   the same socket before the first confirmed RX progress. */
                d2k_ev replay=ev;
                replay.execution_id++;
                replay.low_port++;
                d2k_sched_event(s,&replay);
                replay.low_port--;
                replay.trial_id[0]^=1;
                d2k_sched_event(s,&replay);
                replay.trial_id[0]^=1;
                replay.execution_binding.generation++;
                d2k_sched_event(s,&replay);
                replay.execution_binding.generation--;
                CHECK(t->rx_client_execution==ev.execution_id);
                int64_t expiry=t->blind_until_ms;
                d2k_sched_event(s,&replay);
                d2k_sched_event(s,&ev); /* stale delivery cannot roll back */
                CHECK(t->rx_client_execution==replay.execution_id && t->blind_until_ms==expiry);
                flow_watch *watch=flowwatch_find_ev(s,&ev,NULL);
                CHECK(watch && watch->execution_id==replay.execution_id);
                ev.kind=D2K_EV_EXCHANGE;ev.code=D2K_TCP_RX_PROGRESS;
                ev.server_hello=1;ev.num=t->rx_client_goal;
                d2k_sched_event(s,&ev);
                CHECK(!t->rx_client_bytes);
                ev=replay;
            }
            ev.kind=D2K_EV_EXCHANGE;
            on_exchange(s,&ev);
            CHECK(t->state==T_CLIENT_WAIT && !s->confirms);
            if(measured && mode!=LEGACY_TIMEOUT) {
                ev.code=D2K_TCP_RX_PROGRESS;ev.flow_epoch[0]=1;ev.flow_incarnation=17;
                ev.server_hello=1;ev.num=t->rx_client_goal-1;
                d2k_sched_event(s,&ev);
                CHECK(!t->rx_client_bytes);
                ev.num++;
                d2k_sched_event(s,&ev);
                CHECK(t->rx_client_bytes==ev.num && !s->confirms && !cat.n_boxes);
                if(mode==LEGACY_FIN) {
                    d2k_ev late=ev;
                    late.kind=D2K_EV_APPLIED;late.execution_id++;
                    d2k_sched_event(s,&late);
                    CHECK(t->rx_client_execution==ev.execution_id);
                }
                ack.code=D2K_CMD_KEEP_RX_TRIAL;
                d2k_sched_event(s,&ack);
                CHECK(t->state==T_FREE && strstr(rows,"outcome=client-progress"));
                if(mode==LEGACY_FIN) {
                    uint8_t buf[8192];
                    CHECK(recv(fd[1],buf,sizeof buf,MSG_DONTWAIT)>0);
                    s->now_ms+=300000;
                    ev.low_port++;ev.execution_id++;
                    ev.flow_incarnation=0;memset(ev.flow_epoch,0,16);
                    ev.kind=D2K_EV_HELLO;ev.code=0;ev.num=0;
                    remember(s,&ev);
                    ev.client_side=0;
                    ev.kind=D2K_EV_APPLIED;d2k_sched_event(s,&ev);
                    ev.client_side=D2K_CLIENT_SIDE_LOW;
                    flow_watch *w=flowwatch_find_ev(s,&ev,NULL);
                    CHECK(w && w->execution_id==ev.execution_id);
                    if(w) {
                        w->had_reply=1;w->sil_steps=4;w->orig_bytes=8903;w->reply_bytes=16384;
                        ev.kind=D2K_EV_SUSPECT;ev.code=D2K_SUSPECT_FIN_RETRY;
                        ev.flow_incarnation++;
                        d2k_sched_event(s,&ev);
                        CHECK(recv(fd[1],buf,sizeof buf,MSG_DONTWAIT)<0);
                        ev.flow_incarnation--;
                        ev.execution_id++;
                        d2k_sched_event(s,&ev);
                        CHECK(recv(fd[1],buf,sizeof buf,MSG_DONTWAIT)<0);
                        ev.execution_id--;
                        w->reply_bytes=60000;
                        d2k_sched_event(s,&ev);
                        CHECK(recv(fd[1],buf,sizeof buf,MSG_DONTWAIT)<0);
                        w->reply_bytes=16384;
                        d2k_sched_event(s,&ev);
                        d2k_pf_scope scope={.family=4,.shape=D2K_SHAPE_LEGACY,.server_port=htons(443)};
                        strcpy(scope.name,ev.name);
                        memcpy(scope.client,ev.low_ip,16);memcpy(scope.server,ev.high_ip,16);
                        CHECK(early_lease_frame(fd[1],&scope,D2K_CMD_DEL_PREFLIGHT_LEASE,ev.trial_id));
                    }
                }
            } else if(mode && mode!=LEGACY_TIMEOUT) {
                ack.num=0;
                d2k_sched_event(s,&ack);
            } else d2k_sched_tick(s,t->blind_until_ms+1);
            if(!measured || mode==LEGACY_TIMEOUT)
                CHECK(t->state==T_FREE && strstr(rows,"outcome=inconclusive"));
        }
        CHECK(!cat.n_boxes && !s->confirms);
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* #36: a verified TLS path can deliver an interactive challenge to the
   browser. The probe alone must never create a successful binding. */
static void challenge_live(d2k_sched *s,const char *expected) {
    char path[]="/tmp/d2k-challenge-XXXXXX";
    int fd=mkstemp(path);
    CHECK(fd>=0);
    if(fd<0)return;
    close(fd);
    CHECK(!d2k_sched_write_live(s,path,""));
    FILE *fp=fopen(path,"rb");
    CHECK(fp!=NULL);
    if(fp){
        char line[4096];
        int phase=0,candidate=0;
        while(fgets(line,sizeof line,fp)){
            if(strstr(line,"\"phase\": \"сайт запросил проверку Cloudflare\""))phase++;
            if(expected && strstr(line,expected))candidate++;
        }
        CHECK(phase==(expected!=NULL));
        CHECK(candidate==(expected!=NULL));
        fclose(fp);
    }
    unlink(path);
}

static void challenge_client_trial(void) {
    for(int mode=0;mode<6;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->trial_shape=t->trigger_shape=D2K_SHAPE_MODERN;
        t->state=T_VERIFY;t->res_ready=t->trial_installed=1;
        t->n_plans=t->next_plan=1;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        t->ver.level=D2K_VER_CHALLENGE;t->ver.cloudflare_challenge=1;
        t->ver.status=mode==3?429:403;t->ver.body_complete=mode!=4;
        t->ver.name_ok=mode!=5;t->ver.negotiated_tls=1;
        t->ver.local_port=55001;t->ver_seen=1;
        t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=mode==2?55002:55001,.b_port=443};
        inet_pton(AF_INET,t->ip,t->ver_early[0].b_ip);
        (void)d2k_sched_tick(s,900);
        CHECK(!cat.n_boxes && !s->confirms);
        CHECK(!strstr(rows,"outcome=failed"));
        CHECK((t->state==T_CLIENT_WAIT)==(mode<2));
        if(t->state==T_CLIENT_WAIT) {
            if(mode==1)challenge_live(s,"ждём установки временного плана");
            d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_NAME_BOUND,.num=256};
            ack.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=D2K_SHAPE_MODERN,.generation=8};
            ack.execution_binding.epoch[0]=1;
            memcpy(ack.trial_id,t->challenge_token,D2K_TRIAL_ID_LEN);
            d2k_sched_event(s,&ack);
            CHECK(t->challenge_binding.generation==8);
        }
        if(t->state==T_CLIENT_WAIT && mode==0) {
            d2k_ev ev={.family=4,.transport=6,.low_port=55111,.high_port=443,
                       .planned=D2K_LINK_PLANNED_YES,.seen_types=8};
            inet_pton(AF_INET,t->ip,ev.high_ip);
            memcpy(ev.plan_id,t->blind_plan_id,strlen(t->blind_plan_id));
            strcpy(ev.name,"other.example");remember(s,&ev);on_exchange(s,&ev);
            CHECK(!s->confirms);
            strcpy(ev.name,t->name);
            s->now_ms=899;remember(s,&ev);s->now_ms=901;on_exchange(s,&ev);
            CHECK(!s->confirms);
            /* HELLO and EXCHANGE do not carry the optional REFUSED shape. */
            remember(s,&ev);ev.plan_id[0]^=1;on_exchange(s,&ev);
            CHECK(!s->confirms);
            ev.plan_id[0]^=1;
            ev.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=D2K_SHAPE_MODERN,.generation=7};
            ev.execution_binding.epoch[0]=1;
            on_exchange(s,&ev);
            CHECK(!s->confirms); /* old generation, same text */
            ev.execution_binding.generation=8;
            on_exchange(s,&ev);
            CHECK(s->confirms==1 && binding_for(s,"summary.example",6,4));
        } else if(t->state==T_CLIENT_WAIT) {
            challenge_live(s,"откройте страницу в браузере, осталось 120 с");
            (void)d2k_sched_tick(s,t->blind_until_ms-999);
            challenge_live(s,"откройте страницу в браузере, осталось 1 с");
            (void)d2k_sched_tick(s,t->blind_until_ms+1);
            CHECK(!cat.n_boxes && !s->confirms && strstr(rows,"outcome=inconclusive"));
            challenge_live(s,NULL);
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

#include "test_quic_pq.h"
static void survey_resume_cases(void) {
    const char *paths[]={"свойство","составной","перебор","composition"};
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    for(int i=0;i<4;i++) {
        task *t=fixture(s);
        t->researched=1;
        strcpy(t->arm_path,paths[i]);
        strcpy(t->arm_name,"case");
        CHECK(arm_survey_resume(s,t)==(i<2));
        CHECK(t->n_arm_refuted==(i<2) && t->researched==(i>=2));
        CHECK(!arm_survey_resume(s,t));
        if(i<2)CHECK(!strcmp(t->arm_refuted[0],"case"));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* Queue fixtures supply only the later observation, with no counters
   available at admission. Keep the test independent of the UDP fixtures. */
static int queue_no_counters(const d2k_ct_tuple *tuple, d2k_ct_info *info) {
    (void)tuple;
    (void)info;
    return 1;
}

/* #86. A second client of the same CDN can stall while the first search
   is queued. Only a repeat on the original connection can refine its size. */
static void queued_late_observation(void) {
    enum { SAME, CLIENT, ENDPOINT, PORT, GENERATION, EPOCH, REUSED, NO_WATCH, OLD_TOKEN,
           FIN_DATA, FIN_REUSED };
    for(int mode=SAME;mode<=FIN_REUSED;mode++) {
        const int fin=mode==FIN_DATA || mode==FIN_REUSED;
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        rows[0]=0; d2k_sched_set_say(s,collect,NULL);
        d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=6,.family=4,
            .code=D2K_SUSPECT_RST_AFTER_APP,.low_port=443,.high_port=46232,
            .client_side=D2K_CLIENT_SIDE_HIGH,.planned=D2K_LINK_PLANNED_NO,
            .flow_incarnation=7};
        e.flow_epoch[0]=3;
        inet_pton(AF_INET,"192.0.2.22",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        s->now_ms=31000; s->clock_seen=1;
        s->measure_start_seen=1; s->last_measure_start_ms=s->now_ms;
        d2k_sched_set_ct_query(s,queue_no_counters);
        e.kind=D2K_EV_HELLO;
        if(mode!=NO_WATCH)flowwatch_add(s,&e,"summary.example",0);
        e.kind=D2K_EV_SUSPECT;
        if(fin)e.code=D2K_SUSPECT_FIN_RETRY;
        (void)on_suspect_as(s,&e,"summary.example",0);
        task *t=task_of(s,"summary.example",6,4);
        CHECK(t && t->state==T_QUEUED && !t->flow_cut_kb);
        if(fin && t)t->flow_cut_kb=27;
        if(mode==CLIENT)e.high_ip[3]++;
        if(mode==ENDPOINT)e.low_ip[3]++;
        if(mode==PORT)e.high_port++;
        if(mode==GENERATION)e.flow_incarnation++;
        if(mode==EPOCH)e.flow_epoch[0]++;
        e.kind=D2K_EV_HELLO;
        if(mode!=SAME && mode!=OLD_TOKEN && mode!=FIN_DATA)flowwatch_add(s,&e,"summary.example",0);
        flow_watch *w=&s->flowwatch[mode==CLIENT || mode==ENDPOINT || mode==PORT];
        CHECK(w->used && w->flow_incarnation==e.flow_incarnation);
        w->obs_asked_ms=30000; w->obs_token[0]=5;
        w->sil_ms=5000; w->sil_steps=4; w->had_reply=1;
        w->reply_bytes=24577; w->orig_bytes=3417; w->reply_pkts=29; w->orig_pkts=16;
        e.kind=D2K_EV_LATE_OBS; e.code=D2K_LATEOBS_REPEAT_SILENT;
        e.trial_id[0]=mode==OLD_TOKEN?4:5; e.num=1;
        rows[0]=0;
        on_late_obs(s,&e);
        CHECK(t && t->state==T_QUEUED &&
              t->flow_cut_kb==(mode==SAME || mode==FIN_DATA?24:fin?27:0));
        CHECK(t && t->flow_data_retry==(mode==SAME || mode==FIN_DATA));
        CHECK(!s->pending_flow_cut_kb && s->report_sequence==1);
        if(mode==OLD_TOKEN) CHECK(!rows[0]);
        else CHECK(strstr(rows,"ct_rx=24577/29") && strstr(rows,"ct_tx=3417/16"));
        if(fin && t) {
            /* Retain the admitting FIN, distinguish the later data retry. */
            CHECK(t->trigger_code==D2K_SUSPECT_FIN_RETRY);
            t->state=T_ASKING;
            t->vol.rx_unmeasured=1; t->vol.rx_alert=10; t->vol.rx_alert_tls=0x0304;
            CHECK(worker_volume_cut(s,t)==(mode==FIN_DATA));
            CHECK(t->vol.rx_from_client==(mode==FIN_DATA));
            search_report(s,t,32000,"inconclusive","none","fixture");
            CHECK(strstr(rows,mode==FIN_DATA?"data_retry=1":"data_retry=0") != NULL);
        }
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }
}

/* Nintendo, 25.12. A repeated FIN and a rejected GET belong to different
   connections. Preserve independent evidence and actual data retries. */
static void fin_and_probe_alert(void) {
    enum { FIN_ALERT, FIN_BODY, FIN_TX, DATA_ALERT, FIN_SHORT, PARTIAL_CHALLENGE, DIRECT_OK };
    for (int mode=FIN_ALERT; mode<=DIRECT_OK; mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        rows[0]=0; d2k_sched_set_say(s,collect,NULL);
        t->state=T_ASKING; t->rx_volume_only=1;
        t->trigger_code=mode==DATA_ALERT ? D2K_SUSPECT_LATE_SILENCE : D2K_SUSPECT_FIN_RETRY;
        t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->flow_cut_kb=d2k_flow_cut_kb(28741,4491,2,1,1);
        if (mode==FIN_BODY) {
            t->vol.rx_cut=1; t->vol.rx_at_kb=16;
        } else if (mode==FIN_SHORT) {
            t->vol.rx_short=1; t->vol.rx_short_status=403; t->vol.rx_short_bytes=111;
        } else if (mode==PARTIAL_CHALLENGE) {
            t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
            t->vol.rx_unmeasured=t->vol.rx_challenge=1;
            strcpy(t->vol.rx_reason,"control HTTP 403 challenge 3251/5164 complete=0");
        } else if (mode==DIRECT_OK) {
            t->vol.rx_direct_complete=1;
        } else {
            t->vol.rx_unmeasured=1; t->vol.rx_alert=10; t->vol.rx_alert_tls=0x0304;
            if (mode==FIN_TX) {t->vol.verdict=D2K_VOL_CUT; t->vol.at_kb=19;}
        }
        int done=worker_volume_cut(s,t);
        if (mode==FIN_ALERT || mode==DIRECT_OK || mode==PARTIAL_CHALLENGE) {
            CHECK(!done && !t->vol.rx_cut && !t->vol.rx_from_client && t->rx_volume_only);
            if (!done && mode!=DIRECT_OK) {
                t->res.verdict=D2K_V_INCONCLUSIVE; t->res_ready=1;
                (void)d2k_sched_tick(s,1000);
                CHECK(t->state==T_RESTING && !t->n_plans && !cat.n_boxes);
                CHECK(strstr(rows,"outcome=inconclusive") && strstr(rows,"flow_rx_kb=28"));
                if (mode==FIN_ALERT) CHECK(strstr(rows,"FIN") && strstr(rows,"probe_alert=10"));
                else CHECK(strstr(rows,"challenge") && strstr(rows,"3251/5164"));
                d2k_ev data={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,.low_port=51234,
                             .high_port=443,.client_side=1,.code=D2K_SUSPECT_LATE_SILENCE,
                             .planned=D2K_LINK_PLANNED_NO,.num=1};
                strcpy(data.name,"summary.example");
                inet_pton(AF_INET,"127.0.0.1",data.high_ip);
                CHECK(!cooldown_blocks(s,t->name,6,4,D2K_SUSPECT_LATE_SILENCE,&data,NULL));
                s->pending_flow_cut_kb=16;
                captured_worker=NULL; capture_spawn=1;
                (void)on_suspect_as(s,&data,data.name,0);
                capture_spawn=0;
                t=task_of(s,data.name,6,4);
                CHECK(t && t->state!=T_RESTING && t->trigger_code==data.code && t->flow_cut_kb==16);
                if(t && captured_worker)t->th_live=0;
                captured_worker=NULL;
            }
        } else if (mode==FIN_BODY || mode==FIN_TX) {
            CHECK(done && !t->vol.rx_from_client);
        } else {
            CHECK(done && t->vol.rx_cut && t->vol.rx_from_client && t->vol.rx_at_kb==28);
        }
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }
}

static int client_at_close(const d2k_ct_tuple *tuple,d2k_ct_info *info) {
    (void)tuple;
    *info=close_counters;
    return 0;
}

/* On Android the old watch opened at +24s, between two identical
   78-byte transmissions (+19s and +38s). A zero-byte ACK followed
   at +48s. There must be a live observer before the first of the pair. */
static void planned_late_watch(void) {
    enum { DATA, ACK, IDLE, DIRECT, OTHER_PORT, REPLY, TEMPORARY, NO_STATE };
    for(int mode=DATA;mode<=NO_STATE;mode++) for(int phase=0;phase<5;phase++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_ct_query(s,client_at_close);
        s->now_ms=1000;s->clock_seen=1;
        d2k_ev e={.transport=6,.family=6,.low_port=mode==OTHER_PORT?853:443,
            .high_port=56785,.client_side=D2K_CLIENT_SIDE_HIGH,.kind=D2K_EV_APPLIED,
            .execution_id=mode==DIRECT?0:7};
        e.execution_binding.temporary=mode==TEMPORARY;
        inet_pton(AF_INET6,"2001:db8::2",e.low_ip);
        inet_pton(AF_INET6,"2001:db8::3",e.high_ip);
        flowwatch_add(s,&e,"example.org",0);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        close_counters=(d2k_ct_info){.orig_pkts=90,.orig_bytes=8400,.reply_pkts=127,
            .reply_bytes=150253,.counters_known=1,.tcp_state_known=mode!=NO_STATE,
            .tcp_state=D2K_CT_TCP_ESTABLISHED};
        for(int i=0;i<3;i++) {
            s->now_ms=1000+phase*1000+i*5000;
            if(i && mode!=IDLE && (i==2 || phase<4)) {
                close_counters.orig_pkts++;
                close_counters.orig_bytes+=mode==ACK?72:150;
            }
            if(i==2 && mode==REPLY) {
                close_counters.reply_pkts++;
                close_counters.reply_bytes+=72;
            }
            flowwatch_tick(s,s->now_ms);
            CHECK(w && !!w->obs_asked_ms==(i==2 && mode==DATA));
            CHECK(!task_of(s,"example.org",6,6));
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* macOS times out with a local RST before the observer sees two
   copies. This can strengthen the next verification on that flow, but
   can never manufacture a retransmission or disqualify a candidate. */
static void planned_close_verify(void) {
    enum { SAME, IDLE, RESUMED, RESET, NEW_FLOW, OTHER_PLAN, OTHER_EXECUTION, OLD_BINDING,
           TEMPORARY, DIRECT, NO_GAP, UNKNOWN, NO_REPLY };
    for(int mode=SAME;mode<=NO_REPLY;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_ct_query(s,client_at_close);
        task *t=fixture(s);
        t->transport=6;t->port=443;t->family=6;
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
        t->trigger_planned=mode==DIRECT ? D2K_LINK_PLANNED_NO : D2K_LINK_PLANNED_YES;
        d2k_ev e={.transport=6,.family=6,.low_port=443,.high_port=55176,
            .client_side=D2K_CLIENT_SIDE_HIGH,.kind=D2K_EV_APPLIED,.execution_id=8,
            .plan_id={1},.flow_incarnation=11,.flow_epoch={1},.planned=t->trigger_planned};
        e.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=6,
            .shape=D2K_LINK_SHAPE_ECH_TCP,.epoch={1},.generation=41};
        e.execution_binding.temporary=mode==TEMPORARY;
        inet_pton(AF_INET6,"2001:db8::3",e.low_ip);
        inet_pton(AF_INET6,"2001:db8::8",e.high_ip);
        flowwatch_add(s,&e,t->name,0);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w!=NULL);
        w->reply_bytes=150325;w->reply_pkts=141;w->had_reply=mode!=NO_REPLY;
        w->orig_bytes=9690;w->orig_pkts=136;w->sil_steps=mode==NO_GAP?0:1;
        w->sil_orig=mode==IDLE?136:132;
        close_counters=(d2k_ct_info){.orig_pkts=137,.orig_bytes=9750,.reply_pkts=141,
            .reply_bytes=150325,.counters_known=mode!=UNKNOWN};
        if(mode==RESUMED){close_counters.reply_pkts++;close_counters.reply_bytes+=1200;}
        if(mode==RESET)close_counters.orig_pkts=12;
        if(mode==NEW_FLOW)e.flow_incarnation++;
        if(mode==OTHER_PLAN)e.plan_id[0]++;
        if(mode==OTHER_EXECUTION)e.execution_id++;
        if(mode==OLD_BINDING)e.execution_binding.generation++;
        e.kind=D2K_EV_SUSPECT;e.code=t->trigger_code;
        (void)flowwatch_cut_kb(s,&e,t,&t->rx_close_kb);
        CHECK((recheck_https_reuse(t)==D2K_REUSE_TX)==(mode==SAME));
        CHECK(!t->flow_data_retry);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A probe and even one bound response still say nothing about the
   transfer on a fresh connection from the client that triggered it. */
static void client_recovery_clock(void) {
    enum { OK_TCP, OK_QUIC, OTHER_CLIENT, OTHER_IP, OLD_BINDING, OTHER_GENERATION,
           OTHER_PLAN, OTHER_EXECUTION, TEMPORARY, NO_APPLIED, LOST, REUSED,
           PROBE, ONE_REPLY, NO_EPOCH, NO_COUNTERS, NO_EXCHANGE, NO_NAME, OTHER_KEY };
    for(int mode=OK_TCP;mode<=OTHER_KEY;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0);
        d2k_sched_set_say(s,collect,NULL);
        d2k_sched_set_ct_query(s,client_at_close);
        task *t=fixture(s);
        int quic=mode==OK_QUIC;
        t->state=T_VERIFY;
        t->transport=quic?17:6;
        t->quic_ech=quic;
        t->trigger_shape=quic?D2K_LINK_SHAPE_QUIC:D2K_SHAPE_MODERN;
        strcpy(t->ip,"93.184.216.21");
        t->trigger_flow=(d2k_flowkey){.family=4,.transport=t->transport,.a_port=50101,.b_port=443};
        inet_pton(AF_INET,"192.168.1.90",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        t->trigger_binding=(d2k_binding_context){.kind=quic?D2K_BIND_ADDR:D2K_BIND_NAME,
            .family=4,.shape=t->trigger_shape,.epoch={1},.generation=41};
        search_report_plan(s,t,1000,"probe-confirmed","own-plan","test","plan-01234567");
        t->state=T_WATCHING;
        CHECK(strstr(rows,"elapsed_ms=900") && strstr(rows,"live=unknown"));
        d2k_ev e={.kind=D2K_EV_HELLO,.family=4,.transport=t->transport,.low_port=50102,
                  .high_port=443,.client_side=D2K_CLIENT_SIDE_LOW,.client_shape=t->trigger_shape};
        memcpy(e.low_ip,t->trigger_flow.a_ip,16);
        memcpy(e.high_ip,t->trigger_flow.b_ip,16);
        if(mode==OTHER_CLIENT)e.low_ip[3]++;
        if(mode==OTHER_IP)e.high_ip[3]++;
        if(mode==PROBE) { t->ver_flow=t->trigger_flow;t->ver_flow.a_port=e.low_port; }
        if(mode!=NO_NAME)strcpy(e.name,t->name);
        s->now_ms=1100;
        remember(s,&e);
        e.kind=D2K_EV_APPLIED;e.execution_id=81;
        e.execution_binding=t->trigger_binding;
        if(mode!=OLD_BINDING)e.execution_binding.generation++;
        if(mode==OTHER_KEY)e.execution_binding.kind=D2K_BIND_ADDR;
        if(mode==TEMPORARY)e.execution_binding.temporary=1;
        strcpy((char *)e.plan_id,mode==OTHER_PLAN?"plan-76543210":"plan-01234567");
        e.name[0]=0;
        if(mode!=NO_APPLIED)d2k_sched_event(s,&e);
        CHECK(!strstr(rows,"live=progress"));
        s->now_ms=1300;
        e.kind=D2K_EV_EXCHANGE;e.planned=D2K_LINK_PLANNED_YES;
        e.flow_incarnation=74;e.flow_epoch[0]=mode!=NO_EPOCH;
        e.num=1200;e.server_hello=!quic;e.seen_types=quic?0:8;
        e.code=quic?D2K_UDP_PROOF_NONE:22;
        if(mode==OTHER_GENERATION)e.execution_binding.generation++;
        if(mode==OTHER_EXECUTION)e.execution_id++;
        if(mode!=NO_EXCHANGE)d2k_sched_event(s,&e);
        close_counters=(d2k_ct_info){.counters_known=1,.orig_pkts=4,.orig_bytes=1700,
                                     .reply_pkts=1,.reply_bytes=1200};
        flowwatch_tick(s,1500);
        CHECK(!strstr(rows,"live=progress"));
        if(mode==LOST)s->dropped_seen++;
        if(mode==REUSED) {e.kind=D2K_EV_HELLO;remember(s,&e);}
        if(mode!=ONE_REPLY) {
            close_counters.reply_bytes=72000;close_counters.reply_pkts=60;
            close_counters.orig_bytes=6000;close_counters.orig_pkts=39;
        }
        if(mode==NO_COUNTERS)close_counters.counters_known=0;
        s->now_ms=6500;
        flowwatch_tick(s,s->now_ms);
        s->now_ms=11500;
        flowwatch_tick(s,s->now_ms);
        if(mode==OK_TCP || mode==OK_QUIC) {
            CHECK(strstr(rows,"probe_ms=900 exchange_ms=1200 client_ms=6400"));
            CHECK(strstr(rows,"live=progress") && strstr(rows,"application=unknown"));
            CHECK(!strstr(rows,"client_ms=11400"));
        } else CHECK(!strstr(rows,"live=progress"));
        CHECK(!s->confirms && !cat.n_boxes);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #86, field search 35. A reset was already being measured when two
   other connections to the same name stalled. Only the one with the
   observed retransmission owns the trial and the receive threshold. */
static t16_history *tcp16_fixture(d2k_sched *s);

enum priority_case {
    PRIORITY_LATE, PRIORITY_EARLY, PRIORITY_COUNTERS, PRIORITY_GREASE, PRIORITY_VERIFY,
    PRIORITY_ACK, PRIORITY_TOKEN, PRIORITY_PROGRESS, PRIORITY_CLOSED,
    PRIORITY_RESET, PRIORITY_DROPPED, PRIORITY_STALE, PRIORITY_REUSED,
    PRIORITY_APPLIED, PRIORITY_CLIENT, PRIORITY_ADDRESS, PRIORITY_CONTRACT,
    PRIORITY_SMALL, PRIORITY_OUTSIDE, PRIORITY_TIMEOUT, PRIORITY_COMPLETE,
    PRIORITY_NO_SNAPSHOT, PRIORITY_WRONG_SHAPE, PRIORITY_CHANGED_EPOCH, PRIORITY_CLEAR,
    PRIORITY_LATE_PROGRESS, PRIORITY_LATE_ACK, PRIORITY_LATE_UNKNOWN,
    PRIORITY_LATE_OUTSIDE, PRIORITY_LATE_DROP
};
static void client_retry_during_probe(enum priority_case mode) {
    int fd[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
    d2k_catalog cat={0};
    cat.net.searched=1;strcpy(cat.net.name,"white.example");
    d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
    rows[0]=0;d2k_sched_set_say(s,collect,NULL);
    t16_history *history=mode==PRIORITY_EARLY?tcp16_fixture(s):NULL;
    s->clock_seen=1;s->flowwatch_ms=s->now_ms=31000;
    d2k_sched_set_ct_query(s,client_at_close);
    d2k_ev e={.transport=6,.family=4,.low_port=443,.client_side=D2K_CLIENT_SIDE_HIGH};
    strcpy(e.name,"summary.example");
    inet_pton(AF_INET,history?"93.184.216.22":"192.0.2.22",e.low_ip);
    inet_pton(AF_INET,"192.168.1.3",e.high_ip);
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,e.name,e.shape,sizeof e.shape,&e.shape_len));
    const uint16_t ports[]={62558,54124,61191};
    if(mode==PRIORITY_GREASE)
        CHECK(!retry_offer(e.name,144,e.shape,sizeof e.shape,&e.shape_len));
    captured_worker=NULL;capture_spawn=1;
    for(unsigned i=0;i<3;i++) {
        e.high_port=ports[i];
        if(mode==PRIORITY_CLIENT)e.high_ip[3]=i?4:3;
        if(mode==PRIORITY_ADDRESS)e.low_ip[3]=i?23:22;
        e.kind=D2K_EV_HELLO;d2k_sched_event(s,&e);
        e.kind=D2K_EV_SHAPE;
        e.shape[14]=(uint8_t)(40+i);
        d2k_sched_event(s,&e);
    }
    close_counters=(d2k_ct_info){.reply_bytes=3556,.reply_pkts=6,.orig_bytes=4420,
        .orig_pkts=12,.counters_known=1,.tcp_state_known=1,.tcp_state=D2K_CT_TCP_ESTABLISHED};
    e.high_ip[3]=3;e.low_ip[3]=22;
    e.high_port=ports[0];e.kind=D2K_EV_SUSPECT;e.code=D2K_SUSPECT_RST_AFTER_APP;
    e.planned=D2K_LINK_PLANNED_NO;
    e.client_shape=mode==PRIORITY_GREASE?D2K_LINK_SHAPE_ECH_TCP:D2K_SHAPE_MODERN;
    d2k_sched_event(s,&e);
    task *old=task_of(s,e.name,6,4);
    CHECK(old && captured_worker && old->state==T_ASKING && old->trig[14]==40);
    if(!old)goto out;
    if(mode==PRIORITY_GREASE) {
        CHECK(old->ech_offer);
        old->ech_offer=0;old->ech_grease=1; /* resolved for this name */
    }
    const uint64_t before=old->report_id;
    if(mode==PRIORITY_CLIENT)e.high_ip[3]=4;
    if(mode==PRIORITY_ADDRESS)e.low_ip[3]=23;
    if(mode==PRIORITY_CONTRACT)old->measure_contract=1;
    if(mode==PRIORITY_VERIFY) {
        old->state=T_VERIFY;old->job=JOB_VERIFY;old->trial_installed=1;
        old->probe_sport_be=htons(40341);old->trial_shape=D2K_SHAPE_MODERN;
    }
    task *winner=NULL;
    for(unsigned i=1;i<=2;i++) {
        e.high_port=ports[i];e.kind=D2K_EV_EXCHANGE;e.server_hello=1;e.seen_types=8;
        e.flow_epoch[0]=2;e.flow_incarnation=7+i;e.num=3600;e.code=23;
        if(mode==PRIORITY_LATE_UNKNOWN)e.planned=D2K_LINK_PLANNED_UNKNOWN;
        d2k_sched_event(s,&e);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w && w->had_reply);
        if(!w)goto out;
        w->orig_bytes=4983;w->orig_pkts=34;w->reply_bytes=i==1?20103:20747;
        w->reply_pkts=i==1?22:23;w->sil_steps=2;w->sil_ms=s->now_ms;
        close_counters=(d2k_ct_info){.orig_bytes=w->orig_bytes,.orig_pkts=w->orig_pkts,
            .reply_pkts=w->reply_pkts,.reply_bytes=w->reply_bytes,
            .counters_known=1,.tcp_state_known=1,.tcp_state=D2K_CT_TCP_ESTABLISHED};
        int counters=i==1 && (mode==PRIORITY_COUNTERS || mode>=PRIORITY_LATE_PROGRESS);
        if(counters) {
            /* No TCP_STALL. Conntrack counts every reply, including ACK.
               Both ordinary silence samples are still required. */
            if(mode==PRIORITY_LATE_OUTSIDE)close_counters.reply_pkts=29;
            s->now_ms+=SCHED_FLOWWATCH_STEP_MS;
            flowwatch_tick(s,s->now_ms);
            CHECK(!old->stop && !w->sil_steps);
            if(mode==PRIORITY_LATE_UNKNOWN || mode==PRIORITY_LATE_OUTSIDE) {
                CHECK(!w->obs_asked_ms);
                break;
            }
        } else if(mode==PRIORITY_LATE || i==2) {
            s->now_ms+=10000;
            late_observe_ask(s,w);
        } else {
            w->sil_steps=0;
            s->now_ms+=4000;
            e.flow_epoch[0]=0;e.flow_incarnation=0;
            e.kind=D2K_EV_SUSPECT;e.code=D2K_SUSPECT_TCP_STALL;e.num=25;
            if(mode==PRIORITY_WRONG_SHAPE)e.client_shape=D2K_LINK_SHAPE_ECH_TCP;
            if(mode==PRIORITY_OUTSIDE)e.num=29;
            if(mode==PRIORITY_APPLIED)e.planned=D2K_LINK_PLANNED_YES;
            if(mode==PRIORITY_SMALL)close_counters.reply_bytes=8000;
            d2k_sched_event(s,&e);
            CHECK(!old->stop && task_of(s,e.name,6,4)==old && !old->rx_client_wait);
            if((mode>=PRIORITY_APPLIED && mode<=PRIORITY_OUTSIDE) || mode==PRIORITY_WRONG_SHAPE) {
                CHECK(!w->obs_asked_ms);
                break;
            }
        }
        CHECK(w->obs_asked_ms);
        if(!w->obs_asked_ms)break;
        close_counters.orig_bytes+=600;close_counters.orig_pkts+=2;
        s->now_ms+=4000;
        e.kind=D2K_EV_LATE_OBS;e.code=D2K_LATEOBS_REPEAT_SILENT;e.num=1;
        memcpy(e.trial_id,w->obs_token,16);
        if(mode==PRIORITY_ACK || mode==PRIORITY_LATE_ACK)e.code=D2K_LATEOBS_NO_CLIENT_DATA;
        if(mode==PRIORITY_TOKEN)e.trial_id[0]^=1;
        if(mode==PRIORITY_PROGRESS)close_counters.reply_pkts++;
        if(mode==PRIORITY_CLOSED)close_counters.tcp_state_known=0;
        if(mode==PRIORITY_RESET)close_counters.orig_pkts=2;
        if(mode==PRIORITY_DROPPED)s->dropped_seen++;
        if(mode==PRIORITY_STALE)old->report_id++;
        if(mode==PRIORITY_REUSED) {
            d2k_ev fresh=e;fresh.kind=D2K_EV_HELLO;
            flowwatch_add(s,&fresh,e.name,0);
        }
        if(mode==PRIORITY_TIMEOUT)s->now_ms+=SCHED_RX_BOUNDARY_MS;
        if(mode==PRIORITY_COMPLETE) { old->res_ready=1;old->vol.rx_direct_complete=1; }
        if(mode==PRIORITY_CLEAR) { old->res_ready=1;old->res.verdict=D2K_V_CLEAR; }
        if(mode==PRIORITY_NO_SNAPSHOT)forget_tcp_origin(s,&e);
        if(mode==PRIORITY_CHANGED_EPOCH) {
            d2k_ev next=e;next.flow_epoch[0]=5;next.flow_incarnation=44;
            flowwatch_identity(w,&next);
        }
        if(i==1)CHECK(task_of(s,e.name,6,4)==old && !old->stop);
        d2k_sched_event(s,&e);
        if(counters) {
            CHECK(!w->obs_asked_ms && !old->stop);
            s->now_ms=s->flowwatch_ms+SCHED_FLOWWATCH_STEP_MS;
            flowwatch_tick(s,s->now_ms);
            CHECK(!old->stop && w->sil_steps==1);
            if(mode==PRIORITY_LATE_PROGRESS)close_counters.reply_pkts++;
            if(mode==PRIORITY_LATE_DROP)s->dropped_seen++;
            s->now_ms+=SCHED_FLOWWATCH_STEP_MS;
            flowwatch_tick(s,s->now_ms);
        }
        task *t=task_of(s,e.name,6,4);
        if(mode>PRIORITY_VERIFY) {
            CHECK(t==old && !old->stop && !old->rx_client_wait && !s->confirms);
            break;
        }
        CHECK(t && t->state==T_CLIENT_WAIT && t->rx_client_wait);
        if(!t || !t->rx_client_wait)break;
        CHECK(t->report_id!=before && t->flow_data_retry && t->rx_client_goal==38912);
        if(history)CHECK(history->count==1 && history->rows[0].stall &&
                         !history->rows[0].rx_cut && !history->rows[0].confirmed);
        CHECK(t->trigger_flow.b_port==ports[1] && t->trig_own && t->trig[14]==41);
        CHECK(t->vol.rx_cut_packets==(mode==PRIORITY_LATE || mode==PRIORITY_COUNTERS?0:25));
        if(mode==PRIORITY_GREASE)CHECK(t->ech_grease && t->blind_shape==D2K_LINK_SHAPE_ECH_TCP);
        CHECK(!t->rx_client_applied && !cat.n_boxes && !s->confirms);
        if(i==1) {
            winner=t;
            CHECK(old->stop && !old->trial_installed && old->state==T_RX_DRAIN);
            s->flowwatch_ms=s->now_ms;
            d2k_sched_tick(s,s->now_ms+1);
            CHECK(old->state==T_RX_DRAIN && task_of(s,e.name,6,4)==winner);
            old->res_ready=1;old->res.verdict=D2K_V_CLEAR;old->th_live=0;
            d2k_sched_tick(s,s->now_ms+1);
            CHECK(old->state==T_FREE && task_of(s,e.name,6,4)==winner && winner->rx_client_wait);
        } else CHECK(t==winner);
        memset(e.trial_id,0,16);
    }
out:
    if(old)old->th_live=0; /* captured thread has no pthread handle */
    capture_spawn=0;captured_worker=NULL;
    d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
}

/* #86. SUSPECT counts packets, including possible pure ACKs. Only an
   observed data retry on the stalled connection may skip the root probe. */
static void client_packet_boundary(void) {
    enum { GOOD, LOW, RETRY_LATER, GREASE, KNOWN, CDN_MOVE, HIGH, ACK_ONLY, SERVER, WRONG_TOKEN,
           OTHER_PORT, REUSED, RESUMED, CLOSED, DROPPED, NO_REPEAT, COUNTERS_RESET,
           LATE_RESULT, REFUSED, NO_EVENT,
           BELOW, ABOVE, SMALL, OLD_FLOW, FIN };
    for(int mode=GOOD;mode<=FIN;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        cat.net.searched=1;strcpy(cat.net.name,"white.example");
        d2k_cat_plan known={.proto="tls",.enabled=1,.successes=3,
            .text="d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\n"
                  "wire detect-tcp-v1\nsplit payload_start +1\norder forward\n"};
        d2k_cat_box box={.id="nearby",.plans=&known,.n_plans=1};
        if(mode==KNOWN) {
            box.fp.method=D2K_FP_METHOD;
            box.fp.sig[0]=(d2k_cat_signal){.kind="rx-volume-wire",.volume=21,.packets=25,.seen=2};
            box.fp.n_sig=1;cat.boxes=&box;cat.n_boxes=1;
        }
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        rows[0]=0;d2k_sched_set_say(s,collect,NULL);
        s->now_ms=31000;s->clock_seen=1;s->flowwatch_ms=s->now_ms;
        d2k_sched_set_ct_query(s,client_at_close);
        d2k_ev e={.kind=D2K_EV_HELLO,.transport=6,.family=4,
            .low_port=443,.high_port=46232,.client_side=D2K_CLIENT_SIDE_HIGH,
            .planned=D2K_LINK_PLANNED_NO,.client_shape=D2K_SHAPE_MODERN,
            .flow_incarnation=7,.flow_epoch={3}};
        strcpy(e.name,"summary.example");
        inet_pton(AF_INET,"192.0.2.22",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        flowwatch_add(s,&e,e.name,0);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w!=NULL);
        if(mode==GREASE) {
            e.client_shape=D2K_LINK_SHAPE_ECH_TCP;
            CHECK(!retry_offer(e.name,144,e.shape,sizeof e.shape,&e.shape_len));
        } else CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,e.name,e.shape,sizeof e.shape,&e.shape_len));
        e.kind=D2K_EV_SHAPE;d2k_sched_event(s,&e);
        close_counters=(d2k_ct_info){.reply_bytes=mode==SMALL?8192:22333,.reply_pkts=24,
            .orig_bytes=3147,.orig_pkts=15,.counters_known=1,
            .tcp_state_known=1,.tcp_state=D2K_CT_TCP_ESTABLISHED};
        e.kind=D2K_EV_SUSPECT;
        e.code=mode==FIN?D2K_SUSPECT_FIN_RETRY:D2K_SUSPECT_TCP_STALL;
        e.num=mode==LOW?22:mode==HIGH?28:mode==BELOW?21:mode==ABOVE?29:25;
        if(mode==OLD_FLOW)e.flow_incarnation++;
        captured_worker=NULL;capture_spawn=1;
        (void)on_suspect_as(s,&e,e.name,0);
        task *t=task_of(s,e.name,6,4);
        CHECK(t && t->trig_own && t->trig_snapped && !t->rx_client_wait);
        if(mode==GREASE && t) {
            CHECK(t->ech_offer && captured_worker && w && !w->obs_asked_ms);
            if(t->ech_offer && captured_worker) {
                t->th_live=0;
                progress_sink saved=g_progress_sink;
                d2k_sched_ech_resolve_hook=summary_resolve;
                worker_run(captured_worker);
                d2k_sched_ech_resolve_hook=d2k_ech_resolve;
                g_progress_sink=saved;
                captured_worker=NULL;
                CHECK(t->ech_grease && t->ech_regrade);
                d2k_sched_tick(s,31001);
            }
        }
        if(w && t && mode<=NO_EVENT) {
            CHECK(w->obs_asked_ms && !captured_worker);
            if(w->obs_asked_ms && !captured_worker) {
                memcpy(e.trial_id,w->obs_token,sizeof e.trial_id);
                e.kind=D2K_EV_LATE_OBS;e.code=D2K_LATEOBS_REPEAT_SILENT;e.num=1;
                if(mode==ACK_ONLY)e.code=D2K_LATEOBS_NO_CLIENT_DATA;
                if(mode==SERVER)e.code=D2K_LATEOBS_SERVER_ANSWERED;
                if(mode==WRONG_TOKEN)e.trial_id[0]^=1;
                if(mode==OTHER_PORT)e.high_port++;
                if(mode==RESUMED)close_counters.reply_pkts++;
                if(mode==CLOSED)close_counters.tcp_state_known=0;
                if(mode==DROPPED)s->dropped_seen++;
                if(mode==NO_REPEAT)e.num=0;
                if(mode==REFUSED) { e.kind=D2K_EV_ACK;e.code=D2K_CMD_LATE_OBSERVE;e.num=0; }
                if(mode==REUSED) {
                    d2k_ev fresh=e;fresh.kind=D2K_EV_HELLO;
                    flowwatch_add(s,&fresh,e.name,0);
                }
                close_counters.orig_pkts+=2;close_counters.orig_bytes+=140;
                if(mode==COUNTERS_RESET)close_counters.orig_bytes=120;
                if(mode==LATE_RESULT)s->now_ms+=SCHED_FLOWWATCH_STEP_MS*SCHED_FLOWWATCH_STALL_STEPS;
                if(mode==RETRY_LATER)d2k_sched_tick(s,36200);
                if(mode!=NO_EVENT)d2k_sched_event(s,&e);
                d2k_sched_tick(s,s->now_ms+100);
                if(mode<=HIGH) {
                    CHECK(t->rx_client_wait && t->rx_client_goal==43008 && t->flow_data_retry);
                    CHECK(!captured_worker && !t->probes && !t->vol.rx_silent_after_handshake);
                    CHECK(t->n_plans && t->next_plan==1 && t->state==T_CLIENT_WAIT);
                    CHECK(!t->rx_client_applied && !s->confirms && cat.n_boxes==(mode==KNOWN));
                    if(mode==KNOWN)CHECK(t->n_known==1 && t->n_plans>1 && !strcmp(t->plans[0],known.text));
                    if(mode==GREASE)CHECK(t->blind_shape==D2K_LINK_SHAPE_ECH_TCP);
                    if(mode==CDN_MOVE) {
                        /* #78. A confirmed retransmission arms a trial without
                           the root-403 cooldown. No packets use it before a
                           new independently stalled flow to another CDN IP. */
                        d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_RX_TRIAL,.num=256,
                            .execution_binding={.kind=D2K_BIND_NAME,.family=4,.shape=t->trigger_shape,
                                                .generation=78,.temporary=1,.epoch={1}}};
                        memcpy(ack.trial_id,t->challenge_token,16);
                        d2k_sched_event(s,&ack);
                        CHECK(t->challenge_binding.generation==78 && !cooldown_find(s,e.name,6,4));
                        s->now_ms+=18000; /* #78. The second connection was not an immediate burst. */
                        d2k_ev move=e;
                        memset(move.trial_id,0,sizeof move.trial_id);
                        move.low_ip[3]=80;move.high_port++;move.flow_incarnation++;
                        move.kind=D2K_EV_HELLO;move.code=0;move.num=0;
                        flowwatch_add(s,&move,move.name,0);
                        move.kind=D2K_EV_SHAPE;d2k_sched_event(s,&move);
                        flow_watch *other=flowwatch_find_ev(s,&move,NULL);
                        CHECK(other && other!=w);
                        move.kind=D2K_EV_SUSPECT;move.code=D2K_SUSPECT_TCP_STALL;move.num=25;
                        close_counters.reply_bytes=3000;
                        on_suspect_as(s,&move,move.name,0);
                        CHECK(t->rx_client_wait && !t->rx_endpoint_changed);
                        close_counters.reply_bytes=24000;
                        close_counters.tcp_state_known=0;
                        on_suspect_as(s,&move,move.name,0);
                        CHECK(t->rx_client_wait && !t->rx_endpoint_changed);
                        close_counters.tcp_state_known=1;
                        move.flow_incarnation++;
                        on_suspect_as(s,&move,move.name,0);
                        CHECK(t->rx_client_wait && !t->rx_endpoint_changed);
                        move.flow_incarnation--;
                        on_suspect_as(s,&move,move.name,0);
                        t=task_of(s,move.name,6,4);
                        CHECK(t && !t->rx_client_wait && t->rx_endpoint_changed &&
                              !strcmp(t->ip,"192.0.2.80") && t->state==T_RX_BOUNDARY &&
                              t->boundary.reply_bytes==24000 && !t->rx_client_goal);
                        CHECK(other && other->obs_asked_ms && !s->confirms &&
                              strstr(rows,"outcome=inconclusive"));
                    }
                } else {
                    if(!captured_worker)d2k_sched_tick(s,31001+SCHED_FLOWWATCH_STEP_MS*SCHED_FLOWWATCH_STALL_STEPS);
                    CHECK(!t->rx_client_wait && !t->flow_data_retry && captured_worker);
                }
            }
        } else CHECK(w && !w->obs_asked_ms && captured_worker);
        if(t && captured_worker)t->th_live=0;
        captured_worker=NULL;capture_spawn=0;
        if(mode==KNOWN) {cat.boxes=NULL;cat.n_boxes=0;}
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* curl + HTTP/2: four small packets at teardown invalidate silence at
   admission. They must not turn the preceding sample into a verdict. */
static void client_close_sample(void) {
    enum { CLOSE, RESUMED, ONE_STEP, RESET_COUNTER, NO_REPLY, NEW_FLOW };
    for(int mode=CLOSE;mode<=NEW_FLOW;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        rows[0]=0;d2k_sched_set_say(s,collect,NULL);
        d2k_ev e={.kind=D2K_EV_HELLO,.transport=6,.family=4,
            .code=D2K_SUSPECT_RST_AFTER_APP,.low_port=443,.high_port=46232,
            .client_side=D2K_CLIENT_SIDE_HIGH,.planned=D2K_LINK_PLANNED_NO,
            .client_shape=D2K_SHAPE_MODERN,.flow_incarnation=7,.flow_epoch={3}};
        inet_pton(AF_INET,"192.0.2.22",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        s->now_ms=31000;s->clock_seen=1;
        s->measure_start_seen=1;s->last_measure_start_ms=s->now_ms;
        d2k_sched_set_ct_query(s,client_at_close);
        flowwatch_add(s,&e,"summary.example",0);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w!=NULL);
        if(!w)return;
        w->reply_bytes=22333;w->reply_pkts=26;w->orig_bytes=2774;w->orig_pkts=20;
        w->had_reply=mode!=NO_REPLY;w->sil_steps=mode==ONE_STEP?1:2;
        close_counters=(d2k_ct_info){.reply_bytes=22565,.reply_pkts=30,
            .orig_bytes=3147,.orig_pkts=24,.counters_known=1};
        if(mode==RESUMED)close_counters.reply_bytes+=4096;
        if(mode==RESET_COUNTER)close_counters.orig_bytes=100;
        if(mode==NEW_FLOW)e.flow_incarnation++;
        e.kind=D2K_EV_SUSPECT;
        (void)on_suspect_as(s,&e,"summary.example",0);
        task *t=task_of(s,"summary.example",6,4);
        CHECK(t && t->state==T_QUEUED && !t->flow_cut_kb);
        if(!t)return;
        t->state=T_PLANNING;t->researched=1;t->trig_own=t->trig_snapped=1;
        t->n_plans=1;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        CHECK(!rx_client_after_cut(s,t,31001) && !t->next_plan);
        t->vol.rx_cut=t->vol.rx_silent_after_handshake=1;
        CHECK(rx_client_after_cut(s,t,31002)==(mode==CLOSE));
        CHECK(!t->flow_cut_kb && !cat.n_boxes && !s->confirms);
        if(mode==CLOSE)CHECK(t->rx_client_wait && t->rx_client_goal==45056);
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* #86 run4: a completed measurement, a real 22 KiB cut and no resource
   that the verifier can fetch. The next connection belongs to the client. */
static void client_after_cut(int repeat,int grease,uint8_t trigger) {
    int fd[2];
    if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
    d2k_sched_set_say(s,collect,NULL);
    t16_history *history=!repeat?tcp16_fixture(s):NULL;
    task *t=fixture(s);
    if(history) { strcpy(t->ip,"93.184.216.21"); t->tcp16_generation=history->generation[0]; }
    t->state=T_PLANNING;t->researched=1;t->started_ms=900;
    t->trigger_planned=D2K_LINK_PLANNED_NO;
    t->trigger_code=trigger;
    t->trigger_shape=grease?D2K_LINK_SHAPE_ECH_TCP:D2K_SHAPE_MODERN;
    t->trig_snapped=t->trig_own=1;
    if(grease) {
        t->ech_grease=1;
        CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
    } else CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
    t->trigger_flow=(d2k_flowkey){.family=4,.transport=6,.a_port=64690,.b_port=443};
    inet_pton(AF_INET,"100.64.0.2",t->trigger_flow.a_ip);
    inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
    t->n_plans=(repeat==1 || repeat==3)?2:1;
    strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
    strcpy(t->plans[1],t->plans[0]);
    strstr(t->plans[1],"+1")[1]='2';
    t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
    t->flow_cut_kb=D2K_VOL_MIN_KB-1;
    CHECK(!rx_client_after_cut(s,t,900));
    t->flow_cut_kb=22;
    t->trig_own=0;
    CHECK(!rx_client_after_cut(s,t,900));
    t->trig_own=1;t->trigger_planned=D2K_LINK_PLANNED_YES;
    CHECK(!rx_client_after_cut(s,t,900));
    t->trigger_planned=D2K_LINK_PLANNED_NO;t->vol.rx_direct_complete=1;
    CHECK(!rx_client_after_cut(s,t,900));
    t->vol.rx_direct_complete=0;t->vol.rx_challenge=1;
    CHECK(!rx_client_after_cut(s,t,900));
    t->vol.rx_challenge=0;t->vol.rx_alert=40;
    CHECK(!rx_client_after_cut(s,t,900));
    t->vol.rx_alert=0;t->vol.rx_silent_after_handshake=0;
    CHECK(!rx_client_after_cut(s,t,900));
    t->vol.rx_silent_after_handshake=1;t->ech_offer=1;
    CHECK(!rx_client_after_cut(s,t,900));
    t->ech_offer=0;strcpy(t->measure_path,"/known.jpg");
    CHECK(!rx_client_after_cut(s,t,900));
    t->measure_path[0]=0;
    CHECK(!t->next_plan && !t->rx_client_wait && t->state==T_PLANNING);
    d2k_sched_tick(s,901);
    CHECK(t->state==T_CLIENT_WAIT && t->rx_client_wait && !t->probes && t->next_plan==1);
    CHECK(t->rx_client_goal==45056 && t->blind_shape==t->trigger_shape);
    CHECK(!t->trial_installed && !cat.n_boxes && !s->confirms);
    d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_RX_TRIAL,.num=256,
        .execution_binding={.kind=D2K_BIND_NAME,.family=4,.shape=t->trigger_shape,
                            .generation=86,.temporary=1,.epoch={1}}};
    memcpy(ack.trial_id,t->challenge_token,16);
    d2k_sched_event(s,&ack);
    d2k_ev e={.kind=D2K_EV_EXCHANGE,.family=4,.transport=6,.low_port=55111,.high_port=443,
              .planned=D2K_LINK_PLANNED_YES,.seen_types=8,.server_hello=1,.execution_id=9,
              .execution_binding=ack.execution_binding,.flow_epoch={2},.flow_incarnation=17,
              .code=D2K_TCP_RX_PROGRESS,.num=52000};
    memcpy(e.low_ip,t->trigger_flow.a_ip,16);
    memcpy(e.high_ip,t->trigger_flow.b_ip,16);
    memcpy(e.plan_id,t->blind_plan_id,strlen(t->blind_plan_id));
    memcpy(e.trial_id,ack.trial_id,16);
    strcpy(e.name,t->name);
    d2k_sched_set_ct_query(s,queue_no_counters);
    e.client_side=D2K_CLIENT_SIDE_LOW;
    e.kind=D2K_EV_HELLO;
    remember(s,&e);
    e.kind=D2K_EV_EXCHANGE;
    d2k_sched_event(s,&e);
    CHECK(t->state==T_CLIENT_WAIT && !t->rx_client_applied);
    e.kind=D2K_EV_APPLIED;
    d2k_sched_event(s,&e);
    CHECK(t->state==T_CLIENT_WAIT && t->rx_client_applied);
    if(repeat) {
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w!=NULL);
        if(w) {
            w->reply_bytes=22*1024;w->orig_bytes=3000;w->had_reply=1;w->sil_steps=1;
            e.kind=D2K_EV_SUSPECT;e.code=trigger;e.num=0;
            d2k_sched_event(s,&e);
            CHECK(t->state==T_CLIENT_WAIT && t->next_plan==1);
            w->sil_steps=3;
            e.execution_id++;
            d2k_sched_event(s,&e);
            CHECK(t->state==T_CLIENT_WAIT && t->next_plan==1);
            e.execution_id--;
            if(repeat==3) {
                /* curl HTTP/2: the final scheduler sample fell between a
                   52-byte peer packet and the RST. Capture both orderings
                   without weakening the ordinary detector's silence test. */
                d2k_sched_set_ct_query(s,client_at_close);
                flow_watch before=*w;
                for(int pass=0;pass<4;pass++) {
                    *w=before;
                    w->samples=3;w->state=FW_IDLE;w->sil_steps=2;w->sampled_ms=1000;
                    w->reply_bytes=22823;w->reply_pkts=35;w->orig_bytes=10214;w->orig_pkts=30;
                    close_counters=(d2k_ct_info){.counters_known=1,.reply_bytes=22875,
                        .reply_pkts=36,.orig_bytes=10266,.orig_pkts=31};
                    if(pass==0)close_counters.reply_bytes+=4096;
                    s->flowwatch_ms=1000;
                    flowwatch_tick(s,7000);
                    CHECK(w->sil_steps==0);
                    if(pass==1)flowwatch_tick(s,13000);
                    close_counters.reply_bytes+=pass==2?4096:180;
                    close_counters.reply_pkts+=3;
                    close_counters.orig_bytes=10587;close_counters.orig_pkts=36;
                    if(pass!=3) {
                        d2k_sched_event(s,&e);
                        CHECK(t->state==T_CLIENT_WAIT && t->next_plan==1);
                    }
                }
                s->now_ms=7001;
            }
            d2k_sched_event(s,&e);
            if(repeat!=2) {
                d2k_sched_tick(s,repeat==3?7002:904);
                CHECK(t->state==T_CLIENT_WAIT && t->rx_client_wait && !t->rx_client_applied &&
                      !t->probes && t->next_plan==2 && memcmp(e.trial_id,t->challenge_token,16));
                e.kind=D2K_EV_EXCHANGE;e.code=D2K_TCP_RX_PROGRESS;e.num=90000;
                d2k_sched_event(s,&e);
                CHECK(!t->rx_client_bytes);
            } else CHECK(t->state==T_FREE && strstr(rows,"outcome=inconclusive"));
            CHECK(!s->confirms && !cat.n_boxes);
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
        return;
    }
    e.kind=D2K_EV_EXCHANGE;
    for(int i=0;i<15;i++) {
        d2k_ev other=e;
        if(i==0)other.code=23;
        if(i==1)other.num=4096;
        if(i==2)other.num=22*1024;
        if(i==3)other.trial_id[0]^=1;
        if(i==4)other.plan_id[0]^=1;
        if(i==5)other.execution_id++;
        if(i==6)other.execution_binding.generation++;
        if(i==7)other.low_port++;
        if(i==8)other.high_ip[3]++;
        if(i==9)other.server_hello=0;
        if(i==10)other.planned=D2K_LINK_PLANNED_NO;
        if(i==11)other.flow_incarnation=0;
        if(i==12)other.seen_types=0;
        if(i==13)s->now_ms=t->blind_until_ms;
        if(i==14)s->dropped_seen++;
        d2k_sched_event(s,&other);
        if(i==14)s->dropped_seen--;
        s->now_ms=902;
        CHECK(t->state==T_CLIENT_WAIT && !t->rx_client_bytes && !cat.n_boxes && !s->confirms);
    }
    d2k_sched_event(s,&e);
    CHECK(t->rx_client_bytes==52000 && !strstr(rows,"outcome=client-progress"));
    CHECK(history && !history->count);
    ack.code=D2K_CMD_KEEP_RX_TRIAL;
    ack.trial_id[0]^=1;
    d2k_sched_event(s,&ack);
    CHECK(t->state==T_CLIENT_WAIT);
    ack.trial_id[0]^=1;
    d2k_sched_event(s,&ack);
    CHECK(strstr(rows,"outcome=client-progress") && !s->confirms && !cat.n_boxes);
    CHECK(strstr(rows,"live=progress") && strstr(rows,"client_ms=") && strstr(rows,"application=unknown"));
    CHECK(history && history->count==(grease?0u:1u));
    if(history && !grease)CHECK(!history->rows[0].direct && !history->rows[0].confirmed &&
        !history->rows[0].rx_pass && t16_fresh(&history->rows[0],wall_s(s,s->now_ms)));
    /* curl HTTP/2 closes with RST after the whole response. A second
       connection under the retained lease should not start a new search. */
    s->measure_start_seen=1;s->last_measure_start_ms=s->now_ms;
    uint64_t reports=s->report_sequence;
    e.kind=D2K_EV_SUSPECT;e.code=D2K_SUSPECT_RST_AFTER_APP;e.num=0;
    d2k_sched_event(s,&e);
    CHECK(s->report_sequence==reports && !task_of(s,e.name,6,4));
    e.low_port++;e.execution_id++;e.flow_incarnation++;
    e.kind=D2K_EV_HELLO;
    remember(s,&e);
    e.kind=D2K_EV_SUSPECT;
    close_counters=(d2k_ct_info){.reply_bytes=561234,.reply_pkts=470,
        .orig_bytes=21587,.orig_pkts=390,.counters_known=1};
    d2k_sched_set_ct_query(s,client_at_close);
    d2k_sched_event(s,&e);
    CHECK(s->report_sequence==reports && !task_of(s,e.name,6,4));
    e.trial_id[0]^=1;
    d2k_sched_event(s,&e);
    CHECK(s->report_sequence>reports);
    d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
}

/* #86. The browser received data. Both independent requests to '/' stalled
   before HEADERS. A later TLS failure cannot make that a test of the file. */
static void missing_https_resource(void) {
    enum { SHORT_RST=7, OTHER_FLOW, PLANNED, LAST };
    for(int i=0;i<LAST;i++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        d2k_sched_set_say(s,collect,NULL);
        t->state=T_VERIFY;t->trial_installed=t->researched=t->res_ready=1;
        t->n_plans=t->next_plan=1;t->started_ms=900;
        strcpy(t->plans[0],"tcp split pos=1");
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;t->flow_cut_kb=i==1?0:22;
        t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
        if(i>=SHORT_RST) {
            /* #566: the first RST followed only 1591 bytes. We have the
               client's TLS shape, but no measured transfer threshold. */
            t->flow_cut_kb=0;
            t->trigger_planned=i==PLANNED?D2K_LINK_PLANNED_YES:D2K_LINK_PLANNED_NO;
            t->trig_own=i!=OTHER_FLOW;t->trig_snapped=1;
            t->trigger_shape=D2K_LINK_SHAPE_ECH_TCP;t->ech_grease=1;
            CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
        }
        if(i==2)strcpy(t->measure_path,"/board.png");
        t->ver.level=D2K_VER_HANDSHAKE;t->ver.local_port=41922;
        t->ver.name_ok=1;t->ver.http_request_sent=i!=3;t->ver.header_eof=i==4;
        t->ver.negotiated_tls=0x0304;t->ver.http_version=2;
        t->ver.rx_tls_wire_bytes=559;t->ver.rx_tls_alert=i==5?10:0;
        t->ver.local_ip4[0]=127;t->ver.local_ip4[3]=2;
        t->trial_ack_id[0]=1;t->ver_plan_id[0]=2;
        d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,.low_port=41922,.high_port=443};
        inet_pton(AF_INET,t->ip,e.high_ip);memcpy(e.low_ip,t->ver.local_ip4,4);
        e.plan_id[0]=2;e.trial_id[0]=1;
        if(i!=6)d2k_sched_event(s,&e);
        (void)d2k_sched_tick(s,1000);
        if(t->state==T_PLANNING) {
            memset(&t->ver,0,sizeof t->ver);t->ver.fd=-1;t->ver.level=D2K_VER_TRANSPORT;
            (void)d2k_sched_tick(s,1100);
        }
        CHECK((strstr(rows,"GET / не проверил передачу")!=NULL)==(i==0 || i==SHORT_RST));
        if(!i || i==SHORT_RST) {
            CHECK(t->state==T_RESTING && !t->trial_installed && !cat.n_boxes);
            CHECK(strstr(rows,"outcome=inconclusive") && !strstr(rows,"outcome=failed"));
            target_cooldown *c=cooldown_find(s,t->name,6,4);
            CHECK(c && c->exhausted && c->late_rst_only);
            d2k_ev late={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,.high_port=443,.low_port=50009,
                .client_side=D2K_CLIENT_SIDE_LOW,.client_shape=D2K_SHAPE_MODERN,
                .planned=D2K_LINK_PLANNED_NO,.code=D2K_SUSPECT_LATE_SILENCE};
            strcpy(late.name,t->name);
            inet_pton(AF_INET,t->ip,late.high_ip);
            inet_pton(AF_INET,"192.0.2.33",late.low_ip);
            uint64_t first=t->report_id;
            s->now_ms+=1000;
            capture_spawn=1;captured_worker=NULL;
            on_suspect_as(s,&late,late.name,0);
            CHECK(t->state==T_RESTING && t->report_id==first && !captured_worker);
            late.num=1;
            s->pending_flow_cut_kb=D2K_VOL_MIN_KB-1;
            on_suspect_as(s,&late,late.name,0);
            CHECK(t->state==T_RESTING && t->report_id==first && !captured_worker);
            s->pending_flow_cut_kb=23;
            on_suspect_as(s,&late,late.name,0);
            task *next=task_of(s,late.name,6,4);
            CHECK(next && next->report_id!=first && next->flow_data_retry &&
                  next->flow_cut_kb==23 && !next->rx_client_wait && !s->confirms);
            if(next && captured_worker)next->th_live=0;
            capture_spawn=0;captured_worker=NULL;
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #86 cold start: empty catalog, no contract, no remembered resource and no
   HTML hint. The instrument cannot read the HTTPS request path and the host
   root may stay silent; it must not invent a path from the SNI or address.
   The independent probe then asks '/', and the journal names the boundary.
   A contract is the minimal external input and is used verbatim. */
static void cold_start_resource_boundary(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    CHECK(s!=NULL);
    if (!s) { d2k_catalog_free(&cat); return; }
    d2k_sched_set_say(s,collect,NULL);
    task *t=fixture(s);
    rows[0]=0;
    strcpy(t->name,"cold.resource.example");
    strcpy(t->ip,"203.0.113.7");
    t->port=443; t->transport=6; t->family=4;
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,
                                 t->trig,sizeof t->trig,&t->trig_len)==0);
    select_resource_path(s,t);
    CHECK(!t->measure_path[0] && !t->measure_alt[0] && !t->measure_contract);
    CHECK(strstr(rows,"публичный ресурс не известен")!=NULL);
    if (strstr(rows,"публичный ресурс не известен")==NULL)
        fprintf(stderr,"путь без источника выбран молча: \"%s\"\n",rows);
    char line[512];
    snprintf(line,sizeof line,"%s 443 %s %lld /cold/only.png\n",
             t->ip,t->name,(long long)2000000000LL);
    CHECK(d2k_sched_contracts_set(s,line,1000)==1);
    rows[0]=0;
    select_resource_path(s,t);
    CHECK(!strcmp(t->measure_path,"/cold/only.png") && t->measure_contract);
    CHECK(strstr(rows,"по контракту прибора")!=NULL);
    d2k_sched_free(s); d2k_catalog_free(&cat);
}

/* #154: repeated authenticated unexpected_message before any HTTP response.
   The same candidate, no APPLIED, or a different exchange cannot corroborate. */
static void repeated_form_alert(void) {
    enum { SAME_ALERT, CLIENT_CUT, SAME_PLAN, OTHER_FORM, OTHER_ENDPOINT,
           UNAPPLIED, OTHER_PROTO, OTHER_ALERT, FOREIGN_NAME, LOST, LOCAL, REUSED_TRIAL,
           WRONG_CLIENT, ALREADY_WORKS, ALERT_CASES };
    for(int i=0;i<ALERT_CASES;i++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->researched=1;t->started_ms=900;t->n_plans=SCHED_MAX_PLANS;
        t->rx_retry_after_ms=2000; /* this fixture injects each completed trial */
        t->trigger_shape=D2K_SHAPE_MODERN;t->trigger_code=D2K_SUSPECT_TCP_STALL;
        t->trigger_planned=D2K_LINK_PLANNED_NO;t->trig_own=t->trig_snapped=1;
        t->trigger_flow=(d2k_flowkey){.family=4,.transport=6,.a_port=51771,.b_port=443};
        inet_pton(AF_INET,"100.64.0.2",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        if(i==CLIENT_CUT || i==WRONG_CLIENT || i==ALREADY_WORKS) {
            t->vol.rx_from_client=t->vol.rx_cut=t->flow_data_retry=1;
            t->flow_cut_kb=t->vol.rx_at_kb=22;
            if(i==WRONG_CLIENT)t->trigger_flow.b_ip[3]^=1;
            if(i==ALREADY_WORKS)t->vol.rx_direct_complete=1;
        }
        for(int attempt=0;attempt<2;attempt++) {
            t->state=T_VERIFY;t->trial_installed=t->verify_ack_seen=t->res_ready=1;
            t->trial_shape=D2K_SHAPE_MODERN;
            t->next_plan=1+attempt;t->ver_seen=t->ver_ok=0;
            snprintf(t->plans[attempt],sizeof t->plans[0],
                "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\n"
                "wire detect-tcp-v1\nsplit payload_start +%d\norder forward\n",1+(i!=SAME_PLAN?attempt:0));
            t->ver=(d2k_ver_result){.fd=-1,.level=D2K_VER_HANDSHAKE,.name_ok=1,
                .local_port=41922+attempt,.negotiated_tls=0x0304,.http_version=2,
                .http_request_sent=1,.rx_tls_alert=10,.local_ip4={127,0,0,2}};
            if(attempt) {
                if(i==OTHER_FORM)t->trig[14]^=1;
                if(i==OTHER_ENDPOINT)strcpy(t->ip,"127.0.0.3");
                if(i==OTHER_PROTO)t->ver.http_version=1;
                if(i==OTHER_ALERT)t->ver.rx_tls_alert=40;
                if(i==FOREIGN_NAME)t->ver.name_ok=0;
                if(i==LOST)s->dropped_seen++;
                if(i==LOCAL)t->ver.local_limit=1;
            }
            memset(t->trial_ack_id,0,sizeof t->trial_ack_id);
            memset(t->ver_plan_id,0,sizeof t->ver_plan_id);
            t->trial_ack_id[0]=i==REUSED_TRIAL?1:attempt+1;t->ver_plan_id[0]=attempt+5;
            d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,
                .low_port=t->ver.local_port,.high_port=443};
            inet_pton(AF_INET,t->ip,e.high_ip);memcpy(e.low_ip,t->ver.local_ip4,4);
            e.plan_id[0]=t->ver_plan_id[0];e.trial_id[0]=t->trial_ack_id[0];
            if(!attempt || i!=UNAPPLIED)d2k_sched_event(s,&e);
            (void)d2k_sched_tick(s,1000+attempt*100);
            CHECK(!cat.n_boxes && !s->confirms);
            if(!attempt)CHECK(!strstr(rows,"outcome=") && t->state!=T_CLIENT_WAIT);
        }
        if(i==CLIENT_CUT) {
            CHECK(t->state==T_CLIENT_WAIT && t->rx_client_wait && t->rx_client_goal==45056);
            CHECK(!t->trial_installed && !strstr(rows,"outcome="));
        } else if(i==SAME_ALERT || i==WRONG_CLIENT || i==ALREADY_WORKS) {
            CHECK(t->state==T_RESTING && !t->trial_installed && strstr(rows,"outcome=inconclusive"));
        } else CHECK(!strstr(rows,"повтор TLS alert 10") && !t->rx_client_wait);
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
    puts("TLS alert 10: independent HTTP/2 trials, scoped client cut or inconclusive, no plan promotion");
}

static void alert_ladder_cases(void) {
    for(int i=0;i<6;i++){
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        d2k_sched_set_say(s,collect,NULL);
        t->state=T_VERIFY;t->trial_installed=1;t->next_plan=1;t->n_plans=8;
        t->net_probing=1;strcpy(t->net_probe_name[0],"example.org");
        t->vol.rx_cut=1;t->vol.rx_at_kb=27;t->flow_cut_kb=27;
        t->vol.rx_alert=i==1?0:10;t->vol.rx_alert_tls=0x0304;
        t->ver.level=D2K_VER_HANDSHAKE;t->ver.local_port=41922;
        t->ver.name_ok=1;t->ver.http_request_sent=1;
        t->ver.negotiated_tls=i==2?0x0303:0x0304;t->ver.rx_tls_alert=i==3?40:10;
        t->ver.local_ip4[0]=127;t->ver.local_ip4[3]=2;
        t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;t->ver_plan_id[0]=2;
        d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,.low_port=41922,.high_port=443};
        inet_pton(AF_INET,t->ip,e.high_ip);memcpy(e.low_ip,t->ver.local_ip4,4);
        e.plan_id[0]=2;e.trial_id[0]=1;
        if(i!=4)d2k_sched_event(s,&e);
        if(i==5)t->ver.http_request_sent=0;
        (void)d2k_sched_tick(s,1000);
        CHECK((strstr(rows,"outcome=inconclusive")!=NULL)==(i==0));
        if (i==3) {
            char key[96];
            snprintf(key,sizeof key,"search=%llu family=4 trial=01000000000000000000000000000000",
                     (unsigned long long)t->report_id);
            CHECK(strstr(rows,key)!=NULL);
        }
        if(!i)CHECK(t->state==T_RESTING && !t->trial_installed && !cat.n_boxes);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A replay can cover its own endpoint, not all names sharing a suffix. */
static void quic_family_evidence(void) {
    for (int mode=0; mode<3; mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        strcpy(t->name,"video.media.example.com");
        t->transport=17; t->state=T_VERIFY; t->group_block_proven=1;
        t->ver_ok=1; t->next_plan=t->n_plans=1;
        strcpy(t->plans[0],"quic-proof");
        t->ver.level=mode==0 ? D2K_VER_APPLICATION : D2K_VER_HANDSHAKE;
        t->ver.replay_proof=mode==1;
        t->quic_ech=mode==1;
        t->ver.handshake_proof=mode==2;
        t->ver.body_complete=mode==0;
        t->ver.status=mode==0 ? 200 : 0;
        t->trial_installed=t->verify_ack_seen=1;
        t->trial_ack_id[0]=1;t->trial_shape=probe_shape(t);
        verify_confirm(s,t,1000);
        CHECK(s->history_count==(size_t)(mode==0));
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==1);
        CHECK((cat.groups && cat.groups->n_observations) == (mode==0));
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }
}

/* A second address can still be using an older plan after a catalog update. */
static int stall_h3_complete, stall_h3_error;
static d2k_ver_result stall_h3_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)generic_worker_probe(fd,ip,port,transport,name,deadline,wire,shape);
    CHECK(transport==17 && wire>2000 && port==443);
    return (d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,
        .status=stall_h3_error==generic_worker_calls ? 403 : 200,
        .body_complete=stall_h3_complete,.budget=D2K_BUDGET_PASSED};
}

/* A cold browser flight was accepted after ServerHello alone. The client
   finished stream 0 but stream 4 never got headers on the same connection. */
static void cold_h3_reuse(void) {
    enum { SECOND_STALL, COMPLETE, CHALLENGE, NO_RECEIPT, OTHER_ALPN, OUTER_ECH, EARLY, LAST };
    for(int mode=0;mode<LAST;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        d2k_sched_set_say(s,collect,NULL);
        uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
        CHECK(!d2k_test_pq_alpn(t->name,mode==OTHER_ALPN?"custom-h3":"h3",mode==EARLY,a,n,b,n+1));
        t->trig_len=d2k_qsnap_pack(d,n,2,t->trig,sizeof t->trig);
        CHECK(quic_snap_is_multi(t->trig,t->trig_len));
        t->transport=17;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_code=D2K_SUSPECT_SILENT;t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trig_snapped=1;t->quic_ech=mode==OUTER_ECH;
        t->state=T_VERIFY;t->own_first=2;
        t->trial_installed=t->ver_ok=t->next_plan=t->n_plans=1;
        strcpy(t->plans[0],"probe-at-start");
        t->ver.replay_proof=1;t->ver.level=D2K_VER_HANDSHAKE;
        verify_confirm(s,t,1000);
        if(mode==OTHER_ALPN || mode==OUTER_ECH) {
            CHECK(!t->quic_data_slot && cat.n_boxes);
        } else {
            CHECK(!cat.n_boxes && !t->report_closed && t->state==T_PLANNING);
            CHECK(t->quic_data_slot==1 && !t->trial_installed && !t->next_plan);
            if(t->quic_data_slot) {
                t->next_plan=1;quic_data_begin(t,t->plans[0]);
                CHECK(t->quic_data_active);
                t->state=T_VERIFY;t->trial_installed=1;t->ver_ok=mode!=NO_RECEIPT;
                t->ver=(d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,.status=200,
                    .body_complete=1,.cloudflare_challenge=mode==CHALLENGE,.budget_requests=2,
                    .budget=mode==SECOND_STALL?D2K_BUDGET_CUT:D2K_BUDGET_PASSED};
                verify_confirm(s,t,2000);
                CHECK((cat.n_boxes>0)==(mode==COMPLETE || mode==EARLY));
                if ((mode==COMPLETE || mode==EARLY) && cat.n_boxes) {
                    uint8_t shape=mode==EARLY ? D2K_LINK_SHAPE_QUIC_EARLY : D2K_LINK_SHAPE_QUIC;
                    CHECK(cat.boxes[0].n_binds==1 && cat.boxes[0].binds[0].shape==shape);
                    CHECK(probe_shape(t)==D2K_LINK_SHAPE_QUIC);
                }
            }
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* Both variants of one origin survive a save, reload and independent
   CLEAR decision, regardless of which client connected last. */
static void h3_name_roundtrip(void) {
    const char *host="summary.example";
    const uint8_t shape[]={D2K_LINK_SHAPE_QUIC,D2K_LINK_SHAPE_QUIC_EARLY};
    const char *plans[]={"d2k-plan 1 1\nproto udp quic\ndelay 10000\n",
                         "d2k-plan 1 1\nproto udp quic\ndelay 15000\n"};
    for(int reverse=0;reverse<2;reverse++) {
        d2k_catalog cat={0};
        for(int i=0;i<2;i++) {
            int early=i^reverse;
            char id[40];uint8_t wire[D2K_PLAN_ID_LEN];
            plan_ident(plans[early],id,sizeof id,wire);
            CHECK(!bind_confirmed(&cat,"box-quic",id,plans[early],"quic",host,"name",17,4,
                shape[early],0,D2K_VERBY_PROBE,D2K_INPUT_CLIENT,1000+i,NULL,NULL,NULL));
        }
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==2);
        char file[]="/tmp/d2k-quic-slots-XXXXXX",err[192]={0};
        int fd=mkstemp(file);
        CHECK(fd>=0);
        if(fd<0){d2k_catalog_free(&cat);return;}
        close(fd);
        CHECK(!d2k_catalog_save(&cat,file,err,sizeof err));
        d2k_catalog_free(&cat);
        memset(&cat,0,sizeof cat);
        CHECK(!d2k_catalog_load(file,&cat,err,sizeof err));
        CHECK(!unlink(file));
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==2);
        if(cat.n_boxes==1 && cat.boxes[0].n_binds==2)for (int early=0;early<2;early++) {
            d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
            task *t=fixture(s);
            uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *parts[]={a,b};
            CHECK(!d2k_test_pq_alpn(host,"h3",early,a,n,b,n+1));
            t->transport=17;t->trig_snapped=1;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
            t->trig_len=d2k_qsnap_pack(parts,n,2,t->trig,sizeof t->trig);
            CHECK(own_first_plans(s,t,1)==(size_t)(1+early));
            CHECK(!strcmp(t->plans[0],plans[early]));
            uint8_t measured=clear_measured_shape(t);
            CHECK(measured==shape[early]);
            for(int i=0;i<2;i++) {
                const d2k_cat_binding *bd=&cat.boxes[0].binds[i];
                CHECK(clear_binding_matches(bd,t,measured)==(bd->shape==shape[early]));
            }
            d2k_sched_free(s);
        }
        d2k_catalog_free(&cat);
    }
}

static void stalled_multi_case(int mode) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
    CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
    t->trig_len=d2k_qsnap_pack(d,n,2,t->trig,sizeof t->trig);
    CHECK(quic_snap_is_multi(t->trig,t->trig_len));
    t->transport=17;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
    t->trigger_code=D2K_SUSPECT_QUIC_STALL;t->trigger_planned=D2K_LINK_PLANNED_YES;
    t->trig_snapped=1;t->state=T_VERIFY;t->own_first=2;
    t->trial_installed=t->ver_ok=t->next_plan=t->n_plans=1;
    if(mode==8 || mode==9 || mode>=12) t->trigger_code=D2K_SUSPECT_SILENT;
    if(mode==9) t->trigger_planned=D2K_LINK_PLANNED_NO;
    strcpy(t->plans[0],"probe-after-stall");
    strcpy(t->bound_plan_id,"plan-01234567");
    char id[40];plan_ident(t->plans[0],id,sizeof id,t->ver_plan_id);
    strcpy(t->trigger_executed_plan,mode ? "plan-76543210" : id);
    /* A single response to a flight of Initials followed by silence is
       SILENT. It can still be the installed plan. A missing execution
       receipt or a replaced binding must not get the same privilege. */
    if(mode==10 || mode==12 || mode==13) {
        strcpy(t->trigger_executed_plan,id);
        strcpy(t->bound_plan_id,id);
    }
    if(mode==13)t->trigger_executed_plan[0]=0;
    if(mode==14)strcpy(t->trigger_executed_plan,id);
    if(mode==11) {
        /* An unplanned client stalled. Both direct H3 checks reproduced
           the cut before we selected a known plan for the first time. */
        t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->arm.data_cut_seen=1;t->res.verdict=D2K_V_OPAQUE;
        t->cached_measure_valid=1;t->own_first=0;
        t->bound_plan_id[0]=t->trigger_executed_plan[0]=0;
    }
    t->ver.replay_proof=1;t->ver.level=D2K_VER_HANDSHAKE;
    verify_confirm(s,t,1000);
    if(mode==9) {
        CHECK(cat.n_boxes && !t->quic_data_slot && strstr(rows,"outcome=probe-confirmed"));
        CHECK(strstr(rows,"quic_proof=handshake-only"));
        d2k_sched_free(s);d2k_catalog_free(&cat);return;
    }
    CHECK(!cat.n_boxes && !t->report_closed && t->state==T_PLANNING);
    int recheck=mode!=0 && mode!=13 && mode!=14;
    CHECK(!t->trial_installed && t->next_plan==(recheck ? 0u : 1u));
    if(!recheck)CHECK(!t->quic_data_slot);
    if(recheck && t->next_plan==0) {
        CHECK(!t->ver_ok && !t->ver_seen && t->quic_data_slot==1);
        t->next_plan=1;
        quic_data_begin(t,mode==2 ? "other-plan" : t->plans[0]);
        CHECK(t->quic_data_active==(mode!=2) && !t->quic_data_slot);
        if(mode!=2 && t->quic_data_active) {
            d2k_sched_ver_fn saved=d2k_sched_ver_hook;
            d2k_sched_ver_hook=stall_h3_probe;
            stall_h3_complete=mode!=3;
            stall_h3_error=mode==6 ? 1 : mode==7 ? 2 : 0;
            generic_worker_calls=0;
            worker_arg *arg=calloc(1,sizeof *arg);
            arg->s=s;arg->t=t;arg->use_fd=-1;arg->budget=25;
            arg->trig_len=t->trig_len;memcpy(arg->trig,t->trig,t->trig_len);
            t->state=T_VERIFY;t->job=JOB_VERIFY;t->trial_installed=1;
            worker_run(arg);free(arg);
            d2k_sched_ver_hook=saved;
            CHECK(generic_worker_calls==(mode==3 ? 1 : stall_h3_error ? stall_h3_error : D2K_QUIC_REPEATS));
            CHECK((t->ver.level==D2K_VER_APPLICATION)==(mode!=3 && !stall_h3_error));
            t->ver_ok=mode!=4;
            if(mode==5)t->ver.budget=D2K_BUDGET_NOT_CHECKED;
            verify_confirm(s,t,2000);
            if(mode==1 || mode==8 || mode==10 || mode==11 || mode==12) {
                CHECK(cat.n_boxes && strstr(rows,"outcome=probe-confirmed"));
            } else {
                CHECK(!cat.n_boxes && !t->report_closed && t->state==T_PLANNING);
            }
        }
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* No multi-datagram snapshot may be available immediately after startup.
   A profile must still check the application after a planned-flow stall. */
static int profile_mode;
static d2k_ver_result profile_h3_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)generic_worker_probe(fd,ip,port,transport,name,deadline,wire,shape);
    CHECK(transport==17 && wire==1200 && port==443);
    return (d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,
        .status=profile_mode==2 && generic_worker_calls==2 ? 403 : 200,
        .body_complete=profile_mode!=0 && profile_mode!=1,
        .budget=profile_mode==3 ? D2K_BUDGET_NOT_APPLICABLE : D2K_BUDGET_PASSED};
}
enum h3_start { H3_INSTALLED, H3_COLD_CUT, H3_HANDSHAKE_ONLY };
static void stalled_profile(enum h3_start start) {
    d2k_sched_ver_fn saved=d2k_sched_ver_hook;
    d2k_sched_ver_hook=profile_h3_probe;
    for(profile_mode=0;profile_mode<(start==H3_HANDSHAKE_ONLY?1:5);profile_mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->transport=17;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_code=profile_mode==1 ? D2K_SUSPECT_SILENT : D2K_SUSPECT_QUIC_STALL;
        t->trigger_planned=start==H3_INSTALLED ? D2K_LINK_PLANNED_YES : D2K_LINK_PLANNED_NO;
        /* OPAQUE alone does not prove a data cut. A catalog candidate may
           be tried before verdict_to_plans sets the separate stall_cut flag. */
        t->res.verdict=D2K_V_OPAQUE;
        t->arm.data_cut=1;
        t->arm.data_cut_seen=start==H3_COLD_CUT;
        t->cached_measure_valid=start!=H3_INSTALLED;
        t->state=T_VERIFY;t->job=JOB_VERIFY;t->trial_installed=1;
        worker_arg *arg=calloc(1,sizeof *arg);
        arg->s=s;arg->t=t;arg->use_fd=-1;arg->budget=25;
        CHECK(!d2k_quic_probe_initial(t->name,arg->trig,sizeof arg->trig,&arg->trig_len));
        generic_worker_calls=0;
        worker_run(arg);free(arg);
        int accepted=profile_mode==4 || start==H3_HANDSHAKE_ONLY;
        CHECK((t->ver.level==D2K_VER_APPLICATION)==accepted);
        CHECK(generic_worker_calls==(accepted ? D2K_QUIC_REPEATS : profile_mode==2 ? 2 : 1));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_ver_hook=saved;
}

static int reuse_probe_budget;
static d2k_ver_result reuse_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)generic_worker_probe(fd,ip,port,transport,name,deadline,wire,shape);
    d2k_ver_result r={.fd=-1,.level=D2K_VER_APPLICATION,.body_complete=1,
                      .status=200,.budget=reuse_probe_budget};
    if(reuse_probe_budget==D2K_BUDGET_NOT_APPLICABLE) {
        /* A byte cut at 120 or 140 would retain half a Cyrillic letter. */
        r.budget_note[0]='1';
        for(size_t i=1;i<151;i+=2) memcpy(r.budget_note+i,"я",2);
    }
    return r;
}

/* A new HTTPS connection is only asked for the extra response on a
   previously planned flow that failed late. DNS has its own contract. */
static void late_https_reuse_scope(void) {
    task *t=calloc(1,sizeof *t);
    CHECK(t!=NULL);
    if(!t)return;
    t->transport=6;t->port=443;
    t->trigger_code=D2K_SUSPECT_FIN_RETRY;
    t->trigger_planned=D2K_LINK_PLANNED_NO;
    CHECK(!recheck_https_reuse(t));
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    CHECK(recheck_https_reuse(t));
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    CHECK(recheck_https_reuse(t));
    t->trigger_code=D2K_SUSPECT_RST;
    CHECK(!recheck_https_reuse(t));
    t->trigger_code=D2K_SUSPECT_TCP_STALL;
    t->ech_offer=1;t->ech_replay=1;
    CHECK(!recheck_https_reuse(t));
    t->ech_replay=0;strcpy(t->ech_origin,"witness.example");
    CHECK(recheck_https_reuse(t));
    t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
    CHECK(recheck_https_reuse(t)==D2K_REUSE_NEXT);
    t->flow_data_retry=1;
    CHECK(recheck_https_reuse(t)==D2K_REUSE_TX);
    t->trigger_planned=D2K_LINK_PLANNED_NO;
    CHECK(!recheck_https_reuse(t));
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    CHECK(recheck_https_reuse(t)==D2K_REUSE_NEXT);
    t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
    t->ech_offer=0;t->ech_origin[0]=0;
    t->dns_dot=1;
    CHECK(!recheck_https_reuse(t));
    t->dns_dot=0;t->by_addr=1;
    CHECK(!recheck_https_reuse(t));
    t->by_addr=0;t->transport=17;
    CHECK(!recheck_https_reuse(t));
    free(t);
    d2k_sched_ver_fn saved=d2k_sched_ver_hook;
    d2k_sched_ver_hook=reuse_probe;
    for(int mode=0;mode<5;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *q=fixture(s);
        q->transport=6;q->state=T_VERIFY;q->job=JOB_VERIFY;q->trial_installed=1;
        worker_arg *arg=calloc(1,sizeof *arg);
        arg->s=s;arg->t=q;arg->use_fd=-1;arg->budget=25;
        arg->tcp_reuse=mode==4 ? D2K_REUSE_NEXT : D2K_REUSE_TX;
        reuse_probe_budget=mode==4 ? D2K_BUDGET_NOT_APPLICABLE : mode;
        generic_worker_calls=0;
        worker_run(arg);free(arg);
        CHECK(generic_worker_calls==1);
        CHECK(!!q->ver.unsupported==(mode==D2K_BUDGET_NOT_APPLICABLE || mode==D2K_BUDGET_NOT_CHECKED));
        CHECK(q->ver.budget==reuse_probe_budget);
        if(mode==D2K_BUDGET_NOT_APPLICABLE) {
            const char *note=strstr(q->ver.reason,"1я");
            CHECK(note && strlen(note)%2==1 && strlen(note)<strlen(q->ver.budget_note));
        }
        if(mode==D2K_BUDGET_NOT_CHECKED) CHECK(strstr(q->ver.reason,"нет результата")!=NULL);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_ver_hook=saved;
}

static void repeated_quic_case(int mode) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    t->transport=17;t->state=T_VERIFY;t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    t->next_plan=t->n_plans=1;t->ver_ok=1;
    strcpy(t->plans[0],"repeat-probe");
    plan_ident(t->plans[0],t->bound_plan_id,sizeof t->bound_plan_id,t->ver_plan_id);
    t->ver.replay_proof=1;t->ver.level=D2K_VER_HANDSHAKE;
    t->trial_installed=1;t->trig_snapped=1;t->own_first=2;t->quic_ech=1;
    verify_confirm(s,t,1000);
    CHECK(t->state==T_PLANNING && !t->report_closed);
    if(mode>=2){
        t->n_plans=2;
        strcpy(t->plans[1],"alternative");
    }
    if(mode&1){
        t->own_first=3;t->next_plan=0;t->researched=1;
        (void)d2k_sched_tick(s,1001);
        CHECK(!t->probes && !t->trial_installed);
    }else{
        t->state=T_VERIFY;t->own_first=0;t->trial_installed=1;
        verify_confirm(s,t,1001);
    }
    if(mode<2){
        CHECK(t->state==T_RESTING && t->report_closed && !cat.n_boxes);
        CHECK(strstr(rows,"outcome=inconclusive")!=NULL);
    }else{
        CHECK(!t->report_closed && !cat.n_boxes);
        CHECK(t->state==T_PLANNING && t->next_plan==1);
        CHECK(!strcmp(t->plans[t->next_plan],"alternative"));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void raw_snapshot_origin(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->family=6;
    t->trigger_shape=D2K_LINK_SHAPE_RAW;
    t->trigger_flow=(d2k_flowkey){.family=6,.transport=6,.a_port=58008,.b_port=443};
    inet_pton(AF_INET6,"2001:db8::1",t->trigger_flow.a_ip);
    inet_pton(AF_INET6,"2001:db8::2",t->trigger_flow.b_ip);
    t->state=T_ASKING;
    t->job=JOB_CLASSIFY;
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=6,.family=6,.low_port=58018,.high_port=443};
    memcpy(e.low_ip,t->trigger_flow.a_ip,16);
    memcpy(e.high_ip,t->trigger_flow.b_ip,16);
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(!t->stop && !t->snap_stop && !t->snap_len);
    CHECK(s->tcp_shape_len[1]==e.shape_len);
    CHECK(!fill_hellos(s,t) && !t->trig_snapped);
    t->stop=t->snap_stop=0;t->snap_len=t->trig_snapped=0;
    e.low_port=58008;
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(t->snap_stop && t->stop && t->snap_len==e.shape_len);
    CHECK(!memcmp(t->snap,e.shape,e.shape_len));
    /* A different client cannot overwrite the pending restart. */
    e.low_port=58018;
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(d2k_hello_shape(t->snap,t->snap_len)==D2K_SHAPE_MODERN);
    d2k_sched_free(s);
}

static void client_snapshot_cases(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->transport=17;
    uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
    CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
    e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
    CHECK(e.shape_len>0);
    inet_pton(AF_INET,t->ip,e.low_ip);
    on_shape(s,&e);
    CHECK(t->snap_len==e.shape_len && !t->stop);
    t->state=T_ASKING;t->job=JOB_CLASSIFY;t->snap_len=0;
    e.low_ip[3]=2;
    on_shape(s,&e);
    CHECK(!t->stop && !t->snap_len);
    e.low_ip[3]=1;
    on_shape(s,&e);
    CHECK(t->stop && t->snap_stop && t->snap_len==e.shape_len);
    t->stop=t->snap_stop=0;t->trig_snapped=1;
    on_shape(s,&e);
    CHECK(!t->stop);
    t->trig_snapped=0;t->state=T_QUEUED;
    e.low_ip[3]=2;
    on_shape(s,&e);
    CHECK(quic_named_find(s,t->name,4,t->ip,443)>=0);
    CHECK(quic_named_find(s,t->name,4,"127.0.0.2",443)>=0);
    CHECK(quic_named_find(s,t->name,4,t->ip,8443)<0);
    int slot=quic_named_find(s,t->name,4,t->ip,443);
    if(slot>=0){
        s->quic_named[3]=s->quic_named[slot];
        s->quic_named[slot].endpoint.port=0;
        CHECK(quic_named_find(s,t->name,4,t->ip,443)==3);
    }
    /* The per-task snapshot survives eviction while the task waits. */
    memset(s->quic_named,0,sizeof s->quic_named);
    CHECK(!fill_hellos(s,t));
    CHECK(t->trig_snapped && t->trig_len==e.shape_len && !memcmp(t->trig,e.shape,e.shape_len));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* The planned connection predates the task. A different name replaces
   the last flight before the first connection reports a stall. */
static void quic_delayed_stall(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
    inet_pton(AF_INET,"127.0.0.1",e.low_ip);
    uint8_t a[1500],b[1500],saved[sizeof e.shape];
    size_t n[2]={0},len=0;
    const uint8_t *d[2]={a,b};
    for(int i=0;i<2;i++){
        CHECK(!d2k_test_pq_initials(i?"other.example":"summary.example",a,n,b,n+1));
        e.high_port=(uint16_t)(50125+i);
        e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
        CHECK(e.shape_len>0);
        if(!i){len=e.shape_len;memcpy(saved,e.shape,len);}
        s->now_ms=900+i;
        on_shape(s,&e);
    }
    CHECK(!s->measure_start_seen && !strcmp(s->quic_shape_name[0],"other.example"));
    task *t=fixture(s);
    s->now_ms=50900;
    t->transport=17;
    t->trigger_shape=D2K_LINK_SHAPE_QUIC;
    t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    CHECK(!fill_hellos(s,t));
    CHECK(t->trig_snapped && t->trig_len==len && !memcmp(t->trig,saved,len));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

/* Catalog order must not change which plan reaches a QUIC address. */
static void quic_address_history(void) {
    for (int reverse=0;reverse<2;reverse++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        task *t=fixture(s);
        t->transport=17;t->family=6;t->quic_ech=1;t->trig_snapped=1;
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_planned=D2K_LINK_PLANNED_YES;
        strcpy(t->ip,"2001:db8::1");
        uint8_t first[1500],second[1500];size_t sizes[2]={0};
        const uint8_t *parts[]={first,second};
        CHECK(!d2k_test_pq_initials(t->name,first,sizes,second,sizes+1));
        t->trig_len=d2k_qsnap_pack(parts,sizes,2,t->trig,sizeof t->trig);
        for(int i=0;i<2;i++) {
            int recent=i^reverse;
            const char *id=recent?"newer":"older";
            char plan[160];
            snprintf(plan,sizeof plan,"d2k-plan 1 6\nid 00000000000000000000000000000000\n"
                     "proto udp quic\ndelay %d\n",recent?15000:10000);
            CHECK(!bind_confirmed(&cat,id,id,plan,"quic",t->ip,"addr",17,6,
                D2K_LINK_SHAPE_QUIC,0,D2K_VERBY_REPLAY_HANDSHAKE,D2K_INPUT_CLIENT,
                recent?42:1,NULL,NULL,NULL));
        }
        CHECK(cat.n_boxes==2);
        for(int mode=0;mode<4;mode++) {
            d2k_cat_binding *newer=cat.boxes[1-reverse].binds;
            newer->recheck_since=mode==1;
            newer->budget=mode==2?D2K_CAT_BUDGET_CUT:D2K_CAT_BUDGET_UNCHECKED;
            if(mode==3) {
                /* The persisted wall clock has only second precision. */
                newer->confirmed=1;
                cat.boxes[reverse].binds[0].successes=2;
            }
            const char *id=mode?"older":"newer";
            const d2k_cat_binding *bd=bound_binding_key(s,"addr",t->ip,17,6,D2K_LINK_SHAPE_QUIC);
            CHECK(bd && !strcmp(bd->plan_id,id));
            CHECK(!d2k_sched_sync(s));
            (void)d2k_sched_sync_step(s);
            CHECK(s->sync_sent==1 && !s->sync_skipped);
            CHECK(own_first_plans(s,t,0)==1);
            CHECK(!strcmp(t->bound_plan_id,id));
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* A two-datagram test greeting with an opaque ECH extension. */
static size_t summary_ech_flight(const char *name, uint8_t *out, size_t cap, size_t total) {
    uint8_t ch[2150],a[1500],b[1500],dcid[8]={1,2,3,4,5,6,7,8};
    size_t n=d2k_test_pq_ech_hello(ch,sizeof ch,name,total,0);
    if(n<=D2K_TEST_PQ_CUT)return 0;
    const uint8_t *dg[]={a,b};
    size_t sizes[]={d2k_test_pq_dgram(dcid,0,0,ch,D2K_TEST_PQ_CUT,a,sizeof a),
        d2k_test_pq_dgram(dcid,1,D2K_TEST_PQ_CUT,ch+D2K_TEST_PQ_CUT,n-D2K_TEST_PQ_CUT,b,sizeof b)};
    return d2k_qsnap_pack(dg,sizes,2,out,cap);
}

/* Exercise the real queue and worker without making a network request.
   Keep the result inconclusive. Only the measured input is under test. */
static d2k_vres summary_quic_input(const char *ip, uint16_t port, const char *name,
        d2k_hello trigger, d2k_hello control, uint32_t mark, d2k_quic_arm *arm) {
    (void)control;(void)mark;
    int matched=(!strcmp(ip,"2001:db8::2") || !strcmp(ip,"192.0.2.2")) &&
        (port==443 || port==8443) && !strcmp(name,"summary.example") &&
        arm && arm->handshake_replay_only && quic_pack_ech(trigger.bytes,trigger.len);
    return (d2k_vres){.verdict=D2K_V_OPAQUE,.probes=matched};
}

/* A confirmed ECH address and a different, uncovered address can have
   the same public name. Reproduce the phone's second connection. */
/* A public h3 client failed on the same service shortly after another
   client's outer ECH snapshot gave no data verdict. */
static void quic_public_after_replay(void) {
    enum { FRESH, OLD_FLOW, WRONG_FLOW, WRONG_HOST, SAME_ECH, NOT_H3,
           NO_EVIDENCE, CLEAR, NO_PORT, STALE, PLANNED, ALREADY_TRIED };
    for(int mode=FRESH;mode<=ALREADY_TRIED;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        const char *name="summary.example";
        t->family=6;t->transport=17;t->port=443;t->state=T_RESTING;
        strcpy(t->ip,"2001:db8::1");t->quic_ech=t->trig_snapped=1;
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;t->trigger_code=D2K_SUSPECT_QUIC_STALL;
        t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trig_len=summary_ech_flight(name,t->trig,sizeof t->trig,0);
        t->res.verdict=mode==CLEAR?D2K_V_CLEAR:D2K_V_INCONCLUSIVE;
        t->arm.data_cut=mode==NO_EVIDENCE?0:1;
        t->trigger_flow=(d2k_flowkey){.transport=17,.family=6,.a_port=443,.b_port=46001};
        inet_pton(AF_INET6,t->ip,t->trigger_flow.a_ip);
        inet_pton(AF_INET6,"2001:db8::5",t->trigger_flow.b_ip);
        s->meas_limit=0;
        cooldown_record(s,t,mode==CLEAR?1:2);
        target_cooldown *cool=cooldown_find(s,name,17,6);
        CHECK(cool && cool->until_ms>s->now_ms);
        if(mode==ALREADY_TRIED && cool)cool->quic_retried=1;
        s->now_ms+=32000;
        d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=17,.family=6,.low_port=443,
            .high_port=mode==OLD_FLOW?46001:46002,.client_side=D2K_CLIENT_SIDE_HIGH,
            .client_shape=D2K_LINK_SHAPE_QUIC,.code=D2K_SUSPECT_QUIC_STALL,
            .planned=mode==PLANNED?D2K_LINK_PLANNED_YES:D2K_LINK_PLANNED_NO};
        memcpy(e.low_ip,t->trigger_flow.a_ip,16);memcpy(e.high_ip,t->trigger_flow.b_ip,16);
        d2k_ev f=e;f.kind=D2K_EV_SHAPE;
        if(mode==WRONG_FLOW)f.high_port++;
        if(mode==NO_PORT)f.low_port=0;
        uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *parts[]={a,b};
        CHECK(!d2k_test_pq_alpn(mode==WRONG_HOST?"another.example":name,
              mode==NOT_H3?"not-h3":"h3",0,a,n,b,n+1));
        f.shape_len=mode==SAME_ECH?summary_ech_flight(name,f.shape,sizeof f.shape,0):
            d2k_qsnap_pack(parts,n,2,f.shape,sizeof f.shape);
        on_shape(s,&f);
        if(mode==STALE)s->quic_named[0].observed_ms=1;
        CHECK(!queued_measurements(s));
        on_suspect_as(s,&e,name,0);
        task *next=task_of(s,name,17,6);
        CHECK(queued_measurements(s)==(mode==FRESH));
        if(mode==FRESH) {
            CHECK(next && next->state==T_QUEUED && next->trig_snapped &&
                  next->trig_len==f.shape_len && !memcmp(next->trig,f.shape,f.shape_len));
            CHECK(cool && cool->quic_retried);
            on_suspect_as(s,&e,name,0);
            CHECK(queued_measurements(s)==1);
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void quic_ech_watched_endpoint(void) {
    enum { V6, V4, STALL, OTHER_PORT, AT_PREFIX, OVER_PREFIX, LATER_CLIENT, SAME, COVERED, NO_ECH, NO_SNAPSHOT, STALE, LEGACY,
           WRONG_PORT, OTHER_SHAPE, PLAIN_WATCH, BUSY };
    for (int mode=V6; mode<=BUSY; mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        const char *name="summary.example";
        const char *a=mode==V4?"192.0.2.1":"2001:db8::1";
        const char *b=mode==SAME?a:mode==V4?"192.0.2.2":"2001:db8::2";
        uint8_t family=mode==V4?4:6;
        const char *plan="d2k-plan 1 1\nproto udp quic\n";
        strcpy(t->ip,a);t->family=family;t->transport=17;
        t->port=mode==OTHER_PORT?8443:443;
        t->state=mode==BUSY?T_QUEUED:T_WATCHING;
        t->quic_ech=mode!=PLAIN_WATCH;t->trig_snapped=1;
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        s->meas_limit=0;
        CHECK(!bind_confirmed(&cat,"ech","endpoint",plan,"quic",a,"addr",17,family,
            D2K_LINK_SHAPE_QUIC,0,D2K_VERBY_REPLAY_HANDSHAKE,D2K_INPUT_CLIENT,1,NULL,NULL,NULL));
        if(mode==COVERED)
            CHECK(!bind_confirmed(&cat,"ech","endpoint",plan,"quic",b,"addr",17,family,
                D2K_LINK_SHAPE_QUIC,0,D2K_VERBY_REPLAY_HANDSHAKE,D2K_INPUT_CLIENT,2,NULL,NULL,NULL));
        d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=17,.family=family,
            .low_port=t->port,.high_port=51112,.client_side=D2K_CLIENT_SIDE_HIGH,
            .client_shape=mode==OTHER_SHAPE?D2K_LINK_SHAPE_RAW:D2K_LINK_SHAPE_QUIC,
            .planned=D2K_LINK_PLANNED_NO,
            .code=mode==STALL?D2K_SUSPECT_QUIC_STALL:D2K_SUSPECT_SILENT};
        inet_pton(family==4?AF_INET:AF_INET6,b,e.low_ip);
        inet_pton(family==4?AF_INET:AF_INET6,family==4?"192.0.2.10":"2001:db8::10",e.high_ip);
        d2k_ev flight=e;
        flight.kind=D2K_EV_SHAPE;
        size_t total=mode==AT_PREFIX?2048:mode==OVER_PREFIX?2049:0;
        flight.shape_len=summary_ech_flight(name,flight.shape,sizeof flight.shape,total);
        if(total) {
            d2k_qsnap pack={0};
            uint8_t ch[2150];
            size_t len=0;
            CHECK(!d2k_qsnap_parse(flight.shape,flight.shape_len,&pack) && pack.n==2);
            CHECK(d2k_qsnap_client_hello(&pack,ch,total-1,&len)!=0);
            CHECK(!d2k_qsnap_client_hello(&pack,ch,total,&len) && len==total);
            pack.n=1;
            CHECK(d2k_qsnap_client_hello(&pack,ch,sizeof ch,&len)!=0);
        }
        CHECK(flight.shape_len && quic_pack_ech(flight.shape,flight.shape_len));
        if(mode!=NO_SNAPSHOT)on_shape(s,&flight);
        if(mode==LEGACY)s->quic_named[0].endpoint.port=0;
        if(mode==WRONG_PORT)s->quic_named[0].endpoint.port=8443;
        if(mode==NO_ECH)s->quic_named[0].ech=0;
        if(mode==STALE)s->now_ms+=600001;
        on_suspect_as(s,&e,name,0);
        task *next=task_of(s,name,17,family);
        if(mode<=LATER_CLIENT) {
            CHECK(next && next->state==T_QUEUED && !strcmp(next->ip,b) && next->port==e.low_port);
            CHECK(next && next->trigger_flow.b_port==e.high_port && next->trigger_code==e.code);
            on_suspect_as(s,&e,name,0);
            CHECK(queued_measurements(s)==1);
            if(mode==LATER_CLIENT) {
                /* Another client connects to the same server while B is queued. */
                d2k_ev other=flight;
                other.high_port++;
                other.high_ip[15]++;
                uint8_t x[1500],y[1500];size_t len[2]={0};
                const uint8_t *parts[]={x,y};
                CHECK(!d2k_test_pq_initials(name,x,len,y,len+1));
                other.shape_len=d2k_qsnap_pack(parts,len,2,other.shape,sizeof other.shape);
                CHECK(other.shape_len && !quic_pack_ech(other.shape,other.shape_len));
                on_shape(s,&other);
            }
            memset(s->quic_named,0,sizeof s->quic_named);
            s->quic_shape_len[family==6]=0;
            d2k_sched_quic_fn saved=d2k_sched_quic_hook;
            d2k_sched_quic_hook=summary_quic_input;
            s->meas_limit=1;
            real_spawn=1;
            CHECK(queued_release(s,s->now_ms));
            if(next)finish_worker(next,0);
            real_spawn=0;
            d2k_sched_quic_hook=saved;
            CHECK(next && next->state==T_ASKING && next->res_ready && next->res.probes==1);
            CHECK(next && next->trig_snapped && next->quic_ech &&
                  next->trig_len==flight.shape_len && !memcmp(next->trig,flight.shape,flight.shape_len));
        } else CHECK(next==t && !strcmp(t->ip,a) && t->state==(mode==BUSY?T_QUEUED:T_WATCHING));
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==(size_t)(1+(mode==COVERED)) &&
            !strcmp(cat.boxes[0].binds[0].target,a) && !cat.boxes[0].binds[0].recheck_since &&
            cat.boxes[0].binds[0].enabled && !s->confirms);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void quic_cached_before_launch(void) {
    for (int mode=0;mode<3;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        task *t=fixture(s);
        t->transport=17;t->shape_armed=0;
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_code=D2K_SUSPECT_SILENT;
        (void)launch_or_queue(s,t);
        CHECK(!s->measure_start_seen);
        CHECK(d2k_sched_queue_wait_ms(s,900)==SCHED_TRIAL_SETTLE_MS);
        s->meas_limit=0; /* keep input inspectable before any worker starts */
        CHECK(t->state==T_SHAPE_WAIT && t->shape_request_pending);
        d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_ARM_SHAPE,.num=256};
        memcpy(ack.trial_id,t->shape_request_id,16);
        ack.trial_id[0]^=1;
        d2k_sched_event(s,&ack);
        CHECK(t->shape_request_pending);
        if(!mode) {
            uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
            CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
            d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
            e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
            inet_pton(AF_INET,t->ip,e.low_ip);
            on_shape(s,&e);
            CHECK(t->trig_snapped && t->trig_len==e.shape_len && !t->shape_request_pending);
        } else {
            if(mode==1){ack.trial_id[0]^=1;d2k_sched_event(s,&ack);}
            (void)d2k_sched_tick(s,mode==1?901:3000);
            CHECK(t->state!=T_SHAPE_WAIT && !t->shape_request_pending);
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

static void quic_silent_verification(void) {
    for (int n=0;n<7;n++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->transport=17;t->state=T_VERIFY;t->trial_installed=1;
        t->next_plan=t->n_plans=t->ver_retry_for=1;
        strcpy(t->plans[0],"measured candidate");
        t->arm_hash=fnv1a(t->plans[0]);
        t->arm.n_trace=1;
        t->arm.trace[0].data=D2K_QAD_PASS;
        strcpy(t->arm.trace[0].addr,t->ip);
        t->ver.level=D2K_VER_NOT_MEASURED;t->ver.local_port=41922;
        t->ver.quic_silent=1;
        t->ver_seen=1;
        d2k_flowkey *f=&t->ver_early[0];
        f->family=4;f->transport=17;f->a_port=t->ver.local_port;f->b_port=443;
        inet_pton(AF_INET,"127.0.0.2",t->ver.local_ip4);
        memcpy(f->a_ip,t->ver.local_ip4,4);
        inet_pton(AF_INET,t->ip,f->b_ip);
        if(n==1)t->ver.quic_silent=0;
        if(n==2)t->arm.trace[0].data=0;
        if(n==3)f->a_port++;
        if(n==4)t->ver_arm_retries=1;
        if(n==5)strcpy(t->arm.trace[0].addr,"127.0.0.3");
        if(n==6)t->arm_hash++;
        t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;
        (void)d2k_sched_tick(s,1000);
        CHECK((t->ver_arm_retries==1 && !t->ver_seen && t->state==T_PLANNING)==(n==0));
        CHECK(!t->ver_ok);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void late_execution_case(int delayed) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->state=T_VERIFY;t->trial_installed=1;t->next_plan=t->n_plans=1;
    t->ver.level=D2K_VER_TRANSPORT;t->ver.local_port=41922;
    t->ver.local_ip4[0]=127;t->ver.local_ip4[3]=2;
    t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;
    (void)d2k_sched_tick(s,1000);
    CHECK(t->state==T_VERIFY && !t->ver_bare_retries);
    CHECK(d2k_sched_queue_wait_ms(s,1000)==SCHED_TRIAL_SETTLE_MS);
    if(delayed) {
        t->ver_plan_id[0]=2;
        d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,.low_port=41922,.high_port=443};
        inet_pton(AF_INET,t->ip,e.high_ip);
        memcpy(e.low_ip,t->ver.local_ip4,4);
        e.plan_id[0]=2;e.trial_id[0]=3;
        d2k_sched_event(s,&e);
        CHECK(!t->ver_seen);
        e.trial_id[0]=1;e.low_ip[3]=3;
        d2k_sched_event(s,&e);
        (void)d2k_sched_tick(s,1001);
        CHECK(t->ver_seen==1 && t->state==T_VERIFY && !t->ver_bare_retries);
        e.low_ip[3]=2;
        d2k_sched_event(s,&e);
        (void)d2k_sched_tick(s,1002);
        CHECK(t->state!=T_VERIFY && !t->ver_bare_retries);
    } else {
        (void)d2k_sched_tick(s,1000+SCHED_TRIAL_SETTLE_MS);
        CHECK(t->state!=T_VERIFY && t->ver_bare_retries==1);
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void queue_event_time(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->report_id=0;t->state=T_RESTING;
    s->meas_limit=1;
    task *other=test_task_at(s,1);task_reset(s,other);other->state=T_ASKING;
    /* Last tick at 900. The event arrives just before the next tick. */
    d2k_sched_event_time(s,3890);
    launch_or_queue(s,t);
    CHECK(t->state==T_QUEUED && t->queued_ms==3890 && t->report_admitted_ms==3890);
    d2k_sched_set_say(s,collect,NULL);
    search_report(s,t,3900,"inconclusive","none","clock test");
    CHECK(strstr(rows,"elapsed_ms=10 queue_ms=10 "));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void queue_wakeup_and_address_report(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    s->measure_start_seen=1;s->last_measure_start_ms=900;
    CHECK(d2k_sched_queue_wait_ms(s,900)==250);
    CHECK(d2k_sched_queue_wait_ms(s,1149)==1);
    CHECK(d2k_sched_queue_wait_ms(s,1150)==0);
    s->cpu_valid=1;s->cpu_free_u=90000;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==44750);
    s->cpu_free_u=700000;s->mem_valid=1;s->mem_avail_kb=260000;s->mem_total_kb=500000;
    s->meas_limit=measure_slots(s);
    measure_limit_update(s,0);
    CHECK(!(s->limiter & MEAS_LIM_SLOTS));
    s->cpu_valid=s->mem_valid=0;
    s->meas_limit=1;
    task *other=test_task_at(s,1);task_reset(s,other);other->state=T_ASKING;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==-1);
    other->state=T_FREE;
    t->state=T_ASKING;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==-1);
    d2k_sched_set_say(s,collect,NULL);
    t->res_ready=1;t->res.verdict=D2K_V_ADDRESS;
    d2k_sched_tick(s,1150);
    CHECK(strstr(rows,"outcome=address-unreachable") && !strstr(rows,"кандидаты кончились"));
    CHECK(!d2k_sched_sync_pending(s));
    for(int mode=0;mode<3;mode++) {
        s->sync_active=0;s->sync_pending=mode==2;
        t=fixture(s);t->state=T_ASKING;t->res_ready=1;
        t->res.verdict=D2K_V_INCONCLUSIVE;
        t->trial_installed=mode==1;
        if(t->trial_installed) candidate_retire(s,t);
        d2k_sched_tick(s,1250+mode);
        CHECK(!!d2k_sched_sync_pending(s)==(mode!=0));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void bound_h3_stall(int first) {
    int fd[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
    d2k_cat_plan *plans=calloc(2,sizeof *plans);
    d2k_cat_binding *b=calloc(2,sizeof *b);
    d2k_catalog cat={.boxes=calloc(1,sizeof *cat.boxes),.n_boxes=1};
    if (!plans || !b || !cat.boxes) { CHECK(0); free(plans); free(b); free(cat.boxes); close(fd[0]); close(fd[1]); return; }
    strcpy(plans[0].id,"tcp"); plans[0].enabled=plans[1].enabled=1;
    plans[0].text=strdup("T"); plans[1].text=strdup("U");
    *cat.boxes=(d2k_cat_box){.id="box-test",.plans=plans,.n_plans=2,.binds=b,.n_binds=2};
    d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
    uint8_t wire[D2K_PLAN_ID_LEN];
    plan_ident(plans[1].text,plans[1].id,sizeof plans[1].id,wire);
    task *t=fixture(s);
    t->transport=17; t->family=6; t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    strcpy(t->bound_plan_id,plans[1].id);
    for(int i=0;i<2;i++) {
        strcpy(b[i].kind,"name"); strcpy(b[i].target,t->name); strcpy(b[i].plan_id,plans[i].id);
        b[i].family=6; b[i].enabled=1; b[i].level=3;
        b[i].shape=i?D2K_LINK_SHAPE_QUIC:D2K_SHAPE_MODERN;
        b[i].transport=i?17:6;
        b[i].budget=i?D2K_CAT_BUDGET_CUT:D2K_CAT_BUDGET_PASSED;
    }
    if(first) {
        /* Searches 553/620. The first stream stopped before FIN, so no
           second request or partial candidate ever existed. */
        strcpy(t->ip,"2001:db8::99");
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=6,
            .generation=11,.epoch={7},.shape=D2K_LINK_SHAPE_QUIC};
        strcpy(t->trigger_executed_plan,plans[1].id);
        t->state=T_VERIFY;t->job=JOB_VERIFY;t->res_ready=t->trial_installed=1;
        t->next_plan=t->n_plans=1;
        d2k_sched_set_say(s,collect,NULL);
        strcpy(t->plans[0],plans[1].text);
        memcpy(t->ver_plan_id,wire,sizeof wire);
        t->trial_ack_id[0]=1;t->verify_ack_seen=1;t->trial_shape=D2K_LINK_SHAPE_QUIC;
        t->ver=(d2k_ver_result){.level=D2K_VER_HANDSHAKE,.fd=-1,.status=200,.name_ok=1,
            .family=6,.local_port=57751,.body_bytes=61912,.quic_body_stalled=1};
        inet_pton(AF_INET6,"2001:db8::1",t->ver.local_addr);
        t->ver_seen=1;
        t->ver_early[0]=(d2k_flowkey){.family=6,.transport=17,.a_port=57751,.b_port=443};
        memcpy(t->ver_early[0].a_ip,t->ver.local_addr,16);
        inet_pton(AF_INET6,t->ip,t->ver_early[0].b_ip);
        if(first==2)t->ver.quic_body_stalled=0;
        if(first==3)t->ver_early[0].a_port++;
        if(first==4)t->ver.status=403;
        if(first==5)t->ver.local_limit=1;
        if(first==6)t->trigger_executed_plan[5]^=1;
        if(first==7)b[0].family=4;
        if(first==8)b[1].budget=D2K_CAT_BUDGET_PASSED;
        if(first==9)t->ver.cloudflare_challenge=1;
        if(first==10)s->dropped_seen++;
        if(first==11)b[0].recheck_since=1;
        if(first==12)strcpy(b[1].plan_id,"new-plan");
        d2k_sched_tick(s,950);
        CHECK(!s->confirms && !strstr(rows,"outcome=probe-confirmed"));
        if(first==1)CHECK(strstr(rows,"outcome=failed"));
        CHECK(quic_deny_active(s,"summary.example",6)==(first==1));
        CHECK(!quic_deny_active(s,"summary.example",4) && !s->confirms);
        CHECK((b[1].recheck_since!=0)==(first==1));
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);return;
    }
    t->partial_valid=1;
    strcpy(t->partial_box,cat.boxes->id);
    strcpy(t->partial_text,plans[1].text);
    t->partial_ver=(d2k_ver_result){.level=D2K_VER_APPLICATION,.fd=-1,.status=200,
        .budget=D2K_BUDGET_CUT,.budget_packets=51,.budget_requests=2};
    b[0].family=4; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].family=6;
    b[0].recheck_since=1; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].recheck_since=0;
    b[0].budget=D2K_CAT_BUDGET_CUT; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].budget=D2K_CAT_BUDGET_PASSED;
    t->partial_ver.replay_proof=1; CHECK(!bound_h3_cut_with_tcp(s,t)); t->partial_ver.replay_proof=0;
    t->trigger_code=D2K_SUSPECT_SILENT; CHECK(!bound_h3_cut_with_tcp(s,t)); t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    strcpy(t->partial_text,"other"); CHECK(!bound_h3_cut_with_tcp(s,t)); strcpy(t->partial_text,plans[1].text);
    CHECK(partial_finish(s,t,1000));
    CHECK(!t->partial_valid && !s->confirms && t->state==T_RESTING);
    CHECK(quic_deny_active(s,t->name,6) && !quic_deny_active(s,t->name,4));
    CHECK(cat.boxes[0].binds[1].recheck_since && !cat.boxes[0].binds[0].recheck_since);
    d2k_sched_free(s); d2k_catalog_free(&cat); close(fd[0]); close(fd[1]);
}

static void count_dns_failure(void *ctx,const char *name,const char *ip,uint16_t port) {
    CHECK(!strcmp(name,"summary.example") && !strcmp(ip,"127.0.0.1") && port==443);
    (*(int *)ctx)++;
}

static void idle_dns_evidence(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    int calls=0;
    d2k_sched_on_address_failure(s,count_dns_failure,&calls);
    const uint8_t addr[16]={127,0,0,1},other[16]={127,0,0,2};
    CHECK(!d2k_sched_dns_unreachable(s,t->name,addr,4,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,4,164900));
    dead_step(s,t);
    dead_address *d=dead_find(s,t->name,6,4,t->ip);
    CHECK(calls==1 && d);
    int64_t until=d->until_ms;
    CHECK(d2k_sched_dns_unreachable(s,t->name,addr,4,30899));
    CHECK(!d2k_sched_dns_unreachable(s,"other.example",addr,4,164900));
    CHECK(!d2k_sched_dns_unreachable(s,t->name,other,4,164900));
    CHECK(!d2k_sched_dns_unreachable(s,t->name,addr,16,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,4,30899));
    CHECK(!d2k_sched_dns_retry(s,"other.example",addr,4,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,other,4,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,16,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,6,164900));
    CHECK(d2k_sched_dns_retry(s,t->name,addr,4,164900));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,4,164901));
    CHECK(d2k_sched_dns_unreachable(s,t->name,addr,4,164901));
    CHECK(!d2k_sched_dns_unreachable(s,t->name,addr,4,until));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,4,until));
    d->dns_retry_ms=0;
    CHECK(!d2k_sched_dns_unreachable(s,t->name,addr,4,until-1));
    CHECK(!d2k_sched_dns_retry(s,t->name,addr,4,until-1));
    CHECK(d->until_ms==until && d->streak==1 && calls==2);
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static int silent_address(const char *ip,uint16_t port,uint32_t mark,
                          const volatile sig_atomic_t *stop,int *probes,int pair_allowed) {
    CHECK(!pair_allowed);
    CHECK(!strcmp(ip,"127.0.0.1") && port==443 && mark==0x2d && !*stop);
    *probes=3;
    return 0;
}
/* A regular early RST on a planned connection took 17 probes before
 * the final three showed that this address was silent (field search 5). */
static void early_planned_reset(void) {
    d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
    d2k_sched_tcp_ack_fn ack=d2k_sched_tcp_ack_hook;
    d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
    d2k_sched_tcp_ack_hook=silent_address;
    enum { PLANNED, NO_PLAN, NO_CANDIDATE, WRONG_PORT, LATE };
    for(int mode=PLANNED;mode<=LATE;mode++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        int calls=0;
        d2k_sched_on_address_failure(s,count_dns_failure,&calls);
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        if(mode!=NO_CANDIDATE)CHECK(!bind_confirmed(&cat,"new-box","new-plan",text,"tls","donor.example","name",6,4,
            D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        t->trigger_code=mode==LATE?D2K_SUSPECT_RST_AFTER_APP:D2K_SUSPECT_RST;
        t->trigger_planned=mode==NO_PLAN?D2K_LINK_PLANNED_NO:D2K_LINK_PLANNED_YES;
        t->trigger_shape=D2K_SHAPE_MODERN;
        if(mode==WRONG_PORT)t->port=8443;
        captured_worker=NULL;capture_spawn=1;
        CHECK(start_search(s,t));
        capture_spawn=0;
        CHECK(captured_worker && t->addr_recheck==(mode==PLANNED) && !calls);
        if(mode==PLANNED && t->addr_recheck && captured_worker) {
            progress_sink previous=g_progress_sink;
            worker_run(captured_worker);g_progress_sink=previous;
            t->th_live=0;
            d2k_sched_tick(s,1100);
            CHECK(calls==1 && !s->confirms && cat.boxes[0].binds[0].enabled);
        }
        captured_worker=NULL;t->th_live=0;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_tcp_base_hook=saved;
    d2k_sched_tcp_ack_hook=ack;
}

/* Field 31 Dec, search 104. The ordinary measurement period ran out with
 * useful answers, then a 10 minute cooldown discarded the entire run. */
static void tcp_question_resume(void) {
    enum { PROGRESS, EMPTY, LOCAL, ADDRESS, CANCELLED, UNRELATED };
    for(int mode=PROGRESS;mode<=UNRELATED;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        CHECK(!fill_hellos(s,t));
        t->state=T_ASKING;t->started_ms=100;t->queued_ms=0;
        t->researched=1;t->own_first=3;t->res_ready=1;t->job=JOB_CLASSIFY;
        t->res.verdict=D2K_V_INCONCLUSIVE;t->res.probes=7;
        /* bridge_input owns the search, including unfinished measurements. */
        t->res.owns_search=1;t->res.questions_pending=mode!=UNRELATED;
        snprintf(t->res.reason,sizeof t->res.reason,"срок замера истёк — проверены не все свойства и гипотезы; повтор позже");
        if(mode==LOCAL)t->res.dial_deadline=1;
        if(mode==ADDRESS)t->by_addr=1;
        if(mode==CANCELLED)t->stop=1;
        if(mode==UNRELATED)strcpy(t->res.reason,"не измерено");
        const int key=1;
        CHECK(d2k_run_cache_bind(&t->run_cache,t->trig,t->trig_len));
        if(mode!=EMPTY)d2k_run_cache_put(&t->run_cache,&key,sizeof key,NULL,0,0,3);
        uint64_t search=t->report_id;
        s->meas_limit=1;s->measure_start_seen=1;s->last_measure_start_ms=999;
        capture_spawn=1;captured_worker=NULL;
        d2k_sched_tick(s,1000);
        CHECK(!s->confirms && !captured_worker);
        if(mode==PROGRESS) {
            CHECK(t->state==T_QUEUED && !t->report_closed && t->report_id==search);
            CHECK(!cooldown_find(s,"summary.example",6,4) && t->run_cache.entries);
            task *fresh=test_task_at(s,1);
            fresh->queued_ms=1099;fresh->state=T_QUEUED;fresh->transport=6;
            CHECK(queued_before(fresh,t) && !queued_before(t,fresh));
            fresh->state=T_FREE;
            s->measure_start_seen=0;
            d2k_sched_tick(s,1400);
            CHECK(t->state==T_ASKING && captured_worker && captured_worker->t==t);
            CHECK(t->report_id==search && t->report_queue_ms==450 && t->began_ms==100);
            CHECK(t->run_cache.entries && !t->res_ready && t->own_first==3);
            if(captured_worker) {
                t->th_live=0;captured_worker=NULL;
                t->res_ready=1;t->res.verdict=D2K_V_INCONCLUSIVE;
                t->res.questions_pending=1;
                strcpy(t->res.reason,"срок замера истёк");
                s->meas_limit=0;
                d2k_sched_tick(s,1500);
                CHECK(t->state!=T_QUEUED && !captured_worker && !s->confirms);
            }
        } else CHECK(t->state!=T_QUEUED);
        capture_spawn=0;t->th_live=0;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static int borrowed, visited;
static d2k_vres ask_for_slots(const char *ip,uint16_t port,d2k_hello a,d2k_hello b,
    uint32_t mark,int repeats,uint32_t gap,uint32_t wait,const volatile sig_atomic_t *stop,
    const d2k_sched_tcp_extra *extra) {
    (void)ip;(void)port;(void)a;(void)b;(void)mark;(void)repeats;(void)gap;(void)wait;(void)stop;
    visited++;
    if(extra && extra->property_slot) {
        void *ctx=extra->property_slot_ctx;
        while(borrowed<4 && extra->property_slot(ctx,1))borrowed++;
        for(int i=0;i<borrowed;i++)CHECK(extra->property_slot(ctx,0));
        if(borrowed) {
            CHECK(extra->property_slot(ctx,1));
            CHECK(extra->property_slot(ctx,0));
        }
    }
    return (d2k_vres){.verdict=D2K_V_INCONCLUSIVE,.owns_search=1};
}

static void parallel_properties_admission(void) {
    enum { DISABLED, ROOM, SINGLE, BUSY, LOW_CPU, LOW_RAM, NO_CT, FULL_CT, QUEUED };
    d2k_sched_tcp_fn old=d2k_sched_tcp_hook;
    progress_sink previous=g_progress_sink;
    const char *value=getenv("D2K_PARALLEL_PROPERTIES");
    char *saved=value?strdup(value):NULL;
    d2k_sched_tcp_hook=ask_for_slots;
    for(int mode=DISABLED;mode<=QUEUED;mode++) {
        if(mode==ROOM)unsetenv("D2K_PARALLEL_PROPERTIES");
        else setenv("D2K_PARALLEL_PROPERTIES",mode==DISABLED?"0":"1",1);
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->state=T_ASKING;t->skip_volume_once=1;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        s->meas_limit=mode==SINGLE?2:3;
        s->cpu_valid=s->mem_valid=1;s->ct_valid=mode!=NO_CT;
        s->cpu_free_u=mode==LOW_CPU?100000:800000;
        s->mem_avail_kb=mode==LOW_RAM?SCHED_MEM_RESERVE_MIN_KB+SCHED_MEM_PER_MEASURE_KB:80000;
        s->ct_count=mode==FULL_CT?600:10;s->ct_max=1000;
        if(mode==QUEUED)test_task_at(s,1)->state=T_QUEUED;
        if(mode==BUSY) {
            test_task_at(s,1)->state=T_ASKING;
            test_task_at(s,2)->state=T_ASKING;
        }
        borrowed=visited=0;capture_spawn=1;captured_worker=NULL;
        CHECK(!start_worker(s,t,JOB_CLASSIFY));
        if(captured_worker)worker_run(captured_worker);
        CHECK(visited==1 && borrowed==(mode==ROOM?2:mode==SINGLE?1:0));
        capture_spawn=t->th_live=0;captured_worker=NULL;
        g_progress_sink=previous;
        if(mode==ROOM) {
            CHECK(measurements_in_flight(s)==1);
            CHECK(property_slot(s,1) && measurements_in_flight(s)==2);
            /* Another suspicion arrives between ticks. Even if its start
               must be paced, it owns the remaining free capacity. */
            task *next=test_task_at(s,1);
            task_reset(s,next);next->state=T_RESTING;next->transport=6;
            s->last_measure_start_ms=s->now_ms;s->measure_start_seen=1;
            launch_or_queue(s,next);
            CHECK(next->state==T_QUEUED);
            int extra=property_slot(s,1);
            CHECK(!extra);
            if(extra)property_slot(s,0);
            CHECK(property_slot(s,0) && measurements_in_flight(s)==1);
            task_reset(s,next);property_capacity_update(s);
            CHECK(property_slot(s,1) && property_slot(s,0));
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    if(saved){setenv("D2K_PARALLEL_PROPERTIES",saved,1);free(saved);}
    else unsetenv("D2K_PARALLEL_PROPERTIES");
    d2k_sched_tcp_hook=old;
}

static void parallel_admission(void) {
    enum { FREE, ONE_SLOT, CPU, NO_CPU, NO_CT, NO_MEM, FULL, QUIC };
    for(int mode=FREE;mode<=QUIC;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        s->meas_limit=mode==ONE_SLOT?1:4;
        s->cpu_valid=mode!=NO_CPU;s->ct_valid=mode!=NO_CT;s->mem_valid=mode!=NO_MEM;
        s->limiter=mode==CPU?MEAS_LIM_CPU:0;
        t->transport=mode==QUIC?17:6;t->own_first=mode==FULL?0:1;
        t->state=T_ASKING;
        captured_worker=NULL;capture_spawn=1;
        CHECK(!start_worker(s,t,JOB_CLASSIFY));
        capture_spawn=0;
        CHECK(captured_worker && captured_worker->parallel_base==(mode==FREE));
        t->th_live=0;captured_worker=NULL;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static d2k_vres snapshot_no_hello(const char *ip,uint16_t port,const char *sni,
    d2k_hello trig,d2k_hello ctl,uint32_t mark,d2k_quic_arm *arm,const d2k_base_seed *seed) {
    (void)ip;(void)port;(void)sni;(void)ctl;(void)mark;
    CHECK(seed && seed->pass==3 && arm->handshake_replay_only);
    CHECK(quic_snap_is_multi(trig.bytes,trig.len));
    arm->handshake_stall_seen=1;
    return (d2k_vres){.verdict=D2K_V_INCONCLUSIVE,.marked=1,.probes=3};
}

/* A quiet controller has no periodic event between the completed baseline
 * and the next 3 s accounting tick. Drive a real trial over the local link. */
static void known_plan_wakes_idle_controller(void) {
    for(int bootstrap=0;bootstrap<=1;bootstrap++)
    for(int v6=0;v6<=1;v6++){
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)){CHECK(0);return;}
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0); /* no SO_MARK on local socketpair */
        task *t=fixture(s);
        if(v6){strcpy(t->ip,"::1");t->family=6;}
        d2k_sched_set_say(s,collect,NULL);
        const char *plan="d2k-plan 1 5\nid 00000000000000000000000000000000\n"
                         "proto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n";
        CHECK(!bind_confirmed(&cat,"known","plan",plan,"tls",bootstrap?t->name:"donor.example",
            "name",6,t->family,D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        t->trigger_code=D2K_SUSPECT_SILENT;t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trigger_shape=t->asked_shape=D2K_SHAPE_MODERN;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        t->trig_snapped=1;t->state=T_ASKING;t->job=JOB_CLASSIFY;t->started_ms=900;
        t->own_first=1;t->res_ready=1;
        t->res=(d2k_vres){.verdict=D2K_V_INCONCLUSIVE,.base_blocked=1,.probes=3,
            .base={.valid=1,.repeats=3,.fail=3}};
        if(bootstrap){
            t->own_first=0;t->rx_volume_only=1;
            t->vol.rx_tls_unavailable=1;t->vol.verdict=D2K_VOL_UNREACHABLE;
            t->res=(d2k_vres){.verdict=D2K_V_INCONCLUSIVE,.probes=2};
        }
        wake_loop(s);
        d2k_sched_tick(s,6900);
        CHECK(t->state==T_PLANNING && t->n_known==1 && !t->next_plan && !s->confirms);
        CHECK(t->rx_bootstrap_only==bootstrap);
        struct pollfd wake={d2k_sched_wake_fd(s),POLLIN,0};
        int wait=d2k_sched_queue_wait_ms(s,6900);
        CHECK(wait==0 || poll(&wake,1,0)==1);
        d2k_sched_tick(s,6901);
        if(t->state!=T_TRIAL_SETTLE)
            fprintf(stderr,"known V%d state=%d next=%zu, wait=%d: %s\n",t->family,t->state,t->next_plan,wait,rows);
        CHECK(t->state==T_TRIAL_SETTLE && t->next_plan==1 && !s->confirms);
        CHECK(poll(&wake,1,0)==0 && d2k_sched_queue_wait_ms(s,6901)!=0);
        CHECK(d2k_sched_queue_wait_ms(s,6901)==SCHED_TRIAL_SETTLE_MS);
        CHECK(d2k_sched_queue_wait_ms(s,6901+SCHED_TRIAL_SETTLE_MS)==0);
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==1);
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* Reproduce the phone's second stage after a successful Initial filter.
   The first actual trial must reuse the available plan, not enter RESTING. */
static void snapshot_known_plan(void) {
    d2k_sched_quic_seeded_fn saved=d2k_sched_quic_seeded_hook;
    d2k_sched_quic_seeded_hook=snapshot_no_hello;
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    const char *plan="d2k-plan 1 1\nproto udp quic\n";
    CHECK(!bind_confirmed(&cat,"from-quic","available",plan,"quic","other.example",
        "name",17,4,D2K_LINK_SHAPE_QUIC,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
    uint8_t first[1500],second[1500];size_t lengths[2]={0};
    const uint8_t *dg[]={first,second};
    CHECK(!d2k_test_pq_initials(t->name,first,lengths,second,lengths+1));
    t->trig_len=d2k_qsnap_pack(dg,lengths,2,t->trig,sizeof t->trig);
    t->transport=17;t->trig_snapped=t->quic_ech=1;t->own_first=3;
    t->trigger_code=D2K_SUSPECT_SILENT;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
    t->state=T_ASKING;t->job=JOB_CLASSIFY;t->started_ms=900;
    t->seed=(d2k_base_seed){.valid=1,.pass=3,.direct_asked=1,.direct_marked=1};
    t->seed_use=1;t->seed_input=seed_input_of(t->trig,t->trig_len,t->ip,t->port);
    worker_arg *arg=calloc(1,sizeof *arg);
    arg->s=s;arg->t=t;arg->trig_len=t->trig_len;arg->trig_snapped=1;arg->use_fd=-1;
    memcpy(arg->trig,t->trig,t->trig_len);
    progress_sink previous=g_progress_sink;
    worker_run(arg);free(arg);g_progress_sink=previous;
    d2k_sched_quic_seeded_hook=saved;
    CHECK(pthread_create(&t->th,NULL,finished_worker,NULL)==0);
    t->th_live=1;
    (void)d2k_sched_tick(s,1000);
    CHECK(t->state==T_PLANNING && t->n_known==1 && !strcmp(t->plans[0],plan));
    CHECK(t->seed_use && t->seed.quic_handshake_stall && !s->confirms);
    CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==1);
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* ECH observations are saved by address. They are eligible only for
   a fresh test at that exact endpoint with a matching client snapshot. */
static void snapshot_address_candidate(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    const char *plan="d2k-plan 1 1\nproto udp quic\n";
    CHECK(!bind_confirmed(&cat,"ech","endpoint",plan,"quic",t->ip,"addr",17,4,
        D2K_LINK_SHAPE_QUIC,0,D2K_VERBY_REPLAY_HANDSHAKE,D2K_INPUT_CLIENT,1,NULL,NULL,NULL));
    d2k_cat_binding *bd=cat.boxes[0].binds;
    uint8_t first[1500],second[1500];size_t lengths[2]={0};
    const uint8_t *dg[]={first,second};
    CHECK(!d2k_test_pq_initials(t->name,first,lengths,second,lengths+1));
    t->trig_len=d2k_qsnap_pack(dg,lengths,2,t->trig,sizeof t->trig);
    t->transport=17;t->trig_snapped=t->quic_ech=1;
    t->trigger_shape=D2K_LINK_SHAPE_QUIC;t->trigger_code=D2K_SUSPECT_SILENT;
    CHECK(own_first_plans(s,t,0)==1);
    t->trig_snapped=0;CHECK(!own_first_plans(s,t,0));t->trig_snapped=1;
    t->quic_ech=0;CHECK(!own_first_plans(s,t,0));t->quic_ech=1;
    strcpy(t->ip,"127.0.0.2");CHECK(!own_first_plans(s,t,0));strcpy(t->ip,"127.0.0.1");
    t->port=8443;CHECK(!own_first_plans(s,t,0));t->port=443;
    bd->family=6;CHECK(!own_first_plans(s,t,0));bd->family=4;
    bd->verified_by=D2K_VERBY_CLIENT;CHECK(!own_first_plans(s,t,0));
    bd->verified_by=D2K_VERBY_REPLAY_HANDSHAKE;
    bd->recheck_since=1;CHECK(!own_first_plans(s,t,0));bd->recheck_since=0;
    bd->enabled=0;CHECK(!own_first_plans(s,t,0));bd->enabled=1;
    CHECK(own_first_plans(s,t,1)==1 && !strcmp(t->plans[0],plan));
    CHECK(!s->confirms && bd->successes==1 && cat.boxes[0].n_binds==1);
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* If even the QUIC control and version exchange were silent, a new failed
   connection can establish reachability. A repeated packet cannot. */
static void quic_silent_reconsider(void) {
    for(int mode=0;mode<4;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->transport=17;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_code=D2K_SUSPECT_SILENT;t->trig_snapped=1;
        t->res.verdict=mode==2?D2K_V_FLAKY:D2K_V_ADDRESS;
        t->res.marked=mode!=1;
        d2k_ev ev={.kind=D2K_EV_SUSPECT,.transport=17,.family=4,
            .low_port=443,.high_port=47152,.client_side=D2K_CLIENT_SIDE_HIGH,
            .code=D2K_SUSPECT_SILENT,.planned=D2K_LINK_PLANNED_NO};
        inet_pton(AF_INET,t->ip,ev.low_ip);
        inet_pton(AF_INET,"192.0.2.2",ev.high_ip);
        t->trigger_flow=(d2k_flowkey){.transport=17,.family=4,.a_port=443,.b_port=47152};
        memcpy(t->trigger_flow.a_ip,ev.low_ip,16);memcpy(t->trigger_flow.b_ip,ev.high_ip,16);
        cooldown_record(s,t,mode==3?1:2);
        CHECK(cooldown_blocks(s,t->name,17,4,ev.code,&ev,NULL));
        ev.high_port++;
        CHECK(cooldown_blocks(s,t->name,17,4,ev.code,&ev,NULL)==(mode!=0));
        if(!mode) {
            t->trigger_flow.b_port=ev.high_port;
            cooldown_record(s,t,2);
            ev.high_port++;
            CHECK(cooldown_blocks(s,t->name,17,4,ev.code,&ev,NULL));
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void late_quic_plan(void) {
    d2k_cat_plan plan={.id="new",.proto="quic",.text="quic",.enabled=1};
    d2k_cat_binding bd={.kind="name",.target="other.example",.transport=17,.family=4,
        .shape=D2K_LINK_SHAPE_QUIC,.level=3,.enabled=1,.verified_by=D2K_VERBY_PROBE,.plan_id="new"};
    d2k_cat_box box={.id="test",.plans=&plan,.n_plans=1,.binds=&bd,.n_binds=1};
    d2k_catalog cat={.boxes=&box,.n_boxes=1};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->transport=17; t->own_first=3; t->state=T_ASKING; t->started_ms=900;
    t->res_ready=1; t->res.verdict=D2K_V_OPAQUE; t->res.probes=57;
    t->yield_to_own_plan=1;
    CHECK(own_first_plans(s,t,0)==1);
    CHECK(pthread_create(&t->th,NULL,finished_worker,NULL)==0);
    t->th_live=1;
    (void)d2k_sched_tick(s,1000);
    CHECK(t->state==T_PLANNING && t->n_known==1);
    CHECK(t->own_first!=2 && t->cached_measure_valid && t->res.probes==57);
    t->next_plan=t->n_plans;
    (void)d2k_sched_tick(s,1100);
    CHECK(!t->th_live && !t->cached_measure_valid && t->state!=T_ASKING);
    t->transport=6;
    CHECK(!finish_quic_before_reuse(t));
    d2k_sched_free(s);
}

#include "test_quic_pq.h"
/* #102: identical baseline, but the last question may have been omitted
 * for lack of addresses, exhausted budget, or a local error. */
static void quic_incomplete_summary(void) {
    for(int omitted=0;omitted<=3;omitted++) {
        int partial=omitted!=0;
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->transport=17;t->trig_snapped=1;t->own_first=3;
        t->state=T_ASKING;t->job=JOB_CLASSIFY;t->res_ready=1;
        t->res.verdict=D2K_V_OPAQUE;
        t->arm_ready=1;t->arm.original=1;t->arm.kind=D2K_QA_NOT_FOUND;
        t->arm.incomplete=partial;t->arm.n_trace=1;
        t->arm.trace[0].not_measured=omitted;
        t->arm.trace[0].sent=partial?0:3;
        d2k_sched_tick(s,1100);
        CHECK(t->state==T_RESTING && !s->confirms && !cat.n_boxes);
        target_cooldown *cd=cooldown_find(s,t->name,17,4);
        CHECK(cd && cd->until_ms==1100+SCHED_INCOMPLETE_BACKOFF_MS);
        CHECK((strstr(rows,"outcome=failed")!=NULL)==!partial);
        CHECK((strstr(rows,"outcome=inconclusive")!=NULL)==partial);
        CHECK((strstr(rows,"кандидаты кончились")!=NULL)==!partial);
        CHECK(s->unknowns[0].used==partial);
        if(partial)CHECK(s->unknowns[0].transport==17 && s->unknowns[0].count==1 &&
                         strstr(s->unknowns[0].why,"QUIC") &&
                         (strstr(s->unknowns[0].why,"адрес")!=NULL)==(omitted==1));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void split_forms(void) {
    static task t;
    t.transport=17;
    t.trig_snapped=1;
    uint8_t a[1500],b[1500];
    size_t al=0,bl=0;
    CHECK(d2k_test_pq_initials("pack.split.example",a,&al,b,&bl)==0);
    memcpy(t.trig,a,al);
    t.trig_len=al;
    CHECK(quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    CHECK(!quic_text_is_frame_split("\nquicsplit 2\n"));
    CHECK(quic_text_is_frame_split("\nquicsplit 1\n"));
    const uint8_t *ds[]={a,b};
    size_t ns[]={al,bl};
    t.trig_len=d2k_qsnap_pack(ds,ns,2,t.trig,sizeof t.trig);
    CHECK(t.trig_len && quic_snap_is_multi(t.trig,t.trig_len));
    CHECK(!quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0);
    t.arm_ready=1;
    t.arm.kind=D2K_QA_NOT_FOUND;
    t.arm.original=1;
    snprintf(t.name,sizeof t.name,"pack.split.example");
    d2k_vres r={.verdict=D2K_V_OPAQUE};
    r.qprops.split_datagrams=D2K_PROP_YES;
    r.qprops.low_source_port=D2K_PROP_YES;
    verdict_to_plans(s,&t,&r);
    CHECK(t.n_plans==2 && strstr(t.plans[0],"quicsplit 2") &&
          !strstr(t.plans[0],"lowport") && strstr(t.plans[1],"lowport") &&
          !strstr(t.plans[1],"quicsplit") && !cat.n_boxes);
    t.trig_snapped=0;
    CHECK(quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    verdict_to_plans(s,&t,&r);
    CHECK(t.n_plans==1 && strstr(t.plans[0],"lowport"));
    t.arm.incomplete=1;
    verdict_to_plans(s,&t,&r);
    CHECK(!t.n_plans);
    t.arm.incomplete=0;
    r.verdict=D2K_V_CLEAR;
    verdict_to_plans(s,&t,&r);
    CHECK(!t.n_plans);
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

static void local_plan_order(void) {
    d2k_cat_plan p[2]={{.proto="tls",.text="popular",.enabled=1},
                       {.proto="tls",.text="sibling",.enabled=1}};
    d2k_cat_binding b[2]={0};
    d2k_cat_box box[2]={0};
    d2k_catalog cat={.boxes=box,.n_boxes=2};
    for(int i=0;i<2;i++) {
        uint8_t wire[D2K_PLAN_ID_LEN];
        plan_ident(p[i].text,p[i].id,sizeof p[i].id,wire);
        b[i].enabled=1;b[i].level=3;b[i].transport=6;b[i].family=4;
        b[i].shape=D2K_SHAPE_MODERN;b[i].successes=i?6:73;
        strcpy(b[i].kind,"name");strcpy(b[i].target,i?"a.example.com":"other.net");
        strcpy(b[i].plan_id,p[i].id);
        box[i].plans=p+i;box[i].binds=b+i;box[i].n_plans=box[i].n_binds=1;
        strcpy(box[i].id,i?"B":"A");
    }
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    strcpy(t->name,"new.example.com");
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    /* First TLS 1.2 request. Only TLS 1.3 has a proven exact binding.
       Its counters must not be counted as TLS 1.2 observations. */
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,t->trig,sizeof t->trig,&t->trig_len));
    t->trigger_shape=D2K_SHAPE_LEGACY;
    strcpy(b[1].target,t->name);
    b[1].verified_by=D2K_VERBY_PROBE;
    b[1].budget=D2K_CAT_BUDGET_PASSED;
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,0)==2 && t->n_own_seen==0);
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B") && !strcmp(t->plans[1],"popular"));
    CHECK(!s->history_count && !t->probes && !t->bound_plan_id[0]);
    t->n_own_seen=0;b[1].budget=D2K_CAT_BUDGET_CUT;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    t->n_own_seen=0;b[1].budget=D2K_CAT_BUDGET_PASSED;
    b[0].shape=D2K_SHAPE_LEGACY;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    b[0].shape=D2K_SHAPE_MODERN;
    t->n_own_seen=0;
    t->trig_len=0;t->trigger_shape=0;
    strcpy(b[1].target,"a.example.com");
    cat.groups=calloc(1,sizeof *cat.groups);
    for(int i=0;i<3;i++) {
        d2k_group_observation o={0};
        snprintf(o.name,sizeof o.name,"%c.example.com",'a'+i);
        strcpy(o.plan_id,p[1].id);
        CHECK(!d2k_group_key_make(&o.key,6,4,D2K_SHAPE_MODERN,"/",""));
        o.evidence=D2K_GROUP_BLOCKED_CONFIRMED;o.at=1000+i;
        CHECK(d2k_group_learn(cat.groups,&o)>0);
    }
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B") && !strcmp(t->plan_boxes[1],"A"));
    t->n_own_seen=0;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    strcpy(b[0].target,t->name);
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    t->trigger_planned=0;
    free(cat.groups);cat.groups=NULL;
    t->n_plans=2;t->next_plan=1;t->trial_installed=t->verify_ack_seen=1;
    t->trial_shape=probe_shape(t);t->trial_ack_id[0]=1;
    t->ver.level=D2K_VER_TRANSPORT;
    rank_result(s,t,0,0,900);
    t->ver.local_limit=1;rank_result(s,t,0,1,900);t->ver.local_limit=0;
    t->ver_dropped0++;rank_result(s,t,0,1,900);t->ver_dropped0--;
    CHECK(!t->n_pending_rank && !s->history_count);
    rank_result(s,t,0,1,900);
    rank_result(s,t,0,1,900);
    CHECK(t->n_pending_rank==1 && !s->history_count);
    t->next_plan=2;t->trial_ack_id[0]=2;t->ver.level=D2K_VER_APPLICATION;
    rank_result(s,t,1,1,900);
    t->ver.body_complete=1;
    rank_result(s,t,1,0,900);
    CHECK(!s->history_count);
    rank_result(s,t,1,1,900);
    rank_result(s,t,1,1,900);
    CHECK(s->history_count==2 && !s->history[0].win && s->history[1].win);
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling"));
    t->fp.n_sig=1;
    strcpy(t->fp.sig[0].kind,"silent");
    box[0].fp=box[1].fp=t->fp;
    CHECK(known_plans(s,t)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B"));
    t->n_tried=0;
    box[1].fp.method++;
    CHECK(known_plans(s,t)==1 && !strcmp(t->plans[0],"popular"));
    CHECK(!t->probes && t->next_plan==2);
    int same[2]={0,0},different[2]={1,0};
    strcpy(t->plans[0],"popular");strcpy(t->plans[1],"sibling");
    strcpy(t->plan_boxes[0],"A");strcpy(t->plan_boxes[1],"B");
    rank_batch(s,t,2,different);
    CHECK(!strcmp(t->plans[0],"popular"));
    t->family=6;rank_batch(s,t,2,same);t->family=4;
    t->transport=17;rank_batch(s,t,2,same);t->transport=6;
    t->ech_offer=1;rank_batch(s,t,2,same);t->ech_offer=0;
    t->port++;rank_batch(s,t,2,same);t->port--;
    t->vol.rx_cut=1;t->vol.rx_at_kb=16;
    rank_batch(s,t,2,same);
    t->vol.rx_cut=0;
    rank_sample legacy=rank_context(t);
    legacy.shape=D2K_SHAPE_LEGACY;
    CHECK(!rank_same(&legacy,&s->history[0]));
    CHECK(!strcmp(t->plans[0],"popular"));
    t->next_plan=1;
    for(int i=3;i<=6;i++) {
        t->trial_ack_id[0]=i;
        rank_result(s,t,1,1,900);
    }
    rank_batch(s,t,2,same);
    CHECK(!strcmp(t->plans[0],"popular"));
    s->now_ms+=30LL*86400000;
    t->next_plan=2;t->trial_ack_id[0]=7;
    rank_result(s,t,1,1,s->now_ms);
    rank_batch(s,t,2,same);
    CHECK(!strcmp(t->plans[0],"sibling"));
    size_t before=s->history_count;
    t->ver.level=D2K_VER_TRANSPORT;t->trial_ack_id[0]=8;
    rank_result(s,t,0,1,s->now_ms);
    t->ver.level=D2K_VER_APPLICATION;t->trial_ack_id[0]=9;
    strcpy(t->ip,"192.0.2.11");t->next_plan=1;
    rank_result(s,t,1,1,s->now_ms);
    CHECK(s->history_count==before+1 && !t->n_pending_rank);
    d2k_sched_free(s);
}

static t16_history *tcp16_fixture(d2k_sched *s) {
    s->tcp16=calloc(1,sizeof *s->tcp16);
    CHECK(s->tcp16);
    t16_lines(&s->tcp16->history,101,601);
    s->clock_seen=1; s->now_ms=31000;
    s->wall_base_s=1798400000;
    d2k_sched_set_say(s,collect,NULL);
    return &s->tcp16->history;
}

static void tcp16_storage_cases(void) {
    char dir[]="/tmp/d2k-t16-sched-XXXXXX",path[256],sub[256];
    if(!mkdtemp(dir)){ CHECK(0);return; }
    snprintf(path,sizeof path,"%s/catalog.json",dir);
    snprintf(sub,sizeof sub,"%s/measurements",dir);
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_tcp16_open(s,path,10);
    CHECK(s->tcp16 && s->tcp16->file[0] && access(sub,F_OK)!=0);
    t16_history *h=&s->tcp16->history;
    t16_lines(h,101,601);
    t16_key k;
    CHECK(t16_key_make(h,&k,"example.org","93.184.216.17",443,6,4,1,0));
    t16_client(h,&k,time(NULL),T16_STALL);
    tcp16_flush(s,25,0);
    CHECK(access(sub,F_OK)!=0);
    d2k_sched_free(s);
    s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_tcp16_open(s,path,30);
    CHECK(s->tcp16 && s->tcp16->restored==1 && !s->tcp16->job.running);
    h=&s->tcp16->history;
    t16_lines(h,102,601);
    CHECK(!t16_next(h,time(NULL)));
    t16_lines(h,101,601);
    CHECK(t16_next(h,time(NULL)) && !s->task_count);
    CHECK(!unlink(s->tcp16->file));
    d2k_sched_free(s);
    CHECK(!rmdir(sub));
    CHECK(!rmdir(dir));
}

static void tcp16_live_check(d2k_sched *s,const char *key) {
    char file[]="/tmp/d2k-live-t16-XXXXXX";
    int fd=mkstemp(file);
    CHECK(fd>=0);
    if(fd<0)return;
    close(fd);
    CHECK(!d2k_sched_write_live(s,file,""));
    FILE *fp=fopen(file,"r");
    int found=0;
    char line[2048];
    if(fp) {
        while(fgets(line,sizeof line,fp))if(strstr(line,"\"tcp16\":") && strstr(line,key) &&
             !strstr(line,".org") && !strstr(line,"93.184."))found++;
        fclose(fp);
    }
    unlink(file);
    CHECK(found==1);
}

static void tcp16_passive_cases(void) {
    enum { CLEAN, ECH, DROPPED, APPLIED, MISSING_SHAPE, RETIRED, SHORT, NEW_LINE, STALE };
    for(int mode=CLEAN;mode<=STALE;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        CHECK(s);
        t16_history *h=tcp16_fixture(s);
        d2k_sched_set_ct_query(s,client_at_close);
        d2k_ev e={.kind=D2K_EV_HELLO,.transport=6,.family=4,
            .low_port=443,.high_port=46445,.client_side=D2K_CLIENT_SIDE_HIGH,
            .planned=D2K_LINK_PLANNED_NO,.flow_incarnation=8,.flow_epoch={2}};
        strcpy(e.name,"transfer.example.org");
        inet_pton(AF_INET,"93.184.216.11",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        d2k_sched_event(s,&e);
        flow_watch *w=flowwatch_find_ev(s,&e,NULL);
        CHECK(w);
        if(mode==ECH)CHECK(!retry_offer(e.name,144,e.shape,sizeof e.shape,&e.shape_len));
        else CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,e.name,e.shape,sizeof e.shape,&e.shape_len));
        e.kind=D2K_EV_SHAPE;
        if(mode!=MISSING_SHAPE)d2k_sched_event(s,&e);
        e.kind=D2K_EV_EXCHANGE; e.server_hello=1; e.seen_types=8; e.num=1400;
        if(mode==APPLIED) { e.planned=D2K_LINK_PLANNED_YES; e.execution_id=7; }
        if(mode==STALE)e.flow_incarnation++;
        flowwatch_direct_exchange(s,&e);
        close_counters=(d2k_ct_info){.orig_bytes=2200,.orig_pkts=10,.reply_bytes=19500,
            .reply_pkts=23,.counters_known=1,.tcp_state_known=1,.tcp_state=D2K_CT_TCP_ESTABLISHED};
        if(mode==DROPPED)s->dropped_seen++;
        if(mode==NEW_LINE)t16_lines(h,102,601);
        if(mode==RETIRED)flowwatch_conn_reset(w,s->now_ms);
        flowwatch_tick(s,s->now_ms);
        CHECK(!h->count || !h->rows[0].direct);
        if(mode!=SHORT) {close_counters.reply_pkts=63; close_counters.reply_bytes=71745;}
        flowwatch_tick(s,s->now_ms+=SCHED_FLOWWATCH_STEP_MS);
        if(mode==CLEAN) {
            CHECK(h->count==1 && h->rows[0].direct && !h->rows[0].confirmed &&
                  !h->rows[0].rx_pass && !h->rows[0].tx_pass && !t16_next(h,wall_s(s,s->now_ms)));
            unsigned uses=h->rows[0].uses;
        CHECK(uses==1);
        tcp16_live_check(s,"\"direct\":1,");
            flowwatch_tick(s,s->now_ms+=SCHED_FLOWWATCH_STEP_MS);
            CHECK(h->rows[0].uses==uses);
        } else CHECK(!h->count || !h->rows[0].direct);
        CHECK(!s->confirms && !s->task_count && !cat.revision);
        d2k_sched_free(s);
    }
}

static int t16_probe_count;
static d2k_vol_result t16_reply;
static char t16_probe_path[1024];

static d2k_vol_result tcp16_stub(const char *ip,uint16_t port,const char *sni,int plain,
                                 int tls12,size_t wire,uint32_t mark) {
    if(!ip || !*ip || !sni || !*sni || port!=443 || plain || tls12 || !wire || !mark)
        return (d2k_vol_result){0};
    t16_probe_count++;
    return t16_reply;
}

static d2k_vol_result tcp16_path_stub(const char *ip,uint16_t port,const char *sni,int plain,
                                     int tls12,size_t wire,uint32_t mark,const char *path) {
    snprintf(t16_probe_path,sizeof t16_probe_path,"%s",path);
    return tcp16_stub(ip,port,sni,plain,tls12,wire,mark);
}

static void tcp16_background_cases(void) {
    d2k_sched_vol_fn saved=d2k_sched_vol_hook;
    d2k_sched_vol_path_fn saved_path=d2k_sched_vol_path_hook;
    d2k_sched_vol_hook=tcp16_stub; d2k_sched_vol_path_hook=tcp16_path_stub;
    enum { PASSED, UNKNOWN, CHANGED, REPLACED, WARM, STORED, EXISTING, CHALLENGE, CLIENT,
           CHANGE_SIDE, TX_AGAIN, TX_THEN_RX, DISCOVERED, BAD_PATH, NEW_CLIENT };
    for(int mode=PASSED;mode<=NEW_CLIENT;mode++) {
        d2k_cat_binding bd={.level=3,.shape=1,.family=4,.transport=6,.enabled=1};
        d2k_cat_box box={.binds=&bd,.n_binds=1};
        d2k_catalog cat={0};
        strcpy(bd.target,"transfer.example.org"); strcpy(bd.kind,"name");
        strcpy(bd.probe_path,"/image.png"); strcpy(bd.plan_id,"p");
        if(mode==EXISTING) {cat.boxes=&box;cat.n_boxes=1;}
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        t16_history *h=tcp16_fixture(s);
        t16_key k;
        CHECK(t16_key_make(h,&k,bd.target,"93.184.216.11",443,6,4,1,0));
        int64_t now=wall_s(s,s->now_ms);
        if(mode!=TX_AGAIN && mode!=TX_THEN_RX)t16_client(h,&k,now-1200,T16_STALL);
        if(mode==TX_AGAIN || mode==TX_THEN_RX)
            t16_measure(h,&k,&(d2k_vol_result){.verdict=D2K_VOL_CUT,.at_kb=18},now-1199);
        else t16_measure_resource(h,&k,&(d2k_vol_result){.rx_cut=1},now-1199,
                                  mode==STORED?"/history.jpg":NULL,0);
        t16_reply=(d2k_vol_result){.rx_cut=1,.rx_at_kb=17,.probes=3,.rx_compressed_complete=1};
        if(mode==PASSED)t16_reply=(d2k_vol_result){.rx_direct_complete=1,.verdict=D2K_VOL_PASSED,.probes=2};
        if(mode==UNKNOWN)t16_reply=(d2k_vol_result){.rx_unmeasured=1,.probes=1};
        if(mode==CHALLENGE)t16_reply.rx_challenge=1;
        if(mode==DISCOVERED || mode==BAD_PATH) {
            /* A complete small root provided a same-host public path. Only
             * the measured path and range may be used for the new probe. */
            strcpy(t16_reply.measured_path,mode==DISCOVERED?"/learned.css":"/private?token=1");
            t16_reply.range_len=32768;
        }
        if(mode==CHANGE_SIDE || mode==TX_AGAIN)
            t16_reply=(d2k_vol_result){.verdict=D2K_VOL_CUT,.at_kb=18,.probes=3,
                                      .rx_direct_complete=mode==TX_AGAIN};
        if(mode==CLIENT)t16_client(h,&k,now,T16_PASS);
        s->measure_mark=0x2d;
        t16_probe_path[0]=0; t16_probe_count=0;
        task *pending=test_task_at(s,0);
        pending->state=T_QUEUED;
        real_spawn=1;
        CHECK(!tcp16_tick(s,s->now_ms) && !s->tcp16->job.running);
        pending->state=T_FREE;
        s->tcp16->poll_at=0; s->limiter=MEAS_LIM_CPU;
        CHECK(!tcp16_tick(s,s->now_ms) && !s->tcp16->job.running);
        s->tcp16->poll_at=0; s->limiter=0;
        tcp16_tick(s,s->now_ms);
        if(mode==CLIENT) {
            CHECK(!s->tcp16->job.running && !t16_probe_count);
            d2k_sched_free(s); real_spawn=0; continue;
        }
        CHECK(s->tcp16->job.running && !measurements_in_flight(s));
        for(int i=0;i<100 && !__atomic_load_n(&s->tcp16->job.ready,__ATOMIC_ACQUIRE);i++)
            poll(NULL,0,5);
        CHECK(__atomic_load_n(&s->tcp16->job.ready,__ATOMIC_ACQUIRE));
        if(mode==CHANGED)t16_lines(h,102,601);
        if(mode==REPLACED)pending->state=T_QUEUED;
        if(mode==NEW_CLIENT)t16_client(h,&k,now+1,T16_PASS);
        real_spawn=0; capture_spawn=1; captured_worker=NULL;
        s->now_ms+=2000;
        tcp16_tick(s,s->now_ms);
        CHECK(!s->tcp16->job.running && t16_probe_count==1 && !cat.revision && !s->confirms);
        const t16_row *r=t16_find(h,&k);
        if(mode==CHANGED || mode==REPLACED || mode==NEW_CLIENT)CHECK(r && r->checked==now-1199);
        else CHECK(r && r->checked==now+2 && r->retry>now+2);
        if(mode==EXISTING)CHECK(!strcmp(t16_probe_path,"/image.png") && bd.enabled && bd.level==3);
        if(mode==BAD_PATH)CHECK(!*r->resource);
        if(mode==WARM || mode==STORED || mode==TX_AGAIN || mode==DISCOVERED) {
            tcp16_live_check(s,"\"probes\":3,");
            CHECK(captured_worker && captured_worker->t->state==T_ASKING &&
                captured_worker->t->vol_done && (mode==TX_AGAIN?
                    captured_worker->t->vol_measured.verdict==D2K_VOL_CUT:captured_worker->t->vol_measured.rx_cut));
            if(captured_worker) {
                task *warm=captured_worker->t;
                warm->th_live=0;
                if(mode==STORED)CHECK(!strcmp(warm->measure_path,"/history.jpg") &&
                                       !strcmp(t16_probe_path,warm->measure_path));
                worker_volume(s,warm,(d2k_hello){.bytes=warm->trig,.len=warm->trig_len});
                CHECK(t16_probe_count==1 && (mode==TX_AGAIN?warm->vol.verdict==D2K_VOL_CUT:warm->vol.rx_cut));
                if(mode==DISCOVERED)CHECK(!*t16_probe_path && !strcmp(warm->vol_path,"/learned.css") &&
                    !strcmp(warm->measure_path,warm->vol_path) && warm->measure_range==32768);
                t16_lines(h,102,601);
                d2k_sched_tick(s,s->now_ms+1);
                CHECK(warm->state==T_FREE && !cat.n_boxes && !s->confirms);
            }
        } else {
            CHECK(!captured_worker);
            if(captured_worker)captured_worker->t->th_live=0;
        }
        capture_spawn=0; captured_worker=NULL;
        d2k_sched_free(s);
    }
    d2k_sched_vol_hook=saved; d2k_sched_vol_path_hook=saved_path;
}

static void tcp16_ordinary_close_cases(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    t16_history *h=tcp16_fixture(s);
    task *t=fixture(s);
    strcpy(t->name,"clean.example.org"); strcpy(t->ip,"93.184.216.11");
    t->trigger_shape=D2K_SHAPE_MODERN; t->tcp16_generation=h->generation[0];
    t->vol_done=1; t->vol_port=443; strcpy(t->vol_ip,t->ip);
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    t->vol=t->vol_measured=(d2k_vol_result){.rx_direct_complete=1,.verdict=D2K_VOL_PASSED};
    tcp16_measured(s,t,s->now_ms);
    CHECK(h->count==1 && !h->rows[0].stall && !t16_next(h,wall_s(s,s->now_ms)+T16_REFRESH+1));
    strcpy(t->ip,"93.184.216.12"); strcpy(t->vol_ip,t->ip);
    t->tcp16_measured=0;
    t->vol=t->vol_measured=(d2k_vol_result){.rx_challenge=1,.rx_short=1,.rx_unmeasured=1};
    tcp16_measured(s,t,s->now_ms);
    CHECK(h->count==2 && !h->rows[1].stall && !t16_next(h,wall_s(s,s->now_ms)+T16_RETRY+1));
    d2k_sched_free(s);
}

static void tcp16_order_cases(void) {
    d2k_cat_plan plan={.proto="tls",.text="line-approved",.enabled=1};
    uint8_t wire[D2K_PLAN_ID_LEN];
    plan_ident(plan.text,plan.id,sizeof plan.id,wire);
    d2k_cat_binding bd={.enabled=1,.level=3,.family=4,.transport=6,.shape=1,
        .verified_by=D2K_VERBY_PROBE,.budget=D2K_CAT_BUDGET_PASSED};
    strcpy(bd.kind,"name"); strcpy(bd.target,"old.example.org"); strcpy(bd.plan_id,plan.id);
    d2k_cat_box box={.plans=&plan,.n_plans=1,.binds=&bd,.n_binds=1};
    strcpy(box.id,"source");
    d2k_catalog cat={.boxes=&box,.n_boxes=1};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    t16_history *h=tcp16_fixture(s);
    task *t=fixture(s);
    strcpy(t->name,bd.target); strcpy(t->ip,"93.184.216.11");
    t->trigger_shape=D2K_SHAPE_MODERN; t->tcp16_generation=h->generation[0];
    t->vol_done=1; t->vol_port=443; strcpy(t->vol_ip,t->ip);
    t->trigger_code=D2K_SUSPECT_TCP_STALL;
    t->vol=t->vol_measured=(d2k_vol_result){.rx_cut=1,.rx_at_kb=17};
    t->ver=(d2k_ver_result){.level=D2K_VER_APPLICATION,.body_complete=1,
        .name_ok=1,.status=200,.budget=D2K_BUDGET_PASSED,.fd=-1};
    tcp16_measured(s,t,s->now_ms);
    CHECK(h->count==1 && h->rows[0].stall && h->rows[0].rx_cut);
    tcp16_verified(s,t,plan.id,s->now_ms);
    CHECK(!h->rows[0].confirmed);
    t->ver_ok=1; t->partial_finishing=1;
    tcp16_verified(s,t,plan.id,s->now_ms);
    CHECK(!h->rows[0].confirmed);
    t->partial_finishing=0; t->ver.status=403;
    tcp16_verified(s,t,plan.id,s->now_ms);
    CHECK(!h->rows[0].confirmed);
    t->ver.status=200;
    tcp16_verified(s,t,plan.id,s->now_ms);
    CHECK(h->rows[0].confirmed && !strcmp(h->rows[0].plan,plan.id));
    strcpy(t->ip,"93.184.216.99"); strcpy(t->name,"fresh.example.net");
    t->fp=(d2k_cat_fp){.method=D2K_FP_METHOD,.n_sig=1};
    strcpy(t->fp.sig[0].kind,"rx-volume"); t->fp.sig[0].volume=17;
    t->ver_ok=0;
    CHECK(known_plans(s,t)==1 && !strcmp(t->plans[0],plan.text) &&
          !strcmp(t->plan_boxes[0],box.id) && !s->confirms && !cat.revision);
    CHECK(!known_plans(s,t)); /* the next trial cannot repeat the same text */
    t->n_tried=0;
    t->ech_offer=1; CHECK(!known_plans(s,t)); t->ech_offer=0;
    t->vol.rx_cut=0; t->vol.verdict=D2K_VOL_CUT;
    CHECK(!known_plans(s,t));
    t->vol.rx_cut=1;
    bd.recheck_since=1; CHECK(!known_plans(s,t)); bd.recheck_since=0;
    bd.enabled=0; CHECK(!known_plans(s,t)); bd.enabled=1;
    bd.budget=D2K_CAT_BUDGET_CUT; CHECK(!known_plans(s,t)); bd.budget=D2K_CAT_BUDGET_PASSED;
    strcpy(t->ip,"93.184.217.99"); CHECK(!known_plans(s,t));
    strcpy(t->ip,"93.184.216.99");
    t16_lines(h,102,601); t16_lines(h,101,601);
    CHECK(!known_plans(s,t)); /* job from an earlier generation */
    t->tcp16_generation=h->generation[0];
    CHECK(known_plans(s,t)==1);
    CHECK(cat.n_boxes==1 && box.n_binds==1 && !strcmp(bd.target,"old.example.org"));
    d2k_sched_free(s);
}

/* A second connection can announce ECH or try another address. Neither
 * changes what a short, complete response measured on the first endpoint. */
static void late_close_repeat(int rotate) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    t16_history *h=tcp16_fixture(s);
    task *t=fixture(s);
    t->family=rotate?6:4;
    t->tcp16_generation=h->generation[t->family==6];
    strcpy(t->ip,rotate?"2606:4700::11":"93.184.216.11");
    t->trigger_shape=D2K_SHAPE_MODERN;
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    t->trigger_planned=rotate==1?D2K_LINK_PLANNED_YES:D2K_LINK_PLANNED_NO;
    t->vol.rx_short=1;
    d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=6,.family=t->family,
        .client_shape=t->trigger_shape,.client_side=D2K_CLIENT_SIDE_HIGH,
        .planned=t->trigger_planned,.high_port=43110,.low_port=443,.code=t->trigger_code};
    strcpy(e.name,t->name);
    inet_pton(rotate?AF_INET6:AF_INET,t->ip,e.low_ip);
    inet_pton(rotate?AF_INET6:AF_INET,rotate?"fd00::2":"192.168.1.20",e.high_ip);
    if(rotate==1) {
        t->trigger_binding=e.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,
            .family=t->family,.shape=t->trigger_shape,.epoch={1},.generation=31};
        strcpy(t->trigger_executed_plan,"first");
        memcpy(e.plan_id,"first",5);
        e.execution_id=123;
    }
    cooldown_record(s,t,3);
    t->state=T_RESTING;
    int64_t left=0;
    CHECK(cooldown_blocks(s,e.name,6,e.family,e.code,&e,&left) && left==600000);
    if(!rotate) {
        d2k_ev offer=e;
        offer.high_port++;
        offer.kind=D2K_EV_SHAPE;
        CHECK(!retry_offer(e.name,144,offer.shape,sizeof offer.shape,&offer.shape_len));
        d2k_sched_event(s,&offer);
        CHECK(s->ech_inputs[0].len==offer.shape_len);
        offer.client_shape=D2K_LINK_SHAPE_ECH_TCP;
        CHECK(!cooldown_blocks(s,e.name,6,4,e.code,&offer,NULL));
    } else {
        s->now_ms+=333000;
        strcpy(t->ip,"2606:4700::12");
        e.low_ip[15]++;
        CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&e,NULL));
        cooldown_record(s,t,3);
        e.low_ip[15]--;
    }
    s->now_ms+=rotate?187000:520000;
    e.high_port+=5;
    CHECK(cooldown_blocks(s,e.name,6,e.family,e.code,&e,&left) && left==80000);
    CHECK(!cooldown_blocks(s,e.name,6,e.family,D2K_SUSPECT_RST,&e,NULL));
    CHECK(!cooldown_blocks(s,"neighbour.example",6,e.family,e.code,&e,NULL));
    d2k_ev fresh=e;
    fresh.code=D2K_SUSPECT_LATE_SILENCE;fresh.num=1;
    CHECK(!cooldown_blocks(s,e.name,6,e.family,fresh.code,&fresh,NULL));
    fresh=e;fresh.low_port=8443;
    CHECK(!cooldown_blocks(s,e.name,6,e.family,fresh.code,&fresh,NULL));
    fresh=e;fresh.client_shape=D2K_SHAPE_LEGACY;
    CHECK(!cooldown_blocks(s,e.name,6,e.family,fresh.code,&fresh,NULL));
    if(rotate) {
        fresh=e;fresh.low_ip[15]+=2;
        CHECK(!cooldown_blocks(s,e.name,6,e.family,e.code,&fresh,NULL));
        fresh=e;fresh.planned=D2K_LINK_PLANNED_UNKNOWN;
        CHECK(!cooldown_blocks(s,e.name,6,e.family,e.code,&fresh,NULL));
        fresh=e;fresh.code=D2K_SUSPECT_TCP_STALL;
        CHECK(!cooldown_blocks(s,e.name,6,e.family,fresh.code,&fresh,NULL));
        if(rotate==1) {
            fresh=e;fresh.execution_binding.generation++;
            CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&fresh,NULL));
            fresh=e;fresh.execution_binding.epoch[0]++;
            CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&fresh,NULL));
            fresh=e;fresh.plan_id[0]='x';
            CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&fresh,NULL));
            fresh=e;fresh.trial_id[0]=2;
            CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&fresh,NULL));
        }
    }
    if(rotate==2) {
        /* A saved endpoint can never displace a live primary entry. */
        for(size_t i=0;i<SCHED_COOLDOWN_SLOTS;i++) {
            target_cooldown *c=&s->cooldowns[i];
            if(c->used)continue;
            c->used=1; c->until_ms=s->now_ms+1; c->challenge=i%2;
        }
        target_cooldown *victim=cooldown_victim(s);
        CHECK(victim && victim->late_saved && !strcmp(victim->ip,"2606:4700::11"));
        cooldown_clear(s,e.name,6,6);
        for(size_t i=0;i<SCHED_COOLDOWN_SLOTS;i++)
            CHECK(!s->cooldowns[i].used || strcmp(s->cooldowns[i].name,e.name));
        cooldown_record(s,t,3);
    }
    s->now_ms+=80000;
    CHECK(!cooldown_blocks(s,e.name,6,e.family,e.code,&e,NULL));
    if(rotate) {
        e.low_ip[15]++;
        CHECK(cooldown_blocks(s,e.name,6,6,e.code,&e,&left) && left==(rotate==1?333000:520000));
        t16_lines(h,101,602);
        CHECK(!cooldown_blocks(s,e.name,6,6,e.code,&e,NULL));
    }
    d2k_sched_free(s);
}

static void tcp16_cooldown_cases(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    t16_history *h=tcp16_fixture(s);
    task *t=fixture(s);
    t->tcp16_generation=h->generation[0];
    strcpy(t->ip,"93.184.216.11");
    t->trigger_shape=D2K_SHAPE_MODERN; t->trigger_code=D2K_SUSPECT_TCP_STALL;
    t->vol.rx_cut=1; t->vol.rx_at_kb=17;
    d2k_ev ev={.kind=D2K_EV_SUSPECT,.transport=6,.family=4,.client_side=D2K_CLIENT_SIDE_HIGH,
        .client_shape=D2K_SHAPE_MODERN,.high_port=41844,.low_port=443,.code=D2K_SUSPECT_TCP_STALL};
    inet_pton(AF_INET,t->ip,ev.low_ip);
    inet_pton(AF_INET,"192.168.1.20",ev.high_ip);
    cooldown_record(s,t,2);
    CHECK(cooldown_blocks(s,t->name,6,4,ev.code,&ev,NULL));
    ev.low_ip[3]++;
    CHECK(!cooldown_blocks(s,t->name,6,4,ev.code,&ev,NULL));
    ev.low_ip[3]--; ev.client_shape=D2K_LINK_SHAPE_ECH_TCP;
    CHECK(!cooldown_blocks(s,t->name,6,4,ev.code,&ev,NULL));
    ev.client_shape=1; t16_lines(h,102,601);
    CHECK(!cooldown_blocks(s,t->name,6,4,ev.code,&ev,NULL));
    cooldown_record(s,t,1); /* challenge stays origin-scoped */
    ev.low_ip[3]++;
    CHECK(cooldown_blocks(s,t->name,6,4,ev.code,&ev,NULL));
    d2k_sched_free(s);
}

int main(void) {
    early_tcp_client_wait_cases();
    early_tcp_candidate_cases();
    for(int i=0;i<3;i++)late_close_repeat(i);
    tcp16_storage_cases();
    tcp16_cooldown_cases();
    tcp16_ordinary_close_cases();
    tcp16_order_cases();
    tcp16_background_cases();
    tcp16_passive_cases();
    snapshot_volume_reuse();
    cached_client_form();
    parallel_client_forms();
    ordinary_client_form();
    local_plan_order();
    quic_incomplete_summary();
    split_forms();
    late_quic_plan();
    for(int first=0;first<=12;first++)bound_h3_stall(first);
    {
        d2k_ev e={.transport=17,.family=4,.low_port=50004,.high_port=40200};
        inet_pton(AF_INET,"192.0.2.1",e.low_ip);
        inet_pton(AF_INET,"192.168.1.67",e.high_ip);
        CHECK(server_is_low(&e) && !local_measurement_target(&e));
        e.client_side=D2K_CLIENT_SIDE_LOW;
        CHECK(!server_is_low(&e) && local_measurement_target(&e));
        e.client_side=0;
        inet_pton(AF_INET,"10.1.2.3",e.low_ip);
        CHECK(local_measurement_target(&e));
        inet_pton(AF_INET,"192.0.2.1",e.high_ip);
        e.low_port=40200; e.high_port=50004;
        CHECK(!server_is_low(&e) && !local_measurement_target(&e));
    }
    survey_resume_cases();
    quic_family_evidence();
    early_planned_reset();
    idle_dns_evidence();
    tcp_question_resume();
    parallel_admission();
    parallel_properties_admission();
    known_plan_wakes_idle_controller();
    snapshot_known_plan();
    snapshot_address_candidate();
    quic_silent_reconsider();
    cold_h3_reuse();
    h3_name_roundtrip();
    for(int mode=0;mode<=14;mode++)stalled_multi_case(mode);
    stalled_profile(H3_INSTALLED);
    stalled_profile(H3_COLD_CUT);
    stalled_profile(H3_HANDSHAKE_ONLY);
    late_https_reuse_scope();
    for(int mode=0;mode<4;mode++)repeated_quic_case(mode);
    fin_and_probe_alert();
    queued_late_observation();
    planned_late_watch();
    planned_close_verify();
    client_packet_boundary();
    for(int i=PRIORITY_LATE;i<=PRIORITY_LATE_DROP;i++)client_retry_during_probe(i);
    client_close_sample();
    client_recovery_clock();
    for(int grease=0;grease<=1;grease++) {
        for(int repeat=0;repeat<=3;repeat++)
            client_after_cut(repeat,grease,D2K_SUSPECT_RST_AFTER_APP);
        client_after_cut(0,grease,D2K_SUSPECT_FIN_RETRY);
        client_after_cut(1,grease,D2K_SUSPECT_FIN_RETRY);
    }
    missing_https_resource();
    cold_start_resource_boundary();
    alert_ladder_cases();
    repeated_form_alert();
    raw_snapshot_origin();
    client_snapshot_cases();
    quic_delayed_stall();
    quic_ech_watched_endpoint();
    quic_public_after_replay();
    quic_address_history();
    quic_cached_before_launch();
    quic_silent_verification();
    late_execution_case(0);late_execution_case(1);
    queue_event_time();
    queue_wakeup_and_address_report();
    CHECK(!name_hard_excluded("seasonvar.ru"));
    CHECK(!name_hard_excluded("www.seasonvar.ru"));
    CHECK(!name_hard_excluded("fastpic.ru"));
    CHECK(!name_hard_excluded("I.FASTPIC.RU."));
    CHECK(!name_hard_excluded("google.ru"));
    CHECK(!name_hard_excluded("www.google.ru"));
    CHECK(name_hard_excluded("notgoogle.ru"));
    CHECK(name_hard_excluded("google.ru.example.ru"));
    CHECK(name_hard_excluded("app.avito.ru."));
    CHECK(name_hard_excluded("tanki.su"));
    CHECK(name_hard_excluded("CDN.KORABLI.SU."));
    CHECK(name_hard_excluded("example.su"));
    CHECK(!name_hard_excluded("example.notsu"));
    CHECK(!name_hard_excluded("tanki.su.example"));
    CHECK(name_hard_excluded("lesta.pw"));
    CHECK(name_hard_excluded("Login.Lesta.PW."));
    CHECK(!name_hard_excluded("notlesta.pw"));
    CHECK(!name_hard_excluded("lesta.pw.example"));
    CHECK(!name_hard_excluded("example.pw"));
    CHECK(name_hard_excluded("site.moscow"));
    CHECK(name_hard_excluded("site.xn--80adxhks"));
    CHECK(name_hard_excluded("tbank-online.com"));
    CHECK(name_hard_excluded("www.tbank-online.com"));
    CHECK(name_hard_excluded("Login.WWW.TBANK-ONLINE.COM."));
    CHECK(!name_hard_excluded("nottbank-online.com"));
    CHECK(!name_hard_excluded("tbank-online.com.example"));
    CHECK(!name_hard_excluded("tbank-online.comx"));
    CHECK(name_hard_excluded("ozonusercontent.com"));
    CHECK(name_hard_excluded("CDN.OZONUSERCONTENT.COM."));
    CHECK(!name_hard_excluded("notozonusercontent.com"));
    CHECK(!name_hard_excluded("ozonusercontent.com.example"));
    CHECK(!name_hard_excluded("site.notmoscow"));
    CHECK(!name_hard_excluded("site.xn--d1acj3b"));
    CHECK(!name_hard_excluded("20.img.avito.st"));
    CHECK(name_hard_excluded("okko.tv"));
    CHECK(name_hard_excluded("Video.CDN.OKKO.TV."));
    CHECK(name_hard_excluded("www.okko.tv"));
    CHECK(!name_hard_excluded("notokko.tv"));
    CHECK(!name_hard_excluded("okko.tv.example"));
    CHECK(!name_hard_excluded("okko.tvx"));
    queued_udp_endpoints();
    pending_udp_answer();
    pending_udp_pair();
    same_server_udp_flows();
    udp_after_reply();
    udp_startup_burst();
    deferred_udp_flows();
    udp_endpoint_admission();
    busy_udp_endpoint();
    udp_overflow_order();
    overflow_pair();
    overflow_targets();
    overflow_independent_clients();
    mixed_udp_overflow();
    game_flow_report();
    unknown_udp_endpoint();
    plan_news_scope();
    short_cdn_reply();
    challenge_client_trial();
    short_probe_then_late_repeat();
    client_cut_after_clear_handshake(0, 1861, 403, 503, 1, 0);
    client_cut_after_clear_handshake(0, 13, 200, 403, 1, 0);
    client_cut_after_clear_handshake(1, 450, 403, 403, 0, 0);
    client_cut_after_clear_handshake(0, 9, 404, 404, 1, 1);
    client_cut_after_clear_handshake(0, 9, 404, 403, 1, 0);
    client_cut_after_clear_handshake(0, 111, 403, 403, 1, 1);
    client_cut_after_clear_handshake(1, 111, 403, 403, 1, 1);
    synthesis_worker_measures_identity();
    synthesis_candidate_opens_rx_ladder();
    failed_synthesis_waits_for_new_own_plan();
    installed_family_skips_plan_news();
    ipv6_late_silence_checks_verified_ipv4();
    silent_http_log();
    refusal_context();
    retry_http_after_tls();
    retry_keeps_client_context(0);
    retry_keeps_client_context(1);
    failed_http_is_not_a_direct_success();
    direct_cooldown_is_endpoint_local();
    measurement_timeout_does_not_cooldown();
    retry_remembers_failed_plans(1, 0);
    retry_remembers_failed_plans(8, 0);
    retry_remembers_failed_plans(0, 1);
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    d2k_sched_diagnostics(s,diag_observe,NULL);
    task diag_task={0};diag_task.report_id=999;
    search_report(s,&diag_task,10,"failed","none","кандидаты кончились, ни один не подтверждён зондом");
    search_report(s,&diag_task,11,"failed","none","кандидаты кончились, ни один не подтверждён зондом");
    CHECK(diag_calls==1); /* observation independent of human log; exactly once */
    d2k_sched_diagnostics(s,NULL,NULL);

    CHECK(s != NULL);
    if (!s) return 1;
    synthesis_continuation_lifetime(s);
    synthesis_resume_launch(s);
    synthesis_owned_results(s);
    synthesis_missing_owner_cannot_confirm(s);
    d2k_sched_set_say(s, collect, NULL);
    {
        task *t=fixture(s);
        t->next_plan=t->n_plans=1;
        strcpy(t->plans[0],"d2k-plan 1 5\nproto tcp tls\n");
        t->vol.rx_cut=1;t->vol.rx_at_kb=4526;
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=404;
        t->ver.body_complete=1;t->ver_ok=1;t->ver.budget=D2K_BUDGET_PASSED;
        verify_confirm(s,t,1000);
        CHECK(strstr(rows,"outcome=inconclusive") && !strstr(rows,"outcome=probe-confirmed"));
        CHECK(!cat.n_boxes && t->state==T_FREE);
        task_reset(s,t);
    }
    synthesis_retirement_feedback(s);
    d2k_sched_set_say(s, collect, NULL);
    exact_program_candidate(s);
    doh_service_gate(s);
    doh_transport_confirmation();
    protocol_response_reaches_application(s);
    protocol_response_http_context(s);
    rx_short_reports_only_final_cumulative(s);
    {
        task *q = fixture(s);
        q->report_id = 42; q->family = 6;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, q->name, q->trig,
              sizeof q->trig, &q->trig_len) == 0);
        d2k_vres result = {.verdict = D2K_V_OPAQUE, .have_arm = 1};
        result.arm.badsum = 1;
        result.arm_input.trigger_len = q->trig_len;
        strcpy(result.arm_name, "badsum"); strcpy(result.arm_path, "свойство");
        verdict_to_plans(s, q, &result);
        CHECK(q->n_plans > 0);
        CHECK(strstr(rows, "НАЙДЕН замером (путь: свойство) search=42 protocol=tcp family=6") != NULL);
        task_reset(s, q);
    }
    challenge_exclusions_survive_cache_eviction(s);
    tx_ladder_requires_volume_proof(0);
    tx_ladder_requires_volume_proof(1);
    ech_witness_challenge_is_transport_proof(s);
    ech_witness_body_cut_is_rx_cut(s);
    ech_witness_reader_limit(s);
    for (int mode = 0; mode < 3; mode++) ech_challenge_witness(s, mode);
    for (int mode = 0; mode < 2; mode++) verify_reselects_witness(s, mode);
    tx_cut_opens_white_ladder(s, 1);
    tx_cut_opens_white_ladder(s, 0);
    for(int ladder=0;ladder<2;ladder++) {
        task *q=fixture(s);q->transport=17;q->arm.original=1;q->arm_ready=1;
        q->arm.kind=ladder?D2K_QA_COPIES:D2K_QA_UDPLEN;
        q->arm.strategy=ladder?D2K_QS_LADDER:D2K_QS_LENGTH;
        if(ladder){q->arm.bytes[0]=0x40;q->arm.len=1;q->arm.copies=1;}
        else q->arm.udplen=D2K_QUIC_LENGTH_INCREMENT;
        d2k_vres result={.verdict=D2K_V_OPAQUE};
        verdict_to_plans(s,q,&result);CHECK(q->n_plans==1);
        q->next_plan=1;
        CHECK(!strcmp(candidate_path(q),ladder?"перебор":"свойство"));
        search_report(s,q,900,"probe-confirmed",NULL,
                      "кандидат подтверждён собственным зондом на проводе");
        CHECK(strstr(rows,ladder?"path=fallback":"path=property"));
    }
    const char *synthesis_paths[]={"composition","fallback","составной"};
    for(size_t i=0;i<sizeof synthesis_paths/sizeof synthesis_paths[0];i++) {
        task *q=fixture(s);q->n_plans=q->next_plan=1;
        strcpy(q->plans[0],"synthesized candidate");
        q->arm_hash=fnv1a(q->plans[0]);
        snprintf(q->arm_path,sizeof q->arm_path,"%s",synthesis_paths[i]);
        search_report(s,q,900,"probe-confirmed",NULL,"own application receipt");
        char expected[64];snprintf(expected,sizeof expected,"path=%s",i==2?"composition":synthesis_paths[i]);
        CHECK(strstr(rows,expected));
    }
    task *t = fixture(s);
    t->probes=6;t->ask_probes=3;
    t->vol.rx_cut=t->vol.rx_from_client=1;t->vol.rx_at_kb=27;t->vol.rx_alert=10;
    search_report(s,t,900,"failed",NULL,"unconfirmed");
    CHECK(strstr(rows,"probe_units=9 ") && strstr(rows,"ask_units=3 task_units=6 "));
    CHECK(strstr(rows,"rx_source=client rx_kb=27 probe_alert=10 "));
    CHECK(strstr(rows," plan=- why=unconfirmed"));
    CHECK(!strstr(rows,"quic_proof="));
    t=fixture(s);t->vol.rx_cut=t->vol.rx_silent_after_handshake=1;
    search_report(s,t,900,"failed",NULL,"unconfirmed");
    CHECK(strstr(rows,"rx_source=no-headers rx_kb=- "));
    t=fixture(s);
    /* Real launch → pthread_create failure → reset used to lose the report. */
    CHECK(launch_task(s, t) == 0);
    CHECK(strstr(rows, "итог поиска:") != NULL);
    CHECK(strstr(rows, "elapsed_ms=800 queue_ms=150") != NULL);
    /* Строка журнала несёт причину итога и идентичность решения: без них
       «own-plan подтверждён» по одиннадцати именам не сверить с каталогом. */
    CHECK(strstr(rows, "why=") != NULL);
    CHECK(strstr(rows, "box=") != NULL && strstr(rows, "plan=") != NULL);

    t = fixture(s);
    task_done(s, t); /* cancellation while requeued, without launch */
    CHECK(strstr(rows, "elapsed_ms=800 queue_ms=150") != NULL);

    t = fixture(s);
    t->state = T_VOICE_MEASURE; t->transport = 17;
    t->voice_res.verdict = D2K_VOICE_CLEAR;
    voice_finish_measure(s, t, s->now_ms);
    CHECK(strstr(rows, "outcome=probe-direct path=direct") != NULL);
    CHECK(strstr(rows, "outcome=failed") == NULL);

    t = fixture(s);
    t->state = T_VOICE_MEASURE; t->transport = 17;
    t->voice_res.verdict = D2K_VOICE_CLEAR;
    t->voice_known_prefix_valid = 1;
    voice_finish_measure(s, t, s->now_ms);
    CHECK(strstr(rows, "outcome=probe-clear path=unknown") != NULL);
    CHECK(strstr(rows, "path=own-plan") == NULL);

    t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->res.verdict = D2K_V_CLEAR; t->vol.rx_cut = 0;
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=failed") == NULL);

    /* Поле 17.10.2026, LR-rx8-1, rua.gr: позднее закрытие, исходящая лестница
       оборвалась (~19 КБ), RX-проба ничего не измерила (ответ встал на 4,5 КБ).
       Доказанный обрыв лестницы пустым RX не отменяется: поиск продолжается,
       а не уходит в «не подтвердилось» и покой на 10 минут. */
    t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->res.verdict = D2K_V_INCONCLUSIVE;
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19; t->vol.rx_cut = 0;
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "позднее закрытие не подтвердилось") == NULL);
    CHECK(strstr(rows, "исходящая лестница оборвалась около 19 КБ") != NULL);
    CHECK(strstr(rows, "пакетный бюджет потока: identity") == NULL);
    if (fails) fprintf(stderr, "%s\n", rows);
    task_reset(s, t);

    /* Поле 19.10.2026, mailsuite.com: подозрение позднего обрыва,
       базовый вопрос рукопожатия CLEAR, а RX-проба не измерена (rx_unmeasured).
       Неизмеренный объём не должен становиться probe-direct. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.rx_unmeasured = 1; t->vol.rx_cut = 0; t->vol.verdict = D2K_VOL_UNREACHABLE;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=probe-direct") == NULL);
    CHECK(strstr(rows, "объём ответа измерить не удалось; прямой замер не подтверждён") != NULL);
    task_reset(s, t);

    /* Доказанный TX-обрыв (D2K_VOL_CUT) имеет строгий приоритет над rx_unmeasured */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.rx_unmeasured = 1; t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 16;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive") == NULL);
    CHECK(strstr(rows, "объём ответа измерить не удалось") == NULL);
    task_reset(s, t);

    /* Полный не-2xx ответ выше полосы (напр. 403 на 20 КБ) при позднем обрыве:
       рукопожатие CLEAR, TX PASSED, rx_direct_complete = 0.
       Не должен давать probe-direct и не должен стирать привязку. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.verdict = D2K_VOL_PASSED;
    t->vol.rx_cut = 0; t->vol.rx_short = 0; t->vol.rx_unmeasured = 0; t->vol.rx_direct_complete = 0;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=probe-direct") == NULL);
    CHECK(strstr(rows, "прямой ответ не подтвердил прикладной успех; прямой замер не подтверждён") != NULL);
    task_reset(s, t);

    /* Полный 2xx ответ (rx_direct_complete = 1) при позднем обрыве:
       рукопожатие CLEAR, TX PASSED -> probe-direct. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.verdict = D2K_VOL_PASSED;
    t->vol.rx_direct_complete = 1;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=probe-direct path=direct") != NULL);
    task_reset(s, t);

    /* Машинный флаг dial_deadline (истёк срок подключения, d2k_dial_deadline_err):
       FLAKY + dial_deadline=1 даёт исход outcome=unknown path=none ("замер не состоялся").
       FLAKY + dial_deadline=0 даёт исход outcome=inconclusive path=none даже с тем же текстом reason. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6;
    t->res_ready = 1; t->res.verdict = D2K_V_FLAKY; t->res.dial_deadline = 1;
    snprintf(t->res.reason, sizeof t->res.reason, "наш срок на подключение 6000 мс истёк — замер не состоялся");
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=unknown path=none") != NULL);
    CHECK(strstr(rows, "замер не состоялся: зонд не установил TCP") != NULL);
    task_reset(s, t);

    /* Тот же текст без машинного флага не имитирует этот исход: машинный признак, а не строка. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6;
    t->res_ready = 1; t->res.verdict = D2K_V_FLAKY; t->res.dial_deadline = 0;
    snprintf(t->res.reason, sizeof t->res.reason, "наш срок на подключение 6000 мс истёк — замер не состоялся");
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=unknown") == NULL);
    CHECK(strstr(rows, "замер не состоялся: зонд не установил TCP") == NULL);
    task_reset(s, t);

    /* ЗАДАЧА 26, П.3: ДОКАЗАННЫЙ ПУТЬ ПЕРЕЖИВАЕТ ЭПИЗОД. Поле 12.10.2026,
       style.sndcdn.com: обрыв доказывает повтор зонда по /css/soehne-*.css, а
       следующий эпизод снова просил «/» и получал завершённый 403 на 243
       байта — измерения не было, цель уходила в покой. Сохранённый
       ДОКАЗАННЫЙ путь обязан идти первым и не вытесняться более поздней
       HTML-подсказкой того же имени: подсказка — только упоминание, а здесь
       обрыв ИЗМЕРЕН. */
    {
        const char *name = "style.cdn-vol.test";
        t = fixture(s);
        snprintf(t->ip, sizeof t->ip, "8.8.8.8");
        snprintf(t->name, sizeof t->name, "%s", name);
        t->port = 443; t->transport = 6; t->family = 4;
        t->state = T_ASKING; t->res_ready = 1; t->rx_volume_only = 1;
        t->res.verdict = D2K_V_CLEAR;
        t->vol.rx_cut = 1; t->vol.rx_at_kb = 15; t->vol.rx_compressed_complete = 1;
        snprintf(t->vol.measured_path, sizeof t->vol.measured_path, "/css/soehne-web.css");
        snprintf(t->measure_path, sizeof t->measure_path, "/css/soehne-web.css");
        s->sync_pending = 0;
        (void)d2k_sched_tick(s, 900); /* главный поток разбирает исход замера */
        /* Ни подсказок, ни подтверждённой привязки: единственное, что известно
           об этом имени, — доказанный обрыв на названном пути. Начинать заново
           с «/» значит выбросить измерение. */
        task *again = fixture(s);
        snprintf(again->ip, sizeof again->ip, "8.8.8.8");
        snprintf(again->name, sizeof again->name, "%s", name);
        again->port = 443; again->transport = 6; again->family = 4;
        select_resource_path(s, again);
        CHECK(!strcmp(again->measure_path, "/css/soehne-web.css"));
        if (strcmp(again->measure_path, "/css/soehne-web.css"))
            fprintf(stderr, "без подсказок эпизод спрашивает \"%s\" (пусто — «/») "
                            "вместо доказанного /css/soehne-web.css\n", again->measure_path);
        /* Позже HTML соседнего хоста назвал этот же хост другим ресурсом. */
        d2k_resource hint;
        memset(&hint, 0, sizeof hint);
        snprintf(hint.host, sizeof hint.host, "%s", name);
        snprintf(hint.path, sizeof hint.path, "/mentioned/only.css");
        remember_resources(s, &hint, 1);
        /* Следующий эпизод того же имени. */
        task *next = fixture(s);
        snprintf(next->ip, sizeof next->ip, "8.8.8.8");
        snprintf(next->name, sizeof next->name, "%s", name);
        next->port = 443; next->transport = 6; next->family = 4;
        select_resource_path(s, next);
        CHECK(!strcmp(next->measure_path, "/css/soehne-web.css"));
        if (strcmp(next->measure_path, "/css/soehne-web.css"))
            fprintf(stderr, "следующий эпизод спрашивает \"%s\" вместо "
                            "доказанного /css/soehne-web.css\n", next->measure_path);
    }

    /* ЗАДАЧА 26, П.4: ПОДСКАЗКА ИЗ ПАМЯТИ ПЛАНИРОВЩИКА. Хост, отдающий 403/401
       на любой путь, подсказку о своих ресурсах не даёт НИКОГДА: verify.c
       собирает их только из завершённого 2xx text/html. Значит путь берётся из
       уже наблюдавшихся по этой цели — здесь свидетель привязки (/witness.css)
       успел устареть и тоже ничего не измерил, а в памяти лежит ресурс
       /observed.css, увиденный в чужом HTML. Один повтор по названной причине
       «мерить было нечем», только наблюдавшийся путь, и тот же
       d2k_resource_path_ok. */
    {
        const char *name = "assets.cdn-vol.test";
        cat.boxes = calloc(1, sizeof *cat.boxes);
        CHECK(cat.boxes != NULL);
        if (cat.boxes) {
            cat.n_boxes = 1;
            snprintf(cat.boxes[0].id, sizeof cat.boxes[0].id, "box-vol-26");
            cat.boxes[0].binds = calloc(1, sizeof *cat.boxes[0].binds);
            CHECK(cat.boxes[0].binds != NULL);
            cat.boxes[0].n_binds = cat.boxes[0].binds ? 1 : 0;
        }
        if (cat.n_boxes && cat.boxes[0].n_binds) {
            d2k_cat_binding *bd = &cat.boxes[0].binds[0];
            snprintf(bd->kind, sizeof bd->kind, "name");
            snprintf(bd->target, sizeof bd->target, "%s", name);
            snprintf(bd->plan_id, sizeof bd->plan_id, "00000000000000000000000000000026");
            snprintf(bd->probe_path, sizeof bd->probe_path, "/witness.css");
            bd->level = 3; bd->enabled = 1; bd->confirmed = 100;
            bd->transport = 6; bd->family = 4; bd->shape = (uint8_t)D2K_SHAPE_MODERN;
        }
        d2k_resource seen;
        memset(&seen, 0, sizeof seen);
        snprintf(seen.host, sizeof seen.host, "%s", name);
        snprintf(seen.path, sizeof seen.path, "/observed.css");
        remember_resources(s, &seen, 1);
        t = fixture(s);
        snprintf(t->ip, sizeof t->ip, "8.8.8.8");
        snprintf(t->name, sizeof t->name, "%s", name);
        t->port = 443; t->transport = 6; t->family = 4;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, name, t->trig,
                                     sizeof t->trig, &t->trig_len) == 0);
        select_resource_path(s, t);
        CHECK(!strcmp(t->measure_path, "/witness.css"));
        if (cat.n_boxes && cat.boxes[0].n_binds) {
            d2k_cat_binding *saved = &cat.boxes[0].binds[0];
            strcpy(saved->probe_path, "/opensearch.xml");
            saved->budget = D2K_CAT_BUDGET_PASSED;
            select_resource_path(s,t);
            CHECK(!strcmp(t->measure_path, "/observed.css"));
            CHECK(!strcmp(t->measure_alt, "/opensearch.xml"));
            CHECK(!strcmp(saved->probe_path, "/opensearch.xml"));
            saved->budget = D2K_CAT_BUDGET_CUT;
            select_resource_path(s,t);
            CHECK(!strcmp(t->measure_path, "/opensearch.xml"));
            CHECK(!strcmp(t->measure_alt, "/observed.css"));
            saved->budget = 0;
            strcpy(saved->probe_path, "/witness.css");
            select_resource_path(s,t);
        }
        d2k_sched_vol_path_hook = stub_vol_path;
        d2k_sched_vol_hook = stub_vol_root;
        vol_cut_path = "/observed.css";
        vol_asks = 0;
        d2k_hello trig = {0};
        trig.bytes = t->trig; trig.len = t->trig_len;
        vol_challenge_path="/witness.css";
        worker_volume(s,t,trig);
        CHECK(vol_asks==1 && !t->vol.rx_cut && t->vol.rx_challenge && t->vol.rx_unmeasured);
        vol_asks=0; t->vol_done=0;
        vol_challenge_path="/observed.css";
        worker_volume(s,t,trig);
        CHECK(vol_asks==2 && t->vol.rx_challenge && t->vol.rx_unmeasured && !t->vol.rx_short);
        CHECK(!t->vol.rx_cut && !strcmp(t->measure_path,"/witness.css") &&
              strstr(t->vol.rx_reason,"3251/5164") && !t->vol.measured_path[0]);
        vol_asks=0; t->vol_done=0;
        vol_challenge_path=NULL;
        /* #86. A silent control cannot displace an observed resource on
           which an independent pair actually reproduced the partial body. */
        vol_silent_path="/witness.css";
        worker_volume(s,t,trig);
        CHECK(vol_asks==2 && t->vol.rx_cut && !t->vol.rx_silent_after_handshake &&
              t->vol.rx_at_kb==15 && !strcmp(t->measure_path,"/observed.css") &&
              t->measure_range==24576);
        vol_asks=0;t->vol_done=0;
        strcpy(t->measure_path,"/witness.css");
        vol_cut_path=NULL;
        worker_volume(s,t,trig);
        CHECK(vol_asks==2 && t->vol.rx_cut && t->vol.rx_silent_after_handshake &&
              !strcmp(t->measure_path,"/witness.css") && !t->vol.rx_short);
        vol_asks=0;t->vol_done=0;
        vol_silent_path="/observed.css";
        worker_volume(s,t,trig);
        CHECK(vol_asks==2 && t->vol.rx_short && !t->vol.rx_cut &&
              !strcmp(t->measure_path,"/witness.css"));
        vol_asks=0;t->vol_done=0;
        vol_silent_path=NULL;vol_cut_path="/observed.css";
        strcpy(t->measure_path,"/witness.css");
        worker_volume(s, t, trig);
        CHECK(vol_asks == 2 && !strcmp(vol_asked[0], "/witness.css") &&
              !strcmp(vol_asked[1], "/observed.css"));
        CHECK(t->vol.rx_cut && !strcmp(t->measure_path, "/observed.css"));
        if (vol_asks != 2 || !t->vol.rx_cut)
            fprintf(stderr, "замеров %d (первый \"%s\", второй \"%s\"), rx_cut=%d, "
                            "путь кандидата \"%s\"\n",
                    vol_asks, vol_asked[0], vol_asks > 1 ? vol_asked[1] : "-",
                    t->vol.rx_cut, t->measure_path);
        d2k_sched_vol_path_hook = d2k_volume_probe_path;
        d2k_sched_vol_hook = d2k_volume_probe;
        vol_cut_path = NULL;
    }
    /* ЗАЩИТА ОТ ВБРОШЕННОГО СБРОСА ПРОСИТСЯ ПО ИЗМЕРЕННОМУ ПОВОДУ.
     * Поле 13.10.2026, forum.ru-board.com: рукопожатие снято, план применён
     * ко всем 133 потокам, сервер ответил всем, и коробка вбросила сброс в
     * 132 — TTL 127 против 55–57 у сервера, каждый В ОКНО. Строку
     * `guard rst_alien` не выдавал ни один сборщик, и реализованная в
     * датапате защита не включалась никогда. */
    {
        char text[512];
        task probe;
        memset(&probe, 0, sizeof probe);
        probe.transport = 6;
        probe.trigger_code = D2K_SUSPECT_RST;
        CHECK(rst_guard_wanted(&probe));
        probe.trigger_code = D2K_SUSPECT_RST_AFTER_APP;
        CHECK(rst_guard_wanted(&probe));
        probe.trigger_code = D2K_SUSPECT_RST_CUT;
        CHECK(rst_guard_wanted(&probe));
        /* Тишина и объём поводом не являются. */
        probe.trigger_code = D2K_SUSPECT_SILENT;
        CHECK(!rst_guard_wanted(&probe));
        /* QUIC — другой транспорт: там нет TCP-сброса. */
        probe.trigger_code = D2K_SUSPECT_RST; probe.transport = 17;
        CHECK(!rst_guard_wanted(&probe));

        snprintf(text, sizeof text, "d2k-plan 1 5\nproto tcp tls\n");
        char record_plan[128] = "d2k-plan 1 22\nproto tcp tls\nrecord-boundary 20\n";
        CHECK(plan_arm_rst_guard(record_plan, sizeof record_plan) == 0);
        CHECK(!strstr(record_plan, "guard "));
        CHECK(plan_arm_rst_guard(text, sizeof text) == 1);
        CHECK(strstr(text, "guard rst_alien\n") != NULL);
        /* Второй раз не дописывается. */
        CHECK(plan_arm_rst_guard(text, sizeof text) == 0);
        /* Текст остаётся годным планом: защита уезжает в провод записью. */
        uint8_t tlv[D2K_PLAN_TLV_MAX]; size_t tlv_len = 0; char err[200];
        CHECK(d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err) == 0);
        int found = 0;
        for (size_t at = 12; at + 4 <= tlv_len;) {
            unsigned rec = ((unsigned)tlv[at] << 8) | tlv[at + 1];
            size_t sz = ((size_t)tlv[at + 2] << 8) | tlv[at + 3];
            at += 4;
            if (sz > tlv_len - at) { break; }
            if (rec == 0x0104 && sz == 1 && tlv[at] == 1) { found = 1; }
            at += sz;
        }
        CHECK(found);
        /* ПОВОД ДЛЯ КЛИЕНТСКИХ ПРИВЯЗОК — ИЗМЕРЕННАЯ ПРИМЕТА КОРОБКИ.
         * Зонд судит по своему триггеру, а привязка в каталоге живёт дольше
         * задачи: её повод — примета «rst» в отпечатке коробки, записанная
         * тем же замером. */
        d2k_cat_box box;
        memset(&box, 0, sizeof box);
        CHECK(!box_injects_rst(&box));
        box.fp.n_sig = 2;
        snprintf(box.fp.sig[0].kind, sizeof box.fp.sig[0].kind, "%s", "volume");
        snprintf(box.fp.sig[1].kind, sizeof box.fp.sig[1].kind, "%s", "silent");
        CHECK(!box_injects_rst(&box));
        snprintf(box.fp.sig[1].kind, sizeof box.fp.sig[1].kind, "%s", "rst");
        CHECK(box_injects_rst(&box));
        CHECK(!box_injects_rst(NULL));

        /* Не поместилась — план идёт как был, а не теряется. */
        char tight[40];
        snprintf(tight, sizeof tight, "d2k-plan 1 5\nproto tcp tls\n");
        CHECK(plan_arm_rst_guard(tight, strlen(tight) + 4) == 0);
    }

    d2k_sched_free(s);
    d2k_catalog_free(&cat);
    if (fails) fprintf(stderr, "summary: %d failures\n", fails);
    return fails ? 1 : 0;
}
