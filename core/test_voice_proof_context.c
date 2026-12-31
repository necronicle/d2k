/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "sched.c"
#include "test_task_slots.h"
static int failures;
static unsigned queried;
static int observe_port(const d2k_ct_tuple *flow,d2k_voice_progress *p) {
    if (flow->proto!=17 || flow->family!=4 || flow->src[0]!=1 || flow->dst[0]!=2 ||
        flow->dport_be[0]!=3478/256 || flow->dport_be[1]!=3478%256) failures++;
    queried=flow->sport_be[0]*256+flow->sport_be[1];
    p->known=1;
    return 0;
}
#define CHECK(c,m) do{if(!(c)){fprintf(stderr,"FAIL case=%d code=%u: %s\n",which,code,m);failures++;}}while(0)
static void run(int which,unsigned code){
    int silence=code==D2K_SUSPECT_SILENT+256;
    d2k_catalog catalog={0};
    /* Настоящий конструктор: mutex/cond/wake-пара инициализированы, link_fd=-1 —
       случайная запись в канал падает с EBADF, а не уходит в stdin. */
    d2k_sched *s=d2k_sched_new(&catalog,-1,0);if(!s){failures++;return;}
    task *t=test_task_at(s, 0);strcpy(t->name,D2K_LINK_VOICE_CLASS);t->state=T_VOICE_TRIAL;t->family=4;t->transport=17;
    t->ver_plan_id[0]=0x51;t->addr_probe_identity_valid=1;
    t->addr_probe_trial_id[0]=0x72;t->addr_probe_dst_port_be=htons(3478);
    t->addr_probe_src_ip[0]=1;t->addr_probe_dst_ip[0]=2;
    d2k_ev applied={0};applied.kind=D2K_EV_APPLIED;applied.family=4;applied.transport=17;
    applied.low_ip[0]=1;applied.high_ip[0]=2;applied.low_port=50000;applied.high_port=3478;
    applied.plan_id[0]=0x51;applied.trial_id[0]=0x72;applied.execution_id=17;
    applied.execution_binding.generation=9;applied.execution_binding.kind=D2K_BIND_FLOW;
    applied.execution_binding.family=4;applied.execution_binding.shape=D2K_PLAN_SHAPE_VOICE;
    applied.execution_binding.temporary=1;applied.execution_binding.epoch[0]=0x91;
    d2k_ev good=applied;good.kind=D2K_EV_EXCHANGE;good.code=(uint8_t)code;
    if(which==15){applied.execution_id=0;memset(&applied.execution_binding,0,sizeof applied.execution_binding);}
    on_applied(s,&applied);
    CHECK(t->state==T_VOICE_WATCH,"APPLIED selects expected flow");
    if(which>=16){
        d2k_sched_set_voice_reply_query(s,observe_port);
        queried=0;
        CHECK(!voice_flow_progress(s,t) && queried==50000 && t->voice_progress.known,
              "sample the applied client tuple");
        int64_t start=t->voice_watch_ms;
        d2k_sched_event_time(s,start+1000);
        d2k_ev next=applied;
        next.low_port++;
        next.execution_id++;
        switch(which) {
        case 16:next.execution_binding.epoch[0]++;break;
        case 17:next.execution_binding.generation--;break;
        case 18:next.execution_binding.kind=D2K_BIND_ADDR;break;
        case 19:next.trial_id[0]++;break;
        case 20:next.low_ip[0]++;break;
        case 21:next.execution_id-=2;break;
        case 22:next.execution_binding.family=6;break;
        case 23:next.execution_binding.temporary=0;break;
        case 24:d2k_sched_event_time(s,start+SCHED_VOICE_WATCH_MS+1);break;
        case 25:next.plan_id[0]++;break;
        }
        on_applied(s,&next);
        CHECK(t->voice_execution_id==applied.execution_id && t->voice_progress.known,
              "foreign or late completion stole the current voice trial");
        if(which==24) {
            on_exchange(s,&good);
            CHECK(!t->voice_proven,"late exchange must not prove an expired trial");
        } else {
            next=applied;
            next.low_port++;
            next.execution_id+=2;
            on_applied(s,&next);
            CHECK(t->voice_execution_id==next.execution_id && t->voice_watch_ms==start &&
                  !t->voice_progress.known && t->voice_progress.sampled_ms==start+1000,
                  "valid port change must reset only the sample");
            queried=0;
            CHECK(!voice_flow_progress(s,t) && queried==50001,"query moved to new port");
            on_exchange(s,&good);
            CHECK(!t->voice_proven,"old port must not confirm the new flow");
            good.low_port=next.low_port;
            good.execution_id=next.execution_id;
            on_exchange(s,&good);
            CHECK(t->voice_proven,"new request must keep its own protocol proof");
        }
        d2k_sched_free(s);
        return;
    }
    if(!which && !silence && code==D2K_UDP_PROOF_VOICE_DISCOVERY) {
        applied.execution_id++;
        on_applied(s,&applied);
        on_exchange(s,&good);
        CHECK(!t->voice_proven,"old execution cannot confirm a later Discovery");
        good.execution_id=applied.execution_id;
    }
    d2k_ev reply=good;
    switch(which){
    case 1:reply.trial_id[0]++;break;
    case 2:reply.plan_id[0]++;break;
    case 3:reply.execution_id++;break;
    case 4:reply.execution_binding.generation++;break;
    case 5:reply.execution_binding.epoch[0]++;break;
    case 6:reply.execution_binding.kind=D2K_BIND_ADDR;break;
    case 7:reply.execution_binding.family=6;break;
    case 8:reply.execution_binding.shape=D2K_PLAN_SHAPE_QUIC;break;
    case 9:reply.execution_binding.temporary=0;break;
    case 10:reply.execution_id=0;break;
    case 11:memset(&reply.execution_binding,0,sizeof reply.execution_binding);break;
    case 12:reply.low_port++;break;
    case 13:reply.code=D2K_UDP_PROOF_NONE;break;
    case 14:reply.family=6;break;
    default:break;
    }
    if(silence){
        reply.kind=D2K_EV_SUSPECT;reply.code=D2K_SUSPECT_SILENT;
        strcpy(reply.name,D2K_LINK_VOICE_CLASS);remember(s,&reply);
        on_suspect(s,&reply);
        CHECK(t->voice_silent==(which==0),"only matching silence may reject candidate");
        if(which>0 && which!=15){
            good.kind=D2K_EV_SUSPECT;good.code=D2K_SUSPECT_SILENT;
            on_suspect(s,&good);
            CHECK(t->voice_silent,"foreign silence must not suppress matching silence");
        }
        d2k_sched_free(s);return;
    }
    on_exchange(s,&reply);
    CHECK(t->voice_proven==(which==0),"only matched request context proves candidate");
    CHECK(t->voice_answered==(which==0 || which==13),"foreign proof must not advance WATCH");
    if(which>0 && which!=15){
        on_exchange(s,&good);
        CHECK(t->voice_proven,"foreign reply must not suppress later valid proof");
    }
    d2k_sched_free(s);
}
static int check_voice_diagnostics(void) {
    d2k_catalog catalog = {0};
    d2k_sched *s = d2k_sched_new(&catalog, -1, 0);
    if (!s) return 1;
    d2k_ev ev = {.kind = D2K_EV_HELLO, .transport = 17, .family = 4};
    strcpy(ev.name, D2K_LINK_VOICE_CLASS);
    d2k_sched_event(s, &ev);
    strcpy(ev.name, "other.example");
    d2k_sched_event(s, &ev);
    ev.kind = D2K_EV_EXCHANGE;
    ev.code = D2K_UDP_PROOF_STUN;
    d2k_sched_event(s, &ev);
    ev.code = D2K_UDP_PROOF_VOICE_DISCOVERY;
    d2k_sched_event(s, &ev);
    ev.transport = 6;
    d2k_sched_event(s, &ev);
    d2k_diag_counts counts;
    d2k_sched_diagnostic_counts(s, &counts);
    d2k_sched_free(s);
    d2k_catalog_free(&catalog);
    return counts.discord_voice_hellos != 1 || counts.discord_discovery_replies != 1;
}
int main(void){
    failures += check_voice_diagnostics();
    for(int i=0;i<16;i++){run(i,D2K_UDP_PROOF_STUN);run(i,D2K_UDP_PROOF_VOICE_DISCOVERY);}
    for(int i=0;i<12;i++)run(i,D2K_SUSPECT_SILENT+256);
    run(15,D2K_SUSPECT_SILENT+256);
    for(int i=16;i<26;i++)run(i,D2K_UDP_PROOF_VOICE_DISCOVERY);
    if(failures)return 1;
    puts("UDP request proof context: 55 cases passed");return 0;
}
