/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* Native confirmation sink and real catalog sync, without network. */
#define _POSIX_C_SOURCE 200809L
#define d2k_link_set_endpoint dns_install
#define d2k_link_del_name_family dns_remove_name
#define d2k_link_del_endpoint dns_remove_endpoint
#include "sched.c"
#include "test_task_slots.h"
#include <assert.h>
static unsigned installs,deletes,endpoint_deletes;
static uint8_t installed[2][16];
int dns_install(int fd,const uint8_t *ip,uint8_t family,uint16_t port,uint8_t shape,
    const char *plan,char *err,size_t cap) {
    (void)fd;(void)plan;(void)err;(void)cap;
    assert(family==4 && ntohs(port)==8443 && shape==D2K_SHAPE_MODERN);
    assert(installs<2);memcpy(installed[installs++],ip,4);return 0;
}
int dns_remove_name(int fd,const char *name,uint8_t transport,uint8_t shape,uint8_t family,char *e,size_t cap) {
    (void)fd;(void)e;(void)cap;assert(!strcmp(name,"resolver.test") && transport==6 && family==4);
    assert(shape==D2K_SHAPE_MODERN);deletes++;return 0;
}
int dns_remove_endpoint(int fd,const uint8_t *ip,uint8_t family,uint16_t port,uint8_t shape,char *e,size_t cap) {
    (void)fd;(void)e;(void)cap;uint8_t expected[4];assert(inet_pton(AF_INET,"192.0.2.51",expected)==1);
    assert(family==4 && !memcmp(ip,expected,4) && ntohs(port)==8443 && shape==D2K_SHAPE_MODERN);
    endpoint_deletes++;return 0;
}
static task *prepare(d2k_sched *s,unsigned slot,const char *ip,unsigned byte) {
    task *t=test_task_at(s, slot);task_reset(s,t);t->state=T_VERIFY_WAIT;
    strcpy(t->name,"resolver.test");strcpy(t->ip,ip);t->family=4;t->transport=6;t->port=8443;
    strcpy(t->doh_path,"/private-query?account=fixture");strcpy(t->measure_path,t->doh_path);
    snprintf(t->plans[0],sizeof t->plans[0],"d2k-plan 1 1\nid 00000000000000000000000000000000\nproto tcp tls\npayload 1 %02x\npoison 1 badsum\nfake payload=1 poison=1 repeats=1 gap_us=0 place=before\norder forward\n",byte);
    t->n_plans=t->next_plan=1;t->ver_ok=1;t->ver.level=D2K_VER_APPLICATION;
    t->ver.body_complete=1;t->ver.doh_replies=20;t->ver.budget=D2K_BUDGET_PASSED;
    t->ver.peer_authenticated=1;
    t->ver.doh_http_version=2;
    t->group_block_proven=1;return t;
}
static void colliding_service_routes(void) {
    d2k_catalog c={0};d2k_sched *s=d2k_sched_new(&c,-1,0x2e);assert(s);
    for(unsigned i=0;i<2;i++) {
        task *t=prepare(s,i,"192.0.2.51",i+4);
        snprintf(t->name,sizeof t->name,"resolver%u.test",i);
        snprintf(t->box_id,sizeof t->box_id,"box-collision-%u",i);
        verify_confirm(s,t,1000+i*1000);
    }
    s->n_doh=2;
    for(unsigned i=0;i<2;i++) {
        doh_target *d=s->doh+i;snprintf(d->host,sizeof d->host,"resolver%u.test",i);
        strcpy(d->ip,"192.0.2.51");d->port=8443;strcpy(d->path,"/private-query?account=fixture");
    }
    assert(newer_target_binding(&c,c.boxes[0].binds));
    assert(!dns_saved_route(s,s->doh) && dns_saved_route(s,s->doh+1));
    char plan[40];
    assert(!own_first_plans(s,test_task_at(s, 0),0) && own_first_plans(s,test_task_at(s, 1),0)==1);
    assert(!bound_plan_here(s,test_task_at(s, 0),D2K_SHAPE_MODERN,plan));
    assert(bound_plan_here(s,test_task_at(s, 1),D2K_SHAPE_MODERN,plan));
    char file[]="/tmp/d2k-dns-collision-XXXXXX";int fd=mkstemp(file);assert(fd>=0);close(fd);
    assert(!d2k_sched_dns_routes(s,file));unlink(file);
    d2k_sched_free(s);d2k_catalog_free(&c);
}
static void dot_keeps_service_identity(void) {
    d2k_catalog c={0};d2k_sched *s=d2k_sched_new(&c,-1,0x2e);assert(s);
    task *t=prepare(s,0,"192.0.2.51",1);
    t->dns_dot=1;t->ver.doh_http_version=0;t->doh_path[0]=0;t->measure_path[0]=0;
    verify_confirm(s,t,1000);
    assert(d2k_sched_dns_save_pending(s,0));
    char file[]="/tmp/d2k-dot-proof-XXXXXX",error[160];
    int fd=mkstemp(file);assert(fd>=0);close(fd);
    assert(!d2k_catalog_save_atomic(&c,file,error,sizeof error));
    d2k_catalog loaded={0};
    assert(!d2k_catalog_load(file,&loaded,error,sizeof error));
    d2k_sched *again=d2k_sched_new(&loaded,-1,0x2e);assert(again);
    doh_target target={.host="resolver.test",.ip="192.0.2.51",.port=8443,.dot=1};
    assert(dns_saved_route(again,&target));
    target.dot=0;
    assert(!dns_saved_route(again,&target));
    strcpy(target.path,"/dns-query");
    assert(!dns_saved_route(again,&target));
    unlink(file);
    d2k_sched_free(again);d2k_catalog_free(&loaded);
    d2k_sched_free(s);d2k_catalog_free(&c);
}
/* СВОЙ CLEAR НЕ ТРОГАЕТ ТО, ЧТО ДОКАЗАЛ КЛИЕНТ (решение 05.12.2026,
 * sched.c:7950-7955). У записи verified_by == D2K_VERBY_CLIENT судья только
 * клиентский поток: зонд не помечает её, не снимает и не убирает её
 * DNS-маршрут. Вторая половина той же защиты — свидетельство bind_witness
 * ещё держится (наше правило снято опытом и возвращается): CLEAR его тоже не
 * трогает. */
static void clear_keeps_client_proof_route(void) {
    d2k_catalog c={0};d2k_sched *s=d2k_sched_new(&c,-1,0x2e);assert(s);
    task *probe=prepare(s,0,"192.0.2.51",1);
    verify_confirm(s,probe,1000);
    s->n_doh=1;
    doh_target *d=&s->doh[0];
    snprintf(d->host,sizeof d->host,"resolver.test");
    strcpy(d->ip,"192.0.2.51");d->port=8443;strcpy(d->path,"/private-query?account=fixture");
    assert(dns_saved_route(s,d));
    d2k_cat_binding *bd=NULL;const char *box_id=NULL;
    for(size_t i=0;i<c.n_boxes;i++)for(size_t j=0;j<c.boxes[i].n_binds;j++)
        if(!strcmp(c.boxes[i].binds[j].kind,"service")) {
            bd=&c.boxes[i].binds[j];box_id=c.boxes[i].id;
        }
    assert(bd && bd->dns_authenticated && bd->verified_by==D2K_VERBY_PROBE);
    task *clear=prepare(s,1,"192.0.2.51",1);
    unsigned deletes_before=deletes,endpoint_before=endpoint_deletes;

    /* 1. Доказательство дал настоящий клиентский поток. */
    bd->verified_by=D2K_VERBY_CLIENT;
    uint64_t rev=c.revision;
    forget_clear_target_bindings(s,clear,2000);
    assert(deletes==deletes_before && endpoint_deletes==endpoint_before);
    assert(bd->enabled && !bd->recheck_since && bd->verified_by==D2K_VERBY_CLIENT);
    assert(c.revision==rev && !d2k_sched_dns_save_pending(s,rev));
    assert(dns_saved_route(s,d));

    /* 2. Свидетельство ещё держится: правило снято нашим опытом, запись наша. */
    bd->verified_by=D2K_VERBY_PROBE;
    memset(&s->bind_witness,0,sizeof s->bind_witness);
    s->bind_witness.used=1;
    snprintf(s->bind_witness.box_id,sizeof s->bind_witness.box_id,"%s",box_id);
    snprintf(s->bind_witness.kind,sizeof s->bind_witness.kind,"%s",bd->kind);
    snprintf(s->bind_witness.target,sizeof s->bind_witness.target,"%s",bd->target);
    snprintf(s->bind_witness.plan_id,sizeof s->bind_witness.plan_id,"%s",bd->plan_id);
    s->bind_witness.transport=bd->transport;s->bind_witness.family=bd->family;
    s->bind_witness.shape=bd->shape;s->bind_witness.server_port=bd->server_port;
    rev=c.revision;
    forget_clear_target_bindings(s,clear,3000);
    assert(deletes==deletes_before && endpoint_deletes==endpoint_before);
    assert(bd->enabled && !bd->recheck_since && c.revision==rev);
    assert(dns_saved_route(s,d));
    d2k_sched_free(s);d2k_catalog_free(&c);
}
int main(void) {
    colliding_service_routes();
    dot_keeps_service_identity();
    clear_keeps_client_proof_route();
    d2k_catalog c={0};d2k_sched *s=d2k_sched_new(&c,-1,0x2e);assert(s);
    s->clock_seen=1;s->wall_base_s=1700000000;s->now_ms=1000;
    task *a=prepare(s,0,"192.0.2.51",1),*b=prepare(s,1,"192.0.2.52",2);
    /* Real prior name knowledge must be retained but cease shadowing IP keys. */
    assert(!bind_confirmed(&c,"legacy","legacy-plan",a->plans[0],"tls","resolver.test","name",
        6,4,D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,D2K_INPUT_PROFILE,1,NULL,NULL,NULL));
    assert(!d2k_sched_dns_save_pending(s,0));
    verify_confirm(s,a,1000);
    assert(d2k_sched_dns_save_pending(s,0));
    char file[]="/tmp/d2k-dns-service-XXXXXX",err[200];
    int fd=mkstemp(file);assert(fd>=0);close(fd);
    assert(!d2k_catalog_save_atomic(&c,file,err,sizeof err));
    uint64_t first_saved=c.revision;
    assert(!d2k_sched_dns_save_pending(s,first_saved));
    verify_confirm(s,b,1001);
    assert(d2k_sched_dns_save_pending(s,first_saved));
    assert(!d2k_sched_dns_save_pending(s,c.revision));
    size_t services=0,active_names=0;char ids[2][40]={{0}};
    for(size_t i=0;i<c.n_boxes;i++)for(size_t j=0;j<c.boxes[i].n_binds;j++) {
        d2k_cat_binding *x=c.boxes[i].binds+j;
        if(!strcmp(x->kind,"name") && x->enabled && !x->recheck_since)active_names++;
        if(!strcmp(x->kind,"service")) {
            assert(services<2);strcpy(ids[services++],x->plan_id);
            assert(x->server_port==8443 && x->dns_port==8443 && x->dns_authenticated &&
                x->budget==D2K_CAT_BUDGET_PASSED);
            char expected[40];uint8_t wire_id[16];
            plan_ident(!strcmp(x->target,"192.0.2.51")?a->plans[0]:b->plans[0],expected,sizeof expected,wire_id);
            assert(!strcmp(x->plan_id,expected) && !strcmp(x->dns_name,"resolver.test"));
            assert(!strcmp(x->target,x->dns_address) && !strcmp(x->probe_path,a->doh_path));
        }
    }
    if(services!=2){fprintf(stderr,"DNS promotions retained %zu exact services, expected2\n",services);return 1;}
    assert(!active_names);assert(strcmp(ids[0],ids[1]));assert(deletes==1);
    for(unsigned mode=0;mode<6;mode++) {
        task *unproven=prepare(s,2,"192.0.2.99",3);
        if(mode==0)unproven->ver_ok=0;
        if(mode==1)unproven->ver.doh_replies=19;
        if(mode==2)unproven->ver.budget=D2K_BUDGET_CUT;
        if(mode==3)unproven->ver.body_complete=0;
        if(mode==4)unproven->ver.peer_authenticated=0;
        if(mode==5)unproven->dns_expected_http=1;
        uint64_t before=c.revision;verify_confirm(s,unproven,1002);
        assert(c.revision==before && unproven->state==T_PLANNING);task_done(s,unproven);
    }

    assert(!c.groups || !c.groups->n_observations);
    char bound[40];
    assert(own_first_plans(s,a,0)==1 && bound_plan_here(s,a,D2K_SHAPE_MODERN,bound));
    assert(!strcmp(bound,ids[0]) || !strcmp(bound,ids[1]));
    a->port++;assert(!own_first_plans(s,a,0) && !bound_plan_here(s,a,D2K_SHAPE_MODERN,bound));a->port--;

    assert(!d2k_sched_sync(s));while(s->sync_active)d2k_sched_sync_step(s);
    assert(installs==2 && memcmp(installed[0],installed[1],4));
    assert(!d2k_catalog_save_atomic(&c,file,err,sizeof err));d2k_catalog restored={0};
    assert(!d2k_catalog_load(file,&restored,err,sizeof err));
    d2k_sched *again=d2k_sched_new(&restored,-1,0x2e);assert(again);
    const char *config="upstream https://resolver.test:8443/private-query?account=fixture\n";
    FILE *f=fopen(file,"w");assert(f);assert(fputs(config,f)>=0);assert(!fclose(f));
    assert(d2k_sched_doh_discover(again,file,NULL)==2);
    assert(d2k_sched_dns_routes(again,file)==2);
    d2k_cat_binding *legacy_service=NULL;
    for(size_t i=0;i<restored.n_boxes;i++)for(size_t j=0;j<restored.boxes[i].n_binds;j++) {
        d2k_cat_binding *binding=restored.boxes[i].binds+j;
        if(binding->dns_authenticated)legacy_service=binding;
    }
    assert(legacy_service);
    legacy_service->dns_authenticated=0;
    assert(d2k_sched_dns_routes(again,file)==1);
    installs=0;assert(!d2k_sched_sync(again));while(again->sync_active)d2k_sched_sync_step(again);
    assert(installs==1); /* An older catalog claim is data, not permission. */
    legacy_service->dns_authenticated=1;
    for(size_t i=0;i<again->n_doh;i++) {
        doh_target *d=again->doh+i;assert(dns_saved_route(again,d));
        d->http_version=1;assert(!dns_saved_route(again,d));
        d->http_version=2;assert(dns_saved_route(again,d));d->http_version=0;
        d->port++;assert(!dns_saved_route(again,d));d->port--;
        char saved[sizeof d->host];strcpy(saved,d->host);strcpy(d->host,"other.test");
        assert(!dns_saved_route(again,d));strcpy(d->host,saved);
        strcat(d->path,"x");assert(!dns_saved_route(again,d));d->path[strlen(d->path)-1]=0;
    }
    installs=0;assert(!d2k_sched_sync(again));while(again->sync_active)d2k_sched_sync_step(again);
    assert(installs==2);
    task *direct=prepare(again,0,"192.0.2.51",1);
    uint64_t before_retirement=restored.revision;
    unsigned deletes_before=deletes,endpoint_before=endpoint_deletes;
    forget_clear_target_bindings(again,direct,2000);
    /* СВОЙ CLEAR — ПОВОД ПРОВЕРИТЬ ПОЗЖЕ, А НЕ УДАЛЕНИЕ (решение 05.12.2026,
       sched.c:7940-7983): измеренная привязка остаётся в каталоге включённой,
       DEL_ENDPOINT/DEL_NAME не шлются. Меняется только пометка recheck_since,
       поэтому каталог требует сохранения. */
    assert(d2k_sched_dns_save_pending(again,before_retirement));
    assert(deletes==deletes_before && endpoint_deletes==endpoint_before);
    unsigned marked=0,clean=0;
    for(size_t i=0;i<restored.n_boxes;i++)for(size_t j=0;j<restored.boxes[i].n_binds;j++) {
        d2k_cat_binding *binding=restored.boxes[i].binds+j;
        if(strcmp(binding->kind,"service") || !binding->dns_authenticated)continue;
        assert(binding->enabled && binding->budget==D2K_CAT_BUDGET_PASSED);
        if(!strcmp(binding->target,"192.0.2.51")) {
            assert(binding->verified_by==D2K_VERBY_PROBE && binding->recheck_since!=0);
            marked++;
        } else {
            assert(!binding->recheck_since);clean++;
        }
    }
    assert(marked==1 && clean==1);
    /* МАРШРУТ ПОМЕЧЕННОЙ ПРИВЯЗКИ НЕ ПУБЛИКУЕТСЯ. dns_saved_route
       (sched_dns.inc:485) требует доказательства, которому доверяют, а
       recheck_since — «не доверять до повторной проверки»; это прежнее правило
       отбора маршрутов, смена семантики CLEAR его не касалась. Сама привязка и
       её правило на проводе целы: проход каталога помеченную запись не ставит
       заново, но и не снимает. */
    assert(d2k_sched_dns_routes(again,file)==1);
    for(size_t i=0;i<again->n_doh;i++)
        assert(dns_saved_route(again,again->doh+i)==(strcmp(again->doh[i].ip,"192.0.2.51")!=0));
    /* Проход каталога после пометки: .52 ставится, .51 не переставляется;
       удалений нет — правило, стоявшее на проводе, CLEAR не снял. */
    installs=0;assert(!d2k_sched_sync(again));while(again->sync_active)d2k_sched_sync_step(again);
    assert(installs==1 && deletes==deletes_before && endpoint_deletes==endpoint_before);
    d2k_sched_free(again);d2k_catalog_free(&restored);d2k_sched_free(s);d2k_catalog_free(&c);unlink(file);
    puts("DNS service: two independent promotions, retired legacy shadow, exact sync, durable endpoint proofs and CLEAR mark-not-delete PASS");return 0;
}
