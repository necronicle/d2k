/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define main scheduler_suite_main
#include "test_sched.c"
#undef main
#include <spawn.h>
#include <sys/wait.h>
#include "../detect/tests/record_hello.h"
extern char **environ;
/* Drive the real scheduler through its event interface on the fixed memory peer. */
static const size_t catalog_form_len = sizeof record_hello_fixture;
static char catalog_program[4096];
static int catalog_case, catalog_verifications;

/* Run the memory peer on the actual bytes delivered by the controller.
   Pass only the captured form in, and the resulting program back. */
static int search_form(d2k_hello trigger)
{
    FILE *in=tmpfile(), *out=tmpfile();
    int ok=0, status;
    posix_spawn_file_actions_t actions;
    if (!in || !out || fwrite(trigger.bytes,1,trigger.len,in)!=trigger.len ||
        fseek(in,0,SEEK_SET) || posix_spawn_file_actions_init(&actions)) goto done;
    pid_t pid;
    char *args[]={"../detect/test_raw","--record-controller-fixture",NULL};
    if (!posix_spawn_file_actions_adddup2(&actions,fileno(in),STDIN_FILENO) &&
        !posix_spawn_file_actions_adddup2(&actions,fileno(out),STDOUT_FILENO) &&
        !posix_spawn(&pid,args[0],&actions,NULL,args,environ)) {
        pid_t waited;
        do {waited=waitpid(pid,&status,0);} while(waited<0 && errno==EINTR);
        if(waited==pid && WIFEXITED(status) && WEXITSTATUS(status)==0 && !fseek(out,0,SEEK_SET)){
            size_t n=fread(catalog_program,1,sizeof catalog_program,out);
            if(n && n<sizeof catalog_program && feof(out)){
                catalog_program[n]=0;ok=strstr(catalog_program,"\nrecord-boundary ")!=NULL;
            }
        }
    }
    posix_spawn_file_actions_destroy(&actions);
done:
    if(in)fclose(in);
    if(out)fclose(out);
    return ok;
}
static int catalog_candidate(const d2k_application_request *request, d2k_hello trigger,
    int timeout, uint32_t mark, const volatile sig_atomic_t *stop, d2k_vres *out)
{
    (void)timeout; (void)mark; (void)stop;
    record_synthesis_calls++;
    CHECK(request->record_only && !strcmp(request->target, "aa") &&
          trigger.len == catalog_form_len && !memcmp(trigger.bytes, record_hello_fixture, trigger.len),
          "controller must use the form that produced this candidate");
    memset(out, 0, sizeof *out);
    if (!search_form(trigger)) {CHECK(0,"offline synthesis failed");return 0;}
    out->verdict=D2K_V_INCONCLUSIVE; out->owns_search=1; out->synthesis_generation=106;
    out->program_len=strlen(catalog_program);
    memcpy(out->program,catalog_program,out->program_len+1);
    return 1;
}

static int catalog_bind(uint8_t transport,uint8_t family,int *out_fd,uint16_t *port)
{
    (void)transport; (void)family;
    *out_fd=open("/dev/null",O_RDONLY);
    if(port)*port=htons(ver_answer_port);
    return *out_fd < 0 ? -1 : 0;
}

/* The production form verifier and HTTP reader consume a synthetic TLS stream.
   No descriptor here is an IP socket. */
static int catalog_contact(int fd,const char *ip,uint16_t port,d2k_hello hello,
    uint8_t family,uint8_t *addr,uint16_t *sport,int *out)
{
    (void)ip;(void)port;(void)hello;
    CHECK(family==4 && fd>=0,"reserved verification flow");
    memcpy(addr,ver_local_ip4,4); *sport=ver_answer_port; *out=fd;
    return 0;
}
static const char response_header[]="HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\n";
static size_t response_offset;
static int connect_fixture(int fd,const d2k_tls_io *io,const char *name,
    const uint8_t *form,size_t length,int timeout,d2k_tls **out,char *err,size_t cap)
{
    (void)fd;(void)io;(void)timeout;
    CHECK(length==catalog_form_len && !memcmp(form,record_hello_fixture,length) &&
          !strcmp(name,"aa"), "independent verification uses original TLS form");
    catalog_verifications++;response_offset=0;
    if(catalog_case==2){snprintf(err,cap,"timeout before first TLS byte");return -1;}
    *out=(d2k_tls *)record_hello_fixture;return 0;
}
static int fixture_write(d2k_tls *tls,const uint8_t *buf,size_t n,char *err,size_t cap)
{
    (void)tls;(void)err;(void)cap;
    CHECK(n>=14 && !memcmp(buf,"GET / HTTP/1.1",14),"original HTTPS resource requested");
    return 0;
}
static long fixture_read(d2k_tls *tls,uint8_t *buf,size_t cap,int wait,char *err,size_t ec)
{
    (void)tls;(void)wait;
    size_t header=sizeof response_header-1;
    size_t end=header+(catalog_case==1?15360u:65536u);
    if(response_offset>=end){snprintf(err,ec,"incomplete TLS stream");return -1;}
    size_t n=end-response_offset;
    if(n>cap)n=cap;
    if(response_offset<header){
        if(n>header-response_offset)n=header-response_offset;
        memcpy(buf,response_header+response_offset,n);
    }else memset(buf,'x',n);
    response_offset+=n;return (long)n;
}
static const char *fixture_alpn(const d2k_tls *t){(void)t; return "http/1.1";}
static void fixture_free(d2k_tls *t){(void)t;}
static int fixture_name(const d2k_tls *t){(void)t;return 1;}
static uint16_t fixture_version(const d2k_tls *t){(void)t;return 0x0303;}
static uint64_t fixture_wire(const d2k_tls *t){(void)t;return response_offset;}
static uint32_t fixture_missing(const d2k_tls *t){(void)t;return 0;}
#define d2k_tls_alpn fixture_alpn
#define d2k_tls_write fixture_write
#define d2k_tls_read fixture_read
#define d2k_props_contact_on_family catalog_contact
#define d2k_tls_connect_form connect_fixture
#define d2k_tls_free fixture_free
#define d2k_tls_peer_name fixture_name
#define d2k_tls_version fixture_version
#define d2k_tls_rx_wire_bytes fixture_wire
#define d2k_tls_rx_record_missing fixture_missing
#define d2k_tls_rx_alert(t) ((uint8_t)0)
#include "appget.c"
#include "form_verify.c"

static int record_catalog_run(int link_fd)
{
    d2k_sched_https_record_synthesis_hook=catalog_candidate;
    d2k_sched_form_ver_hook=d2k_verify_probe_form_on; d2k_sched_bind_hook=catalog_bind;
    for(catalog_case=0;catalog_case<5;catalog_case++) {
        d2k_catalog c={0};
        d2k_sched *s=d2k_sched_new(&c,link_fd,0x2d);
        if(!s)return 1;
        catalog_verifications=record_synthesis_calls=0;
        saidbuf[0]=0;forget_sent();d2k_sched_set_say(s,collect_say,NULL);
        ver_answer_port=42344;vol_answer=D2K_VOL_PASSED;vol_rx_cut=1;vol_rx_at_kb=15;
        tcp_answer=D2K_V_CLEAR;tcp_calls=vol_calls=0;
        d2k_ev h=ev_hello(6,42222,"aa");
        d2k_sched_event(s,&h);
        d2k_ev shape=h; shape.kind=D2K_EV_SHAPE;
        shape.shape_len=catalog_form_len;memcpy(shape.shape,record_hello_fixture,catalog_form_len);
        d2k_sched_event(s,&shape);
        d2k_ev su=ev_suspect(6,42222);su.code=D2K_SUSPECT_RST_AFTER_APP;
        d2k_sched_event(s,&su);
        settle(s);
        CHECK(record_synthesis_calls==1 && catalog_verifications>=1,"record candidate independently verified");
        CHECK(!total_bindings(&c),"empty before receipt");
        if(catalog_case!=3) {
            d2k_ev ap=ev_applied(6,ver_answer_port);
            if(catalog_case==4)ap.trial_id[0]^=1;
            d2k_sched_event(s,&ap);
        }
        spin(s,80);
        size_t binds=total_bindings(&c);
        static const char *names[]={"complete","cut","timeout","no-receipt","foreign-receipt"};
        printf("case=%s synthesis=%d verify=%d bindings=%zu\n",names[catalog_case],record_synthesis_calls,catalog_verifications,binds);
        if(binds!=(size_t)(catalog_case==0) || !catalog_verifications)fprintf(stderr,"%s\n",saidbuf);
        CHECK(binds==(size_t)(catalog_case==0),"binding requires full response and receipt");
        d2k_sched_free(s);
        char path[]="/tmp/d2k-record-catalog-XXXXXX",err[160]={0};
        int fd=mkstemp(path);
        if(fd<0){d2k_catalog_free(&c);return 1;}
        close(fd);
        d2k_catalog disk={0};
        CHECK(!d2k_catalog_save_atomic(&c,path,err,sizeof err),"catalog saved");
        CHECK(!d2k_catalog_load(path,&disk,err,sizeof err),"catalog reopened");
        CHECK(total_bindings(&disk)==binds,"durable binding count");
        size_t plans=0;
        for(size_t i=0;i<disk.n_boxes;i++){
            const d2k_cat_box *box=&disk.boxes[i];
            plans+=box->n_plans;
            for(size_t j=0;j<box->n_plans;j++){
                const d2k_cat_binding *binding=binding_of(&disk,"aa",6);
                CHECK(binding && !strcmp(binding->plan_id,box->plans[j].id) &&
                      box->plans[j].text && !strcmp(box->plans[j].text,catalog_program),
                      "persisted binding points to the measured program");
            }
        }
        CHECK(plans==binds,"no orphan record plans");
        unlink(path);d2k_catalog_free(&disk);d2k_catalog_free(&c);
    }
    return fails ? 1 : 0;
}


int main(void)
{
    int sv[2];if(socketpair(AF_UNIX,SOCK_STREAM,0,sv))return 1;
    drain_fd=sv[1];
    if(fcntl(drain_fd,F_SETFL,O_NONBLOCK)<0)return 1;
    d2k_sched_vol_hook=stub_vol; d2k_sched_tcp_hook=stub_tcp;
    d2k_sched_quic_hook=stub_quic; d2k_sched_ver_hook=stub_ver;
    d2k_sched_rx_ver_hook=stub_ver; d2k_sched_rx_gzip_ver_hook=stub_ver;
    d2k_sched_quic_path_ver_hook=stub_quic_path_ver; d2k_sched_mark_hook=stub_mark;
    d2k_sched_spawn_hook=stub_spawn; d2k_sched_cpu_hook=stub_cpu;
    d2k_sched_mem_hook=stub_mem; d2k_sched_ct_hook=stub_ct;
    int rc=record_catalog_run(sv[0]);close(sv[0]);close(sv[1]);return rc;
}
