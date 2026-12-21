/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include "include/d2k_verify.h"
#include "include/d2k_compose_internal.h"
#include "include/d2k_appget.h"
#include <assert.h>
#include <string.h>
#include <unistd.h>

static uint8_t expected_form[2214]={22,3,3};
static size_t expected_form_len=24;
static int got_form,allow_name=1;
int d2k_props_contact_on_family(int use_fd,const char *ip,uint16_t port,d2k_hello hello,
    uint8_t family,uint8_t *local_addr,uint16_t *local_port,int *out_fd) {
    assert(use_fd==-1 && !strcmp(ip,"192.0.2.1") && port==443 && family==4);
    assert(!hello.len && !hello.bytes);
    int pair[2];assert(pipe(pair) >= 0);close(pair[1]);*out_fd=pair[0];
    memset(local_addr,0,16);local_addr[0]=192;local_addr[1]=0;local_addr[2]=2;local_addr[3]=10;
    *local_port=41234;return 0;
}
int d2k_tls_connect_form(int fd,const d2k_tls_io *io,const char *name,const uint8_t *form,
    size_t len,int wait,d2k_tls **out,char *err,size_t cap) {
    (void)io;(void)err;(void)cap;
    assert(fd>=0 && !strcmp(name,"www.example.com") && wait==5000);
    assert(len==expected_form_len && !memcmp(form,expected_form,len));
    got_form++;*out=(d2k_tls *)expected_form;return 0;
}
int d2k_tls_peer_name(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return allow_name;}
const char *d2k_tls_alpn(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return "h2";}
uint16_t d2k_tls_version(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return 0x0304;}
uint64_t d2k_tls_rx_wire_bytes(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return 1024;}
uint8_t d2k_tls_rx_alert(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return 0;}
uint32_t d2k_tls_rx_record_missing(const d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);return 0;}
void d2k_tls_free(d2k_tls *tls) {assert(tls==(d2k_tls *)expected_form);}
void d2k_app_get(d2k_tls *tls,const char *host,const char *path,int wait,d2k_app_result *out) {
    assert(tls==(d2k_tls *)expected_form && !strcmp(host,"www.example.com"));
    assert(!strcmp(path,"/article") && wait==5000);
    memset(out,0,sizeof *out);out->state=D2K_APP_COMPLETE;out->status=200;
    out->body_bytes=712318;out->http2=1;
}
int main(void) {
    d2k_ver_result r=d2k_verify_probe_form_on(-1,"192.0.2.1",443,"www.example.com",
        5000,expected_form,expected_form_len,"/article");
    assert(got_form==1 && r.level==D2K_VER_APPLICATION && r.status==200);
    assert(r.body_complete && r.body_bytes==712318 && r.http_version==2);
    assert(r.local_port==41234 && r.name_ok==1);close(r.fd);
    expected_form_len=sizeof expected_form;
    r=d2k_verify_probe_form_on(-1,"192.0.2.1",443,"www.example.com",
        5000,expected_form,expected_form_len,"/article");
    assert(got_form==2 && r.level==D2K_VER_APPLICATION && !r.unsupported);
    close(r.fd);
    expected_form_len=24;
    allow_name=0;
    r=d2k_verify_probe_form_on(-1,"192.0.2.1",443,"www.example.com",
        5000,expected_form,expected_form_len,"/article");
    assert(r.level==D2K_VER_HANDSHAKE && !r.body_complete && r.name_ok==0);close(r.fd);
    return 0;
}
