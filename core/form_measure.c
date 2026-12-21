/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include "include/d2k_verify.h"
#include "include/d2k_appget.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    d2k_https_observer observer;
    void *context;
    unsigned ordinal;
    int refused,sent;
} form_watch;
static int form_path_ok(const char *path) {
    if(!path || path[0]!='/' || path[1]=='/')return 0;
    for(size_t i=0;i<=1000;i++) {
        unsigned char c=(unsigned char)path[i];
        if(!c)return i>0;
        if(c<=32 || c>=127 || c=='#' || c=='\\')return 0;
    }
    return 0;
}
static int form_host_ok(const char *host) {
    if(!host || !*host)return 0;
    for(size_t i=0;i<=253;i++) {
        unsigned char c=(unsigned char)host[i];
        if(!c)return i>0;
        if(!((c>='a' && c<='z') || (c>='A' && c<='Z') ||
             (c>='0' && c<='9') || c=='.' || c=='-' || c=='_'))return 0;
    }
    return 0;
}

static int form_request(void *ctx,d2k_app_request_phase phase,
    const uint8_t *bytes,size_t length) {
    form_watch *watch=ctx;
    if(phase==D2K_APP_REQUEST_BEGIN)watch->ordinal++;
    if(phase==D2K_APP_REQUEST_SENT)watch->sent=1;
    if(!watch->observer)return 0;
    d2k_https_observation event={phase==D2K_APP_REQUEST_BEGIN?
        D2K_HTTPS_REQUEST_BEGIN:D2K_HTTPS_REQUEST_SENT,
        watch->ordinal,bytes,length,NULL};
    if(watch->observer(watch->context,&event)) {
        watch->refused=1;return -1;
    }
    return 0;
}

d2k_ver_result d2k_verify_https_observe_form_probe_io(const d2k_tls_io *io,
    const d2k_tls_form_probe *form,const char *host,const char *path,int timeout,
    int encoding,d2k_https_observer observer,void *context) {
    d2k_ver_result result={0};result.fd=-1;result.name_ok=-1;
    if(!io || !io->read || !io->write || !form || !form_host_ok(host) ||
       !form_path_ok(path) || timeout<=0 || encoding<0 || encoding>2) {
        result.local_refusal=1;
        snprintf(result.reason,sizeof result.reason,"invalid form measurement context");
        return result;
    }
    result.level=D2K_VER_TRANSPORT;
    d2k_tls *tls=NULL;char err[160]={0};
    if(d2k_tls_connect_form_probe(io,form,host,timeout,&tls,err,sizeof err)) {
        snprintf(result.reason,sizeof result.reason,"form TLS: %.150s",err);
        return result;
    }
    result.level=D2K_VER_HANDSHAKE;
    result.name_ok=d2k_tls_peer_name(tls);
    result.negotiated_tls=d2k_tls_version(tls);
    const char *alpn=d2k_tls_alpn(tls);
    if(*alpn && strcmp(alpn,"h2") && strcmp(alpn,"http/1.1")) {
        result.local_refusal=1;
        snprintf(result.reason,sizeof result.reason,"unsupported HTTP ALPN: %.120s",alpn);
        d2k_tls_free(tls);return result;
    }
    uint64_t before=d2k_tls_rx_wire_bytes(tls);
    form_watch watch={observer,context,0,0,0};
    d2k_app_result app={0};
    d2k_app_get_observed(tls,host,path,timeout,form_request,&watch,&app);
    result.status=app.status;
    result.body_bytes=app.body_bytes;
    result.http_version=app.http2?2:1;
    result.body_complete=app.state==D2K_APP_COMPLETE;
    result.body_framing_valid=result.body_complete;
    result.local_limit=app.state==D2K_APP_LOCAL;
    if(!watch.sent)result.local_refusal=1;
    if(result.body_complete)result.level=D2K_VER_APPLICATION;
    result.rx_tls_wire_bytes=d2k_tls_rx_wire_bytes(tls)-before;
    result.rx_tls_alert=d2k_tls_rx_alert(tls);
    result.rx_tls_record_missing=d2k_tls_rx_record_missing(tls);
    snprintf(result.reason,sizeof result.reason,"form HTTP/%s: %.170s",
        app.http2?"2":"1.1",app.reason);
    if(observer) {
        d2k_https_observation end={D2K_HTTPS_EXCHANGE_END,watch.ordinal,NULL,0,&result};
        if(observer(context,&end))watch.refused=1;
    }
    if(watch.refused) {
        result.local_refusal=1;
        snprintf(result.reason,sizeof result.reason,"form HTTP observer refused evidence");
    }
    d2k_tls_free(tls);
    return result;
}
