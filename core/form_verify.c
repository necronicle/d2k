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
#include "../datapath/include/d2k_capture.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

d2k_ver_result d2k_verify_probe_form_on(int use_fd,const char *ip,uint16_t port,
    const char *sni,int deadline_ms,const uint8_t *form,size_t form_len,
    const char *path) {
    d2k_ver_result r={0};r.fd=-1;r.name_ok=-1;
    if(!ip || !*ip || !sni || !*sni || !form || form_len<10 || form_len>D2K_CAPTURE_BYTES ||
       !path || path[0]!='/' || !deadline_ms) {
        if(use_fd>=0)close(use_fd);
        r.local_refusal=1;r.unsupported=1;
        snprintf(r.reason,sizeof r.reason,"неподдержанная форма или цель TLS-проверки");
        return r;
    }
    r.family=strchr(ip,':')?6:4;
    int connected=d2k_props_contact_on_family(use_fd,ip,port,
        (d2k_hello){NULL,0,NULL,0,0,0},r.family,r.local_addr,&r.local_port,&r.fd);
    if(connected) {
        snprintf(r.reason,sizeof r.reason,"TCP-соединение для проверки не установлено");
        return r;
    }
    if(r.family==4)memcpy(r.local_ip4,r.local_addr,4);
    r.level=D2K_VER_TRANSPORT;
    char err[160]={0};d2k_tls *tls=NULL;
    if(d2k_tls_connect_form(r.fd,NULL,sni,form,form_len,deadline_ms,&tls,err,sizeof err)) {
        /* Сервер мог успеть ответить (или не ответить вовсе) — это РАЗНЫЕ
           факты, и молча схлопывать их в «сессия не состоялась» нельзя. */
        if(tls)r.server_records=d2k_tls_rx_wire_bytes(tls);
        snprintf(r.reason,sizeof r.reason,"TLS-форма не завершила обмен: %.110s",err);
        if(tls)d2k_tls_free(tls);
        return r;
    }
    r.level=D2K_VER_HANDSHAKE;r.name_ok=d2k_tls_peer_name(tls);
    r.negotiated_tls=d2k_tls_version(tls);
    r.server_records=d2k_tls_rx_wire_bytes(tls);
    if(r.name_ok!=1) {
        snprintf(r.reason,sizeof r.reason,"имя TLS-сервера не совпало с целью");
        d2k_tls_free(tls);return r;
    }
    const char *alpn=d2k_tls_alpn(tls);
    if(*alpn && strcmp(alpn,"h2") && strcmp(alpn,"http/1.1")) {
        r.unsupported=1;
        snprintf(r.reason,sizeof r.reason,"выбранный ALPN не поддерживает HTTP GET");
        d2k_tls_free(tls);return r;
    }
    uint64_t before=d2k_tls_rx_wire_bytes(tls);
    d2k_app_result app={0};d2k_app_get(tls,sni,path,deadline_ms,&app);
    r.rx_tls_wire_bytes=d2k_tls_rx_wire_bytes(tls)-before;
    r.rx_tls_alert=d2k_tls_rx_alert(tls);
    r.rx_tls_record_missing=d2k_tls_rx_record_missing(tls);
    r.status=app.status;r.body_bytes=app.body_bytes;
    r.http_version=app.http2?2:1;
    if(app.state==D2K_APP_COMPLETE) {
        r.level=D2K_VER_APPLICATION;r.body_complete=1;r.body_framing_valid=1;
        snprintf(r.reason,sizeof r.reason,"TLS-форма: полный HTTP %d, тело %llu байт",
            r.status,(unsigned long long)r.body_bytes);
    } else {
        r.local_limit=app.state==D2K_APP_LOCAL;
        snprintf(r.reason,sizeof r.reason,"TLS-форма: %.170s",app.reason);
    }
    d2k_tls_free(tls);return r;
}
