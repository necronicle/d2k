/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_register.h"
#include "tg_tls.h"
#include "tg_identity.h"
#include <stdarg.h>
#include "tg_net.h"
#include "tg_enroll.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <openssl/evp.h>

static int write_all(SSL *ssl, const uint8_t *buf, size_t len) {
    size_t off=0;
    while(off<len) { size_t n=0; if(SSL_write_ex(ssl,buf+off,len-off,&n)!=1 || !n)return -1; off+=n; }
    return 0;
}

static int read_response_headers(SSL *ssl, char *buf, size_t cap, int *status) {
    size_t used=0;
    while(used<cap-1) {
        size_t n=0;
        if(SSL_read_ex(ssl,buf+used,1,&n)!=1 || n!=1)return -1;
        ++used;
        if(used>=4 && memcmp(buf+used-4,"\r\n\r\n",4)==0)break;
    }
    if(used==cap-1)return TG_SECURITY_ERROR;
    buf[used]='\0';
    int code=0;
    if(sscanf(buf,"HTTP/1.%*1[01] %3d",&code)!=1 || code<100 || code>599)return TG_SECURITY_ERROR;
    *status=code;
    return 0;
}

/* Причина последней неудачи регистрации: без неё в журнале остаётся только
   «registration failed», и по диагностике нельзя отличить недоступный порт,
   отказ TLS и ответ сервера. */
static char reg_error[160];
const char *tg_register_last_error(void) { return reg_error; }
static void reg_note(const char *fmt, ...) {
    va_list ap; memset(reg_error,0,sizeof reg_error);
    va_start(ap,fmt); vsnprintf(reg_error,sizeof reg_error,fmt,ap); va_end(ap);
}

int tg_enroll_identity(const char *hostname,uint16_t port,const char *connect_ip,
                       const char *ca_bundle,const tg_identity *identity) {
    uint8_t proof[TG_ENROLL_SIZE];
    if(tg_enroll_proof(identity,proof)!=0){reg_note("invalid enrollment identity");return TG_SECURITY_ERROR;}
    SSL_CTX *ctx=tg_tls_client_context(ca_bundle);
    if(!ctx){reg_note("cannot load trust roots");return TG_SECURITY_ERROR;}
    int result=tg_enroll_attempt(hostname,port,connect_ip,ctx,TG_TLS_DEFAULT,proof);
    SSL_CTX_free(ctx);
    return result;
}

int tg_enroll_attempt(const char *hostname,uint16_t port,const char *connect_ip,
                      SSL_CTX *ctx,enum tg_tls_mode mode,const uint8_t proof[TG_ENROLL_SIZE]) {
    char request[768],response[16385];
    SSL *ssl=NULL;int fd=-1,status=0,result=TG_NETWORK_ERROR;
    if(!hostname||strpbrk(hostname,"\r\n")||!port||!ctx||!proof)return TG_SECURITY_ERROR;
    int n=snprintf(request,sizeof(request),
        "POST /register HTTP/1.1\r\nHost: %s:%u\r\nContent-Type: application/octet-stream\r\n"
        "Content-Length: %u\r\nConnection: close\r\n\r\n",hostname,(unsigned)port,TG_ENROLL_SIZE);
    if(n<=0||(size_t)n>=sizeof(request)){reg_note("ввод в строй: запрос не собрался");return -1;}
    fd=tg_tcp_connect_ipv4(connect_ip&&connect_ip[0]?connect_ip:hostname,port,10000);
    if(fd<0){reg_note("ввод в строй: нет связи с %s:%u",connect_ip&&connect_ip[0]?connect_ip:hostname,(unsigned)port);goto done;}
    result=tg_tls_handshake(ctx,fd,hostname,hostname,mode,&ssl);if(result!=0){reg_note("ввод в строй: TLS с %s не поднялся",hostname);goto done;}
    result=TG_NETWORK_ERROR;
    if(write_all(ssl,(const uint8_t *)request,(size_t)n)!=0||write_all(ssl,proof,TG_ENROLL_SIZE)!=0){
        reg_note("ввод в строй: передача запроса прервана");goto done;
    }
    result=read_response_headers(ssl,response,sizeof(response),&status);
    if(result!=0){
        reg_note(result==TG_SECURITY_ERROR?"ввод в строй: некорректный HTTP-ответ":"ввод в строй: чтение ответа прервано");
        goto done;
    }
    result=status==200?0:status==409?TG_REGISTER_ID_CONFLICT:TG_SECURITY_ERROR;
    if(result!=0)reg_note("ввод в строй: сервер ответил %d",status);
done:
    SSL_free(ssl);if(fd>=0)close(fd);return result;
}

int tg_register_identity(const char *hostname, uint16_t port,
                         const char *connect_ip, const char *ca_bundle,
                         const char *secret, const tg_identity *identity) {
    uint8_t pub[32];
    char pub64[45], body[256], auth[65], host_header[320], request[1024], response[16385];
    unsigned char *ssl64=(unsigned char *)pub64;
    int body_len, req_len, fd=-1, status=0, result=-1;
    SSL_CTX *ctx=NULL; SSL *ssl=NULL;
    if(!hostname || !*hostname || strchr(hostname,'\r') || strchr(hostname,'\n') ||
       !port || !secret || !*secret || !identity || !identity->private_key ||
       tg_identity_public_key(identity,pub)!=0) return -1;
    if(EVP_EncodeBlock(ssl64,pub,sizeof(pub))!=44)return -1;
    pub64[44]='\0';
    body_len=snprintf(body,sizeof(body),"{\"install_id\":\"%s\",\"pubkey\":\"%s\"}",
                      identity->install_id_hex,pub64);
    if(body_len<=0 || (size_t)body_len>=sizeof(body) ||
       tg_register_hmac_hex(secret,body,(size_t)body_len,auth)!=0)return -1;
    int host_len=snprintf(host_header,sizeof(host_header),"%s:%u",hostname,(unsigned)port);
    if(host_len<=0 || (size_t)host_len>=sizeof(host_header))return -1;
    req_len=snprintf(request,sizeof(request),
        "POST /register HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\n"
        "X-Z2K-Auth: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
        host_header,auth,body_len,body);
    if(req_len<=0 || (size_t)req_len>=sizeof(request)){reg_note("регистрация: запрос не собрался");return -1;}
    fd=tg_tcp_connect_ipv4(connect_ip ? connect_ip : hostname,port,10000);
    if(fd<0){reg_note("регистрация: нет связи с %s:%u",connect_ip?connect_ip:hostname,(unsigned)port);goto done;}
    ctx=tg_tls_client_context(ca_bundle); if(!ctx){reg_note("регистрация: доверенные корни не читаются");goto done;}
    ssl=tg_tls_connect_fd(ctx,fd,hostname); if(!ssl){reg_note("регистрация: TLS с %s не поднялся",hostname);goto done;}
    if(write_all(ssl,(const uint8_t *)request,(size_t)req_len)!=0 ||
       read_response_headers(ssl,response,sizeof(response),&status)!=0){reg_note("регистрация: обмен прерван");goto done;}
    result=status==200 ? 0 : status==409 ? TG_REGISTER_ID_CONFLICT : -1;
    if(result==-1)reg_note("регистрация: сервер ответил %d",status);
done:
    SSL_free(ssl); SSL_CTX_free(ctx); if(fd>=0)close(fd);
    OPENSSL_cleanse(auth,sizeof(auth));
    return result;
}
