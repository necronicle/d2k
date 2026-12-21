/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_tls.h"

#include <arpa/inet.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <string.h>

SSL_CTX *tg_tls_client_context(const char *ca_bundle) {
    SSL_CTX *ctx;
    if (!ca_bundle || !*ca_bundle) return NULL;
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) return NULL;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_load_verify_locations(ctx, ca_bundle, NULL) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    return ctx;
}

SSL *tg_tls_connect_fd(SSL_CTX *ctx, int fd, const char *hostname) {
    return tg_tls_connect_fd_sni(ctx, fd, hostname, hostname);
}

SSL *tg_tls_connect_fd_sni(SSL_CTX *ctx, int fd, const char *hostname, const char *sni) {
    SSL *ssl=NULL;
    (void)tg_tls_handshake(ctx,fd,hostname,sni,TG_TLS_DEFAULT,&ssl);
    return ssl;
}

int tg_tls_handshake(SSL_CTX *ctx,int fd,const char *hostname,const char *sni,
                     enum tg_tls_mode mode,SSL **result) {
    struct in_addr v4;
    struct in6_addr v6;
    int is_ip, ok;
    SSL *ssl;
    X509_VERIFY_PARAM *param;
    *result=NULL;
    if (!ctx || fd < 0 || !hostname || !*hostname || !sni || !*sni) return TG_SECURITY_ERROR;
    is_ip = inet_pton(AF_INET, hostname, &v4) == 1 ||
            inet_pton(AF_INET6, hostname, &v6) == 1;
    ssl = SSL_new(ctx);
    if (!ssl) return TG_SECURITY_ERROR;
    if ((mode==TG_TLS_SHORT13 || mode==TG_TLS_QUIC) &&
        !(SSL_set_min_proto_version(ssl,TLS1_3_VERSION) &&
          SSL_set_max_proto_version(ssl,TLS1_3_VERSION) &&
          SSL_set1_groups_list(ssl,"X25519:P-256"))) {
        SSL_free(ssl); return TG_SECURITY_ERROR;
    }
    if (mode==TG_TLS_12 && !SSL_set_max_proto_version(ssl,TLS1_2_VERSION)) {
        SSL_free(ssl); return TG_SECURITY_ERROR;
    }
    param = SSL_get0_param(ssl);
    ok = param && (is_ip ? X509_VERIFY_PARAM_set1_ip_asc(param, hostname) == 1
                         : X509_VERIFY_PARAM_set1_host(param, hostname, 0) == 1);
    if (ok && !is_ip) ok = SSL_set_tlsext_host_name(ssl, sni) == 1;
    if (ok) ok = SSL_set_fd(ssl, fd) == 1;
    if (!ok) { SSL_free(ssl); return TG_SECURITY_ERROR; }
    ERR_clear_error();
    int connected=SSL_connect(ssl);
    if (SSL_get_verify_result(ssl)!=X509_V_OK) { SSL_free(ssl); return TG_SECURITY_ERROR; }
    if (connected!=1) {
        unsigned long error=ERR_peek_last_error();
        SSL_free(ssl);
        if(ERR_GET_LIB(error)==ERR_LIB_SSL) {
            switch(ERR_GET_REASON(error)) {
            case SSL_R_SSLV3_ALERT_BAD_CERTIFICATE:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_EXPIRED:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_REVOKED:
            case SSL_R_SSLV3_ALERT_CERTIFICATE_UNKNOWN:
            case SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED:
            case SSL_R_TLSV1_ALERT_ACCESS_DENIED:
            case SSL_R_TLSV1_ALERT_UNKNOWN_CA:
                return TG_SECURITY_ERROR;
            }
        }
        return TG_NETWORK_ERROR;
    }
    *result=ssl;
    return 0;
}
