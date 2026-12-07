/* SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT */
#define main daemon_entry
#define tg_config_read fixture_config
#define tg_tcp_connect_ipv4 fixture_tcp
#define tg_tls_handshake fixture_tls
#define tg_ws_upgrade fixture_upgrade
#define tg_enroll_attempt fixture_enroll
#define tg_register_last_error fixture_reg_error
#define tg_register_identity fixture_secret
#define tg_session_authenticate_v2 fixture_auth
#define tg_tunnel_run fixture_tunnel
#define tg_reconnect_delay_ms fixture_delay
#include "src/main.c"
#undef main
#include <assert.h>

enum scenario { FRESH, PERSISTED, UNKNOWN, DENIED, CERTIFICATE, SHORT_SESSION, LEGACY_PORT, CUSTOM };
static enum scenario scenario;
static char fixture_dir[]="/tmp/d2ktg-client-XXXXXX";
static char install_id[33];
static unsigned connections,registrations,auth_calls,tunnels;

int fixture_config(const char *unused,tg_config *cfg) {
    (void)unused;
    memset(cfg,0,sizeof(*cfg));
    cfg->enabled=1;cfg->enroll_port=9443;
    strcpy(cfg->relay_url,"wss://85.192.60.175.nip.io/ws");
    snprintf(cfg->identity_path,sizeof(cfg->identity_path),"%s/id",fixture_dir);
    snprintf(cfg->status_path,sizeof(cfg->status_path),"%s/status",fixture_dir);
    strcpy(cfg->ca_bundle,"../files/tg-roots.pem");
    if(scenario==CUSTOM) {
        strcpy(cfg->relay_url,"wss://custom.test:8443/ws");
        strcpy(cfg->relay_connect_ip,"192.0.2.10");
        strcpy(cfg->relay_secret,"test-only");
    }
    return 0;
}

const char *fixture_reg_error(void) { return "simulated enrollment failure"; }

int fixture_secret(const char *name,uint16_t port,const char *ip,const char *roots,
                   const char *secret,const tg_identity *identity) {
    assert(scenario==CUSTOM && registrations<2 && !connections && identity && roots);
    assert(!strcmp(name,"custom.test") && !strcmp(ip,"192.0.2.10") && port==8443);
    assert(!strcmp(secret,"test-only"));
    if(registrations++==0) {
        assert(!strcmp(install_id,identity->install_id_hex));
        return TG_REGISTER_ID_CONFLICT;
    }
    assert(strcmp(install_id,identity->install_id_hex));
    strcpy(install_id,identity->install_id_hex);
    return 0;
}

int fixture_tcp(const char *ip,uint16_t port,unsigned timeout) {
    assert(connections<3);
    if(scenario==CUSTOM)assert(!strcmp(ip,"192.0.2.10") && port==8443 && timeout==10000);
    else assert(!strcmp(ip,official_ips[0]) && port==443 && timeout==5000);
    connections++;
    return open("/dev/null",O_RDWR);
}

int fixture_tls(SSL_CTX *ctx,int fd,const char *host,const char *sni,
                enum tg_tls_mode mode,SSL **out) {
    assert(fd>=0 && !strcmp(host,scenario==CUSTOM?"custom.test":official_ws_name) && !strcmp(sni,host));
    enum tg_tls_mode expected=TG_TLS_DEFAULT;
    if((scenario==SHORT_SESSION && connections==2) || scenario==FRESH)expected=TG_TLS_SHORT13;
    assert(mode==expected);
    if(scenario==CERTIFICATE)return TG_SECURITY_ERROR;
    *out=SSL_new(ctx);assert(*out);
    return 0;
}

int fixture_upgrade(SSL *ssl,const char *host,const char *path) {
    assert(ssl && !strcmp(host,scenario==CUSTOM?"custom.test:8443":"85.192.60.175.nip.io:443") && !strcmp(path,"/ws"));
    return 0;
}

int fixture_enroll(const char *host,uint16_t port,const char *ip,SSL_CTX *ctx,
                   enum tg_tls_mode mode,const uint8_t proof[TG_ENROLL_SIZE]) {
    assert(ctx && proof && registrations<7);
    if(scenario==LEGACY_PORT && registrations==6) {
        assert(!strcmp(host,official_ws_name) && port==9443);
    } else {
        assert(!strcmp(host,official_enroll_name) && port==443);
    }
    assert(!strcmp(ip,official_ips[registrations>=3 && registrations<6]));
    assert((unsigned)mode==registrations%3);
    registrations++;
    if(scenario==FRESH && registrations==1)return TG_NETWORK_ERROR;
    if(scenario==LEGACY_PORT && registrations<=6)return TG_NETWORK_ERROR;
    return 0;
}

int fixture_auth(const tg_session_io *io,const tg_identity *identity,const char *build,
                 int64_t now,tg_session_state *state) {
    assert(io && identity && build && now && state);
    auth_calls++;
    if(!install_id[0])strcpy(install_id,identity->install_id_hex);
    assert(!strcmp(install_id,identity->install_id_hex));
    if(scenario==UNKNOWN && auth_calls==1)return TG_SESSION_UNKNOWN_ID;
    if(scenario==DENIED)return TG_SESSION_ERROR;
    return TG_SESSION_V2_OK;
}

int fixture_tunnel(const tg_tunnel_config *cfg) {
    assert(cfg->protocol_v2);
    tunnels++;
    if(scenario!=SHORT_SESSION || tunnels==2)stop_requested=1;
    return -1;
}

uint32_t fixture_delay(unsigned failures,uint32_t retry_after,int healthy,double random_value) {
    (void)failures;(void)retry_after;(void)healthy;(void)random_value;
    if(scenario==DENIED || scenario==CERTIFICATE)stop_requested=1;
    return 0;
}

static void run(enum scenario selected,unsigned dial,unsigned enroll,unsigned auth,unsigned live) {
    scenario=selected;connections=registrations=auth_calls=tunnels=0;stop_requested=0;
    assert(run_daemon("")==0);
    assert(connections==dial && registrations==enroll && auth_calls==auth && tunnels==live);
}

int main(void) {
    char path[512],observer[512];assert(mkdtemp(fixture_dir));
    snprintf(observer,sizeof(observer),"%s/health",fixture_dir);health_path=observer;
    run(FRESH,1,2,1,1);
    run(PERSISTED,1,0,1,1);
    run(UNKNOWN,2,1,2,1);
    run(DENIED,1,0,1,0);
    run(CERTIFICATE,1,0,0,0);
    run(SHORT_SESSION,2,0,2,2);
    snprintf(path,sizeof(path),"%s/id",fixture_dir);assert(unlink(path)==0);
    install_id[0]=0;run(LEGACY_PORT,1,7,1,1);
    run(CUSTOM,1,2,1,1);
    unlink(path);unlink(observer);
    snprintf(path,sizeof(path),"%s/status",fixture_dir);unlink(path);
    assert(rmdir(fixture_dir)==0);
    puts("client registration and reconnect tests: ok");
    return 0;
}
