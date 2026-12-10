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
#include <poll.h>

enum scenario { FRESH, PERSISTED, UNKNOWN, DENIED, CERTIFICATE, SHORT_SESSION, LEGACY_PORT, CUSTOM, DUAL };
static enum scenario scenario;
static char fixture_dir[]="/tmp/d2ktg-client-XXXXXX";
static char install_id[33];
static unsigned connections,registrations,auth_calls;
static atomic_uint tunnels;
static const char *dns_cert_name;
static const char *dns_sni;
static enum tg_tls_mode dns_tls_mode;
static int dns_reject_certificate;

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
    if(dns_cert_name) {
        assert(!strcmp(ip,"192.0.2.10") && port==443 && timeout==3000);
        return open("/dev/null",O_RDWR);
    }
    assert(connections<3);
    if(scenario==CUSTOM)assert(!strcmp(ip,"192.0.2.10") && port==8443 && timeout==10000);
    else assert(!strcmp(ip,official_ips[0]) && port==443 && timeout==5000);
    connections++;
    return open("/dev/null",O_RDWR);
}

int fixture_tls(SSL_CTX *ctx,int fd,const char *host,const char *sni,
                enum tg_tls_mode mode,SSL **out) {
    if(dns_cert_name) {
        assert(fd>=0 && !strcmp(host,dns_cert_name));
        assert(!strcmp(sni,dns_sni) && mode==dns_tls_mode);
        if(dns_reject_certificate) {
            *out=NULL;
            return TG_SECURITY_ERROR;
        }
        *out=SSL_new(ctx);assert(*out);
        return 0;
    }
    assert(fd>=0 && !strcmp(host,scenario==CUSTOM?"custom.test":official_ws_name) && !strcmp(sni,host));
    enum tg_tls_mode expected=TG_TLS_DEFAULT;
    if((scenario==SHORT_SESSION && connections==2) || scenario==FRESH)expected=TG_TLS_SHORT13;
    assert(mode==expected);
    if(scenario==CERTIFICATE)return TG_SECURITY_ERROR;
    *out=SSL_new(ctx);assert(*out);
    return 0;
}

static void test_dns_edge_probe(void) {
    const char *ip="192.0.2.10";
    const char *ca="../files/tg-roots.pem";
    dns_sni=ip;
    dns_tls_mode=TG_TLS_12;
    dns_cert_name="instagram.com";
    assert(check_instagram_ip("instagram.com",ip,ca)==0);
    assert(check_instagram_ip("instagram.c10r.instagram.com",ip,ca)==0);
    dns_cert_name="scontent.cdninstagram.com";
    assert(check_instagram_ip(dns_cert_name,ip,ca)==0);
    dns_reject_certificate=1;
    assert(check_instagram_ip(dns_cert_name,ip,ca)==1);
    dns_reject_certificate=0;
    dns_cert_name="web.whatsapp.com";
    assert(check_instagram_ip(dns_cert_name,ip,ca)==0);
    dns_cert_name="static.xx.fbcdn.net";
    assert(check_instagram_ip(dns_cert_name,ip,ca)==0);
    dns_cert_name="scontent-fra3-1.cdninstagram.com";
    assert(check_instagram_ip(dns_cert_name,ip,ca)==0);
    dns_cert_name="test-gateway.instagram.com";
    assert(check_instagram_ip(dns_cert_name,ip,ca)==0);
    dns_reject_certificate=1;
    assert(check_instagram_ip(dns_cert_name,ip,ca)==1);
    dns_reject_certificate=0;
    assert(check_instagram_ip("video-edge.fbcdn.net.example.org",ip,ca)==2);
    dns_cert_name=NULL;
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
    if(scenario==DUAL) {
        if(cfg->take_client) {
            struct pollfd pending={.fd=cfg->listener_fd,.events=POLLIN};
            assert(poll(&pending,1,3000)==1);
            int client=cfg->take_client(pending.fd);
            assert(client>=0 && write(client,"g",1)==1);
            close(client);
            while(!atomic_load(cfg->cancel)) {
                struct timespec pause={.tv_nsec=1000000};nanosleep(&pause,NULL);
            }
        } else {
            int pair[2];
            assert(socketpair(AF_UNIX,SOCK_STREAM,0,pair)==0);
            uint8_t target[4]={149,154,167,50};
            int sent=0;
            for(int i=0;i<300 && !sent;i++) {
                sent=cfg->offer_client(cfg->lane_ctx,pair[0],target,443);
                if(!sent){struct timespec pause={.tv_nsec=10000000};nanosleep(&pause,NULL);}
            }
            assert(sent);
            struct pollfd pending={.fd=pair[1],.events=POLLIN};
            char reply=0;
            assert(poll(&pending,1,3000)==1 && read(pair[1],&reply,1)==1 && reply=='g');
            close(pair[1]);
            stop_requested=1;
        }
        return 0;
    }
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

static void test_general_publish(void) {
    char path[512], actual[512], expected[512];
    snprintf(path,sizeof(path),"%s/published",fixture_dir);
    int64_t now=time(NULL);
    tg_dc_endpoint options[]={
        {.id=1,.family=AF_INET,.address={149,154,175,52},.port=80,.media_only=1},
        {.id=1,.family=AF_INET,.address={149,154,175,52},.port=443},
        {.id=2,.family=AF_INET,.address={149,154,167,41},.port=443},
        {.id=2,.family=AF_INET,.address={149,154,167,41},.port=443,.media_only=1},
        {.id=2,.family=AF_INET,.address={149,154,167,151},.port=443,.cdn=1},
        {.id=4,.family=AF_INET,.address={149,154,167,91},.port=80,.this_port_only=1}
    };
    tg_dc_snapshot snapshot={.config_expires=now+600,.endpoints=options,
        .endpoint_count=sizeof(options)/sizeof(*options)};
    assert(tg_general_map_publish(path,&snapshot,now)==0);
    snapshot.config_expires=now-1;
    assert(tg_general_map_publish(path,&snapshot,now)!=0);
    FILE *map=fopen(path,"r");assert(map);
    size_t got=fread(actual,1,sizeof(actual)-1,map);assert(!ferror(map));
    actual[got]=0;assert(fclose(map)==0);
    snprintf(expected,sizeof(expected),"%lld\n149.154.175.52\n149.154.167.50\n",(long long)(now+600));
    assert(!strcmp(actual,expected));
    assert(unlink(path)==0);
}

static void test_general_handoff(void) {
    char map[512];
    snprintf(map,sizeof(map),"%s/general.map",fixture_dir);
    general_map_path=map;
    general_lane lane={.lock=PTHREAD_MUTEX_INITIALIZER,.queue=-1};
    uint8_t ordinary[4]={149,154,167,41},media[4]={149,154,162,123};
    uint8_t fallback[4]={149,154,167,50};
    assert(!general_destination(&lane,fallback));
    assert(!general_destination(&lane,ordinary));
    FILE *out=fopen(map,"w");assert(out);
    fprintf(out,"%lld\n149.154.167.41\n",(long long)time(NULL)+600);
    assert(fclose(out)==0);
    lane.reload_at=0;
    assert(general_destination(&lane,ordinary));
    assert(!general_destination(&lane,media));
    int client[2],queue[2];
    assert(socketpair(AF_UNIX,SOCK_STREAM,0,client)==0);
    assert(socketpair(AF_UNIX,SOCK_DGRAM,0,queue)==0);
    assert(!offer_general_client(&lane,client[0],ordinary,443));
    lane.queue=queue[0];
    assert(!offer_general_client(&lane,client[0],media,443));
    assert(!offer_general_client(&lane,client[0],ordinary,80));
    assert(offer_general_client(&lane,client[0],ordinary,443));
    int accepted=take_general_client(queue[1]);
    assert(accepted==client[0]);
    assert(write(accepted,"x",1)==1);
    char byte=0;assert(read(client[1],&byte,1)==1 && byte=='x');
    assert(take_general_client(queue[1])<0 && (errno==EAGAIN || errno==EWOULDBLOCK));
    lane.expires=time(NULL)-1;
    assert(!general_destination(&lane,ordinary));
    assert(!general_destination(&lane,fallback));
    close(accepted);close(client[1]);close(queue[0]);close(queue[1]);
    pthread_mutex_destroy(&lane.lock);
    assert(unlink(map)==0);
    general_map_path=NULL;
}

int main(void) {
    char path[512],observer[512];assert(mkdtemp(fixture_dir));
    snprintf(observer,sizeof(observer),"%s/health",fixture_dir);health_path=observer;
    test_general_publish();
    test_general_handoff();
    test_dns_edge_probe();
    run(FRESH,1,2,1,1);
    run(PERSISTED,1,0,1,1);
    char live_map[512];
    snprintf(live_map,sizeof(live_map),"%s/dual.map",fixture_dir);
    FILE *map=fopen(live_map,"w");assert(map);
    fprintf(map,"%lld\n149.154.167.50\n",(long long)time(NULL)+600);
    assert(fclose(map)==0);
    general_map_path=live_map;
    run(DUAL,2,0,2,2);
    assert(unlink(live_map)==0);
    general_map_path=NULL;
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
