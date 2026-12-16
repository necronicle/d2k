/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include "../../runtime/d2k_runtime.h"
#include "../../runtime/d2k_meta_names.h"
#include "tg_config.h"
#include "tg_identity.h"
#include "tg_net.h"
#include "tg_quic.h"
#include "tg_register.h"
#include "tg_enroll.h"
#include "tg_session.h"
#include "tg_tunnel.h"
#include "tg_wire.h"
#include "tg_tls.h"
#include "tg_ws.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/rand.h>
#include <signal.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TG_BUILD "d2k-tg-0.3"
#define TG_DEFAULT_WINDOW (2u*1024u*1024u)

static const char *health_path = "/tmp/d2k/d2ktg.health";
static atomic_int health_running, external_available;
typedef struct { int listener; } health_local;
static void *health_thread(void *arg) {
    const health_local *local=arg;
    unsigned tick=0;
    while(atomic_load(&health_running)) {
        if(++tick==10){tg_progress_publish(health_path);tick=0;}
        int ready=d2k_runtime_listener_ready(local->listener);
        (void)d2k_runtime_heartbeat(health_path,NULL,0,ready,atomic_load(&external_available));
        struct timespec delay={.tv_nsec=100000000L};(void)nanosleep(&delay,NULL);
    }
    return NULL;
}
static volatile sig_atomic_t stop_requested;

static void on_signal(int signo) { (void)signo;stop_requested=1; }

static void log_msg(const char *message) {
    time_t now=time(NULL);struct tm tmv;char stamp[32]="unknown-time";
    if(localtime_r(&now,&tmv))strftime(stamp,sizeof(stamp),"%Y-%m-%d %H:%M:%S",&tmv);
    fprintf(stderr,"%s d2ktg: %s\n",stamp,message);fflush(stderr);
}

static int write_status(const char *path,const char *value) {
    char tmp[600];if(!path||!*path||snprintf(tmp,sizeof(tmp),"%s.tmp.%ld",path,(long)getpid())>=(int)sizeof(tmp))return -1;
    int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0644);if(fd<0)return -1;
    size_t len=strlen(value);ssize_t n=write(fd,value,len);int ok=n==(ssize_t)len&&fsync(fd)==0;
    if(close(fd)!=0)ok=0;
    if(!ok||rename(tmp,path)!=0){unlink(tmp);return -1;}
    return 0;
}

static int create_listener(uint16_t port) {
    int fd=socket(AF_INET,SOCK_STREAM,0),one=1;if(fd<0)return -1;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr={.s_addr=htonl(INADDR_ANY)}};
    int flags=fcntl(fd,F_GETFL,0);
    if(flags<0||fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0||
       setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one))!=0||
       bind(fd,(struct sockaddr *)&addr,sizeof(addr))!=0||listen(fd,256)!=0){close(fd);return -1;}
    return fd;
}

static int create_listener6(uint16_t port) {
    int fd=socket(AF_INET6,SOCK_STREAM,0),one=1;
    if (fd<0) return -1;
    struct sockaddr_in6 a={.sin6_family=AF_INET6,.sin6_port=htons(port)};
    int flags=fcntl(fd,F_GETFL,0);
    if (flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0 ||
        setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one)!=0 ||
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one)!=0 ||
        bind(fd,(struct sockaddr *)&a,sizeof a)!=0 || listen(fd,256)!=0) {
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct { SSL *ssl; } session_transport;
static int session_send(void *opaque,const uint8_t *data,size_t len) {
    session_transport *t=opaque;return tg_ws_write_binary(t->ssl,data,len);
}
static int session_read(void *opaque,uint8_t *dst,size_t cap,size_t *len) {
    session_transport *t=opaque;return tg_ws_read_binary_prefix(t->ssl,dst,cap,len);
}

static const char *const official_ips[]={"109.120.146.246","85.192.60.175"};
static const char official_ws_name[]="85.192.60.175.nip.io";
static const char official_enroll_name[]="109.120.146.246.nip.io";

static const char *const mode_names[]={"TLS","short TLS 1.3","TLS 1.2","QUIC"};
static void log_route(const char *ip,enum tg_tls_mode mode,const char *stage) {
    char message[400];
    snprintf(message,sizeof(message),"relay %s (%s): %s",ip,mode_names[mode],stage);
    log_msg(message);
}

static int is_official(const tg_config *cfg,const tg_relay_url *url) {
    return !cfg->relay_secret[0] && (cfg->enroll_port==443 || cfg->enroll_port==9443) && url->port==443 && !strcmp(url->host,official_ws_name) &&
           (!url->connect_ip[0] || !strcmp(url->connect_ip,official_ips[0]));
}

static int establish_ws(SSL_CTX *ctx,const tg_relay_url *url,const char *ip,
                        enum tg_tls_mode mode,const char *ca_bundle,unsigned timeout_ms,SSL **out_ssl,int *out_fd) {
    int fd;
    if(mode==TG_TLS_QUIC) {
        fd=tg_quic_connect(ip,url->port,url->host,ca_bundle);
        if(fd==-2){log_route(ip,mode,"outer certificate verification failed");return TG_SECURITY_ERROR;}
    } else fd=tg_tcp_connect_ipv4(ip,url->port,timeout_ms);
    if(fd<0){log_route(ip,mode,"connection failed");return TG_NETWORK_ERROR;}
    if(mode!=TG_TLS_QUIC) {
        const int enabled=1;
        (void)setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&enabled,sizeof(enabled));
    }
    SSL *ssl=NULL;
    int result=tg_tls_handshake(ctx,fd,url->host,url->host,mode,&ssl);
    if(result==0) {
        char host_header[320];
        snprintf(host_header,sizeof(host_header),"%s:%u",url->host,(unsigned)url->port);
        result=tg_ws_upgrade(ssl,host_header,url->path);
        if(result!=0)log_route(ip,mode,result==TG_NETWORK_ERROR?"WSS upgrade interrupted":"WSS upgrade rejected");
    } else log_route(ip,mode,result==TG_SECURITY_ERROR?"TLS verification failed":"TLS handshake failed");
    if(result!=0){SSL_free(ssl);close(fd);return result;}
    *out_ssl=ssl;*out_fd=fd;return 0;
}

static void close_ws(SSL **ssl,int *fd) {
    if(*ssl){SSL_free(*ssl);*ssl=NULL;}if(*fd>=0){close(*fd);*fd=-1;}
}


typedef struct { uint8_t media[16],regular[16]; unsigned width,port; time_t until; } media_pair;

/* Both sessions use the already registered identity. The primary remains the
 * owner of the transparent listener and handles new flows during reconnects. */
typedef struct {
    SSL_CTX *ctx;
    const tg_relay_url *url;
    const tg_identity *identity;
    const char *ip, *ca;
    enum tg_tls_mode mode;
    tg_tunnel_config tunnel;
    pthread_mutex_t lock;
    int queue;
    atomic_int cancel;
    uint32_t addresses[128];
    media_pair pairs[128];
    size_t pair_count,count;
    time_t reload_at, expires;
} general_lane;

static int tg_general_map_local_request(int fd)
{
    struct sockaddr_in peer;
    socklen_t len = sizeof(peer);
    return getpeername(fd, (struct sockaddr *)&peer, &len) == 0 &&
           len >= sizeof(peer) && peer.sin_family == AF_INET &&
           peer.sin_addr.s_addr == htonl(UINT32_C(0x7f000001));
}

static const char *general_map_path;

static void refresh_routes(general_lane *lane) {
    time_t now=time(NULL);
    if(now>=lane->reload_at) {
        lane->reload_at=now+5;
        FILE *file=fopen(general_map_path,"r");
        if(file) {
            long long expiry=0;
            char addr[32];
            uint32_t addresses[128];
            media_pair pairs[128]={0};
            size_t count=0, pair_count=0;
            if(fscanf(file,"%lld",&expiry)==1 && expiry>now && expiry-now<=86400) {
                int valid=1;
                while(fscanf(file,"%31s",addr)==1) {
                    if (!strcmp(addr,"H") || !strcmp(addr,"A")) {
                        char rest[128];
                        if (!fgets(rest,sizeof rest,file)) { valid=0; break; }
                        continue;
                    }
                    if (!strcmp(addr,"M") || !strcmp(addr,"V") || !strcmp(addr,"P")) {
                        char a[46], b[46];
                        if (pair_count>=128 || fscanf(file,"%45s%45s",a,b)!=2) {
                            valid=0; break;
                        }
                        media_pair *p=&pairs[pair_count];
                        int family=addr[0]=='M'?AF_INET:AF_INET6;
                        p->width=family==AF_INET?4:16;
                        p->port=addr[0]=='P'?5222:443;
                        if (inet_pton(family,a,p->media)!=1 ||
                            (strcmp(b,"-") && inet_pton(family,b,p->regular)!=1)) {
                            valid=0; break;
                        }
                        pair_count++;
                        continue;
                    }
                    if(count==sizeof(addresses)/sizeof(addresses[0]) ||
                       inet_pton(AF_INET,addr,&addresses[count])!=1) {
                        valid=0;
                        break;
                    }
                    count++;
                }
                if(valid && feof(file) && !ferror(file)) {
                    memcpy(lane->addresses,addresses,count*sizeof(*addresses));
                    if (lane->expires==(time_t)expiry && lane->pair_count==pair_count) {
                        for (size_t i=0;i<pair_count;i++)
                            if (lane->pairs[i].width==pairs[i].width && lane->pairs[i].port==pairs[i].port &&
                                !memcmp(lane->pairs[i].media,pairs[i].media,16) &&
                                !memcmp(lane->pairs[i].regular,pairs[i].regular,16))
                                pairs[i].until=lane->pairs[i].until;
                    }
                    memcpy(lane->pairs,pairs,pair_count*sizeof(*pairs));
                    lane->pair_count=pair_count;
                    lane->count=count;
                    lane->expires=(time_t)expiry;
                }
            }
            fclose(file);
        }
    }
}

/* Validate with the same reader the live tunnel uses, before atomic replace. */
static int check_dc_map(const char *path) {
    general_lane check={0};
    general_map_path=path;
    refresh_routes(&check);
    return check.count && check.expires>time(NULL) ? 0 : 1;
}

static int general_destination(general_lane *lane,const uint8_t ip[4]) {
    refresh_routes(lane);
    if(time(NULL)>=lane->expires) return 0;
    for(size_t i=0;i<lane->count;i++) if(!memcmp(ip,&lane->addresses[i],4)) return 1;
    return 0;
}

/* Coalesce misses on the primary loop. The watchdog fetches the VPS map, so
 * network I/O never waits for the map and the current map stays usable. */
static void request_map_refresh(const uint8_t *ip,size_t width) {
    static time_t next;
    static const uint8_t health_ip[4]={149,154,167,99};
    time_t now=time(NULL);
    if (now<next || (width==4 && !memcmp(ip,health_ip,4))) return;
    char file[1024];
    int n=snprintf(file,sizeof file,"%s.refresh",general_map_path);
    if (n<=0 || (size_t)n>=sizeof file) return;
    int fd=open(file,O_WRONLY|O_CREAT|O_EXCL,0600);
    if (fd>=0) close(fd);
    next=now+300;
}

static void observe_destination(void *ctx,const uint8_t *ip,size_t width) {
    general_lane *lane=ctx;
    refresh_routes(lane);
    if (time(NULL)>=lane->expires) return;
    if (width==4 && general_destination(lane,ip)) return;
    for (size_t i=0;i<lane->pair_count;i++)
        if (width==lane->pairs[i].width && !memcmp(ip,lane->pairs[i].media,width)) return;
    request_map_refresh(ip,width);
}

/* A published exact port takes precedence over unrestricted 443.
 * Missing or expired records retain fast failure on IPv6:5222. */
static uint16_t port6(void *ctx,const uint8_t *ip) {
    general_lane *lane=ctx;
    refresh_routes(lane);
    if (time(NULL)>=lane->expires) return 0;
    uint16_t port=0;
    for (size_t i=0;i<lane->pair_count;i++) {
        media_pair *p=&lane->pairs[i];
        if (p->width!=16 || memcmp(ip,p->media,16)) continue;
        if (p->port==5222) return 5222;
        port=443;
    }
    return port;
}

static int media_alternative(void *ctx,const uint8_t *ip,uint8_t *out,size_t width) {
    general_lane *lane=ctx;
    refresh_routes(lane);
    if (time(NULL)>=lane->expires || (width==4 && general_destination(lane,ip))) return 0;
    for (size_t i=0;i<lane->pair_count;i++) {
        media_pair *p=&lane->pairs[i];
        if (width!=p->width || memcmp(ip,p->media,width) || !p->regular[0]) continue;
        memcpy(out,p->regular,width);
        if (width==4 && !general_destination(lane,out)) {
            /* A retired endpoint may fall back to a published media node. */
            size_t j=0;
            for (;j<lane->pair_count;j++) {
                const media_pair *q=&lane->pairs[j];
                if (q->width==4 && !memcmp(q->media,out,4) &&
                    general_destination(lane,q->regular)) break;
            }
            if (j==lane->pair_count) return 0;
        }
        return p->until>time(NULL) ? 2 : 1;
    }
    return 0;
}

/* Only the primary event loop updates the preference for this pair. */
static void media_result(void *ctx,const uint8_t *src,const uint8_t *dst,int ok,size_t width) {
    general_lane *lane=ctx;
    for (size_t i=0;i<lane->pair_count;i++) {
        media_pair *p=&lane->pairs[i];
        if (width==p->width && !memcmp(p->media,src,width) && !memcmp(p->regular,dst,width))
            p->until=ok ? time(NULL)+60 : 0;
    }
}

static int offer_general_client(void *ctx,int fd,const uint8_t ip[4],uint16_t port) {
    general_lane *lane=ctx;
    if(port!=443 || tg_general_map_local_request(fd) || !general_destination(lane,ip)) return 0;
    pthread_mutex_lock(&lane->lock);
    int sent=lane->queue>=0 && send(lane->queue,&fd,sizeof(fd),MSG_DONTWAIT)==sizeof(fd);
    pthread_mutex_unlock(&lane->lock);
    return sent;
}

static int take_general_client(int queue) {
    int fd;
    ssize_t n;
    do { n=recv(queue,&fd,sizeof(fd),MSG_DONTWAIT); } while(n<0 && errno==EINTR);
    if(n==(ssize_t)sizeof(fd)) return fd;
    if(n>=0) errno=EAGAIN;
    return -1;
}

static void *serve_general_lane(void *arg) {
    general_lane *lane=arg;
    while(!atomic_load(&lane->cancel)) {
        SSL *ssl=NULL;
        int relay=-1;
        int rc=establish_ws(lane->ctx,lane->url,lane->ip,lane->mode,lane->ca,5000,&ssl,&relay);
        if(rc==0) {
            session_transport transport={.ssl=ssl};
            tg_session_io io={.ctx=&transport,.send_binary=session_send,.read_binary_prefix=session_read};
            tg_session_state session={0};
            rc=tg_session_authenticate_v2(&io,lane->identity,TG_BUILD,time(NULL),&session);
            int pair[2];
            if(rc==TG_SESSION_V2_OK && socketpair(AF_UNIX,SOCK_DGRAM,0,pair)==0) {
                lane->tunnel.listener_fd=pair[1];
                lane->tunnel.relay_ssl=ssl;
                lane->tunnel.window=session.window?session.window:TG_DEFAULT_WINDOW;
                pthread_mutex_lock(&lane->lock);
                lane->queue=pair[0];
                pthread_mutex_unlock(&lane->lock);
                log_msg("general Telegram relay session authenticated");
                (void)tg_tunnel_run(&lane->tunnel);
                pthread_mutex_lock(&lane->lock);
                lane->queue=-1;
                pthread_mutex_unlock(&lane->lock);
                /* These descriptors were transferred between threads, not duplicated. */
                int fd;
                while((fd=take_general_client(pair[1]))>=0) close(fd);
                close(pair[0]);close(pair[1]);
            }
        }
        close_ws(&ssl,&relay);
        for(int i=0;i<50 && !atomic_load(&lane->cancel);i++) {
            struct timespec pause={.tv_nsec=100000000};
            nanosleep(&pause,NULL);
        }
    }
    return NULL;
}

static int register_identity(const tg_config *cfg,const tg_relay_url *url,const tg_identity *identity,SSL_CTX *ctx,int *selected) {
    const char *where=url->connect_ip[0]?url->connect_ip:url->host;
    if(cfg->relay_secret[0])
        return tg_register_identity(url->host,url->port,where,cfg->ca_bundle,cfg->relay_secret,identity);
    if(!is_official(cfg,url))
        return tg_enroll_identity(url->host,cfg->enroll_port,where,cfg->ca_bundle,identity);
    uint8_t proof[TG_ENROLL_SIZE];
    if(tg_enroll_proof(identity,proof)!=0)return TG_SECURITY_ERROR;
    for(size_t i=0;i<2&&!stop_requested;i++) {
        for(enum tg_tls_mode mode=TG_TLS_DEFAULT;mode<=TG_TLS_12&&!stop_requested;mode++) {
            int rc=tg_enroll_attempt(official_enroll_name,443,official_ips[i],ctx,mode,proof);
            if(rc==0)*selected=(int)i*4+mode;
            else log_route(official_ips[i],mode,tg_register_last_error());
            if(rc!=TG_NETWORK_ERROR)return rc;
        }
    }
    if(stop_requested)return TG_NETWORK_ERROR;
    return tg_enroll_attempt(url->host,9443,official_ips[0],ctx,TG_TLS_DEFAULT,proof);
}

static void interruptible_wait(uint32_t delay_ms) {
    struct timespec req={.tv_sec=(time_t)(delay_ms/1000u),.tv_nsec=(long)(delay_ms%1000u)*1000000L};
    while(!stop_requested&&nanosleep(&req,&req)!=0&&errno==EINTR){}
}

static double random_unit(void) {
    uint64_t value=0;if(RAND_bytes((unsigned char *)&value,sizeof(value))!=1)return 0.5;
    return (double)value/(double)UINT64_MAX;
}

static int run_daemon(const char *config_path) {
    tg_config cfg;tg_relay_url url;tg_identity identity={0};SSL_CTX *ctx=NULL;int listener=-1,listener6=-1,rc=1;pthread_t observer;int observer_started=0;health_local local={0};
    if(tg_config_read(config_path,&cfg)!=0){log_msg("cannot read configuration");return 1;}
    if(!cfg.enabled||!cfg.relay_url[0]||(!cfg.relay_secret[0]&&!cfg.enroll_port)){
        (void)write_status(cfg.status_path,"not_configured\n");tg_config_clean(&cfg);return 0;
    }
    if(tg_relay_url_parse(cfg.relay_url,&url)!=0){log_msg("TG_RELAY_URL must be a valid wss://host[:port]/ws URL");(void)write_status(cfg.status_path,"error\n");goto done;}
    snprintf(url.connect_ip,sizeof url.connect_ip,"%s",cfg.relay_connect_ip);
    ctx=tg_tls_client_context(cfg.ca_bundle);if(!ctx){log_msg("cannot load Telegram relay trust bundle");(void)write_status(cfg.status_path,"error\n");goto done;}
    int fresh_identity=access(cfg.identity_path,F_OK)!=0 && errno==ENOENT;
    if(tg_identity_load_or_mint(cfg.identity_path,&identity)!=0){log_msg("cannot load or create the per-install relay identity");(void)write_status(cfg.status_path,"error\n");goto done;}
    listener=create_listener(cfg.listen_port);if(listener<0){log_msg("cannot bind the Telegram redirect listener");(void)write_status(cfg.status_path,"error\n");goto done;}
    if (is_official(&cfg,&url)) listener6=create_listener6(cfg.listen_port);
    struct sigaction sa;memset(&sa,0,sizeof(sa));sa.sa_handler=on_signal;sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT,&sa,NULL);(void)sigaction(SIGTERM,&sa,NULL);(void)signal(SIGPIPE,SIG_IGN);

    local.listener=listener;atomic_store(&health_running,1);
    /* Only the main thread handles termination: it owns stop_requested and
     * its blocking reconnect wait must receive the signal to be interrupted. */
    sigset_t termination,original_mask;sigemptyset(&termination);
    sigaddset(&termination,SIGINT);sigaddset(&termination,SIGTERM);
    if(pthread_sigmask(SIG_BLOCK,&termination,&original_mask)!=0){log_msg("cannot protect local observer signal mask");goto done;}
    int create_rc=pthread_create(&observer,NULL,health_thread,&local);
    if(create_rc==0)observer_started=1;
    /* Restore even when creation fails; the observer inherited the blocked
     * mask, while main resumes its original termination delivery policy. */
    int restore_rc=pthread_sigmask(SIG_SETMASK,&original_mask,NULL);
    if(restore_rc!=0){log_msg("cannot restore main signal mask");goto done;}
    if(create_rc!=0){log_msg("cannot start local health observer");goto done;}
    unsigned failures=0;
    int healthy=0,eligible=is_official(&cfg,&url),route_count=eligible?8:1;
    int need_registration=fresh_identity || !eligible;
    int cursor=0,tried=0,preferred=-1;
    time_t preferred_until=0;
    while(!stop_requested) {
        atomic_store(&external_available,0);
        (void)write_status(cfg.status_path,"connecting\n");
        if(need_registration) {
            int selected=-1;
            int registered=register_identity(&cfg,&url,&identity,ctx,&selected);
            if(registered==TG_REGISTER_ID_CONFLICT && !eligible) {
                log_msg("custom relay reported an identity conflict");
                if(tg_identity_replace_conflict(cfg.identity_path,&identity)==0)
                    registered=register_identity(&cfg,&url,&identity,ctx,&selected);
            }
            if(registered!=0) {
                char why[220];
                snprintf(why,sizeof why,"relay identity registration failed (%s)",tg_register_last_error());
                log_msg(why);
                interruptible_wait(tg_reconnect_delay_ms(++failures,0,0,random_unit()));
                continue;
            }
            need_registration=0;
            if(selected>=0){cursor=selected;preferred=selected;preferred_until=time(NULL)+300;}
        }
        int route=cursor;
        const char *ip=eligible?official_ips[route/4]:(url.connect_ip[0]?url.connect_ip:url.host);
        enum tg_tls_mode mode=(enum tg_tls_mode)(route%4);
        SSL *ssl=NULL;int relay_fd=-1,protocol_v2=1;
        uint32_t window=TG_DEFAULT_WINDOW;
        tg_session_state session={0};
        int result=establish_ws(ctx,&url,ip,mode,cfg.ca_bundle,eligible?5000:10000,&ssl,&relay_fd);
        time_t began=time(NULL);
        if(result==0) {
            session_transport transport={.ssl=ssl};
            tg_session_io io={.ctx=&transport,.send_binary=session_send,.read_binary_prefix=session_read};
            int auth=tg_session_authenticate_v2(&io,&identity,TG_BUILD,(int64_t)began,&session);
            if(auth==TG_SESSION_FALLBACK_V1) {
                close_ws(&ssl,&relay_fd);
                result=establish_ws(ctx,&url,ip,mode,cfg.ca_bundle,eligible?5000:10000,&ssl,&relay_fd);
                if(result==0) {
                    transport.ssl=ssl;protocol_v2=0;window=0;
                    if(tg_session_authenticate_v1(&io,&identity,(int64_t)time(NULL))!=0){log_route(ip,mode,"mux v1 authentication interrupted");result=TG_NETWORK_ERROR;}
                }
            } else if(auth==TG_SESSION_UNKNOWN_ID) {
                close_ws(&ssl,&relay_fd);
                need_registration=1;
                if(failures++)interruptible_wait(tg_reconnect_delay_ms(failures,0,0,random_unit()));
                continue;
            } else if(auth!=TG_SESSION_V2_OK) {
                log_route(ip,mode,auth==TG_SESSION_IO_ERROR?"mux authentication interrupted":"mux authentication refused");
                result=auth==TG_SESSION_IO_ERROR?TG_NETWORK_ERROR:TG_SECURITY_ERROR;
            } else if(session.window)window=session.window;
        }
        if(result!=0) {
            close_ws(&ssl,&relay_fd);
            if(result==TG_NETWORK_ERROR) {
                cursor=(route+1)%route_count;
                if(++tried<route_count)continue;
                cursor=preferred>=0 && time(NULL)<preferred_until?preferred:0;
            }
            tried=0;
            interruptible_wait(tg_reconnect_delay_ms(++failures,session.retry_after,0,random_unit()));
            continue;
        }
        tried=0;
        if(route!=preferred || began>=preferred_until){preferred=route;preferred_until=began+300;}
        if(eligible)log_route(ip,mode,"authenticated");
        atomic_store(&external_available,1);
        (void)write_status(cfg.status_path,"connected\n");log_msg(protocol_v2?"relay session authenticated (mux v2)":"relay session authenticated (mux v1)");
        tg_tunnel_config tunnel={.relay_ssl=ssl,.listener_fd=listener,.listener6=listener6,.listen_port=cfg.listen_port,
            .protocol_v2=protocol_v2,.window=window,.stop=&stop_requested};
        general_lane lane={.ctx=ctx,.url=&url,.identity=&identity,.ip=ip,.ca=cfg.ca_bundle,
            .mode=mode,.tunnel=tunnel,.queue=-1};
        pthread_t worker;
        int started=0;
        if(general_map_path && eligible && protocol_v2 && mode!=TG_TLS_QUIC &&
           pthread_mutex_init(&lane.lock,NULL)==0) {
            atomic_init(&lane.cancel,0);
            lane.tunnel.cancel=&lane.cancel;
            lane.tunnel.take_client=take_general_client;
            started=pthread_create(&worker,NULL,serve_general_lane,&lane)==0;
            if(started) { tunnel.offer_client=offer_general_client;tunnel.lane_ctx=&lane; }
            else pthread_mutex_destroy(&lane.lock);
        }
        if (general_map_path && eligible && protocol_v2) {
            tunnel.lane_ctx=&lane;
            tunnel.port6=port6;
            tunnel.observe_destination=observe_destination;
            tunnel.alternative=media_alternative;
            tunnel.media_result=media_result;
        }
        int tunnel_rc=tg_tunnel_run(&tunnel);
        if(started) {
            atomic_store(&lane.cancel,1);
            pthread_join(worker,NULL);
            pthread_mutex_destroy(&lane.lock);
        }
        atomic_store(&external_available,0);close_ws(&ssl,&relay_fd);
        time_t lifetime=time(NULL)-began;
        healthy=lifetime>=60;
        if(healthy)failures=0;
        else failures++;
        if(tunnel_rc==TG_TUNNEL_DENIED || tunnel_rc>0)cursor=route;
        else if(healthy)cursor=time(NULL)<preferred_until?preferred:0;
        else {
            preferred=-1;
            cursor=(route+1)%route_count;
        }
        if(!stop_requested){
            if(tunnel_rc<0) { log_msg("relay session ended; reconnecting"); }
            (void)write_status(cfg.status_path,"connecting\n");
            interruptible_wait(tg_reconnect_delay_ms(failures,tunnel_rc>0?(uint32_t)tunnel_rc:0,healthy,random_unit()));
        }
    }
    (void)write_status(cfg.status_path,"stopped\n");rc=0;
done:
    atomic_store(&health_running,0);if(observer_started)(void)pthread_join(observer,NULL);
    if(listener6>=0)close(listener6);
    if(listener>=0)close(listener);
    if(ctx)SSL_CTX_free(ctx);
    tg_identity_cleanup(&identity);tg_config_clean(&cfg);return rc;
}

static int check_config(const char *path) {
    tg_config cfg;tg_relay_url url;
    int ok=tg_config_read(path,&cfg)==0;
    if(ok)ok=(cfg.relay_secret[0]||cfg.enroll_port)&&cfg.relay_url[0]&&access(cfg.ca_bundle,R_OK)==0&&
        tg_relay_url_parse(cfg.relay_url,&url)==0;
    tg_config_clean(&cfg);return ok?0:1;
}

static int redirect_log(const char *path) {
    if(!path||!*path)return 0;
    int fd=open(path,O_WRONLY|O_CREAT|O_APPEND|O_NOFOLLOW,0644);if(fd<0)return -1;
    if(dup2(fd,STDERR_FILENO)<0){close(fd);return -1;}close(fd);return 0;
}

/* The DNS helper checks TCP on native answers. Only a substitution needs
 * an additional authenticated handshake for the original service name. */
static int meta_edge(const char *host,const char *ip,const char *ca) {
    struct in_addr addr;
    if(inet_pton(AF_INET,ip,&addr)!=1 || (host && !d2k_meta_observed_name(host)))return 2;
    int fd=tg_tcp_connect_ipv4(ip,443,2500);
    if(fd<0)return 1;
    if(!host){close(fd);return 0;}
    SSL_CTX *ctx=tg_tls_client_context(ca);
    SSL *ssl=NULL;
    if(ctx) (void)tg_tls_handshake(ctx,fd,host,host,TG_TLS_DEFAULT,&ssl);
    int ok=ssl!=NULL;
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return ok?0:1;
}

static int offline_self_check(void) {
    uint8_t encoded[8], payload[2]={0x12,0x34}; tg_frame frame;
    size_t n=tg_mux_encode(encoded,sizeof encoded,7,1,payload,sizeof payload);
    if(n!=5||tg_mux_decode(encoded,n,&frame)!=0||frame.stream_id!=7||frame.type!=1||frame.payload_len!=2||memcmp(frame.payload,payload,2))return -1;
    return OPENSSL_init_ssl(0,NULL)==1?0:-1;
}

int main(int argc,char **argv) {
    if(argc==3 && !strcmp(argv[1],"--meta-tcp"))return meta_edge(NULL,argv[2],NULL);
    if(argc==5 && !strcmp(argv[1],"--meta-cert")){
        (void)signal(SIGPIPE,SIG_IGN);
        alarm(6);
        return meta_edge(argv[2],argv[3],argv[4]);
    }
    int offline = d2k_runtime_offline(argc, argv, "d2ktg", offline_self_check);
    if (offline >= 0) return offline;
    general_map_path=getenv("D2K_TG_GENERAL_MAP");
    const char *config="/opt/d2k/config",*log_path=NULL;
    if(argc==2&&strcmp(argv[1],"--version")==0){puts(TG_BUILD " features=per-install-enrollment release=" D2K_RELEASE_ID);return 0;}
    if(argc==2&&strcmp(argv[1],"--help")==0){puts("d2ktg [--config FILE]");return 0;}
    if(argc==3&&strcmp(argv[1],"--check-dc-map")==0)return check_dc_map(argv[2]);
    if(argc==3&&strcmp(argv[1],"--check-config")==0)return check_config(argv[2]);
    for(int i=1;i<argc;i++) {
        if(strcmp(argv[i],"--health-file")==0&&i+1<argc)health_path=argv[++i];
        else if(strcmp(argv[i],"--config")==0&&i+1<argc)config=argv[++i];
        else if(strcmp(argv[i],"--log")==0&&i+1<argc)log_path=argv[++i];
        else {fprintf(stderr,"usage: d2ktg [--config FILE] [--log FILE]\n");return 2;}
    }
    if(redirect_log(log_path)!=0){fprintf(stderr,"d2ktg: cannot open configured log file\n");return 1;}
    return run_daemon(config);
}
