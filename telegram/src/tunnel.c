/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_tunnel.h"
#include "tg_listener.h"
#include "tg_session.h"
#include "tg_streams.h"
#include "tg_wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <inttypes.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { MUX_DIAL_FAILED=5 }; /* v2 CONNECT_FAIL reason, not the frame type */
enum { MUX_CONNECT=1,MUX_DATA=2,MUX_CLOSE=3,MUX_CONNECT_OK=4,MUX_CONNECT_FAIL=5,
       MUX_WINDOW=9,MUX_INFO=10 };
enum { INFO_RETRY_AFTER=1,INFO_GOODBYE=4 };

typedef struct { const tg_tunnel_config *config; tg_stream_table *streams; tg_ws_pump *pump; uint32_t retry_after; } relay_ctx;


static uint64_t monotonic_ms(void) {
    struct timespec ts;if(clock_gettime(CLOCK_MONOTONIC,&ts)!=0)return 0;
    return (uint64_t)ts.tv_sec*1000u+(uint64_t)ts.tv_nsec/1000000u;
}

/* Mux v1/v2 have no directional FIN. Give an outstanding response time
 * to arrive, and extend the grace period while bytes are still flowing. */
static uint64_t stream_idle_limit_ms(const tg_stream *s) {
    return s->local_eof ? 2000u : TG_STREAM_IDLE_TIMEOUT_MS;
}

static int queue_mux(tg_ws_pump *pump,uint16_t id,uint8_t type,const uint8_t *payload,size_t len) {
    if(len>65535) { return -1; }
    uint8_t *frame=malloc(len+3);if(!frame)return -1;
    size_t n=tg_mux_encode(frame,len+3,id,type,payload,len);
    int rc=n?tg_ws_pump_queue_binary(pump,frame,n):-1;free(frame);return rc;
}

/* No payload or client identifiers. One bounded history for both lanes. */
enum { HISTORY = 24 };
static pthread_mutex_t history_lock = PTHREAD_MUTEX_INITIALIZER;
static tg_progress history[HISTORY];
static unsigned next_record, dirty;

static void track_up(tg_stream *s, uint64_t now, size_t n) {
    if (!s->stats.up) s->stats.first_up = now;
    s->stats.up += n;
}

static void track_down(tg_stream *s, uint64_t now, size_t n) {
    tg_progress *p = &s->stats;
    if (!n) return;
    if (!p->down && p->up) p->first_ms = now - p->first_up;
    p->down += n;
    if (p->down - p->delivered > p->peak) p->peak = p->down - p->delivered;
}

static void remember(tg_stream *s, const char *reason) {
    pthread_mutex_lock(&history_lock);
    history[next_record] = s->stats;
    history[next_record].reason = reason;
    next_record = (next_record + 1) % HISTORY;
    dirty = 1;
    pthread_mutex_unlock(&history_lock);
}

void tg_progress_publish(const char *health_path) {
    tg_progress copy[HISTORY];
    pthread_mutex_lock(&history_lock);
    if (!dirty) { pthread_mutex_unlock(&history_lock); return; }
    for (unsigned i=0; i<HISTORY; i++) copy[i]=history[(next_record+i)%HISTORY];
    dirty=0;
    pthread_mutex_unlock(&history_lock);
    char path[1024], tmp[1040];
    int n=snprintf(path,sizeof path,"%s.streams",health_path);
    if (n<=0 || (size_t)n>=sizeof path) return;
    snprintf(tmp,sizeof tmp,"%s.XXXXXX",path);
    int fd=mkstemp(tmp);
    if (fd<0) return;
    FILE *out=fdopen(fd,"w");
    if (!out) { close(fd); unlink(tmp); return; }
    fprintf(out,"opened_ms connect_ms first_byte_ms up down delivered peak reason destination port\n");
    for (unsigned i=0; i<HISTORY; i++) {
        const tg_progress *p=&copy[i];
        if (p->reason) {
            char addr[INET6_ADDRSTRLEN]="-";
            if (p->port)
                (void)inet_ntop(p->ipv6 ? AF_INET6 : AF_INET,p->destination,addr,sizeof addr);
            fprintf(out,"%"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %"PRIu64" %s %s %u\n",
                    p->opened,p->connect_ms,p->first_ms,p->up,p->down,p->delivered,p->peak,p->reason,addr,(unsigned)p->port);
        }
    }
    int ok=!ferror(out);
    if (fclose(out) || !ok || rename(tmp,path)) unlink(tmp);
}

static void close_local_stream(tg_stream_table *table,tg_stream *s,int notify_relay,tg_ws_pump *pump) {
    if(!s)return;
    remember(s,s->stats.reason ? s->stats.reason : (s->local_eof ? "eof" : "io"));
    if(notify_relay)(void)queue_mux(pump,s->id,MUX_CLOSE,NULL,0);
    tg_stream_remove(table,s);
}

static int send_connect(tg_stream *,tg_stream_table *,tg_ws_pump *);

/* Retry only a refused OPEN. Nobody has read application data from fd yet.
 * A new stream ID isolates late frames. Keep the original absolute deadline. */
static int retry_open(relay_ctx *ctx,tg_stream *old) {
    const tg_tunnel_config *cfg=ctx->config;
    uint8_t alt[16];
    int v6=old->target_ipv6[0]!=0;
    size_t width=v6?16:4;
    const uint8_t *target=v6?old->target_ipv6:old->target_ipv4;
    const uint8_t *original=old->via_alt ? old->original : target;
    if (!old->connect_pending || old->connected || old->local_eof || old->retried ||
        old->target_port!=443 || !cfg->alternative || old->stats.up || old->stats.down ||
        !cfg->alternative(cfg->lane_ctx,original,alt,width)) return 0;
    if (old->via_alt) {
        if (memcmp(alt,target,width)) return 0;
        memcpy(alt,original,width);
    }
    if (!memcmp(alt,target,width) || (v6 ? (alt[0]&0xe0)!=0x20 : tg_listener_is_self_dial(alt,443,NULL,0)) ||
        monotonic_ms()>=old->connect_deadline_ms) return 0;
    tg_stream *s=tg_stream_open(ctx->streams);
    if (!s) return 0;
    s->fd=old->fd; old->fd=-1;
    s->stats.opened=old->stats.opened;
    s->last_activity_ms=old->last_activity_ms;
    s->connect_deadline_ms=old->connect_deadline_ms;
    s->target_port=443;
    memcpy(v6?s->target_ipv6:s->target_ipv4,alt,width);
    s->retried=1;
    s->via_alt=!old->via_alt;
    memcpy(s->original,original,width);
    remember(old,"retry");
    tg_stream_remove(ctx->streams,old);
    if (send_connect(s,ctx->streams,ctx->pump)!=0)
        close_local_stream(ctx->streams,s,0,ctx->pump);
    return 1;
}

static int relay_message(void *opaque,const uint8_t *bytes,size_t len) {
    relay_ctx *ctx=opaque;tg_frame f;
    if(tg_mux_decode(bytes,len,&f)!=0)return -1;
    if(f.stream_id==0) {
        if(f.type!=MUX_INFO)return -1;
        uint8_t kind;uint32_t arg;const uint8_t *text;size_t text_len;
        if(tg_info_decode(f.payload,f.payload_len,&kind,&arg,&text,&text_len)!=0)return -1;
        (void)text;(void)text_len;
        if(kind==INFO_RETRY_AFTER)ctx->retry_after=arg>TG_MAX_RETRY_AFTER_SEC?TG_MAX_RETRY_AFTER_SEC:arg;
        if(kind==INFO_GOODBYE)return -1;
        return 0;
    }
    tg_stream *s=tg_stream_find(ctx->streams,f.stream_id);if(!s)return 0;
    switch(f.type) {
    case MUX_CONNECT_OK: {
        if(!s->connect_pending)return -1;
        uint32_t credit=UINT32_MAX;
        if(ctx->config->protocol_v2 && tg_window_decode(f.payload,f.payload_len,&credit)!=0)return -1;
        if(tg_stream_connect_ok(ctx->streams,s,credit)!=0)return -1;
        s->stats.connect_ms=monotonic_ms()-s->stats.opened;
        return 0;
    }
    case MUX_CONNECT_FAIL:
        if (ctx->config->protocol_v2 && f.payload_len && f.payload[0]==MUX_DIAL_FAILED) {
            if (s->via_alt && ctx->config->media_result && s->connect_pending)
                ctx->config->media_result(ctx->config->lane_ctx,s->original,
                    s->target_ipv6[0]?s->target_ipv6:s->target_ipv4,0,s->target_ipv6[0]?16:4);
            if (retry_open(ctx,s)) return 0;
        }
        remember(s,"refused");tg_stream_connect_fail(ctx->streams,s);tg_stream_remove(ctx->streams,s);return 0;
    case MUX_DATA:
        if(!s->connected || tg_stream_queue_remote_data(s,f.payload,f.payload_len)!=0) {
            close_local_stream(ctx->streams,s,1,ctx->pump);return 0;
        }
        s->last_activity_ms=monotonic_ms();
        track_down(s,s->last_activity_ms,f.payload_len);
        return 0;
    case MUX_CLOSE:
        if(tg_stream_remote_close(s)!=0)return -1;
        if(tg_stream_ready_to_close(s)&&s->local_pending_len==0){remember(s,"remote");tg_stream_remove(ctx->streams,s);}
        return 0;
    case MUX_WINDOW: {
        uint32_t credit;if(!ctx->config->protocol_v2||tg_window_decode(f.payload,f.payload_len,&credit)!=0)return -1;
        tg_stream_grant_credit(s,credit);return 0;
    }
    default:return -1;
    }
}

static int set_nonblocking(int fd) {
    int flags=fcntl(fd,F_GETFL,0);return flags<0?-1:fcntl(fd,F_SETFL,flags|O_NONBLOCK);
}

static int send_connect(tg_stream *s,tg_stream_table *table,tg_ws_pump *pump) {
    int rc=tg_stream_connect_begin(table,s);if(rc!=0)return rc;
    uint8_t payload[19];size_t len=0;
    int v6=s->target_ipv6[0]!=0;
    s->stats.ipv6=v6;
    s->stats.port=s->target_port;
    memcpy(s->stats.destination,v6?s->target_ipv6:s->target_ipv4,v6?16:4);
    if(tg_connect_encode(payload,sizeof(payload),v6?AF_INET6:AF_INET,
                         v6?s->target_ipv6:s->target_ipv4,s->target_port,&len)!=0 ||
       queue_mux(pump,s->id,MUX_CONNECT,payload,len)!=0) {
        tg_stream_connect_fail(table,s);return -1;
    }
    return 0;
}

static void accept_clients(const tg_tunnel_config *cfg,tg_stream_table *table,tg_ws_pump *pump,int v6) {
    for(;;) {
        int fd=cfg->take_client ? cfg->take_client(cfg->listener_fd) : accept(v6?cfg->listener6:cfg->listener_fd,NULL,NULL);
        if(fd<0){if(errno==EINTR)continue;if(errno==EAGAIN||errno==EWOULDBLOCK)return;return;}
        if(set_nonblocking(fd)!=0) { close(fd);continue; }
        int one=1;(void)setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
        (void)setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,&one,sizeof(one));
#ifdef TCP_KEEPIDLE
        int keepidle=60;(void)setsockopt(fd,IPPROTO_TCP,TCP_KEEPIDLE,&keepidle,sizeof(keepidle));
#endif
#ifdef SO_NOSIGPIPE
        (void)setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
#endif
        uint8_t ip[4]={0},ip6[16]={0};uint16_t port=443;
        if (v6) {
            if (tg_listener_original6(fd,&port,ip6)!=0) {close(fd);continue;}
            if (cfg->observe_destination) cfg->observe_destination(cfg->lane_ctx,ip6,16);
            if (port==5222) {
                port=cfg->port6 ? cfg->port6(cfg->lane_ctx,ip6) : 0;
                if (!port) { close(fd); continue; }
            }
        } else {
            int dst_rc=cfg->resolve_dst?cfg->resolve_dst(fd,ip,&port,cfg->resolve_dst_ctx)
                                      :tg_listener_get_original_dst(fd,&port,ip);
            uint16_t ports[]={cfg->listen_port};
            if(dst_rc!=0 || tg_listener_is_self_dial(ip,port,ports,1)) { close(fd);continue; }
            if (cfg->observe_destination) cfg->observe_destination(cfg->lane_ctx,ip,4);
            if(cfg->offer_client && cfg->offer_client(cfg->lane_ctx,fd,ip,port)) continue;
        }
        tg_stream *s=tg_stream_open(table);if(!s){close(fd);continue;}
        if (v6) memcpy(s->target_ipv6,ip6,16);
        s->stats.opened=monotonic_ms();s->fd=fd;memcpy(s->target_ipv4,ip,4);s->target_port=port;s->connect_deadline_ms=monotonic_ms()+10000u;s->last_activity_ms=monotonic_ms();
        uint8_t alt[16];
        size_t width=v6?16:4;
        const uint8_t *original=v6?ip6:ip;
        if (port==443 && cfg->alternative &&
            cfg->alternative(cfg->lane_ctx,original,alt,width)==2 &&
            memcmp(original,alt,width) &&
            (v6 ? (alt[0]&0xe0)==0x20 : !tg_listener_is_self_dial(alt,port,NULL,0))) {
            memcpy(s->original,original,width);
            memcpy(v6?s->target_ipv6:s->target_ipv4,alt,width);
            s->via_alt=1;
        }
        int rc=send_connect(s,table,pump);
        if(rc<0&&rc!=TG_STREAM_CONNECT_LIMITED){tg_stream_remove(table,s);continue;}
    }
}

static void start_waiting_connects(tg_stream_table *table,tg_ws_pump *pump,uint64_t now) {
    for(size_t i=0;i<table->capacity;i++) {
        tg_stream *s=table->items[i];if(!s||s->connected||s->connect_pending)continue;
        if(now>=s->connect_deadline_ms){s->stats.reason="connect_timeout";close_local_stream(table,s,1,pump);continue;}
        int rc=send_connect(s,table,pump);if(rc<0&&rc!=TG_STREAM_CONNECT_LIMITED)close_local_stream(table,s,0,pump);
        if(table->connecting>=TG_STREAM_CONNECT_LIMIT)return;
    }
}

static void send_window_if_due(const tg_tunnel_config *cfg,tg_ws_pump *pump,tg_stream *s,uint32_t written) {
    if(!cfg->protocol_v2) { return; }
    uint32_t credit=0;
    if(tg_stream_local_write_complete(s,written,&credit)!=0||!credit)return;
    uint8_t payload[4];(void)tg_window_encode(payload,credit);
    if (queue_mux(pump,s->id,MUX_WINDOW,payload,sizeof(payload)) == 0) {
        s->recv_ack_pending -= credit;
    }
}

static void service_local_fd(const tg_tunnel_config *cfg,tg_stream_table *table,
                             tg_ws_pump *pump,tg_stream *s,short revents) {
    if(!s||s->fd<0)return;
    if(revents&(POLLERR|POLLNVAL)){close_local_stream(table,s,1,pump);return;}
    if((revents&(POLLOUT|POLLHUP)) && (s->local_pending_len || s->to_local.bytes)) {
        if(!s->local_pending_len) {
            size_t n=0;if(tg_stream_pop_local(s,s->local_pending,sizeof(s->local_pending),&n)!=0){close_local_stream(table,s,1,pump);return;}
            s->local_pending_len=n;s->local_pending_offset=0;
        }
        if(s->local_pending_len) {
            int send_flags=0;
#ifdef MSG_NOSIGNAL
            send_flags=MSG_NOSIGNAL;
#endif
            ssize_t n=send(s->fd,s->local_pending+s->local_pending_offset,
                           s->local_pending_len-s->local_pending_offset,send_flags);
            if(n>0){s->last_activity_ms=monotonic_ms();s->stats.delivered+=(size_t)n;s->local_pending_offset+=(size_t)n;
                /* Transport preference only. A short ACK by itself is insufficient. */
                if (s->via_alt && s->stats.up && s->stats.delivered>4 &&
                    s->stats.delivered-(uint64_t)n<=4 && cfg->media_result)
                    cfg->media_result(cfg->lane_ctx,s->original,
                s->target_ipv6[0]?s->target_ipv6:s->target_ipv4,1,s->target_ipv6[0]?16:4);
                if(s->local_pending_offset==s->local_pending_len){uint32_t sent=(uint32_t)s->local_pending_len;
                    s->local_pending_len=0;s->local_pending_offset=0;send_window_if_due(cfg,pump,s,sent);}}
            else if(n<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){close_local_stream(table,s,1,pump);return;}
        }
    }
    if((revents&POLLIN)&&s->connected&&!s->remote_closed&&!s->local_eof) {
        uint8_t data[16384];size_t want=sizeof(data);
        if(cfg->protocol_v2 && s->send_credit<want)want=(size_t)s->send_credit;
        if(want) {
            ssize_t n=recv(s->fd,data,want,0);
            if(n>0) {
                s->last_activity_ms=monotonic_ms();
                if(tg_stream_send_data(s,data,(size_t)n)!=0 || queue_mux(pump,s->id,MUX_DATA,data,(size_t)n)!=0) {
                    close_local_stream(table,s,1,pump);return;
                }
                track_up(s,s->last_activity_ms,(size_t)n);
            } else if(n==0){
                tg_stream_local_eof(s);
                s->last_activity_ms=monotonic_ms();
            }
            else if(errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR){close_local_stream(table,s,1,pump);return;}
        }
    }
    if((revents&POLLHUP)&&!s->local_eof) {
        uint8_t data[1];ssize_t n=recv(s->fd,data,sizeof(data),MSG_PEEK);
        if(n==0){tg_stream_local_eof(s);s->last_activity_ms=monotonic_ms();}
    }
    if(s->remote_closed&&tg_stream_ready_to_close(s)&&s->local_pending_len==0){remember(s,"remote");tg_stream_remove(table,s);}
}

int tg_tunnel_run(const tg_tunnel_config *cfg) {
    tg_ws_pump pump;tg_stream_table streams;relay_ctx relay;
    if(!cfg||!cfg->relay_ssl||cfg->listener_fd<0||!cfg->stop)return -1;
    if(tg_ws_pump_init(&pump,cfg->relay_ssl)!=0)return -1;
    /* Keep the donor's 16 MiB payload cap and independently bound owned
     * stream/table/queue storage, including each stream's local_pending. */
    tg_stream_table_init(&streams,TG_STREAM_MAX,TG_STREAM_MEMORY_LIMIT,cfg->window);
    if(!streams.items){tg_ws_pump_destroy(&pump);return -1;}
    relay=(relay_ctx){.config=cfg,.streams=&streams,.pump=&pump};
    uint64_t last_rx=monotonic_ms(),last_ping=last_rx;
    int result=0;
    while(!*cfg->stop && !(cfg->cancel && atomic_load(cfg->cancel)) && !pump.failed && !pump.closed) {
        uint64_t loop_now=monotonic_ms();
        for(size_t i=0;i<streams.capacity;i++) {
            tg_stream *s=streams.items[i];if(!s||!s->connected)continue;
            if(loop_now>=s->last_activity_ms&&loop_now-s->last_activity_ms>=stream_idle_limit_ms(s)) {
                if(s->local_eof){close_local_stream(&streams,s,1,&pump);continue;}
                time_t wall=time(NULL);struct tm tmv;char stamp[32]="unknown-time";
                if(localtime_r(&wall,&tmv))strftime(stamp,sizeof(stamp),"%Y-%m-%d %H:%M:%S",&tmv);
                fprintf(stderr,"%s d2ktg: stream=%u closed reason=idle idle_ms=%llu queued=%zu pending=%zu\n",
                    stamp,(unsigned)s->id,(unsigned long long)(loop_now-s->last_activity_ms),
                    s->to_local.bytes,s->local_pending_len-s->local_pending_offset);
                fflush(stderr);
                s->stats.reason="idle";
                close_local_stream(&streams,s,1,&pump);
            } else if (s->recv_ack_pending && !s->remote_closed) {
                /* Retry before polling, including peers waiting for credit
                 * with no more data available on either socket. */
                send_window_if_due(cfg,&pump,s,0);
            }
        }
        struct pollfd fds[TG_STREAM_MAX+3];tg_stream *map[TG_STREAM_MAX];nfds_t count=3;
        fds[2]=(struct pollfd){.fd=cfg->listener6>0 && !cfg->take_client ? cfg->listener6 : -1,.events=POLLIN};
        fds[0]=(struct pollfd){.fd=cfg->listener_fd,.events=POLLIN};
        fds[1]=(struct pollfd){.fd=tg_ws_pump_fd(&pump),.events=tg_ws_pump_events(&pump)};
        for(size_t i=0;i<streams.capacity;i++) {
            tg_stream *s=streams.items[i];if(!s||s->fd<0)continue;
            short events=0;
            if(s->connected&&!s->remote_closed&&!s->local_eof&&(!cfg->protocol_v2||s->send_credit))events|=POLLIN;
            if(s->local_pending_len||s->to_local.bytes)events|=POLLOUT;
            if(events){fds[count]=(struct pollfd){.fd=s->fd,.events=events};map[count-3]=s;count++;}
        }
        int timeout=1000;uint64_t now=monotonic_ms();
        if(tg_session_read_expired(last_rx,now)){result=-1;break;}
        if(tg_session_ping_due(last_ping,now)){
            static const uint8_t ping_payload[8]={0x44,0x32,0x4b,0x54,0,0,0,1};
            if(tg_ws_pump_queue_ping(&pump,ping_payload,sizeof(ping_payload))!=0){result=-1;break;}
            last_ping=now;
        }
        if(now-last_ping<TG_WS_PING_INTERVAL_MS && TG_WS_PING_INTERVAL_MS-(now-last_ping)<(uint64_t)timeout)
            timeout=(int)(TG_WS_PING_INTERVAL_MS-(now-last_ping));
        if(now-last_rx<TG_WS_READ_TIMEOUT_MS && TG_WS_READ_TIMEOUT_MS-(now-last_rx)<(uint64_t)timeout)
            timeout=(int)(TG_WS_READ_TIMEOUT_MS-(now-last_rx));
        for(size_t i=0;i<streams.capacity;i++) {
            tg_stream *s=streams.items[i];
            if(s&&!s->connected) {
                if(now>=s->connect_deadline_ms){s->stats.reason="connect_timeout";close_local_stream(&streams,s,1,&pump);continue;}
                uint64_t left=s->connect_deadline_ms-now;if(left<(uint64_t)timeout)timeout=(int)left;
            } else if(s&&s->connected&&now>=s->last_activity_ms) {
                uint64_t idle=now-s->last_activity_ms;
                uint64_t limit=stream_idle_limit_ms(s);
                if(idle<limit&&limit-idle<(uint64_t)timeout)
                    timeout=(int)(limit-idle);
            }
        }
        int ready=poll(fds,count,timeout);
        if(ready<0){if(errno==EINTR)continue;result=-1;break;}
        if(fds[0].revents&POLLIN)accept_clients(cfg,&streams,&pump,0);
        if(fds[2].revents&POLLIN)accept_clients(cfg,&streams,&pump,1);
        for(nfds_t i=3;i<count;i++)service_local_fd(cfg,&streams,&pump,map[i-3],fds[i].revents);
        if(fds[1].revents||SSL_pending(cfg->relay_ssl)>0) {
            if((fds[1].revents&POLLIN)||SSL_pending(cfg->relay_ssl)>0)last_rx=monotonic_ms();
            if(tg_ws_pump_process(&pump,fds[1].revents,relay_message,&relay)!=0){result=-1;break;}
        }
        now=monotonic_ms();start_waiting_connects(&streams,&pump,now);
        if(relay.retry_after){result=(int)relay.retry_after;break;}
    }
    if(pump.failed)result=-1;
    if(pump.protocol_error)result=TG_TUNNEL_DENIED;
    for(size_t i=0;i<streams.capacity;i++)if(streams.items[i])remember(streams.items[i],"tunnel");
    tg_stream_table_destroy(&streams);tg_ws_pump_destroy(&pump);
    return result;
}
