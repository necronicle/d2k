/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "d2k_httprange.h"
#include <string.h>
#include <strings.h>

const char *d2k_range_reason(d2k_range_result r) {
    switch(r) {
    case D2K_RANGE_OK:          return "границы и версия совпали";
    case D2K_RANGE_UNSUPPORTED: return "нет опоры для склейки";
    case D2K_RANGE_CHANGED:     return "версия объекта изменилась";
    case D2K_RANGE_INVALID:     return "границы или длина не совпали";
    case D2K_RANGE_IGNORED:     return "вместо диапазона пришёл полный ответ";
    case D2K_RANGE_INCOMPLETE:  return "часть не дочитана";
    case D2K_RANGE_LOCAL:       return "местный отказ";
    case D2K_RANGE_STOP:        return "получатель остановил загрузку";
    case D2K_RANGE_PREFIX:      return "начало отличается от прямого ответа";
    case D2K_RANGE_STATUS:      return "сервер не выдал диапазон";
    default:                    return "не проверено";
    }
}

/* No C-string operations on network input. Accept only a single explicit
   length and strong entity-tag. A full response and a byte range have
   different framing requirements even when their bodies have equal size. */
typedef struct {
    uint64_t size,lo,hi,total;
    char tag[D2K_RANGE_TAG];
    int status,conn_close,conn_keep,http10;
} fields;

static int number(const char **pos,const char *end,uint64_t *result) {
    uint64_t n=0;
    const char *p=*pos;
    while(p<end && *p>='0' && *p<='9') {
        unsigned v=(unsigned)(*p++-'0');
        if(n>(UINT64_MAX-v)/10) return 0;
        n=n*10+v;
    }
    if(p==*pos)return 0;
    *result=n;*pos=p;return 1;
}

static int same(const char *s,size_t n,const char *word) {
    return strlen(word)==n && !strncasecmp(s,word,n);
}

static int private_control(const char *p,const char *end) {
    while(p<end) {
        while(p<end && (*p==' ' || *p=='\t' || *p==','))p++;
        const char *key=p;
        while(p<end && *p!='=' && *p!=',' && *p!=' ' && *p!='\t')p++;
        if(same(key,(size_t)(p-key),"private") || same(key,(size_t)(p-key),"no-store"))return 1;
        while(p<end && *p!=',')p++;
    }
    return 0;
}

static int parse_fields(const char *h,size_t size,fields *f) {
    if(!h || size<16 || size>65536 || memcmp(h,"HTTP/1.",7) ||
       (h[7]!='0' && h[7]!='1') || h[8]!=' ' || h[12]!=' ' ||
       h[9]<'1' || h[9]>'5' || h[10]<'0' || h[10]>'9' || h[11]<'0' || h[11]>'9')return 0;
    *f=(fields){0};
    f->status=(h[9]-'0')*100+(h[10]-'0')*10+h[11]-'0';
    f->http10=(h[7]=='0');
    int cl=0,cr=0,encoding=0,tag=0;
    const char *p=h,*end=h+size;
    while(p<end) {
        const char *e=memchr(p,'\r',(size_t)(end-p));
        if(!e || end-e<2 || e[1]!='\n')return 0;
        if(e==p)return e+2==end && cl && tag && cr==(f->status==206);
        for(const char *k=p;k<e;k++)
            if(((unsigned char)*k<32 && *k!='\t') || *k==127)return 0;
        if(p!=h) {
            const char *sep=memchr(p,':',(size_t)(e-p));
            if(!sep || sep==p)return 0;
            for(const char *k=p;k<sep;k++)if((unsigned char)*k<=32 || (unsigned char)*k>=127)return 0;
            size_t n=(size_t)(sep-p);
            const char *v=sep+1,*z=e;
            while(v<z && (*v==' '||*v=='\t'))v++;
            while(v<z && (z[-1]==' '||z[-1]=='\t'))z--;
            size_t m=(size_t)(z-v);
            if(same(p,n,"Content-Length")) {
                if(cl++ || !number(&v,z,&f->size) || v!=z || !f->size)return 0;
            } else if(same(p,n,"ETag")) {
                if(tag++ || m<3 || m>=sizeof f->tag || v[0]!='"' || z[-1]!='"')return 0;
                for(size_t k=1;k+1<m;k++)
                    if((unsigned char)v[k]<33 || (unsigned char)v[k]>=127 || v[k]=='"')return 0;
                memcpy(f->tag,v,m);
            } else if(same(p,n,"Content-Range")) {
                if(cr++ || m<7 || strncasecmp(v,"bytes ",6))return 0;
                v+=6;
                if(!number(&v,z,&f->lo) || v==z || *v++!='-' ||
                   !number(&v,z,&f->hi) || v==z || *v++!='/' ||
                   !number(&v,z,&f->total) || v!=z || f->lo>f->hi || f->hi>=f->total)return 0;
            } else if(same(p,n,"Connection")) {
                const char *q=v;
                while(q<z) {
                    while(q<z && (*q==',' || *q==' ' || *q=='\t'))q++;
                    const char *k=q;
                    while(q<z && *q!=',' && *q!=' ' && *q!='\t')q++;
                    if(k==q)break;
                    if(same(k,(size_t)(q-k),"close"))f->conn_close=1;
                    else if(same(k,(size_t)(q-k),"keep-alive"))f->conn_keep=1;
                }
            } else if(same(p,n,"Content-Encoding")) {
                if(encoding++ || !same(v,m,"identity"))return 0;
            } else if(same(p,n,"Transfer-Encoding") || same(p,n,"Trailer") ||
                      same(p,n,"Set-Cookie") || same(p,n,"CF-Mitigated") ||
                      same(p,n,"Location") || same(p,n,"Upgrade") ||
                      (same(p,n,"Vary") && !same(v,m,"Accept-Encoding")) ||
                      (same(p,n,"Content-Type") && m>=10 && !strncasecmp(v,"multipart/",10)) ||
                      (same(p,n,"Cache-Control") && private_control(v,z)))return 0;
        }
        p=e+2;
    }
    return 0;
}

d2k_range_result d2k_range_source(const char *head,size_t n,uint64_t length,d2k_range_object *o) {
    if(!o)return D2K_RANGE_LOCAL;
    *o=(d2k_range_object){0};
    fields f;
    if(!parse_fields(head,n,&f) || f.status!=200 || f.size!=length)return D2K_RANGE_UNSUPPORTED;
    o->length=f.size;o->span=D2K_RANGE_SPAN;
    memcpy(o->etag,f.tag,sizeof o->etag);
    return D2K_RANGE_OK;
}

d2k_range_result d2k_range_part(const d2k_range_object *o,uint64_t offset,size_t bytes,
                                 const char *head,size_t n) {
    fields f;
    if(!o || !bytes || bytes>o->span || offset>=o->length || bytes>o->length-offset)
        return D2K_RANGE_INVALID;
    if(!parse_fields(head,n,&f))return D2K_RANGE_INVALID;
    if(f.status==200)return D2K_RANGE_IGNORED;
    if(f.status!=206)return D2K_RANGE_STATUS;
    if(f.total!=o->length || memcmp(f.tag,o->etag,sizeof f.tag))return D2K_RANGE_CHANGED;
    if(f.lo!=offset || f.hi-f.lo+1!=bytes || f.size!=bytes)return D2K_RANGE_INVALID;
    return D2K_RANGE_OK;
}

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define HEAD_LIMIT 65536u
static int64_t range_now_ms(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts))return 0;
    return (int64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
}
/* 0 — alive/no event, 1 — peer aborted/cancelled, 2 — write half closed.
   On macOS/Unix a half-close also wakes poll with POLLHUP; only a peek error
   or explicit error/poll error is cancellation here. */
static int cancel_state(int cancel_fd) {
    if(cancel_fd<0)return 0;
    struct pollfd p={cancel_fd,POLLIN,0};
    int rc=poll(&p,1,0);
    if(rc<=0)return 0;
    if(p.revents&(POLLERR|POLLNVAL))return 1;
    if(!(p.revents&POLLIN))return 0;
    char c;
    ssize_t n=recv(cancel_fd,&c,1,MSG_PEEK);
    if(n==0)return 2;
    if(n<0)return errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR;
    return 0;
}
static int cancelled_now(int cancel_fd) {
    return cancel_state(cancel_fd)==1;
}
static int ready_wait(int fd,short events,int64_t deadline,int cancel_fd,int stop_fd,
                      int *cancelled,int *stopped) {
    int eof_seen=0;
    for(;;) {
        struct timespec ts;
        if(clock_gettime(CLOCK_MONOTONIC,&ts))return 0;
        int64_t now=(int64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
        if(deadline<=now)return 0;
        if(stop_fd>=0) {
            struct pollfd sp={stop_fd,POLLIN,0};
            int sr=poll(&sp,1,0);
            if(sr>0) {
                if(stopped)*stopped=1;
                return 0;
            }
        }
        if(cancel_fd>=0 && !eof_seen) {
            int cs=cancel_state(cancel_fd);
            if(cs==1) {
                if(cancelled)*cancelled=1;
                return 0;
            }
            if(cs==2)eof_seen=1;
        }
        int64_t left=deadline-now;
        struct pollfd p[3]={{fd,events,0},{cancel_fd,POLLIN,0},{stop_fd,POLLIN,0}};
        int n=1;
        int ci=-1,si=-1;
        if(cancel_fd>=0 && !eof_seen){ci=n;p[n++]=(struct pollfd){cancel_fd,POLLIN,0};}
        if(stop_fd>=0){si=n;p[n++]=(struct pollfd){stop_fd,POLLIN,0};}
        int rc=poll(p,n,left>INT_MAX?INT_MAX:(int)left);
        if(rc<0 && errno==EINTR)continue;
        if(rc<=0)return 0;
        if(si>=0 && p[si].revents) {
            if(stopped)*stopped=1;
            return 0;
        }
        if(ci>=0 && (p[ci].revents&(POLLERR|POLLNVAL))) {
            if(cancelled)*cancelled=1;
            return 0;
        }
        if(ci>=0 && p[ci].revents) {
            int cs=cancel_state(cancel_fd);
            if(cs==1) {
                if(cancelled)*cancelled=1;
                return 0;
            }
            if(cs==2)eof_seen=1;
        }
        if(p[0].revents&events)return 1;
        if(cancel_fd<0 || eof_seen) {
            /* Nothing else can wake the poll; avoid a busy loop on HUP. */
            if((p[0].revents&(POLLERR|POLLHUP|POLLNVAL)) &&
               !(p[0].revents&events))return 0;
        }
    }
}
static int same_route(int base,int64_t deadline,int cancel_fd,int stop_fd,int *cancelled) {
    struct sockaddr_storage local={0},peer={0};
    socklen_t ll=sizeof local,pl=sizeof peer;
    if(getsockname(base,(struct sockaddr *)&local,&ll) ||
       getpeername(base,(struct sockaddr *)&peer,&pl) || local.ss_family!=peer.ss_family)return -1;
    if(local.ss_family==AF_INET)((struct sockaddr_in *)&local)->sin_port=0;
    else if(local.ss_family==AF_INET6)((struct sockaddr_in6 *)&local)->sin6_port=0;
    else return -1;
    int fd=socket(local.ss_family,SOCK_STREAM,0);
    if(fd<0)return -1;
    int flags=fcntl(fd,F_GETFL,0);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0 || fcntl(fd,F_SETFD,FD_CLOEXEC)<0)goto fail;
#ifdef SO_NOSIGPIPE
    int on=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on))goto fail;
#endif
#ifdef SO_MARK
    uint32_t mark=0;
    socklen_t ml=sizeof mark;
    if(getsockopt(base,SOL_SOCKET,SO_MARK,&mark,&ml) || ml!=sizeof mark ||
       (mark && setsockopt(fd,SOL_SOCKET,SO_MARK,&mark,sizeof mark)))goto fail;
#endif
    if(bind(fd,(struct sockaddr *)&local,ll))goto fail;
    if(connect(fd,(struct sockaddr *)&peer,pl)) {
        int err=0;socklen_t n=sizeof err;
        if(errno!=EINPROGRESS || !ready_wait(fd,POLLOUT,deadline,cancel_fd,stop_fd,
                                             cancelled,NULL) ||
           getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&n) || err) {
            close(fd);return -2;
        }
    }
    return fd;
fail:
    close(fd);
    return -1;
}

static int valid_request(const char *host,const char *path,const d2k_range_object *o) {
    if(!host || !*host || !path || path[0]!='/' || path[1]=='/' || !o ||
       !o->span || o->span>D2K_RANGE_SPAN_MAX || !o->length)return 0;
    size_t n=strnlen(o->etag,sizeof o->etag);
    if(n<3 || n==sizeof o->etag || o->etag[0]!='"' || o->etag[n-1]!='"')return 0;
    for(size_t i=1;i+1<n;i++) {
        unsigned char c=(unsigned char)o->etag[i];
        if(c<33 || c>=127 || c=='"')return 0;
    }
    for(size_t i=0;host[i];i++) {
        unsigned char c=(unsigned char)host[i];
        if(i>=255 || !((c>='a' && c<='z') || (c>='A' && c<='Z') ||
                (c>='0' && c<='9') || c=='.' || c=='-'))return 0;
    }
    for(size_t i=0;path[i];i++) {
        unsigned char c=(unsigned char)path[i];
        if(i>=1023 || c<=32 || c>=127 || c=='?' || c=='#' || c=='\\')return 0;
    }
    return 1;
}

/* Validate a complete part before passing any of it to the sink. A full
   replacement 200, including on the very first range, is never appended. */
static d2k_range_result one(int fd,const char *request,size_t request_len,
                            const d2k_range_object *o,uint64_t at,size_t want,
                            int64_t deadline,int64_t idle_ms,int cancel_fd,int stop_fd,
                            int *cancelled,int *stopped,char *buf,size_t *body,int *status,
                            int *reusable,int *sent_any,int *lost) {
    *status=0;
    if(reusable)*reusable=0;
    if(sent_any)*sent_any=0;
    if(lost)*lost=0;
    for(size_t i=0;i<request_len;) {
        if(!ready_wait(fd,POLLOUT,deadline,cancel_fd,stop_fd,cancelled,stopped)) {
            if(*cancelled || (stopped && *stopped)) return D2K_RANGE_STOP;
            if(lost && range_now_ms()<deadline)*lost=1;
            return D2K_RANGE_INCOMPLETE;
        }
        ssize_t n=send(fd,request+i,request_len-i,
#ifdef MSG_NOSIGNAL
                       MSG_NOSIGNAL
#else
                       0
#endif
        );
        if(n<0 && (errno==EAGAIN || errno==EINTR || errno==EWOULDBLOCK))continue;
        if(n<=0){if(lost)*lost=1;return D2K_RANGE_INCOMPLETE;}
        if(sent_any && !*sent_any)*sent_any=1;
        i+=(size_t)n;
        if(idle_ms>0)deadline=range_now_ms()+idle_ms;
    }
    size_t used=0,head=0;
    for(;;) {
        size_t limit=head?head+want:HEAD_LIMIT;
        if(used>=limit)return D2K_RANGE_INVALID;
        if(!ready_wait(fd,POLLIN,deadline,cancel_fd,stop_fd,cancelled,stopped)) {
            if(*cancelled || (stopped && *stopped)) return D2K_RANGE_STOP;
            if(lost && range_now_ms()<deadline)*lost=1;
            return D2K_RANGE_INCOMPLETE;
        }
        ssize_t n=recv(fd,buf+used,limit-used,0);
        if(n<0 && (errno==EAGAIN || errno==EINTR || errno==EWOULDBLOCK))continue;
        if(n<=0){if(lost)*lost=1;return D2K_RANGE_INCOMPLETE;}
        size_t i=used>3?used-3:0;
        used+=(size_t)n;
        if(idle_ms>0)deadline=range_now_ms()+idle_ms;
        if(!head) {
            for(;i+4<=used;i++)if(!memcmp(buf+i,"\r\n\r\n",4)){head=i+4;break;}
            if(!head)continue;
            if(head<16 || memcmp(buf,"HTTP/1.",7) || (buf[7]!='0' && buf[7]!='1') ||
               buf[8]!=' ' || buf[9]<'1' || buf[9]>'5' || buf[10]<'0' || buf[10]>'9' ||
               buf[11]<'0' || buf[11]>'9' || buf[12]!=' ')return D2K_RANGE_INVALID;
            *status=(buf[9]-'0')*100+(buf[10]-'0')*10+buf[11]-'0';
            if(*status==200)return D2K_RANGE_IGNORED;
            if(*status!=206)return D2K_RANGE_STATUS;
            d2k_range_result r=d2k_range_part(o,at,want,buf,head);
            if(r!=D2K_RANGE_OK)return r;
        }
        if(used-head>want)return D2K_RANGE_INVALID;
        if(used-head==want){
            *body=head;
            fields f;
            if(reusable && parse_fields(buf,head,&f))
                *reusable=!f.conn_close && (!f.http10 || f.conn_keep);
            return D2K_RANGE_OK;
        }
    }
}

static d2k_range_result read_watch_impl(int base,int cancel_fd,const char *host,const char *path,
                                const d2k_range_object *o,uint64_t offset,uint64_t end,
                                int64_t deadline,int64_t idle_ms,d2k_range_sink consume,void *ctx,
                                d2k_range_stats *stats) {
    if(!stats)return D2K_RANGE_LOCAL;
    *stats=(d2k_range_stats){0};
    if(!valid_request(host,path,o) || !consume || base<0 || offset>=end || end>o->length)
        return D2K_RANGE_LOCAL;
    stats->sockets_peak=1;
    char *buf=malloc(HEAD_LIMIT+o->span);
    if(!buf)return D2K_RANGE_LOCAL;
    stats->peak_buffer=HEAD_LIMIT+o->span;
    d2k_range_result result=D2K_RANGE_LOCAL;
    int cancelled=0;
    if(cancel_fd>=0 && cancelled_now(cancel_fd)) {
        stats->cancelled=1;free(buf);return D2K_RANGE_STOP;
    }
    while(offset<end) {
        if(idle_ms>0)deadline=range_now_ms()+idle_ms;
        size_t want=end-offset>o->span?o->span:(size_t)(end-offset);
        char request[1792];
        int n=snprintf(request,sizeof request,"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
            "Accept: */*\r\nAccept-Encoding: identity\r\nRange: bytes=%llu-%llu\r\nIf-Range: %s\r\n"
            "Connection: close\r\n\r\n",path,host,(unsigned long long)offset,
            (unsigned long long)(offset+want-1),o->etag);
        if(n<=0 || (size_t)n>=sizeof request){result=D2K_RANGE_LOCAL;break;}
        int fd=same_route(base,deadline,cancel_fd,-1,&cancelled);
        if(fd<0){result=cancelled?D2K_RANGE_STOP:(fd==-2?D2K_RANGE_INCOMPLETE:D2K_RANGE_LOCAL);break;}
        if(stats->sockets_peak<2)stats->sockets_peak=2;
        size_t body=0;
        stats->requests++;
        result=one(fd,request,(size_t)n,o,offset,want,deadline,idle_ms,cancel_fd,-1,
                   &cancelled,NULL,buf,&body,&stats->status,NULL,NULL,NULL);
        close(fd);
        if(result!=D2K_RANGE_OK)break;
        if(consume(ctx,(const uint8_t *)buf+body,want)) {result=D2K_RANGE_STOP;break;}
        offset+=want;stats->delivered+=want;
    }
    if(cancelled)stats->cancelled=1;
    free(buf);return result;
}
d2k_range_result d2k_range_read_watch(int base,int cancel_fd,const char *host,const char *path,
                                const d2k_range_object *o,uint64_t offset,uint64_t end,
                                int64_t deadline,d2k_range_sink consume,void *ctx,
                                d2k_range_stats *stats) {
    return read_watch_impl(base,cancel_fd,host,path,o,offset,end,deadline,0,consume,ctx,stats);
}
d2k_range_result d2k_range_read_watch_progress(int base,int cancel_fd,const char *host,const char *path,
                                const d2k_range_object *o,uint64_t offset,uint64_t end,
                                int64_t idle_ms,d2k_range_sink consume,void *ctx,
                                d2k_range_stats *stats) {
    if(idle_ms<=0)return D2K_RANGE_LOCAL;
    return read_watch_impl(base,cancel_fd,host,path,o,offset,end,0,idle_ms,consume,ctx,stats);
}

/* ---- Verified delivery: base reuse, confirmed keep-alive, bounded parallel -- */
#define DL_CONCURRENCY_MAX 4u
#define DL_MEMORY_CAP (384u*1024u)
#define DL_TARGET_MS 200

typedef struct { int fd,owned; int64_t reuse_idle_ms; } dl_conn;
typedef struct {
    int valid,family;
    struct sockaddr_storage local,peer;
    socklen_t ll,pl;
    uint32_t mark;
} dl_route;
typedef struct {
    int base,cancel_fd,stop_fd,stop_wr;
    const char *host,*path;
    const d2k_range_object *o;
    int64_t idle_ms;
    int reuse;
    dl_route route;
    d2k_range_stats *stats;
    pthread_mutex_t mu;
    int open_now,cancelled_flag,stop;
    unsigned open_peak,connections;
} dl_shared;

typedef struct {
    int state; /* 0 free, 1 busy, 2 done */
    uint64_t offset;
    size_t want,body;
    d2k_range_result result;
    int status;
    char *buf;
} dl_slot;

typedef struct {
    dl_shared *sh;
    pthread_mutex_t mu;
    pthread_cond_t cv;
    dl_slot slots[DL_CONCURRENCY_MAX];
    unsigned nslots;
    uint64_t next_off,end;
    size_t span;
    uint64_t next_task,total_tasks;
    volatile int stop;
    int changed;
} dl_pool;

typedef struct { dl_pool *pool; dl_conn conn; } dl_worker_arg;

static int same_route_snapshot(const dl_shared *sh,int64_t deadline,int cancel_fd,
                               int stop_fd,int *cancelled) {
    if(!sh->route.valid)return -1;
    int fd=socket(sh->route.family,SOCK_STREAM,0);
    if(fd<0)return -1;
    int flags=fcntl(fd,F_GETFL,0);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0 || fcntl(fd,F_SETFD,FD_CLOEXEC)<0)goto fail;
#ifdef SO_NOSIGPIPE
    int on=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&on,sizeof on))goto fail;
#endif
#ifdef SO_MARK
    if(sh->route.mark && setsockopt(fd,SOL_SOCKET,SO_MARK,&sh->route.mark,
                                    sizeof sh->route.mark))goto fail;
#endif
    if(bind(fd,(struct sockaddr *)&sh->route.local,sh->route.ll))goto fail;
    if(connect(fd,(struct sockaddr *)&sh->route.peer,sh->route.pl)) {
        int err=0;socklen_t n=sizeof err;
        if(errno!=EINPROGRESS || !ready_wait(fd,POLLOUT,deadline,cancel_fd,stop_fd,
                                             cancelled,NULL) ||
           getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&n) || err) {
            close(fd);return -2;
        }
    }
    return fd;
fail:
    close(fd);
    return -1;
}

static void dl_conn_discard(dl_shared *sh,dl_conn *cn) {
    cn->reuse_idle_ms=0;
    if(cn->fd>=0 && cn->owned) {
        int fd=cn->fd;
        cn->fd=-1;cn->owned=0;
        close(fd);
        pthread_mutex_lock(&sh->mu);
        if(sh->open_now>0)sh->open_now--;
        pthread_mutex_unlock(&sh->mu);
    } else {
        cn->fd=-1;cn->owned=0;
    }
}

static int dl_conn_alive(int fd) {
    for(;;) {
        struct pollfd p={fd,POLLIN,0};
        int rc=poll(&p,1,0);
        if(rc<0 && errno==EINTR)continue;
        return rc==0;
    }
}

static int dl_request(char *out,size_t cap,const char *host,const char *path,
                      const d2k_range_object *o,uint64_t off,size_t want,int reuse) {
    int n=snprintf(out,cap,"GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\n"
        "Accept: */*\r\nAccept-Encoding: identity\r\nRange: bytes=%llu-%llu\r\nIf-Range: %s\r\n"
        "Connection: %s\r\n\r\n",path,host,(unsigned long long)off,
        (unsigned long long)(off+want-1),o->etag,reuse?"keep-alive":"close");
    return n>0 && (size_t)n<cap?n:-1;
}

static d2k_range_result dl_fetch_part(dl_shared *sh,dl_conn *cn,uint64_t off,size_t want,
                                      char *buf,size_t *body,int *status) {
    for(int attempt=0;attempt<2;attempt++) {
        if(sh->stop)return D2K_RANGE_STOP;
        if(cn->fd<0) {
            int cancelled=0;
            int64_t dl=range_now_ms()+(sh->idle_ms>0?sh->idle_ms:30000);
            int fd=same_route_snapshot(sh,dl,sh->cancel_fd,sh->stop_fd,&cancelled);
            if(fd<0) {
                if(cancelled) {
                    __atomic_store_n(&sh->cancelled_flag,1,__ATOMIC_SEQ_CST);
                }
                if(sh->stop)return D2K_RANGE_STOP;
                return cancelled?D2K_RANGE_STOP:(fd==-2?D2K_RANGE_INCOMPLETE:D2K_RANGE_LOCAL);
            }
            cn->fd=fd;cn->owned=1;
            pthread_mutex_lock(&sh->mu);
            sh->connections++;
            sh->open_now++;
            if((unsigned)sh->open_now>sh->open_peak)sh->open_peak=(unsigned)sh->open_now;
            if(sh->stats) {
                sh->stats->connections=sh->connections;
                sh->stats->sockets_peak=sh->open_peak;
            }
            pthread_mutex_unlock(&sh->mu);
        }
        char request[1792];
        int rn=dl_request(request,sizeof request,sh->host,sh->path,sh->o,off,want,
                          __atomic_load_n(&sh->reuse,__ATOMIC_RELAXED));
        if(rn<=0){dl_conn_discard(sh,cn);return D2K_RANGE_LOCAL;}
        /* A cumulative cutoff may silently discard the tail without FIN/RST.
           Only a proven keep-alive socket gets a shorter idle interval. A
           fresh connection always retains the full progress timeout. */
        int reused=cn->reuse_idle_ms>0;
        int64_t idle=reused?cn->reuse_idle_ms:sh->idle_ms;
        int64_t started=range_now_ms();
        int64_t deadline=started+idle;
        int cancelled=0,stopped=0,sent=0,reusable=0,lost=0;
        d2k_range_result r=one(cn->fd,request,(size_t)rn,sh->o,off,want,deadline,idle,
                               sh->cancel_fd,sh->stop_fd,&cancelled,&stopped,buf,body,status,
                               &reusable,&sent,&lost);
        if(sent) {
            pthread_mutex_lock(&sh->mu);
            if(sh->stats)sh->stats->requests++;
            pthread_mutex_unlock(&sh->mu);
        }
        if(cancelled) {
            __atomic_store_n(&sh->cancelled_flag,1,__ATOMIC_SEQ_CST);
        }
        if(r==D2K_RANGE_OK) {
            if(reusable && __atomic_load_n(&sh->reuse,__ATOMIC_RELAXED) && dl_conn_alive(cn->fd)) {
                int64_t measured=range_now_ms()-started+DL_TARGET_MS;
                cn->reuse_idle_ms=measured<sh->idle_ms?measured:sh->idle_ms;
            } else {
                dl_conn_discard(sh,cn);
            }
            return r;
        }
        int retry=(r==D2K_RANGE_INCOMPLETE && (lost || reused) && attempt==0 &&
                   !sh->stop && !stopped && !cancelled);
        dl_conn_discard(sh,cn);
        if(retry) {
            /* A cumulative cut on this TCP means keep-alive here would repeat
               the loss; reopen only the undelivered part and use fresh
               connections for the rest of this delivery. */
            __atomic_store_n(&sh->reuse,0,__ATOMIC_RELAXED);
            continue;
        }
        return r;
    }
    return D2K_RANGE_INCOMPLETE;
}

static void *dl_worker(void *arg) {
    dl_worker_arg *wa=arg;
    dl_pool *p=wa->pool;
    dl_shared *sh=p->sh;
    dl_conn cn=wa->conn;
    for(;;) {
        dl_slot *sl=NULL;
        pthread_mutex_lock(&p->mu);
        for(;;) {
            if(p->stop || sh->stop || p->next_task>=p->total_tasks) {
                pthread_mutex_unlock(&p->mu);
                dl_conn_discard(sh,&cn);
                return NULL;
            }
            dl_slot *cand=&p->slots[p->next_task%p->nslots];
            if(cand->state==0) {
                uint64_t off=p->next_off;
                size_t want=p->end-off>p->span?p->span:(size_t)(p->end-off);
                p->next_task++;
                p->next_off+=want;
                cand->state=1;cand->offset=off;cand->want=want;
                cand->result=D2K_RANGE_NONE;cand->body=0;cand->status=0;
                sl=cand;
                break;
            }
            pthread_cond_wait(&p->cv,&p->mu);
        }
        pthread_mutex_unlock(&p->mu);
        size_t body=0;int status=0;
        d2k_range_result r=dl_fetch_part(sh,&cn,sl->offset,sl->want,sl->buf,&body,&status);
        pthread_mutex_lock(&p->mu);
        if(r==D2K_RANGE_CHANGED)p->changed=1;
        sl->result=r;sl->body=body;sl->status=status;sl->state=2;
        pthread_cond_broadcast(&p->cv);
        pthread_mutex_unlock(&p->mu);
    }
}

static int dl_run_pool(dl_shared *sh,uint64_t next,uint64_t end,uint64_t tasks,size_t per_part,
                       unsigned workers,dl_conn *init_conn,char *buf0,d2k_range_sink consume,
                       void *ctx,d2k_range_stats *stats,d2k_range_result *out) {
    if(workers<1)workers=1;
    if(workers>DL_CONCURRENCY_MAX)workers=DL_CONCURRENCY_MAX;
    if(workers>tasks)workers=(unsigned)tasks;
    char *extra[DL_CONCURRENCY_MAX]={0};
    for(unsigned i=1;i<workers;i++) {
        extra[i]=malloc(per_part);
        if(!extra[i]) {
            for(unsigned j=1;j<i;j++)free(extra[j]);
            return 0;
        }
    }
    size_t total=per_part*(size_t)workers;
    if(total>stats->peak_buffer)stats->peak_buffer=total;
    dl_pool p;
    memset(&p,0,sizeof p);
    p.sh=sh;p.nslots=workers;p.next_off=next;p.end=end;p.span=sh->o->span;
    p.total_tasks=tasks;
    pthread_mutex_init(&p.mu,NULL);
    pthread_cond_init(&p.cv,NULL);
    for(unsigned i=0;i<workers;i++) {
        p.slots[i].state=0;
        p.slots[i].buf=i==0?buf0:extra[i];
    }
    dl_worker_arg args[DL_CONCURRENCY_MAX];
    memset(args,0,sizeof args);
    pthread_t tids[DL_CONCURRENCY_MAX];
    int started[DL_CONCURRENCY_MAX]={0};
    int created=0;
    for(unsigned i=0;i<workers;i++) {
        args[i].pool=&p;
        if(i==0){args[i].conn=*init_conn;}
        else {args[i].conn.fd=-1;args[i].conn.owned=0;}
        if(pthread_create(&tids[i],NULL,dl_worker,&args[i])==0) {
            started[i]=1;created++;
        }
    }
    if(started[0]){init_conn->fd=-1;init_conn->owned=0;}
    if(created==0) {
        pthread_cond_destroy(&p.cv);pthread_mutex_destroy(&p.mu);
        for(unsigned i=1;i<workers;i++)free(extra[i]);
        return 0;
    }
    stats->concurrency=(unsigned)created;
    if(!started[0])dl_conn_discard(sh,&args[0].conn);
    d2k_range_result result=D2K_RANGE_OK;
    for(uint64_t t=0;t<tasks;t++) {
        dl_slot *sl=&p.slots[t%workers];
        int have=0;
        pthread_mutex_lock(&p.mu);
        for(;;) {
            if(p.stop||sh->stop)break;
            if(sl->state==2){have=1;break;}
            if(sh->cancel_fd>=0 && cancel_state(sh->cancel_fd)==1) {
                __atomic_store_n(&sh->cancelled_flag,1,__ATOMIC_SEQ_CST);p.stop=1;break;
            }
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME,&ts);
            ts.tv_nsec+=50000000L;
            if(ts.tv_nsec>=1000000000L){ts.tv_sec++;ts.tv_nsec-=1000000000L;}
            pthread_cond_timedwait(&p.cv,&p.mu,&ts);
        }
        if(!have) {
            p.stop=1;
            pthread_mutex_unlock(&p.mu);
            result=__atomic_load_n(&sh->cancelled_flag,__ATOMIC_SEQ_CST)?D2K_RANGE_STOP:D2K_RANGE_INCOMPLETE;            break;
        }
        d2k_range_result r=sl->result;
        size_t body=sl->body,want=sl->want;
        int status=sl->status;
        pthread_mutex_unlock(&p.mu);
        if(r!=D2K_RANGE_OK) {
            result=r;
            stats->status=status;
            pthread_mutex_lock(&p.mu);p.stop=1;
            pthread_cond_broadcast(&p.cv);pthread_mutex_unlock(&p.mu);
            break;
        }
        if(consume(ctx,(const uint8_t *)sl->buf+body,want)) {
            result=D2K_RANGE_STOP;
            pthread_mutex_lock(&p.mu);p.stop=1;
            pthread_cond_broadcast(&p.cv);pthread_mutex_unlock(&p.mu);
            break;
        }
        stats->delivered+=want;
        stats->status=status;
        pthread_mutex_lock(&p.mu);
        sl->state=0;
        pthread_cond_broadcast(&p.cv);
        pthread_mutex_unlock(&p.mu);
    }
    if(p.stop||sh->stop) {
        pthread_mutex_lock(&p.mu);p.stop=1;
        pthread_cond_broadcast(&p.cv);pthread_mutex_unlock(&p.mu);
        if(sh->stop_wr>=0) {
            char c=1;
            ssize_t wr=write(sh->stop_wr,&c,1);
            (void)wr;
        }
    }
    for(unsigned i=0;i<workers;i++)
        if(started[i])pthread_join(tids[i],NULL);
    if(result!=D2K_RANGE_OK && result!=D2K_RANGE_STOP && p.changed)
        result=D2K_RANGE_CHANGED;
    stats->changed=p.changed || result==D2K_RANGE_CHANGED;
    pthread_cond_destroy(&p.cv);
    pthread_mutex_destroy(&p.mu);
    for(unsigned i=1;i<workers;i++)free(extra[i]);
    *out=result;
    return 1;
}

static unsigned dl_choose_concurrency(uint64_t remaining,size_t span,int64_t first_ms,
                                      unsigned requested) {
    unsigned maxc=requested?requested:DL_CONCURRENCY_MAX;
    if(maxc<1)maxc=1;
    if(maxc>DL_CONCURRENCY_MAX)maxc=DL_CONCURRENCY_MAX;
    if(remaining<(uint64_t)maxc)maxc=(unsigned)remaining;
    if(maxc<=1)return 1;
    if(first_ms<=0)return 1;
    unsigned want=1;
    for(unsigned k=2;k<=maxc;k++) {
        uint64_t limit=(uint64_t)(k-1)*(uint64_t)DL_TARGET_MS;
        if(remaining>limit/(uint64_t)first_ms)want=k;
        else break;
    }
    if(want>maxc)want=maxc;
    size_t per=HEAD_LIMIT+span;
    unsigned memmax=per?(unsigned)(DL_MEMORY_CAP/per):1;
    if(memmax<1)memmax=1;
    if(want>memmax)want=memmax;
    if(want<1)want=1;
    return want;
}

d2k_range_result d2k_range_read_delivery_watch_progress(int base,int cancel_fd,const char *host,
        const char *path,const d2k_range_object *o,uint64_t offset,uint64_t end,
        int64_t idle_ms,const d2k_range_delivery_policy *policy,
        d2k_range_sink consume,void *ctx,d2k_range_stats *stats) {
    if(!stats)return D2K_RANGE_LOCAL;
    *stats=(d2k_range_stats){0};
    if(idle_ms<=0 || !valid_request(host,path,o) || !consume || base<0 ||
       offset>=end || end>o->length)return D2K_RANGE_LOCAL;
    dl_route route;
    memset(&route,0,sizeof route);
    route.ll=sizeof route.local;route.pl=sizeof route.peer;
    if(getsockname(base,(struct sockaddr *)&route.local,&route.ll) ||
       getpeername(base,(struct sockaddr *)&route.peer,&route.pl) ||
       route.local.ss_family!=route.peer.ss_family)return D2K_RANGE_LOCAL;
    route.family=route.local.ss_family;
    if(route.family==AF_INET)((struct sockaddr_in *)&route.local)->sin_port=0;
    else if(route.family==AF_INET6)((struct sockaddr_in6 *)&route.local)->sin6_port=0;
    else return D2K_RANGE_LOCAL;
#ifdef SO_MARK
    { uint32_t mark=0;socklen_t ml=sizeof mark;
      if(getsockopt(base,SOL_SOCKET,SO_MARK,&mark,&ml) || ml!=sizeof mark)
          return D2K_RANGE_LOCAL;
      route.mark=mark; }
#endif
    route.valid=1;
    int stop_pipe[2]={-1,-1};
    if(pipe(stop_pipe)<0 || stop_pipe[0]<0 || stop_pipe[1]<0)return D2K_RANGE_LOCAL;
    int rflags=fcntl(stop_pipe[0],F_GETFL,0),wflags=fcntl(stop_pipe[1],F_GETFL,0);
    if(rflags<0 || wflags<0 ||
       fcntl(stop_pipe[0],F_SETFL,rflags|O_NONBLOCK)<0 ||
       fcntl(stop_pipe[1],F_SETFL,wflags|O_NONBLOCK)<0 ||
       fcntl(stop_pipe[0],F_SETFD,FD_CLOEXEC)<0 ||
       fcntl(stop_pipe[1],F_SETFD,FD_CLOEXEC)<0) {
        close(stop_pipe[0]);close(stop_pipe[1]);
        return D2K_RANGE_LOCAL;
    }
    dl_shared sh;
    memset(&sh,0,sizeof sh);
    sh.base=base;sh.cancel_fd=cancel_fd;sh.stop_fd=stop_pipe[0];sh.stop_wr=stop_pipe[1];
    sh.host=host;sh.path=path;sh.o=o;sh.idle_ms=idle_ms;
    sh.reuse=policy?policy->reuse:1;
    sh.route=route;
    sh.stats=stats;
    pthread_mutex_init(&sh.mu,NULL);
    sh.open_now=1;sh.open_peak=1;sh.connections=1;
    stats->sockets_peak=1;stats->connections=1;stats->concurrency=1;
    if(cancel_fd>=0 && cancelled_now(cancel_fd)) {
        stats->cancelled=1;pthread_mutex_destroy(&sh.mu);
        close(stop_pipe[0]);close(stop_pipe[1]);
        return D2K_RANGE_STOP;
    }
    char *buf=malloc(HEAD_LIMIT+o->span);
    if(!buf) {
        pthread_mutex_destroy(&sh.mu);close(stop_pipe[0]);close(stop_pipe[1]);
        return D2K_RANGE_LOCAL;
    }
    stats->peak_buffer=HEAD_LIMIT+o->span;
    dl_conn conn={.fd=base};
    uint64_t off=offset;
    size_t first_want=end-off>o->span?o->span:(size_t)(end-off);
    size_t body=0;int status=0;
    int64_t first_start=range_now_ms();
    d2k_range_result result=dl_fetch_part(&sh,&conn,off,first_want,buf,&body,&status);
    stats->status=status;
    if(result==D2K_RANGE_OK) {
        if(consume(ctx,(const uint8_t *)buf+body,first_want)) {
            result=D2K_RANGE_STOP;
        } else {
            stats->delivered+=first_want;
            off+=first_want;
        }
    }
    int64_t first_end=range_now_ms();
    if(result==D2K_RANGE_OK && off<end) {
        uint64_t remaining=(end-off+o->span-1)/o->span;
        unsigned requested=policy?policy->max_concurrency:0;
        unsigned workers=dl_choose_concurrency(remaining,o->span,first_end-first_start,requested);
        int pooled=0;
        if(workers>1) {
            pooled=dl_run_pool(&sh,off,end,remaining,HEAD_LIMIT+o->span,workers,&conn,buf,
                               consume,ctx,stats,&result);
        }
        if(!pooled) {
            stats->concurrency=1;
            while(off<end && result==D2K_RANGE_OK && !sh.stop) {
                size_t want=end-off>o->span?o->span:(size_t)(end-off);
                body=0;status=0;
                result=dl_fetch_part(&sh,&conn,off,want,buf,&body,&status);
                stats->status=status;
                if(result!=D2K_RANGE_OK)break;
                if(consume(ctx,(const uint8_t *)buf+body,want)) {
                    result=D2K_RANGE_STOP;break;
                }
                stats->delivered+=want;
                off+=want;
            }
        }
    }
    dl_conn_discard(&sh,&conn);
    if(result==D2K_RANGE_CHANGED)stats->changed=1;
    stats->connections=sh.connections;
    stats->sockets_peak=sh.open_peak;
    if(__atomic_load_n(&sh.cancelled_flag,__ATOMIC_SEQ_CST))stats->cancelled=1;
    free(buf);
    pthread_mutex_destroy(&sh.mu);
    close(stop_pipe[0]);
    close(stop_pipe[1]);
    return result;
}
d2k_range_result d2k_range_read(int base,const char *host,const char *path,const d2k_range_object *o,
                                uint64_t offset,uint64_t end,int64_t deadline,d2k_range_sink consume,
                                void *ctx,d2k_range_stats *stats) {
    return d2k_range_read_watch(base,-1,host,path,o,offset,end,deadline,consume,ctx,stats);
}
