/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "d2k_httprange.h"
#include "d2k_crypto.h"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BASE "HTTP/1.1 200 OK\r\nContent-Length: 41111\r\n"
#define TAG "ETag: \"part1\"\r\n"
#define PART "HTTP/1.1 206 Partial Content\r\nContent-Length: 5\r\n"
#define GOOD "Content-Range: bytes 16384-16388/41111\r\n"
#define CRLF "\r\n"
static void headers(void) {
    d2k_range_object m;
    const char *base=BASE TAG CRLF;
    assert(d2k_range_source(base,strlen(base),41111,&m)==D2K_RANGE_OK);
    assert(m.length==41111 && !strcmp(m.etag,"\"part1\""));
    const char *a[]={
        BASE CRLF,BASE "ETag: W/\"v\"\r\n" CRLF,BASE TAG TAG CRLF,
        BASE TAG "Transfer-Encoding: chunked\r\n" CRLF,BASE TAG "Content-Encoding: gzip\r\n" CRLF,
        BASE TAG "Set-Cookie: a=b\r\n" CRLF,BASE TAG "Vary: Cookie\r\n" CRLF,
        BASE TAG "Content-Range: bytes 0-3/12\r\n" CRLF,BASE TAG "Content-Length: 41111\r\n" CRLF,
        BASE TAG "x: value\r\n more\r\n" CRLF,BASE "ETag: \"a\", \"b\"\r\n" CRLF,
        "HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551616\r\n" TAG CRLF,
        BASE TAG "Cache-Control: private\r\n" CRLF,BASE TAG "Vary: *\r\n" CRLF,
        BASE TAG "cf-mitigated: challenge\r\n" CRLF,BASE TAG "Location: /moved\r\n" CRLF
    };
    for(size_t i=0;i<sizeof a/sizeof *a;i++) {
        d2k_range_object bad=m;
        assert(d2k_range_source(a[i],strlen(a[i]),41111,&bad)!=D2K_RANGE_OK);
        assert(!bad.etag[0] && !bad.length);
    }
    const char *good=PART GOOD TAG CRLF;
    assert(d2k_range_part(&m,16384,5,good,strlen(good))==D2K_RANGE_OK);
    assert(d2k_range_part(&m,16384,5,base,strlen(base))==D2K_RANGE_IGNORED);
    const char *bad[]={
        PART GOOD CRLF, PART GOOD "ETag: W/\"part1\"\r\n" CRLF,
        PART GOOD "ETag: \"part2\"\r\n" CRLF, PART GOOD TAG TAG CRLF,
        PART GOOD TAG GOOD CRLF, PART TAG "Content-Range: bytes 16383-16387/41111\r\n" CRLF,
        PART TAG "Content-Range: bytes 16384-16388/41112\r\n" CRLF,
        PART TAG "Content-Range: bytes 16384-16389/41111\r\n" CRLF,
        PART TAG "Content-Range: bytes 16384-16388/*\r\n" CRLF,
        PART TAG "Content-Range: bytes 16384-16388/18446744073709551616\r\n" CRLF,
        PART GOOD TAG "Transfer-Encoding: chunked\r\n" CRLF,
        PART GOOD TAG "Content-Type: multipart/byteranges\r\n" CRLF,
        PART GOOD TAG "Content-Length: 5\r\n" CRLF, PART GOOD TAG "Set-Cookie: v=s\r\n" CRLF,
        PART GOOD TAG "Content-Encoding: br\r\n" CRLF, PART GOOD TAG CRLF "extra",
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n" GOOD TAG CRLF
    };
    for(size_t i=0;i<sizeof bad/sizeof *bad;i++)
        assert(d2k_range_part(&m,16384,5,bad[i],strlen(bad[i]))!=D2K_RANGE_OK);
    for(size_t n=0;n<strlen(good);n++)
        assert(d2k_range_part(&m,16384,5,good,n)!=D2K_RANGE_OK);
    assert(d2k_range_part(&m,UINT64_MAX-2,5,good,strlen(good))!=D2K_RANGE_OK);
}

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { CLEAN, IGNORE, SWAP, SHIFT, PARTIAL, DENIED, CANCEL, TIMEOUT, LARGE };
typedef struct {
    int listener,mode,queries;
    uint64_t length,got;
} transfer;
static int64_t ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec*1000LL+ts.tv_nsec/1000000;
}
static uint8_t at_byte(uint64_t n) {return (uint8_t)((n>>8)+n*31);}
static int write_all(int fd,const char *b,size_t n) {
    size_t sent=0;
    while(sent<n) {
        ssize_t w=send(fd,b+sent,n-sent,0);
        if(w<0 && errno==EINTR)continue;
        if(w<=0)return -1;
        sent+=(size_t)w;
    }
    return 0;
}
static void *origin(void *ctx) {
    transfer *t=ctx;
    for(;;) {
        struct pollfd p={t->listener,POLLIN,0};
        if(poll(&p,1,3000)!=1)break;
        int s=accept(t->listener,NULL,NULL);
        if(s<0)break;
        char req[2048]={0};
        size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t nr=recv(s,req+used,sizeof req-1-used,0);
            if(nr<=0)break;
            used+=(size_t)nr;
        }
        if(!used){close(s);break;}
        assert(!strncmp(req,"GET /test.bin HTTP/1.1\r\n",24));
        assert(strstr(req,"\r\nHost: media.example\r\n") && strstr(req,"\r\nConnection: close\r\n"));
        assert(strstr(req,"\r\nAccept-Encoding: identity\r\n") && strstr(req,"\r\nIf-Range: \"part1\"\r\n"));
        const char *range=strstr(req,"\r\nRange: bytes=");
        unsigned long long a=0,b=0;
        assert(range && sscanf(range,"\r\nRange: bytes=%llu-%llu",&a,&b)==2 && a<=b &&
               b<t->length && b-a<65536);
        t->queries++;
        char head[400];
        if(t->queries==2 && t->mode==TIMEOUT) {
            struct timespec ts={0,200000000};nanosleep(&ts,NULL);close(s);continue;
        }
        if(t->queries==2 && (t->mode==IGNORE || t->mode==DENIED)) {
            int n=snprintf(head,sizeof head,"HTTP/1.1 %d Body\r\nContent-Length: %llu\r\n" TAG CRLF,
                t->mode==IGNORE?200:410,(unsigned long long)t->length);
            write_all(s,head,(size_t)n);close(s);continue;
        }
        unsigned long long d=t->queries==2 && t->mode==SHIFT;
        size_t bytes=(size_t)(b-a+1);
        int n=snprintf(head,sizeof head,"HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n"
            "Content-Range: bytes %llu-%llu/%llu\r\nETag: \"part%d\"\r\n\r\n",
            bytes,a+d,b+d,(unsigned long long)t->length,(t->queries==2 && t->mode==SWAP)?2:1);
        unsigned char *buf=malloc(bytes?bytes:1);
        assert(buf);
        for(size_t i=0;i<bytes;i++)buf[i]=(unsigned char)at_byte(a+i);
        if(t->mode==PARTIAL && t->queries>=2)bytes/=2;
        if(!write_all(s,head,13) && !write_all(s,head+13,(size_t)n-14) &&
           !write_all(s,head+n-1,1))write_all(s,(const char *)buf,bytes);
        free(buf);
        close(s);
    }
    return NULL;
}
static int collect(void *ctx,const uint8_t *buf,size_t n) {
    transfer *t=ctx;
    if(t->mode==CANCEL && t->got)return -1;
    assert(n && n<=D2K_RANGE_SPAN);
    for(size_t i=0;i<n;i++)assert(buf[i]==at_byte(t->got+i));
    t->got+=n;
    return 0;
}
static void run(int mode) {
    transfer t={.mode=mode,.length=mode==LARGE?4194321:41111};
    t.listener=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in ip={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    socklen_t len=sizeof ip;
    assert(t.listener>=0 && !bind(t.listener,(struct sockaddr *)&ip,len) && !listen(t.listener,4));
    assert(!getsockname(t.listener,(struct sockaddr *)&ip,&len));
    int base=socket(AF_INET,SOCK_STREAM,0);
    assert(base>=0 && !connect(base,(struct sockaddr *)&ip,len));
    int peer=accept(t.listener,NULL,NULL);
    assert(peer>=0);
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,origin,&t));
    d2k_range_object obj={.length=t.length,.span=D2K_RANGE_SPAN,.etag="\"part1\""};
    d2k_range_stats stats={0};
    int64_t deadline=ms()+(mode==TIMEOUT?100:6000);
    d2k_range_result r=d2k_range_read(base,"media.example","/test.bin",&obj,0,t.length,
                                     deadline,collect,&t,&stats);
    int stop=socket(AF_INET,SOCK_STREAM,0);
    assert(stop>=0 && !connect(stop,(struct sockaddr *)&ip,len));close(stop);
    assert(!pthread_join(thread,NULL));
    close(base);close(peer);close(t.listener);
    assert(stats.requests==(unsigned)t.queries && stats.delivered==t.got);
    if(mode==CLEAN || mode==LARGE) {
        assert(r==D2K_RANGE_OK && t.got==t.length && stats.requests==(t.length+obj.span-1)/obj.span);
    } else {
        assert(t.got==obj.span && stats.requests==2);
        const d2k_range_result want[]={D2K_RANGE_OK,D2K_RANGE_IGNORED,D2K_RANGE_CHANGED,
            D2K_RANGE_INVALID,D2K_RANGE_INCOMPLETE,D2K_RANGE_STATUS,D2K_RANGE_STOP,D2K_RANGE_INCOMPLETE};
        assert(r==want[mode]);
    }
}


/* Production HTTP reader and route, TCP on loopback. */
#include "httpsearch.c"
enum { PROBE=10, NO_TAG, TRIAL, DIRECT, WRONG_PREFIX, NO_CUT, WEAK_BASE, DEADLINE,
       BASE206, CHUNKED, GZIPPED, LARGE_PREFIX };
static void *baseline(void *arg) {
    transfer *t=arg;
    int s=accept(t->listener,NULL,NULL);
    assert(s>=0);
    char req[2048]={0};size_t pos=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(s,req+pos,sizeof req-1-pos,0);
        assert(n>0);pos+=(size_t)n;
    }
    assert(!strncmp(req,"GET /test.bin HTTP/1.1\r\n",24) && !strstr(req,"Range:"));
    struct timespec wait={0,10000000};nanosleep(&wait,NULL);
    if(t->mode==BASE206) {
        const char *h="HTTP/1.1 206 Partial Content\r\nContent-Length: 16384\r\n"
            "Content-Range: bytes 0-16383/41111\r\nETag: \"part1\"\r\nConnection: close\r\n\r\n";
        assert(!write_all(s,h,strlen(h)));
        char b[16384];for(size_t i=0;i<sizeof b;i++)b[i]=(char)at_byte(i);
        assert(!write_all(s,b,sizeof b));
        shutdown(s,SHUT_WR);close(s);
        return origin(t);
    }
    if(t->mode==CHUNKED) {
        const char *h="HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            "ETag: \"part1\"\r\nConnection: close\r\n\r\n";
        assert(!write_all(s,h,strlen(h)));
        char b[3251];for(size_t i=0;i<sizeof b;i++)b[i]=(char)at_byte(i);
        char sz[32];int z=snprintf(sz,sizeof sz,"%zx\r\n",sizeof b);
        assert(!write_all(s,sz,(size_t)z) && !write_all(s,b,sizeof b) &&
               !write_all(s,"\r\n0\r\n\r\n",sizeof("\r\n0\r\n\r\n")-1));
        shutdown(s,SHUT_WR);close(s);
        return origin(t);
    }
    if(t->mode==GZIPPED) {
        const char *h="HTTP/1.1 200 OK\r\nContent-Length: 41111\r\n"
            "Content-Encoding: gzip\r\nETag: \"part1\"\r\nConnection: close\r\n\r\n";
        assert(!write_all(s,h,strlen(h)));
        char b[16384];for(size_t i=0;i<sizeof b;i++)b[i]=(char)at_byte(i);
        assert(!write_all(s,b,sizeof b));
        shutdown(s,SHUT_WR);close(s);
        return origin(t);
    }
    if(t->mode==LARGE_PREFIX) {
        const char *h="HTTP/1.1 200 OK\r\nContent-Length: 41111\r\n"
            "ETag: \"part1\"\r\nConnection: close\r\n\r\n";
        assert(!write_all(s,h,strlen(h)));
        char b[10000];
        for(size_t off=0;off<40000;) {
            size_t n=40000-off>sizeof b?sizeof b:40000-off;
            for(size_t i=0;i<n;i++)b[i]=(char)at_byte(off+i);
            assert(!write_all(s,b,n));off+=n;
        }
        shutdown(s,SHUT_WR);close(s);
        return origin(t);
    }
    const char *tag=t->mode==NO_TAG?"":t->mode==WEAK_BASE?"ETag: W/\"part1\"\r\n":TAG;
    char head[256];
    int n=snprintf(head,sizeof head,BASE "%sConnection: close\r\n\r\n",tag);
    assert(!write_all(s,head,(size_t)n));
    char b[41111];size_t sent=t->mode==DIRECT?sizeof b:t->mode==NO_CUT?3251:16384;
    for(size_t i=0;i<sent;i++)b[i]=(char)at_byte(i);
    if(t->mode==WRONG_PREFIX)b[212]^=42;
    assert(!write_all(s,b,sent));
    shutdown(s,SHUT_WR);close(s);
    return origin(t);
}
static void probe(int mode) {
    transfer t={.mode=mode,.length=41111};
    t.listener=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in ip={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    socklen_t len=sizeof ip;
    assert(t.listener>=0 && !bind(t.listener,(struct sockaddr *)&ip,len) && !listen(t.listener,4));
    assert(!getsockname(t.listener,(struct sockaddr *)&ip,&len));
    d2k_hs_probe_port=ntohs(ip.sin_port);d2k_hs_probe_ms=1200;
    pthread_t th;assert(!pthread_create(&th,NULL,baseline,&t));
    d2k_hs_job job={.seq=48,.fd=socket(AF_INET,SOCK_STREAM,0),.family=4,.addr={127,0,0,1},
        .host="media.example",.repeat_path="/test.bin",.cut=1,
        .cut_bytes=mode==LARGE_PREFIX?40000:18001,.range_probe=mode!=TRIAL};
    d2k_hs_result answer;
    d2k_hs_probe_run(&job,&answer);
    assert(answer.fd==job.fd && answer.seq==48);
    if(mode==BASE206)assert(answer.http_status==206);
    else if(mode==CHUNKED)assert(answer.http_status==200);
    else assert(answer.http_status==200 && answer.declared==41111);
    close(job.fd);
    int stop=socket(AF_INET,SOCK_STREAM,0);
    assert(stop>=0 && !connect(stop,(struct sockaddr *)&ip,len));close(stop);
    assert(!pthread_join(th,NULL));close(t.listener);
    int nonstandard=mode==BASE206 || mode==CHUNKED || mode==GZIPPED;
    assert(answer.answer==(mode==DIRECT?D2K_HS_REAL:nonstandard?D2K_HS_DIFFERENT:D2K_HS_CUT));
    assert(answer.requests_sent==1 && answer.complete_responses==(mode==DIRECT));
    if(mode==PROBE) {
        assert(t.queries==2 && answer.range.result==D2K_RANGE_OK &&
               answer.range.from==18001 && answer.range.through==18001+D2K_RANGE_SPAN &&
               answer.range.object.length==t.length);
    } else if(mode==LARGE_PREFIX) {
        /* Both observed prefixes are 40 000 bytes; the 12 KiB ceiling must not
           cap the verified span when the saved prefix and range controls agree. */
        assert(answer.answer==D2K_HS_CUT && t.queries==2 &&
               answer.range.result==D2K_RANGE_OK);
        assert(answer.range.from==40000 && answer.range.object.length==t.length);
        assert(answer.range.object.span>D2K_RANGE_SPAN &&
               answer.range.object.span<=30000);
        assert(answer.range.through==t.length);
    } else if(mode==WRONG_PREFIX) {
        assert(t.queries==1 && answer.range.result==D2K_RANGE_PREFIX);
    } else if(mode==IGNORE || mode==SWAP || mode==SHIFT || mode==DENIED || mode==PARTIAL) {
        assert(t.queries==2 && answer.range.result!=D2K_RANGE_OK);
    } else assert(!t.queries && answer.range.result!=D2K_RANGE_OK);
    assert(answer.range.requests==(unsigned)t.queries);
    d2k_hs_probe_port=80;d2k_hs_probe_ms=6000;
}

/* ---- Decision after two verified Range controls --------------------------
   Real HTTP probe over loopback, with search-engine action selection. Packet
   candidates are executed and exhaust without success; only then the verified
   range binding may be chosen. It is bound to one exact experience and never
   means delivered or DONE. */
static const uint8_t srv_ip[4]={127,0,0,1};
static const uint8_t cli_a[4]={10,0,0,5}, cli_b[4]={10,0,0,6};
enum { MODE_CUT=0, MODE_INJECT=1, MODE_FULL=2 };
enum { DS_OK=0, DS_BAD200, DS_SHIFT, DS_OVERLAP, DS_TOTAL, DS_TAG, DS_WEAK,
       DS_SHORT, DS_403, DS_404, DS_410, DS_416 };
typedef struct {
    int listener, default_mode, tag, range_queries, bad_range;
    int range_fail_at, range_fail_mode, range_delay_ms, range_delay_from;
    int range_second_fail_at, range_second_fail_mode, range_fail_extra_ms;
    uint64_t range_fail_off, range_second_fail_off, range_delay_off, range_hold_off;
    int range_off_delay_ms;
    volatile int range_fail_off_hits, range_second_off_hits, range_delay_off_hits;
    volatile int range_hold_off_hit, range_hold_off_release, range_change_sent;
    uint64_t length;
    volatile int stop, active, range_hold, range_release;
    int queue[32], qh, qt;
} dsrv;
static void dsrv_push(dsrv *s,int mode) { if(s->qt<(int)(sizeof s->queue/sizeof *s->queue))s->queue[s->qt++]=mode; }
typedef struct { dsrv *s; int c; } dsrv_conn_arg;
static void *dsrv_origin(void *arg);
static void *dsrv_conn(void *arg) {
    dsrv_conn_arg *a=arg;dsrv *s=a->s;int c=a->c;free(a);
    char req[2048]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(c,req+used,sizeof req-1-used,0);
        if(n<=0)break;
        used+=(size_t)n;
    }
    if(!used)goto done;
    const char *rg=strstr(req,"\r\nRange: bytes=");
    if(rg) {
        if(s->bad_range) {
            char r[256];
            int rn=snprintf(r,sizeof r,"HTTP/1.1 200 OK\r\nContent-Length: %llu\r\nETag: \"part1\"\r\n"
                "Connection: close\r\n\r\n",(unsigned long long)s->length);
            write_all(c,r,(size_t)rn);goto done;
        }
        unsigned long long a=0,b=0;
        if(sscanf(rg,"\r\nRange: bytes=%llu-%llu",&a,&b)!=2)goto done;
        __atomic_add_fetch(&s->range_queries,1,__ATOMIC_SEQ_CST);
        int qn=s->range_queries;
        if(s->range_delay_ms && (!s->range_delay_from || qn>=s->range_delay_from)) {
            struct timespec ds={s->range_delay_ms/1000,
                (long)(s->range_delay_ms%1000)*1000000L};
            nanosleep(&ds,NULL);
        }
        while(s->range_hold && a>0 && !s->range_release && !s->stop) {
            struct timespec ds={0,2000000L};
            nanosleep(&ds,NULL);
        }
        int fm=(s->range_fail_at && qn==s->range_fail_at)?s->range_fail_mode:DS_OK;
        if(s->range_second_fail_at && qn==s->range_second_fail_at)
            fm=s->range_second_fail_mode;
        if(s->range_fail_off && a==s->range_fail_off) {
            fm=s->range_fail_mode;
            __atomic_add_fetch(&s->range_fail_off_hits,1,__ATOMIC_SEQ_CST);
        }
        if(s->range_second_fail_off && a==s->range_second_fail_off) {
            fm=s->range_second_fail_mode;
            __atomic_add_fetch(&s->range_second_off_hits,1,__ATOMIC_SEQ_CST);
        }
        if(s->range_delay_off && a==s->range_delay_off && s->range_off_delay_ms) {
            __atomic_add_fetch(&s->range_delay_off_hits,1,__ATOMIC_SEQ_CST);
            struct timespec os={s->range_off_delay_ms/1000,
                (long)(s->range_off_delay_ms%1000)*1000000L};
            nanosleep(&os,NULL);
        }
        if(s->range_hold_off && a==s->range_hold_off) {
            __atomic_store_n(&s->range_hold_off_hit,1,__ATOMIC_SEQ_CST);
            while(!__atomic_load_n(&s->range_hold_off_release,__ATOMIC_SEQ_CST) &&
                  !s->stop) {
                struct timespec hs={0,2000000L};
                nanosleep(&hs,NULL);
            }
        }
        if(fm==DS_403 && s->range_fail_extra_ms) {
            struct timespec xs={s->range_fail_extra_ms/1000,
                (long)(s->range_fail_extra_ms%1000)*1000000L};
            nanosleep(&xs,NULL);
        }
        size_t bytes=(size_t)(b-a+1);
        if(fm==DS_BAD200 || fm==DS_403 || fm==DS_404 || fm==DS_410 || fm==DS_416) {
            int code=fm==DS_BAD200?200:fm==DS_403?403:fm==DS_404?404:fm==DS_410?410:416;
            char head[256];
            int n=snprintf(head,sizeof head,"HTTP/1.1 %d Body\r\nContent-Length: %llu\r\n"
                "ETag: \"part%d\"\r\nConnection: close\r\n\r\n",code,
                (unsigned long long)(fm==DS_BAD200?s->length:0ull),s->tag);
            write_all(c,head,(size_t)n);goto done;
        }
        if(fm==DS_SHORT) {
            char head[320];
            int n=snprintf(head,sizeof head,"HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n"
                "Content-Range: bytes %llu-%llu/%llu\r\nETag: \"part%d\"\r\n"
                "Connection: close\r\n\r\n",
                bytes,a,b,(unsigned long long)s->length,s->tag);
            char buf[D2K_RANGE_SPAN];
            for(size_t i=0;i<bytes;i++)buf[i]=(char)at_byte(a+i);
            write_all(c,head,(size_t)n);write_all(c,buf,bytes/2);goto done;
        }
        unsigned long long lo=a,hi=b,total=s->length;
        const char *etag_fmt="\"part%d\"";
        int etag_tag=s->tag;
        if(fm==DS_SHIFT){lo=a+1;hi=b+1;}
        else if(fm==DS_OVERLAP){lo=a>4?a-4:0;hi=b-4;}
        else if(fm==DS_TOTAL)total=s->length+1;
        else if(fm==DS_TAG)etag_tag=s->tag+1;
        else if(fm==DS_WEAK)etag_fmt="W/\"part%d\"";
        char head[320];
        int n=snprintf(head,sizeof head,"HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n"
            "Content-Range: bytes %llu-%llu/%llu\r\nETag: ",bytes,lo,hi,total);
        n+=snprintf(head+n,sizeof head-(size_t)n,etag_fmt,etag_tag);
        n+=snprintf(head+n,sizeof head-(size_t)n,"\r\nConnection: close\r\n\r\n");
        char buf[D2K_RANGE_SPAN];
        for(size_t i=0;i<bytes;i++)buf[i]=(char)at_byte(a+i);
        write_all(c,head,(size_t)n);write_all(c,buf,bytes);
        if(fm==DS_TAG && s->range_second_fail_off && a==s->range_second_fail_off)
            __atomic_add_fetch(&s->range_change_sent,1,__ATOMIC_SEQ_CST);
        goto done;
    }
    int mode=s->default_mode;
    if(s->qh<s->qt)mode=s->queue[s->qh++];
    struct timespec wait={0,10000000};nanosleep(&wait,NULL);
    if(mode==99) {
        char head[66666];
        memset(head,'a',sizeof head);
        const char *prefix="HTTP/1.1 200 OK\r\nX-Large: ";
        memcpy(head,prefix,strlen(prefix));
        memcpy(head+sizeof head-4,"\r\n\r\n",4);
        write_all(c,head,sizeof head);
    } else if(mode==MODE_INJECT) {
        const char *r="HTTP/1.1 302 Found\r\nLocation: http://lawfilter.ertelecom.ru/\r\n"
            "Connection: close\r\nContent-Length: 0\r\n\r\n";
        write_all(c,r,strlen(r));
    } else if(mode==MODE_FULL) {
        char head[256];
        int n=snprintf(head,sizeof head,"HTTP/1.1 200 OK\r\nContent-Length: %llu\r\n"
            "ETag: \"part%d\"\r\nConnection: close\r\n\r\n",
            (unsigned long long)s->length,s->tag);
        write_all(c,head,(size_t)n);
        char b[D2K_RANGE_SPAN];
        for(uint64_t off=0;off<s->length;) {
            size_t sz=s->length-off>sizeof b?sizeof b:(size_t)(s->length-off);
            for(size_t i=0;i<sz;i++)b[i]=(char)at_byte(off+i);
            write_all(c,b,sz);off+=sz;
        }
    } else {
        char head[256];
        int n=snprintf(head,sizeof head,"HTTP/1.1 200 OK\r\nContent-Length: %llu\r\n"
            "ETag: \"part%d\"\r\n\r\n",(unsigned long long)s->length,s->tag);
        write_all(c,head,(size_t)n);
        char b[16384];for(size_t i=0;i<sizeof b;i++)b[i]=(char)at_byte(i);
        write_all(c,b,sizeof b);
    }
done:
    close(c);
    __atomic_sub_fetch(&s->active,1,__ATOMIC_SEQ_CST);
    return NULL;
}
static void *dsrv_origin(void *arg) {
    dsrv *s=arg;
    while(!s->stop) {
        struct pollfd p={s->listener,POLLIN,0};
        if(poll(&p,1,50)<=0)continue;
        int c=accept(s->listener,NULL,NULL);
        if(c<0)continue;
        dsrv_conn_arg *a=malloc(sizeof *a);
        if(!a){close(c);continue;}
        a->s=s;a->c=c;
        __atomic_add_fetch(&s->active,1,__ATOMIC_SEQ_CST);
        pthread_t th;
        if(pthread_create(&th,NULL,dsrv_conn,a)!=0){
            __atomic_sub_fetch(&s->active,1,__ATOMIC_SEQ_CST);
            free(a);close(c);continue;
        }
        pthread_detach(th);
    }
    return NULL;
}
static void dsrv_start(dsrv *s,int mode) {
    memset(s,0,sizeof *s);s->default_mode=mode;s->tag=1;s->length=41111;
    s->listener=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    socklen_t al=sizeof a;
    assert(s->listener>=0 && !bind(s->listener,(struct sockaddr *)&a,sizeof a) && !listen(s->listener,16));
    assert(!getsockname(s->listener,(struct sockaddr *)&a,&al));
    d2k_hs_probe_port=ntohs(a.sin_port);d2k_hs_probe_ms=1200;
}
static pthread_t dsrv_thread(dsrv *s) { pthread_t th;assert(!pthread_create(&th,NULL,dsrv_origin,s));return th; }
static void dsrv_stop(dsrv *s,pthread_t th) {
    s->stop=1;assert(!pthread_join(th,NULL));
    for(int i=0;i<5000 && __atomic_load_n(&s->active,__ATOMIC_SEQ_CST)>0;i++) {
        struct timespec ts={0,1000000};nanosleep(&ts,NULL);
    }
    assert(__atomic_load_n(&s->active,__ATOMIC_SEQ_CST)==0);
    close(s->listener);
    d2k_hs_probe_port=80;d2k_hs_probe_ms=6000;
}
typedef struct {
    int open_n,close_n,set_probe_n,del_probe_n,set_plan_n,del_plan_n,start_n,changed_n;
    uint16_t sport;
    char last_probe_plan[2048],last_plan[2048],last_plan_host[256],said[32768];
    uint8_t trial[16],plan_id[16],install_id[16];
    d2k_binding_context binding;
    d2k_hs_job job;
    d2k_hs_result pending;
    int have_pending;
} rfake;
static int rhval(char c) { return c>='a'?c-'a'+10:c-'0'; }
static int r_open(void *c,uint8_t fam,int *fd,uint16_t *sport) {
    (void)fam;rfake *f=c;
    int s=socket(AF_INET,SOCK_STREAM,0);if(s<0)return -1;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    if(bind(s,(struct sockaddr *)&a,sizeof a)){close(s);return -1;}
    socklen_t al=sizeof a;if(getsockname(s,(struct sockaddr *)&a,&al)){close(s);return -1;}
    f->open_n++;f->sport=a.sin_port;*sport=a.sin_port;*fd=s;return 0;
}
static void r_close(void *c,int fd) { ((rfake *)c)->close_n++;close(fd); }
static int r_set_probe(void *c,const char *h,uint8_t fam,uint16_t sp,const char *text,const uint8_t trial[16]) {
    (void)h;(void)fam;(void)sp;rfake *f=c;f->set_probe_n++;
    snprintf(f->last_probe_plan,sizeof f->last_probe_plan,"%s",text);
    memcpy(f->trial,trial,16);
    const char *id=strstr(text,"\nid ");
    if(id)for(int i=0;i<16;i++)f->plan_id[i]=(uint8_t)(rhval(id[4+2*i])<<4|rhval(id[5+2*i]));
    return 0;
}
static int r_del_probe(void *c,const char *h,uint8_t fam,uint16_t sp) {
    (void)h;(void)fam;(void)sp;((rfake *)c)->del_probe_n++;return 0;
}
static int r_set_plan(void *c,const char *h,uint8_t fam,const char *text,const uint8_t token[16]) {
    rfake *f=c;f->set_plan_n++;memcpy(f->install_id,token,16);
    f->binding.generation++;f->binding.kind=D2K_BIND_NAME;f->binding.family=fam;
    f->binding.shape=D2K_PLAN_SHAPE_HTTP;f->binding.epoch[0]=9;
    snprintf(f->last_plan,sizeof f->last_plan,"%s",text);
    snprintf(f->last_plan_host,sizeof f->last_plan_host,"%s",h);
    return 0;
}
static int r_del_plan(void *c,const char *h,uint8_t fam,const d2k_binding_context *b) {
    (void)h;(void)fam;(void)b;((rfake *)c)->del_plan_n++;return 0;
}
static int r_start(void *c,const d2k_hs_job *j) {
    rfake *f=c;f->start_n++;f->job=*j;
    d2k_hs_probe_run(j,&f->pending);f->have_pending=1;return 0;
}
static void r_say(void *c,const char *line) {
    rfake *f=c;size_t n=strlen(f->said);
    if(n<sizeof f->said-2)snprintf(f->said+n,sizeof f->said-n,"%s\n",line);
}
static void r_changed(void *c) { ((rfake *)c)->changed_n++; }
static d2k_hs_ops rops_of(rfake *f) {
    d2k_hs_ops o={r_open,r_close,r_set_probe,r_del_probe,r_set_plan,r_del_plan,r_start,r_say,r_changed,f};
    return o;
}
static d2k_ev r_applied(rfake *f,uint64_t id) {
    d2k_ev e={0};e.kind=D2K_EV_APPLIED;e.family=f->job.family;e.transport=6;
    e.low_ip[0]=127;e.low_ip[3]=1;memcpy(e.high_ip,f->job.addr,16);
    e.low_port=ntohs(f->sport);e.high_port=80;
    memcpy(e.plan_id,f->plan_id,16);memcpy(e.trial_id,f->trial,16);
    e.execution_id=id;e.execution_binding.epoch[0]=7;e.execution_binding.generation=1;
    e.execution_binding.family=e.family;e.execution_binding.kind=D2K_BIND_NAME;
    e.execution_binding.shape=D2K_PLAN_SHAPE_HTTP;e.execution_binding.temporary=1;
    return e;
}
static d2k_ev r_cut_event(const char *host,const char *path,uint64_t got,
                          const uint8_t client[4],uint16_t port,uint64_t reqno) {
    d2k_ev e={0};e.kind=D2K_EV_HTTP_RESPONSE;e.code=4;e.family=4;e.transport=6;e.high_port=80;
    memcpy(e.high_ip,srv_ip,4);memcpy(e.low_ip,client,4);e.low_port=port;
    snprintf(e.name,sizeof e.name,"%s",host);
    snprintf(e.live_http_path,sizeof e.live_http_path,"%s",path);
    e.live_request_no=reqno;e.live_body_bytes=got;e.live_http_status=200;
    return e;
}
static void r_feed(d2k_httpsearch *hs,rfake *f,int64_t now) {
    assert(f->have_pending);d2k_hs_result r=f->pending;f->have_pending=0;
    d2k_httpsearch_result(hs,&r,now);
}
typedef struct { char outcome[64],reason[160];uint64_t id;int n; } rdiag;
static void r_diag(void *ctx,const d2k_diag_event *e) {
    rdiag *c=ctx;c->n++;snprintf(c->outcome,sizeof c->outcome,"%s",e->outcome);
    snprintf(c->reason,sizeof c->reason,"%s",e->reason);
    c->id=e->id;
}
static void r_exhaust_candidates(d2k_httpsearch *hs,rfake *f,int64_t *now,int with_applied) {
    int guard=0;
    while(d2k_httpsearch_busy(hs) && guard++<256) {
        int before=f->start_n;
        d2k_httpsearch_ack(hs,f->trial,1,*now+=10);
        assert(f->start_n==before+1 && f->have_pending);
        if(with_applied) {
            d2k_ev ap=r_applied(f,1);
            assert(d2k_httpsearch_control(hs,&ap,0)==1);
            r_feed(hs,f,*now+=100);
        } else {
            r_feed(hs,f,*now+=100);
            if(d2k_httpsearch_busy(hs))d2k_httpsearch_tick(hs,*now+=1000);
        }
    }
    assert(!d2k_httpsearch_busy(hs) && guard<256);
}
static void r_decision(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);
    d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    rdiag cap={0};d2k_httpsearch_diagnostics(hs,r_diag,&cap);
    int64_t now=1000;
    d2k_ev e=r_cut_event("media.example","/test.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.start_n==1);
    assert(f.job.cut && f.job.range_probe && f.job.cut_bytes==16384 &&
           !memcmp(f.job.addr,srv_ip,4) && !strcmp(f.job.repeat_path,"/test.bin"));
    assert(f.have_pending && f.pending.answer==D2K_HS_CUT &&
           f.pending.range.result==D2K_RANGE_OK && f.pending.range.requests==2 &&
           f.pending.range.status==206 && f.pending.range.from==16384 &&
           f.pending.range.through==16384+D2K_RANGE_SPAN &&
           f.pending.range.object.length==41111 &&
           !strcmp(f.pending.range.object.etag,"\"part1\"") && s.range_queries==2);
    r_feed(hs,&f,now+=100);
    assert(d2k_httpsearch_busy(hs) && f.set_probe_n==1);
    r_exhaust_candidates(hs,&f,&now,1);
    assert(f.set_plan_n==0 && !d2k_httpsearch_plan_of(hs,"media.example",4));
    assert(cap.n>0 && !strcmp(cap.outcome,"range-decision") && cap.id>0);
    assert(strstr(f.said,"выбор доставки") && strstr(f.said,"не подтверждает доставку"));
    d2k_hs_delivery d;
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",now,&d));
    assert(d.family==4 && !memcmp(d.server,srv_ip,4) && !memcmp(d.client,cli_a,4) &&
           d.client_port==50001 && !strcmp(d.path,"/test.bin") &&
           d.object.length==41111 && !strcmp(d.object.etag,"\"part1\"") &&
           d.boundary==16384 && d.verified==16384+D2K_RANGE_SPAN &&
           d.experience==cap.id && d.expires_ms>now);
    int64_t exp=d.expires_ms;
    uint8_t other_ip[4]={127,0,0,2};
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/other",now,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,other_ip,cli_a,50001,"/test.bin",now,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_b,50001,"/test.bin",now,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50002,"/test.bin",now,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",6,srv_ip,cli_a,50001,"/test.bin",now,&d));
    assert(!d2k_httpsearch_delivery(hs,"other.example",4,srv_ip,cli_a,50001,"/test.bin",now,&d));
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",exp-1,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",exp,&d));

    /* Another experience starts, is cancelled by timeout and its late result
       arrives: the first exact binding must survive. */
    d2k_ev e2=r_cut_event("media.example","/b.bin",16384,cli_b,50002,2);
    assert(d2k_httpsearch_control(hs,&e2,now+=1000)==1 && f.start_n>1 &&
           !strcmp(f.job.repeat_path,"/b.bin") && f.job.cut_bytes==16384);
    int64_t abort_at=now+100000;
    d2k_httpsearch_tick(hs,abort_at);
    assert(!d2k_httpsearch_busy(hs) && f.have_pending);
    r_feed(hs,&f,abort_at+1);
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",abort_at+2,&d));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_b,50002,"/b.bin",abort_at+2,&d));

    /* A second complete decision belongs to the second experience; it must
       not erase the first one. */
    now=abort_at+1000;
    d2k_ev e3=r_cut_event("media.example","/b.bin",16384,cli_b,50002,3);
    assert(d2k_httpsearch_control(hs,&e3,now)==1 && f.start_n>2);
    assert(f.have_pending && f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery da,db;
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",now,&da));
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_b,50002,"/b.bin",now,&db));
    assert(da.experience!=db.experience && db.boundary==16384 &&
           !strcmp(db.path,"/b.bin") && !memcmp(db.client,cli_b,4));

    /* Server version changes between the base and the first packet candidate:
       no decision is made, and only the same experience's old binding is
       dropped; the other client's binding remains. */
    now+=1000;
    d2k_ev e4=r_cut_event("media.example","/b.bin",16384,cli_b,50002,4);
    assert(d2k_httpsearch_control(hs,&e4,now)==1);
    assert(f.have_pending && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    s.tag=2;
    int before_cand=f.start_n;
    d2k_httpsearch_ack(hs,f.trial,1,now+=10);
    assert(f.start_n==before_cand+1 && f.have_pending &&
           f.pending.answer==D2K_HS_DIFFERENT);
    d2k_ev ap=r_applied(&f,1);
    assert(d2k_httpsearch_control(hs,&ap,0)==1);
    r_feed(hs,&f,now+=100);
    assert(!d2k_httpsearch_busy(hs) && f.set_plan_n==0);
    assert(strstr(f.said,"версия объекта не подтверждена"));
    assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_b,50002,"/b.bin",now,&db));
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli_a,50001,"/test.bin",now,&da));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}
static void r_decision_guard(void) {
    /* No APPLIED: packet candidates were not confirmed executed, so no range
       decision may be chosen. */
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);
    d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e=r_cut_event("guard.example","/g.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,0);
    assert(f.set_plan_n==0 && !strstr(f.said,"выбор доставки"));
    assert(strstr(f.said,"не измерен"));
    d2k_hs_delivery d;
    assert(!d2k_httpsearch_delivery(hs,"guard.example",4,srv_ip,cli_a,50001,"/g.bin",now,&d));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);

    /* A failed Range control (full 200 instead of 206) is not a verified
       delivery source even when packet candidates were executed and exhausted. */
    s.bad_range=1;
    memset(&f,0,sizeof f);ops=rops_of(&f);hs=d2k_httpsearch_new(&ops);
    now=1000;
    e=r_cut_event("guard.example","/h.bin",16384,cli_a,50001,2);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_IGNORED);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    assert(f.set_plan_n==0 && !strstr(f.said,"выбор доставки"));
    assert(!d2k_httpsearch_delivery(hs,"guard.example",4,srv_ip,cli_a,50001,"/h.bin",now,&d));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}
static void r_decision_working_plan(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    dsrv_push(&s,MODE_INJECT);dsrv_push(&s,MODE_FULL);dsrv_push(&s,MODE_FULL);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);
    d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_httpsearch_portal(hs,"plan.example",4,srv_ip,now);
    assert(f.have_pending && f.pending.answer==D2K_HS_INJECTED);
    r_feed(hs,&f,now+=100);
    assert(f.set_probe_n==1);
    for(int i=0;i<2;i++) {
        d2k_httpsearch_ack(hs,f.trial,1,now+=10);
        assert(f.have_pending);
        d2k_ev ap=r_applied(&f,1);
        assert(d2k_httpsearch_control(hs,&ap,0)==1);
        r_feed(hs,&f,now+=100);
        if(i==0)assert(f.set_plan_n==0 && d2k_httpsearch_busy(hs));
    }
    assert(f.set_plan_n==1 && d2k_httpsearch_plan_of(hs,"plan.example",4));
    d2k_httpsearch_install_ack(hs,f.install_id,1,&f.binding);
    dsrv_push(&s,MODE_CUT);dsrv_push(&s,MODE_FULL);dsrv_push(&s,MODE_FULL);
    d2k_ev e=r_cut_event("plan.example","/clip.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now+=1000)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    assert(d2k_httpsearch_busy(hs) && strstr(f.last_probe_plan,"split"));
    for(int i=0;i<2;i++) {
        d2k_httpsearch_ack(hs,f.trial,1,now+=10);
        assert(f.have_pending);
        d2k_ev ap=r_applied(&f,1);
        assert(d2k_httpsearch_control(hs,&ap,0)==1);
        r_feed(hs,&f,now+=100);
    }
    assert(f.set_plan_n==2 && d2k_httpsearch_plan_of(hs,"plan.example",4));
    d2k_hs_delivery d;
    assert(!d2k_httpsearch_delivery(hs,"plan.example",4,srv_ip,cli_a,50001,"/clip.bin",now,&d));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

static void r_decision_validator(void) {
    /* A known strong validator from the base 200 is not proof that Range
       works. A failed Range control blocks delivery selection, but packet
       plan confirmation still uses the validator and must keep working. */
    dsrv s;dsrv_start(&s,MODE_CUT);s.bad_range=1;
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e=r_cut_event("validator.example","/v.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_IGNORED);
    assert(f.pending.range.object.length==41111 &&
           !strcmp(f.pending.range.object.etag,"\"part1\"") &&
           f.pending.range.through==0);
    r_feed(hs,&f,now+=100);
    assert(d2k_httpsearch_busy(hs) && f.set_probe_n==1);
    s.default_mode=MODE_FULL;s.bad_range=0;
    for(int i=0;i<2;i++) {
        d2k_httpsearch_ack(hs,f.trial,1,now+=10);
        assert(f.have_pending && f.pending.answer==D2K_HS_REAL);
        d2k_ev ap=r_applied(&f,1);
        assert(d2k_httpsearch_control(hs,&ap,0)==1);
        r_feed(hs,&f,now+=100);
    }
    assert(f.set_plan_n==1 && d2k_httpsearch_plan_of(hs,"validator.example",4));
    assert(strstr(f.said,"вместо диапазона пришёл полный ответ"));
    d2k_hs_delivery d;
    assert(!d2k_httpsearch_delivery_request(hs,"validator.example",4,srv_ip,cli_a,
                                             "/v.bin",now,&d));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

static void r_queue_context(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev a=r_cut_event("queue-a.example","/a.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&a,now)==1 && f.start_n==1 && f.have_pending);
    d2k_ev b1=r_cut_event("queue-b.example","/old.bin",19000,cli_b,50002,2);
    assert(d2k_httpsearch_control(hs,&b1,now+1)==1 && f.start_n==1);
    uint8_t other[4]={127,0,0,2};
    d2k_ev b2=r_cut_event("queue-b.example","/new.bin",21000,cli_b,50003,3);
    memcpy(b2.high_ip,other,4);
    assert(d2k_httpsearch_control(hs,&b2,now+2)==1 && f.start_n==1);
    assert(strstr(f.said,"контекст в очереди обновлён"));
    int a_fd=f.job.fd;
    d2k_httpsearch_tick(hs,now+100000);
    close(a_fd); /* worker-timeout leaves the late socket to the worker */
    assert(f.start_n==2 && !strcmp(f.job.host,"queue-b.example") &&
           !memcmp(f.job.addr,other,4) && !strcmp(f.job.repeat_path,"/new.bin") &&
           f.job.cut_bytes==21000 && f.have_pending &&
           f.pending.answer==D2K_HS_CONNECT_FAIL);
    d2k_httpsearch_free(hs);
    dsrv_stop(&s,th);
}

static void r_repeat_cut_context(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e1=r_cut_event("repeat.example","/test.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e1,now)==1 && f.have_pending);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery d1;
    assert(d2k_httpsearch_delivery_request(hs,"repeat.example",4,srv_ip,cli_a,
                                           "/test.bin",now,&d1));
    assert(d1.experience>0);
    int before=f.start_n;
    d2k_ev e2=r_cut_event("repeat.example","/test.bin",16384,cli_a,50002,2);
    assert(d2k_httpsearch_control(hs,&e2,now+=1000)==1 && f.have_pending);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery d2;
    assert(d2k_httpsearch_delivery_request(hs,"repeat.example",4,srv_ip,cli_a,
                                           "/test.bin",now,&d2));
    assert(d2.experience==d1.experience);
    rec *r=rec_find(hs,"repeat.example",4);
    assert(r && r->n_deliveries==1 && f.start_n>before);
    /* Another path for the same host is still measurable. */
    before=f.start_n;
    d2k_ev e3=r_cut_event("repeat.example","/other.bin",16384,cli_a,50003,3);
    assert(d2k_httpsearch_control(hs,&e3,now+=1000)==1 && f.start_n==before+1 &&
           f.have_pending);
    d2k_httpsearch_free(hs);
    dsrv_stop(&s,th);
}

static void r_queue_portal_context(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev a=r_cut_event("portal-a.example","/a.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&a,now)==1 && f.start_n==1 && f.have_pending);
    d2k_ev b=r_cut_event("portal-b.example","/old.bin",16384,cli_b,50002,2);
    assert(d2k_httpsearch_control(hs,&b,now+1)==1 && f.start_n==1);
    uint8_t other[4]={127,0,0,2};
    d2k_httpsearch_portal(hs,"portal-b.example",4,other,now+5);
    int a_fd=f.job.fd;
    d2k_httpsearch_tick(hs,now+100000);
    close(a_fd);
    assert(f.start_n==2 && !strcmp(f.job.host,"portal-b.example") &&
           !memcmp(f.job.addr,other,4));
    assert(f.job.cut==0 && f.job.cut_bytes==0 && !f.job.repeat_path[0] &&
           f.job.range_probe==0 && f.job.cut_length==0);
    d2k_httpsearch_free(hs);
    dsrv_stop(&s,th);
}

typedef struct {
    int port;
    char req[1024];
    size_t reqlen;
    size_t close_after;
    int close_early;
    int timeout_ms;
    char resp[70000];
    size_t used;
    int done;
} tap_client;

static void *tap_client_thread(void *arg) {
    tap_client *c=arg;
    int s=socket(AF_INET,SOCK_STREAM,0);assert(s>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u),
                          .sin_port=htons((uint16_t)c->port)};
    assert(!connect(s,(struct sockaddr *)&a,sizeof a));
    assert(!write_all(s,c->req,c->reqlen));
    if(c->close_early && c->close_after==0) {
        struct linger lg={1,0};assert(!setsockopt(s,SOL_SOCKET,SO_LINGER,&lg,sizeof lg));
        close(s); c->done=1; return NULL;
    }
    for(;;) {
        struct pollfd p={s,POLLIN,0};
        int wait_ms=c->timeout_ms>0?c->timeout_ms:4000;
        int rc=poll(&p,1,wait_ms);
        if(rc<=0)break;
        ssize_t n=recv(s,c->resp+c->used,sizeof c->resp-c->used,0);
        if(n<=0)break;
        c->used+=(size_t)n;
        if(c->close_early && c->used>=c->close_after)break;
    }
    if(c->close_early) {
        struct linger lg={1,0};assert(!setsockopt(s,SOL_SOCKET,SO_LINGER,&lg,sizeof lg));
    }
    close(s);c->done=1;return NULL;
}

static void relay_direct_origin(const char *req,size_t reqlen,int outfd) {
    int s=socket(AF_INET,SOCK_STREAM,0);assert(s>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u),
                          .sin_port=htons(d2k_hs_probe_port)};
    assert(!connect(s,(struct sockaddr *)&a,sizeof a));
    assert(!write_all(s,req,reqlen));
    char buf[8192];
    for(;;) {
        ssize_t n=recv(s,buf,sizeof buf,0);
        if(n<=0)break;
        assert(!write_all(outfd,buf,(size_t)n));
    }
    close(s);
}

static void tap_listener(int *fd,uint16_t *port) {
    int s=socket(AF_INET,SOCK_STREAM,0);assert(s>=0);
    int on=1;assert(!setsockopt(s,SOL_SOCKET,SO_REUSEADDR,&on,sizeof on));
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    socklen_t al=sizeof a;
    assert(!bind(s,(struct sockaddr *)&a,sizeof a) && !listen(s,4));
    assert(!getsockname(s,(struct sockaddr *)&a,&al));
    *fd=s;*port=ntohs(a.sin_port);
}

static void check_full_body(const char *r,size_t n,uint64_t expect_len) {
    const char *hend=NULL;
    for(size_t i=0;i+3<n;i++)if(!memcmp(r+i,"\r\n\r\n",4)){hend=r+i;break;}
    assert(hend);
    size_t hl=(size_t)(hend+4-r);
    assert(n>=hl && !memcmp(r,"HTTP/1.1 200 ",13));
    uint64_t cl=0;char etag[128]={0};int got_cl=0,got_tag=0;
    const char *p=strstr(r,"\r\n")+2;
    while(p<hend) {
        const char *e=p;
        while(e+1<hend && !(e[0]=='\r'&&e[1]=='\n'))e++;
        if(e-p>15 && !strncasecmp(p,"Content-Length:",15)) {
            cl=0;for(const char *k=p+15;k<e;k++)if(*k>='0'&&*k<='9')cl=cl*10+(uint64_t)(*k-'0');
            got_cl=1;
        } else if(e-p>5 && !strncasecmp(p,"ETag:",5)) {
            const char *v=p+5;while(v<e&&(*v==' '||*v=='\t'))v++;
            const char *z=e;while(z>v&&(z[-1]==' '||z[-1]=='\t'))z--;
            size_t vl=(size_t)(z-v);assert(vl<sizeof etag);
            memcpy(etag,v,vl);etag[vl]=0;got_tag=1;
        }
        p=e+2;
    }
    assert(got_cl && got_tag && cl==expect_len && !strcmp(etag,"\"part1\""));
    assert(n-hl==expect_len);
    for(uint64_t i=0;i<expect_len;i++)assert((unsigned char)r[hl+i]==at_byte(i));
}

static void r_zero_judged(void) {
    /* Every executed trial fails locally while reading response headers.
       That is not a measured packet failure and must not enable delivery. */
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e=r_cut_event("local.example","/local.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    s.default_mode=99;
    r_exhaust_candidates(hs,&f,&now,1);
    assert(!d2k_httpsearch_busy(hs));
    assert(hs->cur.judged==0 && hs->cur.trials_executed>0 && hs->cur.unmeasured==0);
    assert(!strstr(f.said,"выбор доставки"));
    assert(strstr(f.said,"не измерен"));
    d2k_hs_delivery d;
    assert(!d2k_httpsearch_delivery_request(hs,"local.example",4,srv_ip,cli_a,
                                            "/local.bin",now,&d));
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

static void r_owner_changed_late(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e1=r_cut_event("owner.example","/test.bin",16384,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e1,now)==1 && f.have_pending);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery d1;
    assert(d2k_httpsearch_delivery_request(hs,"owner.example",4,srv_ip,cli_a,
                                           "/test.bin",now,&d1));
    assert(!strcmp(d1.object.etag,"\"part1\""));
    s.tag=2;
    d2k_ev e2=r_cut_event("owner.example","/test.bin",16384,cli_a,50002,2);
    assert(d2k_httpsearch_control(hs,&e2,now+=1000)==1 && f.have_pending);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery d2;
    assert(d2k_httpsearch_delivery_request(hs,"owner.example",4,srv_ip,cli_a,
                                           "/test.bin",now,&d2));
    assert(!strcmp(d2.object.etag,"\"part2\"") && d2.experience!=d1.experience);
    /* A delayed notification from the replaced experience must not remove
       the newer decision. */
    assert(d2k_httpsearch_delivery_changed(hs,&d1,now)==0);
    d2k_hs_delivery keep;
    assert(d2k_httpsearch_delivery_request(hs,"owner.example",4,srv_ip,cli_a,
                                           "/test.bin",now,&keep));
    assert(keep.experience==d2.experience && !strcmp(keep.object.etag,"\"part2\""));
    assert(d2k_httpsearch_delivery_changed(hs,&d2,now)==1);
    assert(!d2k_httpsearch_delivery_request(hs,"owner.example",4,srv_ip,cli_a,
                                            "/test.bin",now,&keep));
    d2k_httpsearch_free(hs);
    dsrv_stop(&s,th);
}

static void r_span_preserved(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    int64_t now=1000;
    d2k_ev e=r_cut_event("span.example","/test.bin",12288,cli_a,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    assert(f.pending.range.object.span==9216);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery base;
    assert(d2k_httpsearch_delivery(hs,"span.example",4,srv_ip,cli_a,50001,
                                   "/test.bin",now,&base));
    assert(base.object.span==9216);
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: span.example\r\n\r\n";
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0};
    memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli_a,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    s.range_queries=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&base,&t,req,used,acc,now+10,
        &io,d2k_hs_probe_port,(uint16_t)d2k_hs_probe_ms,&st,&changed);
    close(acc);close(lfd);assert(!pthread_join(ct,NULL));
    assert(r==D2K_DELIVER_OK && st.bytes==41111 && st.requests==5 && changed==0);
    check_full_body(c.resp,c.used,41111);
    assert(s.range_queries==(int)st.requests);
    printf("span: chosen=%zu requests=%u preserved\n",base.object.span,st.requests);
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

static void delivery_stand(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);
    d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    static const uint8_t cli[4]={127,0,0,1};
    int64_t now=1000;
    d2k_ev e=r_cut_event("media.example","/test.bin",16384,cli,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    assert(!d2k_httpsearch_busy(hs));
    d2k_hs_delivery base;
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,"/test.bin",now,&base));
    assert(base.experience>0 && base.object.length==41111 &&
           !strcmp(base.object.etag,"\"part1\"") && !strcmp(base.host,"media.example"));
    s.default_mode=MODE_FULL;s.range_queries=0;
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\nUser-Agent: stand\r\n\r\n";
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    int64_t simnow=now+10;
    f.open_n=f.close_n=0; /* count delivery sockets separately */
    uint64_t range_reset;
    (void)range_reset;

    /* 1. Repeat request from the same client on a new connection: exact
       body and all bytes reach a real HTTP client over loopback TCP. */
    {
        tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        uint16_t cport=ntohs(ca.sin_port);
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=cport;t.server_port=80;
        d2k_hs_delivery sel;d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,&sel,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_OK && st.bytes==41111 && st.length==41111 &&
               st.requests==4 && st.status==206 && st.range_result==D2K_RANGE_OK &&
               st.first_byte_ms>=0 && st.total_ms>=st.first_byte_ms &&
               st.peak_buffer==65536u+D2K_RANGE_SPAN && st.sockets_peak==2 &&
               st.experience==base.experience && st.cancelled==0);
        assert(sel.family==4 && !strcmp(sel.host,"media.example") &&
               !strcmp(sel.path,"/test.bin") && sel.client_port==50001 &&
               !memcmp(sel.client,cli,4) && !memcmp(sel.server,srv_ip,4));
        assert(f.open_n==1 && f.close_n==1);
        check_full_body(c.resp,c.used,41111);
        printf("delivery: bytes=%llu first_ms=%lld total_ms=%lld buffer=%zu sockets=%u requests=%u\n",
            (unsigned long long)st.bytes,(long long)st.first_byte_ms,
            (long long)st.total_ms,st.peak_buffer,st.sockets_peak,st.requests);
    }

    /* 2. A failure on a later part closes the connection after the already
       sent prefix; the prefix is never replayed and never completed from a
       replacement 200/full body. */
    {
        const int modes[]={DS_BAD200,DS_SHIFT,DS_OVERLAP,DS_WEAK,
                           DS_SHORT,DS_403,DS_404,DS_410,DS_416};
        for(size_t mi=0;mi<sizeof modes/sizeof *modes;mi++) {
            s.range_queries=0;s.range_fail_at=2;s.range_fail_mode=modes[mi];
            s.range_delay_ms=0;s.range_delay_from=0;
            tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0};
            memcpy(c.req,plain,c.reqlen);
            pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
            int acc=accept(lfd,NULL,NULL);assert(acc>=0);
            struct sockaddr_in ca;socklen_t cl=sizeof ca;
            assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
            d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
            t.client_port=ntohs(ca.sin_port);t.server_port=80;
            char req[1024]={0};size_t used=0;
            while(!strstr(req,"\r\n\r\n")) {
                ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
                req[used]=0;
            }
            f.open_n=f.close_n=0;
            d2k_hs_deliver_stats st;
            d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
            close(acc);
            assert(!pthread_join(ct,NULL) && c.done);
            if(modes[mi]==DS_SHORT) {
                /* One truncated connection is reopened only for the
                   undelivered part; the retry is bounded and the body is
                   still assembled in order from verified ranges. */
                assert(r==D2K_DELIVER_OK && st.bytes==41111 &&
                       st.requests==5 && st.length==41111 &&
                       st.peak_buffer==65536u+D2K_RANGE_SPAN &&
                       st.sockets_peak==2);
                assert(f.open_n==1 && f.close_n==1);
                check_full_body(c.resp,c.used,41111);
                assert(s.range_queries==5);
                continue;
            }
            assert(r==D2K_DELIVER_FAILED && st.bytes==D2K_RANGE_SPAN &&
                   st.first_byte_ms>=0 && st.requests==2 && st.length==41111 &&
                   st.peak_buffer==65536u+D2K_RANGE_SPAN && st.sockets_peak==2);
            assert(f.open_n==1 && f.close_n==1);
            const char *hend=NULL;
            for(size_t i=0;i+3<c.used;i++)if(!memcmp(c.resp+i,"\r\n\r\n",4)){hend=c.resp+i;break;}
            assert(hend);
            size_t hl=(size_t)(hend+4-c.resp);
            assert(c.used==hl+D2K_RANGE_SPAN);
            assert(!memcmp(c.resp,"HTTP/1.1 200 ",13));
            for(size_t i=0;i<D2K_RANGE_SPAN;i++)
                assert((unsigned char)c.resp[hl+i]==at_byte(i));
        }
        s.range_fail_at=0;
    }

    /* 3. A changed version on the first part sends nothing and leaves the
       direct path intact; the stale binding is dropped. */
    {
        s.range_queries=0;s.range_fail_at=1;s.range_fail_mode=DS_TAG;
        tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        if(r==D2K_DELIVER_DIRECT) relay_direct_origin(req,used,acc);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_DIRECT && st.bytes==0 && st.first_byte_ms==-1 &&
               st.requests==1 && st.range_result==D2K_RANGE_CHANGED);
        assert(f.open_n==1 && f.close_n==1);
        check_full_body(c.resp,c.used,41111);
        assert(strstr(f.said,"версия объекта изменилась"));
        d2k_hs_delivery d;
        assert(!d2k_httpsearch_delivery_request(hs,"media.example",4,srv_ip,cli,"/test.bin",
                                                 simnow,&d));
        assert(!d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,"/test.bin",
                                        simnow,&d));
    }

    /* 4. After the binding is dropped (previous case), the same repeat is
       direct: no Range request reaches the origin. */
    {
        s.range_queries=0;s.range_fail_at=0;
        tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        assert(r==D2K_DELIVER_DIRECT && st.bytes==0 && st.requests==0);
        relay_direct_origin(req,used,acc);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(s.range_queries==0 && f.open_n==0 && f.close_n==0);
        check_full_body(c.resp,c.used,41111);
    }

    /* 5. Unsafe request headers (cookie/authorization) and a different path
       stay on the direct path; no probe is made and no client data is sent. */
    {
        const char *bad[]={
            "GET /test.bin HTTP/1.1\r\nHost: media.example\r\nCookie: a=b\r\n\r\n",
            "GET /test.bin HTTP/1.1\r\nHost: media.example\r\nAuthorization: Bearer x\r\n\r\n",
            "GET /other.bin HTTP/1.1\r\nHost: media.example\r\n\r\n",
            "GET /test.bin HTTP/1.1\r\nHost: media.example\r\nRange: bytes=0-99\r\n\r\n"
        };
        for(size_t bi=0;bi<sizeof bad/sizeof *bad;bi++) {
            int lf2;uint16_t lp2;tap_listener(&lf2,&lp2);
            tap_client c={.port=lp2,.reqlen=strlen(bad[bi]),.close_after=0};
            memcpy(c.req,bad[bi],c.reqlen);
            pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
            int acc=accept(lf2,NULL,NULL);assert(acc>=0);
            struct sockaddr_in ca;socklen_t cl=sizeof ca;
            assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
            d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
            t.client_port=ntohs(ca.sin_port);t.server_port=80;
            char req[1024]={0};size_t used=0;
            while(!strstr(req,"\r\n\r\n")) {
                ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
                req[used]=0;
            }
            f.open_n=f.close_n=0;s.range_queries=0;
            d2k_hs_deliver_stats st;
            d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
            assert(r==D2K_DELIVER_DIRECT && st.bytes==0 && st.requests==0 &&
                   f.open_n==0 && f.close_n==0);
            if(!strstr(bad[bi],"Range:")) relay_direct_origin(req,used,acc);
            close(acc);
            assert(!pthread_join(ct,NULL) && c.done);
            assert(s.range_queries==0);
            if(!strstr(bad[bi],"Range:")) check_full_body(c.resp,c.used,41111);
            close(lf2);
        }
    }

    /* 6. Rebuild a binding for the remaining delivery checks. */
    {
        dsrv_stop(&s,th);
        d2k_httpsearch_free(hs);
        assert(f.open_n==f.close_n);
        (void)lfd;(void)lport;
    }
    dsrv_start(&s,MODE_CUT);
    th=dsrv_thread(&s);
    memset(&f,0,sizeof f);ops=rops_of(&f);hs=d2k_httpsearch_new(&ops);
    now=2000;
    e=r_cut_event("media.example","/test.bin",16384,cli,50001,2);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    assert(!d2k_httpsearch_busy(hs));
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,"/test.bin",now,&base));
    s.default_mode=MODE_FULL;s.range_queries=0;
    simnow=now+10;
    int lfd2;uint16_t lport2;tap_listener(&lfd2,&lport2);

    /* 7. Client closes while the second Range response is delayed: wait is
       cancelled promptly, no retries continue after close. */
    {
        s.range_queries=0;s.range_delay_from=2;s.range_delay_ms=800;
        tap_client c={.port=lport2,.reqlen=strlen(plain),.close_after=10000,
                      .close_early=1};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd2,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_CLIENT_STOP && st.cancelled==1 &&
               st.bytes<=D2K_RANGE_SPAN && st.requests>=1 && st.requests<=2 &&
               st.total_ms<600 && f.open_n==1 && f.close_n==1);
        s.range_delay_ms=0;s.range_delay_from=0;
    }

    /* 8. Client closes while waiting for the very first part: nothing is
       sent to the client and no prefix is produced. */
    {
        s.range_queries=0;s.range_delay_from=1;s.range_delay_ms=600;
        tap_client c={.port=lport2,.reqlen=strlen(plain),.close_after=0,
                      .close_early=1};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        struct sockaddr_in peer;socklen_t pl=sizeof peer;
        int acc=accept(lfd2,(struct sockaddr *)&peer,&pl);assert(acc>=0);
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(peer.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_CLIENT_STOP && st.bytes==0 &&
               st.first_byte_ms==-1 && st.cancelled==1 && st.total_ms<450 &&
               f.open_n==1 && f.close_n==1 && c.used==0);
        s.range_delay_ms=0;s.range_delay_from=0;
    }

    /* 9. A late Range response exceeds the transfer deadline after the
       prefix: transfer stops as FAILED once, without replaying the prefix. */
    {
        uint16_t saved_probe_ms=d2k_hs_probe_ms;
        d2k_hs_probe_ms=2000; /* transfer deadline = 4000 ms */
        s.range_queries=0;s.range_delay_from=0;s.range_delay_ms=0;
        s.range_release=0;s.range_hold=1;
        tap_client c={.port=lport2,.reqlen=strlen(plain),.close_after=0,.timeout_ms=60000};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd2,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_FAILED && st.bytes==D2K_RANGE_SPAN &&
               st.requests>=1 && st.requests<=2 &&
               st.total_ms>=1000 && st.total_ms<60000 &&
               f.open_n==1 && f.close_n==1);
        const char *hend=NULL;
        for(size_t i=0;i+3<c.used;i++)if(!memcmp(c.resp+i,"\r\n\r\n",4)){hend=c.resp+i;break;}
        assert(hend && c.used==(size_t)(hend+4-c.resp)+D2K_RANGE_SPAN);
        s.range_delay_ms=0;s.range_delay_from=0;
        s.range_hold=0;s.range_release=1;
        d2k_hs_probe_ms=saved_probe_ms;
    }

    /* 10. The version changes on a later part: the already sent prefix is
       never replayed, the connection closes, and the stale binding is
       removed for this exact context. */
    {
        s.range_queries=0;s.range_fail_at=2;s.range_fail_mode=DS_TAG;
        tap_client c={.port=lport2,.reqlen=strlen(plain),.close_after=0};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
        int acc=accept(lfd2,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        f.open_n=f.close_n=0;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_FAILED && st.bytes==D2K_RANGE_SPAN &&
               st.requests==2 && st.range_result==D2K_RANGE_CHANGED &&
               f.open_n==1 && f.close_n==1);
        d2k_hs_delivery d;
        assert(!d2k_httpsearch_delivery_request(hs,"media.example",4,srv_ip,cli,
                                                "/test.bin",simnow,&d));
        assert(strstr(f.said,"версия объекта изменилась"));
        assert(c.used>=D2K_RANGE_SPAN);
        s.range_fail_at=0;
    }
    (void)lfd2;(void)lport2;
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

typedef struct {
    uint16_t port;
    char req[512];
    size_t reqlen;
    uint64_t length;
    uint64_t got;
    uint8_t hash[32];
    int done, allow_short;
} hash_client;

static void *hash_client_thread(void *arg) {
    hash_client *c=arg;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    assert(fd>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(c->port),
                          .sin_addr.s_addr=htonl(0x7f000001u)};
    assert(!connect(fd,(struct sockaddr *)&a,sizeof a));
    assert(!write_all(fd,c->req,c->reqlen));
    char hdr[1024];size_t hl=0;
    d2k_sha256_ctx sh;d2k_sha256_init(&sh);
    int have=0;
    uint64_t declared=0;
    uint64_t got=0;
    for(;;) {
        char buf[16384];
        ssize_t n=recv(fd,buf,sizeof buf,0);
        if(n<0 && errno==EINTR)continue;
        assert(n>=0);
        if(n==0)break;
        const char *b=buf;size_t bn=(size_t)n;
        if(!have) {
            size_t take=bn;
            if(hl+take>sizeof hdr-1)take=sizeof hdr-1-hl;
            memcpy(hdr+hl,b,take);hl+=take;hdr[hl]=0;
            const char *end=NULL;
            for(size_t i=0;i+3<hl;i++)if(!memcmp(hdr+i,"\r\n\r\n",4)){end=hdr+i;break;}
            if(end) {
                assert(!memcmp(hdr,"HTTP/1.1 200 ",13));
                const char *cl=strstr(hdr,"\r\nContent-Length: ");
                assert(cl);
                unsigned long long v=0;
                assert(sscanf(cl,"\r\nContent-Length: %llu",&v)==1 && v==c->length);
                declared=v;
                assert(strstr(hdr,"\r\nETag: \"part1\"\r\n"));
                have=1;
                size_t hlen=(size_t)(end+4-hdr);
                size_t trailing=hl-hlen;
                size_t skip=take>=trailing?take-trailing:0;
                if(skip<bn) {
                    d2k_sha256_update(&sh,(const uint8_t *)b+skip,bn-skip);
                    got+=bn-skip;
                }
            }
            continue;
        }
        d2k_sha256_update(&sh,(const uint8_t *)b,bn);
        got+=bn;
    }
    close(fd);
    assert(have && declared==c->length && (c->allow_short || got==c->length));
    d2k_sha256_final(&sh,c->hash);
    c->got=got;c->done=1;
    return NULL;
}

static void delivery_large(void) {
    const uint64_t L=2621440ull;
    uint8_t want[32];
    d2k_sha256_ctx wh;d2k_sha256_init(&wh);
    char pat[D2K_RANGE_SPAN];
    for(uint64_t off=0;off<L;) {
        size_t sz=L-off>sizeof pat?sizeof pat:(size_t)(L-off);
        for(size_t i=0;i<sz;i++)pat[i]=(char)at_byte(off+i);
        d2k_sha256_update(&wh,(const uint8_t *)pat,sz);off+=sz;
    }
    d2k_sha256_final(&wh,want);
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";

    /* Direct copy from the origin for comparison. */
    uint8_t direct_hash[32];
    {
        dsrv d;dsrv_start(&d,MODE_FULL);d.length=L;
        uint16_t dport=d2k_hs_probe_port;
        pthread_t th=dsrv_thread(&d);
        hash_client c={.port=dport,.reqlen=strlen(plain),.length=L};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,hash_client_thread,&c));
        assert(!pthread_join(ct,NULL) && c.done && c.got==L);
        assert(!memcmp(c.hash,want,32));
        memcpy(direct_hash,c.hash,32);
        dsrv_stop(&d,th);
    }

    /* Assembled from verified ranges reaches the same length and SHA-256. */
    {
        dsrv s;dsrv_start(&s,MODE_CUT);s.length=L;
        pthread_t th=dsrv_thread(&s);
        rfake f={0};d2k_hs_ops ops=rops_of(&f);
        d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
        static const uint8_t cli[4]={127,0,0,1};
        int64_t now=1000;
        d2k_ev e=r_cut_event("media.example","/test.bin",16384,cli,50001,1);
        assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
        assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
        assert(f.pending.range.object.length==L);
        r_feed(hs,&f,now+=100);
        r_exhaust_candidates(hs,&f,&now,1);
        assert(!d2k_httpsearch_busy(hs));
        d2k_hs_delivery base;
        assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,
                                       "/test.bin",now,&base));
        assert(base.object.length==L && !strcmp(base.object.etag,"\"part1\""));
        s.default_mode=MODE_FULL;s.range_queries=0;
        int lfd;uint16_t lport;tap_listener(&lfd,&lport);
        int64_t simnow=now+10;
        f.open_n=f.close_n=0;
        uint16_t saved_probe_ms=d2k_hs_probe_ms;
        d2k_hs_probe_ms=60000;
        hash_client c={.port=lport,.reqlen=strlen(plain),.length=L};
        memcpy(c.req,plain,c.reqlen);
        pthread_t ct;assert(!pthread_create(&ct,NULL,hash_client_thread,&c));
        int acc=accept(lfd,NULL,NULL);assert(acc>=0);
        struct sockaddr_in ca;socklen_t cl=sizeof ca;
        assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
        char req[1024]={0};size_t used=0;
        while(!strstr(req,"\r\n\r\n")) {
            ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
            req[used]=0;
        }
        d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
        t.client_port=ntohs(ca.sin_port);t.server_port=80;
        d2k_hs_deliver_stats st;
        d2k_deliver_result r=d2k_httpsearch_deliver(hs,&t,req,used,acc,simnow,NULL,&st);
        close(acc);
        assert(!pthread_join(ct,NULL) && c.done);
        assert(r==D2K_DELIVER_OK && st.bytes==L && st.length==L &&
               st.requests==(L+D2K_RANGE_SPAN-1)/D2K_RANGE_SPAN &&
               st.peak_buffer>=65536u+D2K_RANGE_SPAN &&
               st.peak_buffer<=(65536u+D2K_RANGE_SPAN)*4u &&
               st.sockets_peak>=2 && st.sockets_peak<=5 &&
               st.concurrency>=1 && st.concurrency<=4 &&
               st.cancelled==0);
        assert(f.open_n==1 && f.close_n==1);
        assert(c.got==L && !memcmp(c.hash,want,32) && !memcmp(c.hash,direct_hash,32));
        printf("large: bytes=%llu sha256 match direct, requests=%u buffer=%zu\n",
               (unsigned long long)L,st.requests,st.peak_buffer);
        d2k_hs_probe_ms=saved_probe_ms;
        d2k_httpsearch_free(hs);
        assert(f.open_n==f.close_n);
        close(lfd);
        dsrv_stop(&s,th);
    }
}

static void delivery_stalled_part(void) {
    dsrv s;dsrv_start(&s,MODE_CUT);
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    static const uint8_t cli[4]={127,0,0,1};
    int64_t now=1000;
    d2k_ev e=r_cut_event("media.example","/test.bin",16384,cli,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery base;
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,
                                   "/test.bin",now,&base));
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    s.default_mode=MODE_FULL;s.range_queries=0;
    s.range_hold=1;s.range_release=0;
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    tap_client c={.port=lport,.reqlen=strlen(plain),.close_after=0,.timeout_ms=5000};
    memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,tap_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    f.open_n=f.close_n=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&base,&t,req,used,acc,
        now+10,&io,d2k_hs_probe_port,1000,&st,&changed);
    close(acc);
    assert(!pthread_join(ct,NULL) && c.done);
    s.range_release=1;s.range_hold=0;
    close(lfd);
    assert(r==D2K_DELIVER_FAILED && st.bytes==D2K_RANGE_SPAN &&
           st.requests==2 && st.total_ms>=1900 && st.total_ms<5000 && changed==0);
    printf("stalled: stopped part=%llu/%llu elapsed=%lldms\n",
           (unsigned long long)st.bytes,(unsigned long long)st.length,
           (long long)st.total_ms);
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    dsrv_stop(&s,th);
}

static void delivery_progress_standard_time(void) {
    /* 16 parts x 850 ms of origin delay. Progress timeout is per part (see
       delivery_stalled_part); bounded parallel delivery keeps this large
       delayed transfer well below the old whole-object deadline. */
    const uint64_t L=16ull*D2K_RANGE_SPAN;
    const uint16_t pm=6000;
    uint8_t want[32];
    d2k_sha256_ctx wh;d2k_sha256_init(&wh);
    char pat[D2K_RANGE_SPAN];
    for(uint64_t off=0;off<L;) {
        size_t sz=L-off>sizeof pat?sizeof pat:(size_t)(L-off);
        for(size_t i=0;i<sz;i++)pat[i]=(char)at_byte(off+i);
        d2k_sha256_update(&wh,(const uint8_t *)pat,sz);off+=sz;
    }
    d2k_sha256_final(&wh,want);
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    dsrv s;dsrv_start(&s,MODE_CUT);s.length=L;
    pthread_t th=dsrv_thread(&s);
    rfake f={0};d2k_hs_ops ops=rops_of(&f);d2k_httpsearch *hs=d2k_httpsearch_new(&ops);
    static const uint8_t cli[4]={127,0,0,1};
    int64_t now=1000;
    d2k_ev e=r_cut_event("media.example","/test.bin",16384,cli,50001,1);
    assert(d2k_httpsearch_control(hs,&e,now)==1 && f.have_pending);
    assert(f.pending.answer==D2K_HS_CUT && f.pending.range.result==D2K_RANGE_OK);
    r_feed(hs,&f,now+=100);
    r_exhaust_candidates(hs,&f,&now,1);
    d2k_hs_delivery base;
    assert(d2k_httpsearch_delivery(hs,"media.example",4,srv_ip,cli,50001,
                                   "/test.bin",now,&base));
    assert(base.object.length==L && base.object.span==D2K_RANGE_SPAN);
    s.default_mode=MODE_FULL;
    s.range_queries=0;
    s.range_delay_ms=850;
    s.range_delay_from=0;
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    uint16_t saved_probe_ms=d2k_hs_probe_ms;
    d2k_hs_probe_ms=pm;
    hash_client c={.port=lport,.reqlen=strlen(plain),.length=L};
    memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,hash_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    f.open_n=f.close_n=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&base,&t,req,used,acc,now+10,
        &io,d2k_hs_probe_port,pm,&st,&changed);
    close(acc);
    assert(!pthread_join(ct,NULL) && c.done);
    assert(r==D2K_DELIVER_OK && st.bytes==L && changed==0);
    assert(st.requests==(L+D2K_RANGE_SPAN-1)/D2K_RANGE_SPAN);
    assert(st.total_ms>=st.first_byte_ms && st.total_ms<12000);
    assert(st.concurrency>=2);
    assert(!memcmp(c.hash,want,32));
    printf("progress: bytes=%llu requests=%u concurrency=%u elapsed=%lldms standard probe_ms=%u\n",
           (unsigned long long)L,st.requests,st.concurrency,(long long)st.total_ms,(unsigned)pm);
    d2k_hs_probe_ms=saved_probe_ms;
    d2k_httpsearch_free(hs);
    assert(f.open_n==f.close_n);
    close(lfd);
    dsrv_stop(&s,th);
}

typedef struct { uint64_t bytes; d2k_sha256_ctx h; } seq_deliver_sink;
static int seq_deliver_cb(void *v,const uint8_t *b,size_t n) {
    seq_deliver_sink *s=v;
    s->bytes+=n;d2k_sha256_update(&s->h,b,n);
    return 0;
}

static void delivery_progress_sequential_long(void) {
    /* Deterministic sequential policy (max_concurrency=1): the first part is
       fast while the remaining 15 parts have 900 ms delay, so continuous
       progress lasts longer than the 12 s whole-object deadline. */
    const uint64_t L=16ull*D2K_RANGE_SPAN;
    const int64_t timeout_ms=12000;
    uint8_t want[32];
    d2k_sha256_ctx wh;d2k_sha256_init(&wh);
    char pat[D2K_RANGE_SPAN];
    for(uint64_t off=0;off<L;) {
        size_t sz=L-off>sizeof pat?sizeof pat:(size_t)(L-off);
        for(size_t i=0;i<sz;i++)pat[i]=(char)at_byte(off+i);
        d2k_sha256_update(&wh,(const uint8_t *)pat,sz);off+=sz;
    }
    d2k_sha256_final(&wh,want);
    dsrv s;dsrv_start(&s,MODE_CUT);s.length=L;
    s.range_delay_ms=900;s.range_delay_from=2;
    pthread_t th=dsrv_thread(&s);
    int base=socket(AF_INET,SOCK_STREAM,0);assert(base>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u),
                          .sin_port=htons(d2k_hs_probe_port)};
    assert(!connect(base,(struct sockaddr *)&a,sizeof a));
    d2k_range_object o={0};
    o.length=L;o.span=D2K_RANGE_SPAN;snprintf(o.etag,sizeof o.etag,"\"part1\"");
    d2k_range_delivery_policy pol={.reuse=1,.max_concurrency=1};
    d2k_range_stats st;
    seq_deliver_sink ss;memset(&ss,0,sizeof ss);d2k_sha256_init(&ss.h);
    int64_t t0=mono_ms();
    d2k_range_result r=d2k_range_read_delivery_watch_progress(base,-1,
        "media.example","/test.bin",&o,0,L,timeout_ms,&pol,
        seq_deliver_cb,&ss,&st);
    int64_t elapsed=mono_ms()-t0;
    close(base);
    assert(r==D2K_RANGE_OK && ss.bytes==L && st.delivered==L && st.changed==0);
    assert(st.requests==(L+D2K_RANGE_SPAN-1)/D2K_RANGE_SPAN);
    assert(st.concurrency==1);
    assert(elapsed>timeout_ms);
    uint8_t got[32];d2k_sha256_final(&ss.h,got);assert(!memcmp(got,want,32));
    printf("progress-sequential: bytes=%llu requests=%u concurrency=%u elapsed=%lldms timeout=%lldms\n",
           (unsigned long long)L,st.requests,st.concurrency,
           (long long)elapsed,(long long)timeout_ms);
    dsrv_stop(&s,th);
}

typedef struct {
    uint16_t port;
    char req[512];
    size_t reqlen;
    dsrv *s;
    uint64_t got;
    uint8_t hash[32];
    d2k_sha256_ctx h;
    int have, done;
    char hdr[1024];
    size_t hl;
} stop_client;

static void stop_client_feed(stop_client *c,const char *buf,size_t n) {
    if(!c->have) {
        size_t take=n;
        if(c->hl+take>sizeof c->hdr-1)take=sizeof c->hdr-1-c->hl;
        memcpy(c->hdr+c->hl,buf,take);c->hl+=take;c->hdr[c->hl]=0;
        char *end=NULL;
        for(size_t i=0;i+3<c->hl;i++)
            if(!memcmp(c->hdr+i,"\r\n\r\n",4)){end=c->hdr+i;break;}
        if(end) {
            c->have=1;
            size_t hlen=(size_t)(end+4-c->hdr);
            size_t trailing=c->hl-hlen;
            size_t skip=take>=trailing?take-trailing:0;
            if(skip<n) {
                d2k_sha256_update(&c->h,(const uint8_t *)buf+skip,n-skip);
                c->got+=n-skip;
            }
        }
        return;
    }
    d2k_sha256_update(&c->h,(const uint8_t *)buf,n);
    c->got+=n;
}

static void *stop_client_thread(void *arg) {
    stop_client *c=arg;
    d2k_sha256_init(&c->h);
    int fd=socket(AF_INET,SOCK_STREAM,0);assert(fd>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u),
                          .sin_port=htons(c->port)};
    assert(!connect(fd,(struct sockaddr *)&a,sizeof a));
    assert(!write_all(fd,c->req,c->reqlen));
    char buf[4096];
    int64_t until=mono_ms()+3000;
    while(mono_ms()<until) {
        if(__atomic_load_n(&c->s->range_change_sent,__ATOMIC_SEQ_CST)>=1 &&
           __atomic_load_n(&c->s->range_hold_off_hit,__ATOMIC_SEQ_CST)>=1) break;
        struct pollfd p={fd,POLLIN,0};
        int rc=poll(&p,1,20);
        if(rc>0) {
            ssize_t n=recv(fd,buf,sizeof buf,0);
            if(n<=0) break;
            stop_client_feed(c,buf,(size_t)n);
        }
    }
    assert(__atomic_load_n(&c->s->range_change_sent,__ATOMIC_SEQ_CST)>=1);
    assert(__atomic_load_n(&c->s->range_hold_off_hit,__ATOMIC_SEQ_CST)>=1);
    int64_t drain_until=mono_ms()+1000;
    while(c->got<D2K_RANGE_SPAN && mono_ms()<drain_until) {
        struct pollfd p={fd,POLLIN,0};
        int rc=poll(&p,1,20);
        if(rc<=0) continue;
        ssize_t n=recv(fd,buf,sizeof buf,0);
        if(n<=0) break;
        stop_client_feed(c,buf,(size_t)n);
    }
    struct timespec settle={0,50000000L};
    nanosleep(&settle,NULL);
    struct linger lg={1,0};
    assert(!setsockopt(fd,SOL_SOCKET,SO_LINGER,&lg,sizeof lg));
    close(fd);
    d2k_sha256_final(&c->h,c->hash);
    __atomic_store_n(&c->s->range_hold_off_release,1,__ATOMIC_SEQ_CST);
    c->done=1;
    return NULL;
}

static void delivery_parallel_changed_error(void) {
    /* Two parallel parts: one is rejected with 403, the other observes a
       changed representation. The error path must still report CHANGED so
       the owner invalidates the binding even though the transfer failed. */
    const uint64_t L=4ull*D2K_RANGE_SPAN;
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    dsrv s;dsrv_start(&s,MODE_CUT);s.length=L;
    s.range_delay_ms=120;s.range_delay_from=0;
    s.range_fail_off=D2K_RANGE_SPAN;s.range_fail_mode=DS_403;
    s.range_fail_extra_ms=150;
    s.range_second_fail_off=2ull*D2K_RANGE_SPAN;s.range_second_fail_mode=DS_TAG;
    pthread_t th=dsrv_thread(&s);
    rfake f={0};
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    hash_client c={.port=lport,.reqlen=strlen(plain),.length=L,.allow_short=1};
    memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,hash_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_delivery b;memset(&b,0,sizeof b);
    b.family=4;memcpy(b.server,srv_ip,4);memcpy(b.client,cli_a,4);
    b.client_port=50001;snprintf(b.host,sizeof b.host,"media.example");
    snprintf(b.path,sizeof b.path,"/test.bin");
    b.object.length=L;b.object.span=D2K_RANGE_SPAN;
    snprintf(b.object.etag,sizeof b.object.etag,"\"part1\"");
    b.experience=1;b.expires_ms=mono_ms()+600000;
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli_a,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    f.open_n=f.close_n=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&b,&t,req,used,acc,mono_ms(),
        &io,d2k_hs_probe_port,6000,&st,&changed);
    close(acc);
    assert(!pthread_join(ct,NULL) && c.done);
    assert(r==D2K_DELIVER_FAILED && changed==1);
    assert(st.range_result==(int)D2K_RANGE_CHANGED);
    assert(st.bytes==D2K_RANGE_SPAN && c.got==D2K_RANGE_SPAN);
    assert(s.range_fail_off_hits==1 && s.range_second_off_hits==1);
    assert(f.open_n==f.close_n && f.open_n==1);
    printf("R91 parallel error+changed: bytes=%llu result=CHANGED\n",
           (unsigned long long)st.bytes);
    close(lfd);
    dsrv_stop(&s,th);
}

static void delivery_changed_on_client_stop(void) {
    /* A parallel part confirms a changed ETag while an earlier part is held;
       the client aborts, then the held part is released. The result must be
       CLIENT_STOP while CHANGED is still reported to the owner. */
    const uint64_t L=4ull*D2K_RANGE_SPAN;
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    dsrv s;dsrv_start(&s,MODE_CUT);s.length=L;
    s.range_delay_ms=120;s.range_delay_from=0;
    s.range_hold_off=D2K_RANGE_SPAN;
    s.range_second_fail_off=2ull*D2K_RANGE_SPAN;
    s.range_second_fail_mode=DS_TAG;
    pthread_t th=dsrv_thread(&s);
    rfake f={0};
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    stop_client c={.port=lport,.s=&s};
    c.reqlen=strlen(plain);memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,stop_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_delivery b;memset(&b,0,sizeof b);
    b.family=4;memcpy(b.server,srv_ip,4);memcpy(b.client,cli_a,4);
    b.client_port=50001;snprintf(b.host,sizeof b.host,"media.example");
    snprintf(b.path,sizeof b.path,"/test.bin");
    b.object.length=L;b.object.span=D2K_RANGE_SPAN;
    snprintf(b.object.etag,sizeof b.object.etag,"\"part1\"");
    b.experience=1;b.expires_ms=mono_ms()+600000;
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli_a,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    f.open_n=f.close_n=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&b,&t,req,used,acc,mono_ms(),
        &io,d2k_hs_probe_port,6000,&st,&changed);
    close(acc);
    assert(!pthread_join(ct,NULL) && c.done);
    assert(r==D2K_DELIVER_CLIENT_STOP && changed==1);
    assert(st.range_result==(int)D2K_RANGE_STOP);
    assert(st.bytes==D2K_RANGE_SPAN);
    assert(__atomic_load_n(&s.range_hold_off_hit,__ATOMIC_SEQ_CST)==1);
    assert(__atomic_load_n(&s.range_change_sent,__ATOMIC_SEQ_CST)==1);
    assert(s.range_second_off_hits==1);
    uint8_t want[32];
    d2k_sha256_ctx wh;d2k_sha256_init(&wh);
    for(size_t i=0;i<D2K_RANGE_SPAN;i++){uint8_t v=at_byte(i);d2k_sha256_update(&wh,&v,1);}
    d2k_sha256_final(&wh,want);
    assert(c.have && c.got==D2K_RANGE_SPAN && !memcmp(c.hash,want,32));
    assert(f.open_n==f.close_n && f.open_n==1);
    printf("R91 changed+client stop: result=CLIENT_STOP changed=1\n");
    close(lfd);
    dsrv_stop(&s,th);
}

/* ---- Delivery connection reuse / forced close / cumulative cut ---------- */
typedef struct {
    int listener, forced_close, cut_bytes, rst_on_cut, delay_ms, silent_cut;
    uint64_t length;
    volatile int stop, active, peak_active, gets, tcp;
    volatile int range_active, peak_range_active;
} ksrv;
typedef struct { ksrv *s; int fd; } ksrv_arg;
static void *ksrv_conn(void *arg) {
    ksrv_arg *a=arg; ksrv *s=a->s; int fd=a->fd; free(a);
    int conn_sent=0;
    int in_range=0, rst_hit=0;
    for(;;) {
        char req[2048]={0}; size_t used=0; int done_head=0;
        while(!done_head) {
            if(used>=sizeof req-1) goto done;
            ssize_t n=recv(fd,req+used,sizeof req-1-used,0);
            if(n<0 && errno==EINTR) continue;
            if(n<=0) goto done;
            size_t old=used; used+=(size_t)n; req[used]=0;
            for(size_t i=old>3?old-3:0;i+4<=used;i++)
                if(!memcmp(req+i,"\r\n\r\n",4)){done_head=1;break;}
        }
        int client_close=0;
        for(size_t i=0;i+11<used;i++)
            if(req[i]=='\r'&&req[i+1]=='\n'&&!strncasecmp(req+i+2,"Connection:",11)) {
                const char *p=req+i+13,*e=req+used;
                while(p+1<e && !(p[0]=='\r'&&p[1]=='\n')) p++;
                for(const char *q=req+i+13;q+5<=p;q++)
                    if(!strncasecmp(q,"close",5)) client_close=1;
                break;
            }
        const char *rg=strstr(req,"Range: bytes=");
        unsigned long long lo=0,hi=0;
        if(!rg || sscanf(rg,"Range: bytes=%llu-%llu",&lo,&hi)!=2) goto done;
        __atomic_add_fetch(&s->gets,1,__ATOMIC_SEQ_CST);
        int ra=__atomic_add_fetch(&s->range_active,1,__ATOMIC_SEQ_CST);
        int rp=__atomic_load_n(&s->peak_range_active,__ATOMIC_SEQ_CST);
        while(ra>rp && !__atomic_compare_exchange_n(&s->peak_range_active,&rp,ra,0,
                __ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)) {}
        in_range=1;
        if(s->delay_ms>0) {
            struct timespec ts={s->delay_ms/1000,(long)(s->delay_ms%1000)*1000000L};
            nanosleep(&ts,NULL);
        }
        size_t want=(size_t)(hi-lo+1);
        if(lo>=s->length || want>s->length-lo) goto done;
        int cut_hit=0; size_t send_body=want;
        if(s->cut_bytes>0) {
            int left=s->cut_bytes-conn_sent;
            if(left<=0) goto done;
            if((size_t)left<want){cut_hit=1;send_body=(size_t)left;}
        }
        if(cut_hit && s->rst_on_cut) rst_hit=1;
        int close_after=s->forced_close || client_close || cut_hit;
        char head[512];
        int hn=snprintf(head,sizeof head,
            "HTTP/1.1 206 Partial Content\r\nContent-Length: %zu\r\n"
            "Content-Range: bytes %llu-%llu/%llu\r\nETag: \"part1\"\r\n%s\r\n",
            want,lo,hi,(unsigned long long)s->length,
            (s->forced_close||client_close)?"Connection: close\r\n":"");
        assert(hn>0 && (size_t)hn<sizeof head);
        if(write_all(fd,head,(size_t)hn)) goto done;
        char b[4096];
        for(size_t off=0;off<send_body;) {
            size_t n=send_body-off>sizeof b?sizeof b:send_body-off;
            for(size_t i=0;i<n;i++)b[i]=(char)at_byte(lo+off+i);
            if(write_all(fd,b,n)) goto done;
            off+=n;
        }
        if(cut_hit && s->silent_cut) {
            /* A packet filter discards the tail without sending FIN or RST. */
            while(!s->stop) {
                struct timespec pause={0,10000000L};
                nanosleep(&pause,NULL);
            }
        }
        conn_sent+=(int)send_body;
        __atomic_sub_fetch(&s->range_active,1,__ATOMIC_SEQ_CST);
        in_range=0;
        if(close_after) goto done;
    }
done:
    if(in_range)__atomic_sub_fetch(&s->range_active,1,__ATOMIC_SEQ_CST);
    if(rst_hit) {
        struct linger lg={1,0};
        (void)setsockopt(fd,SOL_SOCKET,SO_LINGER,&lg,sizeof lg);
    }
    close(fd);
    __atomic_sub_fetch(&s->active,1,__ATOMIC_SEQ_CST);
    return NULL;
}
static void *ksrv_origin(void *arg) {
    ksrv *s=arg;
    while(!s->stop) {
        struct pollfd p={s->listener,POLLIN,0};
        if(poll(&p,1,20)<=0) continue;
        int fd=accept(s->listener,NULL,NULL);
        if(fd<0) continue;
        __atomic_add_fetch(&s->tcp,1,__ATOMIC_SEQ_CST);
        int act=__atomic_add_fetch(&s->active,1,__ATOMIC_SEQ_CST);
        int peak=__atomic_load_n(&s->peak_active,__ATOMIC_SEQ_CST);
        while(act>peak && !__atomic_compare_exchange_n(&s->peak_active,&peak,act,0,
                __ATOMIC_SEQ_CST,__ATOMIC_SEQ_CST)) {}
        ksrv_arg *a=malloc(sizeof *a);
        if(!a){close(fd);__atomic_sub_fetch(&s->active,1,__ATOMIC_SEQ_CST);continue;}
        a->s=s;a->fd=fd;
        pthread_t th;
        if(pthread_create(&th,NULL,ksrv_conn,a)) {
            free(a);close(fd);__atomic_sub_fetch(&s->active,1,__ATOMIC_SEQ_CST);continue;
        }
        pthread_detach(th);
    }
    return NULL;
}
static void ksrv_start(ksrv *s,int forced_close,int cut_bytes,int rst_on_cut,
                       uint64_t length,int delay_ms) {
    memset(s,0,sizeof *s);
    s->length=length;s->forced_close=forced_close;s->cut_bytes=cut_bytes;
    s->rst_on_cut=rst_on_cut;
    s->delay_ms=delay_ms;
    s->listener=socket(AF_INET,SOCK_STREAM,0);assert(s->listener>=0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(0x7f000001u)};
    socklen_t al=sizeof a;
    assert(!bind(s->listener,(struct sockaddr *)&a,sizeof a) &&
           !listen(s->listener,64) && !getsockname(s->listener,(struct sockaddr *)&a,&al));
    d2k_hs_probe_port=ntohs(a.sin_port);
}
static void ksrv_stop(ksrv *s,pthread_t th) {
    s->stop=1;assert(!pthread_join(th,NULL));
    for(int i=0;i<5000 && __atomic_load_n(&s->active,__ATOMIC_SEQ_CST)>0;i++) {
        struct timespec ts={0,1000000};nanosleep(&ts,NULL);
    }
    assert(__atomic_load_n(&s->active,__ATOMIC_SEQ_CST)==0);
    close(s->listener);
    d2k_hs_probe_port=80;
}
static void delivery_reuse_case(int mode) {
    /* mode 0 keep-alive, 1 forced close, 2 cumulative cut per TCP,
       3 parallel delay, 4 RST on base, 5 silent cumulative loss */
    const uint64_t L=41111;
    uint8_t want[32];
    d2k_sha256_ctx wh;d2k_sha256_init(&wh);
    for(uint64_t off=0;off<L;off++) {
        uint8_t v=at_byte(off);d2k_sha256_update(&wh,&v,1);
    }
    d2k_sha256_final(&wh,want);
    const char *plain="GET /test.bin HTTP/1.1\r\nHost: media.example\r\n\r\n";
    ksrv s;ksrv_start(&s,mode==1,(mode==2||mode==4||mode==5)?20000:0,mode==4,L,mode==3?120:0);
    s.silent_cut=mode==5;
    pthread_t th;assert(!pthread_create(&th,NULL,ksrv_origin,&s));
    rfake f={0};
    int lfd;uint16_t lport;tap_listener(&lfd,&lport);
    hash_client c={.port=lport,.reqlen=strlen(plain),.length=L};
    memcpy(c.req,plain,c.reqlen);
    pthread_t ct;assert(!pthread_create(&ct,NULL,hash_client_thread,&c));
    int acc=accept(lfd,NULL,NULL);assert(acc>=0);
    struct sockaddr_in ca;socklen_t cl=sizeof ca;
    assert(!getpeername(acc,(struct sockaddr *)&ca,&cl));
    char req[1024]={0};size_t used=0;
    while(!strstr(req,"\r\n\r\n")) {
        ssize_t n=recv(acc,req+used,sizeof req-1-used,0);assert(n>0);used+=(size_t)n;
        req[used]=0;
    }
    d2k_hs_delivery b;memset(&b,0,sizeof b);
    b.family=4;memcpy(b.server,srv_ip,4);memcpy(b.client,cli_a,4);
    b.client_port=50001;snprintf(b.host,sizeof b.host,"media.example");
    snprintf(b.path,sizeof b.path,"/test.bin");
    b.object.length=L;b.object.span=D2K_RANGE_SPAN;
    snprintf(b.object.etag,sizeof b.object.etag,"\"part1\"");
    b.experience=1;b.expires_ms=ms()+600000;
    d2k_hs_tuple t={0};t.family=4;memcpy(t.client,cli_a,4);memcpy(t.server,srv_ip,4);
    t.client_port=ntohs(ca.sin_port);t.server_port=80;
    d2k_hs_deliver_io io={r_open,r_close,&f};
    d2k_hs_deliver_stats st;int changed=0;
    f.open_n=f.close_n=0;
    d2k_deliver_result r=d2k_httpsearch_deliver_ready(&b,&t,req,used,acc,ms(),
        &io,d2k_hs_probe_port,6000,&st,&changed);
    close(acc);
    assert(!pthread_join(ct,NULL) && c.done);
    assert(r==D2K_DELIVER_OK && st.bytes==L && changed==0);
    assert(c.got==L && !memcmp(c.hash,want,32));
    assert(f.open_n==f.close_n && f.open_n==1);
    ksrv_stop(&s,th);
    close(lfd);
    if(mode==0) {
        assert(st.requests==4 && s.gets==4 && s.tcp==1 && st.sockets_peak==1);
        printf("R91 reuse keepalive: gets=%d tcp=%d peak_sock=%u\n",
               s.gets,s.tcp,st.sockets_peak);
    } else if(mode==1) {
        assert(st.requests==4 && s.gets==4 && s.tcp==4);
        printf("R91 reuse close: gets=%d tcp=%d\n",s.gets,s.tcp);
    } else if(mode==5) {
        assert(st.requests==5 && s.gets==5 && s.tcp==4 && st.total_ms<6000);
        printf("R91 silent cut: gets=%d tcp=%d ms=%lld SHA-256 OK\n",s.gets,s.tcp,(long long)st.total_ms);
    } else if(mode==2 || mode==4) {
        assert(st.requests==5 && s.gets==5 && s.tcp==4);
        printf(mode==2?"R91 reuse cut: gets=%d tcp=%d\n"
                      :"R91 reuse cut-rst: gets=%d tcp=%d\n",s.gets,s.tcp);
    } else {
        assert(st.requests==4 && s.gets==4 &&
               s.peak_range_active>=2 && s.peak_range_active<=3);
        printf("R91 parallel: gets=%d tcp=%d peak_range=%d\n",
               s.gets,s.tcp,s.peak_range_active);
    }
}

int main(void) {
    headers();
    signal(SIGPIPE,SIG_IGN);
    for(int mode=CLEAN;mode<=LARGE;mode++)run(mode);
    for(int mode=PROBE;mode<=WEAK_BASE;mode++)probe(mode);
    probe(BASE206);probe(CHUNKED);probe(GZIPPED);
    probe(IGNORE);probe(SWAP);probe(SHIFT);probe(DENIED);probe(PARTIAL);
    probe(LARGE_PREFIX);
    r_decision();
    r_decision_guard();
    r_decision_working_plan();
    r_decision_validator();
    r_zero_judged();
    r_owner_changed_late();
    r_span_preserved();
    r_queue_context();
    r_repeat_cut_context();
    r_queue_portal_context();
    delivery_stand();
    delivery_large();
    delivery_stalled_part();
    delivery_progress_standard_time();
    delivery_progress_sequential_long();
    delivery_parallel_changed_error();
    delivery_changed_on_client_stop();
    delivery_reuse_case(0);
    delivery_reuse_case(1);
    delivery_reuse_case(2);
    delivery_reuse_case(3);
    delivery_reuse_case(4);
    delivery_reuse_case(5);
    puts("HTTP Range: strict representation and byte boundaries PASS");
    return 0;
}
