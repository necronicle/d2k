/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#define _POSIX_C_SOURCE 200809L
#include "d2k_dns_runtime.h"
#include "d2k_dns_capture.h"
#include "d2k_dns_message.h"
#include "d2k_flow_io.h"
#include "d2k_verify.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>
#include <signal.h>
#define T(x) do { if(!(x)) { fprintf(stderr,"FAIL %d %s\n",__LINE__,#x); exit(1); } } while(0)
static struct sockaddr_in loop(uint16_t port) {
    struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_port=htons(port);
    a.sin_addr.s_addr=htonl(UINT32_C(0x7f000001));return a;
}
static int client(int type,uint16_t port) {
    int fd=socket(AF_INET,type,0); struct sockaddr_in a=loop(port);
    T(fd>=0 && connect(fd,(struct sockaddr *)&a,sizeof a)==0);
    return fd;
}
static int listener(int type,struct sockaddr_in *a) {
    int fd=socket(AF_INET,type,0);socklen_t n=sizeof *a;
    T(fd>=0);
    if(bind(fd,(struct sockaddr *)a,n)<0){
        T(a->sin_port && errno==EADDRINUSE);
        close(fd);return -1;
    }
    T(!getsockname(fd,(struct sockaddr *)a,&n));
    if(type==SOCK_STREAM) T(!listen(fd,3));
    return fd;
}
static void step(d2k_dns_runtime *r,int ms) {
    struct pollfd f[D2K_DNS_FDS];int wait=5;
    d2k_dns_runtime_prepare(r,f,ms,&wait);
    T(poll(f,D2K_DNS_FDS,wait)>=0);
    d2k_dns_runtime_dispatch(r,f,ms);
}
static void pump(d2k_dns_runtime *r,int fd,int ms) {
    struct pollfd f={.fd=fd,.events=POLLIN};
    for(int i=0;i<30;i++) {
        step(r,ms);
        if(poll(&f,1,0)==1) return;
    }
    T(0);
}
static void populate(d2k_dns_runtime *r) {
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,"i.instagram.com","57.144.244.192",443);
    uint8_t q[512]; d2k_dns_refresh j;
    size_t n=d2k_dns_pending_take(p,88,&j,q,sizeof q);
    T(n>22 && j.meta && q[11]==1);
    memmove(q+n-22+16,q+n-22,22);
    q[2]=0x81;q[3]=0x80;q[7]=1;
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,57,144,34,192};
    memcpy(q+n-22,rr,sizeof rr);
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    T(d2k_dns_meta_answer(&j,j.generation,q,n+sizeof rr,1,&ranges));
    T(d2k_dns_refresh_confirm(&j,j.generation,j.name,rr+12,10,51));
    T(d2k_dns_pending_finish(p,&j,2));
}
static int checks;
static int verify(const char *name,const uint8_t ip[4],uint32_t *ms,void *ctx) {
    T(!strcmp(name,"i.instagram.com") && ip[2]==34);
    checks++;*ms=113;
    return ctx!=NULL;
}
/* The client still has its original address for 68 s. No cache lookup
 * occurs before then. Each worker reply needs fresh DNS and HTTPS proof. */
enum late_case { DIRECT, COUNTDOWN, CANONICAL, PROTECTED, ACTIVE, UNRELATED, DURING };
static void late_client(d2k_dns_runtime *r,int fd,int u,const d2k_meta_ranges *ranges,enum late_case mode) {
    T(d2k_dns_runtime_scope(r,mode==PROTECTED?"edge.instagram.com\n":"other.example\n"));
    int start=150+350*mode;
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,"i.instagram.com","57.144.244.192",443);
    uint8_t q[512],answer[512],wire[512];
    size_t n=d2k_dns_question("i.instagram.com",1,81,q,sizeof q);
    size_t asked=mode==CANONICAL || mode==PROTECTED ?
        d2k_dns_question("edge.instagram.com",1,81,q,sizeof q):n;
    /* The canonical owner is compressed against the original question. */
    const uint8_t cn[]={192,12,0,5,0,1,0,0,3,132,0,7,4,'e','d','g','e',192,14};
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,57,144,34,192};
    const uint8_t client[16]={127,0,0,2}, failed[16]={57,144,244,192};
    struct pollfd worker={.fd=fd,.events=POLLIN};
    int last=-1,valid_until=0;
    for(int sec=0;sec<=300;sec++) {
        int ms=(start+sec)*1000,wait=60000;
        struct pollfd f[D2K_DNS_FDS];
        d2k_dns_runtime_prepare(r,f,ms,&wait);
        if(poll(&worker,1,0)==1){
            d2k_dns_lookup request;
            d2k_dns_result result;
            T(read(fd,&request,sizeof request)==sizeof request);
            T(request.meta && request.len==n+22 && request.port==443);
            T(!memcmp(request.failed,"\x39\x90\xf4\xc0",4));
            /* A real LAN connection can coincide with a check of the very
             * same name, family and address. Worker flows carry a mark. */
            if(mode==DURING && sec==60)
                d2k_dns_runtime_client(r,"i.instagram.com",client,rr+12,4,443,ms);
            memcpy(wire,request.query,n);
            wire[2]=0x81;wire[3]=0x80;wire[7]=1;
            size_t at=n;
            if(mode==CANONICAL || mode==PROTECTED) {
                wire[7]=2;
                memcpy(wire+at,cn,sizeof cn);
                at+=sizeof cn;
            }
            memcpy(wire+at,rr,sizeof rr);
            if(at!=n)wire[at+1]=(uint8_t)(n+12);
            /* A recursive resolver can return the same record with a
             * decreasing TTL until it obtains a new authoritative answer. */
            int ttl=mode==COUNTDOWN?60-sec%60:60;
            wire[at+9]=(uint8_t)ttl;
            valid_until=sec+(ttl<30?ttl:30);
            memcpy(wire+at+sizeof rr,request.query+n,22);
            T(d2k_dns_worker_answer(&request,wire,at+sizeof rr+22,ranges,verify,r,&result));
            T(write(fd,&result,sizeof result)==sizeof result);
            step(r,ms);
            last=sec;
        }
        /* 22:41:02 to 22:42:33 in the field. TLS connections continue
         * without querying DNS. A renewal is not a client request. */
        if(mode==UNRELATED){
            d2k_dns_runtime_client(r,"x.instagram.com",client,rr+12,4,443,ms);
            d2k_dns_runtime_client(r,"i.instagram.com",client,failed,4,443,ms);
            d2k_dns_runtime_client(r,"i.instagram.com",client,rr+12,4,5222,ms);
            d2k_dns_runtime_client(r,"i.instagram.com",failed,rr+12,4,443,ms);
            d2k_dns_runtime_client(r,"i.instagram.com",client,failed,6,443,ms);
            if(sec==91)T(!d2k_dns_runtime_lease(r,ms));
            continue;
        }
        if(mode==ACTIVE && (sec==59 || sec==150)){
            unsigned remaining=d2k_dns_runtime_lease(r,ms);
            T(remaining>0);
            for(int i=0;i<100;i++)
                d2k_dns_runtime_client(r,"I.Instagram.COM",client,rr+12,4,443,ms);
            T(d2k_dns_runtime_lease(r,ms)==remaining);
        }
        if(mode==DURING){
            if(sec==91)T(d2k_dns_runtime_lease(r,ms)>0);
            continue;
        }
        if(mode==ACTIVE ? (sec==91 || sec==182) : (sec==68 || sec==136)){
            if(mode==PROTECTED && sec==136) {
                T(!d2k_dns_runtime_lease(r,ms));
                continue;
            }
            T(d2k_dns_runtime_lease(r,ms)>0);
            if(mode==PROTECTED) {
                /* A static name must not create demand for another lease
                 * even before the final native-resolver routing decision. */
                T(!d2k_dns_pending_reply(p,q,asked,answer,sizeof answer,start+sec));
                continue;
            }
            T(write(u,q,asked)==(ssize_t)asked);
            pump(r,u,ms);
            T(read(u,answer,sizeof answer)==(ssize_t)asked+16);
            T(!memcmp(answer+asked+12,rr+12,4));
            T(last>sec-30 && answer[asked+9]==valid_until-sec);
        }
    }
    T(!d2k_dns_runtime_lease(r,(start+300)*1000));
    T(!d2k_dns_pending_reply(p,q,asked,answer,sizeof answer,start+300));
}
/* At 03:16:51 an active i. lease coexisted with a native graph. answer
 * 164 s after graph.'s address failure. Model the gap without real sleeps. */
static const uint8_t graph_bad[]={157,240,205,63};
static int retry_calls,retry_allowed,retry_held;
static int graph_dead(void *ctx,const char *name,const uint8_t *ip,unsigned w,int64_t now) {
    (void)ctx;
    return retry_allowed && now>=164000 && !strcmp(name,"graph.instagram.com") &&
           w==4 && !memcmp(ip,graph_bad,4);
}
static int retry_graph(void *ctx,const char *name,const uint8_t *ip,unsigned w,int64_t now) {
    T(!strcmp(name,"graph.instagram.com") && w==4 && now>=164000);
    if(memcmp(ip,graph_bad,4))return 0;
    retry_calls++;
    if(!retry_allowed || retry_held)return 0;
    d2k_dns_pending_failed(ctx,name,"157.240.205.63",443);
    return 1;
}
static const uint8_t graph_cname[]={192,12,0,5,0,1,0,0,14,10,0,17,
    9,'i','n','s','t','a','g','r','a','m',4,'c','1','0','r',192,18};
static void worker_replacement(d2k_dns_runtime *r,int fd,int now,int endpoint,int ok,int alias,
                               const uint8_t expected[4]) {
    d2k_dns_lookup req;
    d2k_dns_result res={0};
    pump(r,fd,now);
    T(read(fd,&req,sizeof req)==sizeof req && req.meta && req.width==4 && req.port==443);
    T(!memcmp(req.failed,expected,4));
    size_t qn=req.len-22;
    uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,57,144,252,0};
    rr[15]=(uint8_t)endpoint;
    memcpy(res.wire,req.query,qn);
    res.wire[2]=0x81;res.wire[3]=0x80;res.wire[7]=1;
    size_t off=qn;
    if(alias){
        d2k_dns_refresh check;
        T(d2k_dns_worker_start(&req,&check) &&
          (!strcmp(check.name,"graph.instagram.com") || !strcmp(check.name,"i.instagram.com")));
        res.wire[7]=2;
        memcpy(res.wire+off,graph_cname,sizeof graph_cname);
        res.wire[off+sizeof graph_cname-1]=(uint8_t)(13+req.query[12]);
        rr[1]=(uint8_t)(off+12);
        off+=sizeof graph_cname;
    }
    memcpy(res.wire+off,rr,sizeof rr);
    memcpy(res.wire+off+sizeof rr,req.query+qn,22);
    res.generation=req.generation;
    res.len=off+sizeof rr+22;
    if(ok) {
        res.count=1;
        memcpy(res.verified[0].ip,rr+12,4);
        res.verified[0].lifetime=30;
    }
    T(write(fd,&res,sizeof res)==sizeof res);
    step(r,now);
}
static void worker_address(d2k_dns_runtime *r,int fd,int now,int endpoint,int ok,int alias) {
    const uint8_t previous[]={57,144,222,192};
    worker_replacement(r,fd,now,endpoint,ok,alias,endpoint==197?previous:graph_bad);
}
static void renew_from_worker(d2k_dns_runtime *r,int fd,int now,int endpoint,int ok) {
    worker_address(r,fd,now,endpoint,ok,0);
}
enum idle_mode { FRESH, UNVERIFIED, TOO_LATE, RECOVERED, NEW_IP, STATIC_NAME, CANCEL, BUSY, ROTATED, REPEAT, PRIORITY };
static int readable(int fd) {
    struct pollfd f={.fd=fd,.events=POLLIN};
    return poll(&f,1,0)==1;
}
static void idle_client(d2k_dns_runtime *r,int fd,int u,int native,enum idle_mode mode) {
    int base=3000000+mode*300000,ms=base+164000;
    uint8_t q[512],a[512],b[512];
    while(readable(native))T(read(native,b,sizeof b)>0);
    T(d2k_dns_runtime_scope(r,mode==STATIC_NAME?"graph.instagram.com\n":"other.example\n"));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,NULL,p);
    retry_calls=0;retry_allowed=mode!=RECOVERED;
    if(mode!=STATIC_NAME) {
        d2k_dns_pending_failed(p,"graph.instagram.com",mode==ROTATED?"57.144.222.192":"157.240.205.63",443);
        renew_from_worker(r,fd,base,mode==ROTATED?197:196,1);
    }
    step(r,base+130000);
    T(!d2k_dns_runtime_lease(r,base+130000));
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-1000,192,1);
    if(mode==BUSY || mode==PRIORITY){
        d2k_dns_pending_failed(p,"i-fallback.instagram.com","157.240.205.63",443);
        pump(r,fd,ms);
        if(mode==PRIORITY)d2k_dns_pending_failed(p,"www.instagram.com","157.240.205.63",443);
    }
    size_t n=d2k_dns_question("Graph.Instagram.com",1,555,q,sizeof q);
    T(!d2k_dns_pending_reply(p,q,n,b,sizeof b,ms/1000));
    T(write(u,q,n)==(ssize_t)n);
    pump(r,native,ms);
    struct sockaddr_in peer;socklen_t plen=sizeof peer;
    T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&plen)==(ssize_t)n && !memcmp(a,q,n));
    a[2]=0x81;a[3]=0x80;a[7]=1;
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,157,240,205,63};
    memcpy(a+n,rr,sizeof rr);
    if(mode==NEW_IP)a[n+15]++;
    T(sendto(native,a,n+16,0,(struct sockaddr *)&peer,plen)==(ssize_t)n+16);
    step(r,ms);step(r,ms);
    struct pollfd worker={.fd=fd,.events=POLLIN};
    if(mode==RECOVERED || mode==NEW_IP || mode==STATIC_NAME){
        T(!poll(&worker,1,0) && retry_calls==(mode==RECOVERED));
    }else{
        T(retry_calls==1 && poll(&worker,1,0)==1);
        T(!readable(u));
        if(mode==BUSY || mode==PRIORITY){
            renew_from_worker(r,fd,ms+100,193,1);
            T(!readable(u));
            if(mode==PRIORITY){
                d2k_dns_lookup next;
                d2k_dns_refresh check;
                pump(r,fd,ms+101);
                T(recv(fd,&next,sizeof next,MSG_PEEK)==sizeof next);
                T(d2k_dns_worker_start(&next,&check) && !strcmp(check.name,"graph.instagram.com"));
            }
        }
        if(mode==REPEAT){
            q[1]++;
            T(write(u,q,n)==(ssize_t)n);
            pump(r,native,ms+50);
            T(recvfrom(native,b,sizeof b,0,(struct sockaddr *)&peer,&plen)==(ssize_t)n);
            T(!memcmp(q,b,n));
            a[1]++;
            T(sendto(native,a,n+16,0,(struct sockaddr *)&peer,plen)==(ssize_t)n+16);
            step(r,ms+50);step(r,ms+50);
            T(retry_calls==1 && !readable(u));
            q[1]--;
        }
        if(mode==TOO_LATE)step(r,ms+4001);
        if(mode==CANCEL)T(d2k_dns_runtime_scope(r,"graph.instagram.com\n"));
        renew_from_worker(r,fd,ms+(mode==TOO_LATE?4500:500),194,mode!=UNVERIFIED);
        if(mode==CANCEL){
            T(!d2k_dns_runtime_lease(r,ms+500) && !readable(u));
            return;
        }
    }
    struct pollfd client_fd={.fd=u,.events=POLLIN};
    T(poll(&client_fd,1,100)==1);
    T(read(u,b,sizeof b)==(ssize_t)n+16);
    if(mode==FRESH || mode==BUSY || mode==ROTATED || mode==REPEAT || mode==PRIORITY){
        T(!memcmp(b,q,2) && !memcmp(b+12,q+12,n-12) && b[n+9]==30 && b[n+15]==194);
        if(mode==REPEAT)T(poll(&client_fd,1,100)==1 && read(u,b,sizeof b)==(ssize_t)n+16 &&
                         b[1]==q[1]+1 && b[n+15]==194);
    }else T(!memcmp(a,b,n+16));
    if(mode==PRIORITY)renew_from_worker(r,fd,ms+501,195,1);
    T(!readable(u));
    T(!poll(&worker,1,0));
}
/* 22:47:11. A verified replacement arrived after the client deadline.
 * The fallback used to pin the failed address for 54 s and its alias for
 * almost an hour. Reproduce the actual CNAME and the next query at +14 s. */
enum alias_mode { DEADLINE, RESTORED, HELD, FIRST_PENDING, FIRST_LATE, FIRST_RACE,
                  FIRST_UNKNOWN, FIRST_NEW, FIRST_MULTI, FIRST_AD, FIRST_SIG };
static void delayed_alias(d2k_dns_runtime *r,int fd,int u,int native,enum alias_mode mode) {
    int ms=7200000;
    T(d2k_dns_runtime_scope(r,"other.example\n"));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_calls=0;retry_allowed=1;retry_held=mode==HELD;
    if(mode<FIRST_PENDING){
        d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
        renew_from_worker(r,fd,ms-164000,196,1);
    }
    step(r,ms-2000);
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-1000,192,1);
    /* 23:10:08 on the router. The worker was resolving graph. for the
     * first time, while i. already had a valid lease for the same peer. */
    if(mode==FIRST_UNKNOWN)retry_allowed=0;
    else if(mode>=FIRST_PENDING && mode<=FIRST_RACE){
        d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
        pump(r,fd,ms);
    }
    uint8_t q[512],a[512],b[512];
    size_t n=d2k_dns_question("graph.instagram.com",1,177,q,sizeof q);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,native,ms);
    struct sockaddr_in peer;socklen_t plen=sizeof peer;
    T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&plen)==(ssize_t)n && !memcmp(a,q,n));
    a[2]=0x81;a[3]=0x80;a[7]=2;
    const uint8_t rr[]={192,(uint8_t)(n+12),0,1,0,1,0,0,0,54,0,4,157,240,205,63};
    size_t len=n+sizeof graph_cname+sizeof rr;
    memcpy(a+n,graph_cname,sizeof graph_cname);memcpy(a+n+sizeof graph_cname,rr,sizeof rr);
    if(mode>=FIRST_PENDING){a[n+9]=5;a[n+sizeof graph_cname+9]=49;}
    if(mode==FIRST_RACE)renew_from_worker(r,fd,ms,192,1);
    if(mode==FIRST_NEW)a[len-1]++;
    if(mode==FIRST_AD)a[3]|=0x20;
    if(mode==FIRST_MULTI || mode==FIRST_SIG){
        a[7]++;
        memcpy(a+len,rr,sizeof rr);
        if(mode==FIRST_SIG)a[len+3]=46;
        else a[len+sizeof rr-1]++;
        len+=sizeof rr;
    }
    T(sendto(native,a,len,0,(struct sockaddr *)&peer,plen)==(ssize_t)len);
    if(mode==FIRST_PENDING || mode==FIRST_LATE || mode==FIRST_RACE){
        step(r,ms);step(r,ms);
        if(mode!=FIRST_RACE)T(!readable(u) && readable(fd));
        T(!retry_calls);
        if(mode==FIRST_LATE){
            step(r,ms+4003);
            T(read(u,b,sizeof b)==(ssize_t)len);
            memset(a+n+6,0,4);memset(a+n+sizeof graph_cname+6,0,4);
            T(!memcmp(a,b,len));
            renew_from_worker(r,fd,ms+4200,192,1);
            return;
        }
        if(mode==FIRST_PENDING)renew_from_worker(r,fd,ms+300,192,1);
        pump(r,u,ms+300);
        T(read(u,b,sizeof b)==(ssize_t)n+16 && b[n+15]==192 && !memcmp(q,b,2));
        T(!readable(fd) && !readable(u));
        return;
    }else if(mode>=FIRST_UNKNOWN){
        step(r,ms);step(r,ms);
        T(readable(u));
        T(read(u,b,sizeof b)==(ssize_t)len && !memcmp(a,b,len));
        T(!retry_calls && !readable(fd));
        return;
    }else if(mode==HELD){
        pump(r,u,ms);
        T(retry_calls==1 && !readable(fd));
        retry_held=0;
    }else{
        pump(r,fd,ms);
        T(retry_calls==1 && !readable(u));
        if(mode==RESTORED)retry_allowed=0;
        step(r,ms+4003);
    }
    T(readable(u) && read(u,b,sizeof b)==(ssize_t)len);
    if(mode!=RESTORED){
        memset(a+n+6,0,4);memset(a+n+sizeof graph_cname+6,0,4);
    }
    T(!memcmp(a,b,len));
    if(mode==HELD)return;
    renew_from_worker(r,fd,ms+4700,192,mode!=RESTORED);
    if(mode==RESTORED)return;
    q[1]++;
    T(write(u,q,n)==(ssize_t)n);
    pump(r,u,ms+14000);
    T(read(u,b,sizeof b)==(ssize_t)n+16 && b[n+15]==192 && !memcmp(q,b,2));
    /* The unrelated i. lease reaches its normal 15 s refresh at +14 s. */
    renew_from_worker(r,fd,ms+14000,192,1);
    T(!readable(fd));
}
/* At 23:27 macOS queried only the terminal A on the IPv6 LAN. Its stored
 * CNAME outlived both the A and the controller's renewal window. */
enum terminal_mode { LINKED, LINK_LATE, LINK_GONE, LINK_RESTORED, LINK_RECOVERED, LINK_ROTATED,
                     LINK_OTHER, LINK_STATIC, LINK_OFF };
static void terminal_client(d2k_dns_runtime *r,int fd,int u,int native,enum terminal_mode mode) {
    int ms=8800000;
    const char *terminal="Instagram.c10r.instagram.com";
    T(d2k_dns_runtime_scope(r,"other.example\n"));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_calls=retry_held=0;retry_allowed=mode!=LINK_RECOVERED;
    d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
    worker_address(r,fd,ms-164000,196,1,1);
    step(r,ms-2000);
    uint8_t q[512],a[512],b[512];
    size_t n=d2k_dns_question(terminal,1,177,q,sizeof q);
    T(!d2k_dns_pending_reply(p,q,n,b,sizeof b,ms/1000));
    if(mode==LINK_OFF){
        d2k_dns_answer ans={.family=6,.type=1,.ttl=54,.count=1};
        ans.client[15]=ans.server[15]=1;
        strcpy(ans.question,terminal);
        memcpy(ans.addresses[0],graph_bad,4);
        retry_allowed=0;
        d2k_dns_runtime_native(r,&ans,ms);
        retry_allowed=1;
        ans.addresses[0][3]++;
        d2k_dns_runtime_native(r,&ans,ms);
        ans.addresses[0][3]--;
        T(!retry_calls && !readable(fd));
        d2k_dns_runtime_native(r,&ans,ms);
        d2k_dns_runtime_native(r,&ans,ms);
        step(r,ms);
        T(retry_calls==1 && readable(fd) && !d2k_dns_runtime_lease(r,ms));
        worker_address(r,fd,ms+300,194,1,1);
        T(d2k_dns_pending_reply(p,q,n,b,sizeof b,ms/1000)==n+16 && b[n+15]==194);
        return;
    }
    if(mode==LINK_STATIC)T(d2k_dns_runtime_scope(r,"graph.instagram.com\n"));
    if(mode==LINK_OTHER)n=d2k_dns_question("other.c10r.instagram.com",1,177,q,sizeof q);
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-1000,192,1);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,native,ms);
    struct sockaddr_in peer;socklen_t plen=sizeof peer;
    T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&plen)==(ssize_t)n && !memcmp(a,q,n));
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,54,0,4,157,240,205,63};
    a[2]=0x81;a[3]=0x80;a[7]=1;
    memcpy(a+n,rr,sizeof rr);
    size_t len=n+sizeof rr;
    if(mode==LINK_ROTATED)a[len-1]++;
    T(sendto(native,a,len,0,(struct sockaddr *)&peer,plen)==(ssize_t)len);
    step(r,ms);step(r,ms);
    if(mode>=LINK_RECOVERED){
        T(!retry_calls && !readable(fd) && readable(u));
    }else{
        T(!readable(u) && readable(fd) && retry_calls==1);
        if(mode==LINK_LATE || mode==LINK_RESTORED){
            retry_allowed=mode!=LINK_RESTORED;
            step(r,ms+4003);
            if(retry_allowed)memset(a+n+6,0,4);
            worker_address(r,fd,ms+4200,194,retry_allowed,1);
        }else{
            worker_address(r,fd,ms+300,194,1,mode!=LINK_GONE);
            if(mode==LINKED){
                a[n+9]=30;
                memcpy(a+n+12,(uint8_t[]){57,144,252,194},4);
            }
        }
    }
    T(read(u,b,sizeof b)==(ssize_t)len && !memcmp(a,b,len) && !readable(u));
}
/* A TCP retry must preserve its own length prefix, question and ID. The
 * worker may also finish after the native reply was returned at expiry. */
static void idle_tcp(d2k_dns_runtime *r,int fd,int native,int late) {
    int ms=6100000+late*200000;
    T(d2k_dns_runtime_scope(r,"other.example\n"));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,late==2?graph_dead:NULL,p);
    retry_calls=0;retry_allowed=1;
    d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-164000,196,1);
    step(r,ms-2000);
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-1000,192,1);
    int t=client(SOCK_STREAM,d2k_dns_runtime_port(r));
    uint8_t q[512]={0},b[512];
    size_t n=d2k_dns_question("Graph.Instagram.com",1,65432,q+2,sizeof q-2);
    T(n && n<240);
    q[1]=(uint8_t)n;
    T(write(t,q,n+2)==(ssize_t)n+2);
    pump(r,native,ms);
    int up=accept(native,NULL,NULL);
    T(up>=0);
    pump(r,up,ms);
    T(recv(up,b,n+2,MSG_WAITALL)==(ssize_t)n+2 && !memcmp(q,b,n+2));
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,157,240,205,63};
    b[1]+=16;b[4]=0x81;b[5]=0x80;b[9]=1;
    memcpy(b+n+2,rr,sizeof rr);
    T(write(up,b,n+18)==(ssize_t)n+18);
    pump(r,fd,ms);
    close(up);
    T(retry_calls==1 && !readable(t));
    if(late)step(r,ms+4000);
    renew_from_worker(r,fd,ms+(late?4100:500),194,1);
    pump(r,t,ms+(late?4100:500));
    T(recv(t,b,n+18,MSG_WAITALL)==(ssize_t)n+18 && !b[0] && b[1]==n+16);
    T(!memcmp(q+2,b+2,2) && !memcmp(b+14,q+14,n-12));
    T(b[n+17]==(late?63:194) && b[n+11]==(late==2?0:late?60:30));
    T(read(t,b,sizeof b)==0);
    close(t);
}
/* The helper has removed its last rule. The native transaction is already
 * on the wire. Only the next question can benefit from a fresh check. */
static void inactive_client(d2k_dns_runtime *r,int fd,int u) {
    const int ms=6500000;
    T(d2k_dns_runtime_scope(r,"other.example\n"));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,NULL,p);
    retry_calls=0;retry_allowed=1;
    d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
    renew_from_worker(r,fd,ms-164000,196,1);
    step(r,ms);
    T(!d2k_dns_runtime_lease(r,ms) && !readable(fd));
    d2k_dns_answer a={.family=6,.type=1,.ttl=30,.count=1,.question="graph.instagram.com"};
    a.client[15]=a.server[15]=1;
    memcpy(a.addresses[0],graph_bad,4);
    for(int test=0;test<7;test++){
        d2k_dns_answer other=a;
        if(test==0)other.count=2;
        if(test==1)other.ingress=7;
        if(test==2)other.ttl=0;
        if(test==3)other.type=28;
        if(test==4)other.client[15]=2;
        if(test==5)strcpy(other.question,"foreign.example");
        if(test==6)other.server[15]=2;
        d2k_dns_runtime_native(r,&other,ms);
        T(!retry_calls);
    }
    d2k_dns_runtime_native(r,&a,ms);
    d2k_dns_runtime_native(r,&a,ms);
    step(r,ms);
    T(retry_calls==1 && readable(fd) && !d2k_dns_runtime_lease(r,ms));
    renew_from_worker(r,fd,ms+500,194,1);
    T(d2k_dns_runtime_lease(r,ms+1000)==29);
    uint8_t q[512],b[512];
    size_t n=d2k_dns_question(a.question,1,999,q,sizeof q);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,u,ms+1000);
    T(read(u,b,sizeof b)==(ssize_t)n+16 && b[n+15]==194 && b[n+9]==29);
}
static char jpeg_cmd[512];
static FILE *jpeg_open(const char *cmd, const char *mode) {
    (void)mode;
    snprintf(jpeg_cmd,sizeof jpeg_cmd,"%s",cmd);
    FILE *f=tmpfile();
    T(f && fwrite("\xff\xd8\xff\xff\xd9" "200",1,8,f)==8);
    rewind(f);
    return f;
}
#define popen jpeg_open
#define pclose fclose
#include "d2k_thumbnail_jpeg.h"
#undef popen
#undef pclose

/* Keep both real pipe ends, including the MIPS positive success result. */
static int capture_mode,capture_fds[2],capture_calls;
static int capture_pipe(int fd[2]) {
    capture_calls++;
    if(capture_mode<0){errno=EMFILE;return -1;}
    int rc=pipe(fd);
    if(rc<0)return rc;
    memcpy(capture_fds,fd,sizeof capture_fds);
    return capture_mode ? fd[0] : rc;
}
static int64_t head_clock;
static int transport_clock(clockid_t id,struct timespec *ts) {
    T(id==CLOCK_MONOTONIC);
    ts->tv_sec=(time_t)(head_clock/1000);
    ts->tv_nsec=(long)(head_clock%1000)*1000000;
    return 0;
}
/* Only the forked DoH reader is replaced. Exercise the production wire
 * parser, address restrictions and marked HEAD on both configured pins. */
static uint8_t pin_reply[4][512];
static size_t pin_size[4];
static char regional_url[512],alternate_url[2][512];
static int replay_exec(const char *path,char *const argv[]) {
    if(strcmp(path,"/opt/bin/curl"))return execv(path,argv);
    for(size_t i=0;argv[i];i++)if(!strcmp(argv[i],"--resolve") && argv[i+1]) {
        int p=!strcmp(argv[i+1],"dns.google:443:8.8.4.4");
        if(!p && strcmp(argv[i+1],"dns.google:443:8.8.8.8"))break;
        if(regional_url[0])for(size_t k=i+2;argv[k];k++)if(!strcmp(argv[k],regional_url))p+=2;
        for(int j=0;j<2;j++)if(alternate_url[j][0])
            for(size_t k=i+2;argv[k];k++)if(!strcmp(argv[k],alternate_url[j])){
                if(p!=j)_exit(3);
                p=2+j;
            }
        _exit(write(STDOUT_FILENO,pin_reply[p],pin_size[p])==(ssize_t)pin_size[p]?0:1);
    }
    _exit(2);
}
#define execv replay_exec
#define clock_gettime transport_clock
#define pipe capture_pipe
#include "dns_transport.c"
#undef pipe
#undef clock_gettime
#undef execv

/* The transport seam stops before any real connection. Check the actual
 * options passed by direct(), including a non-default controller mark. */
static struct {
    const char *addr,*host,*response,*timeout_addr;
    int fd,opens,handshakes,writes,releases,fail_mark,fail_auth;
    uint32_t mark;
    size_t chunk;
} probe;
static int read_ms;
enum d2k_flow_open_status d2k_flow_open_numeric(const struct d2k_flow_open_options *o,
                                               struct d2k_flow_open_result *r) {
    probe.opens++;
    if(probe.timeout_addr && !strcmp(o->address,probe.timeout_addr)) {
        T(o->mark==0x51 && o->port==443 && o->transport==6);
        return D2K_FLOW_OPEN_TIMEOUT;
    }
    T(!strcmp(o->address,probe.addr) && o->transport==6 && o->port==443);
    T(o->timeout_ms && o->timeout_ms<=2500 && o->allowed(o->guard_context));
    probe.mark=o->mark;
    if(probe.fail_mark)return D2K_FLOW_OPEN_LOCAL;
    probe.fd=r->fd=dup(STDOUT_FILENO);
    T(probe.fd>=0);
    return D2K_FLOW_OPEN_OK;
}
static long probe_read(void *ctx,uint8_t *b,size_t n,int wait,char *err,size_t cap) {
    (void)err;(void)cap;
    T(ctx==&probe && wait>0 && wait==2500-head_clock && probe.writes==1);
    head_clock+=read_ms;
    if(n>probe.chunk)n=probe.chunk;
    if(n>strlen(probe.response))n=strlen(probe.response);
    memcpy(b,probe.response,n);probe.response+=n;
    return (long)n;
}
static int probe_write(void *ctx,const uint8_t *b,size_t n,char *err,size_t cap) {
    (void)err;(void)cap;
    char head[384];
    int len=snprintf(head,sizeof head,"HEAD / HTTP/1.1\r\nHost: %s\r\n",probe.host);
    T(ctx==&probe && len>0 && n>=(size_t)len && !memcmp(head,b,(size_t)len));
    T(!memcmp(b+n-4,"\r\n\r\n",4));
    probe.writes++;return 0;
}
static void probe_release(void *ctx) {
    T(ctx==&probe && fcntl(probe.fd,F_GETFD)>=0);probe.releases++;
}
d2k_doh_tls_status d2k_http1_trusted_tls_open(int fd,const char *name,uint16_t version,
                                              int ms,d2k_doh_tls_session *s) {
    T(fd==probe.fd && !strcmp(name,probe.host) && !version && ms>0 && ms<=2500);
    probe.handshakes++;
    if(probe.fail_auth)return D2K_DOH_TLS_AUTH;
    s->http_version=1;s->release=probe_release;
    s->io=(d2k_tls_io){&probe,probe_read,probe_write};
    return D2K_DOH_TLS_OK;
}
static void check_head(const char *name,const char *addr,const char *response,size_t chunk,
                       uint32_t mark,int fail_mark,int fail_auth,int expected) {
    uint8_t ip[16];uint32_t elapsed=UINT32_MAX;
    int v6=strchr(addr,':')!=NULL;
    T(inet_pton(v6?AF_INET6:AF_INET,addr,ip)==1);
    head_clock=0;
    limits l={.end=millis()+14000,.width=v6?16:4,.port=443,.mark=mark};
    memset(&probe,0,sizeof probe);
    probe.addr=addr;probe.host=name;probe.response=response;probe.chunk=chunk;
    probe.fail_mark=fail_mark;probe.fail_auth=fail_auth;
    capture_calls=0;capture_mode=-1; /* No external fallback, including on mark failure. */
    int ok=direct(name,ip,&elapsed,&l);
    capture_mode=0;
    T(probe.opens==(mark!=0) && probe.mark==mark);
    T(!capture_calls);
    T(probe.handshakes==(mark && !fail_mark));
    T(probe.writes==(mark && !fail_mark && !fail_auth) && probe.releases==probe.writes);
    T(ok==expected && (ok ? elapsed<=2500 : elapsed==UINT32_MAX));
    if(probe.handshakes)T(fcntl(probe.fd,F_GETFD)<0 && errno==EBADF);
}
static void pin_response(int slot,const uint8_t *query,size_t len,const uint8_t ip[4],uint8_t ttl) {
    uint8_t rr[]={192,12,0,1,0,1,0,0,0,0,0,4,0,0,0,0};
    T(len>22 && len+sizeof rr<=sizeof pin_reply[slot]);
    rr[9]=ttl;
    memcpy(rr+12,ip,4);
    uint8_t *b=pin_reply[slot];
    size_t pos=len-22;
    memcpy(b,query,pos);b[2]=0x81;b[3]=0x80;b[7]=1;
    memcpy(b+pos,rr,sizeof rr);
    memcpy(b+pos+sizeof rr,query+pos,22);
    pin_size[slot]=len+sizeof rr;
}
/* A validated address for the exact question must not depend on an
 * application handshake. No server data is sent during the TCP check. */
static void test_ecs_before_tls(void) {
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    const char *names[]={"www.instagram.com","i.instagram.com","z-p42-instagram.c10r.instagram.com",
                         "scontent-fallback.cdninstagram.com","scontent-arn2-1.cdninstagram.com",
                         "notinstagram.com","graph.facebook.com"};
    for(unsigned i=0;i<sizeof names/sizeof *names;i++){
        const char *name=names[i];
        int ig=i<5;
        d2k_dns_lookup req={.generation=19,.meta=i!=5,.width=4,.port=443,.failed={157,240,205,63}};
        d2k_dns_refresh j;
        req.len=d2k_dns_begin(req.meta,&j,name,req.failed,4,443,req.generation,818,req.query,sizeof req.query);
        T(req.len>22);
        const uint8_t fresh[4]={57,144,252,192};
        for(int slot=0;slot<2;slot++)pin_response(slot,req.query,req.len,fresh,60);
        for(int mode=0;mode<2;mode++){
            memset(&probe,0,sizeof probe);capture_calls=0;head_clock=0;
            probe.addr="57.144.252.192";probe.host=name;probe.fail_auth=1;
            probe.fail_mark=mode;probe.fd=-1;
            d2k_dns_result res={0};
            lookup(&req,&ranges,&res,0x51);
            T(res.count==(ig && !mode));
            T(probe.opens==1 && probe.mark==0x51);
            T(!probe.writes && probe.handshakes==(!ig && !mode));
            if(!mode)T(fcntl(probe.fd,F_GETFD)<0 && errno==EBADF);
            if(res.count)T(!memcmp(res.verified[0].ip,fresh,4) && capture_calls==1);
        }
    }
    memset(&probe,0,sizeof probe);
    puts("Exact ECS: TCP/443 only for Instagram; ordinary HTTPS checks unchanged");
}

static void test_different_subnets(void) {
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    const char *host="i.instagram.com";
    const uint8_t second[]={57,145,0,192},third[]={157,240,8,52};
    d2k_dns_lookup req={.generation=53,.meta=1,.width=4,.port=443,.failed={157,240,205,63}};
    d2k_dns_refresh j;
    req.len=d2k_dns_begin(1,&j,host,req.failed,4,443,req.generation,88,req.query,sizeof req.query);
    T(req.len>22);
    for(int i=0;i<2;i++){
        pin_response(i,req.query,req.len,req.failed,60);
        uint8_t query[D2K_DNS_ECS_MAX];char encoded[420];
        memcpy(query,req.query,req.len);
        memset(query+req.len-3,i?1:9,3);
        T(d2k_dns_base64url(query,req.len,encoded));
        snprintf(alternate_url[i],sizeof alternate_url[i],"https://dns.google/dns-query?dns=%s",encoded);
        pin_response(i+2,query,req.len,i?third:second,60);
    }
    memset(&probe,0,sizeof probe);
    probe.addr="57.145.0.192";probe.host=host;probe.response="HTTP/1.1 404 Not Found\r\n\r\n";probe.chunk=128;
    head_clock=0;read_ms=0;capture_calls=0;
    d2k_dns_result res={0};
    lookup(&req,&ranges,&res,0x51);
    T(res.source==2 && res.count==1 && !memcmp(res.verified[0].ip,second,4));
    T(capture_calls==3 && probe.opens==1 && !probe.writes && !probe.handshakes);
    /* An authenticated answer is usable only for its own ECS source. */
    T(!d2k_dns_meta_answer(&j,req.generation,res.wire,res.len,0,&ranges));
    j.source=res.source;
    T(d2k_dns_meta_answer(&j,req.generation,res.wire,res.len,0,&ranges));
    req.source=2;
    T(!d2k_dns_worker_start(&req,&j));
    memset(req.query+req.len-3,9,3);
    T(d2k_dns_worker_start(&req,&j));
    probe.response="HTTP/1.1 404 Not Found\r\n\r\n";
    capture_calls=probe.opens=probe.writes=0;
    lookup(&req,&ranges,&res,0x51);
    T(res.source==2 && res.count==1 && capture_calls==1 && probe.opens==1 && !probe.writes && !probe.handshakes);
    /* A failed preferred endpoint does not disable the remaining sources.
     * A duplicate address from another pin costs no extra TCP check. */
    probe.timeout_addr="57.145.0.192";probe.addr="157.240.8.52";
    probe.response="HTTP/1.1 404 Not Found\r\n\r\n";
    pin_response(0,req.query,req.len,second,60);
    memset(pin_reply[0]+pin_size[0]-3,8,3);
    capture_calls=probe.opens=probe.writes=0;
    lookup(&req,&ranges,&res,0x51);
    T(res.source==3 && res.count==1 && !memcmp(res.verified[0].ip,third,4));
    T(capture_calls==4 && probe.opens==2 && !probe.writes && !probe.handshakes);
    /* A missing transport is not a lack of address diversity. Do not
     * spend another pair of 3 s timeouts on the same two unreachable pins. */
    req.source=0;memset(req.query+req.len-3,8,3);
    pin_size[0]=pin_size[1]=0;
    capture_calls=probe.opens=probe.writes=0;
    memset(&res,0,sizeof res);
    lookup(&req,&ranges,&res,0x51);
    T(capture_calls==2 && !probe.opens && !res.count);
    req.source=255;
    T(!d2k_dns_worker_start(&req,&j));
    T(!d2k_dns_ecs_prefix(&j,255));
    strcpy(j.name,"i.notinstagram.com");
    T(!d2k_dns_ecs_prefix(&j,2));
    strcpy(j.name,"scontent-fallback.cdninstagram.com");
    T(d2k_dns_ecs_prefix(&j,2));
    strcpy(j.name,"scontent-hel3-1.cdninstagram.com");
    T(!d2k_dns_ecs_prefix(&j,2));
    strcpy(j.name,host);j.width=16;
    T(!d2k_dns_ecs_prefix(&j,2));
    j.width=4;j.port=5222;
    T(!d2k_dns_ecs_prefix(&j,2));
    memset(alternate_url,0,sizeof alternate_url);
}

/* Real private datagrams: validate the worker's choice again, remember
 * the source for this lease only and recheck it on the next timer. */
static void source_owner(d2k_dns_runtime *r,int fd) {
    enum { VALID, WRONG_PREFIX, WRONG_SOURCE, OLD, TIMEOUT, NO_TLS, WRONG_IP, LAST };
    const char *host="i.instagram.com";
    uint8_t q[512],answer[512],ip[4]={57,145,0,192};
    size_t n=d2k_dns_question(host,1,990,q,sizeof q);
    for(int mode=VALID;mode<LAST;mode++){
        int ms=8000000+mode*60000;
        T(d2k_dns_runtime_scope(r,"other.example\n"));
        d2k_dns_pending *p=d2k_dns_runtime_queue(r);
        d2k_dns_pending_failed(p,host,"157.240.205.63",443);
        d2k_dns_lookup req;
        pump(r,fd,ms);
        T(read(fd,&req,sizeof req)==sizeof req && !req.source && req.len>22);
        memset(req.query+req.len-3,9,3);
        pin_response(0,req.query,req.len,ip,10);
        d2k_dns_result res={.generation=req.generation,.count=1,.source=2};
        res.len=(uint16_t)pin_size[0];memcpy(res.wire,pin_reply[0],res.len);
        memcpy(res.verified[0].ip,ip,4);res.verified[0].lifetime=30;
        if(mode==WRONG_PREFIX)res.source=3;
        if(mode==WRONG_SOURCE)res.source=255;
        if(mode==OLD)res.generation--;
        if(mode==NO_TLS)res.count=0;
        if(mode==WRONG_IP)res.verified[0].ip[3]++;
        T(write(fd,&res,sizeof res)==sizeof res);
        step(r,ms+(mode==TIMEOUT?10000:1000));
        if(mode!=VALID){
            T(!d2k_dns_runtime_lease(r,ms+1000));
            T(!d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+1));
            continue;
        }
        T(d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+1)==n+16);
        T(answer[n+9]==9 && !memcmp(answer+n+12,ip,4));
        pump(r,fd,ms+6000);
        d2k_dns_lookup next;
        d2k_dns_refresh j;
        T(read(fd,&next,sizeof next)==sizeof next && next.generation!=req.generation);
        T(next.source==2 && d2k_dns_worker_start(&next,&j) && !strcmp(j.name,host));
        T(!memcmp(next.query+next.len-3,req.query+req.len-3,3));
        T(!d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+10));
        /* The client comes back after all background checks have stopped.
         * The old lease is unusable, but its source still orders a new
         * check for the same original endpoint in this network. */
        step(r,ms+164000);
        T(!d2k_dns_runtime_lease(r,ms+164000) && !readable(fd));
        d2k_dns_pending_failed(p,host,"157.240.205.63",443);
        pump(r,fd,ms+164000);
        T(read(fd,&next,sizeof next)==sizeof next && next.source==2);
        T(d2k_dns_worker_start(&next,&j) && !strcmp(j.name,host));
        T(!d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+164));
    }
    puts("ECS: source #3 after two misses, renewal first, #4 on failure, scope, ID and TTL OK");
}
static void test_second_verified_address(void) {
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    const char *host="i.instagram.com";
    enum { DIFFERENT, FIRST_WORKS, SAME, BAD_ID, BAD_ECS, BAD_TLS };
    for(int mode=DIFFERENT;mode<=BAD_TLS;mode++) {
        d2k_dns_lookup req={.generation=77,.meta=1,.width=4,.port=443,
            .failed={157,240,205,63}};
        d2k_dns_refresh j;
        req.len=d2k_dns_begin(1,&j,host,req.failed,4,443,req.generation,
                               14861,req.query,sizeof req.query);
        T(req.len>22);
        const uint8_t first[]={31,13,72,53},second[]={57,144,252,192};
        for(int i=0;i<2;i++)pin_response(i,req.query,req.len,i && mode!=SAME?second:first,60);
        if(mode==BAD_ID)pin_reply[1][0]^=1;
        if(mode==BAD_ECS)pin_reply[1][pin_size[1]-1]^=1;
        memset(&probe,0,sizeof probe);
        probe.addr=mode==FIRST_WORKS?"31.13.72.53":"57.144.252.192";
        if(mode!=FIRST_WORKS)probe.timeout_addr="31.13.72.53";
        probe.host=host;probe.response="HTTP/1.1 404 Not Found\r\n\r\n";
        probe.fail_auth=mode==BAD_TLS;probe.chunk=128;
        head_clock=0;read_ms=0;capture_calls=0;
        d2k_dns_result res={0};
        lookup(&req,&ranges,&res,0x51);
        T(res.generation==req.generation);
        T(res.count==(mode==DIFFERENT || mode==FIRST_WORKS || mode==BAD_TLS));
        T(capture_calls==(mode==FIRST_WORKS?1:mode==DIFFERENT || mode==BAD_TLS?2:4));
        T(probe.opens==(mode==DIFFERENT || mode==BAD_TLS?2:1));
        if(res.count){
            T(!probe.writes && !probe.handshakes && !probe.releases && probe.mark==0x51);
            T(d2k_dns_meta_answer(&j,req.generation,res.wire,res.len,0,&ranges));
            T(j.count==1 && !memcmp(j.choices[0].ip,res.verified[0].ip,4));
            T(!memcmp(res.verified[0].ip,mode==FIRST_WORKS?first:second,4));
        }
    }
}
/* Both recursive endpoints returned only the failed region. The same
 * original HTTPS name gave a complete 204 on the service's shared edge. */
static void test_regional_return(void) {
    const char *host="scontent-arn2-1.cdninstagram.com";
    const uint8_t shared[]={57,144,252,192};
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    enum { WORKS, FAIL_CERT, GENERIC_404, STALE_ORIGIN, WRONG_REGION,
           OUTSIDE, WRONG_ID, WRONG_ECS, SAME_FAIL, NATIVE_OK, PROTECTED_EDGE, LAST };
    for(int mode=WORKS;mode<LAST;mode++){
        d2k_dns_lookup req={.generation=76,.meta=1,.width=4,.port=443,.failed={31,13,72,53}};
        req.protected_service=mode==PROTECTED_EDGE;
        d2k_dns_refresh j;
        const char *name=mode==WRONG_REGION?"scontent-arn.cdninstagram.com":host;
        req.len=d2k_dns_begin(1,&j,name,req.failed,4,443,req.generation,612,req.query,sizeof req.query);
        uint8_t q[D2K_DNS_ECS_MAX];char encoded[420];
        size_t len=d2k_dns_begin(1,&j,"scontent.cdninstagram.com",req.failed,4,443,
                                req.generation,613,q,sizeof q);
        T(len && d2k_dns_base64url(q,len,encoded));
        snprintf(regional_url,sizeof regional_url,"https://dns.google/dns-query?dns=%s",encoded);
        for(int p=0;p<2;p++){
            pin_response(p,req.query,req.len,mode==NATIVE_OK?shared:req.failed,mode==STALE_ORIGIN?0:17);
            pin_response(p+2,q,len,mode==SAME_FAIL?req.failed:shared,26);
            if(mode==OUTSIDE)pin_reply[p+2][len-22+12]=8;
            if(mode==WRONG_ID)pin_reply[p+2][1]^=1;
            if(mode==WRONG_ECS)pin_reply[p+2][pin_size[p+2]-1]^=1;
        }
        memset(&probe,0,sizeof probe);
        probe.host=name;probe.addr="57.144.252.192";probe.fail_auth=mode==FAIL_CERT;
        probe.response=mode==GENERIC_404?"HTTP/1.1 404 Not Found\r\n\r\n":"HTTP/1.1 204 No Content\r\n\r\n";
        probe.chunk=7;
        head_clock=0;read_ms=0;capture_calls=0;
        d2k_dns_result res={0};
        lookup(&req,&ranges,&res,0x51);
        T(res.generation==req.generation && res.count==(mode==WORKS || mode==NATIVE_OK));
        T(probe.opens==(mode==WORKS || mode==NATIVE_OK || mode==FAIL_CERT || mode==GENERIC_404));
        if(res.count)T(!memcmp(res.verified[0].ip,shared,4) && probe.writes==(mode!=NATIVE_OK) && probe.mark==0x51);
        if(mode==WORKS){
            T(capture_calls==3 && res.original_len==pin_size[0]);
            T(d2k_dns_worker_start(&req,&j));
            T(!d2k_dns_region_answer(&j,req.generation+1,res.wire,res.len,res.original_len,7,&ranges));
            T(!d2k_dns_region_answer(&j,req.generation,res.wire,res.len,res.original_len+1,7,&ranges));
            T(d2k_dns_region_answer(&j,req.generation,res.wire,res.len,res.original_len,7,&ranges));
            T(j.count==1 && j.choices[0].until==24 && !j.canonical[0] && !strcmp(j.name,name));
            T(!d2k_dns_refresh_confirm(&j,j.generation,"scontent.cdninstagram.com",shared,10,37));
        }
        if(mode==NATIVE_OK)T(capture_calls==1);
        if(mode==STALE_ORIGIN || mode==PROTECTED_EDGE)T(capture_calls==2);
        if(mode==WRONG_REGION)T(capture_calls==4 && !probe.opens);
    }
    regional_url[0]=0;
}

static void regional_owner(d2k_dns_runtime *r,int fd,int u) {
    const char *host="scontent-hel3-1.cdninstagram.com";
    const char *edge="scontent.cdninstagram.com";
    uint8_t q[512],answer[512],ip[4]={57,144,252,192};
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    enum { LIVE, PROTECTED_BASE, BAD_ORIGIN, BAD_EDGE, UNPROVED, EXPIRED, LAST };
    for(int mode=LIVE;mode<LAST;mode++){
        int ms=7000000+mode*50000;
        T(d2k_dns_runtime_scope(r,mode==PROTECTED_BASE?"scontent.cdninstagram.com\n":"other.example\n"));
        d2k_dns_pending *p=d2k_dns_runtime_queue(r);
        d2k_dns_pending_failed(p,host,"157.240.205.63",443);
        d2k_dns_lookup req;
        pump(r,fd,ms);T(read(fd,&req,sizeof req)==sizeof req);
        T(req.protected_service==(mode==PROTECTED_BASE));
        d2k_dns_refresh j;
        T(d2k_dns_worker_start(&req,&j));
        pin_response(0,req.query,req.len,req.failed,19);
        size_t n=d2k_dns_region_start(&j,pin_reply[0],pin_size[0],&ranges,q,sizeof q);
        T(n>22);
        pin_response(1,q,n,ip,8);
        d2k_dns_result res={.generation=req.generation,.count=1};
        res.original_len=(uint16_t)pin_size[0];
        res.len=(uint16_t)(pin_size[0]+pin_size[1]);
        memcpy(res.wire,pin_reply[0],pin_size[0]);
        memcpy(res.wire+pin_size[0],pin_reply[1],pin_size[1]);
        memcpy(res.verified[0].ip,ip,4);res.verified[0].lifetime=30;
        if(mode==BAD_ORIGIN)res.wire[1]^=1;
        if(mode==BAD_EDGE)res.wire[res.len-1]^=1;
        if(mode==UNPROVED)res.verified[0].ip[3]++;
        T(write(fd,&res,sizeof res)==sizeof res);
        int elapsed=mode==EXPIRED?8000:1000;
        step(r,ms+elapsed);
        T(d2k_dns_runtime_lease(r,ms+elapsed)==(mode==LIVE?7u:0u));
        n=d2k_dns_question(edge,1,99,q,sizeof q);
        T(!d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+1));
        if(mode!=LIVE)continue;
        n=d2k_dns_question(host,1,99,q,sizeof q);
        T(write(u,q,n)==(ssize_t)n);
        pump(r,u,ms+elapsed);
        T(read(u,answer,sizeof answer)==(ssize_t)n+16);
        T(answer[n+9]==7 && !memcmp(answer+n+12,ip,4));
        T(!d2k_dns_pending_reply(p,q,n,answer,sizeof answer,ms/1000+8));
    }
    puts("regional: two ECS answers, original name and 204, TTL, policy, expiry, isolation OK");
}
static void test_marked_head(void) {
    const char *name="scontent-fallback.cdninstagram.com",*addr="192.0.2.1";
    const char *ok="HTTP/1.1 204 No Content\r\n\r\n";
    const char *api="graph.instagram.com";
    const char *oauth="HTTP/1.1 400 Bad Request\r\nContent-Type: application/json; charset=UTF-8\r\n"
                      "WWW-Authenticate: OAuth \"api\"\r\nContent-Length: 144\r\n\r\n";
    check_head(api,addr,oauth,1,0x51,0,0,1);
    check_head(api,"2001:db8::1","HTTP/1.1 400 Bad Request\r\nwww-authenticate: OAuth\r\n"
               "content-type: application/json\r\n\r\n",2,0x51,0,0,1);
    check_head("graph.instagram.com.example",addr,oauth,1024,0x51,0,0,0);
    check_head(api,addr,oauth,512,0x51,0,1,0);
    check_head(api,addr,"HTTP/1.1 400 Bad Request\r\n\r\n",512,0x51,0,0,0);
    check_head(api,addr,"HTTP/1.1 400 Bad Request\r\nContent-Type: text/html\r\n"
               "WWW-Authenticate: OAuth\r\n\r\n",5,0x51,0,0,0);
    check_head(api,addr,"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
               "WWW-Authenticate: OAuth2\r\n\r\n",5,0x51,0,0,0);
    check_head(api,addr,"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
               "WWW-Authenticate: OAuth\r\n",3,0x51,0,0,0);
    check_head(api,addr,"HTTP/1.1 103 Early Hints\r\nWWW-Authenticate: OAuth\r\n\r\n"
               "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n",4,0x51,0,0,0);
    check_head(api,addr,"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n"
               "Content-Type: text/html\r\nWWW-Authenticate: OAuth\r\n\r\n",3,0x51,0,0,0);
    check_head(name,addr,ok,1,0x713,0,0,1);
    check_head(name,"2001:db8::1","HTTP/1.1 103 Hints\r\n\r\nHTTP/1.1 404 Not Found\r\nContent-Length: 500\r\n\r\n",3,0x51,0,0,1);
    check_head("other.example",addr,"HTTP/1.1 404 Not Found\r\n\r\n",512,0x51,0,0,0);
    check_head(name,addr,"HTTP/1.1 204 OK\r\nX: y\r\n",1,0x51,0,0,0);
    check_head(name,addr,"HTTP/1.1 2040 Invalid\r\n\r\n",512,0x51,0,0,0);
    check_head(name,addr,ok,512,0,0,0,0);
    check_head(name,addr,ok,512,0x51,1,0,0);
    check_head(name,addr,ok,512,0x51,0,1,0);
    read_ms=1300;
    check_head(name,addr,ok,17,0x51,0,0,0);
    read_ms=0;
    char *oversize=malloc(D2K_VERIFY_HEADER_LIMIT+8);
    T(oversize);
    const char prefix[]="HTTP/1.1 204 OK\r\nX: ";
    memset(oversize,'a',D2K_VERIFY_HEADER_LIMIT);
    memcpy(oversize,prefix,sizeof prefix-1);
    memcpy(oversize+D2K_VERIFY_HEADER_LIMIT,"\r\n\r\n",5);
    check_head(name,addr,oversize,2048,0x51,0,0,0);
    free(oversize);
}

static void test_capture(void) {
    char *args[]={"/bin/echo","dns",NULL},buf[8];
    capture_mode=-1;
    T(!capture(args,buf,sizeof buf));
    for(capture_mode=0;capture_mode<=1;capture_mode++){
        memset(buf,0,sizeof buf);
        T(capture(args,buf,sizeof buf)==4 && !memcmp(buf,"dns\n",4));
        for(int i=0;i<2;i++)
            T(fcntl(capture_fds[i],F_GETFD)<0 && errno==EBADF);
    }
    capture_mode=0;
}

static void remembered_families(void) {
    const char *name="graph.instagram.com",*trial="chat.cdn.whatsapp.net";
    const uint64_t line[2]={31,47};
    int pair[2],notify[2];
    T(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair) && pipe(notify)>=0);
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,53);
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    uint8_t q[512],b[512];
    const uint8_t rr[]={192,12,0,28,0,1,0,0,0,60,0,16,42,3,40,128,0,0,0,0,0,0,0,0,0,0,0,2};
    for(int i=0;i<2;i++){
        int now=i?53000:1000;
        d2k_dns_pending_failed(p,i?name:trial,"2a03:2880::1",i?443:5222);
        pump(r,pair[1],now);
        d2k_dns_lookup req;
        T(read(pair[1],&req,sizeof req)==sizeof req && req.width==16 && req.port==(i?443:5222));
        d2k_dns_result res={.generation=req.generation,.count=1,.len=req.len+sizeof rr};
        size_t n=req.len-22;
        memcpy(res.wire,req.query,n);
        res.wire[2]=0x81;res.wire[3]=0x80;res.wire[7]=1;
        memcpy(res.wire+n,rr,sizeof rr);
        memcpy(res.wire+n+sizeof rr,req.query+n,22);
        res.verified[0].lifetime=i?30:60;
        memcpy(res.verified[0].ip,rr+12,16);
        T(write(pair[1],&res,sizeof res)==sizeof res);
        step(r,now);
        if(!i){
            T(d2k_dns_runtime_lease(r,52000)==9);
            T(d2k_dns_runtime_notify(r,notify[1],52000));
            T(readable(notify[0]) && read(notify[0],b,sizeof b)==2 && !memcmp(b,"9\n",2));
        }
    }
    /* A short lease is still valid, but it would expire before our
     * first 15 s renewal tick. Extend it as soon as the choice is saved. */
    T(d2k_dns_runtime_notify(r,notify[1],53000));
    T(readable(notify[0]) && read(notify[0],b,sizeof b)==3 && !memcmp(b,"30\n",3));
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    worker_address(r,pair[1],54000,192,1,1);
    size_t n=d2k_dns_question(trial,28,6,q,sizeof q);
    T(!d2k_dns_pending_reply(p,q,n,b,sizeof b,3600));
    n=d2k_dns_question(name,1,7,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,b,sizeof b,3600)==n+16 && b[n+15]==192);
    d2k_dns_pending_failed(p,name,"57.144.252.192",443);
    T(!d2k_dns_pending_reply(p,q,n,b,sizeof b,3600));
    n=d2k_dns_question(name,28,8,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,b,sizeof b,3600)==n+28 && !memcmp(b+n+12,rr+12,16));
    d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(notify[0]);close(notify[1]);
}

static void remembered_native(d2k_dns_runtime *r,int native,int client,int now) {
    struct sockaddr_in from;
    socklen_t size=sizeof from;
    uint8_t q[512],b[512];
    /* Even a DNSSEC question for the selected hostname must
     * keep its original bytes, as must an unrelated ordinary question. */
    for(int signed_query=0;signed_query<2;signed_query++){
        size_t n=d2k_dns_question(signed_query?"graph.instagram.com":"unrelated.example",1,41,q,sizeof q);
        if(signed_query){
            const uint8_t dnssec[]={0,0,41,4,208,0,0,128,0,0,0};
            q[11]=1;memcpy(q+n,dnssec,sizeof dnssec);n+=sizeof dnssec;
        }
        T(write(client,q,n)==(ssize_t)n);
        pump(r,native,now);
        T(recvfrom(native,b,sizeof b,0,(struct sockaddr *)&from,&size)==(ssize_t)n && !memcmp(b,q,n));
        q[2]=0x81;q[3]=0x83;
        T(sendto(native,q,n,0,(struct sockaddr *)&from,size)==(ssize_t)n);
        pump(r,client,now);
        T(read(client,b,sizeof b)==(ssize_t)n && !memcmp(b,q,n));
    }
}

/* The same line already has one measured Instagram replacement.
 * A sibling name needs its own DNS answer, with no TLS/QUIC verdict. */
static void first_ig_question(void) {
    const uint64_t line[2]={31,0};
    struct sockaddr_in addr=loop(0),peer;
    socklen_t size=sizeof peer;
    int native=listener(SOCK_DGRAM,&addr),pair[2];
    T(native>=0 && !socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,ntohs(addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") && d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_allowed=retry_calls=0;
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,0);
    int u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    uint8_t q[512],a[512];
    size_t n=d2k_dns_question("www.instagram.com",1,0x1357,q,sizeof q);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,native,165000);
    T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&size)==(ssize_t)n);
    a[2]=0x81;a[3]=0x80;a[7]=1;
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,51,0,4,157,240,205,174};
    memcpy(a+n,rr,16);
    T(sendto(native,a,n+16,0,(struct sockaddr *)&peer,size)==(ssize_t)n+16);
    step(r,165001);
    T(!readable(u) && !retry_calls);
    worker_replacement(r,pair[1],165002,34,1,0,rr+12);
    pump(r,u,165003);
    T(read(u,a,sizeof a)==(ssize_t)n+16 && a[0]==0x13 && a[1]==0x57 &&
      !memcmp(a+n+12,(uint8_t[]){57,144,252,34},4));
    T(write(u,q,n)==(ssize_t)n);pump(r,u,865000);
    T(read(u,a,sizeof a)==(ssize_t)n+16 && a[n+15]==34 &&
      !readable(native) && !readable(pair[1]) && !retry_calls);
    /* Cold discovery can never authorize a different DNS owner. */
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    const char *regional="scontent-hel3-1.cdninstagram.com";
    T(!d2k_dns_pending_discover(p,"graph.facebook.com",rr+12,&ranges));
    T(!d2k_dns_pending_discover(p,regional,(uint8_t[]){8,8,8,8},&ranges));
    T(!d2k_dns_pending_discover(p,"www.instagram.com",rr+12,&ranges));
    uint64_t gen=d2k_dns_pending_discover(p,regional,rr+12,&ranges);
    T(gen && gen==d2k_dns_pending_discover(p,regional,rr+12,&ranges));
    d2k_dns_lookup req;
    pump(r,pair[1],865001);
    T(read(pair[1],&req,sizeof req)==sizeof req && req.generation==gen && req.protected_service);
    d2k_dns_pending_reset(p);
    T(!d2k_dns_pending_discover(p,regional,rr+12,&ranges));
    close(u);d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(native);
    puts("First question on affected line: independent selection and reuse OK");
}
/* The Mac first asked for an AAAA, also using the terminal name alone.
 * A usable local A must not compete with a stale, native AAAA. */
static void dual_stack_address(void) {
    const uint64_t line[2]={31,32};
    struct sockaddr_in addr=loop(0),peer;
    socklen_t size=sizeof peer;
    int native=listener(SOCK_DGRAM,&addr),pair[2];
    T(native>=0 && !socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,ntohs(addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") && d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_allowed=retry_calls=0;
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,1);
    int u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    enum { DIRECT, ALIAS, CHAIN, OTHER, SIGNED, PRIVATE, TWO, EXPIRED, REMOVED, LIMIT6 };
    for(int m=0;m<LIMIT6;m++){
        const char *name=m==ALIAS?"instagram.c10r.instagram.com":m==OTHER?"other.example.com":"i.instagram.com";
        if(m==REMOVED)d2k_dns_pending_failed(p,name,"57.144.252.192",443);
        int now=10000+m*1000;
        uint8_t q[512],a[512],out[512];
        size_t n=d2k_dns_question(name,28,0x3210+m,q,sizeof q);
        T(write(u,q,n)==(ssize_t)n);
        pump(r,native,now);
        T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&size)==(ssize_t)n);
        a[2]=0x81;a[3]=m==SIGNED?0xa0:0x80;a[7]=m==CHAIN || m==TWO?2:1;
        uint8_t rr[]={192,12,0,28,0,1,0,0,0,60,0,16,42,3,40,128,242,19,0,202,250,206,176,12,0,0,67,254};
        size_t off=n;
        if(m==CHAIN){
            memcpy(a+off,graph_cname,sizeof graph_cname);
            a[off+sizeof graph_cname-1]=(uint8_t)(13+q[12]);
            rr[1]=(uint8_t)(off+12);off+=sizeof graph_cname;
        }
        if(m==PRIVATE)rr[12]=0xfd;
        if(m==EXPIRED)rr[9]=0;
        if(m==TWO){memcpy(a+off,rr,sizeof rr);off+=sizeof rr;rr[27]--;}
        memcpy(a+off,rr,sizeof rr);off+=sizeof rr;
        T(sendto(native,a,off,0,(struct sockaddr *)&peer,size)==(ssize_t)off);
        pump(r,u,now+1);
        ssize_t len=read(u,out,sizeof out);
        if(m<=CHAIN){
            T(len==(ssize_t)n && out[0]==q[0] && out[1]==q[1] && out[2]==0x81 && out[3]==0x80 &&
              !out[6] && !out[7] && !out[9] && !memcmp(out+12,q+12,n-12));
            n=d2k_dns_question(name,1,0x1900,q,sizeof q);
            T(d2k_dns_pending_reply(p,q,n,out,sizeof out,now/1000)==n+16 && out[n+15]==192);
        }else T(len==(ssize_t)off && !memcmp(out,a,off));
        T(!retry_calls);
    }
    close(u);d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(native);
    puts("Dual stack: selected A, terminal, CNAME, scope and native AAAA recovery OK");
}

/* Field: the very first AAAA for instagram.com was cached before the
 * client's first separate A question had finished. No fabricated IPv4. */
static void first_aaaa(void) {
    const uint64_t line[2]={31,32};
    struct sockaddr_in addr=loop(0),peer;
    socklen_t size=sizeof peer;
    int native=listener(SOCK_DGRAM,&addr),pair[2];
    T(native>=0 && !socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,ntohs(addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") && d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_allowed=retry_calls=0;
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,1);
    int u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    int other=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    enum { TIMEOUT4, FOREIGN, UNPROVED, BOTH, END };
    for(int mode=0;mode<END;mode++){
        int now=25000+mode*10000;
        uint8_t q[512],a[512],out[512],v4[512];
        size_t n=d2k_dns_question("instagram.com",28,0x5621+mode,q,sizeof q);
        T(write(u,q,n)==(ssize_t)n);
        pump(r,native,now);
        T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&size)==(ssize_t)n);
        a[2]=0x81;a[3]=0x80;a[7]=1;
        const uint8_t rr[]={192,12,0,28,0,1,0,0,0,60,0,16,42,3,40,128,242,19,0,228,250,206,176,12,0,0,68,32};
        memcpy(a+n,rr,sizeof rr);
        T(sendto(native,a,n+28,0,(struct sockaddr *)&peer,size)==(ssize_t)n+28);
        step(r,now+1);
        T(!readable(u));
        pump(r,native,now+2);
        T(recvfrom(native,v4,sizeof v4,0,(struct sockaddr *)&peer,&size)==(ssize_t)n);
        T(v4[n-3]==1 && !memcmp(v4+12,q+12,n-16));
        if(mode==TIMEOUT4)step(r,now+4000);
        else {
            const uint8_t rr4[]={192,12,0,1,0,1,0,0,0,54,0,4,157,240,205,174};
            if(mode==FOREIGN)v4[13]^=1;
            v4[2]=0x81;v4[3]=0x80;v4[7]=1;
            memcpy(v4+n,rr4,16);
            T(sendto(native,v4,n+16,0,(struct sockaddr *)&peer,size)==(ssize_t)n+16);
            if(mode==BOTH){
                uint8_t simultaneous[512];
                size_t len=d2k_dns_question("instagram.com",1,0x5162,simultaneous,sizeof simultaneous);
                T(write(other,simultaneous,len)==(ssize_t)len);
                pump(r,native,now+3);
                T(recvfrom(native,simultaneous,sizeof simultaneous,0,(struct sockaddr *)&peer,&size)==(ssize_t)len);
                simultaneous[2]=0x81;simultaneous[3]=0x80;simultaneous[7]=1;
                memcpy(simultaneous+len,rr4,16);
                T(sendto(native,simultaneous,len+16,0,(struct sockaddr *)&peer,size)==(ssize_t)len+16);
                step(r,now+4);
                T(!readable(other) && !readable(u));
            }
            if(mode!=FOREIGN)worker_replacement(r,pair[1],now+5,34,mode==BOTH,0,rr4+12);
        }
        pump(r,u,now+(mode==TIMEOUT4?4001:6));
        ssize_t len=read(u,out,sizeof out);
        if(mode!=BOTH)T(len==(ssize_t)n+28 && !memcmp(out,a,n+28));
        else {
            T(len==(ssize_t)n && !out[7] && out[1]==q[1] && out[n-3]==28);
            T(readable(other) && read(other,out,sizeof out)==(ssize_t)n+16 &&
              out[0]==0x51 && out[1]==0x62 && out[n+15]==34);
            n=d2k_dns_question("instagram.com",1,0x9abc,q,sizeof q);
            T(d2k_dns_pending_reply(p,q,n,out,sizeof out,now/1000)==n+16 && out[n+15]==34);
        }
        T(!retry_calls && !readable(pair[1]));
    }
    close(other);close(u);d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(native);
    puts("First AAAA: verified companion A, timeout and native fallback OK");
}
static void remembered_waiter(void) {
    const char *name="graph.instagram.com";
    const uint64_t line[2]={31,0};
    struct sockaddr_in bind_addr=loop(0),peer;
    socklen_t size=sizeof peer;
    int native=listener(SOCK_DGRAM,&bind_addr),pair[2];
    T(native>=0 && !socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,ntohs(bind_addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_runtime_on_retry(r,retry_graph,graph_dead,p);
    retry_allowed=1;retry_held=0;
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,0);
    /* First endpoint is being replaced; a second failed endpoint for the
     * same name acquires a waiter under a different generation. */
    d2k_dns_pending_failed(p,name,"57.144.222.192",443);
    pump(r,pair[1],165000);
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    int u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    uint8_t q[512],a[512];
    size_t n=d2k_dns_question(name,1,0x5678,q,sizeof q);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,native,165001);
    T(recvfrom(native,a,sizeof a,0,(struct sockaddr *)&peer,&size)==(ssize_t)n);
    a[2]=0x81;a[3]=0x80;a[7]=1;
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,157,240,205,63};
    memcpy(a+n,rr,sizeof rr);
    T(sendto(native,a,n+16,0,(struct sockaddr *)&peer,size)==(ssize_t)n+16);
    step(r,165002);
    T(!readable(u));
    worker_address(r,pair[1],165003,197,1,0);
    step(r,165004);
    T(readable(u));
    T(read(u,a,sizeof a)==(ssize_t)n+16 && a[0]==0x56 && a[1]==0x78 &&
      !memcmp(a+n+12,(uint8_t[]){57,144,252,197},4));
    T(!readable(pair[1]));
    retry_allowed=0;
    close(u);d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(native);
}

static void remembered_race(void) {
    const char *name="graph.instagram.com";
    const uint64_t line[2]={31,0};
    int pair[2];
    T(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,53);
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    pump(r,pair[1],1000);
    /* The older lookup's candidate has itself failed since dispatch. */
    d2k_dns_pending_failed(p,name,"57.144.252.192",443);
    worker_address(r,pair[1],1010,192,1,1);
    uint8_t q[512],a[512],ip[]={57,144,252,192};
    size_t n=d2k_dns_question(name,1,7,q,sizeof q);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,1));
    worker_replacement(r,pair[1],1020,199,1,1,ip);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,100000)==n+16 && a[n+15]==199);
    /* An outstanding negative cannot follow the client onto another WAN. */
    d2k_dns_pending_syn_failed(p,name,"57.144.252.199",443);
    pump(r,pair[1],1030);
    d2k_dns_lookup req;
    T(read(pair[1],&req,sizeof req)==sizeof req && req.check_selected);
    d2k_dns_runtime_network(r,(uint64_t[]){99,0},NULL);
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    worker_address(r,pair[1],1040,199,1,1);
    d2k_dns_result late={.generation=req.generation,.selected_failed=1};
    T(write(pair[1],&late,sizeof late)==sizeof late);
    step(r,1050);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,100000)==n+16 && a[n+15]==199);
    T(!readable(pair[1]));
    /* Losing the worker must not let an address follow us onto a new WAN. */
    struct pollfd f[D2K_DNS_FDS]={0};
    f[D2K_DNS_FDS-1].revents=POLLERR;
    d2k_dns_runtime_dispatch(r,f,1060);
    d2k_dns_runtime_network(r,line,NULL);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,100000));
    d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);
}

static void remembered_alias(int equal) {
    const uint64_t line[2]={31,0};
    const char *alias="instagram.c10r.instagram.com";
    int pair[2];
    T(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,53);
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,"graph.instagram.com","157.240.205.63",443);
    d2k_dns_pending_failed(p,"i.instagram.com","157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,1);
    worker_address(r,pair[1],2000,equal?192:195,1,1);
    uint8_t q[512],a[512];
    size_t n=d2k_dns_question(alias,1,7,q,sizeof q);
    size_t answer=d2k_dns_pending_reply(p,q,n,a,sizeof a,100000);
    if(equal)T(answer==n+16 && a[n+15]==192);
    else T(!answer);
    /* No HTTPS experiment on an ambiguous terminal, even when the two
     * owners had returned identical addresses. */
    d2k_dns_pending_syn_failed(p,alias,"57.144.252.192",443);
    step(r,100000000);
    T(!readable(pair[1]));
    n=d2k_dns_question("graph.instagram.com",1,8,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,100000)==n+16 && a[n+15]==192);
    n=d2k_dns_question("i.instagram.com",1,9,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,100000)==n+16 && a[n+15]==(equal?192:195));
    n=d2k_dns_question("i.instagram.com",28,10,q,sizeof q);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,100000));
    d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);
}

/* A stalled SYN never reaches the named TLS failure path. Only an
 * independent failure to open this same endpoint can retire the choice. */
static void remembered_syn(void) {
    const char *name="graph.instagram.com",*addr="57.144.252.192";
    const uint64_t line[2]={31,0};
    int pair[2];
    d2k_meta_ranges ranges;
    T(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,53);
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt") &&
      d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,NULL);
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,1);
    uint8_t q[512],a[512],ip[]={57,144,252,192};
    size_t n=d2k_dns_question(name,1,67,q,sizeof q);
    for(int i=0;i<3;i++){
        int now=50000*(i+1);
        const char *question=i==1?"instagram.c10r.instagram.com":name;
        d2k_dns_pending_syn_failed(p,question,addr,443);
        d2k_dns_pending_syn_failed(p,question,addr,443);
        T(d2k_dns_pending_reply(p,q,n,a,sizeof a,now/1000)==n+16);
        step(r,now);
        T(readable(pair[1]));
        d2k_dns_lookup req;
        d2k_dns_result res={0};
        T(read(pair[1],&req,sizeof req)==sizeof req && !memcmp(req.failed,ip,4));
        memset(&probe,0,sizeof probe);probe.addr=addr;
        probe.fail_mark=i==1;
        probe.timeout_addr=i==2?addr:NULL;
        capture_calls=0;
        lookup(&req,&ranges,&res,0x51);
        T(!capture_calls && probe.opens==1 && !probe.handshakes);
        T(write(pair[1],&res,sizeof res)==sizeof res);
        step(r,now+1);
        size_t reply=d2k_dns_pending_reply(p,q,n,a,sizeof a,now/1000);
        if(i==2)T(!reply);
        else T(reply==n+16 && !memcmp(a+n+12,ip,4));
    }
    worker_replacement(r,pair[1],150002,199,1,1,ip);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,151)==n+16 && a[n+15]==199);
    memset(&probe,0,sizeof probe);
    d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);
}

/* The first real question can arrive long after the client and DNS clocks
 * have expired. Neither a lease renewal nor the native resolver should be
 * involved in answering it once the controller knows a working address. */
static void remembered_address(void) {
    const char *name="graph.instagram.com";
    char dir[]="/tmp/d2k-ecs.XXXXXX",catalog[96],state[96],saved[128];
    T(mkdtemp(dir));
    snprintf(catalog,sizeof catalog,"%s/catalog.json",dir);
    snprintf(state,sizeof state,"%s/measurements",dir);
    snprintf(saved,sizeof saved,"%s/ecs.v1",state);
    struct sockaddr_in bind_addr=loop(0);
    int native=listener(SOCK_DGRAM,&bind_addr),pair[2];
    T(native>=0 && !socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    d2k_dns_runtime *r=d2k_dns_runtime_open(0,ntohs(bind_addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    const uint64_t line[2]={17,23};
    d2k_dns_runtime_network(r,line,catalog);
    T(access(state,F_OK)!=0);
    int u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    d2k_dns_pending *p=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    worker_address(r,pair[1],1000,192,1,1);
    uint8_t q[512],a[512],want[]={57,144,252,192};
    size_t n=d2k_dns_question(name,1,0x1234,q,sizeof q);
    struct stat initial,after;
    T(!stat(saved,&initial) && (initial.st_mode&077)==0);
    int notify[2];
    char msg[16];
    /* Zig/musl on MIPS can return the first descriptor on success. */
    T(pipe(notify)>=0 && d2k_dns_runtime_notify(r,notify[1],1000));
    T(readable(notify[0]) && read(notify[0],msg,sizeof msg)==3 && !memcmp(msg,"30\n",3));
    T(d2k_dns_runtime_notify(r,notify[1],2000) && !readable(notify[0]));
    T(n && d2k_dns_pending_reply(p,q,n,a,sizeof a,2)==n+16 &&
      !memcmp(a+n+12,want,4));
    step(r,16000);
    T(!readable(pair[1]));
    T(d2k_dns_runtime_notify(r,notify[1],16000));
    T(readable(notify[0]) && read(notify[0],msg,sizeof msg)==3 && !memcmp(msg,"30\n",3));
    int later=7*86400*1000;
    step(r,later);
    T(d2k_dns_runtime_lease(r,later)>0);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,u,later);
    T(read(u,a,sizeof a)==(ssize_t)n+16 && a[0]==0x12 && a[1]==0x34 &&
      a[7]==1 && a[n+9]>0 && a[n+9]<=30 && !memcmp(a+n+12,want,4));
    remembered_native(r,native,u,later);
    for(unsigned i=0;i<10000;i++){
        d2k_dns_runtime_network(r,line,catalog);
        T(d2k_dns_pending_reply(p,q,n,a,sizeof a,(uint64_t)i*86400)==n+16 &&
          a[n+9]<=30 && !memcmp(a+n+12,want,4));
    }
    T(!stat(saved,&after) && initial.st_ino==after.st_ino && initial.st_size==after.st_size);
    T(!readable(native) && !readable(pair[1]));
    /* Old negatives and an unrelated port must have no side effects. */
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    d2k_dns_pending_failed(p,name,"57.144.252.192",5222);
    step(r,later+1);
    T(!readable(pair[1]));
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,later/1000)==n+16 &&
      !memcmp(a+n+12,want,4));
    d2k_dns_pending_failed(p,"GRAPH.INSTAGRAM.COM.","57.144.252.192",443);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,later/1000));
    T(access(saved,F_OK)<0 && errno==ENOENT);
    T(d2k_dns_runtime_notify(r,notify[1],later+1));
    T(readable(notify[0]) && read(notify[0],msg,sizeof msg)==2 && !memcmp(msg,"0\n",2));
    close(notify[0]);close(notify[1]);
    worker_replacement(r,pair[1],later+2,198,0,1,want);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,later/1000));
    d2k_dns_pending_failed(p,name,"57.144.252.192",443);
    worker_replacement(r,pair[1],later+3,198,1,1,want);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,later/1000)==n+16 &&
      !memcmp(a+n+12,(uint8_t[]){57,144,252,198},4));
    d2k_dns_pending_failed(p,name,"57.144.252.192",443);
    step(r,later+4);
    T(!readable(pair[1]));
    close(u);d2k_dns_runtime_close(r);
    /* Recreate both the event loop and the cache with a fresh monotonic
     * clock. The first question after boot must not need an old negative. */
    r=d2k_dns_runtime_open(0,ntohs(bind_addr.sin_port));
    T(r && d2k_dns_runtime_scope(r,"") &&
      d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    d2k_dns_runtime_network(r,line,catalog);
    T(d2k_dns_runtime_lease(r,1)>0);
    /* The controller starts the helper after poll. An idle LAN must
     * not cost a maintenance tick before the rule can be installed. */
    struct pollfd f[D2K_DNS_FDS];
    int wait=3000;
    d2k_dns_runtime_prepare(r,f,1,&wait);
    T(wait==0);
    wait=3000;
    d2k_dns_runtime_prepare(r,f,1,&wait);
    T(wait==3000);
    u=client(SOCK_DGRAM,d2k_dns_runtime_port(r));
    T(write(u,q,n)==(ssize_t)n);
    pump(r,u,1);
    T(read(u,a,sizeof a)==(ssize_t)n+16 && !memcmp(a+n+12,(uint8_t[]){57,144,252,198},4));
    T(!readable(native) && !readable(pair[1]));
    p=d2k_dns_runtime_queue(r);
    n=d2k_dns_question("instagram.c10r.instagram.com",1,3,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,1000)==n+16 && a[n+15]==198);
    d2k_dns_runtime_network(r,(uint64_t[]){42,23},catalog);
    T(!d2k_dns_runtime_lease(r,2000) && !d2k_dns_pending_reply(p,q,n,a,sizeof a,1000));
    /* Using the same name elsewhere must not discard the old line's IP. */
    d2k_dns_pending_failed(p,name,"157.240.205.63",443);
    worker_address(r,pair[1],2200,196,1,1);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,1000)==n+16 && a[n+15]==196);
    d2k_dns_runtime_network(r,line,catalog);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,1000)==n+16 && a[n+15]==198);
    T(d2k_dns_runtime_scope(r,"Graph.Instagram.Com.\n"));
    d2k_dns_runtime_network(r,line,catalog);
    T(!d2k_dns_runtime_lease(r,3000) && !d2k_dns_pending_reply(p,q,n,a,sizeof a,1000));
    T(d2k_dns_runtime_scope(r,"instagram.c10r.instagram.com\n"));
    d2k_dns_runtime_network(r,line,catalog);
    T(!d2k_dns_pending_reply(p,q,n,a,sizeof a,1000));
    n=d2k_dns_question(name,1,4,q,sizeof q);
    T(d2k_dns_pending_reply(p,q,n,a,sizeof a,1000)==n+16 && a[n+15]==198);
    T(d2k_dns_runtime_scope(r,""));
    FILE *damaged=fopen(saved,"r+b");
    T(damaged && !fseek(damaged,-1,SEEK_END) && fputc(77,damaged)==77 && !fclose(damaged));
    d2k_dns_runtime_network(r,line,catalog);
    T(!d2k_dns_runtime_lease(r,3000) && !d2k_dns_pending_reply(p,q,n,a,sizeof a,1000));
    close(u);d2k_dns_runtime_close(r);close(pair[0]);close(pair[1]);close(native);
    T(!unlink(saved) && !rmdir(state) && !rmdir(dir));
    printf("ECS selected: 10000 hits, one snapshot (%lld B), no renewal, replacement, boot, WAN, policy OK\n",
           (long long)initial.st_size);
}

int main(void) {
    test_ecs_before_tls();
    first_ig_question();
    dual_stack_address();
    first_aaaa();
    remembered_address();
    remembered_syn();
    remembered_race();
    remembered_waiter();
    remembered_alias(1);
    remembered_alias(0);
    remembered_families();
    test_capture();
    test_marked_head();
    test_second_verified_address();
    test_regional_return();
    test_different_subnets();
    T(d2k_thumbnail_jpeg_tls("2001:4860:4830:600::","1.3",5));
    T(strstr(jpeg_cmd," -6 ") && strstr(jpeg_cmd,"'i.ytimg.com:443:[2001:4860:4830:600::]'"));
    T(!d2k_thumbnail_jpeg_tls("::1","1.3",5));
    T(!d2k_thumbnail_jpeg_tls("fe80::1","1.3",5));
    T(!d2k_thumbnail_jpeg_tls("2001:4860::1;true","1.3",5));
    T(d2k_thumbnail_jpeg_tls("142.251.146.6","1.2",5));
    T(strstr(jpeg_cmd," -4 ") && strstr(jpeg_cmd,"i.ytimg.com:443:142.251.146.6"));
    alarm(10);
    struct sockaddr_in a,peer; socklen_t plen=sizeof peer;
    /* A free ephemeral TCP port may already be in use by UDP or vice versa.
     * Pick another pair only for a port collision, within the test alarm. */
    int udp,tcp;
    do {
        a=loop(0);
        tcp=listener(SOCK_STREAM,&a);
        udp=listener(SOCK_DGRAM,&a);
        if(udp<0)close(tcp);
    } while(udp<0);
    uint16_t native=ntohs(a.sin_port);
    T(!d2k_dns_runtime_open(native,native));
    T(!d2k_dns_runtime_lan(0,0x08080808,24,"br0"));
    T(!d2k_dns_runtime_lan(0,0xc0a80101,0,"br0"));
    T(!d2k_dns_runtime_lan(0,0xc0a80101,24,"wan0"));
    d2k_dns_runtime *r;
    do {
        errno=0;
        r=d2k_dns_runtime_open(0,native);
    } while(!r && errno==EADDRINUSE);
    T(r);
    uint16_t port=d2k_dns_runtime_port(r);
    T(d2k_dns_runtime_scope(r,"other.example\n"));
    int u=client(SOCK_DGRAM,port),t=client(SOCK_STREAM,port);
    uint8_t packet[512]={0},b[512],*q=packet+2;
    size_t n=d2k_dns_question("i.instagram.com",1,29,q,510);packet[1]=(uint8_t)n;
    populate(r);
    T(write(t,packet,1)==1);
    step(r,3000);step(r,3000);
    int idle[D2K_DNS_CLIENTS-1];
    for(int i=0;i<D2K_DNS_CLIENTS-1;i++) {
        idle[i]=client(SOCK_STREAM,port);
        step(r,3000);
    }
    T(write(u,q,n)==(ssize_t)n);
    pump(r,u,3000);
    T(read(u,b,sizeof b)==(ssize_t)n+16 && b[7]==1 && b[n+9]==48);
    T(write(t,packet+1,n+1)==(ssize_t)n+1);
    pump(r,t,3100);
    T(recv(t,b,n+18,MSG_WAITALL)==(ssize_t)n+18 && b[1]==n+16 && b[9]==1);
    close(t);
    for(int i=0;i<D2K_DNS_CLIENTS-1;i++) close(idle[i]);
    step(r,3200);step(r,3200);
    /* A policy change discards cached answers. Even a newly populated
     * cache must defer to the protected host and excluded source. */
    T(d2k_dns_runtime_scope(r,"I.Instagram.COM.\n"));
    populate(r);
    T(write(u,q,n)==(ssize_t)n);
    pump(r,udp,4000);
    T(recvfrom(udp,b,sizeof b,0,(struct sockaddr *)&peer,&plen)==(ssize_t)n && !memcmp(q,b,n));
    b[2]=0x81;b[3]=0x83;b[1]^=1;
    T(sendto(udp,b,n,0,(struct sockaddr *)&peer,plen)==(ssize_t)n);
    step(r,4100);
    b[1]^=1;
    T(sendto(udp,b,n,0,(struct sockaddr *)&peer,plen)==(ssize_t)n);
    pump(r,u,4200);
    T(read(u,b,sizeof b)==(ssize_t)n && b[3]==0x83 && b[1]==29);
    T(d2k_dns_runtime_scope(r,"i.instagram.com"));
    populate(r);
    t=client(SOCK_STREAM,port);
    T(write(t,packet,n+2)==(ssize_t)n+2);
    pump(r,tcp,5000);
    int up=accept(tcp,NULL,NULL);T(up>=0);pump(r,up,5000);
    T(recv(up,b,n+2,MSG_WAITALL)==(ssize_t)n+2 && !memcmp(packet,b,n+2));
    b[4]=0x81;b[5]=0x80;
    T(write(up,b,1)==1);step(r,5100);T(write(up,b+1,n+1)==(ssize_t)n+1);
    pump(r,t,5200);
    T(recv(t,b,n+2,MSG_WAITALL)==(ssize_t)n+2 && b[4]==0x81 && b[5]==0x80);
    close(up);close(t);
    T(write(u,q,n)==(ssize_t)n);pump(r,udp,6000);
    step(r,12000);
    T(!d2k_dns_runtime_scope(r,NULL));
    T(!d2k_dns_runtime_scope(r,"*.instagram.com"));
    T(d2k_dns_runtime_scope(r,"i.instagram.com\n"));
    int pair[2];T(!socketpair(AF_UNIX,SOCK_DGRAM,0,pair));
    T(!d2k_dns_runtime_attach(r,udp,"../files/meta-ranges.txt"));
    T(d2k_dns_runtime_attach(r,pair[0],"../files/meta-ranges.txt"));
    close(pair[0]);
    d2k_dns_pending *owner=d2k_dns_runtime_queue(r);
    d2k_dns_pending_failed(owner,"i.instagram.com","57.144.244.192",443);
    step(r,12500);
    struct pollfd no_query={.fd=pair[1],.events=POLLIN};
    T(!poll(&no_query,1,0));
    /* A retired pin becomes eligible without a restart. Remaining names
     * must stay protected even on the same resolver socket. */
    char script[]="/tmp/d2k-scope.XXXXXX";
    int fd=mkstemp(script);
    const char output[]="echo manual.example\n";
    T(fd>=0 && write(fd,output,sizeof output-1)==(ssize_t)sizeof output-1);
    close(fd);
    T(d2k_dns_runtime_migrate(r,script));
    T(!d2k_dns_runtime_migrate(r,script));
    d2k_dns_pending_failed(owner,"manual.example","8.8.8.8",443);
    d2k_dns_pending_failed(owner,"i.instagram.com","57.144.244.192",443);
    d2k_dns_pending_failed(owner,"I.INSTAGRAM.COM.","57.144.244.192",443);
    pump(r,pair[1],13000);
    unlink(script);
    d2k_dns_lookup request;
    T(read(pair[1],&request,sizeof request)==sizeof request && request.meta && request.len==n+22);
    d2k_dns_result result={0};
    result.generation=request.generation;
    memcpy(result.wire,request.query,n);result.wire[2]=0x81;result.wire[3]=0x80;result.wire[7]=1;
    const uint8_t rr[]={192,12,0,1,0,1,0,0,0,60,0,4,57,144,34,192};
    memcpy(result.wire+n,rr,sizeof rr);
    memcpy(result.wire+n+sizeof rr,request.query+n,22);
    d2k_meta_ranges ranges;
    T(d2k_dns_meta_ranges_load(&ranges,"../files/meta-ranges.txt"));
    d2k_dns_result auto_result;
    T(!d2k_dns_worker_answer(&request,result.wire,n+sizeof rr+22,&ranges,verify,NULL,&auto_result));
    T(checks==1 && !auto_result.count);
    request.query[12]^=1;
    T(!d2k_dns_worker_answer(&request,result.wire,n+sizeof rr+22,&ranges,verify,r,&auto_result));
    T(checks==1);
    request.query[12]^=1;
    T(d2k_dns_worker_answer(&request,result.wire,n+sizeof rr+22,&ranges,verify,r,&auto_result));
    T(checks==2 && auto_result.count==1 && auto_result.verified[0].elapsed_ms==113);
    result.wire[1]^=1;
    d2k_dns_result mismatch;
    T(!d2k_dns_worker_answer(&request,result.wire,n+sizeof rr+22,&ranges,verify,r,&mismatch));
    T(checks==2);
    result=auto_result;


    T(write(pair[1],&result,sizeof result)==sizeof result);
    step(r,15000);
    T(d2k_dns_runtime_lease(r,15000)==28);
    /* An A question sent to the router via IPv6 shares the IPv4 cache. */
    T(d2k_dns_runtime_ipv6(r,NULL,"::1"));
    struct sockaddr_in6 dst6={0};
    dst6.sin6_family=AF_INET6;dst6.sin6_addr=in6addr_loopback;dst6.sin6_port=htons(port);
    int client6=socket(AF_INET6,SOCK_DGRAM,0);
    T(client6>=0 && !connect(client6,(struct sockaddr *)&dst6,sizeof dst6));
    T(write(client6,q,n)==(ssize_t)n);pump(r,client6,15000);
    T(read(client6,b,sizeof b)==(ssize_t)n+16 && !memcmp(b+n+12,rr+12,4));
    close(client6);
    client6=socket(AF_INET6,SOCK_STREAM,0);
    T(client6>=0 && !connect(client6,(struct sockaddr *)&dst6,sizeof dst6));
    uint8_t frame[514]={0};frame[1]=(uint8_t)n;memcpy(frame+2,q,n);
    T(write(client6,frame,n+2)==(ssize_t)n+2);pump(r,client6,15000);
    T(recv(client6,b,n+18,MSG_WAITALL)==(ssize_t)n+18 && !memcmp(b+n+14,rr+12,4));
    close(client6);
    for(int i=0;i<2;i++){
        int other=socket(AF_INET,SOCK_DGRAM,0);
        struct sockaddr_in src=loop(0),dst=loop(port);
#ifdef __linux__
        src.sin_addr.s_addr=htonl(0x7f000002+i);
#endif
        T(other>=0 && !bind(other,(struct sockaddr *)&src,sizeof src));
        T(!connect(other,(struct sockaddr *)&dst,sizeof dst));
        q[1]=(uint8_t)(30+i);
        T(write(other,q,n)==(ssize_t)n);pump(r,other,15000);
        T(read(other,b,sizeof b)==(ssize_t)n+16 && b[1]==q[1] &&
          !memcmp(b+n+12,rr+12,4));
        close(other);
        other=socket(AF_INET,SOCK_STREAM,0);
        T(other>=0 && !bind(other,(struct sockaddr *)&src,sizeof src));
        T(!connect(other,(struct sockaddr *)&dst,sizeof dst));
        T(write(other,packet,n+2)==(ssize_t)n+2);pump(r,other,15000);
        T(recv(other,b,n+18,MSG_WAITALL)==(ssize_t)n+18 && b[3]==q[1] &&
          !memcmp(b+n+14,rr+12,4));
        close(other);
    }
    q[1]=29;
    T(!poll(&no_query,1,0));
    int notify[2];T(pipe(notify)>=0);
    T(d2k_dns_runtime_notify(r,notify[1],15000));
    T(d2k_dns_runtime_notify(r,notify[1],15100));
    T(read(notify[0],b,sizeof b)==3 && !memcmp(b,"28\n",3));
    T(d2k_dns_pending_reply(owner,q,n,b,sizeof b,16)==n+16 && b[n+9]==27);
    /* An unavailable HTTPS backend returns a generation with no data.
     * The old result remains usable with its original expiration. */
    d2k_dns_pending_failed(owner,"i.instagram.com","57.144.244.192",443);
    step(r,15200);
    T(read(pair[1],&request,sizeof request)==sizeof request);
    d2k_dns_result empty={.generation=request.generation};
    T(write(pair[1],&empty,sizeof empty)==sizeof empty);
    step(r,15500);
    T(d2k_dns_pending_reply(owner,q,n,b,sizeof b,17)==n+16 && b[n+9]==26);
    /* A used lease must start refreshing even when the client caches its
     * answer until expiry. A transient failure allows one more attempt. */
    struct pollfd timer[D2K_DNS_FDS];int delay=60000;
    d2k_dns_runtime_prepare(r,timer,18000,&delay);
    T(delay>0 && delay<=11000);
    step(r,29000);
    T(poll(&no_query,1,0)==1);
    T(read(pair[1],&request,sizeof request)==sizeof request);
    empty.generation=request.generation;
    T(write(pair[1],&empty,sizeof empty)==sizeof empty);
    step(r,30000);
    step(r,34000);
    T(poll(&no_query,1,0)==1);
    T(read(pair[1],&request,sizeof request)==sizeof request);
    T(d2k_dns_pending_reply(owner,q,n,b,sizeof b,34)==n+16 && b[n+9]==9);
    T(d2k_dns_runtime_scope(r,"other.example"));
    T(write(pair[1],&result,sizeof result)==sizeof result);
    step(r,16000);
    T(!d2k_dns_runtime_lease(r,16000));
    T(d2k_dns_runtime_notify(r,notify[1],16000));
    T(read(notify[0],b,sizeof b)==2 && !memcmp(b,"0\n",2));
    close(notify[0]);close(notify[1]);
    T(!d2k_dns_pending_reply(owner,q,n,b,sizeof b,16));
    d2k_dns_pending_failed(owner,"i.instagram.com","57.144.244.192",443);
    step(r,17000); T(read(pair[1],&request,sizeof request)==sizeof request);
    step(r,40000);
    result.generation=request.generation;
    T(write(pair[1],&result,sizeof result)==sizeof result);step(r,41000);
    T(!d2k_dns_pending_reply(owner,q,n,b,sizeof b,41));
    /* A 60 s DNS trial must not exceed the helper's 30 s deadman. */
    d2k_dns_pending_failed(owner,"chat.cdn.whatsapp.net","2a03:2880::1",5222);
    step(r,42000);
    T(read(pair[1],&request,sizeof request)==sizeof request && request.port==5222 && request.width==16);
    size_t qlen=request.len-22;
    memset(&result,0,sizeof result);result.generation=request.generation;
    memcpy(result.wire,request.query,qlen);result.wire[2]=0x81;result.wire[3]=0x80;result.wire[7]=1;
    uint8_t aaaa[]={192,12,0,28,0,1,0,0,0,60,0,16,42,3,40,128,0,0,0,0,0,0,0,0,0,0,0,2};
    memcpy(result.wire+qlen,aaaa,sizeof aaaa);
    memcpy(result.wire+qlen+sizeof aaaa,request.query+qlen,22);
    result.len=request.len+sizeof aaaa;result.count=1;
    memcpy(result.verified[0].ip,aaaa+12,16);
    result.verified[0].lifetime=60;
    T(write(pair[1],&result,sizeof result)==sizeof result);step(r,43000);
    T(pipe(notify)>=0);
    T(d2k_dns_runtime_notify(r,notify[1],43000));
    T(read(notify[0],b,sizeof b)==3 && !memcmp(b,"30\n",3));
    T(d2k_dns_runtime_notify(r,notify[1],58000));
    T(read(notify[0],b,sizeof b)==3 && !memcmp(b,"30\n",3));
    T(d2k_dns_runtime_notify(r,notify[1],73000));
    T(read(notify[0],b,sizeof b)==3 && !memcmp(b,"29\n",3));
    /* A TCP-only trial on 5222 never starts a background address check. */
    step(r,93000);
    T(!poll(&no_query,1,0));
    T(!d2k_dns_runtime_lease(r,102000));
    close(notify[0]);close(notify[1]);
    late_client(r,pair[1],u,&ranges,DIRECT);
    late_client(r,pair[1],u,&ranges,COUNTDOWN);
    late_client(r,pair[1],u,&ranges,CANONICAL);
    late_client(r,pair[1],u,&ranges,PROTECTED);
    late_client(r,pair[1],u,&ranges,ACTIVE);
    late_client(r,pair[1],u,&ranges,UNRELATED);
    late_client(r,pair[1],u,&ranges,DURING);
    for(int mode=FRESH;mode<=REPEAT;mode++)idle_client(r,pair[1],u,udp,(enum idle_mode)mode);
    idle_client(r,pair[1],u,udp,PRIORITY);
    for(int i=DEADLINE;i<=FIRST_SIG;i++)delayed_alias(r,pair[1],u,udp,(enum alias_mode)i);
    puts("dns cold: first check, late result, native race, unproved, rotated, multiple and signed OK");
    for(int i=LINKED;i<=LINK_OFF;i++)terminal_client(r,pair[1],u,udp,(enum terminal_mode)i);
    puts("dns terminal A after idle: owner, timeout, removed link, recovery, isolation, passive OK");
    idle_tcp(r,pair[1],tcp,0);
    idle_tcp(r,pair[1],tcp,1);
    idle_tcp(r,pair[1],tcp,2);
    puts("dns waiting: queued client first, TTL CNAME 3594 + A 54 -> 0, recovery, TCP and UDP OK");
    puts("dns idle 164s: fresh, unverified, timeout, recovered, new IP, protected, reset OK");
    inactive_client(r,pair[1],u);
    regional_owner(r,pair[1],u);
    source_owner(r,pair[1]);
    close(pair[1]);
    d2k_dns_runtime_close(r);
    close(u);
    int direct=client(SOCK_DGRAM,native);
    T(write(direct,q,n)==(ssize_t)n);
    T(read(udp,b,sizeof b)==(ssize_t)n);
    close(direct);close(tcp);close(udp);
    puts("dns_runtime OK");
}
