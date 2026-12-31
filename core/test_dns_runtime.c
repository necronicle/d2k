/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _POSIX_C_SOURCE 200809L
#include "d2k_dns_runtime.h"
#include "d2k_dns_message.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
enum late_case { DIRECT, COUNTDOWN, CANONICAL, PROTECTED };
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
        if(sec==68 || sec==136){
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
static int capture_mode,capture_fds[2];
static int capture_pipe(int fd[2]) {
    if(capture_mode<0){errno=EMFILE;return -1;}
    int rc=pipe(fd);
    if(rc<0)return rc;
    memcpy(capture_fds,fd,sizeof capture_fds);
    return capture_mode ? fd[0] : rc;
}
#define pipe capture_pipe
#include "dns_transport.c"
#undef pipe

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

int main(void) {
    test_capture();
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
    close(pair[1]);
    d2k_dns_runtime_close(r);
    close(u);
    int direct=client(SOCK_DGRAM,native);
    T(write(direct,q,n)==(ssize_t)n);
    T(read(udp,b,sizeof b)==(ssize_t)n);
    close(direct);close(tcp);close(udp);
    puts("dns_runtime OK");
}
