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
#include "d2k_flow_io.h"
#include "d2k_thumbnail_jpeg.h"
#include "d2k_verify.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int64_t millis(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts))return -1;
    return (int64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
}

/* Only the dedicated worker may block. No shell or inherited curl config. */
static size_t capture(char *const argv[],char *data,size_t cap) {
    int f[2];
    if(pipe(f)<0)return 0;
    pid_t child=fork();
    if(!child){
        close(f[0]);
        if(dup2(f[1],STDOUT_FILENO)<0)_exit(126);
        if(f[1]!=STDOUT_FILENO)close(f[1]);
        execv(argv[0],argv);
        _exit(127);
    }
    close(f[1]);
    if(child<0){close(f[0]);return 0;}
    size_t total=0;
    while(total<cap){
        ssize_t n=read(f[0],data+total,cap-total);
        if(n<0 && errno==EINTR)continue;
        if(n<0)total=cap;
        if(n<=0)break;
        total+=(size_t)n;
    }
    close(f[0]);
    int status;pid_t w;
    do w=waitpid(child,&status,0);while(w<0 && errno==EINTR);
    return w==child && WIFEXITED(status) && !WEXITSTATUS(status) && total<cap?total:0;
}

typedef struct {
    int64_t end;
    unsigned width,port;
    uint32_t mark;
    uint8_t tried[D2K_DNS_CHOICES][16];
    size_t count;
    int regional,tcp_address;
} limits;
/* 5222 is not HTTPS. A TCP handshake permits a short DNS trial only. */
static int trial_connect(const uint8_t *ip,unsigned w) {
    struct sockaddr_in v4={.sin_family=AF_INET,.sin_port=htons(5222)};
    struct sockaddr_in6 v6={.sin6_family=AF_INET6,.sin6_port=htons(5222)};
    if(w==16)memcpy(&v6.sin6_addr,ip,16);
    else memcpy(&v4.sin_addr,ip,4);
    int fd=socket(w==16?AF_INET6:AF_INET,SOCK_STREAM,0);
    if(fd<0)return 0;
    int ok=0;
    if(fcntl(fd,F_SETFL,O_NONBLOCK)==0){
        ok=connect(fd,w==16?(struct sockaddr *)&v6:(struct sockaddr *)&v4,
                   w==16?sizeof v6:sizeof v4)==0;
        if(!ok && errno==EINPROGRESS){
            struct pollfd p={.fd=fd,.events=POLLOUT};
            int err=0;socklen_t len=sizeof err;
            ok=poll(&p,1,2200)>0 && (p.revents&POLLOUT) &&
               !getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len) && !err;
        }
    }
    close(fd);
    return ok;
}

static int head_time_left(int64_t end) {
    int64_t now=millis();
    return now>=0 && now<end ? (int)(end-now) : 0;
}
static int head_active(void *end) {
    return head_time_left(*(const int64_t *)end)>0;
}

/* The authenticated API root requires a token. Its JSON OAuth response
 * proves address reachability only. A generic 400, a lookalike host or an
 * incomplete header cannot authorize publishing a DNS address. */
static int head_token(const char *s,size_t n,const char *token,char separator,int complete) {
    while(n && (*s==' ' || *s=='\t')){s++;n--;}
    size_t len=strlen(token);
    return n>=len && !strncasecmp(s,token,len) &&
           (n==len ? complete : s[len]==separator || (separator==' ' && s[len]=='\t'));
}

/* A HEAD response ends at the empty line, even with Content-Length. Keep
 * bounded prefixes, skip informational blocks and bound the entire
 * exchange (including a fragmented header) by the original deadline. */
static int head_response(const d2k_tls_io *io,const char *name,int64_t end,int regional) {
    uint8_t buf[2048];
    char status[13],field[96];
    size_t total=0,line=0;
    int first=1,cr=0,colon=0,api=0,json=0,oauth=0;
    while(total<D2K_VERIFY_HEADER_LIMIT){
        int wait=head_time_left(end);
        if(!wait)return 0;
        long n=io->read(io->context,buf,sizeof buf,wait,NULL,0);
        if(n<=0 || (size_t)n>sizeof buf)return 0;
        for(long i=0;i<n;i++){
            if(++total>D2K_VERIFY_HEADER_LIMIT)return 0;
            uint8_t c=buf[i];
            if(!cr){
                if(c=='\r'){cr=1;continue;}
                if((c<32 && c!='\t') || c==127)return 0;
                if(first && line<sizeof status)status[line]=(char)c;
                if(api && line<sizeof field)field[line]=(char)c;
                if(!first && !colon){
                    if(c==' ' || c=='\t' || (!line && c==':'))return 0;
                    if(c==':')colon=1;
                }
                line++;
                continue;
            }
            if(c!='\n')return 0;
            cr=0;
            if(first){
                if(line<12 || (memcmp(status,"HTTP/1.1 ",9) && memcmp(status,"HTTP/1.0 ",9)) ||
                   (line>12 && status[12]!=' '))return 0;
                for(int j=9;j<12;j++)if(status[j]<'0' || status[j]>'9')return 0;
                api=!memcmp(status+9,"400",3) && !strcmp(name,"graph.instagram.com");
                first=0;
            }else if(!line){
                if(regional && status[9]!='1')return !memcmp(status+9,"204",3);
                if(api)return json && oauth;
                if(status[9]!='1')return d2k_dns_http_reachable(name,status+9);
                if(!memcmp(status+9,"101",3))return 0;
                first=1;
            }else if(!colon)return 0;
            else if(api) {
                size_t used=line<sizeof field?line:sizeof field;
                if(used>=13 && !strncasecmp(field,"Content-Type:",13)) {
                    if(json || !head_token(field+13,used-13,"application/json",';',used==line))return 0;
                    json=1;
                } else if(used>=17 && !strncasecmp(field,"WWW-Authenticate:",17)) {
                    if(oauth || !head_token(field+17,used-17,"OAuth",' ',used==line))return 0;
                    oauth=1;
                }
            }
            colon=0;line=0;
        }
    }
    return 0;
}

/* Mark before connect, so only this flow is a controller probe. It must
 * still traverse the datapath and receive the normal plan for the peer. */
static int marked_head(const char *name,const char *addr,uint32_t mark,int64_t end,int regional) {
    char request[384];
    int wait=head_time_left(end);
    if(!mark || !wait || strpbrk(name,"\r\n"))return 0;
    int n=snprintf(request,sizeof request,"HEAD / HTTP/1.1\r\nHost: %s\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n",name);
    if(n<=0 || (size_t)n>=sizeof request)return 0;
    struct d2k_flow_open_options options={.address=addr,.port=443,.transport=6,
        .mark=mark,.timeout_ms=wait,.guard_interval_ms=wait,.allowed=head_active,.guard_context=&end};
    struct d2k_flow_open_result flow;
    if(d2k_flow_open_numeric(&options,&flow)!=D2K_FLOW_OPEN_OK)return 0;
    d2k_doh_tls_session tls={0};
    int ok=0;
    wait=head_time_left(end);
    if(wait && d2k_http1_trusted_tls_open(flow.fd,name,0,wait,&tls)==D2K_DOH_TLS_OK){
        ok=head_time_left(end) &&
           !tls.io.write(tls.io.context,(const uint8_t *)request,(size_t)n,NULL,0) &&
           head_response(&tls.io,name,end,regional) && head_time_left(end);
        tls.release(tls.io.context);
    }
    close(flow.fd);
    return ok;
}

static int direct(const char *name,const uint8_t *ip,uint32_t *ms,void *ctx) {
    limits *l=ctx;
    int64_t t=millis();
    if(t<0 || t+2500>=l->end || l->count>=D2K_DNS_CHOICES)return 0;
    for(size_t i=0;i<l->count;i++)if(!memcmp(l->tried[i],ip,l->width))return 0;
    memcpy(l->tried[l->count++],ip,l->width);
    char addr[INET6_ADDRSTRLEN];
    if(!inet_ntop(l->width==16?AF_INET6:AF_INET,ip,addr,sizeof addr))return 0;
    if(l->tcp_address && !l->regional){
        /* SmartDNS tcp:443 semantics, for the original owner's authenticated
         * ECS result only. No TLS bytes, borrowed name or QUIC verdict. */
        if(!l->mark || l->port!=443 || !d2k_dns_instagram(name))return 0;
        struct d2k_flow_open_options opts={.address=addr,.port=443,.transport=6,.mark=l->mark,
            .timeout_ms=2500,.guard_interval_ms=2500,.allowed=head_active,.guard_context=&l->end};
        struct d2k_flow_open_result flow;
        if(d2k_flow_open_numeric(&opts,&flow)!=D2K_FLOW_OPEN_OK)return 0;
        close(flow.fd);
    } else if(l->port==5222){
        if(!trial_connect(ip,l->width))return 0;
    } else if(!strcmp(name,"i.ytimg.com")){
        for(int version=2;version<=3;version++){
            int64_t now=millis();
            if(now<0 || now>=l->end)return 0;
            int seconds=(int)((l->end-now-1)/1000);
            if(version==2)seconds--; /* Reserve time for TLS 1.3. */
            if(seconds<1 || !d2k_thumbnail_jpeg_tls(addr,version==2?"1.2":"1.3",
                                                    seconds>5?5:seconds))return 0;
        }
    } else if(!marked_head(name,addr,l->mark,t+2500,l->regional))return 0;
    int64_t finish=millis();
    if(finish<t || finish>=l->end)return 0;
    *ms=(uint32_t)(finish-t);
    return 1;
}

static size_t query_pin(const uint8_t *query,size_t len,char *pin,uint8_t *answer,size_t cap) {
    /* Only a locally constructed ECS option. Bootstrap by IP so resolution
     * cannot loop through us. */
    char encoded[4*((D2K_DNS_ECS_MAX+2)/3)+1],url[sizeof encoded+64];
    d2k_dns_base64url(query,len,encoded);
    snprintf(url,sizeof url,"https://dns.google/dns-query?dns=%s",encoded);
    char *args[]={"/opt/bin/curl","-q","-fs","--noproxy","*","--max-time","3",
        "--resolve",pin,"-H","Accept: application/dns-message",url,NULL};
    return capture(args,(char *)answer,cap);
}
static void lookup(const d2k_dns_lookup *req,const d2k_meta_ranges *ranges,d2k_dns_result *res,uint32_t mark) {
    res->generation=req->generation;
    if(req->len<12 || req->len>sizeof req->query)return;
    static char *const pins[]={"dns.google:443:8.8.8.8","dns.google:443:8.8.4.4"};
    limits lim={.end=millis()+14000,.width=req->width,.port=req->port,.mark=mark};
    uint8_t answer[sizeof res->wire+1],original[sizeof res->wire],q[D2K_DNS_ECS_MAX];
    size_t original_len=0,qn=0;
    d2k_dns_refresh job;
    if(!d2k_dns_worker_start(req,&job))return;
    lim.tcp_address=req->meta && req->port==443 && d2k_dns_instagram(job.name);
    /* A client's repeated SYNs can be the only signal for a pinned address.
     * Check just that endpoint. A local error, cancellation or a failed
     * route gives no verdict about the server. No DNS or TLS is needed. */
    if(req->check_selected){
        char addr[INET6_ADDRSTRLEN];
        if(!mark || req->port!=443 ||
           !inet_ntop(req->width==4?AF_INET:AF_INET6,req->failed,addr,sizeof addr))return;
        struct d2k_flow_open_options opts={.address=addr,.port=443,.transport=6,.mark=mark,
            .timeout_ms=2500,.guard_interval_ms=2500,.allowed=head_active,.guard_context=&lim.end};
        struct d2k_flow_open_result flow={0};
        enum d2k_flow_open_status status=d2k_flow_open_numeric(&opts,&flow);
        if(status==D2K_FLOW_OPEN_OK)close(flow.fd);
        else if(status==D2K_FLOW_OPEN_TIMEOUT ||
                (status==D2K_FLOW_OPEN_NETWORK && flow.error==ECONNREFUSED))res->selected_failed=1;
        return;
    }
    int regional=mark && req->meta && req->width==4 && req->port==443 &&
        !req->protected_service && d2k_dns_region_service(job.name);
    int diverse=mark && d2k_dns_ecs_prefix(&job,1);
    if(req->source && !diverse)return;
    unsigned sources=diverse?D2K_DNS_ECS_SOURCES:2;
    unsigned unavailable=0;
    d2k_dns_lookup candidate=*req;
    for(unsigned i=0;i<sources;i++){
        if(i && head_time_left(lim.end)<=3000)return;
        /* Try the previous success first, then the other sources in order.
         * Every answer must echo the prefix of this particular attempt. */
        unsigned source=!i?req->source:(i<=req->source?i-1:i);
        unsigned pin=source%2;
        if(unavailable & (1u<<pin))continue;
        if(diverse){
            candidate.source=(uint8_t)source;
            memcpy(candidate.query+req->len-3,d2k_dns_ecs_prefix(&job,source),3);
        }
        size_t n=query_pin(candidate.query,req->len,pins[pin],answer,sizeof answer);
        /* A different prefix cannot fix an unreachable DoH transport. */
        if(!n){unavailable|=1u<<pin;continue;}
        if(d2k_dns_worker_answer(&candidate,answer,n,ranges,direct,&lim,res))return;
        if(regional && !original_len && !res->len){
            qn=d2k_dns_region_start(&job,answer,n,ranges,q,sizeof q);
            if(qn){memcpy(original,answer,n);original_len=n;}
        }
        /* The resolvers can return different valid ECS answers for
         * the same Meta hostname. Keep the original deadline and tried set,
         * never combine records or proof from different DNS responses. */
        if(res->len && (!req->meta || req->port!=443 || !mark ||
           lim.count==D2K_DNS_CHOICES || head_time_left(lim.end)<=3000))return;
    }
    /* No direct alternate from either pin. Only the measured, single
     * failed regional address authorizes the shared service lookup. */
    if(!original_len || lim.count)return;
    lim.regional=1;
    for(size_t i=0;i<sizeof pins/sizeof *pins && head_time_left(lim.end)>3000;i++){
        size_t n=query_pin(q,qn,pins[i],answer,sizeof answer);
        if(!n || n>sizeof res->wire-original_len)continue;
        memcpy(res->wire,original,original_len);
        memcpy(res->wire+original_len,answer,n);
        job.count=0;
        if(!d2k_dns_region_answer(&job,req->generation,res->wire,original_len+n,original_len,0,ranges))
            continue;
        if(d2k_dns_worker_verify(&job,direct,&lim,res)){
            res->len=(uint16_t)(original_len+n);
            res->original_len=(uint16_t)original_len;
            return;
        }
    }
}

/* Start before creating controller threads. The worker follows its original
 * parent only, never inherits the controller's listening sockets. */
int d2k_dns_worker_open(const char *path,pid_t *pid,uint32_t probe_mark) {
    d2k_meta_ranges ranges;
    int f[2];
    if(!pid || !d2k_dns_meta_ranges_load(&ranges,path) ||
       socketpair(AF_UNIX,SOCK_DGRAM,0,f))return -1;
    pid_t owner=getpid();
    *pid=fork();
    if(*pid){
        close(f[1]);
        if(*pid<0){close(f[0]);return -1;}
        return f[0];
    }
    close(f[0]);
    if(fcntl(f[1],F_SETFD,FD_CLOEXEC)<0 || fcntl(f[1],F_SETFL,O_NONBLOCK)<0)_exit(1);
    while(getppid()==owner){
        struct pollfd p={.fd=f[1],.events=POLLIN};
        int ready=poll(&p,1,1000);
        if(!ready || (ready<0 && errno==EINTR))continue;
        if(ready<0 || !(p.revents&POLLIN))break;
        d2k_dns_lookup req;
        if(recv(f[1],&req,sizeof req,0)!=sizeof req)break;
        d2k_dns_result res={0};
        lookup(&req,&ranges,&res,probe_mark);
        if(send(f[1],&res,sizeof res,0)!=sizeof res)break;
    }
    _exit(0);
}
void d2k_dns_worker_close(pid_t pid) {
    if(pid<=0)return;
    kill(pid,SIGTERM);
    while(waitpid(pid,NULL,0)<0 && errno==EINTR){}
}
