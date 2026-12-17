/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */
#define _POSIX_C_SOURCE 200809L
#include "d2k_dns_runtime.h"
#include "d2k_dns_message.h"
#include "d2k_thumbnail_jpeg.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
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
    if(pipe(f))return 0;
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

typedef struct {int64_t end;uint8_t tried[D2K_DNS_CHOICES][4];size_t count;} limits;
static int direct(const char *name,const uint8_t ip[4],uint32_t *ms,void *ctx) {
    limits *l=ctx;
    int64_t t=millis();
    if(t<0 || t+2500>=l->end || l->count>=D2K_DNS_CHOICES)return 0;
    for(size_t i=0;i<l->count;i++)if(!memcmp(l->tried[i],ip,4))return 0;
    memcpy(l->tried[l->count++],ip,4);
    char addr[16],pin[300],url[300],code[8];
    if(!inet_ntop(AF_INET,ip,addr,sizeof addr))return 0;
    snprintf(pin,sizeof pin,"%s:443:%s",name,addr);
    snprintf(url,sizeof url,"https://%s/",name);
    char *args[]={"/opt/bin/curl","-q","-sI","--noproxy","*","--max-time","2.5",
        "--resolve",pin,"-o","/dev/null","-w","%{http_code}",url,NULL};
    if(!strcmp(name,"i.ytimg.com")){
        if(t+4000>=l->end || !d2k_thumbnail_jpeg_tls(addr,"1.2",2) ||
           !d2k_thumbnail_jpeg_tls(addr,"1.3",2))return 0;
    } else if(capture(args,code,sizeof code)!=3 || (code[0]!='2' && code[0]!='3'))return 0;
    int64_t finish=millis();
    if(finish<t || finish>=l->end)return 0;
    *ms=(uint32_t)(finish-t);
    return 1;
}

static void lookup(const d2k_dns_lookup *req,const d2k_meta_ranges *ranges,d2k_dns_result *res) {
    res->generation=req->generation;
    if(req->len<12 || req->len>sizeof req->query)return;
    /* Encode the controller's exact DNS question, including the fixed
     * ECS option. Bootstrap by IP so resolution cannot loop through us. */
    char encoded[4*((D2K_DNS_ECS_MAX+2)/3)+1],url[sizeof encoded+64];
    d2k_dns_base64url(req->query,req->len,encoded);
    snprintf(url,sizeof url,"https://dns.google/dns-query?dns=%s",encoded);
    static char *const pins[]={"dns.google:443:8.8.8.8","dns.google:443:8.8.4.4"};
    limits lim={.end=millis()+14000};
    uint8_t answer[sizeof res->wire+1];
    for(size_t i=0;i<sizeof pins/sizeof *pins;i++){
        char *args[]={"/opt/bin/curl","-q","-fs","--noproxy","*","--max-time","3",
            "--resolve",pins[i],"-H","Accept: application/dns-message",url,NULL};
        size_t n=capture(args,(char *)answer,sizeof answer);
        if(!n)continue;
        d2k_dns_worker_answer(req,answer,n,ranges,direct,&lim,res);
        /* A valid DNS answer with failed direct checks is not a transport error. */
        if(res->len)return;
    }
}

/* Start before creating controller threads. The worker follows its original
 * parent only, never inherits the controller's listening sockets. */
int d2k_dns_worker_open(const char *path,pid_t *pid) {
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
        lookup(&req,&ranges,&res);
        if(send(f[1],&res,sizeof res,0)!=sizeof res)break;
    }
    _exit(0);
}
void d2k_dns_worker_close(pid_t pid) {
    if(pid<=0)return;
    kill(pid,SIGTERM);
    while(waitpid(pid,NULL,0)<0 && errno==EINTR){}
}
