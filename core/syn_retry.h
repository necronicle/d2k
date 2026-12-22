/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_SYN_RETRY_H
#define D2K_SYN_RETRY_H
#include "ct_proc.h"
#include "d2k_dns_capture.h"

static inline int retry_unanswered(const char *line,const d2k_syn_attempt *a,ct_proc_row *r) {
    const d2k_ct_tuple *o=r->side,*back=o+1;
    uint16_t port=htons(a->sport),https=htons(443);
    return strstr(line," SYN_SENT ") && strstr(line,"[UNREPLIED]") &&
        ct_proc_parse(line,r) && o->family==4 && o->proto==6 &&
        r->pkts[0]>=3 && !r->pkts[1] &&
        !memcmp(o->src,a->client,4) && !memcmp(o->dst,a->server,4) &&
        !memcmp(o->sport_be,&port,2) && !memcmp(o->dport_be,&https,2) &&
        !memcmp(back->src,a->server,4) && !memcmp(back->sport_be,&https,2);
}
static inline int retry_other_port(const ct_proc_row *r,const struct sockaddr_in *local) {
    return local->sin_port && !memcmp(r->side[1].dst,&local->sin_addr,4) &&
        memcmp(r->side[1].dport_be,&local->sin_port,2);
}

#ifdef D2K_RETRY_RUNTIME
#include "d2k_dns_cache.h"
#include <spawn.h>
extern char **environ;
static int retry_pending(const d2k_syn_attempt *a,ct_proc_row *r) {
    FILE *f=fopen("/proc/net/nf_conntrack","re");
    if(!f)return 0;
    char line[1024];
    int found=0;
    while(fgets(line,sizeof line,f))
        if(retry_unanswered(line,a,r)){found=1;break;}
    fclose(f);
    return found;
}

/* No application data. Require the same egress address as the client's NAT. */
static int retry_connect(const d2k_syn_attempt *a,const ct_proc_row *r) {
    struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(443)},local;
    memcpy(&dst.sin_addr,a->server,4);
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0)return 0;
    struct pollfd p={.fd=fd,.events=POLLOUT};
    int error=0;
    socklen_t len=sizeof error,n=sizeof local;
    int ok=(!connect(fd,(struct sockaddr *)&dst,sizeof dst) ||
        (errno==EINPROGRESS && poll(&p,1,1500)>0 && (p.revents&POLLOUT))) &&
        !getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) && !error &&
        !getsockname(fd,(struct sockaddr *)&local,&n) && retry_other_port(r,&local);
    close(fd);
    return ok;
}

static int retry_rule(const d2k_syn_attempt *a,char *op,char *start,char *end) {
    char src[16],dst[16],port[6],seq[40];
    if(!inet_ntop(AF_INET,a->client,src,sizeof src) ||
       !inet_ntop(AF_INET,a->server,dst,sizeof dst))return 0;
    snprintf(port,sizeof port,"%u",(unsigned)a->sport);
    snprintf(seq,sizeof seq,"0>>22&0x3c@4=0x%08x",(unsigned)a->seq);
    char *argv[]={"/opt/sbin/iptables",op,"FORWARD","-i","br0","-p","tcp",
        "-s",src,"-d",dst,"--sport",port,"--dport","443","--tcp-flags","ALL","SYN",
        "-m","conntrack","--ctdir","ORIGINAL","--ctstate","NEW","!","--ctstatus","SEEN_REPLY",
        "-m","connbytes","--connbytes","4:4294967295","--connbytes-dir","original",
        "--connbytes-mode","packets","-m","u32","--u32",seq,
        "-m","time","--datestart",start,"--datestop",end,
        "-m","comment","--comment","d2k-syn-retry","-j","REJECT","--reject-with","tcp-reset",NULL};
    pid_t child,w;
    int status;
    if(posix_spawn(&child,argv[0],NULL,NULL,argv,environ))return 0;
    do {w=waitpid(child,&status,0);} while(w<0 && errno==EINTR);
    return w==child && WIFEXITED(status) && !WEXITSTATUS(status);
}

static void retry_run(const d2k_syn_attempt *a) {
    ct_proc_row before,after;
    if(stop_asked || now_ms()>=a->expires_ms || !retry_pending(a,&before) ||
       !retry_connect(a,&before) || !retry_pending(a,&after) ||
       after.pkts[0]<before.pkts[0] ||
       memcmp(before.side,after.side,sizeof before.side))return;
    /* xt_time uses UTC and includes the final second. Even abrupt exit
       must not leave an active rule beyond the observation window. */
    char start[24],end[24];
    struct tm tm;
    time_t t=time(NULL);
    int64_t left=(a->expires_ms-now_ms())/1000;
    if(stop_asked || left<1 || !gmtime_r(&t,&tm) ||
       !strftime(start,sizeof start,"%Y-%m-%dT%H:%M:%S",&tm))return;
    t+=(left>8?8:left)-1;
    if(!gmtime_r(&t,&tm) || !strftime(end,sizeof end,"%Y-%m-%dT%H:%M:%S",&tm))return;
    /* Older Entware has only unbounded -w. Never wait on its lock in the loop. */
    for(int i=0;;i++) {
        if(stop_asked || now_ms()>=a->expires_ms || time(NULL)>t)return;
        if(retry_rule(a,"-I",start,end))break;
        if(i==2)return;
        poll(NULL,0,100);
    }
    fprintf(stderr,"d2kc: syn-retry control-ok sport=%u until=%sZ\n",a->sport,end);
    for(int i=0;i<80 && !stop_asked && time(NULL)<=t && now_ms()<a->expires_ms;i++)
        poll(NULL,0,100);
    for(int i=0;i<3;i++) {
        if(retry_rule(a,"-D",start,end))return;
        poll(NULL,0,100);
    }
    fprintf(stderr,"d2kc: syn-retry removal failed sport=%u\n",a->sport);
}

typedef struct {
    pthread_t thread;
    int active,done;
    d2k_syn_attempt attempt;
} retry_job;
static retry_job retry_jobs[D2K_DNS_CLIENTS];
static pthread_mutex_t retry_lock=PTHREAD_MUTEX_INITIALIZER;
static void *retry_worker(void *arg) {
    retry_job *j=arg;
    retry_run(&j->attempt);
    pthread_mutex_lock(&retry_lock);
    j->done=1;
    pthread_mutex_unlock(&retry_lock);
    return NULL;
}
/* Only the event loop starts or joins jobs. */
static void retry_timeout(void *ctx,const d2k_syn_attempt *a) {
    (void)ctx;
    uint32_t client,lan,server;
    const char *prefix=getenv("D2K_DNS_PILOT_PREFIX"),*ip=getenv("D2K_DNS_PILOT_LAN");
    if(!ip || !prefix || inet_pton(AF_INET,ip,&lan)!=1 || !a->sport ||
       !d2k_dns_cache_public_v4(a->server))return;
    int bits=atoi(prefix);
    if(bits<1 || bits>30)return;
    uint32_t mask=htonl(UINT32_MAX<<(32-bits));
    memcpy(&client,a->client,4);
    memcpy(&server,a->server,4);
    if(client==lan || ((client^lan)&mask) || !(client&~mask) ||
       (client&~mask)==~mask || !((server^lan)&mask))return;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) {
        retry_job *j=retry_jobs+i;
        if(j->active) {
            pthread_mutex_lock(&retry_lock);
            int done=j->done;
            pthread_mutex_unlock(&retry_lock);
            if(!done)continue;
            pthread_join(j->thread,NULL);
        }
        j->attempt=*a;
        j->done=0;
        j->active=!pthread_create(&j->thread,NULL,retry_worker,j);
        return;
    }
}
static void retry_stop(void) {
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++)
        if(retry_jobs[i].active)pthread_join(retry_jobs[i].thread,NULL);
}
#endif
#endif
