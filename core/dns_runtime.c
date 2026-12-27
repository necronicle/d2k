/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _DEFAULT_SOURCE 1
#define _POSIX_C_SOURCE 200809L
#include "d2k_dns_runtime.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <errno.h>
#include <net/if.h>
#include <stdlib.h>
#include <stdio.h>
#include <spawn.h>
#include <sys/wait.h>
extern char **environ;
#include <string.h>
#include <unistd.h>
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Isolated loopback pilot. One framed request per TCP connection. */
enum { LIMIT=4096, DEADLINE=4000 };
enum phase { READ_QUERY, SEND_UPSTREAM, READ_UPSTREAM, SEND_CLIENT };
typedef struct {
    int client,upstream;
    enum phase phase;
    int64_t expires;
    struct sockaddr_storage peer;
    size_t size,pos;
    uint8_t id[2],wire[LIMIT+3];
} transfer;
struct d2k_dns_runtime {
    int udp,tcp,udp6,tcp6,worker,notify_fd;
    pid_t helper,migration;
    FILE *remaining;
    uint32_t local,mask;
    int ready;
    uint8_t protected[2048];
    int64_t started,deadline,lease_until,notified;
    d2k_dns_refresh job;
    d2k_meta_ranges ranges;
    uint16_t port;
    struct sockaddr_in native;
    d2k_dns_pending *pending;
    transfer slots[D2K_DNS_CLIENTS];
};

static int setup(int fd) {
    if(fd<0) return -1;
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0 ||
       fcntl(fd,F_SETFD,FD_CLOEXEC)<0) {close(fd);return -1;}
#ifdef SO_NOSIGPIPE
    int yes=1;
    if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes)<0) {close(fd);return -1;}
#endif
    return fd;
}

static void release(transfer *c) {
    if(c->client>=0) close(c->client);
    if(c->upstream>=0) close(c->upstream);
    c->client=c->upstream=-1;
    c->expires=0;
}
void d2k_dns_runtime_reset(d2k_dns_runtime *r) {
    if(!r) return;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) release(&r->slots[i]);
    r->deadline=0;
    r->lease_until=0;
    d2k_dns_pending_reset(r->pending);
}
void d2k_dns_runtime_close(d2k_dns_runtime *r) {
    if(!r) return;
    if(r->migration>0){
        while(waitpid(r->migration,NULL,0)<0 && errno==EINTR){}
        fclose(r->remaining);
    }
    if(r->helper>0){
        close(r->notify_fd);
        while(waitpid(r->helper,NULL,0)<0 && errno==EINTR){}
    }
    d2k_dns_runtime_reset(r);
    if(r->worker>=0) close(r->worker);
    if(r->udp6>=0) close(r->udp6);
    if(r->tcp6>=0) close(r->tcp6);
    if(r->udp>=0) close(r->udp);
    if(r->tcp>=0) close(r->tcp);
    d2k_dns_pending_free(r->pending);
    free(r);
}
uint16_t d2k_dns_runtime_port(const d2k_dns_runtime *r) { return r?r->port:0; }
d2k_dns_pending *d2k_dns_runtime_queue(d2k_dns_runtime *r) { return r?r->pending:NULL; }

static d2k_dns_runtime *open_at(uint16_t port,uint16_t native_port,uint32_t local,
                                unsigned prefix,const char *bridge) {
    if(!native_port || port==native_port || (port && port<1024)) return NULL;
    d2k_dns_runtime *r=calloc(1,sizeof *r);
    if(!r) return NULL;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) r->slots[i].client=r->slots[i].upstream=-1;
    r->udp6=r->tcp6=-1;
    r->worker=-1;
    r->udp=setup(socket(AF_INET,SOCK_DGRAM,0));
    r->tcp=setup(socket(AF_INET,SOCK_STREAM,0));
    r->pending=d2k_dns_pending_new();
    struct sockaddr_in a={0};socklen_t len=sizeof a;
    a.sin_family=AF_INET;a.sin_port=htons(port);
    a.sin_addr.s_addr=htonl(local);
    r->local=local;
    r->mask=prefix?UINT32_MAX<<(32-prefix):0;
    if(bridge) {
#ifdef __linux__
        socklen_t n=(socklen_t)strlen(bridge)+1;
        if(setsockopt(r->udp,SOL_SOCKET,SO_BINDTODEVICE,bridge,n) ||
           setsockopt(r->tcp,SOL_SOCKET,SO_BINDTODEVICE,bridge,n)) {
            d2k_dns_runtime_close(r);return NULL;
        }
#else
        d2k_dns_runtime_close(r);return NULL;
#endif
    }
    if(!r->pending || r->udp<0 || r->tcp<0 ||
       bind(r->udp,(struct sockaddr *)&a,sizeof a) ||
       getsockname(r->udp,(struct sockaddr *)&a,&len) ||
       ntohs(a.sin_port)==native_port || bind(r->tcp,(struct sockaddr *)&a,sizeof a) ||
       listen(r->tcp,D2K_DNS_CLIENTS)) { d2k_dns_runtime_close(r); return NULL; }
    r->port=ntohs(a.sin_port);
    r->native=a;r->native.sin_port=htons(native_port);
    r->native.sin_addr.s_addr=htonl(0x7f000001);
    return r;
}

d2k_dns_runtime *d2k_dns_runtime_open(uint16_t port,uint16_t native_port) {
    return open_at(port,native_port,0x7f000001,0,NULL);
}
d2k_dns_runtime *d2k_dns_runtime_lan(uint16_t port,uint32_t local,unsigned prefix,const char *bridge) {
    if(!bridge || strncmp(bridge,"br",2) || !bridge[2] || strlen(bridge)>15 ||
       bridge[2+strspn(bridge+2,"0123456789")] ||
       prefix>30 || prefix<8 ||
       !((local>>24)==10 || ((local>>20)==0xac1 && prefix>=12) ||
         ((local>>16)==0xc0a8 && prefix>=16)))return NULL;
    return open_at(port,53,local,prefix,bridge);
}
/* DNS transport and RR type are independent. Bind only the router's
 * link-local address on Home, never a wildcard or WAN address. */
int d2k_dns_runtime_ipv6(d2k_dns_runtime *r,const char *bridge,const char *ip) {
    struct sockaddr_in6 a={0};
    if(!r || r->udp6>=0 || !ip || inet_pton(AF_INET6,ip,&a.sin6_addr)!=1)return 0;
    a.sin6_family=AF_INET6;a.sin6_port=htons(r->port);
    if(r->mask) {
        if(!bridge || !IN6_IS_ADDR_LINKLOCAL(&a.sin6_addr) ||
           !(a.sin6_scope_id=if_nametoindex(bridge)))return 0;
    } else if(!IN6_IS_ADDR_LOOPBACK(&a.sin6_addr))return 0;
    int fd[2]={-1,-1},one=1;
    for(int i=0;i<2;i++){
        fd[i]=setup(socket(AF_INET6,i?SOCK_STREAM:SOCK_DGRAM,0));
        if(fd[i]<0 || setsockopt(fd[i],IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one))goto fail;
#ifdef __linux__
        if(bridge && setsockopt(fd[i],SOL_SOCKET,SO_BINDTODEVICE,bridge,strlen(bridge)+1))goto fail;
#endif
        if(bind(fd[i],(struct sockaddr *)&a,sizeof a))goto fail;
    }
    if(listen(fd[1],D2K_DNS_CLIENTS))goto fail;
    r->udp6=fd[0];r->tcp6=fd[1];return 1;
fail:
    for(int i=0;i<2;i++)if(fd[i]>=0)close(fd[i]);
    return 0;
}
static int allowed_source(const d2k_dns_runtime *r,const transfer *c) {
    if(c->peer.ss_family==AF_INET6){
        const struct sockaddr_in6 *v6=(const struct sockaddr_in6 *)&c->peer;
        return r->mask?IN6_IS_ADDR_LINKLOCAL(&v6->sin6_addr):IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
    }
    uint32_t addr=ntohl(((const struct sockaddr_in *)&c->peer)->sin_addr.s_addr);
    if(!r->mask)return (addr>>24)==127;
    return addr!=r->local && !((addr^r->local)&r->mask) &&
           (addr&~r->mask)!=0 && (addr|r->mask)!=UINT32_MAX;
}

static int again(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }

static int deliver(d2k_dns_runtime *r,transfer *c) {
    if(c->client<0) {
        int v6=c->peer.ss_family==AF_INET6;
        (void)sendto(v6?r->udp6:r->udp,c->wire+2,c->size-2,0,(struct sockaddr *)&c->peer,
                     v6?sizeof(struct sockaddr_in6):sizeof(struct sockaddr_in));
        return 0;
    }
    c->phase=SEND_CLIENT;c->pos=0;
    return 1;
}

/* Snapshot supplied before activation, never read config on the DNS path.
 * A collision can only defer an extra name to native DNS. */
static uint32_t name_hash(const char *name,size_t n) {
    uint32_t h=2166136261u;
    for(size_t i=0;i<n;i++) {
        unsigned char c=name[i];
        if(c>='A' && c<='Z') c+='a'-'A';
        h=(h^c)*16777619u;
    }
    return h;
}
static int load_protected(d2k_dns_runtime *r,const char *hosts) {
    r->ready=0;
    memset(r->protected,0,sizeof r->protected);
    if(!hosts) return 0;
    while(*hosts) {
        size_t len=strcspn(hosts,"\n"),n=len;
        if(n && hosts[n-1]=='.') n--;
        if(!n || n>253 || hosts[n-1]=='.' || memchr(hosts,' ',n) ||
           memchr(hosts,'\t',n) || memchr(hosts,'\r',n) || memchr(hosts,'*',n)) return 0;
        uint32_t h=name_hash(hosts,n);
        r->protected[(h>>3)&2047]|=1u<<(h&7);
        r->protected[(h>>19)&2047]|=1u<<((h>>16)&7);
        hosts+=len;
        if(*hosts) hosts++;
    }
    r->ready=1;
    return 1;
}
int d2k_dns_runtime_scope(d2k_dns_runtime *r,const char *hosts) {
    if(!r)return 0;
    d2k_dns_runtime_reset(r);
    return load_protected(r,hosts);
}
/* Run once after binding the Home sockets and attaching the resolver.
 * Keep every initial pin protected until the helper verifies the final
 * configuration. Never block the controller loop on ndmc. */
int d2k_dns_runtime_migrate(d2k_dns_runtime *r,const char *script) {
    if(!r || !r->ready || !script || r->migration>0)return 0;
    FILE *out=tmpfile();
    if(!out)return 0;
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)){fclose(out);return 0;}
    char *args[]={"sh",(char *)script,"--hosts",NULL};
    pid_t pid;
    int bad=posix_spawn_file_actions_adddup2(&actions,fileno(out),STDOUT_FILENO) ||
            posix_spawn_file_actions_addclose(&actions,fileno(out)) ||
            posix_spawn(&pid,"/bin/sh",&actions,NULL,args,environ);
    posix_spawn_file_actions_destroy(&actions);
    if(bad){fclose(out);return 0;}
    r->migration=pid;r->remaining=out;
    return 1;
}
static void migration_poll(d2k_dns_runtime *r) {
    int status;
    pid_t pid=waitpid(r->migration,&status,WNOHANG);
    if(!pid || (pid<0 && errno==EINTR))return;
    FILE *f=r->remaining;
    r->migration=0;r->remaining=NULL;
    int ok=0;
    if(pid>0 && WIFEXITED(status) && !WEXITSTATUS(status) && !fseek(f,0,SEEK_END)) {
        long n=ftell(f);
        if(n>=0 && n<=131072 && !fseek(f,0,SEEK_SET)) {
            char *buf=malloc((size_t)n+1);
            if(buf && fread(buf,1,(size_t)n,f)==(size_t)n && !ferror(f)){
                buf[n]=0;
                ok=load_protected(r,buf);
            }
            free(buf);
        }
    }
    fclose(f);
    fprintf(stderr,"d2kc: DNS migration %s\n",ok?"complete":"incomplete, retry on start");
}
static int reserved(const d2k_dns_runtime *r,const char *name) {
    uint32_t h=name_hash(name,strlen(name));
    return !r->ready || ((r->protected[(h>>3)&2047] & (1u<<(h&7))) &&
                        (r->protected[(h>>19)&2047] & (1u<<((h>>16)&7))));
}
/* Only used on uncompressed queries produced by the owner or cache hits. */
static int question_name(const uint8_t *q,size_t n,char name[254]) {
    size_t p=12,k=0;
    while(p<n && q[p]) {
        unsigned l=q[p++];
        if(l>63 || l>n-p || k+l+(k!=0)>253) return 0;
        if(k) name[k++]='.';
        for(unsigned i=0;i<l;i++) {
            unsigned c=q[p++];
            if(!c || c=='.') return 0;
            name[k++]=(char)c;
        }
    }
    name[k]=0;
    return k && p<n && n-p>=5;
}

static int route(d2k_dns_runtime *r,transfer *c,int64_t now) {
    uint8_t answer[512];
    size_t n=c->size-2;
    if(n<12 || (c->wire[4]&0x80)) return 0;
    size_t hit=d2k_dns_pending_reply(r->pending,c->wire+2,n,answer,sizeof answer,(uint64_t)now/1000);
    char name[254];
    if(hit &&
       question_name(c->wire+2,n,name) && !reserved(r,name)) {
        memcpy(c->wire+2,answer,hit);
        c->wire[0]=(uint8_t)(hit>>8);c->wire[1]=(uint8_t)hit;c->size=hit+2;
        return deliver(r,c);
    }
    memcpy(c->id,c->wire+2,2);
    c->upstream=setup(socket(AF_INET,c->client<0?SOCK_DGRAM:SOCK_STREAM,0));
    if(c->upstream<0) return 0;
    if(connect(c->upstream,(struct sockaddr *)&r->native,sizeof r->native)<0 &&
       errno!=EINPROGRESS) return 0;
    c->phase=SEND_UPSTREAM;c->pos=c->client<0?2:0;
    return 1;
}

static int advance(d2k_dns_runtime *r,transfer *c,int64_t now) {
    int up=c->phase==SEND_UPSTREAM || c->phase==READ_UPSTREAM;
    int fd=up?c->upstream:c->client;
    if(c->phase==SEND_UPSTREAM || c->phase==SEND_CLIENT) {
        ssize_t n=send(fd,c->wire+c->pos,c->size-c->pos,MSG_NOSIGNAL);
        if(n<0) return again();
        if(!n) return 0;
        c->pos+=(size_t)n;
        if(c->pos<c->size) return c->client>=0;
        if(!up) return 0;
        c->phase=READ_UPSTREAM;c->pos=0;c->size=2;
        return 1;
    }
    if(c->client<0) {
        ssize_t n=recv(fd,c->wire+2,LIMIT+1,0);
        if(n<0) return again();
        if(n<12 || n>LIMIT) return 1;
        c->size=(size_t)n+2;
    } else {
        ssize_t n=recv(fd,c->wire+c->pos,c->size-c->pos,0);
        if(n<0) return again();
        if(!n) return 0;
        c->pos+=(size_t)n;
        if(c->pos<c->size) return 1;
        if(c->size==2) {
            c->size=2+((size_t)c->wire[0]<<8)+c->wire[1];
            return c->size>=14 && c->size<=LIMIT+2;
        }
        if(!up) return route(r,c,now);
    }
    if(memcmp(c->wire+2,c->id,2) || !(c->wire[4]&0x80)) return c->client<0;
    return deliver(r,c);
}

int d2k_dns_runtime_attach(d2k_dns_runtime *r,int fd,const char *ranges) {
    struct sockaddr_storage addr;
    socklen_t len=sizeof addr;
    int type=0;
    socklen_t size=sizeof type;
    if(!r || r->worker>=0 || getpeername(fd,(struct sockaddr *)&addr,&len) ||
       addr.ss_family!=AF_UNIX || getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) ||
       type!=SOCK_DGRAM || !d2k_dns_meta_ranges_load(&r->ranges,ranges)) return 0;
    r->worker=setup(dup(fd));
    return r->worker>=0;
}

unsigned d2k_dns_runtime_lease(const d2k_dns_runtime *r,int64_t now) {
    return r && now>=0 && r->lease_until>now?(unsigned)((r->lease_until-now)/1000):0;
}
static void finish(d2k_dns_runtime *r,int64_t now) {
    if(d2k_dns_pending_finish(r->pending,&r->job,(uint64_t)now/1000)){
        int64_t end=(int64_t)r->job.committed_until*1000;
        if(end>r->lease_until)r->lease_until=end;
    }
    r->deadline=0;
}

static void submit(d2k_dns_runtime *r,int64_t now) {
    if(r->worker<0 || r->deadline) return;
    d2k_dns_lookup request={0};
    /* Local correlation only. Network transports own their transaction ID. */
    size_t n=d2k_dns_pending_take(r->pending,(uint16_t)now,&r->job,request.query,sizeof request.query);
    if(!n) return;
    if(reserved(r,r->job.name)) { finish(r,now); return; }
    request.generation=r->job.generation;
    request.len=(uint16_t)n;
    request.meta=r->job.meta;
    request.width=r->job.width;
    request.port=r->job.port;
    memcpy(request.failed,r->job.failed,r->job.width);
    if(send(r->worker,&request,sizeof request,MSG_NOSIGNAL)!=sizeof request) {
        finish(r,now);
        return;
    }
    r->started=now;
    r->deadline=now+15000;
}

static void complete(d2k_dns_runtime *r,int64_t now) {
    d2k_dns_result result;
    struct iovec iov={&result,sizeof result};
    struct msghdr msg={0};
    msg.msg_iov=&iov;msg.msg_iovlen=1;
    if(recvmsg(r->worker,&msg,0)!=sizeof result || (msg.msg_flags&MSG_TRUNC) ||
       !r->deadline || result.generation!=r->job.generation) return;
    uint64_t gen=r->job.generation, start=(uint64_t)r->started/1000;
    if(result.count<=D2K_DNS_CHOICES && result.len<=sizeof result.wire &&
       now<r->deadline && now>=r->started &&
       (r->job.meta ? d2k_dns_meta_answer(&r->job,gen,result.wire,result.len,start,&r->ranges)
                    : d2k_dns_refresh_answer(&r->job,gen,result.wire,result.len,start))) {
        /* A static pin bypasses this cache. Do not let its queries renew
         * the original HTTPS name through a secondary key either. */
        if(r->job.canonical[0] && reserved(r,r->job.canonical))r->job.canonical[0]=0;
        for(unsigned i=0;i<result.count;i++) {
            if(!result.verified[i].lifetime) continue;
            d2k_dns_refresh_confirm(&r->job,gen,r->job.name,result.verified[i].ip,
                result.verified[i].elapsed_ms,start+result.verified[i].lifetime);
        }
    }
    finish(r,now);
}

void d2k_dns_runtime_prepare(d2k_dns_runtime *r,struct pollfd *f,int64_t now,int *wait) {
    if(r->migration>0) {
        migration_poll(r);
        if(*wait<0 || *wait>250)*wait=250;
    }
    if(r->deadline && now>=r->deadline) finish(r,now);
    if(r->worker>=0 && !r->deadline) {
        uint64_t tick=d2k_dns_pending_timer(r->pending,(uint64_t)now/1000);
        int64_t delay=(int64_t)tick*1000-now;
        if(delay>0 && delay<=15000 && (*wait<0 || delay<*wait))*wait=(int)delay;
    }
    if(!r->migration) submit(r,now);
    if(r->notified>now && (*wait<0 || *wait>r->notified-now))
        *wait=(int)(r->notified-now);
    f[D2K_DNS_FDS-1]=(struct pollfd){.fd=r->worker,.events=POLLIN};
    if(r->deadline && (*wait<0 || r->deadline-now<*wait)) *wait=(int)(r->deadline-now);
    int available=0;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) {
        transfer *c=&r->slots[i];
        if(c->expires && now>=c->expires) release(c);
        if(!c->expires) { available++; f[i+2]=(struct pollfd){.fd=-1}; continue; }
        if(*wait<0 || c->expires-now<*wait) *wait=(int)(c->expires-now);
        int up=c->phase==SEND_UPSTREAM || c->phase==READ_UPSTREAM;
        f[2+i]=(struct pollfd){.fd=up?c->upstream:c->client,
            .events=(c->phase==READ_QUERY || c->phase==READ_UPSTREAM)?POLLIN:POLLOUT};
    }
    f[D2K_DNS_FDS-3]=(struct pollfd){.fd=available?r->udp6:-1,.events=POLLIN};
    f[D2K_DNS_FDS-2]=(struct pollfd){.fd=available>1?r->tcp6:-1,.events=POLLIN};
    f[0]=(struct pollfd){.fd=available?r->udp:-1,.events=POLLIN};
    /* Keep one slot available for UDP when TCP clients stall. */
    f[1]=(struct pollfd){.fd=available>1?r->tcp:-1,.events=POLLIN};
}

void d2k_dns_runtime_dispatch(d2k_dns_runtime *r,const struct pollfd *f,int64_t now) {
    short event=f[D2K_DNS_FDS-1].revents;
    if(event&(POLLERR|POLLHUP|POLLNVAL)) {
        close(r->worker);r->worker=-1;
        if(r->deadline) finish(r,now);
    } else if(event&POLLIN) complete(r,now);
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) {
        transfer *c=&r->slots[i];
        if(!c->expires) continue;
        short ready=f[i+2].revents;
        if(now>=c->expires || (ready && ((ready&(POLLERR|POLLNVAL)) || !advance(r,c,now))))
            release(c);
    }
    for(unsigned j=0;j<4;j++) {
        unsigned index=j<2?j:D2K_DNS_FDS-3+(j-2);
        int tcp=j&1,listener=f[index].fd;
        if(!(f[index].revents&POLLIN)) continue;
        unsigned i=0;
        while(i<D2K_DNS_CLIENTS && r->slots[i].expires) i++;
        if(i==D2K_DNS_CLIENTS) return;
        transfer *c=&r->slots[i];
        c->expires=now+DEADLINE;
        c->pos=0;c->size=2;c->phase=READ_QUERY;
        if(tcp) {
            socklen_t len=sizeof c->peer;
            c->client=setup(accept(listener,(struct sockaddr *)&c->peer,&len));
            if(c->client<0 || !allowed_source(r,c))
                release(c);
        } else {
            socklen_t len=sizeof c->peer;
            ssize_t n=recvfrom(listener,c->wire+2,LIMIT+1,0,(struct sockaddr *)&c->peer,&len);
            if(n<12 || n>LIMIT || !allowed_source(r,c)) {
                release(c);continue;
            }
            c->size=(size_t)n+2;
            if(!route(r,c,now)) release(c);
        }
    }
}

/* Called off the controller thread, after authenticated DNS transport.
 * Rebuild the original question before allowing any direct HTTPS check. */
int d2k_dns_worker_answer(const d2k_dns_lookup *req,const uint8_t *wire,size_t len,
                          const d2k_meta_ranges *ranges,d2k_dns_verify verify,
                          void *ctx,d2k_dns_result *out) {
    if(!req || !out) return 0;
    memset(out,0,sizeof *out);
    out->generation=req->generation;
    char name[254];
    if(!wire || !verify || len>sizeof out->wire || req->len>sizeof req->query ||
       !question_name(req->query,req->len,name)) return 0;
    d2k_dns_refresh j;
    uint8_t q[D2K_DNS_ECS_MAX];
    uint16_t id=(uint16_t)((req->query[0]<<8)|req->query[1]);
    size_t n=d2k_dns_begin(req->meta,&j,name,req->failed,req->width,req->port,
        req->generation,id,q,sizeof q);
    if(!n || n!=req->len || memcmp(q,req->query,n)) return 0;
    if(!(req->meta?d2k_dns_meta_answer(&j,j.generation,wire,len,0,ranges)
                  :d2k_dns_refresh_answer(&j,j.generation,wire,len,0))) return 0;
    memcpy(out->wire,wire,len);
    out->len=(uint16_t)len;
    for(size_t i=0;i<j.count;i++) {
        uint32_t ms=0;
        if(verify(j.name,j.choices[i].ip,&ms,ctx)!=1) continue;
        unsigned k=out->count++;
        memcpy(out->verified[k].ip,j.choices[i].ip,j.width);
        out->verified[k].elapsed_ms=ms;
        out->verified[k].lifetime=j.port==5222?60:30;
    }
    return out->count>0;
}
/* The pilot launcher owns the lease helper. It supplies a nonblocking pipe,
 * not a shell command. Closing the writer also revokes the lease on crash. */
int d2k_dns_runtime_notify(d2k_dns_runtime *r,int fd,int64_t now) {
    if(!r || fd<0)return 0;
    unsigned ttl=d2k_dns_runtime_lease(r,now);
    int64_t expiry=ttl?r->lease_until:0;
    /* The helper accepts at most 30 s. Keep its crash timeout short even
     * for a longer DNS TTL and renew before the temporary rule expires. */
    if(ttl>30){
        if(r->notified>now && r->notified<=now+15000)return 1;
        ttl=30;
        expiry=now+15000;
    }else if(expiry==r->notified)return 1;
    char msg[32];
    int n=snprintf(msg,sizeof msg,"%u\n",ttl);
    if(n<=0 || write(fd,msg,(size_t)n)!=n)return 0;
    r->notified=expiry;
    return 1;
}

/* Spawn only while a verified answer exists. The helper never owns DNS.
 * Its pipe closes on exit of the controller, even after SIGKILL. */
int d2k_dns_runtime_gate(d2k_dns_runtime *r,const char *script,const char *bridge,
                         const char *local,const char *policy,int64_t now) {
    if(!r || !r->mask || !script || !bridge || !local || !policy)return 0;
    if(r->helper>0 && waitpid(r->helper,NULL,WNOHANG)==r->helper){
        close(r->notify_fd);r->notify_fd=-1;r->helper=0;r->notified=0;
        return 0;
    }
    if(!r->helper){
        if(!d2k_dns_runtime_lease(r,now))return 1;
        char port[8];
        snprintf(port,sizeof port,"%u",(unsigned)r->port);
        char *argv[]={"sh",(char *)script,(char *)bridge,(char *)local,(char *)policy,port,NULL};
        int f[2];
        /* The Zig musl wrapper on MIPS may return the first fd on success. */
        if(pipe(f)<0)return 0;
        posix_spawn_file_actions_t actions;
        if(f[0]<=2 || fcntl(f[1],F_SETFD,FD_CLOEXEC)<0 ||
           fcntl(f[1],F_SETFL,O_NONBLOCK)<0 || posix_spawn_file_actions_init(&actions)){
            close(f[0]);close(f[1]);return 0;
        }
        pid_t pid;
        int bad=posix_spawn_file_actions_adddup2(&actions,f[0],0) ||
                posix_spawn_file_actions_addclose(&actions,f[0]) ||
                posix_spawn(&pid,"/bin/sh",&actions,NULL,argv,environ);
        posix_spawn_file_actions_destroy(&actions);
        close(f[0]);
        if(bad){close(f[1]);return 0;}
        r->notify_fd=f[1];r->helper=pid;
    }
    return d2k_dns_runtime_notify(r,r->notify_fd,now);
}
