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
#include "d2k_dns_message.h"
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
#include <strings.h>
#include <unistd.h>
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Isolated loopback pilot. One framed request per TCP connection. */
enum { LIMIT=4096, DEADLINE=4000 };
enum phase { READ_QUERY, SEND_UPSTREAM, READ_UPSTREAM, READ_COMPANION, WAIT_VERIFIED, SEND_CLIENT };
typedef struct {
    int client,upstream;
    enum phase phase;
    int64_t expires;
    struct sockaddr_storage peer;
    size_t size,pos;
    uint8_t id[2],wire[LIMIT+3];
    d2k_dns_origin prior;
    uint64_t generation;
    uint16_t query_len;
    uint8_t query[D2K_DNS_ECS_MAX];
} transfer;
struct d2k_dns_runtime {
    int udp,tcp,udp6,tcp6,worker,notify_fd;
    pid_t helper,migration;
    FILE *remaining;
    uint32_t local,mask,ingress;
    struct in6_addr local6;
    int ready,renewing,gate_changed;
    uint8_t protected[2048];
    uint64_t line[2];
    int64_t started,deadline,lease_until,notified;
    d2k_dns_refresh job;
    d2k_meta_ranges ranges;
    uint16_t port;
    struct sockaddr_in native;
    d2k_dns_pending *pending;
    d2k_dns_retry_fn retry,unreachable;
    void *retry_ctx;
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
    if(d2k_dns_pending_selected(r->pending))r->gate_changed=1;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++) release(&r->slots[i]);
    r->deadline=0;
    r->lease_until=0;
    memset(r->line,0,sizeof r->line);
    d2k_dns_pending_reset(r->pending);
}

static int reserved(const void *,const char *);
void d2k_dns_runtime_network(d2k_dns_runtime *r,const uint64_t line[2],const char *catalog) {
    if(!r || !line || !r->ready || r->migration ||
       !memcmp(r->line,line,sizeof r->line))return;
    /* Losing the worker prevents a new selection, never withdrawal of
     * an old network's answer. Leave its on-disk choice intact. */
    if(r->worker<0){
        if(r->line[0] || r->line[1])d2k_dns_runtime_reset(r);
        return;
    }
    d2k_dns_runtime_reset(r);
    memcpy(r->line,line,sizeof r->line);
    d2k_dns_pending_network(r->pending,line,catalog,&r->ranges,reserved,r);
    if(d2k_dns_pending_selected(r->pending))r->gate_changed=1;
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
void d2k_dns_runtime_on_retry(d2k_dns_runtime *r,d2k_dns_retry_fn fn,
                              d2k_dns_retry_fn unreachable,void *ctx) {
    if(r){r->retry=fn;r->unreachable=unreachable;r->retry_ctx=ctx;}
}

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
        r->ingress=if_nametoindex(bridge);
        if(!r->ingress || setsockopt(r->udp,SOL_SOCKET,SO_BINDTODEVICE,bridge,n) ||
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
           !(a.sin6_scope_id=if_nametoindex(bridge)) || a.sin6_scope_id!=r->ingress)return 0;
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
    r->local6=a.sin6_addr;
    r->udp6=fd[0];r->tcp6=fd[1];return 1;
fail:
    for(int i=0;i<2;i++)if(fd[i]>=0)close(fd[i]);
    return 0;
}
static int allowed_v4(const d2k_dns_runtime *r,uint32_t addr) {
    if(!r->mask)return (addr>>24)==127;
    return addr!=r->local && !((addr^r->local)&r->mask) &&
           (addr&~r->mask)!=0 && (addr|r->mask)!=UINT32_MAX;
}
static int allowed_source(const d2k_dns_runtime *r,const transfer *c) {
    if(c->peer.ss_family==AF_INET6){
        const struct sockaddr_in6 *v6=(const struct sockaddr_in6 *)&c->peer;
        return r->mask?IN6_IS_ADDR_LINKLOCAL(&v6->sin6_addr):IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
    }
    return allowed_v4(r,ntohl(((const struct sockaddr_in *)&c->peer)->sin_addr.s_addr));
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
static int reserved(const void *ctx,const char *name) {
    const d2k_dns_runtime *r=ctx;
    uint32_t h=name_hash(name,strlen(name));
    return !r->ready || ((r->protected[(h>>3)&2047] & (1u<<(h&7))) &&
                        (r->protected[(h>>19)&2047] & (1u<<((h>>16)&7))));
}
void d2k_dns_runtime_client(d2k_dns_runtime *r,const char *name,const uint8_t *client,
                            const uint8_t *server,unsigned family,uint16_t port,int64_t now) {
    if(!r || now<0 || r->lease_until<=now || r->migration || port!=443 ||
       !client || !server || !name || !*name || reserved(r,name))return;
    if(family==4){
        uint32_t addr;
        memcpy(&addr,client,4);
        if(!allowed_v4(r,ntohl(addr)))return;
    } else if(family==6){
        /* The DNS listener uses link-local addresses. A forwarded HTTPS
         * connection instead has a global or unique-local source. */
        if((client[0]&0xe0)!=0x20 && (client[0]&0xfe)!=0xfc)return;
    } else return;
    unsigned width=family==4?4:16;
    /* Marked HEAD checks never produce a client HELLO. Only the separate
     * thumbnail download still runs in an external client. */
    if(r->deadline && r->job.width==width && !strcmp(r->job.name,"i.ytimg.com") &&
       !strcasecmp(name,r->job.name))return;
    d2k_dns_pending_client(r->pending,name,server,width,(uint64_t)now/1000);
}
/* A stub may keep the CNAME and ask only for its terminal A. The old
 * bidirectional link identifies an HTTPS name for this exact failed IP.
 * It supplies neither a new address nor proof that the failure persists. */
static const char *failed_name(d2k_dns_runtime *r,const char *name,const uint8_t ip[4],
                               int64_t now,char owner[254]) {
    if(!r->unreachable || !d2k_dns_instagram(name) || reserved(r,name))return NULL;
    if(r->unreachable(r->retry_ctx,name,ip,4,now))return name;
    if(d2k_dns_pending_owner(r->pending,name,ip,owner) && d2k_dns_instagram(owner) &&
       !reserved(r,owner) && r->unreachable(r->retry_ctx,owner,ip,4,now))return owner;
    return NULL;
}

/* No lease means no redirection. Observe the native Home response, without
 * changing it or starting a timer. An expired lease is only a hint: the
 * scheduler must still hold proof for the exact hostname and address. */
void d2k_dns_runtime_native(d2k_dns_runtime *r,const d2k_dns_answer *a,int64_t now) {
    if(!r || !r->retry || !a || r->worker<0 || r->migration || now<0 || r->lease_until>now ||
       d2k_dns_pending_selected(r->pending) ||
       a->ingress!=r->ingress || a->count!=1 || !a->ttl || (a->type!=1 && a->type!=28) ||
       reserved(r,a->question))return;
    if(a->family==4){
        uint32_t client,server;
        memcpy(&client,a->client,4);memcpy(&server,a->server,4);
        if(ntohl(server)!=r->local || !allowed_v4(r,ntohl(client)))return;
    }else if(a->family==6){
        struct in6_addr client;
        if(r->udp6<0 || memcmp(a->server,&r->local6,sizeof r->local6))return;
        memcpy(&client,a->client,16);
        if(r->mask?!IN6_IS_ADDR_LINKLOCAL(&client):!IN6_IS_ADDR_LOOPBACK(&client))return;
    }else return;
    uint8_t q[D2K_DNS_ECS_MAX],unused[512];
    size_t n=d2k_dns_question(a->question,a->type,0,q,sizeof q);
    d2k_dns_origin prior={0};
    if(!n || d2k_dns_pending_lookup(r->pending,q,n,unused,sizeof unused,(uint64_t)now/1000,&prior))return;
    char owner[254];
    const char *target=a->question;
    if(!prior.width){
        /* A terminal key has no lease of its own. Keep unrelated cold
         * answers out of the scheduler and leave this transaction alone. */
        if(a->type!=1 || !r->unreachable ||
           !d2k_dns_pending_owner(r->pending,a->question,a->addresses[0],owner) ||
           !d2k_dns_instagram(owner) || reserved(r,owner) ||
           !r->unreachable(r->retry_ctx,owner,a->addresses[0],4,now))return;
        target=owner;
    }
    d2k_dns_refresh key;
    if(!d2k_dns_begin(1,&key,target,a->addresses[0],a->type==1?4:16,443,1,0,q,sizeof q))return;
    if(!d2k_dns_pending_generation(r->pending,key.name,key.failed,key.width))
        (void)r->retry(r->retry_ctx,key.name,key.failed,key.width,now);
}

/* Only used on uncompressed queries produced by the owner or cache hits. */
static int route(d2k_dns_runtime *r,transfer *c,int64_t now) {
    uint8_t answer[512];
    size_t n=c->size-2;
    if(n<12 || (c->wire[4]&0x80)) return 0;
    size_t hit=d2k_dns_pending_lookup(r->pending,c->wire+2,n,answer,sizeof answer,
                                      (uint64_t)now/1000,&c->prior);
    char name[254];
    if(hit &&
       d2k_dns_question_name(c->wire+2,n,name) && !reserved(r,name)) {
        memcpy(c->wire+2,answer,hit);
        c->wire[0]=(uint8_t)(hit>>8);c->wire[1]=(uint8_t)hit;c->size=hit+2;
        return deliver(r,c);
    }
    c->query_len=0;
    if(!hit && r->retry && r->worker>=0 && !r->migration &&
       (r->lease_until>now || d2k_dns_pending_selected(r->pending)) &&
       n<=sizeof c->query && (c->prior.width || (r->unreachable &&
       d2k_dns_question_name(c->wire+2,n,name) && d2k_dns_instagram(name) &&
       d2k_dns_cache_question(c->wire+2,n)))) {
        memcpy(c->query,c->wire+2,n);
        c->query_len=(uint16_t)n;
    }
    memcpy(c->id,c->wire+2,2);
    c->upstream=setup(socket(AF_INET,c->client<0?SOCK_DGRAM:SOCK_STREAM,0));
    if(c->upstream<0) return 0;
    if(connect(c->upstream,(struct sockaddr *)&r->native,sizeof r->native)<0 &&
       errno!=EINPROGRESS) return 0;
    c->phase=SEND_UPSTREAM;c->pos=c->client<0?2:0;
    return 1;
}

/* Retry throttling is independent of failure evidence. Recheck at delivery
 * so a recovery or a policy change while waiting preserves the native TTL. */
static void native_ttl(d2k_dns_runtime *r,transfer *c,int64_t now) {
    char name[254],owner[254];
    if(c->prior.width==4 && d2k_dns_cache_question(c->query,c->query_len)==4 &&
       d2k_dns_question_name(c->query,c->query_len,name) &&
       failed_name(r,name,c->prior.ip,now,owner))
        (void)d2k_dns_plain_v4(c->wire+2,c->size-2,c->prior.ip,1);
}

static int reply_verified(d2k_dns_runtime *r,transfer *c,int64_t now,const char *target) {
    char name[254],owner[254];
    if(!d2k_dns_question_name(c->query,c->query_len,name) || reserved(r,name))return 0;
    /* If the alias disappeared or moved, this job cannot answer it. */
    if(strcmp(name,target) && (c->prior.width!=4 ||
       !d2k_dns_pending_owner(r->pending,name,c->prior.ip,owner) || strcmp(owner,target)))return 0;
    size_t n=d2k_dns_pending_reply(r->pending,c->query,c->query_len,c->wire+2,LIMIT,(uint64_t)now/1000);
    if(!n)return 0;
    c->wire[0]=(uint8_t)(n>>8);c->wire[1]=(uint8_t)n;c->size=n+2;
    return 1;
}

/* A saved A and an unselected native AAAA can coexist. SmartDNS-style
 * domain preference, scoped to the current selection and this question.
 * No NXDOMAIN, negative cache or changes to the IPv6 interface. */
static int prefer_selected_v4(d2k_dns_runtime *r,transfer *c,int discover) {
    char name[254],terminal[254]={0};
    if(!d2k_dns_question_name(c->query,c->query_len,name) || reserved(r,name))return 0;
    uint8_t q[D2K_DNS_ECS_MAX];
    uint16_t id=(uint16_t)(c->id[0]<<8|c->id[1]);
    size_t len=d2k_dns_question(name,28,id,q,sizeof q),count=0;
    struct d2k_dns_address rr;
    if(!len || d2k_dns_answer_addresses_owner(q,len,c->wire+2,c->size-2,&rr,1,&count,64,terminal)
       !=D2K_DNS_ADDRESS_OK || count!=1 || !rr.ttl || memcmp(rr.address,"\x2a\x03\x28\x80",4) ||
       (!*terminal && c->wire[9]!=1) ||
       (*terminal && (reserved(r,terminal) || !d2k_dns_instagram(terminal))) ||
       !d2k_dns_plain_v6(c->wire+2,c->size-2,rr.address))return 0;
    if(!d2k_dns_pending_prefer4(r->pending,name,terminal)){
        /* A stub may issue AAAA first and wait before asking for A. Keep
         * its native AAAA untouched and ask the local resolver ourselves. */
        if(!discover || !d2k_dns_pending_need4(r->pending,name))return 0;
        unsigned i=0;
        while(i<D2K_DNS_CLIENTS && r->slots[i].expires)i++;
        if(i==D2K_DNS_CLIENTS)return 0;
        q[len-3]=1;
        int fd=setup(socket(AF_INET,SOCK_DGRAM,0));
        if(fd<0)return 0;
        if(connect(fd,(struct sockaddr *)&r->native,sizeof r->native) ||
           send(fd,q,len,MSG_NOSIGNAL)!=(ssize_t)len){close(fd);return 0;}
        close(c->upstream);c->upstream=fd;
        c->phase=READ_COMPANION;
        return 1;
    }
    size_t n=c->query_len;
    memcpy(c->wire+2,c->query,n);
    c->wire[4]=0x81;c->wire[5]=0x80;
    c->wire[0]=(uint8_t)(n>>8);c->wire[1]=(uint8_t)n;c->size=n+2;
    return 0;
}

static int companion(d2k_dns_runtime *r,transfer *c) {
    uint8_t answer[LIMIT+1],q[D2K_DNS_ECS_MAX];
    ssize_t n=recv(c->upstream,answer,sizeof answer,0);
    if(n<0 && again())return 1;
    char name[254];
    if(n<12 || n>LIMIT || r->worker<0 || r->migration ||
       !d2k_dns_question_name(c->query,c->query_len,name) || reserved(r,name))return deliver(r,c);
    if(!d2k_dns_pending_need4(r->pending,name)){
        (void)prefer_selected_v4(r,c,0);
        return deliver(r,c);
    }
    uint16_t id=(uint16_t)(c->id[0]<<8|c->id[1]);
    size_t len=d2k_dns_question(name,1,id,q,sizeof q),count=0;
    struct d2k_dns_address rr;
    if(!len || d2k_dns_answer_addresses(q,len,answer,(size_t)n,&rr,1,&count,64)!=D2K_DNS_ADDRESS_OK ||
       count!=1 || !rr.ttl || !d2k_dns_plain_v4(answer,(size_t)n,rr.address,0))return deliver(r,c);
    uint64_t gen=d2k_dns_pending_discover(r->pending,name,rr.address,&r->ranges);
    if(!gen)return deliver(r,c);
    c->prior.width=4;
    memcpy(c->prior.ip,rr.address,4);
    close(c->upstream);c->upstream=-1;
    c->generation=gen;c->phase=WAIT_VERIFIED;
    return 1;
}

/* Only an exact, single native address can initiate selection. */
static int wait_for_check(d2k_dns_runtime *r,transfer *c,int64_t now) {
    if(!c->query_len || !r->retry || r->worker<0 || r->migration)return 0;
    char name[254];
    if(!d2k_dns_question_name(c->query,c->query_len,name) || reserved(r,name))return 0;
    uint8_t q[D2K_DNS_ECS_MAX];
    unsigned w=d2k_dns_cache_question(c->query,c->query_len);
    if(!w || (c->prior.width && c->prior.width!=w))return 0;
    if(w==16 && !c->prior.width)return prefer_selected_v4(r,c,1);
    uint16_t id=(uint16_t)(c->id[0]<<8|c->id[1]);
    size_t len=d2k_dns_question(name,w==16?28:1,id,q,sizeof q),count=0;
    struct d2k_dns_address rr;
    if(!len || d2k_dns_answer_addresses(q,len,c->wire+2,c->size-2,&rr,1,&count,64)
       !=D2K_DNS_ADDRESS_OK || count!=1 || !rr.ttl)return 0;
    d2k_dns_refresh key;
    if(!d2k_dns_begin(1,&key,name,rr.address,w,443,1,id,q,sizeof q))return 0;
    char owner[254];
    const char *failed=NULL;
    uint64_t gen=0;
    if(w==4 && r->unreachable && d2k_dns_instagram(key.name)){
        if(!d2k_dns_plain_v4(c->wire+2,c->size-2,rr.address,0))return 0;
        failed=failed_name(r,key.name,rr.address,now,owner);
        if(!c->prior.width && !failed){
            if(now<c->expires && reply_verified(r,c,now,key.name))return 0;
            gen=d2k_dns_pending_discover(r->pending,key.name,rr.address,&r->ranges);
            if(!gen)return 0;
        }
    }else if(!c->prior.width)return 0;
    /* The resolver can rotate to a different address between two leases. */
    c->prior.width=(uint8_t)w;
    memcpy(c->prior.ip,rr.address,w);
    /* A worker may have committed while the native response was in flight. */
    if(failed && now<c->expires && reply_verified(r,c,now,failed))return 0;
    const char *target=failed?failed:key.name;
    if(!gen)gen=d2k_dns_pending_generation(r->pending,target,rr.address,w);
    if(!gen && r->retry(r->retry_ctx,target,rr.address,w,now))
        gen=d2k_dns_pending_generation(r->pending,target,rr.address,w);
    if(!gen){native_ttl(r,c,now);return 0;}
    /* Do not consume the final slot with a waiter. All clients share the
     * same worker and each keeps its own original transaction and deadline. */
    unsigned free_slots=0;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++)free_slots+=!r->slots[i].expires;
    if(!free_slots){native_ttl(r,c,now);return 0;}
    close(c->upstream);c->upstream=-1;
    c->generation=gen;
    c->phase=WAIT_VERIFIED;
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
    if(wait_for_check(r,c,now))return 1;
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
    if(r && now>=0 && d2k_dns_pending_selected(r->pending))return 30;
    return r && now>=0 && r->lease_until>now?(unsigned)((r->lease_until-now)/1000):0;
}
static void answer_waiter(d2k_dns_runtime *r,transfer *c,int64_t now,int committed) {
    if(c->prior.width==4 && d2k_dns_cache_question(c->query,c->query_len)==16){
        if(committed && now<c->expires)(void)prefer_selected_v4(r,c,0);
    }else if(!committed || now>=c->expires || reserved(r,r->job.name) || !reply_verified(r,c,now,r->job.name))
        native_ttl(r,c,now);
    if(!deliver(r,c) || (now>=c->expires && !advance(r,c,now)))release(c);
}
static void finish(d2k_dns_runtime *r,int64_t now) {
    uint64_t generation=r->job.generation;
    int committed=d2k_dns_pending_finish(r->pending,&r->job,(uint64_t)now/1000);
    if(committed){
        int64_t end=(int64_t)r->job.committed_until*1000;
        if(end>r->lease_until)r->lease_until=end;
    }
    r->deadline=0;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++){
        transfer *c=&r->slots[i];
        if(!c->expires || c->phase!=WAIT_VERIFIED)continue;
        if(c->generation==generation){
            answer_waiter(r,c,now,committed);
            continue;
        }
        /* Another failed IP for this exact question may have queued its
         * own job. That job will be skipped after a durable selection.
         * Answer from the new local record, never from the other packet. */
        char name[254];
        if(committed && !r->job.committed_until && c->expires>now &&
           c->prior.width==r->job.width && d2k_dns_question_name(c->query,c->query_len,name) &&
           !strcmp(name,r->job.name))answer_waiter(r,c,now,1);
    }
}

static void submit(d2k_dns_runtime *r,int64_t now) {
    if(r->worker<0 || r->deadline) return;
    /* Reconsider only live waiters when the worker is actually available. */
    const transfer *first=NULL;
    for(unsigned i=0;i<D2K_DNS_CLIENTS;i++){
        const transfer *c=&r->slots[i];
        if(c->expires<=now || c->phase!=WAIT_VERIFIED)continue;
        if(!first || c->expires<first->expires ||
           (c->expires==first->expires && c->generation<first->generation))first=c;
    }
    if(first)d2k_dns_pending_prefer(r->pending,first->generation);
    d2k_dns_lookup request={0};
    /* Local correlation only. Network transports own their transaction ID. */
    size_t n=d2k_dns_pending_take(r->pending,(uint16_t)now,&r->job,request.query,sizeof request.query);
    if(!n) return;
    if(reserved(r,r->job.name)) { finish(r,now); return; }
    request.generation=r->job.generation;
    request.len=(uint16_t)n;
    request.meta=r->job.meta;
    request.check_selected=r->job.check_selected;
    request.source=r->job.source;
    request.width=r->job.width;
    request.port=r->job.port;
    const char *service=d2k_dns_region_service(r->job.name);
    request.protected_service=service && (r->job.discovery || reserved(r,service));
    memcpy(request.failed,r->job.failed,r->job.width);
    if(send(r->worker,&request,sizeof request,MSG_NOSIGNAL)!=sizeof request) {
        finish(r,now);
        return;
    }
    r->started=now;
    r->deadline=now+15000;
}

static int worker_evidence(d2k_dns_runtime *r,const d2k_dns_result *result,uint64_t start) {
    d2k_dns_refresh *j=&r->job;
    if(!d2k_dns_ecs_prefix(j,result->source))return 0;
    j->source=result->source;
    if(result->original_len){
        const char *service=d2k_dns_region_service(j->name);
        return service && !j->discovery && !reserved(r,service) &&
            d2k_dns_region_answer(j,j->generation,result->wire,result->len,result->original_len,start,&r->ranges);
    }
    return j->meta?d2k_dns_meta_answer(j,j->generation,result->wire,result->len,start,&r->ranges):
                   d2k_dns_refresh_answer(j,j->generation,result->wire,result->len,start);
}
static void complete(d2k_dns_runtime *r,int64_t now) {
    d2k_dns_result result;
    struct iovec iov={&result,sizeof result};
    struct msghdr msg={0};
    msg.msg_iov=&iov;msg.msg_iovlen=1;
    if(recvmsg(r->worker,&msg,0)!=sizeof result || (msg.msg_flags&MSG_TRUNC) ||
       !r->deadline || result.generation!=r->job.generation) return;
    uint64_t gen=r->job.generation, start=(uint64_t)r->started/1000;
    if(r->job.check_selected){
        char addr[INET6_ADDRSTRLEN];
        int failed=now>=r->started && now<r->deadline && result.selected_failed==1 &&
            !result.count && !result.len && !reserved(r,r->job.name) &&
            inet_ntop(r->job.width==4?AF_INET:AF_INET6,r->job.failed,addr,sizeof addr);
        finish(r,now);
        if(failed)d2k_dns_pending_failed(r->pending,r->job.name,addr,443);
        return;
    }
    if(result.count<=D2K_DNS_CHOICES && result.len<=sizeof result.wire &&
       now<r->deadline && now>=r->started && worker_evidence(r,&result,start)) {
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
    /* Restoring a selection changes the gate before poll, without any
     * listener event. Run the post-poll helper once even on an idle LAN. */
    if(r->gate_changed){*wait=0;r->gate_changed=0;}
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
        if(c->expires && now>=c->expires && (c->phase==WAIT_VERIFIED || c->phase==READ_COMPANION))
            answer_waiter(r,c,now,0);
        if(c->expires && now>=c->expires)release(c);
        if(!c->expires) { available++; f[i+2]=(struct pollfd){.fd=-1}; continue; }
        if(*wait<0 || c->expires-now<*wait) *wait=(int)(c->expires-now);
        if(c->phase==WAIT_VERIFIED){f[i+2]=(struct pollfd){.fd=-1};continue;}
        if(c->phase==READ_COMPANION){
            f[i+2]=(struct pollfd){.fd=c->upstream,.events=POLLIN};continue;
        }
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
        if(c->phase==WAIT_VERIFIED){
            if(now>=c->expires)answer_waiter(r,c,now,0);
            continue;
        }
        short ready=f[i+2].revents;
        if(c->phase==READ_COMPANION){
            if(now>=c->expires || (ready&(POLLERR|POLLNVAL|POLLHUP)))answer_waiter(r,c,now,0);
            else if((ready&POLLIN) && !companion(r,c))release(c);
            continue;
        }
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
int d2k_dns_worker_start(const d2k_dns_lookup *req,d2k_dns_refresh *j) {
    char name[254];uint8_t q[D2K_DNS_ECS_MAX];
    if(!req || !j || req->len>sizeof req->query || !d2k_dns_question_name(req->query,req->len,name))return 0;
    uint16_t id=(uint16_t)((req->query[0]<<8)|req->query[1]);
    size_t n=d2k_dns_begin(req->meta,j,name,req->failed,req->width,req->port,
                           req->generation,id,q,sizeof q);
    if(!n || n!=req->len)return 0;
    const uint8_t *prefix=d2k_dns_ecs_prefix(j,req->source);
    if(!prefix)return 0;
    j->source=req->source;
    memcpy(q+n-3,prefix,3);
    return !memcmp(q,req->query,n);
}
int d2k_dns_worker_verify(const d2k_dns_refresh *j,d2k_dns_verify verify,void *ctx,d2k_dns_result *out) {
    if(!j || !out || !verify || !j->generation || j->generation!=out->generation ||
       j->count>D2K_DNS_CHOICES || (j->width!=4 && j->width!=16))return 0;
    out->count=0;
    for(size_t i=0;i<j->count;i++) {
        uint32_t ms=0;
        if(verify(j->name,j->choices[i].ip,&ms,ctx)!=1) continue;
        unsigned k=out->count++;
        memcpy(out->verified[k].ip,j->choices[i].ip,j->width);
        out->verified[k].elapsed_ms=ms;
        out->verified[k].lifetime=j->port==5222?60:30;
    }
    return out->count>0;
}
int d2k_dns_worker_answer(const d2k_dns_lookup *req,const uint8_t *wire,size_t len,
                          const d2k_meta_ranges *ranges,d2k_dns_verify verify,
                          void *ctx,d2k_dns_result *out) {
    if(!req || !out) return 0;
    memset(out,0,sizeof *out);
    out->generation=req->generation;
    d2k_dns_refresh j;
    if(!wire || !verify || len>sizeof out->wire || !d2k_dns_worker_start(req,&j)) return 0;
    if(!(req->meta?d2k_dns_meta_answer(&j,j.generation,wire,len,0,ranges)
                  :d2k_dns_refresh_answer(&j,j.generation,wire,len,0))) return 0;
    out->source=j.source;
    memcpy(out->wire,wire,len);
    out->len=(uint16_t)len;
    return d2k_dns_worker_verify(&j,verify,ctx,out);
}
/* The pilot launcher owns the lease helper. It supplies a nonblocking pipe,
 * not a shell command. Closing the writer also revokes the lease on crash. */
int d2k_dns_runtime_notify(d2k_dns_runtime *r,int fd,int64_t now) {
    if(!r || fd<0)return 0;
    unsigned ttl=d2k_dns_runtime_lease(r,now);
    int64_t expiry=ttl?r->lease_until:0;
    /* The helper accepts at most 30 s. Keep its crash timeout short even
     * for a longer DNS TTL and renew before the temporary rule expires. */
    int renew=ttl>30 || d2k_dns_pending_selected(r->pending);
    if(renew){
        /* A short lease's timestamp is the actual expiry. It cannot
         * substitute for a periodic wakeup with 15 s left in reserve. */
        if(r->renewing && r->notified>now && r->notified<=now+15000)return 1;
        ttl=30;
        expiry=now+15000;
    }else if(!r->renewing && expiry==r->notified)return 1;
    char msg[32];
    int n=snprintf(msg,sizeof msg,"%u\n",ttl);
    if(n<=0 || write(fd,msg,(size_t)n)!=n)return 0;
    r->notified=expiry;
    r->renewing=renew;
    return 1;
}

/* Spawn only while a verified answer exists. The helper never owns DNS.
 * Its pipe closes on exit of the controller, even after SIGKILL. */
int d2k_dns_runtime_gate(d2k_dns_runtime *r,const char *script,const char *bridge,
                         const char *local,const char *policy,int64_t now) {
    if(!r || !r->mask || !script || !bridge || !local || !policy)return 0;
    if(r->helper>0 && waitpid(r->helper,NULL,WNOHANG)==r->helper){
        close(r->notify_fd);r->notify_fd=-1;r->helper=0;r->notified=0;r->renewing=0;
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
