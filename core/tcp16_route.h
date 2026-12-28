/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_ROUTE_H
#define D2K_TCP16_ROUTE_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#ifdef __linux__
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

typedef struct {
    char iface[16], via[33];
    unsigned metric;
    int ambiguous;
} t16_route;

/* Read only usable default routes. Equal-cost defaults with different next
 * hops cannot safely be represented by a single line. Ignore kernel rejects. */
static inline void t16_route_read(t16_route *r,int family,const char *text) {
    char iface[16],via[33],dest[33];
    unsigned metric,flags;
    if(family==4) {
        unsigned mask;
        if(sscanf(text,"%15s %8s %8s %x %*u %*u %u %x",iface,dest,via,&flags,&metric,&mask)!=6 ||
           mask || strcmp(dest,"00000000"))return;
    } else {
        unsigned prefix,source;
        if(sscanf(text,"%32s %x %*32s %x %32s %x %*x %*x %x %15s",
                  dest,&prefix,&source,via,&metric,&flags,iface)!=7 || prefix || source ||
           strcmp(dest,"00000000000000000000000000000000"))return;
    }
    if(!(flags&1) || (flags&0x200) || !strcmp(iface,"lo"))return;
    if(r->iface[0] && r->metric<=metric) {
        if(metric==r->metric && (strcmp(r->via,via) || strcmp(r->iface,iface)))r->ambiguous=1;
        return;
    }
    strcpy(r->iface,iface);
    strcpy(r->via,via);
    r->metric=metric;
    r->ambiguous=0;
}

static inline uint64_t t16_mix(uint64_t id,const void *data,size_t n) {
    const uint8_t *bytes=data;
    for(size_t i=0;i<n;i++)id=(id^bytes[i])*UINT64_C(1099511628211);
    return id;
}

static inline uint64_t t16_route_id(const t16_route *r,int family) {
    if(!r->iface[0] || r->ambiguous)return 0;
    uint64_t id=UINT64_C(14695981039346656037)^(unsigned)family;
    id=t16_mix(id,r->iface,strlen(r->iface)+1);
    return t16_mix(id,r->via,strlen(r->via));
}

#ifdef __linux__
typedef struct {
    unsigned index;
    const char *iface;
    uint64_t base, id;
    int quality;
} t16_source;

static inline int t16_address(t16_source src[2],const struct nlmsghdr *h) {
    if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct ifaddrmsg)))return 0;
    const struct ifaddrmsg *a=NLMSG_DATA(h);
    if(a->ifa_family!=AF_INET && a->ifa_family!=AF_INET6)return 1;
    int v6=a->ifa_family==AF_INET6;
    t16_source *s=&src[v6];
    if(!s->index || a->ifa_index!=s->index)return 1;
    size_t size=v6?16:4;
    const void *ip=NULL;
    int left=IFA_PAYLOAD(h);
    for(const struct rtattr *r=IFA_RTA(a);RTA_OK(r,left);r=RTA_NEXT(r,left)) {
        if(r->rta_type==IFA_LABEL && (RTA_PAYLOAD(r)!=strlen(s->iface)+1 ||
           memcmp(RTA_DATA(r),s->iface,RTA_PAYLOAD(r))))return 1;
        /* On point-to-point links IFA_ADDRESS can be the peer. */
        if(r->rta_type==IFA_LOCAL || (r->rta_type==IFA_ADDRESS && !ip)) {
            if(RTA_PAYLOAD(r)!=size)return 0;
            ip=RTA_DATA(r);
        }
    }
    if(left)return 0;
    if(!ip)return 1;
    int q=2;
    if(v6) {
        struct in6_addr addr;
        memcpy(&addr,ip,sizeof addr);
        if(IN6_IS_ADDR_LINKLOCAL(&addr))q=1;
    }
    uint64_t id=t16_mix(s->base,ip,size);
    if(q>s->quality || (q==s->quality && id<s->id)) {
        s->quality=q;
        s->id=id;
    }
    return 1;
}

/* We only need addresses. The extra link dump in getifaddrs() can hang
 * under big-endian QEMU before the controller reaches its main loop.
 * Read a single nonblocking address dump and never use a partial result. */
static inline int t16_addresses(int fd,t16_source src[2]) {
    struct {struct nlmsghdr h;struct ifaddrmsg a;} req={0};
    req.h.nlmsg_len=NLMSG_LENGTH(sizeof req.a);
    req.h.nlmsg_type=RTM_GETADDR;
    req.h.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP;
    req.h.nlmsg_seq=1;
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr *)&kernel,sizeof kernel)
       !=(ssize_t)req.h.nlmsg_len)return 0;
    for(;;) {
        union {struct nlmsghdr h;uint8_t bytes[8192];} msg;
        socklen_t len=sizeof kernel;
        ssize_t got=recvfrom(fd,&msg,sizeof msg,MSG_TRUNC,(struct sockaddr *)&kernel,&len);
        if(got<=0 || (size_t)got>sizeof msg || len<sizeof kernel || kernel.nl_pid)return 0;
        int left=(int)got;
        for(struct nlmsghdr *h=&msg.h;left>0 && NLMSG_OK(h,(unsigned)left);h=NLMSG_NEXT(h,left)) {
            if(h->nlmsg_seq!=1 || (h->nlmsg_flags&NLM_F_DUMP_INTR))return 0;
            if(h->nlmsg_type==NLMSG_DONE) {
                if(h->nlmsg_len==NLMSG_HDRLEN)return 1;
                int error;
                if(h->nlmsg_len<NLMSG_LENGTH(sizeof error))return 0;
                memcpy(&error,NLMSG_DATA(h),sizeof error);
                return !error;
            }
            if(h->nlmsg_type!=RTM_NEWADDR || !t16_address(src,h))return 0;
        }
        if(left)return 0;
    }
}
#endif

/* No network probe. The interface name alone is not sufficient on PPP.
 * Bind the identity to the active address as well. Do not store WAN addresses. */
static inline void t16_read_lines(uint64_t line[2]) {
    line[0]=line[1]=0;
#ifdef __linux__
    t16_route routes[2]={0};
    t16_source src[2]={0};
    for(int i=0;i<2;i++) {
        t16_route *r=&routes[i];
        FILE *f=fopen(i?"/proc/net/ipv6_route":"/proc/net/route","r");
        if(!f)continue;
        char buf[384];
        while(fgets(buf,sizeof buf,f))t16_route_read(r,i?6:4,buf);
        if(ferror(f))r->ambiguous=1;
        fclose(f);
        src[i].base=t16_route_id(r,i?6:4);
        src[i].iface=r->iface;
        if(src[i].base)src[i].index=if_nametoindex(r->iface);
    }
    if(!src[0].index && !src[1].index)return;
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_ROUTE);
    if(fd<0)return;
    if(t16_addresses(fd,src)) {
        line[0]=src[0].id;
        line[1]=src[1].id;
    }
    close(fd);
#endif
}

#endif
