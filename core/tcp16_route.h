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
#include <ifaddrs.h>
#include <netinet/in.h>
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

/* No network probe. The interface name alone is not sufficient on PPP.
 * Bind the identity to the active address as well. Do not store WAN addresses. */
static inline void t16_read_lines(uint64_t line[2]) {
    line[0]=line[1]=0;
#ifdef __linux__
    struct ifaddrs *list=NULL;
    if(getifaddrs(&list)!=0)return;
    for(int i=0;i<2;i++) {
        t16_route r={0};
        FILE *f=fopen(i?"/proc/net/ipv6_route":"/proc/net/route","r");
        if(!f)continue;
        char buf[384];
        while(fgets(buf,sizeof buf,f))t16_route_read(&r,i?6:4,buf);
        if(ferror(f))r.ambiguous=1;
        fclose(f);
        uint64_t base=t16_route_id(&r,i?6:4);
        if(!base)continue;
        int quality=0;
        for(const struct ifaddrs *a=list;a;a=a->ifa_next) {
            if(!a->ifa_addr || !a->ifa_name || strcmp(a->ifa_name,r.iface) ||
               a->ifa_addr->sa_family!=(i?AF_INET6:AF_INET))continue;
            uint64_t id;
            int q=2;
            if(i) {
                const struct in6_addr *ip=&((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
                if(IN6_IS_ADDR_LINKLOCAL(ip))q=1;
                id=t16_mix(base,ip,sizeof *ip);
            } else {
                const struct in_addr *ip=&((const struct sockaddr_in *)a->ifa_addr)->sin_addr;
                id=t16_mix(base,ip,sizeof *ip);
            }
            if(q>quality || (q==quality && id<line[i])) {
                quality=q;
                line[i]=id;
            }
        }
    }
    freeifaddrs(list);
#endif
}

#endif
