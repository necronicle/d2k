/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_listener.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

int tg_listener_decode_original_dst(const uint8_t *raw,size_t len,uint16_t *port,uint8_t ipv4[4]) {
    uint16_t family,network_port;
    if(!raw||!port||!ipv4||len<8)return -1;
    memcpy(&family,raw,sizeof(family));
    if(family!=AF_INET)return -1;
    memcpy(&network_port,raw+2,sizeof(network_port));*port=ntohs(network_port);
    memcpy(ipv4,raw+4,4);return *port?0:-1;
}

int tg_listener_is_self_dial(const uint8_t ip[4],uint16_t port,const uint16_t *ports,size_t count) {
    if(!ip)return 1;
    for(size_t i=0;i<count;i++)if(ports&&ports[i]==port)return 1;
    if(ip[0]==0 || ip[0]==10 || ip[0]==127 ||
       (ip[0]==169&&ip[1]==254) || (ip[0]==172&&ip[1]>=16&&ip[1]<=31) ||
       (ip[0]==192&&ip[1]==168))return 1;
    return 0;
}

int tg_listener_get_original_dst(int fd,uint16_t *port,uint8_t ipv4[4]) {
#if defined(__linux__)
    struct sockaddr_in addr; socklen_t len=sizeof(addr);
    memset(&addr,0,sizeof(addr));
    if(getsockopt(fd,SOL_IP,TG_SO_ORIGINAL_DST,&addr,&len)!=0)return -1;
    return tg_listener_decode_original_dst((const uint8_t *)&addr,len,port,ipv4);
#else
    (void)fd;(void)port;(void)ipv4;return -1;
#endif
}

int tg_listener_decode6(const void *raw,size_t len,uint8_t ip[16]) {
    struct sockaddr_in6 dst;
    if (!raw || !ip || len<sizeof dst) return -1;
    memcpy(&dst,raw,sizeof dst);
    if (dst.sin6_family!=AF_INET6 || (ntohs(dst.sin6_port)!=443 && ntohs(dst.sin6_port)!=5222) ||
        (dst.sin6_addr.s6_addr[0]&0xe0)!=0x20) return -1;
    memcpy(ip,&dst.sin6_addr,16);
    return 0;
}

int tg_listener_original6(int fd,uint16_t *port,uint8_t ip[16]) {
#ifdef __linux__
    struct sockaddr_in6 dst={0};
    socklen_t len=sizeof dst;
    if (getsockopt(fd,IPPROTO_IPV6,TG_SO_ORIGINAL_DST,&dst,&len)!=0) return -1;
    *port=ntohs(dst.sin6_port);
    return tg_listener_decode6(&dst,len,ip);
#else
    (void)fd; (void)port; (void)ip; return -1;
#endif
}
