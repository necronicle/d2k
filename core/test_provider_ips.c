/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <stdlib.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <utime.h>
#include "d2k_provider_ips.h"

static int observe(d2k_provider_ips *ips, const char *q, const char *owner, const char *ip) {
    d2k_dns_answer a={.count=1};
    int af=strchr(ip, ':') ? AF_INET6 : AF_INET;
    a.type=af==AF_INET?1:28;
    strcpy(a.question,q); strcpy(a.name,owner);
    assert(inet_pton(af,ip,a.addresses[0])==1);
    return d2k_provider_ips_observe(ips,&a,100);
}
int main(void) {
    d2k_provider_ips ips={0}, restored={0};
    const char *cache="RR2---SN-4G5EDNRS.GOOGLEVIDEO.COM.";
    const char *play="r1.sn-node.gvt1.com";
    const char *yt="rr2---sn-example.c.youtube.com";
    const char *edge="173.194.6.231", *local="192.0.2.1";
    uint8_t addr[16]={0}; assert(inet_pton(AF_INET,edge,addr)==1);
    assert(!observe(&ips,"other.example",cache,edge));
    assert(!observe(&ips,"redirector.gvt1.com",play,edge));
    assert(!observe(&ips,yt,yt,edge));
    assert(!observe(&ips,cache,cache,local));
    assert(!observe(&ips,"manifest.googlevideo.com","","127.0.0.1"));
    assert(observe(&ips,play,play,edge));
    assert(!observe(&ips,"ordinary.example","",edge));
    assert(!observe(&ips,yt,yt,edge));
    assert(!observe(&ips,cache,cache,edge));
    assert(d2k_provider_ips_has(&ips,addr,4,999999));
    assert(observe(&ips,cache,cache,"2a00:1450::1"));
    assert(!observe(&ips,cache,cache,"::ffff:173.194.6.231"));
    assert(observe(&ips,"manifest.googlevideo.com","",local));
    assert(observe(&ips,yt,yt,local)); /* ISP cache withdraws an existing IP */
    assert(ips.count==2);
    char path[]="/tmp/d2k-ips-test-XXXXXX"; int fd=mkstemp(path);assert(fd>=0);close(fd);
    assert(!d2k_provider_ips_save(&ips,path,100));
    assert(!d2k_provider_ips_load(&restored,path,999999));
    assert(restored.count==2 && d2k_provider_ips_has(&restored,addr,4,999999));
    FILE *f=fopen(path,"w");assert(f);fputs("d2k-provider-ips 1\n99999999 4 0 192.0.2.22\n",f);fclose(f);
    assert(d2k_provider_ips_load(&restored,path,100)<0 && restored.count==2);
    struct utimbuf stamp={123456789,123456789};
    for(int i=1;i<=2;i++){
        char tmp[]="/tmp/d2k-replace-XXXXXX";
        int next=mkstemp(tmp);assert(next>=0);
        FILE *out=fdopen(next,"w");assert(out);
        fprintf(out,"d2k-provider-ips 2\n192.0.2.%d\n",i);
        assert(!fclose(out) && !utime(tmp,&stamp) && !rename(tmp,path));
        assert(!d2k_provider_ips_refresh(&restored,path,100));
        assert(restored.count==1 && restored.entries[0].address[3]==i);
        d2k_provider_ip *before=restored.entries;
        assert(!d2k_provider_ips_refresh(&restored,path,100) && restored.entries==before);
    }
    assert(!unlink(path));
    assert(!d2k_provider_ips_refresh(&restored,path,100) && !restored.count);
    d2k_provider_ips_free(&ips);d2k_provider_ips_free(&restored);
    unlink(path);
    puts("provider DNS admission, shared IP, direct caches, persistence and legacy rejection: OK");
    return 0;
}
