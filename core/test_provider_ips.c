/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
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
    assert(!observe(&ips,cache,cache,"::ffff:192.0.2.1"));
    assert(!observe(&ips,cache,cache,local));
    assert(!observe(&ips,play,"edge.isp.example","2001:db8::d"));
    assert(!observe(&ips,play,play,local));
    assert(!observe(&ips,cache,cache,"2001:db8::1"));
    assert(observe(&ips,play,play,"173.194.6.232"));
    assert(observe(&ips,play,play,"2a00:1450::2"));
    assert(!observe(&ips,"rr2---sn-node.googlevideo.com.example.org",cache,"192.0.2.2"));
    assert(!observe(&ips,"redirector.googlevideo.com",cache,"192.0.2.3"));
    assert(!observe(&ips,cache,cache,"10.1.2.3"));
    assert(!observe(&ips,cache,cache,"::ffff:192.168.1.1"));
    assert(!observe(&ips,play,play,"172.31.1.2"));
    assert(!observe(&ips,play,play,"fd00::1"));
    assert(observe(&ips,"manifest.googlevideo.com","",edge));
    assert(!observe(&ips,"manifest.googlevideo.com","","127.0.0.1"));
    assert(!observe(&ips,play,play,edge));
    assert(!observe(&ips,"ordinary.example","",edge));
    assert(!observe(&ips,yt,yt,edge));
    assert(!observe(&ips,cache,cache,edge));
    assert(d2k_provider_ips_has(&ips,addr,4,999999));
    assert(observe(&ips,cache,cache,"2a00:1450::1"));
    assert(!observe(&ips,cache,cache,"::ffff:173.194.6.231"));
    assert(!observe(&ips,"manifest.googlevideo.com","","192.0.2.4"));
    assert(!observe(&ips,yt,yt,local));
    assert(ips.count==4);
    char path[]="/tmp/d2k-ips-test-XXXXXX"; int fd=mkstemp(path);assert(fd>=0);close(fd);
    assert(!d2k_provider_ips_save(&ips,path,100));
    assert(!d2k_provider_ips_load(&restored,path,999999));
    assert(restored.count==4 && d2k_provider_ips_has(&restored,addr,4,999999));
    assert(inet_pton(AF_INET,local,addr)==1 && !d2k_provider_ips_has(&restored,addr,4,0));
    assert(inet_pton(AF_INET6,"2001:db8::d",addr)==1 && !d2k_provider_ips_has(&restored,addr,6,0));
    FILE *f;
    for(int version=2;version<=3;version++){
        f=fopen(path,"w");assert(f);
        fprintf(f,"d2k-provider-ips %d\n173.194.6.231\n192.0.2.5\n2001:db8::d\n::ffff:192.0.2.6\n",version);
        assert(!fclose(f));
        assert(!d2k_provider_ips_load(&restored,path,0) && restored.count==1 && restored.dirty);
        assert(inet_pton(AF_INET,edge,addr)==1 && d2k_provider_ips_has(&restored,addr,4,0));
        assert(!d2k_provider_ips_save(&restored,path,0));
        assert(!d2k_provider_ips_load(&restored,path,0) && restored.count==1 && !restored.dirty);
    }
    f=fopen(path,"w");assert(f);fputs("d2k-provider-ips 1\n99999999 4 0 192.0.2.22\n",f);fclose(f);
    assert(d2k_provider_ips_load(&restored,path,100)<0 && restored.count==1);
    f=fopen(path,"w");assert(f);fputs("d2k-provider-ips 3\n192.0.2.1\n",f);fclose(f);
    assert(!d2k_provider_ips_load(&restored,path,0) && !restored.count && restored.dirty);
    assert(!d2k_provider_ips_save(&restored,path,0));
    assert(!d2k_provider_ips_load(&restored,path,0) && !restored.count && !restored.dirty);
    struct utimbuf stamp={123456789,123456789};
    for(int i=1;i<=2;i++){
        char tmp[]="/tmp/d2k-replace-XXXXXX";
        int next=mkstemp(tmp);assert(next>=0);
        FILE *out=fdopen(next,"w");assert(out);
        fprintf(out,"d2k-provider-ips 3\n173.194.6.%d\n",i);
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
    puts("provider DNS admission, shared IP, ISP GGC exclusion, persistence and legacy rejection: OK");
    return 0;
}
