/* SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md. */
#define _POSIX_C_SOURCE 200809L
#include "tg_mtproto_discovery.h"
#include <arpa/inet.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#define main collect
#include "map.c"
#undef main

static int calls,scenario;
int tg_mtproto_discover_config(const char *ip,uint16_t port,uint32_t id,uint32_t timeout,
                                int64_t now,tg_dc_snapshot *out) {
    assert(ip && port==443 && timeout==10000 && id==(calls?4u:2u));
    calls++;
    if(scenario==1 || (scenario==2 && calls==1))return -1;
    tg_dc_endpoint *ep=calloc(5,sizeof(*ep));assert(ep);
    for(int i=0;i<5;i++){
        ep[i]=(tg_dc_endpoint){.family=AF_INET,.port=443,.id=i+1,.last_seen=now,
                               .address={149,154,167,(uint8_t)(i+50)}};
    }
    *out=(tg_dc_snapshot){.schema_version=TG_DC_MAP_SCHEMA_VERSION,.fetched_at=now,
        .config_date=now,.config_expires=now+((scenario==3&&calls==1)?-1:3600),
        .this_dc=id,.endpoints=ep,.endpoint_count=5};
    return 0;
}
int main(void) {
    char path[]="/tmp/d2k-map-test.XXXXXX";
    int fd=mkstemp(path);assert(fd>=0);
    FILE *old=fdopen(fd,"w");assert(old);
    long long expiry=(long long)time(NULL)+120;
    fprintf(old,"%lld\n149.154.167.50\n",expiry);assert(!fclose(old));
    char *args[]={"test",path,NULL};
    scenario=1;assert(collect(2,args)!=0 && calls==2);
    FILE *f=fopen(path,"r");long long left=0;
    assert(f && fscanf(f,"%lld",&left)==1 && left==expiry);fclose(f);
    for(scenario=2;scenario<=3;scenario++){
        calls=0;assert(collect(2,args)==0 && calls==2);
        calls=0;assert(collect(2,args)==0 && calls==0);
        assert(!unlink(path));
    }
    scenario=0;calls=0;assert(collect(2,args)==0 && calls==1);
    assert(!unlink(path));puts("Telegram map cache and fallback OK");
}
