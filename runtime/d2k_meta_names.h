// SPDX-FileCopyrightText: 2026 Necronicle
// SPDX-License-Identifier: MIT
// D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
// MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
// See LICENSE and THIRD_PARTY_NOTICES.md.
#ifndef D2K_META_NAMES_H
#define D2K_META_NAMES_H

#include <stddef.h>
#include <string.h>

#define D2K_META_NAME_MAX 253
#define D2K_META_RESOLVE_MAX_NAMES 32
#define D2K_META_RESOLVE_BODY_LIMIT 2048

static const char *const d2k_meta_builtin_hosts[]={
    /* META_HOSTS_BEGIN */
    "instagram.com","www.instagram.com","graph.instagram.com","api.instagram.com",
    "i.instagram.com","instagram.c10r.instagram.com","static.cdninstagram.com",
    "scontent.cdninstagram.com","static.xx.fbcdn.net","scontent.xx.fbcdn.net",
    /* META_HOSTS_END */
#ifdef D2K_RESOLVER_LEGACY_CLIENTS
    /* Older routers still send these alongside Instagram. */
    "web.whatsapp.com","www.whatsapp.com","scontent.whatsapp.net","graph.whatsapp.com",
    "v.whatsapp.com","static.whatsapp.net","mmg.whatsapp.net","pps.whatsapp.net"
#endif
};
#define D2K_META_BUILTIN_NAMES (sizeof d2k_meta_builtin_hosts / sizeof d2k_meta_builtin_hosts[0])

/* Keep these recurring app entry points ahead of the rolling observations. */
static const char *const d2k_instagram_app_hosts[]={
    "test-gateway.instagram.com", "i-fallback.instagram.com", "graph-fallback.instagram.com"
};
#define D2K_META_APP_NAMES (sizeof d2k_instagram_app_hosts / sizeof d2k_instagram_app_hosts[0])
#define D2K_META_RECENT_NAMES (D2K_META_RESOLVE_MAX_NAMES - D2K_META_BUILTIN_NAMES - D2K_META_APP_NAMES)

static inline int d2k_meta_builtin_name(const char *name) {
    for(size_t i=0;i<D2K_META_BUILTIN_NAMES;i++)
        if(!strcmp(name,d2k_meta_builtin_hosts[i]))return 1;
    return 0;
}

static inline int d2k_meta_app_slot(const char *name) {
    for(size_t i=0;i<D2K_META_APP_NAMES;i++)
        if(!strcmp(name,d2k_instagram_app_hosts[i]))return (int)i;
    return -1;
}

static inline int d2k_meta_observed_name(const char *name) {
    static const char *const zones[]={
        "instagram.com", "cdninstagram.com", "fbcdn.net",
#ifdef D2K_RESOLVER_LEGACY_CLIENTS
        "whatsapp.com", "whatsapp.net"
#endif
    };
    size_t len=strlen(name), label=0;
    if(len>D2K_META_NAME_MAX || strstr(name,"-netseer-ipaddr-assoc."))return 0;
    int zone=0;
    for(size_t i=0;i<sizeof zones/sizeof zones[0];i++){
        size_t n=strlen(zones[i]);
        if(len>=n && (len==n || name[len-n-1]=='.') &&
           !strcmp(name+len-n,zones[i])){zone=1;break;}
    }
    if(!zone)return 0;
    for(size_t i=0;i<len;i++){
        char c=name[i];
        if(c=='.'){
            if(!label || name[i-1]=='-')return 0;
            label=0;
            continue;
        }
        if(!((c>='a' && c<='z') || (c>='0' && c<='9') || (label && c=='-')))return 0;
        if(++label>63)return 0;
    }
    return label && name[len-1]!='-';
}

#endif
