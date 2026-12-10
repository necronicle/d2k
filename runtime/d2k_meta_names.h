// SPDX-FileCopyrightText: 2026 Necronicle
// SPDX-License-Identifier: MIT
#ifndef D2K_META_NAMES_H
#define D2K_META_NAMES_H

#include <stddef.h>
#include <string.h>

/* The VPS typically receives the 18 built-ins in the same 2048-byte
   request. Five fully qualified names still fit at the DNS length limit. */
#define D2K_META_RECENT_NAMES 5
#define D2K_META_NAME_MAX 253

static inline int d2k_meta_media_name(const char *name) {
    static const char *const suffixes[]={
        ".cdninstagram.com", ".fbcdn.net", ".whatsapp.net"
    };
    size_t len=strlen(name), label=0;
    if(len>D2K_META_NAME_MAX ||
       (strncmp(name,"scontent-",9) && strncmp(name,"video-",6)))return 0;
    int zone=0;
    for(size_t i=0;i<sizeof suffixes/sizeof suffixes[0];i++){
        size_t n=strlen(suffixes[i]);
        if(len>n && !strcmp(name+len-n,suffixes[i])){zone=1;break;}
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
