/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_CACHE_H
#define D2K_TCP16_CACHE_H
#include <fcntl.h>
#include <time.h>
#include "tcp16_store.h"
#include "tcp16_policy.h"

/* Cache only the index of a built-in public control and the selected name.
 * Never store a client address, URL, trial identity or executable plan here.
 * Recompile the program from the validated name after rechecking the line. */
enum { N16_V1=0x4e313601, N16_CACHE_VERSION=0x4e313602, N16_NAME=96, N16_LIFETIME=86400, N16_FORMS=3 };
typedef struct {
    uint64_t line;
    int64_t measured,check_at;
    uint32_t asn;
    uint16_t control;
    uint8_t family,shape,verdict;
    char name[N16_NAME];
} n16_proof;
typedef struct {
    n16_proof entry[2][2][D2K_TCP16_COUNT+1]; /* native v1 prefix */
    n16_proof offer[2][D2K_TCP16_COUNT+1];    /* independent outer form */
} n16_cache;

static inline n16_proof *n16_cached(n16_cache *c,unsigned f,unsigned sh,unsigned i) {
    return sh==2?&c->offer[f][i]:&c->entry[f][sh][i];
}

static inline int64_t n16_next_check(int64_t now) {
    time_t t=(time_t)now;
    struct tm tm;
    if(!localtime_r(&t,&tm))return now+N16_LIFETIME;
    tm.tm_hour=3;tm.tm_min=30;tm.tm_sec=0;tm.tm_isdst=-1;
    time_t next=mktime(&tm);
    if(next<=t) {
        tm.tm_mday++;
        tm.tm_isdst=-1;
        next=mktime(&tm);
    }
    return next>t && next-t<=N16_LIFETIME?(int64_t)next:now+N16_LIFETIME;
}

static inline int n16_cache_path(char *path,size_t cap,const char *catalog,int create) {
    const char *sep=strrchr(catalog,'/');
    if(!sep || sep==catalog || (size_t)(sep-catalog)+sizeof "/measurements/tcp16.net1">cap)return 0;
    memcpy(path,catalog,(size_t)(sep-catalog));
    strcpy(path+(sep-catalog),"/measurements");
    struct stat st;
    if(lstat(path,&st)<0) {
        if(errno!=ENOENT || !create)return 0;
        if(mkdir(path,0700) && errno!=EEXIST)return 0;
        if(lstat(path,&st))return 0;
    }
    if(!S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&022))return 0;
    strcat(path,"/tcp16.net1");
    return 1;
}

static inline int n16_cache_store(const n16_cache *c,const char *catalog) {
    char path[600],tmp[640];
    if(!n16_cache_path(path,sizeof path,catalog,1))return 0;
    snprintf(tmp,sizeof tmp,"%s.XXXXXX",path);
    int fd=mkstemp(tmp);
    if(fd<0)return 0;
    FILE *f=fdopen(fd,"wb");
    if(!f) { close(fd);unlink(tmp);return 0; }
    t16_header hdr={N16_CACHE_VERSION,sizeof *c,1,t16_checksum(c,sizeof *c)};
    int ok=fwrite(&hdr,sizeof hdr,1,f)==1 && fwrite(c,sizeof *c,1,f)==1;
    if(fclose(f) || !ok || rename(tmp,path)) { unlink(tmp);return 0; }
    return 1;
}

static inline int n16_cache_read(n16_cache *c,const char *catalog) {
    char path[600];
    if(!n16_cache_path(path,sizeof path,catalog,0))return 0;
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat st;
    if(fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
       (st.st_mode&077) || (st.st_size!=(off_t)(sizeof *c+sizeof(t16_header)) &&
                            st.st_size!=(off_t)(sizeof c->entry+sizeof(t16_header)))) {
        close(fd);return -1;
    }
    FILE *f=fdopen(fd,"rb");
    if(!f){close(fd);return -1;}
    t16_header h;
    memset(c,0,sizeof *c);
    int ok=fread(&h,sizeof h,1,f)==1 && h.count==1 &&
        ((h.version==N16_CACHE_VERSION && h.stride==sizeof *c) ||
         (h.version==N16_V1 && h.stride==sizeof c->entry)) &&
        fread(c,h.stride,1,f)==1 && fgetc(f)==EOF && !ferror(f) &&
        h.checksum==t16_checksum(c,h.stride);
    fclose(f);
    if(!ok)memset(c,0,sizeof *c);
    return ok?1:-1;
}

static inline int n16_valid_proof(const n16_proof *r,uint64_t line,uint32_t asn,
                                  unsigned family,unsigned shape,int64_t now) {
    if(!line || line!=r->line || r->asn!=asn || r->family!=family || r->shape!=shape ||
       r->measured<=0 || now<r->measured || now-r->measured>=N16_LIFETIME ||
       r->check_at<=r->measured || r->check_at-r->measured>N16_LIFETIME ||
       r->control>N16_NPOINTS || (r->control && n16_points[r->control-1].asn!=asn))return 0;
    if(r->verdict==N16_UNKNOWN)return !r->control && !r->name[0];
    if(r->verdict==N16_PASS)return !r->name[0];
    return r->verdict==N16_CUT && r->name[0] && memchr(r->name,0,sizeof r->name);
}
#endif
