/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_STORE_H
#define D2K_TCP16_STORE_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "tcp16.h"

/* Private local cache, not a catalogue of executable plans. Host ABI changes
 * invalidate the file. A torn write must not revive a partial endpoint. */
typedef struct {
    uint32_t version, stride, count, checksum;
} t16_header;

static inline uint32_t t16_checksum(const void *data,size_t n) {
    const unsigned char *p=data;
    uint32_t v=2166136261u;
    for(size_t i=0;i<n;i++)v=(v^p[i])*16777619u;
    return v;
}

static inline int t16_valid(const t16_row *r) {
    const t16_key *k=&r->key;
    char name[256];
    if(!k->line || k->port!=443 || (k->shape!=D2K_SHAPE_LEGACY && k->shape!=D2K_SHAPE_MODERN) ||
       !t16_public(k->addr,k->family) || !memchr(k->name,0,sizeof k->name) ||
       !t16_name(k->name,name) || strcmp(k->name,name) || !memchr(r->plan,0,sizeof r->plan) ||
       (r->confirmed?(!r->plan[0] || (r->side!=T16_RX && r->side!=T16_TX)):(r->side || r->plan[0])) ||
       !memchr(r->resource,0,sizeof r->resource) ||
       (r->resource[0] && !d2k_resource_path_ok(r->resource)) ||
       r->last_rx>2 || r->mixed<0 || r->mixed>r->checked ||
       r->pair_pass<0 || r->pair_silent<0 || r->pair_pass>r->checked || r->pair_silent>r->checked ||
       r->strikes>7 || r->seen<1 || r->stall<0 || r->stall>r->seen ||
       r->progress<0 || r->progress>r->seen || r->direct<0 || r->direct>r->seen ||
        r->rx_pass<0 || r->rx_pass>r->checked ||
       r->rx_cut<0 || r->rx_cut>r->checked || r->tx_pass<0 || r->tx_pass>r->checked ||
       r->tx_cut<0 || r->tx_cut>r->checked || r->confirmed<0 || r->retry<0)return 0;
    return 1;
}

static inline int t16_save(const t16_history *h,const char *path) {
    char tmp[600];
    int n=snprintf(tmp,sizeof tmp,"%s.XXXXXX",path);
    if(n<1 || (size_t)n>=sizeof tmp || h->count>T16_CAP)return -1;
    int fd=mkstemp(tmp);
    if(fd<0)return -1;
    FILE *f=fdopen(fd,"wb");
    if(!f) { close(fd); unlink(tmp); return -1; }
    size_t size=sizeof *h->rows;
    t16_header hdr={0x54313601u,(uint32_t)size,(uint32_t)h->count,
        t16_checksum(h->rows,h->count*size)};
    int bad=fwrite(&hdr,sizeof hdr,1,f)!=1 || fwrite(h->rows,size,h->count,f)!=h->count;
    if(fclose(f))bad=1;
    if(bad || rename(tmp,path)) { unlink(tmp); return -1; }
    return 0;
}

/* Call once, before processing events. No data is admitted until the whole
 * snapshot has passed length, checksum, address and context validation. */
static inline int t16_load(t16_history *h,const char *path,int64_t now) {
    if(h->count)return -1;
    struct stat st;
    if(lstat(path,&st))return errno==ENOENT?0:-1;
    if(!S_ISREG(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077))return -1;
    FILE *f=fopen(path,"rb");
    if(!f)return -1;
    t16_header hdr;
    size_t size=sizeof *h->rows;
    int bad=fread(&hdr,sizeof hdr,1,f)!=1 || hdr.version!=0x54313601u ||
        hdr.stride!=size || hdr.count>T16_CAP ||
        fread(h->rows,size,hdr.count,f)!=hdr.count || fgetc(f)!=EOF || ferror(f) ||
        hdr.checksum!=t16_checksum(h->rows,hdr.count*size);
    fclose(f);
    if(bad)return -1;
    for(size_t i=0;i<hdr.count;i++)if(!t16_valid(h->rows+i))return -1;
    for(size_t i=0;i<hdr.count;i++) {
        const t16_row *r=h->rows+i;
        if(!t16_recent(r->seen,now,T16_MAX_AGE) || r->checked>now || r->confirmed>now ||
           (r->retry>now && r->retry-now>T16_REFRESH))continue;
        if(h->count!=i)h->rows[h->count]=*r;
        h->count++;
    }
    return (int)h->count;
}

#endif
