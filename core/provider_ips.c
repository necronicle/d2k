/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "d2k_provider_ips.h"
#include <arpa/inet.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static int suffix(const char *name,const char *domain) {
    size_t n=strlen(name), d=strlen(domain);
    if(n && name[n-1]=='.') n--;
    return n>=d && !strncasecmp(name+n-d,domain,d) &&
        (n==d || name[n-d-1]=='.');
}
/* Recognize both rrN---sn-... and rN.sn-... cache hostnames. */
static int cache_cluster(const char *name,const char *domain) {
    size_t n=strlen(name),d=strlen(domain);
    if(n && name[n-1]=='.')n--;
    if(n<=d+1 || strncasecmp(name+n-d,domain,d) || name[n-d-1]!='.')return 0;
    size_t prefix=n-d-1,i=0;
    if(i>=prefix || (name[i]!='r' && name[i]!='R'))return 0;
    i++;
    if(i<prefix && (name[i]=='r' || name[i]=='R'))i++;
    size_t digits=i;
    while(i<prefix && name[i]>='0' && name[i]<='9')i++;
    if(i==digits)return 0;
    if(i+3<=prefix && !strncmp(name+i,"---",3))i+=3;
    else if(i<prefix && name[i]=='.')i++;
    else return 0;
    if(i+3>prefix || strncasecmp(name+i,"sn-",3))return 0;
    i+=3;
    if(i==prefix)return 0;
    for(;i<prefix;i++)
        if(!((name[i]>='a'&&name[i]<='z') ||
             (name[i]>='A'&&name[i]<='Z') ||
             (name[i]>='0'&&name[i]<='9') || name[i]=='-'))return 0;
    return 1;
}
/* Admission follows the DNS question. A CNAME in an unrelated answer is
 * never an authorization to intercept a SYN to its address. */
static int google_address(const uint8_t *ip,int family) {
    static const struct { uint8_t family,bits,net[16]; } prefixes[]={
#include "google_prefixes.inc"
    };
    for(size_t i=0;i<sizeof prefixes/sizeof prefixes[0];i++) {
        unsigned bytes=prefixes[i].bits/8, bits=prefixes[i].bits%8;
        if(prefixes[i].family==family && !memcmp(ip,prefixes[i].net,bytes) &&
           (!bits || ((ip[bytes]^prefixes[i].net[bytes])>>(8-bits))==0))return 1;
    }
    return 0;
}
static int unicast(const d2k_provider_ip *ip) {
    const uint8_t *a=ip->address;
    static const uint8_t zero[16]={0}, loop[16]={[15]=1};
    if(ip->family==4)
        return a[0]!=0 && a[0]!=10 && !(a[0]==172 && (a[1]&240)==16) &&
            !(a[0]==192 && a[1]==168) && a[0]!=127 && (a[0]&240)!=224 &&
            !(a[0]==169 && a[1]==254) && memcmp(a,"\xff\xff\xff\xff",4);
    return memcmp(a,zero,16) && memcmp(a,loop,16) && a[0]!=255 && (a[0]&254)!=252 &&
        !(a[0]==0xfe && (a[1]&0xc0)==0x80);
}
static d2k_provider_ip key(const uint8_t *addr,int family) {
    static const uint8_t mapped[12]={[10]=255,[11]=255};
    d2k_provider_ip ip={0};
    if(family==6 && !memcmp(addr,mapped,12)){family=4;addr+=12;}
    ip.family=(uint8_t)family;
    memcpy(ip.address,addr,family==4?4:16);
    return ip;
}
static size_t position(const d2k_provider_ips *ips,const d2k_provider_ip *ip,int *found) {
    size_t lo=0,hi=ips->count;
    while(lo<hi) {
        size_t mid=lo+(hi-lo)/2;
        int cmp=memcmp(&ips->entries[mid],ip,sizeof *ip);
        if(cmp<0)lo=mid+1; else hi=mid;
    }
    *found=lo<ips->count && !memcmp(&ips->entries[lo],ip,sizeof *ip);
    return lo;
}
static int insert_ip(d2k_provider_ips *ips,const d2k_provider_ip *ip) {
    int found;
    size_t pos=position(ips,ip,&found);
    if(found)return 0;
    if(ips->count==ips->cap) {
        if(ips->cap>SIZE_MAX/2/sizeof *ip)return -1;
        size_t cap=ips->cap?ips->cap*2:32;
        void *entries=realloc(ips->entries,cap*sizeof *ip);
        if(!entries)return -1;
        ips->entries=entries;ips->cap=cap;
    }
    memmove(ips->entries+pos+1,ips->entries+pos,(ips->count-pos)*sizeof *ip);
    ips->entries[pos]=*ip;ips->count++;
    ips->dirty=1;
    return 1;
}
int d2k_provider_ips_observe(d2k_provider_ips *ips,const d2k_dns_answer *a,uint64_t now) {
    (void)now;
    if(!ips||!a||a->count>D2K_DNS_ANSWER_MAX_ADDR||(a->type!=1&&a->type!=28))return 0;
    int cache= cache_cluster(a->question,"gvt1.com") || cache_cluster(a->question,"googlevideo.com");
    if(!cache && !suffix(a->question,"googlevideo.com"))return 0;
    int changed=0;
    for(size_t i=0;i<a->count;i++) {
        d2k_provider_ip ip=key(a->addresses[i],a->type==1?4:6);
        if(!unicast(&ip))continue;
        /* Only a recognized cache question authorizes an ISP address.
         * dns_capture follows the question's CNAME chain and ignores other RRs. */
        if(!cache && !google_address(ip.address,ip.family))continue;
        int result=insert_ip(ips,&ip);
        if(result<0)return -1;
        changed |= result;
    }
    return changed;
}
int d2k_provider_ips_has(const d2k_provider_ips *ips,const uint8_t *address,int family,uint64_t now) {
    (void)now;
    if(!ips||!address||(family!=4&&family!=6))return 0;
    d2k_provider_ip ip=key(address,family);
    int found;
    (void)position(ips,&ip,&found);
    return found;
}
void d2k_provider_ips_free(d2k_provider_ips *ips) {
    free(ips->entries);
    memset(ips,0,sizeof *ips);
}
int d2k_provider_ips_load(d2k_provider_ips *ips,const char *path,uint64_t now) {
    (void)now;
    if(!ips||!path)return -1;
    FILE *f=fopen(path,"r");
    if(!f)return -1;
    d2k_provider_ips fresh={0};
    char line[128];
    /* v2 also admitted non-cache names outside Google. Relearn those IPs
     * from DNS instead of treating an old address alone as GGC evidence. */
    int header=fgets(line,sizeof line,f)!=NULL;
    int legacy=header && !strcmp(line,"d2k-provider-ips 2\n");
    int ok=legacy || (header && !strcmp(line,"d2k-provider-ips 3\n"));
    while(ok && fgets(line,sizeof line,f)) {
        size_t n=strcspn(line,"\n");
        if(line[n]!='\n'){ok=0;break;}
        line[n]=0;
        uint8_t addr[16];
        int family=strchr(line,':')?6:4;
        if(inet_pton(family==4?AF_INET:AF_INET6,line,addr)!=1){ok=0;break;}
        d2k_provider_ip ip=key(addr,family);
        if(legacy && !google_address(ip.address,ip.family))continue;
        if(!unicast(&ip)||insert_ip(&fresh,&ip)<0)ok=0;
    }
    if(ferror(f))ok=0;
    fclose(f);
    if(ok){d2k_provider_ips_free(ips);fresh.dirty=legacy;*ips=fresh;}
    else d2k_provider_ips_free(&fresh);
    return ok?0:-1;
}
int d2k_provider_ips_save(d2k_provider_ips *ips,const char *path,uint64_t now) {
    if(!ips||!path)return -1;
    (void)now;
    size_t n=strlen(path);
    char *tmp=malloc(n+12);
    if(!tmp)return -1;
    memcpy(tmp,path,n);memcpy(tmp+n,".tmp.XXXXXX",12);
    int fd=mkstemp(tmp);
    if(fd<0){free(tmp);return -1;}
    FILE *f=fdopen(fd,"w");
    if(!f){close(fd);unlink(tmp);free(tmp);return -1;}
    int ok=fputs("d2k-provider-ips 3\n",f)>=0;
    for(size_t i=0;ok&&i<ips->count;i++) {
        const d2k_provider_ip *e=&ips->entries[i];
        char address[INET6_ADDRSTRLEN];
        if(!inet_ntop(e->family==4?AF_INET:AF_INET6,e->address,address,sizeof address) ||
           fprintf(f,"%s\n",address)<0)ok=0;
    }
    if(ok && fflush(f))ok=0;
    if(ok && fsync(fd))ok=0;
    if(fclose(f))ok=0;
    if(ok && rename(tmp,path))ok=0;
    if(!ok)unlink(tmp);
    else ips->dirty=0;
    free(tmp);
    return ok?0:-1;
}

/* Single reader of the boot-local set. The writer publishes with rename.
 * A failed read must not acknowledge the new generation. */
int d2k_provider_ips_refresh(d2k_provider_ips *ips,const char *path,uint64_t now) {
    struct stat st;
    if(!ips || !path)return -1;
    if(stat(path,&st)) {
        if(errno!=ENOENT)return -1;
        if(ips->cached || ips->entries)d2k_provider_ips_free(ips);
        return 0;
    }
#ifdef __APPLE__
    uint64_t ns=st.st_mtimespec.tv_nsec;
#else
    uint64_t ns=st.st_mtim.tv_nsec;
#endif
    if(ips->cached && ips->device==(uint64_t)st.st_dev && ips->inode==(uint64_t)st.st_ino &&
       ips->size==(uint64_t)st.st_size && ips->mtime_sec==(uint64_t)st.st_mtime &&
       ips->mtime_nsec==ns)return 0;
    if(d2k_provider_ips_load(ips,path,now))return -1;
    ips->device=st.st_dev;
    ips->inode=st.st_ino;
    ips->size=st.st_size;
    ips->mtime_sec=st.st_mtime;
    ips->mtime_nsec=ns;
    ips->cached=1;
    return 0;
}
