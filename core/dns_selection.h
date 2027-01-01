/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_DNS_SELECTION_H
#define D2K_DNS_SELECTION_H
#include <sys/stat.h>
#include <fcntl.h>
#include <errno.h>
#include <unistd.h>

/* Local address choices belong to the line that established them. No clock,
 * DNS packet, client address or running attempt belongs in this table. */
typedef struct {
    uint64_t line;
    char name[254],terminal[254];
    uint8_t ip[16],failed[16],width,ttl,source;
} dns_choice_record;

typedef struct dns_selection {
    struct dns_selection *next,*alias;
    dns_choice_record value;
} dns_selection;

enum { DNS_SELECTION_BUCKETS=64 };
typedef struct {
    uint64_t line[2];
    dns_selection *names[DNS_SELECTION_BUCKETS],*aliases[DNS_SELECTION_BUCKETS];
    size_t count,active,instagram4;
    char directory[512];
} dns_selections;

static unsigned selection_hash(const char *name,unsigned width) {
    uint32_t hash=2166136261u^width;
    for(;*name;name++)hash=(hash^(uint8_t)*name)*16777619u;
    return hash%DNS_SELECTION_BUCKETS;
}

static dns_selection *selection_find(const dns_selections *s,const char *name,unsigned w,uint64_t line) {
    for(dns_selection *it=s->names[selection_hash(name,w)];it;it=it->next)
        if(it->value.line==line && it->value.width==w && !strcmp(it->value.name,name))return it;
    return NULL;
}

static dns_selection *selection_exact(const dns_selections *s,const char *name,unsigned w) {
    return selection_find(s,name,w,s->line[w==16]);
}

static int selection_alias(const dns_selections *s,const char *name) {
    for(const dns_selection *it=s->aliases[selection_hash(name,4)];it;it=it->alias)
        if(it->value.line==s->line[0] && !strcmp(it->value.terminal,name))return 1;
    return 0;
}

/* Several TLS names can have the same terminal A. Only a common address
 * can answer that question; a failure must still identify a unique owner. */
static const dns_choice_record *selection_answer(const dns_selections *s,const char *name,
                                                  unsigned width,int unique) {
    if(!s->active)return NULL;
    dns_selection *it=selection_exact(s,name,width);
    if(it)return &it->value;
    if(width!=4)return NULL;
    const dns_choice_record *found=NULL;
    for(it=s->aliases[selection_hash(name,width)];it;it=it->alias){
        const dns_choice_record *v=&it->value;
        if(v->line!=s->line[0] || strcmp(v->terminal,name))continue;
        if(found && (unique || memcmp(found->ip,v->ip,4)))return NULL;
        if(!found || found->ttl>v->ttl)found=v;
    }
    return found;
}

static int selection_insert(dns_selections *s,const dns_choice_record *v) {
    if(selection_find(s,v->name,v->width,v->line))return 0;
    dns_selection *it=calloc(1,sizeof *it);
    if(!it)return 0;
    it->value=*v;
    unsigned h=selection_hash(v->name,v->width);
    it->next=s->names[h];s->names[h]=it;
    if(v->terminal[0]){
        h=selection_hash(v->terminal,v->width);
        it->alias=s->aliases[h];s->aliases[h]=it;
    }
    s->count++;
    if(v->line==s->line[v->width==16]){
        s->active++;
        if(v->width==4 && d2k_dns_instagram(v->name))s->instagram4++;
    }
    return 1;
}

static void selection_save(const dns_selections *,int);
static void selection_remove(dns_selections *s,dns_selection *it) {
    const dns_choice_record *v=&it->value;
    unsigned h=selection_hash(v->name,v->width);
    dns_selection **at=&s->names[h];
    while(*at!=it)at=&(*at)->next;
    *at=it->next;
    if(v->terminal[0]){
        h=selection_hash(v->terminal,v->width);
        at=&s->aliases[h];
        while(*at!=it)at=&(*at)->alias;
        *at=it->alias;
    }
    s->count--;
    s->active--;
    if(v->width==4 && d2k_dns_instagram(v->name))s->instagram4--;
    free(it);
    selection_save(s,1);
}

static void selection_drop(dns_selections *s) {
    for(unsigned h=0;h<DNS_SELECTION_BUCKETS;h++){
        dns_selection *it=s->names[h];
        while(it){dns_selection *next=it->next;free(it);it=next;}
    }
    memset(s->names,0,sizeof s->names);
    memset(s->aliases,0,sizeof s->aliases);
    s->count=s->active=s->instagram4=0;
}

static void selection_clear(dns_selections *s) {
    selection_drop(s);
    memset(s->line,0,sizeof s->line);
    s->directory[0]=0;
}

static int selection_commit(dns_selections *s,const d2k_dns_refresh *job,
                             const d2k_dns_choice *a,uint64_t now) {
    unsigned w=job->width;
    uint64_t line=s->line[w==16];
    if(!line || job->port!=443)return 0;
    dns_choice_record v={.line=line,.width=w,.source=job->source,
        .ttl=a->until-now>30?30:(uint8_t)(a->until-now)};
    strcpy(v.name,job->name);
    if(w==4 && job->meta)strcpy(v.terminal,job->canonical);
    memcpy(v.ip,a->ip,w);
    memcpy(v.failed,job->failed,w);
    if(!selection_insert(s,&v))return 0;
    selection_save(s,0);
    return 1;
}


/* Versioned, private, machine-local snapshot. The checksum detects torn or
 * damaged records. Trust comes from file ownership and scope validation. */
typedef struct { uint32_t version,size,count,checksum; } selection_header;
enum { SELECTION_VERSION=0x45435301 };

static uint32_t selection_checksum(uint32_t h,const dns_choice_record *v) {
    const uint8_t *bytes=(const uint8_t *)v;
    for(size_t i=0;i<sizeof *v;i++)h=(h^bytes[i])*16777619u;
    return h;
}

static int selection_dir(const dns_selections *s,int create) {
    struct stat info;
    if(lstat(s->directory,&info)){
        if(errno!=ENOENT || !create)return 0;
        if(mkdir(s->directory,0700) && errno!=EEXIST)return 0;
        if(lstat(s->directory,&info))return 0;
    }
    return S_ISDIR(info.st_mode) && info.st_uid==geteuid() && !(info.st_mode&022);
}

/* A hit never touches flash. An invalidated choice must not return on the
 * next boot, even if writing the smaller snapshot runs out of space. */
static int selection_write(const dns_selections *s,const char *path) {
    if(!s->count)return !unlink(path) || errno==ENOENT;
    char tmp[600];
    snprintf(tmp,sizeof tmp,"%s.XXXXXX",path);
    int fd=mkstemp(tmp);
    if(fd<0)return 0;
    FILE *f=fdopen(fd,"wb");
    if(!f){close(fd);unlink(tmp);return 0;}
    selection_header hdr={SELECTION_VERSION,sizeof(dns_choice_record),(uint32_t)s->count,2166136261u};
    for(unsigned h=0;h<DNS_SELECTION_BUCKETS;h++)
        for(const dns_selection *it=s->names[h];it;it=it->next)
            hdr.checksum=selection_checksum(hdr.checksum,&it->value);
    int ok=fwrite(&hdr,sizeof hdr,1,f)==1;
    for(unsigned h=0;ok && h<DNS_SELECTION_BUCKETS;h++)
        for(const dns_selection *it=s->names[h];ok && it;it=it->next)
            ok=fwrite(&it->value,sizeof it->value,1,f)==1;
    if(fclose(f) || !ok || rename(tmp,path)){unlink(tmp);return 0;}
    return 1;
}

static void selection_save(const dns_selections *s,int revoke) {
    if(!s->directory[0])return;
    if(selection_dir(s,1)){
        char path[544];
        snprintf(path,sizeof path,"%s/ecs.v1",s->directory);
        if(selection_write(s,path))return;
        if(revoke) (void)unlink(path);
    }
    fprintf(stderr,"d2kc: DNS selection not saved\n");
}

static int selection_valid(const dns_choice_record *v,const d2k_meta_ranges *ranges) {
    if(!v->line || (v->width!=4 && v->width!=16) || !v->ttl || v->ttl>30 ||
       !memchr(v->name,0,sizeof v->name) || !memchr(v->terminal,0,sizeof v->terminal) ||
       !d2k_dns_public(v->ip,v->width) || !memcmp(v->ip,v->failed,v->width))return 0;
    d2k_dns_refresh check;
    uint8_t q[D2K_DNS_ECS_MAX];
    int zone=meta_zone(v->name);
    if(!d2k_dns_begin(zone!=0,&check,v->name,v->failed,v->width,443,1,0,q,sizeof q) ||
       strcmp(check.name,v->name) || !d2k_dns_ecs_prefix(&check,v->source))return 0;
    if(zone && (!ranges || (v->width==4?!allowed(ranges,v->ip):
        memcmp(v->ip,"\x2a\x03\x28\x80",4)!=0)))return 0;
    if(!v->terminal[0])return 1;
    return zone && v->width==4 && zone==meta_zone(v->terminal) && strcmp(v->name,v->terminal) &&
        d2k_dns_begin(1,&check,v->terminal,v->failed,4,443,1,0,q,sizeof q) &&
        !strcmp(check.name,v->terminal);
}

static void selection_load(dns_selections *s,const char *catalog,const d2k_meta_ranges *ranges,
                           d2k_dns_reserved reserved,const void *ctx) {
    const char *sep=catalog?strrchr(catalog,'/'):NULL;
    if(!sep || sep==catalog || (size_t)(sep-catalog)+sizeof "/measurements">sizeof s->directory)return;
    memcpy(s->directory,catalog,(size_t)(sep-catalog));
    strcpy(s->directory+(sep-catalog),"/measurements");
    if(!selection_dir(s,0))return;
    char path[544];
    snprintf(path,sizeof path,"%s/ecs.v1",s->directory);
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return;
    struct stat info;
    if(fstat(fd,&info) || !S_ISREG(info.st_mode) || info.st_uid!=geteuid() ||
       (info.st_mode&077) || info.st_nlink!=1){close(fd);return;}
    FILE *f=fdopen(fd,"rb");
    if(!f){close(fd);return;}
    selection_header hdr;
    uint32_t checksum=2166136261u;
    int ok=fread(&hdr,sizeof hdr,1,f)==1 && hdr.version==SELECTION_VERSION &&
        hdr.size==sizeof(dns_choice_record) && hdr.count &&
        (uint64_t)info.st_size==sizeof hdr+(uint64_t)hdr.count*hdr.size;
    for(uint32_t i=0;ok && i<hdr.count;i++){
        dns_choice_record v;
        if(fread(&v,sizeof v,1,f)!=1 || !selection_valid(&v,ranges)){ok=0;break;}
        checksum=selection_checksum(checksum,&v);
        if(reserved(ctx,v.name))continue;
        const char *service=d2k_dns_region_service(v.name);
        if(service && reserved(ctx,service))continue;
        if(v.terminal[0] && reserved(ctx,v.terminal))v.terminal[0]=0;
        ok=selection_insert(s,&v);
    }
    if(fclose(f) || !ok || hdr.checksum!=checksum){
        selection_drop(s);
        fprintf(stderr,"d2kc: invalid DNS selections ignored\n");
    }
}
#endif
