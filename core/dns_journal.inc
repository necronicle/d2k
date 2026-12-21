/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Keenetic journal is an observation source. The scheduler alone decides
 * whether a configured DNS service still needs a recovery experiment. */
#include "d2k_domain.h"
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t anchor; int ready; } dns_journal_cursor;
typedef struct { char names[16][256]; size_t count; } dns_journal_hits;

static int journal_failure(const char *event) {
    return strstr(event,"error") || strstr(event,"failed") ||
           strstr(event,"timed out") || strstr(event,"unexpectedly");
}
static int journal_uri_domain(const char *event,char base[256]) {
    const char *url=strstr(event,"https://");
    size_t scheme=8;
    if(!url){url=strstr(event,"tls://");scheme=6;}
    if(!url){url=strstr(event,"quic://");scheme=7;}
    if(!url)return 0;
    const char *host=url+scheme;
    size_t n=0;
    while(host[n] && host[n]!='/' && host[n]!=':' && host[n]!='"' &&
          host[n]!='?' && !isspace((unsigned char)host[n]))n++;
    if(!n || n>253)return 0;
    char name[256];memcpy(name,host,n);name[n]=0;
    return d2k_domain_base(name,base)==0;
}
static int dns_journal_domain(const char *event,char base[256]) {
    return journal_failure(event) && journal_uri_domain(event,base);
}
static void journal_add(dns_journal_hits *hits,const char *base) {
    for(size_t i=0;i<hits->count;i++)if(!strcmp(hits->names[i],base))return;
    if(hits->count<sizeof hits->names/sizeof hits->names[0])
        strcpy(hits->names[hits->count++],base);
}
/* Ignore whitespace introduced by CLI line wrapping. */
static uint64_t journal_hash(const char *text) {
    uint64_t h=UINT64_C(14695981039346656037);
    for(const unsigned char *p=(const unsigned char *)text;*p;p++)
        if(!isspace(*p)){h^=*p;h*=UINT64_C(1099511628211);}
    return h;
}
static int journal_proxy(const char *tag,size_t len) {
    const char *pid=memchr(tag,'[',len);
    if(pid)len=(size_t)(pid-tag);
    static const char *const names[]={"https-dns-proxy","tls-dns-proxy","quic-dns-proxy"};
    for(size_t i=0;i<sizeof names/sizeof names[0];i++)
        if(strlen(names[i])==len && !memcmp(tag,names[i],len))return 1;
    return 0;
}

/* OpenWrt procd tags stderr with the instance PID. Some https-dns-proxy
 * diagnostics omit the resolver URL. Read -r only from that same executable. */
static int journal_instance_domain(const char *tag,const char *colon,char base[256]) {
    const char *pid=memchr(tag,'[',(size_t)(colon-tag));
    if(!pid || colon-pid<3 || colon[-1]!=']' || colon-pid>12)return 0;
    const char *digits=pid+1;
    for(const char *p=digits;p<colon-1;p++)if(!isdigit((unsigned char)*p))return 0;
    char path[64],args[4096];
    snprintf(path,sizeof path,"/proc/%.*s/cmdline",(int)(colon-1-digits),digits);
    FILE *f=fopen(path,"rb");if(!f)return 0;
    size_t n=fread(args,1,sizeof args,f);
    int valid=feof(f) && !ferror(f);fclose(f);
    if(!valid || !n || args[n-1])return 0;
    const char *name=strrchr(args,'/');
    if(strcmp(name ? name+1 : args,"https-dns-proxy"))return 0;
    for(const char *p=args+strlen(args)+1;p<args+n;p+=strlen(p)+1) {
        if(strcmp(p,"-r") || p+3>=args+n)continue;
        p+=3;
        return !strncmp(p,"https://",8) && journal_uri_domain(p,base);
    }
    return 0;
}

static int openwrt_event(const char *line,char base[256]) {
    char priority[40];int pos=0;
    if(sscanf(line,"%*s %*s %*u %*s %*u %39s %n",priority,&pos)!=1 || !pos)return 0;
    char *level=strchr(priority,'.');
    int syslog_error=level && (!strcmp(level,".warn") || !strcmp(level,".warning") ||
        !strcmp(level,".err") || !strcmp(level,".error") || !strcmp(level,".crit") ||
        !strcmp(level,".alert") || !strcmp(level,".emerg"));
    const char *tag=line+pos,*colon=strchr(tag,':');
    if(!colon || !journal_proxy(tag,(size_t)(colon-tag)))return 0;
    const char *body=colon+1;
    while(*body==' ')body++;
    /* procd assigns stdout a syslog priority independent of the proxy's own. */
    if(body[0]=='[' && body[1] && body[2]==']') {
        if(!strchr("WEF",body[1]))return 0;
    } else if(!syslog_error)return 0;
    if(dns_journal_domain(body,base))return 1;
    if(!journal_failure(body))return 0;
    return journal_instance_domain(tag,colon,base);
}

/* ndmc folds both at word boundaries and inside URLs. Prefer an intact
 * authority across the fold, then retry with the whitespace restored. */
static int journal_cli_domain(const char *line,char base[256]) {
    if(!strchr(line,'\t'))return dns_journal_domain(line,base);
    char joined[8192],words[8192];
    size_t used=0,n=strlen(line);
    if(n>=sizeof words)return 0;
    for(size_t i=0;i<n;i++) {
        words[i]=line[i]=='\t' ? ' ' : line[i];
        if(line[i]!='\t')joined[used++]=line[i];
    }
    joined[used]=0;words[n]=0;
    if(!journal_failure(words) && !journal_failure(joined))return 0;
    return journal_uri_domain(joined,base) || journal_uri_domain(words,base);
}

static void journal_text_record(const char *line,int openwrt,const dns_journal_cursor *cursor,
                                int *after,uint64_t *last,dns_journal_hits *hits) {
    *last=journal_hash(line);
    if(cursor->anchor && *last==cursor->anchor){*after=1;hits->count=0;return;}
    if(!*after)return;
    char base[256];
    if(openwrt) {
        if(openwrt_event(line,base))journal_add(hits,base);
    } else if(*line=='W' || *line=='E') {
        const char *tag=strstr(line,"] ");
        if(!tag)return;
        tag+=2;
        const char *colon=strchr(tag,':');
        if(colon && journal_proxy(tag,(size_t)(colon-tag)) && journal_cli_domain(line,base))
            journal_add(hits,base);
    }
}

static int journal_scan_text(FILE *f,int openwrt,dns_journal_cursor *cursor,dns_journal_hits *hits) {
    dns_journal_hits found={0};
    uint64_t last=0;
    int after=cursor->ready && !cursor->anchor,overflow=0;
    char line[8192],event[8192]="";
    size_t used=0;
    while(fgets(line,sizeof line,f)) {
        char *p=line;
        while(!strncmp(p,"\033[K",3))p+=3;
        size_t n=strcspn(p,"\r\n");p[n]=0;
        if(!*p)continue;
        if(openwrt){journal_text_record(p,1,cursor,&after,&last,&found);continue;}
        if(p[1]==' ' && p[2]=='[') {
            if(used && !overflow)journal_text_record(event,0,cursor,&after,&last,&found);
            used=0;overflow=0;
        } else {
            if(!used || !isspace((unsigned char)*p))continue;
            while(*p==' ' || *p=='\t')p++;
            if(used+1>=sizeof event){overflow=1;continue;}
            event[used++]='\t';
        }
        n=strlen(p);
        if(n>=sizeof event-used){overflow=1;continue;}
        memcpy(event+used,p,n+1);used+=n;
    }
    if(ferror(f))return -1;
    if(used && !overflow)journal_text_record(event,0,cursor,&after,&last,&found);
    if(!openwrt && !last)return -1;
    int lost=cursor->anchor && !after;
    *cursor=(dns_journal_cursor){.anchor=last,.ready=1};
    *hits=found;
    return lost ? 1 : 0;
}
