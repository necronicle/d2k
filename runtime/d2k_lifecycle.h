/* SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_LIFECYCLE_H
#define D2K_LIFECYCLE_H

#include "d2k_runtime.h"
#include "d2k_diagnostics_files.h"
#include <signal.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>

#define D2K_LIFE_LIMIT 32768
#define D2K_HEARTBEAT_STALE_MS 10000

/* Строгий C99 на macOS не объявляет O_NOFOLLOW, хотя на целевом Linux он
   есть. Ноль здесь означает обычное открытие; защита от подмены через
   символическую ссылку остаётся там, где флаг поддерживается. */
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

/* Only the fixed call-site event labels and daemon build identity enter this
 * private file. The health record's peer and the live payload never enter it. */
static inline int d2k_life_event(const char *dir, const char *name, long pid,
                                 const char *version, const char *event, int code) {
    char line[256], path[512], tmp[512];
    int n = snprintf(line,sizeof line,"%lld %s pid=%ld version=%s %s %s=%d\n",
                     (long long)time(NULL),name,pid,version,event,strncmp(event,"live.",5)==0?"errno":"code",code);
    if (n<=0 || (size_t)n>=sizeof line || !d2k_runtime_id_valid(version) ||
        d2k_diag_dir(dir,1) || d2k_diag_path(path,sizeof path,dir,"lifecycle.log") ||
        d2k_diag_path(tmp,sizeof tmp,dir,"lifecycle.new")) return -1;
    int lock=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if (lock<0) return -1;
    int rc=-1;
#ifdef LOCK_EX
    if (flock(lock,LOCK_EX)<0) goto done;
#endif
    FILE *old=fopen(path,"rb");
    if (!old && errno!=ENOENT) goto done;
    int fd=open(tmp,O_CREAT|O_TRUNC|O_NOFOLLOW|O_WRONLY,0600);
    FILE *out=fd<0 ? NULL : fdopen(fd,"wb");
    if (!out) {
        if (fd>=0) close(fd);
        if (old) fclose(old);
        goto done;
    }
    int ok=1;
    if (old) {
        struct stat st;
        ok=fstat(fileno(old),&st)==0 && S_ISREG(st.st_mode);
        if (ok && st.st_size>D2K_LIFE_LIMIT-n) {
            ok=fseeko(old,st.st_size-D2K_LIFE_LIMIT/2,SEEK_SET)==0;
            int c;
            while (ok && (c=fgetc(old))!=EOF && c!='\n') {}
        }
        char buf[2048];
        size_t count;
        while (ok && (count=fread(buf,1,sizeof buf,old))!=0)
            ok=fwrite(buf,1,count,out)==count;
        if (ferror(old)) ok=0;
        fclose(old);
    }
    if (ok) ok=fwrite(line,1,(size_t)n,out)==(size_t)n;
    if (fclose(out)) ok=0;
    if (ok) rc=rename(tmp,path);
    if (rc) unlink(tmp);
done:
    close(lock);
    return rc;
}

typedef struct {
    long pid;
    unsigned long long ticks, ms;
    char boot[65], version[65];
} d2k_health;

static inline int d2k_health_read(const char *path, d2k_health *h) {
    FILE *f=fopen(path,"r");
    if (!f) return -1;
    char line[512];
    int ok=fgets(line,sizeof line,f) &&
        sscanf(line,"D2KH1 %ld %llu %llu %64s %64s",&h->pid,&h->ticks,
               &h->ms,h->boot,h->version)==5 && h->pid>0 && h->pid<=INT_MAX &&
        d2k_runtime_id_valid(h->version);
    fclose(f);
    return ok ? 0 : -1;
}

static inline void d2k_life_start(const char *dir,const char *path,const char *name) {
    d2k_health prev;
    const char *event=d2k_health_read(path,&prev)==0 ? "restart" : "start";
    d2k_life_event(dir,name,(long)getpid(),D2K_RELEASE_ID,event,0);
}
#endif
