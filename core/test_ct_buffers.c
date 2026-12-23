/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE
#undef NDEBUG
#include <assert.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "ct_proc.h"

/* Force several generations through the real worker. Only the worker writes
 * counters. The main thread inspects them after join. */
static unsigned scans, grows, maps, unmaps, trims;
static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static int finished, inject_faults;
static int64_t now_ms(void) { return 1000; }
static FILE *table(const char *, const char *);
#define CT_REFRESH_MS (scans >= 10 ? 60000 : 0)
#define fopen table
#define realloc(p,n) (grows++, realloc(p,n))
/* In the second pass refuse the second mapping and first page release. */
#define mmap(...) (++maps == 2 && inject_faults ? MAP_FAILED : mmap(__VA_ARGS__))
#define munmap(...) (unmaps++, munmap(__VA_ARGS__))
#define madvise(...) (++trims == 1 && inject_faults ? -1 : madvise(__VA_ARGS__))
#include "ct_snapshot.h"
#undef madvise
#undef munmap
#undef mmap
#undef realloc
#undef fopen

static FILE *table(const char *path, const char *mode) {
    assert(!strcmp(path, "/proc/net/nf_conntrack") && !strcmp(mode, "r"));
    d2k_ct_tuple key = {.family=4, .proto=6, .src={10,0,0,1}, .dst={10,0,0,2},
                        .sport_be={0,1}, .dport_be={1,187}};
    d2k_ct_info out;
    if (scans) {
        int found = ct_snapshot_lookup(&key, &out);
        if (scans == 1 && inject_faults) assert(!found && !ct_current);
        else if (scans == 3 || scans == 8 || scans == 9) assert(!found);
        else assert(found && out.reply_bytes == scans);
        if (scans == 2) assert(ct_current->count == CT_MAX_ROWS);
    }
    ++scans;
    if (scans == 10) {
        pthread_mutex_lock(&gate);
        finished = 1;
        pthread_cond_signal(&ready);
        pthread_mutex_unlock(&gate);
        return NULL;
    }
    if (scans == 8) return NULL;
    FILE *f = tmpfile();
    assert(f);
    unsigned rows = scans <= 2 ? CT_MAX_ROWS : scans == 3 ? CT_MAX_ROWS+1 :
                    scans == 9 ? 0 : 1;
    for (unsigned i=1; i<=rows; ++i)
        fprintf(f, "ipv4 2 tcp 6 30 ESTABLISHED src=10.0.0.1 dst=10.0.0.2 "
                "sport=%u dport=443 packets=1 bytes=0 src=10.0.0.2 dst=10.0.0.1 "
                "sport=443 dport=%u packets=1 bytes=%u\n", i, i, scans);
    rewind(f);
    return f;
}

static void run(int faults) {
    inject_faults = faults;
    finished = 0;
    scans = grows = maps = unmaps = trims = 0;
    ct_worker_start();
    assert(ct_running);
    pthread_mutex_lock(&gate);
    while (!finished) pthread_cond_wait(&ready, &gate);
    pthread_mutex_unlock(&gate);
    ct_worker_stop();
    printf("ct scans=%u realloc=%u maps=%u unmaps=%u trims=%u\n",
           scans, grows, maps, unmaps, trims);
    fflush(stdout);
    assert(!ct_current && scans == 10 && grows == 0);
    assert(maps == 2u + faults && unmaps == 2 && trims == 2u + faults);
}

int main(void) {
    alarm(30);
    run(0);
    run(1);
    return 0;
}
