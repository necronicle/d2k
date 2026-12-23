/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_CT_SNAPSHOT_H
#define D2K_CT_SNAPSHOT_H

#include <stddef.h>
#include <sys/mman.h>

/* Private to d2kc. Only the worker touches proc. Publish even failed scans
 * so an older successful observation cannot hide an overflow or I/O error. */
#ifndef CT_REFRESH_MS
#define CT_REFRESH_MS 500
#endif
enum { CT_MAX_AGE_MS = 2000, CT_MAX_ROWS = 32768,
       CT_MAX_BYTES = 16 * 1024 * 1024, CT_BUCKETS = 8192 };
typedef struct {
    ct_proc_row row;
    unsigned next[2];
} ct_entry;
typedef struct {
    int64_t started_ms;
    int complete;
    size_t count;
    size_t page_size, previous_end, high_end;
    unsigned heads[CT_BUCKETS];  /* link = 1 + 2 * row index + direction */
    ct_entry entries[CT_MAX_ROWS];
} ct_snapshot;

static pthread_mutex_t ct_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ct_wake = PTHREAD_COND_INITIALIZER;
static pthread_t ct_thread;
static int ct_running, ct_stopping;
static ct_snapshot *ct_current;

static unsigned ct_bucket(const d2k_ct_tuple *t) {
    uint32_t h = t->family * 31u + t->proto;
    for (unsigned i = 0; i < (t->family == 4 ? 4u : 16u); i++) {
        h = (h ^ t->src[i]) * 16777619u;
        h = (h ^ t->dst[i]) * 16777619u;
    }
    for (unsigned i = 0; i < 2; i++) {
        h = (h ^ t->sport_be[i]) * 16777619u;
        h = (h ^ t->dport_be[i]) * 16777619u;
    }
    return h % CT_BUCKETS;
}

static int ct_halt_requested(void) {
    pthread_mutex_lock(&ct_lock);
    int stop = ct_stopping;
    pthread_mutex_unlock(&ct_lock);
    return stop;
}

/* Reserve address space only. Never clear the untouched entries. */
static ct_snapshot *ct_snapshot_new(void) {
    ct_snapshot *snap = mmap(NULL, sizeof *snap, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (snap == MAP_FAILED) return NULL;
    long page = sysconf(_SC_PAGESIZE);
    if (page > 0) snap->page_size = (size_t)page;
    return snap;
}

static void ct_snapshot_free(ct_snapshot *snap) {
    if (snap) munmap(snap, sizeof *snap);
}

/* Keep pages needed by either of the last two fills of this buffer. This
 * avoids discarding pages on a single dip. Failure only delays reclamation. */
static void ct_snapshot_trim(ct_snapshot *snap) {
    size_t page = snap->page_size;
    if (!page) return;
    size_t bytes = offsetof(ct_snapshot, entries) + snap->count * sizeof(ct_entry);
    size_t end = (bytes + page - 1) / page * page;
    size_t keep = end > snap->previous_end ? end : snap->previous_end;
    snap->previous_end = end;
    if (end > snap->high_end) snap->high_end = end;
    if (keep < snap->high_end &&
        madvise((char *)snap + keep, snap->high_end - keep, MADV_DONTNEED) == 0)
        snap->high_end = keep;
}

static ct_snapshot *ct_snapshot_read(ct_snapshot *snap) {
    if (!snap) {
        snap = ct_snapshot_new();
        if (!snap) return NULL;
    } else {
        memset(snap->heads, 0, sizeof snap->heads);
        snap->count = 0;
        snap->complete = 0;
    }
    snap->started_ms = now_ms();
    FILE *fp = fopen("/proc/net/nf_conntrack", "r");
    if (!fp) return snap;
    size_t rows = 0, total = 0;
    char line[2048];
    while (total < CT_MAX_BYTES) {
        if (!(rows % 64) && ct_halt_requested()) break;
        size_t limit = CT_MAX_BYTES - total + 1;
        if (limit > sizeof line) limit = sizeof line;
        if (!fgets(line, (int)limit, fp)) {
            snap->complete = feof(fp) && !ferror(fp);
            break;
        }
        size_t len = strlen(line);
        total += len;
        if (++rows > CT_MAX_ROWS || (!strchr(line, '\n') && !feof(fp))) break;
        ct_proc_row row;
        if (!ct_proc_parse(line, &row)) continue;
        size_t n = snap->count++;
        ct_entry *entry = &snap->entries[n];
        entry->row = row;
        for (unsigned side = 0; side < 2; side++) {
            unsigned bucket = ct_bucket(&row.side[side]);
            entry->next[side] = snap->heads[bucket];
            snap->heads[bucket] = 1 + 2 * (unsigned)n + side;
        }
    }
    fclose(fp);
    return snap;
}

static void *ct_worker(void *unused) {
    (void)unused;
    ct_snapshot *spare = NULL;
    pthread_mutex_lock(&ct_lock);
    while (!ct_stopping) {
        pthread_mutex_unlock(&ct_lock);
        ct_snapshot *next = ct_snapshot_read(spare);
        if (next) ct_snapshot_trim(next);
        pthread_mutex_lock(&ct_lock);
        /* Readers hold ct_lock until they have copied their result. Even
         * a NULL next must invalidate the last successful observation. */
        spare = ct_current;
        ct_current = next;
        int64_t refresh_at = now_ms() + CT_REFRESH_MS;
        int64_t delay;
        while (!ct_stopping && (delay = refresh_at - now_ms()) > 0) {
            struct timespec deadline;
            clock_gettime(CLOCK_REALTIME, &deadline);
            deadline.tv_sec += delay / 1000;
            deadline.tv_nsec += (delay % 1000) * 1000000L;
            deadline.tv_sec += deadline.tv_nsec / 1000000000L;
            deadline.tv_nsec %= 1000000000L;
            pthread_cond_timedwait(&ct_wake, &ct_lock, &deadline);
        }
    }
    pthread_mutex_unlock(&ct_lock);
    ct_snapshot_free(spare);
    return NULL;
}

static void ct_worker_start(void) {
    ct_stopping = 0;
    ct_running = pthread_create(&ct_thread, NULL, ct_worker, NULL) == 0;
}

static void ct_worker_stop(void) {
    if (!ct_running) return;
    pthread_mutex_lock(&ct_lock);
    ct_stopping = 1;
    pthread_cond_signal(&ct_wake);
    pthread_mutex_unlock(&ct_lock);
    pthread_join(ct_thread, NULL);
    pthread_mutex_lock(&ct_lock);
    ct_snapshot *old = ct_current;
    ct_current = NULL;
    pthread_mutex_unlock(&ct_lock);
    ct_snapshot_free(old);
    ct_running = 0;
}

static int ct_snapshot_fresh(void) {
    return ct_current && ct_current->complete && now_ms() - ct_current->started_ms <= CT_MAX_AGE_MS;
}

static int ct_snapshot_lookup(const d2k_ct_tuple *t, d2k_ct_info *out) {
    int found = 0;
    uint64_t best = 0;
    int best_carry = 0;
    pthread_mutex_lock(&ct_lock);
    if (ct_snapshot_fresh()) {
        unsigned link = ct_current->heads[ct_bucket(t)];
        while (link) {
            unsigned side = (link - 1) % 2;
            ct_entry *entry = &ct_current->entries[(link - 1) / 2];
            link = entry->next[side];
            const ct_proc_row *row = &entry->row;
            if (!ct_tuple_equal(&row->side[side], t)) continue;
            uint64_t volume = row->bytes[0] + row->bytes[1];
            int carry = volume < row->bytes[0];
            /* Chains are newest first. On ties keep the earliest row/side. */
            if (!found || carry > best_carry || (carry == best_carry && volume >= best)) {
                ct_row_info(row, side, out);
                best = volume;
                best_carry = carry;
                found = 1;
            }
        }
    }
    pthread_mutex_unlock(&ct_lock);
    return found;
}
#endif
