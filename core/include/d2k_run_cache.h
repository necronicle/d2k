/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_RUN_CACHE_H
#define D2K_RUN_CACHE_H
#ifdef __linux__
#include <sys/mman.h>
#endif
#include <stdlib.h>
#include <string.h>
/* Task-owned, exact-byte checkpoint. Never shared between tasks or persisted.
 * Allocation failure only disables reuse; it cannot produce an observation. */
typedef struct d2k_run_entry {
    struct d2k_run_entry *next;
    size_t key_len, extra_len;
    int pass, fail;
    unsigned char bytes[];
} d2k_run_entry;
/* Measurements are allocated by short-lived workers and discarded by the
 * scheduler after join. Zig's threaded allocator can strand small frees on
 * another thread's list. Keep the checkpoint in page-backed chunks instead.
 * No pointer moves while an observation or its context is still in use. */
typedef struct d2k_run_chunk {
    struct d2k_run_chunk *next;
    size_t size, used, mapped;
} d2k_run_chunk;
typedef struct {
    void *context;
    size_t context_len;
    d2k_run_entry *entries;
    d2k_run_chunk *chunks;
} d2k_run_cache;
static inline void d2k_run_cache_clear(d2k_run_cache *c) {
    if (!c) return;
    while (c->chunks) {
        d2k_run_chunk *p = c->chunks;
        c->chunks = p->next;
#ifdef __linux__
        /* Feature macros can differ between the producer and the owner. */
        if (p->mapped) {
            munmap(p, p->size);
            continue;
        }
#endif
        free(p);
    }
    memset(c, 0, sizeof *c);
}
static inline void *d2k_run_cache_alloc(d2k_run_cache *c, size_t len) {
    const size_t mask = sizeof(void *) - 1;
    if (len > (size_t)-1 - mask - sizeof(d2k_run_chunk)) return NULL;
    size_t need = (len + mask) & ~mask;
    d2k_run_chunk *p = c->chunks;
    if (!p || need > p->size - p->used) {
        size_t size = sizeof *p + need;
        if (size < 16384) size = 16384;
#if defined(__linux__) && defined(MAP_ANONYMOUS)
        p = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) return NULL;
        p->mapped = 1;
#else
        p = malloc(size);
        if (!p) return NULL;
        p->mapped = 0;
#endif
        p->next = c->chunks;
        p->size = size;
        p->used = sizeof *p;
        c->chunks = p;
    }
    void *bytes = (unsigned char *)p + p->used;
    p->used += need;
    return bytes;
}
static inline int d2k_run_cache_bind(d2k_run_cache *c, const void *key, size_t len) {
    if (!c) return 0;
    if (c->context && c->context_len == len && !memcmp(c->context, key, len)) return 1;
    d2k_run_cache_clear(c);
    c->context = d2k_run_cache_alloc(c, len);
    if (!c->context) return 0;
    memcpy(c->context, key, len);
    c->context_len = len;
    return 1;
}
static inline d2k_run_entry *d2k_run_cache_get(d2k_run_cache *c,
        const void *key, size_t len, const void *extra, size_t extra_len) {
    if (!c || !c->context || (extra_len && !extra)) return NULL;
    for (d2k_run_entry *e = c->entries; e; e = e->next) {
        if (e->key_len == len && e->extra_len == extra_len &&
            !memcmp(e->bytes, key, len) &&
            (!extra_len || !memcmp(e->bytes + len, extra, extra_len))) return e;
    }
    return NULL;
}
static inline void d2k_run_cache_put(d2k_run_cache *c, const void *key, size_t len,
        const void *extra, size_t extra_len, int pass, int fail) {
    if (!c || !c->context || (extra_len && !extra)) return;
    d2k_run_entry *e = d2k_run_cache_get(c, key, len, extra, extra_len);
    if (!e) {
        if (len > (size_t)-1 - sizeof *e || extra_len > (size_t)-1 - sizeof *e - len) return;
        e = d2k_run_cache_alloc(c, sizeof *e + len + extra_len);
        if (!e) return;
        e->key_len = len; e->extra_len = extra_len;
        memcpy(e->bytes, key, len);
        if (extra_len) memcpy(e->bytes + len, extra, extra_len);
        e->next = c->entries; c->entries = e;
    }
    e->pass = pass; e->fail = fail;
}
#endif
