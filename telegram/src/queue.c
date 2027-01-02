/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#include "tg_streams.h"
#include "queue_internal.h"

#include <string.h>
#include <sys/mman.h>

enum { BLOCK_SIZE = 64 * 1024, MIN_BLOCK_SIZE = 4096, MAX_SPARES = 16 };

/* A block is either owned by one FIFO or on the empty list of its tunnel.
 * Only empty blocks can be reused by another client. */
struct tg_queue_block {
    size_t size;
    union {
        struct { size_t used, live; } active;
        struct { tg_queue_block *next; size_t count; } spare;
    };
};

struct tg_queue_node {
    tg_queue_node *next;
    tg_queue_block *block;
    size_t len, offset;
    uint8_t data[];
};

void tg_queue_trim(tg_queue_block **spares, size_t keep) {
    while (*spares && (*spares)->spare.count > keep) {
        tg_queue_block *b = *spares;
        *spares = b->spare.next;
        munmap(b, b->size);
    }
}

/* Limit the pages pinned by partly consumed front blocks on busy tables.
 * A frame larger than the chosen block fits in its own mapping. */
static tg_queue_block *new_block(tg_queue_block **spares, size_t streams, size_t need) {
    size_t size = BLOCK_SIZE;
    while (size > MIN_BLOCK_SIZE && size * streams > MAX_SPARES * BLOCK_SIZE)
        size /= 2;
    if (size < need) size = need;
    if (*spares && size <= BLOCK_SIZE) {
        tg_queue_block *b = *spares;
        *spares = b->spare.next;
        if (b->size >= size) return b;
        munmap(b, b->size);
    }
    tg_queue_block *b = mmap(NULL, size, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (b == MAP_FAILED) return NULL;
    b->size = size;
    return b;
}

/* Pack frames in FIFO order so variable sizes do not leave a separate
 * high-water mark in the process heap for every size class. */
void *tg_frame_alloc(tg_queue_block **owner, size_t bytes, tg_queue_block **spares, size_t streams) {
    const size_t mask = _Alignof(tg_queue_node) - 1;
    tg_queue_block *b = *owner;
    size_t pos = b ? (b->active.used + mask) & ~mask : 0;
    if (!b || pos > b->size || bytes > b->size - pos) {
        if (bytes > SIZE_MAX - sizeof(*b) - mask) return NULL;
        b = new_block(spares, streams, sizeof(*b) + bytes);
        if (!b) return NULL;
        b->active.live = 0;
        pos = sizeof(*b);
        *owner = b;
    }
    b->active.live++;
    b->active.used = pos + bytes;
    return (uint8_t *)b + pos;
}

/* Include the frame being encoded. Encoding can fail before it is linked. */
void tg_frame_free(tg_queue_block *b, tg_queue_block **spares, size_t streams) {
    if (--b->active.live) return;
    if (spares && b->size <= BLOCK_SIZE) {
        size_t count = *spares ? (*spares)->spare.count : 0;
        if (count < MAX_SPARES && count < streams) {
            b->spare.next = *spares;
            b->spare.count = count + 1;
            *spares = b;
            return;
        }
    }
    munmap(b, b->size);
}

static void drop_head(tg_stream_table *t, tg_byte_queue *q) {
    tg_queue_node *n = q->head;
    q->head = n->next;
    if (!q->head) q->tail = NULL;
    q->memory_bytes -= sizeof(*n) + n->len;
    tg_frame_free(n->block, t ? &t->spares : NULL, t ? t->count : 0);
}

void tg_queue_init(tg_byte_queue *q, size_t cap) {
    memset(q, 0, sizeof(*q));
    q->cap = cap;
}

void tg_queue_clear(tg_byte_queue *q) {
    while (q->head) drop_head(NULL, q);
    q->bytes = 0;
    q->closed = 1;
}

int tg_queue_push(tg_stream_table *t, tg_byte_queue *q, const uint8_t *data, size_t len) {
    if (!t || !q || (!data && len) || q->closed || q->finished ||
        q->bytes > q->cap || len > q->cap - q->bytes) return -1;
    if (!len) return 0;
    if (len > SIZE_MAX - sizeof(tg_queue_node) || t->memory_bytes > t->memory_cap ||
        len + sizeof(tg_queue_node) > t->memory_cap - t->memory_bytes) return -1;

    tg_queue_block *block = q->tail ? q->tail->block : NULL;
    tg_queue_node *n = tg_frame_alloc(&block, sizeof(*n) + len, &t->spares, t->count);
    if (!n) return -1;
    n->next = NULL;
    n->block = block;
    n->offset = 0;
    n->len = len;
    memcpy(n->data, data, len);
    if (q->tail) q->tail->next = n;
    else q->head = n;
    q->tail = n;
    q->bytes += len;
    q->memory_bytes += sizeof(*n) + len;
    return 0;
}

int tg_queue_pop(tg_stream_table *t, tg_byte_queue *q, uint8_t *dst, size_t cap, size_t *written) {
    if (!q || !dst || !written) return -1;
    *written = 0;
    tg_queue_node *n = q->head;
    if (!n) return 0;
    size_t count = n->len - n->offset;
    if (count > cap) count = cap;
    memcpy(dst, n->data + n->offset, count);
    n->offset += count;
    q->bytes -= count;
    *written = count;
    if (n->offset == n->len) drop_head(t, q);
    return 0;
}
