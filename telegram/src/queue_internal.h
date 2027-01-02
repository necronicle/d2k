/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_QUEUE_INTERNAL_H
#define D2K_TG_QUEUE_INTERNAL_H
#include "tg_streams.h"

/* Each block belongs to one FIFO until its last frame is released.
 * Pass the current tail's block (NULL for an empty queue) in owner. */
typedef struct tg_queue_block tg_queue_block;
void *tg_frame_alloc(tg_queue_block **owner, size_t bytes, tg_queue_block **spares, size_t streams);
void tg_frame_free(tg_queue_block *owner, tg_queue_block **spares, size_t streams);
void tg_queue_trim(tg_queue_block **spares, size_t keep);

void tg_queue_init(tg_byte_queue *queue,size_t cap);
void tg_queue_clear(tg_byte_queue *queue);
int tg_queue_push(tg_stream_table *table,tg_byte_queue *queue,const uint8_t *data,size_t len);
int tg_queue_pop(tg_stream_table *table,tg_byte_queue *queue,uint8_t *dst,size_t cap,size_t *written);
#endif
