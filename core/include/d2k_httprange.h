/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_HTTPRANGE_H
#define D2K_HTTPRANGE_H
#include <stddef.h>
#include <stdint.h>

/* Strict subset of RFC 9110 §§13.1.5, 14.4, 15.3.7.3. A validator belongs
   only to this exact origin, target and representation. Never persist it. */
#define D2K_RANGE_SPAN 12288u
#define D2K_RANGE_SPAN_MAX 32768u
#define D2K_RANGE_TAG 128
typedef struct {
    uint64_t length;
    size_t span;
    char etag[D2K_RANGE_TAG];
} d2k_range_object;

typedef enum {
    D2K_RANGE_NONE=0, D2K_RANGE_OK, D2K_RANGE_UNSUPPORTED, D2K_RANGE_CHANGED,
    D2K_RANGE_INVALID, D2K_RANGE_IGNORED, D2K_RANGE_INCOMPLETE, D2K_RANGE_LOCAL,
    D2K_RANGE_STOP, D2K_RANGE_PREFIX, D2K_RANGE_STATUS
} d2k_range_result;
const char *d2k_range_reason(d2k_range_result);

/* Header length includes CRLF CRLF and excludes body. */
d2k_range_result d2k_range_source(const char *,size_t,uint64_t,d2k_range_object *);
d2k_range_result d2k_range_part(const d2k_range_object *,uint64_t,size_t,const char *,size_t);
typedef int (*d2k_range_sink)(void *,const uint8_t *,size_t);
typedef struct {
    uint64_t delivered;
    unsigned requests;
    int status;
    unsigned sockets_peak; /* peak open delivery sockets (base included) */
    size_t peak_buffer;    /* allocated header + part buffers */
    int cancelled;         /* watch socket closed while waiting */
    unsigned connections;  /* distinct TCP connections used for requests */
    unsigned concurrency;  /* simultaneous delivery workers (1 sequential) */
    int changed;           /* ETag/version change seen, even if result is STOP */
} d2k_range_stats;

/* All sockets inherit the route, client-side address and mark of a connected
   controller socket. No DNS, redirects, credentials or caller-supplied URLs.
   Transfer [offset, end). Deadline is absolute CLOCK_MONOTONIC in ms.
   watch_fd >= 0 cancels the wait when the receiving socket is closed. */
d2k_range_result d2k_range_read(int,const char *,const char *,const d2k_range_object *,
                                uint64_t,uint64_t,int64_t,d2k_range_sink,void *,d2k_range_stats *);
d2k_range_result d2k_range_read_watch(int,int,const char *,const char *,const d2k_range_object *,
                                uint64_t,uint64_t,int64_t,d2k_range_sink,void *,d2k_range_stats *);
/* Same as read_watch, but idle_ms is a per-part timeout refreshed on every
   sent or received byte. A transfer that keeps completing parts continues;
   a stalled part is stopped after idle_ms. */
d2k_range_result d2k_range_read_watch_progress(int,int,const char *,const char *,
                                const d2k_range_object *,uint64_t,uint64_t,int64_t,
                                d2k_range_sink,void *,d2k_range_stats *);

/* Delivery mode used only after range ownership was verified. It uses the
   already connected base socket for the first part instead of opening an
   extra control handshake, and may reuse a persistent TCP connection only
   when the actual response confirms it. Closed or cut connections are
   reopened for the undelivered part at most once. Concurrency 0 selects the
   minimum useful bounded number from the measured first part and the saved
   memory budget; 1 forces sequential delivery. */
typedef struct {
    int reuse;                /* request and honour persistent connections */
    unsigned max_concurrency; /* 0 auto (bounded), 1 sequential */
} d2k_range_delivery_policy;
d2k_range_result d2k_range_read_delivery_watch_progress(int,int,const char *,const char *,
                                const d2k_range_object *,uint64_t,uint64_t,int64_t,
                                const d2k_range_delivery_policy *,d2k_range_sink,void *,
                                d2k_range_stats *);
#endif
