/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_HTTPDELIVER_H
#define D2K_HTTPDELIVER_H
#include <stddef.h>
#include <stdint.h>
#include "d2k_httpsearch.h"

/* Local receiver for one exact measured plain-HTTP cut. It owns only the
   connections redirected to its port by exact client+server+port:80 rules
   derived from live delivery bindings. Unknown paths or changed versions are
   relayed to the original destination unchanged. */
typedef struct d2k_httpdeliver d2k_httpdeliver;
#define D2K_HTTPDELIVER_MAX 8
typedef struct {
    uint8_t family, ip[16];
    uint16_t port;
} d2k_httpdeliver_origin;
typedef int (*d2k_httpdeliver_origin_fn)(int fd, d2k_httpdeliver_origin *out, void *ctx);
typedef struct {
    uint16_t listen_port; /* 0 = disabled */
    uint16_t probe_port;  /* origin HTTP port used by Range requests */
    uint16_t probe_ms;
    uint32_t mark;
    int install_rules;    /* iptables/ip6tables exact REDIRECT rules */
    d2k_httpdeliver_origin_fn origin;
    void *origin_ctx;
    int (*rule_exec)(char *const args[], void *ctx); /* test hook; NULL = exec */
    void *rule_ctx;
    int (*accept_fail)(void *ctx); /* test hook: injected accept errno, 0 = normal */
    void *accept_ctx;
} d2k_httpdeliver_cfg;

d2k_httpdeliver *d2k_httpdeliver_new(const d2k_httpdeliver_cfg *cfg);
void d2k_httpdeliver_free(d2k_httpdeliver *d);
/* Called from the controller loop with live bindings. Adds/removes exact NAT
   rules and updates the snapshot; no binding = no rule. */
void d2k_httpdeliver_sync(d2k_httpdeliver *d, const d2k_hs_delivery *list,
                          size_t count, int64_t now_ms);
uint16_t d2k_httpdeliver_port(const d2k_httpdeliver *d);
/* Non-zero while a NAT rule record still exists (including a delete awaiting
   retry). The controller keeps calling sync while this is non-zero even if no
   live bindings remain, and the listener stays ready until cleanup succeeds. */
int d2k_httpdeliver_pending(const d2k_httpdeliver *d);
/* Receiver listener state for tests/diagnostics (no connection is made). */
int d2k_httpdeliver_is_listening(d2k_httpdeliver *d);
/* Version changes observed by receiver workers, drained by the controller loop
   on the owner's thread. Each item identifies the exact experience. */
size_t d2k_httpdeliver_take_changed(d2k_httpdeliver *d, d2k_hs_delivery *out,
                                    size_t max);
/* Linux original destination of a REDIRECTed socket; 0 when unavailable. */
int d2k_httpdeliver_original_dst(int fd, d2k_httpdeliver_origin *out, void *ctx);
#endif
