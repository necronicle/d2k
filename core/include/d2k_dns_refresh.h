/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_DNS_REFRESH_H
#define D2K_DNS_REFRESH_H
#include "d2k_dns_cache.h"

#define D2K_DNS_ECS_MAX 293
#define D2K_DNS_CHOICES 16
#define D2K_DNS_ECS_SOURCES 4
typedef struct {
    uint8_t ip[16];
    uint64_t until;
    uint32_t elapsed_ms;
    int verified;
} d2k_dns_choice;

/* One outstanding lookup per name and policy. Replace the job on retry.
 * generation identifies both the network and the attempt. No client prefixes. */
typedef struct {
    char name[254],canonical[254];
    uint64_t generation,committed_until;
    uint16_t id;
    uint8_t meta,source,check_selected,discovery;
    uint8_t failed[16],width;
    uint16_t port;
    size_t count;
    d2k_dns_choice choices[D2K_DNS_CHOICES];
} d2k_dns_refresh;

size_t d2k_dns_begin(int,d2k_dns_refresh *,const char *,const uint8_t *,unsigned,uint16_t,uint64_t,uint16_t,uint8_t *,size_t);
size_t d2k_dns_refresh_start(d2k_dns_refresh *,const char *,const uint8_t failed[4],
                             uint64_t generation,uint16_t id,uint8_t *,size_t);
int d2k_dns_refresh_answer(d2k_dns_refresh *,uint64_t generation,
                            const uint8_t *,size_t,uint64_t now);
/* Meta uses the same ECS transport plus an address range check. */
typedef struct {
    uint32_t nets[64],masks[64];
    size_t count;
} d2k_meta_ranges;
int d2k_dns_meta_ranges_load(d2k_meta_ranges *,const char *path);
size_t d2k_dns_meta_start(d2k_dns_refresh *,const char *,const uint8_t failed[4],
                          uint64_t generation,uint16_t id,uint8_t *,size_t);
int d2k_dns_meta_answer(d2k_dns_refresh *,uint64_t generation,const uint8_t *,size_t,
                         uint64_t now,const d2k_meta_ranges *);
/* A regional node may have only its failed A. The service's own shared
 * edge supplies an address candidate, never an HTTPS identity or proof. */
const char *d2k_dns_region_service(const char *);
size_t d2k_dns_region_start(const d2k_dns_refresh *,const uint8_t *,size_t,
                            const d2k_meta_ranges *,uint8_t *,size_t);
int d2k_dns_region_answer(d2k_dns_refresh *,uint64_t,const uint8_t *,size_t,size_t,
                          uint64_t,const d2k_meta_ranges *);
int d2k_dns_refresh_confirm(d2k_dns_refresh *,uint64_t generation,const char *,
                             const uint8_t *ip,uint32_t elapsed_ms,uint64_t verified_until);
int d2k_dns_refresh_commit(d2k_dns_refresh *,uint64_t generation,d2k_dns_cache *,uint64_t now);

int d2k_dns_http_reachable(const char *name,const char code[3]);
int d2k_dns_instagram(const char *name);
/* Local resolver/prefix pair. A previous success only orders a new check. */
const uint8_t *d2k_dns_ecs_prefix(const d2k_dns_refresh *,unsigned source);

/* One single-threaded owner per network policy. One active DNS worker.
 * Reconfigure before serving queries after a WAN/policy change. */
typedef struct d2k_dns_pending d2k_dns_pending;
d2k_dns_pending *d2k_dns_pending_new(void);
void d2k_dns_pending_free(d2k_dns_pending *);
void d2k_dns_pending_reset(d2k_dns_pending *);
/* A zero network identity leaves that family on the transient path. */
typedef int (*d2k_dns_reserved)(const void *,const char *);
void d2k_dns_pending_network(d2k_dns_pending *,const uint64_t line[2],const char *catalog,
                            const d2k_meta_ranges *,d2k_dns_reserved,const void *);
int d2k_dns_pending_selected(const d2k_dns_pending *);
uint64_t d2k_dns_pending_timer(d2k_dns_pending *,uint64_t);
void d2k_dns_pending_failed(void *ctx,const char *name,const char *ip,uint16_t port);
void d2k_dns_pending_syn_failed(void *ctx,const char *name,const char *ip,uint16_t port);
/* A previous terminal A can identify a question to recheck, never an answer. */
int d2k_dns_pending_owner(const d2k_dns_pending *,const char *,const uint8_t failed[4],char original[254]);
uint64_t d2k_dns_pending_generation(const d2k_dns_pending *,const char *,const uint8_t *,unsigned);
uint64_t d2k_dns_pending_discover(d2k_dns_pending *,const char *,const uint8_t[4],const d2k_meta_ranges *);
int d2k_dns_pending_prefer4(const d2k_dns_pending *,const char *,const char *);
int d2k_dns_pending_need4(const d2k_dns_pending *,const char *);
void d2k_dns_pending_prefer(d2k_dns_pending *,uint64_t generation);
size_t d2k_dns_pending_take(d2k_dns_pending *,uint16_t id,d2k_dns_refresh *,uint8_t *,size_t);
int d2k_dns_pending_finish(d2k_dns_pending *,d2k_dns_refresh *,uint64_t now);
size_t d2k_dns_pending_reply(d2k_dns_pending *,const uint8_t *,size_t,uint8_t *,size_t,uint64_t now);
size_t d2k_dns_pending_lookup(d2k_dns_pending *,const uint8_t *,size_t,uint8_t *,size_t,uint64_t,
                              d2k_dns_origin *expired);
void d2k_dns_pending_client(d2k_dns_pending *,const char *name,const uint8_t *ip,unsigned width,uint64_t now);
#endif
