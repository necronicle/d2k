/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_DNS_RUNTIME_H
#define D2K_DNS_RUNTIME_H
#include <poll.h>
#include <sys/types.h>
#include "d2k_dns_refresh.h"

/* Pilot only: loopback by default. The controller owns the cache. */
#define D2K_DNS_CLIENTS 8
#define D2K_DNS_FDS (5+D2K_DNS_CLIENTS)
typedef struct d2k_dns_runtime d2k_dns_runtime;
d2k_dns_runtime *d2k_dns_runtime_open(uint16_t port,uint16_t native_port);
/* Linux pilot only, one private bridge. Host byte order. */
d2k_dns_runtime *d2k_dns_runtime_lan(uint16_t port,uint32_t local,unsigned prefix,const char *bridge);
int d2k_dns_runtime_ipv6(d2k_dns_runtime *,const char *,const char *);
int d2k_dns_runtime_migrate(d2k_dns_runtime *,const char *);
void d2k_dns_runtime_close(d2k_dns_runtime *);
uint16_t d2k_dns_runtime_port(const d2k_dns_runtime *);
d2k_dns_pending *d2k_dns_runtime_queue(d2k_dns_runtime *);
void d2k_dns_runtime_reset(d2k_dns_runtime *);
void d2k_dns_runtime_prepare(d2k_dns_runtime *,struct pollfd *,int64_t now_ms,int *wait);
void d2k_dns_runtime_dispatch(d2k_dns_runtime *,const struct pollfd *,int64_t now_ms);
/* Private, same-machine SOCK_DGRAM pair. No DNS client supplies these
 * messages. Responses carry the original DNS wire data for revalidation. */
typedef struct {
    uint64_t generation;
    uint16_t len;
    uint8_t meta,width;
    uint16_t port;
    uint8_t failed[16],query[D2K_DNS_ECS_MAX];
} d2k_dns_lookup;
typedef struct {
    uint64_t generation;
    uint16_t len,count;
    uint8_t wire[1232];
    struct { uint8_t ip[16]; uint32_t elapsed_ms,lifetime; } verified[D2K_DNS_CHOICES];
} d2k_dns_result;
/* Duplicates a connected private socket. The caller retains its descriptor. */
int d2k_dns_runtime_attach(d2k_dns_runtime *,int fd,const char *ranges);
/* One protected hostname per line.
 * A missing snapshot disables substitution and flushes old work. */
int d2k_dns_runtime_scope(d2k_dns_runtime *,const char *);
typedef int (*d2k_dns_verify)(const char *,const uint8_t [4],uint32_t *,void *);
int d2k_dns_worker_answer(const d2k_dns_lookup *,const uint8_t *,size_t,
                          const d2k_meta_ranges *,d2k_dns_verify,void *,d2k_dns_result *);
int d2k_dns_worker_open(const char *,pid_t *);
void d2k_dns_worker_close(pid_t);
unsigned d2k_dns_runtime_lease(const d2k_dns_runtime *,int64_t);
int d2k_dns_runtime_notify(d2k_dns_runtime *,int,int64_t);
int d2k_dns_runtime_gate(d2k_dns_runtime *,const char *,const char *,const char *,const char *,int64_t);
#endif
