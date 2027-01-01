/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_DNS_CACHE_H
#define D2K_DNS_CACHE_H
#include <stdint.h>
#include <stddef.h>

/* One owner, one network and policy. Times are monotonic seconds.
 * The caller provides only locally verified addresses for this exact name.
 * ttl is the remaining lifetime, including any CNAME and evidence limits. */
typedef struct d2k_dns_cache d2k_dns_cache;
d2k_dns_cache *d2k_dns_cache_new(void);
void d2k_dns_cache_free(d2k_dns_cache *);
void d2k_dns_cache_clear(d2k_dns_cache *);
size_t d2k_dns_cache_bytes(void);
/* 4 or 16 for an eligible plain question, zero for native-only queries. */
unsigned d2k_dns_cache_question(const uint8_t *query,size_t len);
int d2k_dns_question_name(const uint8_t *query,size_t len,char name[254]);
size_t d2k_dns_selected_reply(const uint8_t *,size_t,uint8_t *,size_t,
                              const uint8_t *,unsigned,uint32_t);
int d2k_dns_cache_public_v4(const uint8_t ip[4]);
/* A prior two-way CNAME link may identify the HTTPS name to recheck.
 * Never returns addresses or extends a lease. */
int d2k_dns_cache_owner_hint(d2k_dns_cache *,const char *terminal,
                             const uint8_t failed[4],char original[254]);
/* A resolver preference only. Never returns an address or renews a lease. */
uint8_t d2k_dns_cache_source(d2k_dns_cache *,const char *name,const uint8_t failed[4]);
int d2k_dns_cache_store(d2k_dns_cache *, const char *name,
                        const uint8_t *ipv4, size_t count, uint32_t ttl, uint64_t now);
/* Zero means leave the original DNS path untouched, including on malformed input.
 * Input and output buffers must be distinct. */
size_t d2k_dns_cache_reply(d2k_dns_cache *, const uint8_t *query, size_t len,
                           uint8_t *out, size_t cap, uint64_t now);
typedef struct {
    uint8_t ip[16], width, renewal, source;
    uint16_t port;
} d2k_dns_origin;
int d2k_dns_public(const uint8_t *,unsigned);
int d2k_dns_store(d2k_dns_cache *,const char *,const uint8_t *,size_t,uint32_t,uint64_t,const d2k_dns_origin *);
/* A validated terminal CNAME owner may point to this same lease. It never
 * supplies a second TLS identity, expiration, or renewal job. */
int d2k_dns_store_answer(d2k_dns_cache *,const char *,const uint8_t *,size_t,uint32_t,uint64_t,
                         const d2k_dns_origin *,const char *canonical);
uint64_t d2k_dns_cache_timer(d2k_dns_cache *,uint64_t,char [254],d2k_dns_origin *);
/* Client activity can request verification, never extend the reply TTL. */
void d2k_dns_cache_client(d2k_dns_cache *,const char *name,const uint8_t *ip,unsigned width,uint64_t now);
/* Only the failed origin can be reported on expiry, never a stale address.
 * A CNAME's optional lookup key has no HTTPS identity of its own. */
size_t d2k_dns_cache_lookup(d2k_dns_cache *,const uint8_t *,size_t,uint8_t *,size_t,uint64_t,
                            char [254],d2k_dns_origin *,d2k_dns_origin *expired);
#endif
