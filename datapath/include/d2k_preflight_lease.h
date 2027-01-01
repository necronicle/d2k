/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_PREFLIGHT_LEASE_H
#define D2K_PREFLIGHT_LEASE_H
#include <stddef.h>
#include <stdint.h>
#include "d2k_plans.h"
#include "d2k_plan.h"

typedef struct {
    uint8_t family,client[16],server[16],shape;
    uint16_t server_port;
    uint32_t path;
    char name[256];
    uint16_t legacy_record_len; /* SET_RX_TRIAL only, not part of the deletion key */
} d2k_pf_scope;

/* One bounded reuse interval after the first acknowledged Legacy progress. */
#define D2K_RX_LEGACY_KEEP_MS 600000u

/* TLS download trials reuse the scope encoding only. No SYN changes. */
typedef void (*d2k_rx_watch_fn)(const d2k_pf_scope *,uint16_t sport_be,const uint8_t id[16],uint64_t until);
void d2k_rx_trial_watch(d2k_plantab *,d2k_rx_watch_fn);
int d2k_rx_trial_set_goal(d2k_plantab *,const d2k_pf_scope *,uint64_t now,uint64_t until,
                          const uint8_t id[16],d2k_plan *,uint32_t goal);
uint32_t d2k_rx_trial_goal(const d2k_plantab *,const d2k_plan *);
int d2k_rx_trial_progress(d2k_plantab *,const d2k_binding_context *,const uint8_t id[16],
                          const uint8_t epoch[16],uint64_t incarnation,uint32_t bytes,uint64_t now);
int d2k_rx_trial_keep(d2k_plantab *,const d2k_pf_scope *,const uint8_t id[16],uint64_t now);
int d2k_rx_trial_set(d2k_plantab *,const d2k_pf_scope *,uint64_t now,uint64_t until,
                     const uint8_t id[16],d2k_plan *); /* consumes plan */
void d2k_rx_trial_del(d2k_plantab *,const d2k_pf_scope *,const uint8_t id[16]);
int d2k_rx_trial_collect(const d2k_plantab *,uint8_t family,const uint8_t *client,const uint8_t *server,
                         uint16_t sport,uint16_t dport,const uint8_t *name,size_t len,
                         const uint8_t epoch[16],uint64_t incarnation,uint64_t syn_ns);
const d2k_plan *d2k_rx_trial_find(d2k_plantab *,const d2k_pf_scope *,uint16_t sport_be,
                                  const uint8_t epoch[16],uint64_t incarnation,uint64_t now);

typedef struct {uint64_t generation;uint8_t epoch[16];} d2k_pf_lease_identity;
typedef struct {
    d2k_pf_scope scope;
    uint64_t expires_ns,generation;
    uint8_t id[16];
    d2k_binding_context binding;
    d2k_plan *plan;
} d2k_pf_lease;
typedef struct {
    d2k_pf_lease *entries;
    size_t cap,used;
    uint64_t next_binding;
    d2k_pf_lease_identity identity;
} d2k_pf_lease_table;
int d2k_pf_lease_init(d2k_pf_lease_table *,size_t);
void d2k_pf_lease_free(d2k_pf_lease_table *);
int d2k_pf_lease_set(d2k_pf_lease_table *,const d2k_pf_scope *,uint64_t now_ns,
    uint64_t expires_ns,const uint8_t id[16],d2k_plan *);
int d2k_pf_lease_del(d2k_pf_lease_table *,const d2k_pf_scope *,const uint8_t id[16]);
void d2k_pf_lease_invalidate(d2k_pf_lease_table *,const d2k_pf_scope *);
const d2k_plan *d2k_pf_lease_find(d2k_pf_lease_table *,const d2k_pf_scope *,uint64_t now_ns);
const d2k_pf_lease *d2k_pf_lease_match(d2k_pf_lease_table *,const d2k_pf_scope *,uint64_t now_ns);
const d2k_pf_lease *d2k_pf_lease_match_syn(d2k_pf_lease_table *,uint8_t family,
    const uint8_t client[16],const uint8_t server[16],uint16_t server_port,
    uint32_t path,uint64_t now_ns);
const d2k_binding_context *d2k_pf_lease_binding(const d2k_pf_lease_table *,const d2k_plan *);
#endif
