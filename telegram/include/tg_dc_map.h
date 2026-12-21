/*
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * Adapted from D2O. See LICENSE and THIRD_PARTY_NOTICES.md. */
#ifndef D2K_TG_DC_MAP_H
#define D2K_TG_DC_MAP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define TG_DC_MAP_SCHEMA_VERSION 1u
#define TG_DC_MAP_MAX_ENDPOINTS 512u
#define TG_DC_MAP_MAX_SECRET 256u

typedef struct {
    uint32_t id;
    sa_family_t family;
    uint8_t address[16];
    uint16_t port;
    int media_only;
    int tcpo_only;
    int cdn;
    int is_static;
    int this_port_only;
    uint8_t secret[TG_DC_MAP_MAX_SECRET];
    size_t secret_len;
    int64_t last_seen;
} tg_dc_endpoint;

typedef struct {
    uint32_t schema_version;
    int64_t fetched_at;
    int64_t config_date;
    int64_t config_expires;
    uint32_t this_dc;
    const tg_dc_endpoint *endpoints;
    size_t endpoint_count;
} tg_dc_snapshot;

int tg_dc_snapshot_validate(const tg_dc_snapshot *snapshot, int64_t now);
void tg_dc_snapshot_destroy(tg_dc_snapshot *snapshot);

#endif
