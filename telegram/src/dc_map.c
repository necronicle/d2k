/* SPDX-FileCopyrightText: 2026 D2O contributors
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/t0fox/d2o (f7636f01f69861701b7f5a7412de967a77e5650f)
 * Keep the MIT notice in THIRD_PARTY_NOTICES.md when redistributing. */
#define _POSIX_C_SOURCE 200809L
#include "tg_dc_map.h"

#include <arpa/inet.h>
#include <limits.h>
#include <string.h>
#include <stdlib.h>

#define TG_DC_FUTURE_TOLERANCE 300

static int ipv4_non_global(const uint8_t ip[4]) {
    return ip[0] == 0 || ip[0] == 10 || ip[0] == 127 || ip[0] >= 224 ||
           (ip[0] == 100 && (ip[1] & 0xc0) == 0x40) ||
           (ip[0] == 169 && ip[1] == 254) ||
           (ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31) ||
           (ip[0] == 192 && (ip[1] == 168 ||
                             (ip[1] == 0 && (ip[2] == 0 || ip[2] == 2)))) ||
           (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19 ||
                             (ip[1] == 51 && ip[2] == 100))) ||
           (ip[0] == 203 && ip[1] == 0 && ip[2] == 113);
}

static int ipv6_v4_mapped(const uint8_t ip[16]) {
    static const uint8_t prefix[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(ip, prefix, sizeof(prefix)) == 0;
}

static int public_address(sa_family_t family, const uint8_t address[16]) {
    if (family == AF_INET) return !ipv4_non_global(address);
    if (family != AF_INET6) return 0;
    if (ipv6_v4_mapped(address)) return !ipv4_non_global(address + 12);
    static const uint8_t zero[16] = {0};
    return memcmp(address, zero, sizeof(zero)) != 0 &&
           !(memcmp(address, zero, 15) == 0 && address[15] == 1) &&
           (address[0] & 0xfe) != 0xfc && address[0] != 0xff &&
           !(address[0] == 0xfe && (address[1] & 0xc0) == 0x80) &&
           !(address[0] == 0x20 && address[1] == 1 &&
             address[2] == 0x0d && address[3] == 0xb8);
}

static int not_future(int64_t value, int64_t now) {
    if (value <= now || now > INT64_MAX - TG_DC_FUTURE_TOLERANCE) return 1;
    return value <= now + TG_DC_FUTURE_TOLERANCE;
}

int tg_dc_snapshot_validate(const tg_dc_snapshot *snapshot, int64_t now) {
    if (!snapshot || snapshot->schema_version != TG_DC_MAP_SCHEMA_VERSION ||
        snapshot->fetched_at <= 0 || !not_future(snapshot->fetched_at, now) ||
        snapshot->config_date <= 0 || !not_future(snapshot->config_date, now) ||
        snapshot->config_expires <= snapshot->config_date ||
        snapshot->this_dc < 1 || snapshot->this_dc > 999 ||
        !snapshot->endpoints || snapshot->endpoint_count == 0 ||
        snapshot->endpoint_count > TG_DC_MAP_MAX_ENDPOINTS)
        return -1;

    int primary[6] = {0};
    for (size_t i = 0; i < snapshot->endpoint_count; ++i) {
        const tg_dc_endpoint *endpoint = &snapshot->endpoints[i];
        if (endpoint->id < 1 || endpoint->id > 999 || endpoint->port == 0 ||
            (endpoint->family != AF_INET && endpoint->family != AF_INET6) ||
            !public_address(endpoint->family, endpoint->address) ||
            endpoint->secret_len > TG_DC_MAP_MAX_SECRET ||
            endpoint->last_seen <= 0 || !not_future(endpoint->last_seen, now) ||
            (endpoint->media_only != 0 && endpoint->media_only != 1) ||
            (endpoint->tcpo_only != 0 && endpoint->tcpo_only != 1) ||
            (endpoint->cdn != 0 && endpoint->cdn != 1) ||
            (endpoint->is_static != 0 && endpoint->is_static != 1) ||
            (endpoint->this_port_only != 0 && endpoint->this_port_only != 1))
            return -1;
        if (endpoint->id <= 5 && !endpoint->media_only && !endpoint->cdn)
            primary[endpoint->id] = 1;
    }
    for (uint32_t dc = 1; dc <= 5; ++dc)
        if (!primary[dc]) return -1;
    return 0;
}

void tg_dc_snapshot_destroy(tg_dc_snapshot *snapshot)
{
    if (!snapshot)
        return;
    free((void *)snapshot->endpoints);
    memset(snapshot, 0, sizeof(*snapshot));
}
