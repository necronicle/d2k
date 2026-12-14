/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Necronicle */
#define _POSIX_C_SOURCE 200809L

#include "tg_general_map.h"
#include "tg_mtproto_discovery.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <unistd.h>

enum { GENERAL_MAP_MAX = 128 };
static const char fallback_dc[] = "149.154.167.50";

static int usable(const tg_dc_endpoint *endpoint)
{
    return endpoint->family == AF_INET &&
           (endpoint->port == 443 || !endpoint->this_port_only);
}

/* Exact port entries win. A conflicting DC or role keeps the address on
 * the primary tunnel, matching the original map generator. */
static int general_address(const tg_dc_snapshot *snapshot, size_t index)
{
    const tg_dc_endpoint *entry = &snapshot->endpoints[index];
    const tg_dc_endpoint *chosen = NULL;
    for (size_t i = 0; i < snapshot->endpoint_count; i++) {
        const tg_dc_endpoint *other = &snapshot->endpoints[i];
        if (!usable(other) || memcmp(entry->address, other->address, 4))
            continue;
        if (i < index)
            return 0;
        if (!chosen || (other->port == 443 && chosen->port != 443))
            chosen = other;
    }
    if (!chosen || chosen->media_only || chosen->cdn)
        return 0;
    for (size_t i = index; i < snapshot->endpoint_count; i++) {
        const tg_dc_endpoint *other = &snapshot->endpoints[i];
        if (usable(other) && !memcmp(entry->address, other->address, 4) &&
            (other->port == 443) == (chosen->port == 443) &&
            (other->media_only || other->cdn || other->id != chosen->id))
            return 0;
    }
    return 1;
}

/* Only unambiguous, unrestricted, published same-family pairs. */
static int candidate(const tg_dc_snapshot *map, size_t index, int media)
{
    const tg_dc_endpoint *e=&map->endpoints[index];
    if (!e->id || (e->family!=AF_INET && e->family!=AF_INET6) || e->port!=443 || e->media_only!=media)
        return 0;
    for (size_t i=0; i<map->endpoint_count; i++) {
        const tg_dc_endpoint *v=&map->endpoints[i];
        if (v->family!=e->family || v->port!=443 || memcmp(v->address,e->address,e->family==AF_INET?4:16)) continue;
        if (i<index || v->id!=e->id || v->media_only!=media || v->cdn ||
            v->tcpo_only || v->this_port_only || v->secret_len) return 0;
    }
    return 1;
}

static int write_media(FILE *out,const tg_dc_snapshot *map)
{
    unsigned pairs=0;
    /* Former DC2 media endpoint. Never override a published role. */
    const uint8_t legacy[4]={149,154,162,123};
    char backup[INET_ADDRSTRLEN]={0};
    int ambiguous=0;
    for (size_t i=0; i<map->endpoint_count; i++) {
        const tg_dc_endpoint *m=&map->endpoints[i];
        int v6=m->family==AF_INET6;
        if (!v6 && !memcmp(m->address,legacy,4)) ambiguous=1;
        char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN]="-";
        if (v6 && m->port==5222) {
            if (!inet_ntop(AF_INET6,m->address,src,sizeof src) ||
                ++pairs>GENERAL_MAP_MAX || fprintf(out,"P %s -\n",src)<0) return 0;
            continue;
        }
        if ((!v6 && !m->media_only) || !candidate(map,i,m->media_only)) continue;
        if (m->media_only) {
            for (size_t j=0; j<map->endpoint_count; j++) {
                const tg_dc_endpoint *g=&map->endpoints[j];
                if (m->id!=g->id || m->family!=g->family || !candidate(map,j,0)) continue;
                if (!inet_ntop(g->family,g->address,dst,sizeof dst)) return 0;
                break;
            }
        }
        if (!v6 && dst[0]=='-') continue;
        if (++pairs>GENERAL_MAP_MAX || !inet_ntop(m->family,m->address,src,sizeof src) ||
            fprintf(out,"%c %s %s\n",v6?'V':'M',src,dst)<0) return 0;
        if (!v6 && m->id==2) {
            if (*backup) ambiguous=1;
            else strcpy(backup,src);
        }
    }
    if (!ambiguous && *backup && pairs<GENERAL_MAP_MAX &&
        fprintf(out,"M 149.154.162.123 %s\n",backup)<0) return 0;
    return 1;
}

int tg_general_map_publish(const char *path, const tg_dc_snapshot *snapshot, int64_t now)
{
    if (!path || !*path || !snapshot || !snapshot->endpoints ||
        !snapshot->endpoint_count || snapshot->endpoint_count > TG_DC_MAP_MAX_ENDPOINTS ||
        now <= 0 || snapshot->config_expires <= now ||
        snapshot->config_expires - now > 86400)
        return -1;

    char tmp[1024];
    int length = snprintf(tmp, sizeof(tmp), "%s.XXXXXX", path);
    if (length <= 0 || (size_t)length >= sizeof(tmp))
        return -1;
    int fd = mkstemp(tmp);
    if (fd < 0)
        return -1;
    FILE *out = fdopen(fd, "w");
    if (!out) {
        close(fd);
        unlink(tmp);
        return -1;
    }

    size_t count = 0;
    struct in_addr fallback;
    (void)inet_pton(AF_INET, fallback_dc, &fallback);
    int listed = 0, ok = fprintf(out, "%lld\n", (long long)snapshot->config_expires) > 0;
    for (size_t i = 0; ok && i < snapshot->endpoint_count; i++) {
        const tg_dc_endpoint *entry = &snapshot->endpoints[i];
        if (!usable(entry))
            continue;
        if (!memcmp(entry->address, &fallback, 4))
            listed = 1;
        if (general_address(snapshot, i)) {
            char ip[INET_ADDRSTRLEN];
            ok = ++count <= GENERAL_MAP_MAX &&
                 inet_ntop(AF_INET, entry->address, ip, sizeof(ip)) &&
                 fprintf(out, "%s\n", ip) > 0;
        }
    }
    if (ok && !listed)
        ok = ++count <= GENERAL_MAP_MAX && fprintf(out, "%s\n", fallback_dc) > 0;
    if (ok)
        ok = write_media(out,snapshot) && fflush(out) == 0;
    if (fclose(out) != 0)
        ok = 0;
    if (ok && chmod(tmp, 0640) == 0 && rename(tmp, path) == 0)
        return 0;
    unlink(tmp);
    return -1;
}

int tg_general_map_refresh(const char *path)
{
    const char *ips[] = {fallback_dc, "149.154.167.91"};
    const uint32_t ids[] = {2, 4};
    for (size_t i = 0; i < 2; ++i) {
        tg_dc_snapshot snapshot = {0};
        int rc = tg_mtproto_discover_config(ips[i], 443, ids[i], 10000, time(NULL), &snapshot);
        int64_t now = time(NULL);
        if (rc == 0 && snapshot.this_dc == ids[i] &&
            snapshot.config_expires > now + 120 && snapshot.config_expires <= now + 86400 &&
            tg_dc_snapshot_validate(&snapshot, now) == 0) {
            rc = tg_general_map_publish(path, &snapshot, now);
            tg_dc_snapshot_destroy(&snapshot);
            return rc;
        }
        tg_dc_snapshot_destroy(&snapshot);
    }
    return -1;
}
