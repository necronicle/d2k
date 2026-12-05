/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 */

/* d2k_preflight_mem.c — см. шапку d2k_preflight_mem.h.
 *
 * Формат файла (та же атомарная запись, что у provider-ips):
 *   d2k-preflight-addresses 1
 *   <expires> <first> <last> <verified_at> <family> <port> <state> <shape>
 *   <verify> <obs> <addr> <name> <refuted>
 * Пробелы внутри имени/причины заменяются '_' при записи: файл — состояние,
 * а не журнал; полная причина остаётся в журнале планировщика.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "d2k_preflight_mem.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

static size_t addr_size(uint8_t family) {
    return family == 4 ? 4u : family == 6 ? 16u : 0u;
}

static int name_eq(const char *a, const char *b) {
    if (!a || !b || !a[0] || !b[0]) return 0;
    return strcasecmp(a, b) == 0;
}

/* Совпадение адреса/семейства/порта и имени. Пустое имя в запросе или в
 * записи считается совместимым: первое именованное наблюдение дополняет
 * безымянную запись, а не заводит вторую. */
static int same_key(const d2k_pf_addr *e, const uint8_t *address, uint8_t family,
                    uint16_t port, const char *name) {
    size_t width = addr_size(family);
    if (!e || !address || !width || e->family != family || e->port != port) return 0;
    if (memcmp(e->address, address, width)) return 0;
    if (e->name[0] && name && name[0] && strcasecmp(e->name, name)) return 0;
    return 1;
}

static d2k_pf_addr *find(d2k_pf_mem *m, const uint8_t *address, uint8_t family,
                         uint16_t port, const char *name) {
    if (!m) return NULL;
    for (size_t i = 0; i < m->count; i++)
        if (same_key(&m->entries[i], address, family, port, name)) return &m->entries[i];
    return NULL;
}

static const d2k_pf_addr *find_const(const d2k_pf_mem *m, const uint8_t *address, uint8_t family,
                                     uint16_t port, const char *name) {
    if (!m) return NULL;
    for (size_t i = 0; i < m->count; i++)
        if (same_key(&m->entries[i], address, family, port, name)) return &m->entries[i];
    return NULL;
}

static int usable(const d2k_pf_addr *e, const char *name, int64_t now) {
    if (!e || !name || !name[0] || !e->name[0]) return 0;
    if (e->state != D2K_PFM_LIVE) return 0;
    if (e->expires <= now) return 0;
    if (e->observations < D2K_PF_MEM_MIN_OBS) return 0;
    /* Имя из ClientHello разрешает пробу: именно preflight проверяет
     * принадлежность сертификатом (см. шапку d2k_preflight_mem.h). DNS и CERT
     * — уже подтверждённые записи; HELLO — ещё нет, но проверка впереди. */
    if (e->verify != D2K_PFM_VERIFY_HELLO && e->verify != D2K_PFM_VERIFY_DNS &&
        e->verify != D2K_PFM_VERIFY_CERT) return 0;
    return name_eq(e->name, name);
}

static void sanitize(char *dst, size_t cap, const char *src) {
    size_t j = 0;
    if (!dst || !cap) return;
    if (!src) { dst[0] = '\0'; return; }
    for (size_t i = 0; src[i] && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[j++] = (c == ' ' || c == '\t' || c == '\n' || c == '\r') ? '_' : (char)c;
    }
    dst[j] = '\0';
}

static void unsanitize(char *s) {
    if (!s) return;
    for (size_t i = 0; s[i]; i++) if (s[i] == '_') s[i] = ' ';
}

static d2k_pf_addr *slot_for(d2k_pf_mem *m, int64_t now) {
    if (m->count < D2K_PF_MEM_MAX) return &m->entries[m->count++];
    /* Сначала вытесняем давно устаревшее/опровергнутое, затем самое старое. */
    d2k_pf_addr *best = &m->entries[0];
    for (size_t i = 1; i < m->count; i++) {
        const d2k_pf_addr *e = &m->entries[i];
        int dead = e->state != D2K_PFM_LIVE || e->expires <= now;
        int best_dead = best->state != D2K_PFM_LIVE || best->expires <= now;
        if (dead != best_dead) { if (dead) best = (d2k_pf_addr *)e; continue; }
        if (e->last_seen < best->last_seen) best = (d2k_pf_addr *)e;
    }
    memset(best, 0, sizeof *best);
    return best;
}

int d2k_pf_mem_observe(d2k_pf_mem *m, const uint8_t *address, uint8_t family, uint16_t port,
                       const char *name, uint8_t shape, int64_t now) {
    if (!m || !address || !addr_size(family) || !port || now <= 0) return 0;
    d2k_pf_addr *e = find(m, address, family, port, name);
    if (!e) {
        e = slot_for(m, now);
        if (!e) return 0;
        memset(e, 0, sizeof *e);
        memcpy(e->address, address, addr_size(family));
        e->family = family;
        e->port = port;
        e->first_seen = now;
        e->verify = D2K_PFM_VERIFY_NONE;
        e->state = D2K_PFM_LIVE;
    }
    if (e->state == D2K_PFM_REFUTED) {
        /* Опровергнутая запись не оживает от нового наблюдения: нужен новый
         * адрес или явное подтверждение принадлежности. */
        return 0;
    }
    if (!e->name[0] && name && name[0]) {
        snprintf(e->name, sizeof e->name, "%s", name);
        if (e->verify == D2K_PFM_VERIFY_NONE) e->verify = D2K_PFM_VERIFY_HELLO;
    }
    if (e->observations < UINT16_MAX) e->observations++;
    e->last_seen = now;
    e->expires = now + D2K_PF_MEM_TTL_S;
    e->shape = shape;
    e->state = D2K_PFM_LIVE;
    e->refuted[0] = '\0';
    m->dirty = 1;
    return 1;
}

int d2k_pf_mem_live(const d2k_pf_mem *m, const uint8_t *address, uint8_t family, uint16_t port,
                    const char *name, int64_t now) {
    return usable(find_const(m, address, family, port, name), name, now);
}

/* Адрес без имени (by_addr): принадлежность обязана быть подтверждена DNS или
 * сертификатом. HELLO сюда не годится: он говорит об имени, которого у этого
 * потока нет, — доверять ему значило бы выдумать принадлежность. На одном
 * адресе может быть несколько именованных записей, поэтому ищем любую
 * подтверждённую. */
int d2k_pf_mem_live_addr(const d2k_pf_mem *m, const uint8_t *address, uint8_t family,
                         uint16_t port, int64_t now) {
    if (!m || !address || !addr_size(family)) return 0;
    size_t width = addr_size(family);
    for (size_t i = 0; i < m->count; i++) {
        const d2k_pf_addr *e = &m->entries[i];
        if (e->family != family || e->port != port) continue;
        if (memcmp(e->address, address, width)) continue;
        if (e->state != D2K_PFM_LIVE || e->expires <= now) continue;
        if (e->observations < D2K_PF_MEM_MIN_OBS) continue;
        if (e->verify == D2K_PFM_VERIFY_DNS || e->verify == D2K_PFM_VERIFY_CERT) return 1;
    }
    return 0;
}

int64_t d2k_pf_mem_remaining(const d2k_pf_mem *m, const uint8_t *address, uint8_t family,
                             uint16_t port, const char *name, int64_t now) {
    const d2k_pf_addr *e = find_const(m, address, family, port, name);
    if (!usable(e, name, now)) return 0;
    return e->expires - now;
}

int d2k_pf_mem_confirm(d2k_pf_mem *m, const uint8_t *address, uint8_t family, uint16_t port,
                       const char *name, uint8_t how, int64_t now) {
    if (!m || !address || !addr_size(family) || !name || !name[0]) return 0;
    if (how != D2K_PFM_VERIFY_DNS && how != D2K_PFM_VERIFY_CERT) return 0;
    int changed = 0;
    for (size_t i = 0; i < m->count; i++) {
        d2k_pf_addr *e = &m->entries[i];
        if (e->family != family) continue;
        if (port && e->port != port) continue;
        if (memcmp(e->address, address, addr_size(family))) continue;
        if (!name_eq(e->name, name)) continue;
        /* Сертификат сильнее ответа DNS: не понижаем уже подтверждённое. */
        if (e->verify == D2K_PFM_VERIFY_CERT && how == D2K_PFM_VERIFY_DNS) continue;
        /* ОПРОВЕРГНУТАЯ ЗАПИСЬ ОЖИВАЕТ ТОЛЬКО ОТ ЯВНОГО ПОДТВЕРЖДЕНИЯ
         * (решение 05.12.2026, замечание Астры). Прежде confirm её молча
         * пропускал, и восстановление было недостижимо: адрес, однажды
         * ответивший чужим сертификатом, оставался мёртвым навсегда, даже
         * когда DNS снова связывал имя с ним. Новое наблюдение по-прежнему не
         * оживляет (d2k_pf_mem_observe возвращает 0): нужен DNS или
         * сертификат. */
        int revived = e->state == D2K_PFM_REFUTED;
        e->verify = how;
        e->verified_at = now;
        e->state = D2K_PFM_LIVE;
        e->refuted[0] = '\0';
        /* Срок продлевается только при оживлении или если он уже истёк:
           обычное подтверждение не должно менять срок, поставленный
           наблюдением. */
        if (revived || e->expires <= now) e->expires = now + D2K_PF_MEM_TTL_S;
        changed = 1;
    }
    if (changed) m->dirty = 1;
    return changed;
}

int d2k_pf_mem_refute(d2k_pf_mem *m, const uint8_t *address, uint8_t family, uint16_t port,
                      const char *name, const char *why, int64_t now) {
    if (!m || !address || !addr_size(family) || !port) return 0;
    d2k_pf_addr *e = find(m, address, family, port, name);
    if (!e) {
        e = slot_for(m, now);
        if (!e) return 0;
        memset(e, 0, sizeof *e);
        memcpy(e->address, address, addr_size(family));
        e->family = family;
        e->port = port;
        e->first_seen = now;
        if (name && name[0]) snprintf(e->name, sizeof e->name, "%s", name);
    }
    e->state = D2K_PFM_REFUTED;
    e->verify = D2K_PFM_VERIFY_NONE;
    e->expires = now;
    e->last_seen = now;
    snprintf(e->refuted, sizeof e->refuted, "%s", why && why[0] ? why : "принадлежность не подтвердилась");
    m->dirty = 1;
    return 1;
}

const char *d2k_pf_mem_state_name(uint8_t state) {
    switch (state) {
    case D2K_PFM_LIVE: return "жива";
    case D2K_PFM_STALE: return "устарела";
    case D2K_PFM_REFUTED: return "опровергнута";
    default: return "?";
    }
}

int d2k_pf_mem_load(d2k_pf_mem *m, const char *path, int64_t now) {
    if (!m || !path) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    d2k_pf_mem *fresh = calloc(1, sizeof *fresh);
    if (!fresh) { fclose(f); return -1; }
    char line[1024];
    int ok = fgets(line, sizeof line, f) && !strcmp(line, "d2k-preflight-addresses 1\n");
    while (ok && fgets(line, sizeof line, f)) {
        long long expires = 0, first = 0, last = 0, verified = 0;
        unsigned family = 0, port = 0, state = 0, shape = 0, verify = 0, obs = 0;
        char addr[64] = "", name[D2K_PF_MEM_NAME_MAX] = "", why[D2K_PF_MEM_WHY_MAX] = "";
        int n = sscanf(line, "%lld %lld %lld %lld %u %u %u %u %u %u %63s %255s %95s",
                       &expires, &first, &last, &verified, &family, &port, &state, &shape,
                       &verify, &obs, addr, name, why);
        if (n < 11 || (family != 4 && family != 6) || !port || state > D2K_PFM_REFUTED ||
            verify > D2K_PFM_VERIFY_CERT) { ok = 0; break; }
        if (expires <= now - D2K_PF_MEM_KEEP_S) continue;
        if (fresh->count == D2K_PF_MEM_MAX) { ok = 0; break; }
        d2k_pf_addr *e = &fresh->entries[fresh->count];
        memset(e, 0, sizeof *e);
        if (inet_pton(family == 4 ? AF_INET : AF_INET6, addr, e->address) != 1) { ok = 0; break; }
        e->family = (uint8_t)family;
        e->port = (uint16_t)port;
        e->state = (uint8_t)state;
        e->shape = (uint8_t)shape;
        e->verify = (uint8_t)verify;
        e->observations = (uint16_t)(obs > UINT16_MAX ? UINT16_MAX : obs);
        e->expires = expires;
        e->first_seen = first;
        e->last_seen = last;
        e->verified_at = verified;
        if (strcmp(name, "-")) { snprintf(e->name, sizeof e->name, "%s", name); }
        if (n >= 13 && strcmp(why, "-")) { snprintf(e->refuted, sizeof e->refuted, "%s", why); unsanitize(e->refuted); }
        if (e->state == D2K_PFM_LIVE && e->expires <= now) e->state = D2K_PFM_STALE;
        fresh->count++;
    }
    if (ferror(f)) ok = 0;
    fclose(f);
    if (ok) { *m = *fresh; m->dirty = 0; }
    free(fresh);
    return ok ? 0 : -1;
}

int d2k_pf_mem_save(d2k_pf_mem *m, const char *path, int64_t now) {
    if (!m || !path) return -1;
    size_t n = strlen(path);
    char *tmp = malloc(n + 12);
    if (!tmp) return -1;
    memcpy(tmp, path, n);
    memcpy(tmp + n, ".tmp.XXXXXX", 12);
    int fd = mkstemp(tmp);
    if (fd < 0) { free(tmp); return -1; }
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); unlink(tmp); free(tmp); return -1; }
    int ok = fputs("d2k-preflight-addresses 1\n", f) >= 0;
    for (size_t i = 0; ok && i < m->count; i++) {
        const d2k_pf_addr *e = &m->entries[i];
        if (e->last_seen < now - D2K_PF_MEM_KEEP_S) continue;
        char addr[INET6_ADDRSTRLEN];
        char name[D2K_PF_MEM_NAME_MAX], why[D2K_PF_MEM_WHY_MAX];
        if (!inet_ntop(e->family == 4 ? AF_INET : AF_INET6, e->address, addr, sizeof addr)) { ok = 0; break; }
        snprintf(name, sizeof name, "%s", e->name[0] ? e->name : "-");
        sanitize(why, sizeof why, e->refuted[0] ? e->refuted : "-");
        if (fprintf(f, "%lld %lld %lld %lld %u %u %u %u %u %u %s %s %s\n",
                    (long long)e->expires, (long long)e->first_seen, (long long)e->last_seen,
                    (long long)e->verified_at, (unsigned)e->family, (unsigned)e->port,
                    (unsigned)e->state, (unsigned)e->shape, (unsigned)e->verify,
                    (unsigned)e->observations, addr, name, why) < 0) ok = 0;
    }
    if (ok && fflush(f)) ok = 0;
    if (ok && fsync(fd)) ok = 0;
    if (fclose(f)) ok = 0;
    if (ok && rename(tmp, path)) ok = 0;
    if (!ok) unlink(tmp);
    else m->dirty = 0;
    free(tmp);
    return ok ? 0 : -1;
}
