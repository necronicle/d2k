/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_CONTRACT_H
#define D2K_CONTRACT_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include "d2k_resource.h"

/* КОНТРАКТ ПРИКЛАДНОГО РЕСУРСА (поле 30.11.2026, §20).
 *
 * TLS не даёт роутеру прочитать URL клиента, поэтому настоящий медиа-ресурс
 * (подписанный HLS-сегмент длиной 717 символов в query) может прийти в D2K
 * только от ЯВНО ПОДКЛЮЧЁННОГО прибора: он называет цель и полный путь на
 * время жизни подписи. Здесь только строка и её разбор — без сети, без чтения
 * файла, чтобы правило проверялось тестом.
 *
 * Формат строки (одна запись — один ресурс):
 *
 *     <ip> <порт> <sni> <истекает_unix> <путь>
 *
 * Строки с '#' — комментарий; пустые пропускаются. Ошибка в строке — строка
 * отбрасывается, правило «неясное — не используем» (ТЗ §4.5).
 *
 * ПОДПИСЬ НЕ УХОДИТ НАРУЖУ: путь с query живёт в памяти и в файле с правами
 * 0600; в журнал, каталог, знание и тесты попадают только хост, длина и хэш. */
#define D2K_CONTRACT_PATH_MAX 1024
typedef struct {
    char     ip[64];
    uint16_t port;
    char     sni[256];
    int64_t  expires_unix;
    char     path[D2K_CONTRACT_PATH_MAX];
} d2k_contract;

static inline int d2k_contract_ip_ok(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (!n || n >= 64) return 0;
    int dots = 0, colons = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '.') { dots++; continue; }
        if (c == ':') { colons++; continue; }
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return 0;
    }
    return dots == 3 || colons >= 2; /* IPv4 либо IPv6 без префикса */
}

static inline int d2k_contract_sni_ok(const char *s) {
    size_t n = s ? strlen(s) : 0;
    if (!n || n >= 256) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.')) return 0;
    }
    return s[0] != '.' && s[n - 1] != '.';
}

/* Разбор одной строки. Возвращает 1 — контракт годен, 0 — строка не годится
 * (в том числе истёкшая по now_unix). */
static inline int d2k_contract_parse(const char *line, int64_t now_unix, d2k_contract *out) {
    if (!line || !out) return 0;
    char buf[2048];
    size_t n = strlen(line);
    if (!n || n >= sizeof buf) return 0;
    memcpy(buf, line, n + 1);
    char *hash = strchr(buf, '#');
    if (hash) *hash = '\0';
    char field[5][D2K_CONTRACT_PATH_MAX + 64];
    size_t at = 0, k = 0, fi = 0;
    while (buf[at] && fi < 5) {
        while (buf[at] == ' ' || buf[at] == '\t' || buf[at] == '\r' || buf[at] == '\n') at++;
        if (!buf[at]) break;
        k = 0;
        while (buf[at] && buf[at] != ' ' && buf[at] != '\t' && buf[at] != '\r' && buf[at] != '\n') {
            if (k + 1 >= sizeof field[fi]) return 0;
            field[fi][k++] = buf[at++];
        }
        field[fi][k] = '\0';
        fi++;
    }
    while (buf[at] == ' ' || buf[at] == '\t' || buf[at] == '\r' || buf[at] == '\n') at++;
    if (buf[at]) return 0;      /* лишние поля — строка не понята целиком */
    if (fi != 5) return 0;
    if (!d2k_contract_ip_ok(field[0])) return 0;
    long port = 0;
    for (const char *p = field[1]; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        port = port * 10 + (*p - '0');
        if (port > 65535) return 0;
    }
    if (port < 1 || port > 65535) return 0;
    if (!d2k_contract_sni_ok(field[2])) return 0;
    int64_t exp = 0;
    if (!field[3][0]) return 0;
    for (const char *p = field[3]; *p; p++) {
        if (*p < '0' || *p > '9') return 0;
        exp = exp * 10 + (*p - '0');
        if (exp > (int64_t)40000000000LL) return 0;
    }
    /* Истёкшая подпись не обучает модель: контракт просто не годится. */
    if (exp <= now_unix) return 0;
    if (!d2k_resource_contract_ok(field[4])) return 0;
    memset(out, 0, sizeof *out);
    memcpy(out->ip, field[0], strlen(field[0]) + 1);
    out->port = (uint16_t)port;
    memcpy(out->sni, field[2], strlen(field[2]) + 1);
    out->expires_unix = exp;
    memcpy(out->path, field[4], strlen(field[4]) + 1);
    return 1;
}

/* Совпадает ли контракт с целью задачи. Имя сравнивается без учёта регистра,
 * адрес — точно: чужая цель контракт не получает (§20, избирательность). */
static inline int d2k_contract_matches(const d2k_contract *c, const char *ip,
                                       uint16_t port, const char *sni, int64_t now_unix) {
    if (!c || !ip || !sni || !sni[0] || !c->sni[0]) return 0;
    if (c->expires_unix <= now_unix) return 0;
    if (c->port != port) return 0;
    if (strcmp(c->ip, ip)) return 0;
    return strcasecmp(c->sni, sni) == 0;
}

#endif