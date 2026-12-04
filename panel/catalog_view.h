/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* catalog_view.h — чтение каталога для панели без загрузки его целиком.
 *
 * ПОЛЕ 04.12.2026 (ревью Астры 7cfbad27). Здесь три вещи, которые панель
 * отдаёт по запросу вместо того, чтобы держать в периодическом снимке:
 *   - страница привязок коробки (bindings и endpoints одной нумерацией);
 *   - страница имён семейства (доказательства/исключения);
 *   - список новой цепочки из отдельного файла рядом со снимком.
 * Каталог читается потоком; в памяти только запрошенная страница. Ошибка
 * разбора каталога отличается от «коробки нет»: битый файл — 500, а не
 * пустая страница и не 404. Ревизия содержимого считается по всем прочитанным
 * байтам, поэтому продолжение страницы не склеивается с другой ревизией.
 *
 * Все функции здесь — static inline. Заголовок включают разные TU (сервер
 * панели и тест сервера), и каждому нужна только часть страниц. gcc
 * -Wunused-function предупреждает о неиспользуемых не-inline static, clang —
 * о неиспользуемых static из заголовка; inline снимает предупреждение у
 * обоих одинаково, без подавления диагностики и без изменения поведения.
 */

#ifndef D2K_PANEL_CATALOG_VIEW_H
#define D2K_PANEL_CATALOG_VIEW_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#define CATALOG_PAGE_DEFAULT 25u
#define CATALOG_PAGE_MAX 50u
#define CATALOG_PLANS_INLINE 10u
#define CATALOG_PLANS_PAGE_MAX 20u
#define CATALOG_GROUP_PAGE_DEFAULT 50u
#define CATALOG_GROUP_PAGE_MAX 200u
#define CATALOG_NEWCHAIN_MAX (128u * 1024u)
#define LIVE_SUMMARY_MAX (160u * 1024u)
#define CATALOG_BODY_MAX (1024u * 1024u)   /* тот же предел, что BODY_MAX панели */

/* Слова уровня доказательства — §4.2. Раньше их собирал движок для снимка;
   теперь снимок привязок не содержит, а страница обязана говорить теми же
   словами, иначе уровень 2 прочитают как уровень 4. */
static inline const char *panel_level_name(int n) {
    switch (n) {
    case 1: return "транспорт установился";
    case 2: return "сервер ответил";
    case 3: return "обмен прошёл";
    case 4: return "прикладной обмен в проверенном объёме";
    case 5: return "подтверждён последующими соединениями";
    default: return "не измерено";
    }
}

/* ─── Буфер вывода ─── */

typedef struct {
    char *p;
    size_t len, cap, max;
    int failed;
} pv_buf;

static inline void pv_init(pv_buf *b, size_t cap) {
    b->p = malloc(cap ? cap : 1);
    b->len = 0;
    b->cap = b->p ? cap : 0;
    b->max = SIZE_MAX;
    b->failed = b->p ? 0 : 1;
    if (b->p) { b->p[0] = '\0'; }
}

static inline int pv_reserve(pv_buf *b, size_t extra) {
    if (b->failed) { return -1; }
    if (extra > SIZE_MAX - b->len - 1) { b->failed = 1; return -1; }
    size_t need = b->len + extra + 1;
    if (need > b->max) { b->failed = 1; return -1; }
    if (need <= b->cap) { return 0; }
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) { b->failed = 1; return -1; }
        cap *= 2;
    }
    char *p = realloc(b->p, cap);
    if (!p) { b->failed = 1; return -1; }
    b->p = p;
    b->cap = cap;
    return 0;
}

static inline void pv_putn(pv_buf *b, const char *s, size_t n) {
    if (pv_reserve(b, n) != 0) { return; }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

static inline void pv_puts(pv_buf *b, const char *s) { pv_putn(b, s, strlen(s)); }
static inline void pv_putc(pv_buf *b, char c) { pv_putn(b, &c, 1); }

static inline void pv_printf(pv_buf *b, const char *fmt, ...) {
    char tmp[160];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0) { b->failed = 1; return; }
    if ((size_t)n < sizeof tmp) { pv_putn(b, tmp, (size_t)n); return; }
    char *p = malloc((size_t)n + 1);
    if (!p) { b->failed = 1; return; }
    va_start(ap, fmt);
    vsnprintf(p, (size_t)n + 1, fmt, ap);
    va_end(ap);
    pv_putn(b, p, (size_t)n);
    free(p);
}

/* JSON-строка из C-строки. Байты UTF-8 пропускаются как есть; управляющие
   экранируются, иначе ответ перестаёт быть JSON. */
static inline void pv_json(pv_buf *b, const char *s) {
    pv_putc(b, '"');
    for (const unsigned char *p = (const unsigned char *)(s ? s : ""); *p; p++) {
        switch (*p) {
        case '"': pv_puts(b, "\\\""); break;
        case '\\': pv_puts(b, "\\\\"); break;
        case '\b': pv_puts(b, "\\b"); break;
        case '\f': pv_puts(b, "\\f"); break;
        case '\n': pv_puts(b, "\\n"); break;
        case '\r': pv_puts(b, "\\r"); break;
        case '\t': pv_puts(b, "\\t"); break;
        default:
            if (*p < 0x20) { pv_printf(b, "\\u%04x", *p); }
            else { pv_putc(b, (char)*p); }
        }
    }
    pv_putc(b, '"');
}

/* ─── Поток JSON ─── */

typedef struct {
    int fd;
    unsigned char buf[8192];
    size_t len, pos;
    int eof, failed;
    uint64_t hash;   /* FNV-1a по всем прочитанным байтам: ревизия каталога */
} pv_stream;

static inline int pv_fill(pv_stream *s) {
    if (s->pos < s->len) { return 1; }
    if (s->eof) { return 0; }
    for (;;) {
        ssize_t n = read(s->fd, s->buf, sizeof s->buf);
        if (n > 0) { s->len = (size_t)n; s->pos = 0; return 1; }
        if (n == 0) { s->eof = 1; return 0; }
        if (errno == EINTR) { continue; }
        s->failed = 1;
        s->eof = 1;
        return 0;
    }
}

static inline int pv_peek(pv_stream *s) {
    if (!pv_fill(s)) { return -1; }
    return s->buf[s->pos];
}

static inline int pv_get(pv_stream *s) {
    int c = pv_peek(s);
    if (c < 0) { return -1; }
    s->pos++;
    s->hash ^= (unsigned char)c;
    s->hash *= 1099511628211ull;
    return c;
}

static inline void pv_ws(pv_stream *s) {
    for (;;) {
        int c = pv_peek(s);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { (void)pv_get(s); }
        else { return; }
    }
}

static inline int pv_expect(pv_stream *s, char want) {
    pv_ws(s);
    return pv_get(s) == (unsigned char)want ? 0 : -1;
}

static inline int pv_hex(int c) {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}
/* Старое имя оставлено вызывающему коду панели: разбор тот же. */
static inline int pjs_hex(int c) { return pv_hex(c); }

static inline int pv_long(pv_stream *s, long *out);
static inline int pv_bool(pv_stream *s, int *out);
static inline int pv_skip_value(pv_stream *s, int depth);
static inline int pv_copy_value(pv_stream *s, pv_buf *out, int depth);

/* Читает JSON-строку в C-строку, раскрывая escape. Встроенный NUL — ошибка:
   иначе сравнение id обрывается на нём и два разных id становятся одним
   (ревью Астры, п. 12). */
static inline int pv_string(pv_stream *s, char *out, size_t cap) {
    pv_ws(s);
    if (pv_get(s) != '"') { return -1; }
    size_t n = 0;
    for (;;) {
        int c = pv_get(s);
        if (c < 0) { return -1; }
        if (c == '"') { break; }
        if (c == '\\') {
            int e = pv_get(s);
            switch (e) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                unsigned code = 0;
                for (int i = 0; i < 4; i++) {
                    int h = pv_hex(pv_get(s));
                    if (h < 0) { return -1; }
                    code = code * 16 + (unsigned)h;
                }
                if (code == 0) { return -1; }
                if (code < 0x80) {
                    if (n + 1 >= cap) { return -1; }
                    out[n++] = (char)code;
                } else if (code < 0x800) {
                    if (n + 2 >= cap) { return -1; }
                    out[n++] = (char)(0xc0 | (code >> 6));
                    out[n++] = (char)(0x80 | (code & 0x3f));
                } else {
                    if (n + 3 >= cap) { return -1; }
                    out[n++] = (char)(0xe0 | (code >> 12));
                    out[n++] = (char)(0x80 | ((code >> 6) & 0x3f));
                    out[n++] = (char)(0x80 | (code & 0x3f));
                }
                continue;
            }
            default: return -1;
            }
        }
        if (c == 0 || c < 0x20) { return -1; }
        if (n + 1 >= cap) { return -1; }
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return 0;
}

static inline int pv_skip_string(pv_stream *s) {
    char tmp[8];
    /* Длинные строки не копим, но проверяем грамматику тем же разбором:
       pv_string с малым буфером вернул бы «не влезло», а не «бито». */
    pv_ws(s);
    if (pv_get(s) != '"') { return -1; }
    (void)tmp;
    for (;;) {
        int c = pv_get(s);
        if (c < 0) { return -1; }
        if (c == '"') { return 0; }
        if (c < 0x20) { return -1; }
        if (c == '\\') {
            int e = pv_get(s);
            if (e == 'u') {
                for (int i = 0; i < 4; i++) { if (pv_hex(pv_get(s)) < 0) { return -1; } }
            } else if (e != '"' && e != '\\' && e != '/' && e != 'b' && e != 'f' &&
                       e != 'n' && e != 'r' && e != 't') {
                return -1;
            }
        }
    }
}

static inline int pv_copy_number(pv_stream *s, pv_buf *out) {
    char tmp[64];
    size_t n = 0;
    int c = pv_peek(s);
    if (c == '-') { tmp[n++] = (char)pv_get(s); c = pv_peek(s); }
    if (c < '0' || c > '9') { return -1; }
    if (c == '0') { tmp[n++] = (char)pv_get(s); }
    else {
        while ((c = pv_peek(s)) >= '0' && c <= '9' && n < sizeof tmp - 1) {
            tmp[n++] = (char)pv_get(s);
        }
    }
    if (pv_peek(s) == '.') {
        if (n + 1 >= sizeof tmp) { return -1; }
        tmp[n++] = (char)pv_get(s);
        if (!isdigit(pv_peek(s))) { return -1; }
        while (isdigit(pv_peek(s)) && n < sizeof tmp - 1) { tmp[n++] = (char)pv_get(s); }
    }
    c = pv_peek(s);
    if (c == 'e' || c == 'E') {
        if (n + 1 >= sizeof tmp) { return -1; }
        tmp[n++] = (char)pv_get(s);
        c = pv_peek(s);
        if (c == '+' || c == '-') {
            if (n + 1 >= sizeof tmp) { return -1; }
            tmp[n++] = (char)pv_get(s);
        }
        if (!isdigit(pv_peek(s))) { return -1; }
        while (isdigit(pv_peek(s)) && n < sizeof tmp - 1) { tmp[n++] = (char)pv_get(s); }
    }
    tmp[n] = '\0';
    if (out) { pv_putn(out, tmp, n); }
    return 0;
}

static inline int pv_literal(pv_stream *s, const char *lit, pv_buf *out) {
    size_t n = strlen(lit);
    for (size_t i = 0; i < n; i++) {
        if (pv_get(s) != (unsigned char)lit[i]) { return -1; }
    }
    if (out) { pv_putn(out, lit, n); }
    return 0;
}

static inline int pv_skip_value(pv_stream *s, int depth) {
    if (depth > 64) { return -1; }
    pv_ws(s);
    int c = pv_peek(s);
    if (c == '"') { return pv_skip_string(s); }
    if (c == '{') {
        (void)pv_get(s); pv_ws(s);
        if (pv_peek(s) == '}') { (void)pv_get(s); return 0; }
        for (;;) {
            if (pv_skip_string(s) != 0 || pv_expect(s, ':') != 0) { return -1; }
            if (pv_skip_value(s, depth + 1) != 0) { return -1; }
            pv_ws(s);
            c = pv_get(s);
            if (c == '}') { return 0; }
            if (c != ',') { return -1; }
        }
    }
    if (c == '[') {
        (void)pv_get(s); pv_ws(s);
        if (pv_peek(s) == ']') { (void)pv_get(s); return 0; }
        for (;;) {
            if (pv_skip_value(s, depth + 1) != 0) { return -1; }
            pv_ws(s);
            c = pv_get(s);
            if (c == ']') { return 0; }
            if (c != ',') { return -1; }
        }
    }
    if (c == 't') { return pv_literal(s, "true", NULL); }
    if (c == 'f') { return pv_literal(s, "false", NULL); }
    if (c == 'n') { return pv_literal(s, "null", NULL); }
    return pv_copy_number(s, NULL);
}

static inline int pv_copy_value(pv_stream *s, pv_buf *out, int depth) {
    if (depth > 64) { return -1; }
    pv_ws(s);
    int c = pv_peek(s);
    if (c == '"') {
        pv_putc(out, '"');
        (void)pv_get(s);
        for (;;) {
            c = pv_get(s);
            if (c < 0) { return -1; }
            if (c == '"') { pv_putc(out, '"'); return 0; }
            if (c < 0x20) { return -1; }
            if (c == '\\') {
                int e = pv_get(s);
                pv_putc(out, '\\');
                pv_putc(out, (char)e);
                if (e == 'u') {
                    for (int i = 0; i < 4; i++) {
                        int h = pv_get(s);
                        if (pv_hex(h) < 0) { return -1; }
                        pv_putc(out, (char)h);
                    }
                } else if (e != '"' && e != '\\' && e != '/' && e != 'b' &&
                           e != 'f' && e != 'n' && e != 'r' && e != 't') {
                    return -1;
                }
                continue;
            }
            pv_putc(out, (char)c);
        }
    }
    if (c == '{') {
        pv_putc(out, '{'); (void)pv_get(s); pv_ws(s);
        if (pv_peek(s) == '}') { pv_putc(out, '}'); (void)pv_get(s); return 0; }
        for (;;) {
            /* Ключ объекта обязан быть строкой: число здесь даёт
               невалидный JSON в успешном ответе (ревью Астры, п. 5). */
            pv_ws(s);
            if (pv_peek(s) != '"') { return -1; }
            if (pv_copy_value(s, out, depth + 1) != 0) { return -1; }
            pv_ws(s);
            if (pv_expect(s, ':') != 0) { return -1; }
            pv_putc(out, ':');
            if (pv_copy_value(s, out, depth + 1) != 0) { return -1; }
            pv_ws(s);
            c = pv_get(s);
            if (c == '}') { pv_putc(out, '}'); return 0; }
            if (c != ',') { return -1; }
            pv_putc(out, ',');
        }
    }
    if (c == '[') {
        pv_putc(out, '['); (void)pv_get(s); pv_ws(s);
        if (pv_peek(s) == ']') { pv_putc(out, ']'); (void)pv_get(s); return 0; }
        for (;;) {
            if (pv_copy_value(s, out, depth + 1) != 0) { return -1; }
            pv_ws(s);
            c = pv_get(s);
            if (c == ']') { pv_putc(out, ']'); return 0; }
            if (c != ',') { return -1; }
            pv_putc(out, ',');
        }
    }
    if (c == 't') { return pv_literal(s, "true", out); }
    if (c == 'f') { return pv_literal(s, "false", out); }
    if (c == 'n') { return pv_literal(s, "null", out); }
    return pv_copy_number(s, out);
}

static inline int pv_long(pv_stream *s, long *out) {
    pv_ws(s);
    int neg = 0, c = pv_peek(s);
    if (c == '-') { neg = 1; (void)pv_get(s); }
    if (!isdigit(pv_peek(s))) { return -1; }
    long v = 0;
    while (isdigit(c = pv_peek(s))) {
        v = v * 10 + (c - '0');
        if (v > 1000000000L) { return -1; }
        (void)pv_get(s);
    }
    *out = neg ? -v : v;
    return 0;
}

static inline int pv_bool(pv_stream *s, int *out) {
    pv_ws(s);
    int c = pv_get(s);
    if (c == 't') {
        if (pv_literal(s, "rue", NULL) != 0) { return -1; }
        *out = 1; return 0;
    }
    if (c == 'f') {
        if (pv_literal(s, "alse", NULL) != 0) { return -1; }
        *out = 0; return 0;
    }
    return -1;
}

/* ─── Привязки коробки ─── */

#define PV_TARGET_MAX 1024
#define PV_PATH_MAX 4096
#define PV_ECH_MAX 1024
#define PV_ID_MAX 384
#define PV_DATE_MAX 64

typedef struct {
    char kind[128];
    char target[PV_TARGET_MAX];
    char plan_id[128];
    char confirmed[PV_DATE_MAX];
    char recheck[PV_DATE_MAX];
    char probe_path[PV_PATH_MAX];
    char ech_origin[PV_ECH_MAX];
    long level, successes, transport, family, shape, verified_by, input;
    long server_port;
    int enabled;
} pv_binding;

typedef struct {
    char id[PV_ID_MAX];
    char created[PV_DATE_MAX];
    char updated[PV_DATE_MAX];
    pv_buf page;            /* фрагменты привязок запрошенной страницы */
    pv_buf plans;           /* фрагменты планов запрошенной страницы */
    size_t bind_all, bind_selected, bind_emitted;
    size_t plans_all, plans_emitted;
    int have_id;
} pv_box;

static inline int pv_binding_parse(pv_stream *s, pv_binding *b) {
    memset(b, 0, sizeof *b);
    if (pv_expect(s, '{') != 0) { return -1; }
    pv_ws(s);
    if (pv_peek(s) == '}') { (void)pv_get(s); return 0; }
    for (;;) {
        char key[64];
        if (pv_string(s, key, sizeof key) != 0 || pv_expect(s, ':') != 0) { return -1; }
        if (!strcmp(key, "kind")) { if (pv_string(s, b->kind, sizeof b->kind)) return -1; }
        else if (!strcmp(key, "target")) { if (pv_string(s, b->target, sizeof b->target)) return -1; }
        else if (!strcmp(key, "plan_id")) { if (pv_string(s, b->plan_id, sizeof b->plan_id)) return -1; }
        else if (!strcmp(key, "confirmed")) { if (pv_string(s, b->confirmed, sizeof b->confirmed)) return -1; }
        else if (!strcmp(key, "recheck_since")) { if (pv_string(s, b->recheck, sizeof b->recheck)) return -1; }
        else if (!strcmp(key, "probe_path")) { if (pv_string(s, b->probe_path, sizeof b->probe_path)) return -1; }
        else if (!strcmp(key, "ech_origin")) { if (pv_string(s, b->ech_origin, sizeof b->ech_origin)) return -1; }
        else if (!strcmp(key, "level")) { if (pv_long(s, &b->level)) return -1; }
        else if (!strcmp(key, "successes")) { if (pv_long(s, &b->successes)) return -1; }
        else if (!strcmp(key, "transport")) { if (pv_long(s, &b->transport)) return -1; }
        else if (!strcmp(key, "family")) { if (pv_long(s, &b->family)) return -1; }
        else if (!strcmp(key, "shape")) { if (pv_long(s, &b->shape)) return -1; }
        else if (!strcmp(key, "verified_by")) { if (pv_long(s, &b->verified_by)) return -1; }
        else if (!strcmp(key, "input")) { if (pv_long(s, &b->input)) return -1; }
        else if (!strcmp(key, "server_port")) { if (pv_long(s, &b->server_port)) return -1; }
        else if (!strcmp(key, "enabled")) { if (pv_bool(s, &b->enabled)) return -1; }
        else if (pv_skip_value(s, 2)) { return -1; }
        pv_ws(s);
        int c = pv_get(s);
        if (c == '}') { return 0; }
        if (c != ',') { return -1; }
    }
}

static inline void pv_binding_emit(pv_buf *out, const pv_binding *b) {
    pv_puts(out, "{\"kind\":");
    pv_json(out, b->kind);
    pv_puts(out, ",\"target\":");
    pv_json(out, b->target);
    pv_puts(out, ",\"plan_id\":");
    pv_json(out, b->plan_id);
    pv_printf(out, ",\"level\":%ld,\"level_name\":", b->level);
    pv_json(out, panel_level_name((int)b->level));
    pv_printf(out, ",\"successes\":%ld,\"confirmed\":", b->successes);
    pv_json(out, b->confirmed);
    pv_printf(out, ",\"enabled\":%s,\"transport\":%ld,\"family\":%ld,\"shape\":%ld,"
                   "\"verified_by\":%ld,\"input\":%ld,\"recheck\":%s",
              b->enabled ? "true" : "false", b->transport, b->family ? b->family : 4,
              b->shape, b->verified_by, b->input, b->recheck[0] ? "true" : "false");
    if (b->server_port) { pv_printf(out, ",\"server_port\":%ld", b->server_port); }
    if (b->probe_path[0]) { pv_puts(out, ",\"probe_path\":"); pv_json(out, b->probe_path); }
    if (b->ech_origin[0]) { pv_puts(out, ",\"ech_origin\":"); pv_json(out, b->ech_origin); }
    pv_puts(out, "}");
}

static inline int pv_contains_ci(const char *hay, const char *needle) {
    size_t n = strlen(needle);
    if (!n) { return 1; }
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) i++;
        if (i == n) { return 1; }
    }
    return 0;
}

/* Общая последовательность bindings+endpoints: движок считает сервисные
   привязки в binding_count, а каталог хранит их отдельным массивом. Если
   читать только bindings, коробка с одной сервисной привязкой говорит 1, а
   страница отдаёт 0 и UI сбрасывает список (ревью Астры, блокер 2). Поэтому
   оба массива идут одной нумерацией, а server_port сохраняется. */
static inline int pv_bindings_array(pv_stream *s, pv_box *box, size_t offset, size_t limit,
                             const char *q, int emit) {
    if (pv_expect(s, '[') != 0) { return -1; }
    pv_ws(s);
    if (pv_peek(s) == ']') { (void)pv_get(s); return 0; }
    for (;;) {
        pv_binding b;
        if (pv_binding_parse(s, &b) != 0) { return -1; }
        box->bind_all++;
        int match = (!q || !q[0]) || pv_contains_ci(b.target, q);
        if (match) {
            size_t idx = box->bind_selected++;
            if (emit && idx >= offset && idx < offset + limit) {
                if (box->bind_emitted++) { pv_putc(&box->page, ','); }
                pv_binding_emit(&box->page, &b);
            }
        }
        pv_ws(s);
        int c = pv_get(s);
        if (c == ']') { return 0; }
        if (c != ',') { return -1; }
    }
}

/* Планы: для 'bindings' отдаём первые CATALOG_PLANS_INLINE, для 'plans' —
   запрошенную страницу. plans_truncated честно говорит, что планы не
   поместились, вместо «планов нет» (ревью Астры, п. 8). */
static inline int pv_plans_array(pv_stream *s, pv_box *box, size_t offset, size_t limit, int emit) {
    if (pv_expect(s, '[') != 0) { return -1; }
    pv_ws(s);
    if (pv_peek(s) == ']') { (void)pv_get(s); return 0; }
    for (;;) {
        size_t idx = box->plans_all++;
        if (emit && idx >= offset && idx < offset + limit) {
            if (box->plans_emitted++) { pv_putc(&box->plans, ','); }
            if (pv_copy_value(s, &box->plans, 2) != 0) { return -1; }
        } else {
            if (pv_skip_value(s, 2) != 0) { return -1; }
        }
        pv_ws(s);
        int c = pv_get(s);
        if (c == ']') { return 0; }
        if (c != ',') { return -1; }
    }
}

/* Разбор одной коробки. Возврат 1 — захвачена, 0 — не она, -1 — broken.
   id в каталоге пишется первым (core/catalog.c, write_box_elem), поэтому по
   id решение принимается до массивов; иная раскладка — ошибка формы, а не
   повод молча отдать чужую страницу. */
static inline int pv_box_parse(pv_stream *s, pv_box *box, size_t offset, size_t limit,
                        int plans_section, const char *q, const char *want_id,
                        int take_by_index) {
    if (pv_expect(s, '{') != 0) { return -1; }
    int take = take_by_index;
    pv_ws(s);
    if (pv_peek(s) == '}') { (void)pv_get(s); return take; }
    for (;;) {
        char key[64];
        if (pv_string(s, key, sizeof key) != 0 || pv_expect(s, ':') != 0) { return -1; }
        if (!strcmp(key, "id")) {
            char tmpid[PV_ID_MAX];
            if (pv_string(s, tmpid, sizeof tmpid) != 0) { return -1; }
            if (!take_by_index && want_id && want_id[0]) {
                take = !strcmp(tmpid, want_id);
            }
            if (take) {
                memcpy(box->id, tmpid, sizeof box->id);
                box->id[sizeof box->id - 1] = '\0';
                box->have_id = 1;
            }
        } else if (!take) {
            if (pv_skip_value(s, 2) != 0) { return -1; }
        } else if (!strcmp(key, "created")) {
            if (pv_string(s, box->created, sizeof box->created) != 0) { return -1; }
        } else if (!strcmp(key, "updated")) {
            if (pv_string(s, box->updated, sizeof box->updated) != 0) { return -1; }
        } else if (!strcmp(key, "plans")) {
            if (pv_plans_array(s, box, plans_section ? offset : 0,
                               plans_section ? limit : CATALOG_PLANS_INLINE, 1) != 0) {
                return -1;
            }
        } else if (!strcmp(key, "bindings") || !strcmp(key, "endpoints")) {
            if (plans_section) {
                /* Планы не должны обнулять binding_count непустой коробки:
                   считаем оба массива, но ничего не копируем. */
                if (pv_bindings_array(s, box, 0, 0, NULL, 0) != 0) { return -1; }
            } else if (pv_bindings_array(s, box, offset, limit, q, 1) != 0) {
                return -1;
            }
        } else {
            if (pv_skip_value(s, 2) != 0) { return -1; }
        }
        pv_ws(s);
        int c = pv_get(s);
        if (c == '}') { return take; }
        if (c != ',') { return -1; }
    }
}

/* Дочитывает файл до конца: обрыв или мусор в хвосте — ошибка, а не
   успешная страница (ревью Астры, п. 4). */
static inline int pv_finish_document(pv_stream *s) {
    pv_ws(s);
    if (pv_peek(s) != -1) { return -1; }
    return s->failed ? -1 : 0;
}

static inline int pv_catalog_box(const char *path, long want_index, const char *want_id,
                          size_t offset, size_t limit, const char *q, int section_plans,
                          const char *rev, char **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    if (limit == 0) { limit = section_plans ? CATALOG_PLANS_INLINE : CATALOG_PAGE_DEFAULT; }
    if (limit > (size_t)(section_plans ? CATALOG_PLANS_PAGE_MAX : CATALOG_PAGE_MAX)) {
        limit = (size_t)(section_plans ? CATALOG_PLANS_PAGE_MAX : CATALOG_PAGE_MAX);
    }
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    pv_stream s = { .fd = fd, .hash = 1469598103934665603ull };
    pv_box box = {0};
    pv_init(&box.page, 8192);
    pv_init(&box.plans, 4096);
    /* Одна страница планов ограничена по памяти: план с полем в килобайты
       не должен тянуть буфер размером с файл (ревью Астры, п. 9). */
    box.plans.max = 256u * 1024u;
    int rc = -2, found = 0;
    size_t index = 0;
    if (pv_expect(&s, '{') == 0) {
        int done = 0;
        pv_ws(&s);
        if (pv_peek(&s) == '}') { (void)pv_get(&s); done = 1; }
        while (!done) {
            char key[64];
            if (pv_string(&s, key, sizeof key) != 0 || pv_expect(&s, ':') != 0) { rc = -2; goto done; }
            if (!strcmp(key, "boxes")) {
                if (pv_expect(&s, '[') != 0) { rc = -2; goto done; }
                pv_ws(&s);
                if (pv_peek(&s) == ']') { (void)pv_get(&s); }
                else for (;;) {
                    size_t this_index = index++;
                    int by_index = want_index >= 0 && (size_t)want_index == this_index;
                    int r = pv_box_parse(&s, &box, offset, limit, section_plans, q,
                                         want_index >= 0 ? NULL : want_id, by_index);
                    if (r < 0) { rc = -2; goto done; }
                    if (r) {
                        if (found) { rc = -2; goto done; } /* дубль id — неоднозначно */
                        found = 1;
                    }
                    pv_ws(&s);
                    int c = pv_get(&s);
                    if (c == ']') { break; }
                    if (c != ',') { rc = -2; goto done; }
                }
                rc = 0;
            } else {
                if (pv_skip_value(&s, 1) != 0) { rc = -2; goto done; }
            }
            pv_ws(&s);
            int c = pv_get(&s);
            if (c == '}') { done = 1; }
            else if (c != ',') { rc = -2; goto done; }
        }
        if (pv_finish_document(&s) != 0) { rc = -2; goto done; }
        if (!found) { rc = -3; }
    }
done:
    close(fd);
    if (rc != 0) {
        free(box.page.p);
        free(box.plans.p);
        return rc;
    }
    if (box.page.failed || box.plans.failed) {
        free(box.page.p);
        free(box.plans.p);
        return -5;
    }
    char revision[17];
    snprintf(revision, sizeof revision, "%016llx", (unsigned long long)s.hash);
    if (rev && rev[0] && strcmp(rev, revision) != 0) {
        free(box.page.p);
        free(box.plans.p);
        return -4;
    }
    pv_buf outb;
    pv_init(&outb, 1024 + box.page.len + box.plans.len);
    pv_puts(&outb, "{\"schema\":2,\"section\":");
    pv_json(&outb, section_plans ? "plans" : "bindings");
    pv_puts(&outb, ",\"revision\":");
    pv_json(&outb, revision);
    pv_puts(&outb, ",\"box\":{\"id\":");
    pv_json(&outb, box.id);
    pv_printf(&outb, ",\"binding_count\":%zu,\"plan_count\":%zu", box.bind_all, box.plans_all);
    pv_puts(&outb, ",\"created\":");
    pv_json(&outb, box.created);
    pv_puts(&outb, ",\"updated\":");
    pv_json(&outb, box.updated);
    pv_puts(&outb, "}");
    if (section_plans) {
        pv_printf(&outb, ",\"offset\":%zu,\"limit\":%zu,\"total\":%zu,\"has_more\":%s",
                  offset, limit, box.plans_all, (offset + limit < box.plans_all) ? "true" : "false");
        pv_puts(&outb, ",\"plans\":[");
        pv_putn(&outb, box.plans.p ? box.plans.p : "", box.plans.len);
        pv_puts(&outb, "]}");
    } else {
        int truncated = box.plans_all > box.plans_emitted;
        pv_printf(&outb, ",\"offset\":%zu,\"limit\":%zu,\"total\":%zu,\"has_more\":%s,"
                         "\"bindings\":[",
                  offset, limit, box.bind_selected,
                  (offset + limit < box.bind_selected) ? "true" : "false");
        pv_putn(&outb, box.page.p ? box.page.p : "", box.page.len);
        pv_puts(&outb, "],\"plans\":[");
        pv_putn(&outb, box.plans.p ? box.plans.p : "", box.plans.len);
        pv_printf(&outb, "],\"plans_total\":%zu,\"plans_truncated\":%s,"
                         "\"filtered\":%s}",
                  box.plans_all, truncated ? "true" : "false",
                  (q && q[0]) ? "true" : "false");
    }
    free(box.page.p);
    free(box.plans.p);
    if (outb.failed) { free(outb.p); return -5; }
    *out = outb.p;
    *out_len = outb.len;
    return 0;
}

/* ─── Каталог: семейство (только по запросу, не в снимке) ─── */

typedef struct {
    char suffix[256], plan_id[40];
    long transport, family, shape;
    char probe_path[PV_PATH_MAX], ech_origin[PV_ECH_MAX];
} pv_group;

static inline int pv_domain_member(const char *name, const char *suffix) {
    size_t n = strlen(name), m = strlen(suffix);
    if (m == 0 || m > n) { return 0; }
    if (strcasecmp(name + n - m, suffix) != 0) { return 0; }
    return n == m || name[n - m - 1] == '.';
}

static inline int pv_catalog_group(const char *path, long want_index, int kind,
                            size_t offset, size_t limit, const char *rev,
                            char **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    if (limit == 0) { limit = CATALOG_GROUP_PAGE_DEFAULT; }
    if (limit > CATALOG_GROUP_PAGE_MAX) { limit = CATALOG_GROUP_PAGE_MAX; }
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    pv_stream s = { .fd = fd, .hash = 1469598103934665603ull };
    pv_group group; memset(&group, 0, sizeof group);
    int have_group = 0, have_obs = 0, rc = -2;
    size_t index = 0, total = 0, emitted = 0;
    pv_buf items; pv_init(&items, 4096);
    if (pv_expect(&s, '{') != 0) { rc = -2; goto gdone; }
    for (;;) {
        pv_ws(&s);
        if (pv_peek(&s) == '}') { (void)pv_get(&s); break; }
        char key[64];
        if (pv_string(&s, key, sizeof key) != 0 || pv_expect(&s, ':') != 0) { rc = -2; goto gdone; }
        if (!strcmp(key, "domain_groups")) {
            if (pv_expect(&s, '[') != 0) { rc = -2; goto gdone; }
            pv_ws(&s);
            if (pv_peek(&s) == ']') { (void)pv_get(&s); }
            else for (;;) {
                size_t i = index++;
                int want = (long)i == want_index;
                if (!want) {
                    if (pv_skip_value(&s, 2) != 0) { rc = -2; goto gdone; }
                } else {
                    if (pv_expect(&s, '{') != 0) { rc = -2; goto gdone; }
                    have_group = 1;
                    pv_ws(&s);
                    if (pv_peek(&s) == '}') { (void)pv_get(&s); }
                    else for (;;) {
                        char k2[64];
                        if (pv_string(&s, k2, sizeof k2) != 0 || pv_expect(&s, ':') != 0) { rc = -2; goto gdone; }
                        if (!strcmp(k2, "suffix")) { if (pv_string(&s, group.suffix, sizeof group.suffix)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "plan_id")) { if (pv_string(&s, group.plan_id, sizeof group.plan_id)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "transport")) { if (pv_long(&s, &group.transport)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "family")) { if (pv_long(&s, &group.family)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "shape")) { if (pv_long(&s, &group.shape)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "probe_path")) { if (pv_string(&s, group.probe_path, sizeof group.probe_path)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "ech_origin")) { if (pv_string(&s, group.ech_origin, sizeof group.ech_origin)) { rc = -2; goto gdone; } }
                        else if (pv_skip_value(&s, 2)) { rc = -2; goto gdone; }
                        pv_ws(&s);
                        int cc = pv_get(&s);
                        if (cc == '}') { break; }
                        if (cc != ',') { rc = -2; goto gdone; }
                    }
                }
                pv_ws(&s);
                int cc = pv_get(&s);
                if (cc == ']') { break; }
                if (cc != ',') { rc = -2; goto gdone; }
            }
        } else if (!strcmp(key, "domain_observations")) {
            have_obs = 1;
            if (pv_expect(&s, '[') != 0) { rc = -2; goto gdone; }
            pv_ws(&s);
            if (pv_peek(&s) == ']') { (void)pv_get(&s); }
            else for (;;) {
                if (!have_group) {
                    if (pv_skip_value(&s, 2) != 0) { rc = -2; goto gdone; }
                } else {
                    pv_binding o; memset(&o, 0, sizeof o);
                    long tr = 0, fam = 0, sh = 0, ev = 0;
                                        if (pv_expect(&s, '{') != 0) { rc = -2; goto gdone; }
                    pv_ws(&s);
                    if (pv_peek(&s) == '}') { (void)pv_get(&s); }
                    else for (;;) {
                        char k2[64];
                        if (pv_string(&s, k2, sizeof k2) != 0 || pv_expect(&s, ':') != 0) { rc = -2; goto gdone; }
                        if (!strcmp(k2, "name")) { if (pv_string(&s, o.target, sizeof o.target)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "plan_id")) { if (pv_string(&s, o.plan_id, sizeof o.plan_id)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "transport")) { if (pv_long(&s, &tr)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "family")) { if (pv_long(&s, &fam)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "shape")) { if (pv_long(&s, &sh)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "probe_path")) { if (pv_string(&s, o.probe_path, sizeof o.probe_path)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "ech_origin")) { if (pv_string(&s, o.ech_origin, sizeof o.ech_origin)) { rc = -2; goto gdone; } }
                        else if (!strcmp(k2, "evidence")) { if (pv_long(&s, &ev)) { rc = -2; goto gdone; } }
                        else if (pv_skip_value(&s, 2)) { rc = -2; goto gdone; }
                        pv_ws(&s);
                        int cc = pv_get(&s);
                        if (cc == '}') { break; }
                        if (cc != ',') { rc = -2; goto gdone; }
                    }
                    int hit = tr == group.transport && fam == group.family &&
                              sh == group.shape &&
                              !strcmp(o.probe_path, group.probe_path) &&
                              !strcmp(o.ech_origin, group.ech_origin) &&
                              pv_domain_member(o.target, group.suffix) &&
                              (kind == 0
                               ? (((unsigned)ev & 1u) && !strcmp(group.plan_id, o.plan_id))
                               : ((((unsigned)ev & 2u) != 0) ||
                                  ((((unsigned)ev & 4u) != 0) &&
                                   !strcmp(o.plan_id, group.plan_id))));
                    size_t idx = hit ? total++ : 0;
                    if (hit && idx >= offset && idx < offset + limit) {
                        if (kind == 0) {
                            if (emitted++) { pv_putc(&items, ','); }
                            pv_json(&items, o.target);
                        } else {
                            if (emitted++) { pv_putc(&items, ','); }
                            pv_puts(&items, "{\"name\":"); pv_json(&items, o.target);
                            pv_puts(&items, ",\"reason\":");
                            pv_json(&items, ((unsigned)ev & 2u) ? "Напрямую работает" : "Общий план не подошёл");
                            pv_puts(&items, "}");
                        }
                    }
                }
                pv_ws(&s);
                int cc = pv_get(&s);
                if (cc == ']') { break; }
                if (cc != ',') { rc = -2; goto gdone; }
            }
        } else if (!strcmp(key, "boxes")) {
            if (pv_skip_value(&s, 1) != 0) { rc = -2; goto gdone; }
        } else {
            if (pv_skip_value(&s, 1) != 0) { rc = -2; goto gdone; }
        }
        pv_ws(&s);
        int c = pv_get(&s);
        if (c == '}') { break; }
        if (c != ',') { rc = -2; goto gdone; }
    }
    if (pv_finish_document(&s) != 0) { rc = -2; goto gdone; }
    if (!have_group) { rc = -3; goto gdone; }
    if (!have_obs) { rc = -2; goto gdone; }
    if (items.failed) { rc = -5; goto gdone; }
    rc = 0;
    {
        char revision[17];
        snprintf(revision, sizeof revision, "%016llx", (unsigned long long)s.hash);
        if (rev && rev[0] && strcmp(rev, revision) != 0) { rc = -4; goto gdone; }
        pv_buf outb; pv_init(&outb, 1024 + items.len);
        pv_puts(&outb, "{\"schema\":2,\"group\":{\"index\":");
        pv_printf(&outb, "%ld,\"suffix\":", want_index);
        pv_json(&outb, group.suffix);
        pv_puts(&outb, ",\"plan_id\":"); pv_json(&outb, group.plan_id);
        pv_printf(&outb, ",\"transport\":%ld,\"family\":%ld,\"shape\":%ld",
                  group.transport, group.family, group.shape);
        pv_puts(&outb, ",\"probe_path\":"); pv_json(&outb, group.probe_path);
        pv_puts(&outb, ",\"ech_origin\":"); pv_json(&outb, group.ech_origin);
        pv_puts(&outb, "},\"kind\":");
        pv_json(&outb, kind ? "exceptions" : "evidence");
        pv_printf(&outb, ",\"offset\":%zu,\"limit\":%zu,\"total\":%zu,\"has_more\":%s,\"items\":[",
                  offset, limit, total, offset + limit < total ? "true" : "false");
        pv_putn(&outb, items.p ? items.p : "", items.len);
        pv_puts(&outb, "],\"revision\":");
        pv_json(&outb, revision);
        pv_puts(&outb, "}");
        if (outb.failed) { free(outb.p); rc = -5; }
        else { *out = outb.p; *out_len = outb.len; }
    }
gdone:
    close(fd);
    free(items.p);
    return rc;
}

/* ─── Новая цепочка: отдельный файл рядом со снимком ─── */

static inline int pv_read_file(const char *path, size_t cap, char **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    pv_buf b; pv_init(&b, 4096);
    char chunk[4096];
    for (;;) {
        ssize_t n = read(fd, chunk, sizeof chunk);
        if (n < 0) { if (errno == EINTR) continue; free(b.p); close(fd); return -1; }
        if (n == 0) break;
        if (b.len + (size_t)n > cap) { free(b.p); close(fd); errno = EFBIG; return -5; }
        pv_putn(&b, chunk, (size_t)n);
    }
    close(fd);
    if (b.failed) { free(b.p); return -1; }
    *out = b.p ? b.p : calloc(1, 1);
    *out_len = b.len;
    return 0;
}

/* Возвращает содержимое <live>.newchain после проверки, что это целый
   JSON-объект. Нет файла — пустой список, а не ошибка: движок мог не иметь
   ни одной записи. */
static inline int catalog_newchain(const char *live_path, char **out, size_t *out_len) {
    *out = NULL; *out_len = 0;
    char path[800];
    int n = live_path ? snprintf(path, sizeof path, "%s.newchain", live_path) : -1;
    if (n < 0 || (size_t)n >= sizeof path) { return -1; }
    int saved = errno;
    int rc = pv_read_file(path, CATALOG_NEWCHAIN_MAX, out, out_len);
    if (rc == -1 && (errno == ENOENT || errno == ENOTDIR)) {
        static const char empty[] = "{\"schema\":2,\"count\":0,\"bindings\":[]}";
        char *p = strdup(empty);
        if (!p) { return -1; }
        *out = p; *out_len = strlen(empty);
        return 0;
    }
    (void)saved;
    if (rc != 0) { return rc; }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { free(*out); *out = NULL; return -1; }
    pv_stream s = { .fd = fd };
    pv_ws(&s);
    int ok = pv_skip_value(&s, 0);
    pv_ws(&s);
    if (ok != 0 || pv_peek(&s) != -1 || s.failed) { ok = -1; }
    close(fd);
    if (ok != 0) { free(*out); *out = NULL; return -2; }
    return 0;
}

/* ─── Путь каталога и метаданные снимка ─── */

typedef struct {
    int linked;
    int schema;
    char catalog_at[512];
} panel_live_meta;

/* Читает только шапку снимка и останавливается перед "boxes". Так путь
   каталога и schema узнаются и из файла, который больше BODY_MAX. */
static inline int live_meta_read(const char *path, panel_live_meta *meta) {
    memset(meta, 0, sizeof *meta);
    meta->linked = -1;
    meta->schema = 1;
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    pv_stream s = { .fd = fd };
    int ok = -1;
    if (pv_expect(&s, '{') == 0) {
        ok = 0;
        for (;;) {
            pv_ws(&s);
            char key[64];
            if (pv_string(&s, key, sizeof key) != 0 || pv_expect(&s, ':') != 0) { ok = -1; break; }
            if (!strcmp(key, "catalog_at")) {
                if (pv_string(&s, meta->catalog_at, sizeof meta->catalog_at) != 0) { ok = -1; break; }
            } else if (!strcmp(key, "schema")) {
                long v = 1;
                if (pv_long(&s, &v) != 0) { ok = -1; break; }
                meta->schema = (int)v;
            } else if (!strcmp(key, "linked")) {
                if (pv_bool(&s, &meta->linked) != 0) { ok = -1; break; }
            } else if (!strcmp(key, "boxes")) {
                break;
            } else if (pv_skip_value(&s, 0) != 0) {
                ok = -1; break;
            }
            pv_ws(&s);
            int c = pv_peek(&s);
            if (c == ',') { (void)pv_get(&s); continue; }
            if (c == '}') { break; }
            ok = -1; break;
        }
    }
    close(fd);
    return ok;
}

/* Каталог лежит там, где его назвал движок (catalog_at в снимке). Если
   снимка нет или он не разобран — умолчание панели: state_dir/catalog.json. */
static inline int panel_catalog_path(const d2k_panel_config *cfg, char *out, size_t cap) {
    panel_live_meta meta;
    if (cfg && cfg->live_path && live_meta_read(cfg->live_path, &meta) == 0 &&
        meta.catalog_at[0]) {
        snprintf(out, cap, "%s", meta.catalog_at);
        return 0;
    }
    const char *dir = cfg && cfg->state_dir ? cfg->state_dir : "/opt/d2k/state";
    int n = snprintf(out, cap, "%s/catalog.json", dir);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}

/* ─── Сводка слишком большого снимка ─── */

/* ПОЛЕ 04.12.2026 (ревью Астры, блокер 3). Если снимок перерос BODY_MAX,
   панель показывает коробки и честно говорит, полон ли список. Ошибка
   разбора до/внутри boxes больше не вставляет пустой фрагмент между
   запятыми: массив собирается только из целиком разобранных записей, при
   переполнении остаток отбрасывается и ставится boxes_truncated. Ответ
   всегда — целый JSON. */
static inline int live_summary_scan(const char *path, char *out, size_t cap, size_t *out_len,
                             panel_live_meta *meta, unsigned long long *bytes,
                             size_t *targets) {
    *out_len = 0;
    *targets = 0;
    memset(meta, 0, sizeof *meta);
    meta->linked = -1;
    meta->schema = 1;
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    pv_stream s = { .fd = fd, .hash = 1469598103934665603ull };
    pv_buf boxes; pv_init(&boxes, 4096);
    int boxes_seen = 0, truncated = 0, targets_complete = 1, rc = -1;
    if (pv_expect(&s, '{') == 0) {
        rc = 0;
        int done = 0;
        pv_ws(&s);
        if (pv_peek(&s) == '}') { (void)pv_get(&s); done = 1; }
        while (!done) {
            char key[64];
            if (pv_string(&s, key, sizeof key) != 0 || pv_expect(&s, ':') != 0) { rc = -1; break; }
            if (!strcmp(key, "linked")) {
                int v;
                if (pv_bool(&s, &v) != 0) { rc = -1; break; }
                meta->linked = v;
            } else if (!strcmp(key, "schema")) {
                long v;
                if (pv_long(&s, &v) != 0) { rc = -1; break; }
                meta->schema = (int)v;
            } else if (!strcmp(key, "catalog_at")) {
                if (pv_string(&s, meta->catalog_at, sizeof meta->catalog_at) != 0) { rc = -1; break; }
            } else if (!strcmp(key, "boxes")) {
                boxes_seen = 1;
                if (pv_expect(&s, '[') != 0) { rc = -1; break; }
                pv_ws(&s);
                if (pv_peek(&s) == ']') { (void)pv_get(&s); }
                else for (;;) {
                    int entry_ok = 0;
                    pv_buf one; pv_init(&one, 512);
                    one.max = 16u * 1024u;
                    long bind_count = -1, plan_count = -1;
                    size_t old_binds = 0;
                    if (pv_expect(&s, '{') != 0) { free(one.p); rc = -1; break; }
                    pv_puts(&one, "{");
                    int first = 1;
                    pv_ws(&s);
                    if (pv_peek(&s) == '}') { (void)pv_get(&s); pv_puts(&one, "}"); entry_ok = 1; }
                    while (!entry_ok) {
                        char k2[64];
                        if (pv_string(&s, k2, sizeof k2) != 0 || pv_expect(&s, ':') != 0) { break; }
                        if (!first) { pv_putc(&one, ','); }
                        first = 0;
                        if (!strcmp(k2, "bindings")) { pv_puts(&one, "\"binding_count\""); }
                        else if (!strcmp(k2, "plans")) { pv_puts(&one, "\"plan_count\""); }
                        else { pv_json(&one, k2); }
                        pv_putc(&one, ':');
                        if (!strcmp(k2, "id") || !strcmp(k2, "name") ||
                            !strcmp(k2, "created") || !strcmp(k2, "updated") ||
                            !strcmp(k2, "plan_count") || !strcmp(k2, "v6") ||
                            !strcmp(k2, "recheck") || !strcmp(k2, "disabled") ||
                            !strcmp(k2, "protocols") || !strcmp(k2, "signals")) {
                            if (pv_copy_value(&s, &one, 2) != 0) { break; }
                        } else if (!strcmp(k2, "binding_count")) {
                            if (pv_long(&s, &bind_count) != 0) { break; }
                            pv_printf(&one, "%ld", bind_count);
                        } else if (!strcmp(k2, "bindings")) {
                            /* Старый формат: считаем, содержимое не копируем. */
                            if (pv_expect(&s, '[') != 0) { break; }
                            pv_ws(&s);
                            if (pv_peek(&s) == ']') { (void)pv_get(&s); }
                            else for (;;) {
                                if (pv_skip_value(&s, 3) != 0) { old_binds = (size_t)-1; break; }
                                old_binds++;
                                pv_ws(&s);
                                int cc = pv_get(&s);
                                if (cc == ']') break;
                                if (cc != ',') { old_binds = (size_t)-1; break; }
                            }
                            if (old_binds == (size_t)-1) { break; }
                            pv_printf(&one, "%zu", old_binds);
                        } else if (!strcmp(k2, "plans")) {
                            if (pv_expect(&s, '[') != 0) { break; }
                            pv_ws(&s);
                            if (pv_peek(&s) == ']') { (void)pv_get(&s); }
                            else for (;;) {
                                if (pv_skip_value(&s, 3) != 0) { rc = -1; break; }
                                if (plan_count < 0) plan_count = 0;
                                plan_count++;
                                pv_ws(&s);
                                int cc = pv_get(&s);
                                if (cc == ']') break;
                                if (cc != ',') { rc = -1; break; }
                            }
                            if (rc != 0) { break; }
                            pv_printf(&one, "%ld", plan_count < 0 ? 0 : plan_count);
                        } else {
                            if (pv_skip_value(&s, 2) != 0) { break; }
                            pv_puts(&one, "null");
                        }
                        pv_ws(&s);
                        int cc = pv_get(&s);
                        if (cc == '}') { pv_puts(&one, "}"); entry_ok = 1; }
                        else if (cc != ',') { break; }
                    }
                    if (!entry_ok || one.failed) { free(one.p); rc = -1; break; }
                    if (bind_count >= 0) { *targets += (size_t)bind_count; }
                    else if (old_binds > 0 && old_binds != (size_t)-1) { *targets += old_binds; }
                    /* Оставляем место под заголовок и закрывающие скобки:
                       иначе итоговый ответ не влезет в cap и пропадёт
                       целиком, как до правки. */
                    if (boxes.len + one.len + 2 + 1024 > cap) {
                        free(one.p); truncated = 1; targets_complete = 0; break;
                    }
                    if (pv_reserve(&boxes, one.len + 2) != 0) { free(one.p); truncated = 1; break; }
                    if (boxes.len) { pv_putc(&boxes, ','); }
                    pv_putn(&boxes, one.p, one.len);
                    free(one.p);
                    pv_ws(&s);
                    int cc = pv_get(&s);
                    if (cc == ']') { break; }
                    if (cc != ',') { rc = -1; break; }
                }
            } else {
                if (pv_skip_value(&s, 1) != 0) { rc = -1; break; }
            }
            pv_ws(&s);
            int c = pv_get(&s);
            if (c == '}') { done = 1; }
            else if (c != ',') { rc = -1; break; }
        }
        if (rc == 0) {
            pv_ws(&s);
            if (pv_peek(&s) != -1 || s.failed) { rc = -1; }
        }
    }
    close(fd);
    if (rc != 0) { truncated = 1; targets_complete = 0; }
    if (rc != 0 && !boxes_seen) { free(boxes.p); return -1; }
    pv_buf b; pv_init(&b, cap);
    b.max = cap;
    pv_printf(&b, "{\"schema\":%d,\"linked\":%s,\"catalog_at\":",
              meta->schema ? meta->schema : 1,
              meta->linked == 1 ? "true" : meta->linked == 0 ? "false" : "null");
    pv_json(&b, meta->catalog_at);
    pv_puts(&b, ",\"boxes\":[");
    pv_putn(&b, boxes.p ? boxes.p : "", boxes.len);
    /* «Доступно» — есть хотя бы часть разобранных записей; «неполон» —
       разбор оборвался. Пустой массив при доступном списке означает
       действительно ноль коробок. */
    int boxes_available = boxes_seen && (boxes.len > 0 || !truncated);
    pv_printf(&b, "],\"boxes_available\":%s,\"boxes_truncated\":%s,\"targets\":%zu,"
                  "\"snapshot_too_large\":true,\"snapshot_bytes\":%llu,"
                  "\"snapshot_limit\":%u,"
                  "\"targets_complete\":%s,"
                  "\"snapshot_note\":\"снимок слишком велик, показаны итоги\"}",
              boxes_available ? "true" : "false",
              truncated ? "true" : "false", *targets,
              bytes ? *bytes : 0ULL, (unsigned)CATALOG_BODY_MAX,
              targets_complete ? "true" : "false");
    free(boxes.p);
    if (b.failed || b.len >= cap) { free(b.p); return -1; }
    memcpy(out, b.p, b.len);
    out[b.len] = '\0';
    *out_len = b.len;
    free(b.p);
    (void)bytes;
    return 0;
}

/* Имена для вызывающего кода: страница коробки и страница семейства. */
static inline int catalog_box_page(const char *path, long want_index, const char *want_id,
                            size_t offset, size_t limit, const char *q, int section_plans,
                            const char *rev, char **out, size_t *out_len) {
    return pv_catalog_box(path, want_index, want_id, offset, limit, q, section_plans,
                          rev, out, out_len);
}

static inline int catalog_group(const char *path, long want_index, int kind, size_t offset,
                         size_t limit, const char *rev, char **out, size_t *out_len) {
    return pv_catalog_group(path, want_index, kind, offset, limit, rev, out, out_len);
}

#endif /* D2K_PANEL_CATALOG_VIEW_H */
