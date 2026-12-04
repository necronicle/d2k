/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* catalog_view.h — постраничное чтение catalog.json для панели.
 *
 * ЗАЧЕМ. Поле 04.12.2026: снимок движка (live.json) вырос до 1 093 015 байт
 * на 129 привязках — панель читала его только до BODY_MAX (1 048 576) и
 * показывала пустоту вместо коробок. Поднять предел было бы отсрочкой: файл
 * рос вместе с каталогом. Снимок теперь несёт только сводку (см.
 * core/sched.c, d2k_sched_publish_live), а привязки и тексты планов панель
 * берёт здесь — по одной странице, прямо из catalog.json.
 *
 * ПОЧЕМУ ПОТОК, А НЕ ЧТЕНИЕ ЦЕЛИКОМ. На роутере 128-512 МБ, и каталог в
 * сотни привязок — это уже сотни килобайт; держать его копию на каждый
 * запрос нельзя. Разбор идёт буфером 8 КБ: всё, что не нужно странице,
 * пропускается на месте (pjs_skip_value), а в память попадают только
 * заголовок коробки, её планы (ограниченно) и запрошенные привязки.
 * Стоимость чтения — O(файла) на один запрос раскрытия коробки, а не на
 * каждый опрос панели.
 *
 * ПОЧЕМУ СВОЙ РАЗБОР. Общего JSON в проекте нет, а формы файла ограничены
 * тем, что пишут d2k_catalog_save (core/catalog.c) и Go-панель: объект,
 * массив, строка, число, true/false, null. Этого разбора ровно на них и
 * хватает; строки копируются СЫРЫМИ (вместе с кавычками и экранированием):
 * они уже корректны, а раскодировать и заново кодировать значило бы
 * завести второй толкователь того же JSON.
 *
 * СОВМЕСТИМОСТЬ. Формат ответа помечен schema=2. Старая панель ключа не
 * знает и не запрашивает эту страницу вовсе — она продолжает работать в
 * упрощённом виде по сводке снимка. Новый движок и старый снимок тоже
 * поддержаны: live_summary_scan() вытаскивает сводку коробок даже из
 * старого (полного) файла, не загружая привязки в память.
 */

#ifndef D2K_PANEL_CATALOG_VIEW_H
#define D2K_PANEL_CATALOG_VIEW_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CATALOG_PAGE_DEFAULT 25u
#define CATALOG_PAGE_MAX 100u
#define CATALOG_STRING_MAX 4096u
#define CATALOG_RAW_ARRAY_MAX (32u * 1024u)   /* plans / signals одной коробки */
#define LIVE_SUMMARY_MAX (160u * 1024u)       /* сводка из слишком большого снимка */

/* Уровень доказательства словами — §4.2, те же слова, что раньше собирал
   core/sched.c для снимка. Теперь их несёт страница привязок: снимок
   привязок больше не содержит. Слова подобраны так, чтобы уровень 2 нельзя
   было прочитать как уровень 4. */
static const char *panel_level_name(int n) {
    switch (n) {
    case 1: return "транспорт установился";
    case 2: return "сервер ответил";
    case 3: return "обмен прошёл";
    case 4: return "прикладной обмен в проверенном объёме";
    case 5: return "подтверждён последующими соединениями";
    default: return "не измерено";
    }
}

typedef struct {
    int fd;
    unsigned char buf[8192];
    size_t len, pos;
    int eof;
} panel_json_stream;

static int pjs_fill(panel_json_stream *s) {
    if (s->pos < s->len) { return 1; }
    if (s->eof) { return 0; }
    for (;;) {
        ssize_t n = read(s->fd, s->buf, sizeof s->buf);
        if (n < 0 && errno == EINTR) { continue; }
        if (n < 0) { return -1; }
        if (n == 0) { s->eof = 1; return 0; }
        s->len = (size_t)n;
        s->pos = 0;
        return 1;
    }
}

static int pjs_get(panel_json_stream *s) {
    int r = pjs_fill(s);
    if (r <= 0) { return -1; }
    return s->buf[s->pos++];
}

static int pjs_peek(panel_json_stream *s) {
    int r = pjs_fill(s);
    if (r <= 0) { return -1; }
    return s->buf[s->pos];
}

static void pjs_ws(panel_json_stream *s) {
    for (;;) {
        int c = pjs_peek(s);
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { s->pos++; }
        else { break; }
    }
}

static int pjs_expect(panel_json_stream *s, int want) {
    pjs_ws(s);
    return pjs_get(s) == want ? 0 : -1;
}

/* Шестнадцатеричная цифра для \uXXXX: значение не декодируется, но проверка
   нужна — иначе через «строку» в ответ уехал бы мусор вместо JSON. */
static int pjs_hex(int c) {
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

/* Строка JSON как есть: с кавычками и экранированием. Проверяются только
   корректность escape-последовательностей и отсутствие сырых управляющих
   символов — этого достаточно, чтобы скопировать её в ответ без искажений. */
static int pjs_raw_string(panel_json_stream *s, char *out, size_t cap) {
    pjs_ws(s);
    if (pjs_peek(s) != '"') { return -1; }
    size_t n = 0;
    int c = pjs_get(s);
    if (n + 1 >= cap) { return -1; }
    out[n++] = (char)c;
    for (;;) {
        c = pjs_get(s);
        if (c < 0) { return -1; }
        if (c == '"') {
            if (n + 1 >= cap) { return -1; }
            out[n++] = '"';
            out[n] = '\0';
            return 0;
        }
        if (c < 0x20) { return -1; }
        if (c == '\\') {
            int e = pjs_get(s);
            if (e < 0) { return -1; }
            if (n + 2 >= cap) { return -1; }
            out[n++] = '\\';
            out[n++] = (char)e;
            if (e == 'u') {
                for (int k = 0; k < 4; k++) {
                    int h = pjs_get(s);
                    if (pjs_hex(h) < 0 || n + 1 >= cap) { return -1; }
                    out[n++] = (char)h;
                }
            } else if (!strchr("\"\\/bfnrt", e)) {
                return -1;
            }
            continue;
        }
        if (n + 1 >= cap) { return -1; }
        out[n++] = (char)c;
    }
}

/* Значение строки без кавычек, с раскодированием обычных escape. Нужно для
   пути каталога и сравнения id: там значение — данные, а не JSON-фрагмент.
   \uXXXX сюда не декодируется (путь с не-ASCII не наша форма); такой путь
   честно не откроется, и панель покажет недоступность каталога. */
static int pjs_string_value(panel_json_stream *s, char *out, size_t cap) {
    pjs_ws(s);
    if (pjs_peek(s) != '"') { return -1; }
    (void)pjs_get(s);
    size_t n = 0;
    for (;;) {
        int c = pjs_get(s);
        if (c < 0) { return -1; }
        if (c == '"') { if (n >= cap) { return -1; } out[n] = '\0'; return 0; }
        if (c == '\\') {
            int e = pjs_get(s);
            if (e < 0) { return -1; }
            switch (e) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case '"': case '\\': case '/': c = e; break;
            case 'u':
                for (int k = 0; k < 4; k++) { (void)pjs_get(s); }
                c = '?';
                break;
            default: return -1;
            }
        }
        if (c < 0x20) { return -1; }
        if (n + 1 >= cap) { return -1; }
        out[n++] = (char)c;
    }
}

static int pjs_skip_string(panel_json_stream *s) {
    pjs_ws(s);
    if (pjs_peek(s) != '"') { return -1; }
    (void)pjs_get(s);
    for (;;) {
        int c = pjs_get(s);
        if (c < 0) { return -1; }
        if (c == '"') { return 0; }
        if (c < 0x20) { return -1; }
        if (c == '\\') {
            int e = pjs_get(s);
            if (e < 0) { return -1; }
            if (e == 'u') {
                for (int k = 0; k < 4; k++) {
                    if (pjs_hex(pjs_get(s)) < 0) { return -1; }
                }
            } else if (!strchr("\"\\/bfnrt", e)) {
                return -1;
            }
        }
    }
}

static int pjs_skip_number(panel_json_stream *s) {
    int c = pjs_peek(s);
    if (c != '-' && !(c >= '0' && c <= '9')) { return -1; }
    while ((c = pjs_peek(s)) >= 0) {
        if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' ||
            c == 'e' || c == 'E') { s->pos++; }
        else { break; }
    }
    return 0;
}

static int pjs_literal(panel_json_stream *s, const char *word) {
    for (const char *p = word; *p; p++) {
        if (pjs_get(s) != *p) { return -1; }
    }
    return 0;
}

static int pjs_skip_value(panel_json_stream *s, int depth) {
    if (depth > 40) { return -1; }
    pjs_ws(s);
    int c = pjs_peek(s);
    if (c < 0) { return -1; }
    if (c == '"') { return pjs_skip_string(s); }
    if (c == '{' || c == '[') {
        int close = c == '{' ? '}' : ']';
        (void)pjs_get(s);
        pjs_ws(s);
        if (pjs_peek(s) == close) { (void)pjs_get(s); return 0; }
        for (;;) {
            pjs_ws(s);
            if (c == '{') {
                if (pjs_skip_string(s) != 0 || pjs_expect(s, ':') != 0) { return -1; }
            }
            if (pjs_skip_value(s, depth + 1) != 0) { return -1; }
            pjs_ws(s);
            int n = pjs_peek(s);
            if (n == ',') { (void)pjs_get(s); continue; }
            if (n == close) { (void)pjs_get(s); return 0; }
            return -1;
        }
    }
    if (c == 't') { return pjs_literal(s, "true"); }
    if (c == 'f') { return pjs_literal(s, "false"); }
    if (c == 'n') { return pjs_literal(s, "null"); }
    return pjs_skip_number(s);
}

/* Массив целиком, как он записан. Используется для plans и signals: их
   немного, и повторно кодировать поля плана незачем. Если массив не влез в
   отведённое место, out помечается (*truncated), но файл дочитывается до
   конца — иначе курсор остался бы посреди значения. */
static int pjs_copy_array(panel_json_stream *s, char *out, size_t cap,
                          size_t *out_len, int *truncated) {
    pjs_ws(s);
    if (pjs_peek(s) != '[') { return -1; }
    size_t n = 0;
    int depth = 0, in_str = 0, esc = 0, over = 0;
    for (;;) {
        int c = pjs_get(s);
        if (c < 0) { return -1; }
        if (n + 1 < cap) { out[n++] = (char)c; } else { over = 1; }
        if (in_str) {
            if (esc) { esc = 0; }
            else if (c == '\\') { esc = 1; }
            else if (c == '"') { in_str = 0; }
        } else if (c == '"') {
            in_str = 1;
        } else if (c == '[' || c == '{') {
            depth++;
        } else if (c == ']' || c == '}') {
            depth--;
            if (depth <= 0) { break; }
        }
    }
    out[over ? 0 : n] = '\0';
    if (out_len) { *out_len = over ? 0 : n; }
    if (truncated) { *truncated = over; }
    return 0;
}

static int pjs_int(panel_json_stream *s, long *out) {
    pjs_ws(s);
    int neg = 0;
    int c = pjs_peek(s);
    if (c == '-') { neg = 1; (void)pjs_get(s); c = pjs_peek(s); }
    if (!(c >= '0' && c <= '9')) { return -1; }
    long v = 0;
    while ((c = pjs_peek(s)) >= '0' && c <= '9') {
        (void)pjs_get(s);
        if (v > 100000000L) { return -1; }
        v = v * 10 + (c - '0');
    }
    *out = neg ? -v : v;
    return 0;
}

static int pjs_bool(panel_json_stream *s, int *out) {
    pjs_ws(s);
    int c = pjs_peek(s);
    if (c == 't') { if (pjs_literal(s, "true")) { return -1; } *out = 1; return 0; }
    if (c == 'f') { if (pjs_literal(s, "false")) { return -1; } *out = 0; return 0; }
    return -1;
}

/* ─── Путь каталога и метаданные снимка ─── */

typedef struct {
    int linked;
    int schema;
    char catalog_at[512];
} panel_live_meta;

/* Читает только шапку снимка и останавливается перед "boxes". Так путь
   каталога и schema узнаются и из файла, который больше BODY_MAX: коробки
   для этого читать незачем. */
static int live_meta_read(const char *path, panel_live_meta *meta) {
    memset(meta, 0, sizeof *meta);
    meta->linked = -1;
    meta->schema = 1;
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    panel_json_stream s = { .fd = fd };
    int ok = -1;
    if (pjs_expect(&s, '{') == 0) {
        for (;;) {
            pjs_ws(&s);
            int c = pjs_peek(&s);
            if (c == '}') { ok = 0; break; }
            if (c != '"') { break; }
            char key[64];
            if (pjs_raw_string(&s, key, sizeof key) != 0 || pjs_expect(&s, ':') != 0) { break; }
            if (!strcmp(key, "\"catalog_at\"")) {
                if (pjs_string_value(&s, meta->catalog_at, sizeof meta->catalog_at) != 0) { break; }
            } else if (!strcmp(key, "\"schema\"")) {
                long v = 1;
                if (pjs_int(&s, &v) != 0) { break; }
                meta->schema = (int)v;
            } else if (!strcmp(key, "\"linked\"")) {
                if (pjs_bool(&s, &meta->linked) != 0) { break; }
            } else if (!strcmp(key, "\"boxes\"")) {
                ok = 0;   /* дальше читать нечего: привязки этой шапке не нужны */
                break;
            } else if (pjs_skip_value(&s, 0) != 0) {
                break;
            }
            pjs_ws(&s);
            c = pjs_peek(&s);
            if (c == ',') { (void)pjs_get(&s); continue; }
            if (c == '}') { ok = 0; break; }
            break;
        }
    }
    close(fd);
    return ok;
}

/* Каталог лежит там, где его назвал движок (catalog_at в снимке). Если
   снимка нет или он не разобран — умолчание панели: state_dir/catalog.json,
   ровно то место, куда служба кладёт каталог (files/S99d2k). */
static int panel_catalog_path(const d2k_panel_config *cfg, char *out, size_t cap) {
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

/* ─── Страница привязок одной коробки ─── */

typedef struct {
    char kind[64], target[384], plan_id[64], confirmed[40];
    char probe_path[640], ech_origin[384], recheck_since[40];
    long level, successes, transport, family, shape, enabled;
} panel_page_binding;

static void page_binding_init(panel_page_binding *bd) {
    memset(bd, 0, sizeof *bd);
    bd->enabled = 1;
    bd->transport = 6;
    bd->family = 4;
}

static int page_binding_parse(panel_json_stream *s, panel_page_binding *bd) {
    page_binding_init(bd);
    if (pjs_expect(s, '{') != 0) { return -1; }
    for (;;) {
        pjs_ws(s);
        int c = pjs_peek(s);
        if (c == '}') { (void)pjs_get(s); return 0; }
        if (c != '"') { return -1; }
        char key[64];
        if (pjs_raw_string(s, key, sizeof key) != 0 || pjs_expect(s, ':') != 0) { return -1; }
        if (!strcmp(key, "\"target\"")) {
            if (pjs_raw_string(s, bd->target, sizeof bd->target) != 0) { return -1; }
        } else if (!strcmp(key, "\"kind\"")) {
            if (pjs_raw_string(s, bd->kind, sizeof bd->kind) != 0) { return -1; }
        } else if (!strcmp(key, "\"plan_id\"")) {
            if (pjs_raw_string(s, bd->plan_id, sizeof bd->plan_id) != 0) { return -1; }
        } else if (!strcmp(key, "\"confirmed\"")) {
            if (pjs_raw_string(s, bd->confirmed, sizeof bd->confirmed) != 0) { return -1; }
        } else if (!strcmp(key, "\"probe_path\"")) {
            if (pjs_raw_string(s, bd->probe_path, sizeof bd->probe_path) != 0) { return -1; }
        } else if (!strcmp(key, "\"ech_origin\"")) {
            if (pjs_raw_string(s, bd->ech_origin, sizeof bd->ech_origin) != 0) { return -1; }
        } else if (!strcmp(key, "\"recheck_since\"")) {
            if (pjs_raw_string(s, bd->recheck_since, sizeof bd->recheck_since) != 0) { return -1; }
        } else if (!strcmp(key, "\"level\"")) {
            if (pjs_int(s, &bd->level) != 0) { return -1; }
        } else if (!strcmp(key, "\"successes\"")) {
            if (pjs_int(s, &bd->successes) != 0) { return -1; }
        } else if (!strcmp(key, "\"transport\"")) {
            if (pjs_int(s, &bd->transport) != 0) { return -1; }
        } else if (!strcmp(key, "\"family\"")) {
            if (pjs_int(s, &bd->family) != 0) { return -1; }
        } else if (!strcmp(key, "\"shape\"")) {
            if (pjs_int(s, &bd->shape) != 0) { return -1; }
        } else if (!strcmp(key, "\"enabled\"")) {
            int v = 1;
            if (pjs_bool(s, &v) != 0) { return -1; }
            bd->enabled = v;
        } else if (pjs_skip_value(s, 0) != 0) {
            return -1;
        }
        pjs_ws(s);
        c = pjs_peek(s);
        if (c == ',') { (void)pjs_get(s); continue; }
        if (c == '}') { (void)pjs_get(s); return 0; }
        return -1;
    }
}

static void page_raw_or_empty(panel_buf *b, const char *raw) {
    if (raw && raw[0]) { buf_puts(b, raw); }
    else { buf_puts(b, "\"\""); }
}

/* Ответ — та же форма привязки, что раньше лежала в снимке: панель не
   должна знать двух форм одной записи. level_name собирается здесь, потому
   что слова уровня — часть §4.2, а не шаблона. */
static void page_binding_emit(panel_buf *b, const panel_page_binding *bd) {
    buf_puts(b, "{\"target\":");
    page_raw_or_empty(b, bd->target);
    buf_printf(b, ",\"family\":%ld,\"transport\":%ld,\"shape\":%ld,\"kind\":",
               bd->family ? bd->family : 4, bd->transport ? bd->transport : 6, bd->shape);
    page_raw_or_empty(b, bd->kind);
    buf_printf(b, ",\"level\":%ld,\"level_name\":", bd->level);
    buf_json_string(b, panel_level_name((int)bd->level));
    buf_printf(b, ",\"successes\":%ld,\"confirmed\":", bd->successes);
    page_raw_or_empty(b, bd->confirmed);
    buf_printf(b, ",\"enabled\":%s,\"recheck\":%s",
               bd->enabled ? "true" : "false", bd->recheck_since[0] ? "true" : "false");
    if (bd->probe_path[0]) { buf_puts(b, ",\"probe_path\""); buf_puts(b, ":"); buf_puts(b, bd->probe_path); }
    if (bd->ech_origin[0]) { buf_puts(b, ",\"ech_origin\""); buf_puts(b, ":"); buf_puts(b, bd->ech_origin); }
    buf_puts(b, "}");
}

typedef struct {
    char id[384], name[384], created[40], updated[40];
    char plans[CATALOG_RAW_ARRAY_MAX];
    size_t plans_len;
    int plans_truncated;
    panel_buf *page;      /* привязки запрошенной страницы */
    size_t page_count;
    size_t offset, limit, total;
} panel_box_capture;

static int box_capture_bindings(panel_json_stream *s, panel_box_capture *cap) {
    if (pjs_expect(s, '[') != 0) { return -1; }
    pjs_ws(s);
    if (pjs_peek(s) == ']') { (void)pjs_get(s); return 0; }
    for (;;) {
        size_t i = cap->total++;
        if (i >= cap->offset && i < cap->offset + cap->limit && cap->page_count < cap->limit) {
            panel_page_binding bd;
            if (page_binding_parse(s, &bd) != 0) { return -1; }
            if (cap->page_count) { buf_puts(cap->page, ","); }
            page_binding_emit(cap->page, &bd);
            cap->page_count++;
        } else if (pjs_skip_value(s, 0) != 0) {
            return -1;
        }
        pjs_ws(s);
        int c = pjs_peek(s);
        if (c == ',') { (void)pjs_get(s); continue; }
        if (c == ']') { (void)pjs_get(s); return 0; }
        return -1;
    }
}

/* Одна коробка. take_by_index решает захват для запроса по номеру; при
   запросе по id решение принимается, как только прочитано поле "id" —
   оба писателя (core/catalog.c и Go) ставят его первым, и до него
   захватывать нечего. Чужая коробка только пропускается: в память попадает
   лишь та, которую просили. Возврат: 1 — эта коробка; 0 — не она; -1 — файл
   не разобран. */
static int box_parse(panel_json_stream *s, panel_box_capture *cap,
                     const char *want_id, int take_by_index) {
    if (pjs_expect(s, '{') != 0) { return -1; }
    int take = take_by_index;
    for (;;) {
        pjs_ws(s);
        int c = pjs_peek(s);
        if (c == '}') { (void)pjs_get(s); return take ? 1 : 0; }
        if (c != '"') { return -1; }
        char key[64];
        if (pjs_raw_string(s, key, sizeof key) != 0 || pjs_expect(s, ':') != 0) { return -1; }
        if (!strcmp(key, "\"id\"")) {
            char raw[384];
            if (pjs_raw_string(s, raw, sizeof raw) != 0) { return -1; }
            if (want_id && want_id[0]) {
                /* Сравниваем раскодированное значение: в ответ идёт сырой
                   фрагмент, а сравнивать надо данные. */
                char decoded[384];
                size_t rn = strlen(raw);
                if (rn >= 2 && raw[rn - 1] == '"') { rn -= 2; } else { rn = 0; }
                size_t dn = 0;
                for (size_t k = 1; k <= rn && dn + 1 < sizeof decoded; k++) {
                    decoded[dn++] = raw[k];
                }
                decoded[dn] = '\0';
                take = strcmp(decoded, want_id) == 0;
            }
            if (take) { snprintf(cap->id, sizeof cap->id, "%s", raw); }
        } else if (!take) {
            if (pjs_skip_value(s, 0) != 0) { return -1; }
        } else if (!strcmp(key, "\"name\"")) {
            if (pjs_raw_string(s, cap->name, sizeof cap->name) != 0) { return -1; }
        } else if (!strcmp(key, "\"created\"")) {
            if (pjs_raw_string(s, cap->created, sizeof cap->created) != 0) { return -1; }
        } else if (!strcmp(key, "\"updated\"")) {
            if (pjs_raw_string(s, cap->updated, sizeof cap->updated) != 0) { return -1; }
        } else if (!strcmp(key, "\"plans\"")) {
            if (pjs_copy_array(s, cap->plans, sizeof cap->plans,
                               &cap->plans_len, &cap->plans_truncated) != 0) { return -1; }
        } else if (!strcmp(key, "\"bindings\"")) {
            if (box_capture_bindings(s, cap) != 0) { return -1; }
        } else if (pjs_skip_value(s, 0) != 0) {
            return -1;
        }
        pjs_ws(s);
        c = pjs_peek(s);
        if (c == ',') { (void)pjs_get(s); continue; }
        if (c == '}') { (void)pjs_get(s); return take ? 1 : 0; }
        return -1;
    }
}

/* Находит коробку по индексу (want_index >= 0) или по id и отдаёт страницу.
   Возврат: 0 — страница построена; -1 — файл не открылся; -2 — не разобрано;
   -3 — коробки нет. */
static int catalog_box_page(const char *path, long want_index, const char *want_id,
                            size_t offset, size_t limit, char **out, size_t *out_len) {
    *out = NULL;
    *out_len = 0;
    if (limit == 0) { limit = CATALOG_PAGE_DEFAULT; }
    if (limit > CATALOG_PAGE_MAX) { limit = CATALOG_PAGE_MAX; }
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    panel_json_stream s = { .fd = fd };
    size_t page_cap = 4096 + limit * 2048;
    char *page_mem = malloc(page_cap);
    char *out_mem = malloc(page_cap + CATALOG_RAW_ARRAY_MAX + 8192);
    /* Сама коробка ~33 КБ (планы + буферы строк): на стеке тестового потока
       в 64 КБ ей не место, поэтому на куче. */
    panel_box_capture *cap = calloc(1, sizeof *cap);
    int rc = -2;
    if (!page_mem || !out_mem || !cap) {
        close(fd);
        free(out_mem); free(page_mem); free(cap);
        return -2;
    }
    panel_buf page = { .p = page_mem, .len = 0, .cap = page_cap, .failed = 0 };
    cap->page = &page;
    cap->offset = offset;
    cap->limit = limit;
    size_t index = 0, found_index = 0;
    int found = 0;
    if (pjs_expect(&s, '{') == 0) {
        for (;;) {
            pjs_ws(&s);
            int c = pjs_peek(&s);
            if (c == '}') { break; }
            if (c != '"') { break; }
            char key[64];
            if (pjs_raw_string(&s, key, sizeof key) != 0 || pjs_expect(&s, ':') != 0) { break; }
            if (!strcmp(key, "\"boxes\"")) {
                if (pjs_expect(&s, '[') != 0) { break; }
                pjs_ws(&s);
                if (pjs_peek(&s) == ']') { (void)pjs_get(&s); break; }
                for (;;) {
                    int take_by_index = want_index >= 0 && (long)index == want_index;
                    int r = box_parse(&s, cap, want_index >= 0 ? NULL : want_id, take_by_index);
                    if (r < 0) { goto done; }
                    if (r) { found = 1; found_index = index; break; }
                    index++;
                    pjs_ws(&s);
                    int c2 = pjs_peek(&s);
                    if (c2 == ',') { (void)pjs_get(&s); continue; }
                    if (c2 == ']') { break; }
                    goto done;
                }
                break;
            } else if (pjs_skip_value(&s, 0) != 0) {
                break;
            }
            pjs_ws(&s);
            int c2 = pjs_peek(&s);
            if (c2 == ',') { (void)pjs_get(&s); continue; }
            if (c2 == '}') { break; }
            break;
        }
    }
done:
    close(fd);
    if (found) { rc = 0; }
    else if (rc == -2) { rc = -3; }
    if (rc == 0) {
        panel_buf b = { .p = out_mem, .len = 0,
                        .cap = page_cap + CATALOG_RAW_ARRAY_MAX + 8192, .failed = 0 };
        buf_puts(&b, "{\"schema\":2,\"box\":{\"index\":");
        buf_printf(&b, "%zu", found_index);
        buf_puts(&b, ",\"id\":"); page_raw_or_empty(&b, cap->id);
        buf_puts(&b, ",\"name\":"); page_raw_or_empty(&b, cap->name[0] ? cap->name : cap->id);
        buf_puts(&b, ",\"created\":"); page_raw_or_empty(&b, cap->created);
        buf_puts(&b, ",\"updated\":"); page_raw_or_empty(&b, cap->updated);
        buf_printf(&b, ",\"binding_count\":%zu", cap->total);
        buf_puts(&b, ",\"plans\":");
        if (cap->plans_truncated || !cap->plans_len) { buf_puts(&b, "[]"); }
        else { buf_add(&b, cap->plans, cap->plans_len); }
        if (cap->plans_truncated) { buf_puts(&b, ",\"plans_truncated\":true"); }
        buf_printf(&b, "},\"offset\":%zu,\"limit\":%zu,\"total\":%zu", offset, limit, cap->total);
        buf_printf(&b, ",\"has_more\":%s",
                   cap->total > offset + cap->page_count ? "true" : "false");
        buf_puts(&b, ",\"bindings\":[");
        if (cap->page_count) { buf_add(&b, page.p, page.len); }
        buf_puts(&b, "]}");
        if (b.failed) { rc = -2; }
        else { *out = out_mem; *out_len = b.len; out_mem = NULL; }
    }
    free(out_mem);
    free(page_mem);
    free(cap);
    return rc;
}

/* ─── Сводка из слишком большого снимка ─── */

/* ПОЛЕ 04.12.2026: когда live.json всё же больше BODY_MAX (старая сборка
   движка, разросшиеся семейства), панель не имеет права показывать пустоту
   и «нет свежего снимка». Здесь тем же потоком вытаскиваются linked,
   catalog_at и сводка коробок; привязки пропускаются, память не растёт с их
   числом. Сводка честно помечается snapshot_too_large, и панель говорит об
   этом словами, а не молчанием. */
static int live_summary_scan(const char *path, char *out, size_t cap, size_t *out_len,
                             panel_live_meta *meta, unsigned long long *bytes,
                             size_t *targets) {
    *out_len = 0;
    *targets = 0;
    memset(meta, 0, sizeof *meta);
    meta->linked = -1;
    meta->schema = 1;
    int fd = path && path[0] ? open(path, O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) { return -1; }
    panel_json_stream s = { .fd = fd };
    panel_buf b = { .p = out, .len = 0, .cap = cap, .failed = 0 };
    int boxes_seen = 0, ok = -1;
    if (pjs_expect(&s, '{') == 0) {
        ok = 0;
        for (;;) {
            pjs_ws(&s);
            int c = pjs_peek(&s);
            if (c == '}') { break; }
            if (c != '"') { ok = -1; break; }
            char key[64];
            if (pjs_raw_string(&s, key, sizeof key) != 0 || pjs_expect(&s, ':') != 0) { ok = -1; break; }
            if (!strcmp(key, "\"schema\"")) {
                long v = 1;
                if (pjs_int(&s, &v) != 0) { ok = -1; break; }
                meta->schema = (int)v;
            } else if (!strcmp(key, "\"linked\"")) {
                if (pjs_bool(&s, &meta->linked) != 0) { ok = -1; break; }
            } else if (!strcmp(key, "\"catalog_at\"")) {
                if (pjs_string_value(&s, meta->catalog_at, sizeof meta->catalog_at) != 0) { ok = -1; break; }
            } else if (!strcmp(key, "\"boxes\"")) {
                boxes_seen = 1;
                if (pjs_expect(&s, '[') != 0) { ok = -1; break; }
                buf_puts(&b, "\"boxes\":[");
                pjs_ws(&s);
                if (pjs_peek(&s) == ']') { (void)pjs_get(&s); }
                else {
                    int first = 1;
                    for (;;) {
                        if (pjs_expect(&s, '{') != 0) { ok = -1; break; }
                        char id[384] = "\"\"", name[384] = "", created[40] = "\"\"",
                             updated[40] = "\"\"", signals[CATALOG_STRING_MAX] = "";
                        size_t signals_len = 0, bind_count = 0, plan_count = 0;
                        for (;;) {
                            pjs_ws(&s);
                            int cc = pjs_peek(&s);
                            if (cc == '}') { (void)pjs_get(&s); break; }
                            if (cc != '"') { ok = -1; break; }
                            char fkey[64];
                            if (pjs_raw_string(&s, fkey, sizeof fkey) != 0 ||
                                pjs_expect(&s, ':') != 0) { ok = -1; break; }
                            if (!strcmp(fkey, "\"id\"")) {
                                if (pjs_raw_string(&s, id, sizeof id) != 0) { ok = -1; break; }
                            } else if (!strcmp(fkey, "\"name\"")) {
                                if (pjs_raw_string(&s, name, sizeof name) != 0) { ok = -1; break; }
                            } else if (!strcmp(fkey, "\"created\"")) {
                                if (pjs_raw_string(&s, created, sizeof created) != 0) { ok = -1; break; }
                            } else if (!strcmp(fkey, "\"updated\"")) {
                                if (pjs_raw_string(&s, updated, sizeof updated) != 0) { ok = -1; break; }
                            } else if (!strcmp(fkey, "\"signals\"")) {
                                int trunc = 0;
                                if (pjs_copy_array(&s, signals, sizeof signals, &signals_len, &trunc) != 0) {
                                    ok = -1; break;
                                }
                                if (trunc) { signals_len = 0; }
                            } else if (!strcmp(fkey, "\"binding_count\"")) {
                                long v = 0;
                                if (pjs_int(&s, &v) != 0) { ok = -1; break; }
                                bind_count = v > 0 ? (size_t)v : 0;
                            } else if (!strcmp(fkey, "\"plan_count\"")) {
                                long v = 0;
                                if (pjs_int(&s, &v) != 0) { ok = -1; break; }
                                plan_count = v > 0 ? (size_t)v : 0;
                            } else if (!strcmp(fkey, "\"bindings\"")) {
                                /* Старый снимок: массив целиком. Считаем, а
                                   содержимое пропускаем — иначе сводка
                                   читала бы в память весь каталог. */
                                if (pjs_expect(&s, '[') != 0) { ok = -1; break; }
                                pjs_ws(&s);
                                if (pjs_peek(&s) == ']') { (void)pjs_get(&s); }
                                else {
                                    for (;;) {
                                        if (pjs_skip_value(&s, 0) != 0) { ok = -1; break; }
                                        bind_count++;
                                        pjs_ws(&s);
                                        int c3 = pjs_peek(&s);
                                        if (c3 == ',') { (void)pjs_get(&s); continue; }
                                        if (c3 == ']') { (void)pjs_get(&s); break; }
                                        ok = -1; break;
                                    }
                                    if (ok != 0) { break; }
                                }
                            } else if (!strcmp(fkey, "\"plans\"")) {
                                if (pjs_expect(&s, '[') != 0) { ok = -1; break; }
                                pjs_ws(&s);
                                if (pjs_peek(&s) == ']') { (void)pjs_get(&s); }
                                else {
                                    for (;;) {
                                        if (pjs_skip_value(&s, 0) != 0) { ok = -1; break; }
                                        plan_count++;
                                        pjs_ws(&s);
                                        int c3 = pjs_peek(&s);
                                        if (c3 == ',') { (void)pjs_get(&s); continue; }
                                        if (c3 == ']') { (void)pjs_get(&s); break; }
                                        ok = -1; break;
                                    }
                                    if (ok != 0) { break; }
                                }
                            } else if (pjs_skip_value(&s, 0) != 0) {
                                ok = -1; break;
                            }
                            pjs_ws(&s);
                            cc = pjs_peek(&s);
                            if (cc == ',') { (void)pjs_get(&s); continue; }
                            if (cc == '}') { (void)pjs_get(&s); break; }
                            ok = -1; break;
                        }
                        if (ok != 0) { break; }
                        *targets += bind_count;
                        if (!first) { buf_puts(&b, ","); }
                        first = 0;
                        buf_puts(&b, "{\"id\":"); buf_puts(&b, id[0] ? id : "\"\"");
                        buf_puts(&b, ",\"name\":");
                        if (name[0]) { buf_puts(&b, name); }
                        else if (id[0]) { buf_puts(&b, id); }
                        else { buf_puts(&b, "\"\""); }
                        buf_puts(&b, ",\"created\":"); buf_puts(&b, created);
                        buf_puts(&b, ",\"updated\":"); buf_puts(&b, updated);
                        buf_printf(&b, ",\"binding_count\":%zu,\"plan_count\":%zu", bind_count, plan_count);
                        buf_puts(&b, ",\"signals\":");
                        if (signals_len) { buf_add(&b, signals, signals_len); }
                        else { buf_puts(&b, "[]"); }
                        buf_puts(&b, "}");
                        pjs_ws(&s);
                        int c4 = pjs_peek(&s);
                        if (c4 == ',') { (void)pjs_get(&s); continue; }
                        if (c4 == ']') { (void)pjs_get(&s); break; }
                        ok = -1; break;
                    }
                }
                buf_puts(&b, "]");
            } else if (pjs_skip_value(&s, 0) != 0) {
                ok = -1; break;
            }
            pjs_ws(&s);
            int c2 = pjs_peek(&s);
            if (c2 == ',') { (void)pjs_get(&s); if (boxes_seen) { break; } continue; }
            if (c2 == '}') { break; }
            ok = -1; break;
        }
    }
    close(fd);
    /* Шапка сводки пишется отдельно, в том же порядке, что и у снимка:
       панель не должна различать «нормальный» и «урезанный» источник по
       форме знания. */
    panel_buf head = { .p = out, .len = 0, .cap = cap, .failed = 0 };
    char *boxes_body = malloc(b.len + 1);
    if (!boxes_body) { return -1; }
    memcpy(boxes_body, out, b.len + 1);
    buf_puts(&head, "{\"schema\":"); buf_printf(&head, "%d", meta->schema);
    buf_printf(&head, ",\"linked\":%s", meta->linked == 1 ? "true" : "false");
    buf_puts(&head, ",\"link_note\":\"\"");
    buf_puts(&head, ",\"catalog_at\":"); buf_json_string(&head, meta->catalog_at);
    buf_puts(&head, ",");
    if (!b.failed) { buf_add(&head, boxes_body, b.len); }
    else { buf_puts(&head, "\"boxes\":[]"); }
    free(boxes_body);
    buf_puts(&head, ",\"groups\":[],\"searches\":[]");
    buf_printf(&head, ",\"targets\":%zu", *targets);
    buf_puts(&head, ",\"snapshot_too_large\":true");
    buf_printf(&head, ",\"snapshot_bytes\":%llu", bytes ? *bytes : 0ULL);
    buf_printf(&head, ",\"snapshot_limit\":%u", (unsigned)BODY_MAX);
    buf_puts(&head, ",\"snapshot_note\":\"снимок слишком велик, показаны итоги\"");
    /* Разбор мог оборваться на середине (повреждённый хвост, незнакомая
       форма): показать прочитанные итоги честнее, чем пустоту, но панель
       должна знать, что список коробок неполон. */
    if (ok != 0) { buf_puts(&head, ",\"snapshot_partial\":true"); }
    buf_puts(&head, "}");
    if (head.failed) { return -2; }
    *out_len = head.len;
    return 0;
}

#endif /* D2K_PANEL_CATALOG_VIEW_H */
