/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* Разбор :status в HPACK для прикладной проверки HTTP/2 (без сети).
 * Блок rutracker.org снят с живого ответа: литерал без индексации с именем
 * из статической таблицы под индексом 14 и значением в коде Хаффмана. */
#include "appget.c"
#include <stdio.h>

/* Script only the TLS stream. The HTTP client uses its normal entry point. */
struct d2k_tls {
    const char *alpn;
    const uint8_t *next;
    size_t remaining;
    long terminal;
};

long d2k_tls_read(d2k_tls *t, uint8_t *buf, size_t cap, int wait, char *err, size_t ec)
{
    (void)wait;
    if (!t->remaining) {
        if (t->terminal < 0) snprintf(err, ec, "TLS read failed");
        return t->terminal;
    }
    size_t n = t->remaining < cap ? t->remaining : cap;
    memcpy(buf, t->next, n);
    t->next += n;
    t->remaining -= n;
    return (long)n;
}

int d2k_tls_write(d2k_tls *t, const uint8_t *b, size_t n, char *e, size_t ec)
{
    (void)t; (void)b; (void)n; (void)e; (void)ec;
    return 0;
}

const char *d2k_tls_alpn(const d2k_tls *t) { return t->alpn; }

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: CHECK(%s)\n", __FILE__, __LINE__, #c); fails++; } } while (0)

static int status_of(const uint8_t *b, size_t n)
{
    int s = 0;
    return hp_status(b, n, &s) == 0 ? s : -1;
}

static void test_response_end(void)
{
    static const uint8_t h1[] = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc";
    for (long terminal = -1; terminal <= 0; terminal++) {
        d2k_tls tls = {"http/1.1", h1, sizeof h1 - 1, terminal};
        d2k_app_result r;
        d2k_app_get(&tls, "a.example", "/", 1000, &r);
        CHECK(r.status == 200 && r.body_bytes == 3);
        CHECK(r.state == (terminal == 0 ? D2K_APP_COMPLETE : D2K_APP_CUT));
    }

    /* END_STREAM belongs to HEADERS even if END_HEADERS is on CONTINUATION.
       The low bit on CONTINUATION itself has no defined meaning. */
    uint8_t h2[] = {0,0,1,1,1,0,0,0,1,0x88, 0,0,0,9,4,0,0,0,1};
    d2k_app_result r;
    d2k_tls tls = {"h2", h2, sizeof h2, 0};
    d2k_app_get(&tls, "a.example", "/", 1000, &r);
    CHECK(r.status == 200 && r.state == D2K_APP_COMPLETE);
    const uint8_t timeout[] = {0,0,5,1,5,0,0,0,1,0x08,3,'5','2','2'};
    tls = (d2k_tls){"h2", timeout, sizeof timeout, 0};
    d2k_app_get(&tls, "a.example", "/", 1000, &r);
    CHECK(r.status == 522 && r.state == D2K_APP_ORIGIN_TIMEOUT);
    h2[4] = 0;
    h2[14] = 5;
    tls = (d2k_tls){"h2", h2, sizeof h2, 0};
    d2k_app_get(&tls, "a.example", "/", 1000, &r);
    CHECK(r.status == 200 && r.state == D2K_APP_CUT);
}

int main(void)
{
    const uint8_t rutracker[] = {0x20, 0x0e, 0x82, 0x64, 0x01};
    CHECK(status_of(rutracker, sizeof rutracker) == 301);
    const uint8_t indexed200[] = {0x88};
    CHECK(status_of(indexed200, 1) == 200);
    const uint8_t indexed404[] = {0x8d};
    CHECK(status_of(indexed404, 1) == 404);
    const uint8_t literal302[] = {0x48, 0x03, '3', '0', '2'};   /* с индексацией, имя 8 */
    CHECK(status_of(literal302, sizeof literal302) == 302);
    const uint8_t named[] = {0x00, 0x07, ':', 's', 't', 'a', 't', 'u', 's', 0x03, '4', '5', '1'};
    CHECK(status_of(named, sizeof named) == 451);
    /* Прочие поля (в том числе ссылки на динамическую таблицу) статус не задают. */
    const uint8_t other[] = {0xbe, 0x0f, 0x10, 0x03, 'a', 'b', 'c'};
    CHECK(status_of(other, sizeof other) == 0);
    const uint8_t bad[] = {0x0e, 0x05, '2', '0'};
    CHECK(status_of(bad, sizeof bad) == -1);
    const uint8_t badnum[] = {0x08, 0x03, '9', '9', '9'};
    CHECK(status_of(badnum, sizeof badnum) == -1);
    /* Неполный ответ без сессии — локальный отказ, не «обход». */
    d2k_app_result r;
    d2k_app_get(NULL, "a.example", "/", 10, &r);
    CHECK(r.state == D2K_APP_LOCAL);
    test_response_end();
    if (fails) return 1;
    puts("HTTP/1.1 and HTTP/2 response completion and :status decoding PASS");
    return 0;
}
