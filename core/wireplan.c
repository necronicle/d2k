/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* wireplan.c — программа отправки: байты, время, поля. Без семантики. */
#include <stdio.h>
#include <string.h>

#include "d2k_wireplan.h"

int d2k_wire_reset(d2k_wire_program *p, const char *why) {
    if (!p) { return -1; }
    memset(p, 0, sizeof *p);
    if (why) { snprintf(p->why, sizeof p->why, "%s", why); }
    return 0;
}

static d2k_wire_seg *grow(d2k_wire_program *p, uint16_t len) {
    if (!p || p->n >= D2K_WIRE_MAX_SEG || len == 0) { return NULL; }
    d2k_wire_seg *s = &p->seg[p->n];
    memset(s, 0, sizeof *s);
    s->len = len;
    p->n++;
    return s;
}

int d2k_wire_stream(d2k_wire_program *p, int32_t off, uint16_t len, uint32_t delay_us) {
    if (off < 0) { return -1; }
    d2k_wire_seg *s = grow(p, len);
    if (!s) { return -1; }
    s->src = D2K_WIRE_FROM_STREAM;
    s->off = off;
    s->delay_us = delay_us;
    return 0;
}

int d2k_wire_literal(d2k_wire_program *p, const uint8_t *bytes, uint16_t len, uint32_t delay_us) {
    if (!bytes || len == 0 || len > D2K_WIRE_LITERAL_MAX) { return -1; }
    d2k_wire_seg *s = grow(p, len);
    if (!s) { return -1; }
    s->src = D2K_WIRE_LITERAL;
    s->off = -1;
    s->delay_us = delay_us;
    memcpy(s->literal, bytes, len);
    return 0;
}

int d2k_wire_set_ttl(d2k_wire_program *p, size_t i, uint8_t ttl) {
    if (!p || i >= p->n) { return -1; }
    p->seg[i].ttl = ttl;
    return 0;
}

int d2k_wire_set_urg(d2k_wire_program *p, size_t i, uint8_t urg) {
    if (!p || i >= p->n) { return -1; }
    p->seg[i].urg = urg;
    return 0;
}

int d2k_wire_set_bad_checksum(d2k_wire_program *p, size_t i) {
    if (!p || i >= p->n) { return -1; }
    p->seg[i].bad_checksum = 1;
    return 0;
}

const uint8_t *d2k_wire_bytes(const d2k_wire_program *p, size_t i,
                              const uint8_t *stream, size_t stream_len,
                              size_t *len_out, int32_t *off_out) {
    if (len_out) { *len_out = 0; }
    if (off_out) { *off_out = -1; }
    if (!p || i >= p->n) { return NULL; }
    const d2k_wire_seg *s = &p->seg[i];
    if (s->src == D2K_WIRE_LITERAL) {
        if (len_out) { *len_out = s->len; }
        if (off_out) { *off_out = -1; }
        return s->literal;
    }
    if (s->src != D2K_WIRE_FROM_STREAM || !stream) { return NULL; }
    /* Диапазон обязан целиком лежать в том, что клиент уже прислал: выдумать
       байты, которых не было, — это литерал, а не «поток». */
    if ((size_t)s->off > stream_len || (size_t)s->off + s->len > stream_len) { return NULL; }
    if (len_out) { *len_out = s->len; }
    if (off_out) { *off_out = s->off; }
    return stream + s->off;
}

/* Покрытие считается по диапазонам FROM_STREAM: литералов в потоке клиента нет,
 * и притворяться, что они его покрывают, нельзя. Считаем объединение отрезков,
 * а перекрытие — как «сумма длин минус объединение»: это число, а не догадка. */
int d2k_wire_coverage(const d2k_wire_program *p, size_t stream_len,
                      size_t *covered, size_t *overlapped) {
    if (covered) { *covered = 0; }
    if (overlapped) { *overlapped = 0; }
    if (!p || !p->n) { return 0; }
    long a[D2K_WIRE_MAX_SEG], b[D2K_WIRE_MAX_SEG];
    size_t m = 0;
    size_t total = 0;
    long prev_end = -1;
    long prev_start_prev = -1;
    size_t ordered = 1;
    for (size_t i = 0; i < p->n; i++) {
        if (p->seg[i].src != D2K_WIRE_FROM_STREAM) { continue; }
        const long off = (long)p->seg[i].off;
        const long end = off + (long)p->seg[i].len;
        /* Порядок нарушен, только если НАЧАЛО ушло назад. Перекрытие при
           возрастающих началах — не нарушение: именно им и описывается
           подстановка, ради которой всё заведено. */
        if (off < prev_start_prev) { ordered = 0; }
        prev_start_prev = off;
        if (end > prev_end) { prev_end = end; }
        a[m] = off; b[m] = end; m++;
        total += (size_t)p->seg[i].len;
    }
    if (!m) { return 0; }
    /* Сортировка по началу (сегментов единицы — выборка достаточна). */
    for (size_t i = 0; i < m; i++) {
        for (size_t j = i + 1; j < m; j++) {
            if (a[j] < a[i]) {
                long t = a[i]; a[i] = a[j]; a[j] = t;
                t = b[i]; b[i] = b[j]; b[j] = t;
            }
        }
    }
    long cur_a = a[0], cur_b = b[0];
    long union_len = 0;
    for (size_t k = 1; k < m; k++) {
        if (a[k] > cur_b) {
            union_len += cur_b - cur_a;
            cur_a = a[k]; cur_b = b[k];
        } else if (b[k] > cur_b) {
            cur_b = b[k];
        }
    }
    union_len += cur_b - cur_a;
    const size_t cov = (size_t)union_len;
    if (covered) { *covered = cov; }
    if (overlapped) { *overlapped = total > cov ? total - cov : 0; }
    /* ДЫРА ИЩЕТСЯ ПО ИНТЕРВАЛАМ, а не по сумме длин: сумма не отличает
       «покрыто всё» от «покрыто столько же, но с пропуском внутри». */
    long pos = 0;
    int gap = 0;
    for (size_t k = 0; k < m; k++) {
        if (a[k] > pos) { gap = 1; break; }
        if (b[k] > pos) { pos = b[k]; }
    }
    if (pos < (long)stream_len) { gap = 1; }
    if (gap) { return 0; }
    return ordered ? 1 : -1;
}

size_t d2k_wire_arrival(const d2k_wire_program *p, const uint8_t *stream,
                        size_t stream_len, uint8_t *dst, size_t cap) {
    if (!p || !stream || !dst) { return 0; }
    size_t n = 0;
    for (size_t i = 0; i < p->n; i++) {
        const d2k_wire_seg *g = &p->seg[i];
        const uint8_t *src = NULL;
        size_t len = 0;
        if (g->src == D2K_WIRE_LITERAL) { src = g->literal; len = g->len; }
        else {
            if (g->off < 0 || (size_t)g->off + g->len > stream_len) { return 0; }
            src = stream + g->off; len = g->len;
        }
        if (n + len > cap) { return 0; }
        memcpy(dst + n, src, len);
        n += len;
    }
    return n;
}
