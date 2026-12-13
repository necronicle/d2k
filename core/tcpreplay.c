/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* tcpreplay.c — сборка сегментов и отправка. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "d2k_tcpreplay.h"

/* ПОРЯДОК И НОМЕРА. Сегмент выходит с номером на длину приставки МЕНЬШЕ начала
   нагрузки — тот же закон, что в исполнителе (plan_apply). Прибор не имеет
   права придумывать другой: иначе он измерит не то, что отправит движок. */
size_t d2k_tcpreplay_build(const d2k_wire_program *p, const uint8_t *stream,
                           size_t stream_len, uint32_t isn,
                           d2k_tcpreplay_seg *out, size_t cap) {
    if (!p || !stream || !out || !cap) { return 0; }
    size_t n = 0;
    const d2k_wire_seg *pre = NULL;
    for (size_t i = 0; i < p->n; i++) {
        const d2k_wire_seg *g = &p->seg[i];
        if (g->src == D2K_WIRE_LITERAL) {
            /* Литерал ложится приставкой к следующему срезу; иначе ему некуда. */
            if (pre || i + 1 >= p->n) { return 0; }
            pre = g;
            continue;
        }
        if (g->off < 0 || (size_t)g->off + g->len > stream_len) { return 0; }
        if (n >= cap) { return 0; }
        d2k_tcpreplay_seg *s = &out[n++];
        memset(s, 0, sizeof *s);
        s->bytes = stream + g->off;
        s->len = g->len;
        s->delay_us = g->delay_us;
        s->ttl = g->ttl;
        s->urgent = g->urg != 0;
        s->urgent_ptr = g->urg;
        s->bad_checksum = g->bad_checksum;
        if (pre) {
            /* Приставка идёт впереди нагрузки того же сегмента, а номер
               сдвигается назад ровно на неё. */
            s->pre_len = pre->len;
            s->seq = isn + (uint32_t)g->off - (uint32_t)pre->len;
            if (pre->delay_us) { s->delay_us = pre->delay_us; }
            if (pre->ttl) { s->ttl = pre->ttl; }
            if (pre->urg) { s->urgent = 1; s->urgent_ptr = pre->urg; }
            if (pre->bad_checksum) { s->bad_checksum = 1; }
            pre = NULL;
        } else {
            s->seq = isn + (uint32_t)g->off;
        }
    }
    if (pre) { return 0; }
    return n;
}

/* Настоящая отправка: сырой сокет, по сегменту за раз. Пока не реализована
 * полностью — честно возвращает отказ, чтобы прибор не выдавал ложную тишину
 * там, где ничего не ушло. */
static int real_send(const d2k_tcpreplay_seg *seg, const char *ip, uint16_t port,
                     int family, uint32_t mark, void *ctx) {
    (void)seg; (void)ip; (void)port; (void)family; (void)mark; (void)ctx;
    return -ENOTSUP;
}
d2k_tcpreplay_send_fn d2k_tcpreplay_send_hook = real_send;

static uint32_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)(ts.tv_sec * 1000u + (uint32_t)(ts.tv_nsec / 1000000));
}

d2k_tcpreplay_res d2k_tcpreplay(const d2k_tcpreplay_opt *opt) {
    d2k_tcpreplay_res r;
    memset(&r, 0, sizeof r);
    r.status = D2K_TCPREPLAY_NOTASK;
    if (!opt || !opt->ip || !opt->port || !opt->program || !opt->stream_len) { return r; }

    enum { MAXSEG = 64 };
    d2k_tcpreplay_seg segs[MAXSEG];
    const uint32_t isn = opt->isn ? opt->isn : 0x10000000u;
    const size_t n = d2k_tcpreplay_build(opt->program, opt->stream, opt->stream_len,
                                         isn, segs, MAXSEG);
    if (!n) { r.status = D2K_TCPREPLAY_NOSEND; r.err = EINVAL; return r; }

    const uint32_t t0 = now_ms();
    d2k_tcpreplay_send_fn send = d2k_tcpreplay_send_hook ? d2k_tcpreplay_send_hook : real_send;
    for (size_t i = 0; i < n; i++) {
        if (opt->stop && *opt->stop) { break; }
        if (segs[i].delay_us) { usleep(segs[i].delay_us); }
        const int rc = send(&segs[i], opt->ip, opt->port, opt->family, opt->mark, NULL);
        if (rc < 0) {
            /* Не удалось отправить — это НЕ тишина: исход отдельный. */
            r.status = D2K_TCPREPLAY_NOSEND;
            r.err = -rc;
            r.elapsed_ms = now_ms() - t0;
            return r;
        }
        r.sent++;
    }
    /* Ответа пока не слушаем: прибор без слушателя обязан сказать «промолчали»,
       а не придумывать ответ. Слушатель — следующий шаг, и он не должен
       подменять счёт отправленного. */
    r.status = r.sent ? D2K_TCPREPLAY_SILENT : D2K_TCPREPLAY_NOSEND;
    if (!r.sent) { r.err = EIO; }
    r.elapsed_ms = now_ms() - t0;
    return r;
}
