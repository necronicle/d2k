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

int d2k_tcpreplay_listen_ready;

#include "d2k_tcpreplay.h"

/* ПОРЯДОК И НОМЕРА. Сегмент выходит с номером на длину приставки МЕНЬШЕ начала
   нагрузки — тот же закон, что в исполнителе (plan_apply). Прибор не имеет
   права придумывать другой: иначе он измерит не то, что отправит движок. */
size_t d2k_tcpreplay_build(const d2k_wire_program *p, const uint8_t *stream,
                           size_t stream_len, uint32_t isn,
                           d2k_tcpreplay_seg *out, size_t cap) {
    if (!p || !stream || !out || !cap) { return 0; }
    /* Число срезов проверяется ДО разбора: публичная структура могла прийти
       испорченной, и чтение за её границей недопустимо. */
    if (p->n > cap) { return 0; }
    size_t n = 0;
    const d2k_wire_seg *pre = NULL;
    for (size_t i = 0; i < p->n; i++) {
        const d2k_wire_seg *g = &p->seg[i];
        if (g->src == D2K_WIRE_LITERAL) {
            /* Литерал ложится приставкой к следующему срезу; иначе ему некуда. */
            if (pre || g->len == 0 || i + 1 >= p->n) { return 0; }
            pre = g;
            continue;
        }
        if (g->src != D2K_WIRE_FROM_STREAM) { return 0; }
        if (g->len == 0) { return 0; }
        if (g->off < 0 || (size_t)g->off + g->len > stream_len) { return 0; }
        if (pre && (size_t)pre->len > isn + (uint32_t)g->off) {
            /* Тот же отказ, что у исполнителя: приставка не может уйти ниже
               начала нумерации — иначе номер уйдёт в минус, а исполнитель такую
               программу отвергает. Своё правило прибор не выдумывает. */
            return 0;
        }
        d2k_tcpreplay_seg *sg = &out[n++];
        memset(sg, 0, sizeof *sg);
        sg->bytes = stream + g->off;
        sg->len = g->len;
        sg->delay_us = g->delay_us;
        sg->ttl = g->ttl;
        sg->urgent = g->urg != 0;
        sg->urgent_ptr = g->urg;
        sg->bad_checksum = g->bad_checksum;
        if (pre) {
            /* Приставка идёт впереди нагрузки того же сегмента, а номер
               сдвигается назад ровно на неё. Содержимое сохраняется: длина без
               байтов не отличает один литерал от другого. */
            sg->pre_bytes = pre->literal;
            sg->pre_len = pre->len;
            sg->seq = isn + (uint32_t)g->off - (uint32_t)pre->len;
            if (pre->delay_us) { sg->delay_us = pre->delay_us; }
            if (pre->ttl) { sg->ttl = pre->ttl; }
            if (pre->urg) { sg->urgent = 1; sg->urgent_ptr = pre->urg; }
            if (pre->bad_checksum) { sg->bad_checksum = 1; }
            pre = NULL;
        } else {
            sg->seq = isn + (uint32_t)g->off;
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
    size_t done = 0;
    int interrupted = 0;
    for (size_t i = 0; i < n; i++) {
        if (opt->stop && *opt->stop) { interrupted = 1; break; }
        if (segs[i].delay_us) {
            /* Пауза не должна тянуться после команды остановки: она режется по
               маленьким шагам, чтобы гашение было быстрым. */
            uint32_t left = segs[i].delay_us;
            while (left) {
                if (opt->stop && *opt->stop) { interrupted = 1; break; }
                const uint32_t step = left > 10000 ? 10000 : left;
                usleep(step);
                left -= step;
            }
            if (interrupted) { break; }
        }
        const int rc = send(&segs[i], opt->ip, opt->port, opt->family, opt->mark, NULL);
        if (rc < 0) {
            /* Не удалось отправить — это НЕ тишина: исход отдельный. */
            r.status = D2K_TCPREPLAY_NOSEND;
            r.err = -rc;
            r.elapsed_ms = now_ms() - t0;
            return r;
        }
        r.sent++;
        done++;
    }
    /* ЧЕСТНЫЙ ИСХОД. «Промолчали» можно утверждать только если был слушатель,
       отправлено ВСЁ и окно ожидания истекло. Иначе: неполная отправка или
       отсутствие наблюдения называются отдельно — недомер не становится
       отрицательным свидетельством. */
    if (interrupted && !r.sent) {
        /* Остановили до первой отправки: это отмена опыта, а не отказ двери. */
        r.status = D2K_TCPREPLAY_UNOBSERVED;
        r.err = ECANCELED;
    } else if (!r.sent) {
        r.status = D2K_TCPREPLAY_NOSEND;
        r.err = r.err ? r.err : EIO;
    } else if (interrupted || done < n) {
        r.status = D2K_TCPREPLAY_UNOBSERVED;
        r.err = ECANCELED;
    } else if (!d2k_tcpreplay_listen_ready) {
        r.status = D2K_TCPREPLAY_UNOBSERVED;
    } else {
        r.status = D2K_TCPREPLAY_SILENT;
    }
    r.elapsed_ms = now_ms() - t0;
    return r;
}
