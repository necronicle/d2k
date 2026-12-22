/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <stdlib.h>
#include <string.h>
#include "d2k_hold.h"
#include "d2k_packet.h"
#include "d2k_http80.h"

typedef struct {
    size_t count;
    int kind;
    uint64_t deadline, revision;
    d2k_hold_info head;
    uint32_t ids[D2K_HOLD_IDS];
    size_t len[D2K_HOLD_IDS];
    uint8_t packets[D2K_HOLD_IDS][D2K_HOLD_PACKET];
} held;
struct d2k_hold { held slots[D2K_HOLD_SLOTS]; d2k_capture capture; d2k_hold_stats stats; };
static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3]; }
static int same(const d2k_key *a, const d2k_key *b) {
    return d2k_key_equal(a, b);
}
int d2k_hold_parse(const uint8_t *p, size_t n, d2k_hold_info *v) {
    if (!v) { return 0; }
    memset(v, 0, sizeof *v);
    d2k_packet_view ip;
    if (!d2k_packet_parse(p, n, &ip) || ip.protocol != 6 || (ip.fragment & 0x3fff)) { return 0; }
    v->ihl = ip.l4;
    if (v->ihl < 20 || v->ihl + 20 > n) { return 0; }
    const uint8_t *t = p + v->ihl;
    size_t th = (size_t)(t[12]>>4)*4;
    v->header = v->ihl + th;
    v->total = ip.total;
    if (th < 20 || v->total > n || v->total < v->header) { return 0; }
    v->payload = v->total - v->header;
    v->src_low = d2k_key_make_addr(&v->key, 6, &ip.src, &ip.dst, t, t+2);
    v->seq = r32(t+4); v->ack = r32(t+8); v->flags = t[13];
    v->dst = ip.dst;
    if (ip.family == 4) { memcpy(&v->dst_be, ip.dst.bytes, 4); }
    memcpy(&v->sport_be, t, 2);
    memcpy(&v->dport_be, t + 2, 2);
    return 1;
}
d2k_hold *d2k_hold_new(void) { return calloc(1, sizeof(d2k_hold)); }
void d2k_hold_free(d2k_hold *h) { free(h); }
static d2k_hold_exit release_slot(d2k_hold *h, held *s, d2k_hold_release release, void *ctx,
                                   uint64_t now, const char *reason, size_t extra) {
    uint64_t start = s->deadline - D2K_HOLD_WAIT_NS;
    d2k_hold_exit info = {reason, now >= start ? now - start : 0, s->count + extra};
    for (size_t j = 0; j < s->count; j++) {
        release(ctx, s->ids[j], s->packets[j], s->len[j], &info);
        h->stats.released++;
    }
    d2k_capture_forget(&h->capture, &s->head.key);
    h->stats.pending -= s->count;
    s->count = 0;
    return info;
}
void d2k_hold_flush(d2k_hold *h, uint64_t now, uint64_t revision, int all,
                    d2k_hold_release release, void *ctx) {
    if (!h || !h->stats.pending) { return; }
    for (size_t i = 0; i < D2K_HOLD_SLOTS; i++) {
        held *s = &h->slots[i];
        if (!s->count) { continue; }
        if (all || now >= s->deadline || revision != s->revision) {
            if (all) { h->stats.dropped_all++; }
            else if (now < s->deadline) { h->stats.plan_changed++; }
            if (now >= s->deadline) {
                h->stats.timed_out++;
                /* СКОЛЬКО ПАКЕТОВ ТАК И ОСТАЛОСЬ ЛЕЖАТЬ. Один — второй
                   сегмент до очереди не дошёл; два и больше — дошёл, а разбор
                   приветствия его не собрал. Без этого числа обе причины
                   неразличимы (поле 17.09, зонд подтверждения). */
                h->stats.timed_out_pkts += s->count;
            }
            release_slot(h, s, release, ctx, now,
                     all ? "flush" : now >= s->deadline ? "timeout" : "revision", 0);
        }
    }
}
uint64_t d2k_hold_next(const d2k_hold *h) {
    uint64_t next = 0;
    if (h && h->stats.pending) for (size_t i = 0; i < D2K_HOLD_SLOTS; i++) {
        const held *s = &h->slots[i];
        if (s->count && (!next || s->deadline < next)) { next = s->deadline; }
    }
    return next;
}
void d2k_hold_get_stats(const d2k_hold *h, d2k_hold_stats *out) {
    memset(out, 0, sizeof *out);
    if (h) { *out = h->stats; }
}
size_t d2k_hold_verdicts(const uint32_t *ids, size_t count, uint32_t verdict,
                        int (*send)(void *, uint32_t, uint32_t), void *ctx) {
    size_t failed = 0;
    for (size_t i = 0; i < count; i++) {
        if (send(ctx, ids[i], verdict) != 0) { failed++; }
    }
    return failed;
}
static int http_ready(const uint8_t *p,size_t n,size_t high) {
    d2k_http_req req;
    if(n!=high)return 0;
    if(d2k_http_request(p,n,&req))return 1;
    /* A complete header with no valid identity cannot become eligible. */
    for(size_t i=3;i<n;i++)if(!memcmp(p+i-3,"\r\n\r\n",4))return -1;
    return 0;
}
int d2k_hold_feed(d2k_hold *h, uint32_t id, const uint8_t *p, size_t n,
                  uint64_t now, uint64_t revision, int allow_start,
                  uint32_t anchor, int have_anchor,
                  d2k_hold_release release, void *ctx, d2k_hold_batch *batch) {
    batch->count = 0;
    batch->orig_count = 0;
    batch->len = 0;
    if (!h || (!h->stats.pending && !allow_start)) { return 0; }
    d2k_hold_flush(h, now, revision, 0, release, ctx);
    d2k_hold_info v;
    if (!d2k_hold_parse(p, n, &v)) { return 0; }
    held *s = NULL, *vacant = NULL;
    for (size_t i = 0; i < D2K_HOLD_SLOTS; i++) {
        held *q = &h->slots[i];
        if (q->count && same(&q->head.key, &v.key)) { s = q; }
        if (!q->count && !vacant) { vacant = q; }
    }
    if (s && ((v.flags & 7) || (v.src_low != s->head.src_low && v.payload))) {
        if (v.src_low != s->head.src_low) { h->stats.sided++; }
        release_slot(h, s, release, ctx, now,
                     (v.flags & 7) ? "tcp-control" : "peer-data", 0);
        return 0;
    }
    if (!v.payload || (s && v.src_low != s->head.src_low)) {
        if (s && v.src_low != s->head.src_low) { h->stats.sided++; }
        return 0;
    }
    if (!s) {
        /* ЧТО ЭТО ЗА СОДЕРЖИМОЕ — РЕШАЕТ ВЫЗЫВАЮЩИЙ, А НЕ ЗДЕСЬ.
           Проверки «начинается запись TLS» и «запись уже целиком» стояли и
           тут, и в d2k_session_hold_candidate — две копии одного правила.
           Разошлись они на первом же случае, который правило не покрывало:
           кусок приветствия, пришедший НЕ ПЕРВЫМ, записи не начинает, и
           сессия его удержать разрешала, а здесь он отвергался молча (поле
           17.09.2026). Остаётся структурное: флаги сегмента. */
        if (!allow_start || (v.flags & ~0x18) || !(v.flags&0x10)) { return 0; }
        if (!vacant) { h->stats.full++; return 0; }
        s = vacant;
        s->head = v;
        s->kind=allow_start;
        s->revision = revision;
        s->deadline = now + D2K_HOLD_WAIT_NS;
        h->stats.started++;
    }
    if (s->count == D2K_HOLD_IDS || v.total > D2K_HOLD_PACKET ||
        (v.flags & ~0x18) || !(v.flags&0x10) || v.ack != s->head.ack) {
        if (s->count == D2K_HOLD_IDS) { h->stats.full++; }
        h->stats.mismatched++;
        const char *why = s->count == D2K_HOLD_IDS ? "capacity" :
                          v.total > D2K_HOLD_PACKET ? "oversize" :
                          (v.flags & ~0x18) || !(v.flags & 0x10) ? "flags" : "ack";
        d2k_hold_exit info = release_slot(h, s, release, ctx, now, why, 1);
        release(ctx, id, p, v.total, &info);
        h->stats.released++;
        return 1;
    }
    if (s->count) { h->stats.joined++; }
    size_t k = s->count++;
    s->ids[k] = id; s->len[k] = v.total;
    memcpy(s->packets[k], p, v.total);
    h->stats.pending++;
    const uint8_t *hello;
    size_t hello_len;
    uint32_t hello_seq;
    int rc;
    if(s->kind>D2K_HOLD_EXACT_BASE) {
        if(!have_anchor)rc=-1;
        else rc=d2k_capture_feed_exact(&h->capture,&v.key,s->deadline,now,v.seq,
            anchor,p+v.header,v.payload,&hello,&hello_len,&hello_seq,(size_t)(s->kind-D2K_HOLD_EXACT_BASE));
    } else if(s->kind==D2K_HOLD_HTTP)
        rc=d2k_capture_feed_ready(&h->capture,&v.key,s->deadline,now,v.seq,
            anchor,have_anchor,p+v.header,v.payload,&hello,&hello_len,&hello_seq,http_ready);
    else rc=d2k_capture_feed(&h->capture,&v.key,s->deadline,now,v.seq,
            anchor,have_anchor,p+v.header,v.payload,&hello,&hello_len,&hello_seq);
    if (rc < 0) {
        release_slot(h, s, release, ctx, now, "capture", 0);
        return 1;
    }
    if (!rc) { return 1; }
    /* ЗАГОЛОВОК — У НАСТОЯЩЕЙ ГОЛОВЫ, А НЕ У ПЕРВОГО ПРИШЕДШЕГО.
       Куски приходят в любом порядке, и первым может лежать хвост. Собранное
       содержимое от этого верно, а вот номер последовательности — нет:
       уехали бы верные байты на неверных позициях потока, и сервер выбросил
       бы их как уже полученные. Голову узнаём по номеру, который вернул
       сборщик. */
    size_t head_i = s->count;
    for (size_t i = 0; i < s->count; i++) {
        d2k_hold_info hv;
        if (d2k_hold_parse(s->packets[i], s->len[i], &hv) && hv.seq == hello_seq) {
            head_i = i;
            break;
        }
    }
    if (head_i == s->count) {
        /* Головы среди удержанных нет — собирать пакет не из чего. Отпускаем
           как есть: выдумать заголовок нельзя, а взять чужой — та самая
           ошибка, ради которой этот поиск и написан. */
        release_slot(h, s, release, ctx, now, "missing-head", 0);
        return 1;
    }
    d2k_hold_info hv;
    (void)d2k_hold_parse(s->packets[head_i], s->len[head_i], &hv);
    batch->count = s->count;
    memcpy(batch->ids, s->ids, s->count * sizeof s->ids[0]);
    /* ОРИГИНАЛЫ — ПО ПОРЯДКУ ПОТОКА, а не прихода: владелец вернёт их на
       провод сам, и серверу они нужны в том порядке, в каком их слал клиент.
       Смещение от головы, беззнаковое — перенос номера через ноль учтён;
       равные смещения (повтор того же куска) сохраняют порядок прихода. */
    {
        size_t order[D2K_HOLD_IDS];
        uint32_t off[D2K_HOLD_IDS];
        for (size_t i = 0; i < s->count; i++) {
            d2k_hold_info pv;
            off[i] = d2k_hold_parse(s->packets[i], s->len[i], &pv) ? pv.seq - hello_seq : 0;
            order[i] = i;
        }
        for (size_t i = 1; i < s->count; i++) {
            size_t k = order[i];
            size_t j = i;
            while (j > 0 && off[order[j - 1]] > off[k]) { order[j] = order[j - 1]; j--; }
            order[j] = k;
        }
        batch->orig_count = s->count;
        for (size_t i = 0; i < s->count; i++) {
            batch->orig[i] = s->packets[order[i]];
            batch->orig_len[i] = s->len[order[i]];
        }
    }
    batch->len = hv.header + hello_len;
    memcpy(batch->packet, s->packets[head_i], hv.header);
    memcpy(batch->packet + hv.header, hello, hello_len);
    if (hv.key.family == 6) {
        batch->packet[4] = (uint8_t)((batch->len - 40) >> 8);
        batch->packet[5] = (uint8_t)(batch->len - 40);
    } else {
        batch->packet[2] = (uint8_t)(batch->len >> 8);
        batch->packet[3] = (uint8_t)batch->len;
    }
    /* Sequence/ACK/context — головы. Синтетические суммы IPv4/TCP намеренно
       не для отправки. */
    h->stats.pending -= s->count;
    h->stats.ready++;
    d2k_capture_forget(&h->capture, &v.key);
    s->count = 0;
    return 2;
}
