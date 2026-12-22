/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Bounded ownership of NFQUEUE originals. No socket calls, no search policy.
 * Incomplete measured TCP inputs only; nothing is sent by this module.
 * Caller must release every ID in a READY batch with the final group verdict.
 */
#ifndef D2K_HOLD_H
#define D2K_HOLD_H
#include "d2k_capture.h"
#define D2K_HOLD_TLS 1
#define D2K_HOLD_HTTP 2
#define D2K_HOLD_EXACT_BASE 3
#define D2K_HOLD_EXACT(length) ((int)(length)+D2K_HOLD_EXACT_BASE)
#define D2K_HOLD_SLOTS 16
#define D2K_HOLD_IDS 8
#define D2K_HOLD_PACKET 1600
#define D2K_HOLD_HEADER 120
#define D2K_HOLD_WAIT_NS UINT64_C(100000000)

typedef struct {
    d2k_key key;
    int src_low;
    size_t ihl, header, total, payload;
    uint32_t seq, ack, dst_be;
    d2k_addr dst;
    uint16_t sport_be;
    uint16_t dport_be;
    uint8_t flags;
} d2k_hold_info;
int d2k_hold_parse(const uint8_t *p, size_t n, d2k_hold_info *v);

typedef struct {
    size_t count;
    uint32_t ids[D2K_HOLD_IDS];
    size_t len;
    /* Synthetic view for session/Plan only. NEVER send this packet itself. */
    uint8_t packet[D2K_HOLD_HEADER + D2K_CAPTURE_BYTES];
    /* ОРИГИНАЛЫ ГОТОВОЙ ГРУППЫ — ПО ПОРЯДКУ ПОТОКА (seq от головы), байт в
       байт как пришли. Нужны владельцу, который уже забрал их у ядра (DROP при
       взятии в слот) и обязан вернуть на провод сам, если план на собранное
       приветствие не лёг. Указатели — в память модуля: годны до следующего
       d2k_hold_feed/d2k_hold_flush. Заполнены только первые orig_count записей. */
    size_t orig_count;
    const uint8_t *orig[D2K_HOLD_IDS];
    size_t orig_len[D2K_HOLD_IDS];
} d2k_hold_batch;
/* Diagnostic snapshot of the released group, valid during the callback only. */
typedef struct {
    const char *reason;
    uint64_t waited_ns;
    size_t packets;
} d2k_hold_exit;
typedef void (*d2k_hold_release)(void *ctx, uint32_t id, const uint8_t *p, size_t n,
                                 const d2k_hold_exit *info);
typedef struct d2k_hold d2k_hold;
d2k_hold *d2k_hold_new(void);
void d2k_hold_free(d2k_hold *h); /* flush ALL first */
/* 0 PASS (caller owns current ID), 1 WAIT/RELEASED (module consumed ID),
 * 2 READY (caller owns exactly batch.ids, including current ID).
 * allow_start is 0, D2K_HOLD_TLS/HTTP or D2K_HOLD_EXACT(measured_length):
 * a prefilter, NOT execution authority. Exact collection requires an anchor.
 * Existing groups always consume tails even when allow_start is false.
 */
/* anchor/have_anchor — известное начало входа плана: SYN+1 для TLS или
 * доказанная граница HTTP-запроса. Нужны по двум причинам сразу: сборщик кладёт куски по смещению от него (порядок
 * прихода перестаёт значить что-либо), а собранный пакет берёт заголовок у
 * НАСТОЯЩЕЙ головы, а не у первого пришедшего. Без второго содержимое
 * собиралось верно, но уезжало с номером хвоста — верные байты на неверных
 * позициях потока, и сервер выбрасывает их как уже полученные. */
int d2k_hold_feed(d2k_hold *h, uint32_t id, const uint8_t *p, size_t n,
                  uint64_t now, uint64_t revision, int allow_start,
                  uint32_t anchor, int have_anchor,
                  d2k_hold_release release, void *ctx, d2k_hold_batch *batch);
/* Release on timeout, revision change or all=1 (loss/shutdown). */
void d2k_hold_flush(d2k_hold *h, uint64_t now, uint64_t revision, int all,
                    d2k_hold_release release, void *ctx);
uint64_t d2k_hold_next(const d2k_hold *h);
/* timed_out_pkts — сколько ПАКЕТОВ лежало в слотах, отпущенных по таймауту.
   Отличает «второй сегмент не дошёл до очереди» (1) от «дошёл, а разбор не
   собрал» (2 и больше). Без этого числа обе причины выглядят одинаково:
   «начато=1 собрано=0 таймаутов=1». */
/* plan_changed/dropped_all — СЛОТЫ, отпущенные не по сроку: первое из-за
   смены плана под носом у ожидания, второе из-за сброса всего удержания
   (потеря пакетов ядром, остановка). Общее «отпущено» считает ПАКЕТЫ и три
   причины смешивает, а на живой линии это три разных диагноза. */
/* joined/mismatched/sided — судьба кусков, пришедших к УЖЕ открытому слоту:
   взят к голове, отвергнут как несовместимый (номера, флаги, размер) или
   пришёл с другой стороны. Без них «таймаутов=1 (пакетов в них=1)» не
   отличает «второй сегмент до очереди не дошёл» от «дошёл и был отвергнут». */
typedef struct { uint64_t started, ready, released, full, timed_out, timed_out_pkts,
                 plan_changed, dropped_all, joined, mismatched, sided;
                 size_t pending; } d2k_hold_stats;
void d2k_hold_get_stats(const d2k_hold *h, d2k_hold_stats *out);
/* Try ALL IDs even if one verdict fails. Zero alone acknowledges the
 * logical original group; caller must never report per-ID Plan completion. */
size_t d2k_hold_verdicts(const uint32_t *ids, size_t count, uint32_t verdict,
                        int (*send)(void *, uint32_t, uint32_t), void *ctx);
#endif
