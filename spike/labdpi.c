/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* labdpi.c — ИГРУШЕЧНЫЙ, НО С ПАМЯТЬЮ: цензор, который собирает поток.
 *
 * Зачем нужен, если есть правило `iptables -m string`. Строковое правило
 * смотрит на ОДИН пакет, и его обходит любой разрез: имя разнесено между
 * сегментами — целой строки нет ни в одном пакете. Настоящий DPI так себя не
 * ведёт: он собирает поток по номерам последовательности и ищет имя в
 * СОБРАННОМ. Против такого разрез сам по себе не работает — работает семья
 * фальшивок, и ровно её лаборатория до сих пор не проверяла ВООБЩЕ.
 *
 * Что здесь смоделировано, и почему именно так:
 *
 *   СБОРКА ПО НОМЕРАМ. Байты кладутся по смещению seq − base_seq, а не в
 *   порядке прихода: иначе переупорядочивание сегментов «обходило» бы цензора
 *   по причине, не имеющей отношения к цензуре.
 *
 *   ПЕРВЫЙ ПИШУЩИЙ ВЫИГРЫВАЕТ. При перекрытии более поздняя копия байта
 *   отбрасывается. Это не произвол: именно на таком поведении держится вся
 *   семья фальшивок — подделка занимает смещения РАНЬШЕ настоящего
 *   приветствия, и собранный коробкой поток содержит подделку, а не правду.
 *   Коробка, берущая последнюю копию, этим приёмом не обходится, и её модель
 *   была бы ДРУГИМ опытом (ключ --last).
 *
 *   РАССТОЯНИЕ ДО КОРОБКИ. Коробка стоит не вплотную к серверу, и пакет с
 *   укороченным TTL до сервера не доходит, хотя коробка его видит. В петле
 *   хопов нет вовсе, поэтому расстояние эмулируется прямо здесь: пакет с
 *   TTL <= hops коробка ОСМАТРИВАЕТ (он отравляет её сборку) и роняет —
 *   ровно то, что делает настоящая сеть.
 *
 * Это НЕ часть продукта и не участвует в сборке d2k. Живёт в spike/ вместе с
 * остальными вспомогательными стендами.
 */
#define _DEFAULT_SOURCE 1
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "d2k_nfq.h"
#include "d2k_nl.h"
#include "d2k_quic.h"
#include "d2k_packet.h"

#define NF_DROP   0u
#define NF_ACCEPT 1u

#define FLOWS   256
#define WINDOW  8192

typedef struct {
    int      used;
    uint8_t  family, a_ip[16], b_ip[16];
    uint16_t a_port, b_port;
    uint32_t base_seq;
    int      have_base;
    int      blocked;
    uint8_t  seen[WINDOW];   /* байт уже занят */
    uint8_t  data[WINDOW];
    size_t   high;           /* докуда дотянулась сборка */
} flow;

static flow flows[FLOWS];
static unsigned long long n_seen, n_dropped_name, n_dropped_ttl, n_pass;

static flow *flow_of(const d2k_packet_view *ip, const uint8_t *tcp) {
    for (size_t i = 0; i < FLOWS; i++) {
        flow *f = &flows[i];
        if (!f->used) { continue; }
        if (f->family == ip->family &&
            memcmp(f->a_ip, ip->src.bytes, 16) == 0 && memcmp(f->b_ip, ip->dst.bytes, 16) == 0 &&
            f->a_port == (uint16_t)((uint16_t)tcp[0] << 8 | tcp[1]) &&
            f->b_port == (uint16_t)((uint16_t)tcp[2] << 8 | tcp[3])) {
            return f;
        }
    }
    for (size_t i = 0; i < FLOWS; i++) {
        flow *f = &flows[i];
        if (f->used) { continue; }
        memset(f, 0, sizeof *f);
        f->used = 1;
        f->family = ip->family;
        memcpy(f->a_ip, ip->src.bytes, 16);
        memcpy(f->b_ip, ip->dst.bytes, 16);
        f->a_port = (uint16_t)((uint16_t)tcp[0] << 8 | tcp[1]);
        f->b_port = (uint16_t)((uint16_t)tcp[2] << 8 | tcp[3]);
        return f;
    }
    return NULL;   /* мест нет: цензор честно слепнет, а не выдумывает */
}

/* Сдвигает сборку назад: пришёл кусок РАНЬШЕ того, с которого начали.
 *
 * Без этого переупорядочивание сегментов «обходило» бы цензора даром: первый
 * пришедший кусок задавал бы начало, а всё, что до него, улетало бы за окно.
 * Настоящая коробка знает начало потока от SYN и такой ошибки не делает —
 * значит и модель не должна. */
static void rebase(flow *f, uint32_t new_base) {
    uint32_t shift = f->base_seq - new_base;
    if (shift == 0 || shift >= WINDOW) { return; }
    memmove(f->data + shift, f->data, WINDOW - shift);
    memmove(f->seen + shift, f->seen, WINDOW - shift);
    memset(f->data, 0, shift);
    memset(f->seen, 0, shift);
    f->base_seq = new_base;
    f->high += shift;
    if (f->high > WINDOW) { f->high = WINDOW; }
}

/* Кладёт кусок в сборку. Первый пишущий выигрывает — см. шапку. */
static void place(flow *f, uint32_t seq, const uint8_t *p, size_t len, int last_wins) {
    if (!f->have_base) { f->base_seq = seq; f->have_base = 1; }
    else if ((int32_t)(seq - f->base_seq) < 0) { rebase(f, seq); }
    uint32_t off = seq - f->base_seq;
    if (off >= WINDOW) { return; }         /* за окном — не наше дело */
    size_t n = len;
    if (off + n > WINDOW) { n = WINDOW - off; }
    for (size_t i = 0; i < n; i++) {
        if (!f->seen[off + i] || last_wins) {
            f->data[off + i] = p[i];
            f->seen[off + i] = 1;
        }
    }
    if (off + n > f->high) { f->high = off + n; }
}

/* Имя внутри ОДНОГО пакета, без всякой сборки потока.
 *
 * Это игрушечный цензор в его самой простой форме — ровно то, что делает
 * `iptables -m string`: строка встретилась в этом пакете — пакет снят. Такая
 * коробка честно обходится разрезом, и именно её обход d2k показывает в
 * lab-censor.sh.
 *
 * Зачем она здесь, рядом с собирающей: собирающая коробка разрезом НЕ
 * обходится, и обход на неё — открытый вопрос (см. lab-censor.sh, режим
 * D2K_LAB_REASM). Стенду, который проверяет ДРУГОЕ утверждение — что
 * найденный обход доходит до клиента за NAT, — нужна коробка, обход которой
 * уже доказан: иначе красный результат ничего не говорит о транзите. */
static int packet_has_name(const uint8_t *p, size_t len, const char *name) {
    size_t nl = strlen(name);
    if (len < nl) { return 0; }
    for (size_t i = 0; i + nl <= len; i++) {
        if (memcmp(p + i, name, nl) == 0) { return 1; }
    }
    return 0;
}

static int found_name(const flow *f, const char *name) {
    size_t nl = strlen(name);
    if (f->high < nl) { return 0; }
    for (size_t i = 0; i + nl <= f->high; i++) {
        if (memcmp(f->data + i, name, nl) == 0) { return 1; }
    }
    return 0;
}

/* ---------------------------------------------------------------------
 * КОРОБКА, СМОТРЯЩАЯ ТОЛЬКО ПЕРВУЮ ДАТАГРАММУ ПОТОКА (--first).
 *
 * Это не поблажка нам, а ВТОРАЯ настоящая конструкция, и ради неё в каталоге
 * плеч вообще есть приманки: коробка, которая заводит состояние на пятёрку и
 * разбирает ПЕРВУЮ датаграмму, обманывается мусором, посланным перед
 * приветствием. Коробка без состояния (умолчание здесь) разбирает каждую
 * датаграмму и мусором не обманывается вовсе.
 *
 * Обе существуют в природе, и лаборатория обязана уметь показать обе: на
 * одной вертикаль ДОЛЖНА найти обход, на другой — честно сказать, что не
 * нашла. Один и тот же ответ на оба стенда означал бы, что стенд не
 * различает коробки.
 * --------------------------------------------------------------------- */
#define UFLOWS 256

typedef struct {
    int      used;
    uint8_t family, sip[16], dip[16];
    uint16_t sport, dport;
    int      decided;   /* первая датаграмма уже разобрана */
    int      blocked;   /* и разобрана как «наше имя» — поток закрыт целиком */
} uflow;

static uflow g_uflows[UFLOWS];

static uflow *uflow_of(const d2k_packet_view *ip, uint16_t sport, uint16_t dport) {
    uflow *free_slot = NULL;
    for (size_t i = 0; i < UFLOWS; i++) {
        uflow *f = &g_uflows[i];
        if (!f->used) { if (!free_slot) { free_slot = f; } continue; }
        if (f->family == ip->family && !memcmp(f->sip, ip->src.bytes, 16) &&
            !memcmp(f->dip, ip->dst.bytes, 16) && f->sport == sport && f->dport == dport) {
            return f;
        }
    }
    if (!free_slot) { return NULL; }   /* таблица полна — коробка просто смотрит всё */
    free_slot->used = 1;
    free_slot->family = ip->family;
    memcpy(free_slot->sip, ip->src.bytes, 16);
    memcpy(free_slot->dip, ip->dst.bytes, 16);
    free_slot->sport = sport; free_slot->dport = dport;
    free_slot->decided = 0;
    free_slot->blocked = 0;
    return free_slot;
}

static uint16_t rd16be(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

static volatile sig_atomic_t stop_now;
static void on_stop(int s) { (void)s; stop_now = 1; }

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "использование: labdpi <очередь> <имя> <хопов> [--last] [--quic] [--first] [--warm] [--probe-mark <mark>] [--naive]\n");
        return 2;
    }
    uint16_t queue = (uint16_t)atoi(argv[1]);
    const char *name = argv[2];
    int hops = atoi(argv[3]);
    int last_wins = 0, quic_mode = 0, first_only = 0, warm_first = 0, naive = 0;
    uint32_t probe_mark = 45u;
    for (int i = 4; i < argc; i++) {
        if (strcmp(argv[i], "--last") == 0) { last_wins = 1; }
        if (strcmp(argv[i], "--quic") == 0) { quic_mode = 1; }
        if (strcmp(argv[i], "--first") == 0) { first_only = 1; }
        if (strcmp(argv[i], "--warm") == 0) { warm_first = 1; }
        if (strcmp(argv[i], "--probe-mark") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 0);
            if (!end || *end != '\0' || value > UINT32_MAX) {
                fprintf(stderr, "labdpi: неверная --probe-mark\n");
                return 2;
            }
            probe_mark = (uint32_t)value;
        }
        if (strcmp(argv[i], "--naive") == 0) { naive = 1; }
    }

    /* sigaction, а НЕ signal: glibc ставит обработчик с SA_RESTART, и тогда
       recv из очереди после сигнала просто перезапускается — цензор не
       выходит и итоговую строку со счётчиками не печатает. Стенд, который
       читает эту строку как доказательство «резали по-настоящему», получал
       ноль и объявлял провал на ровном месте (13.09.2026). */
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_stop;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    d2k_nfq_cfg cfg;
    memset(&cfg, 0, sizeof cfg);
    cfg.queue = queue;
    cfg.copy_range = 2000;
    cfg.maxlen = 1024;
    cfg.fail_open = 1;
    char err[200];
    d2k_nfq *q = d2k_nfq_open(&cfg, err, sizeof err);
    if (!q) { fprintf(stderr, "labdpi: очередь не открылась: %s\n", err); return 1; }
    printf("labdpi: очередь %u, имя \"%s\", коробка в %d хопах, %s\n",
           (unsigned)queue, name, hops,
           naive ? "без сборки потока (имя ищется в одном пакете)"
                 : (last_wins ? "перекрытие: последний"
                              : (warm_first ? "первый Initial пропускается, затем блокировка"
                                            : "перекрытие: первый")));
    fflush(stdout);

    static uint8_t buf[65536];
    while (!stop_now) {
        ssize_t n = d2k_nfq_recv(q, buf, sizeof buf, err, sizeof err);
        if (n == 0) { continue; }
        if (n < 0) { if (n == -2) { continue; } break; }
        d2k_nl_iter it;
        d2k_nl_iter_init(&it, buf, (size_t)n);
        d2k_nl_msg m;
        while (d2k_nl_next(&it, &m)) {
            d2k_nl_pkt p;
            if (d2k_nl_packet(&m, &p) != 0 || !p.have_hdr) { continue; }
            uint32_t verdict = NF_ACCEPT;
            d2k_packet_view view;
            int parsed = p.have_payload && !p.truncated &&
                         d2k_packet_parse(p.payload, p.payload_len, &view);
            /* QUIC: имя лежит в ЗАШИФРОВАННОМ Initial, и настоящая коробка
               достаёт его ровно так же, как мы — ключами, выведенными из
               идентификатора соединения, который лежит открытым текстом
               (RFC 9001 §5.2). Никакой сборки потока здесь не нужно: у
               датаграммы её нет, и весь смысл плеча QUIC в том, чтобы имя
               в собранном коробкой Initial оказалось не тем. */
            if (quic_mode && parsed && view.protocol == 17) {
                const uint8_t *ip = p.payload;
                size_t ihl = view.l4;
                if (view.total > ihl + 8) {
                    const uint8_t *udp = ip + ihl;
                    size_t plen = view.total - ihl - 8;
                    n_seen++;
                    int look = 1;
                    uflow *f = NULL;
                    if (first_only) {
                        f = uflow_of(&view, rd16be(udp + 0), rd16be(udp + 2));
                        if (f) { look = !f->decided; }
                    }
                    char sni[256];
                    int matched = look &&
                                  d2k_quic_is_initial(udp + 8, plen) &&
                                  d2k_quic_sni(udp + 8, plen, sni, sizeof sni) == 0 &&
                                  strcmp(sni, name) == 0;
                    int first_decision = f && !f->decided;
                    if (f) {
                        /* ОСТАТОЧНАЯ БЛОКИРОВКА. Коробка, решившая «это наше
                           имя», закрывает ПОТОК, а не одну датаграмму: иначе
                           повтор Initial по таймеру PTO прошёл бы следом, и
                           блокировка не была бы блокировкой. Решение
                           «не наше» закрывает вопрос навсегда в другую
                           сторону — на это и рассчитана приманка. */
                        if (!f->decided) { f->decided = 1; f->blocked = matched; }
                        matched = f->blocked;
                    }
                    if (matched) {
                        /* A warm first packet gives the UDP observer a real
                           reverse response. The flow is still marked
                           blocked, so every later Initial is censored. This
                           is a lab fixture for the product's rev_seen gate,
                           not a datapath policy. */
                        /* The d2k controller marks its own verification/search
                           probes (45 in the lab). Warm only the user's first
                           Initial; otherwise every probe would be allowed its
                           first packet and the fixture would report CLEAR. */
                        int warm_user = warm_first && first_decision &&
                                        (!p.have_mark || p.mark != probe_mark);
                        if (warm_user) {
                            verdict = NF_ACCEPT;
                            n_pass++;
                        } else {
                            verdict = NF_DROP;
                            n_dropped_name++;
                        }
                    } else if (view.hop_limit <= (uint8_t)hops) {
                        /* Смерть по TTL — это СЕТЬ, а не решение коробки, и
                           она случается независимо от того, смотрела коробка
                           эту датаграмму или уже приняла решение по потоку. */
                        verdict = NF_DROP;
                        n_dropped_ttl++;
                    } else {
                        n_pass++;
                    }
                }
                (void)d2k_nfq_verdict(q, p.id, verdict, err, sizeof err);
                continue;
            }
            if (parsed && view.protocol == 6) {
                const uint8_t *ip = p.payload;
                size_t ihl = view.l4;
                if (view.total >= ihl + 20) {
                    const uint8_t *tcp = ip + ihl;
                    size_t doff = (size_t)(tcp[12] >> 4) * 4;
                    if (doff >= 20 && view.total >= ihl + doff) {
                        n_seen++;
                        flow *f = flow_of(&view, tcp);
                        size_t plen = view.total - ihl - doff;
                        uint32_t seq = (uint32_t)tcp[4] << 24 | (uint32_t)tcp[5] << 16 |
                                       (uint32_t)tcp[6] << 8 | tcp[7];
                        /* Начало потока берётся у SYN, как у настоящей коробки:
                           иначе началом станет первый ПРИШЕДШИЙ кусок, и
                           обратный порядок сегментов обошёл бы сборку даром. */
                        if (f && (tcp[13] & 0x02) && !(tcp[13] & 0x10)) {
                            f->base_seq = seq + 1;
                            f->have_base = 1;
                        }
                        int hit = 0;
                        if (naive) {
                            /* Ни памяти о потоке, ни сборки: решение целиком
                               в этом пакете, как у `-m string`. */
                            hit = plen > 0 &&
                                  packet_has_name(tcp + doff, plen, name);
                        } else {
                            if (f && plen > 0) {
                                place(f, seq, tcp + doff, plen, last_wins);
                                if (!f->blocked && found_name(f, name)) {
                                    f->blocked = 1;
                                }
                            }
                            hit = f && f->blocked;
                        }
                        if (hit) {
                            verdict = NF_DROP;
                            n_dropped_name++;
                        } else if (view.hop_limit <= (uint8_t)hops) {
                            /* Коробка это ВИДЕЛА (сборка уже отравлена), но до
                               сервера пакет не доживёт: расстояние. */
                            verdict = NF_DROP;
                            n_dropped_ttl++;
                        } else {
                            n_pass++;
                        }
                    }
                }
            }
            (void)d2k_nfq_verdict(q, p.id, verdict, err, sizeof err);
        }
    }
    printf("labdpi: пакетов %llu, снято по имени %llu, снято по расстоянию %llu, пропущено %llu\n",
           n_seen, n_dropped_name, n_dropped_ttl, n_pass);
    d2k_nfq_close(q);
    return 0;
}
