/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_quic_repro_budget.c — воспроизведение обрыва QUIC своим запросом
 * мерится бюджетом коробки (поле 04.10, rua.gr в Safari).
 *
 * Коробка рвёт поток после бюджета пакетов (у QUIC 04.10 — 14–17 пакетов
 * сервера), а свой запрос «/» у короткой страницы заканчивался ВНУТРИ
 * бюджета: ответ целиком — «обрыв не воспроизвёлся», d2kc говорил
 * «проходит как есть», пока Safari стоял. Теперь, как у подтверждений
 * задачи 55: запросы на новых потоках той же связи, пока она не перенесёт
 * 2 × бюджет датаграмм (сервер отвечает — не заблокировано) или сервер не
 * замолчит (PING без ответа — обрыв воспроизведён).
 *
 * Стенд на петле: связь d2k_qc с ключами из постоянного секрета (как
 * test_quicconn_fc), «сервер» в своём потоке читает запросы клиента и
 * отвечает по режиму. Проверяется d2k_quic_data_stage — тот же этап, что
 * у прямого запроса поиска. */
#include "quicconn.c"

#include <assert.h>
#include <fcntl.h>
#include <pthread.h>

#include "d2k_quic_arms.h"

static int fails;
#define CHECK(x, m) do { if (!(x)) { printf("FAIL %s (line %d)\n", m, __LINE__); fails++; } \
                         else { printf("ok   %s\n", m); } } while (0)

enum {
    M_SHORT_THEN_SILENT, /* короткие полные ответы, всего 15 пакетов сервера, потом тишина */
    M_MANY,              /* до 200 коротких полных ответов, PING подтверждается */
    M_CUT_LATER,         /* первый ответ целиком (2 пакета), второй встаёт после HEADERS */
    M_ONE_BIG_CUT,       /* один ответ без FIN: 15 пакетов, тишина */
    M_SECOND_451,       /* a later response explicitly refuses access */
    M_NO_HEADERS,        /* first response is valid; later streams contain only DATA */
    M_ALIVE_NO_ANSWER,   /* первый ответ целиком, дальше только подтверждает PING */
    /* ОДНОСТОРОННЕЕ ЗАГЛУШЕНИЕ ИСХОДЯЩЕГО НАПРАВЛЕНИЯ. Первый ответ приходит
       целиком, затем НАШИ пакеты до сервера не доходят: он не отвечает на
       запросы, не подтверждает PING, но продолжает повторять свой последний
       полёт (PTO, RFC 9002 §6.2) — датаграммы идут, новых байт ответа нет.
       Измеренная форма обоих известных цензоров QUIC: TSPU роняет пакеты
       in-path и держит остаточную блокировку 420 с по четвёрке, GFW — 180 с,
       оба ТОЛЬКО в исходящем направлении (FOCI 2026(2) §3; USENIX Sec 25). */
    M_ONEWAY,
    M_BIG_THEN_CUT,      /* first response alone exceeds the packet target */
    M_BIG_TWICE,
    M_LATE_FIN,            /* data now, FIN by itself when the client probes */
    M_CANCEL_WAIT          /* owner cancels on the first PING during the response */
};

typedef struct {
    d2k_qc *srv;
    int mode;
    volatile int stop;
    int sent;       /* пакетов сервера всего */
    int responses;  /* ответов на запросы */
    int requests;   /* запросов клиента (потоки 4k с FIN) */
    int pings;      /* PING клиента */
    int oneway_on;  /* исходящее направление клиента заглушено */
    int dropped;    /* пакетов клиента отброшено «коробкой» */
    uint64_t oneway_sid;
    int fin_offset;
    volatile sig_atomic_t cancel;
} stand;

static void keys(d2k_qc *c) {
    uint8_t secret[32];
    memset(secret, 0x42, sizeof secret);
    assert(d2k_qw_keys_from_secret(c->version, secret, &c->lv[D2K_QW_LEVEL_APP].tx) == 0);
    assert(d2k_qw_keys_from_secret(c->version, secret, &c->lv[D2K_QW_LEVEL_APP].rx) == 0);
}

/* Кадр STREAM: HEADERS (:status 200, QPACK статический индекс 25) и/или
   DATA, смещение off, FIN по признаку. */
static int srv_stream(stand *st, uint64_t sid, uint64_t off, int headers, size_t data, int fin) {
    if (st->mode == M_SHORT_THEN_SILENT && st->sent >= 15) return 0;
    uint8_t body[1200];
    size_t b = 0;
    if (headers) {
        static const uint8_t h[] = {0x01, 0x03, 0x00, 0x00, 0xd9};
        static const uint8_t denied[] = {0x01, 0x08, 0x00, 0x00, 0x5f, 0x09, 0x03, '4', '5', '1'};
        if (st->mode == M_SECOND_451 && st->requests > 1) {
            memcpy(body, denied, sizeof denied); b += sizeof denied;
        } else { memcpy(body, h, sizeof h); b += sizeof h; }
    }
    if (data) {
        body[b++] = 0x00;
        b += d2k_qw_varint_write(body + b, sizeof body - b, data);
        memset(body + b, 'x', data);
        b += data;
    }
    uint8_t fr[1300];
    size_t o = 0;
    fr[o++] = (uint8_t)(0x08 | 0x04 | 0x02 | (fin ? 1 : 0));
    o += d2k_qw_varint_write(fr + o, sizeof fr - o, sid);
    o += d2k_qw_varint_write(fr + o, sizeof fr - o, off);
    o += d2k_qw_varint_write(fr + o, sizeof fr - o, b);
    memcpy(fr + o, body, b);
    o += b;
    char err[160];
    if (send_level(st->srv, D2K_QW_LEVEL_APP, fr, o, 0, err, sizeof err) != 0) return -1;
    st->sent++;
    return (int)b;
}

static void srv_ack(stand *st) {
    /* Молчащий сервер не отвечает и на PING. */
    if (st->mode != M_MANY && st->mode != M_NO_HEADERS && st->mode != M_ALIVE_NO_ANSWER) return;
    level *L = &st->srv->lv[D2K_QW_LEVEL_APP];
    uint8_t ab[32];
    size_t an = build_ack(ab, sizeof ab, L->largest_rx);
    char err[160];
    if (send_level(st->srv, D2K_QW_LEVEL_APP, ab, an, 0, err, sizeof err) == 0) st->sent++;
}

static void srv_request(stand *st, uint64_t sid) {
    st->requests++;
    switch (st->mode) {
    case M_SHORT_THEN_SILENT: {
        /* Три пакета на ответ: HEADERS, DATA, DATA+FIN. */
        int a = srv_stream(st, sid, 0, 1, 0, 0);
        if (a <= 0) return;
        int b = srv_stream(st, sid, (uint64_t)a, 0, 300, 0);
        if (b <= 0) return;
        if (srv_stream(st, sid, (uint64_t)(a + b), 0, 300, 1) > 0) st->responses++;
        break;
    }
    case M_CANCEL_WAIT:
        (void)srv_stream(st, sid, 0, 1, 100, 0);
        break;
    case M_SECOND_451:
        if (st->responses < 200 && srv_stream(st, sid, 0, 1, 200, 1) > 0) st->responses++;
        break;
    case M_NO_HEADERS:
        if (st->responses < 200 && srv_stream(st, sid, 0, st->requests == 1, 200, 1) > 0)
            st->responses++;
        break;
    case M_MANY:
        if (st->responses < 200 && srv_stream(st, sid, 0, 1, 200, 1) > 0) st->responses++;
        break;
    case M_ONEWAY:
        if (st->requests == 1) {
            int a = srv_stream(st, sid, 0, 1, 0, 0);
            if (a > 0 && srv_stream(st, sid, (uint64_t)a, 0, 500, 1) > 0) st->responses++;
        } else if (st->requests == 2) {
            /* Заголовки второго ответа успели пройти, дальше исходящее
               направление заглушено: ответ встал ниже порога, а датаграммы
               сервера продолжают идти. */
            st->oneway_sid = sid;
            if (srv_stream(st, sid, 0, 1, 0, 0) > 0) st->oneway_on = 1;
        }
        break;
    case M_ALIVE_NO_ANSWER:
    case M_CUT_LATER:
        if (st->requests == 1) {
            int a = srv_stream(st, sid, 0, 1, 0, 0);
            if (a > 0 && srv_stream(st, sid, (uint64_t)a, 0, 500, 1) > 0) st->responses++;
        } else if (st->requests == 2 && st->mode == M_CUT_LATER) {
            (void)srv_stream(st, sid, 0, 1, 0, 0); /* HEADERS — и тишина */
        }
        break;
    case M_BIG_THEN_CUT:
    case M_BIG_TWICE:
    case M_LATE_FIN:
        if (st->requests == 1) {
            uint64_t off = 0;
            for (int k = 0; k < 56; k++) {
                int n = srv_stream(st, sid, off, k == 0, 700, k == 55);
                if (n <= 0) return;
                off += (uint64_t)n;
            }
            st->responses++;
        } else if (st->mode == M_LATE_FIN) {
            if (st->requests == 2)
                st->fin_offset = srv_stream(st, sid, 0, 1, 100, 0);
            else if (srv_stream(st, sid, 0, 1, 100, 1) > 0)
                st->responses++; /* bound the old loop and expose the extra request */
        } else if (st->requests == 2) {
            if (srv_stream(st, sid, 0, 1, 100, st->mode == M_BIG_TWICE) > 0 &&
                st->mode == M_BIG_TWICE) st->responses++;
        }
        break;
    case M_ONE_BIG_CUT:
        if (st->requests == 1) {
            uint64_t off = 0;
            for (int k = 0; k < 15; k++) {
                int n = srv_stream(st, sid, off, k == 0, 1000, 0);
                if (n <= 0) break;
                off += (uint64_t)n;
            }
        }
        break;
    }
}

/* Кадры пакета клиента: запросы (поток 4k, FIN) и PING. */
static void srv_frames(stand *st, const uint8_t *p, size_t n) {
    size_t i = 0, w = 0;
    int ping = 0;
    while (i < n) {
        uint64_t t = 0, a = 0, cnt = 0;
        if (d2k_qw_varint_read(p + i, n - i, &t, &w) != 0) return;
        i += w;
        if (t == 0x00) continue;
        if (t == 0x01) { ping = 1; st->pings++; continue; }
        if (t == 0x02 || t == 0x03) {
            for (int k = 0; k < 4; k++) {
                if (d2k_qw_varint_read(p + i, n - i, &a, &w)) return;
                i += w;
                if (k == 2) cnt = a;
            }
            for (uint64_t k = 0; k < 2 * cnt; k++) {
                if (d2k_qw_varint_read(p + i, n - i, &a, &w)) return;
                i += w;
            }
            if (t == 0x03) for (int k = 0; k < 3; k++) {
                if (d2k_qw_varint_read(p + i, n - i, &a, &w)) return;
                i += w;
            }
            continue;
        }
        if (t == 0x10) { if (d2k_qw_varint_read(p + i, n - i, &a, &w)) return; i += w; continue; }
        if (t == 0x11) {
            for (int k = 0; k < 2; k++) {
                if (d2k_qw_varint_read(p + i, n - i, &a, &w)) return;
                i += w;
            }
            continue;
        }
        if (t >= 0x08 && t <= 0x0f) {
            uint64_t sid = 0, off = 0, len = 0;
            if (d2k_qw_varint_read(p + i, n - i, &sid, &w)) return;
            i += w;
            if (t & 0x04) { if (d2k_qw_varint_read(p + i, n - i, &off, &w)) return; i += w; }
            if (t & 0x02) { if (d2k_qw_varint_read(p + i, n - i, &len, &w)) return; i += w; }
            else len = n - i;
            if (len > n - i) return;
            i += (size_t)len;
            /* Повтор запроса (PTO клиента) — тот же поток: отвечаем один раз. */
            if ((sid & 0x03) == 0 && (t & 0x01) && sid / 4 + 1 > (uint64_t)st->requests)
                srv_request(st, sid);
            continue;
        }
        return;
    }
    if (ping && st->mode == M_CANCEL_WAIT)
        __atomic_store_n(&st->cancel, 1, __ATOMIC_RELAXED);
    if (ping && st->fin_offset > 0) {
        /* PING follows a full RTO with no new bytes. Complete stream 4
           within its own response deadline, without an artificial sleep. */
        if (srv_stream(st, 4, (uint64_t)st->fin_offset, 0, 0, 1) == 0)
            st->responses++;
        st->fin_offset = 0;
    }
    if (ping) srv_ack(st);
}

static void *srv_run(void *arg) {
    stand *st = arg;
    level *L = &st->srv->lv[D2K_QW_LEVEL_APP];
    while (!st->stop) {
        uint8_t pk[DGRAM_IN];
        ssize_t n = recv(st->srv->fd, pk, sizeof pk, 0);
        if (n <= 0) continue;
        d2k_qw_hdr h;
        if (d2k_qw_hdr_parse(pk, (size_t)n, 8, &h) != 0 || h.long_hdr) continue;
        uint8_t plain[DGRAM_IN];
        size_t plen = 0;
        uint64_t pn = 0;
        if (d2k_qw_open(&L->rx, &h, pk, L->have_rx ? L->largest_rx : 0, plain, &plen, &pn) != 0)
            continue;
        if (!L->have_rx || pn > L->largest_rx) L->largest_rx = pn;
        L->have_rx = 1;
        if (st->oneway_on) {
            /* «Коробка» роняет пакет клиента по дороге к серверу. Сервер его
               НЕ ВИДИТ: ни ответа, ни подтверждения. Повтор последнего полёта
               по таймеру PTO идёт как ни в чём не бывало — для клиента это
               выглядит живым сервером, хотя до него уже ничего не доходит. */
            st->dropped++;
            for (int k = 0; k < 15; k++) {
                if (srv_stream(st, st->oneway_sid, 0, 1, 0, 0) <= 0) break;
            }
            continue;
        }
        srv_frames(st, plain, plen);
    }
    return NULL;
}

static d2k_quic_arm_data run(int mode, unsigned budget_pk, stand *out) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(s, (struct sockaddr *)&a, sizeof a) == 0);
    socklen_t len = sizeof a;
    assert(getsockname(s, (struct sockaddr *)&a, &len) == 0);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    struct sockaddr_in ca;
    socklen_t cl = sizeof ca;
    assert(getsockname(fd, (struct sockaddr *)&ca, &cl) == 0);
    assert(connect(s, (struct sockaddr *)&ca, cl) == 0);
    struct timeval tv = {0, 50000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    d2k_qc *c = calloc(1, sizeof *c);
    d2k_qc *srv = calloc(1, sizeof *srv);
    assert(c && srv);
    c->fd = fd; c->peer_name = -1; c->version = D2K_QW_V1;
    c->dcid_len = 8; memset(c->dcid, 0x5a, 8);
    c->scid_len = 8; memset(c->scid, 0x77, 8);
    srv->fd = s; srv->version = D2K_QW_V1;
    srv->dcid_len = 8; memset(srv->dcid, 0x77, 8);
    keys(c); keys(srv);

    stand st;
    memset(&st, 0, sizeof st);
    st.srv = srv;
    st.mode = mode;
    pthread_t th;
    assert(pthread_create(&th, NULL, srv_run, &st) == 0);

    d2k_quic_arm_data d;
    memset(&d, 0, sizeof d);
    if (mode == M_CANCEL_WAIT) d2k_quic_set_cancel(&st.cancel);
    d2k_quic_data_stage(c, "repro.example", "/", 1, budget_pk, 300, &d);
    if (mode == M_CANCEL_WAIT) d2k_quic_set_cancel(NULL);
    st.stop = 1;
    pthread_join(th, NULL);
    d2k_qc_close(c);
    close(s);
    free(srv);
    if (out) *out = st;
    printf("     режим %d: %s (сервер: %d пакетов, %d ответов, %d запросов, %d PING)\n",
           mode, d.reason, st.sent, st.responses, st.requests, st.pings);
    return d;
}

int main(void) {
    stand st;
    d2k_quic_arm_data d;

    /* Поле 04.10: короткие полные ответы, но после 15 пакетов сервер молчит.
       Один запрос «/» кончался целиком внутри бюджета — «не воспроизвёлся». */
    d = run(M_SHORT_THEN_SILENT, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT,
          "15 пакетов сервера и тишина: обрыв воспроизведён, хотя первый ответ пришёл целиком");
    CHECK(st.requests >= 2, "после полного короткого ответа ушёл следующий запрос на новом потоке");
    /* «Сервер молчит» доказывается PING: он обязан дойти до сервера.
       Прежде пакет из одного PING не запечатывался (номер 1 байт + тело
       1 байт короче образца защиты заголовка, RFC 9001 §5.4.2) и молча не
       уходил — «два PING без ответа» было просто тишиной. */
    CHECK(st.pings >= 2, "PING тишины дошёл до сервера");

    /* Сервер отвечает на каждый запрос: связь переносит 2 × бюджет — не заблокировано. */
    d = run(M_MANY, 25, &st);
    CHECK(d.verdict == D2K_QAD_PASS, "сервер отвечает на каждый запрос: бюджет пройден, не обрыв");
    CHECK(st.requests >= 2 && st.responses < 200,
          "бюджет пройден повторами, без лишних запросов сверх 2 × бюджет");

    /* Первый запрос целиком, второй встаёт: прежде — «приходит целиком». */
    d = run(M_CUT_LATER, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT, "первый ответ целиком, второй встал: обрыв воспроизведён");
    CHECK(st.requests == 2, "второй запрос ушёл новым потоком той же связи");

    /* Один большой ответ без FIN, тишина: обрыв и прежде, и теперь. */
    d = run(M_ONE_BIG_CUT, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT, "большой ответ встал на 15 пакетах: обрыв");
    CHECK(st.pings >= 2, "PING тишины дошёл до сервера (один большой ответ)");

    d = run(M_ONE_BIG_CUT, 4, &st);
    CHECK(d.verdict == D2K_QAD_CUT && st.requests == 1 && d.packets > d.need,
          "порог пройден внутри первого ответа, до FIN связь замолчала");
    d = run(M_BIG_THEN_CUT, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT && st.requests == 2 && st.responses == 1,
          "первый ответ превысил 50 датаграмм, второй встал после заголовков");
    d = run(M_BIG_TWICE, 25, &st);
    CHECK(d.verdict == D2K_QAD_PASS && st.requests == 2 && st.responses == 2,
          "полный второй ответ на той же связи подтверждает передачу");
    d = run(M_LATE_FIN, 25, &st);
    CHECK(d.verdict == D2K_QAD_PASS && d.packets >= 50 && st.pings > 0 &&
          st.requests == 2 && st.responses == 2,
          "отдельный FIN после PING завершает второй ответ без третьего запроса");
    d = run(M_CANCEL_WAIT, 25, &st);
    CHECK(st.cancel && st.pings == 1 && st.requests == 1 && d.verdict == D2K_QAD_NOT_RUN,
          "отмена при чтении HTTP/3 завершает замер до второго PING без вердикта обрыва");

    /* Сервер жив (подтверждает PING), но на второй запрос не отвечает —
       это не обрыв: «не измерено». Отличает обрыв от медленного сервера
       именно PING, дошедший до провода. */
    d = run(M_ALIVE_NO_ANSWER, 25, &st);
    CHECK(d.verdict == D2K_QAD_NOT_RUN && st.pings >= 1,
          "сервер жив и подтверждает PING, ответа нет: не обрыв, не измерено");

    d = run(M_SECOND_451, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT && st.requests == 2,
          "second stream HTTP 451 stops the experiment as a refusal");

    d = run(M_NO_HEADERS, 25, &st);
    CHECK(d.verdict != D2K_QAD_PASS && st.requests == 2,
          "second stream without HEADERS cannot inherit the first HTTP status");

    /* ОДНОСТОРОННЕЕ ЗАГЛУШЕНИЕ. Сервер шлёт датаграммы без остановки, но ни
       одного нашего пакета не подтверждает: наши пакеты до него не доходят.
       Прежде это засчитывалось обходом — поток «пронёс 2 × бюджет датаграмм
       при живом сервере», хотя датаграммы были повторами одного и того же
       полёта, а ответ не вырос ни на байт. */
    d = run(M_ONEWAY, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT,
          "сервер шлёт, наших пакетов не подтверждает: обрыв, а не пройденный бюджет");
    CHECK(d.oneway == 1, "направление обрыва измерено: заглушено наше исходящее");
    CHECK(st.dropped >= 2, "клиент продолжал спрашивать, его пакеты роняла «коробка»");
    /* Тишина в обе стороны направления не называет: обрыв остаётся обрывом,
       но выдумывать для него направление нельзя. */
    d = run(M_ONE_BIG_CUT, 25, &st);
    CHECK(d.verdict == D2K_QAD_CUT && d.oneway == 0,
          "обрыв тишиной: направление не измерено и не выдумано");

    /* Без запрошенного воспроизведения — прежнее правило: один полный ответ засчитан. */
    d = run(M_CUT_LATER, 0, &st);
    CHECK(d.verdict == D2K_QAD_PASS && st.requests == 1,
          "без бюджета один полный ответ засчитывается, как прежде");

    if (!fails) puts("test_quic_repro_budget: all passed");
    return fails != 0;
}
