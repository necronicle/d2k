/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_quicconn_rtx.c — повтор прикладной посылки переживает короткие чтения.
 *
 * Задача 42 (основание — задача 33): проверка читает ответ кусками по 200 мс,
 * а таймер повтора (300 мс) заводился заново в каждом вызове
 * d2k_qc_stream_recv. Срок не наступал никогда, и запрос HTTP/3 ни разу не
 * переотправлялся (подтверждено трассой). Состояние таймера обязано жить в
 * соединении. Соединение собирается прямо здесь, на петле, с ключами из
 * постоянного секрета: проверяется счёт датаграмм, а не разбор у сервера. */
#define _DEFAULT_SOURCE 1
#include <sys/socket.h>
#include <errno.h>

#ifdef SO_NOSIGPIPE
static int fail_socket_property;
static int property_fd = -1;
static int test_setsockopt(int fd, int level, int option, const void *value, socklen_t len) {
    if (fail_socket_property && level == SOL_SOCKET && option == SO_NOSIGPIPE) {
        property_fd = fd;
        errno = ENOPROTOOPT;
        return -1;
    }
    return setsockopt(fd, level, option, value, len);
}
#define setsockopt test_setsockopt
#endif
#include "quicconn.c"
#ifdef SO_NOSIGPIPE
#undef setsockopt
#endif

#include <assert.h>
#include <fcntl.h>

static int fails;
#define CHECK(x, m) do { if (!(x)) { fprintf(stderr, "quicconn_rtx: %s\n", m); fails++; } } while (0)

static size_t drain(int fd) {
    uint8_t b[2048];
    size_t n = 0;
    while (recv(fd, b, sizeof b, 0) > 0) { n++; }
    return n;
}

static d2k_qc *app_conn(int *server) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    assert(s >= 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(s, (struct sockaddr *)&a, sizeof a) == 0);
    socklen_t len = sizeof a;
    assert(getsockname(s, (struct sockaddr *)&a, &len) == 0);
    assert(fcntl(s, F_SETFL, O_NONBLOCK) == 0);
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    assert(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    d2k_qc *c = calloc(1, sizeof *c);
    assert(c);
    c->fd = fd;
    c->peer_name = -1;
    c->version = D2K_QW_V1;
    c->dcid_len = 8;
    memset(c->dcid, 0x5a, c->dcid_len);
    uint8_t secret[32];
    memset(secret, 0x42, sizeof secret);
    assert(d2k_qw_keys_from_secret(c->version, secret, &c->lv[D2K_QW_LEVEL_APP].tx) == 0);
    assert(d2k_qw_keys_from_secret(c->version, secret, &c->lv[D2K_QW_LEVEL_APP].rx) == 0);
    *server = s;
    return c;
}

static void test_initial_retransmission(void) {
    int server = -1;
    d2k_qc *fixture = app_conn(&server);
    int fd = dup(fixture->fd);
    assert(fd >= 0);
    d2k_qc_close(fixture);
    struct sockaddr_in address;
    socklen_t size = sizeof address;
    assert(getsockname(server, (struct sockaddr *)&address, &size) == 0);
    d2k_quic_form form = {2, 1200, 1490};
    d2k_qc_opts o = {.ip = "127.0.0.1", .port = ntohs(address.sin_port),
        .sni = "example.org", .alpn = "h3", .deadline_ms = 650,
        .use_fd = fd, .form = &form};
    d2k_qc *c = NULL;
    char err[200];
    CHECK(d2k_qc_connect(&o, &c, err, sizeof err) != 0 && !c,
          "silent server must not complete the handshake");
    uint8_t packet[2048];
    ssize_t n;
    int seen = 0;
    while ((n = recv(server, packet, sizeof packet, 0)) > 0) {
        CHECK(n == 1200, "PTO must keep the original Initial datagram size");
        seen++;
    }
    CHECK(seen == 4, "PTO must resend both fragments of the split ClientHello");
    close(server);
}

int main(void) {
    test_initial_retransmission();
    {
        int fd;
        d2k_qc *qc = app_conn(&fd);
        char msg[160] = {0};
        const uint8_t early[] = {FR_CONN_CLOSE_Q, 0x41, 0x28, 0, 0};
        const uint8_t required[] = {FR_CONN_CLOSE_Q, 0x41, 0x74, 0, 0};
        int ignored, meaningful;
        (void)frames_in(qc, D2K_QW_LEVEL_INITIAL, early, sizeof early,
                        msg, sizeof msg, &ignored, &meaningful);
        CHECK(!qc->closed && !qc->cert_required && qc->initial_closes == 1 &&
              qc->initial_close_code == 296, "Initial close is diagnostic only");
        CHECK(frames_in(qc, D2K_QW_LEVEL_HANDSHAKE, required, sizeof required,
                        msg, sizeof msg, &ignored, &meaningful) < 0 &&
              strstr(msg, "certificate_required"), "TLS certificate_required is explicit");
        d2k_qc_close(qc);
        close(fd);
    }
    char err[200];
#ifdef SO_NOSIGPIPE
    /* A local socket setup failure must not become a measured network failure.
       Exercise owned and supplied descriptors; neither may survive the error. */
    for (int supplied = 0; supplied < 2; supplied++) {
        d2k_qc_opts o = {0};
        o.ip = "127.0.0.1"; o.port = 1; o.sni = "example.org";
        o.alpn = "h3"; o.deadline_ms = 20;
        o.use_fd = supplied ? socket(AF_INET, SOCK_DGRAM, 0) : -1;
        d2k_qc *failed = NULL;
        fail_socket_property = 1;
        int rc = d2k_qc_connect(&o, &failed, err, sizeof err);
        fail_socket_property = 0;
        CHECK(rc == -2 && failed == NULL, "socket property failure is local");
        CHECK(strstr(err, "SO_NOSIGPIPE") != NULL, "local failure retains cause");
        CHECK(fcntl(property_fd, F_GETFD) == -1 && errno == EBADF,
              "failed descriptor closed");
    }
#endif
    uint8_t buf[256];
    uint64_t sid = 0;
    static const uint8_t req[] = {0x01, 0x02, 0x03};

    /* Чтение кусками по 200 мс, как в verify.c: за 1,2 с запрос обязан уйти
       повторно (сроки 300 и 900 мс от отправки). */
    int server = -1;
    d2k_qc *c = app_conn(&server);
    CHECK(d2k_qc_stream_send(c, 0, req, sizeof req, 1, err, sizeof err) == 0, "request sent");
    for (int i = 0; i < 6; i++) {
        CHECK(d2k_qc_stream_recv(c, &sid, buf, sizeof buf, 200, err, sizeof err) == 0,
              "silent server: nothing to read");
    }
    size_t sliced = drain(server);
    CHECK(sliced >= 3, "200 ms read slices must not reset the request retransmit timer");
    d2k_qc_close(c);
    close(server);

    /* Одно длинное чтение — прежнее поведение сохраняется. */
    c = app_conn(&server);
    CHECK(d2k_qc_stream_send(c, 0, req, sizeof req, 1, err, sizeof err) == 0, "request sent");
    (void)d2k_qc_stream_recv(c, &sid, buf, sizeof buf, 1200, err, sizeof err);
    size_t whole = drain(server);
    CHECK(whole >= 3 && whole <= 4, "one long read retransmits on the same schedule");

    /* Повторов не больше трёх на посылку, сколько ни читай. */
    for (int i = 0; i < 25; i++) {
        (void)d2k_qc_stream_recv(c, &sid, buf, sizeof buf, 200, err, sizeof err);
    }
    CHECK(whole + drain(server) <= 4, "at most three retransmits of one request");
    d2k_qc_close(c);
    close(server);

    /* Финальное ревью core, M7 (RFC 9000 §17.2.5.2): второй или
       недействительный Retry клиент ОТБРАСЫВАЕТ, а не рвёт соединение.
       Наш DCID виден на пути, и поздний поддельный Retry иначе обрывал
       проверку раньше срока. */
    for (int mode = 0; mode < 4; mode++) {
        c = app_conn(&server);
        c->scid_len = 8; memset(c->scid, 0x11, 8);
        c->odcid_len = 8; memset(c->odcid, 0x22, 8);
        memcpy(c->dcid, c->odcid, 8); c->dcid_len = 8;
        if (mode == 1) c->retry_count = 1;       /* Retry уже был */
        if (mode == 3) c->peer_cid_fixed = 1;    /* сервер уже ответил пакетом */
        static const uint8_t rscid[8] = {9, 9, 9, 9, 9, 9, 9, 9};
        uint8_t rb[256];
        size_t rl = d2k_qw_retry_build(rb, sizeof rb, D2K_QW_V1, c->odcid, 8,
                                       c->scid, 8, rscid, sizeof rscid,
                                       (const uint8_t *)"tok", 3);
        CHECK(rl > 0, "retry fixture");
        if (mode == 2) rb[rl - 1] ^= 1;          /* испорченный тег */
        struct sockaddr_in ca; socklen_t cl = sizeof ca;
        assert(getsockname(c->fd, (struct sockaddr *)&ca, &cl) == 0);
        CHECK(sendto(server, rb, rl, 0, (struct sockaddr *)&ca, cl) == (ssize_t)rl, "retry sent");
        int r = recv_dgram(c, 500, err, sizeof err);
        if (mode == 0) {
            CHECK(r == 2 && c->retry_pending == 1, "first valid Retry is taken");
        } else {
            CHECK(r == 0, "second/invalid/late Retry is discarded, not a connection failure");
            CHECK(c->retry_pending == 0 && c->dcid[0] == 0x22,
                  "discarded Retry changes nothing in the connection");
        }
        d2k_qc_close(c);
        close(server);
    }

    /* ФОРМА КЛИЕНТА У СОБСТВЕННОГО КЛИЕНТА (задача 66). План подтверждается
       приветствием того же вида, каким ходит человек: у Chrome с ML-KEM это
       два Initial по 1200 байт. Своё минимальное приветствие в одной
       датаграмме — другой вопрос к коробке, и «подтверждено» досталось бы
       зонду, а не клиенту. */
    {
        int server = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(server >= 0 && bind(server, (struct sockaddr *)&a, sizeof a) == 0);
        socklen_t al = sizeof a;
        assert(getsockname(server, (struct sockaddr *)&a, &al) == 0);
        assert(fcntl(server, F_SETFL, O_NONBLOCK) == 0);

        d2k_quic_form form = {2, 1200, 2100};
        d2k_qc_opts o;
        memset(&o, 0, sizeof o);
        o.ip = "127.0.0.1";
        o.port = ntohs(a.sin_port);
        o.sni = "rutracker.org";
        o.alpn = "h3";
        struct d2k_qc_timeout timeout = {0};
        o.silent_timeout = &timeout;
        o.deadline_ms = 50;
        o.form = &form;
        d2k_qc *c = NULL;
        char err[256] = {0};
        (void)d2k_qc_connect(&o, &c, err, sizeof err); /* сервера нет: важен первый полёт */
        CHECK(timeout.family==4 && timeout.port && timeout.addr[0]==127, "silent UDP socket missing");
        uint8_t got[2048];
        size_t seen = 0, lens[4] = {0};
        for (;;) {
            ssize_t n = recv(server, got, sizeof got, 0);
            if (n <= 0) { break; }
            if (seen < 4) { lens[seen] = (size_t)n; }
            seen++;
        }
        CHECK(seen == 2, "первый полёт ушёл не двумя датаграммами");
        CHECK(lens[0] == 1200 && lens[1] == 1200, "датаграммы полёта не той длины");
        if (c) { d2k_qc_close(c); }
        close(server);
    }

    /* Initial с одним CONNECTION_CLOSE не существует для соединения: его
       ключи выводит любой на пути, поэтому ни SCID, ни счётчики пакета
       такого Initial не меняют состояние, а следующий настоящий Retry
       по-прежнему принимается. */
    {
        int server = -1;
        d2k_qc *c = app_conn(&server);
        c->scid_len = 8; memset(c->scid, 0x11, 8);
        c->odcid_len = 8; memset(c->odcid, 0x22, 8);
        memcpy(c->dcid, c->odcid, 8); c->dcid_len = 8;
        uint8_t sec[32];
        CHECK(d2k_qw_initial_secret(c->version, c->odcid, 8, D2K_QW_SERVER, sec) == 0,
              "server initial secret");
        CHECK(d2k_qw_keys_from_secret(c->version, sec,
              &c->lv[D2K_QW_LEVEL_INITIAL].rx) == 0, "client initial rx keys");
        d2k_qc srv;
        memset(&srv, 0, sizeof srv);
        srv.version = c->version;
        memcpy(srv.dcid, c->scid, 8); srv.dcid_len = 8;
        static const uint8_t sscid[8] = {0x77,0x77,0x77,0x77,0x77,0x77,0x77,0x77};
        memcpy(srv.scid, sscid, 8); srv.scid_len = 8;
        srv.lv[D2K_QW_LEVEL_INITIAL].tx = c->lv[D2K_QW_LEVEL_INITIAL].rx;
        uint8_t frame[4] = {FR_CONN_CLOSE_Q, 0, 0, 0};
        uint8_t pkt[1300];
        char e[200];
        size_t n = seal_level(&srv, D2K_QW_LEVEL_INITIAL, frame, sizeof frame,
                              1200, pkt, sizeof pkt, e, sizeof e);
        CHECK(n >= 1200, "fake Initial with CONNECTION_CLOSE sealed");
        struct sockaddr_in ca; socklen_t cl = sizeof ca;
        assert(getsockname(c->fd, (struct sockaddr *)&ca, &cl) == 0);
        CHECK(sendto(server, pkt, n, 0, (struct sockaddr *)&ca, cl) == (ssize_t)n,
              "fake Initial sent");
        CHECK(recv_dgram(c, 500, e, sizeof e) == 0,
              "ignored Initial CONNECTION_CLOSE is not a received packet");
        CHECK(!c->peer_cid_fixed && c->lv[D2K_QW_LEVEL_INITIAL].rx_pkts == 0 &&
              !c->lv[D2K_QW_LEVEL_INITIAL].ack_due,
              "ignored Initial CONNECTION_CLOSE leaves no state");
        CHECK(c->dcid_len == 8 && c->dcid[0] == 0x22,
              "ignored Initial CONNECTION_CLOSE keeps DCID");
        uint8_t rb[256];
        size_t rl = d2k_qw_retry_build(rb, sizeof rb, D2K_QW_V1,
                                       c->odcid, 8, c->scid, 8,
                                       sscid, sizeof sscid,
                                       (const uint8_t *)"tok", 3);
        CHECK(rl > 0, "retry fixture after fake close");
        CHECK(sendto(server, rb, rl, 0, (struct sockaddr *)&ca, cl) == (ssize_t)rl,
              "valid Retry sent after fake close");
        CHECK(recv_dgram(c, 500, e, sizeof e) == 2 && c->retry_pending == 1,
              "valid Retry after ignored Initial CONNECTION_CLOSE is taken");
        d2k_qc_close(c);
        close(server);
    }

    if (!fails) { puts("QUIC: request retransmit timer survives sliced reads"); }
    return fails != 0;
}
