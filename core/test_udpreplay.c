/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_udpreplay.c — вопрос к UDP-потоку чужого протокола.
 *
 * Утверждается ровно то, что обещает шапка d2k_udpreplay.h: ответ считается
 * ответом при ЛЮБЫХ непустых байтах (чужой протокол не разбирается), тишина
 * объявляется только когда все повторы ушли, отказ метки — это не тишина, а
 * несостоявшийся вопрос, а байты на провод уходят те же, что дал клиент.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "d2k_meas.h"
#include "d2k_udpreplay.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

/* Байты «чужого» рукопожатия: не QUIC, не STUN, не TLS — ровно тот случай,
   ради которого вопрос и заведён. */
static const uint8_t WARPISH[] = {0x01, 0x00, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef,
                                  0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
static const uint8_t REPLY[] = {0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb};

typedef struct {
    int fd;
    int mode;      /* 0 — тишина, 1 — ответ на каждый пришедший пакет */
    int received;
    int len_ok;    /* байты пришли в точности как у клиента */
} server;

static void *serve(void *arg) {
    server *s = arg;
    for (int i = 0; i < 4; i++) {
        struct pollfd p = {s->fd, POLLIN, 0};
        if (poll(&p, 1, 500) <= 0) { return NULL; }
        uint8_t buf[128];
        struct sockaddr_storage peer;
        socklen_t npeer = sizeof peer;
        ssize_t n = recvfrom(s->fd, buf, sizeof buf, 0, (void *)&peer, &npeer);
        if (n < 0) { return NULL; }
        s->received++;
        s->len_ok = (n == (ssize_t)sizeof WARPISH && !memcmp(buf, WARPISH, sizeof WARPISH));
        if (s->mode == 1) { sendto(s->fd, REPLY, sizeof REPLY, 0, (void *)&peer, npeer); }
    }
    return NULL;
}

static int mark_fail(int fd, uint32_t mark) { (void)fd; (void)mark; errno = EPERM; return -1; }

static int start_server(int *fd_out, struct sockaddr_in *addr_out, uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001u); /* 127.0.0.1 */
    a.sin_port = 0;
    if (bind(fd, (void *)&a, sizeof a)) { close(fd); return -1; }
    socklen_t len = sizeof a;
    if (getsockname(fd, (void *)&a, &len)) { close(fd); return -1; }
    *fd_out = fd;
    *addr_out = a;
    *port_out = ntohs(a.sin_port);
    return 0;
}

static void run(int mode) {
    d2k_udp_port_forget_all();
    int fd;
    struct sockaddr_in addr;
    uint16_t port;
    if (start_server(&fd, &addr, &port)) { CHECK(0, "server socket"); return; }
    (void)addr;
    server srv = {fd, mode, 0, 0};
    pthread_t th;
    pthread_create(&th, NULL, serve, &srv);
    d2k_udpreplay_opt opt;
    memset(&opt, 0, sizeof opt);
    opt.ip = "127.0.0.1";
    opt.port = port;
    opt.bytes = WARPISH;
    opt.len = sizeof WARPISH;
    opt.wait_ms = 300;
    opt.repeats = 3;
    opt.gap_ms = 10;
    d2k_udpreplay_res r = d2k_udpreplay(&opt);
    pthread_join(th, NULL);
    close(fd);
    if (mode == 1) {
        CHECK(r.status == D2K_UDPREPLAY_ANSWERED, "ответ на байты клиента обязан считаться ответом");
        CHECK(r.answered == 1, "вопрос кончается на первом ответе");
        CHECK(r.reply_len == sizeof REPLY, "длина ответа названа как есть");
        CHECK(r.attempted == 1, "после ответа повторы не нужны");
    } else {
        CHECK(r.status == D2K_UDPREPLAY_SILENT, "тишина на все повторы — это SILENT");
        CHECK(r.attempted == 3, "тишина объявляется только после всех повторов");
    }
    CHECK(srv.received > 0, "до сервера дошло");
    CHECK(srv.len_ok, "на провод ушли ровно байты клиента");
}

static void run_bad_input(void) {
    d2k_udpreplay_opt opt;
    memset(&opt, 0, sizeof opt);
    opt.ip = "127.0.0.1";
    opt.port = 9;
    opt.wait_ms = 50;
    d2k_udpreplay_res r = d2k_udpreplay(&opt);
    CHECK(r.status == D2K_UDPREPLAY_NOTASK, "без байт вопроса нет");
    r = d2k_udpreplay(NULL);
    CHECK(r.status == D2K_UDPREPLAY_NOTASK, "без входа вопроса нет");
}

static void run_refused_mark(void) {
    d2k_udp_port_forget_all();
    int fd;
    struct sockaddr_in addr;
    uint16_t port;
    if (start_server(&fd, &addr, &port)) { CHECK(0, "server socket"); return; }
    server srv = {fd, 0, 0, 0};
    pthread_t th;
    pthread_create(&th, NULL, serve, &srv);
    d2k_udpreplay_opt opt;
    memset(&opt, 0, sizeof opt);
    opt.ip = "127.0.0.1";
    opt.port = port;
    opt.bytes = WARPISH;
    opt.len = sizeof WARPISH;
    opt.mark = 0x2f;
    opt.wait_ms = 100;
    opt.repeats = 1;
    d2k_mark_hook = mark_fail;
    d2k_udpreplay_res r = d2k_udpreplay(&opt);
    d2k_mark_hook = NULL;
    pthread_join(th, NULL);
    close(fd);
    CHECK(r.status == D2K_UDPREPLAY_NOSOCK, "отказ метки — несостоявшийся вопрос, а не тишина");
    CHECK(r.err == EPERM, "причина отказа метки названа");
    CHECK(r.attempted == 0, "при отказе метки на провод не ушло ничего");
}

int main(void) {
    run(1);
    run(0);
    run_bad_input();
    run_refused_mark();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("вопрос к чужому UDP: все проверки прошли\n");
    return 0;
}
