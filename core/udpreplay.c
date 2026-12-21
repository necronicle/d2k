/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* udpreplay.c — вопрос к UDP-потоку, протокол которого движку неизвестен.
 * Почему вопрос именно такой (те же байты, что у клиента) и что считается
 * ответом — в шапке d2k_udpreplay.h. Здесь только сокет и счёт.
 *
 * ПОЧЕМУ НЕ d2k_meas_once. Тот прибор строит сокет один раз на всю серию и
 * держит непомеченный путь для TCP; здесь нужен СВЕЖИЙ местный порт на каждый
 * повтор (остаточная блокировка четвёрки, D2K_UDP_RESIDUAL_MS) и отказ метки,
 * отличимый от тишины. Тянуть в meas.c флаги ради одного вызова — менять
 * прибор, которым меряют всё остальное; свой маленький сокетный круг дешевле и
 * ничего в общем приборе не задевает.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "d2k_meas.h"
#include "d2k_udpreplay.h"

static uint64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) { return 0; }
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* Один повтор: свой сокет, свой местный порт, те же байты.
 * Возврат: 1 — ответ есть, 0 — тишина, 2 — порт оказался нашим же (на провод
 * не ушло НИЧЕГО), -1 — вопрос не состоялся (err в *err). Три исхода, а не
 * два: «не отправляли» и «отправили, ответа нет» — разные вещи, и слить их
 * значило бы объявить тишину там, где вопроса не было. */
static int once(const d2k_udpreplay_opt *opt, const struct sockaddr_storage *peer,
                socklen_t peer_len, int af, int *marked, size_t *reply_len, int *err) {
    int fd = socket(af, SOCK_DGRAM, 0);
    if (fd < 0) { *err = errno; return -1; }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { *err = errno; close(fd); return -1; }
    if (opt->mark) {
        if (d2k_mark_hook(fd, opt->mark)) { *err = errno; close(fd); return -1; }
    }
    if (connect(fd, (const void *)peer, peer_len)) { *err = errno; close(fd); return -1; }
    /* Порт уже выдан ядром — теперь проверяем, что он не наш недавний. */
    if (d2k_udp_port_claim(fd) != 0) {
        /* Порт наш же: закрывать не сразу — иначе ядро выдаст его же снова.
           Ждём следующего повтора, а не подсовываем отравленную четвёрку. */
        close(fd);
        return 2;
    }
    if (opt->mark) { *marked = 1; }
    ssize_t sent;
    do { sent = send(fd, opt->bytes, opt->len, 0); } while (sent < 0 && errno == EINTR);
    if (sent != (ssize_t)opt->len) { *err = sent < 0 ? errno : EIO; close(fd); return -1; }
    uint64_t start = now_ms();
    int out = 0;
    while (now_ms() - start < opt->wait_ms) {
        struct pollfd p = {fd, POLLIN, 0};
        int rc = poll(&p, 1, (int)(opt->wait_ms - (now_ms() - start)));
        if (rc == 0) { break; }
        if (rc < 0 && errno == EINTR) { continue; }
        if (rc < 0) { *err = errno; out = -1; break; }
        uint8_t buf[2048];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) { continue; }
        if (n < 0) { *err = errno; out = -1; break; }
        /* Непустой ответ — уже ответ: разбирать чужой протокол незачем. */
        if (d2k_accept_any(buf, (size_t)n)) { *reply_len = (size_t)n; out = 1; break; }
    }
    close(fd);
    return out;
}

d2k_udpreplay_res d2k_udpreplay(const d2k_udpreplay_opt *opt) {
    d2k_udpreplay_res r;
    memset(&r, 0, sizeof r);
    r.status = D2K_UDPREPLAY_NOTASK;
    uint64_t start = now_ms();
    if (!opt || !opt->ip || !opt->port || !opt->bytes || opt->len == 0) {
        r.elapsed_ms = (uint32_t)(now_ms() - start);
        return r;
    }
    struct sockaddr_storage peer;
    memset(&peer, 0, sizeof peer);
    struct sockaddr_in *v4 = (void *)&peer;
    struct sockaddr_in6 *v6 = (void *)&peer;
    socklen_t peer_len;
    int af;
    if (inet_pton(AF_INET, opt->ip, &v4->sin_addr) == 1) {
        af = AF_INET; v4->sin_family = af; v4->sin_port = htons(opt->port); peer_len = sizeof *v4;
    } else if (inet_pton(AF_INET6, opt->ip, &v6->sin6_addr) == 1) {
        af = AF_INET6; v6->sin6_family = af; v6->sin6_port = htons(opt->port); peer_len = sizeof *v6;
    } else {
        r.elapsed_ms = (uint32_t)(now_ms() - start);
        return r;
    }
    int repeats = opt->repeats > 0 ? opt->repeats : 3;
    /* Тишина объявляется только тогда, когда все повторы действительно ушли. */
    int all_sent = 1;
    for (int i = 0; i < repeats; i++) {
        if (opt->stop && *opt->stop) { all_sent = 0; break; }
        int err = 0, marked = 0;
        size_t reply = 0;
        int rc = once(opt, &peer, peer_len, af, &marked, &reply, &err);
        if (rc < 0) { all_sent = 0; r.err = err; r.status = D2K_UDPREPLAY_NOSOCK; break; }
        if (rc == 2) {
            /* Порт оказался нашим же: отправки не было, повтор не засчитываем. */
            continue;
        }
        r.attempted++;
        if (opt->mark && !marked) { r.marked = 0; }
        else if (opt->mark) { r.marked = 1; }
        if (rc == 1) {
            r.answered++;
            if (!r.reply_len) { r.reply_len = reply; }
            r.status = D2K_UDPREPLAY_ANSWERED;
            break;
        }
        if (i + 1 < repeats && opt->gap_ms) {
            uint64_t gap_start = now_ms();
            while (now_ms() - gap_start < opt->gap_ms) {
                if (opt->stop && *opt->stop) { all_sent = 0; break; }
                struct timespec ts = {0, 2 * 1000 * 1000};
                nanosleep(&ts, NULL);
            }
        }
        if (!all_sent) { break; }
    }
    if (r.status != D2K_UDPREPLAY_ANSWERED && r.status != D2K_UDPREPLAY_NOSOCK) {
        /* Все запланированные повторы ушли, ответа нет. Оборванный *stop или
           нехватка повторов тишиной не считаются: вопрос не досказан. */
        if (all_sent && r.attempted == repeats) r.status = D2K_UDPREPLAY_SILENT;
        else { r.status = D2K_UDPREPLAY_NOSOCK; if (!r.err) r.err = ECANCELED; }
    }
    if (r.status == D2K_UDPREPLAY_ANSWERED && opt->mark && !r.marked) {
        /* Метка встала не на всех отправках: ответ есть, но чей он — не
           доказано. Вердикт по такому опыту не выносится. */
        r.status = D2K_UDPREPLAY_NOSOCK;
        if (!r.err) r.err = ENOMSG;
    }
    r.elapsed_ms = (uint32_t)(now_ms() - start);
    return r;
}
