/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* verify_quic_replay.c — повтор снятой пачки QUIC клиента под планом.
 *
 * Отдельным файлом, а не в verify.c: функция тянет перезапечатку пачки
 * (quicsnap_reseal.c) и привязку ответа к соединению (quicprobe.c), а verify.o
 * линкуется во многие цели, где этих модулей нет. Нужна только планировщику
 * (sched.c, крючок d2k_sched_quic_replay_ver_hook). */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "d2k_quicprobe.h"
#include "d2k_quicwire.h"
#include "d2k_quicsnap.h"
#include "d2k_verify.h"

static int64_t replay_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

d2k_ver_result d2k_verify_quic_replay_on(int use_fd, const char *ip, uint16_t port,
    const uint8_t *pack, size_t pack_len, int deadline_ms) {
    d2k_ver_result r;
    memset(&r, 0, sizeof r);
    r.fd = -1;
    r.name_ok = -1;
    snprintf(r.reason, sizeof r.reason, "повтор не начинался");
    d2k_qsnap in, out;
    static __thread uint8_t fresh[D2K_SHAPE_MAX];
    size_t fresh_len = 0;
    if (!pack || !ip || !ip[0] || d2k_qsnap_parse(pack, pack_len, &in) != 0 ||
        d2k_qsnap_recid(&in, fresh, sizeof fresh, &fresh_len) != 0 ||
        d2k_qsnap_parse(fresh, fresh_len, &out) != 0) {
        if (use_fd >= 0) close(use_fd);
        snprintf(r.reason, sizeof r.reason,
                 "нет снятой пачки QUIC клиента — повторять нечего");
        return r;
    }
    r.family = strchr(ip, ':') ? 6 : 4;
    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof ss);
    if (r.family == 6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port ? port : 443);
        if (inet_pton(AF_INET6, ip, &a->sin6_addr) != 1) { sl = 0; } else { sl = sizeof *a; }
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET;
        a->sin_port = htons(port ? port : 443);
        if (inet_pton(AF_INET, ip, &a->sin_addr) != 1) { sl = 0; } else { sl = sizeof *a; }
    }
    int fd = use_fd >= 0 ? use_fd : socket(r.family == 6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || sl == 0 || connect(fd, (struct sockaddr *)&ss, sl) != 0) {
        if (fd >= 0) close(fd);
        snprintf(r.reason, sizeof r.reason, "нет UDP для повтора пачки клиента");
        return r;
    }
    r.fd = fd;
    struct sockaddr_storage me;
    socklen_t ml = sizeof me;
    if (getsockname(fd, (struct sockaddr *)&me, &ml) == 0) {
        if (me.ss_family == AF_INET6) {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&me;
            memcpy(r.local_addr, &a->sin6_addr, 16);
            r.local_port = ntohs(a->sin6_port);
        } else {
            const struct sockaddr_in *a = (const struct sockaddr_in *)&me;
            memcpy(r.local_addr, &a->sin_addr, 4);
            memcpy(r.local_ip4, &a->sin_addr, 4);
            r.local_port = ntohs(a->sin_port);
        }
    }
    r.level = D2K_VER_TRANSPORT;
    r.budget = D2K_BUDGET_NOT_APPLICABLE;
    snprintf(r.budget_note, sizeof r.budget_note,
             "повтор пачки QUIC клиента: без его ключей соединение не продолжить");
    /* Весь полёт, как его слал клиент: та же раскладка по датаграммам, один
       свежий DCID на все (иначе сервер увидит обрывки двух соединений). */
    int multi = out.n > 1;
    d2k_qw_hdr first;
    if (d2k_qw_hdr_parse(out.dg[0], out.len[0], 0, &first) != 0 || !first.long_hdr ||
        first.dcid_len == 0 || first.dcid_len > D2K_QW_CID_MAX) {
        snprintf(r.reason, sizeof r.reason, "пачка QUIC клиента не разобралась как Initial");
        return r;
    }
    uint8_t cur_dcid[D2K_QW_CID_MAX];
    size_t cur_dcid_len = first.dcid_len;
    uint32_t version = first.version;
    memcpy(cur_dcid, out.dg[0] + first.dcid_off, cur_dcid_len);
    for (size_t i = 0; i < out.n; i++) {
        if (send(fd, out.dg[i], out.len[i], 0) != (ssize_t)out.len[i]) {
            snprintf(r.reason, sizeof r.reason, "датаграмма пачки не ушла: %s", strerror(errno));
            return r;
        }
    }
    int64_t until = replay_now_ms() + (deadline_ms > 0 ? deadline_ms : 3000);
    size_t foreign = 0;
    int retried_multi = 0;
    uint8_t retrybuf[2 * D2K_QSNAP_MAX_DGRAMS * 1500 + 64];
    for (;;) {
        int64_t left = until - replay_now_ms();
        if (left <= 0) break;
        struct pollfd pf = {fd, POLLIN, 0};
        if (poll(&pf, 1, (int)left) <= 0) break;
        uint8_t buf[1600];
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0) break;
        if (!multi) {
            /* Одиночная пачка (ECH и пр.) — прежнее правило: связанный ответ
               ей (Initial или Retry с верным тегом) уже граница рукопожатия. */
            if (d2k_quic_verify_bound(buf, (size_t)n, (d2k_hello){fresh, fresh_len, NULL, 0, 0, 0}) == 0) {
                r.level = D2K_VER_HANDSHAKE;
                r.replay_proof = 1;
                snprintf(r.reason, sizeof r.reason,
                         "сервер ответил на повтор пачки QUIC клиента (%zu датаграмм): уровень "
                         "рукопожатия, прикладной не измерен", out.n);
                return r;
            }
            foreign++;
            continue;
        }
        /* Многодатаграммная пачка (постквантовый WARP): Retry — ещё не
           рукопожатие. Проходим его с токеном и требуем ServerHello,
           расшифрованный ключами из НАШЕГО DCID, — это доказывает, что
           приманка плана сняла обрыв, а сервер принял именно это приветствие. */
        d2k_qw_hdr h;
        if (d2k_qw_hdr_parse(buf, (size_t)n, 0, &h) != 0 || !h.long_hdr ||
            h.version != version) { foreign++; continue; }
        if (h.type == D2K_QW_LT_RETRY) {
            if (retried_multi) { foreign++; continue; }
            if (h.scid_len == 0 || h.scid_len > D2K_QW_CID_MAX || h.token_len > 512 ||
                h.scid_off + h.scid_len > (size_t)n || h.token_off + h.token_len > (size_t)n) {
                foreign++; continue;
            }
            size_t rl = 0;
            if (d2k_qsnap_retry(&out, buf + h.scid_off, h.scid_len,
                                buf + h.token_off, h.token_len,
                                retrybuf, sizeof retrybuf, &rl) != 0) {
                foreign++; continue;
            }
            d2k_qsnap rp;
            if (d2k_qsnap_parse(retrybuf, rl, &rp) != 0 || rp.n == 0) { foreign++; continue; }
            memcpy(cur_dcid, buf + h.scid_off, h.scid_len);
            cur_dcid_len = h.scid_len;
            for (size_t i = 0; i < rp.n; i++) {
                if (send(fd, rp.dg[i], rp.len[i], 0) != (ssize_t)rp.len[i]) {
                    snprintf(r.reason, sizeof r.reason, "повтор пачки с токеном не ушёл: %s",
                             strerror(errno));
                    return r;
                }
            }
            retried_multi = 1;
            until = replay_now_ms() + (deadline_ms > 0 ? deadline_ms : 3000);
            continue;
        }
        if (h.type == D2K_QW_LT_INITIAL && h.packet_len <= (size_t)n &&
            h.length_claimed <= 2048 && h.pn_offset + h.length_claimed <= (size_t)n) {
            uint8_t sec[32];
            d2k_qw_keys k;
            if (d2k_qw_initial_secret(version, cur_dcid, cur_dcid_len,
                                      D2K_QW_SERVER, sec) == 0 &&
                d2k_qw_keys_from_secret(version, sec, &k) == 0) {
                d2k_qw_hdr qh;
                memset(&qh, 0, sizeof qh);
                qh.long_hdr = 1; qh.version = h.version; qh.type = D2K_QW_LT_INITIAL;
                qh.dcid_off = h.dcid_off; qh.dcid_len = h.dcid_len;
                qh.pn_offset = h.pn_offset; qh.length_claimed = h.length_claimed;
                qh.packet_len = h.pn_offset + h.length_claimed;
                uint8_t plain[2048];
                size_t plain_len = 0;
                if (d2k_qw_open(&k, &qh, buf, 0, plain, &plain_len, NULL) == 0) {
                    /* Разбор кадров: ищем CRYPTO с ServerHello (0x02) в начале. */
                    size_t o = 0;
                    int hello = 0;
                    while (o < plain_len && !hello) {
                        uint64_t ft = 0; size_t w = 0;
                        if (d2k_qw_varint_read(plain + o, plain_len - o, &ft, &w) != 0) break;
                        o += w;
                        if (ft == 0) { while (o < plain_len && plain[o] == 0) o++; continue; }
                        if (ft == 1) continue;
                        if (ft == 2 || ft == 3) {
                            uint64_t v = 0, rc = 0, fr = 0;
                            size_t ww = 0;
                            for (int z = 0; z < 2; z++) {
                                if (d2k_qw_varint_read(plain + o, plain_len - o, &v, &ww) != 0) break;
                                o += ww;
                            }
                            if (d2k_qw_varint_read(plain + o, plain_len - o, &rc, &ww) != 0) break;
                            o += ww;
                            if (d2k_qw_varint_read(plain + o, plain_len - o, &fr, &ww) != 0) break;
                            o += ww;
                            int bad = 0;
                            for (uint64_t z = 0; z < rc; z++) for (int q2 = 0; q2 < 2; q2++) {
                                if (d2k_qw_varint_read(plain + o, plain_len - o, &v, &ww) != 0) { bad = 1; break; }
                                o += ww;
                            }
                            if (bad) break;
                            if (ft == 3) for (int z = 0; z < 3; z++) {
                                if (d2k_qw_varint_read(plain + o, plain_len - o, &v, &ww) != 0) { bad = 1; break; }
                                o += ww;
                            }
                            if (bad) break;
                            continue;
                        }
                        if (ft == 6) {
                            uint64_t off = 0, len = 0; size_t ww = 0;
                            if (d2k_qw_varint_read(plain + o, plain_len - o, &off, &ww) != 0) break;
                            o += ww;
                            if (d2k_qw_varint_read(plain + o, plain_len - o, &len, &ww) != 0) break;
                            o += ww;
                            if (len > plain_len - o) break;
                            if (off == 0 && len >= 1 && plain[o] == 0x02) { hello = 1; break; }
                            o += (size_t)len;
                            continue;
                        }
                        break;
                    }
                    if (hello) {
                        r.level = D2K_VER_HANDSHAKE;
                        r.replay_proof = 1;
                        snprintf(r.reason, sizeof r.reason,
                                 "ServerHello на повтор пачки QUIC клиента под планом (%zu датаграмм): "
                                 "уровень рукопожатия, прикладной не измерен", out.n);
                        return r;
                    }
                }
            }
        }
        foreign++;
    }
    if (foreign) {
        snprintf(r.reason, sizeof r.reason,
                 multi
                 ? "на повтор пачки QUIC клиента пришло %zu датаграмм, ServerHello не получен"
                 : "на повтор пачки QUIC клиента пришло %zu датаграмм, ни одна не наша",
                 foreign);
    } else {
        snprintf(r.reason, sizeof r.reason,
                 "на повтор пачки QUIC клиента ответа нет (тишина)");
    }
    return r;
}
