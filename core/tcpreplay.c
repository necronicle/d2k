/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* tcpreplay.c — сборка сегментов и отправка. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int d2k_tcpreplay_listen_ready;

static void sleep_us(uint32_t us);
static uint32_t now_ms(void);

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

/* НАСТОЯЩАЯ ОТПРАВКА ЧЕРЕЗ ОБЫЧНОЕ СОЕДИНЕНИЕ.
 *
 * Что это даёт и чего не даёт. Соединение само назначает номера, поэтому
 * НОМЕРА здесь не наши: прибор воспроизводит ГРАНИЦЫ и ПОРЯДОК отправки
 * (что и когда уходит), а не подмену нумерации. Всё, что зависит от номеров,
 * этим путём не измеряется — и не должно: иначе прибор выдал бы за замер то,
 * чего не отправлял.
 *
 * Метка ставится ДО соединения: без неё наш собственный обработчик увидел бы
 * измерительный поток как рабочий. */
static int real_send(const d2k_tcpreplay_seg *seg, const char *ip, uint16_t port,
                     int family, uint32_t mark, void *ctx) {
    const int fd = *(const int *)ctx;
    (void)ip; (void)port; (void)family; (void)mark;
    if (fd < 0) { return -EBADF; }
    if (seg->pre_len) {
        const ssize_t w = write(fd, seg->pre_bytes, seg->pre_len);
        if (w != (ssize_t)seg->pre_len) { return -(w < 0 ? errno : EIO); }
        /* ГРАНИЦА ОТПРАВКИ. Без паузы ядро склеит приставку с нагрузкой в один
           сегмент, и опыт измерит одну отправку вместо двух — то есть не то,
           что описано в программе. */
        sleep_us(2000);
    }
    size_t off = 0;
    while (off < seg->len) {
        const ssize_t w = write(fd, seg->bytes + off, seg->len - off);
        if (w <= 0) { return -(w == 0 ? EIO : errno); }
        off += (size_t)w;
        /* Граница важна: без неё две «отдельные отправки» склеятся в одну и
           опыт измерит не то, что описано. */
        if (off < seg->len) { sleep_us(200); }
    }
    return 0;
}
/* По умолчанию подмены НЕТ: пустой указатель означает штатную отправку.
   Иначе прибор считал бы, что отправку подменили, и не открывал соединение. */
d2k_tcpreplay_send_fn d2k_tcpreplay_send_hook = NULL;

/* Соединение с меткой и окном: метка ставится ДО подключения, иначе наш
   обработчик увидит измерительный поток как рабочий и вмешается в него. */
static int connect_marked(const char *ip, uint16_t port, int family, uint32_t mark,
                          uint32_t wait_ms, int *err) {
    const int af = family == 6 ? AF_INET6 : AF_INET;
    int fd = socket(af, SOCK_STREAM, 0);
    if (fd < 0) { *err = errno; return -1; }
    if (mark) {
#ifdef SO_MARK
        const int one = (int)mark;
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &one, sizeof one) != 0) {
            *err = errno; close(fd); return -1;
        }
#else
        /* Нет метки — опыт не тот, который описан: отказ честнее, чем запуск
           без изоляции от собственного обработчика. */
        *err = ENOTSUP; close(fd); return -1;
#endif
    }
    struct sockaddr_storage sa;
    socklen_t sl = 0;
    if (af == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&sa;
        memset(a, 0, sizeof *a);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        if (inet_pton(AF_INET, ip, &a->sin_addr) != 1) { *err = EINVAL; close(fd); return -1; }
        sl = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&sa;
        memset(a, 0, sizeof *a);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        if (inet_pton(AF_INET6, ip, &a->sin6_addr) != 1) { *err = EINVAL; close(fd); return -1; }
        sl = sizeof *a;
    }
    const int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&sa, sl);
    if (rc != 0 && errno == EINPROGRESS) {
        struct pollfd p = {fd, POLLOUT, 0};
        rc = poll(&p, 1, (int)(wait_ms ? wait_ms : 1000));
        if (rc > 0) {
            int so = 0; socklen_t l = sizeof so;
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so, &l) == 0 && so == 0) { rc = 0; }
            else { *err = so ? so : EIO; rc = -1; }
        } else { *err = ETIMEDOUT; rc = -1; }
    } else if (rc != 0) { *err = errno; rc = -1; }
    if (rc == 0) {
        fcntl(fd, F_SETFL, fl);
        /* Сразу отправляем: иначе первая «отдельная» часть уедет вместе со второй. */
#ifdef TCP_NODELAY
        const int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#endif
    }
    if (rc != 0) { close(fd); return -1; }
    return fd;
}


#ifdef __linux__
/* СЫРАЯ ОТПРАВКА С СОСТОЯНИЕМ СОЕДИНЕНИЯ.
 *
 * Зачем именно так: обычное соединение назначает номера само, поэтому опыт с
 * приставкой на нём невозможен (приставка стала бы вставкой в поток). Здесь
 * номера наши, а состояние соединения повторяется явно: SYN, ожидание
 * SYN-ACK, затем сегменты программы с подтверждением на номер конца.
 *
 * ЧЕГО ТРЕБУЕТ ВЫЗЫВАЮЩИЙ: гашения локальных сбросов на время опыта (ядро
 * ответит RST на SYN-ACK для чужого соединения и оборвёт опыт) и освобождения
 * правил после. Прибор этого не делает сам: он не имеет права менять
 * firewall пользователя молча. */
#include <linux/if.h>
#include <netinet/ip.h>
#include <stdio.h>
#include <netinet/tcp.h>
#include <stdlib.h>

static uint32_t rnd32(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t x = (uint32_t)ts.tv_nsec ^ (uint32_t)(ts.tv_sec * 2654435761u);
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return x ? x : 1;
}

/* Открыть сырой приёмник TCP: в него попадают все TCP-сегменты, включая
   ответы конца. Фильтр — по портам, чтобы не спутать чужой опыт со своим. */
static int raw_listen(uint16_t lport, uint16_t rport) {
    const int fd = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    (void)lport; (void)rport;
    return fd;
}

static int raw_send_packet(int fd, const uint8_t *pkt, size_t len) {
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    memcpy(&to.sin_addr, pkt + 16, 4);
    return sendto(fd, pkt, len, 0, (struct sockaddr *)&to, sizeof to) == (ssize_t)len ? 0 : -errno;
}

/* Дождаться SYN-ACK: берём только сегмент с флагами SYN+ACK, нашими портами и
   подтверждением нашего SYN. Всё остальное — не наш ответ. */
static int wait_synack(int rfd, uint16_t lport, uint16_t rport, uint32_t our_seq,
                       const uint8_t *dst_ip, uint32_t *their_seq, uint32_t wait_ms) {
    const uint32_t t0 = now_ms();
    uint8_t buf[2048];
    while (now_ms() - t0 < wait_ms) {
        struct pollfd p = {rfd, POLLIN, 0};
        if (poll(&p, 1, 20) <= 0) { continue; }
        const ssize_t n = recv(rfd, buf, sizeof buf, 0);
        if (n < 40) { continue; }
        const struct iphdr *ip = (const struct iphdr *)buf;
        if (ip->protocol != 6) { continue; }
        const size_t ihl = (size_t)ip->ihl * 4;
        if ((size_t)n < ihl + 20) { continue; }
        /* Заголовок разбирается побайтово: своя структура тут не нужна, а
           системная может отсутствовать или расходиться по сборкам. */
        const uint8_t *t = buf + ihl;
        const uint16_t sport = (uint16_t)((t[0] << 8) | t[1]);
        const uint16_t dport = (uint16_t)((t[2] << 8) | t[3]);
        const uint32_t ack = ((uint32_t)t[8] << 24) | ((uint32_t)t[9] << 16) |
                             ((uint32_t)t[10] << 8) | t[11];
        const uint8_t flags = t[13];
        if (sport != rport || dport != lport) { continue; }
        if (!((flags & 0x02) && (flags & 0x10))) { continue; }
        if (ack != our_seq + 1) { continue; }
        if (memcmp(buf + 12, dst_ip, 4) != 0) { continue; }
        *their_seq = ((uint32_t)t[4] << 24) | ((uint32_t)t[5] << 16) |
                     ((uint32_t)t[6] << 8) | t[7];
        return 0;
    }
    return -1;
}
#endif /* __linux__ */


#ifdef __linux__
/* ОДИН ОПЫТ ЦЕЛИКОМ: SYN, ожидание ответа, сегменты программы, ответ конца. */
static d2k_tcpreplay_res raw_run(const d2k_tcpreplay_opt *opt, const d2k_tcpreplay_seg *segs,
                                 size_t n) {
    d2k_tcpreplay_res r;
    memset(&r, 0, sizeof r);
    const uint32_t t0 = now_ms();
    struct in_addr dst;
    if (inet_pton(AF_INET, opt->ip, &dst) != 1) {
        r.status = D2K_TCPREPLAY_NOSEND; r.err = EINVAL; return r;
    }
    uint8_t dst_ip[4];
    memcpy(dst_ip, &dst.s_addr, 4);
    uint8_t src_ip[4] = {0};
    /* Свой адрес для источника: маршрут к цели подсказывает, какой брать. */
    {
        const int probe = socket(AF_INET, SOCK_DGRAM, 0);
        if (probe >= 0) {
            struct sockaddr_in a; memset(&a, 0, sizeof a);
            a.sin_family = AF_INET; a.sin_port = htons(53); a.sin_addr = dst;
            if (connect(probe, (struct sockaddr *)&a, sizeof a) == 0) {
                struct sockaddr_in me; socklen_t l = sizeof me;
                if (getsockname(probe, (struct sockaddr *)&me, &l) == 0) {
                    memcpy(src_ip, &me.sin_addr.s_addr, 4);
                }
            }
            close(probe);
        }
    }
    if (!src_ip[0]) {
        r.status = D2K_TCPREPLAY_NOSEND; r.err = EADDRNOTAVAIL; return r;
    }
    const uint16_t lport = (uint16_t)(40000 + (rnd32() % 20000));
    const uint32_t base = opt->isn ? opt->isn : rnd32();

    const int sfd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sfd < 0) { r.status = D2K_TCPREPLAY_NOSEND; r.err = errno;
                   if (getenv("D2K_TRACE")) { fprintf(stderr, "ОТКАЗ: сырой сокет errno=%d\n", errno); }
                   return r; }
    const int one = 1;
    if (setsockopt(sfd, IPPROTO_IP, IP_HDRINCL, &one, sizeof one) != 0) {
        r.status = D2K_TCPREPLAY_NOSEND; r.err = errno;
        if (getenv("D2K_TRACE")) { fprintf(stderr, "ОТКАЗ: IP_HDRINCL errno=%d\n", errno); }
        close(sfd); return r;
    }
    if (opt->mark) {
#ifdef SO_MARK
        const int m = (int)opt->mark;
        setsockopt(sfd, SOL_SOCKET, SO_MARK, &m, sizeof m);
#endif
    }
    const int rfd = raw_listen(lport, opt->port);
    if (rfd < 0) { r.status = D2K_TCPREPLAY_NOSEND; r.err = errno;
                   if (getenv("D2K_TRACE")) { fprintf(stderr, "ОТКАЗ: приёмник errno=%d\n", errno); }
                   close(sfd); return r; }

    uint8_t pkt[2048];
    d2k_tcpreplay_seg bare; memset(&bare, 0, sizeof bare);
    bare.seq = base;
    size_t len = d2k_tcpreplay_packet(&bare, src_ip, dst_ip, lport, opt->port, 0, 0x02, 64,
                                      pkt, sizeof pkt);
    if (!len || raw_send_packet(sfd, pkt, len) != 0) {
        r.status = D2K_TCPREPLAY_NOSEND; r.err = errno ? errno : EIO;
        close(rfd); close(sfd); return r;
    }
    r.sent = 1;
    if (getenv("D2K_TRACE")) { fprintf(stderr, "SYN  seq=%u -> %s:%u спорт=%u\n", base, opt->ip, opt->port, lport); }
    uint32_t their = 0;
    const uint32_t wait = opt->wait_ms ? opt->wait_ms : 1000;
    if (wait_synack(rfd, lport, opt->port, base, dst_ip, &their, wait) != 0) {
        if (getenv("D2K_TRACE")) { fprintf(stderr, "ОТКАЗ: SYN-ACK не пришёл за %uмс\n", wait); }
        /* Соединение не поднялось: это НЕ тишина сервера в ответ на программу,
           а несостоявшийся опыт. */
        r.status = D2K_TCPREPLAY_NOSEND; r.err = ETIMEDOUT;
        r.elapsed_ms = now_ms() - t0;
        close(rfd); close(sfd); return r;
    }
    if (getenv("D2K_TRACE")) { fprintf(stderr, "SYN-ACK их-seq=%u; начало данных=%u\n", their, base + 1); }
    /* Подтверждение рукопожатия отдельным сегментом: без него данные уходят
       раньше, чем конец увидел подтверждение своего SYN-ACK, и часть стеков
       такой сегмент не принимает. Номер не растёт — данных в нём нет. */
    {
        d2k_tcpreplay_seg a; memset(&a, 0, sizeof a);
        a.seq = base + 1;
        len = d2k_tcpreplay_packet(&a, src_ip, dst_ip, lport, opt->port, their + 1, 0x10, 64,
                                   pkt, sizeof pkt);
        if (len) { (void)raw_send_packet(sfd, pkt, len); r.sent++; }
        sleep_us(2000);
    }
    /* Данные: у каждого сегмента свой номер (он уже посчитан сборщиком от
       начала потока), подтверждение — номер конца плюс единица. */
    for (size_t i = 0; i < n; i++) {
        if (opt->stop && *opt->stop) { r.status = D2K_TCPREPLAY_UNOBSERVED; r.err = ECANCELED;
                                       close(rfd); close(sfd); r.elapsed_ms = now_ms() - t0; return r; }
        d2k_tcpreplay_seg g = segs[i];
        /* Сегменты собраны от условного начала потока (сборщик берёт своё
           значение, когда начало не задано). Здесь номер переводится в наш
           номер потока: SYN занял один номер, данные начинаются со следующего. */
        g.seq += (uint32_t)((base + 1) - (opt->isn ? opt->isn : 0x10000000u));
        len = d2k_tcpreplay_packet(&g, src_ip, dst_ip, lport, opt->port, their + 1, 0x18, 64,
                                   pkt, sizeof pkt);
        if (!len) { r.status = D2K_TCPREPLAY_NOSEND; r.err = EMSGSIZE;
                    close(rfd); close(sfd); return r; }
        const int rc = raw_send_packet(sfd, pkt, len);
        if (rc != 0) { r.status = D2K_TCPREPLAY_NOSEND; r.err = -rc;
                       close(rfd); close(sfd); return r; }
        r.sent++;
        if (getenv("D2K_TRACE")) { fprintf(stderr, "ДАННЫЕ seq=%u len=%zu pre=%zu\n", g.seq, g.len + g.pre_len, g.pre_len); }
        if (g.delay_us) { sleep_us(g.delay_us); }
    }
    /* Слушаем ответ конца. Ответом считается любой байт данных от него; запись
       рукопожатия может прийти несколькими сегментами, поэтому признак
       рукопожатия ставится по началу записи, а не по её полноте в одном
       сегменте — иначе разрезанный ServerHello выглядит как «не ответили». */
    const uint32_t tw = now_ms();
    while (now_ms() - tw < wait) {
        struct pollfd p = {rfd, POLLIN, 0};
        if (poll(&p, 1, 50) <= 0) { continue; }
        const ssize_t got = recv(rfd, pkt, sizeof pkt, 0);
        if (got < 40) { continue; }
        const struct iphdr *ip = (const struct iphdr *)pkt;
        const size_t ihl = (size_t)ip->ihl * 4;
        if (ip->protocol != 6 || (size_t)got < ihl + 20) { continue; }
        const uint8_t *t = pkt + ihl;
        const uint16_t sport = (uint16_t)((t[0] << 8) | t[1]);
        const uint16_t dport = (uint16_t)((t[2] << 8) | t[3]);
        const size_t doff = (size_t)(t[12] >> 4) * 4;
        if (sport != opt->port || dport != lport) { continue; }
        const size_t dlen = (size_t)got - ihl - doff;
        if (dlen == 0) { continue; }
        const uint8_t *b = pkt + ihl + doff;
        if (getenv("D2K_TRACE")) {
            fprintf(stderr, "ПРИНЯТО флаги=%02x данные=%zu первый=%02x\n", t[13], dlen, b[0]);
        }
        r.replies++;
        r.reply_bytes += dlen;
        if (!r.tls && dlen >= 6 && b[0] == 0x16 && b[1] == 0x03 && b[5] == 0x02) {
            r.tls = 1;
        }
        /* Как только рукопожатие началось, ждать дальше нечего. */
        if (r.tls) { break; }
    }
    close(rfd); close(sfd);
    r.elapsed_ms = now_ms() - t0;
    r.status = r.replies ? D2K_TCPREPLAY_ANSWERED : D2K_TCPREPLAY_SILENT;
    return r;
}
#endif /* __linux__ */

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
    /* ПУТЬ ЧЕРЕЗ СОЕДИНЕНИЕ НЕ ВЫРАЖАЕТ ПРИСТАВКУ. Обычный поток пишет байты
       подряд: приставка станет ВСТАВКОЙ в прикладной поток, а не повтором
       занятых номеров TCP. Молча отправить такое — значит выдать один опыт за
       другой, поэтому отказ с причиной, пока нет сырой отправки с номерами. */
    if (!d2k_tcpreplay_send_hook && !opt->raw) {
        for (size_t i = 0; i < n; i++) {
            if (segs[i].pre_len) {
                r.status = D2K_TCPREPLAY_NOSEND;
                r.err = ENOTSUP;
                return r;
            }
        }
    }

#ifdef __linux__
    if (opt->raw && !d2k_tcpreplay_send_hook) { return raw_run(opt, segs, n); }
#else
    if (opt->raw) {
        /* Нет сырых сокетов с нашими номерами — опыт не выражается. */
        r.status = D2K_TCPREPLAY_NOSEND; r.err = ENOTSUP; return r;
    }
#endif
    const uint32_t t0 = now_ms();
    /* Заглушка (тесты) обходится без соединения; штатный путь соединяется. */
    int fd = -1;
    if (!d2k_tcpreplay_send_hook) {
        int cerr = 0;
        fd = connect_marked(opt->ip, opt->port, opt->family, opt->mark,
                            opt->wait_ms ? opt->wait_ms : 1000, &cerr);
        if (fd < 0) {
            r.status = D2K_TCPREPLAY_NOSEND;
            r.err = cerr;
            r.elapsed_ms = now_ms() - t0;
            return r;
        }
        d2k_tcpreplay_listen_ready = 1;
    }
    d2k_tcpreplay_send_fn send = d2k_tcpreplay_send_hook ? d2k_tcpreplay_send_hook : real_send;
    void *sctx = d2k_tcpreplay_send_hook ? NULL : &fd;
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
                sleep_us(step);
                left -= step;
            }
            if (interrupted) { break; }
        }
        const int rc = send(&segs[i], opt->ip, opt->port, opt->family, opt->mark, sctx);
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
    /* СЛУШАЕМ ОТВЕТ. Пришло хоть что-то — значит конец принял наши сегменты и
       ответил; молчание засчитывается только после полного окна ожидания. */
    if (fd >= 0 && done == n && !interrupted) {
        uint32_t left = opt->wait_ms ? opt->wait_ms : 1000;
        uint8_t buf[4096];
        while (left) {
            if (opt->stop && *opt->stop) { interrupted = 1; break; }
            struct pollfd p = {fd, POLLIN, 0};
            const int pr = poll(&p, 1, (int)(left > 50 ? 50 : left));
            if (pr > 0) {
                const ssize_t got = recv(fd, buf, sizeof buf, 0);
                if (got > 0) {
                    r.replies++;
                    if (!r.reply_bytes) {
                        r.reply_bytes = (size_t)got;
                        /* 0x16 — запись рукопожатия TLS: значит конец принял
                           приветствие и ответил по протоколу, а не мусором. */
                        /* Разбираем ЗАПИСЬ и тип рукопожатия: один байт 0x16
                           согласием не считается — ни запись может быть
                           обрезанной, ни внутри может быть Alert. */
                        if (got >= 6 && (uint8_t)buf[0] == 0x16 &&
                            (uint8_t)buf[1] == 0x03 &&
                            ((size_t)got >= 5 + (((size_t)buf[3] << 8) | buf[4])) &&
                            (uint8_t)buf[5] == 0x02) {
                            r.tls = 1;   /* ServerHello: конец принял приветствие */
                        }
                    }
                    break;
                }
                if (got == 0) { break; }        /* конец закрыл соединение */
                if (errno == EAGAIN || errno == EINTR) { continue; }
                break;
            }
            left = left > 50 ? left - 50 : 0;
        }
    }
    /* Был ли кому слушать — решается ДО закрытия: тишину можно утверждать
       только если ответа действительно ждали. */
    const int observed = (fd >= 0) || d2k_tcpreplay_listen_ready;
    if (fd >= 0) { close(fd); }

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
    } else if (r.replies) {
        r.status = D2K_TCPREPLAY_ANSWERED;
    } else if (!observed) {
        r.status = D2K_TCPREPLAY_UNOBSERVED;
    } else {
        r.status = D2K_TCPREPLAY_SILENT;
    }
    r.elapsed_ms = now_ms() - t0;
    return r;
}

/* Пауза в микросекундах без usleep: при строгом -std=c99 объявление usleep
   зависит от платформы, и на Linux сборка с -Werror падает. nanosleep есть
   везде, где есть часы. */
static void sleep_us(uint32_t us) {
    struct timespec ts;
    ts.tv_sec = us / 1000000u;
    ts.tv_nsec = (long)(us % 1000000u) * 1000L;
    nanosleep(&ts, NULL);
}

static uint32_t csum(const uint8_t *b, size_t n, uint32_t sum) {
    for (size_t i = 0; i + 1 < n; i += 2) { sum += ((uint32_t)b[i] << 8) | b[i + 1]; }
    if (n & 1) { sum += (uint32_t)b[n - 1] << 8; }
    return sum;
}
static uint16_t csum_fold(uint32_t s) {
    while (s >> 16) { s = (s & 0xffff) + (s >> 16); }
    return (uint16_t)~s;
}

size_t d2k_tcpreplay_packet(const d2k_tcpreplay_seg *seg, const uint8_t *src_ip,
                            const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                            uint32_t ack, uint8_t flags, uint8_t ttl,
                            uint8_t *buf, size_t cap) {
    const size_t body = seg ? seg->pre_len + seg->len : 0;
    const size_t need = 20 + 20 + body;
    if (!buf || need > cap || need > 65535) { return 0; }
    memset(buf, 0, need);
    /* IP: версия 4, IHL 5, длина, TTL, протокол 6. Сумма считается по всему
       заголовку — как и у любой дейтаграммы. */
    buf[0] = 0x45;
    buf[2] = (uint8_t)(need >> 8); buf[3] = (uint8_t)need;
    buf[8] = seg ? (seg->ttl ? seg->ttl : ttl) : ttl;
    buf[9] = 6;
    memcpy(buf + 12, src_ip, 4);
    memcpy(buf + 16, dst_ip, 4);
    const uint16_t ipc = csum_fold(csum(buf, 20, 0));
    buf[10] = (uint8_t)(ipc >> 8); buf[11] = (uint8_t)ipc;
    /* TCP: порты, номер, подтверждение, смещение 5, флаги, окно. */
    uint8_t *t = buf + 20;
    t[0] = (uint8_t)(src_port >> 8); t[1] = (uint8_t)src_port;
    t[2] = (uint8_t)(dst_port >> 8); t[3] = (uint8_t)dst_port;
    const uint32_t seq = seg ? seg->seq : 0;
    t[4] = (uint8_t)(seq >> 24); t[5] = (uint8_t)(seq >> 16);
    t[6] = (uint8_t)(seq >> 8);  t[7] = (uint8_t)seq;
    t[8] = (uint8_t)(ack >> 24); t[9] = (uint8_t)(ack >> 16);
    t[10] = (uint8_t)(ack >> 8); t[11] = (uint8_t)ack;
    t[12] = 5 << 4;
    t[13] = flags;
    t[14] = 0xff; t[15] = 0xff;
    if (seg && body) {
        /* Приставка идёт впереди нагрузки того же сегмента — ровно так, как
           её описывает программа. */
        uint8_t *p = t + 20;
        if (seg->pre_len) { memcpy(p, seg->pre_bytes, seg->pre_len); p += seg->pre_len; }
        memcpy(p, seg->bytes, seg->len);
    }
    /* Сумма TCP — по псевдозаголовку и сегменту. Неверная сумма ставится
       НАМЕРЕННО, если программа это описывает: это часть опыта, а не ошибка. */
    uint32_t s2 = 0;
    s2 = csum(src_ip, 4, s2);
    s2 = csum(dst_ip, 4, s2);
    s2 += 6; s2 += (uint32_t)(20 + body);
    s2 = csum(t, 20 + body, s2);
    const uint16_t tc = (seg && seg->bad_checksum) ? (uint16_t)(csum_fold(s2) ^ 0x5a5a)
                                                   : csum_fold(s2);
    t[16] = (uint8_t)(tc >> 8); t[17] = (uint8_t)tc;
    return need;
}
