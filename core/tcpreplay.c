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
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int d2k_tcpreplay_listen_ready;

static void sleep_us(uint32_t us);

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
        const int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    }
    if (rc != 0) { close(fd); return -1; }
    return fd;
}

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
    if (!d2k_tcpreplay_send_hook) {
        for (size_t i = 0; i < n; i++) {
            if (segs[i].pre_len) {
                r.status = D2K_TCPREPLAY_NOSEND;
                r.err = ENOTSUP;
                return r;
            }
        }
    }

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
