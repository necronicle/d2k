/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* d2k_tcpreplay.h — ОТПРАВИТЕЛЬ ПРОГРАММЫ ПО TCP. НИЧЕГО НЕ РЕШАЕТ.
 *
 * ЗАЧЕМ. Движок умеет описывать, что и в каком порядке отправить (программа
 * отправки), и умеет применять это к чужому потоку. Но проверить сам провод —
 * «ушло ровно это, пришло вот это» — нечем: у UDP-вопроса есть свой отправитель
 * (udpreplay), у TCP нет. Без него любое утверждение о TCP-опыте остаётся
 * обещанием.
 *
 * ЧТО СЧИТАЕТСЯ ФАКТОМ. Только то, что видно на проводе: сколько сегментов
 * ушло, пришёл ли ответ, сколько в нём байт, были ли RST. Разбирать чужой
 * протокол прибор не должен: он мерит, а не толкует.
 *
 * НОМЕР ПОСЛЕДОВАТЕЛЬНОСТИ. Один и тот же закон, что у исполнителя: номер
 * сегмента = начало нагрузки минус длина приставки. Поэтому прибор отправляет
 * байты ровно туда, куда их положил бы движок, и ничего не «улучшает».
 *
 * ЧЕГО ЗДЕСЬ НЕТ. Решений и приёмов: прибор не выбирает, что отправить, и не
 * меняет программу. Нет задания — отдельный исход, а не тишина; не удалось
 * отправить — тоже отдельный исход (так же, как у udpreplay, где ложная
 * тишина запрещена).
 */
#ifndef D2K_TCPREPLAY_H
#define D2K_TCPREPLAY_H

#include <signal.h>
#include <stddef.h>
#include <stdint.h>

#include "d2k_wireplan.h"

typedef enum {
    D2K_TCPREPLAY_NOTASK = 0,   /* задания не было: пустой вход */
    D2K_TCPREPLAY_ANSWERED = 1, /* пришёл непустой ответ */
    D2K_TCPREPLAY_SILENT = 2,   /* ушло, ответа не было */
    D2K_TCPREPLAY_NOSEND = 3,   /* отправка не состоялась: сокет, метка, send */
    /* Отправлено, но ответа НЕ НАБЛЮДАЛИ: слушателя нет или опыт прерван.
       Это не «промолчали» — тишину нельзя утверждать, не слушая. */
    D2K_TCPREPLAY_UNOBSERVED = 4
} d2k_tcpreplay_status;

/* Один сегмент на проводе. Собирается чистой функцией, чтобы это можно было
 * утверждать в тесте без сети. */
typedef struct {
    const uint8_t *bytes;
    size_t   len;
    uint32_t seq;        /* номер первого байта нагрузки */
    const uint8_t *pre_bytes; /* содержимое приставки: без него два разных
                                 литерала одной длины неразличимы */
    size_t   pre_len;    /* сколько байтов впереди — повтор для дальней стороны */
    uint32_t delay_us;
    uint8_t  ttl;
    int      urgent;
    uint16_t urgent_ptr;
    int      bad_checksum;
} d2k_tcpreplay_seg;

/* Собрать сегменты из программы в порядке отправки.
 * isn — начальный номер потока (какой выберет вызывающий), stream+stream_len —
 * снятые байты клиента. Возвращает число сегментов или 0, если программа
 * невыразима (литерал в конце, дыра, срез вне потока). */
size_t d2k_tcpreplay_build(const d2k_wire_program *p, const uint8_t *stream,
                           size_t stream_len, uint32_t isn,
                           d2k_tcpreplay_seg *out, size_t cap);

typedef struct {
    d2k_tcpreplay_status status;
    int      sent;         /* сколько сегментов ушло на провод */
    int      replies;      /* сколько ответных сегментов пришло */
    size_t   reply_bytes;  /* байт в первом непустом ответе */
    int      rst;          /* 1 — видели RST */
    /* Пришёл настоящий ответ TLS (запись рукопожатия): «хоть один байт» —
       слишком слабая мера, по ней молчащая посреди рукопожатия коробка
       выглядит как рабочая. */
    int      tls;
    uint32_t elapsed_ms;
    int      err;          /* errno последней отказавшей двери; 0 — не отказывали */
} d2k_tcpreplay_res;

typedef struct {
    const char *ip;
    uint16_t    port;
    int         family;      /* 4 или 6 */
    const d2k_wire_program *program;
    const uint8_t *stream;   /* снятые байты клиента как есть */
    size_t      stream_len;
    uint32_t    isn;         /* начальный номер; 0 — выбрать самому */
    uint32_t    mark;        /* 0 — метку не ставить */
    uint32_t    wait_ms;     /* окно ожидания ответа */
    const volatile sig_atomic_t *stop;
    /* 1 — сырая отправка с номерами и состоянием соединения (Linux).
       Требует от вызывающего гашения локальных сбросов на время опыта. */
    int raw;
} d2k_tcpreplay_opt;

/* Одна отправка программы с ожиданием ответа. Останавливается на первом
 * непустом ответе и на *stop. Возвращает счёт, вердикт выносит вызывающий. */
d2k_tcpreplay_res d2k_tcpreplay(const d2k_tcpreplay_opt *opt);

/* Точка подмены отправки для тестов: получает готовый сегмент, возвращает 0
 * или отрицательное errno. По умолчанию — настоящий сырой отправитель. */
typedef int (*d2k_tcpreplay_send_fn)(const d2k_tcpreplay_seg *seg, const char *ip,
                                     uint16_t port, int family, uint32_t mark, void *ctx);
/* По умолчанию — сырой отправитель; пока он не написан, штатная отправка
   возвращает отказ, поэтому прибор говорит «не отправлено», а не «промолчали». */
extern d2k_tcpreplay_send_fn d2k_tcpreplay_send_hook;

/* Есть ли кому слушать ответ. Пока слушателя нет, прибор обязан называть исход
   «отправлено, но не наблюдали», а не «промолчали». */
extern int d2k_tcpreplay_listen_ready;

/* ПАКЕТ ИЗ ПРОГРАММЫ: чистая сборка, без сокета.
 *
 * Зачем отдельно: сырая отправка проверяется только на роутере, а ЗАГОЛОВОК и
 * НОМЕР проверить можно везде — и должны, иначе первый полевой запуск станет
 * отладкой сборщика. Флаги: 0x02 SYN, 0x10 ACK, 0x08 PSH, 0x04 RST.
 * Возвращает длину пакета или 0, если не помещается в buf. */
size_t d2k_tcpreplay_packet(const d2k_tcpreplay_seg *seg, const uint8_t *src_ip,
                            const uint8_t *dst_ip, uint16_t src_port, uint16_t dst_port,
                            uint32_t ack, uint8_t flags, uint8_t ttl,
                            uint8_t *buf, size_t cap);

#endif /* D2K_TCPREPLAY_H */
