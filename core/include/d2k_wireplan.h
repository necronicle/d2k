/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_wireplan.h — ПЛАН КАК ПОТОК БАЙТОВ ВО ВРЕМЕНИ.
 *
 * ЗАЧЕМ. Решение движка до сих пор записывалось ДЕЙСТВИЕМ: «split», «order
 * reverse», «overlap». Это список техник, и в нём всегда чего-то не хватает —
 * отсюда «датапат не умеет подменять байты». Владелец 12.12.2026: синтез обязан
 * быть таким, чтобы ситуации «не умеет» не могло возникнуть.
 *
 * ЧТО ЗДЕСЬ. Описание того, что реально уйдёт в провод: какие байты, из какого
 * места потока или литералом, с какой паузой, с какими полями заголовка.
 * Никакой семантики: ни одного имени приёма. Всё, что раньше называлось
 * приёмом, — частный случай такой программы.
 *
 * ГРАНИЦА С ИСПОЛНИТЕЛЕМ. Исполнитель — сериализатор: берёт сегмент, берёт
 * байты, ставит поля, отправляет. Он не толкует смысл, поэтому «не умеет»
 * возникает только по физике (нельзя отправить то, чего нет), а не по нашему
 * списку.
 *
 * ЧЕГО ЭТО НЕ ДЕЛАЕТ. Не решает, что отправить: решение считает синтез по
 * модели коробки. Здесь только форма, в которой решение переносится.
 */
#ifndef D2K_WIREPLAN_H
#define D2K_WIREPLAN_H

#include <stddef.h>
#include <stdint.h>

#define D2K_WIRE_MAX_SEG 12
#define D2K_WIRE_LITERAL_MAX 64
#define D2K_WIRE_WHY 256

/* Откуда берутся байты сегмента. */
typedef enum {
    D2K_WIRE_FROM_STREAM = 1, /* диапазон того, что клиент уже прислал */
    D2K_WIRE_LITERAL = 2      /* свои байты, которых у клиента не было */
} d2k_wire_src;

typedef struct {
    uint8_t  src;                 /* d2k_wire_src */
    int32_t  off;                 /* смещение в потоке клиента (FROM_STREAM) */
    uint16_t len;                 /* длина сегмента в байтах */
    uint8_t  literal[D2K_WIRE_LITERAL_MAX]; /* байты для LITERAL */
    uint32_t delay_us;            /* пауза ПЕРЕД этим сегментом, мкс */
    uint8_t  ttl;                 /* 0 — как у потока; иначе своё значение */
    uint8_t  urg;                 /* 0 — нет; иначе указатель срочности */
    uint8_t  bad_checksum;        /* 1 — отправить с неверной суммой */
} d2k_wire_seg;

typedef struct {
    d2k_wire_seg seg[D2K_WIRE_MAX_SEG];
    size_t       n;
    char         why[D2K_WIRE_WHY]; /* чем программа обоснована: числа и вывод */
} d2k_wire_program;

/* Сборка программы. Каждая функция возвращает 0 при успехе, <0 — не помещается
 * или аргументы негодны (тогда программа не меняется). */
int d2k_wire_reset(d2k_wire_program *p, const char *why);
int d2k_wire_stream(d2k_wire_program *p, int32_t off, uint16_t len, uint32_t delay_us);
int d2k_wire_literal(d2k_wire_program *p, const uint8_t *bytes, uint16_t len, uint32_t delay_us);
int d2k_wire_set_ttl(d2k_wire_program *p, size_t i, uint8_t ttl);
int d2k_wire_set_urg(d2k_wire_program *p, size_t i, uint8_t urg);
int d2k_wire_set_bad_checksum(d2k_wire_program *p, size_t i);

/* БАЙТЫ СЕГМЕНТА: для FROM_STREAM — указатель внутрь потока клиента,
 * для LITERAL — внутрь самой программы. off — абсолютное смещение в потоке
 * (для LITERAL отрицательное: у литерала нет места в потоке клиента).
 * Возврат: NULL — сегмента нет или он выходит за пределы потока. */
const uint8_t *d2k_wire_bytes(const d2k_wire_program *p, size_t i,
                              const uint8_t *stream, size_t stream_len,
                              size_t *len_out, int32_t *off_out);

/* ЗДРАВЫЙ СМЫСЛ ПРОГРАММЫ, а не её смысл: покрывает ли она поток сплошь, есть
 * ли перекрытия и дыры. Возврат: 1 — покрывает без дыр (перекрытия допускаются,
 * они и есть суть перезаписи), 0 — есть дыра, -1 — порядок сегментов не
 * монотонен (так тоже можно, но пусть это будет названо, а не подразумевается). */
int d2k_wire_coverage(const d2k_wire_program *p, size_t stream_len,
                      size_t *covered, size_t *overlapped);

/* ЧТО ВИДИТ СТОРОНА, ЧИТАЮЩАЯ ПО ПОРЯДКУ ПРИХОДА.
 *
 * Собирает байты программы в том порядке, в каком они лягут на провод. Это НЕ
 * то же, что собирает сторона по номерам: там литерал-приставка отбрасывается
 * как повтор. Отсюда видно, чего программа достигает на самом деле: подставила
 * байты ВМЕСТО участка или ВСТАВИЛА их перед участком. */
size_t d2k_wire_arrival(const d2k_wire_program *p, const uint8_t *stream,
                        size_t stream_len, uint8_t *dst, size_t cap);

#endif /* D2K_WIREPLAN_H */
