/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* d2k_cpuquota — СВОЯ ДОЛЯ ПРОЦЕССОРА, А НЕ ЧУЖАЯ ЗАГРУЗКА.
 *
 * Прежний регулятор смотрел свободное время машины (/proc/stat) и по нему резал
 * число одновременных замеров. На слабом роутере этого мало: один замер сам
 * занимает ядро целиком, а датапат лимитом не покрыт вовсе. Здесь счётчик
 * обратный — процесс считает СВОЙ расход процессора и держит себе не больше
 * заданной доли ядра. Очередь при этом не режется: сколько целей ждёт, столько
 * и ждёт, работа продолжается, но не быстрее квоты.
 *
 * Доля задаётся в тысячных одного ядра за окно в секунду: 500 — половина ядра,
 * 1000 — целое ядро, 0 — квота выключена (поведение прежних выпусков). */

#ifndef D2K_CPUQUOTA_H
#define D2K_CPUQUOTA_H

#include <stdint.h>

#define D2K_CPUQUOTA_WINDOW_MS 1000

typedef struct {
    unsigned permille;        /* разрешённая доля ядра в тысячных */
    int64_t  window_start_ms; /* начало текущего окна */
    uint64_t window_cpu_ms;   /* свой расход на начало окна */
    int      primed;          /* окно заведено */
    int64_t  brake_ms;        /* сколько спали в последний раз (для журнала) */
} d2k_cpuquota;

/* Свой расход процессора (utime+stime) в миллисекундах. 0, если прочитать не
 * удалось: тогда квота не действует, а не «действует как запрет». */
uint64_t d2k_cpuquota_own_ms(void);

void d2k_cpuquota_init(d2k_cpuquota *q, unsigned permille);

/* Сколько миллисекунд нужно поспать, чтобы держать долю. Считается по своему
 * расходу за окно; вызывается из главного круга перед ожиданием событий. */
int d2k_cpuquota_brake_ms(d2k_cpuquota *q, uint64_t own_cpu_ms, int64_t now_ms);

/* ОБЩАЯ КВОТА ПРОЦЕССА. Расход считает /proc/self/stat по всему процессу, значит
 * тормозить обязан каждый поток, который жжёт процессор: замер идёт в рабочих
 * потоках, и пауза в главном круге их не ограничивает (поле 08.12.2026:
 * d2kc держал 82 % ядра при квоте 50 %). */
void d2k_cpuquota_set_global(unsigned permille);

/* Вызывается потоком перед работой: спит, пока доля процесса не восстановится. */
void d2k_cpuquota_gate(void);

#endif
