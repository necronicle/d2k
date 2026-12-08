/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */
#include "d2k_cpuquota.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Поля /proc/self/stat после имени процесса: state(0) … utime(11), stime(12). */
enum { STAT_AFTER_COMM_UTIME = 11, STAT_AFTER_COMM_STIME = 12 };

uint64_t d2k_cpuquota_own_ms(void) {
    FILE *f = fopen("/proc/self/stat", "r");
    if (!f) {
        return 0;
    }
    char buf[1024];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    if (n == 0) {
        return 0;
    }
    buf[n] = '\0';
    /* Имя процесса в скобках может содержать пробелы — отсчитываем от последней
     * закрывающей скобки, а не от начала строки. */
    char *p = strrchr(buf, ')');
    if (!p) {
        return 0;
    }
    p++;
    /* Разбор без strtok_r: на musl с -std=c99 он не объявлен, а расширения
       вроде _POSIX_C_SOURCE тянуть ради двух чисел незачем. */
    unsigned long long utime = 0, stime = 0;
    int idx = 0;
    char *cur = p;
    while (*cur) {
        while (*cur == ' ' || *cur == '\t' || *cur == '\n') {
            cur++;
        }
        if (!*cur) {
            break;
        }
        char *tok = cur;
        while (*cur && *cur != ' ' && *cur != '\t' && *cur != '\n') {
            cur++;
        }
        char stop = *cur;
        *cur = '\0';
        if (idx == STAT_AFTER_COMM_UTIME) {
            utime = strtoull(tok, NULL, 10);
        } else if (idx == STAT_AFTER_COMM_STIME) {
            stime = strtoull(tok, NULL, 10);
            *cur = stop;
            break;
        }
        idx++;
        if (!stop) {
            break;
        }
        cur++;
    }
    /* USER_HZ на целевых системах — 100 тактов в секунду: 1 такт = 10 мс. */
    return (uint64_t)(utime + stime) * 10u;
}

void d2k_cpuquota_init(d2k_cpuquota *q, unsigned permille) {
    if (!q) {
        return;
    }
    memset(q, 0, sizeof *q);
    q->permille = permille > 1000u ? 1000u : permille;
}

int d2k_cpuquota_brake_ms(d2k_cpuquota *q, uint64_t own_cpu_ms, int64_t now_ms) {
    if (!q || q->permille == 0) {
        return 0;
    }
    if (!q->primed) {
        q->primed = 1;
        q->window_start_ms = now_ms;
        q->window_cpu_ms = own_cpu_ms;
        return 0;
    }
    int64_t elapsed = now_ms - q->window_start_ms;
    if (elapsed >= D2K_CPUQUOTA_WINDOW_MS) {
        /* Окно закрылось: доля считалась по нему, дальше — с чистого листа. */
        q->window_start_ms = now_ms;
        q->window_cpu_ms = own_cpu_ms;
        return 0;
    }
    if (elapsed <= 0) {
        return 0;
    }
    uint64_t used = own_cpu_ms > q->window_cpu_ms ? own_cpu_ms - q->window_cpu_ms : 0;
    /* Разрешено за окно: permille миллисекунд на 1000 мс окна. */
    uint64_t allowed = (uint64_t)q->permille;
    if (used <= allowed) {
        return 0;
    }
    uint64_t over = used - allowed;
    if (over > (uint64_t)D2K_CPUQUOTA_WINDOW_MS) {
        over = D2K_CPUQUOTA_WINDOW_MS;
    }
    q->brake_ms = (int64_t)over;
    return (int)over;
}
