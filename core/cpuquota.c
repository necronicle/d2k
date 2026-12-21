/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
/* clock_gettime и nanosleep в C99 объявлены только при _POSIX_C_SOURCE. */
#define _POSIX_C_SOURCE 200809L

#include "d2k_cpuquota.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <errno.h>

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

/* --- общая квота процесса --- */

static pthread_mutex_t quota_mu = PTHREAD_MUTEX_INITIALIZER;
static d2k_cpuquota     quota_proc;

static int64_t mono_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void d2k_cpuquota_set_global(unsigned permille) {
    pthread_mutex_lock(&quota_mu);
    d2k_cpuquota_init(&quota_proc, permille);
    pthread_mutex_unlock(&quota_mu);
}

void d2k_cpuquota_gate(void) {
    pthread_mutex_lock(&quota_mu);
    if (quota_proc.permille == 0) {
        pthread_mutex_unlock(&quota_mu);
        return;
    }
    int brake = d2k_cpuquota_brake_ms(&quota_proc, d2k_cpuquota_own_ms(), mono_ms());
    if (brake > 0) {
        /* Спим, держа замок: пока доля не восстановилась, остальные потоки ждут,
           а не жгут процессор параллельно. Пауза не сокращается сигналом. */
        struct timespec pause;
        pause.tv_sec = brake / 1000;
        pause.tv_nsec = (long)(brake % 1000) * 1000000L;
        while (nanosleep(&pause, &pause) < 0 && errno == EINTR) { }
    }
    pthread_mutex_unlock(&quota_mu);
}
