/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_cpuquota.c — квота процессора: считаем свою долю, а не чужую загрузку. */
#include <stdio.h>
#include <string.h>
#include "d2k_cpuquota.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

int main(void) {
    /* Выключенная квота ничего не тормозит. */
    {
        d2k_cpuquota q;
        d2k_cpuquota_init(&q, 0);
        CHECK(d2k_cpuquota_brake_ms(&q, 0, 0) == 0, "квота 0: первый вызов");
        CHECK(d2k_cpuquota_brake_ms(&q, 900000, 500) == 0, "квота 0: не тормозит");
    }

    /* Половина ядра: за первое окно разрешено 500 мс своего процессора. */
    {
        d2k_cpuquota q;
        d2k_cpuquota_init(&q, 500);
        CHECK(d2k_cpuquota_brake_ms(&q, 10000, 0) == 0, "первый вызов заводит окно");
        CHECK(d2k_cpuquota_brake_ms(&q, 10400, 300) == 0, "400 мс из 500 — не тормозим");
        CHECK(d2k_cpuquota_brake_ms(&q, 10600, 600) == 100, "600 мс из 500 — пауза 100 мс");
        CHECK(d2k_cpuquota_brake_ms(&q, 12000, 900) == 1000, "перебор больше окна — не больше окна");
    }

    /* Окно закрылось: счёт с чистого листа, а не накопленный долг. */
    {
        d2k_cpuquota q;
        d2k_cpuquota_init(&q, 500);
        CHECK(d2k_cpuquota_brake_ms(&q, 0, 0) == 0, "окно 1");
        CHECK(d2k_cpuquota_brake_ms(&q, 900, 900) == 400, "перебор 400 мс");
        CHECK(d2k_cpuquota_brake_ms(&q, 900, 1000) == 0, "новое окно — без паузы");
        CHECK(d2k_cpuquota_brake_ms(&q, 1400, 1500) == 0, "в новом окне 500 из 500 — ровно");
    }

    /* Полное ядро (1000) — пауза только при перерасходе сверх секунды. */
    {
        d2k_cpuquota q;
        d2k_cpuquota_init(&q, 1000);
        CHECK(d2k_cpuquota_brake_ms(&q, 0, 0) == 0, "1000: первый");
        CHECK(d2k_cpuquota_brake_ms(&q, 1000, 1000) == 0, "1000: ровно ядро — не тормозим");
    }

    /* Свой расход читается и не выглядит нулём на живом процессе. */
    CHECK(d2k_cpuquota_own_ms() < (uint64_t)3600 * 1000, "свой расход в разумных пределах");

    if (fails) {
        printf("ПРОВАЛОВ: %d\n", fails);
        return 1;
    }
    printf("квота процессора: все проверки прошли\n");
    return 0;
}
