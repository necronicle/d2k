/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_time.h — единицы времени.
 *
 * Отдельным заголовком, потому что нужны и службе, и сессии, а дублирование
 * констант уже стоило ошибки: на aarch64 uint64_t это unsigned long, а литерал
 * с ull — unsigned long long, и printf ловил несовпадение ширины. UINT64_C
 * задаёт тип один раз и в одном месте.
 */
#ifndef D2K_TIME_H
#define D2K_TIME_H

#include <stdint.h>

#define NS_PER_S  UINT64_C(1000000000)
#define NS_PER_MS UINT64_C(1000000)
#define NS_PER_US UINT64_C(1000)

#endif /* D2K_TIME_H */
