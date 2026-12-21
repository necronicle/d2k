/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_INFERENCE_CANCEL_H
#define D2K_INFERENCE_CANCEL_H
typedef struct { int (*cancelled)(void *); void *context; } d2k_inference_control;
static inline int d2k_inference_stopped(const d2k_inference_control *c) {
    return c && c->cancelled && c->cancelled(c->context);
}
#endif
