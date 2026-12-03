/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#ifndef D2K_INFERENCE_CANCEL_H
#define D2K_INFERENCE_CANCEL_H
typedef struct { int (*cancelled)(void *); void *context; } d2k_inference_control;
static inline int d2k_inference_stopped(const d2k_inference_control *c) {
    return c && c->cancelled && c->cancelled(c->context);
}
#endif
