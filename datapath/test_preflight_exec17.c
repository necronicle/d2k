/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* Compile the production parser with the executor-17 capability ceiling.
 * The wire schema and rejection path are unchanged. No runtime override. */
#include "d2k_plan.h"
#undef D2K_EXEC_VERSION
#define D2K_EXEC_VERSION 17
#include "plan_parse.c"
