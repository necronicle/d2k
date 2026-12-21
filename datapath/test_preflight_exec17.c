/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Compile the production parser with the executor-17 capability ceiling.
 * The wire schema and rejection path are unchanged. No runtime override. */
#include "d2k_plan.h"
#undef D2K_EXEC_VERSION
#define D2K_EXEC_VERSION 17
#include "plan_parse.c"
