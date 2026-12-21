/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TOKEN_CONTENT_H
#define D2K_TOKEN_CONTENT_H
#include "../detect/include/d2k_detect.h"
/* Derive a same-length token-content question from a measured ClientHello.
 * Only the additional prefix is changed; caller preserves the original.
 * 1 changed, 0 ineligible/identical, -1 invalid output. No network claims. */
int d2k_token_content_question(const d2k_trigger *,uint8_t *,size_t);
#endif
