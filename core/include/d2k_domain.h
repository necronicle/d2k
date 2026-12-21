/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_DOMAIN_H
#define D2K_DOMAIN_H
/* ASCII DNS wire names; IDNs arrive as A-labels, not raw Unicode. */
int d2k_domain_normalize(const char *name, char out[256]);
int d2k_domain_base(const char *name, char out[256]);
/* Includes suffix itself; refuses public/private suffixes and invalid names. */
int d2k_domain_member(const char *name, const char *suffix);
#endif
