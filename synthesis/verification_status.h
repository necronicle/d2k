/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#ifndef D2K_VERIFICATION_STATUS_H
#define D2K_VERIFICATION_STATUS_H
typedef enum {
    D2K_VF_ERROR=-1,D2K_VF_FOREIGN=0,D2K_VF_UNKNOWN=1,D2K_VF_OBSERVED=2,
    D2K_VF_NOT_MET=3,D2K_VF_DUPLICATE=4,D2K_VF_CONFLICT=5,
    D2K_VF_APP_NOT_MET=6,D2K_VF_QUERY_OBSERVED=7
} d2k_verification_status;
#endif
