/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TCP16_MAP_H
#define D2K_TCP16_MAP_H
#include <stdint.h>
#include <stddef.h>
#include "tcp16_ranges.inc"

/* Zero is never a route. Only exact adjacent intervals belonging to one
 * origin are coalesced. A /64 boundary is checked for every IPv6 interval
 * when generating the table, including both endpoints. */
static inline unsigned t16_net_for_asn(uint32_t asn) {
    unsigned lo=1, hi=D2K_TCP16_COUNT+1;
    while(lo<hi) {
        unsigned mid=lo+(hi-lo)/2;
        if(asn<t16_asns[mid])hi=mid;
        else if(asn>t16_asns[mid])lo=mid+1;
        else return mid;
    }
    return 0;
}

static inline unsigned t16_net_for_ip(const uint8_t *addr,unsigned family) {
    if(!addr || (family!=4 && family!=6))return 0;
    uint64_t key=0;
    for(unsigned i=0;i<(family==4?4u:8u);i++)key=(key<<8)|addr[i];
    size_t lo=0,hi=family==4?sizeof t16_ids4:sizeof t16_ids6;
    while(lo<hi) {
        size_t mid=lo+(hi-lo)/2;
        uint64_t begin=family==4?t16_bounds4[mid][0]:t16_bounds6[mid][0];
        uint64_t end=family==4?t16_bounds4[mid][1]:t16_bounds6[mid][1];
        if(key<begin)hi=mid;
        else if(key>end)lo=mid+1;
        else return family==4?t16_ids4[mid]:t16_ids6[mid];
    }
    return 0;
}
#endif
