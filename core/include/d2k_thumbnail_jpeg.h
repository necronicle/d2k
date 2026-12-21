/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_THUMBNAIL_JPEG_H
#define D2K_THUMBNAIL_JPEG_H
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
static inline int d2k_thumbnail_public_ip(const char *s) {
    struct in_addr addr;
    if (inet_pton(AF_INET, s, &addr) != 1) return 0;
    uint32_t v = ntohl(addr.s_addr), a = v >> 24, b = (v >> 16) & 255;
    return a && a != 10 && a != 127 && a < 224 &&
        !(a == 100 && b >= 64 && b <= 127) && !(a == 169 && b == 254) &&
        !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && b == 168) &&
        !(a == 198 && (b == 18 || b == 19)) &&
        (v >> 8) != 0xc00000 && (v >> 8) != 0xc00002 &&
        (v >> 8) != 0xc63364 && (v >> 8) != 0xcb0071;
}

/* curl checks the server certificate for "i.ytimg.com" even with --resolve. Keep the
 * final JPEG marker separate from curl's HTTP status. No image on flash. */
static inline int d2k_thumbnail_jpeg_tls(const char *ip, const char *tls, int timeout) {
    char cmd[512], resolve[80] = "";
    int family = 4;
    if (ip) {
        struct in6_addr addr;
        if (inet_pton(AF_INET6, ip, &addr) == 1) {
            /* Only global unicast candidates from the DNS worker. */
            if ((addr.s6_addr[0] & 0xe0) != 0x20) return 0;
            family = 6;
            snprintf(resolve, sizeof resolve, "--resolve 'i.ytimg.com:443:[%s]'", ip);
        } else {
            if (!d2k_thumbnail_public_ip(ip)) return 0;
            snprintf(resolve, sizeof resolve, "--resolve i.ytimg.com:443:%s", ip);
        }
    }
    snprintf(cmd, sizeof cmd, "curl -q -%d --noproxy '*' -s --connect-timeout 3 "
             "--max-time %d --max-filesize 524288 --tlsv%s --tls-max %s %s -w '%%{http_code}' "
             "https://" "i.ytimg.com" "/vi/dQw4w9WgXcQ/hqdefault.jpg", family, timeout, tls, tls, resolve);
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;
    unsigned char first[3], tail[5] = {0}, buf[4096];
    size_t total = 0, n;
    while ((n = fread(buf, 1, sizeof buf, fp)) != 0) {
        if (total < sizeof first) {
            size_t take = sizeof first - total;
            memcpy(first + total, buf, n < take ? n : take);
        }
        if (n >= sizeof tail) memcpy(tail, buf + n - sizeof tail, sizeof tail);
        else {
            memmove(tail, tail + n, sizeof tail - n);
            memcpy(tail + sizeof tail - n, buf, n);
        }
        total += n;
        if (total > 524288 + 3) break;
    }
    int complete = feof(fp) && !ferror(fp);
    return pclose(fp) == 0 && complete && total >= 8 && total <= 524288 + 3 &&
        !memcmp(first, "\xff\xd8\xff", 3) && !memcmp(tail, "\xff\xd9""200", 5);
}

#endif
