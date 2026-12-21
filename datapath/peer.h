/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#ifndef D2K_PEER_H
#define D2K_PEER_H
#include "d2k_track.h"
#include <string.h>

/* BEP 3. Only the start of a byte stream is eligible. Never learn an
 * address from a peer: web and tracker connections may share that IP. */
static int bt_handshake(const uint8_t *p, size_t n) {
    return n >= 20 && p[0] == 19 && !memcmp(p + 1, "BitTorrent protocol", 19);
}

/* BEP 5. Limit work on unrelated datagrams. Check the top-level message
 * type and transaction, plus the node ID in the matching a/r dictionary. */
typedef struct {
    const uint8_t *p, *end;
    unsigned left;
} bt_reader;

static int bt_string(bt_reader *r, const uint8_t **p, size_t *n) {
    const uint8_t *start = r->p;
    size_t len = 0;
    while (r->p < r->end && *r->p >= '0' && *r->p <= '9') {
        if (r->p - start >= 4 || (r->p != start && *start == '0'))
            return 0;
        len = len * 10 + (*r->p++ - '0');
    }
    if (r->p == start || r->p == r->end || *r->p++ != ':' || len > (size_t)(r->end - r->p))
        return 0;
    *p = r->p;
    *n = len;
    r->p += len;
    return 1;
}
static int bt_value(bt_reader *r, unsigned depth, int *node) {
    if (depth > 5 || !r->left || r->p == r->end)
        return 0;
    r->left--;
    uint8_t type = *r->p;
    const uint8_t *v;
    size_t n;
    if (type == 'i') {
        r->p++;
        if (r->p < r->end && *r->p == '-')
            r->p++;
        const uint8_t *start = r->p;
        while (r->p < r->end && *r->p >= '0' && *r->p <= '9')
            r->p++;
        return r->p > start && r->p < r->end && *r->p++ == 'e';
    }
    if (type != 'l' && type != 'd')
        return bt_string(r, &v, &n);
    r->p++;
    while (r->p < r->end && *r->p != 'e') {
        if (type == 'd') {
            if (!bt_string(r, &v, &n))
                return 0;
            if (node && n == 2 && !memcmp(v, "id", 2)) {
                if (*node || !bt_string(r, &v, &n) || n != 20)
                    return 0;
                *node = 1;
                continue;
            }
        }
        if (!bt_value(r, depth + 1, NULL))
            return 0;
    }
    return r->p < r->end && *r->p++ == 'e';
}
static int bt_dht(const uint8_t *p, size_t len) {
    if (len < 40 || len > 4096 || *p != 'd' || p[len - 1] != 'e')
        return 0;
    bt_reader r = {p + 1, p + len - 1, 96};
    int a = 0, b = 0, q = 0, y = 0, t = 0;
    for (int i = 0; r.p < r.end && i < 24; i++) {
        const uint8_t *v;
        size_t n;
        if (!bt_string(&r, &v, &n))
            return 0;
        int key = n == 1 ? v[0] : 0;
        if (key == 'y' || key == 't' || key == 'q') {
            if (!bt_string(&r, &v, &n) || !n)
                return 0;
            if (key == 'y') {
                if (y || n != 1)
                    return 0;
                y = v[0];
            }
            if (key == 't') {
                if (t)
                    return 0;
                t = 1;
            }
            if (key == 'q') {
                if (q)
                    return 0;
                q = (n == 4 && !memcmp(v, "ping", 4)) || (n == 9 && !memcmp(v, "find_node", 9)) ||
                    (n == 9 && !memcmp(v, "get_peers", 9)) ||
                    (n == 13 && !memcmp(v, "announce_peer", 13));
                if (!q)
                    return 0;
            }
        } else if (!bt_value(&r, 1, key == 'a' ? &a : key == 'r' ? &b : NULL))
            return 0;
    }
    return r.p == r.end && t && ((y == 'q' && q && a && !b) || (y == 'r' && b && !a && !q));
}

/* BEP 29. A SYN alone is provisional. Confirm with the reverse STATE
 * acknowledging the actual sequence, then require direction-specific IDs. */
static int bt_utp(d2k_flow *f, const uint8_t *p, size_t n, int low) {
    if (n < 20 || (p[0] & 15) != 1 || p[0] > 0x41)
        return 0;
    unsigned type = p[0] >> 4, ext = p[1];
    size_t pos = 20;
    for (unsigned i = 0; ext; i++) {
        if (i >= 4 || n - pos < 2 || (ext != 1 && ext != 2))
            return 0;
        unsigned m = p[pos + 1];
        if (!m || m % 4 || m > n - pos - 2)
            return 0;
        ext = p[pos];
        pos += 2 + m;
    }
    uint16_t id = (uint16_t)(p[2] * 256u + p[3]);
    if (type == 4 && pos == n && !p[18] && !p[19]) {
        f->bt_syn_low = (uint8_t)low;
        f->bt_id = id;
        f->bt_seq = (uint16_t)(p[16] * 256u + p[17]);
        f->bt_state = 1;
        return 1;
    }
    if (!f->bt_state || (type == 2 && pos != n))
        return 0;
    int forward = low == f->bt_syn_low;
    if (id != (uint16_t)(f->bt_id + forward))
        return 0;
    if (f->bt_state == 1) {
        if (forward || type != 2 || p[18] * 256u + p[19] != f->bt_seq)
            return 0;
        f->bt_state = 2;
    }
    if (type == 3)
        f->bt_state = 0;
    return type != 4;
}
#endif
