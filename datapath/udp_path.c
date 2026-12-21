/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "d2k_udp_path.h"
#include "d2k_nl.h"
#include "d2k_packet.h"
#include "d2k_quic.h"

/* Для qsplit: найти в пачке датаграмму, в кадре CRYPTO которой лежит середина
   SNI из собранного ClientHello (mid — координата потока CRYPTO), и поставить
   её первой для replay. Остальные датаграммы сохраняют относительный порядок.
   Возвращает индекс выбранной датаграммы или SIZE_MAX, если пригодной нет. */
size_t d2k_udp_path_split_target(d2k_udp_hold_batch *b, uint64_t mid) {
    if (!b || !b->count) { return SIZE_MAX; }
    size_t idx = SIZE_MAX;
    for (size_t i = 0; i < b->count; i++) {
        d2k_packet_view pv;
        if (!d2k_packet_parse(b->packets[i], b->len[i], &pv) ||
            pv.l4 + 8 > b->len[i]) {
            continue;
        }
        const uint8_t *pl = b->packets[i] + pv.l4 + 8;
        size_t pl_len = b->len[i] - pv.l4 - 8;
        uint8_t scratch[D2K_UDP_HOLD_PACKET];
        size_t scratch_len = 0;
        if (d2k_quic_initial_split_crypto_at(pl, pl_len, mid, scratch,
                                             sizeof scratch, &scratch_len) == 0) {
            idx = i;
            break;
        }
    }
    if (idx == SIZE_MAX) { return SIZE_MAX; }
    if (idx > 0) {
        uint32_t rid = b->ids[idx];
        size_t rlen = b->len[idx];
        uint32_t rmark = b->marks[idx];
        uint8_t rpkt[D2K_UDP_HOLD_PACKET];
        memcpy(rpkt, b->packets[idx], rlen);
        for (size_t i = idx; i > 0; i--) {
            b->ids[i] = b->ids[i - 1];
            b->len[i] = b->len[i - 1];
            b->marks[i] = b->marks[i - 1];
            memcpy(b->packets[i], b->packets[i - 1], b->len[i - 1]);
        }
        b->ids[0] = rid;
        b->len[0] = rlen;
        b->marks[0] = rmark;
        memcpy(b->packets[0], rpkt, rlen);
    }
    return idx;
}

void d2k_udp_path_release(void *ctx, const d2k_udp_hold_batch *b) {
    d2k_udp_path *pp = ctx;
    if (!pp || !b || !b->count) { return; }
    /* The hold transaction closes with the slot; otherwise the next packet on
       the same 5-tuple would be held against originals that are gone. */
    d2k_session_udp_hold_end(pp->sess, &b->key);
    (void)d2k_udp_out_batch(pp->out, b, D2K_NF_ACCEPT, 0, pp->now_ns, pp->now_ns, pp->seq);
}

int d2k_udp_path_pre(d2k_udp_path *pp, uint32_t id, const uint8_t *pkt,
                     size_t len, uint32_t mark, uint64_t now_ns, d2k_key *key) {
    if (!pp || !pp->hold || !key) { return 0; }
    pp->now_ns = now_ns;
    /* Expired slots go first (review N1).  Otherwise feed() would expire this
       flow's own slot after hold_begin, its release would end the session's
       hold, and the session would apply a plan to a packet the new slot
       owns: reclaimed as a plain ACCEPT, the plan recorded with nothing on
       the wire.  Flushed here, begin opens a fresh hold and the session says
       ready: the plan goes through the replay path. */
    (void)d2k_udp_hold_flush(pp->hold, now_ns, d2k_udp_path_release, pp);
    if (!d2k_session_udp_hold_begin(pp->sess, pkt, len, now_ns, key)) { return 0; }
    if (!d2k_udp_hold_feed_marked(pp->hold, key, id, pkt, len, mark, now_ns,
                                  d2k_udp_path_release, pp)) {
        d2k_session_udp_hold_end(pp->sess, key);
        return 0;
    }
    return 1;
}

int d2k_udp_path_post(d2k_udp_path *pp, int fed, const d2k_key *key,
                      const d2k_result *res, d2k_udp_hold_batch *batch) {
    if (!pp || !res) { return D2K_UDP_PATH_NORMAL; }
    /* Only an ID the hold took is held; a wait for anything else (e.g. a
       first IPv4 fragment hold_begin refused) keeps the caller's verdict
       (review N4). */
    if (res->udp_hold_wait) { return fed ? D2K_UDP_PATH_HELD : D2K_UDP_PATH_NORMAL; }
    if (res->udp_hold_ready) {
        if (pp->hold && batch && d2k_udp_hold_take(pp->hold, key, pp->now_ns, batch) &&
            batch->count > 0) {
            d2k_session_udp_hold_replay(pp->sess, key);
            return D2K_UDP_PATH_REPLAY;
        }
        d2k_session_udp_hold_end(pp->sess, key);
        return D2K_UDP_PATH_LOST;
    }
    if (fed && pp->hold) {
        d2k_udp_hold_batch b;
        if (d2k_udp_hold_take(pp->hold, key, pp->now_ns, &b) && b.count > 0) {
            d2k_udp_path_release(pp, &b);
            return D2K_UDP_PATH_RECLAIMED;
        }
        d2k_session_udp_hold_end(pp->sess, key);
    }
    return D2K_UDP_PATH_NORMAL;
}

void d2k_udp_path_read(d2k_udp_path *pp, uint64_t now_ns) {
    if (!pp) { return; }
    pp->rseq++;
    pp->seq = pp->rseq;
    pp->now_ns = now_ns;
}

size_t d2k_udp_path_expire(d2k_udp_path *pp, uint64_t now_ns, int read_follows) {
    if (!pp || !pp->hold) { return 0; }
    pp->now_ns = now_ns;
    pp->seq = read_follows ? pp->rseq + 1 : D2K_UDP_SEQ_NONE;
    return d2k_udp_hold_flush(pp->hold, now_ns, d2k_udp_path_release, pp);
}

int d2k_udp_path_passed(d2k_udp_path *pp, const uint8_t *pkt, size_t len,
                        uint32_t mark, uint64_t now_ns) {
    if (!pp || !pp->out || !pp->out->can_resend || !pp->out->follow ||
        !pkt || len < 20 || (pkt[0] >> 4) != 4 ||
        !d2k_session_udp_opening(pp->sess, pkt, len)) {
        return 0;
    }
    if (!d2k_udp_out_neutral(pp->out, mark, 4)) {
        if (pp->out->marked) { pp->out->marked(pp->out->ctx, pkt, len, mark); }
        return 0;
    }
    return d2k_udp_follow_mark(pp->out->follow, pkt, len, now_ns, 0, pp->seq) == 0;
}

int d2k_udp_path_planned(d2k_udp_path *pp, const uint8_t *pkt, size_t len,
                         uint32_t mark, uint64_t at_ns, uint64_t now_ns) {
    if (!pp || !pp->out || !pp->out->can_resend || !pp->out->follow ||
        !pkt || len < 20 || (pkt[0] >> 4) != 4 || !d2k_udp_out_neutral(pp->out, mark, 4)) {
        return 0;
    }
    return d2k_udp_follow_mark(pp->out->follow, pkt, len, now_ns, at_ns, pp->seq) == 0;
}

int d2k_udp_port_defer(d2k_udp_path *pp, const d2k_nl_pkt *np, const d2k_result *res, uint64_t revision) {
    d2k_port_wait *free_slot = NULL;
    for (size_t i=0; i<D2K_UDP_HOLD_SLOTS; ++i) {
        d2k_port_wait *w = &pp->port_waits[i];
        if (!w->gen) { free_slot = w; continue; }
        if (d2k_key_equal(&w->key, &res->key)) { free_slot = w; break; }
    }
    if (!free_slot) return 0;
    if (!free_slot->gen) ++pp->port_wait_count;
    *free_slot = (d2k_port_wait){.np=*np, .key=res->key, .flow=res->lowport_flow,
        .gen=res->lowport_wait_gen, .revision=revision, .mid=res->udp_split_mid,
        .split=res->udp_hold_qsplit, .split2=res->udp_hold_qsplit2,
        .mid_valid=res->udp_split_mid_valid};
    free_slot->np.payload=NULL;
    return 1;
}

int d2k_udp_port_resume(d2k_udp_path *pp, void *rules, d2k_lowport_gate_fn gate,
                        d2k_lowport_expire_fn forget, d2k_port_wait *out) {
    uint64_t now=pp->now_ns;
    if (!pp->port_wait_count) return 0;
    for (size_t i=0; i<D2K_UDP_HOLD_SLOTS; ++i) {
        d2k_port_wait *w=&pp->port_waits[i];
        if (!w->gen) continue;
        uint16_t port=0;
        int owned = d2k_udp_hold_has(pp->hold,&w->key,w->np.id);
        int current = owned && w->revision == d2k_session_plan_revision(pp->sess);
        int ready = current ? gate(rules, &w->flow,
                                        w->gen, now, 0, &port) : 0;
        if (ready < 0) continue;
        *out=*w;
        w->gen=0;
        --pp->port_wait_count;
        if (ready) return 1;
        /* On expiry/overflow the hold already returned all IDs. A stale
           completion must never take a different batch for the same key. */
        forget(rules,&out->flow,0,out->gen);
        if (owned) {
            d2k_udp_hold_batch b;
            if (d2k_udp_hold_take(pp->hold,&out->key,now,&b))
                d2k_udp_path_release(pp,&b);
        }
    }
    return 0;
}

void d2k_udp_log_tuple(const d2k_nl_pkt *np, char *o, size_t cap) {
    if (!cap || !o) return;
    snprintf(o,cap,"?");
    if (!np || !np->have_payload || !np->payload || np->payload_len<20) return;
    const uint8_t *p=np->payload;
    unsigned ver=p[0]>>4;
    char src[INET6_ADDRSTRLEN], dst[INET6_ADDRSTRLEN];
    size_t off, end;
    unsigned proto;
    if (ver==6) {
        if (np->payload_len<40 || !inet_ntop(AF_INET6,p+8,src,sizeof src) ||
            !inet_ntop(AF_INET6,p+24,dst,sizeof dst)) return;
        off=40;
        end=40+d2k_packet_u16(p+4);
        if (end>np->payload_len) end=np->payload_len;
        proto=p[6];
        /* Log only headers visible in this fragment. Do not infer ports
           from ciphertext, later fragments or bytes past the IP payload. */
        while (proto==0 || proto==43 || proto==60 || proto==44 || proto==51) {
            if (end-off<8) break;
            size_t size=((size_t)p[off+1]+1)*8;
            if (proto==44) {
                if (d2k_packet_u16(p+off+2)&0xfff8u) break;
                size=8;
            } else if (proto==51) {
                size=((size_t)p[off+1]+2)*4;
                if (size<12) break;
            }
            if (size>end-off) break;
            proto=p[off];
            off+=size;
        }
        snprintf(o,cap,"[%s]->[%s]/%u",src,dst,proto);
    } else if (ver==4) {
        if (!inet_ntop(AF_INET,p+12,src,sizeof src) ||
            !inet_ntop(AF_INET,p+16,dst,sizeof dst)) return;
        off=(p[0]&15u)*4;
        end=d2k_packet_u16(p+2);
        if (end>np->payload_len) end=np->payload_len;
        proto=p[9];
        snprintf(o,cap,"%s->%s/%u",src,dst,proto);
        if (off<20 || off>end || (d2k_packet_u16(p+6)&0x1fffu)) return;
    } else return;
    if ((proto!=17 && proto!=6) || end-off<(proto==17 ? 8u : 20u)) return;
    snprintf(o,cap,ver==6 ? "[%s]:%u->[%s]:%u/%u" : "%s:%u->%s:%u/%u",
             src,(unsigned)d2k_packet_u16(p+off),dst,(unsigned)d2k_packet_u16(p+off+2),proto);
}
