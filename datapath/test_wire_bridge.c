/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "d2k_synth.h"
#include "d2k_plan_bridge.h"

int main(void) {
    const uint8_t stream[] = {1, 2, 3, 4, 5};
    const uint8_t bytes[] = {9, 0, 7};
    const d2k_box_props box = {0};
    const d2k_syn_in in = {.box=&box, .bytes_len=sizeof stream, .transport=6};
    const d2k_syn_model model = {.decision_len=sizeof bytes, .tolerates_overlap=1};
    d2k_wire_program w;
    d2k_plan *p = NULL;
    char err[256];
    d2k_pkt pkt = {.payload=stream, .payload_len=sizeof stream, .seq=107};
    d2k_actions a;
    assert(!d2k_syn_program_replace(&in, &model, bytes, sizeof bytes, &w));
    assert(w.n == 2);
    size_t total = w.seg[0].len + w.seg[1].len;
    assert(!d2k_plan_from_stream(&w, stream, sizeof stream, &p, err, sizeof err));
    /* Синтез вправе сразу использовать буфер для следующего опыта. */
    memset(&w, 0, sizeof w);
    assert(!d2k_plan_apply(p, NULL, &pkt, &a));
    /* ЛИТЕРАЛ СТАЛ ПРИСТАВКОЙ ПЕРВОГО СЕГМЕНТА НАГРУЗКИ, а не отдельной
       посылкой: так дальняя сторона сочтёт его повтором, а сторона, читающая
       по порядку прихода, положит его в начало потока. */
    assert(a.n == 1 && a.fate == D2K_ORIG_DROP);
    assert(a.v[0].kind == D2K_EMIT_PAYLOAD && a.v[0].bytes == stream);
    assert(a.v[0].len == sizeof stream);
    assert(a.v[0].pre_len == sizeof bytes && a.v[0].pre != NULL);
    assert(!memcmp(a.v[0].pre, bytes, sizeof bytes));
    assert(a.v[0].pre_len + a.v[0].len == total);
    /* Номер сдвинут на длину приставки назад — иначе приставка не повтор. */
    assert(a.v[0].seq == pkt.seq - (uint32_t)sizeof bytes);
    d2k_actions_free(&a);
    d2k_plan_free(p);

    assert(!d2k_wire_stream(&w, 0, 2, 11));
    assert(!d2k_wire_stream(&w, 2, 3, 23));
    assert(!d2k_wire_set_ttl(&w, 1, 31));
    assert(!d2k_wire_set_urg(&w, 1, 2));
    assert(!d2k_wire_set_bad_checksum(&w, 1));
    assert(!d2k_plan_from_stream(&w, stream, sizeof stream, &p, err, sizeof err));
    assert(d2k_plan_poison_used(p) == D2K_POISON_BADSUM);
    assert(!d2k_plan_apply(p, NULL, &pkt, &a));
    assert(a.n == 2 && a.v[0].delay_us == 11 && a.v[1].delay_us == 23);
    assert(a.v[1].bytes == stream + 2 && a.v[1].seq == pkt.seq + 2);
    assert(a.v[1].ttl == 31 && a.v[1].urgent && a.v[1].urgent_ptr == 2);
    assert(a.v[1].poison == D2K_POISON_BADSUM && !a.v[0].poison);
    d2k_actions_free(&a);
    pkt.payload = (const uint8_t *)"other";
    assert(d2k_plan_apply(p, NULL, &pkt, &a) < 0 && !a.n);
    d2k_plan_free(p);

    w.seg[1].off = 1;
    assert(d2k_plan_from_stream(&w, stream, sizeof stream, &p, err, sizeof err) < 0);
    assert(!p && *err);
    w.seg[0].src = D2K_WIRE_LITERAL;
    w.seg[0].len = D2K_WIRE_LITERAL_MAX + 1;
    assert(d2k_plan_from_stream(&w, stream, sizeof stream, &p, err, sizeof err) < 0);
    assert(!p && strstr(err, "литерал"));
    puts("wire_bridge: OK");
    return 0;
}
