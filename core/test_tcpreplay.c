/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_tcpreplay.c — что утверждается про отправитель программы.
 *
 * Без сети: отправка подменяется заглушкой, и проверяется главное — прибор
 * отправляет ровно то, что описывает программа, с теми же номерами и в том же
 * порядке; «не удалось отправить» — отдельный исход, а не тишина.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "d2k_tcpreplay.h"

static int fails;
#define CHECK(c, m) do { if (!(c)) { fprintf(stderr, "FAIL: %s\n", m); fails++; } } while (0)

static d2k_tcpreplay_seg seen[8];
static int nseen, fail_at = -1;

static int stub(const d2k_tcpreplay_seg *s, const char *ip, uint16_t port, int fam,
                uint32_t mark, void *ctx) {
    (void)ip; (void)port; (void)fam; (void)mark; (void)ctx;
    if (fail_at >= 0 && nseen == fail_at) { return -EAGAIN; }
    if (nseen < 8) { seen[nseen] = *s; }
    nseen++;
    return 0;
}

int main(void) {
    static uint8_t stream[64];
    for (size_t i = 0; i < sizeof stream; i++) { stream[i] = (uint8_t)(i + 1); }
    const uint8_t lit[] = {0xAA, 0xBB, 0xCC};

    /* Один срез: номер = isn, без приставки. */
    d2k_wire_program p;
    d2k_wire_reset(&p, "прибор");
    CHECK(d2k_wire_stream(&p, 10, 20, 0) == 0, "срез не задан");
    d2k_tcpreplay_seg s[8];
    CHECK(d2k_tcpreplay_build(&p, stream, sizeof stream, 1000, s, 8) == 1, "сегмент не собран");
    CHECK(s[0].seq == 1010 && s[0].len == 20 && s[0].bytes == stream + 10,
          "номер или байты сегмента не те");

    /* Литерал перед срезом: приставка, номер сдвинут назад на её длину. */
    d2k_wire_reset(&p, "прибор");
    CHECK(d2k_wire_literal(&p, lit, 3, 0) == 0, "литерал не задан");
    CHECK(d2k_wire_stream(&p, 0, 5, 0) == 0, "срез не задан");
    CHECK(d2k_tcpreplay_build(&p, stream, sizeof stream, 1000, s, 8) == 1, "приставка не собрана");
    CHECK(s[0].pre_len == 3 && s[0].seq == 1000 - 3, "номер не сдвинут назад на приставку");
    /* Содержимое приставки обязано сохраниться: иначе два разных литерала одной
       длины дают один и тот же сегмент. */
    CHECK(s[0].pre_bytes && !memcmp(s[0].pre_bytes, lit, 3), "содержимое приставки потеряно");
    /* Номер ниже начала нумерации — тот же отказ, что у исполнителя. */
    CHECK(d2k_tcpreplay_build(&p, stream, sizeof stream, 1, s, 8) == 0,
          "приставка ушла ниже начала нумерации");

    /* Литерал в конце программы — невыразимо. */
    d2k_wire_reset(&p, "прибор");
    CHECK(d2k_wire_stream(&p, 0, 5, 0) == 0, "срез не задан");
    CHECK(d2k_wire_literal(&p, lit, 3, 0) == 0, "литерал не задан");
    CHECK(d2k_tcpreplay_build(&p, stream, sizeof stream, 1000, s, 8) == 0,
          "литерал в конце принят за отправляемый");

    /* Заглушка вместо провода: ушло столько же, сколько в программе. */
    d2k_wire_reset(&p, "прибор");
    CHECK(d2k_wire_stream(&p, 0, 5, 0) == 0 && d2k_wire_stream(&p, 5, 5, 0) == 0, "срезы не заданы");
    d2k_tcpreplay_send_hook = stub;
    d2k_tcpreplay_opt o;
    memset(&o, 0, sizeof o);
    o.ip = "127.0.0.1"; o.port = 443; o.family = 4; o.program = &p;
    o.stream = stream; o.stream_len = sizeof stream; o.isn = 7000;
    nseen = 0; fail_at = -1;
    d2k_tcpreplay_res r = d2k_tcpreplay(&o);
    /* Без слушателя «промолчали» утверждать НЕЛЬЗЯ: исход — «не наблюдали». */
    CHECK(r.status == D2K_TCPREPLAY_UNOBSERVED, "без слушателя заявлена тишина");
    /* Слушатель есть, отправлено всё — вот теперь тишина законна. */
    d2k_tcpreplay_listen_ready = 1;
    nseen = 0;
    r = d2k_tcpreplay(&o);
    CHECK(r.status == D2K_TCPREPLAY_SILENT, "со слушателем тишина не названа");
    d2k_tcpreplay_listen_ready = 0;
    CHECK(r.sent == 2 && nseen == 2, "отправлено не столько, сколько в программе");
    CHECK(seen[0].seq == 7000 && seen[1].seq == 7005, "номера отправленных сегментов не те");

    /* Отказ отправки — отдельный исход, а не тишина. */
    nseen = 0; fail_at = 1;
    r = d2k_tcpreplay(&o);
    CHECK(r.status == D2K_TCPREPLAY_NOSEND && r.sent == 1 && r.err == EAGAIN,
          "отказ отправки принят за тишину");

    /* Остановка по флагу: неполная отправка — «не наблюдали», а не тишина. */
    {
        static volatile sig_atomic_t stop = 1;
        d2k_tcpreplay_opt o2 = o;
        o2.stop = &stop;
        nseen = 0; fail_at = -1;
        r = d2k_tcpreplay(&o2);
        CHECK(r.status == D2K_TCPREPLAY_UNOBSERVED && r.sent == 0,
              "остановка до отправки названа тишиной");
    }

    /* Нет задания — отдельный исход. */
    o.stream_len = 0;
    CHECK(d2k_tcpreplay(&o).status == D2K_TCPREPLAY_NOTASK, "пустой вход не назван");

    d2k_tcpreplay_send_hook = NULL;
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("отправитель программы: все проверки прошли\n");
    return 0;
}
