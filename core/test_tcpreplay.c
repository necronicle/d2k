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

/* ПАКЕТ СОБИРАЕТСЯ ПРАВИЛЬНО — это проверяется здесь, а не на роутере: иначе
 * первый полевой запуск станет отладкой сборщика заголовков. */
static void test_packet(void) {
    static const uint8_t src[4] = {192, 168, 1, 2}, dst[4] = {93, 184, 216, 34};
    uint8_t hello[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    d2k_tcpreplay_seg g;
    memset(&g, 0, sizeof g);
    g.bytes = hello; g.len = 5; g.seq = 0x11223344; g.ttl = 64;
    uint8_t buf[128];
    const size_t n = d2k_tcpreplay_packet(&g, src, dst, 40000, 443, 0x55667788, 0x18, 64, buf, sizeof buf);
    CHECK(n == 20 + 20 + 5, "длина пакета не та");
    CHECK(buf[0] == 0x45 && buf[9] == 6, "заголовок IP не тот");
    CHECK(buf[12] == 192 && buf[16] == 93, "адреса не те");
    CHECK(buf[24] == 0x11 && buf[25] == 0x22 && buf[26] == 0x33 && buf[27] == 0x44,
          "номер последовательности не тот");
    CHECK(buf[33] == 0x18, "флаги не те");
    CHECK(!memcmp(buf + 40, hello, 5), "нагрузка не та");
    /* Сумма TCP должна сходиться: считаем её заново по тем же правилам. */
    uint32_t sum = 0;
    const uint8_t *t = buf + 20;
    sum += 0xC0A8 + 0x0102;            /* 192.168.1.2 */
    sum += 0x5DB8 + 0xD822;            /* 93.184.216.34 */
    sum += 6 + (uint32_t)(20 + 5);     /* протокол и длина */
    for (size_t i = 0; i + 1 < 20 + 5; i += 2) { sum += ((uint32_t)t[i] << 8) | t[i + 1]; }
    if ((20 + 5) & 1) { sum += (uint32_t)t[24] << 8; }
    while (sum >> 16) { sum = (sum & 0xffff) + (sum >> 16); }
    CHECK((uint16_t)~sum == 0, "сумма TCP не сходится");
    /* Неверная сумма — часть опыта, а не ошибка: должна отличаться. */
    const uint16_t good = (uint16_t)((t[16] << 8) | t[17]);
    g.bad_checksum = 1;
    d2k_tcpreplay_packet(&g, src, dst, 40000, 443, 0, 0x18, 64, buf, sizeof buf);
    CHECK((((buf + 20)[16] << 8) | (buf + 20)[17]) != good, "признак неверной суммы не применён");
    /* Приставка идёт впереди нагрузки. */
    g.bad_checksum = 0;
    g.pre_bytes = hello + 5; g.pre_len = 3;
    const size_t m = d2k_tcpreplay_packet(&g, src, dst, 40000, 443, 0, 0x18, 64, buf, sizeof buf);
    CHECK(m == 20 + 20 + 8 && !memcmp(buf + 40, hello + 5, 3), "приставка не впереди");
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
    test_packet();
    if (fails) { fprintf(stderr, "ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("отправитель программы: все проверки прошли\n");
    return 0;
}
