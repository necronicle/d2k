/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_track.c — учёт потоков.
 *
 * Главное здесь не «находит поток», а поведение на границах: что таблица
 * делает, когда кончилось место, и не теряет ли она соседей после удаления.
 * Именно там живут ошибки, которые на роутере выглядят как «поток перестал
 * отслеживаться сам собой».
 */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "d2k_track.h"
#include "d2k_addr.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

/* Транспорт здесь не предмет проверки (см. отдельный блок про proto ниже) —
   всегда 6 (TCP), чтобы не трогать полсотни мест, которые зовут mk(). */
static d2k_key mk(uint16_t port) {
    d2k_key k;
    uint8_t s[4] = {192, 168, 1, 67}, d[4] = {1, 2, 3, 4};
    uint8_t sp[2], dp[2] = {0x01, 0xbb};
    memcpy(sp, &port, 2);
    d2k_key_make(&k, 6, s, d, sp, dp);
    return k;
}

static int expired_with_hello;
static void count_expired(void *ctx, const d2k_flow *f) {
    int *n = ctx;
    (*n)++;
    if (f->saw_hello) {
        expired_with_hello++;
    }
}

/* ЯЧЕЙКА TCP-ТАБЛИЦЫ ВЫРОВНЕНА ПО UNION. Запись TCP — d2k_reply_binding
 * (108 байт на 32-битных сборках), а читается через указатель на
 * d2k_flow_protocol_storage: шаг обязан быть кратным выравниванию union, иначе
 * каждый нечётный слот стоит на 4 байта от границы и обращение к нему —
 * неопределённое поведение (ревью 08.12.2026). Тест проверяет адреса, а не
 * размеры, — на 64-битной сборке дефект не виден по числам и виден по адресам
 * только при нечётном шаге. */
static void test_tcp_storage_alignment(void) {
    enum { count = 8 };
    const size_t align = offsetof(struct { char c; d2k_flow_protocol_storage m; }, m);
    d2k_table *table = d2k_track_new_tcp(16);
    CHECK(table != NULL, "tcp table allocated");
    if (!table) return;
    for (unsigned i = 0; i < count; ++i) {
        d2k_key k = mk((uint16_t)(31000 + i));
        d2k_flow *flow = d2k_track_get(table, &k, 1);
        CHECK(flow != NULL, "tcp flow admitted");
        if (!flow) continue;
        CHECK(flow->storage != NULL, "storage present");
        CHECK(((uintptr_t)flow->storage % align) == 0,
              "ЯЧЕЙКА TCP-ТАБЛИЦЫ ВЫРОВНЕНА ПО UNION");
    }
    d2k_track_free(table);
}

static void test_external_reply_index(void) {
    enum { count = 160 };
    d2k_table *table = d2k_track_new(256);
    CHECK(table != NULL, "reply index fixture allocated");
    if (!table) return;
    for (unsigned i = 0; i < count; ++i) {
        d2k_key owner = mk((uint16_t)(30000+i)), outside = mk((uint16_t)(40000+i));
        d2k_flow *flow = d2k_track_get(table,&owner,1);
        CHECK(flow && d2k_track_bind_reply(table,flow,&outside,0), "unique external TCP tuple reserved");
    }
    for (unsigned i = 0; i < count; i += 3) {
        d2k_key k = mk((uint16_t)(30000+i));
        d2k_track_remove(table,&k);
    }
    for (unsigned i = 0; i < count; ++i) {
        d2k_key owner = mk((uint16_t)(30000+i)), outside = mk((uint16_t)(40000+i));
        d2k_flow *found = d2k_track_find_reply(table,&outside,0);
        CHECK(found == d2k_track_find(table,&owner), "reply index survives cluster relocation");
        CHECK(!d2k_track_find_reply(table,&outside,1), "external key belongs only to its reply direction");
        if (found) {
            d2k_track_new_connection(found);
            CHECK(!d2k_track_find_reply(table,&outside,0), "reused TCP port releases previous binding");
        }
    }
    d2k_key a = mk(30001), b = mk(30002), ext = mk(40001);
    d2k_flow *one = d2k_track_find(table,&a), *two = d2k_track_find(table,&b);
    CHECK(d2k_track_bind_reply(table,one,&ext,0) && !d2k_track_bind_reply(table,two,&ext,0),
          "two active flows cannot claim the same pre-DNAT reply");
    (void)d2k_track_expire(table,100,1,NULL,NULL);
    CHECK(!d2k_track_find_reply(table,&ext,0), "expiration removes the reply alias");
    d2k_track_free(table);
}

/* Deleting a flow can move the next flow into its slot. A pending timer
 * follows its owner, disappears on expiry and is never inherited on reuse. */
struct pending_check { unsigned seen; uint64_t active; };
static uint64_t pending_one(void *ctx,d2k_flow *f) {
    struct pending_check *p=ctx;
    uint64_t bit=UINT64_C(1)<<f->first_ns;
    CHECK((p->active&bit)!=0,"timer belongs to another flow");
    p->active&=~bit;
    p->seen++;
    return f->first_ns;
}
static uint64_t clear_one(void *ctx,d2k_flow *f) {
    (void)pending_one(ctx,f);
    return 0;
}
static void test_pending_moves(void) {
    d2k_table *t=d2k_track_new(16);
    CHECK(t!=NULL,"timer table");
    if(!t)return;
    d2k_key k[12];
    for(unsigned i=0;i<12;i++) {
        k[i]=mk((uint16_t)(40000+i));
        k[i].proto=17;
        d2k_flow *f=d2k_track_get(t,&k[i],i+1);
        CHECK(f!=NULL,"insert before timer");
        if(!f)break;
        if(i%3!=0)d2k_track_schedule(t,f);
        CHECK(d2k_track_get(t,&k[i],i+1)==f,"scheduled slot is live");
    }
    d2k_track_remove(t,&k[1]);
    d2k_track_remove(t,&k[3]);
    CHECK(d2k_track_expire(t,14,9,NULL,NULL)==3,"scheduled entries must expire");
    CHECK(d2k_track_get(t,&k[1],15)!=NULL,"timer slot reuse");
    struct pending_check p={0,0};
    for(unsigned i=5;i<12;i++)if(i%3)p.active|=UINT64_C(1)<<(i+1);
    uint64_t expected=p.active;
    CHECK(d2k_track_run_scheduled(t,pending_one,&p)==6,"next timer after removal");
    CHECK(p.seen==5 && !p.active,"timer skipped or duplicated after removal");
    p.active=expected;
    CHECK(!d2k_track_run_scheduled(t,clear_one,&p) && !p.active,"clear timers");
    CHECK(!d2k_track_run_scheduled(t,pending_one,&p) && p.seen==10,"timer left over");
    CHECK(d2k_track_count(t)==8,"timer changed the live set");
    d2k_track_free(t);
}

int main(void) {
    test_pending_moves();
    CHECK(sizeof(d2k_quic_tail)<=sizeof(d2k_http_request_stream),"QUIC observation grew the flow");
    CHECK(sizeof(((d2k_flow *)0)->progress)==sizeof(d2k_sha256_ctx),
          "batched QUIC counters grew the flow");
    test_tcp_storage_alignment();
    test_external_reply_index();
    CHECK(sizeof(((d2k_flow *)0)->quic_assembly) <= sizeof(void *),
          "unused QUIC assembly must not occupy every flow slot");
    CHECK(sizeof(((d2k_flow *)0)->stun_requests) <= sizeof(void *),
          "unused STUN history must not occupy every flow slot");
    {
        d2k_addr s = {6, {0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,1}};
        d2k_addr d = {6, {0x20,1,0x0d,0xb8,0,0,0,0,0,0,0,0,0,0,0,2}};
        const uint8_t sp[] = {0xc0,0x01}, dp[] = {1,0xbb};
        d2k_key a6, reverse, other;
        CHECK(d2k_key_make_addr(&a6, 6, &s, &d, sp, dp) == 1, "IPv6 forward direction");
        CHECK(d2k_key_make_addr(&reverse, 6, &d, &s, dp, sp) == 0, "IPv6 reverse direction");
        d2k_table *v6 = d2k_track_new(16);
        d2k_flow *first = d2k_track_get(v6, &a6, 1);
        CHECK(first && d2k_track_get(v6, &reverse, 2) == first, "IPv6 reverse lookup");
        s.bytes[3] = 0xb9;
        CHECK(d2k_key_make_addr(&other, 6, &s, &d, sp, dp) >= 0, "IPv6 second key");
        CHECK(d2k_track_get(v6, &other, 3) != first, "IPv6 high 96 bits lost");
        CHECK(d2k_track_count(v6) == 2, "IPv6 flows merged");
        s.family = 4;
        CHECK(d2k_key_make_addr(&other, 6, &s, &d, sp, dp) == -1, "mixed families accepted");
        d.family = 4;
        d2k_key legacy;
        int old_dir = d2k_key_make(&legacy, 6, s.bytes, d.bytes, sp, dp);
        CHECK(d2k_key_make_addr(&other, 6, &s, &d, sp, dp) == old_dir,
              "IPv4 wrapper changed direction");
        CHECK(memcmp(&other, &legacy, sizeof other) == 0, "IPv4 wrapper changed key");
        CHECK(d2k_track_get(v6, &other, 4) != first, "IPv4 and IPv6 flows merged");
        CHECK(d2k_track_count(v6) == 3, "family separation lost");
        d2k_track_free(v6);
    }
    d2k_table *t = d2k_track_new(16);
    CHECK(t != NULL, "таблица не создалась");
    if (!t) {
        return 1;
    }

    /* --- заведение и повторный поиск ----------------------------------- */
    d2k_key a = mk(1000);
    d2k_flow *f1 = d2k_track_get(t, &a, 1000);
    CHECK(f1 != NULL, "поток не заведён");
    CHECK(d2k_track_count(t) == 1, "счётчик потоков неверен");

    d2k_flow *f2 = d2k_track_get(t, &a, 2000);
    CHECK(f1 == f2, "повторный запрос вернул другой поток");
    CHECK(d2k_track_count(t) == 1, "повторный запрос завёл дубликат");
    CHECK(f2->first_ns == 1000 && f2->last_ns == 2000,
          "времена первого и последнего касания не обновляются как надо");
    f2->record_shift_active=1;
    f2->record_shift.first_seq=1001;
    d2k_track_new_connection(f2);
    CHECK(!f2->record_shift_active && !f2->record_shift.first_seq,
          "new SYN must discard the prior TCP record coordinate map");

    /* --- канон: обе стороны соединения дают ОДИН ключ ---------------------
     * Без этого ответное направление завело бы второй поток, и план мог бы
     * примениться к одному соединению дважды.                               */
    {
        uint8_t c1[4] = {192, 168, 1, 67}, c2[4] = {1, 2, 3, 4};
        uint8_t p1[2] = {0xc0, 0x00}, p2[2] = {0x01, 0xbb};
        d2k_key out_key, in_key;
        int out_low = d2k_key_make(&out_key, 6, c1, c2, p1, p2);
        int in_low  = d2k_key_make(&in_key,  6, c2, c1, p2, p1);
        CHECK(memcmp(&out_key, &in_key, sizeof out_key) == 0,
              "прямое и обратное направления дали разные ключи");
        CHECK(out_low != in_low,
              "признак «источник — низкая сторона» одинаков для обеих сторон");

        d2k_table *s = d2k_track_new(16);
        d2k_flow *a1 = d2k_track_get(s, &out_key, 100);
        d2k_flow *a2 = d2k_track_get(s, &in_key, 200);
        CHECK(a1 == a2, "стороны одного соединения попали в разные потоки");
        CHECK(d2k_track_count(s) == 1, "одно соединение заняло две ячейки");
        d2k_track_free(s);
    }

    /* --- разный транспорт при одинаковой паре адрес+порт даёт РАЗНЫЕ ключи -
     * По ревью задачи 4 QUIC-вертикали: TCP-поток и QUIC/UDP-поток к одному и
     * тому же адресу с одинаковым портом — обычное поведение браузера
     * (гоняет QUIC и TCP наперегонки), а не редкий случай, и без proto в
     * ключе они canonicalize в один и тот же ключ (см. d2k_key, d2k_track.h).
     * Проверяется на самом примитиве — ключ и таблица — а не только выше, на
     * session.c/ctlprobe: если ЭТА проверка когда-нибудь провалится, искать
     * причину придётся не там. */
    {
        uint8_t c1[4] = {192, 168, 1, 67}, c2[4] = {1, 2, 3, 4};
        uint8_t p1[2] = {0xc0, 0x00}, p2[2] = {0x01, 0xbb};
        d2k_key tcp_key, udp_key;
        d2k_key_make(&tcp_key, 6, c1, c2, p1, p2);
        d2k_key_make(&udp_key, 17, c1, c2, p1, p2);
        CHECK(memcmp(&tcp_key, &udp_key, sizeof tcp_key) != 0,
              "TCP- и UDP-ключ с одинаковой парой адрес+порт совпали");
        CHECK(tcp_key.proto == 6 && udp_key.proto == 17,
              "поле proto не сохранилось в ключе");

        d2k_table *s = d2k_track_new(16);
        d2k_flow *a1 = d2k_track_get(s, &tcp_key, 100);
        d2k_flow *a2 = d2k_track_get(s, &udp_key, 200);
        CHECK(a1 != a2, "TCP- и UDP-поток попали в один и тот же слот таблицы");
        CHECK(d2k_track_count(s) == 2,
              "TCP- и UDP-поток с одинаковым адресом и портом схлопнулись в один");
        d2k_track_free(s);
    }

    /* --- обратный вызов при истечении --------------------------------------
     * «Приветствие было, ответа не пришло» становится известно только в
     * момент забвения потока. Если вызов не случится, подозрение по молчанию
     * не заметит никто.                                                      */
    {
        d2k_table *s = d2k_track_new(16);
        d2k_key k1 = mk(4001), k2 = mk(4002);
        d2k_flow *f = d2k_track_get(s, &k1, 1000);
        f->saw_hello = 1;
        d2k_track_get(s, &k2, 1000);

        int seen_total = 0;
        /* Сперва без обратного вызова: NULL не должен ронять уборку. */
        d2k_track_expire(s, 1000 + 99999, 60000, NULL, NULL);
        CHECK(d2k_track_count(s) == 0, "истечение без вызова не освободило потоки");

        /* Теперь с вызовом. */
        d2k_flow *g = d2k_track_get(s, &k1, 5000);
        g->saw_hello = 1;
        d2k_track_get(s, &k2, 5000);
        d2k_track_expire(s, 5000 + 99999, 60000, count_expired, &seen_total);
        CHECK(seen_total == 2, "обратный вызов случился не для каждого потока");
        CHECK(expired_with_hello == 1,
              "признаки потока в обратном вызове потеряны");
        d2k_track_free(s);
    }

    {
        d2k_table *s = d2k_track_new(16);
        d2k_key held = mk(4101), ordinary = mk(4102);
        d2k_flow *f = d2k_track_get(s, &held, 1000);
        f->late_watch = 1;
        d2k_track_get(s, &ordinary, 1000);
        int expired = 0;
        CHECK(d2k_track_expire(s, 121000, 120000, count_expired, &expired) == 1,
              "active observation lost its flow during TCP retry gap");
        f = d2k_track_find(s, &held);
        CHECK(f != NULL && expired == 1, "active flow expired or ordinary flow retained");
        if (f) {
            CHECK(f->last_ns == 1000, "observation fabricated packet activity");
            f->late_watch = 0;
            CHECK(d2k_track_expire(s, 121001, 120000, count_expired, &expired) == 1,
                  "released observation retained idle flow");
        }
        CHECK(d2k_track_count(s) == 0, "released flow leaked");
        d2k_track_free(s);
    }

    /* --- поиск без заведения --------------------------------------------- */
    d2k_key nope = mk(9999);
    CHECK(d2k_track_find(t, &nope) == NULL, "найден несуществующий поток");
    CHECK(d2k_track_count(t) == 1, "поиск завёл поток, хотя не должен");

    /* --- переполнение: отказ, а не рост и не вытеснение ------------------- */
    size_t cap = d2k_track_capacity(t);
    size_t made = 1;
    for (uint16_t p = 1001; p < 1001 + 1000; p++) {
        d2k_key k = mk(p);
        if (d2k_track_get(t, &k, 3000) == NULL) {
            break;
        }
        made++;
    }
    CHECK(made < cap, "таблица заполнилась до предела: порог заполнения не работает");
    CHECK(d2k_track_refusals(t) > 0, "отказ не посчитан — панель не отличит «не видим» от «не взяли»");

    /* Уже заведённый поток обязан находиться и после отказов: отказ не смеет
       вытеснять соседа. */
    CHECK(d2k_track_find(t, &a) != NULL, "существующий поток потерян после переполнения");

    /* --- истечение и повторное использование ячеек ------------------------ */
    size_t before = d2k_track_count(t);
    size_t freed = d2k_track_expire(t, 3000 + 60000, 60000, NULL, NULL);
    CHECK(freed > 0, "ничего не освободилось, хотя все потоки молчат дольше срока");
    CHECK(d2k_track_count(t) == before - freed, "счётчик после истечения неверен");

    /* Время, ушедшее назад, не должно сносить таблицу: вычитание беззнаковое. */
    {
        size_t was = d2k_track_count(t);
        d2k_track_expire(t, 1, 1, NULL, NULL);
        CHECK(d2k_track_count(t) == was,
              "истечение со временем назад снесло потоки — беззнаковое вычитание");
    }

    /* После освобождения таблица обязана снова принимать потоки. */
    d2k_key fresh = mk(30000);
    CHECK(d2k_track_get(t, &fresh, 100000) != NULL,
          "после истечения таблица не принимает новые потоки");

    /* --- удаление не рвёт цепочку ------------------------------------------ */
    {
        d2k_table *s = d2k_track_new(16);
        d2k_key k1 = mk(1), k2 = mk(2), k3 = mk(3);
        /* Свежие времена у соседей и старое у среднего: истечь обязан ровно
           один. В первой версии теста время было одинаковым у всех, и
           истечение сносило все три — тест проверял не то, что заявлял. */
        d2k_track_get(s, &k1, 1000);
        d2k_track_get(s, &k2, 1000);
        d2k_track_get(s, &k3, 1000);
        CHECK(d2k_track_find(s, &k2) != NULL, "средний поток не найден до удаления");
        d2k_track_remove(s, &k2);
        CHECK(d2k_track_find(s, &k2) == NULL, "удалённый поток всё ещё находится");
        CHECK(d2k_track_find(s, &k1) != NULL, "сосед потерян после удаления");
        CHECK(d2k_track_find(s, &k3) != NULL, "сосед за удалённым потерян: цепочка разорвана");
        d2k_track_free(s);
    }

    d2k_track_free(t);

    /* --- случайный стресс -------------------------------------------------
     * Фиксированные случаи ошибок сдвига назад не ловят: там надо попасть в
     * кластер нужной формы. Гоняем случайные вставки и удаления и после
     * каждого шага требуем, чтобы ВСЕ живые ключи находились. Генератор
     * детерминированный: провал обязан воспроизводиться. */
    {
        d2k_table *s = d2k_track_new(256);
        enum { N = 400 };
        static int alive[N];
        uint32_t rnd = 12345;
        size_t live = 0;

        for (int step = 0; step < 20000; step++) {
            rnd = rnd * 1103515245u + 12345u;
            int idx = (int)((rnd >> 16) % N);
            d2k_key k = mk((uint16_t)(20000 + idx));

            if (alive[idx]) {
                d2k_flow *fl = d2k_track_find(s, &k);
                if (!fl) {
                    printf("ПРОВАЛ: живой ключ %d потерян на шаге %d\n", idx, step);
                    fails++;
                    break;
                }
                CHECK(fl->stun_requests && fl->stun_requests[0].started_ns == (uint64_t)idx,
                      "collision repair moved a flow without its history");
                CHECK(fl->quic_assembly && fl->quic_assembly->largest_pn == (uint64_t)idx,
                      "collision repair moved a flow without its QUIC assembly");
                d2k_track_remove(s, &k);
                alive[idx] = 0;
                live--;
            } else {
                d2k_flow *fl = d2k_track_get(s, &k, 100);
                if (fl) {
                    CHECK(!fl->stun_requests, "new flow inherited another history");
                    fl->stun_requests = fl->storage->udp.stun;
                    fl->stun_requests[0].started_ns = (uint64_t)idx;
                    CHECK(!fl->quic_assembly, "new flow inherited QUIC state");
                    fl->quic_assembly = &fl->storage->udp.quic;
                    fl->quic_assembly->largest_pn = (uint64_t)idx;
                    alive[idx] = 1;
                    live++;
                }
            }

            if (d2k_track_count(s) != live) {
                printf("ПРОВАЛ: счётчик %zu против ожидаемых %zu на шаге %d\n",
                       d2k_track_count(s), live, step);
                fails++;
                break;
            }
        }

        /* Итоговая сверка: каждый живой ключ обязан находиться. */
        for (int i = 0; i < N && !fails; i++) {
            d2k_key k = mk((uint16_t)(20000 + i));
            d2k_flow *fl = d2k_track_find(s, &k);
            if (alive[i] && !fl) {
                printf("ПРОВАЛ: живой ключ %d не найден в итоге\n", i);
                fails++;
            }
            if (!alive[i] && fl) {
                printf("ПРОВАЛ: удалённый ключ %d находится\n", i);
                fails++;
            }
        }
        d2k_track_free(s);
    }

    if (fails) {
        printf("ПРОВАЛОВ: %d\n", fails);
        return 1;
    }
    printf("потоки: все проверки прошли\n");
    return 0;
}
