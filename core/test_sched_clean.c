/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* test_sched_clean.c — ПУСТОЙ КАТАЛОГ И РАЗДЕЛЬНОСТЬ ТРАНСПОРТОВ.
 *
 * Поле 05.12.2026 (KN-1012): владелец очистил каталог, и на нём rutracker.org
 * по IPv6 не заводился вообще. Причины, которые здесь закреплены:
 *
 *   1. Выпущенная сборка прекращала поиск TCP, когда чистый контроль другого
 *      транспорта (или базовый вопрос) говорил «не блокируется». Вердикт
 *      одного плеча не имеет права отменять поиск по другому: у них разные
 *      механизмы, разный вход и разные привязки (d2k_sched.h, «развилка по
 *      транспорту»). Здесь это закреплено с обеих сторон: QUIC не отменяет
 *      TCP и TCP-привязка не покрывает QUIC.
 *   2. На пустом каталоге у IPv6-цели с блокировкой по SNI первым плечом
 *      перебора обязан идти ipfrag TCP-сегмента (2cf5dfb9), а привязка —
 *      получить family=6. Это верно и когда своего поиска не было
 *      (owns_search=0: сырой слой не поднялся) — тогда общая гипотеза не
 *      имеет права идти раньше измеренного плеча. Для IPv4 порядок и
 *      семейство остаются своими.
 *
 * Стенд — тот же, что у test_sched.c: сетевые оракулы подменены, датапат —
 * socketpair. Файл СОБИРАЕТСЯ ИЗ test_sched.c (его main переименован), чтобы
 * проверки говорили о планировщике, а не о второй копии стенда.
 */
#define main d2k_test_sched_original_main
/* Стенд test_sched.c первым: он задаёт feature-макросы для системных
   заголовков. Планировщик включён текстом следом, чтобы проверки говорили о
   его собственных ключах (task_of, cooldown_find, installed_family_ready). */
#include "test_sched.c"
#undef main
#include "sched.c"

/* Событие с адресами нужного семейства. test_sched.c'шный ev_hello всегда
   IPv4; для IPv6 нужен свой, иначе family=6 проверялась бы на IPv4-ключе. */
static d2k_ev clean_ev(uint8_t kind, uint8_t transport, uint8_t family,
                       uint16_t cport, const char *name) {
    d2k_ev e;
    memset(&e, 0, sizeof e);
    e.kind = kind;
    e.transport = transport;
    e.family = family;
    if (family == 6) {
        CHECK(inet_pton(AF_INET6, "2001:db8::1", e.low_ip) == 1, "clean: server IPv6");
        CHECK(inet_pton(AF_INET6, "2001:db8::2", e.high_ip) == 1, "clean: client IPv6");
    } else {
        CHECK(inet_pton(AF_INET, "192.0.2.1", e.low_ip) == 1, "clean: server IPv4");
        CHECK(inet_pton(AF_INET, "192.168.1.67", e.high_ip) == 1, "clean: client IPv4");
    }
    e.low_port = 443;
    e.high_port = cport;
    if (name) { snprintf(e.name, sizeof e.name, "%s", name); }
    return e;
}

static void clean_hooks(void) {
    d2k_sched_vol_hook = stub_vol;
    d2k_sched_tcp_hook = stub_tcp;
    d2k_sched_quic_hook = stub_quic;
    d2k_sched_ver_hook = stub_ver;
    d2k_sched_rx_ver_hook = stub_ver;
    d2k_sched_rx_gzip_ver_hook = stub_ver;
    d2k_sched_quic_path_ver_hook = stub_quic_path_ver;
    d2k_sched_mark_hook = stub_mark;
    d2k_sched_spawn_hook = stub_spawn;
    d2k_sched_cpu_hook = stub_cpu;
    d2k_sched_mem_hook = stub_mem;
    d2k_sched_ct_hook = stub_ct;
    res_ok(1);
    g_server_port = 443;
    d2k_sched_tcp_base_hook = NULL;
    d2k_sched_quic_base_hook = NULL;
    tcp_wait_until_stop = 0;
    tcp_owns_search = 0;
    tcp_found_arm = 0;
    tcp_exact_program = NULL;
    tcp_dial_deadline = 0;
    vol_answer = D2K_VOL_PASSED;
    vol_rx_cut = 0;
    vol_direct_complete = 0;
    ver_fail_first = 0;
    ver_fail_after = 0;
    ver_unsupported = 0;
    ver_cloudflare_challenge = 0;
    ver_name_ok = 1;
}

static d2k_sched *clean_sched(d2k_catalog *c, int sv[2]) {
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { return NULL; }
    drain_fd = sv[1];
    {
        int fl = fcntl(drain_fd, F_GETFL, 0);
        if (fl >= 0) { (void)fcntl(drain_fd, F_SETFL, fl | O_NONBLOCK); }
    }
    d2k_sched *s = d2k_sched_new(c, sv[0], 0x2d);
    if (s) {
        saidbuf[0] = '\0';
        d2k_sched_set_say(s, collect_say, NULL);
        spin(s, 1);
    }
    return s;
}

static void clean_free(d2k_sched *s, d2k_catalog *c, int sv[2]) {
    (void)c; /* каталог принадлежит вызывающему: тест проверяет привязки после */
    if (s) { d2k_sched_free(s); }
    close(sv[0]);
    close(sv[1]);
    drain_fd = -1;
}

/* Блокируемая цель: классификатор говорит «решает содержимое», поиск
   принадлежит замеру, выразимого плеча нет — планировщик обязан открыть
   запасной перебор. На IPv6 первым в нём идёт ipfrag. */
static int clean_blocked_target(d2k_catalog *c, const char *name, uint8_t family,
                                uint16_t cport, int expect_ipfrag, int owns,
                                int *out_search_started) {
    int sv[2];
    d2k_sched *s = clean_sched(c, sv);
    CHECK(s != NULL, "clean: планировщик не завёлся");
    if (!s) { return 0; }
    tcp_answer = D2K_V_OPAQUE;
    tcp_owns_search = owns;
    ver_answer = D2K_VER_APPLICATION;
    ver_answer_port = cport;
    tcp_calls = quic_calls = ver_calls = 0;
    forget_sent();

    d2k_ev h = clean_ev(D2K_EV_HELLO, 6, family, cport, name);
    d2k_sched_event(s, &h);
    d2k_ev su = clean_ev(D2K_EV_SUSPECT, 6, family, cport, NULL);
    su.code = D2K_SUSPECT_SILENT;
    su.client_shape = D2K_SHAPE_MODERN;
    su.planned = D2K_LINK_PLANNED_NO;
    d2k_sched_event(s, &su);

    for (int i = 0; i < 400 && tcp_calls == 0; i++) { spin(s, 5); }
    if (out_search_started) { *out_search_started = tcp_calls > 0; }
    CHECK(tcp_calls > 0, "clean: поиск TCP не начался на пустом каталоге");
    task *t = task_of(s, name, 6, family);
    CHECK(t != NULL, "clean: задача TCP не заведена");
    /* Без своего поиска (owns=0) планировщик сначала спрашивает коробку о
       свойствах: пять вопросов по SCHED_PROP_STEP_MS модельного времени. */
    int rounds = owns ? 400 : 8000;
    for (int i = 0; i < rounds && t && t->n_plans == 0; i++) { spin(s, 5); }
    if (t && t->n_plans > 0) {
        if (expect_ipfrag) {
            if (!strstr(t->plans[0], "ipfrag 1")) {
                fprintf(stderr, "clean/ipv6 first plan (family=%u verdict=%d owned=%d fb=%d known=%zu boxes=%zu box0=%s fbnext=%zu):\n%s\n",
                        (unsigned)t->family, (int)t->res.verdict, t->search_owned,
                        t->owned_fallback, t->n_known, c->n_boxes, t->plan_boxes[0],
                        t->fb_next, t->plans[0]);
            }
            CHECK(strstr(t->plans[0], "ipfrag 1") != NULL,
                  "clean: IPv6-цель не начала перебор с фрагментации TCP");
        } else {
            CHECK(strstr(t->plans[0], "ipfrag") == NULL,
                  "clean: IPv4-цель получила плечо, измеренное только на IPv6");
        }
    } else {
        CHECK(0, "clean: у задачи нет ни одного кандидата");
    }

    for (int i = 0; i < 600; i++) {
        spin(s, 20);
        d2k_ev ap = clean_ev(D2K_EV_APPLIED, 6, family, cport, NULL);
        (void)last_plan_identity(ap.plan_id, ap.trial_id);
        d2k_sched_event(s, &ap);
        spin(s, 2);
        if (binding_of(c, name, 6) != NULL) { break; }
    }
    const d2k_cat_binding *bd = binding_of(c, name, 6);
    CHECK(bd != NULL, "clean: блокируемая цель не получила привязку");
    if (bd) {
        CHECK(bd->family == family, "clean: привязка записана не тем семейством");
        CHECK(bd->level >= 3, "clean: привязка без подтверждённого уровня");
    }
    CHECK(!said("отдых 60 мин"), "clean: цель ушла в часовой отдых вместо поиска");
    clean_free(s, c, sv);
    return bd != NULL;
}

/* Незаблокированная цель: свой чистый замер не делает её «незаблокированной»
   и не создаёт привязки (решение 05.12.2026). */
static void clean_healthy_target(d2k_catalog *c, const char *name, uint8_t family,
                                 uint16_t cport) {
    int sv[2];
    d2k_sched *s = clean_sched(c, sv);
    CHECK(s != NULL, "clean: планировщик для здоровой цели не завёлся");
    if (!s) { return; }
    tcp_answer = D2K_V_CLEAR;
    tcp_owns_search = 0;
    ver_answer = D2K_VER_APPLICATION;
    ver_answer_port = cport;
    tcp_calls = quic_calls = ver_calls = 0;
    forget_sent();

    d2k_ev h = clean_ev(D2K_EV_HELLO, 6, family, cport, name);
    d2k_sched_event(s, &h);
    d2k_ev su = clean_ev(D2K_EV_SUSPECT, 6, family, cport, NULL);
    su.code = D2K_SUSPECT_SILENT;
    su.client_shape = D2K_SHAPE_MODERN;
    su.planned = D2K_LINK_PLANNED_NO;
    d2k_sched_event(s, &su);
    for (int i = 0; i < 400 && tcp_calls == 0; i++) { spin(s, 5); }
    settle(s);

    CHECK(tcp_calls > 0, "clean: здоровая цель не проверена своим замером");
    CHECK(binding_of(c, name, 6) == NULL,
          "clean: незаблокированная цель получила привязку");
    /* Наш чистый замер (поле 05.12.2026) — ограничитель наших проверок, а не
       вердикт: новый клиентский поток к той же цели обязан искать заново. */
    {
        d2k_ev again = su;
        again.planned = D2K_LINK_PLANNED_NO;
        CHECK(!cooldown_blocks(s, name, 6, family, D2K_SUSPECT_SILENT, &again, NULL),
              "clean: отдых после своего замера подавил поиск по новому клиентскому потоку");
    }
    CHECK(!said("отдых 60 мин"),
          "clean: чистый свой замер отправил здоровую цель в часовой отдых");
    clean_free(s, c, sv);
}

/* 1. ПУСТОЙ КАТАЛОГ: rutracker.org по IPv6 с блокировкой по SNI доходит до
   привязки family=6, и первым плечом перебора идёт ipfrag. */
static void test_empty_catalog_ipv6_sni_block(void) {
    d2k_catalog c;
    memset(&c, 0, sizeof c);
    int started = 0;
    clean_blocked_target(&c, "rutracker.org", 6, 45101, 1, 1, &started);
    CHECK(started, "clean/ipv6: поиск TCP не начался");
    d2k_catalog_free(&c);
}

/* 1b. МЕСТНАЯ НЕУДАЧА СЫРОГО СЛОЯ НЕ СНИМАЕТ ЦЕЛЬ (owns_search=0).
   «Своего поиска не было» — локальная поломка (сырой слой не поднялся, RST
   не подавлен), а не свойство коробки. Вопросы о свойствах на пустом каталоге
   ничего не дают, и раньше цель уходила в отдых, не попробовав ни одного
   выразимого плана. На IPv6 первым обязан идти ipfrag: он не опирается на
   сырой слой и выразим исполнителю всегда. */
static void test_local_limitation_tries_fallback(void) {
    d2k_catalog c;
    memset(&c, 0, sizeof c);
    int started = 0;
    clean_blocked_target(&c, "rutracker.org", 6, 45102, 1, 0, &started);
    CHECK(started, "clean/local: поиск TCP не начался");
    d2k_catalog_free(&c);
}

/* 2. ВЕРДИКТ QUIC НЕ ОТМЕНЯЕТ ПОИСК TCP того же имени и семейства. */
static void test_quic_clear_does_not_cancel_tcp(void) {
    d2k_catalog c;
    memset(&c, 0, sizeof c);
    int sv[2];
    d2k_sched *s = clean_sched(&c, sv);
    CHECK(s != NULL, "clean/quic: планировщик не завёлся");
    if (!s) { return; }

    /* Сначала QUIC: цель по QUIC проходит — вердикт «не блокируется». */
    quic_answer = D2K_V_CLEAR;
    quic_calls = 0;
    d2k_ev qh = clean_ev(D2K_EV_HELLO, 17, 6, 45110, "rutracker.org");
    d2k_sched_event(s, &qh);
    d2k_ev qs = clean_ev(D2K_EV_SUSPECT, 17, 6, 45110, NULL);
    qs.code = D2K_SUSPECT_QUIC_STALL;
    qs.client_shape = D2K_LINK_SHAPE_QUIC;
    qs.planned = D2K_LINK_PLANNED_NO;
    d2k_sched_event(s, &qs);
    for (int i = 0; i < 400 && quic_calls == 0; i++) { spin(s, 5); }
    CHECK(quic_calls > 0, "clean/quic: вопросник QUIC не спрошен");
    for (int i = 0; i < 400 && d2k_sched_active(s); i++) { spin(s, 5); }
    CHECK(d2k_sched_active(s) == 0, "clean/quic: задача QUIC не закрылась");

    /* Ни один отдых не записан — и тем более не на TCP-ключ. */
    CHECK(!cooldown_blocks(s, "rutracker.org", 17, 6, D2K_SUSPECT_QUIC_STALL, &qs, NULL),
          "clean/quic: отдых после чистого QUIC-замера подавил новый клиентский QUIC-поток");
    CHECK(cooldown_find(s, "rutracker.org", 6, 6) == NULL,
          "clean/quic: вердикт QUIC записал отдых TCP того же имени");
    CHECK(!cooldown_blocks(s, "rutracker.org", 6, 6, D2K_SUSPECT_SILENT, NULL, NULL),
          "clean/quic: вердикт QUIC подавил TCP-поиск того же имени");
    CHECK(!installed_family_ready(s, task_of(s, "rutracker.org", 6, 6), 0, 0),
          "clean/quic: вердикт QUIC выдал себя за установленное TCP-семейство");
    clean_free(s, &c, sv);

    /* Теперь TCP того же имени и семейства: поиск обязан идти. */
    memset(&c, 0, sizeof c);
    int started = 0;
    clean_blocked_target(&c, "rutracker.org", 6, 45111, 1, 1, &started);
    CHECK(started, "clean/quic: после вердикта QUIC TCP-поиск не начался");
}

/* 3. ПРИВЯЗКА QUIC не покрывает TCP: подтверждённый QUIC-план того же имени и
   семейства не отменяет поиск и не мешает TCP-привязке лечь рядом. */
static void test_quic_binding_does_not_cover_tcp(void) {
    d2k_catalog c;
    memset(&c, 0, sizeof c);
    char quic_plan[256];
    snprintf(quic_plan, sizeof quic_plan,
             "d2k-plan 1 7\nid 00000000000000000000000000000000\n"
             "proto udp quic\nquicsplit 1\norder forward\n");
    CHECK(bind_confirmed(&c, "box-quic", "plan-quic", quic_plan, "quic",
                         "rutracker.org", "name", 17, 6, D2K_LINK_SHAPE_QUIC,
                         0, D2K_VERBY_PROBE, D2K_INPUT_PROFILE, 1790000000,
                         NULL, NULL, NULL) == 0,
          "clean/bind: QUIC-привязка не записалась");

    int started = 0;
    clean_blocked_target(&c, "rutracker.org", 6, 45120, 1, 1, &started);
    CHECK(started, "clean/bind: привязка QUIC подавила поиск TCP");
    CHECK(binding_of(&c, "rutracker.org", 17) != NULL,
          "clean/bind: TCP-поиск снёс QUIC-привязку");
    CHECK(binding_of(&c, "rutracker.org", 6) != NULL,
          "clean/bind: TCP-привязка не легла рядом с QUIC");
    d2k_catalog_free(&c);
}

/* 4. ПУСТОЙ КАТАЛОГ, НАБОР ЦЕЛЕЙ. Каждая цель начинает с ПУСТОГО каталога:
   так проверяется путь «с нуля», а не наследование плана соседа по коробке.
   Блокируемые получают привязку своим семейством, незаблокированная — нет. */
static void test_clean_catalog_set(void) {
    static const struct { const char *name; uint8_t family; int ipfrag; int owns; } targets[] = {
        { "rutracker.org", 4, 0, 1 },
        { "discord.com",   4, 0, 1 },
        { "youtube.com",   6, 1, 1 },
        /* Та же IPv6-цель без своего поиска (сырой слой не поднялся): на
           пустом каталоге она обязана получить то же первое плечо. */
        { "discord.com",   6, 1, 0 },
    };
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; i++) {
        d2k_catalog c;
        memset(&c, 0, sizeof c);
        int started = 0;
        clean_blocked_target(&c, targets[i].name, targets[i].family,
                             (uint16_t)(45130 + i), targets[i].ipfrag,
                             targets[i].owns, &started);
        CHECK(started, "clean/set: блокируемая цель не начала поиск");
        d2k_catalog_free(&c);
    }
    d2k_catalog c;
    memset(&c, 0, sizeof c);
    clean_healthy_target(&c, "healthy.example", 4, 45133);
    CHECK(binding_of(&c, "healthy.example", 6) == NULL,
          "clean/set: здоровая цель попала в каталог");
    d2k_catalog_free(&c);
}

int main(void) {
    clean_hooks();
    test_empty_catalog_ipv6_sni_block();
    test_local_limitation_tries_fallback();
    test_quic_clear_does_not_cancel_tcp();
    test_quic_binding_does_not_cover_tcp();
    test_clean_catalog_set();
    if (fails) { fprintf(stderr, "clean-catalog failures: %d\n", fails); return 1; }
    puts("clean catalog: all checks passed");
    return 0;
}
