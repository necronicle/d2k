/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Exercise production terminal/reset paths without creating a network worker. */
#define pthread_create summary_thread_create
#define d2k_verify_probe_ech_origin_on summary_ech_probe
#define d2k_verify_doh_on summary_doh_probe
#define d2k_verify_family_page_on summary_doh_confirmation_page
#include "sched.c"
#include "test_task_slots.h"
#undef d2k_verify_doh_on
#undef d2k_verify_family_page_on
#undef d2k_verify_probe_ech_origin_on
#undef pthread_create
#include "d2k_quic_arms.h"
#include "d2k_plantlv.h"

static int capture_spawn;
static worker_arg *captured_worker;
int summary_thread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg) {
    (void)thread; (void)attr; (void)start; (void)arg;
    /* Аргумент — слот задачи (task_slot.worker): не освобождается. */
    if (capture_spawn) { captured_worker = arg; return 0; }
    return EAGAIN;
}

/* Без сети (стенд Astra, ревью rx6): ECH-зонд свидетеля и HTTPS RR подменены. */
static char probed_origin[256];
static int probe_calls;
d2k_ver_result summary_ech_probe(int use_fd, const char *ip, uint16_t port,
    const char *outer, const char *origin, int deadline, size_t wire,
    uint32_t mark, const char *path) {
    (void)use_fd; (void)ip; (void)port; (void)outer;
    (void)deadline; (void)wire; (void)mark; (void)path;
    probe_calls++;
    snprintf(probed_origin, sizeof probed_origin, "%s", origin ? origin : "");
    d2k_ver_result r = {0}; r.fd = -1; return r;
}
static int rr_queries;
static int summary_resolve(const char *name, uint32_t mark, d2k_ech_config *cfg) {
    (void)mark;
    rr_queries++;
    if (!strcmp(name, "bad1.example") || !strcmp(name, "bad2.example")) return -1;
    memset(cfg, 0, sizeof *cfg);
    strcpy(cfg->public_name, "cloudflare-ech.com"); return 0;
}

static int fails;
static char rows[8192];
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"summary:%d: %s\n",__LINE__,#x); fails++; } } while (0)
static void collect(void *ctx, const char *line) {
    (void)ctx;
    size_t used = strlen(rows);
    snprintf(rows + used, sizeof rows - used, "%s\n", line);
}
/* ЗАДАЧА 26: подменённая проба объёма. Мерить по «/» (или по устаревшему
   свидетелю привязки) нечем — завершённый 403 на 243 байта; обрыв даёт ТОЛЬКО
   путь, который уже наблюдался у этой цели (vol_cut_path). Проба в сеть не
   ходит: предмет проверки — какой путь спрашивает планировщик. */
static const char *vol_cut_path;
static char vol_asked[4][512];
static int vol_asks;
static d2k_vol_result vol_answer_for(const char *path) {
    d2k_vol_result r;
    memset(&r, 0, sizeof r);
    if (vol_asks < 4) snprintf(vol_asked[vol_asks], sizeof vol_asked[0], "%s", path ? path : "");
    vol_asks++;
    r.verdict = D2K_VOL_PASSED;
    r.at_kb = 40;
    if (path && vol_cut_path && !strcmp(path, vol_cut_path)) {
        r.rx_cut = 1; r.rx_compressed_complete = 1; r.rx_at_kb = 15;
        snprintf(r.measured_path, sizeof r.measured_path, "%s", path);
        snprintf(r.rx_reason, sizeof r.rx_reason, "обрыв 15985/15968, gzip завершился");
    } else {
        /* МЕРИТЬ БЫЛО НЕЧЕМ: ответ завершён и меньше полосы. Это НЕ парное
           отрицательное измерение (см. rx_short в d2k_volume.h). */
        r.rx_short = 1; r.rx_short_bytes = 243;
        snprintf(r.rx_reason, sizeof r.rx_reason, "HTTP 403, тело 243/243, complete=1");
    }
    return r;
}
static d2k_vol_result stub_vol_path(const char *ip, uint16_t port, const char *sni,
    int plain, int tls12, size_t wire, uint32_t mark, const char *path) {
    (void)ip; (void)port; (void)sni; (void)plain; (void)tls12; (void)wire; (void)mark;
    return vol_answer_for(path);
}
static d2k_vol_result stub_vol_root(const char *ip, uint16_t port, const char *sni,
    int plain, int tls12, size_t wire, uint32_t mark) {
    (void)ip; (void)port; (void)sni; (void)plain; (void)tls12; (void)wire; (void)mark;
    return vol_answer_for("");
}

static task *fixture(d2k_sched *s) {
    task *t = test_task_at(s, 0);
    memset(t, 0, sizeof *t);
    t->prop_fd = t->prop_q = t->probe_fd = t->ver.fd = t->c_fd = -1;
    strcpy(t->name, "summary.example");
    strcpy(t->ip, "127.0.0.1");
    t->port = 443; t->transport = 6; t->family = 4;
    t->shape_armed = 1;
    t->report_id = ++s->report_sequence;
    t->report_admitted_ms = 100;
    t->state = T_QUEUED;
    t->queued_ms = 800;
    t->report_queue_ms = 50; /* an earlier queue, then shape wait */
    s->now_ms = 900; s->clock_seen = 1;
    rows[0] = 0;
    return t;
}
/* Поле 17.10.2026, router-round RR3-fix2-1: свидетель ECH romfea.gr стоит за
   Cloudflare challenge. Под планом рукопожатие с принятым ECH прошло, сервер
   свидетеля ответил своей challenge-страницей — и cloudflare-ech.com получил
   60-минутную антибот-паузу: Chrome с ECH не открыл ни одного CF-сайта.
   Свидетель доказывает только проход ECH через коробку; полный HTTP-ответ его
   сервера через принятый ECH — это доказательство, а не антибот цели. */
static void ech_witness_challenge_is_transport_proof(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "romfea.gr");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.level = D2K_VER_CHALLENGE; t->ver.cloudflare_challenge = 1;
    t->ver.ech_accepted = 1; t->ver.name_ok = 1; t->ver.body_complete = 1; t->ver.status = 403;
    CHECK(ech_witness_transport_proof(t) == 1);
    t->ver.ech_accepted = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* ECH не принят — прохода нет */
    t->ver.ech_accepted = 1; t->ver.body_complete = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* ответ не полный */
    t->ver.body_complete = 1; t->ver.name_ok = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* чужое имя сертификата */
    t->ver.name_ok = 1; strcpy(t->ech_origin, "cloudflare-ech.com");
    CHECK(ech_witness_transport_proof(t) == 0);  /* без свидетеля challenge — цели */
    strcpy(t->ech_origin, "romfea.gr"); t->ech_offer = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* не ECH — обычный challenge */
    t->ech_offer = 1; t->ech_replay = 1;
    CHECK(ech_witness_transport_proof(t) == 0);  /* повтор байтов клиента — иной путь */
    t->ech_replay = 0; t->ver.level = D2K_VER_HANDSHAKE; t->ver.cloudflare_challenge = 0;
    CHECK(ech_witness_transport_proof(t) == 0);  /* рукопожатие без ответа — не проход */
    task_reset(s, t);
}

/* Поле 17.10.2026, RR3-ech1-1: под планами из перебора рукопожатие с принятым
   ECH проходит, свидетель kinozal.me отвечает 200, а тело обрывается около
   21 КБ — объёмный обрыв. Его надо считать измеренным RX-обрывом и включать
   лестницу белого имени, иначе кандидаты кончаются без плана. */
static void ech_witness_body_cut_is_rx_cut(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "kinozal.me");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.level = D2K_VER_TRANSPORT; t->ver.ech_accepted = 1; t->ver.name_ok = 1;
    t->ver.status = 200; t->ver.body_bytes = 21300; t->ver.body_expected = 0;
    t->ver.body_complete = 0; t->ver.body_framing_valid = 1;
    CHECK(ech_witness_rx_cut(t) == 1);
    t->ver.body_complete = 1;
    CHECK(ech_witness_rx_cut(t) == 0);   /* тело целиком — обрыва нет */
    t->ver.body_complete = 0; t->ver.body_bytes = 900;
    CHECK(ech_witness_rx_cut(t) == 0);   /* 900 байт — не объёмный обрыв */
    t->ver.body_bytes = 21300; t->ver.ech_accepted = 0;
    CHECK(ech_witness_rx_cut(t) == 0);   /* ECH не принят */
    t->ver.ech_accepted = 1; t->ver.status = 0;
    CHECK(ech_witness_rx_cut(t) == 0);   /* HTTP не разобран */
    t->ver.status = 200; strcpy(t->ech_origin, "cloudflare-ech.com");
    CHECK(ech_witness_rx_cut(t) == 0);   /* без свидетеля */
    task_reset(s, t);
}

/* Поле 17.10.2026, LR-rx4-1: свидетель romfea.gr отвечает через принятый ECH
   страницей проверки Cloudflare (403, 3,6 КБ). Проход ECH она доказывает, а
   обрыв на ~16 КБ на ней не случится: план перебора, снимающий только
   рукопожатие, подтверждался, и Chrome резался у шести сайтов.
   mode 0 — в списке есть другой свидетель (kinozal.me): тот же кандидат,
   следующего свидетеля выберет рабочий поток VERIFY; отчёт поиска открыт,
   список и курсор кандидатов те же (ревью Astra п.1, п.3);
   mode 1 — другого нет; mode 2 — другой тоже отвечал проверкой: ни
   подтверждения, ни паузы, кандидат не измерен (ревью Astra п.2). */
static void ech_challenge_witness(d2k_sched *s, int mode) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "romfea.gr");
    t->transport = 6; t->ech_offer = 1; t->ech_replay = 0;
    strcpy(t->ech_witnesses[t->ech_witness_count++], "romfea.gr");
    ech_rr_store(s, "romfea.gr", 1, "cloudflare-ech.com");
    if (mode != 1) {
        strcpy(t->ech_witnesses[t->ech_witness_count++], "kinozal.me");
        ech_rr_store(s, "kinozal.me", 1, "cloudflare-ech.com");
    }
    if (mode == 2) ech_chal_add(s, "kinozal.me");
    snprintf(t->plans[0], sizeof t->plans[0], "%s", "tcp split pos=1");
    snprintf(t->plans[1], sizeof t->plans[1], "%s", "tcp split pos=2");
    t->n_plans = 2; t->next_plan = 1;
    memset(&t->ver, 0, sizeof t->ver);
    t->ver.fd = -1;
    t->ver.level = D2K_VER_CHALLENGE; t->ver.cloudflare_challenge = 1;
    t->ver.ech_accepted = 1; t->ver.name_ok = 1; t->ver.body_complete = 1; t->ver.status = 403;
    t->state = T_VERIFY; t->res_ready = 1;
    s->sync_pending = 0;
    capture_spawn = 1;
    (void)d2k_sched_tick(s, 900);
    capture_spawn = 0;
    t->th_live = 0; /* подменённое создание: потока нет, не присоединять */
    CHECK(strstr(rows, "ПОДТВЕРЖДЕНО") == NULL);
    CHECK(strstr(rows, "проход ECH через коробку доказан") == NULL);
    CHECK(strstr(rows, "антибот-ответ") == NULL);
    CHECK(ech_chal_has(s, "romfea.gr"));
    if (mode == 0) {
        CHECK(strstr(rows, "тот же кандидат проверяю через другого свидетеля") != NULL);
        CHECK(t->ech_reselect == 1);
        /* Тот же кандидат: курсор вернулся на него, установка — следующим тактом. */
        CHECK(t->n_plans == 2 && t->next_plan == 0 && t->state == T_PLANNING);
        CHECK(!strcmp(t->plans[0], "tcp split pos=1") && !strcmp(t->plans[1], "tcp split pos=2"));
        CHECK(!t->report_closed);
        rows[0] = 0;
        search_report(s, t, 901, "probe-confirmed", "property",
                      "кандидат подтверждён собственным зондом на проводе");
        CHECK(strstr(rows, "outcome=probe-confirmed") != NULL);
    } else {
        CHECK(strstr(rows, "через другого свидетеля") == NULL);
        /* Проверять объём нечем: кандидаты не оцениваются, поиск закрыт
           неубедительным (ревью Astra R2), без паузы антибота. */
        CHECK(strstr(rows, "объём ответа измерить нечем") != NULL);
        CHECK(strstr(rows, "outcome=inconclusive") != NULL);
        CHECK(!t->ech_reselect);
    }
    if (fails) fprintf(stderr, "%s\n", rows);
    memset(s->ech_chal, 0, sizeof s->ech_chal);
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

/* Ревью Astra rx6: следующего свидетеля выбирает рабочий поток VERIFY по
   необходимости; исключение — по результату (RR не та, страница проверки),
   не по счёту. mode 0 — подходящий третий после двух неподходящих; mode 1 —
   подходящих не осталось: зонда нет, кандидат не измерен. */
static void verify_reselects_witness(d2k_sched *s, int mode) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com"); strcpy(t->ech_origin, "primary.example");
    t->transport = 6; t->ech_offer = 1; t->ech_reselect = 1; t->job = JOB_VERIFY;
    strcpy(t->ech_witnesses[t->ech_witness_count++], "primary.example");
    ech_rr_store(s, "primary.example", 1, t->name);
    ech_chal_add(s, "primary.example");
    strcpy(t->ech_witnesses[t->ech_witness_count++], "bad1.example");
    strcpy(t->ech_witnesses[t->ech_witness_count++], "bad2.example");
    if (mode == 0) strcpy(t->ech_witnesses[t->ech_witness_count++], "third.example");
    rr_queries = 0; probe_calls = 0; probed_origin[0] = 0;
    d2k_sched_ech_resolve_hook = summary_resolve;
    worker_arg *arg = calloc(1, sizeof *arg);
    arg->s = s; arg->t = t; arg->use_fd = -1;
    worker_run(arg);free(arg);
    CHECK(!t->ech_reselect);
    if (mode == 0) {
        CHECK(probe_calls == 1 && !strcmp(probed_origin, "third.example"));
        CHECK(!strcmp(t->ech_origin, "third.example"));
        CHECK(rr_queries == 3);
    } else {
        CHECK(probe_calls == 0);
        CHECK(!strcmp(t->ech_origin, "primary.example"));
        CHECK(t->ver.level == D2K_VER_HANDSHAKE && strstr(t->ver.reason, "не осталось"));
        /* The next candidate has the same task but no reselect flag. */
        worker_arg *next = calloc(1, sizeof *next);
        next->s = s; next->t = t; next->use_fd = -1;
        worker_run(next);free(next);
        CHECK(probe_calls == 0);
        fprintf(stderr, "after exhaustion: probe_calls=%d origin=%s\n", probe_calls, probed_origin);
    }
    if (fails) fprintf(stderr, "reselect mode=%d origin=%s probed=%s rr=%d\n%s\n",
        mode, t->ech_origin, probed_origin, rr_queries, rows);
    d2k_sched_ech_resolve_hook = d2k_ech_resolve;
    memset(s->ech_chal, 0, sizeof s->ech_chal);
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

/* Поле 17.10.2026, LR-rx5-2/rx6-1/rx6-2: у spzh.eu RX-проба получает 403
   (4540 Б), измерен только обрыв ИСХОДЯЩЕЙ лестницы ~19 КБ. Лестница белого
   имени открывалась только RX-обрывом: если spzh искался раньше, чем сеть
   подобрала 9gag.com на соседнем сайте, — перебор и «лучший частичный» план по
   403, Safari стоял; позже — свой план коробки, Safari открывался (rx5-1).
   Обрыв той же коробки в другую сторону — тот же вопрос имени. */
static void tx_cut_opens_white_ladder(d2k_sched *s, int known) {
    task *t = fixture(s);
    strcpy(t->name, "spzh.eu");
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, "spzh.eu", t->trig, sizeof t->trig,
                                 &t->trig_len) == 0);
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19; t->vol.rx_cut = 0;
    snprintf(s->cat->net.name, sizeof s->cat->net.name, "%s", known ? "9gag.com" : "");
    s->cat->net.searched = known;
    d2k_vres r; memset(&r, 0, sizeof r); r.verdict = D2K_V_INCONCLUSIVE;
    verdict_to_plans(s, t, &r);
    char want[sizeof t->plans[0]];
    CHECK(d2k_rx_volume_plan_named(0, D2K_SHAPE_MODERN, s->send_cap,
                                   known ? "9gag.com" : d2k_net_whitelist_name(0),
                                   want, sizeof want) == 0);
    CHECK(t->n_plans > 0 && !strcmp(t->plans[0], want));
    if (!known) CHECK(t->net_probing);
    if (fails) fprintf(stderr, "%s\n", rows);
    s->cat->net.name[0] = 0; s->cat->net.searched = 0;
    task_reset(s, t);
}

static void challenge_exclusions_survive_cache_eviction(d2k_sched *s) {
    task *t = fixture(s);
    strcpy(t->name, "cloudflare-ech.com");
    int seen[10] = {0};
    for (int i = 0; i < 10; i++) {
        snprintf(t->ech_witnesses[i], sizeof t->ech_witnesses[i], "w%d.example", i);
        ech_rr_store(s, t->ech_witnesses[i], 1, t->name);
    }
    t->ech_witness_count = 10;
    for (int step = 0; step < 10; step++) {
        t->ech_origin[0] = 0;
        CHECK(ech_pick_witness(s, t, 1, 0));
        int chosen = -1;
        CHECK(sscanf(t->ech_origin, "w%d.example", &chosen) == 1);
        CHECK(chosen >= 0 && chosen < 10);
        if (chosen < 0 || chosen >= 10) break;
        fprintf(stderr, "challenge step=%d chosen=%s already_seen=%d\n", step, t->ech_origin, seen[chosen]);
        CHECK(!seen[chosen]);
        seen[chosen] = 1;
        ech_witness_reject(s, t); /* главный поток при ответе-проверке */
    }
    memset(s->ech_chal, 0, sizeof s->ech_chal); s->ech_chal_next = 0;
    memset(s->ech_rr, 0, sizeof s->ech_rr); s->ech_rr_next = 0;
    task_reset(s, t);
}

extern int pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static void *finished_worker(void *arg) { return arg; }

static void tx_ladder_requires_volume_proof(int passed) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    d2k_sched_set_say(s, collect, NULL);
    task *t = fixture(s);
    strcpy(t->name, "spzh.eu");
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, t->name, t->trig,
        sizeof t->trig, &t->trig_len) == 0);
    t->trig_snapped = 1;
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19;
    d2k_vres r = {0}; r.verdict = D2K_V_INCONCLUSIVE;
    verdict_to_plans(s, t, &r);
    CHECK(t->n_plans > 0 && t->net_probing);
    t->next_plan = 1;
    t->state = T_VERIFY; t->res_ready = 1;
    memset(&t->ver, 0, sizeof t->ver); t->ver.fd = -1;
    t->ver.level = D2K_VER_APPLICATION; t->ver.name_ok = 1;
    /* Синтетический короткий 403 идёт через состоявшуюся TLS-сессию:
       иначе правило TCP-по-имени закрывает задачу до проверки бюджета. */
    t->ver.negotiated_tls = 1;
    t->ver.status = 403; t->ver.body_bytes = t->ver.body_expected = 4540;
    t->ver.body_complete = t->ver.body_framing_valid = 1;
    t->ver.budget = passed ? D2K_BUDGET_PASSED : D2K_BUDGET_NOT_APPLICABLE;
    t->ver.conn_close = !passed;
    t->ver.budget_packets = passed ? 51 : 6; t->ver.budget_need = 50;
    t->ver.local_port = 55001;
    inet_pton(AF_INET, "127.0.0.2", t->ver.local_ip4);
    /* Already validated APPLIED retained for this exact verifier flow. */
    t->ver_seen = 1;
    t->ver_early[0].family = 4; t->ver_early[0].transport = 6;
    memcpy(t->ver_early[0].a_ip, t->ver.local_ip4, 4);
    inet_pton(AF_INET, t->ip, t->ver_early[0].b_ip);
    t->ver_early[0].a_port = t->ver.local_port; t->ver_early[0].b_port = t->port;
    task *direct = test_task_at(s, 1);
    if (passed) {
        memset(direct, 0, sizeof *direct);
        direct->prop_fd = direct->prop_q = direct->probe_fd = direct->ver.fd = direct->c_fd = -1;
        strcpy(direct->name, "direct.example"); strcpy(direct->ip, "127.0.0.3");
        direct->transport=6; direct->family=4; direct->port=443;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, direct->name, direct->trig,
            sizeof direct->trig, &direct->trig_len)==0);
        direct->trig_snapped=1; direct->own_first=3; direct->state=T_ASKING;
        direct->res.verdict=D2K_V_CLEAR; direct->res_ready=1;
        direct->vol.verdict=D2K_VOL_PASSED; direct->vol.rx_direct_complete=1;
        /* Result published after an earlier yield request. A complete short
           RX answer is not a measured cut; TX ladder and handshake passed. */
        if (getenv("REVIEW_SHORT_RX")) {
            direct->vol.rx_short=1;
            direct->vol.rx_short_bytes=243;
            direct->vol.rx_direct_complete=0;
        }
        if (getenv("REVIEW_PENDING_YIELD")) {
            direct->yield_to_own_plan=1;
            direct->stop=1;
        }
        direct->report_id=++s->report_sequence; direct->report_admitted_ms=100;
        direct->started_ms=100;
        CHECK(pthread_create(&direct->th, NULL, finished_worker, NULL)==0);
        if (getenv("REVIEW_NO_YIELD")) pthread_join(direct->th, NULL);
        else direct->th_live=1;
    }
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    if(passed) {
        fprintf(stderr, "READY CLEAR after neighbour confirm: state=%d own_first=%d plans=%zu\n", direct->state,direct->own_first,direct->n_plans);
        CHECK(direct->state != T_PLANNING);
        CHECK(strstr(rows,"outcome=probe-direct") != NULL);
    }
    fprintf(stderr, "TX cut + short403: budget_passed=%d net=%s searched=%d\n%s\n", passed, cat.net.name, cat.net.searched, rows);
    CHECK((cat.net.name[0] != 0) == passed);
    /* ДОКАЗАТЕЛЬСТВО СВЯЗАНО С ТИПОМ ОБРЫВА (поле 23.10.2026, правка 8ba945d).
     * Здесь обрыв ИСХОДЯЩЕЙ лестницы, а не RX: имя запоминается — находка для
     * этой цели настоящая, — но подбор остаётся ОТКРЫТЫМ (`searched == 0`) и
     * имя помечено `tx_only`. Прежде оба доказательства закрывали подбор, и
     * цели с ВХОДЯЩИМ обрывом наследовали имя, против их обрыва не
     * проверенное: семь целей отдавали тела 13–17 КБ при ответе 200.
     * Поэтому утверждение здесь не «перевёрнуто», а усилено: проверяются и
     * открытость подбора, и сама пометка. */
    CHECK(cat.net.searched == 0);
    CHECK((cat.net.tx_only != 0) == passed);
    CHECK((strstr(rows, "outcome=probe-confirmed") != NULL) == passed);
    d2k_sched_free(s); d2k_catalog_free(&cat);
}

static int diag_calls;
static void diag_observe(void *ctx,const d2k_diag_event *e) {
    (void)ctx; CHECK(!strcmp(e->outcome,"failed")); CHECK(e->id==999);
    /* ПРИЧИНА ИТОГА — СВОЯ, А НЕ ПОСЛЕДНЯЯ ФРАЗА КЛАССИФИКАТОРА. В диагностике
       владельца 23.10 они противоречили друг другу в 18 событиях из 61:
       «probe-confirmed» с текстом «замер брошен», «failed» с текстом
       «дальнейшие вопросы не нужны». Здесь итог объясняет себя сам. */
    CHECK(e->outcome_reason && strstr(e->outcome_reason, "кандидаты кончились") != NULL);
    /* Идентичность решения едет рядом: пусто, когда решения нет. */
    CHECK(e->plan_id != NULL && e->box_id != NULL);
    diag_calls++;
}

#define REPORT_OBSERVE_MAX 4
static int report_calls;
static uint64_t report_ids[REPORT_OBSERVE_MAX];
static int64_t report_units[REPORT_OBSERVE_MAX], report_elapsed[REPORT_OBSERVE_MAX];
static char report_outcomes[REPORT_OBSERVE_MAX][32];
static void report_observe(void *ctx, const d2k_diag_event *e) {
    (void)ctx;
    if (report_calls < REPORT_OBSERVE_MAX) {
        int i = report_calls;
        report_ids[i] = e->id;
        report_units[i] = e->probe_units;
        report_elapsed[i] = e->elapsed_ms;
        snprintf(report_outcomes[i], sizeof report_outcomes[i], "%s", e->outcome);
    }
    report_calls++;
}

static void rx_short_reports_only_final_cumulative(d2k_sched *s) {
    task *t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->trigger_code = D2K_SUSPECT_FIN_RETRY;
    t->res.verdict = D2K_V_INCONCLUSIVE;
    t->vol.verdict = D2K_VOL_PASSED; t->vol.rx_short = 1; t->vol.rx_short_bytes = 243;
    t->probes = 2; t->ask_probes = 3;
    uint64_t id = t->report_id;
    report_calls = 0;
    d2k_sched_diagnostics(s, report_observe, NULL);
    s->sync_pending = 0; s->measure_start_seen = 0;
    capture_spawn = 1;
    (void)d2k_sched_tick(s, 900);
    capture_spawn = 0;
    CHECK(t->state == T_RESTING && !t->th_live);
    CHECK(t->report_closed && t->report_id == id);
    CHECK(report_calls == 1);
    search_report(s, t, 1000, "unknown", "none", "fixture");
    CHECK(report_calls == 1);
    if (report_calls > 0) {
        CHECK(report_ids[0] == id);
        CHECK(!strcmp(report_outcomes[0], "inconclusive"));
        CHECK(report_units[0] == 5);
        CHECK(report_elapsed[0] == 800);
    }
    if (fails) fprintf(stderr, "RX-short reports=%d closed=%d id=%llu/%llu\n%s\n",
        report_calls, t->report_closed, (unsigned long long)id,
        (unsigned long long)t->report_id, rows);
    d2k_sched_diagnostics(s, NULL, NULL);
    task_reset(s, t);
}

static int doh_calls, doh_mode, doh_classify_calls;
static int doh_protocol_response;
static int doh_force_local;
static int doh_second_mode=-1;
static int doh_trial_result, doh_trial_fd=-1;
static const char *doh_candidate;
static uint32_t doh_last_mark;
static d2k_vres doh_classify(const char *ip,uint16_t port,d2k_hello a,d2k_hello b,
    uint32_t mark,int repeats,uint32_t gap,uint32_t wait,const volatile sig_atomic_t *stop,const d2k_sched_tcp_extra *extra) {
    (void)extra;
    (void)ip;(void)port;(void)a;(void)b;(void)mark;(void)repeats;(void)gap;(void)wait;(void)stop;
    doh_classify_calls++; d2k_vres r={0};
    r.verdict=doh_protocol_response?D2K_V_INCONCLUSIVE:D2K_V_CLEAR;
    r.protocol_response=doh_protocol_response;
    if (doh_candidate) {
        r.verdict=D2K_V_INCONCLUSIVE;
        r.owns_search=1;
        snprintf(r.program,sizeof r.program,"%s",doh_candidate);
        r.program_len=strlen(r.program);
    }
    return r;
}
d2k_ver_result summary_doh_probe(int fd,const char *ip,uint16_t port,const char *name,
    int wait,size_t wire,int tls12,uint32_t mark,const char *path) {
    (void)ip;(void)port;(void)name;(void)wait;(void)wire;(void)tls12;(void)mark;
    CHECK(!strcmp(path,"/dns-query")); doh_calls++;doh_last_mark=mark;
    d2k_ver_result r={0};r.fd=fd;
    if (fd>=0) {
        CHECK(fd==doh_trial_fd && !mark && !tls12 && port==443);
        CHECK(!strcmp(ip,"127.0.0.1") && !strcmp(name,"summary.example") && wire);
        r.level=D2K_VER_APPLICATION;
        r.status=200;
        r.body_complete=doh_trial_result!=2 && doh_trial_result!=3;
        r.body_framing_valid=1;
        r.peer_authenticated=1;
        r.name_ok=1;
        r.doh_http_version=2;
        r.budget=doh_trial_result==3?D2K_BUDGET_CUT:D2K_BUDGET_PASSED;
        r.budget_requests=20;
        r.doh_replies=doh_trial_result==3?19:20;
        r.local_port=55001;
        if(doh_trial_result==3)strcpy(r.reason,"DoH HTTP/2 query 20: TLS read timeout");
        inet_pton(AF_INET,"127.0.0.2",r.local_ip4);
        return r;
    }
    int mode=doh_calls>1 && doh_second_mode>=0?doh_second_mode:doh_mode;
    r.level=mode==0 ? D2K_VER_APPLICATION : D2K_VER_HANDSHAKE;
    r.status=mode==0 ? 200 : mode==2 ? 503 : 0;
    r.body_complete=mode==0 || mode==2;
    r.peer_authenticated=1;
    if(mode==0){r.budget=D2K_BUDGET_PASSED;r.doh_replies=20;}
    if(mode>=3){r.level=D2K_VER_APPLICATION;r.status=200;r.budget=D2K_BUDGET_CUT;r.budget_packets=mode==4?40:24;}
    if(mode==6){r.status=0;r.budget_requests=5;r.doh_replies=4;}
    if(mode==7){r.status=0;r.budget_packets=32;r.budget_requests=6;r.doh_replies=5;}
    if(mode==8) {
        r.level=D2K_VER_TRANSPORT;r.peer_authenticated=0;r.doh_transport_failed=1;
        r.budget_uncountable=1;
        strcpy(r.reason,"DoH TLS connection interrupted");
    }
    if(mode==9) {
        r.status=200;r.body_complete=1;r.dns_reply_rejected=1;
        strcpy(r.reason,"DoH: пустой ответ DNS");
    }
    if(mode==10) {
        r.status=0;r.budget_requests=5;r.doh_replies=4;r.doh_transport_failed=1;
        strcpy(r.reason,"DoH HTTP/2 query 5 failed: TLS read timeout");
    }
    r.local_refusal=doh_force_local || mode==5;
    return r;
}
static int doh_page_calls;
d2k_ver_result summary_doh_confirmation_page(int fd,const char *ip,uint16_t port,
    const char *name,int wait,size_t wire,int tls12) {
    CHECK(fd==-1 && !strcmp(ip,"127.0.0.1") && port==443);
    CHECK(!strcmp(name,"summary.example") && wait>0 && wire && !tls12);
    doh_page_calls++;
    d2k_ver_result r={.fd=-1,.level=D2K_VER_APPLICATION,.status=200,
        .peer_authenticated=1,.body_complete=1,.body_framing_valid=1,.body_bytes=42};
    strcpy(r.reason,"HTTPS response");
    return r;
}

static int doh_bind_trial(uint8_t transport,uint8_t family,int *fd,uint16_t *port) {
    CHECK(transport==6 && family==4);
    *fd=doh_trial_fd=open("/dev/null",O_RDONLY);
    *port=htons(55001);
    return *fd<0?-1:0;
}

static void collect_doh_outcome(void *ctx,const char *line) {
    if(strstr(line,"итог поиска:") || strstr(line,"отказ транспорта опроса"))
        collect(ctx,line);
}

static void doh_transport_confirmation(void) {
    d2k_sched_tcp_fn old_classify=d2k_sched_tcp_hook;
    d2k_sched_bind_fn old_bind=d2k_sched_bind_hook;
    d2k_sched_tcp_hook=doh_classify;
    d2k_sched_bind_hook=doh_bind_trial;
    for(int variant=0;variant<7;variant++) {
        int sockets[2];
        int socket_result=socketpair(AF_UNIX,SOCK_STREAM,0,sockets);
        CHECK(!socket_result);
        if(socket_result)break;
        int nonblocking=fcntl(sockets[1],F_SETFL,O_NONBLOCK);
        CHECK(!nonblocking);
        if(nonblocking) {
            close(sockets[0]);close(sockets[1]);
            break;
        }
        int before=fails;
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,sockets[0],0);
        d2k_sched_set_say(s,collect_doh_outcome,NULL);
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");
        t->trig_snapped=t->researched=1;
        t->dns_expected_http=2;
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        doh_mode=variant==5?9:variant==6?10:8;
        doh_second_mode=variant==6?8:-1;
        doh_candidate=variant>0 && variant<5?
            "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n":"";
        doh_trial_result=variant;
        doh_calls=doh_page_calls=doh_classify_calls=0;
        worker_arg a={.s=s,.t=t,.use_fd=-1,.trig_len=t->trig_len};
        memcpy(a.trig,t->trig,t->trig_len);
        worker_run(&a);
        CHECK(t->res_ready && t->res.verdict==D2K_V_INCONCLUSIVE && !t->vol.rx_direct_complete);
        CHECK(doh_calls==(variant==6?2:1) && !doh_page_calls);
        CHECK(doh_classify_calls==(variant!=5));
        d2k_sched_tick(s,901);

        if(doh_candidate[0])CHECK(t->state==T_TRIAL_SETTLE);
        for(int attempt=0;attempt<sched_probe_cap(t) && t->state==T_TRIAL_SETTLE;attempt++) {
            /* Consume commands sent to the simulated datapath. */
            char discarded[4096];
            while(read(sockets[1],discarded,sizeof discarded)>0) {}
            CHECK(t->trial_installed && t->next_plan>0 && t->next_plan<=t->n_plans);
            CHECK(t->probe_fd==doh_trial_fd && t->probe_sport_be==htons(55001));
            int calls_before=doh_calls;
            d2k_ev receipt={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_NAME_PROBE,.num=0x100};
            memcpy(receipt.trial_id,t->trial_ack_id,sizeof receipt.trial_id);
            d2k_sched_event(s,&receipt);
            captured_worker=NULL;capture_spawn=1;
            d2k_sched_tick(s,s->now_ms+1);
            capture_spawn=0;
            CHECK(t->state==T_VERIFY && captured_worker && !t->ver_ok);
            if(!captured_worker)break;
            t->th_live=0; /* The worker is run synchronously by the fixture. */
            worker_run(captured_worker);
            CHECK(doh_calls==calls_before+1 && t->ver.fd==doh_trial_fd);

            receipt.kind=D2K_EV_APPLIED;receipt.code=0;receipt.family=4;receipt.transport=6;
            receipt.low_port=variant==4?55002:55001;receipt.high_port=t->port;
            memcpy(receipt.low_ip,t->ver.local_ip4,4);
            inet_pton(AF_INET,t->ip,receipt.high_ip);
            memcpy(receipt.plan_id,t->ver_plan_id,sizeof receipt.plan_id);
            if(variant==1) {
                receipt.trial_id[0]^=1;
                d2k_sched_event(s,&receipt);
                receipt.trial_id[0]^=1;
                receipt.plan_id[0]^=1;
                d2k_sched_event(s,&receipt);
                receipt.plan_id[0]^=1;
                CHECK(!t->ver_seen);
            }
            d2k_sched_event(s,&receipt);
            d2k_sched_tick(s,s->now_ms+1);
            if(variant==4) {
                CHECK(t->state==T_VERIFY_WAIT && !t->ver_ok && !t->report_closed);
                d2k_sched_tick(s,t->ver_until_ms);
            }
            d2k_sched_tick(s,s->now_ms+1);
        }

        CHECK(t->report_closed && !strstr(rows,"outcome=probe-direct"));
        CHECK((strstr(rows,"outcome=probe-confirmed")!=NULL)==(variant==1));
        CHECK((strstr(rows,"outcome=inconclusive")!=NULL)==(variant!=1));
        size_t bindings=0;
        for(size_t i=0;i<cat.n_boxes;i++) {
            for(size_t j=0;j<cat.boxes[i].n_binds;j++) {
                CHECK(dns_binding_matches_task(&cat.boxes[i].binds[j],t));
                bindings++;
            }
        }
        CHECK(bindings==(size_t)(variant==1));
        if(variant!=5)CHECK(strstr(rows,"отказ транспорта опроса"));
        if(variant!=1 && variant!=5)CHECK(strstr(rows,"нет подтверждения кандидата"));
        if(variant==5)CHECK(strstr(rows,"why=DoH: пустой ответ DNS") &&
            !strstr(rows,"отказ транспорта опроса"));
        if(fails!=before)fprintf(stderr,"DoH variant %d: %s\n",variant,rows);
        d2k_sched_free(s);
        close(sockets[0]);close(sockets[1]);
        d2k_catalog_free(&cat);
    }
    doh_candidate=NULL;doh_trial_fd=-1;doh_second_mode=-1;
    d2k_sched_bind_hook=old_bind;
    d2k_sched_tcp_hook=old_classify;
}
static void doh_service_gate(d2k_sched *s) {
    d2k_ver_result late={0};late.level=D2K_VER_APPLICATION;
    late.budget=D2K_BUDGET_CUT;late.budget_packets=24;late.budget_requests=5;late.doh_replies=4;
    CHECK(doh_measured_cut(&late));
    late.doh_replies=0;CHECK(!doh_measured_cut(&late));
    late.doh_replies=4;late.local_refusal=1;CHECK(!doh_measured_cut(&late));
    d2k_sched_tcp_fn old=d2k_sched_tcp_hook;
    d2k_sched_tcp_hook=doh_classify;
    for (doh_mode=0;doh_mode<4;doh_mode++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");t->skip_volume_once=1;
        doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==(doh_mode==3?2:1) && t->res_ready);
        if (doh_mode==0) {
            CHECK(t->res.verdict==D2K_V_CLEAR && t->vol.rx_direct_complete);
            CHECK(!doh_classify_calls && !t->doh_trial);
        } else if (doh_mode==1) {
            CHECK(doh_classify_calls==1 && t->doh_trial);
            d2k_vres r={0};r.verdict=D2K_V_CLEAR;
            verdict_to_plans(s,t,&r);
            CHECK(t->n_plans>0);
        } else if(doh_mode==3) {
            CHECK(!doh_classify_calls && t->vol.rx_cut && t->vol.rx_cut_packets==24);
            CHECK(t->res.verdict==D2K_V_INCONCLUSIVE);
        } else CHECK(!doh_classify_calls && !t->doh_trial);
        task_reset(s,t);
    }
    for(int second=0;second<6;second++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");t->skip_volume_once=1;
        doh_mode=3;doh_second_mode=second;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && t->res_ready);
        CHECK(t->vol.rx_cut==(second==3));
        if(second==5)CHECK(t->res.verdict==D2K_V_INCONCLUSIVE && !doh_classify_calls);
        task_reset(s,t);
    }
    doh_second_mode=-1;
    {
        task *late_task=fixture(s);late_task->state=T_ASKING;late_task->job=JOB_CLASSIFY;
        strcpy(late_task->doh_path,"/dns-query");late_task->skip_volume_once=1;
        doh_mode=6;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=late_task;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && !doh_classify_calls && late_task->vol.rx_cut && late_task->res_ready);
        task_reset(s,late_task);
    }
    {
        task *late_task=fixture(s);late_task->state=T_ASKING;late_task->job=JOB_CLASSIFY;
        strcpy(late_task->doh_path,"/dns-query");late_task->skip_volume_once=1;
        doh_mode=6;doh_second_mode=7;doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=late_task;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && !doh_classify_calls && late_task->vol.rx_cut);
        CHECK(late_task->doh_failure_query==6);
        CHECK(!late_task->vol.rx_wire_basis && !late_task->vol.rx_cut_packets);
        CHECK(late_task->res.verdict==D2K_V_INCONCLUSIVE);
        task_reset(s,late_task);doh_second_mode=-1;
    }
    d2k_sched_tcp_hook=old;
    task *health=fixture(s);health->job=JOB_DOH_HEALTH;
    strcpy(health->doh_path,"/dns-query");
    uint32_t saved_mark=s->mark;s->mark=0x72f;
    doh_calls=0;doh_mode=0;
    worker_arg *health_arg=calloc(1,sizeof *health_arg);
    health_arg->s=s;health_arg->t=health;health_arg->use_fd=-1;
    worker_run(health_arg);free(health_arg);
    CHECK(doh_calls==1 && doh_last_mark==0 && health->res_ready);
    s->mark=saved_mark;task_reset(s,health);
    strcpy(s->doh[0].host,"summary.example");s->doh[0].port=443;s->n_doh=1;
    task *t=fixture(s);t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
    cooldown_record(s,t,3);
    int64_t left=0;
    CHECK(!cooldown_blocks(s,t->name,6,4,t->trigger_code,NULL,&left));
    s->n_doh=0;
    CHECK(cooldown_blocks(s,t->name,6,4,t->trigger_code,NULL,&left));
    cooldown_clear(s,t->name,6,4);task_reset(s,t);    t=fixture(s);t->state=T_DOH_HEALTH;t->res_ready=1;
    strcpy(t->doh_path,"/dns-query");
    strcpy(s->doh[0].host,t->name);strcpy(s->doh[0].ip,t->ip);strcpy(s->doh[0].path,t->doh_path);
    s->doh[0].port=t->port;s->n_doh=1;
    t->ver.level=D2K_VER_APPLICATION;t->ver.budget=D2K_BUDGET_PASSED;
    t->ver.peer_authenticated=1;t->ver.body_complete=1;t->ver.doh_replies=20;
    CHECK(doh_health_complete(s,t)==1 && t->state==T_WATCHING);
    t->state=T_DOH_HEALTH;t->res_ready=1;t->ver.budget=D2K_BUDGET_CUT;
    capture_spawn=1;
    CHECK(doh_health_complete(s,t)==1 && t->state==T_ASKING && t->job==JOB_CLASSIFY);
    capture_spawn=0;t->th_live=0;t->worker_owner=NULL;s->n_doh=0;task_reset(s,t);
    strcpy(s->doh[0].host,"startup-dns.example");
    strcpy(s->doh[0].ip,"192.0.2.55");strcpy(s->doh[0].path,"/dns-query");
    s->doh[0].port=443;s->doh[0].next_ms=0;s->n_doh=1;
    int saved_sync_active=s->sync_active,saved_sync_pending=s->sync_pending;
    s->sync_active=0;s->sync_pending=1;capture_spawn=1;
    doh_health_tick(s);
    CHECK(!task_of(s,"startup-dns.example",6,4));
    s->sync_pending=0;
    doh_health_tick(s);
    task *startup=task_of(s,"startup-dns.example",6,4);
    CHECK(startup && startup->state==T_DOH_HEALTH && startup->job==JOB_DOH_HEALTH);
    CHECK(startup && !strcmp(startup->ip,"192.0.2.55") && !strcmp(startup->doh_path,"/dns-query"));
    capture_spawn=0;
    if(startup){startup->th_live=0;startup->worker_owner=NULL;task_reset(s,startup);}
    s->sync_active=saved_sync_active;s->sync_pending=saved_sync_pending;s->n_doh=0;
    t=fixture(s);strcpy(t->doh_path,"/dns-query");t->vol.rx_cut=1;
    t->n_plans=2;t->next_plan=1;t->ver.level=D2K_VER_APPLICATION;
    t->ver.budget=D2K_BUDGET_CUT;t->ver.budget_packets=24;t->ver.budget_need=50;
    snprintf(t->plans[0],sizeof t->plans[0],"proto tcp tls\nsplit payload_start +1\norder forward\n");
    budget_cut_reject(s,t,900);
    CHECK(t->state==T_PLANNING && !t->partial_valid && t->next_plan==1);
    CHECK(!partial_finish(s,t,900));task_reset(s,t);

}
static void protocol_response_reaches_application(d2k_sched *s) {
    d2k_sched_tcp_fn old=d2k_sched_tcp_hook;
    d2k_sched_tcp_hook=doh_classify;doh_protocol_response=1;
    for(int mode=0;mode<7;mode++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        if(mode!=4)strcpy(t->doh_path,"/dns-query");
        t->doh_checked=1;t->doh_trial=mode!=4;t->skip_volume_once=1;t->stop=mode==6;
        doh_mode=mode==5?0:mode;doh_force_local=mode==5;
        doh_calls=doh_classify_calls=0;doh_last_mark=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(t->res_ready && t->res.protocol_response==(mode!=3) && doh_classify_calls==1);
        CHECK(doh_calls==(mode==3?2:mode<4 || mode==5?1:0));
        CHECK(t->vol.rx_cut==(mode==3));
        if(mode==3)CHECK(t->vol.rx_wire_basis && t->vol.rx_cut_packets==24);
        if(doh_calls)CHECK(doh_last_mark==s->measure_mark);
        CHECK(t->res.verdict==(mode==0?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==(mode==0));
        CHECK(!t->res.program_len && !t->res.have_arm);
        task_reset(s,t);
    }
    for(int second=0;second<6;second++) {
        task *t=fixture(s);t->state=T_ASKING;t->job=JOB_CLASSIFY;
        strcpy(t->doh_path,"/dns-query");
        t->doh_checked=1;t->doh_trial=1;t->skip_volume_once=1;
        doh_mode=3;doh_second_mode=second;doh_force_local=0;
        doh_calls=doh_classify_calls=0;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        worker_run(a);free(a);
        CHECK(doh_calls==2 && doh_classify_calls==1 && t->res_ready);
        CHECK(t->vol.rx_cut==(second==3));
        CHECK(t->res.verdict==(second==0?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==(second==0));
        CHECK(!t->res.program_len && !t->res.have_arm);
        task_reset(s,t);
    }
    doh_second_mode=-1;
    doh_protocol_response=doh_force_local=0;d2k_sched_tcp_hook=old;
}
static int direct_http_calls,direct_http_mode,direct_http_tls12;
static uint32_t direct_http_mark;
static d2k_ver_result direct_http_probe(int fd,const char *ip,uint16_t port,const char *name,
    int wait,size_t wire,int tls12,int encoding,uint32_t mark,const char *path) {
    (void)ip;(void)port;(void)name;(void)wait;(void)wire;
    CHECK(fd==-1 && !encoding && !strcmp(path,"/observed-resource"));
    direct_http_calls++;direct_http_tls12=tls12;direct_http_mark=mark;
    d2k_ver_result r={0};r.fd=-1;r.level=D2K_VER_APPLICATION;r.status=200;r.body_complete=1;
    if(direct_http_mode==1)r.body_complete=0;
    if(direct_http_mode==2)r.local_refusal=1;
    if(direct_http_mode==3)r.level=D2K_VER_CHALLENGE;
    if(direct_http_mode==4)r.budget=D2K_BUDGET_CUT;
    if(direct_http_mode==9)r.budget=D2K_BUDGET_PASSED;
    if(direct_http_mode==10)r.status=404;
    return r;
}
static void protocol_response_http_context(d2k_sched *s) {
    d2k_sched_path_ver_fn old=d2k_sched_path_ver_hook;d2k_sched_path_ver_hook=direct_http_probe;
    for(int legacy=0;legacy<2;legacy++)for(int mode=0;mode<12;mode++) {
        task *t=fixture(s);strcpy(t->measure_path,"/observed-resource");
        uint8_t hello[4096];size_t n=0;
        CHECK(d2k_hello_from_profile(legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,t->name,hello,sizeof hello,&n)==0);
        d2k_hello trigger={hello,n,NULL,0,0,0};
        if(mode==5)t->measure_path[0]=0;
        if(mode==6)t->by_addr=1;
        if(mode==7)t->ech_offer=1;
        if(mode==8 || mode==9)t->trigger_code=5;
        if(mode==11)trigger.len=0;
        direct_http_mode=mode;direct_http_calls=0;direct_http_mark=0;
        d2k_vres result={0};result.protocol_response=1;result.verdict=D2K_V_INCONCLUSIVE;
        worker_protocol_response(s,t,trigger,&result);
        int asked=mode!=5 && mode!=6 && mode!=7 && mode!=11;
        CHECK(direct_http_calls==asked);
        if(asked)CHECK(direct_http_tls12==legacy && direct_http_mark==s->measure_mark);
        int success=mode==0 || mode==9;
        CHECK(result.verdict==(success?D2K_V_CLEAR:D2K_V_INCONCLUSIVE));
        CHECK(t->vol.rx_direct_complete==success);
        CHECK(!result.program_len && !result.have_arm);task_reset(s,t);
    }
    d2k_sched_path_ver_hook=old;
}

static void exact_program_candidate(d2k_sched *s)
{
    task *t=fixture(s);
    d2k_vres *r=calloc(1,sizeof *r);CHECK(r!=NULL);if(!r)return;
    r->verdict=D2K_V_INCONCLUSIVE;r->owns_search=1;
    snprintf(r->program,sizeof r->program,
        "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +13\nsplit payload_start +37\norder forward\n");
    r->program_len=strlen(r->program);
    verdict_to_plans(s,t,r);
    CHECK(t->n_plans==1 && !strcmp(t->plans[0],r->program));
    CHECK(t->next_plan==0 && t->n_known==0);
    r->verdict=D2K_V_CLEAR;verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->verdict=D2K_V_OPAQUE;r->program_len--;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->program_len++;
    uint8_t transport=t->transport;t->transport=17;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);t->transport=transport;
    r->program[10]=0;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    strcpy(r->program,"invalid program");r->program_len=strlen(r->program);
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    r->program_len=sizeof r->program;
    verdict_to_plans(s,t,r);CHECK(t->n_plans==0);
    free(r);task_reset(s,t);
}


static int synthesis_feedback_calls;
static void synthesis_feedback_observe(void *ctx,const d2k_synthesis_feedback *e) {
    int *applied=ctx;
    CHECK(e->generation==77 && e->search_id!=0);
    CHECK(!strcmp(e->target,"summary.example") && !strcmp(e->ip,"127.0.0.1"));
    CHECK(e->port==443 && e->transport==6 && e->family==4 && !e->by_addr);
    CHECK(!strcmp(e->program,"exact candidate"));
    if(e->trial_id[0]==10) {
        CHECK(!e->verification_available && !e->applied && !e->flow.transport);
        synthesis_feedback_calls++;return;
    }
    CHECK(e->trial_id[0]==9 && e->flow.transport==6);
    CHECK(e->verification_available && e->level==D2K_VER_APPLICATION);
    CHECK(e->status==200 && e->body_complete && e->applied==*applied);
    synthesis_feedback_calls++;
}
static void synthesis_retirement_feedback(d2k_sched *s) {
    int applied=0;
    d2k_sched_synthesis_observer(s,synthesis_feedback_observe,&applied);
    for(applied=0;applied<2;applied++) {
        task *t=fixture(s);
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=77};
        snprintf(r.program,sizeof r.program,"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);
        strcpy(r.arm_path,"fallback");
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_generation==77 && t->n_plans==1);
        CHECK(!strcmp(t->arm_path,"fallback"));
        t->next_plan=1;
        CHECK(!strcmp(candidate_path(t),"fallback"));
        strcpy(t->plans[0],"exact candidate");
        t->trial_installed=1;t->trial_ack_id[0]=9;
        t->synthesis_ver_trial_id[0]=9;
        t->ver_flow.transport=6;t->ver.local_port=1234;
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;t->ver.body_complete=1;
        t->ver_ok=applied;
        candidate_retire(s,t);candidate_retire(s,t);
        CHECK(synthesis_feedback_calls==applied+1);
        task_reset(s,t);
    }
    task *stale=fixture(s);
    stale->synthesis_generation=77;stale->next_plan=stale->n_plans=1;
    strcpy(stale->plans[0],"exact candidate");
    stale->trial_installed=1;stale->trial_ack_id[0]=10;
    stale->synthesis_ver_trial_id[0]=9;
    stale->ver.local_port=1234;stale->ver.level=D2K_VER_APPLICATION;
    stale->ver.status=200;stale->ver.body_complete=1;stale->ver_ok=1;
    stale->ver_flow.transport=6;
    candidate_retire(s,stale);
    CHECK(synthesis_feedback_calls==3);
    stale->synthesis_generation=0;stale->trial_installed=1;
    candidate_retire(s,stale);
    CHECK(synthesis_feedback_calls==3);
    task_reset(s,stale);
    d2k_sched_synthesis_observer(s,NULL,NULL);
}
static int retained_feedback_calls;
static int retained_feedback(void *ctx,const d2k_synthesis_feedback *e,d2k_verification_status outcome) {
    (void)ctx;CHECK(e->generation==7);CHECK(outcome==D2K_VF_UNKNOWN);retained_feedback_calls++;return 0;
}
static void retained_release(void *ctx) {(*(int *)ctx)++;}
static void synthesis_continuation_lifetime(d2k_sched *s)
{
    int released=0;
    CHECK(!d2k_sched_synthesis_retain(7,&released,retained_release,NULL));
    task *t=fixture(s);
    progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
    CHECK(d2k_sched_synthesis_retain(7,&released,retained_release,retained_feedback)==1);
    CHECK(!d2k_sched_synthesis_retain(8,&released,retained_release,NULL));
    g_progress_sink=saved;
    CHECK(!released);
    uint64_t generation=0;
    g_progress_sink=(progress_sink){s,t};
    CHECK(d2k_sched_synthesis_take(NULL,&generation)==NULL);
    CHECK(d2k_sched_synthesis_take(retained_release,&generation)==&released && generation==7);
    CHECK(!released);
    CHECK(d2k_sched_synthesis_retain(7,&released,retained_release,retained_feedback)==1);
    g_progress_sink=saved;
    t->synthesis_generation=7;
t->n_plans=t->next_plan=1;
    strcpy(t->plans[0],"pending candidate");t->trial_installed=1;
    candidate_retire(s,t);candidate_retire(s,t);
    CHECK(retained_feedback_calls==1);
    t->synthesis_generation=8;t->trial_installed=1;candidate_retire(s,t);
    CHECK(retained_feedback_calls==1);
    task_reset(s,t);CHECK(released==1);
    task_reset(s,t);CHECK(released==1);
    d2k_catalog other_catalog={0};
    d2k_sched *other=d2k_sched_new(&other_catalog,-1,0x2d);CHECK(other!=NULL);
    if(other) {
        g_progress_sink=(progress_sink){other,test_task_at(other, 0)};
        CHECK(d2k_sched_synthesis_retain(9,&released,retained_release,NULL)==1);
        g_progress_sink=saved;
        d2k_sched_free(other);CHECK(released==2);
    }
}
static void synthesis_resume_launch(d2k_sched *s)
{
    int released=0;task *t=fixture(s);t->state=T_PLANNING;
    progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
    strcpy(t->measure_path,"/resource");
    CHECK(d2k_sched_synthesis_retain(17,&released,retained_release,NULL)==1);
    g_progress_sink=saved;
    CHECK(!synthesis_resume(s,t));
    t->synthesis_resume_pending=1;t->n_plans=t->next_plan=1;
    capture_spawn=1;
    CHECK(synthesis_resume(s,t)==1);
    CHECK(t->state==T_ASKING && t->job==JOB_CLASSIFY && t->th_live);
    CHECK(t->skip_volume_once && !t->synthesis_resume_pending && !t->n_plans);
    CHECK(t->synthesis_context==&released && !released);
    t->th_live=0;capture_spawn=0;
    strcpy(t->measure_path,"/other");g_progress_sink=(progress_sink){s,t};
    uint64_t generation=0;
    CHECK(d2k_sched_synthesis_take(retained_release,&generation)==NULL);
    CHECK(released==1 && !t->synthesis_context);
    g_progress_sink=saved;task_reset(s,t);CHECK(released==1);
}
static int resume_feedback_calls;
static int request_resume_after_failure(void *ctx,const d2k_synthesis_feedback *e,d2k_verification_status result)
{
    (void)ctx;CHECK(e->generation==92 && e->status==403);
    CHECK(result==D2K_VF_APP_NOT_MET);resume_feedback_calls++;return 0;
}
static void synthesis_owned_results(d2k_sched *s) {
    for(int mode=0;mode<17;mode++) {
        task *t=fixture(s);
        strcpy(t->measure_path,"/measured-resource");
        if(mode>=7 && mode<15)strcpy(t->doh_path,"/dns-query");
        if(mode>=15)t->measure_path[0]=0;
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=92};
        snprintf(r.program,sizeof r.program,"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_owner!=NULL);
        int released=0;
        if(mode==5) {
            progress_sink saved=g_progress_sink;g_progress_sink=(progress_sink){s,t};
            CHECK(d2k_sched_synthesis_retain(92,&released,retained_release,request_resume_after_failure)==1);
            g_progress_sink=saved;
        }
        t->next_plan=1;t->trial_installed=1;t->trial_shape=probe_shape(t);
        t->trial_ack_id[0]=1;t->synthesis_ver_trial_id[0]=1;t->ver_plan_id[0]=2;
        t->ver.local_port=1234;t->ver_flow.a_port=1234;t->ver_flow.b_port=443;
        t->ver_flow.family=4;t->ver_flow.transport=6;
        inet_pton(AF_INET,"127.0.0.1",t->ver_flow.b_ip);
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;t->ver.body_complete=1;
        t->ver_ok=1;
        if(mode>=8) {
            t->ver.budget=D2K_BUDGET_PASSED;t->ver.budget_need=50;
            t->ver.budget_packets=52;t->ver.budget_requests=11;
        }
        if(mode>=9 && mode<15) {
            t->ver.budget=D2K_BUDGET_CUT;t->ver.body_complete=0;t->ver.budget_packets=24;
            if(mode==9)t->ver.budget_need=0;
            if(mode==10)t->ver.budget_packets=0;
            if(mode==11)t->ver.budget_requests=0;
            if(mode==12)t->ver.status=0;
            if(mode==13)t->ver.status=503;
        }
        if(mode==1)t->synthesis_ver_trial_id[0]=2;
        if(mode==2)t->ver_ok=0;
        if(mode==3)t->ver.body_complete=0;
        if(mode==4)strcpy(t->measure_path,"/other-resource");
        if(mode==5)t->ver.status=403;
        if(mode==6)t->synthesis_generation=93;
        if(mode==16)t->ver.status=302;
        d2k_verification_status expected=mode==14?D2K_VF_NOT_MET:(mode==0 || mode==8 || mode==15)?D2K_VF_OBSERVED:
            (mode==4 || mode==6)?D2K_VF_FOREIGN:(mode==5 || mode==16)?D2K_VF_APP_NOT_MET:D2K_VF_UNKNOWN;
        CHECK(synthesis_report(s,t,0)==expected);
        if(mode==0)CHECK(synthesis_report(s,t,0)==D2K_VF_OBSERVED);
        candidate_retire(s,t);
        CHECK(t->synthesis_result==expected);
        if(mode==5)CHECK(t->synthesis_resume_pending==0 && resume_feedback_calls==1);
        /* A new verdict must discard evidence even for identical plan text. */
        r.synthesis_generation=94;
        verdict_to_plans(s,t,&r);
        CHECK(t->synthesis_result==D2K_VF_UNKNOWN);
        task_reset(s,t);
        CHECK(t->synthesis_owner==NULL);
        CHECK(released==(mode==5));
    }
}
static void synthesis_missing_owner_cannot_confirm(d2k_sched *s) {
    task *t=fixture(s);
    t->synthesis_generation=91;t->next_plan=t->n_plans=1;
    strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
    t->ver.level=D2K_VER_APPLICATION;t->ver.status=200;
    t->ver.body_complete=1;t->ver_ok=1;
    /* Иначе правило состоявшейся TLS-сессии по имени закрывает задачу
       раньше проверки синтеза, и тест проверял бы не отсутствие владельца. */
    t->ver.name_ok=1; t->ver.negotiated_tls=1;
    verify_confirm(s,t,1000);
    CHECK(t->state==T_PLANNING);
    CHECK(!t->bound_plan_id[0]);
    task_reset(s,t);
}
/* A known failed catalog plan must not return just because another plan
   appeared. Also cover a fresh plan beyond the first catalog batch. */
static void retry_remembers_failed_plans(int failed_count, int spawn_failure) {
    d2k_catalog cat;
    d2k_cat_box box;
    memset(&cat, 0, sizeof cat);
    memset(&box, 0, sizeof box);
    d2k_cat_plan plans[9];
    d2k_cat_binding binds[9];
    memset(plans, 0, sizeof plans);
    memset(binds, 0, sizeof binds);
    char texts[9][80];
    size_t n = (size_t)failed_count + 1;
    cat.boxes = &box; cat.n_boxes = 1;
    box.plans = plans; box.n_plans = n; box.binds = binds; box.n_binds = n;
    strcpy(box.id, "box-retry");
    for (size_t i = 0; i < n; i++) {
        snprintf(texts[i], sizeof texts[i], "d2k-plan 1 %zu\nproto tcp tls\n", i + 1);
        snprintf(plans[i].id, sizeof plans[i].id, "plan-%zu", i);
        strcpy(plans[i].proto, "tls"); plans[i].enabled = 1; plans[i].text = texts[i];
        strcpy(binds[i].plan_id, plans[i].id); strcpy(binds[i].kind, "name");
        snprintf(binds[i].target, sizeof binds[i].target, "donor%zu.example", i);
        binds[i].enabled = 1; binds[i].level = 3;
        binds[i].transport = 6; binds[i].family = 4; binds[i].shape = SCHED_PROBE_SHAPE;
        binds[i].confirmed = 100 - (int64_t)i;
    }
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    CHECK(s != NULL);
    if (!s) return;
    s->now_ms = 1000;
    target_cooldown *c = &s->cooldowns[0];
    c->used = c->exhausted = 1; c->transport = 6; c->family = 4;
    c->port = 443; c->until_ms = 600000;
    strcpy(c->name, "retry.example"); strcpy(c->ip, "192.0.2.1");
    for (int i = 0; i < failed_count; i++) c->failed_plans[c->n_failed_plans++] = fnv1a(texts[i]);
    d2k_sched_tcp_fn saved = d2k_sched_tcp_base_hook;
    d2k_sched_tcp_base_hook = d2k_sched_tcp_hook;
    capture_spawn = 1; /* capture launch only; no network or real worker */
    int started = plan_news_recheck(s, c, 1000);
    capture_spawn = 0;
    CHECK(started == 1);
    task *t = task_of(s, c->name, 6, 4);
    if (t) {
        t->th_live = 0; /* captured pthread_create did not create a thread */
        size_t offered = own_first_plans(s, t, 1);
        CHECK(offered == 1);
        CHECK(!strcmp(t->plans[0], texts[failed_count]));
        if (spawn_failure) {
            t->own_first = 2; t->n_plans = t->n_known = t->next_plan = 1;
            t->state = T_TRIAL_SETTLE; t->trial_acked = 1;
            /* summary_thread_create returns EAGAIN: no verifier exists. */
            d2k_sched_tick(s, 1010);
            CHECK(t->state == T_PLANNING);
            d2k_sched_tick(s, 1020);
            CHECK(c->n_failed_plans == 0);
            CHECK(c->until_ms == 600000);
            /* The unmeasured plan must still be eligible next time. */
            capture_spawn = 1;
            CHECK(plan_news_recheck(s, c, 1030) == 1);
            capture_spawn = 0;
            t = task_of(s, c->name, 6, 4);
            if (t) t->th_live = 0;
        }
    }
    d2k_sched_tcp_base_hook = saved;
    d2k_sched_free(s); /* catalog entries are stack-owned */
}

static int retry_offer(const char *name, size_t payload, uint8_t *out,
                                 size_t cap, size_t *len) {
    size_t n = 0;
    if (d2k_hello_from_profile(D2K_SHAPE_MODERN, name, out, cap, &n) != 0) return -1;
    size_t p = 9 + 2 + 32;
    p += 1 + out[p];
    p += 2 + ((size_t)out[p] << 8 | out[p + 1]);
    p += 1 + out[p];
    size_t ext_len_off = p;
    const size_t enc = 32, elen = 10 + enc + payload;
    if (n + 4 + elen > cap) return -1;
    uint8_t *e = out + n;
    e[0] = 0xfe; e[1] = 0x0d; e[2] = (uint8_t)(elen >> 8); e[3] = (uint8_t)elen;
    e[4] = 0; e[5] = 0; e[6] = 1; e[7] = 0; e[8] = 1; e[9] = 0x5a;
    e[10] = 0; e[11] = (uint8_t)enc;
    for (size_t i = 0; i < enc; i++) e[12 + i] = (uint8_t)(i * 7 + 3);
    e[12 + enc] = (uint8_t)(payload >> 8); e[13 + enc] = (uint8_t)payload;
    for (size_t i = 0; i < payload; i++) e[14 + enc + i] = (uint8_t)(i * 13 + 1);
    n += 4 + elen;
    size_t ext = ((size_t)out[ext_len_off] << 8 | out[ext_len_off + 1]) + 4 + elen;
    out[ext_len_off] = (uint8_t)(ext >> 8); out[ext_len_off + 1] = (uint8_t)ext;
    size_t hs = n - 9, rec = n - 5;
    out[6] = (uint8_t)(hs >> 16); out[7] = (uint8_t)(hs >> 8); out[8] = (uint8_t)hs;
    out[3] = (uint8_t)(rec >> 8); out[4] = (uint8_t)rec;
    *len = n;
    return 0;
}

/* Field 08.11: recheck must retain the form and resolved GREASE context. */
static void retry_keeps_client_context(int completed_retry) {
    for (int legacy=0;legacy<2;legacy++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP;
        t->ech_grease=!legacy;t->trigger_code=D2K_SUSPECT_RST;
        if(!legacy) {
            CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
            t->trig_snapped=1;
            strcpy(s->ech_inputs[0].name,t->name);s->ech_inputs[0].family=4;
            s->ech_inputs[0].observed_ms=s->now_ms;
            memcpy(s->ech_inputs[0].bytes,t->trig,t->trig_len);
            s->ech_inputs[0].len=t->trig_len;
        }
        d2k_cat_box *b=box_ensure(&cat,"retry-box");
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(bind_confirmed(&cat,b->id,"retry-plan",text,"tls","donor.example","name",6,4,
            legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL)==0);
        cooldown_record(s,t,2);target_cooldown *c=cooldown_find(s,t->name,6,4);
        t->state=T_RESTING;
        d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
        d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
        capture_spawn=1;
        if(completed_retry) {
            task *watch=test_task_at(s, 1);task_reset(s,watch);
            watch->state=T_WATCHING;watch->plan_retry=1;
            strcpy(watch->name,"already-confirmed.example");
            s->plan_news=1;s->plan_gen=1;
            plan_news_tick(s,1000);
            CHECK(test_task_at(s, 0)->state==T_ASKING);
        } else CHECK(plan_news_recheck(s,c,1000)==1);
        capture_spawn=0;
        t=task_of(s,"summary.example",6,4);
        CHECK(t && t->trigger_shape==(legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP));
        CHECK(t && t->ech_grease==!legacy);
        CHECK(t && t->own_first==1 && !t->ech_offer);
        CHECK(t && d2k_hello_shape(t->trig,t->trig_len)==(legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN));
        if(t)t->th_live=0;
        if(t && completed_retry) {
            t->res.verdict=D2K_V_CLEAR;
            t->res.base.valid=1;t->res.base.repeats=t->res.base.pass=3;
            t->res_ready=1;
            int64_t until=c->until_ms;
            d2k_sched_tick(s,1010);
            CHECK(!d2k_sched_sync_pending(s));
            CHECK(c->until_ms==until && !c->n_failed_plans);
            capture_spawn=1;
            /* The field log contained 15 successful baseline checks for
               the same host after unrelated targets gained a plan. */
            for(int i=1;i<15;i++) {
                s->plan_news=1;s->plan_gen++;
                plan_news_tick(s,1010+i*1000);
                t=task_of(s,"summary.example",6,4);
                CHECK(!t || t->state!=T_ASKING);
                if(t)t->th_live=0;
                CHECK(!d2k_sched_sync_pending(s));
            }
            t=fixture(s);
            t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_LINK_SHAPE_ECH_TCP;
            t->ech_grease=!legacy;t->trigger_code=D2K_SUSPECT_RST;
            s->now_ms=until+1;
            cooldown_record(s,t,2);t->state=T_RESTING;
            s->plan_news=1;s->plan_gen++;
            plan_news_tick(s,s->now_ms);
            t=task_of(s,"summary.example",6,4);
            CHECK(t && t->state==T_ASKING);
            if(t)t->th_live=0;
            capture_spawn=0;
        }
        d2k_sched_tcp_base_hook=saved;d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static int rx_worker_calls, generic_worker_calls;
static d2k_ver_result rx_worker_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)fd;(void)ip;(void)port;(void)transport;(void)name;(void)deadline;(void)wire;(void)shape;
    rx_worker_calls++;return (d2k_ver_result){.fd=-1};
}
static d2k_ver_result generic_worker_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)fd;(void)ip;(void)port;(void)transport;(void)name;(void)deadline;(void)wire;(void)shape;
    generic_worker_calls++;return (d2k_ver_result){.fd=-1};
}
/* #86: repeat the application question in the actual classifier worker. */
static int retry_volume_calls;
static d2k_vol_result retry_answer;
static d2k_vol_result retry_volume(const char *ip,uint16_t port,const char *name,
    int plain,int legacy,size_t wire,uint32_t mark) {
    (void)ip;(void)name;(void)legacy;(void)wire;(void)mark;
    CHECK(!plain && port==443);
    retry_volume_calls++;
    return retry_answer;
}
static d2k_vres retry_clear(const char *ip,uint16_t port,d2k_hello a,d2k_hello b,
    uint32_t mark,int repeats,uint32_t gap,uint32_t wait,const volatile sig_atomic_t *stop,const d2k_sched_tcp_extra *extra) {
    (void)ip;(void)port;(void)a;(void)b;(void)mark;(void)repeats;(void)gap;(void)wait;(void)stop;(void)extra;
    d2k_vres r={0};
    r.verdict=D2K_V_CLEAR;r.base.valid=1;r.base.repeats=r.base.pass=3;
    return r;
}
static void silent_http_log(void) {
    for(int known=0;known<2;known++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,t->trig,sizeof t->trig,&t->trig_len));
        t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
        if(known) { strcpy(cat.net.name,"9gag.com");cat.net.searched=1; }
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE};
        verdict_to_plans(s,t,&r);
        CHECK(strstr(rows,"HTTP-ответа нет") && !strstr(rows,"около 0 КБ"));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}
static void retry_http_after_tls(void) {
    d2k_sched_tcp_fn base=d2k_sched_tcp_base_hook;
    d2k_sched_vol_fn volume=d2k_sched_vol_hook;
    d2k_sched_tcp_base_hook=retry_clear;d2k_sched_vol_hook=retry_volume;
    d2k_sched_ver_fn rx=d2k_sched_rx_ver_hook,generic=d2k_sched_ver_hook;
    d2k_sched_rx_ver_hook=rx_worker_probe;d2k_sched_ver_hook=generic_worker_probe;
    for(int form=0;form<3;form++) for(int mode=0;mode<7;mode++) {
        int legacy=form==1;
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->trigger_shape=legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
        if(form==2) {
            t->trigger_shape=D2K_LINK_SHAPE_ECH_TCP;t->ech_grease=1;
            CHECK(!retry_offer(t->name,144,t->trig,sizeof t->trig,&t->trig_len));
            t->trig_snapped=1;
            strcpy(s->ech_inputs[0].name,t->name);s->ech_inputs[0].family=4;
            s->ech_inputs[0].observed_ms=s->now_ms;
            memcpy(s->ech_inputs[0].bytes,t->trig,t->trig_len);
            s->ech_inputs[0].len=t->trig_len;
        }
        t->vol.rx_cut=t->vol.rx_wire_basis=t->vol.rx_silent_after_handshake=1;
        retry_answer=t->vol;
        if(mode==1)retry_answer=(d2k_vol_result){.rx_direct_complete=1};
        if(mode==2)retry_answer=(d2k_vol_result){.rx_unmeasured=1};
        if(mode==3)retry_answer=(d2k_vol_result){.rx_short=1,.rx_short_status=403};
        if(mode==4)strcpy(t->measure_path,"/other");
        if(mode==5)memset(&t->vol,0,sizeof t->vol);
        if(mode==6)retry_answer=(d2k_vol_result){.rx_cut=1,.rx_at_kb=16};
        cooldown_record(s,t,2);t->state=T_RESTING;
        target_cooldown *c=cooldown_find(s,t->name,6,4);
        int64_t until=c->until_ms;
        d2k_cat_box *b=box_ensure(&cat,"retry-box");
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(!bind_confirmed(&cat,b->id,"retry-plan",text,"tls","donor.example","name",6,4,
            legacy?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        retry_volume_calls=0;captured_worker=NULL;capture_spawn=1;
        s->plan_news=1;s->plan_gen++;plan_news_tick(s,1000);
        t=task_of(s,"summary.example",6,4);
        CHECK(t && captured_worker && t->own_first==1);
        if(t && captured_worker) {
            progress_sink saved=g_progress_sink;
            worker_run(captured_worker);
            g_progress_sink=saved;t->th_live=0;
            d2k_sched_tick(s,1010);
            CHECK(retry_volume_calls==(mode<4 || mode==6));
            CHECK(c->until_ms==until && !c->n_failed_plans);
            if(!mode) {
                CHECK(t->state==T_PLANNING && t->own_first==2 && t->n_plans==1);
                CHECK(t->vol.rx_silent_after_handshake && !t->vol.rx_tls_unavailable);
                CHECK(!c->retry_base_clear);
                /* Exercise the candidate verifier too. A handshake alone
                   cannot verify a plan that was asked to restore HTTP. */
                t->job=JOB_VERIFY;
                worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
                memcpy(a->trig,t->trig,t->trig_len);a->trig_len=t->trig_len;
                rx_worker_calls=generic_worker_calls=0;
                worker_run(a);free(a);g_progress_sink=saved;
                CHECK(rx_worker_calls==1 && !generic_worker_calls && !t->ver_ok);
            } else CHECK(c->retry_base_clear && t->state!=T_PLANNING);
        }
        capture_spawn=0;d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_rx_ver_hook=rx;d2k_sched_ver_hook=generic;
    d2k_sched_tcp_base_hook=base;d2k_sched_vol_hook=volume;
}

static void synthesis_worker_measures_identity(void) {
    d2k_sched_ver_fn rx=d2k_sched_rx_ver_hook,generic=d2k_sched_ver_hook;
    d2k_sched_rx_ver_hook=rx_worker_probe;d2k_sched_ver_hook=generic_worker_probe;
    for(int mode=0;mode<3;mode++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->trigger_shape=mode==2?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        CHECK(!fill_hellos(s,t));t->res.verdict=D2K_V_INCONCLUSIVE;
        t->res.program_len=mode!=1;t->job=JOB_VERIFY;
        worker_arg *a=calloc(1,sizeof *a);a->s=s;a->t=t;a->use_fd=-1;
        memcpy(a->trig,t->trig,t->trig_len);a->trig_len=t->trig_len;
        rx_worker_calls=generic_worker_calls=0;worker_run(a);free(a);
        CHECK(t->res_ready && rx_worker_calls==(mode==0) && generic_worker_calls==(mode!=0));
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
    d2k_sched_rx_ver_hook=rx;d2k_sched_ver_hook=generic;
}

/* A ServerHello synthesis candidate exposes the same residual RX question
   as an opaque-handshake candidate. One cut is not yet an RX fingerprint. */
static void synthesis_candidate_opens_rx_ladder(void) {
    for(int negative=0;negative<5;negative++) {
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        cat.net.searched=1;strcpy(cat.net.name,"white.example");
        if(negative==4) {cat.net.searched=0;cat.net.name[0]=0;}
        task *t=fixture(s);t->trigger_shape=D2K_SHAPE_MODERN;
        CHECK(fill_hellos(s,t)==0);
        d2k_vres r={.verdict=D2K_V_INCONCLUSIVE,.synthesis_generation=98,.owns_search=1};
        strcpy(r.program,"d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n");
        r.program_len=strlen(r.program);t->res=r;
        verdict_to_plans(s,t,&r);t->next_plan=1;
        if(negative==3) {
            t->own_first=2;t->plan_retry=1;t->vol.rx_tls_unavailable=1;
            t->res.program_len=0;t->res.verdict=D2K_V_OPAQUE;
        }
        for(int phase=0;phase<3;phase++) {
            t->ver=(d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,.status=200,
                .body_framing_valid=1,.body_has_length=1,.body_expected=30000,
                .body_bytes=20000,.data_packets=24};
            if(phase==2) {
                t->ver.body_encoding=1;t->ver.body_bytes=4000;
                t->ver.body_complete=negative!=1;t->ver.data_packets=0;
            }
            t->ver_seen=negative==2?0:1;
            t->ver_flow.family=4;t->ver_flow.transport=6;
            t->ver_flow.a_port=1234;t->ver_flow.b_port=443;
            t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=1234,.b_port=443};
            if(!layered_rx_result(s,t,1000+phase*1000)) {
                CHECK(negative==2);break;
            }
            if(phase<2) {CHECK(!t->vol.rx_cut);CHECK(t->rx_phase==(unsigned)phase+1);t->next_plan=1;}
        }
        if(!negative || negative==3 || negative==4) {
            CHECK(!t->plan_retry && t->own_first!=2);
            CHECK(t->vol.rx_cut && t->vol.rx_at_kb==19);
            CHECK(t->n_plans>0 && strcmp(t->plans[0],r.program));
            CHECK(!t->synthesis_generation && !t->synthesis_owner);
            if(negative==4) {
                CHECK(t->rx_volume_candidate_pending);
                size_t before=t->net_probe_next;
                t->n_plans=t->next_plan=0;
                CHECK(refill_from_fallback(s,t)>0 && t->net_probe_next>before);
                CHECK(!t->fb_next);
            } else CHECK(t->rx_volume_next_variant>0);
        } else CHECK(!t->vol.rx_cut);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A failed continuation must leave the target discoverable by plan news.
   Catalog compatibility is tested by a new baseline/trial, across boxes. */
static void failed_synthesis_waits_for_new_own_plan(void) {
    d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);t->trigger_shape=D2K_SHAPE_MODERN;
    t->trigger_code=D2K_SUSPECT_RST;t->state=T_PLANNING;
    strcpy(t->box_id,"box-old-measurement");
    int context=0;t->synthesis_context=&context;t->synthesis_resume_pending=-1;
    CHECK(synthesis_resume(s,t)==1);
    target_cooldown *c=cooldown_find(s,"summary.example",6,4);
    CHECK(c && c->exhausted);
    d2k_cat_box *b=box_ensure(&cat,"box-new-measurement");
    const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
    CHECK(!bind_confirmed(&cat,b->id,"new-plan",text,"tls","donor.example","name",6,4,
        D2K_SHAPE_MODERN,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
    d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
    d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
    capture_spawn=1;s->plan_news=1;s->plan_gen=1;plan_news_tick(s,1000);capture_spawn=0;
    t=task_of(s,"summary.example",6,4);
    CHECK(t && t->state==T_ASKING && t->own_first==1);
    if(t)t->th_live=0;
    d2k_sched_tcp_base_hook=saved;d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void installed_family_skips_plan_news(void) {
    d2k_catalog cat={0};
    d2k_group_state *groups=calloc(1,sizeof *groups);
    d2k_cat_box box={0};d2k_cat_plan plan={0};d2k_cat_binding bind={0};
    CHECK(groups!=NULL);
    if(!groups)return;
    cat.groups=groups;cat.boxes=&box;cat.n_boxes=1;
    box.plans=&plan;box.n_plans=1;box.binds=&bind;box.n_binds=1;
    strcpy(box.id,"family-box");
    strcpy(plan.id,"plan-family");strcpy(plan.proto,"tls");plan.enabled=1;
    plan.text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
    strcpy(bind.kind,"name");strcpy(bind.target,"a.example.com");
    strcpy(bind.plan_id,plan.id);bind.enabled=1;bind.level=3;
    bind.transport=6;bind.family=4;bind.shape=D2K_SHAPE_MODERN;
    for(int i=0;i<3;i++) {
        d2k_group_observation o={0};
        snprintf(o.name,sizeof o.name,"%c.example.com",'a'+i);
        strcpy(o.plan_id,plan.id);
        CHECK(!d2k_group_key_make(&o.key,6,4,D2K_SHAPE_MODERN,"/",""));
        o.evidence=D2K_GROUP_BLOCKED_CONFIRMED;o.at=1000+i;
        CHECK(d2k_group_learn(groups,&o)>0);
    }
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    CHECK(s!=NULL);
    if(s) {
        d2k_group_key key={0};d2k_domain_group group;
        CHECK(!d2k_group_key_make(&key,6,4,D2K_SHAPE_MODERN,"/",""));
        CHECK(d2k_group_match(groups,"new.example.com",&key,&group)!=NULL);
        CHECK(!area_reserve(s,1));
        int installed=0;
        for(size_t i=0;i<d2k_group_slots(groups);i++)
            if(desired_area(s,i,&s->areas[0])){installed=1;break;}
        CHECK(installed);
        if(installed) {
            s->areas[0].confirmed=1;s->areas[0].confirmed_event=1;
            s->n_areas=1;s->now_ms=1000;
            target_cooldown *c=&s->cooldowns[0];
            c->used=c->exhausted=1;c->transport=6;c->family=4;
            c->port=443;c->trigger_shape=D2K_SHAPE_MODERN;c->until_ms=61000;
            strcpy(c->name,"new.example.com");strcpy(c->ip,"192.0.2.1");
            task probe={0};
            strcpy(probe.name,c->name);probe.transport=6;probe.family=4;
            probe.trigger_shape=D2K_SHAPE_MODERN;
            CHECK(installed_family_ready(s,&probe,0,0));
            d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
            d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;capture_spawn=1;
            CHECK(!plan_news_recheck(s,c,1000));
            capture_spawn=0;d2k_sched_tcp_base_hook=saved;
            task *t=task_of(s,c->name,6,4);
            if(t)t->th_live=0;
            CHECK(!d2k_sched_active(s));
        }
        d2k_sched_free(s);
    }
    free(groups);
}

static void ipv6_late_silence_checks_verified_ipv4(void) {
    for(int complete=0;complete<2;complete++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        CHECK(s!=NULL);
        if(!s)continue;
        d2k_sched_family_path(s,"/tmp/d2k-family-summary-test");
        task *t=fixture(s);
        strcpy(t->name,"ru.numista.com");
        strcpy(t->ip,"2a06:98c1:3122:8000::");
        t->family=6;t->state=T_ASKING;t->res_ready=1;
        t->trigger_code=D2K_SUSPECT_LATE_SILENCE;
        t->res.verdict=D2K_V_CLEAR;
        t->vol.rx_direct_complete=complete;
        capture_spawn=1;
        d2k_sched_tick(s,1000);
        capture_spawn=0;
        if(!complete) {
            CHECK(t->state==T_FAMILY_PROBE && t->job==JOB_FAMILY_PROBE);
            CHECK(cooldown_find(s,t->name,6,6)==NULL);
        } else CHECK(t->state!=T_FAMILY_PROBE);
        t->th_live=0;
        d2k_sched_free(s);
        d2k_catalog_free(&cat);
    }
}

static void failed_http_is_not_a_direct_success(void) {
    for (int complete = 0; complete < 2; complete++) {
        d2k_catalog cat = {0};
        d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
        task *t = fixture(s);
        t->state = T_ASKING;
        t->trigger_code = D2K_SUSPECT_RST;
        t->res_ready = 1;
        t->res.verdict = D2K_V_CLEAR;
        t->vol.verdict = D2K_VOL_PASSED;
        t->vol.rx_direct_complete = complete;
        t->vol.rx_unmeasured = !complete;
        d2k_sched_set_say(s, collect, NULL);
        d2k_sched_tick(s, 1000);
        CHECK((strstr(rows, "outcome=probe-direct") != NULL) == complete);
        CHECK((strstr(rows, "outcome=inconclusive") != NULL) == !complete);
        if (!complete) CHECK(strstr(rows, "объём ответа измерить не удалось"));
        d2k_sched_free(s);
        d2k_catalog_free(&cat);
    }
}

static void direct_cooldown_is_endpoint_local(void) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    task *t = fixture(s);
    t->trigger_code = D2K_SUSPECT_RST;
    strcpy(t->ip, "192.0.2.21");
    cooldown_record(s, t, 0);
    task_reset(s, t);
    d2k_ev e = {.kind = D2K_EV_SUSPECT, .transport = 6, .family = 4,
        .code = D2K_SUSPECT_RST, .low_port = 443, .high_port = 46231,
        .client_side = D2K_CLIENT_SIDE_HIGH, .planned = D2K_LINK_PLANNED_NO};
    inet_pton(AF_INET, "192.0.2.21", e.low_ip);
    inet_pton(AF_INET, "198.51.100.5", e.high_ip);
    CHECK(cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));

    inet_pton(AF_INET, "192.0.2.22", e.low_ip);
    CHECK(!cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));
    inet_pton(AF_INET, "192.0.2.21", e.low_ip);
    e.low_port = 8443;
    CHECK(!cooldown_blocks(s, "summary.example", 6, 4, e.code, &e, NULL));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

static void measurement_timeout_does_not_cooldown(void) {
    for(int mode=0;mode<3;mode++) {
        int typed=mode!=0;
        d2k_catalog cat={0};d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);t->state=T_ASKING;t->res_ready=1;
        strcpy(t->ip,mode==1?"192.0.2.22":"192.0.2.21");
        t->res.verdict=typed?D2K_V_FLAKY:D2K_V_INCONCLUSIVE;
        t->res.dial_deadline=typed;
        d2k_sched_tick(s,1000);
        CHECK((cooldown_find(s,"summary.example",6,4)!=NULL)==!typed);
        CHECK(!cat.n_boxes && !t->n_plans);
        CHECK(t->state==(typed?T_FREE:T_RESTING));
        /* New RST on the same or another A record during the old rest. */
        d2k_ev e={.kind=D2K_EV_SUSPECT,.transport=6,.family=4,
            .code=D2K_SUSPECT_RST,.low_port=443,.high_port=46232,
            .client_side=D2K_CLIENT_SIDE_HIGH,.planned=D2K_LINK_PLANNED_NO};
        inet_pton(AF_INET,"192.0.2.22",e.low_ip);
        inet_pton(AF_INET,"192.168.1.3",e.high_ip);
        s->now_ms=1500;
        s->measure_start_seen=1;s->last_measure_start_ms=1500;
        uint64_t before=s->report_sequence;
        on_suspect_as(s,&e,"summary.example",0);
        task *next=task_of(s,"summary.example",6,4);
        CHECK(s->report_sequence==before+(uint64_t)typed);
        if(typed) CHECK(next && next->state==T_QUEUED && !strcmp(next->ip,"192.0.2.22") &&
                        next->trigger_flow.b_port==46232);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #75: the full direct check of a late reset returned a short challenge.
   A later confirmed retransmission must still reach the scheduler. */
static void short_probe_then_late_repeat(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    t->state=T_ASKING; t->res_ready=1;
    t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
    t->res.verdict=D2K_V_INCONCLUSIVE;
    t->vol.verdict=D2K_VOL_SHORT; t->vol.rx_short=1;
    t->vol.rx_short_bytes=5000; t->vol.rx_short_status=403;
    (void)d2k_sched_tick(s,900);
    CHECK(t->state==T_RESTING);
    d2k_ev ev={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,
               .low_port=51001,.high_port=443,.client_side=1,
               .code=D2K_SUSPECT_LATE_SILENCE};
    strcpy(ev.name,"summary.example");
    inet_pton(AF_INET,"127.0.0.1",ev.high_ip);
    CHECK(cooldown_blocks(s,ev.name,6,4,ev.code,&ev,NULL));
    ev.num=1;
    CHECK(!cooldown_blocks(s,ev.name,6,4,ev.code,&ev,NULL));
    s->pending_flow_cut_kb=16;
    captured_worker=NULL;capture_spawn=1;
    (void)on_suspect_as(s,&ev,ev.name,0);
    capture_spawn=0;
    t=task_of(s,ev.name,6,4);
    CHECK(t && t->state!=T_RESTING && t->trigger_code==ev.code && t->flow_cut_kb==16);
    if(t && captured_worker) t->th_live=0; /* no real thread in this fixture */
    captured_worker=NULL;
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* A short refusal on the probe cannot decide the client's transfer.
   Carry the measured cut through the worker boundary and into planning. */
static void client_cut_after_clear_handshake(int volume_only, int short_bytes, int direct_status,
                                             int status, int complete, int defer) {
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    task *t = fixture(s);
    t->trigger_code = volume_only ? D2K_SUSPECT_RST_AFTER_APP : D2K_SUSPECT_TCP_STALL;
    CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, t->name, t->trig,
                                 sizeof t->trig, &t->trig_len) == 0);
    t->vol.verdict = D2K_VOL_SHORT;
    t->vol.rx_short = 1;
    t->vol.rx_short_bytes = short_bytes;
    t->vol.rx_short_status = direct_status;
    CHECK(!worker_volume_cut(s, t) && !t->vol.rx_cut && !t->res_ready);
    t->flow_cut_kb = d2k_flow_cut_kb(16384, 3100, 2, 1, 1);
    t->vol.rx_direct_complete = 1;
    CHECK(!worker_volume_cut(s, t) && !t->vol.rx_cut && !t->res_ready);
    t->vol.rx_direct_complete = 0;
    t->rx_volume_only = volume_only;
    d2k_vres handshake = {.verdict = D2K_V_CLEAR};
    int done = worker_volume_cut(s, t);
    CHECK(done && t->res_ready && t->res.verdict == D2K_V_INCONCLUSIVE);
    CHECK(!t->rx_volume_only && t->vol.rx_cut && t->vol.rx_at_kb == 16);
    strcpy(cat.net.name,"example.org");
    d2k_sched_set_say(s,collect,NULL);
    verdict_to_plans(s, t, done ? &t->res : &handshake);
    CHECK(t->n_plans > 0 && !cat.n_boxes);
    /* #78: only the client's counters stalled. The anonymous resource
       returns a complete error page, even with a plan. */
    CHECK(strstr(rows,"остановка потока клиента") && !strstr(rows,"повторяемый обрыв входящего"));
    t->state=T_VERIFY; t->next_plan=1;
    t->ver.level=D2K_VER_APPLICATION; t->ver.name_ok=1; t->ver.negotiated_tls=1;
    t->ver.status=status;
    t->ver.body_complete=complete;
    t->ver.body_bytes=short_bytes;
    verify_confirm(s,t,900);
    CHECK(!cat.n_boxes && !s->confirms && strstr(rows,"outcome=inconclusive"));
    CHECK(cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_TCP_STALL,NULL,NULL)==defer);
    CHECK(cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST_AFTER_APP,NULL,NULL)==defer);
    CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST,NULL,NULL));
    /* A confirmed retransmission after the initial window is fresh evidence,
       but the same one repeated after another short denial is not. */
    d2k_ev late={.code=D2K_SUSPECT_LATE_SILENCE,.family=4,.transport=6,.num=2};
    CHECK(!cooldown_blocks(s,"summary.example",6,4,late.code,&late,NULL));
    if(defer) {
        target_cooldown *cd=cooldown_find(s,"summary.example",6,4);
        CHECK(cd!=NULL);
        if(cd) cd->signal_code=late.code;
        CHECK(cooldown_blocks(s,"summary.example",6,4,late.code,&late,NULL));
    }
    CHECK(!cooldown_blocks(s,"summary.example",6,6,D2K_SUSPECT_TCP_STALL,NULL,NULL));
    s->now_ms+=SCHED_INCOMPLETE_BACKOFF_MS;
    CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_TCP_STALL,NULL,NULL));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

/* Two different server datagrams may arrive before the same scheduler tick. */
static void queued_udp_endpoints(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.client_side=D2K_CLIENT_SIDE_LOW,
              .low_port=52827,.high_port=7784,.shape_len=29,.shape={1}};
    inet_pton(AF_INET,"100.64.0.2",e.low_ip);
    inet_pton(AF_INET,"192.0.2.8",e.high_ip);
    on_shape(s,&e);
    e.shape[0]=2;
    inet_pton(AF_INET,"192.0.2.9",e.high_ip);
    on_shape(s,&e);
    e.high_port=7796;e.shape[0]=3;
    on_shape(s,&e);
    capture_spawn=1;
    CHECK(udp_ask_drain(s)==3);
    capture_spawn=0;
    task *a=NULL,*b=NULL,*c=NULL;
    for(size_t i=0;i<s->task_count;i++) {
        task *t=s->tasks[i];
        if(t->state==T_FREE)continue;
        if(!strcmp(t->ip,"192.0.2.8"))a=t;
        else if(t->port==7784)b=t;
        else if(t->port==7796)c=t;
    }
    CHECK(c && c->trig_len==29 && c->trig[0]==3);
    if(c)c->th_live=0;
    CHECK(a && a->trig_len==29 && a->trig[0]==1);
    CHECK(b && b->trig_len==29 && b->trig[0]==2);
    if(a)a->th_live=0;
    if(b)b->th_live=0;
    captured_worker=NULL;
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void game_flow_report(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    task *t=fixture(s);
    strcpy(t->ip,"192.0.2.8");t->transport=17;t->port=7784;
    t->state=T_RAW_MEASURE_OBSERVE;t->raw=1;t->report_id=0;
    t->raw_measure_request=(struct d2k_rawmeasure_request){
        .tuple={.family=4,.proto=17,.src={100,64,0,2},.dst={192,0,2,8},
                .sport_be={206,91},.dport_be={30,104}},
        .generation=1,.epoch={1},.token={2},.seconds=120};
    d2k_ev ev={.kind=D2K_EV_RAW_MEASURE};
    ev.raw_measure.request=t->raw_measure_request;
    ev.raw_measure.code=D2K_RM_SERVER_PRESENT;
    ev.raw_measure.server_packets=3;
    raw_measure_result(s,&ev);
    CHECK(t->state==T_FREE && !s->confirms);
    CHECK(strstr(rows,"192.0.2.8:7784") && strstr(rows,"подключение приложения не подтверждено"));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static d2k_udpreplay_res game_reply(const d2k_udpreplay_opt *o) {
    CHECK(o->port==7784 && o->len==29);
    return (d2k_udpreplay_res){.status=D2K_UDPREPLAY_ANSWERED,.reply_len=29,.attempted=1,.answered=1};
}

static void unknown_udp_endpoint(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_sched_set_say(s,collect,NULL);
    task *t=fixture(s);
    strcpy(t->name,"udp/[192.0.2.8]:7784");strcpy(t->ip,"192.0.2.8");
    t->transport=17;t->port=7784;t->by_addr=1;
    t->state=T_ASKING;t->trigger_code=D2K_SUSPECT_SILENT;
    t->trig_len=29;t->trig[0]=1;
    worker_arg a={.s=s,.t=t,.use_fd=-1,.trig_len=29,.trig={1}};
    d2k_sched_udpreplay_hook=game_reply;
    worker_run(&a);
    d2k_sched_udpreplay_hook=d2k_udpreplay;
    CHECK(t->res_ready && t->res.verdict==D2K_V_INCONCLUSIVE);
    d2k_sched_tick(s,900);
    CHECK(strstr(rows,"protocol=udp ") && strstr(rows,"outcome=inconclusive"));
    CHECK(!strstr(rows,"probe-direct") && !cat.n_boxes);
    d2k_ev ev={.family=4,.transport=17,.low_port=52827,.high_port=7784,
               .client_side=D2K_CLIENT_SIDE_LOW,.code=D2K_SUSPECT_SILENT};
    inet_pton(AF_INET,"192.0.2.8",ev.high_ip);
    CHECK(cooldown_blocks(s,"udp/[192.0.2.8]:7784",17,4,ev.code,&ev,NULL));
    ev.high_port=7796;
    CHECK(!cooldown_blocks(s,"udp/[192.0.2.8]:7796",17,4,ev.code,&ev,NULL));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* #78: a new handshake cannot measure an interrupted download.
 * #79: coverage is per TLS form, even for the same name and family. */
static void plan_news_scope(void) {
    enum { LATE_ONLY, HAVE_LEGACY, HAVE_MODERN, COVERED };
    for(int mode=LATE_ONLY;mode<=COVERED;mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        int late=mode==LATE_ONLY;
        uint8_t shape=mode==HAVE_MODERN?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
        t->trigger_shape=shape;
        t->trigger_code=late?D2K_SUSPECT_FIN_RETRY:D2K_SUSPECT_RST;
        cooldown_record(s,t,late?3:2);
        target_cooldown *c=cooldown_find(s,t->name,6,4);
        int64_t until=c->until_ms;
        t->state=T_RESTING;
        const char *text="d2k-plan 1 5\nproto tcp tls\nsplit payload_start +1\norder forward\n";
        CHECK(!bind_confirmed(&cat,"new-box","new-plan",text,"tls","donor.example","name",6,4,
            shape,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        if(!late) {
            uint8_t existing=mode==HAVE_LEGACY?D2K_SHAPE_LEGACY:D2K_SHAPE_MODERN;
            CHECK(!bind_confirmed(&cat,"old-box","old-plan",text,"tls",t->name,"name",6,4,
                existing,0,D2K_VERBY_PROBE,0,1,NULL,NULL,NULL));
        }
        d2k_sched_tcp_fn saved=d2k_sched_tcp_base_hook;
        d2k_sched_tcp_base_hook=d2k_sched_tcp_hook;
        capture_spawn=1;s->plan_news=1;s->plan_gen=1;
        plan_news_tick(s,1000);
        capture_spawn=0;d2k_sched_tcp_base_hook=saved;
        t=task_of(s,"summary.example",6,4);
        if(late) {
            CHECK(!t || t->state!=T_ASKING);
            CHECK(!cooldown_blocks(s,"summary.example",6,4,D2K_SUSPECT_RST,NULL,NULL));
        } else {
            const d2k_cat_binding *old=binding_for(s,"summary.example",6,4);
            CHECK(old && old->enabled && !old->recheck_since && !strcmp(old->plan_id,"old-plan"));
            if(mode==COVERED)CHECK(!t || t->state!=T_ASKING);
            else CHECK(t && t->state==T_ASKING && t->trigger_shape==shape && t->plan_retry);
        }
        CHECK(c->until_ms==until);
        if(t)t->th_live=0;
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* #75: same small refusal before and after an applied, known plan.
 * No observation from a real browser yet. */
static void short_cdn_reply(void) {
    enum { SHORT_403, SHORT_404, UNKNOWN_PLAN, NON_CLIENT, PARTIAL_BODY,
           MISSING_RECEIPT, PLANNED_TRIGGER, LATE_404, LATE_503, TIMEOUT_503, XBOX_403, CDN_MOVE, CASES };
    for (int mode=0; mode<CASES; ++mode) {
        const int challenge=mode==SHORT_403 || mode==LATE_503 || mode==TIMEOUT_503;
        const int delayed=mode==LATE_404 || mode==LATE_503 || mode==TIMEOUT_503;
        int fd[2]; if (socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        strcpy(t->ip,"192.0.2.8");
        t->state=T_VERIFY; t->res_ready=t->trial_installed=1;
        t->trigger_code=D2K_SUSPECT_RST_AFTER_APP;
        t->trigger_planned=D2K_LINK_PLANNED_NO;
        t->trigger_shape=D2K_LINK_SHAPE_ECH_TCP;
        t->trial_shape=D2K_SHAPE_MODERN;
        t->trigger_flow=(d2k_flowkey){.family=4,.transport=6,.a_port=64690,.b_port=443};
        inet_pton(AF_INET,"100.64.0.2",t->trigger_flow.a_ip);
        inet_pton(AF_INET,t->ip,t->trigger_flow.b_ip);
        t->n_plans=t->next_plan=1;
        t->n_known=mode!=UNKNOWN_PLAN;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        t->vol.rx_cut=t->vol.rx_short=1;
        t->vol.rx_from_client=mode!=NON_CLIENT;
        t->vol.rx_at_kb=t->flow_cut_kb=mode?16:15;
        t->vol.rx_short_status=mode==SHORT_403?403:(challenge?503:404);
        t->vol.rx_short_bytes=mode?9:5000;
        t->ver.level=challenge?D2K_VER_CHALLENGE:D2K_VER_APPLICATION;
        t->ver.cloudflare_challenge=challenge;
        t->ver.status=t->vol.rx_short_status;
        t->ver.body_complete=mode!=PARTIAL_BODY;
        t->ver.body_bytes=t->vol.rx_short_bytes;
        t->ver.name_ok=1;t->ver.negotiated_tls=0x0304;
        t->ver.local_port=55001;t->ver_seen=mode!=MISSING_RECEIPT;
        t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=55001,.b_port=443};
        inet_pton(AF_INET,t->ip,t->ver_early[0].b_ip);
        /* #78: the second saved plan received a complete, non-challenge
           403 after the client's FIN retry at 23 KiB. */
        if(mode==XBOX_403 || mode==CDN_MOVE) {
            t->trigger_code=D2K_SUSPECT_FIN_RETRY;
            t->trigger_shape=D2K_SHAPE_MODERN;
            t->vol.rx_at_kb=t->flow_cut_kb=23;
            t->vol.rx_short_status=t->ver.status=403;
            t->vol.rx_short_bytes=t->ver.body_bytes=111;
            t->n_plans=7;t->next_plan=t->n_known=2;
            strcpy(t->plans[1],t->plans[0]);
        }
        if(mode==PLANNED_TRIGGER)t->trigger_planned=D2K_LINK_PLANNED_YES;
        if(mode==MISSING_RECEIPT || mode==LATE_404)t->receipt_due_ms=899;
        if(delayed) {
            t->ver_seen=0;
            t->trial_ack_id[0]=1;
            t->ver_plan_id[0]=2;
        }
        d2k_sched_tick(s,900);
        if(delayed && challenge) {
            CHECK(t->state==T_VERIFY && t->receipt_due_ms>900);
            if(mode==TIMEOUT_503) {
                d2k_sched_tick(s,t->receipt_due_ms+1);
                CHECK(t->state==T_RESTING && !t->rx_client_wait && strstr(rows,"outcome=inconclusive"));
            }
        }
        if(mode==LATE_404 || mode==LATE_503) {
            if(mode==LATE_404)CHECK(t->state==T_VERIFY_WAIT);
            d2k_ev late={.kind=D2K_EV_APPLIED,.family=4,.transport=6,.low_port=55001,
                         .high_port=443,.trial_id={1},.plan_id={2},.execution_id=1};
            inet_pton(AF_INET,t->ip,late.high_ip);
            d2k_sched_event(s,&late);
            if(mode==LATE_404)CHECK(t->ver_ok);
            d2k_sched_tick(s,901);
        }
        CHECK((t->state==T_CLIENT_WAIT)==(mode==SHORT_403 || mode==SHORT_404 || mode==LATE_404 || mode==LATE_503 || mode==XBOX_403 || mode==CDN_MOVE));
        if(t->state==T_CLIENT_WAIT) {
            CHECK(t->rx_client_wait && !t->challenge_wait);
            d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_PREFLIGHT_LEASE,.num=256};
            ack.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=t->trigger_shape,.generation=8,.temporary=1,.epoch={1}};
            memcpy(ack.trial_id,t->challenge_token,16);
            d2k_sched_event(s,&ack);
            CHECK(t->challenge_binding.generation==8);
            if(mode==CDN_MOVE) {
                d2k_ev move={.kind=D2K_EV_SUSPECT,.family=4,.transport=6,.low_port=58187,.high_port=443,
                             .client_side=D2K_CLIENT_SIDE_LOW,.client_shape=D2K_SHAPE_MODERN,
                             .planned=D2K_LINK_PLANNED_NO,.code=D2K_SUSPECT_TCP_STALL,.num=25};
                strcpy(move.name,t->name);
                inet_pton(AF_INET,"192.0.2.9",move.high_ip);
                inet_pton(AF_INET,"100.64.0.3",move.low_ip);
                on_suspect_as(s,&move,move.name,0);
                CHECK(t->rx_client_wait);
                memcpy(move.low_ip,t->trigger_flow.a_ip,16);
                CHECK(rx_endpoint_change(s,t,&move));
                t->rx_endpoint_changed=1;
                CHECK(!rx_endpoint_change(s,t,&move));
                t->rx_endpoint_changed=0;
                t->rx_client_applied=1;
                CHECK(!rx_endpoint_change(s,t,&move));
                t->rx_client_applied=0;
                move.high_port=8443;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.high_port=443;
                move.client_shape=D2K_SHAPE_LEGACY;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.client_shape=D2K_SHAPE_MODERN;
                move.planned=D2K_LINK_PLANNED_YES;
                CHECK(!rx_endpoint_change(s,t,&move));
                move.planned=D2K_LINK_PLANNED_NO;
                s->pending_flow_cut_kb=24;
                captured_worker=NULL;capture_spawn=1;
                on_suspect_as(s,&move,move.name,0);
                capture_spawn=0;
                t=task_of(s,move.name,6,4);
                CHECK(t && !t->rx_client_wait && t->rx_endpoint_changed &&
                      !strcmp(t->ip,"192.0.2.9") && t->flow_cut_kb==24);
                CHECK(strstr(rows,"outcome=inconclusive") && !s->confirms);
                if(t && captured_worker)t->th_live=0;
                captured_worker=NULL;
                d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
                continue;
            }

            d2k_ev ev={.family=4,.transport=6,.low_port=55111,.high_port=443,
                       .planned=D2K_LINK_PLANNED_YES,.seen_types=8,.execution_id=9,
                       .execution_binding=ack.execution_binding};
            memcpy(ev.low_ip,t->trigger_flow.a_ip,16);
            memcpy(ev.high_ip,t->trigger_flow.b_ip,16);
            memcpy(ev.plan_id,t->blind_plan_id,strlen(t->blind_plan_id));
            memcpy(ev.trial_id,ack.trial_id,16);
            strcpy(ev.name,t->name);
            remember(s,&ev);
            ev.kind=D2K_EV_APPLIED;
            ev.trial_id[0]^=1;
            d2k_sched_event(s,&ev);
            CHECK(!strstr(rows,"порту клиента 55111"));
            ev.trial_id[0]^=1;
            d2k_sched_event(s,&ev);
            CHECK(strstr(rows,"порту клиента 55111") && t->rx_client_applied);
            ev.kind=D2K_EV_EXCHANGE;
            on_exchange(s,&ev);
            CHECK(t->state==T_CLIENT_WAIT && !s->confirms);
            if(mode) {
                ack.num=0;
                d2k_sched_event(s,&ack);
            } else d2k_sched_tick(s,t->blind_until_ms+1);
            CHECK(t->state==T_FREE && strstr(rows,"outcome=inconclusive"));
        }
        CHECK(!cat.n_boxes && !s->confirms);
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

/* #36: a verified TLS path can deliver an interactive challenge to the
   browser. The probe alone must never create a successful binding. */
static void challenge_client_trial(void) {
    for(int mode=0;mode<6;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        d2k_sched_set_say(s,collect,NULL);
        task *t=fixture(s);
        t->trial_shape=t->trigger_shape=D2K_SHAPE_MODERN;
        t->state=T_VERIFY;t->res_ready=t->trial_installed=1;
        t->n_plans=t->next_plan=1;
        strcpy(t->plans[0],"d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\nwire detect-tcp-v1\nsplit payload_start +1\norder forward\n");
        t->ver.level=D2K_VER_CHALLENGE;t->ver.cloudflare_challenge=1;
        t->ver.status=mode==3?429:403;t->ver.body_complete=mode!=4;
        t->ver.name_ok=mode!=5;t->ver.negotiated_tls=1;
        t->ver.local_port=55001;t->ver_seen=1;
        t->ver_early[0]=(d2k_flowkey){.family=4,.transport=6,.a_port=mode==2?55002:55001,.b_port=443};
        inet_pton(AF_INET,t->ip,t->ver_early[0].b_ip);
        (void)d2k_sched_tick(s,900);
        CHECK(!cat.n_boxes && !s->confirms);
        CHECK(!strstr(rows,"outcome=failed"));
        CHECK((t->state==T_CLIENT_WAIT)==(mode<2));
        if(t->state==T_CLIENT_WAIT) {
            d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_SET_NAME_BOUND,.num=256};
            ack.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=D2K_SHAPE_MODERN,.generation=8};
            ack.execution_binding.epoch[0]=1;
            memcpy(ack.trial_id,t->challenge_token,D2K_TRIAL_ID_LEN);
            d2k_sched_event(s,&ack);
            CHECK(t->challenge_binding.generation==8);
        }
        if(t->state==T_CLIENT_WAIT && mode==0) {
            d2k_ev ev={.family=4,.transport=6,.low_port=55111,.high_port=443,
                       .planned=D2K_LINK_PLANNED_YES,.seen_types=8};
            inet_pton(AF_INET,t->ip,ev.high_ip);
            memcpy(ev.plan_id,t->blind_plan_id,strlen(t->blind_plan_id));
            strcpy(ev.name,"other.example");remember(s,&ev);on_exchange(s,&ev);
            CHECK(!s->confirms);
            strcpy(ev.name,t->name);
            s->now_ms=899;remember(s,&ev);s->now_ms=901;on_exchange(s,&ev);
            CHECK(!s->confirms);
            /* HELLO and EXCHANGE do not carry the optional REFUSED shape. */
            remember(s,&ev);ev.plan_id[0]^=1;on_exchange(s,&ev);
            CHECK(!s->confirms);
            ev.plan_id[0]^=1;
            ev.execution_binding=(d2k_binding_context){.kind=D2K_BIND_NAME,.family=4,
                .shape=D2K_SHAPE_MODERN,.generation=7};
            ev.execution_binding.epoch[0]=1;
            on_exchange(s,&ev);
            CHECK(!s->confirms); /* old generation, same text */
            ev.execution_binding.generation=8;
            on_exchange(s,&ev);
            CHECK(s->confirms==1 && binding_for(s,"summary.example",6,4));
        } else if(t->state==T_CLIENT_WAIT) {
            (void)d2k_sched_tick(s,t->blind_until_ms+1);
            CHECK(!cat.n_boxes && !s->confirms && strstr(rows,"outcome=inconclusive"));
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

#include "test_quic_pq.h"
static void survey_resume_cases(void) {
    const char *paths[]={"свойство","составной","перебор","composition"};
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    for(int i=0;i<4;i++) {
        task *t=fixture(s);
        t->researched=1;
        strcpy(t->arm_path,paths[i]);
        strcpy(t->arm_name,"case");
        CHECK(arm_survey_resume(s,t)==(i<2));
        CHECK(t->n_arm_refuted==(i<2) && t->researched==(i>=2));
        CHECK(!arm_survey_resume(s,t));
        if(i<2)CHECK(!strcmp(t->arm_refuted[0],"case"));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void alert_ladder_cases(void) {
    for(int i=0;i<6;i++){
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        d2k_sched_set_say(s,collect,NULL);
        t->state=T_VERIFY;t->trial_installed=1;t->next_plan=1;t->n_plans=8;
        t->net_probing=1;strcpy(t->net_probe_name[0],"example.org");
        t->vol.rx_cut=1;t->vol.rx_at_kb=27;t->flow_cut_kb=27;
        t->vol.rx_alert=i==1?0:10;t->vol.rx_alert_tls=0x0304;
        t->ver.level=D2K_VER_HANDSHAKE;t->ver.local_port=41922;
        t->ver.name_ok=1;t->ver.http_request_sent=1;
        t->ver.negotiated_tls=i==2?0x0303:0x0304;t->ver.rx_tls_alert=i==3?40:10;
        t->ver.local_ip4[0]=127;t->ver.local_ip4[3]=2;
        t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;t->ver_plan_id[0]=2;
        d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,.low_port=41922,.high_port=443};
        inet_pton(AF_INET,t->ip,e.high_ip);memcpy(e.low_ip,t->ver.local_ip4,4);
        e.plan_id[0]=2;e.trial_id[0]=1;
        if(i!=4)d2k_sched_event(s,&e);
        if(i==5)t->ver.http_request_sent=0;
        (void)d2k_sched_tick(s,1000);
        CHECK((strstr(rows,"outcome=inconclusive")!=NULL)==(i==0));
        if(!i)CHECK(t->state==T_RESTING && !t->trial_installed && !cat.n_boxes);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

/* A replay can cover its own endpoint, not all names sharing a suffix. */
static void quic_family_evidence(void) {
    for (int mode=0; mode<3; mode++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        strcpy(t->name,"video.media.example.com");
        t->transport=17; t->state=T_VERIFY; t->group_block_proven=1;
        t->ver_ok=1; t->next_plan=t->n_plans=1;
        strcpy(t->plans[0],"quic-proof");
        t->ver.level=mode==0 ? D2K_VER_APPLICATION : D2K_VER_HANDSHAKE;
        t->ver.replay_proof=mode==1;
        t->quic_ech=mode==1;
        t->ver.handshake_proof=mode==2;
        t->ver.body_complete=mode==0;
        t->ver.status=mode==0 ? 200 : 0;
        t->trial_installed=t->verify_ack_seen=1;
        t->trial_ack_id[0]=1;t->trial_shape=probe_shape(t);
        verify_confirm(s,t,1000);
        CHECK(s->history_count==(size_t)(mode==0));
        CHECK(cat.n_boxes==1 && cat.boxes[0].n_binds==1);
        CHECK((cat.groups && cat.groups->n_observations) == (mode==0));
        d2k_sched_free(s); d2k_catalog_free(&cat);
    }
}

/* A second address can still be using an older plan after a catalog update. */
static int stall_h3_complete, stall_h3_error;
static d2k_ver_result stall_h3_probe(int fd,const char *ip,uint16_t port,
    uint8_t transport,const char *name,int deadline,size_t wire,uint8_t shape) {
    (void)generic_worker_probe(fd,ip,port,transport,name,deadline,wire,shape);
    CHECK(transport==17 && wire>2000 && port==443);
    return (d2k_ver_result){.fd=-1,.level=D2K_VER_APPLICATION,
        .status=stall_h3_error==generic_worker_calls ? 403 : 200,
        .body_complete=stall_h3_complete,.budget=D2K_BUDGET_PASSED};
}

static void stalled_multi_case(int mode) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
    CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
    t->trig_len=d2k_qsnap_pack(d,n,2,t->trig,sizeof t->trig);
    CHECK(quic_snap_is_multi(t->trig,t->trig_len));
    t->transport=17;t->trigger_shape=D2K_LINK_SHAPE_QUIC;
    t->trigger_code=D2K_SUSPECT_QUIC_STALL;t->trigger_planned=D2K_LINK_PLANNED_YES;
    t->trig_snapped=1;t->state=T_VERIFY;t->own_first=2;
    t->trial_installed=t->ver_ok=t->next_plan=t->n_plans=1;
    if(mode>=8) t->trigger_code=D2K_SUSPECT_SILENT;
    if(mode==9) t->trigger_planned=D2K_LINK_PLANNED_NO;
    strcpy(t->plans[0],"probe-after-stall");
    strcpy(t->bound_plan_id,"plan-01234567");
    char id[40];plan_ident(t->plans[0],id,sizeof id,t->ver_plan_id);
    strcpy(t->trigger_executed_plan,mode ? "plan-76543210" : id);
    t->ver.replay_proof=1;t->ver.level=D2K_VER_HANDSHAKE;
    verify_confirm(s,t,1000);
    if(mode==9) {
        CHECK(cat.n_boxes && !t->quic_data_slot && strstr(rows,"outcome=probe-confirmed"));
        d2k_sched_free(s);d2k_catalog_free(&cat);return;
    }
    CHECK(!cat.n_boxes && !t->report_closed && t->state==T_PLANNING);
    CHECK(!t->trial_installed && t->next_plan==(mode ? 0u : 1u));
    if(mode && t->next_plan==0) {
        CHECK(!t->ver_ok && !t->ver_seen && t->quic_data_slot==1);
        t->next_plan=1;
        quic_data_begin(t,mode==2 ? "other-plan" : t->plans[0]);
        CHECK(t->quic_data_active==(mode!=2) && !t->quic_data_slot);
        if(mode!=2 && t->quic_data_active) {
            d2k_sched_ver_fn saved=d2k_sched_ver_hook;
            d2k_sched_ver_hook=stall_h3_probe;
            stall_h3_complete=mode!=3;
            stall_h3_error=mode==6 ? 1 : mode==7 ? 2 : 0;
            generic_worker_calls=0;
            worker_arg *arg=calloc(1,sizeof *arg);
            arg->s=s;arg->t=t;arg->use_fd=-1;arg->budget=25;
            arg->trig_len=t->trig_len;memcpy(arg->trig,t->trig,t->trig_len);
            t->state=T_VERIFY;t->job=JOB_VERIFY;t->trial_installed=1;
            worker_run(arg);free(arg);
            d2k_sched_ver_hook=saved;
            CHECK(generic_worker_calls==(mode==3 ? 1 : stall_h3_error ? stall_h3_error : D2K_QUIC_REPEATS));
            CHECK((t->ver.level==D2K_VER_APPLICATION)==(mode!=3 && !stall_h3_error));
            t->ver_ok=mode!=4;
            if(mode==5)t->ver.budget=D2K_BUDGET_NOT_CHECKED;
            verify_confirm(s,t,2000);
            if(mode==1 || mode==8) {
                CHECK(cat.n_boxes && strstr(rows,"outcome=probe-confirmed"));
            } else {
                CHECK(!cat.n_boxes && !t->report_closed && t->state==T_PLANNING);
            }
        }
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void repeated_quic_case(int mode) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    d2k_sched_set_say(s,collect,NULL);
    t->transport=17;t->state=T_VERIFY;t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    t->next_plan=t->n_plans=1;t->ver_ok=1;
    strcpy(t->plans[0],"repeat-probe");
    plan_ident(t->plans[0],t->bound_plan_id,sizeof t->bound_plan_id,t->ver_plan_id);
    t->ver.replay_proof=1;t->ver.level=D2K_VER_HANDSHAKE;
    t->trial_installed=1;t->trig_snapped=1;t->own_first=2;t->quic_ech=1;
    verify_confirm(s,t,1000);
    CHECK(t->state==T_PLANNING && !t->report_closed);
    if(mode>=2){
        t->n_plans=2;
        strcpy(t->plans[1],"alternative");
    }
    if(mode&1){
        t->own_first=3;t->next_plan=0;t->researched=1;
        (void)d2k_sched_tick(s,1001);
        CHECK(!t->probes && !t->trial_installed);
    }else{
        t->state=T_VERIFY;t->own_first=0;t->trial_installed=1;
        verify_confirm(s,t,1001);
    }
    if(mode<2){
        CHECK(t->state==T_RESTING && t->report_closed && !cat.n_boxes);
        CHECK(strstr(rows,"outcome=inconclusive")!=NULL);
    }else{
        CHECK(!t->report_closed && !cat.n_boxes);
        CHECK(t->state==T_PLANNING && t->next_plan==1);
        CHECK(!strcmp(t->plans[t->next_plan],"alternative"));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void raw_snapshot_origin(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->family=6;
    t->trigger_shape=D2K_LINK_SHAPE_RAW;
    t->trigger_flow=(d2k_flowkey){.family=6,.transport=6,.a_port=58008,.b_port=443};
    inet_pton(AF_INET6,"2001:db8::1",t->trigger_flow.a_ip);
    inet_pton(AF_INET6,"2001:db8::2",t->trigger_flow.b_ip);
    t->state=T_ASKING;
    t->job=JOB_CLASSIFY;
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=6,.family=6,.low_port=58018,.high_port=443};
    memcpy(e.low_ip,t->trigger_flow.a_ip,16);
    memcpy(e.high_ip,t->trigger_flow.b_ip,16);
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(!t->stop && !t->snap_stop && !t->snap_len);
    CHECK(s->tcp_shape_len[1]==e.shape_len);
    CHECK(!fill_hellos(s,t) && !t->trig_snapped);
    t->stop=t->snap_stop=0;t->snap_len=t->trig_snapped=0;
    e.low_port=58008;
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_MODERN,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(t->snap_stop && t->stop && t->snap_len==e.shape_len);
    CHECK(!memcmp(t->snap,e.shape,e.shape_len));
    /* A different client cannot overwrite the pending restart. */
    e.low_port=58018;
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,e.shape,sizeof e.shape,&e.shape_len));
    on_shape(s,&e);
    CHECK(d2k_hello_shape(t->snap,t->snap_len)==D2K_SHAPE_MODERN);
    d2k_sched_free(s);
}

static void client_snapshot_cases(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->transport=17;
    uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
    CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
    e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
    CHECK(e.shape_len>0);
    inet_pton(AF_INET,t->ip,e.low_ip);
    on_shape(s,&e);
    CHECK(t->snap_len==e.shape_len && !t->stop);
    t->state=T_ASKING;t->job=JOB_CLASSIFY;t->snap_len=0;
    e.low_ip[3]=2;
    on_shape(s,&e);
    CHECK(!t->stop && !t->snap_len);
    e.low_ip[3]=1;
    on_shape(s,&e);
    CHECK(t->stop && t->snap_stop && t->snap_len==e.shape_len);
    t->stop=t->snap_stop=0;t->trig_snapped=1;
    on_shape(s,&e);
    CHECK(!t->stop);
    t->trig_snapped=0;t->state=T_QUEUED;
    e.low_ip[3]=2;
    on_shape(s,&e);
    CHECK(quic_named_find(s,t->name,4,t->ip,443)>=0);
    CHECK(quic_named_find(s,t->name,4,"127.0.0.2",443)>=0);
    CHECK(quic_named_find(s,t->name,4,t->ip,8443)<0);
    int slot=quic_named_find(s,t->name,4,t->ip,443);
    if(slot>=0){
        s->quic_named[3]=s->quic_named[slot];
        s->quic_named[slot].endpoint.port=0;
        CHECK(quic_named_find(s,t->name,4,t->ip,443)==3);
    }
    /* The per-task snapshot survives eviction while the task waits. */
    memset(s->quic_named,0,sizeof s->quic_named);
    CHECK(!fill_hellos(s,t));
    CHECK(t->trig_snapped && t->trig_len==e.shape_len && !memcmp(t->trig,e.shape,e.shape_len));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

/* The planned connection predates the task. A different name replaces
   the last flight before the first connection reports a stall. */
static void quic_delayed_stall(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
    inet_pton(AF_INET,"127.0.0.1",e.low_ip);
    uint8_t a[1500],b[1500],saved[sizeof e.shape];
    size_t n[2]={0},len=0;
    const uint8_t *d[2]={a,b};
    for(int i=0;i<2;i++){
        CHECK(!d2k_test_pq_initials(i?"other.example":"summary.example",a,n,b,n+1));
        e.high_port=(uint16_t)(50125+i);
        e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
        CHECK(e.shape_len>0);
        if(!i){len=e.shape_len;memcpy(saved,e.shape,len);}
        s->now_ms=900+i;
        on_shape(s,&e);
    }
    CHECK(!s->measure_start_seen && !strcmp(s->quic_shape_name[0],"other.example"));
    task *t=fixture(s);
    s->now_ms=50900;
    t->transport=17;
    t->trigger_shape=D2K_LINK_SHAPE_QUIC;
    t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    CHECK(!fill_hellos(s,t));
    CHECK(t->trig_snapped && t->trig_len==len && !memcmp(t->trig,saved,len));
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

static void quic_cached_before_launch(void) {
    for (int mode=0;mode<3;mode++) {
        int fd[2];
        if(socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
        task *t=fixture(s);
        t->transport=17;t->shape_armed=0;
        t->trigger_shape=D2K_LINK_SHAPE_QUIC;
        t->trigger_code=D2K_SUSPECT_SILENT;
        (void)launch_or_queue(s,t);
        CHECK(!s->measure_start_seen);
        CHECK(d2k_sched_queue_wait_ms(s,900)==SCHED_TRIAL_SETTLE_MS);
        s->meas_limit=0; /* keep input inspectable before any worker starts */
        CHECK(t->state==T_SHAPE_WAIT && t->shape_request_pending);
        d2k_ev ack={.kind=D2K_EV_ACK,.code=D2K_CMD_ARM_SHAPE,.num=256};
        memcpy(ack.trial_id,t->shape_request_id,16);
        ack.trial_id[0]^=1;
        d2k_sched_event(s,&ack);
        CHECK(t->shape_request_pending);
        if(!mode) {
            uint8_t a[1500],b[1500];size_t n[2]={0};const uint8_t *d[2]={a,b};
            CHECK(!d2k_test_pq_initials(t->name,a,n,b,n+1));
            d2k_ev e={.kind=D2K_EV_SHAPE,.transport=17,.family=4,.low_port=443,.high_port=50125};
            e.shape_len=d2k_qsnap_pack(d,n,2,e.shape,sizeof e.shape);
            inet_pton(AF_INET,t->ip,e.low_ip);
            on_shape(s,&e);
            CHECK(t->trig_snapped && t->trig_len==e.shape_len && !t->shape_request_pending);
        } else {
            if(mode==1){ack.trial_id[0]^=1;d2k_sched_event(s,&ack);}
            (void)d2k_sched_tick(s,mode==1?901:3000);
            CHECK(t->state!=T_SHAPE_WAIT && !t->shape_request_pending);
        }
        d2k_sched_free(s);d2k_catalog_free(&cat);close(fd[0]);close(fd[1]);
    }
}

static void quic_silent_verification(void) {
    for (int n=0;n<7;n++) {
        d2k_catalog cat={0};
        d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
        task *t=fixture(s);
        t->transport=17;t->state=T_VERIFY;t->trial_installed=1;
        t->next_plan=t->n_plans=t->ver_retry_for=1;
        strcpy(t->plans[0],"measured candidate");
        t->arm_hash=fnv1a(t->plans[0]);
        t->arm.n_trace=1;
        t->arm.trace[0].data=D2K_QAD_PASS;
        strcpy(t->arm.trace[0].addr,t->ip);
        t->ver.level=D2K_VER_NOT_MEASURED;t->ver.local_port=41922;
        t->ver.quic_silent=1;
        t->ver_seen=1;
        d2k_flowkey *f=&t->ver_early[0];
        f->family=4;f->transport=17;f->a_port=t->ver.local_port;f->b_port=443;
        inet_pton(AF_INET,"127.0.0.2",t->ver.local_ip4);
        memcpy(f->a_ip,t->ver.local_ip4,4);
        inet_pton(AF_INET,t->ip,f->b_ip);
        if(n==1)t->ver.quic_silent=0;
        if(n==2)t->arm.trace[0].data=0;
        if(n==3)f->a_port++;
        if(n==4)t->ver_arm_retries=1;
        if(n==5)strcpy(t->arm.trace[0].addr,"127.0.0.3");
        if(n==6)t->arm_hash++;
        t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;
        (void)d2k_sched_tick(s,1000);
        CHECK((t->ver_arm_retries==1 && !t->ver_seen && t->state==T_PLANNING)==(n==0));
        CHECK(!t->ver_ok);
        d2k_sched_free(s);d2k_catalog_free(&cat);
    }
}

static void late_execution_case(int delayed) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->state=T_VERIFY;t->trial_installed=1;t->next_plan=t->n_plans=1;
    t->ver.level=D2K_VER_TRANSPORT;t->ver.local_port=41922;
    t->ver.local_ip4[0]=127;t->ver.local_ip4[3]=2;
    t->res_ready=1;t->started_ms=900;t->trial_ack_id[0]=1;
    (void)d2k_sched_tick(s,1000);
    CHECK(t->state==T_VERIFY && !t->ver_bare_retries);
    CHECK(d2k_sched_queue_wait_ms(s,1000)==SCHED_TRIAL_SETTLE_MS);
    if(delayed) {
        t->ver_plan_id[0]=2;
        d2k_ev e={.kind=D2K_EV_APPLIED,.transport=6,.family=4,.low_port=41922,.high_port=443};
        inet_pton(AF_INET,t->ip,e.high_ip);
        memcpy(e.low_ip,t->ver.local_ip4,4);
        e.plan_id[0]=2;e.trial_id[0]=3;
        d2k_sched_event(s,&e);
        CHECK(!t->ver_seen);
        e.trial_id[0]=1;e.low_ip[3]=3;
        d2k_sched_event(s,&e);
        (void)d2k_sched_tick(s,1001);
        CHECK(t->ver_seen==1 && t->state==T_VERIFY && !t->ver_bare_retries);
        e.low_ip[3]=2;
        d2k_sched_event(s,&e);
        (void)d2k_sched_tick(s,1002);
        CHECK(t->state!=T_VERIFY && !t->ver_bare_retries);
    } else {
        (void)d2k_sched_tick(s,1000+SCHED_TRIAL_SETTLE_MS);
        CHECK(t->state!=T_VERIFY && t->ver_bare_retries==1);
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void queue_event_time(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->report_id=0;t->state=T_RESTING;
    s->meas_limit=1;
    task *other=test_task_at(s,1);task_reset(s,other);other->state=T_ASKING;
    /* Last tick at 900. The event arrives just before the next tick. */
    d2k_sched_event_time(s,3890);
    launch_or_queue(s,t);
    CHECK(t->state==T_QUEUED && t->queued_ms==3890 && t->report_admitted_ms==3890);
    d2k_sched_set_say(s,collect,NULL);
    search_report(s,t,3900,"inconclusive","none","clock test");
    CHECK(strstr(rows,"elapsed_ms=10 queue_ms=10 "));
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void queue_wakeup_and_address_report(void) {
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    s->measure_start_seen=1;s->last_measure_start_ms=900;
    CHECK(d2k_sched_queue_wait_ms(s,900)==250);
    CHECK(d2k_sched_queue_wait_ms(s,1149)==1);
    CHECK(d2k_sched_queue_wait_ms(s,1150)==0);
    s->cpu_valid=1;s->cpu_free_u=90000;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==44750);
    s->cpu_free_u=700000;s->mem_valid=1;s->mem_avail_kb=260000;s->mem_total_kb=500000;
    s->meas_limit=measure_slots(s);
    measure_limit_update(s,0);
    CHECK(!(s->limiter & MEAS_LIM_SLOTS));
    s->cpu_valid=s->mem_valid=0;
    s->meas_limit=1;
    task *other=test_task_at(s,1);task_reset(s,other);other->state=T_ASKING;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==-1);
    other->state=T_FREE;
    t->state=T_ASKING;
    CHECK(d2k_sched_queue_wait_ms(s,1150)==-1);
    d2k_sched_set_say(s,collect,NULL);
    t->res_ready=1;t->res.verdict=D2K_V_ADDRESS;
    d2k_sched_tick(s,1150);
    CHECK(strstr(rows,"outcome=address-unreachable") && !strstr(rows,"кандидаты кончились"));
    CHECK(!d2k_sched_sync_pending(s));
    for(int mode=0;mode<3;mode++) {
        s->sync_active=0;s->sync_pending=mode==2;
        t=fixture(s);t->state=T_ASKING;t->res_ready=1;
        t->res.verdict=D2K_V_INCONCLUSIVE;
        t->trial_installed=mode==1;
        if(t->trial_installed) candidate_retire(s,t);
        d2k_sched_tick(s,1250+mode);
        CHECK(!!d2k_sched_sync_pending(s)==(mode!=0));
    }
    d2k_sched_free(s);d2k_catalog_free(&cat);
}

static void bound_h3_stall(void) {
    int fd[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,fd)) { CHECK(0); return; }
    d2k_cat_plan *plans=calloc(2,sizeof *plans);
    d2k_cat_binding *b=calloc(2,sizeof *b);
    d2k_catalog cat={.boxes=calloc(1,sizeof *cat.boxes),.n_boxes=1};
    if (!plans || !b || !cat.boxes) { CHECK(0); free(plans); free(b); free(cat.boxes); close(fd[0]); close(fd[1]); return; }
    strcpy(plans[0].id,"tcp"); plans[0].enabled=plans[1].enabled=1;
    plans[0].text=strdup("T"); plans[1].text=strdup("U");
    *cat.boxes=(d2k_cat_box){.id="box-test",.plans=plans,.n_plans=2,.binds=b,.n_binds=2};
    d2k_sched *s=d2k_sched_new(&cat,fd[0],0x2d);
    uint8_t wire[D2K_PLAN_ID_LEN];
    plan_ident(plans[1].text,plans[1].id,sizeof plans[1].id,wire);
    task *t=fixture(s);
    t->transport=17; t->family=6; t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    strcpy(t->bound_plan_id,plans[1].id);
    for(int i=0;i<2;i++) {
        strcpy(b[i].kind,"name"); strcpy(b[i].target,t->name); strcpy(b[i].plan_id,plans[i].id);
        b[i].family=6; b[i].enabled=1; b[i].level=3;
        b[i].shape=i?D2K_LINK_SHAPE_QUIC:D2K_SHAPE_MODERN;
        b[i].transport=i?17:6;
        b[i].budget=i?D2K_CAT_BUDGET_CUT:D2K_CAT_BUDGET_PASSED;
    }
    t->partial_valid=1;
    strcpy(t->partial_box,cat.boxes->id);
    strcpy(t->partial_text,plans[1].text);
    t->partial_ver=(d2k_ver_result){.level=D2K_VER_APPLICATION,.fd=-1,.status=200,
        .budget=D2K_BUDGET_CUT,.budget_packets=51,.budget_requests=2};
    b[0].family=4; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].family=6;
    b[0].recheck_since=1; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].recheck_since=0;
    b[0].budget=D2K_CAT_BUDGET_CUT; CHECK(!bound_h3_cut_with_tcp(s,t)); b[0].budget=D2K_CAT_BUDGET_PASSED;
    t->partial_ver.replay_proof=1; CHECK(!bound_h3_cut_with_tcp(s,t)); t->partial_ver.replay_proof=0;
    t->trigger_code=D2K_SUSPECT_SILENT; CHECK(!bound_h3_cut_with_tcp(s,t)); t->trigger_code=D2K_SUSPECT_QUIC_STALL;
    strcpy(t->partial_text,"other"); CHECK(!bound_h3_cut_with_tcp(s,t)); strcpy(t->partial_text,plans[1].text);
    CHECK(partial_finish(s,t,1000));
    CHECK(!t->partial_valid && !s->confirms && t->state==T_RESTING);
    CHECK(quic_deny_active(s,t->name,6) && !quic_deny_active(s,t->name,4));
    CHECK(cat.boxes[0].binds[1].recheck_since && !cat.boxes[0].binds[0].recheck_since);
    d2k_sched_free(s); d2k_catalog_free(&cat); close(fd[0]); close(fd[1]);
}

static void late_quic_plan(void) {
    d2k_cat_plan plan={.id="new",.proto="quic",.text="quic",.enabled=1};
    d2k_cat_binding bd={.kind="name",.target="other.example",.transport=17,.family=4,
        .shape=D2K_LINK_SHAPE_QUIC,.level=3,.enabled=1,.verified_by=D2K_VERBY_PROBE,.plan_id="new"};
    d2k_cat_box box={.id="test",.plans=&plan,.n_plans=1,.binds=&bd,.n_binds=1};
    d2k_catalog cat={.boxes=&box,.n_boxes=1};
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    t->transport=17; t->own_first=3; t->state=T_ASKING; t->started_ms=900;
    t->res_ready=1; t->res.verdict=D2K_V_OPAQUE; t->res.probes=57;
    t->yield_to_own_plan=1;
    CHECK(own_first_plans(s,t,0)==1);
    CHECK(pthread_create(&t->th,NULL,finished_worker,NULL)==0);
    t->th_live=1;
    (void)d2k_sched_tick(s,1000);
    CHECK(t->state==T_PLANNING && t->n_known==1);
    CHECK(t->own_first!=2 && t->cached_measure_valid && t->res.probes==57);
    t->next_plan=t->n_plans;
    (void)d2k_sched_tick(s,1100);
    CHECK(!t->th_live && !t->cached_measure_valid && t->state!=T_ASKING);
    t->transport=6;
    CHECK(!finish_quic_before_reuse(t));
    d2k_sched_free(s);
}

#include "test_quic_pq.h"
static void split_forms(void) {
    static task t;
    t.transport=17;
    t.trig_snapped=1;
    uint8_t a[1500],b[1500];
    size_t al=0,bl=0;
    CHECK(d2k_test_pq_initials("pack.split.example",a,&al,b,&bl)==0);
    memcpy(t.trig,a,al);
    t.trig_len=al;
    CHECK(quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    CHECK(!quic_text_is_frame_split("\nquicsplit 2\n"));
    CHECK(quic_text_is_frame_split("\nquicsplit 1\n"));
    const uint8_t *ds[]={a,b};
    size_t ns[]={al,bl};
    t.trig_len=d2k_qsnap_pack(ds,ns,2,t.trig,sizeof t.trig);
    CHECK(t.trig_len && quic_snap_is_multi(t.trig,t.trig_len));
    CHECK(!quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    d2k_catalog cat={0};
    d2k_sched *s=d2k_sched_new(&cat,-1,0);
    t.arm_ready=1;
    t.arm.kind=D2K_QA_NOT_FOUND;
    t.arm.original=1;
    snprintf(t.name,sizeof t.name,"pack.split.example");
    d2k_vres r={.verdict=D2K_V_OPAQUE};
    r.qprops.split_datagrams=D2K_PROP_YES;
    r.qprops.low_source_port=D2K_PROP_YES;
    verdict_to_plans(s,&t,&r);
    CHECK(t.n_plans==2 && strstr(t.plans[0],"quicsplit 2") &&
          !strstr(t.plans[0],"lowport") && strstr(t.plans[1],"lowport") &&
          !strstr(t.plans[1],"quicsplit") && !cat.n_boxes);
    t.trig_snapped=0;
    CHECK(quic_plan_unfit(NULL,&t,"\nquicsplit 2\n"));
    verdict_to_plans(s,&t,&r);
    CHECK(t.n_plans==1 && strstr(t.plans[0],"lowport"));
    t.arm.incomplete=1;
    verdict_to_plans(s,&t,&r);
    CHECK(!t.n_plans);
    t.arm.incomplete=0;
    r.verdict=D2K_V_CLEAR;
    verdict_to_plans(s,&t,&r);
    CHECK(!t.n_plans);
    d2k_sched_free(s);
    d2k_catalog_free(&cat);
}

static void local_plan_order(void) {
    d2k_cat_plan p[2]={{.proto="tls",.text="popular",.enabled=1},
                       {.proto="tls",.text="sibling",.enabled=1}};
    d2k_cat_binding b[2]={0};
    d2k_cat_box box[2]={0};
    d2k_catalog cat={.boxes=box,.n_boxes=2};
    for(int i=0;i<2;i++) {
        uint8_t wire[D2K_PLAN_ID_LEN];
        plan_ident(p[i].text,p[i].id,sizeof p[i].id,wire);
        b[i].enabled=1;b[i].level=3;b[i].transport=6;b[i].family=4;
        b[i].shape=D2K_SHAPE_MODERN;b[i].successes=i?6:73;
        strcpy(b[i].kind,"name");strcpy(b[i].target,i?"a.example.com":"other.net");
        strcpy(b[i].plan_id,p[i].id);
        box[i].plans=p+i;box[i].binds=b+i;box[i].n_plans=box[i].n_binds=1;
        strcpy(box[i].id,i?"B":"A");
    }
    d2k_sched *s=d2k_sched_new(&cat,-1,0x2d);
    task *t=fixture(s);
    strcpy(t->name,"new.example.com");
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    /* First TLS 1.2 request. Only TLS 1.3 has a proven exact binding.
       Its counters must not be counted as TLS 1.2 observations. */
    CHECK(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,t->name,t->trig,sizeof t->trig,&t->trig_len));
    t->trigger_shape=D2K_SHAPE_LEGACY;
    strcpy(b[1].target,t->name);
    b[1].verified_by=D2K_VERBY_PROBE;
    b[1].budget=D2K_CAT_BUDGET_PASSED;
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,0)==2 && t->n_own_seen==0);
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B") && !strcmp(t->plans[1],"popular"));
    CHECK(!s->history_count && !t->probes && !t->bound_plan_id[0]);
    t->n_own_seen=0;b[1].budget=D2K_CAT_BUDGET_CUT;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    t->n_own_seen=0;b[1].budget=D2K_CAT_BUDGET_PASSED;
    b[0].shape=D2K_SHAPE_LEGACY;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    b[0].shape=D2K_SHAPE_MODERN;
    t->n_own_seen=0;
    t->trig_len=0;t->trigger_shape=0;
    strcpy(b[1].target,"a.example.com");
    cat.groups=calloc(1,sizeof *cat.groups);
    for(int i=0;i<3;i++) {
        d2k_group_observation o={0};
        snprintf(o.name,sizeof o.name,"%c.example.com",'a'+i);
        strcpy(o.plan_id,p[1].id);
        CHECK(!d2k_group_key_make(&o.key,6,4,D2K_SHAPE_MODERN,"/",""));
        o.evidence=D2K_GROUP_BLOCKED_CONFIRMED;o.at=1000+i;
        CHECK(d2k_group_learn(cat.groups,&o)>0);
    }
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B") && !strcmp(t->plan_boxes[1],"A"));
    t->n_own_seen=0;
    t->trigger_planned=D2K_LINK_PLANNED_YES;
    strcpy(b[0].target,t->name);
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"popular"));
    t->trigger_planned=0;
    free(cat.groups);cat.groups=NULL;
    t->n_plans=2;t->next_plan=1;t->trial_installed=t->verify_ack_seen=1;
    t->trial_shape=probe_shape(t);t->trial_ack_id[0]=1;
    t->ver.level=D2K_VER_TRANSPORT;
    rank_result(s,t,0,0,900);
    t->ver.local_limit=1;rank_result(s,t,0,1,900);t->ver.local_limit=0;
    t->ver_dropped0++;rank_result(s,t,0,1,900);t->ver_dropped0--;
    CHECK(!t->n_pending_rank && !s->history_count);
    rank_result(s,t,0,1,900);
    rank_result(s,t,0,1,900);
    CHECK(t->n_pending_rank==1 && !s->history_count);
    t->next_plan=2;t->trial_ack_id[0]=2;t->ver.level=D2K_VER_APPLICATION;
    rank_result(s,t,1,1,900);
    t->ver.body_complete=1;
    rank_result(s,t,1,0,900);
    CHECK(!s->history_count);
    rank_result(s,t,1,1,900);
    rank_result(s,t,1,1,900);
    CHECK(s->history_count==2 && !s->history[0].win && s->history[1].win);
    t->n_own_seen=0;
    CHECK(own_first_plans(s,t,1)==2 && !strcmp(t->plans[0],"sibling"));
    t->fp.n_sig=1;
    strcpy(t->fp.sig[0].kind,"silent");
    box[0].fp=box[1].fp=t->fp;
    CHECK(known_plans(s,t)==2 && !strcmp(t->plans[0],"sibling") &&
          !strcmp(t->plan_boxes[0],"B"));
    t->n_tried=0;
    box[1].fp.method++;
    CHECK(known_plans(s,t)==1 && !strcmp(t->plans[0],"popular"));
    CHECK(!t->probes && t->next_plan==2);
    int same[2]={0,0},different[2]={1,0};
    strcpy(t->plans[0],"popular");strcpy(t->plans[1],"sibling");
    strcpy(t->plan_boxes[0],"A");strcpy(t->plan_boxes[1],"B");
    rank_batch(s,t,2,different);
    CHECK(!strcmp(t->plans[0],"popular"));
    t->family=6;rank_batch(s,t,2,same);t->family=4;
    t->transport=17;rank_batch(s,t,2,same);t->transport=6;
    t->ech_offer=1;rank_batch(s,t,2,same);t->ech_offer=0;
    t->port++;rank_batch(s,t,2,same);t->port--;
    t->vol.rx_cut=1;t->vol.rx_at_kb=16;
    rank_batch(s,t,2,same);
    t->vol.rx_cut=0;
    rank_sample legacy=rank_context(t);
    legacy.shape=D2K_SHAPE_LEGACY;
    CHECK(!rank_same(&legacy,&s->history[0]));
    CHECK(!strcmp(t->plans[0],"popular"));
    t->next_plan=1;
    for(int i=3;i<=6;i++) {
        t->trial_ack_id[0]=i;
        rank_result(s,t,1,1,900);
    }
    rank_batch(s,t,2,same);
    CHECK(!strcmp(t->plans[0],"popular"));
    s->now_ms+=30LL*86400000;
    t->next_plan=2;t->trial_ack_id[0]=7;
    rank_result(s,t,1,1,s->now_ms);
    rank_batch(s,t,2,same);
    CHECK(!strcmp(t->plans[0],"sibling"));
    size_t before=s->history_count;
    t->ver.level=D2K_VER_TRANSPORT;t->trial_ack_id[0]=8;
    rank_result(s,t,0,1,s->now_ms);
    t->ver.level=D2K_VER_APPLICATION;t->trial_ack_id[0]=9;
    strcpy(t->ip,"192.0.2.11");t->next_plan=1;
    rank_result(s,t,1,1,s->now_ms);
    CHECK(s->history_count==before+1 && !t->n_pending_rank);
    d2k_sched_free(s);
}

int main(void) {
    local_plan_order();
    split_forms();
    late_quic_plan();
    bound_h3_stall();
    {
        d2k_ev e={.transport=17,.family=4,.low_port=50004,.high_port=40200};
        inet_pton(AF_INET,"192.0.2.1",e.low_ip);
        inet_pton(AF_INET,"192.168.1.67",e.high_ip);
        CHECK(server_is_low(&e) && !local_measurement_target(&e));
        e.client_side=D2K_CLIENT_SIDE_LOW;
        CHECK(!server_is_low(&e) && local_measurement_target(&e));
        e.client_side=0;
        inet_pton(AF_INET,"10.1.2.3",e.low_ip);
        CHECK(local_measurement_target(&e));
        inet_pton(AF_INET,"192.0.2.1",e.high_ip);
        e.low_port=40200; e.high_port=50004;
        CHECK(!server_is_low(&e) && !local_measurement_target(&e));
    }
    survey_resume_cases();
    quic_family_evidence();
    for(int mode=0;mode<10;mode++)stalled_multi_case(mode);
    for(int mode=0;mode<4;mode++)repeated_quic_case(mode);
    alert_ladder_cases();
    raw_snapshot_origin();
    client_snapshot_cases();
    quic_delayed_stall();
    quic_cached_before_launch();
    quic_silent_verification();
    late_execution_case(0);late_execution_case(1);
    queue_event_time();
    queue_wakeup_and_address_report();
    CHECK(!name_hard_excluded("seasonvar.ru"));
    CHECK(!name_hard_excluded("www.seasonvar.ru"));
    CHECK(!name_hard_excluded("fastpic.ru"));
    CHECK(!name_hard_excluded("I.FASTPIC.RU."));
    CHECK(!name_hard_excluded("google.ru"));
    CHECK(!name_hard_excluded("www.google.ru"));
    CHECK(name_hard_excluded("notgoogle.ru"));
    CHECK(name_hard_excluded("google.ru.example.ru"));
    CHECK(name_hard_excluded("app.avito.ru."));
    CHECK(name_hard_excluded("tanki.su"));
    CHECK(name_hard_excluded("CDN.KORABLI.SU."));
    CHECK(name_hard_excluded("example.su"));
    CHECK(!name_hard_excluded("example.notsu"));
    CHECK(!name_hard_excluded("tanki.su.example"));
    CHECK(name_hard_excluded("lesta.pw"));
    CHECK(name_hard_excluded("Login.Lesta.PW."));
    CHECK(!name_hard_excluded("notlesta.pw"));
    CHECK(!name_hard_excluded("lesta.pw.example"));
    CHECK(!name_hard_excluded("example.pw"));
    CHECK(name_hard_excluded("site.moscow"));
    CHECK(name_hard_excluded("site.xn--80adxhks"));
    CHECK(name_hard_excluded("tbank-online.com"));
    CHECK(name_hard_excluded("www.tbank-online.com"));
    CHECK(name_hard_excluded("Login.WWW.TBANK-ONLINE.COM."));
    CHECK(!name_hard_excluded("nottbank-online.com"));
    CHECK(!name_hard_excluded("tbank-online.com.example"));
    CHECK(!name_hard_excluded("tbank-online.comx"));
    CHECK(name_hard_excluded("ozonusercontent.com"));
    CHECK(name_hard_excluded("CDN.OZONUSERCONTENT.COM."));
    CHECK(!name_hard_excluded("notozonusercontent.com"));
    CHECK(!name_hard_excluded("ozonusercontent.com.example"));
    CHECK(!name_hard_excluded("site.notmoscow"));
    CHECK(!name_hard_excluded("site.xn--d1acj3b"));
    CHECK(!name_hard_excluded("20.img.avito.st"));
    CHECK(name_hard_excluded("okko.tv"));
    CHECK(name_hard_excluded("Video.CDN.OKKO.TV."));
    CHECK(name_hard_excluded("www.okko.tv"));
    CHECK(!name_hard_excluded("notokko.tv"));
    CHECK(!name_hard_excluded("okko.tv.example"));
    CHECK(!name_hard_excluded("okko.tvx"));
    queued_udp_endpoints();
    game_flow_report();
    unknown_udp_endpoint();
    plan_news_scope();
    short_cdn_reply();
    challenge_client_trial();
    short_probe_then_late_repeat();
    client_cut_after_clear_handshake(0, 1861, 403, 503, 1, 0);
    client_cut_after_clear_handshake(0, 13, 200, 403, 1, 0);
    client_cut_after_clear_handshake(1, 450, 403, 403, 0, 0);
    client_cut_after_clear_handshake(0, 9, 404, 404, 1, 1);
    client_cut_after_clear_handshake(0, 9, 404, 403, 1, 0);
    client_cut_after_clear_handshake(0, 111, 403, 403, 1, 1);
    client_cut_after_clear_handshake(1, 111, 403, 403, 1, 1);
    synthesis_worker_measures_identity();
    synthesis_candidate_opens_rx_ladder();
    failed_synthesis_waits_for_new_own_plan();
    installed_family_skips_plan_news();
    ipv6_late_silence_checks_verified_ipv4();
    silent_http_log();
    retry_http_after_tls();
    retry_keeps_client_context(0);
    retry_keeps_client_context(1);
    failed_http_is_not_a_direct_success();
    direct_cooldown_is_endpoint_local();
    measurement_timeout_does_not_cooldown();
    retry_remembers_failed_plans(1, 0);
    retry_remembers_failed_plans(8, 0);
    retry_remembers_failed_plans(0, 1);
    d2k_catalog cat = {0};
    d2k_sched *s = d2k_sched_new(&cat, -1, 0x2d);
    d2k_sched_diagnostics(s,diag_observe,NULL);
    task diag_task={0};diag_task.report_id=999;
    search_report(s,&diag_task,10,"failed","none","кандидаты кончились, ни один не подтверждён зондом");
    search_report(s,&diag_task,11,"failed","none","кандидаты кончились, ни один не подтверждён зондом");
    CHECK(diag_calls==1); /* observation independent of human log; exactly once */
    d2k_sched_diagnostics(s,NULL,NULL);

    CHECK(s != NULL);
    if (!s) return 1;
    synthesis_continuation_lifetime(s);
    synthesis_resume_launch(s);
    synthesis_owned_results(s);
    synthesis_missing_owner_cannot_confirm(s);
    d2k_sched_set_say(s, collect, NULL);
    {
        task *t=fixture(s);
        t->next_plan=t->n_plans=1;
        strcpy(t->plans[0],"d2k-plan 1 5\nproto tcp tls\n");
        t->vol.rx_cut=1;t->vol.rx_at_kb=4526;
        t->ver.level=D2K_VER_APPLICATION;t->ver.status=404;
        t->ver.body_complete=1;t->ver_ok=1;t->ver.budget=D2K_BUDGET_PASSED;
        verify_confirm(s,t,1000);
        CHECK(strstr(rows,"outcome=inconclusive") && !strstr(rows,"outcome=probe-confirmed"));
        CHECK(!cat.n_boxes && t->state==T_FREE);
        task_reset(s,t);
    }
    synthesis_retirement_feedback(s);
    d2k_sched_set_say(s, collect, NULL);
    exact_program_candidate(s);
    doh_service_gate(s);
    doh_transport_confirmation();
    protocol_response_reaches_application(s);
    protocol_response_http_context(s);
    rx_short_reports_only_final_cumulative(s);
    {
        task *q = fixture(s);
        q->report_id = 42; q->family = 6;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, q->name, q->trig,
              sizeof q->trig, &q->trig_len) == 0);
        d2k_vres result = {.verdict = D2K_V_OPAQUE, .have_arm = 1};
        result.arm.badsum = 1;
        result.arm_input.trigger_len = q->trig_len;
        strcpy(result.arm_name, "badsum"); strcpy(result.arm_path, "свойство");
        verdict_to_plans(s, q, &result);
        CHECK(q->n_plans > 0);
        CHECK(strstr(rows, "НАЙДЕН замером (путь: свойство) search=42 protocol=tcp family=6") != NULL);
        task_reset(s, q);
    }
    challenge_exclusions_survive_cache_eviction(s);
    tx_ladder_requires_volume_proof(0);
    tx_ladder_requires_volume_proof(1);
    ech_witness_challenge_is_transport_proof(s);
    ech_witness_body_cut_is_rx_cut(s);
    for (int mode = 0; mode < 3; mode++) ech_challenge_witness(s, mode);
    for (int mode = 0; mode < 2; mode++) verify_reselects_witness(s, mode);
    tx_cut_opens_white_ladder(s, 1);
    tx_cut_opens_white_ladder(s, 0);
    for(int ladder=0;ladder<2;ladder++) {
        task *q=fixture(s);q->transport=17;q->arm.original=1;q->arm_ready=1;
        q->arm.kind=ladder?D2K_QA_COPIES:D2K_QA_UDPLEN;
        q->arm.strategy=ladder?D2K_QS_LADDER:D2K_QS_LENGTH;
        if(ladder){q->arm.bytes[0]=0x40;q->arm.len=1;q->arm.copies=1;}
        else q->arm.udplen=D2K_QUIC_LENGTH_INCREMENT;
        d2k_vres result={.verdict=D2K_V_OPAQUE};
        verdict_to_plans(s,q,&result);CHECK(q->n_plans==1);
        q->next_plan=1;
        CHECK(!strcmp(candidate_path(q),ladder?"перебор":"свойство"));
        search_report(s,q,900,"probe-confirmed",NULL,
                      "кандидат подтверждён собственным зондом на проводе");
        CHECK(strstr(rows,ladder?"path=fallback":"path=property"));
    }
    const char *synthesis_paths[]={"composition","fallback","составной"};
    for(size_t i=0;i<sizeof synthesis_paths/sizeof synthesis_paths[0];i++) {
        task *q=fixture(s);q->n_plans=q->next_plan=1;
        strcpy(q->plans[0],"synthesized candidate");
        q->arm_hash=fnv1a(q->plans[0]);
        snprintf(q->arm_path,sizeof q->arm_path,"%s",synthesis_paths[i]);
        search_report(s,q,900,"probe-confirmed",NULL,"own application receipt");
        char expected[64];snprintf(expected,sizeof expected,"path=%s",i==2?"composition":synthesis_paths[i]);
        CHECK(strstr(rows,expected));
    }
    task *t = fixture(s);
    /* Real launch → pthread_create failure → reset used to lose the report. */
    CHECK(launch_task(s, t) == 0);
    CHECK(strstr(rows, "итог поиска:") != NULL);
    CHECK(strstr(rows, "elapsed_ms=800 queue_ms=150") != NULL);
    /* Строка журнала несёт причину итога и идентичность решения: без них
       «own-plan подтверждён» по одиннадцати именам не сверить с каталогом. */
    CHECK(strstr(rows, "why=") != NULL);
    CHECK(strstr(rows, "box=") != NULL && strstr(rows, "plan=") != NULL);

    t = fixture(s);
    task_done(s, t); /* cancellation while requeued, without launch */
    CHECK(strstr(rows, "elapsed_ms=800 queue_ms=150") != NULL);

    t = fixture(s);
    t->state = T_VOICE_MEASURE; t->transport = 17;
    t->voice_res.verdict = D2K_VOICE_CLEAR;
    voice_finish_measure(s, t, s->now_ms);
    CHECK(strstr(rows, "outcome=probe-direct path=direct") != NULL);
    CHECK(strstr(rows, "outcome=failed") == NULL);

    t = fixture(s);
    t->state = T_VOICE_MEASURE; t->transport = 17;
    t->voice_res.verdict = D2K_VOICE_CLEAR;
    t->voice_known_prefix_valid = 1;
    voice_finish_measure(s, t, s->now_ms);
    CHECK(strstr(rows, "outcome=probe-clear path=unknown") != NULL);
    CHECK(strstr(rows, "path=own-plan") == NULL);

    t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->res.verdict = D2K_V_CLEAR; t->vol.rx_cut = 0;
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=failed") == NULL);

    /* Поле 17.10.2026, LR-rx8-1, rua.gr: позднее закрытие, исходящая лестница
       оборвалась (~19 КБ), RX-проба ничего не измерила (ответ встал на 4,5 КБ).
       Доказанный обрыв лестницы пустым RX не отменяется: поиск продолжается,
       а не уходит в «не подтвердилось» и покой на 10 минут. */
    t = fixture(s);
    t->state = T_ASKING; t->rx_volume_only = 1; t->res_ready = 1;
    t->res.verdict = D2K_V_INCONCLUSIVE;
    t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 19; t->vol.rx_cut = 0;
    s->sync_pending = 0;
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "позднее закрытие не подтвердилось") == NULL);
    CHECK(strstr(rows, "исходящая лестница оборвалась около 19 КБ") != NULL);
    CHECK(strstr(rows, "пакетный бюджет потока: identity") == NULL);
    if (fails) fprintf(stderr, "%s\n", rows);
    task_reset(s, t);

    /* Поле 19.10.2026, mailsuite.com: подозрение позднего обрыва,
       базовый вопрос рукопожатия CLEAR, а RX-проба не измерена (rx_unmeasured).
       Неизмеренный объём не должен становиться probe-direct. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.rx_unmeasured = 1; t->vol.rx_cut = 0; t->vol.verdict = D2K_VOL_UNREACHABLE;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=probe-direct") == NULL);
    CHECK(strstr(rows, "объём ответа измерить не удалось; прямой замер не подтверждён") != NULL);
    task_reset(s, t);

    /* Доказанный TX-обрыв (D2K_VOL_CUT) имеет строгий приоритет над rx_unmeasured */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.rx_unmeasured = 1; t->vol.verdict = D2K_VOL_CUT; t->vol.at_kb = 16;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive") == NULL);
    CHECK(strstr(rows, "объём ответа измерить не удалось") == NULL);
    task_reset(s, t);

    /* Полный не-2xx ответ выше полосы (напр. 403 на 20 КБ) при позднем обрыве:
       рукопожатие CLEAR, TX PASSED, rx_direct_complete = 0.
       Не должен давать probe-direct и не должен стирать привязку. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.verdict = D2K_VOL_PASSED;
    t->vol.rx_cut = 0; t->vol.rx_short = 0; t->vol.rx_unmeasured = 0; t->vol.rx_direct_complete = 0;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=probe-direct") == NULL);
    CHECK(strstr(rows, "прямой ответ не подтвердил прикладной успех; прямой замер не подтверждён") != NULL);
    task_reset(s, t);

    /* Полный 2xx ответ (rx_direct_complete = 1) при позднем обрыве:
       рукопожатие CLEAR, TX PASSED -> probe-direct. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6; t->trigger_code = D2K_SUSPECT_RST_AFTER_APP;
    t->res_ready = 1; t->res.verdict = D2K_V_CLEAR;
    t->vol.verdict = D2K_VOL_PASSED;
    t->vol.rx_direct_complete = 1;
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=probe-direct path=direct") != NULL);
    task_reset(s, t);

    /* Машинный флаг dial_deadline (истёк срок подключения, d2k_dial_deadline_err):
       FLAKY + dial_deadline=1 даёт исход outcome=unknown path=none ("замер не состоялся").
       FLAKY + dial_deadline=0 даёт исход outcome=inconclusive path=none даже с тем же текстом reason. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6;
    t->res_ready = 1; t->res.verdict = D2K_V_FLAKY; t->res.dial_deadline = 1;
    snprintf(t->res.reason, sizeof t->res.reason, "наш срок на подключение 6000 мс истёк — замер не состоялся");
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=unknown path=none") != NULL);
    CHECK(strstr(rows, "замер не состоялся: зонд не установил TCP") != NULL);
    task_reset(s, t);

    /* Тот же текст без машинного флага не имитирует этот исход: машинный признак, а не строка. */
    t = fixture(s);
    t->state = T_ASKING; t->transport = 6;
    t->res_ready = 1; t->res.verdict = D2K_V_FLAKY; t->res.dial_deadline = 0;
    snprintf(t->res.reason, sizeof t->res.reason, "наш срок на подключение 6000 мс истёк — замер не состоялся");
    s->sync_pending = 0;
    rows[0] = '\0';
    (void)d2k_sched_tick(s, 900);
    CHECK(strstr(rows, "outcome=inconclusive path=none") != NULL);
    CHECK(strstr(rows, "outcome=unknown") == NULL);
    CHECK(strstr(rows, "замер не состоялся: зонд не установил TCP") == NULL);
    task_reset(s, t);

    /* ЗАДАЧА 26, П.3: ДОКАЗАННЫЙ ПУТЬ ПЕРЕЖИВАЕТ ЭПИЗОД. Поле 12.10.2026,
       style.sndcdn.com: обрыв доказывает повтор зонда по /css/soehne-*.css, а
       следующий эпизод снова просил «/» и получал завершённый 403 на 243
       байта — измерения не было, цель уходила в покой. Сохранённый
       ДОКАЗАННЫЙ путь обязан идти первым и не вытесняться более поздней
       HTML-подсказкой того же имени: подсказка — только упоминание, а здесь
       обрыв ИЗМЕРЕН. */
    {
        const char *name = "style.cdn-vol.test";
        t = fixture(s);
        snprintf(t->ip, sizeof t->ip, "8.8.8.8");
        snprintf(t->name, sizeof t->name, "%s", name);
        t->port = 443; t->transport = 6; t->family = 4;
        t->state = T_ASKING; t->res_ready = 1; t->rx_volume_only = 1;
        t->res.verdict = D2K_V_CLEAR;
        t->vol.rx_cut = 1; t->vol.rx_at_kb = 15; t->vol.rx_compressed_complete = 1;
        snprintf(t->vol.measured_path, sizeof t->vol.measured_path, "/css/soehne-web.css");
        snprintf(t->measure_path, sizeof t->measure_path, "/css/soehne-web.css");
        s->sync_pending = 0;
        (void)d2k_sched_tick(s, 900); /* главный поток разбирает исход замера */
        /* Ни подсказок, ни подтверждённой привязки: единственное, что известно
           об этом имени, — доказанный обрыв на названном пути. Начинать заново
           с «/» значит выбросить измерение. */
        task *again = fixture(s);
        snprintf(again->ip, sizeof again->ip, "8.8.8.8");
        snprintf(again->name, sizeof again->name, "%s", name);
        again->port = 443; again->transport = 6; again->family = 4;
        select_resource_path(s, again);
        CHECK(!strcmp(again->measure_path, "/css/soehne-web.css"));
        if (strcmp(again->measure_path, "/css/soehne-web.css"))
            fprintf(stderr, "без подсказок эпизод спрашивает \"%s\" (пусто — «/») "
                            "вместо доказанного /css/soehne-web.css\n", again->measure_path);
        /* Позже HTML соседнего хоста назвал этот же хост другим ресурсом. */
        d2k_resource hint;
        memset(&hint, 0, sizeof hint);
        snprintf(hint.host, sizeof hint.host, "%s", name);
        snprintf(hint.path, sizeof hint.path, "/mentioned/only.css");
        remember_resources(s, &hint, 1);
        /* Следующий эпизод того же имени. */
        task *next = fixture(s);
        snprintf(next->ip, sizeof next->ip, "8.8.8.8");
        snprintf(next->name, sizeof next->name, "%s", name);
        next->port = 443; next->transport = 6; next->family = 4;
        select_resource_path(s, next);
        CHECK(!strcmp(next->measure_path, "/css/soehne-web.css"));
        if (strcmp(next->measure_path, "/css/soehne-web.css"))
            fprintf(stderr, "следующий эпизод спрашивает \"%s\" вместо "
                            "доказанного /css/soehne-web.css\n", next->measure_path);
    }

    /* ЗАДАЧА 26, П.4: ПОДСКАЗКА ИЗ ПАМЯТИ ПЛАНИРОВЩИКА. Хост, отдающий 403/401
       на любой путь, подсказку о своих ресурсах не даёт НИКОГДА: verify.c
       собирает их только из завершённого 2xx text/html. Значит путь берётся из
       уже наблюдавшихся по этой цели — здесь свидетель привязки (/witness.css)
       успел устареть и тоже ничего не измерил, а в памяти лежит ресурс
       /observed.css, увиденный в чужом HTML. Один повтор по названной причине
       «мерить было нечем», только наблюдавшийся путь, и тот же
       d2k_resource_path_ok. */
    {
        const char *name = "assets.cdn-vol.test";
        cat.boxes = calloc(1, sizeof *cat.boxes);
        CHECK(cat.boxes != NULL);
        if (cat.boxes) {
            cat.n_boxes = 1;
            snprintf(cat.boxes[0].id, sizeof cat.boxes[0].id, "box-vol-26");
            cat.boxes[0].binds = calloc(1, sizeof *cat.boxes[0].binds);
            CHECK(cat.boxes[0].binds != NULL);
            cat.boxes[0].n_binds = cat.boxes[0].binds ? 1 : 0;
        }
        if (cat.n_boxes && cat.boxes[0].n_binds) {
            d2k_cat_binding *bd = &cat.boxes[0].binds[0];
            snprintf(bd->kind, sizeof bd->kind, "name");
            snprintf(bd->target, sizeof bd->target, "%s", name);
            snprintf(bd->plan_id, sizeof bd->plan_id, "00000000000000000000000000000026");
            snprintf(bd->probe_path, sizeof bd->probe_path, "/witness.css");
            bd->level = 3; bd->enabled = 1; bd->confirmed = 100;
            bd->transport = 6; bd->family = 4; bd->shape = (uint8_t)D2K_SHAPE_MODERN;
        }
        d2k_resource seen;
        memset(&seen, 0, sizeof seen);
        snprintf(seen.host, sizeof seen.host, "%s", name);
        snprintf(seen.path, sizeof seen.path, "/observed.css");
        remember_resources(s, &seen, 1);
        t = fixture(s);
        snprintf(t->ip, sizeof t->ip, "8.8.8.8");
        snprintf(t->name, sizeof t->name, "%s", name);
        t->port = 443; t->transport = 6; t->family = 4;
        CHECK(d2k_hello_from_profile(D2K_SHAPE_MODERN, name, t->trig,
                                     sizeof t->trig, &t->trig_len) == 0);
        select_resource_path(s, t);
        CHECK(!strcmp(t->measure_path, "/witness.css"));
        if (cat.n_boxes && cat.boxes[0].n_binds) {
            d2k_cat_binding *saved = &cat.boxes[0].binds[0];
            strcpy(saved->probe_path, "/opensearch.xml");
            saved->budget = D2K_CAT_BUDGET_PASSED;
            select_resource_path(s,t);
            CHECK(!strcmp(t->measure_path, "/observed.css"));
            CHECK(!strcmp(t->measure_alt, "/opensearch.xml"));
            CHECK(!strcmp(saved->probe_path, "/opensearch.xml"));
            saved->budget = D2K_CAT_BUDGET_CUT;
            select_resource_path(s,t);
            CHECK(!strcmp(t->measure_path, "/opensearch.xml"));
            CHECK(!strcmp(t->measure_alt, "/observed.css"));
            saved->budget = 0;
            strcpy(saved->probe_path, "/witness.css");
            select_resource_path(s,t);
        }
        d2k_sched_vol_path_hook = stub_vol_path;
        d2k_sched_vol_hook = stub_vol_root;
        vol_cut_path = "/observed.css";
        vol_asks = 0;
        d2k_hello trig = {0};
        trig.bytes = t->trig; trig.len = t->trig_len;
        worker_volume(s, t, trig);
        CHECK(vol_asks == 2 && !strcmp(vol_asked[0], "/witness.css") &&
              !strcmp(vol_asked[1], "/observed.css"));
        CHECK(t->vol.rx_cut && !strcmp(t->measure_path, "/observed.css"));
        if (vol_asks != 2 || !t->vol.rx_cut)
            fprintf(stderr, "замеров %d (первый \"%s\", второй \"%s\"), rx_cut=%d, "
                            "путь кандидата \"%s\"\n",
                    vol_asks, vol_asked[0], vol_asks > 1 ? vol_asked[1] : "-",
                    t->vol.rx_cut, t->measure_path);
        d2k_sched_vol_path_hook = d2k_volume_probe_path;
        d2k_sched_vol_hook = d2k_volume_probe;
        vol_cut_path = NULL;
    }
    /* ЗАЩИТА ОТ ВБРОШЕННОГО СБРОСА ПРОСИТСЯ ПО ИЗМЕРЕННОМУ ПОВОДУ.
     * Поле 13.10.2026, forum.ru-board.com: рукопожатие снято, план применён
     * ко всем 133 потокам, сервер ответил всем, и коробка вбросила сброс в
     * 132 — TTL 127 против 55–57 у сервера, каждый В ОКНО. Строку
     * `guard rst_alien` не выдавал ни один сборщик, и реализованная в
     * датапате защита не включалась никогда. */
    {
        char text[512];
        task probe;
        memset(&probe, 0, sizeof probe);
        probe.transport = 6;
        probe.trigger_code = D2K_SUSPECT_RST;
        CHECK(rst_guard_wanted(&probe));
        probe.trigger_code = D2K_SUSPECT_RST_AFTER_APP;
        CHECK(rst_guard_wanted(&probe));
        probe.trigger_code = D2K_SUSPECT_RST_CUT;
        CHECK(rst_guard_wanted(&probe));
        /* Тишина и объём поводом не являются. */
        probe.trigger_code = D2K_SUSPECT_SILENT;
        CHECK(!rst_guard_wanted(&probe));
        /* QUIC — другой транспорт: там нет TCP-сброса. */
        probe.trigger_code = D2K_SUSPECT_RST; probe.transport = 17;
        CHECK(!rst_guard_wanted(&probe));

        snprintf(text, sizeof text, "d2k-plan 1 5\nproto tcp tls\n");
        char record_plan[128] = "d2k-plan 1 22\nproto tcp tls\nrecord-boundary 20\n";
        CHECK(plan_arm_rst_guard(record_plan, sizeof record_plan) == 0);
        CHECK(!strstr(record_plan, "guard "));
        CHECK(plan_arm_rst_guard(text, sizeof text) == 1);
        CHECK(strstr(text, "guard rst_alien\n") != NULL);
        /* Второй раз не дописывается. */
        CHECK(plan_arm_rst_guard(text, sizeof text) == 0);
        /* Текст остаётся годным планом: защита уезжает в провод записью. */
        uint8_t tlv[D2K_PLAN_TLV_MAX]; size_t tlv_len = 0; char err[200];
        CHECK(d2k_plan_text_to_tlv(text, tlv, sizeof tlv, &tlv_len, err, sizeof err) == 0);
        int found = 0;
        for (size_t at = 12; at + 4 <= tlv_len;) {
            unsigned rec = ((unsigned)tlv[at] << 8) | tlv[at + 1];
            size_t sz = ((size_t)tlv[at + 2] << 8) | tlv[at + 3];
            at += 4;
            if (sz > tlv_len - at) { break; }
            if (rec == 0x0104 && sz == 1 && tlv[at] == 1) { found = 1; }
            at += sz;
        }
        CHECK(found);
        /* ПОВОД ДЛЯ КЛИЕНТСКИХ ПРИВЯЗОК — ИЗМЕРЕННАЯ ПРИМЕТА КОРОБКИ.
         * Зонд судит по своему триггеру, а привязка в каталоге живёт дольше
         * задачи: её повод — примета «rst» в отпечатке коробки, записанная
         * тем же замером. */
        d2k_cat_box box;
        memset(&box, 0, sizeof box);
        CHECK(!box_injects_rst(&box));
        box.fp.n_sig = 2;
        snprintf(box.fp.sig[0].kind, sizeof box.fp.sig[0].kind, "%s", "volume");
        snprintf(box.fp.sig[1].kind, sizeof box.fp.sig[1].kind, "%s", "silent");
        CHECK(!box_injects_rst(&box));
        snprintf(box.fp.sig[1].kind, sizeof box.fp.sig[1].kind, "%s", "rst");
        CHECK(box_injects_rst(&box));
        CHECK(!box_injects_rst(NULL));

        /* Не поместилась — план идёт как был, а не теряется. */
        char tight[40];
        snprintf(tight, sizeof tight, "d2k-plan 1 5\nproto tcp tls\n");
        CHECK(plan_arm_rst_guard(tight, strlen(tight) + 4) == 0);
    }

    d2k_sched_free(s);
    d2k_catalog_free(&cat);
    if (fails) fprintf(stderr, "summary: %d failures\n", fails);
    return fails ? 1 : 0;
}
