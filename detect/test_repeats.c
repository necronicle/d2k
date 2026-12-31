/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_repeats.c — повторы, которые не меняют исход, не тратятся.
 *
 * Стенд: классификатор и свойства собраны в ЭТОМ же модуле (#include .c),
 * а сырой слой подменён сценарием ответов — как test_raw.c подменяет сокеты.
 * Сокетные зонды (база, разрез, контроль) идут на настоящую петлю: коробка
 * «решает по содержимому» — пропускает только контрольную нагрузку.
 *
 * Эквивалентность «до/после»: подписи вердиктов ниже СНЯТЫ с кода ДО правки
 * (те же сценарии, те же ответы, все повторы). Совпадение подписи значит, что
 * вердикт, путь, находка, стратегия и вектор свойств не изменились; меняется
 * только число зондов. */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include <sys/socket.h>
#include <netdb.h>
static int transport_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int transport_setsockopt(int, int, int, const void *, socklen_t);
static __thread unsigned transport_connects;
static int transport_connect(int fd, const struct sockaddr *a, socklen_t n) {
    transport_connects++;
    return connect(fd, a, n);
}
#define connect transport_connect
#define getaddrinfo transport_getaddrinfo
#define setsockopt transport_setsockopt
#define d2k_raw_probe_handshake_as     fake_handshake
#define d2k_raw_probe_poison_family    fake_poison
#define d2k_raw_probe_tlsrec_family    fake_tlsrec
#define d2k_raw_supported              fake_raw_supported
#define d2k_raw_rst_fail_count         fake_rst_fail_count
/* Настоящий вопрос определён в самом classify.c, поэтому подменяется место
 * вызова, а не имя функции. */
#define D2K_DATA_ACK_PROBE             fake_data_ack
static int ack_queue_value(int);
#define D2K_ACK_QUEUE ack_queue_value
#define d2k_probe_preflight fake_preflight
#include "classify.c"
#undef connect
#include "props.c"
#undef d2k_probe_preflight
static int gate_probe_calls, gate_silent;
int fake_preflight(const char *addr, const d2k_trigger *tr, const d2k_opts *opt,
                   d2k_preflight_meas *m) {
    (void)addr; (void)tr; (void)opt;
    gate_probe_calls++;
    if(gate_silent) {
        *m=(d2k_preflight_meas){.probes=4,.baseline_probes=2,.hello_own=1};
        return 0;
    }
    *m = (d2k_preflight_meas){.response_gate=1, .pieces_pass=1, .window=1, .rtt_ms=13};
    return 0;
}
#undef getaddrinfo
#undef setsockopt
static int transport_dns_calls, transport_fail_mark;
static int transport_getaddrinfo(const char *host, const char *port,
                                const struct addrinfo *hints, struct addrinfo **ai) {
    if (!strcmp(host, "transport-switch.test"))
        host = transport_dns_calls++ == 0 ? "127.0.0.2" : "127.0.0.1";
    return getaddrinfo(host, port, hints, ai);
}
static int transport_setsockopt(int fd, int level, int name, const void *value, socklen_t len) {
    /* Loopback tests model the Linux-only bypass mark; no host routing rule
     * or privilege is required. Other socket operations remain real. */
    if (level == SOL_SOCKET && name == SO_MARK) {
        if (transport_fail_mark) { errno = EPERM; return -1; }
        return 0;
    }
    return setsockopt(fd, level, name, value, len);
}

#include <pthread.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("  ПРОВАЛ %d: ", __LINE__); \
    printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* --- сценарий сырого слоя ------------------------------------------------ */
/* Шаблон: по символу на ПОВТОР одного вопроса, последний символ тянется.
 * '+' прошло, '-' нет, 'e' локальная ошибка зонда (rc<0). Счёт повторов
 * начинается заново у каждого вопроса (каждой строки трассы): один и тот же
 * вопрос, заданный дважды (свойство и затем перебор), получает одинаковые
 * ответы, а не продолжение чужого счётчика — иначе ранняя остановка сдвинула
 * бы ответы следующего вопроса и «одинаковые ответы» перестали бы быть
 * одинаковыми. */
typedef struct { const char *name; const char *pat; } script_ent;

static const script_ent *g_script;
static const char *g_default = "-";
static int g_composed_error;
static const char *g_local_error_once;
static d2k_run_cache *g_run_cache;
static int g_checkpoint_stop_enabled, g_checkpoint_stopped;
static int checkpoint_cancel(void *ctx) { (void)ctx; return g_checkpoint_stopped; }
static void checkpoint_observed(void *ctx, const d2k_obs *o) {
    (void)ctx;
    if (!strncmp(o->probe, "poison:", 7)) g_checkpoint_stopped = 1;
}

static const char *g_selftest = "+";
static const d2k_result *g_res;   /* чей прогон идёт: номер строки трассы = вопрос */
static int g_ask = -1, g_rep;     /* текущий вопрос сырого слоя и номер его повтора */
static int g_hs_calls;
static int g_poison_calls;
static int g_split_success, g_split_calls, g_split_gaps;
static int g_split_connect_failures, g_split_response_failures;

static int pat_rc(const char *pat, int idx)
{
    size_t n = strlen(pat);
    char c = pat[(size_t)idx < n ? (size_t)idx : n - 1];
    return c == '+' ? 1 : c == 'e' ? -1 : 0;
}

static int next_rep(void)
{
    if (g_res->ntrace != g_ask) {
        g_ask = g_res->ntrace;
        g_rep = 0;
    }
    return g_rep++;
}

/* Расстояния для модели отрезка прохода: 0 — модель выключена. */
static int g_hop_box, g_hop_server, g_hop_flaky;
static int g_hop_takes_badsum = 1;

int fake_raw_supported(void) { return 1; }
unsigned long fake_rst_fail_count(void) { return 0; }

/* Самопроверка слоя зовётся тем же набором опций, что и вопросы (ревью ветки,
   находка 7): стенд запоминает, предлагалась ли метка времени. */
static int g_hs_offer_ts = -1;
int fake_handshake(const uint8_t *ip, uint8_t family, uint16_t port, int timeout_ms,
                   uint32_t mark, const d2k_detect_stop *cancel, int offer_ts,
                   char *err, size_t errcap)
{
    int rc;
    (void)ip; (void)family; (void)port; (void)timeout_ms; (void)mark; (void)cancel;
    g_hs_offer_ts = offer_ts;
    g_hs_calls++;
    rc = pat_rc(g_selftest, next_rep());
    if (rc < 0) { snprintf(err, errcap, "classify: SYN-ACK не пришёл"); }
    return rc;
}

int fake_poison(const uint8_t *ip, uint8_t family, uint16_t port, const d2k_trigger *tr,
                const d2k_poison *p, int timeout_ms, uint32_t mark,
                const d2k_detect_stop *cancel, char *err, size_t errcap)
{
    const char *pat = g_default;
    int i, rc;
    (void)ip; (void)family; (void)port; (void)tr; (void)timeout_ms; (void)mark; (void)cancel;
    if (!strcmp(p->name, "tcp-split")) {
        g_split_calls++;
        if (g_split_connect_failures > 0) {
            g_split_connect_failures--;
            snprintf(err, errcap, "raw connect timeout");
            return -2;
        }
        if (g_split_response_failures > 0) { g_split_response_failures--; return 0; }
        if (p->gap_ms == 2) g_split_gaps |= 1;
        if (p->gap_ms == 10) g_split_gaps |= 2;
        if (g_split_success < 0) snprintf(err, errcap, "raw split: local send failure");
        return g_split_success;
    }
    /* МОДЕЛЬ ПУТИ ФАЛЬШИВКИ (23.10.2026). Фальшивка доходит до коробки при
       TTL >= g_hop_box. Дальше важно, ЧЬЯ она:
         — ЧИСТАЯ доживи до сервера (TTL >= g_hop_server) — тот примет её за
           данные соединения, и поток сломается: проход у неё ОТРЕЗОК;
         — С БИТОЙ СУММОЙ сервер отбросит сам, поэтому проход МОНОТОНЕН.
       Коробка, которая сумму сверяет, битую фальшивку не глотает вовсе
       (g_hop_takes_badsum = 0). Это физика пути, и сценарий «имя → строка
       ответов» её не выражает. */
    if (g_hop_box > 0 && p->ttl > 0) {
        g_poison_calls++;
        if (g_hop_flaky) {
            /* Невоспроизводимо: каждый второй зонд теряется. */
            return (g_hop_flaky++ % 2) ? 1 : 0;
        }
        if (p->badsum) {
            if (!g_hop_takes_badsum) { return 0; }
            return p->ttl >= g_hop_box ? 1 : 0;
        }
        return (p->ttl >= g_hop_box && p->ttl < g_hop_server) ? 1 : 0;
    }
    if (g_composed_error && !strncmp(p->name, "СОБРАНО:", strlen("СОБРАНО:"))) {
        snprintf(err, errcap, "sendto: Operation not permitted");
        return -1;
    }
    g_poison_calls++;
    if (g_local_error_once && strcmp(g_local_error_once, p->name) == 0) {
        g_local_error_once = NULL;
        snprintf(err, errcap, "sendto: Operation not permitted");
        return -1;
    }
    for (i = 0; g_script && g_script[i].name; i++) {
        if (strcmp(g_script[i].name, p->name) == 0) { pat = g_script[i].pat; break; }
    }
    rc = pat_rc(pat, next_rep());
    if (rc < 0) { snprintf(err, errcap, "sendto: Operation not permitted"); }
    return rc;
}

int fake_tlsrec(const uint8_t *ip, uint8_t family, uint16_t port,
                const d2k_trigger *tr, size_t cut, int timeout_ms, uint32_t mark,
                const d2k_detect_stop *cancel, char *err, size_t errcap)
{
    const char *pat = g_default;
    int i, rc;
    (void)ip; (void)family; (void)port; (void)tr; (void)cut;
    (void)timeout_ms; (void)mark; (void)cancel;
    g_poison_calls++;
    for (i = 0; g_script && g_script[i].name; i++) {
        if (strcmp(g_script[i].name, "tlsrec") == 0) { pat = g_script[i].pat; break; }
    }
    rc = pat_rc(pat, next_rep());
    if (rc < 0) { snprintf(err, errcap, "TLS record question: send refused"); }
    return rc;
}

/* Вопрос «принимает ли адрес данные вообще» (задача 54). Петля ядра
 * подтверждает любой байт мгновенно, поэтому тишину адреса на ней не
 * изобразить — ответ подменён сценарием: '+' байт подтверждён, '-' тишина,
 * 'e' локальная ошибка, 'u' подтверждение на платформе не наблюдается. */
static const char *g_ack_pat = "+";
static int g_ack_calls;

int fake_data_ack(const char *host, const char *port, const d2k_opts *opt,
                  char *err, size_t errcap)
{
    size_t n = strlen(g_ack_pat);
    char c = g_ack_pat[(size_t)g_ack_calls < n ? (size_t)g_ack_calls : n - 1];
    (void)host; (void)port; (void)opt;
    g_ack_calls++;
    if (c == 'e') { snprintf(err, errcap, "dial tcp: i/o timeout"); return -1; }
    if (c == 'u') { snprintf(err, errcap, "подтверждение не наблюдается"); return -2; }
    return c == '+' ? 1 : 0;
}

/* --- коробка на петле ---------------------------------------------------- */
static const char CTL[] = "BENIGN-CONTROL-PAYLOAD";
static const char *g_ctl_pat = "+"; /* ответ на контрольную нагрузку по вызовам */
static int g_ctl_calls;
static int g_srv_fd, g_silent, g_timeout_seed, g_healthy;
static int g_budget_ms; /* срок одного замера; 0 — по умолчанию (60 с) */
static void *quiet_connection(void *arg) {
    struct timespec pause={0,450000000};
    nanosleep(&pause,NULL);
    close((int)(intptr_t)arg);
    return NULL;
}

static void *srv_thread(void *arg)
{
    (void)arg;
    for (;;) {
        uint8_t buf[256];
        ssize_t n;
        int c = accept(g_srv_fd, NULL, NULL);
        if (c < 0) { return NULL; }
        n = recv(c, buf, sizeof buf, 0);
        if (g_healthy && n > 0) { (void)send(c, "OK", 2, 0); close(c); continue; }
        if (n == (ssize_t)(sizeof(CTL) - 1) && memcmp(buf, CTL, (size_t)n) == 0 &&
            pat_rc(g_ctl_pat, g_ctl_calls++) > 0) {
            (void)send(c, "OK", 2, 0);
        }
        if(g_silent && !(n==(ssize_t)(sizeof CTL-1) && !memcmp(buf,CTL,(size_t)n))) {
            pthread_t th; pthread_create(&th,NULL,quiet_connection,(void *)(intptr_t)c);
            pthread_detach(th);
        } else close(c); /* baseline scenarios use immediate close */
    }
}

static char g_addr[64];

static void srv_start(void)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    pthread_t th;
    int one = 1;
    g_srv_fd = socket(AF_INET, SOCK_STREAM, 0);
    (void)setsockopt(g_srv_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(0x7f000001u);
    if (bind(g_srv_fd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(g_srv_fd, 64) != 0 ||
        getsockname(g_srv_fd, (struct sockaddr *)&sa, &sl) != 0) {
        printf("стенд не поднялся\n");
        exit(1);
    }
    snprintf(g_addr, sizeof g_addr, "127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));
    pthread_create(&th, NULL, srv_thread, NULL);
    pthread_detach(th);
}

/* --- прогон -------------------------------------------------------------- */
static const char PAY[] = "WA\x06\x03SIGNATURE-AND-THEN-SOME-PAYLOAD-BYTES";

typedef struct {
    const char       *name;
    const script_ent *script;
    const char       *dflt;
    const char       *selftest;
    const char       *ctl;
    int               vouched;
    const char       *ack;
    int               white;   /* 1 — задать opt.white (белое имя сети приманкой) */
    const d2k_box_props *known; /* знание о коробке из каталога; NULL — нет */
    const char       *skip;    /* имя приёма, который опрос НЕ предлагает; NULL — нет */
    int               no_ts;   /* 1 — клиент триггера метку времени НЕ предлагает */
} scenario;

/* Фильтр находок, как plannable_hit в bridge.c: NULL — берётся любая. */
static int (*g_accept)(const d2k_poison *p, void *ctx);

/* Move the classifier's existing monotonic test clock at completed question
 * boundaries. No slow external peer or wall-clock sleeps in #90 / #102. */
static const char *expire_at;
static int clock_gate, expired_questions;
static void timed_observation(void *ctx, const d2k_obs *o)
{
    (void)ctx;
    const char *q = o->probe;
    if (clock_gate) {
        if (!strcmp(q, "whole")) d2k_clock_offset_ms += 18000;
        else if (!strcmp(q, "split")) d2k_clock_offset_ms += 19000;
        else if (!strcmp(q, "response-gate")) d2k_clock_offset_ms += 9000;
        else if (!strcmp(q, "control")) d2k_clock_offset_ms += 18000;
        else if (!strcmp(q, "neutral-ack")) d2k_clock_offset_ms += 100;
        else if (!strcmp(q, "свойство:плотная серия")) d2k_clock_offset_ms += 43000;
    }
    if (expire_at && !strncmp(q, expire_at, strlen(expire_at))) {
        expired_questions++;
        d2k_clock_offset_ms += 61000;
    }
}

static void run(const scenario *s, d2k_result *res)
{
    d2k_opts opt;
    d2k_trigger t;
    memset(&opt, 0, sizeof opt);
    opt.joint_budget_ms = g_budget_ms;
    if (clock_gate || expire_at) {
        opt.preflight_auto = clock_gate;
        opt.on_obs = timed_observation;
    }
    opt.allow_loopback = 1;
    opt.run_cache = g_run_cache;
    if (g_checkpoint_stop_enabled) {
        opt.cancel.fn = checkpoint_cancel;
        opt.on_obs = checkpoint_observed;
    }
    opt.repeats = 3;
    opt.timeout_ms = 400;
    opt.write_gap_ms = 2;
    opt.long_gap_ms = 10;
    opt.control_vouched = s->vouched;
    if(g_timeout_seed) {
        opt.seed_whole=1; opt.seed_repeats=3; opt.seed_fail=3;
        snprintf(opt.seed_err,sizeof opt.seed_err,"dial tcp 127.0.0.1:443: i/o timeout");
    }
    opt.accept = g_accept;
    memset(&opt.control, 0, sizeof opt.control);
    snprintf(opt.control.name, sizeof opt.control.name, "control");
    memcpy(opt.control.payload, CTL, sizeof(CTL) - 1);
    opt.control.len = sizeof(CTL) - 1;
    opt.control.accept = D2K_ACCEPT_ANY;
    memset(&opt.known, 0, sizeof opt.known);
    if (s->known) { opt.known = *s->known; }
    if (s->skip) { snprintf(opt.skip[opt.nskip++], sizeof opt.skip[0], "%s", s->skip); }
    memset(&opt.white, 0, sizeof opt.white);
    if (s->white) {
        /* Белое имя сети приманкой: содержимое для стенда неважно (fake_poison
           его игнорирует), важно, что len>=2 — иначе вопрос пропускается. */
        static const uint8_t wrec[] = {0x16, 0x03, 0x01, 0x00, 0x05, 1, 0, 0, 1, 0};
        memcpy(opt.white.payload, wrec, sizeof wrec);
        opt.white.len = sizeof wrec;
        opt.white.accept = D2K_ACCEPT_TLSRECORD;
        snprintf(opt.white.name, sizeof opt.white.name, "white");
    }
    memset(&t, 0, sizeof t);
    /* Набор опций TCP клиента (замысел 2026-10-23, п. 5.1): известный пустой
       набор — клиент без метки времени. */
    t.client_tcp_known = s->no_ts;
    t.client_tcp_options_len = 0;
    snprintf(t.name, sizeof t.name, "test");
    memcpy(t.payload, PAY, sizeof(PAY) - 1);
    t.len = sizeof(PAY) - 1;
    t.accept = D2K_ACCEPT_ANY;
    if (clock_gate) {
        char err[100];
        CHECK(!d2k_trigger_tls("gate.example", 1, &t, err, sizeof err), "timed TLS fixture");
    }

    g_script = s->script;
    g_default = s->dflt ? s->dflt : "-";
    g_selftest = s->selftest ? s->selftest : "+";
    g_ctl_pat = s->ctl ? s->ctl : "+";
    g_ctl_calls = 0;
    g_ack_pat = s->ack ? s->ack : "+";
    g_ack_calls = 0;
    g_res = res;
    g_ask = -1;
    g_hs_calls = 0;
    g_poison_calls = 0;
    d2k_classify_run(g_addr, &t, &opt, res);
}

/* Подпись исхода: всё, что уходит наружу, кроме числа зондов и трассы. */
static void sig(const d2k_result *r, char *out, size_t cap)
{
    const d2k_dprops *p = &r->props;
    /* Подпись для сравнения исходов: обрезка по буферу допустима. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-truncation"
#endif
    snprintf(out, cap, "%s|%s|%s|%s|%d%d%d%d%d%d%d|%d|u%d|f%d|%s",
             d2k_verdict_name(r->verdict), r->path, r->has_hit ? r->hit.name : "-",
             r->strategy, p->reassembles, p->parses_l7, p->validates_checksum,
             p->tolerates_reorder, p->tolerates_left_overlap, p->counts_duplicates,
             p->inspects_syn, p->hop_ttl, r->raw_usable, r->raw_selftest_failed, r->reason);
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC diagnostic pop
#endif
}

static void dump(const d2k_result *r)
{
    int i;
    for (i = 0; i < r->ntrace; i++) {
        printf("    %-40s прошло=%d не прошло=%d %s\n", r->trace[i].probe, r->trace[i].pass,
               r->trace[i].fail, r->trace[i].err);
    }
}

/* Сценарии. Имена гипотез перебора берутся из списка по номеру ниже. */
static const script_ent S_YOUTUBE[] = {
    {"seqovl-1", "-"}, {"disorder", "+"}, {NULL, NULL}};
static script_ent S_RUTRACKER[] = {{NULL, "+"}, {NULL, NULL}};
static script_ent S_FLAKY[] = {
    {"seqovl-1", "+-"}, {"disorder", "-+"}, {"badsum", "++-"},
    {NULL, "++-"}, {NULL, "+"}, {NULL, NULL}};
static const script_ent S_PROPHIT_L7[] = {{"badsum+hello", "+"}, {NULL, NULL}};

static scenario SC[] = {
    {"youtube", S_YOUTUBE, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    {"rutracker", S_RUTRACKER, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    {"flaky", S_FLAKY, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    {"prop-l7", S_PROPHIT_L7, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    {"none-pass", NULL, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    {"selftest-fail", NULL, "-", "e", NULL, 0, NULL, 0, NULL, NULL, 0},
    {"selftest-late", S_YOUTUBE, NULL, "-e+", NULL, 0, NULL, 0, NULL, NULL, 0},
    {"ctl-late", S_YOUTUBE, NULL, NULL, "-+", 0, NULL, 0, NULL, NULL, 0},
    {"ctl-dead", NULL, "-", NULL, "-", 0, NULL, 0, NULL, NULL, 0},
    {"ctl-dead-vouched", NULL, "-", NULL, "-", 1, NULL, 0, NULL, NULL, 0},
    {"ctl-dead-hit", S_YOUTUBE, NULL, NULL, "-", 1, NULL, 0, NULL, NULL, 0},
    {"errors", NULL, "e", NULL, NULL, 0, NULL, 0, NULL, NULL, 0},
    /* Задача 54 (поле 04.10, cdn.cookielaw.org, 104.18.86.0/24): рукопожатие
     * проходит, а сервер не подтверждает ни одного байта данных — ни
     * приветствия, ни контроля, ни одного нейтрального байта. */
    {"addr-silent", NULL, "-", NULL, "-", 0, "-", 0, NULL, NULL, 0},
    {"addr-silent-late", NULL, "-", NULL, "-", 0, "-+", 0, NULL, NULL, 0},
    {"addr-ack-unseen", NULL, "-", NULL, "-", 0, "u", 0, NULL, NULL, 0},
    {"addr-ack-err", NULL, "-", NULL, "-", 0, "e", 0, NULL, NULL, 0},
};
#define NSC ((int)(sizeof SC / sizeof SC[0]))

static void bind_list_names(void)
{
    int n;
    const d2k_poison *l = d2k_poisons(&n);
    /* rutracker: сорок первая гипотеза перебора срабатывает. */
    S_RUTRACKER[0].name = l[40].name;
    /* flaky: 2 из 3 на одной, единогласие на следующей. */
    S_FLAKY[3].name = l[10].name;
    S_FLAKY[4].name = l[11].name;
}

/* Подписи СНЯТЫ с кода до правки (все повторы на каждом вопросе), прогон
 * с чистым процессом. before — сколько зондов стоил тот прогон; сколько
 * обязан стоить теперь — в after_count. */
typedef struct { const char *name; int before; const char *sig; } golden;
static const golden GOLD[] = {
{"youtube", 18, "poisonable|свойство|disorder|--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld|0001000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «disorder», сервер выбрасывает"},
{"rutracker", 156, "poisonable|перебор|seqovl-16|--lua-desync=multisplit:payload=tls_client_hello:dir=out:pos=1:seqovl=16|0002100|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «seqovl-16», сервер выбрасывает"},
{"flaky", 69, "poisonable|свойство|disorder|--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld|0001000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «disorder», сервер выбрасывает"},
{"prop-l7", 24, "poisonable|свойство|badsum+hello|--lua-desync=fake:payload=tls_client_hello:dir=out:blob=fake_default_tls:tls_mod=rnd,dupsid,sni=www.google.com:badsum|0210000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «badsum+hello», сервер выбрасывает"},
{"none-pass", 297, "opaque||-||0002200|0|u1|f0|разрез не помогает, контроль проходит, отравить буфер не удалось — содержимое важно, но чем брать, зондами не нашли"},
{"selftest-fail", 12, "opaque||-||0000000|0|u0|f1|разрез не помогает, контроль проходит; сырые зонды НЕ РАБОТАЮТ (самопроверка не прошла) — про отравление вывода нет"},
{"selftest-late", 18, "poisonable|свойство|disorder|--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld|0001000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «disorder», сервер выбрасывает"},
{"ctl-late", 18, "poisonable|свойство|disorder|--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld|0001000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «disorder», сервер выбрасывает"},
{"ctl-dead", 297, "inconclusive||-||0002200|0|u1|f0|контроль не ответил и отравить не удалось: базы нет, отличить блок по адресу от нехватки гипотез нельзя"},
{"ctl-dead-vouched", 297, "address||-||0002200|0|u1|f0|молчит и контроль на имени, за которое ручается оператор, и ни одна гипотеза не сработала — похоже на блок по адресу"},
{"ctl-dead-hit", 18, "poisonable|свойство|disorder|--lua-desync=multidisorder:payload=tls_client_hello:dir=out:pos=1,midsld|0001000|0|u1|f0|поток пересобирается, но буфер травится: коробка глотает «disorder», сервер выбрасывает"},
{"errors", 297, "opaque||-||0002200|0|u1|f0|разрез не помогает, контроль проходит, отравить буфер не удалось — содержимое важно, но чем брать, зондами не нашли"},
/* Задача 54: снято не с кода до правки — нового вопроса там не было. Тишина
 * адреса — свой вердикт; остальные три обязаны совпасть с ctl-dead. */
{"addr-silent", 0, "address||-||0000000|0|u0|f0|рукопожатие проходит, но сервер не подтвердил ни одного нейтрального байта (0 из 3): данные к адресу режутся целиком, содержимое ни при чём — обходить содержимым нечего"},
{"addr-silent-late", 297, "inconclusive||-||0002200|0|u1|f0|контроль не ответил и отравить не удалось: базы нет, отличить блок по адресу от нехватки гипотез нельзя"},
{"addr-ack-unseen", 297, "inconclusive||-||0002200|0|u1|f0|контроль не ответил и отравить не удалось: базы нет, отличить блок по адресу от нехватки гипотез нельзя"},
{"addr-ack-err", 297, "inconclusive||-||0002200|0|u1|f0|контроль не ответил и отравить не удалось: базы нет, отличить блок по адресу от нехватки гипотез нельзя"},
};

static int after_count(const char *name)
{
    /* Полный перебор — на 3 зонда дешевле (задача 49): три точных дубля
       донора (badsum-x2-g20, badsum-x2-g80, badsum-x7-g0) больше не
       спрашиваются второй раз.
       §0.1 ТЗ (07.10.2026): ещё четыре вопроса о свойствах — сверка MD5,
       окно seq, метка времени, плотная серия — задаются после шести прежних
       и, как они, до первого прохода. Где свойство не нашло приём, это +4
       зонда (перекрытие до конца имени у приветствия без SNI не задаётся).
       План 09.10.2026: перебор не спрашивает второй раз девять гипотез, на
       которые вопрос о свойствах уже получил ответ сети (−8…−11 зондов там,
       где свойство не нашло приём; при локальных ошибках — без изменений).
       Порядок 10.10: syndata последний. Для этих сценариев число зондов
       неизменно: находки раньше прежнего места SYN либо все вопросы заданы.
       Снижение на один для MD5/seq/TS проверяется в test_props_fields. */
    /* 14.10.2026: вопрос о свойствах отвечает БОЛЬШИНСТВОМ (props.c,
       d2k_prop_majority): промах стоит два зонда вместо одного, проход —
       два вместо трёх; «flaky» (приём через раз) берётся вопросом, а не
       перебором. */
    /* 23.10.2026: вопросы «TTL по пути» (ip_autottl) и «метка первой в
       опциях» (tcp_ts_up) добавлялись в конец списка и СНЯТЫ прогоном
       `ttl-ae30825-1` того же дня: ни одного исполнения, +4 зонда у целей,
       доходящих до конца списка. Числа ниже — те же, что до их появления.
       Механизм остался в языке плана, см. test_unreachable_axes_not_asked. */
    /* ЧИСЛА ПЕРЕСНЯТЫ 23.10.2026, когда девятнадцать гипотез TTL ушли из
     * запасного перебора, а расстояние до коробки стало измеряться делением
     * отрезка (d2k_hop_search). ПОДПИСИ ИСХОДОВ НЕ ИЗМЕНИЛИСЬ ни в одном
     * сценарии — вердикт, путь, находка, стратегия и вектор те же, менялась
     * только цена. Цена разошлась в две стороны, и это ожидаемо: там, где
     * коробку фальшивкой не взять, ушли девятнадцать заведомо промахивающихся
     * гипотез (errors 104 -> 86, none-pass 105 -> 98); там, где TTL коробку
     * берёт, прибавилось измерение САМОГО расстояния (rutracker 64 -> 77).
     * Ещё один зонд на сценарий — развилка «глотает ли коробка битую сумму»:
     * её проход делает проход по TTL монотонным и снимает лестницу целиком,
     * и один зонд за это платится там, где коробку не взять ничем.
     *
     * И ещё один-два зонда — вопрос о срочном байте, добавленный по
     * гистограмме: им взято 111 целей из 124 попаданий запасного перебора,
     * и раньше за них платил перебор целиком, а не один вопрос.
     * Прибавка платится один раз на коробку: её запись каталога хранит число,
     * и следующей цели той же коробки поиск не нужен вовсе. */
    /* No speculative two-probe composite after an isolated success. */
    /* MD5_TS remains a distinct question; full ladder misses add TTL 40 and 20. */
    static const struct { const char *n; int a; } A[] = {
        {"youtube", 12}, {"rutracker", 86}, {"flaky", 14}, {"prop-l7", 18},
        {"none-pass", 116}, {"selftest-fail", 10}, {"selftest-late", 14},
        {"ctl-late", 13}, {"ctl-dead", 119}, {"ctl-dead-vouched", 119},
        {"ctl-dead-hit", 15}, {"errors", 100},
        /* Задача 54: молчащий контроль добавляет ОДИН вопрос — нейтральный
         * байт; подтверждённый с первого раза, он стоит один зонд. Молчание
         * адреса стоит три (единогласие) и снимает весь перебор отравлений.
         * Цена выросла на три отвеченных новых вопроса 14.12.2026 (разрез +2,
         * сдвиг seq, фальшивка без ACK): по два зонда на промах большинством. */
        {"addr-silent", 12}, {"addr-silent-late", 120},
        {"addr-ack-unseen", 118}, {"addr-ack-err", 119}};
    size_t i;
    for (i = 0; i < sizeof A / sizeof A[0]; i++) {
        if (strcmp(A[i].n, name) == 0) { return A[i].a; }
    }
    return -1;
}

static const scenario *find_sc(const char *name)
{
    int i;
    for (i = 0; i < NSC; i++) {
        if (strcmp(SC[i].name, name) == 0) { return &SC[i]; }
    }
    return NULL;
}

static const golden *find_gold(const char *name)
{
    size_t i;
    for (i = 0; i < sizeof GOLD / sizeof GOLD[0]; i++) {
        if (strcmp(GOLD[i].name, name) == 0) { return &GOLD[i]; }
    }
    return NULL;
}

/* Чистый процесс: кэша самопроверки нет, счёт ошибок пуст. */
static void fresh_process(void)
{
    pthread_mutex_lock(&g_selftest_mu);
    memset(g_selftest_ok, 0, sizeof g_selftest_ok);
    memset(g_selftest_at, 0, sizeof g_selftest_at);
    memset(g_raw_err_streak, 0, sizeof g_raw_err_streak);
    pthread_mutex_unlock(&g_selftest_mu);
}

static const d2k_obs *find_obs(const d2k_result *r, const char *probe)
{
    int i;
    for (i = 0; i < r->ntrace; i++) {
        if (strcmp(r->trace[i].probe, probe) == 0) { return &r->trace[i]; }
    }
    return NULL;
}

/* Трасса честна: сумма pass+fail по строкам = число сделанных зондов. */
static int trace_probes(const d2k_result *r)
{
    int i, n = 0;
    for (i = 0; i < r->ntrace; i++) { n += r->trace[i].pass + r->trace[i].fail; }
    return n;
}

static void test_equivalence(void)
{
    int i;
    printf("до/после: одинаковые ответы — одинаковый исход\n");
    for (i = 0; i < NSC; i++) {
        const golden *g = find_gold(SC[i].name);
        d2k_result r;
        char s[1400];
        fresh_process();
        run(&SC[i], &r);
        sig(&r, s, sizeof s);
        if (!strcmp(SC[i].name,"youtube") || !strcmp(SC[i].name,"prop-l7"))
            CHECK(!find_obs(&r,"свойство:составной по измеренной коробке"),
                  "composite without measured prerequisites");
        CHECK(g && strcmp(s, g->sig) == 0, "%s: исход разошёлся\n    было  %s\n    стало %s",
              SC[i].name, g ? g->sig : "?", s);
        CHECK(r.probes == after_count(SC[i].name), "%s: зондов %d, ждали %d (было %d)",
              SC[i].name, r.probes, after_count(SC[i].name), g ? g->before : -1);
        CHECK(trace_probes(&r) == r.probes, "%s: трасса показывает %d зондов, сделано %d",
              SC[i].name, trace_probes(&r), r.probes);
        printf("  %-18s зондов %3d -> %3d\n", SC[i].name, g ? g->before : -1, r.probes);
        if (getenv("DUMP")) { dump(&r); }
    }
}

static void test_counts_per_question(void)
{
    d2k_result r;
    const d2k_obs *o;
    printf("повторы по вопросам\n");
    fresh_process();
    run(find_sc("youtube"), &r);
    o = find_obs(&r, "control");
    CHECK(o && o->pass == 1 && o->fail == 0, "(a) контроль: ждали 1 зонд до первого прохода");
    o = find_obs(&r, "raw-selftest");
    CHECK(o && o->pass == 1 && o->fail == 0, "самопроверка: ждали 1 зонд до первого успеха");
    o = find_obs(&r, "свойство:перекрытие слева");
    CHECK(o && o->pass == 0 && o->fail == 2, "(b) промах: два провала из трёх решают «нет»");
    o = find_obs(&r, "свойство:порядок сегментов");
    CHECK(o && o->pass == 2 && o->fail == 0, "(c) проход: два прохода из трёх решают «да»");
    o = find_obs(&r, "whole");
    CHECK(o && o->pass + o->fail == 3, "база: все повторы");
    o = find_obs(&r, "split");
    CHECK(o && o->pass + o->fail == 3, "разрез: все повторы");
    fresh_process();
    run(find_sc("ctl-dead"), &r);
    o = find_obs(&r, "control");
    CHECK(o && o->pass == 0 && o->fail == 3, "контроль без прохода: все 3 повтора");
}

/* Поля подделки, которые прежде узнавал только перебор (§0.1 ТЗ, 07.10.2026).
 * Выразимые вопросы идут перед syndata и до первого прохода: каждый
 * ответ записывается в вектор только по проходу. */
static const script_ent S_FIELD_MD5[] = {{"md5", "+"}, {NULL, NULL}};
static const script_ent S_FIELD_SEQ[] = {{"seq-out-of-window", "+"}, {NULL, NULL}};
static const script_ent S_FIELD_TS[]  = {{"ts", "+"}, {NULL, NULL}};
static void test_syndata_last(void)
{
    /* Число берётся из той же константы, что и массив в props.c, через
       prop_probes: иначе список и тест расходятся молча. Вопросов 13: двенадцать прежних плюс срочный байт (23.10.2026,
       111 целей из 124 попаданий запасного перебора по гистограмме) —
       оси `ip_autottl` и `tcp_ts_up` сняты полем 23.10.2026, см.
       test_unreachable_axes_not_asked. */
    prop_probe pp[PROP_QUESTIONS];
    int n = prop_probes(pp, PROP_QUESTIONS);
    CHECK(n == 23 && pp[n - 1].p.syn_data,
          "syndata должен быть последним вопросом о свойствах");
    for (int i = 0; i < n - 1; i++) {
        CHECK(!pp[i].p.syn_data, "syndata перед выразимыми вопросами");
    }
    /* Вопрос «приветствие под меткой» — после «плотной серии» (поле 10.10.2026);
       затем новые замеры приёмов 14.12.2026, все до syndata. */
    int white_at = -1, dense_at = -1, new_at = -1;
    for (int i = 0; i < n; i++) {
        if (pp[i].p.tcp_ts && pp[i].p.decoy_hello) { white_at = i; }
        if (!strcmp(pp[i].p.name, "badsum-x7")) { dense_at = i; }
        if (!strcmp(pp[i].p.name, "split-2")) { new_at = i; }
    }
    CHECK(white_at >= 0 && white_at < n - 2,
          "«приветствие под меткой» не перед новыми замерами (перед syndata)");
    CHECK(new_at == white_at + 1 && !strcmp(pp[n - 2].p.name, "fake-tlsmod-dupsid"),
          "новые замеры не после «приветствия под меткой» или не перед syndata");
    CHECK(dense_at >= 0 && dense_at < white_at,
          "«приветствие под меткой» не после «плотной серии»");
}

/* СОСТАВНОЙ ВОПРОС СЕМЕЙСТВА C «ECH-приветствие под меткой времени» (поле
   10.10.2026, уточнение владельца по ECH). Цель C-сигнатуры (рукопожатие 0/3,
   «решает содержимое») берётся ЗАМЕРОМ: при промахе «метки времени» составной
   приём проходит — коробка приняла пакет со старой меткой И разобрала фальшивое
   ECH-приветствие (validates_timestamps=нет, parses_l7=да). Находка — не огрызок
   на одну копию без разреза, а ВСЁ ПРОИЗВЕДЕНИЕ множителей рабочего плана
   plan-680fbe00: серия ×8 и разрез настоящего приветствия +2. Путь — «свойство»,
   НЕ перебор. Без ECH-приманки вопрос не задаётся.

   ПАДАЕТ НА main ДО ПРАВКИ: там вопрос слал одну копию без разреза (repeats=1,
   split_pos=0), и этот же приём не собирал семейство C — цель уходила в перебор
   (путь «перебор»/RX-лестница), а не бралась замером. */
static void test_white_ts(void)
{
    static const script_ent s_white[] = {
        {"ts", "-"}, {"white-hello-ts", "+"}, {NULL, NULL}};
    scenario sc = {"white-ts", s_white, "-", NULL, NULL, 0, NULL, 1, NULL, NULL, 0};
    d2k_result r;
    memset(&r, 0, sizeof r);
    run(&sc, &r);
    CHECK(r.has_hit && !strcmp(r.hit.name, "white-hello-ts"),
          "составной вопрос семейства C не стал находкой");
    CHECK(!strcmp(r.path, "свойство"), "путь находки «%s», ждали «свойство» (не перебор)", r.path);
    CHECK(r.props.validates_timestamps == D2K_TRI_FALSE,
          "проход составного вопроса не записал «метку не сверяет»");
    CHECK(r.props.parses_l7 == D2K_TRI_TRUE,
          "проход составного вопроса не записал «разбирает L7»");
    /* Находка несёт ВЕСЬ механизм семейства C, а не одиночную копию без разреза. */
    CHECK(r.hit.tcp_ts && r.hit.decoy_hello,
          "находка семейства C без метки времени или без фальшивого приветствия");
    CHECK(r.hit.repeats == 8, "находка семейства C без серии ×8 (repeats=%d)", r.hit.repeats);
    CHECK(r.hit.split_pos == 2, "находка семейства C без разреза +2 (split_pos=%d)", r.hit.split_pos);
    CHECK(find_obs(&r, "свойство:ECH-приветствие под меткой") != NULL,
          "составной вопрос семейства C не задан при наличии ECH-приманки");

    /* A timed-out earlier dial is not an answer to the content question.
       Fresh whole/split connections stay open silently after the trigger;
       control replies, and the exact measured C product must still win. */
    g_silent=1; g_timeout_seed=1;
    run(&sc,&r);
    CHECK(r.has_hit && !strcmp(r.hit.name,"white-hello-ts") && !strcmp(r.path,"свойство"),
          "timeout seed prevented fresh silent-trigger/control/C measurement");
    const d2k_obs *whole=find_obs(&r,"whole");
    CHECK(whole && whole->fail==3 && !whole->err[0],"fresh post-trigger silence must replace transport error");
    g_silent=g_timeout_seed=0;

    /* ОПРОВЕРГНУТЫЙ ПРИЁМ НЕ ЗАКРЫВАЕТ ОПРОС (24.10.2026).
     *
     * Опрос кончается на первом прошедшем вопросе. Если план из этого приёма
     * применённый поток опроверг, спрашивать его заново нечего, а НЕЗАДАННЫЕ
     * вопросы остаются. Поле 24.10.2026, clubtone.net на выпуске 374a6df:
     * прошёл «разбор протокола», его план получил RST на всех трёх
     * испытаниях, и поиск взял 8 планов перебора (66 зондов, страница не
     * открылась) — хотя тот же вопрос «ECH-приветствие под меткой», который в
     * двух других кругах давал рабочий план, задан не был.
     *
     * Здесь проходят ОБА приёма. Без списка «не пробовать» находкой станет
     * ранний; с ним опрос обязан дойти до позднего. */
    static const script_ent s_two[] = {
        {"ts", "-"}, {"badsum+hello", "+"}, {"white-hello-ts", "+"}, {NULL, NULL}};
    scenario sc2 = {"white-ts-two", s_two, "-", NULL, NULL, 0, NULL, 1, NULL, NULL, 0};
    memset(&r, 0, sizeof r);
    run(&sc2, &r);
    CHECK(r.has_hit && !strcmp(r.hit.name, "badsum+hello"),
          "без списка «не пробовать» опрос взял не первый прошедший приём, а «%s»",
          r.has_hit ? r.hit.name : "-");
    scenario sc3 = {"white-ts-skip", s_two, "-", NULL, NULL, 0, NULL, 1, NULL, "badsum+hello", 0};
    memset(&r, 0, sizeof r);
    run(&sc3, &r);
    CHECK(r.has_hit && !strcmp(r.hit.name, "white-hello-ts"),
          "опрос не дошёл до следующего прошедшего приёма: находка «%s»",
          r.has_hit ? r.hit.name : "-");
    CHECK(!strcmp(r.path, "свойство"),
          "продолжение опроса записало путь «%s», а не «свойство»", r.path);
    CHECK(find_obs(&r, "свойство:разбор протокола") == NULL,
          "опровергнутый приём всё равно задан зондом — продолжение платит за известное");

    /* Без ECH-приманки вопрос пропускается: та же раскладка, white=0. */
    scenario sc0 = {"white-ts-none", s_white, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    memset(&r, 0, sizeof r);
    run(&sc0, &r);
    CHECK(find_obs(&r, "свойство:ECH-приветствие под меткой") == NULL,
          "составной вопрос семейства C задан без ECH-приманки");
    CHECK(!(r.has_hit && !strcmp(r.hit.name, "white-hello-ts")),
          "без ECH-приманки приём семейства C всё равно найден");
}

static const script_ent S_FIELD_SYN[] = {{"syndata", "+"}, {NULL, NULL}};
static void test_syndata_after_misses(void)
{
    static const scenario syn = {"props-syn-last", S_FIELD_SYN, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    fresh_process();
    run(&syn, &r);
    CHECK(r.has_hit && r.hit.syn_data, "последний вопрос syndata не задан");
    /* Фикстура без имени: одиннадцать вопросов (с 23.10 добавился срочный
     * байт), десять промахов по два зонда под правилом большинства и два
     * прошедших повтора syndata, плюс восемь зондов базы и самопроверки. */
    CHECK(r.probes == 36, "syndata: зондов %d, ждали 36", r.probes);
    CHECK(r.nanswered == 14 && r.answered[r.nanswered - 1].syn_data,
          "syndata не последний отвеченный вопрос (%d)", r.nanswered);
    CHECK(r.props.inspects_syn == D2K_TRI_FALSE, "ответ SYN не записан");
}

/* ОСИ, КОТОРЫЕ ПОЛЕ ПРИЗНАЛО НЕДОСТИЖИМЫМИ, НЕ СПРАШИВАЮТСЯ.
 *
 * Прогон 23.10.2026 `ttl-ae30825-1` (t0 15:30:40) со сборкой
 * `lab-1023-ttlaxis-ae30825`: 12 провалов контроля из 56 против 10 у выпуска,
 * и НИ ОДНОГО исполнения новых осей — в журнале раунда ноль упоминаний
 * «TTL по пути», «метка первой», `autottl`, `ts-up`. Все находки пути
 * «свойство» в раунде — `seqovl-1`, ПЕРВЫЙ вопрос списка; до восьмого
 * (о метке) замер не дошёл ни на одной из 22 целей, значит и до девятого с
 * десятым тоже.
 *
 * Значит вопросы в КОНЦЕ списка на этой линии стоят 2–4 зонда у целей,
 * доходящих до конца, и не дают ответа. «Лишние зонды убирать по причине»
 * (решение владельца) — причина измерена, зонды снимаются.
 *
 * Снимается ВОПРОС, а не механизм: `ip_autottl` остаётся записью языка плана
 * (REC_AUTOTTL, minexec 13), исполняется датапатом и выбирается RX-лестницей
 * для клиента без метки времени — там он закрывает issue #7. `tcp_ts_up`
 * остаётся битом порчи. Вернуть вопрос можно, когда поле покажет цель,
 * доходящую до конца списка. */
static void test_unreachable_axes_not_asked(void)
{
    prop_probe pp[PROP_QUESTIONS];
    int n = prop_probes(pp, PROP_QUESTIONS);
    for (int i = 0; i < n; i++) {
        CHECK(strcmp(pp[i].p.name, "ts-up") != 0,
              "вопрос «метка первой» снят полем: не спрашивать");
        CHECK(strcmp(pp[i].p.name, "autottl") != 0,
              "вопрос «TTL по пути» снят полем: не спрашивать");
        CHECK(!pp[i].p.autottl, "порча autottl в вопросе о свойствах");
        CHECK(!pp[i].p.tcp_ts_up, "порча tcp_ts_up в вопросе о свойствах");
    }
}

static void test_props_fields(void)
{
    static const scenario md5 = {"props-md5", S_FIELD_MD5, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    static const scenario seq = {"props-seq", S_FIELD_SEQ, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    static const scenario ts  = {"props-ts", S_FIELD_TS, NULL, NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    printf("свойства: сверка полей подделки\n");
    fresh_process();
    run(&md5, &r);
    CHECK(r.props.validates_md5 == D2K_TRI_FALSE, "MD5: проход не записан");
    CHECK(r.has_hit && !strcmp(r.hit.name, "md5"), "MD5: приём не стал находкой");
    /* syndata stays last and unasked after these findings. Under the
     * majority rule each earlier miss costs two probes and the finding two.
     * С 23.10.2026 добавлен вопрос о срочном байте — он третий, и каждый из
     * этих трёх ответов теперь дороже на два зонда: MD5 22, seq 24, TS 26. */
    CHECK(r.probes == 22, "MD5: зондов %d, ждали 22", r.probes);
    CHECK(r.props.inspects_syn == D2K_TRI_UNSET, "SYN спросили до MD5");
    fresh_process();
    run(&seq, &r);
    CHECK(r.props.validates_seq_window == D2K_TRI_FALSE, "окно seq: проход не записан");
    CHECK(r.probes == 24, "seq: зондов %d, ждали 24", r.probes);
    CHECK(r.props.validates_md5 == D2K_TRI_UNSET, "MD5 записан без прохода");
    fresh_process();
    run(&ts, &r);
    CHECK(r.props.validates_timestamps == D2K_TRI_FALSE, "метка времени: проход не записан");
    CHECK(r.probes == 26, "TS: зондов %d, ждали 26", r.probes);
    CHECK(r.props.counts_duplicates == D2K_TRI_UNSET, "дубликаты записаны без прохода");
}

/* The real bridge still rejects syndata. This test additionally rejects
 * expressible MD5 through its explicit acceptance filter: a rejected hit
 * must not hide the later timestamp question. syndata is now last and is
 * never asked after a usable timestamp finding. */
static int no_syn_md5(const d2k_poison *p, void *ctx)
{
    (void)ctx;
    return !p->syn_data && !p->md5;
}
static const script_ent S_SYN_TS[] = {{"syndata", "+"}, {"md5", "+"}, {"ts", "+"}, {NULL, NULL}};
static void test_props_skip_unplannable(void)
{
    static const scenario sc = {"syn-ts", S_SYN_TS, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    printf("свойства: невыразимая находка не останавливает вопросы\n");
    fresh_process();
    g_accept = no_syn_md5;
    run(&sc, &r);
    g_accept = NULL;
    CHECK(r.has_hit && !strcmp(r.hit.name, "ts"), "находка — не метка времени (%s)",
          r.has_hit ? r.hit.name : "нет");
    CHECK(!strcmp(r.path, "свойство"), "путь «%s», ждали «свойство»", r.path);
    CHECK(r.props.inspects_syn == D2K_TRI_UNSET, "SYN спросили раньше выразимой находки");
    CHECK(r.props.validates_md5 == D2K_TRI_FALSE, "ответ о MD5 не записан");
    CHECK(r.props.validates_timestamps == D2K_TRI_FALSE, "ответ о метке времени не записан");
    CHECK(find_obs(&r, "poison:syndata") == NULL, "перебор переспросил отвеченный syndata");
}

/* Перебор не спрашивает второй раз то, на что вопрос о свойствах уже получил
 * ответ сети: при единогласии исход повтора тот же (как задача 49, решение
 * владельца 03.10). Локальная ошибка зонда — не ответ сети: такую гипотезу
 * перебор спрашивает. */
static const script_ent S_MD5_ERR[] = {{"md5", "e"}, {NULL, NULL}};
static void test_sweep_skips_answered(void)
{
    static const char *const dup[] = {
        "seqovl-1", "disorder", "badsum", "badsum+hello", "badsum-x2-g20",
        "syndata", "md5", "seq-out-of-window", "badsum-x7"};
    static const scenario err = {"md5-err", S_MD5_ERR, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    char nm[96];
    size_t i;
    printf("перебор: отвеченные свойства второй раз не спрашиваются\n");
    fresh_process();
    run(find_sc("none-pass"), &r);
    for (i = 0; i < sizeof dup / sizeof dup[0]; i++) {
        snprintf(nm, sizeof nm, "poison:%s", dup[i]);
        CHECK(find_obs(&r, nm) == NULL, "перебор повторил отвеченный вопрос «%s»", dup[i]);
    }
    CHECK(find_obs(&r, "poison:badsum-x2-g80") != NULL, "перебор пропустил неотвеченную гипотезу");
    fresh_process();
    run(&err, &r);
    CHECK(find_obs(&r, "poison:md5") != NULL, "локальная ошибка свойства сняла гипотезу с перебора");
}

/* ЗАДАЧА 54. Адрес, который после рукопожатия не принимает НИКАКИХ данных,
 * содержимым не обходится: десинк меняет то, как выглядят байты, но байты
 * всё равно должны дойти до сервера. Перебор девяноста гипотез по шесть
 * секунд тишины на каждой не укладывался в срок задачи (10 мин), замер
 * бросался без вердикта и через 10 мин начинался снова. */
static void test_address_silence(void)
{
    d2k_result r;
    const d2k_obs *o;
    printf("адрес не принимает данных\n");
    fresh_process();
    run(find_sc("addr-silent"), &r);
    CHECK(r.verdict == D2K_DV_ADDRESS, "вердикт %s, ждали address (%s)",
          d2k_verdict_name(r.verdict), r.reason);
    CHECK(strstr(r.reason, "нейтральн") != NULL, "причина не называет измерение: %s", r.reason);
    CHECK(r.strategy[0] == '\0', "для блока адреса предложена стратегия «%s»", r.strategy);
    CHECK(g_poison_calls == 0 && g_hs_calls == 0,
          "после доказанной тишины адреса шёл сырой перебор: отрав %d, самопроверок %d",
          g_poison_calls, g_hs_calls);
    o = find_obs(&r, "neutral-ack");
    CHECK(o && o->pass == 0 && o->fail == 3, "нейтральный байт: ждали 0 из 3 в трассе");

    /* Один подтверждённый байт — адрес данные принимает; дальше по-старому. */
    fresh_process();
    run(find_sc("addr-silent-late"), &r);
    CHECK(r.verdict == D2K_DV_INCONCLUSIVE, "подтверждённый байт: вердикт %s",
          d2k_verdict_name(r.verdict));
    CHECK(g_poison_calls > 0, "подтверждённый байт снял перебор");
    o = find_obs(&r, "neutral-ack");
    CHECK(o && o->pass == 1 && o->fail == 1, "нейтральный байт: ждали остановку на первом проходе");

    /* Не наблюдаемо или локальная ошибка — не свойство адреса. */
    fresh_process();
    run(find_sc("addr-ack-unseen"), &r);
    CHECK(r.verdict == D2K_DV_INCONCLUSIVE && g_poison_calls > 0,
          "ненаблюдаемое подтверждение выдано за тишину адреса: %s", d2k_verdict_name(r.verdict));
    fresh_process();
    run(find_sc("addr-ack-err"), &r);
    CHECK(r.verdict == D2K_DV_INCONCLUSIVE && g_poison_calls > 0,
          "локальная ошибка выдана за тишину адреса: %s", d2k_verdict_name(r.verdict));
}

static void test_selftest_cache(void)
{
    d2k_result r;
    char s[1400];
    const golden *g;
    printf("самопроверка сырого слоя: раз на процесс\n");

    /* (d) второй прогон в том же процессе самопроверку не повторяет. */
    fresh_process();
    run(find_sc("youtube"), &r);
    CHECK(g_hs_calls == 1, "первый прогон: самопроверок %d, ждали 1", g_hs_calls);
    run(find_sc("youtube"), &r);
    CHECK(g_hs_calls == 0, "второй прогон: самопроверок %d, ждали 0", g_hs_calls);
    CHECK(r.probes == 11, "второй прогон: зондов %d, ждали 11", r.probes);
    CHECK(find_obs(&r, "raw-selftest:кэш") != NULL, "трасса не говорит, что самопроверка из кэша");
    CHECK(find_obs(&r, "raw-selftest") == NULL, "в трассе зонд самопроверки, которого не было");
    CHECK(trace_probes(&r) == r.probes, "трасса показывает %d зондов, сделано %d",
          trace_probes(&r), r.probes);
    sig(&r, s, sizeof s);
    g = find_gold("youtube");
    CHECK(strcmp(s, g->sig) == 0, "исход из кэша разошёлся: %s", s);

    /* Подряд идущие локальные ошибки сырых зондов — самопроверка снова. */
    {
        d2k_result junk;
        memset(&junk, 0, sizeof junk);
        d2k_raw_note_rc(&junk, 4, -1);
        d2k_raw_note_rc(&junk, 4, -1);
        d2k_raw_note_rc(&junk, 4, -1);
    }
    run(find_sc("youtube"), &r);
    CHECK(g_hs_calls == 1, "после серии отказов: самопроверок %d, ждали 1", g_hs_calls);

    /* Удача сбрасывает счёт: две ошибки, удача, две ошибки — кэш жив. */
    {
        d2k_result junk;
        memset(&junk, 0, sizeof junk);
        d2k_raw_note_rc(&junk, 4, -1);
        d2k_raw_note_rc(&junk, 4, -1);
        d2k_raw_note_rc(&junk, 4, 0);
        d2k_raw_note_rc(&junk, 4, -1);
        d2k_raw_note_rc(&junk, 4, -1);
    }
    run(find_sc("youtube"), &r);
    CHECK(g_hs_calls == 0, "ошибки вперемешку с удачей: самопроверок %d, ждали 0", g_hs_calls);

    /* Кэш стареет. */
    pthread_mutex_lock(&g_selftest_mu);
    g_selftest_at[0] -= D2K_SELFTEST_TTL_MS + 1;
    pthread_mutex_unlock(&g_selftest_mu);
    run(find_sc("youtube"), &r);
    CHECK(g_hs_calls == 1, "кэш старше срока: самопроверок %d, ждали 1", g_hs_calls);

    /* Кэш есть, а сырой слой сломался: первые же отказы этого прогона
     * перепроверяют слой, и провал ведёт себя ровно как провал самопроверки. */
    {
        scenario broken = {"broken", NULL, "e", "e", NULL, 0, NULL, 0, NULL, NULL, 0};
        fresh_process();
        run(find_sc("youtube"), &r);
        run(&broken, &r);
        CHECK(g_hs_calls >= 1, "сломанный слой при кэше не перепроверен");
        sig(&r, s, sizeof s);
        g = find_gold("selftest-fail");
        CHECK(strcmp(s, g->sig) == 0, "сломанный слой при кэше:\n    ждали %s\n    стало %s",
              g->sig, s);
        CHECK(trace_probes(&r) == r.probes, "трасса показывает %d зондов, сделано %d",
              trace_probes(&r), r.probes);
        /* и следующий прогон снова мерит слой, а не верит кэшу */
        run(find_sc("youtube"), &r);
        CHECK(g_hs_calls == 1, "после провала перепроверки: самопроверок %d, ждали 1",
              g_hs_calls);
    }

    /* Кэш есть, сырые зонды отказывают, но слой исправен (цель не отвечает
     * сырому SYN): перепроверка проходит, исход тот же, что без кэша. */
    {
        fresh_process();
        run(find_sc("youtube"), &r);
        run(find_sc("errors"), &r);
        sig(&r, s, sizeof s);
        g = find_gold("errors");
        CHECK(strcmp(s, g->sig) == 0, "отказы при исправном слое:\n    ждали %s\n    стало %s",
              g->sig, s);
        CHECK(trace_probes(&r) == r.probes, "трасса показывает %d зондов, сделано %d",
              trace_probes(&r), r.probes);
    }
}

/* ЭТАП 25: ответ вопроса о свойстве из прежнего прогона ТОГО ЖЕ входа не
   переспрашивается: зондов нет, трасса несёт прежний счёт с пометкой seeded,
   свойство и находка применяются как измеренные. Чужое число повторов — не
   применяется. */
static void test_known_property_is_not_asked_again(void) {
    d2k_result r = {0}; d2k_opts opt = {0}; d2k_trigger tr = {0}; d2k_poison hit = {0};
    opt.repeats = 3; opt.white.len = 2;
    tr.len = 300; tr.sni_off = 100; tr.sni_len = 11;
    snprintf(opt.known_answers[0].label, sizeof opt.known_answers[0].label, "метка времени");
    opt.known_answers[0].pass = 3; opt.known_answers[0].fail = 0; opt.nknown = 1; opt.known_repeats = 3;
    g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
    int rc = d2k_run_properties((uint8_t[]){192,0,2,1}, 443, &tr, &opt, &r, &hit);
    CHECK(rc == 1 && hit.tcp_ts == 1, "известный ответ «метка времени 3/3» не стал находкой (rc=%d)", rc);
    int seeded = 0, ts_obs = -1;
    for (int i = 0; i < r.ntrace; i++) {
        if (strstr(r.trace[i].probe, "метка времени")) { ts_obs = i; }
        if (r.trace[i].seeded) seeded++;
    }
    CHECK(ts_obs >= 0 && r.trace[ts_obs].seeded && r.trace[ts_obs].pass == 3 && r.trace[ts_obs].fail == 0,
          "ответ из прежнего прогона не в трассе с пометкой и прежним счётом");
    CHECK(seeded == 1, "помечен не ровно один ответ");
    CHECK(r.probes == trace_probes(&r) - 3, "известный ответ стоил зондов (probes=%d, trace=%d)", r.probes, trace_probes(&r));
    /* Чужое число повторов — ответ не берётся, вопрос задаётся (промах стенда). */
    memset(&r, 0, sizeof r); memset(&hit, 0, sizeof hit);
    opt.known_repeats = 2;
    g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
    rc = d2k_run_properties((uint8_t[]){192,0,2,1}, 443, &tr, &opt, &r, &hit);
    seeded = 0; for (int i = 0; i < r.ntrace; i++) if (r.trace[i].seeded) seeded++;
    CHECK(rc == 0 && seeded == 0, "ответ с чужим числом повторов применён");
}

static void test_local_plan_error_is_not_a_property(void) {
    d2k_result r = {0}; d2k_opts opt = {0}; d2k_trigger tr = {0}; d2k_poison hit = {0};
    opt.repeats = 3; opt.white.len = 2;
    tr.len = 2049; tr.sni_off = 100; tr.sni_len = 11;
    g_script = NULL; g_default = "e"; g_res = &r; g_ask = -1;
    CHECK(d2k_run_properties((uint8_t[]){192,0,2,1}, 443, &tr, &opt, &r, &hit) == 0,
          "локальный отказ стал находкой");
    d2k_dprops expected = {0};
    CHECK(!memcmp(&r.props, &expected, sizeof expected), "локальный отказ изменил свойства коробки");
    CHECK(r.nanswered == 0, "локальный отказ стал ответом сети");
}

/* ЗАМЫСЕЛ 2026-10-23, п. 5.1 и 5.2: СОСТАВ ВОПРОСОВ ИДЁТ ОТ КЛИЕНТА.
   Одиночный вопрос о метке времени задаётся только клиенту, который метку
   предлагает: порча требует метки в потоке (datapath/wire.c), и у клиента без
   метки (ПК репортёра #7) её «нет» говорило бы о зонде, а не о коробке.
   Составной вопрос семейства C при этом задаётся обоим — у клиента без метки
   он собирается с порчей, которую поток несёт (см. тест ниже). Набор опций не
   снят — весь прежний состав вопросов, как раньше. */
static int trace_count(const d2k_result *r, const char *needle) {
    int n = 0;
    for (int i = 0; i < r->ntrace; i++) if (strstr(r->trace[i].probe, needle)) n++;
    return n;
}
static void test_timestamp_questions_follow_client_profile(void) {
    d2k_result r; d2k_opts opt; d2k_trigger tr; d2k_poison hit;
    for (int known = 0; known < 2; known++) {
        memset(&r, 0, sizeof r); memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr);
        memset(&hit, 0, sizeof hit);
        opt.repeats = 3; opt.white.len = 2;
        tr.len = 300; tr.sni_off = 100; tr.sni_len = 11;
        tr.client_tcp_known = known; tr.client_tcp_options_len = 0;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        CHECK(d2k_run_properties((uint8_t[]){192,0,2,1}, 443, &tr, &opt, &r, &hit) == 0,
              "клиентский профиль: вопросы дали находку на стенде промахов");
        int ts = trace_count(&r, "метка времени");
        int white = trace_count(&r, "ECH-приветствие под");
        if (known) {
            /* Одиночный вопрос о метке — нет; составной (п. 5.2) — да, без метки. */
            CHECK(ts == 0 && white == 1,
                  "клиент без метки времени: не тот состав вопросов (ts=%d, white=%d)", ts, white);
        } else {
            CHECK(ts == 1 && white == 1,
                  "набор не снят: вопросы о метке не заданы (ts=%d, white=%d)", ts, white);
        }
        CHECK(trace_count(&r, "плотная серия") == 1, "клиентский профиль: прочие вопросы пропали");
    }
}

/* ЗАМЫСЕЛ 2026-10-23, п. 5.2: СОСТАВНОЙ ВОПРОС СОБИРАЕТСЯ, А НЕ ПРИВОЗИТСЯ.
   Клиент без метки времени (ПК репортёра #7): одиночный вопрос о метке ему не
   задаётся — его «нет» говорило бы о зонде, а не о коробке. Составной вопрос
   семейства C при этом НЕ пропадает: множители (приманка ECH, серия ×8, разрез
   +2) те же, а порча берётся из измеренного — битая сумма, пока коробка не
   доказала, что сумму сверяет. По такому проходу «метку не сверяет» НЕ
   записывается: метки в зонде не было. */
static void test_composite_assembled_for_client_without_ts(void) {
    static const script_ent s_white[] = {
        {"white-hello-ts", "+"}, {NULL, NULL}};
    scenario sc = {"white-ts-noopts", s_white, "-", NULL, NULL, 0, NULL, 1, NULL, NULL, 1};
    d2k_result r;
    memset(&r, 0, sizeof r);
    run(&sc, &r);
    CHECK(find_obs(&r, "свойство:метка времени") == NULL,
          "клиенту без метки задан одиночный вопрос о метке времени");
    CHECK(find_obs(&r, "свойство:ECH-приветствие под битой суммой") != NULL,
          "клиенту без метки составной вопрос семейства C не задан вовсе");
    CHECK(find_obs(&r, "свойство:ECH-приветствие под меткой") == NULL,
          "трасса называет метку времени, которой в зонде не было");
    CHECK(r.has_hit && !strcmp(r.hit.name, "white-hello-ts"),
          "составной вопрос без метки не стал находкой");
    CHECK(!r.hit.tcp_ts, "находка клиента без метки несёт метку времени");
    CHECK(r.hit.badsum, "порча составного вопроса не взята из измеренного (битая сумма)");
    CHECK(r.hit.decoy_hello && r.hit.repeats == 8 && r.hit.split_pos == 2,
          "множители составного вопроса потеряны (приманка/серия/разрез)");
    CHECK(r.props.parses_l7 == D2K_TRI_TRUE,
          "проход составного вопроса не записал «разбирает L7»");
    CHECK(r.props.validates_timestamps == D2K_TRI_UNSET,
          "по проходу без метки записано «метку не сверяет» — метки в зонде не было");
}

/* РЕВЬЮ ВЕТКИ, НАХОДКА 7: самопроверка сырого слоя ручается за ТУ форму
   потока, которой идут вопросы. Прежде она всегда предлагала метку времени, а
   вопросы клиента без метки — нет: путь, не отвечающий на SYN без метки, дал
   бы промахи во всех вопросах и живой слой в самопроверке, и промахи зачлись
   бы ответами коробки (запрет §2.4). */
static void test_selftest_uses_client_tcp_profile(void) {
    d2k_result r;
    scenario with_ts = {"selftest-ts", NULL, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    scenario no_ts   = {"selftest-no-ts", NULL, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 1};
    fresh_process();
    g_hs_offer_ts = -1;
    run(&with_ts, &r);
    CHECK(g_hs_offer_ts == 1, "клиент с меткой: самопроверка пошла без метки (%d)", g_hs_offer_ts);
    fresh_process();
    g_hs_offer_ts = -1;
    run(&no_ts, &r);
    CHECK(g_hs_offer_ts == 0, "клиент без метки: самопроверка пошла С меткой (%d)", g_hs_offer_ts);
}

static void test_split_uses_runtime(void) {
    scenario sc = {"split-runtime", NULL, "-", NULL, "+", 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    g_split_success = 1; g_split_calls = g_split_gaps = 0;
    run(&sc, &r);
    CHECK(r.verdict == D2K_DV_WHOLE_PACKET && g_split_calls == 9 && g_split_gaps == 3,
          "split measurement bypassed the production packet runtime: verdict=%d calls=%d gaps=%d",
          r.verdict, g_split_calls, g_split_gaps);
    g_split_success = -1; g_split_calls = 0;
    run(&sc, &r);
    CHECK(r.verdict == D2K_DV_FLAKY && g_poison_calls == 0 && g_split_calls == 3,
          "failed raw split is a local failure, not a negative DPI property");
    g_split_success = 0;
}

/* ЗНАНИЕ О КОРОБКЕ СНИМАЕТ ВОПРОС, НО НЕ ДОКАЗАТЕЛЬСТВО (23.10.2026).
 *
 * Вопрос, чей ответ в каталоге означает ПРОМАХ приёма, задавать незачем: он
 * потратит повторы на уже известный промах и ничего не добавит. Вопрос, чей
 * ответ означает ПРОХОД, задаётся всё равно: прошедший вопрос и есть
 * доказательство приёма на проводе (§0.1 ТЗ), а доказательство обязано быть
 * свежим для этой сети — иначе «обход найден» означало бы «когда-то работало».
 *
 * Исход опроса от этого не меняется: порядок вопросов — это цена, а не смысл,
 * и решает по-прежнему первый ПРОШЕДШИЙ. Поэтому подпись прогона со знанием
 * обязана совпасть с подписью без него. */
static void test_known_props_skip_questions(void) {
    const scenario *base = find_sc("youtube");
    scenario with_miss, with_pass;
    d2k_box_props known_miss, known_pass;
    d2k_result r0, r1, r2;
    char s0[1400], s1[1400], s2[1400];
    int i, skipped;

    run(base, &r0);
    sig(&r0, s0, sizeof s0);

    /* Коробка ТЕРПИТ перекрытие слева — значит вопрос «перекрытие слева»
       (seqovl-1) заведомо не пройдёт. Его повторы — чистая трата. */
    memset(&known_miss, 0, sizeof known_miss);
    known_miss.tolerates_left_overlap = D2K_PROP_YES;
    with_miss = *base;
    with_miss.known = &known_miss;
    run(&with_miss, &r1);
    CHECK(r0.props.tolerates_left_overlap == D2K_TRI_UNSET &&
          r1.props.tolerates_left_overlap == D2K_TRI_TRUE,
          "failed intervention stays unknown; explicit prior knowledge is retained");
    d2k_result normalized = r1;
    normalized.props.tolerates_left_overlap = r0.props.tolerates_left_overlap;
    sig(&normalized, s1, sizeof s1);
    CHECK(strcmp(s1, s0) == 0,
          "знание о коробке изменило исход опроса:\n    было  %s\n    стало %s", s0, s1);
    CHECK(r1.probes < r0.probes,
          "известный промах не сэкономил ни одного зонда: было %d, стало %d",
          r0.probes, r1.probes);
    for (i = 0, skipped = 0; i < r1.ntrace; i++) {
        if (!r1.trace[i].from_known) { continue; }
        skipped++;
        CHECK(r1.trace[i].pass == 0 && r1.trace[i].fail == 0,
              "незаданный вопрос «%s» посчитан зондами: прошло=%d не прошло=%d",
              r1.trace[i].probe, r1.trace[i].pass, r1.trace[i].fail);
    }
    CHECK(skipped == 1, "в трассе %d незаданных вопросов, ждали один", skipped);
    CHECK(trace_probes(&r1) == r1.probes,
          "трасса показывает %d зондов, сделано %d", trace_probes(&r1), r1.probes);

    /* Коробка НЕ терпит сбитый порядок — значит вопрос «порядок сегментов»
       (disorder) пройдёт. Он всё равно задаётся: это и есть доказательство. */
    memset(&known_pass, 0, sizeof known_pass);
    known_pass.tolerates_reorder = D2K_PROP_NO;
    with_pass = *base;
    with_pass.known = &known_pass;
    run(&with_pass, &r2);
    sig(&r2, s2, sizeof s2);
    CHECK(strcmp(s2, s0) == 0,
          "известный проход изменил исход опроса:\n    было  %s\n    стало %s", s0, s2);
    CHECK(r2.probes == r0.probes,
          "известный проход не был перепроверен на проводе: было %d, стало %d",
          r0.probes, r2.probes);
    for (i = 0; i < r2.ntrace; i++) {
        CHECK(!r2.trace[i].from_known,
              "вопрос «%s» взят из каталога, хотя его ответ — доказательство приёма",
              r2.trace[i].probe);
    }
}

/* РАССТОЯНИЕ ДО КОРОБКИ ИЗМЕРЯЕТСЯ, А НЕ УГАДЫВАЕТСЯ (23.10.2026).
 *
 * Прежде hop_ttl писался лишь когда в запасном переборе случайно срабатывала
 * одна из девятнадцати гипотез с готовыми значениями TTL из чужого поля.
 * Теперь оно ищется делением отрезка и становится числом, которое можно
 * сохранить в записи коробки и больше не искать. */
static void test_hop_search(void) {
    uint8_t ip[4] = {192, 0, 2, 1};
    {
        /* КОРОБКА ГЛОТАЕТ БИТУЮ СУММУ — проход монотонен, и расстояние берётся
           ЧИСТЫМ ДЕЛЕНИЕМ: ни лестницы, ни единого числа из чужого поля.
           Девятнадцать прежних гипотез стоили бы до 57 зондов. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 0; g_hop_takes_badsum = 1;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == 12, "расстояние до коробки найдено как %d, а коробка в 12 хопах", h);
        CHECK(r.props.hop_ttl == 12, "найденное расстояние не записано в вектор");
        CHECK(r.props.validates_checksum == D2K_TRI_FALSE,
              "битую сумму коробка проглотила, а в вектор это не записано");
        CHECK(r.probes <= 12, "монотонный поиск стоил %d зондов — дороже деления", r.probes);
        CHECK(trace_probes(&r) == r.probes, "трасса показывает %d зондов, сделано %d",
              trace_probes(&r), r.probes);
    }
    {
        /* КОРОБКА СВЕРЯЕТ СУММУ — битую фальшивку не берёт, и поиск уходит на
           чистую: там проход отрезок, и его ищет лестница. Один зонд на
           проверку битой суммы — вся цена развилки. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 0; g_hop_takes_badsum = 0;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == 12, "на чистой фальшивке расстояние найдено как %d, ждали 12", h);
        CHECK(r.props.validates_checksum != D2K_TRI_FALSE,
              "битую сумму коробка не взяла, а записано, что не сверяет");
        g_hop_takes_badsum = 1;
    }
    {
        /* ЗНАНИЕ «СУММУ СВЕРЯЕТ» ЭКОНОМИТ И ЭТОТ ЗОНД: развилка решена из
           каталога, битую фальшивку не пробуем вовсе. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h, probes_known;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        opt.known.validates_checksum = D2K_PROP_YES;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 0; g_hop_takes_badsum = 0;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        probes_known = r.probes;
        CHECK(h == 12, "со знанием о сумме расстояние найдено как %d, ждали 12", h);
        memset(&opt, 0, sizeof opt); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        g_res = &r; g_ask = -1;
        d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(probes_known < r.probes,
              "знание «сумму сверяет» не сэкономило зонд на развилке: %d против %d",
              probes_known, r.probes);
        g_hop_takes_badsum = 1;
    }
    {
        /* Коробка у самого края: проход только на [60, 61]. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_res = &r; g_ask = -1;
        g_hop_box = 60; g_hop_server = 62; g_hop_flaky = 0; g_hop_takes_badsum = 0;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == 60, "у края отрезка расстояние найдено как %d, ждали 60", h);
        g_hop_takes_badsum = 1;
    }
    {
        /* ОТРЕЗКА ПРОХОДА НЕТ ВОВСЕ: коробку фальшивкой не взять. Это не
         * «расстояние 0», а «не измерено» — и ни одной гипотезы отсюда. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_res = &r; g_ask = -1;
        g_hop_box = 99; g_hop_server = 99; g_hop_flaky = 0;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == 0 && r.props.hop_ttl == 0,
              "без отрезка прохода расстояние объявлено измеренным: %d", h);
    }
    {
        /* ПОВТОРЫ РАЗОШЛИСЬ — ВЕЛИЧИНА НЕ ИЗМЕРЕНА, а не усреднена: план по
         * среднему TTL либо не дойдёт до коробки, либо дойдёт до сервера. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 1;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == 0 && r.props.hop_ttl == 0,
              "невоспроизводимый отрезок дал расстояние %d", h);
        g_hop_flaky = 0;
    }
    {
        /* ЗНАНИЕ ИЗ КАТАЛОГА ОТМЕНЯЕТ ПОИСК, НО НЕ ДОКАЗАТЕЛЬСТВО: одна
         * гипотеза с известным числом вместо деления отрезка. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; d2k_poison hit; int rc;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr);
        memset(&r, 0, sizeof r); memset(&hit, 0, sizeof hit);
        opt.repeats = 3; opt.timeout_ms = 100; opt.white.len = 2;
        opt.known.hops = 12;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 0;
        rc = d2k_run_properties(ip, 443, &tr, &opt, &r, &hit);
        CHECK(rc == 1 && hit.ttl == 12,
              "известное расстояние не дало гипотезы: rc=%d ttl=%d", rc, hit.ttl);
        CHECK(r.props.hop_ttl == 12, "известное расстояние не попало в вектор прогона");
        g_hop_box = g_hop_server = 0;
    }
}

/* ЛЕСТНИЦА ОБЯЗАНА ДОСТАВАТЬ ТО, ЧТО ДОСТАВАЛ УДАЛЁННЫЙ СПИСОК
 * (ревью 24.10.2026, замечание 1).
 *
 * Девятнадцать гипотез TTL из чужого поля ушли (detect/poison.c, 23.10.2026),
 * и их значения были ttls[] = {62, 60, 58, 55, 50, 40, 20, 8}. Пока список
 * существовал, коробка с окном прохода шириной в один хоп на этих числах
 * бралась: гипотеза ttl-20 пробовалась как есть. Лестница замера таких
 * ступеней не имела — 24 и 16, — и окно [20, 20] объявлялось «не измерено»,
 * то есть рабочий приём становился недостижимым.
 *
 * Окно узкое там, где коробка стоит у самого сервера (верх окна — сервер
 * минус один), и это бывает на любом расстоянии, а не только на большом.
 * Поэтому лестница теперь НАДМНОЖЕСТВО удалённого списка: ни одно значение,
 * которое поле когда-то брало, не потеряно. Шире гарантии нет и здесь: окно
 * шириной в один хоп на значении вне лестницы по-прежнему не найдётся —
 * для этого нужен измеренный верх отрезка (расстояние до сервера), а его
 * TCP-зонд пока не снимает. */
static void test_hop_ladder_covers_removed_sweep(void) {
    uint8_t ip[4] = {192, 0, 2, 1};
    /* Значения удалённого списка ttls[] — каждое с окном шириной один хоп. */
    static const int was_in_sweep[] = {62, 60, 58, 55, 50, 40, 20, 8};
    size_t k;
    for (k = 0; k < sizeof was_in_sweep / sizeof was_in_sweep[0]; k++) {
        d2k_opts opt; d2k_trigger tr; d2k_result r; int h, box = was_in_sweep[k];
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr); memset(&r, 0, sizeof r);
        opt.repeats = 3; opt.timeout_ms = 100;
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        /* Коробка СВЕРЯЕТ сумму: битая фальшивка ей не годится, и проход у
           чистой — именно отрезок [коробка, сервер минус один]. С проглоченной
           битой суммой проход монотонен, лестница не нужна, и дефект
           ступеней на таком стенде не виден вовсе. */
        g_hop_box = box; g_hop_server = box + 1; g_hop_flaky = 0; g_hop_takes_badsum = 0;
        h = d2k_hop_search(ip, 4, 443, &tr, &opt, &r);
        CHECK(h == box,
              "окно [%d, %d] не найдено: расстояние %d, а перебор это значение брал",
              box, box, h);
        g_hop_takes_badsum = 1;
        g_hop_box = g_hop_server = 0;
    }
}

/* ОПРОВЕРГНУТОЕ ИМЯ НЕ ПРЕДЛАГАЕТСЯ СНОВА — И ТО, ЧТО НЕСЁТ РАССТОЯНИЕ
 * (ревью 24.10.2026, замечание 2).
 *
 * Доспрос опроса приходит со списком имён, опровергнутых на проводе
 * (d2k_opts.skip, он же arm_refuted планировщика), и смысл доспроса — ЗАДАТЬ
 * СЛЕДУЮЩИЙ вопрос, а не повторить проваленный опыт. Вопросы из списка это
 * соблюдали: prop_probes сверяется с d2k_opts_skipped. Гипотеза с
 * расстоянием собиралась в обход сверки — и ветка известного числа, и ветка
 * измеренного отдавали своё имя, даже если ему только что отказали.
 *
 * Знание при этом не теряется: расстояние остаётся в векторе прогона, и
 * собрать из него ДРУГОЙ кандидат (d2k_compose_from_props) никто не мешает.
 * Отказ касается ровно того имени, которое опровергнуто. */
static void test_hop_hit_respects_skip(void) {
    uint8_t ip[4] = {192, 0, 2, 1};
    {
        /* ИЗВЕСТНОЕ ЧИСЛО: его имя опровергнуто — гипотезы нет. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; d2k_poison hit; int rc;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr);
        memset(&r, 0, sizeof r); memset(&hit, 0, sizeof hit);
        opt.repeats = 3; opt.timeout_ms = 100; opt.white.len = 2;
        opt.known.hops = 12;
        snprintf(opt.skip[opt.nskip++], sizeof opt.skip[0], "badsum+ttl-12");
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 12; g_hop_server = 50; g_hop_flaky = 0; g_hop_takes_badsum = 1;
        rc = d2k_run_properties(ip, 443, &tr, &opt, &r, &hit);
        CHECK(rc == 0,
              "опрос предложил опровергнутое имя «%s» из известного расстояния", hit.name);
        CHECK(r.props.hop_ttl == 12,
              "отказ от имени стёр измеренное расстояние из вектора: %d", r.props.hop_ttl);
        g_hop_box = g_hop_server = 0;
    }
    {
        /* ИЗМЕРЕННОЕ ЗДЕСЬ ЖЕ: лестница найдёт то же число, и то же имя. */
        d2k_opts opt; d2k_trigger tr; d2k_result r; d2k_poison hit; int rc;
        memset(&opt, 0, sizeof opt); memset(&tr, 0, sizeof tr);
        memset(&r, 0, sizeof r); memset(&hit, 0, sizeof hit);
        opt.repeats = 3; opt.timeout_ms = 100; opt.white.len = 2;
        snprintf(opt.skip[opt.nskip++], sizeof opt.skip[0], "badsum+ttl-16");
        tr.len = 64; tr.accept = D2K_ACCEPT_ANY;
        g_script = NULL; g_default = "-"; g_res = &r; g_ask = -1;
        g_hop_box = 16; g_hop_server = 50; g_hop_flaky = 0; g_hop_takes_badsum = 1;
        rc = d2k_run_properties(ip, 443, &tr, &opt, &r, &hit);
        CHECK(rc == 0,
              "опрос предложил опровергнутое имя «%s» из измеренного расстояния", hit.name);
        CHECK(r.props.hop_ttl == 16,
              "отказ от имени стёр измеренное расстояние: %d", r.props.hop_ttl);
        g_hop_box = g_hop_server = 0;
    }
}

/* СОБРАННЫЙ КАНДИДАТ НЕСЁТ ИЗМЕРЕННОЕ РАССТОЯНИЕ (23.10.2026).
 *
 * Фальшивка обязана дойти до коробки и умереть перед сервером. Пока
 * расстояние не измерялось, собранные кандидаты шли без TTL и держались
 * только на битой сумме. Теперь расстояние известно — и оно в каждом. */
static void test_compose_carries_measured_hops(void) {
    d2k_dprops pr;
    d2k_poison out[8];
    int n, i;
    const uint8_t ctl[4] = {0x16, 0x03, 0x01, 0x00};

    memset(&pr, 0, sizeof pr);
    pr.hop_ttl = 12;
    pr.counts_duplicates = D2K_TRI_TRUE;
    pr.tolerates_left_overlap = D2K_TRI_FALSE;
    pr.tolerates_reorder = D2K_TRI_FALSE;
    n = d2k_compose_from_props(&pr, ctl, sizeof ctl, out, 8);
    CHECK(n > 0, "вектор со свойствами не дал ни одного кандидата");
    for (i = 0; i < n; i++) {
        CHECK(out[i].ttl == 12, "кандидат «%s» собран без измеренного расстояния (ttl=%d)",
              out[i].name, out[i].ttl);
    }

    /* Расстояние НЕ измерено — поле остаётся нулём, а не выдумывается. */
    memset(&pr, 0, sizeof pr);
    pr.counts_duplicates = D2K_TRI_TRUE;
    n = d2k_compose_from_props(&pr, ctl, sizeof ctl, out, 8);
    CHECK(n > 0, "вектор без расстояния не дал кандидатов");
    for (i = 0; i < n; i++) {
        CHECK(out[i].ttl == 0, "неизмеренное расстояние подставлено числом %d", out[i].ttl);
    }

    /* «Всё сразу» — тоже фальшивка, и ей тоже незачем доезжать до сервера. */
    memset(&pr, 0, sizeof pr);
    pr.hop_ttl = 30;
    n = d2k_compose_from_props(&pr, ctl, sizeof ctl, out, 8);
    CHECK(n == 1 && out[0].ttl == 30,
          "«всё сразу» собрано без измеренного расстояния: кандидатов %d, ttl=%d",
          n, n > 0 ? out[0].ttl : -1);
}

/* СРОЧНЫЙ БАЙТ СТАЛ ВОПРОСОМ, А НЕ НАХОДКОЙ ПЕРЕБОРА (23.10.2026).
 *
 * Гистограмма 2933 полевых журналов: приёмом oob взято 111 целей из 124 всех
 * попаданий запасного перебора, а вопроса о нём в опросе не было — перебор
 * был основным поставщиком решений для этого класса коробок. Теперь это
 * вопрос: коробка отвечает на него своим зондом, ответ ложится в вектор и в
 * запись каталога, а найденный приём идёт путём «свойство», не «перебор». */
static void test_urgent_byte_is_a_question(void) {
    static const script_ent S_OOB[] = {{"oob", "+"}, {NULL, NULL}};
    scenario sc = {"urgent", S_OOB, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    const d2k_obs *o;

    fresh_process();
    run(&sc, &r);
    o = find_obs(&r, "свойство:срочный байт");
    CHECK(o != NULL, "вопроса о срочном байте в трассе нет вовсе");
    CHECK(r.has_hit && strcmp(r.hit.name, "oob") == 0,
          "срочный байт не стал находкой: has_hit=%d имя «%s»",
          r.has_hit, r.has_hit ? r.hit.name : "");
    CHECK(strcmp(r.path, "свойство") == 0,
          "срочный байт найден путём «%s», а не вопросом о свойстве", r.path);
    CHECK(r.props.handles_urgent == D2K_TRI_FALSE,
          "проход срочного байта не записан свойством коробки");
    /* Приём ТРЕТИЙ по цене: до него задаются ровно два вопроса о свойствах.
       Проверяем позицию, а не число зондов: в счёт зондов входят база и
       самопроверка сырого слоя, и они к порядку вопросов отношения не имеют. */
    {
        int before = 0, j;
        for (j = 0; j < r.ntrace; j++) {
            if (strncmp(r.trace[j].probe, "свойство:", 9) != 0) { continue; }
            if (strcmp(r.trace[j].probe, "свойство:срочный байт") == 0) { break; }
            before++;
        }
        CHECK(before == 2, "перед вопросом о срочном байте задано %d вопросов, ждали два",
              before);
    }

    /* ЗНАНИЕ ИЗ КАТАЛОГА: коробка срочный байт УЧИТЫВАЕТ — вопрос не задаём. */
    {
        d2k_box_props known;
        scenario with_known = sc;
        d2k_result r2;
        memset(&known, 0, sizeof known);
        known.handles_urgent = D2K_PROP_YES;
        with_known.known = &known;
        fresh_process();
        run(&with_known, &r2);
        CHECK(find_obs(&r2, "свойство:срочный байт") == NULL ||
              find_obs(&r2, "свойство:срочный байт")->from_known,
              "вопрос о срочном байте задан, хотя коробка его учитывает");
    }

    /* СБОРКА ИЗ ВЕКТОРА даёт кандидата со срочным байтом — и без фальшивки:
       приём не травит буфер, а ломает разбор имени. */
    {
        d2k_dprops pr;
        d2k_poison out[8];
        int n, i, found = 0;
        const uint8_t ctl[4] = {0x16, 0x03, 0x01, 0x00};
        memset(&pr, 0, sizeof pr);
        pr.handles_urgent = D2K_TRI_FALSE;
        n = d2k_compose_from_props(&pr, ctl, sizeof ctl, out, 8);
        for (i = 0; i < n; i++) {
            if (!out[i].oob) { continue; }
            found = 1;
            CHECK(!out[i].badsum && !out[i].decoy_hello && !out[i].ttl,
                  "кандидат со срочным байтом собран с фальшивкой");
        }
        CHECK(found, "вектор «срочный байт не учитывает» не дал кандидата");
    }
}

static const char *transport_cancel_at;
static int transport_cancelled;
static int transport_is_cancelled(void *ctx) { (void)ctx; return transport_cancelled; }
static void transport_progress(void *ctx, const d2k_obs *o) {
    *(int *)ctx += o->pass + o->fail;
    if (transport_cancel_at && !strcmp(o->probe, transport_cancel_at)) transport_cancelled = 1;
}

static void test_split_recovers_only_unsent_transport_failure(void) {
    d2k_opts opt = {0}; d2k_trigger tr = {0}; d2k_result r = {0};
    int cut = 1, units = 0; const char *port = strrchr(g_addr, ':') + 1;
    opt.on_obs = transport_progress; opt.on_obs_ctx = &units;
    opt.repeats = 3; opt.timeout_ms = 100; opt.mark = 0;
    memcpy(tr.payload, PAY, sizeof PAY - 1); tr.len = sizeof PAY - 1;
    g_split_success = 1; g_split_calls = 0; g_split_connect_failures = 1;
    d2k_tally tally = measure("127.0.0.1", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(!tally.has_err && tally.pass == 3 && tally.fail == 0,
          "an unsent split prevents three actual successful trials");
    CHECK(r.probes == 5 && g_split_calls == 4 && units == 5,
          "missing raw attempt / fresh TCP control / retry accounting: %d", r.probes);

    memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 10;
    tally = measure("127.0.0.1", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(tally.has_err && tally.pass == 0 && g_split_calls == 2 && r.probes == 3,
          "persistent raw failure must stop after the diagnostic pair");

    memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 0;
    g_split_response_failures = 1;
    tally = measure("127.0.0.1", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(!tally.has_err && tally.pass == 2 && tally.fail == 1 && r.probes == 3 && g_split_calls == 3,
          "a failed trigger was retried into a false unanimous result");
    /* A fresh kernel control that cannot connect must not authorize a retry. */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = {0}; socklen_t sl = sizeof sa;
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(0x7f000001u);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&sa, sizeof sa) == 0 &&
          getsockname(fd, (struct sockaddr *)&sa, &sl) == 0, "transport control fixture");
    char closed_port[16]; snprintf(closed_port, sizeof closed_port, "%u", ntohs(sa.sin_port));
    memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 1;
    units = 0;
    tally = measure("127.0.0.1", closed_port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(tally.has_err && tally.pass == 0 && g_split_calls == 1 && r.probes == 2 && units == 2,
          "failed transport control authorized a split or hid its cost");
    close(fd);

    memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 1;
    transport_dns_calls = 0;
    tally = measure("transport-switch.test", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(tally.has_err && tally.pass == 0 && g_split_calls == 1 && transport_dns_calls == 1,
          "transport recovery silently changed the target's resolved address");

    memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 1;
    opt.mark = 0x2d; transport_fail_mark = 1;
    tally = measure("127.0.0.1", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
    CHECK(tally.has_err && tally.pass == 0 && g_split_calls == 1,
          "unmarked TCP control authorized raw recovery");
    transport_fail_mark = 0; opt.mark = 0;

    const char *cancel_stages[] = {"transport:raw-connect", "transport:tcp-control"};
    for (int stage = 0; stage < 2; stage++) {
        memset(&r, 0, sizeof r); g_split_calls = 0; g_split_connect_failures = 1;
        units = 0; transport_cancelled = 0; transport_cancel_at = cancel_stages[stage];
        opt.cancel.fn = transport_is_cancelled;
        tally = measure("127.0.0.1", port, &tr, &opt, "split", &cut, 1, 0, &r, 0);
        CHECK(tally.has_err && tally.pass == 0 && g_split_calls == 1 &&
              r.probes == stage + 1 && units == stage + 1,
              "cancellation allowed another transport experiment");
    }
    transport_cancel_at = NULL; transport_cancelled = 0; opt.cancel.fn = NULL;

    /* Exercise the complete classifier, not only its repeat helper. */
    scenario sc = {"split-recovered", NULL, "-", NULL, "+", 0, NULL, 0, NULL, NULL, 0};
    d2k_result before, after;
    g_split_connect_failures = 0; g_split_calls = 0;
    run(&sc, &before);
    g_split_connect_failures = 1; g_split_calls = 0;
    run(&sc, &after);
    CHECK(after.verdict == D2K_DV_WHOLE_PACKET && after.split_pos == before.split_pos &&
          after.probes == before.probes + 2 && g_split_calls == 10,
          "recovered classifier lost the measured split or entered fallback");
    g_split_success = 0;
}

static int reject_candidates(const d2k_poison *p, void *ctx) {
    (void)p; (void)ctx; return 0;
}
static void test_composed_error_is_not_network_failure(void) {
    scenario sc = {"composed-error", NULL, "+", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    g_accept = reject_candidates;
    g_composed_error = 1;
    run(&sc, &r);
    int seen = 0;
    for (int i = 0; i < r.ntrace; i++) {
        const d2k_obs *o = &r.trace[i];
        if (strncmp(o->probe, "СОБРАНО:", strlen("СОБРАНО:"))) continue;
        seen++;
        CHECK(strstr(o->err, "Operation not permitted") != NULL,
              "composed local failure lost its cause: %s", o->probe);
    }
    CHECK(seen > 0, "composed-error fixture never reached a composed candidate");
    g_accept = NULL;
    g_composed_error = 0;
}

static void test_property_error_does_not_skip_fallback_retry(void) {
    static const script_ent answers[] = {{"seqovl-1", "+"}, {NULL, NULL}};
    scenario sc = {"property-error-fallback-retry", answers, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    g_local_error_once = "seqovl-1";
    fresh_process();
    run(&sc, &r);
    const d2k_obs *property = find_obs(&r, "свойство:перекрытие слева");
    const d2k_obs *fallback = find_obs(&r, "poison:seqovl-1");
    CHECK(property && property->pass == 0 && property->fail == 1 && property->err[0],
          "fixture did not produce the initial local property failure");
    CHECK(fallback && fallback->pass == 3 && fallback->fail == 0 &&
          !fallback->err[0] && !fallback->seeded,
          "local property failure poisoned or skipped the working fallback retry");
    CHECK(r.has_hit && r.hit.seqovl == 1 && strcmp(r.path, "перебор") == 0,
          "working fallback did not become the measured strategy");
    CHECK(!g_local_error_once, "fixture did not consume its one-shot local failure");
}

static void test_candidate_checkpoint(void) {
    scenario sc = {"checkpoint", NULL, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result a, b;
    d2k_run_cache cache = {0};
    g_run_cache = &cache;
    fresh_process(); run(&sc, &a);
    int first = g_poison_calls;
    run(&sc, &b);
    CHECK(g_poison_calls < first, "checkpoint repeated all candidate probes");
    int reused = 0;
    for (int i = 0; i < b.ntrace; i++)
        if (!strncmp(b.trace[i].probe, "poison:", 7) && b.trace[i].seeded) reused++;
    CHECK(reused > 0, "candidate checkpoint has no replay evidence");
    CHECK(a.verdict == b.verdict, "candidate replay changed verdict");
    const d2k_obs *whole = find_obs(&b, "whole");
    CHECK(whole && whole->seeded, "completed baseline was repeated");
    CHECK(g_poison_calls == 0, "completed property/candidate probes were repeated");
    size_t cache_bytes = cache.context_len;
    for (d2k_run_entry *e = cache.entries; e; e = e->next)
        cache_bytes += sizeof *e + e->key_len + e->extra_len;
    printf("checkpoint: %zu bytes retained for complete test run\n", cache_bytes);
    CHECK(cache.context_len < 4096, "checkpoint retained unused input buffer capacity");
    sc.no_ts = 1;
    run(&sc, &b);
    for (int i = 0; i < b.ntrace; i++)
        CHECK(strncmp(b.trace[i].probe, "poison:", 7) || !b.trace[i].seeded,
              "candidate reused after TCP profile changed");
    d2k_run_cache_clear(&cache);
    sc.no_ts = 0;
    g_checkpoint_stop_enabled = 1; g_checkpoint_stopped = 0;
    fresh_process(); run(&sc, &a);
    CHECK(g_checkpoint_stopped, "interruption fixture did not reach candidates");
    g_checkpoint_stop_enabled = 0; g_checkpoint_stopped = 0;
    run(&sc, &b);
    reused = 0;
    for (int i = 0; i < b.ntrace; i++)
        if (!strncmp(b.trace[i].probe, "poison:", 7) && b.trace[i].seeded) reused++;
    CHECK(reused == 1, "interrupted run did not preserve exactly its completed candidate");
    d2k_run_cache_clear(&cache); g_run_cache = NULL;
}

static void test_md5ts_measured_hypothesis(void) {
    static const script_ent answers[] = {{"md5ts", "+"}, {NULL, NULL}};
    scenario sc = {"md5ts-measured", answers, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    fresh_process(); run(&sc, &r);
    CHECK(r.has_hit && r.hit.md5_ts && !r.hit.md5, "MD5_TS not reached after measured baseline/property failures");
    CHECK(find_obs(&r, "poison:md5ts") != NULL, "MD5_TS missing from actual measurement trace");
    CHECK(r.props.validates_md5 == D2K_TRI_UNSET && r.props.validates_timestamps == D2K_TRI_UNSET,
          "combined MD5_TS success invented individual field properties");
    sc.no_ts = 1;
    fresh_process(); run(&sc, &r);
    CHECK(!r.has_hit && find_obs(&r, "poison:md5ts") == NULL,
          "MD5_TS probed for client without timestamp");
    sc.no_ts = 0; g_healthy = 1;
    fresh_process(); run(&sc, &r);
    g_healthy = 0;
    CHECK(r.verdict == D2K_DV_CLEAR && !r.has_hit && !g_poison_calls,
          "healthy direct baseline started strategy probes");
}

static void test_failed_intervention_keeps_property_unknown(void)
{
    d2k_dprops pr = {0};
    d2k_poison p = {0};
    apply_set(&pr, SET_LEFT_OVERLAP, 0, &p);
    apply_set(&pr, SET_REORDER, 0, &p);
    CHECK(pr.tolerates_left_overlap == D2K_TRI_UNSET,
          "failed overlap intervention invented reassembly knowledge");
    CHECK(pr.tolerates_reorder == D2K_TRI_UNSET,
          "failed reorder intervention invented reassembly knowledge");
    apply_set(&pr, SET_LEFT_OVERLAP, 1, &p);
    apply_set(&pr, SET_REORDER, 1, &p);
    apply_set(&pr, SET_LEFT_OVERLAP, 0, &p);
    apply_set(&pr, SET_REORDER, 0, &p);
    CHECK(pr.tolerates_left_overlap == D2K_TRI_FALSE &&
          pr.tolerates_reorder == D2K_TRI_FALSE,
          "ambiguous failure erased an observed successful intervention");
}

struct prefix_peer { int fd; size_t cut; };
static void *serve_prefix(void *arg)
{
    struct prefix_peer *p = arg;
    const uint8_t reply[] = {0x16, 3, 3, 0, 70, 2};
    int fd = accept(p->fd, NULL, NULL);
    if (fd >= 0) {
        uint8_t request;
        if (recv(fd, &request, 1, 0) == 1) {
            (void)d2k_send_nosig(fd, reply, p->cut);
            struct timespec delay = {0, 20000000};
            nanosleep(&delay, NULL);
            (void)d2k_send_nosig(fd, reply + p->cut, sizeof reply - p->cut);
        }
        close(fd);
    }
    return NULL;
}
/* All three fresh TCP connections must have sent the same input before
   the peer answers any of them. A sequential implementation loses two. */
struct base_peer {int fd,received,answers;};
static void *serve_base_batch(void *arg) {
    struct base_peer *p=arg;
    int sockets[3]={-1,-1,-1};
    uint16_t ports[3]={0};
    const uint8_t reply[]={22,3,3,0,1,2};
    for(int i=0;i<3;i++) {
        struct pollfd listener={p->fd,POLLIN,0};
        if(poll(&listener,1,900)!=1)break;
        struct sockaddr_in peer;
        socklen_t len=sizeof peer;
        int c=sockets[i]=accept(p->fd,(struct sockaddr *)&peer,&len);
        if(c<0)break;
        ports[i]=peer.sin_port;
        struct pollfd input={c,POLLIN,0};
        uint8_t b;
        if(poll(&input,1,500)!=1 || recv(c,&b,1,0)!=1 || b!=0x76)break;
        if((!i || ports[i]!=ports[0]) && (i<2 || ports[2]!=ports[1]))p->received++;
    }
    if(p->received==3) {
        for(int i=2;i>=3-p->answers;i--)(void)d2k_send_nosig(sockets[i],reply,2);
        struct timespec delay={0,p->answers?12000000L:250000000L};
        nanosleep(&delay,NULL);
        for(int i=2;i>=3-p->answers;i--)(void)d2k_send_nosig(sockets[i],reply+2,4);
    }
    for(int i=0;i<3;i++)if(sockets[i]>=0)close(sockets[i]);
    return NULL;
}

static int stop_batch(void *ctx) {return d2k_now_ms()>=*(int64_t *)ctx;}
/* TCP sockets and writes are real. On loopback the kernel always ACKs,
 * so only the number of bytes awaiting acknowledgement is scripted. */
static int ack_pending=-2;
static int ack_queue_value(int fd) {
    return ack_pending==-2?unacked_bytes(fd):ack_pending;
}
static void test_ack_tail(void) {
    enum { QUIET, LIVE, LOCAL, CANCEL, MARK_FAIL };
    for(int mode=QUIET;mode<=MARK_FAIL;mode++){
        int server=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in a={0};socklen_t len=sizeof a;
        a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(0x7f000001u);
        if(server<0 || bind(server,(struct sockaddr *)&a,len) || listen(server,4) ||
           getsockname(server,(struct sockaddr *)&a,&len)){
            CHECK(0,"ACK listener");if(server>=0)close(server);return;
        }
        char port[16];snprintf(port,sizeof port,"%u",ntohs(a.sin_port));
        d2k_opts opt={.timeout_ms=160,.mark=0x2f,.repeats=3,.require_ack_mark=1};
        int64_t start=d2k_now_ms(),end=start+35;
        if(mode==CANCEL){opt.cancel.fn=stop_batch;opt.cancel.ctx=&end;opt.timeout_ms=800;}
        transport_fail_mark=mode==MARK_FAIL;
        ack_pending=mode==LIVE?-2:mode==LOCAL?-1:1;
        int used=0,rc=0;
        transport_connects=0;
        rc=d2k_probe_data_ack_pair("127.0.0.1",port,&opt,&used);
        unsigned attempts=transport_connects;
        int64_t elapsed=d2k_now_ms()-start;
        if(mode==MARK_FAIL){
            char err[128];
            CHECK(d2k_probe_data_ack("127.0.0.1",port,&opt,err,sizeof err)<0,"unmarked first ACK");
        }
        ack_pending=-2;transport_fail_mark=0;
        if(mode==QUIET){
            printf("neutral-ack: tail %d sockets %lld ms\n",used,(long long)elapsed);
            CHECK(rc==0 && used==2 && elapsed>=150 && elapsed<280,"two full independent ACK samples");
        }else if(mode==LIVE)CHECK(rc==1 && elapsed<280,"real ACK lost");
        else if(mode==CANCEL)CHECK(rc<0 && elapsed<200,"ACK cancellation");
        else if(mode==MARK_FAIL)CHECK(rc<0 && !used,"unmarked ACK control");
        else CHECK(rc<0,"local failure cannot prove a silent address");
        struct pollfd f={.fd=server,.events=POLLIN};
        int received=0,opened=0;
        while(poll(&f,1,0)==1 && opened<3){
            int fd=accept(server,NULL,NULL);if(fd<0)break;
            uint8_t buf[3];ssize_t n=recv(fd,buf,sizeof buf,0);opened++;
            if(n==1 && buf[0]=='x')received++;
            close(fd);
        }
        /* A local error closes outstanding nonblocking connects immediately.
           The listener need not see those sockets, the sender still paid for them. */
        CHECK(attempts==(unsigned)used && used==(mode==MARK_FAIL?0:2),"ACK attempts");
        CHECK(opened<=used && (mode==LOCAL || opened==used) &&
              (mode!=QUIET || received==2),"ACK accounting or payload");
        close(server);
    }
}

static void test_parallel_base(void) {
    enum {ALL,MIXED,NONE,CANCEL,MARK_FAIL,SEEDED};
    for(int mode=ALL;mode<=SEEDED;mode++) {
        struct base_peer p={socket(AF_INET,SOCK_STREAM,0),0,mode==ALL?3:mode==MIXED?1:0};
        struct sockaddr_in sa={0};socklen_t len=sizeof sa;
        sa.sin_family=AF_INET;sa.sin_addr.s_addr=htonl(0x7f000001u);
        if(p.fd<0 || bind(p.fd,(struct sockaddr *)&sa,len) || listen(p.fd,4) ||
           getsockname(p.fd,(struct sockaddr *)&sa,&len)) {
            CHECK(0,"batch listener");if(p.fd>=0)close(p.fd);return;
        }
        char port[16];snprintf(port,sizeof port,"%u",ntohs(sa.sin_port));
        d2k_trigger tr={.accept=D2K_ACCEPT_SERVERHELLO,.len=1,.payload={0x76}};
        d2k_opts opt={.parallel_base=1,.timeout_ms=160,.mark=0x2f,.repeats=3};
        d2k_result result={0};
        pthread_t thread;
        if(mode<MARK_FAIL && pthread_create(&thread,NULL,serve_base_batch,&p)) {
            CHECK(0,"batch peer");close(p.fd);return;
        }
        transport_fail_mark=mode==MARK_FAIL;
        d2k_run_cache cache={0};
        if(mode==SEEDED) {
            opt.seed_whole=1;opt.seed_repeats=3;opt.seed_fail=3;
            opt.run_cache=&cache;
            bind_run_cache(port,&tr,&opt);
        }
        int64_t start=d2k_now_ms(),stop=start+35;
        if(mode==CANCEL) {opt.cancel.fn=stop_batch;opt.cancel.ctx=&stop;opt.timeout_ms=1000;}
        d2k_tally a=measure("127.0.0.1",port,&tr,&opt,"whole",NULL,0,0,&result,0);
        int64_t elapsed=d2k_now_ms()-start;
        if(mode==SEEDED) {
            CHECK(result.trace[0].seeded && cache.entries,"lost prior base on deadline");
            if(cache.entries) {
                opt.seed_whole=0;
                d2k_tally b=measure("127.0.0.1",port,&tr,&opt,"whole",NULL,0,0,&result,0);
                CHECK(b.fail==3 && result.trace[1].seeded && !result.probes,"resumed base sent again");
            }
            d2k_run_cache_clear(&cache);
        }
        transport_fail_mark=0;
        if(mode<MARK_FAIL) {
            pthread_join(thread,NULL);
            CHECK(p.received==3 && result.probes==3,"independent sockets %d, probes %d",p.received,result.probes);
        } else {
            struct pollfd ready={p.fd,POLLIN,0};
            CHECK(!poll(&ready,1,0),"unmarked or seeded connection escaped");
        }
        close(p.fd);
        if(mode==MARK_FAIL)CHECK(a.has_err && !a.pass,"mark failure judged as network");
        else if(mode==CANCEL)CHECK(elapsed<220 && !a.pass && a.has_err,"cancelled batch counted");
        else {
            CHECK(a.pass==p.answers && a.fail==3-p.answers && !a.has_err,
                  "base mode=%d pass=%d fail=%d",mode,a.pass,a.fail);
            if(mode==SEEDED)CHECK(!result.probes,"repeated the seed");
            if(mode==NONE) {
                printf("TCP whole silent: probes=%d elapsed=%lld ms\n",result.probes,(long long)elapsed);
                CHECK(elapsed>=140 && elapsed<340,"three serial timeouts");
            }
        }
    }
}

/* --- раннее совмещение независимых вопросов TCP (T010/T011) --- */
struct early_silent_fixture {
    int lfd, stop;
    pthread_t th;
    char addr[64];
};
static void *early_silent_serve(void *arg)
{
    struct early_silent_fixture *f = arg;
    int held[128], nheld = 0;
    while (!__atomic_load_n(&f->stop, __ATOMIC_RELAXED)) {
        struct pollfd ev = {f->lfd, POLLIN, 0};
        if (poll(&ev, 1, 5) != 1) continue;
        int c = accept(f->lfd, NULL, NULL);
        if (c >= 0) {
            if (nheld < 128) held[nheld++] = c; else close(c);
        }
    }
    for (int i = 0; i < nheld; i++) close(held[i]);
    return NULL;
}
static int early_silent_start(struct early_silent_fixture *f)
{
    int one = 1;
    struct sockaddr_in a = {0};
    socklen_t len = sizeof a;
    memset(f, 0, sizeof *f);
    f->lfd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(f->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7f000001u);
    if (f->lfd < 0 || bind(f->lfd, (struct sockaddr *)&a, len) ||
        listen(f->lfd, 32) || getsockname(f->lfd, (struct sockaddr *)&a, &len)) return 0;
    snprintf(f->addr, sizeof f->addr, "127.0.0.1:%u", (unsigned)ntohs(a.sin_port));
    return pthread_create(&f->th, NULL, early_silent_serve, f) == 0;
}
static void early_silent_stop(struct early_silent_fixture *f)
{
    __atomic_store_n(&f->stop, 1, __ATOMIC_RELAXED);
    pthread_join(f->th, NULL);
    close(f->lfd);
}
static int early_slot_used, early_slot_peak, early_slot_limit = 1, early_slot_wrong;
static pthread_t early_slot_owner;
static int early_slot(void *ctx, int acquire)
{
    (void)ctx;
    if (!pthread_equal(early_slot_owner, pthread_self())) early_slot_wrong = 1;
    if (acquire) {
        if (early_slot_used >= early_slot_limit) return 0;
        early_slot_used++;
        if (early_slot_used > early_slot_peak) early_slot_peak = early_slot_used;
    } else {
        early_slot_used--;
    }
    return 1;
}
static void early_make_opts(d2k_opts *opt, int early, int slots, int seeded)
{
    memset(opt, 0, sizeof *opt);
    opt->repeats = 3; opt->timeout_ms = 160; opt->write_gap_ms = 2;
    opt->long_gap_ms = 10; opt->no_raw = 1; opt->allow_loopback = 1;
    opt->preflight_auto = 0; opt->mark = 0x2f;
    opt->control.len = 3; opt->control.accept = D2K_ACCEPT_TLSRECORD;
    opt->control.payload[0] = 0x16; opt->control.payload[1] = 0x03;
    opt->control.payload[2] = 1;
    if (early) opt->early_tcp = 1;
    if (slots >= 0) opt->property_slot = early_slot;
    if (seeded) {
        opt->seed_whole = 1; opt->seed_repeats = 3; opt->seed_fail = 3;
    }
}
static void early_silent_run(const char *addr, d2k_opts *opt, d2k_result *res,
                             d2k_run_cache *cache)
{
    d2k_trigger tr = {0};
    tr.accept = D2K_ACCEPT_SERVERHELLO;
    tr.len = 2; tr.payload[0] = 0x16; tr.payload[1] = 0x03;
    memset(res, 0, sizeof *res);
    if (cache) opt->run_cache = cache;
    early_slot_used = early_slot_peak = early_slot_wrong = 0;
    early_slot_owner = pthread_self();
    d2k_classify_run(addr, &tr, opt, res);
}
struct early_loss_fixture {
    int lfd, stop;
    long long loss_ms;
    pthread_t th;
    char addr[64];
};
static void *early_loss_serve(void *arg)
{
    struct early_loss_fixture *f = arg;
    const uint8_t reply[] = {22, 3, 3, 0, 1, 2};
    int held[128], nheld = 0;
    int64_t first = -1;
    while (!__atomic_load_n(&f->stop, __ATOMIC_RELAXED)) {
        struct pollfd ev = {f->lfd, POLLIN, 0};
        if (poll(&ev, 1, 5) != 1) continue;
        int c = accept(f->lfd, NULL, NULL);
        if (c < 0) continue;
        if (nheld < 128) held[nheld++] = c; else { close(c); continue; }
        struct pollfd in = {c, POLLIN, 0};
        uint8_t b;
        if (poll(&in, 1, 100) == 1 && recv(c, &b, 1, 0) == 1) {
            int64_t now = d2k_now_ms();
            if (first < 0) first = now;
            /* Negative duration drops only the second request. */
            if (f->loss_ms < 0 ? nheld != 2 : now - first >= f->loss_ms)
                (void)d2k_send_nosig(c, reply, sizeof reply);
        }
    }
    for (int i = 0; i < nheld; i++) close(held[i]);
    return NULL;
}
static int early_loss_start(struct early_loss_fixture *f, long long loss_ms)
{
    int one = 1;
    struct sockaddr_in a = {0};
    socklen_t len = sizeof a;
    memset(f, 0, sizeof *f);
    f->loss_ms = loss_ms;
    f->lfd = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(f->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7f000001u);
    if (f->lfd < 0 || bind(f->lfd, (struct sockaddr *)&a, len) ||
        listen(f->lfd, 32) || getsockname(f->lfd, (struct sockaddr *)&a, &len)) return 0;
    snprintf(f->addr, sizeof f->addr, "127.0.0.1:%u", (unsigned)ntohs(a.sin_port));
    return pthread_create(&f->th, NULL, early_loss_serve, f) == 0;
}
static void early_loss_stop(struct early_loss_fixture *f)
{
    __atomic_store_n(&f->stop, 1, __ATOMIC_RELAXED);
    pthread_join(f->th, NULL);
    close(f->lfd);
}
struct early_cancel_ctx { int stop; };
static int early_cancel_stop(void *ctx)
{
    return __atomic_load_n(&((struct early_cancel_ctx *)ctx)->stop, __ATOMIC_RELAXED);
}
static void *early_cancel_timer(void *ctx)
{
    d2k_sleep_ms(220);
    __atomic_store_n(&((struct early_cancel_ctx *)ctx)->stop, 1, __ATOMIC_RELAXED);
    return NULL;
}
static void test_early_tcp_overlap(void)
{
    struct early_silent_fixture f;
    d2k_result serial, early, denied, seeded_serial, seeded_early, cached;
    d2k_opts opt;
    long long t0, serial_ms, early_ms, denied_ms, sseed_ms, eseed_ms;
    CHECK(early_silent_start(&f), "early silent listener");

    early_make_opts(&opt, 0, -1, 0);
    t0 = d2k_now_ms();
    early_silent_run(f.addr, &opt, &serial, NULL);
    serial_ms = d2k_now_ms() - t0;

    early_slot_limit = 1;
    early_make_opts(&opt, 1, 1, 0);
    t0 = d2k_now_ms();
    early_silent_run(f.addr, &opt, &early, NULL);
    early_ms = d2k_now_ms() - t0;
    printf("early TCP overlap: serial=%lld ms early=%lld ms probes=%d/%d peak=%d\n",
           serial_ms, early_ms, serial.probes, early.probes, early_slot_peak);
    CHECK(early_ms + 200 < serial_ms, "independent base/split/control did not overlap");
    CHECK(early.probes == serial.probes && !early_slot_used && !early_slot_wrong,
          "overlap changed probes or left slot held");
    CHECK(early_slot_peak >= 1, "early path never borrowed a helper slot");
    CHECK(early.verdict == serial.verdict && early.ntrace == serial.ntrace,
          "overlap changed verdict or trace size");
    for (int i = 0; i < serial.ntrace && i < early.ntrace; i++)
        CHECK(!strcmp(early.trace[i].probe, serial.trace[i].probe) &&
              early.trace[i].pass == serial.trace[i].pass &&
              early.trace[i].fail == serial.trace[i].fail,
              "ordered observation %d differs", i);
    CHECK(find_obs(&early, "whole") && find_obs(&early, "split") &&
          find_obs(&early, "control"), "independent questions missing from trace");

    /* Нет свободного места — последовательный путь без запуска помощника. */
    early_slot_limit = 0;
    early_make_opts(&opt, 1, 1, 0);
    t0 = d2k_now_ms();
    early_silent_run(f.addr, &opt, &denied, NULL);
    denied_ms = d2k_now_ms() - t0;
    CHECK(early_slot_peak == 0 && denied.probes == serial.probes &&
          denied.verdict == serial.verdict && denied_ms + 150 > serial_ms,
          "denied helper slot left sequential path changed");

    /* База из seed: разрез идёт основным потоком, контроль стартует после
       первого неуспеха разреза и укладывается в тот же слот. */
    early_slot_limit = 1;
    early_make_opts(&opt, 0, -1, 1);
    t0 = d2k_now_ms();
    early_silent_run(f.addr, &opt, &seeded_serial, NULL);
    sseed_ms = d2k_now_ms() - t0;
    early_make_opts(&opt, 1, 1, 1);
    t0 = d2k_now_ms();
    early_silent_run(f.addr, &opt, &seeded_early, NULL);
    eseed_ms = d2k_now_ms() - t0;
    printf("early split/control: serial=%lld ms early=%lld ms probes=%d/%d\n",
           sseed_ms, eseed_ms, seeded_serial.probes, seeded_early.probes);
    CHECK(eseed_ms + 150 < sseed_ms, "split/control waits did not overlap");
    CHECK(seeded_early.probes == seeded_serial.probes && !early_slot_used,
          "split/control overlap changed probes or leaked slot");
    CHECK(seeded_early.verdict == seeded_serial.verdict &&
          find_obs(&seeded_early, "whole")->seeded &&
          find_obs(&seeded_early, "control")->fail == 3,
          "seeded split/control result differs");

    /* Кэш заполняет только владелец: повтор не спрашивает завершённое. */
    {
        d2k_run_cache cache = {0};
        early_slot_limit = 1;
        early_make_opts(&opt, 1, 1, 0);
        early_silent_run(f.addr, &opt, &early, &cache);
        early_make_opts(&opt, 1, 1, 0);
        early_silent_run(f.addr, &opt, &cached, &cache);
        CHECK(cached.probes == 1 && find_obs(&cached, "whole")->seeded &&
              find_obs(&cached, "split")->seeded &&
              find_obs(&cached, "control")->seeded && !early_slot_used,
              "prefetched result not checkpointed exactly once: probes=%d", cached.probes);
        d2k_run_cache_clear(&cache);
    }

    /* Отказ локальной операции разреза — неизвестный исход: не 0/3 и не
       блокировка, контроль не запускается, кэш не заполняется, слот возвращается. */
    {
        d2k_result local;
        early_slot_limit = 1;
        early_make_opts(&opt, 1, 1, 0);
        opt.no_raw = 0;
        g_split_success = -1;
        early_silent_run(f.addr, &opt, &local, NULL);
        g_split_success = 0;
        CHECK(local.verdict == D2K_DV_FLAKY && local.probes == 6 &&
              early_slot_peak >= 1 && !early_slot_used && !early_slot_wrong &&
              find_obs(&local, "whole") && find_obs(&local, "split") &&
              find_obs(&local, "split")->err[0] &&
              !find_obs(&local, "control"),
              "local split refusal became a network answer: verdict=%s probes=%d",
              d2k_verdict_name(local.verdict), local.probes);
    }

    /* Восстановление связи в помощнике сохраняет контрольное наблюдение и
       переносит его в исходном порядке после основного наблюдения. */
    {
        d2k_result rec;
        early_slot_limit = 1;
        early_make_opts(&opt, 1, 1, 0);
        opt.no_raw = 0;
        g_split_success = 1; g_split_connect_failures = 1; g_split_calls = 0;
        early_silent_run(f.addr, &opt, &rec, NULL);
        g_split_success = 0; g_split_connect_failures = 0;
        int isplit = -1, iraw = -1, ictl = -1;
        for (int i = 0; i < rec.ntrace; i++) {
            if (!strcmp(rec.trace[i].probe, "split") && isplit < 0) isplit = i;
            if (!strcmp(rec.trace[i].probe, "transport:raw-connect") && iraw < 0) iraw = i;
            if (!strcmp(rec.trace[i].probe, "transport:tcp-control") && ictl < 0) ictl = i;
        }
        CHECK(isplit >= 0 && iraw == isplit + 1 && ictl == isplit + 2 &&
              rec.trace[isplit].pass == 3 && rec.trace[isplit].fail == 0 &&
              rec.trace[iraw].fail == 1 && rec.trace[ictl].pass == 1 &&
              rec.verdict == D2K_DV_WHOLE_PACKET && !early_slot_used,
              "helper transport recovery lost control observation: split=%d raw=%d ctl=%d",
              isplit, iraw, ictl);
    }
    early_silent_stop(&f);

    /* Отмена во время работы помощника дожидается его и возвращает слот. */
    {
        struct early_silent_fixture cf;
        struct early_cancel_ctx cancel = {0};
        d2k_result stopped_res;
        pthread_t timer;
        CHECK(early_silent_start(&cf), "early cancel listener");
        early_slot_limit = 1;
        early_make_opts(&opt, 1, 1, 0);
        opt.timeout_ms = 160;
        opt.cancel.fn = early_cancel_stop;
        opt.cancel.ctx = &cancel;
        t0 = d2k_now_ms();
        if (pthread_create(&timer, NULL, early_cancel_timer, &cancel) == 0) {
            early_silent_run(cf.addr, &opt, &stopped_res, NULL);
            pthread_join(timer, NULL);
        } else {
            CHECK(0, "cancel timer");
        }
        denied_ms = d2k_now_ms() - t0;
        early_silent_stop(&cf);
        CHECK(stopped_res.stopped && denied_ms < 700 && early_slot_peak >= 1 &&
              !early_slot_used && !early_slot_wrong &&
              !find_obs(&stopped_res, "split") && stopped_res.probes >= 2,
              "cancel did not join helper or release slot: ms=%lld probes=%d held=%d",
              denied_ms, stopped_res.probes, early_slot_used);
    }

    /* Кратковременная потеря: серия каждого вопроса последовательна, база
       даёт смешанный исход, а не ложное 0/3. */
    for (int li = 0; li < 2; li++) {
        long long loss = li ? 240 : 80;
        struct early_loss_fixture lf;
        d2k_result early_loss, serial_loss;
        d2k_opts lo;
        d2k_trigger tr = {0};
        tr.accept = D2K_ACCEPT_SERVERHELLO; tr.len = 2;
        tr.payload[0] = 0x16; tr.payload[1] = 0x03;
        CHECK(early_loss_start(&lf, loss), "loss listener");
        early_make_opts(&lo, 1, 1, 0);
        early_slot_owner = pthread_self();
        early_slot_used = early_slot_peak = early_slot_wrong = 0;
        memset(&early_loss, 0, sizeof early_loss);
        d2k_classify_run(lf.addr, &tr, &lo, &early_loss);
        int early_held = early_slot_used, early_peak = early_slot_peak;
        early_loss_stop(&lf);

        CHECK(early_loss_start(&lf, loss), "serial loss listener");
        early_make_opts(&lo, 0, -1, 0);
        memset(&serial_loss, 0, sizeof serial_loss);
        d2k_classify_run(lf.addr, &tr, &lo, &serial_loss);
        early_loss_stop(&lf);

        const d2k_obs *ew = find_obs(&early_loss, "whole");
        const d2k_obs *sw = find_obs(&serial_loss, "whole");
        int ep = li ? 1 : 2, ef = 3 - ep;
        CHECK(ew && sw && ew->pass == ep && ew->fail == ef &&
              sw->pass == ep && sw->fail == ef,
              "loss %lld changed mixed base: early=%d/%d serial=%d/%d", loss,
              ew ? ew->pass : -1, ew ? ew->fail : -1, sw ? sw->pass : -1, sw ? sw->fail : -1);
        CHECK(early_loss.verdict == D2K_DV_FLAKY && serial_loss.verdict == D2K_DV_FLAKY &&
              !find_obs(&early_loss, "split") && !early_held && early_peak >= 1,
              "loss %lld produced false block or used unfinished base", loss);
        CHECK(early_loss.probes >= serial_loss.probes, "loss probe accounting decreased");
    }
    /* After a direct reply a later missed repeat can only give a mixed
       baseline. The next question cannot change that result. */
    {
        struct early_loss_fixture lf;
        CHECK(early_loss_start(&lf, -1), "second repeat listener");
        early_slot_limit = 1;
        early_make_opts(&opt, 1, 1, 0);
        early_silent_run(lf.addr, &opt, &early, NULL);
        early_loss_stop(&lf);
        const d2k_obs *b = find_obs(&early, "whole");
        CHECK(b && b->pass == 2 && b->fail == 1 && early.verdict == D2K_DV_FLAKY,
              "a single missing repeat must not classify a block");
        CHECK(!early_slot_peak && early.probes == 3,
              "direct reply already excludes split: probes=%d peak=%d", early.probes, early_slot_peak);
    }
}

static void test_socket_fragmented_reply(void)
{
    for (size_t cut = 1; cut < 6; cut++) {
        struct prefix_peer p = {socket(AF_INET, SOCK_STREAM, 0), cut};
        struct sockaddr_in a = {0}; socklen_t alen = sizeof a;
        a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7f000001u);
        CHECK(p.fd >= 0, "socket"); if (p.fd < 0) return;
        if (bind(p.fd, (struct sockaddr *)&a, sizeof a) || listen(p.fd, 1) ||
            getsockname(p.fd, (struct sockaddr *)&a, &alen)) {
            CHECK(0, "loopback setup"); close(p.fd); return;
        }
        pthread_t th;
        if (pthread_create(&th, NULL, serve_prefix, &p)) {
            CHECK(0, "thread"); close(p.fd); return;
        }
        char port[16], err[256], peer[64];
        snprintf(port, sizeof port, "%u", ntohs(a.sin_port));
        d2k_trigger tr = {0}; tr.len = 1; tr.payload[0] = 1;
        tr.accept = D2K_ACCEPT_SERVERHELLO;
        d2k_opts opt = {0}; opt.timeout_ms = 300; opt.no_raw = 1;
        int rc = once_probe("127.0.0.1", port, &tr, &opt, NULL, 0, 0,
                            err, sizeof err, peer, sizeof peer);
        CHECK(rc == 1, "split reply at %zu: rc=%d err=%s", cut, rc, err);
        pthread_join(th, NULL); close(p.fd);
    }
}

static void test_hop_checkpoint_scope(void) {
    d2k_run_cache cache = {0};
    d2k_opts opt = {0};
    d2k_result result = {0};
    d2k_trigger trigger = {0};
    const uint8_t ip[4] = {192, 0, 2, 1};
    unsigned context = 1;
    CHECK(d2k_run_cache_bind(&cache, &context, sizeof context), "bind hop checkpoint");
    opt.run_cache = &cache;
    g_res = &result; g_script = NULL; g_default = "+";
    g_poison_calls = 0; g_hop_box = 0; g_composed_error = 0;
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 12, 1, 1, 0) == 1,
          "initial hop sample");
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 12, 3, 1, 0) == 1 &&
          g_poison_calls == 4, "one sample cannot satisfy three-repeat confirmation");
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 12, 3, 1, 0) == 1 &&
          g_poison_calls == 4, "completed identical hop question repeated");
    context++;
    CHECK(d2k_run_cache_bind(&cache, &context, sizeof context), "rebind hop context");
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 12, 3, 1, 0) == 1 &&
          g_poison_calls == 7, "changed context reused old hop evidence");
    g_default = "e";
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 13, 1, 1, 0) == -1,
          "local hop error not reported");
    g_default = "+";
    CHECK(hop_step(ip, 4, 443, &trigger, &opt, &result, 13, 1, 1, 0) == 1 &&
          g_poison_calls == 9, "local error was cached as a network answer");
    d2k_run_cache_clear(&cache);
    g_default = "-"; g_res = NULL;
    fresh_process();
}


static void test_gate_question_not_repeated(void) {
    d2k_box_props known = {0}; d2k_preflight_meas m; int verdict = -99;
    CHECK(!d2k_preflight_known(&known, &m, &verdict), "unknown gate skipped measurement");
    known.response_gate = D2K_PROP_YES; known.gate_carry = D2K_PROP_NO;
    CHECK(d2k_preflight_known(&known, &m, &verdict) && verdict == 0 && !m.carry_over_rst,
          "test_gate_question_not_repeated: measured negative asked again");
    known.gate_carry = D2K_PROP_YES; known.gate_window = 9; known.gate_pieces = 400;
    known.gate_hello_own = D2K_PROP_YES; known.gate_rtt_ms = 53;
    CHECK(d2k_preflight_known(&known, &m, &verdict) && verdict == 1 &&
          m.window == 9 && m.pieces_needed == 400 && m.hello_own && m.rtt_ms == 53 && !m.probes,
          "test_gate_question_not_repeated: measured positive lost");
    known.gate_window = 0;
    CHECK(!d2k_preflight_known(&known, &m, &verdict), "incomplete positive treated as usable");
    /* A conflict can leave the hello tri unknown while carry=NO survives.
     * Reuse must preserve that UNKNOWN instead of inventing a white hello. */
    known.gate_carry = D2K_PROP_NO; known.gate_window = 1;
    known.gate_hello_own = D2K_PROP_UNKNOWN;
    CHECK(d2k_preflight_known(&known, &m, &verdict) && verdict == 0 && !m.pieces_pass,
          "reusing negative carry invented knowledge of hello source");
    /* Exercise the actual caller: known NO/YES must avoid raw preflight;
     * an unknown answer must still ask it. Other raw questions use this
     * file's existing script, without a socket listener. */
    for (int state = 0; state < 3; state++) {
        d2k_opts opt = {0}; d2k_trigger tr; d2k_result r; char err[100];
        CHECK(!d2k_trigger_tls("gate.example", 1, &tr, err, sizeof err), "gate TLS fixture");
        opt.repeats = opt.seed_repeats = 1; opt.seed_whole = opt.seed_fail = 1;
        opt.control_vouched = 1; opt.timeout_ms = 20;
        snprintf(opt.only, sizeof opt.only, "model-no-poison");
        if (state) opt.known = (d2k_box_props){.response_gate=D2K_PROP_YES,
            .gate_carry=state == 1 ? D2K_PROP_NO : D2K_PROP_YES,
            .gate_window=9, .gate_pieces=400, .gate_hello_own=D2K_PROP_YES, .gate_rtt_ms=53};
        fresh_process();
        g_res = &r; g_ask = -1; g_selftest = "+"; g_default = "-"; g_script = NULL;
        g_split_success = 0; gate_probe_calls = 0;
        d2k_classify_run("198.51.100.7:443", &tr, &opt, &r);
        CHECK(gate_probe_calls == (state == 0), "classifier repeated a known gate question (state=%d)", state);
        const d2k_obs *o = find_obs(&r, "response-gate");
        CHECK(o && o->from_known == (state != 0), "gate knowledge provenance lost");
        CHECK((r.verdict == D2K_DV_RESPONSE_GATE) == (state == 2), "known carry verdict lost");
        if (state) CHECK(!r.preflight.probes, "known answer charged new probes");
    }
    g_res = NULL; fresh_process();
    {
        d2k_run_cache cache={0};
        d2k_opts opt={.run_cache=&cache,.preflight_auto=1,.timeout_ms=20,.repeats=1};
        d2k_trigger tr; d2k_result r={0}; char err[100];
        CHECK(!d2k_trigger_tls("gate.example",1,&tr,err,sizeof err),"gate fixture");
        gate_silent=1;gate_probe_calls=0;
        for(int i=0;i<3;i++) {
            const char *addr=i==2?"198.51.100.8:443":"198.51.100.7:443";
            memset(&r,0,sizeof r);
            bind_run_cache(addr,&tr,&opt);
            measure_response_gate(addr,i==2?"198.51.100.8":"198.51.100.7",&tr,&opt,&r);
            const d2k_obs *o=find_obs(&r,"response-gate");
            CHECK(o && o->from_known==(i==1),"gate reuse scope %d",i);
        }
        CHECK(gate_probe_calls==2,"gate calls=%d",gate_probe_calls);
        gate_silent=0;d2k_run_cache_clear(&cache);
    }
    puts("test_gate_question_not_repeated: checked");
}

/* Срок замера: глухой адрес не может стоить минуты. Срок объявляется
 * вердиктом и трассой, а вопросы после него не задаются. */
static void test_classify_time_limit(void) {
    static const scenario sc = {"limit", NULL, "-", NULL, NULL, 0, NULL, 0, NULL, NULL, 0};
    d2k_result r;
    memset(&r, 0, sizeof r);
    fresh_process();
    g_budget_ms = -1; /* срок уже истёк: локальные пути проходят быстрее 1 мс */
    run(&sc, &r);
    CHECK(strstr(r.reason, "срок замера истёк") != NULL,
          "срок замера не остановил опрос (вердикт %s: %s)",
          d2k_verdict_name(r.verdict), r.reason);
    CHECK(r.verdict == D2K_DV_INCONCLUSIVE, "истечение срока выдано за вердикт %s",
          d2k_verdict_name(r.verdict));
    CHECK(find_obs(&r, "свойство:перекрытие слева") == NULL,
          "вопрос о свойствах задан после истечения срока");
    g_budget_ms = 0;
    fresh_process();
}

static void test_deadline_boundaries(void)
{
    static const script_ent pass[] = {{"badsum-x7", "+"}, {NULL, NULL}};
    const scenario delayed = {"90", pass, "-", NULL, "-", 0, "+", 0, NULL, NULL, 0};
    const scenario quiet = {"102", NULL, "-", NULL, "-", 0, "+", 0, NULL, NULL, 0};
    const char *at[] = {"свойство:перекрытие слева", "свойство:расстояние до коробки", "poison:"};
    const int64_t saved = d2k_clock_offset_ms;
    d2k_result r;
    fresh_process();
    clock_gate = gate_silent = 1;
    run(&delayed, &r);
    CHECK(r.has_hit && !strcmp(r.hit.name, "badsum-x7") && r.duration_ms >= 107000,
          "#90: first neutral ACK after a silent control lost the observation: %s", r.reason);
    g_budget_ms = 60000;
    fresh_process();
    run(&delayed, &r);
    CHECK(!r.has_hit && !r.questions_pending && r.verdict == D2K_DV_INCONCLUSIVE &&
          strstr(r.reason, "срок замера истёк") && !g_poison_calls,
          "#90: explicit whole-run deadline was extended");
    CHECK(!find_obs(&r, "neutral-ack"), "#90: ACK question started after hard deadline");
    g_budget_ms = 43000;
    fresh_process();
    run(&delayed, &r);
    CHECK(!find_obs(&r, "control") && !find_obs(&r, "neutral-ack") && !r.has_hit &&
          r.verdict == D2K_DV_INCONCLUSIVE && strstr(r.reason, "срок замера истёк"),
          "#90: control started after hard deadline");
    g_budget_ms = 0;
    fresh_process();
    run(find_sc("addr-silent"), &r);
    CHECK(!g_poison_calls && !r.has_hit && r.verdict==D2K_DV_ADDRESS,
          "#90: silence extended the property interval");
    clock_gate = gate_silent = 0;
    fresh_process();
    expired_questions = 0;
    expire_at = "свойство:плотная серия";
    run(&delayed, &r);
    CHECK(expired_questions == 1 && r.has_hit && !strcmp(r.hit.name, "badsum-x7"),
          "#102: lost completed observation at the deadline: %s", r.reason);
    for (size_t i = 0; i < sizeof at / sizeof at[0]; i++) {
        fresh_process();
        expired_questions = 0;
        expire_at = at[i];
        run(&quiet, &r);
        CHECK(expired_questions == 1 && !r.has_hit && r.verdict == D2K_DV_INCONCLUSIVE &&
              strstr(r.reason, "срок замера истёк"),
              "#102: %s ran %d times, reason %s", at[i], expired_questions, r.reason);
        if (i == 0)
            CHECK(!find_obs(&r, "свойство:расстояние до коробки, TTL 64") &&
                  !find_obs(&r, "poison:badsum-x7"), "#102: continued after property deadline");
    }
    /* The next question succeeds after the normal interval. A hard
       caller deadline above must not request a continuation. */
    d2k_run_cache saved_run={0};
    fresh_process();
    g_run_cache=&saved_run;
    expire_at=at[0];expired_questions=0;
    run(&delayed,&r);
    CHECK(r.questions_pending && r.verdict==D2K_DV_INCONCLUSIVE && !r.has_hit &&
          expired_questions==1 && saved_run.entries,"no usable measurement checkpoint");
    expire_at=NULL;
    run(&delayed,&r);
    const d2k_obs *base=find_obs(&r,"whole"),*split=find_obs(&r,"split");
    CHECK(r.has_hit && !r.questions_pending && !strcmp(r.hit.name,"badsum-x7") &&
          base && base->seeded && split && split->seeded,"did not resume from prior measurements: %s",r.reason);
    g_run_cache=NULL;d2k_run_cache_clear(&saved_run);
    d2k_clock_offset_ms = saved;
    fresh_process();
}

int main(void)

{
    test_ack_tail();
    test_parallel_base();
    test_early_tcp_overlap();
    if(getenv("BASE_ONLY"))return fails ? 1 : 0;
    test_gate_question_not_repeated();
    if (getenv("GATE_ONLY")) return fails ? 1 : 0;
    test_socket_fragmented_reply();
    if (getenv("PREFIX_ONLY")) return fails ? 1 : 0;
    test_failed_intervention_keeps_property_unknown();
    test_hop_checkpoint_scope();
    if (getenv("INFERENCE_ONLY")) return fails ? 1 : 0;
    test_local_plan_error_is_not_a_property();
    test_known_property_is_not_asked_again();
    test_timestamp_questions_follow_client_profile();
    srv_start();
    test_split_uses_runtime();
    test_split_recovers_only_unsent_transport_failure();
    test_classify_time_limit();
    test_deadline_boundaries();
    bind_list_names();
    if (getenv("CAPTURE")) {
        int i;
        for (i = 0; i < NSC; i++) {
            d2k_result r;
            char s[1400];
            run(&SC[i], &r);
            sig(&r, s, sizeof s);
            printf("{\"%s\", %d, \"%s\"},\n", SC[i].name, r.probes, s);
        }
        return 0;
    }
    test_md5ts_measured_hypothesis();
    test_candidate_checkpoint();
    test_composed_error_is_not_network_failure();
    test_property_error_does_not_skip_fallback_retry();
    test_equivalence();
    test_counts_per_question();
    test_syndata_last();
    test_white_ts();
    test_composite_assembled_for_client_without_ts();
    test_selftest_uses_client_tcp_profile();
    test_syndata_after_misses();
    test_unreachable_axes_not_asked();
    test_props_fields();
    test_sweep_skips_answered();
    test_known_props_skip_questions();
    test_hop_search();
    test_hop_ladder_covers_removed_sweep();
    test_hop_hit_respects_skip();
    test_compose_carries_measured_hops();
    test_urgent_byte_is_a_question();
    test_props_skip_unplannable();
    test_address_silence();
    test_selftest_cache();
    if (fails) {
        printf("повторы: ПРОВАЛОВ %d\n", fails);
        return 1;
    }
    printf("повторы: лишних нет, исходы совпадают\n");
    return 0;
}
