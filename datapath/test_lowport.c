/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "d2k_lowport.h"
#include "d2k_lowport_rules.h"

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static d2k_ct_tuple flow4(unsigned sport, unsigned dport) {
    d2k_ct_tuple t;
    memset(&t, 0, sizeof t);
    t.family = 4; t.proto = 17;
    t.src[0] = 10; t.src[3] = 2;
    t.dst[0] = 203; t.dst[1] = 0; t.dst[2] = 113; t.dst[3] = 7;
    put16(t.sport_be, sport);
    put16(t.dport_be, dport);
    return t;
}

typedef struct { uint16_t busy[16]; size_t n; } busy_set;
static int busy_fn(void *ctx, uint8_t family, uint16_t port) {
    (void)family;
    busy_set *b = ctx;
    for (size_t i = 0; i < b->n; i++) if (b->busy[i] == port) return 1;
    return 0;
}

static unsigned expired_calls;
static uint16_t expired_port;
static void expire_fn(void *ctx, const d2k_ct_tuple *t, uint16_t port, uint64_t gen) {
    (void)ctx; (void)t; (void)gen;
    expired_calls++;
    expired_port = port;
}

static void test_allocator(void) {
    d2k_lowport *t = d2k_lowport_new(D2K_LOWPORT_SLOTS);
    assert(t);
    busy_set b = {.busy = {442, 441, 440, 0}, .n = 3};
    d2k_lowport_set_busy(t, busy_fn, &b);
    d2k_ct_tuple a = flow4(40000, 443), c = flow4(40001, 443);
    uint16_t p1 = 0, p2 = 0;
    int is_new = 0;
    char why[96];
    assert(d2k_lowport_claim(t, &a, 11, 1000, &p1, &is_new, why, sizeof why) == 0);
    assert(is_new && p1 == 439);
    /* Соседний поток не получает тот же порт и не трогает чужую четвёрку. */
    assert(d2k_lowport_claim(t, &c, 12, 1000, &p2, &is_new, why, sizeof why) == 0);
    assert(is_new && p2 == 438);
    /* Тот же поток — тот же порт, без нового правила. */
    uint16_t again = 0;
    assert(d2k_lowport_claim(t, &a, 13, 2000, &again, &is_new, why, sizeof why) == 0);
    assert(!is_new && again == 439);
    uint64_t gen = 0;
    assert(d2k_lowport_lookup(t, &a, &again, &gen) == 0 && again == 439 && gen == 13);
    assert(d2k_lowport_lookup(t, &c, &again, &gen) == 0 && again == 438);
    /* Снятие возвращает порт только этому потоку. */
    uint16_t out = 0;
    assert(d2k_lowport_release(t, &a, &out, &gen) == 0 && out == 439 && gen == 13);
    assert(d2k_lowport_lookup(t, &a, &again, &gen) != 0);
    assert(d2k_lowport_lookup(t, &c, &again, &gen) == 0 && again == 438);
    d2k_ct_tuple d = flow4(40002, 443);
    assert(d2k_lowport_claim(t, &d, 14, 3000, &out, &is_new, why, sizeof why) == 0);
    assert(is_new && out == 439);
    /* Все порты заняты — честный отказ с причиной. */
    d2k_lowport *t2 = d2k_lowport_new(4);
    assert(t2);
    busy_set b2 = {.n = 9};
    for (int i = 1; i < 10; i++) b2.busy[i - 1] = (uint16_t)i;
    d2k_lowport_set_busy(t2, busy_fn, &b2);
    d2k_ct_tuple e = flow4(40003, 10);
    assert(d2k_lowport_claim(t2, &e, 1, 0, &out, &is_new, why, sizeof why) != 0);
    assert(strstr(why, "нет свободного порта") != NULL);
    d2k_ct_tuple shortdst = flow4(40004, 1);
    assert(d2k_lowport_claim(t2, &shortdst, 1, 0, &out, &is_new, why, sizeof why) != 0);
    d2k_lowport_free(t2);
    /* Истечение снимает запись и сообщает порт для снятия правила. */
    expired_calls = 0;
    expired_port = 0;
    assert(d2k_lowport_sweep(t, 1000 + D2K_LOWPORT_TTL_NS - 1, expire_fn, NULL) == 0);
    assert(d2k_lowport_sweep(t, 1000 + D2K_LOWPORT_TTL_NS, expire_fn, NULL) == 1);
    assert(expired_calls == 1 && expired_port == 438);
    assert(d2k_lowport_lookup(t, &c, &again, &gen) != 0);
    assert(d2k_lowport_lookup(t, &d, &again, &gen) == 0 && again == 439);
    assert(d2k_lowport_sweep(t, 3000 + D2K_LOWPORT_TTL_NS, expire_fn, NULL) == 1);
    assert(expired_calls == 2 && expired_port == 439);
    d2k_lowport_free(t);
}

static void pause_ms(void) {
    struct timespec nap = {0, 10000000};
    nanosleep(&nap, NULL);
}

static void wait_for(int (*ok)(void *), void *ctx) {
    for (int i = 0; !ok(ctx); i++) {
        assert(i < 500);
        pause_ms();
    }
}

static d2k_lowport_rules *g_rules;
static d2k_ct_tuple g_orig;
static uint16_t g_port;
static uint64_t g_gen;
static int d2k_lowport_rules_gate(void *ctx,const d2k_ct_tuple *flow,
                                  uint16_t port,uint64_t gen,int prepare) {
    return d2k_lowport_rules_request(ctx,flow,gen,1,prepare,&port)==1;
}
static int gate_ready(void *unused) {
    (void)unused;
    d2k_lowport_rules_poll(g_rules);
    return d2k_lowport_rules_gate(g_rules, &g_orig, g_port, g_gen, 0);
}

static char *read_all(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return strdup("");
    fseek(fp, 0, SEEK_END);
    long n = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    char *s = malloc((size_t)n + 1);
    assert(s);
    size_t got = fread(s, 1, (size_t)n, fp);
    s[got] = '\0';
    fclose(fp);
    return s;
}

static void test_rules(void) {
    char dir[] = "/tmp/d2k-lowport-test-XXXXXX";
    char *tmp = mkdtemp(dir);
    assert(tmp);
    const char *script =
        "#!/bin/sh\n"
        "printf '%s' \"$0\" >> calls; for a in \"$@\"; do printf ' %s' \"$a\" >> calls; done; printf '\\n' >> calls\n"
        "case \"$0\" in *ip6tables) fam=v6;; *) fam=v4;; esac\n"
        "if [ \"$fam\" = v6 ]; then exit 2; fi\n"
        "if [ \"$5\" = POSTROUTING ]; then\n"
        "  case \"$4\" in -C) exit 1;; -I|-D) exit 0;; esac\n"
        "fi\n"
        "if [ \"$4\" = -N ] || [ \"$4\" = -F ] || [ \"$4\" = -X ]; then exit 0; fi\n"
        "op=$4\n"
        "case \"$op\" in\n"
        "-C) [ -f \"rule-${fam}\" ]; exit $? ;;\n"
        "-A)\n"
        "    if [ ! -f fast ]; then sleep 1; fi\n"
        "    [ \"$1\" = -w ] && [ \"$2\" = -t ] && [ \"$3\" = nat ] || exit 2\n"
        "    [ \"$5\" = D2K_LSP ] && [ \"$6 $7\" = '-p udp' ] || exit 2\n"
        "    [ \"$8\" = -s ] && [ \"${10}\" = -d ] || exit 2\n"
        "    [ \"${12} ${14} ${16} ${17} ${18}\" = '--sport --dport -j MASQUERADE --to-ports' ] || exit 2\n"
        "    [ \"$9 ${11} ${13} ${15}\" = '10.0.0.2 203.0.113.7 40000 443' ] || exit 2\n"
        "    [ -f fast ] || [ \"${19}\" = 439 ] || exit 2\n"
        "    [ \"${19}\" -gt 0 ] && [ \"${19}\" -lt 443 ] || exit 2\n"
        "    : > \"rule-${fam}\"; exit 0;;\n"
        "-D) rm -f \"rule-${fam}\"; exit 0;;\n"
        "esac\n"
        "exit 0\n";
    char path[512];
    for (int i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "%s/%s", tmp, i ? "ip6tables" : "iptables");
        FILE *fp = fopen(path, "w");
        assert(fp);
        fputs(script, fp);
        fclose(fp);
        chmod(path, 0700);
    }
    snprintf(path, sizeof path, "%s/calls", tmp);
    char oldpath[2048];
    const char *old = getenv("PATH");
    snprintf(oldpath, sizeof oldpath, "%s", old ? old : "");
    char newpath[4096];
    snprintf(newpath, sizeof newpath, "%s:%s", tmp, oldpath);
    setenv("PATH", newpath, 1);

    char savedcwd[1024];
    assert(getcwd(savedcwd, sizeof savedcwd));
    assert(chdir(tmp) == 0);
    g_rules = d2k_lowport_rules_start(4, 32);
    assert(g_rules);
    g_orig = flow4(40000, 443);
    g_orig.src[3] = 2;
    g_port = 439;
    g_gen = 7;
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int first = d2k_lowport_rules_gate(g_rules, &g_orig, g_port, g_gen, 1);
    clock_gettime(CLOCK_MONOTONIC, &end);
    double elapsed = (end.tv_sec - start.tv_sec) + (end.tv_nsec - start.tv_nsec) * 1e-9;
    fprintf(stderr, "slow rule, first call %.4f s\n", elapsed);
    assert(elapsed < 0.25 && !first);
    int accepted = 0;
    for (int i = 0; i < 500 && !accepted; i++) {
        d2k_lowport_rules_poll(g_rules);
        if (d2k_lowport_rules_gate(g_rules, &g_orig, g_port, g_gen, 1)) accepted = 1;
        else pause_ms();
    }
    assert(accepted);
    wait_for(gate_ready, NULL);
    assert(!d2k_lowport_rules_gate(g_rules, &g_orig, g_port, g_gen + 1, 0));
    assert(!d2k_lowport_rules_gate(g_rules, &g_orig, g_port + 1, g_gen, 0));
    char *calls = read_all(path);
    assert(strstr(calls, "-t nat -A D2K_LSP -p udp -s 10.0.0.2 -d 203.0.113.7 --sport 40000 --dport 443 -j MASQUERADE --to-ports 439"));
    assert(strstr(calls, "-t nat -I POSTROUTING -j D2K_LSP"));
    free(calls);
    d2k_lowport_rules_forget(g_rules, &g_orig, g_port, g_gen - 1);
    assert(gate_ready(NULL));
    const char *arpath = path;
    calls = read_all(arpath);
    assert(!strstr(calls, "-t nat -D D2K_LSP"));
    free(calls);
    d2k_lowport_rules_forget(g_rules, &g_orig, g_port, g_gen);
    for (int i = 0; i < 100; i++) {
        d2k_lowport_rules_poll(g_rules);
        pause_ms();
    }
    calls = read_all(arpath);
    assert(strstr(calls, "-t nat -D D2K_LSP -p udp -s 10.0.0.2 -d 203.0.113.7 --sport 40000 --dport 443 -j MASQUERADE --to-ports 439"));
    free(calls);
    /* A late worker completion after a hold deadline must remove the NAT
       rule, not make it available for a later flow with the same tuple. */
    assert(!d2k_lowport_rules_gate(g_rules,&g_orig,g_port,g_gen+1,1));
    d2k_lowport_rules_forget(g_rules,&g_orig,0,g_gen+1);
    for (int i=0;i<170;i++) {
        d2k_lowport_rules_tick(g_rules,2);
        assert(!d2k_lowport_rules_gate(g_rules,&g_orig,g_port,g_gen+1,0));
        pause_ms();
    }
    assert(access("rule-v4",F_OK)!=0);
    FILE *fast = fopen("fast", "w");
    assert(fast);
    fclose(fast);
    uint16_t dynamic = 0;
    int result = d2k_lowport_rules_request(g_rules, &g_orig, g_gen+2, 3, 1, &dynamic);
    assert(result == -1);
    for (int i = 0; i < 200 && result == -1; ++i) {
        pause_ms();
        result = d2k_lowport_rules_request(g_rules, &g_orig, g_gen+2, 4, 0, &dynamic);
    }
    assert(result == 1 && dynamic > 0 && dynamic < 443);
    unlink("fast");
    d2k_lowport_rules_stop(g_rules);
    setenv("PATH", oldpath, 1);
    assert(chdir(savedcwd) == 0);
    char rmcmd[512];
    for (int i = 0; i < 2; i++) {
        snprintf(rmcmd, sizeof rmcmd, "rm -f %s/%s %s/rule-v4 %s/rule-v6 %s/calls",
                 tmp, i ? "ip6tables" : "iptables", tmp, tmp, tmp);
        assert(system(rmcmd) == 0);
    }
    assert(rmdir(tmp) == 0);
}

int main(void) {
    char root[] = "/tmp/d2k-port-proc-XXXXXX";
    assert(mkdtemp(root));
    char file[256];
    snprintf(file, sizeof file, "%s/udp", root);
    FILE *f = fopen(file, "w");
    assert(f);
    fputs("sl local_address rem_address\n  2: 00000000:01BA 00000000:0000 07\n", f);
    fclose(f);
    assert(d2k_lowport_proc_busy(root, 4, 442));
    unlink(file);
    snprintf(file, sizeof file, "%s/nf_conntrack", root);
    f = fopen(file, "w");
    assert(f);
    fputs("udp sport=443 dport=8800\n", f);
    fclose(f);
    assert(d2k_lowport_proc_busy(root, 4, 443));
    assert(!d2k_lowport_proc_busy(root, 4, 44));
    unlink(file);
    rmdir(root);
    test_allocator();
    test_rules();
    printf("lowport: passed\n");
    return 0;
}
