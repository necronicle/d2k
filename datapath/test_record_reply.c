/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 */
#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
/* The fixture installs its private iptables tools inside assertions.
 * Keep them active even for optimized cross-builds. */
#undef NDEBUG
#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "d2k_hello.h"
#include "d2k_nat.h"
#include "d2k_plantlv.h"
#include "d2k_record_reply_rules.h"
#include "d2k_session.h"

static d2k_session *session;
static d2k_record_rules *rules;
static d2k_result result;
static uint64_t generation;
static d2k_ct_tuple external;
static uint8_t hello[2048];
static size_t hello_len;
static uint64_t ticks;

static void pause_ms(void) {
    struct timespec nap = {0, 10000000};
    nanosleep(&nap, NULL);
}

static void put16(uint8_t *p, unsigned v) { p[0] = v >> 8; p[1] = v; }

static int mapping(const char *path, const d2k_ct_tuple *client, d2k_ct_tuple *reply) {
    (void)path;
    *reply = *client;
    memcpy(reply->src, client->dst, 16);
    memcpy(reply->dst, client->src, 16);
    reply->dst[0] = 33; /* externally visible SNAT address and port */
    memcpy(reply->sport_be, client->dport_be, 2);
    memcpy(reply->dport_be, client->sport_be, 2);
    reply->dport_be[0]++;
    return 0;
}

static int gate(void *ctx, const d2k_ct_tuple *reply, uint64_t gen, int prepare) {
    generation = gen;
    external = *reply;
    return d2k_record_rules_gate(ctx, reply, gen, prepare);
}

static void packet(int family, int proto, unsigned port, int flags, int data) {
    uint8_t p[4096] = {0}, out[8192];
    size_t h = family == 4 ? 20 : 40;
    size_t l4 = proto == 6 ? 20 : 8;
    size_t total = h + l4 + (data ? hello_len : 0);
    if (family == 4) {
        p[0] = 0x45; put16(p+2,total); p[9] = proto; p[12] = 10; p[16] = 20;
    } else {
        p[0] = 0x60; put16(p+4,total-h); p[6] = proto; p[8] = 10; p[24] = 20;
    }
    put16(p+h,port);
    put16(p+h+2, 8000 + port % 100);
    if (proto == 6) {
        p[h+7] = flags == 2 ? 20 : 21;
        p[h+12] = 0x50;
        p[h+13] = (uint8_t)flags;
        put16(p+h+14,4096);
    } else put16(p+h+4,total-h);
    if (data) memcpy(p+h+l4,hello,hello_len);
    d2k_session_packet_mtu(session,p,total,++ticks,1400,out,sizeof out,&result);
    assert(result.verdict == D2K_VERDICT_ACCEPT);
}

static void handshake(int family, unsigned port) {
    packet(family,6,port,2,0);
    packet(family,6,port,16,0);
}

static void original(int family, unsigned port) {
    packet(family,6,port,24,1);
    assert(!result.record_shift_new && !result.applied && !result.n_out);
    assert(result.skipped && !strcmp(result.skipped,"TLS record reply rule is not ready"));
    const d2k_journal *journal = d2k_session_journal(session);
    size_t count = d2k_journal_count(journal);
    assert(count);
    const d2k_jrn_entry *last = d2k_journal_at(journal, count - 1);
    assert(last && last->kind == D2K_JRN_PLAN_REFUSED);
    assert(last->code == D2K_REFUSE_CONTEXT);
    assert(!d2k_session_record_reply_active(session,&external));
}

static void check_reply(const d2k_ct_tuple *t, int active) {
    uint8_t p[60] = {0}, out[60];
    size_t h = t->family == 4 ? 20 : 40;
    if (t->family == 4) {
        p[0] = 0x45; put16(p+2,h+20); p[9] = 6;
        memcpy(p+12,t->src,4); memcpy(p+16,t->dst,4);
    } else {
        p[0] = 0x60; put16(p+4,20); p[6] = 6;
        memcpy(p+8,t->src,16); memcpy(p+24,t->dst,16);
    }
    memcpy(p+h,t->sport_be,2); memcpy(p+h+2,t->dport_be,2);
    p[h+12] = 0x50; p[h+13] = 16;
    unsigned ack = (unsigned)(21 + hello_len);
    put16(p+h+10,ack+5);
    assert(d2k_session_record_plain_reply(session,p,h+20) == !active);
    size_t len; int reply; const char *why;
    assert(d2k_session_record_shift_packet(session,p,h+20,out,sizeof out,&len,&reply,&why) == active);
    if (active) assert(reply && len == h+20 && (unsigned)(out[h+10]*256+out[h+11]) == ack);
}

static void wait_file(const char *path) {
    for (int i = 0; i < 500 && access(path,F_OK); i++) pause_ms();
    if (access(path,F_OK)) fprintf(stderr,"missing fake iptables marker %s\n",path);
    assert(!access(path,F_OK));
}

static void sweep(void) {
    d2k_record_rules_poll(rules);
    d2k_record_rules_sweep(rules,d2k_session_record_owner,session);
}

static void test_active_flow(void) {
    for (int i = 0; !d2k_record_rules_poll(rules); i++) {
        assert(i < 500);
        pause_ms();
    }
    handshake(6,41000);
    for (int i = 0; !d2k_record_rules_gate(rules,&external,generation,0); i++) {
        assert(i < 500);
        pause_ms();
    }
    packet(6,6,41000,24,1);
    if (!result.record_shift_new) fprintf(stderr,"record shift: %s, gen=%llu\n",result.skipped,(unsigned long long)generation);
    assert(result.record_shift_new && result.record_shift_len == 60 + hello_len + 5);
    assert(d2k_session_record_shift_commit(session,&result));
    ticks += 1000;
    d2k_session_expire(session,ticks,1);
    assert(d2k_session_record_reply_active(session,&external));
    sweep();
    check_reply(&external,1);
}

/* Fake tools run as genuine children of the production executor. Input to
 * -C/-A/-D is the translated reply tuple. No system firewall is reachable. */
static const char script[] =
    "#!/bin/sh\n"
    "case \"$5\" in PREROUTING) [ \"$4\" != -C ]; exit;; esac\n"
    "[ \"$#\" -gt 6 ] || exit 0\n"
    "op=$4; shift 5\n"
    "[ \"$1\" = -p ] && [ \"$2\" = tcp ] && [ \"$3\" = -s ] && [ \"$5\" = -d ] || exit 2\n"
    "case \"$0\" in *ip6tables) [ \"$4 $6\" = '1400:: 2100::' ] || exit 2;;\n"
    "*) [ \"$4 $6\" = '20.0.0.0 33.0.0.0' ] || exit 2;; esac\n"
    "shift 6; [ \"$1 $3\" = '--sport --dport' ] || exit 2; sport=$2; port=$4; shift 4\n"
    "[ \"$sport\" = \"$((8000+(port-256)%100))\" ] && "
    "[ \"$*\" = '--tcp-flags SYN,ACK ACK -j NFQUEUE --queue-num 33111' ] || exit 2\n"
    "case \"$op\" in\n"
    "-C) [ -f \"rule-$port\" ];;\n"
    "-A) : > \"start-$port\"; case $port in\n"
    "41257) while [ ! -f release ]; do /bin/sleep 0.01; done;;\n"
    "41259) exec /bin/sleep 12;;\n"
    "41260) exit 4;; esac; : > \"rule-$port\";;\n"
    "-D) /bin/rm -f \"rule-$port\"; : > \"removed-$port\";;\n"
    "*) exit 2;; esac\n";

static void test_delay_overflow_late_reuse(void) {
    d2k_ct_tuple active = external;
    handshake(4,41001);
    wait_file("start-41257");
    uint64_t stale = generation;
    check_reply(&active,1);
    check_reply(&external,0);
    for (int family = 4; family <= 6; family += 2) {
        for (unsigned i = 0; i < 3; i++) {
            packet(family,17,42010+i,0,0);
            assert(!result.applied && !result.n_out);
            handshake(family,41010+i);
            original(family,41010+i);
        }
    }
    original(4,41001);
    packet(4,6,41001,0x14,0); /* close before the install returns */
    handshake(4,41001);
    assert(generation != stale);
    FILE *f = fopen("release","w"); assert(f); fclose(f);
    wait_file("rule-41257");
    for (int i = 0; !d2k_record_rules_poll(rules); i++) {
        assert(i < 500);
        pause_ms();
    }
    assert(!d2k_record_rules_gate(rules,&external,generation,0));
    check_reply(&external,0);
    original(4,41001);
    sweep();
    wait_file("removed-41257");
    assert(access("removed-41256",F_OK) && !access("rule-41256",F_OK));
    check_reply(&active,1);
    for (int i = 0; !d2k_record_rules_poll(rules); i++) {
        assert(i < 500);
        pause_ms();
    }
    /* Only a fresh install after the previous removal can arm this tuple. */
    handshake(4,41001);
    for (int i = 0; !d2k_record_rules_gate(rules,&external,generation,0); i++) {
        assert(i < 500);
        pause_ms();
    }
    packet(4,6,41001,24,1);
    assert(result.record_shift_new && d2k_session_record_shift_commit(session,&result));
    check_reply(&external,1);
}

static void test_failure(unsigned port, const char *start) {
    handshake(4,port);
    wait_file(start);
    /* With capacity one the only completion is the failing installation. */
    for (int i = 0; !d2k_record_rules_poll(rules); i++) {
        assert(i < 500);
        pause_ms();
    }
    original(4,port);
    check_reply(&external,0);
    packet(4,6,port,16,0);
    assert(!result.record_shift_new && !result.n_out);
    sweep();
    for (int i = 0; !d2k_record_rules_poll(rules); i++) {
        assert(i < 500);
        pause_ms();
    }
}

/* Observations are delivered by the strict queue after translation, in the
 * original TCP coordinates. A one-sided FIN must survive the idle sweep. */
static void test_orderly_close(void) {
    uint8_t p[40] = {0x45};
    unsigned client_end = (unsigned)(21 + hello_len + 1);
    put16(p+2,sizeof p); p[9] = 6; p[12] = 10; p[16] = 20;
    put16(p+20,41001); put16(p+22,8001);
    put16(p+26,client_end-1);
    p[32] = 0x50; p[33] = 0x11;
    d2k_session_observe_tcp(session,p,sizeof p,++ticks);
    ticks += 1000;
    d2k_session_expire(session,ticks,1);
    sweep();
    assert(!access("rule-41257",F_OK));

    p[12] = 20; p[16] = 10;
    put16(p+20,8001); put16(p+22,41001);
    put16(p+26,100); put16(p+30,client_end);
    d2k_session_observe_tcp(session,p,sizeof p,++ticks);
    p[12] = 10; p[16] = 20;
    put16(p+20,41001); put16(p+22,8001);
    put16(p+26,client_end); put16(p+30,101); p[33] = 0x10;
    d2k_session_observe_tcp(session,p,sizeof p,++ticks);
    ticks += 1000;
    d2k_session_expire(session,ticks,1);
    sweep();
    for (int i = 0; !access("rule-41257",F_OK); i++) {
        assert(i < 500);
        pause_ms();
    }
    assert(!access("rule-41256",F_OK));
}

int main(void) {
    char dir[] = "/tmp/d2k-reply-XXXXXX";
    assert(mkdtemp(dir) && !chdir(dir));
    FILE *f = fopen("iptables","w"); assert(f);
    assert(fputs(script,f) >= 0 && !fclose(f));
    assert(!chmod("iptables",0700) && !symlink("iptables","ip6tables"));
    assert(!setenv("PATH",dir,1));
    uint8_t tlv[256]; size_t len; char error[160]; d2k_plan *plan = NULL;
    assert(!d2k_plan_text_to_tlv("d2k-plan 1 22\nproto tcp tls\nrecord-boundary 20\norder forward\n",
                                 tlv,sizeof tlv,&len,error,sizeof error));
    assert(!d2k_plan_load(tlv,len,&plan,error,sizeof error));
    assert(!d2k_hello_from_profile(D2K_SHAPE_LEGACY,"example.com",hello,sizeof hello,&hello_len));
    session = d2k_session_new(64,64);
    rules = d2k_record_rules_start(33111,64,1);
    assert(session && rules);
    d2k_session_set_record_gate(session,gate,rules);
    d2k_session_set_plan(session,plan);
    d2k_nat_reply_hook = mapping;
    test_active_flow();
    test_delay_overflow_late_reuse();
    test_failure(41003,"start-41259");
    test_failure(41004,"start-41260");
    test_orderly_close();
    d2k_record_rules_stop(rules);
    d2k_session_free(session);
    /* Only files from the private fixture are in this directory. */
    DIR *fixture = opendir(".");
    assert(fixture);
    struct dirent *entry;
    while ((entry = readdir(fixture)) != NULL)
        if (strcmp(entry->d_name,".") && strcmp(entry->d_name,".."))
            assert(!unlink(entry->d_name));
    assert(!closedir(fixture) && !chdir("/") && !rmdir(dir));
    puts("async record reply: delay, overflow, timeout, failure, generation, cleanup OK");
    return 0;
}
