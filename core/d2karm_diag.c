/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 *
 * d2karm_diag.c — полевой инструмент разбора QUIC-плеча без планировщика.
 * Спрашивает коробку теми же вопросами, что и замер (d2k_quic_strategy_measure:
 * провод props.c и стратегия quicarms.c), и печатает трассу шагов с причиной
 * несостоявшегося вопроса. Нужен, чтобы разбирать жалобы по журналам
 * пользователей (#59 и подобные): «0/0» в их журнале больше не догадка.
 *
 * Сборка на роутер:
 *   make -C core release ARCH=arm64 TARGET=aarch64-linux-musl TARGET_FLAGS= \
 *        D2KC_MAIN=d2karm_diag.c D2KC_OUTPUT=d2karm BUILDDIR=/tmp/armtool \
 *        RELEASE_ID=<id>
 * Запуск (на роутере, метка замера обязательна):
 *   /tmp/mnt/<uuid>/d2karm <ip> <sni> [--port 443] [--wait 1500] [--mark 0x2f] [--json]
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "d2k_quic_arms.h"
#include "d2k_quichello.h"
#include "d2k_quicwire.h"
#include "d2k_quicsnap.h"

static const char *note_of(const d2k_quic_arm_step *s) {
    static char buf[192];
    if (s->not_measured == 1) return "не задано: адреса";
    if (s->not_measured == 2) return "не задано: бюджет";
    if (s->not_measured == 3) {
        snprintf(buf, sizeof buf, "не измерено: ");
        d2k_quic_why(buf + strlen(buf), sizeof buf - strlen(buf), s->why);
        return buf;
    }
    if (s->data == D2K_QAD_SERVER_HELLO) return "получен ServerHello, передача HTTP/3 не измерена";
    if (s->data == D2K_QAD_NO_HANDSHAKE) return "ответ есть, рукопожатия нет";
    if (s->data == D2K_QAD_CUT) return "рукопожатие есть, поток встал";
    if (s->data == D2K_QAD_PASS || s->answered == D2K_QUIC_REPEATS) return "прошло";
    if (s->answered > 0) return "неустойчиво, не засчитано";
    return "не прошло";
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <ip> <sni> [--port n] [--wait ms] [--mark hex] [--path p] [--raw snapshot] [--full] [--json]\n", argv[0]);
        return 2;
    }
    const char *ip = argv[1], *sni = argv[2], *path = "/";
    uint32_t wait_ms = 1500, mark = 0;
    uint16_t port = 443;
    const char *raw_path = NULL;
    int json = 0, full = 0, skip_benign = 0, snap_direct = 0, benign = 0;
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--wait") && i + 1 < argc) wait_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            unsigned long p = strtoul(argv[++i], NULL, 10);
            if (p == 0 || p > 65535) { fprintf(stderr, "bad port\n"); return 2; }
            port = (uint16_t)p;
        }
        else if (!strcmp(argv[i], "--mark") && i + 1 < argc) mark = (uint32_t)strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--path") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "--raw") && i + 1 < argc) raw_path = argv[++i];
        else if (!strcmp(argv[i], "--full")) full = 1;
        else if (!strcmp(argv[i], "--skip-benign")) skip_benign = 1;
        else if (!strcmp(argv[i], "--snap-direct")) snap_direct = 1;
        else if (!strcmp(argv[i], "--benign")) benign = 1;
        else if (!strcmp(argv[i], "--json")) json = 1;
    }
    uint8_t trig[D2K_QSNAP_MAX_DGRAMS * (D2K_QW_MAX_DGRAM + 2) + 4];
    size_t trig_len = 0;
    if (raw_path) {
        FILE *f = fopen(raw_path, "rb");
        if (!f) { perror("raw"); return 1; }
        trig_len = fread(trig, 1, sizeof trig, f);
        fclose(f);
        if (trig_len == 0) { fprintf(stderr, "raw empty\n"); return 1; }
    } else if (d2k_quic_probe_initial(sni, trig, sizeof trig, &trig_len) != 0) {
        fprintf(stderr, "initial not built\n");
        return 1;
    }
    char pool[1][D2K_QUIC_ADDR_LEN];
    snprintf(pool[0], sizeof pool[0], "%s", ip);
    d2k_quic_arm_context ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.pool = pool;
    ctx.n_pool = 1;
    ctx.marked = 1;
    ctx.need_complete = 1;
    ctx.measured_only = full ? 0 : 1;
    ctx.path = path;
    ctx.benign_answered = skip_benign;
    d2k_qsnap snap;
    d2k_quic_form form;
    if (d2k_qsnap_is(trig, trig_len) && d2k_qsnap_parse(trig, trig_len, &snap) == 0 &&
        d2k_qsnap_form(&snap, &form) == 0) {
        ctx.form = &form;
        if (form.n > 1) {
            ctx.snap = trig;
            ctx.snap_len = trig_len;
        }
    }
    if (snap_direct) {
        d2k_quic_arm_question q;
        memset(&q, 0, sizeof q);
        q.label = "snap-direct";
        q.addr = ip;
        q.form = &form;
        q.snap = trig;
        q.snap_len = trig_len;
        q.need_complete = 1;
        if (benign) {
            q.blob = d2k_quic_benign;
            q.blob_len = D2K_QUIC_BENIGN_LEN;
            q.copies = 1;
            q.benign = 1;
        }
        d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, sni, path, port, wait_ms, mark);
        printf("verdict=%d app=%llu local=%u reason=%s note=%s\n", (int)d.verdict,
               (unsigned long long)d.app_bytes, (unsigned)d.local_port, d.reason, d.note);
        return 0;
    }
    d2k_hello trigger = {trig, trig_len, NULL, 0, 0, 0};
    d2k_hello control = {NULL, 0, NULL, 0, 0, 0};
    d2k_quic_arm arm = d2k_quic_strategy_measure(&ctx, port, trigger, control, wait_ms, mark);
    printf("%s kind=%d strategy=%d probes=%d incomplete=%d frag_survives=%d\n",
           json ? "{\"step\":\"result\"" : "итог",
           (int)arm.kind, (int)arm.strategy, arm.probes, arm.incomplete,
           (int)arm.frag_survives);
    for (size_t i = 0; i < arm.n_trace && i < D2K_QUIC_ARM_STEPS; i++) {
        const d2k_quic_arm_step *s = &arm.trace[i];
        printf("шаг %zu %s [%s] %d/%d %s%s%s\n", i + 1, s->label,
               s->addr[0] ? s->addr : "-", s->answered, s->sent, note_of(s),
               s->data_note[0] ? "; " : "", s->data_note);
    }
    if (arm.reason[0]) printf("причина: %s\n", arm.reason);
    return 0;
}
