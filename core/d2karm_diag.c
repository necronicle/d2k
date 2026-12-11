/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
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
 *   /tmp/mnt/<uuid>/d2karm <ip> <sni> [--wait 1500] [--mark 0x2f] [--json]
 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "d2k_quic_arms.h"
#include "d2k_quichello.h"
#include "d2k_quicwire.h"

static const char *note_of(const d2k_quic_arm_step *s) {
    static char buf[192];
    if (s->not_measured == 1) return "не задано: адреса";
    if (s->not_measured == 2) return "не задано: бюджет";
    if (s->not_measured == 3) {
        snprintf(buf, sizeof buf, "не измерено: ");
        d2k_quic_why(buf + strlen(buf), sizeof buf - strlen(buf), s->why);
        return buf;
    }
    if (s->data == D2K_QAD_NO_HANDSHAKE) return "ответ есть, рукопожатия нет";
    if (s->data == D2K_QAD_CUT) return "рукопожатие есть, поток встал";
    if (s->data == D2K_QAD_PASS || s->answered == D2K_QUIC_REPEATS) return "прошло";
    if (s->answered > 0) return "неустойчиво, не засчитано";
    return "не прошло";
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <ip> <sni> [--wait ms] [--mark hex] [--path p] [--json]\n", argv[0]);
        return 2;
    }
    const char *ip = argv[1], *sni = argv[2], *path = "/";
    uint32_t wait_ms = 1500, mark = 0;
    int json = 0;
    for (int i = 3; i < argc; i++) {
        if (!strcmp(argv[i], "--wait") && i + 1 < argc) wait_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--mark") && i + 1 < argc) mark = (uint32_t)strtoul(argv[++i], NULL, 0);
        else if (!strcmp(argv[i], "--path") && i + 1 < argc) path = argv[++i];
        else if (!strcmp(argv[i], "--json")) json = 1;
    }
    uint8_t trig[D2K_QW_MAX_DGRAM];
    size_t trig_len = 0;
    if (d2k_quic_probe_initial(sni, trig, sizeof trig, &trig_len) != 0) {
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
    ctx.measured_only = 1;
    ctx.path = path;
    d2k_hello trigger = {trig, trig_len, NULL, 0, 0, 0};
    d2k_hello control = {NULL, 0, NULL, 0, 0, 0};
    d2k_quic_arm arm = d2k_quic_strategy_measure(&ctx, 443, trigger, control, wait_ms, mark);
    printf("%s kind=%d strategy=%d probes=%d incomplete=%d frag_survives=%d\n",
           json ? "{\"step\":\"result\"" : "итог",
           (int)arm.kind, (int)arm.strategy, arm.probes, arm.incomplete,
           (int)arm.frag_survives);
    for (size_t i = 0; i < arm.n_trace && i < D2K_QUIC_ARM_STEPS; i++) {
        const d2k_quic_arm_step *s = &arm.trace[i];
        printf("шаг %zu %s [%s] %d/%d %s%s%s\n", i + 1, s->label,
               s->addr[0] ? s->addr : "-", s->answered, s->sent, note_of(s),
               s->data ? "; " : "", s->data ? s->data_note : "");
    }
    if (arm.reason[0]) printf("причина: %s\n", arm.reason);
    return 0;
}
