/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* trial_wire_cli.c — ПРИБОР, НЕ ПРОДУКТ. Гоняет тройной опыт по адресу.
 *
 * Запуск:
 *   d2k-trial-wire --ip 1.2.3.4 --port 443 --file hello.bin --off 40 --len 12
 *                  [--decoy a] [--wait 600] [--mark 0]
 *
 * Байты клиента берутся из файла как есть. Подстановка по умолчанию — та же
 * длина из одного байта, чтобы различалось только содержимое.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "d2k_overlap_trial.h"

static volatile sig_atomic_t g_stop;
static void on_sig(int s) { (void)s; g_stop = 1; }

int main(int argc, char **argv) {
    const char *ip = NULL, *file = NULL;
    uint16_t port = 0;
    size_t off = 0, len = 0;
    int decoy_byte = 'a', family = 4;
    uint32_t wait_ms = 1500, mark = 0;
    int raw = 0;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--ip") && i + 1 < argc) { ip = argv[++i]; }
        else if (!strcmp(argv[i], "--port") && i + 1 < argc) { port = (uint16_t)atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--file") && i + 1 < argc) { file = argv[++i]; }
        else if (!strcmp(argv[i], "--off") && i + 1 < argc) { off = (size_t)atoi(argv[++i]); }
        /* --len 0 — законное значение: «без подстановки». Это нужно контролю:
           без участка штатный путь ничего не меняет и обязан работать. */
        else if (!strcmp(argv[i], "--len") && i + 1 < argc) { len = (size_t)atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--decoy") && i + 1 < argc) { decoy_byte = argv[++i][0]; }
        else if (!strcmp(argv[i], "--wait") && i + 1 < argc) { wait_ms = (uint32_t)atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--mark") && i + 1 < argc) { mark = (uint32_t)strtoul(argv[++i], NULL, 0); }
        else if (!strcmp(argv[i], "--family") && i + 1 < argc) { family = atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--raw")) { raw = 1; }
    }
    if (!ip || !port || !file) {
        fprintf(stderr, "нужны --ip --port --file --off --len\n");
        return 2;
    }
    static uint8_t hello[65536];
    FILE *f = fopen(file, "rb");
    if (!f) { perror("file"); return 2; }
    const size_t n = fread(hello, 1, sizeof hello, f);
    fclose(f);
    if (n < off + len) { fprintf(stderr, "файл короче участка\n"); return 2; }

    static uint8_t decoy[4096];
    if (len > sizeof decoy) { fprintf(stderr, "участок слишком велик\n"); return 2; }
    memset(decoy, decoy_byte, len);

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    d2k_trial_wire_opt o;
    memset(&o, 0, sizeof o);
    o.ip = ip; o.port = port; o.family = family;
    o.hello = hello; o.hello_len = n;
    o.name_off = off; o.name_len = len;
    o.decoy = decoy;
    o.mark = mark; o.wait_ms = wait_ms; o.stop = &g_stop; o.raw = raw;

    char why[256];
    const d2k_trial_res r = d2k_trial_wire(&o, why, sizeof why);
    printf("исход=%d %s\n", (int)r, why);
    return r == D2K_TRIAL_NO_DATA ? 1 : 0;
}
