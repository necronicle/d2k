/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_d2kask.c — проверки командной утилиты d2kask (задача 5в).
 *
 * ЧЁРНЫЙ ЯЩИК, И ЭТО НАМЕРЕННО. d2kask.c — CLI с main(), тем же приёмом, что
 * ctlprobe.c/planlab.c/d2kd.c в этом дереве: файл с main() собирается в СВОЙ
 * бинарник и не превращается во второй объектник для линковки с чужим
 * main() в отдельном тестовом бинарнике. Смысл её разбора аргументов и
 * печати проверяется тем же способом, что смысл протокола в test_link.c —
 * настоящим запуском настоящего бинарника, а не чтением её кода на глаз.
 *
 * ЧАСТЬ A — разбор аргументов, БЕЗ ctlprobe и БЕЗ сети: все проверки этого
 * блока отказывают ДО d2k_link_open, поэтому им сокет не нужен вовсе.
 * Каждая проверяет ОДНУ причину отказа по отдельной, отличимой подстроке —
 * не "упало", а "упало вот почему".
 *
 * ЧАСТЬ B — отказ среды (сокет не открылся) — тоже без ctlprobe, путь к
 * сокету заведомо не существует.
 *
 * ЧАСТЬ C — сквозные проверки печати против НАСТОЯЩЕГО ctlprobe и петли-
 * мишени test_stand.h, тем же приёмом, что test_compose.c (probe/driver_run/
 * stand): d2k_props_ask там уже проверена по существу (все YES/NO/UNKNOWN
 * пути) — здесь проверяется НАДСТРОЙКА, которую добавляет именно d2kask:
 * различение "вопрос не задан" от "задан, но без однозначного ответа" в
 * ПЕЧАТИ, а не в векторе. Сценарии C1/C2/C3 — те же b3/b1/b4 из
 * test_compose.c, но наблюдаемые через stdout бинарника, а не через
 * возвращённую структуру.
 */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "d2k_hello.h"
#include "d2k_link.h"
/* Только ради D2K_KEY_WIRE_LEN — поддельный управляющий сокет (fakectl_run
 * ниже, круг правок 2 задачи 5) строит кадры событий руками, тем же
 * приёмом, что test_link.c/test_compose.c: ширина ключа нужна настоящая, а
 * не переизобретённая здесь копией. */
#include "d2k_ctlsrv.h"
#include "test_stand.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

/* --------------------------------------------------------------------
 * Запуск d2kask как чёрного ящика: argv, захват stdout/stderr/кода выхода.
 * -------------------------------------------------------------------- */

typedef struct {
    char out[16384];
    char errbuf[4096];
    int  exit_code;
} run_result;

/* argv — NULL-терминированный массив, argv[0] игнорируется execv (там всё
 * равно путь к бинарнику), но по соглашению это имя программы. Читает оба
 * потока через poll ПАРАЛЛЕЛЬНО — раздельным чтением "сначала out, потом
 * err" рисковали бы дедлоком: ребёнок мог заполнить один канал и заблокироваться
 * на записи в него, ожидая, что кто-то читает, пока родитель читает другой. */
static int run_d2kask(char *const argv[], run_result *r) {
    memset(r, 0, sizeof *r);
    int outpipe[2], errpipe[2];
    if (pipe(outpipe) < 0) { return -1; }
    if (pipe(errpipe) < 0) { close(outpipe[0]); close(outpipe[1]); return -1; }

    pid_t pid = fork();
    if (pid < 0) {
        close(outpipe[0]); close(outpipe[1]); close(errpipe[0]); close(errpipe[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(outpipe[1], STDOUT_FILENO);
        dup2(errpipe[1], STDERR_FILENO);
        close(outpipe[0]); close(outpipe[1]);
        close(errpipe[0]); close(errpipe[1]);
        /* D2KASK_BIN — переопределение пути к бинарнику, которое использует
           только цель `san` в Makefile: обычный прогон проверяет "./d2kask"
           (собранный вместе с этим тестом обычной целью), санитайзерный —
           отдельно собранную под тем же santflags копию, иначе san ловил бы
           переполнения буфера ТЕСТА, но не самого d2kask. */
        const char *bin = getenv("D2KASK_BIN");
        execv(bin ? bin : "./d2kask", argv);
        _exit(127); /* execv не вернулся бы при успехе */
    }
    close(outpipe[1]);
    close(errpipe[1]);

    size_t outn = 0, errn = 0;
    int outdone = 0, errdone = 0;
    while (!outdone || !errdone) {
        struct pollfd pfd[2];
        nfds_t n = 0;
        int oi = -1, ei = -1;
        if (!outdone) { pfd[n].fd = outpipe[0]; pfd[n].events = POLLIN; pfd[n].revents = 0; oi = (int)n; n++; }
        if (!errdone) { pfd[n].fd = errpipe[0]; pfd[n].events = POLLIN; pfd[n].revents = 0; ei = (int)n; n++; }
        int pr = poll(pfd, n, -1);
        if (pr < 0) {
            if (errno == EINTR) { continue; }
            break;
        }
        if (oi >= 0 && (pfd[oi].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t got = (outn < sizeof r->out - 1)
                              ? read(outpipe[0], r->out + outn, sizeof r->out - 1 - outn)
                              : 0;
            if (got > 0) { outn += (size_t)got; } else { outdone = 1; }
        }
        if (ei >= 0 && (pfd[ei].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t got = (errn < sizeof r->errbuf - 1)
                              ? read(errpipe[0], r->errbuf + errn, sizeof r->errbuf - 1 - errn)
                              : 0;
            if (got > 0) { errn += (size_t)got; } else { errdone = 1; }
        }
    }
    r->out[outn] = '\0';
    r->errbuf[errn] = '\0';
    close(outpipe[0]);
    close(errpipe[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    r->exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    if (WIFSIGNALED(status)) { fprintf(stderr, "d2kask terminated by signal %d\n", WTERMSIG(status)); }
    return 0;
}

static int contains(const char *hay, const char *needle) {
    return hay && strstr(hay, needle) != NULL;
}

static void drain_all_events(const char *sock_path);

/* --------------------------------------------------------------------
 * ЧАСТЬ A — разбор аргументов, без сети.
 * -------------------------------------------------------------------- */

static void part_a(void) {
    run_result r;

    /* A1: без аргументов вовсе — использование, а не молчаливое умолчание. */
    {
        char *argv[] = { "d2kask", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A1: запуск не удался");
        CHECK(r.exit_code == 2, "A1: без аргументов обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "использование: d2kask"), "A1: нет строки использования");
    }

    /* A2: нет --control. */
    {
        char *argv[] = { "d2kask", "--ip", "127.0.0.1", "--sni", "x.example",
                         "--hello-hex", "/tmp/does-not-matter", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A2: запуск не удался");
        CHECK(r.exit_code == 2, "A2: без --control обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "обязателен --control"), "A2: причина не названа");
    }

    /* A3: нет --ip. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--sni", "x.example",
                         "--hello-hex", "/tmp/does-not-matter", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A3: запуск не удался");
        CHECK(r.exit_code == 2, "A3: без --ip обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "обязателен --ip"), "A3: причина не названа");
    }

    /* A4: нет --sni. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--hello-hex", "/tmp/does-not-matter", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A4: запуск не удался");
        CHECK(r.exit_code == 2, "A4: без --sni обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "обязателен --sni"), "A4: причина не названа");
    }

    /* A5: ни --hello-hex, ни --arm-wait-ms — оба способа молчат по-разному,
     * отсутствие обоих обязано быть названо явно, а не выбрать умолчание. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A5: запуск не удался");
        CHECK(r.exit_code == 2, "A5: без обоих способов обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "нужен один способ снять приветствие"), "A5: причина не названа");
    }

    /* A6: --hello-hex и --arm-wait-ms одновременно — взаимоисключающие
     * аргументы не молчат (это то же правило, что и в вопроснике QUIC). */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--arm-wait-ms", "1000", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A6: запуск не удался");
        CHECK(r.exit_code == 2, "A6: оба способа сразу обязаны отказать кодом 2");
        CHECK(contains(r.errbuf, "взаимоисключающие"), "A6: причина не названа");
    }

    /* A7: нечётная длина шестнадцатеричной строки в файле. */
    {
        char path[100]; snprintf(path, sizeof path, "/tmp/d2kask-test-odd-%ld.hex", (long)getpid());
        FILE *f = fopen(path, "w");
        CHECK(f != NULL, "A7: файл не создался");
        if (f) { fputs("abc", f); fclose(f); }
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", (char *)path, NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A7: запуск не удался");
        CHECK(r.exit_code == 2, "A7: нечётная длина обязана отказать кодом 2");
        CHECK(contains(r.errbuf, "нечётное число шестнадцатеричных цифр"), "A7: причина не названа");
        unlink(path);
    }

    /* A8: недопустимый символ в hex-файле — не отбрасывается молча. */
    {
        char path[100]; snprintf(path, sizeof path, "/tmp/d2kask-test-badchar-%ld.hex", (long)getpid());
        FILE *f = fopen(path, "w");
        CHECK(f != NULL, "A8: файл не создался");
        if (f) { fputs("abgh", f); fclose(f); }
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", (char *)path, NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A8: запуск не удался");
        CHECK(r.exit_code == 2, "A8: недопустимый символ обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "недопустимый символ"), "A8: причина не названа");
        unlink(path);
    }

    /* A9: --control-hex и --control-sni одновременно. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--control-hex", "/tmp/does-not-matter2", "--control-sni", "y.example", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A9: запуск не удался");
        CHECK(r.exit_code == 2, "A9: оба control-способа сразу обязаны отказать кодом 2");
        CHECK(contains(r.errbuf, "--control-hex и --control-sni взаимоисключающие"), "A9: причина не названа");
    }

    /* A10: --control-sni без --arm-wait-ms (т.е. в режиме --hello-hex) —
     * армировать ловушку нечем без потолка ожидания. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--control-sni", "y.example", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A10: запуск не удался");
        CHECK(r.exit_code == 2, "A10: control-sni без arm-wait-ms обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "требует --arm-wait-ms"), "A10: причина не названа");
    }

    /* A11: неизвестный флаг. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--frobnicate", "1", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A11: запуск не удался");
        CHECK(r.exit_code == 2, "A11: неизвестный флаг обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "неизвестный аргумент: --frobnicate"), "A11: причина не названа");
    }

    /* A12: --port не число 1..65535. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--port", "0", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A12: запуск не удался");
        CHECK(r.exit_code == 2, "A12: --port=0 обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--port не число"), "A12: причина не названа");
    }
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--port", "abc", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A12b: запуск не удался");
        CHECK(r.exit_code == 2, "A12b: --port=abc обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--port не число"), "A12b: причина не названа");
    }

    /* A13: --mark не число. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/does-not-matter",
                         "--mark", "abc", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A13: запуск не удался");
        CHECK(r.exit_code == 2, "A13: --mark=abc обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--mark не число"), "A13: причина не названа");
    }

    /* A14: файл --hello-hex не существует — отказ отличим от "внутри плохой hex". */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", "/tmp/d2kask-does-not-exist.hex", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A14: запуск не удался");
        CHECK(r.exit_code == 2, "A14: несуществующий файл обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "открыть не удалось"), "A14: причина не названа");
    }

    /* A15: --arm-wait-ms не положительное целое. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--arm-wait-ms", "0", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A15: запуск не удался");
        CHECK(r.exit_code == 2, "A15: --arm-wait-ms=0 обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--arm-wait-ms не положительное целое"), "A15: причина не названа");
    }
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--arm-wait-ms", "-5", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A15b: запуск не удался");
        CHECK(r.exit_code == 2, "A15b: --arm-wait-ms=-5 обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--arm-wait-ms не положительное целое"), "A15b: причина не названа");
    }

    /* A16: флаг без значения — не читает argv за границей, отказывает явно. */
    {
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A16: запуск не удался");
        CHECK(r.exit_code == 2, "A16: флаг без значения обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "--sni требует значения"), "A16: причина не названа");
    }

    /* A17: hex-файл пуст (0 шестнадцатеричных цифр). */
    {
        char path[100]; snprintf(path, sizeof path, "/tmp/d2kask-test-empty-%ld.hex", (long)getpid());
        FILE *f = fopen(path, "w");
        CHECK(f != NULL, "A17: файл не создался");
        if (f) { fputs("# только комментарий\n", f); fclose(f); }
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", (char *)path, NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A17: запуск не удался");
        CHECK(r.exit_code == 2, "A17: пустой снимок обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "файл пуст"), "A17: причина не названа");
        unlink(path);
    }

    /* A18: hex-файл длиннее потолка формы приветствия (2048 байт = 4096 цифр). */
    {
        char path[100]; snprintf(path, sizeof path, "/tmp/d2kask-test-toolong-%ld.hex", (long)getpid());
        FILE *f = fopen(path, "w");
        CHECK(f != NULL, "A18: файл не создался");
        if (f) {
            for (int i = 0; i < 2100; i++) { fputs("41", f); }
            fclose(f);
        }
        char *argv[] = { "d2kask", "--control", "/tmp/x.sock", "--ip", "127.0.0.1",
                         "--sni", "x.example", "--hello-hex", (char *)path, NULL };
        CHECK(run_d2kask(argv, &r) == 0, "A18: запуск не удался");
        CHECK(r.exit_code == 2, "A18: слишком длинный снимок обязан отказать кодом 2");
        CHECK(contains(r.errbuf, "больше потолка формы приветствия"), "A18: причина не названа");
        unlink(path);
    }
}

/* --------------------------------------------------------------------
 * ЧАСТЬ B — отказ среды: сокет не открылся. Аргументы синтаксически
 * годные, --hello-hex указывает на настоящий (валидный) снимок, чтобы
 * отказ случился именно на d2k_link_open, а не раньше.
 * -------------------------------------------------------------------- */

static void part_b(void) {
    run_result r;
    char *argv[] = { "d2kask", "--control", "/tmp/d2kask-definitely-absent.sock",
                     "--ip", "127.0.0.1", "--sni", "x.example",
                     "--arm-wait-ms", "100", NULL };
    CHECK(run_d2kask(argv, &r) == 0, "B: запуск не удался");
    CHECK(r.exit_code == 1, "B: отказ связи обязан быть кодом 1, а не 2 и не 0");
    CHECK(contains(r.errbuf, "не удалось открыть управляющий сокет"), "B: причина не названа");
}

/* --------------------------------------------------------------------
 * ЧАСТЬ C — сквозные проверки печати, против настоящего ctlprobe.
 * -------------------------------------------------------------------- */

static void to_hex(const uint8_t *b, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0xFu];
    }
    out[2 * n] = '\0';
}

/* Собирает НАСТОЯЩЕЕ приветствие (профиль LEGACY, hello.c) с заданным SNI и
 * пишет его hex-строкой в файл path — тем же путём, каким d2k_props_ask сам
 * находит имя (d2k_hello_sni), а не самодельными байтами (см. шапку
 * d2k_meas.h про то, чего стоил самодельный hello 06.09.2026). */
static int write_hello_hex_file(const char *path, const char *sni) {
    uint8_t buf[2048];
    size_t len = 0;
    if (d2k_hello_from_profile(D2K_SHAPE_LEGACY, sni, buf, sizeof buf, &len) != 0) {
        return -1;
    }
    char hex[2 * sizeof buf + 1];
    to_hex(buf, len, hex);
    FILE *f = fopen(path, "w");
    if (!f) { return -1; }
    fputs(hex, f);
    fclose(f);
    return 0;
}

/* --- стенд ctlprobe: те же probe_start/probe_say/probe_stop/dial_retry, что
 * test_link.c/test_compose.c (см. их шапки про то, почему это две трубы
 * плюс отдельный настоящий AF_UNIX-сокет). d2kask держит сокет САМ — этому
 * тесту он не нужен, только трубы, которыми стенд управляется построчно. */
typedef struct {
    pid_t pid;
    int   in_fd;
    FILE *out;
} probe;

static void probe_write_line(probe *p, const char *line) {
    char buf[700];
    int n = snprintf(buf, sizeof buf, "%s\n", line);
    if (n > 0) { (void)!write(p->in_fd, buf, (size_t)n); }
}

static const char *probe_say(probe *p, const char *line) {
    static char resp[512];
    probe_write_line(p, line);
    if (!fgets(resp, sizeof resp, p->out)) {
        resp[0] = '\0';
        return resp;
    }
    resp[strcspn(resp, "\r\n")] = '\0';
    return resp;
}

static int probe_start(probe *p, const char *sock_path) {
    if (access("../datapath/ctlprobe", X_OK) != 0) {
        fprintf(stderr, "стенд не собран (%s); нужен `make -C datapath ctlprobe`\n", strerror(errno));
        return -1;
    }
    int inpipe[2], outpipe[2];
    if (pipe(inpipe) < 0 || pipe(outpipe) < 0) {
        fprintf(stderr, "pipe: %s\n", strerror(errno));
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork: %s\n", strerror(errno));
        return -1;
    }
    if (pid == 0) {
        dup2(inpipe[0], STDIN_FILENO);
        dup2(outpipe[1], STDOUT_FILENO);
        close(inpipe[0]); close(inpipe[1]);
        close(outpipe[0]); close(outpipe[1]);
        execl("../datapath/ctlprobe", "ctlprobe", sock_path, (char *)NULL);
        _exit(127);
    }
    close(inpipe[0]);
    close(outpipe[1]);
    p->pid = pid;
    p->in_fd = inpipe[1];
    p->out = fdopen(outpipe[0], "r");
    if (!p->out) {
        fprintf(stderr, "fdopen: %s\n", strerror(errno));
        return -1;
    }
    char line[512];
    if (!fgets(line, sizeof line, p->out)) {
        fprintf(stderr, "стенд молчит на старте\n");
        return -1;
    }
    line[strcspn(line, "\r\n")] = '\0';
    if (strcmp(line, "готов") != 0) {
        fprintf(stderr, "стенд не поздоровался: \"%s\"\n", line);
        return -1;
    }
    return 0;
}

static void probe_stop(probe *p, const char *sock_path) {
    if (p->in_fd >= 0) {
        probe_write_line(p, "quit");
        close(p->in_fd);
    }
    if (p->out) { fclose(p->out); }
    if (p->pid > 0) { (void)waitpid(p->pid, NULL, 0); }
    unlink(sock_path);
}

/* Ведущий поток: пока d2kask (дочерний процесс) синхронно блокируется
 * внутри d2k_props_ask (SET_NAME -> ack -> одно обращение -> ждать обмен),
 * кто-то обязан ПАРАЛЛЕЛЬНО дать ctlprobe команды "hello"/"reply",
 * изображающие датапат, который увидел ту же цель и её ответ — без этого
 * событие обмена взяться неоткуда (см. driver_run в test_compose.c, тот же
 * приём и та же причина). pre_delay_ms — тот же запас, что там (300мс на
 * АФ_UNIX-обмен и TCP-петлю на локалхосте, обе — миллисекунды). */
typedef struct {
    probe *p;
    const char *name;
    const int *replies;
    size_t n;
    unsigned pre_delay_ms;
} driver_args;

static void nap_ms(int ms) {
    struct timespec ts = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static void *driver_run(void *arg) {
    driver_args *d = (driver_args *)arg;
    for (size_t i = 0; i < d->n; i++) {
        nap_ms((int)d->pre_delay_ms);
        char cmd[200];
        snprintf(cmd, sizeof cmd, "hello %s", d->name);
        (void)probe_say(d->p, cmd);
        if (d->replies[i] >= 0) {
            snprintf(cmd, sizeof cmd, "reply %d", d->replies[i]);
            (void)probe_say(d->p, cmd);
        }
    }
    return NULL;
}

/* Запускает d2kask в фоне (тем же fork, но БЕЗ ожидания завершения здесь —
 * читать stdout начинаем ПОСЛЕ старта ведущего потока, иначе он попытался
 * бы поговорить с ctlprobe раньше, чем d2kask вообще поставил план). Вызов
 * run_d2kask() уже блокирует до завершения ребёнка изнутри (читает трубы до
 * EOF) — здесь она просто вызывается из ОТДЕЛЬНОГО потока теста, пока
 * driver_run работает в СВОЁМ, тоже отдельном потоке; join обоих потоков
 * ниже дожидается настоящего завершения. */
typedef struct {
    char *const *argv;
    run_result *out;
} runner_args;

static void *runner_thread(void *arg) {
    runner_args *ra = arg;
    run_d2kask(ra->argv, ra->out);
    return NULL;
}

/* ========================================================================
 * ПОДДЕЛЬНЫЙ УПРАВЛЯЮЩИЙ СОКЕТ — только для C2/C3 (круг правок 2 задачи 5,
 * находка 1: событие обмена не адресовано команде — datapath/session.c шлёт
 * D2K_EV_EXCHANGE для ЛЮБОГО потока с приветствием и обратной нагрузкой,
 * ctlsrv.c проталкивает его без фильтрации). Настоящий ctlprobe строит
 * синтетические пакеты с ЖЁСТКО ЗАШИТЫМ адресом клиента (datapath/
 * ctlprobe.c: build_pkt, LAN 192.168.1.67) — одним и тем же для любого
 * теста, а d2kask (как и d2k_props_ask изнутри) соединяется с целью
 * НАСТОЯЩИМ сокетом, местный порт которого назначает ядро при connect() и
 * заранее не знает НИКТО, включая сам ctlprobe. До находки 1 это
 * совпадение было незаметно — обмен принимался по виду события, без сверки
 * ключа потока; честный фильтр (ev_matches_flow, compose.c) корректно
 * отвергает событие с чужим ключом, и C2/C3 (сценариям нужен ПРОХОДЯЩИЙ
 * ответ) больше неоткуда его взять от настоящего ctlprobe. C1 остаётся на
 * настоящем ctlprobe НЕТРОНУТЫМ: там ни один вопрос не обязан пройти, и
 * сверять ключ не с чем.
 *
 * Тот же приём, что fakeend_run/peerstand в test_compose.c (см. её шапку
 * "ПОДДЕЛЬНЫЙ КОНЕЦ СВЯЗИ"), но конец связи здесь — не socketpair, а
 * настоящий AF_UNIX-сокет по ПУТИ: d2kask — отдельный процесс (fork+execv,
 * run_d2kask выше) и открывает связь сам (d2k_link_open("--control")), fd
 * унаследовать неоткуда — только слушать по тому же пути, что ему передан.
 * ==================================================================== */

typedef struct { int listen_fd; uint16_t port; } peerstand;

/* Настоящая петля-мишень на локалхосте: getpeername() с принявшей стороны
 * отдаёт РЕАЛЬНЫЙ местный адрес props_ask_contact (compose.c) — тот же, что
 * ляжет в ключ настоящего события на живом датапате. Сама props_ask_contact
 * его наружу не отдаёт (не часть её контракта) — только тот, кто принял
 * подключение, видит его вовремя. */
static uint16_t peerstand_start(peerstand *s) {
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001);
    a.sin_port = 0;
    bind(s->listen_fd, (struct sockaddr *)&a, sizeof a);
    socklen_t l = sizeof a;
    getsockname(s->listen_fd, (struct sockaddr *)&a, &l);
    listen(s->listen_fd, 4);
    s->port = ntohs(a.sin_port);
    return s->port;
}

static int peerstand_accept_one(peerstand *s, uint8_t *peer_ip, uint16_t *peer_port) {
    struct sockaddr_in pa;
    socklen_t pl = sizeof pa;
    struct pollfd ready = { s->listen_fd, POLLIN, 0 };
    if (poll(&ready, 1, 5000) <= 0 || !(ready.revents & POLLIN)) { return -1; }
    int c = accept(s->listen_fd, (struct sockaddr *)&pa, &pl);
    if (c < 0) { return -1; }
    struct timeval tv = {5, 0};
    (void)setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    memcpy(peer_ip, &pa.sin_addr, 4);
    *peer_port = ntohs(pa.sin_port);
    uint8_t buf[4096];
    (void)recv(c, buf, sizeof buf, 0); /* осушить присланное — содержимое здесь не проверяем */
    close(c);
    return 0;
}

/* bind+listen СИНХРОННО, ДО того как run_d2kask форкнёт ребёнка — иначе
 * гонка между её connect() и нашим listen() решалась бы порядком
 * планировщика ОС, а не гарантией. accept() делает уже отдельный поток
 * (fakectl_accept_and_run ниже), пока этот же вызывающий тут же запускает
 * d2kask. */
static int fakectl_listen(const char *path) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    strncpy(a.sun_path, path, sizeof a.sun_path - 1);
    if (bind(fd, (struct sockaddr *)&a, sizeof a) != 0) { close(fd); return -1; }
    if (listen(fd, 4) != 0) { close(fd); return -1; }
    return fd;
}

/* Читает и отбрасывает РОВНО один кадр команды — та же раскладка, что и у
 * события (d2k_ctl.h: "Кадр: [длина payload u32 BE][тип u16 BE][payload]",
 * общая для обоих направлений), поэтому разбирать ВНУТРЕННЕЕ устройство
 * SET_NAME здесь незачем. */
/* Забирает команду и СОХРАНЯЕТ её тело: поддельному контроллеру нужен
   идентификатор плана, чтобы ответить «применён» тем же ID, каким вопрос ушёл
   на провод (0009, U1). Тело SET_NAME: [длина имени][имя][план ДВОИЧНЫЙ] —
   d2k_link_set_name раскодирует hex перед отправкой. */
static int drain_one_command(int fd, uint8_t plan_id[D2K_PLAN_ID_LEN], int *have_id,
                             uint16_t *kind) {
    uint8_t hdr[6];
    size_t got = 0;
    if (have_id) { *have_id = 0; }
    while (got < sizeof hdr) {
        ssize_t n = read(fd, hdr + got, sizeof hdr - got);
        if (n <= 0) { return -1; }
        got += (size_t)n;
    }
    uint32_t plen = (uint32_t)hdr[0] << 24 | (uint32_t)hdr[1] << 16 |
                    (uint32_t)hdr[2] << 8 | hdr[3];
    *kind = (uint16_t)((uint16_t)hdr[4] << 8 | hdr[5]);
    if (plen < 2) { return -1; }
    size_t remaining = (size_t)plen - 2;
    uint8_t body[4096];
    size_t have = 0;
    while (remaining > 0) {
        size_t chunk = remaining < sizeof body - have ? remaining : sizeof body - have;
        if (chunk == 0) {
            uint8_t sink[1024];
            chunk = remaining < sizeof sink ? remaining : sizeof sink;
            ssize_t n = read(fd, sink, chunk);
            if (n <= 0) { return -1; }
            remaining -= (size_t)n;
            continue;
        }
        ssize_t n = read(fd, body + have, chunk);
        if (n <= 0) { return -1; }
        have += (size_t)n;
        remaining -= (size_t)n;
    }
    if (plan_id && have >= 1) {
        size_t off = (size_t)3 + body[0] + 12 + 4;   /* shape + address family */
        if (*kind == D2K_CMD_SET_NAME_PROBE) { off += 2; }
        if (off + D2K_PLAN_ID_LEN <= have) {
            memcpy(plan_id, body + off, D2K_PLAN_ID_LEN);
            if (have_id) { *have_id = 1; }
        }
    }
    return 0;
}

/* Пишет один кадр события руками — та же раскладка, что send_synthetic в
 * test_link.c: [длина payload BE32][тип BE16][ключ 13 байт][rest]. */
static void send_event_frame(int fd, uint16_t kind,
                             const uint8_t *low_ip, uint16_t low_port,
                             const uint8_t *high_ip, uint16_t high_port,
                             uint8_t transport,
                             const uint8_t *rest, size_t rest_len) {
    uint8_t frame[6 + D2K_KEY_WIRE_LEN + 32];
    size_t body_len = D2K_KEY_WIRE_LEN + rest_len;
    uint32_t plen = (uint32_t)(2 + body_len);
    frame[0] = (uint8_t)(plen >> 24); frame[1] = (uint8_t)(plen >> 16);
    frame[2] = (uint8_t)(plen >> 8);  frame[3] = (uint8_t)plen;
    frame[4] = (uint8_t)(kind >> 8);  frame[5] = (uint8_t)kind;
    uint8_t *k = frame + 6;
    memset(k, 0, D2K_KEY_WIRE_LEN);
    k[0] = 4;
    if (low_ip) { memcpy(k + 1, low_ip, 4); }
    if (high_ip) { memcpy(k + 17, high_ip, 4); }
    k[33] = (uint8_t)(low_port >> 8); k[34] = (uint8_t)low_port;
    k[35] = (uint8_t)(high_port >> 8); k[36] = (uint8_t)high_port;
    k[37] = transport;
    if (rest_len) { memcpy(frame + 6 + D2K_KEY_WIRE_LEN, rest, rest_len); }
    (void)!write(fd, frame, 6 + body_len);
}

static void send_ack_ok(int fd, uint16_t cmd) {
    uint8_t rest[4];
    rest[0] = (uint8_t)(cmd >> 8); rest[1] = (uint8_t)cmd;
    rest[2] = 1; /* признак успеха */
    rest[3] = 0; /* D2K_ACK_OK */
    send_event_frame(fd, D2K_EV_ACK, NULL, 0, NULL, 0, 0, rest, sizeof rest);
}

/* Приветствие — первое, что настоящий d2kd (и стенд ctlprobe) шлёт новому
 * контроллеру: версия провода, предел посылки, выпуск. Поддельный сокет обязан
 * здороваться так же, иначе он проверяет не того d2kask, что идёт в поле
 * (d2kask сверяет пару, как d2kc; задание 02, 28.10.2026). */
static void send_greeting(int fd) {
    uint8_t rest[7 + 64];
    size_t idlen = strlen(D2K_RELEASE_ID);
    if (idlen > 64) { idlen = 64; }
    memset(rest, 0, sizeof rest);
    rest[0] = (uint8_t)(D2K_CTL_PROTO_VERSION >> 8); rest[1] = (uint8_t)D2K_CTL_PROTO_VERSION;
    rest[4] = 0x05; rest[5] = 0xdc; /* предел 1500 */
    rest[6] = (uint8_t)idlen; memcpy(rest + 7, D2K_RELEASE_ID, idlen);
    send_event_frame(fd, D2K_EV_PROTO, NULL, 0, NULL, 0, 0, rest, 7 + idlen);
}

static const uint8_t FAKECTL_LOOPBACK4[4] = { 127, 0, 0, 1 };

/* seen_types: бит appdata — (1<<(23-20))=0x08; бит "только рукопожатие" —
 * (1<<(22-20))=0x04. Седьмой байт — ПРИЁМКА вопроса: сервер прислал
 * ServerHello (донор, acceptServerHello, trigger.go:67-70). */
static void send_exchange(int fd, uint16_t target_port,
                          const uint8_t *peer_ip, uint16_t peer_port,
                          uint8_t seen_types, uint8_t server_hello) {
    uint8_t rest[7];
    rest[0] = 22; rest[1] = seen_types;
    rest[2] = 0; rest[3] = 0; rest[4] = 0; rest[5] = 64;
    rest[6] = server_hello;
    send_event_frame(fd, D2K_EV_EXCHANGE, FAKECTL_LOOPBACK4, target_port,
                     peer_ip, peer_port, 6, rest, sizeof rest);
}

static void send_applied(int fd, uint16_t target_port,
                         const uint8_t *peer_ip, uint16_t peer_port,
                         const uint8_t plan_id[D2K_PLAN_ID_LEN]) {
    /* d2kask exercises TCP name probes, not temporary address trials. The v3
       APPLIED record still carries the fixed-width, zero trial generation. */
    uint8_t rest[D2K_PLAN_ID_LEN + D2K_TRIAL_ID_LEN] = {0};
    memcpy(rest, plan_id, D2K_PLAN_ID_LEN);
    send_event_frame(fd, D2K_EV_APPLIED, FAKECTL_LOOPBACK4, target_port,
                     peer_ip, peer_port, 6, rest, sizeof rest);
}

/* Обслуживает N раундов SET_NAME->ack->(настоящее подключение цели)->обмен,
 * каждый ПОД СВОЙ настоящий местный порт (peerstand_accept_one) — синхронно,
 * без сна "на авось", тот же приём, что fakeend_run в test_compose.c.
 * outcomes[i]: 0 — обмен без прикладных данных (промах), 1 — обмен с
 * прикладными данными (проход). */
typedef struct {
    int ctl_fd;
    peerstand *ps;
    uint16_t target_port;
    const int *outcomes;
    size_t n;
} fakectl_args;

static void fakectl_run(fakectl_args *a) {
    for (size_t i = 0; i < a->n; i++) {
        uint8_t qid[D2K_PLAN_ID_LEN]; int have_id = 0;
        uint16_t kind;
        /* Не прошедший вопрос снимается своей DEL_NAME_PROBE (задача 21) —
           это не новый раунд. */
        do {
            if (drain_one_command(a->ctl_fd, qid, &have_id, &kind) != 0) { return; }
        } while (kind == D2K_CMD_DEL_NAME_PROBE);
        if (kind != D2K_CMD_SET_NAME && kind != D2K_CMD_SET_NAME_PROBE) { return; }
        send_ack_ok(a->ctl_fd, kind);

        uint8_t peer_ip[4]; uint16_t peer_port = 0;
        if (peerstand_accept_one(a->ps, peer_ip, &peer_port) != 0) { return; }

        if (have_id) {
            send_applied(a->ctl_fd, a->target_port, peer_ip, peer_port, qid);
        }
        uint8_t seen = (a->outcomes[i] == 1) ? 0x08 : 0x04;
        send_exchange(a->ctl_fd, a->target_port, peer_ip, peer_port, seen,
                      (a->outcomes[i] == 1) ? 1 : 0);
    }
}

typedef struct {
    int listen_fd;
    peerstand *ps;
    uint16_t target_port;
    const int *outcomes;
    size_t n;
} fakectl_accept_args;

static void *fakectl_accept_and_run(void *arg) {
    fakectl_accept_args *a = (fakectl_accept_args *)arg;
    /* A CLI failing before connect must fail the assertions, not leave
       main blocked forever in pthread_join on an unused listener. */
    struct pollfd ready = { a->listen_fd, POLLIN, 0 };
    if (poll(&ready, 1, 5000) <= 0 || !(ready.revents & POLLIN)) { return NULL; }
    int cfd = accept(a->listen_fd, NULL, NULL);
    if (cfd < 0) { return NULL; }
    /* A negative question itself waits five seconds. The fake controller
       must outlive that wait and scheduling overhead, not race it. */
    struct timeval tv = {15, 0};
    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    send_greeting(cfd);
    fakectl_args fa;
    fa.ctl_fd = cfd; fa.ps = a->ps; fa.target_port = a->target_port;
    fa.outcomes = a->outcomes; fa.n = a->n;
    fakectl_run(&fa);
    close(cfd);
    return NULL;
}

static void part_c(void) {
    char sock_path[64];
    snprintf(sock_path, sizeof sock_path, "/tmp/d2k-core-d2kask-%d.sock", (int)getpid());
    probe p;
    memset(&p, 0, sizeof p);
    p.in_fd = -1;
    if (probe_start(&p, sock_path) != 0) {
        printf("ПРОВАЛ: стенд ctlprobe не поднялся — часть C пропущена\n");
        fails++;
        return;
    }

    struct stand st;
    memset(&st, 0, sizeof st);
    uint16_t stand_port = stand_start(&st, 0); /* mode 0 — отвечает всегда, см. test_stand.h */

    /* --- C1 (мирроит b3 test_compose.c): нет control — вопросы [2]/[5]
     * пропускаются целиком, оставшиеся три промахиваются (реплики 22,22,22),
     * итоговый вектор весь "не измерено", но КАЖДЫЙ из пяти напечатан
     * РАЗЛИЧИМО: [2]/[5] как "спрошен: нет" (причина control), [1]/[3]/[4]
     * как "спрошен: да" / "ответ: не измерено". ------------------------- */
    {
        char hexpath[100]; snprintf(hexpath, sizeof hexpath, "/tmp/d2kask-test-c1-%ld.hex", (long)getpid());
        CHECK(write_hello_hex_file(hexpath, "c1.example") == 0, "C1: снимок не собрался");

        char port_s[16]; snprintf(port_s, sizeof port_s, "%u", (unsigned)stand_port);
        char *argv[] = { "d2kask", "--control", sock_path, "--ip", "127.0.0.1",
                         "--port", port_s, "--sni", "c1.example",
                         "--hello-hex", (char *)hexpath, NULL };

        int replies[] = { 22, 22, 22 };
        driver_args da = { &p, "c1.example", replies, 3, 300 };
        pthread_t dth;
        CHECK(pthread_create(&dth, NULL, driver_run, &da) == 0, "C1: ведущий поток не запустился");

        run_result r;
        runner_args ra = { argv, &r };
        pthread_t rth;
        CHECK(pthread_create(&rth, NULL, runner_thread, &ra) == 0, "C1: d2kask не запустился");
        pthread_join(rth, NULL);
        pthread_join(dth, NULL);

        CHECK(r.exit_code == 0, "C1: прогон обязан завершиться кодом 0 (честный пустой результат — не отказ)");
        CHECK(contains(r.out, "[4/5]") && contains(r.out, "[5/5]"), "C1: не нашлись заголовки вопросов 4/5");

        /* Без control не задать ОДИН вопрос — разбор протокола, [4/5] в
           донорском порядке. Счёт дубликатов ([5/5]) стал однофакторным и
           берёт от приветствия только длину, поэтому задаётся и без него. */
        {
            const char *p4 = strstr(r.out, "[4/5]");
            const char *p5 = strstr(r.out, "[5/5]");
            CHECK(p4 && p5 && p4 < p5, "C1: вопрос 4 не нашёлся перед вопросом 5");
            CHECK(p4 && strstr(p4, "спрошен: нет") && strstr(p4, "спрошен: нет") < p5,
                  "C1: вопрос про разбор протокола обязан быть НЕ ЗАДАН");
            CHECK(p4 && strstr(p4, "нет control-приветствия") &&
                  strstr(p4, "нет control-приветствия") < p5,
                  "C1: причина непоказана верно для вопроса про разбор протокола");
            CHECK(p5 && strstr(p5, "спрошен: да"),
                  "C1: счёт дубликатов пропущен, хотя control ему больше не нужен");
        }
        /* [1/5], [3/5], [4/5] — заданы, но без однозначного ответа. */
        {
            const char *p1 = strstr(r.out, "[1/5]");
            const char *p2 = strstr(r.out, "[2/5]");
            CHECK(p1 && p2 && strstr(p1, "спрошен: да") && strstr(p1, "спрошен: да") < p2,
                  "C1: вопрос 1 обязан быть ЗАДАН");
            CHECK(p1 && strstr(p1, "ответ: не измерено") && strstr(p1, "ответ: не измерено") < p2,
                  "C1: вопрос 1 обязан остаться не измеренным (промах, не отказ)");
        }
        /* Печать различает "не задан" от "задан, но без ответа" — они
           обязаны быть разными подстроками, а не общим "не измерено". */
        CHECK(contains(r.out, "спрошен: да") && contains(r.out, "спрошен: нет"),
              "C1: обе ветки печати обязаны встретиться в одном прогоне");
        /* Полный промах — предупреждение про оставшийся план обязано быть. */
        CHECK(contains(r.out, "ни один зонд не прошёл"), "C1: не напечатан долг про оставшийся план");

        unlink(hexpath);
        drain_all_events(sock_path); /* см. выше: очищаем перед следующим блоком */
    }

    /* --- C2 (мирроит b1): первый вопрос проходит немедленно — печатается
     * ЗАДАН+ответ, остальные четыре — НЕ ЗАДАН с причиной "опрос
     * остановился раньше". Через поддельный управляющий сокет — см. большой
     * комментарий перед fakectl_run про находку 1 ревью 11.09, круг правок
     * 2: настоящий ctlprobe не может дать событие, ключ которого совпадёт с
     * настоящим местным портом d2kask. ------------------------------------ */
    {
        char hexpath[100], ctrlpath[100];
        snprintf(hexpath, sizeof hexpath, "/tmp/d2kask-test-c2-%ld.hex", (long)getpid());
        snprintf(ctrlpath, sizeof ctrlpath, "/tmp/d2kask-test-c2-control-%ld.hex", (long)getpid());
        CHECK(write_hello_hex_file(hexpath, "c2.example") == 0, "C2: снимок не собрался");
        CHECK(write_hello_hex_file(ctrlpath, "c2-control.example") == 0, "C2: control-снимок не собрался");

        char sock_path2[64];
        snprintf(sock_path2, sizeof sock_path2, "/tmp/d2k-core-d2kask-c2-%d.sock", (int)getpid());
        int lfd = fakectl_listen(sock_path2);
        CHECK(lfd >= 0, "C2: поддельный управляющий сокет не открылся");
        peerstand ps;
        uint16_t target_port = peerstand_start(&ps);

        int outcomes[] = { 1 }; /* первый вопрос проходит сразу */
        fakectl_accept_args aa = { lfd, &ps, target_port, outcomes, 1 };
        pthread_t fth;
        CHECK(pthread_create(&fth, NULL, fakectl_accept_and_run, &aa) == 0,
              "C2: поддельный конец связи не запустился");

        char port_s[16]; snprintf(port_s, sizeof port_s, "%u", (unsigned)target_port);
        char *argv[] = { "d2kask", "--control", sock_path2, "--ip", "127.0.0.1",
                         "--port", port_s, "--sni", "c2.example",
                         "--hello-hex", (char *)hexpath,
                         "--control-hex", (char *)ctrlpath, NULL };

        run_result r;
        runner_args ra = { argv, &r };
        pthread_t rth;
        CHECK(pthread_create(&rth, NULL, runner_thread, &ra) == 0, "C2: d2kask не запустился");
        pthread_join(rth, NULL);
        pthread_join(fth, NULL);
        close(lfd);
        close(ps.listen_fd);
        unlink(sock_path2);

        CHECK(r.exit_code == 0, "C2: прогон обязан завершиться кодом 0");
        if (r.exit_code != 0) { fprintf(stderr, "C2 exit=%d: %s\n", r.exit_code, r.errbuf); }
        const char *p1 = strstr(r.out, "[1/5]");
        const char *p2 = strstr(r.out, "[2/5]");
        CHECK(p1 && p2, "C2: вопросы 1/2 не нашлись");
        if (p1 && p2) {
            CHECK(strstr(p1, "спрошен: да") && strstr(p1, "спрошен: да") < p2,
                  "C2: вопрос 1 обязан быть ЗАДАН");
            CHECK(strstr(p1, "ответ: нет") && strstr(p1, "ответ: нет") < p2,
                  "C2: вопрос 1 обязан получить ответ НЕТ");
        }
        for (const char *tag = "[2/5]"; ;) {
            const char *seg = strstr(r.out, tag);
            CHECK(seg != NULL, "C2: вопрос 2 не нашёлся");
            if (seg) {
                CHECK(strstr(seg, "спрошен: нет") != NULL, "C2: вопрос 2 обязан быть НЕ ЗАДАН");
                CHECK(strstr(seg, "опрос остановился раньше") != NULL,
                      "C2: причина обязана называть более ранний вопрос");
            }
            break;
        }
        CHECK(contains(r.out, "[3/5]") && contains(r.out, "[4/5]") && contains(r.out, "[5/5]"),
              "C2: вопросы 3-5 не нашлись");
        CHECK(!contains(r.out, "ни один зонд не прошёл"),
              "C2: долг про оставшийся план НЕ должен печататься, если что-то прошло");
        /* Ровно один выведенный план (перекрытие), и в нём есть seqovl. */
        CHECK(contains(r.out, "выведенные планы") && contains(r.out, "seqovl"),
              "C2: план перекрытия не выведен");

        unlink(hexpath);
        unlink(ctrlpath);
    }

    /* --- C3 (мирроит b4): четыре промаха, пятый (разбор протокола) проходит
     * последним — вопрос [4/5] обязан остаться "не измерено" (а не
     * приписать себе НЕТ, которое на самом деле пришло от [5/5]), а [5/5] —
     * ЗАДАН/ДА с примечанием про побочный эффект. Через поддельный
     * управляющий сокет — та же причина, что у C2 выше. -------------------- */
    {
        char hexpath[100], ctrlpath[100];
        snprintf(hexpath, sizeof hexpath, "/tmp/d2kask-test-c3-%ld.hex", (long)getpid());
        snprintf(ctrlpath, sizeof ctrlpath, "/tmp/d2kask-test-c3-control-%ld.hex", (long)getpid());
        CHECK(write_hello_hex_file(hexpath, "c3.example") == 0, "C3: снимок не собрался");
        CHECK(write_hello_hex_file(ctrlpath, "c3-control.example") == 0, "C3: control-снимок не собрался");

        char sock_path3[64];
        snprintf(sock_path3, sizeof sock_path3, "/tmp/d2k-core-d2kask-c3-%d.sock", (int)getpid());
        int lfd = fakectl_listen(sock_path3);
        CHECK(lfd >= 0, "C3: поддельный управляющий сокет не открылся");
        peerstand ps;
        uint16_t target_port = peerstand_start(&ps);

        /* Порядок вопросов донорский (compose.go:33-91): перекрытие, порядок
           сегментов, СУММА, РАЗБОР ПРОТОКОЛА, счёт дубликатов. Значит сумма
           теперь третья, а разбор протокола — четвёртый, и связка «разбор
           пишет оба поля, снимая вопрос про сумму» проверяется на [3/5]
           и [4/5], а не на [4/5] и [5/5]. */
        int outcomes[] = { 0, 0, 0, 1 };
        fakectl_accept_args aa = { lfd, &ps, target_port, outcomes, 4 };
        pthread_t fth;
        CHECK(pthread_create(&fth, NULL, fakectl_accept_and_run, &aa) == 0,
              "C3: поддельный конец связи не запустился");

        char port_s[16]; snprintf(port_s, sizeof port_s, "%u", (unsigned)target_port);
        char *argv[] = { "d2kask", "--control", sock_path3, "--ip", "127.0.0.1",
                         "--port", port_s, "--sni", "c3.example",
                         "--hello-hex", (char *)hexpath,
                         "--control-hex", (char *)ctrlpath, NULL };

        run_result r;
        runner_args ra = { argv, &r };
        pthread_t rth;
        CHECK(pthread_create(&rth, NULL, runner_thread, &ra) == 0, "C3: d2kask не запустился");
        pthread_join(rth, NULL);
        pthread_join(fth, NULL);
        close(lfd);
        close(ps.listen_fd);
        unlink(sock_path3);

        CHECK(r.exit_code == 0, "C3: прогон обязан завершиться кодом 0");
        if (r.exit_code != 0) { fprintf(stderr, "C3 exit=%d: %s\n", r.exit_code, r.errbuf); }
        const char *p3 = strstr(r.out, "[3/5]");
        const char *p4 = strstr(r.out, "[4/5]");
        CHECK(p3 && p4 && p3 < p4, "C3: вопросы 3/4 не нашлись в порядке");
        if (p3 && p4) {
            CHECK(strstr(p3, "спрошен: да") && strstr(p3, "спрошен: да") < p4,
                  "C3: вопрос про сумму обязан быть ЗАДАН (не пропущен по контролю)");
            CHECK(strstr(p3, "ответ: не измерено") && strstr(p3, "ответ: не измерено") < p4,
                  "C3: вопрос про сумму обязан остаться не измеренным — ответ принадлежит разбору протокола");
            CHECK(strstr(p4, "спрошен: да") != NULL, "C3: вопрос про разбор протокола обязан быть ЗАДАН");
            CHECK(strstr(p4, "ответ: да") != NULL, "C3: вопрос про разбор протокола обязан получить ответ ДА");
            CHECK(strstr(p4, "снят вопрос [3/5]") != NULL,
                  "C3: побочный эффект на вопрос про сумму обязан быть назван явно");
        }
        CHECK(!contains(r.out, "ни один зонд не прошёл"),
              "C3: долг про оставшийся план НЕ должен печататься, если что-то прошло");

        unlink(hexpath);
        unlink(ctrlpath);
    }

 /* тест не держит fd связи сам — см. шапку; вызов no-op, оставлен для симметрии сборки заголовков */
    probe_stop(&p, sock_path);
}

/* Осушает всё, что уже лежит (или придёт в течение недолгого времени) на
 * настоящем управляющем сокете, ОТКРЫВ его на короткое время сама тестовая
 * программа — иначе события одного блока (APPLIED/REFUSED от плана,
 * оставленного предыдущим сценарием, см. долг 1) просочились бы в разбор
 * следующего запуска d2kask как ЕГО СОБСТВЕННЫЕ события. d2kask каждый раз
 * открывает НОВОЕ подключение (accept на ctlprobe одно и то же), поэтому
 * очередь предыдущего клиента ему не видна — эта функция существует
 * ИСКЛЮЧИТЕЛЬНО чтобы не путать читателя теста, а не потому что она нужна
 * для правильности следующего сценария. */
static void drain_all_events(const char *sock_path) {
    char err[128];
    int fd = d2k_link_open(sock_path, err, sizeof err);
    if (fd < 0) { return; }
    d2k_ev ev;
    while (d2k_link_next(fd, &ev, 150, err, sizeof err) == 0) { }
    d2k_link_close(fd);
}

int main(void) {
    part_a();
    part_b();
    part_c();

    if (fails) {
        printf("ПРОВАЛОВ: %d\n", fails);
        return 1;
    }
    printf("d2kask: все проверки прошли\n");
    return 0;
}
