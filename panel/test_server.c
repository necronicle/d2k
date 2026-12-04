/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE
#include "server.h"
/* Разбор того же формата, что отдаёт панель: тест проверяет ответ целиком,
   а не отдельные подстроки (ревью Астры, блокор 3). Заголовок — static
   inline, поэтому часть страниц, не нужных этому TU, не даёт предупреждения
   ни в clang, ни в gcc: подавление диагностики здесь не требуется. */
#include "catalog_view.h"
static int response_body_is_json(const char *response);
#include <stdint.h>

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <utime.h>
#include <unistd.h>

/* ПОЛЕ 05.12.2026: ASan добавляет красные зоны и большие кадры, поэтому
   64 КиБ стека тестового потока на Linux/x86_64 переполняются. Под ASan
   не уменьшаем стек вообще — пусть остаётся системный; в обычной сборке
   по-прежнему проверяем тесный стек обработчика. */
#if defined(__SANITIZE_ADDRESS__)
#define PANEL_TEST_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define PANEL_TEST_ASAN 1
#endif
#endif
#ifndef PANEL_TEST_ASAN
#define PANEL_TEST_ASAN 0
#endif

typedef struct {
    int fd;
    const d2k_panel_config *cfg;
} server_call;

static void *serve_thread(void *arg) {
    server_call *call = arg;
    (void)d2k_panel_handle_fd(call->fd, call->cfg);
    close(call->fd);
    return NULL;
}

/* Отказ среды (нет каталога, нет прав) — это не провал проверки панели,
   поэтому тест обязан назвать причину и выйти с кодом ошибки, а не умереть
   от assert/SIGABRT. */
static void test_fail(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("test_server: ", stderr);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
    exit(1);
}

static void write_all(int fd, const char *s) {
    size_t n = strlen(s), off = 0;
    while (off < n) {
        errno = 0;
        ssize_t wr = write(fd, s + off, n - off);
        if (wr <= 0) {
            test_fail("запись во временный файл не удалась: %s (errno=%d)",
                      strerror(errno), errno);
        }
        off += (size_t)wr;
    }
}

static void send_request(int fd, const char *s) {
    size_t n = strlen(s), off = 0;
    while (off < n) {
        ssize_t wr = write(fd, s + off, n - off);
        if (wr <= 0) { return; } /* handler may correctly reject and close early */
        off += (size_t)wr;
    }
}

static size_t request(const d2k_panel_config *cfg, const char *req,
                      char *response, size_t cap) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    server_call call = { .fd = sv[1], .cfg = cfg };
    pthread_t thread;
    pthread_attr_t attr;
    assert(pthread_attr_init(&attr) == 0);
#if !PANEL_TEST_ASAN
    assert(pthread_attr_setstacksize(&attr, 64 * 1024) == 0);
#endif
    assert(pthread_create(&thread, &attr, serve_thread, &call) == 0);
    assert(pthread_attr_destroy(&attr) == 0);
    send_request(sv[0], req);
    (void)shutdown(sv[0], SHUT_WR);
    size_t used = 0;
    char drain[4096];
    for (;;) {
        char *dst = used + 1 < cap ? response + used : drain;
        size_t room = used + 1 < cap ? cap - used - 1 : sizeof drain;
        ssize_t n = read(sv[0], dst, room);
        if (n <= 0) { break; }
        if (used + 1 < cap) { used += (size_t)n; }
    }
    response[used] = '\0';
    assert(pthread_join(thread, NULL) == 0);
    close(sv[0]);
    return used;
}

/* Каталог временных файлов.
   ПОЛЕ 05.12.2026: на раннере CI (Ubuntu, glibc) тест падал на mkstemp, и
   assert(fd >= 0) убивал процесс вместо объяснения. Причин было две:
     * write_temp_file() получил путь без хвоста XXXXXX (строку ".../<dir>/pid"):
       BSD-овый mkstemp на macOS молча создаёт файл по такому имени, glibc
       возвращает EINVAL. Теперь шаблон строит только temp_path(), поэтому
       такое обращение невозможно;
     * жёсткий /tmp: недоступный каталог не должен превращаться в SIGABRT.
   По умолчанию пишем в каталог сборки ("."), из которого запущен тест: он
   существует и доступен на запись по определению, и путь короткий (длинный
   путь сборки на раннере не упирается в PATH_MAX). TMPDIR учитывается первым
   как явный выбор окружения; /tmp остаётся запасным, если "." недоступен. */
static int dir_unusable(const char *dir) {
    struct stat st;
    if (!dir || !*dir) { return ENOENT; }
    if (stat(dir, &st) != 0) { return errno; }
    if (!S_ISDIR(st.st_mode)) { return ENOTDIR; }
    if (access(dir, W_OK) != 0) { return errno; }
    return 0;
}

static const char *temp_dir(void) {
    static char chosen[PATH_MAX];
    static int ready;
    if (ready) { return chosen; }
    const char *env = getenv("TMPDIR");
    if (env && *env) {
        int err = dir_unusable(env);
        if (err) {
            test_fail("TMPDIR=%s непригоден для временных файлов: %s (errno=%d); "
                      "уберите TMPDIR, чтобы писать в каталог сборки",
                      env, strerror(err), err);
        }
        snprintf(chosen, sizeof chosen, "%s", env);
    } else {
        int err_cwd = dir_unusable(".");
        int err_tmp = dir_unusable("/tmp");
        if (err_cwd == 0) {
            snprintf(chosen, sizeof chosen, "%s", ".");
        } else if (err_tmp == 0) {
            snprintf(chosen, sizeof chosen, "%s", "/tmp");
        } else {
            test_fail("нет каталога для временных файлов: \".\" — %s (errno=%d), "
                      "/tmp — %s (errno=%d)",
                      strerror(err_cwd), err_cwd, strerror(err_tmp), err_tmp);
        }
    }
    ready = 1;
    return chosen;
}

/* Шаблон mkstemp: шесть X в хвосте обязательны (POSIX; glibc иначе — EINVAL). */
static void temp_path(char dst[], size_t cap, const char *tag) {
    const char *dir = temp_dir();
    int n = snprintf(dst, cap, "%s/d2k-%s.XXXXXX", dir, tag);
    if (n < 0 || (size_t)n >= cap) {
        test_fail("путь временного файла (каталог %s, метка %s) не влез в %zu байт",
                  dir, tag, cap);
    }
}

/* Склейка каталога и имени. Через параметр-указатель компилятор не может
   доказать усечение, поэтому -Wformat-truncation не срабатывает на вызывающих
   (gcc-16 считает snprintf в объект PATH_MAX ошибкой при -Werror), а усечение
   пути остаётся отказом среды с причиной, а не тихим обрезанием. */
static void path_join(char dst[], size_t cap, const char *dir, const char *name) {
    int n = snprintf(dst, cap, "%s/%s", dir, name);
    if (n < 0 || (size_t)n >= cap) {
        test_fail("путь %s/%s не влез в %zu байт", dir, name, cap);
    }
}

static int temp_create(char path[], size_t cap, const char *tag) {
    temp_path(path, cap, tag);
    errno = 0;
    int fd = mkstemp(path);
    if (fd < 0) {
        test_fail("не удалось создать временный файл %s в каталоге %s: %s (errno=%d)",
                  path, temp_dir(), strerror(errno), errno);
    }
    return fd;
}

static void make_temp_dir(char path[], size_t cap, const char *tag) {
    temp_path(path, cap, tag);
    errno = 0;
    if (mkdtemp(path) == NULL) {
        test_fail("не удалось создать временный каталог %s в каталоге %s: %s (errno=%d)",
                  path, temp_dir(), strerror(errno), errno);
    }
}

static void write_temp_file(char path[], size_t cap, const char *tag,
                            const char *contents) {
    int fd = temp_create(path, cap, tag);
    write_all(fd, contents);
    if (close(fd) != 0) {
        test_fail("не удалось закрыть временный файл %s: %s (errno=%d)",
                  path, strerror(errno), errno);
    }
}

static void rewrite_file(const char *path,const char *contents) {
    FILE *f=fopen(path,"w");assert(f);assert(fwrite(contents,1,strlen(contents),f)==strlen(contents));assert(fclose(f)==0);
}

static void test_api_exposes_live_knowledge(void) {
    char live[PATH_MAX];
    write_temp_file(live, sizeof live, "live", "{\"linked\":true,\"link_note\":\"\",\"boxes\":[],\"searches\":[],\"targets\":0,\"confirms\":0,\"probes_used\":0,\"client_unfit\":0}");

    static const char *unknown[] = { "FUTURE_OPTION" };
    d2k_panel_config cfg = {
        .live_path = live,
        .asset_dir = "panel/assets",
        .version = "test-version",
        .commit = "0123456789abcdef",
        .built = "2026-09-27T00:00:00Z",
        .mode = "observe",
        .panel_listen = "127.0.0.1:8090",
        .config_path = "d2k/config",
        .state_dir = "d2k/state",
        .state_dir_note = "есть",
        .unknown_keys = unknown,
        .unknown_key_count = 1,
        .queue_num = 2000,
        .started_epoch = 1,
        .config_exists = 1,
    };
    char response[32768];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: application/json; charset=utf-8") != NULL);
    assert(strstr(response, "\"snapshot\":{\"taken\":") != NULL);
    assert(strstr(response, "\"version\":\"test-version\"") != NULL);
    assert(strstr(response, "\"unknown_keys\":[\"FUTURE_OPTION\"]") != NULL);
    assert(strstr(response, "\"linked\":true") != NULL);
    assert(strstr(response, "\"live_fresh\":true") != NULL);
    rewrite_file(live, "{\"linked\":true,\"boxes\":[],\"groups\":[{\"suffix\":\"googlevideo.com\",\"shape\":1,\"active\":true,\"exceptions\":[{\"name\":\"clean.googlevideo.com\"}]}]}");
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "\"groups\":[") != NULL);
    assert(strstr(response, "clean.googlevideo.com") != NULL);
    assert(strstr(response, "Content-Security-Policy:") != NULL);
    cfg.engine_pid_path = "d2k-panel-no-such-engine.pid";
    cfg.controller_pid_path = "d2k-panel-no-such-controller.pid";
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"engine_running\":false") != NULL);
    assert(strstr(response, "\"controller_running\":false") != NULL);
    assert(strstr(response, "\"linked\":false") != NULL);
    assert(strstr(response, "\"linked\":true") == NULL);
    cfg.engine_pid_path = NULL;
    struct utimbuf old = { .actime = time(NULL) - 60, .modtime = time(NULL) - 60 };
    assert(utime(live, &old) == 0);
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"live_fresh\":false") != NULL);
    assert(strstr(response, "\"linked\":false") != NULL);
    assert(strstr(response, "\"linked\":true") == NULL);
    cfg.controller_pid_path = NULL;
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(!strstr(response, "Контроллер не подключён"));
    assert(strstr(response, "Нет свежего снимка"));
    unlink(live);
}

static void test_invalid_live_json_is_not_reported_as_empty_knowledge(void) {
    char live[PATH_MAX];
    write_temp_file(live, sizeof live, "invalid", "{broken json}");
    d2k_panel_config cfg = {
        .live_path = live,
        .asset_dir = "panel/assets",
        .version = "test-version",
        .commit = "0123456789abcdef",
        .built = "2026-09-27T00:00:00Z",
        .mode = "observe",
        .panel_listen = "127.0.0.1:8090",
        .config_path = "d2k/config",
        .state_dir = "d2k/state",
        .state_dir_note = "есть",
        .queue_num = 2000,
        .started_epoch = 1,
        .config_exists = 1,
    };
    char response[4096];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"linked\":false") != NULL);
    assert(strstr(response, "движок не отдаёт состояние") != NULL);
    assert(strstr(response, "broken json") == NULL);
    unlink(live);
}

static void test_telegram_status_is_dynamic_and_never_exposes_secret(void) {
    char live[PATH_MAX],config[PATH_MAX],status[PATH_MAX],pid[PATH_MAX];
    write_temp_file(live,sizeof live,"tg-live","{\"linked\":false,\"boxes\":[],\"searches\":[],\"targets\":0,\"confirms\":0,\"probes_used\":0,\"client_unfit\":0}");
    write_temp_file(config,sizeof config,"tg-config","TG_ENABLED=0\nTG_RELAY_URL=wss://relay.example/ws\nTG_RELAY_SECRET=secret-must-not-leak\n");
    write_temp_file(status,sizeof status,"tg-status","connected\n");
    write_temp_file(pid,sizeof pid,"tg-pid","1\n");
    d2k_panel_config cfg={.live_path=live,.asset_dir="panel/assets",.config_path=config,
        .telegram_status_path=status,.telegram_pid_path=pid,.mode="observe",.state_dir="state",.started_epoch=1};
    char response[32768];
    (void)request(&cfg,"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",response,sizeof response);
    assert(strstr(response,"\"telegram_configured\":true")!=NULL);
    assert(strstr(response,"\"telegram_enabled\":false")!=NULL);
    assert(strstr(response,"\"telegram_running\":false")!=NULL);
    assert(strstr(response,"\"telegram_status\":\"stopped\"")!=NULL);
    assert(strstr(response,"secret-must-not-leak")==NULL);

    rewrite_file(config,"TG_ENABLED=1\nTG_RELAY_URL=wss://relay.example/ws\nTG_RELAY_SECRET=secret-must-not-leak\n");
    FILE *f=fopen(pid,"w");assert(f);assert(fprintf(f,"%ld\n",(long)getpid())>0);fclose(f);
    (void)request(&cfg,"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",response,sizeof response);
    assert(strstr(response,"\"telegram_enabled\":true")!=NULL);
    assert(strstr(response,"\"telegram_running\":true")!=NULL);
    assert(strstr(response,"\"telegram_status\":\"connected\"")!=NULL);
    assert(strstr(response,"secret-must-not-leak")==NULL);

    rewrite_file(config,"TG_ENABLED=1\nTG_RELAY_URL=wss://relay.example/ws\n");
    (void)request(&cfg,"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",response,sizeof response);
    assert(strstr(response,"\"telegram_configured\":false")!=NULL);
    assert(strstr(response,"\"telegram_status\":\"not_configured\"")!=NULL);
    rewrite_file(config,"TG_ENABLED=1\nTG_RELAY_URL=wss://relay.example/ws\nTG_ENROLL_PORT=9443\n");
    (void)request(&cfg,"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",response,sizeof response);
    assert(strstr(response,"\"telegram_configured\":true")!=NULL);
    assert(strstr(response,"\"telegram_status\":\"connected\"")!=NULL);
    rewrite_file(config,"TG_ENABLED=\"1\"\nTG_RELAY_URL='wss://relay.example/ws'\nTG_ENROLL_PORT=\"9443\"\n");
    (void)request(&cfg,"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",response,sizeof response);
    assert(strstr(response,"\"telegram_configured\":true")!=NULL);
    assert(strstr(response,"\"telegram_status\":\"connected\"")!=NULL);
    unlink(live);unlink(config);unlink(status);unlink(pid);
}

/* Состояние автообновления пишет d2k-update.sh; панель отдаёт файл как есть.
   Нет утилиты — «не подключено», есть, но не проверялось — пустое состояние. */
static void test_update_state_is_served_from_file(void) {
    char state[PATH_MAX];
    write_temp_file(state, sizeof state, "update-state", "{\"busy\":\"\",\"current\":\"r2\"}\n");
    d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = "panel/assets",
                             .update_state_path = state, .updater_path = "/bin/sh" };
    char response[4096];
    (void)request(&cfg, "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "{\"busy\":\"\",\"current\":\"r2\"}") != NULL);
    unlink(state);
    (void)request(&cfg, "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL && strstr(response, "{\"never\":true}") != NULL);
    cfg.updater_path = "/absent/d2k-update.sh";
    (void)request(&cfg, "GET /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "{\"absent\":true}") != NULL);
    (void)request(&cfg, "POST /api/update HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "HTTP/1.1 405") != NULL);
}

static void test_unsupported_method_is_rejected(void) {
    d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = "panel/assets" };
    char response[4096];
    (void)request(&cfg, "POST /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 405 Method Not Allowed") != NULL);
}

static void wait_action_done(const d2k_panel_config *cfg) {
    char result[8192];
    for (int i=0; i<300; i++) {
        request(cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", result, sizeof result);
        if (!strstr(result, "\"control_state\":\"running\"")) break;
        struct timespec pause = { .tv_nsec=10000000 }; nanosleep(&pause, NULL);
    }
    assert(strstr(result, "\"control_state\":\"done\""));
}

static void test_panel_accepts_a_control_action_request(void) {
    char service[PATH_MAX];
    char marker[PATH_MAX];
    int marker_fd = temp_create(marker, sizeof marker, "action");
    close(marker_fd);
    int service_fd = temp_create(service, sizeof service, "service");
    char script[PATH_MAX];
    int n = snprintf(script, sizeof script,
        "#!/bin/sh\nprintf '%%s' \"$1\" > '%s'\nexit 0\n", marker);
    assert(n > 0 && (size_t)n < sizeof script);
    write_all(service_fd, script);
    close(service_fd);
    assert(chmod(service, 0700) == 0);
    d2k_panel_config cfg = {
        .live_path = "/absent", .asset_dir = "panel/assets",
        .service_path = service, .control_enabled = 1,
    };
    char response[4096];
    (void)request(&cfg,
        "POST /api/control/stop HTTP/1.1\r\n"
        "Host: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\n"
        "Content-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 202 Accepted") != NULL);
    wait_action_done(&cfg);
    char action[64] = "";
    FILE *f = fopen(marker, "r");
    assert(f != NULL);
    assert(fgets(action, sizeof action, f) != NULL);
    fclose(f);
    assert(strcmp(action, "engine-stop") == 0);
    static const struct { const char *path; const char *command; } routes[] = {
        { "start", "engine-start" }, { "restart", "engine-restart" },
        { "reapply", "reapply" }, { "telegram-disable", "telegram-disable" },
        { "update-check", "update-check" }, { "update-install", "update-install" },
        { "update-auto-on", "update-auto-on" }, { "update-auto-off", "update-auto-off" },
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++) {
        char req[512];
        n = snprintf(req, sizeof req,
            "POST /api/control/%s HTTP/1.1\r\nHost: localhost:8090\r\n"
            "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
            routes[i].path);
        assert(n > 0 && (size_t)n < sizeof req);
        (void)request(&cfg, req, response, sizeof response);
        assert(strstr(response, "HTTP/1.1 202 Accepted") != NULL);
        wait_action_done(&cfg);
        f = fopen(marker, "r");
        assert(f != NULL);
        strcpy(action, "");
        assert(fgets(action, sizeof action, f) != NULL);
        fclose(f);
        assert(strcmp(action, routes[i].command) == 0);
    }
    (void)request(&cfg,
        "POST /api/control/telegram-enable HTTP/1.1\r\nHost: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response,"HTTP/1.1 409 Conflict")!=NULL);
    char tg_config[PATH_MAX];
    write_temp_file(tg_config,sizeof tg_config,"tg-control-config","TG_ENABLED=0\nTG_RELAY_URL=wss://relay.example/ws\nTG_ENROLL_PORT=9443\n");
    cfg.config_path=tg_config;
    (void)request(&cfg,
        "POST /api/control/telegram-enable HTTP/1.1\r\nHost: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response,"HTTP/1.1 202 Accepted")!=NULL);
    wait_action_done(&cfg);
    f=fopen(marker,"r");assert(f);strcpy(action,"");assert(fgets(action,sizeof action,f));fclose(f);
    assert(strcmp(action,"telegram-enable")==0);
    assert(strstr(response,"private")==NULL);unlink(tg_config);
    (void)request(&cfg,
        "POST /api/control/stop HTTP/1.1\r\n"
        "Host: 192.168.1.1:8090\r\n"
        "Origin: http://192.168.1.1:8090\r\n"
        "Content-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 202 Accepted") != NULL);
    wait_action_done(&cfg);
    f = fopen(marker, "r");
    assert(f != NULL);
    strcpy(action, "");
    assert(fgets(action, sizeof action, f) != NULL);
    fclose(f);
    assert(strcmp(action, "engine-stop") == 0);
    (void)request(&cfg,
        "POST /api/control/start HTTP/1.1\r\n"
        "Host: localhost:8090\r\n"
        "Origin: http://attacker.example\r\n"
        "Content-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 403 Forbidden") != NULL);
    f = fopen(marker, "r");
    assert(f != NULL);
    strcpy(action, "");
    assert(fgets(action, sizeof action, f) != NULL);
    fclose(f);
    assert(strcmp(action, "engine-stop") == 0);
    cfg.mode = "off";
    (void)request(&cfg,
        "POST /api/control/start HTTP/1.1\r\nHost: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 409 Conflict") != NULL);
    (void)request(&cfg,
        "POST /api/control/restart HTTP/1.1\r\nHost: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 409 Conflict") != NULL);
    f = fopen(marker, "r");
    assert(f != NULL);
    strcpy(action, "");
    assert(fgets(action, sizeof action, f) != NULL);
    fclose(f);
    assert(strcmp(action, "engine-stop") == 0);
    cfg.mode = NULL;
    cfg.control_enabled = 0;
    (void)request(&cfg,
        "POST /api/control/start HTTP/1.1\r\nHost: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\nContent-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 403 Forbidden") != NULL);
    (void)request(&cfg,
        "POST /api/control/anything HTTP/1.1\r\n"
        "Host: localhost:8090\r\n"
        "Origin: http://localhost:8090\r\n"
        "Content-Length: 0\r\n\r\n",
        response, sizeof response);
    assert(strstr(response, "HTTP/1.1 404 Not Found") != NULL);
    unlink(marker);
    unlink(service);
}

static void test_slow_control_does_not_block_status(void) {
    char service[PATH_MAX];
    write_temp_file(service, sizeof service, "slow", "#!/bin/sh\nsleep 2\n");
    assert(chmod(service, 0700) == 0);
    d2k_panel_config cfg = { .service_path = service, .control_enabled = 1 };
    char result[8192];
    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    request(&cfg, "POST /api/control/stop HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n", result, sizeof result);
    clock_gettime(CLOCK_MONOTONIC, &b);
    assert((b.tv_sec-a.tv_sec)*1000+(b.tv_nsec-a.tv_nsec)/1000000 < 500);
    assert(strstr(result, "202 Accepted"));
    request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", result, sizeof result);
    assert(strstr(result, "\"control_state\":\"running\""));
    request(&cfg, "POST /api/control/stop HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n", result, sizeof result);
    assert(strstr(result, "409 Conflict"));
    for (int i=0; i<300; i++) {
        struct timespec pause = { .tv_nsec=10000000 }; nanosleep(&pause, NULL);
        request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", result, sizeof result);
        if (!strstr(result, "\"control_state\":\"running\"")) break;
    }
    assert(strstr(result, "\"control_state\":\"timeout\""));
    unlink(service);
}

static void test_unknown_and_traversal_paths_are_not_served(void) {
    d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = "panel/assets" };
    char response[4096];
    (void)request(&cfg, "GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 404 Not Found") != NULL);
    assert(strstr(response, "root:") == NULL);
}

static void test_oversized_request_header_gets_431(void) {
    size_t n = 40u * 1024u;
    char *req = malloc(n + 128);
    assert(req != NULL);
    size_t used = (size_t)snprintf(req, n + 128,
        "GET / HTTP/1.1\r\nHost: localhost\r\nX-Large: ");
    memset(req + used, 'a', n);
    used += n;
    memcpy(req + used, "\r\n\r\n", 5);
    d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = "panel/assets" };
    char response[4096];
    (void)request(&cfg, req, response, sizeof response);
    assert(strstr(response, "HTTP/1.1 431 Request Header Fields Too Large") != NULL);
    memcpy(req + 32 * 1024 - 4, "\r\n\r\n", 5);
    (void)request(&cfg, req, response, sizeof response);
    assert(strstr(response, "HTTP/1.1 404 Not Found") != NULL);
    free(req);
}

static void test_asset_symlink_cannot_escape_asset_directory(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "assets");
    char linkpath[PATH_MAX];
    path_join(linkpath, sizeof linkpath, dir, "panel.css");
    assert(symlink("/etc/passwd", linkpath) == 0);
    d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = dir };
    char response[4096];
    (void)request(&cfg, "GET /assets/panel.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 404 Not Found") != NULL);
    assert(strstr(response, "root:") == NULL);
    unlink(linkpath);
    rmdir(dir);
}

static void test_root_serves_static_offline_panel_shell(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    char response[8192];
    (void)request(&cfg, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: text/html; charset=utf-8") != NULL);
    assert(strstr(response, "id=\"app\"") != NULL);
    assert(strstr(response, "src=\"/assets/panel.js\"") != NULL);
}

static void test_panel_javascript_is_served_same_origin(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    char response[8192];
    (void)request(&cfg, "GET /assets/panel.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: application/javascript; charset=utf-8") != NULL);
}

static void test_retired_slidoscope_assets_are_not_served(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    static const char *retired[] = {
        "/assets/logo-d2k.png", "/assets/mascot-d2k.png", "/assets/mascot.svg",
        "/assets/oswald.ttf", "/assets/ground.webp", "/assets/rack.webp",
        "/assets/family-rack.webp", "/assets/slide-left.webp", "/assets/slide-center.webp",
        "/assets/slide-right.webp", "/assets/slide-holder.webp",
    };
    char req[256], response[8192];
    for (size_t i = 0; i < sizeof retired / sizeof retired[0]; i++) {
        snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: localhost\r\n\r\n", retired[i]);
        (void)request(&cfg, req, response, sizeof response);
        assert(strstr(response, "HTTP/1.1 404 Not Found") != NULL);
    }
}

static void test_offline_text_fonts_are_served_as_woff2(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    char response[8192];
    (void)request(&cfg, "GET /assets/onest.woff2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: font/woff2") != NULL);
    (void)request(&cfg, "GET /assets/jbmono.woff2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: font/woff2") != NULL);
}

static void test_vendored_animation_library_is_served_same_origin(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    char response[8192];
    (void)request(&cfg, "GET /assets/gsap.js HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Content-Type: application/javascript; charset=utf-8") != NULL);
}

static void test_static_assets_revalidate_with_etag(void) {
    d2k_panel_config cfg = {
        .live_path = "/absent",
        .asset_dir = "../internal/web/assets",
    };
    char response[8192];
    (void)request(&cfg, "GET /assets/panel.css HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "Cache-Control: no-cache") != NULL);
    const char *etag = strstr(response, "ETag: \"");
    assert(etag != NULL);
    char tag[64];
    const char *start = etag + 6, *end = strstr(start, "\r\n");
    assert(end && (size_t)(end - start) < sizeof tag);
    memcpy(tag, start, (size_t)(end - start));
    tag[end - start] = '\0';
    char req[256];
    snprintf(req, sizeof req, "GET /assets/panel.css HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: %s\r\n\r\n", tag);
    size_t n = request(&cfg, req, response, sizeof response);
    assert(strstr(response, "HTTP/1.1 304 Not Modified") != NULL);
    assert(strstr(response, "Content-Length: 0") != NULL);
    assert(n < 1024);
    (void)request(&cfg, "GET /assets/panel.css HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"0-0\"\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
}

static void test_disconnected_client_cannot_sigpipe_server(void) {
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        (void)signal(SIGPIPE, SIG_DFL);
        d2k_panel_ignore_sigpipe();
        int sv[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) { _exit(10); }
        const char req[] = "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n";
        if (write(sv[0], req, sizeof req - 1) != (ssize_t)(sizeof req - 1)) { _exit(11); }
        shutdown(sv[0], SHUT_RDWR);
        close(sv[0]);
        d2k_panel_config cfg = { .live_path = "/absent", .asset_dir = "panel/assets" };
        (void)d2k_panel_handle_fd(sv[1], &cfg);
        close(sv[1]);
        _exit(0);
    }
    int status = 0;
    assert(waitpid(child, &status, 0) == child);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void test_diagnostic_history_controls_and_download(void) {
    char dir[PATH_MAX],path[PATH_MAX],reply[8192];
    make_temp_dir(dir,sizeof dir,"diag-api");
    d2k_panel_config cfg={.control_enabled=1,.diagnostics_dir=dir};
    request(&cfg,"GET /api/diagnostics HTTP/1.1\r\nHost: localhost\r\n\r\n",reply,sizeof reply);
    assert(strstr(reply,"\"enabled\":false"));assert(strstr(reply,"Cache-Control: no-store"));
    const char *enable="POST /api/diagnostics?enable HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n";
    request(&cfg,enable,reply,sizeof reply);assert(strstr(reply,"200 OK"));assert(strstr(reply,"\"enabled\":true"));
    request(&cfg,"GET /api/diagnostics?download HTTP/1.1\r\nHost: localhost\r\n\r\n",reply,sizeof reply);
    assert(strstr(reply,"200 OK"));assert(strstr(reply,"\"pending\":true"));assert(strstr(reply,"\"router_at_download\":"));
    path_join(path,sizeof path,dir,"report.json");FILE *f=fopen(path,"w");assert(f);fputs("{\"schema\":1,\"enabled\":true,\"samples\":[],\"events\":[{\"target\":\"private.example\",\"ip\":\"192.0.2.17\",\"reason\":\"https://private.example/?token=secret-token\",\"outcome\":\"unknown\"}]}",f);fclose(f);
    request(&cfg,"GET /api/diagnostics?download HTTP/1.1\r\nHost: localhost\r\n\r\n",reply,sizeof reply);
    assert(strstr(reply,"200 OK"));assert(strstr(reply,"Content-Disposition: attachment"));assert(strstr(reply,"\"samples\":[]"));
    assert(!strstr(reply,"private.example") && !strstr(reply,"192.0.2.17") && !strstr(reply,"secret-token"));
    assert(strstr(reply,"\"outcome\":\"unknown\""));
    assert(truncate(path,256*1024+1)==0);
    request(&cfg,"GET /api/diagnostics?download HTTP/1.1\r\nHost: localhost\r\n\r\n",reply,sizeof reply);assert(strstr(reply,"500 Internal Server Error"));
    request(&cfg,"POST /api/diagnostics?disable HTTP/1.1\r\nHost: localhost\r\nOrigin: http://evil.invalid\r\nContent-Length: 0\r\n\r\n",reply,sizeof reply);assert(strstr(reply,"403 Forbidden"));
    path_join(path,sizeof path,dir,"report.new");f=fopen(path,"w");assert(f);fputs("partial",f);fclose(f);
    request(&cfg,"POST /api/diagnostics?disable HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nContent-Length: 0\r\n\r\n",reply,sizeof reply);assert(strstr(reply,"\"enabled\":false"));assert(access(path,F_OK)!=0);
    assert(rmdir(dir)==0);
}

/* Новый снимок (schema 2) в обычном размере: коробка приходит сводкой, без
   массива привязок; старая панель такой снимок тоже читает — упрощённо. */
static void test_status_carries_summary_boxes(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "summary");
    char live[PATH_MAX], pid[PATH_MAX];
    path_join(live, sizeof live, dir, "live.json");
    path_join(pid, sizeof pid, dir, "pid");
    FILE *f = fopen(pid, "w");
    assert(f); fprintf(f, "%ld\n", (long)getpid()); assert(fclose(f) == 0);
    f = fopen(live, "w");
    assert(f);
    fputs("{\"schema\":2,\"linked\":true,\"catalog_at\":\"cat.json\","
          "\"boxes\":[{\"id\":\"box-s\",\"name\":\"примета\",\"binding_count\":7,"
          "\"plan_count\":2,\"created\":\"2026-12-01T00:00:00Z\","
          "\"updated\":\"2026-12-04T00:00:00Z\",\"signals\":[{\"kind\":\"rst\",\"human\":\"примета\",\"seen\":1}]}],"
          "\"groups\":[],\"searches\":[]}", f);
    assert(fclose(f) == 0);
    d2k_panel_config cfg = { .live_path = live, .engine_pid_path = pid,
        .controller_pid_path = pid, .state_dir = dir, .mode = "apply", .started_epoch = 1 };
    static char response[32768];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n", response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"schema\":2") != NULL);
    assert(strstr(response, "\"binding_count\":7") != NULL);
    assert(strstr(response, "\"bindings\"") == NULL);
    assert(strstr(response, "\"snapshot_too_large\"") == NULL);
    unlink(live); unlink(pid); rmdir(dir);
}

/* ПОЛЕ 04.12.2026: снимок перерос BODY_MAX, и панель показала «нет свежего
   снимка» вместо коробок. Теперь такой файл обязан дать 200, сводку коробок
   и честную пометку snapshot_too_large — но не пустоту. */
static void test_oversized_live_reports_summary_not_emptiness(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "big");
    char live[PATH_MAX], pid[PATH_MAX];
    path_join(live, sizeof live, dir, "live.json");
    path_join(pid, sizeof pid, dir, "pid");
    FILE *pf = fopen(pid, "w");
    assert(pf); fprintf(pf, "%ld\n", (long)getpid()); assert(fclose(pf) == 0);
    FILE *f = fopen(live, "wb");
    assert(f);
    /* Коробок немного, привязок 52 000 — в старом формате это были бы
       мегабайты. Здесь они свёрнуты в binding_count, а размер файла
       раздувается хвостом, как на роутере: groups и evidence. */
    fputs("{\"schema\":2,\"linked\":true,\"link_note\":\"\",\"catalog_at\":\"", f);
    fputs("catalog.json", f);
    fputs("\",\"boxes\":[{\"id\":\"box-large\",\"name\":\"подделанный сброс\","
          "\"created\":\"2026-12-01T00:00:00Z\",\"updated\":\"2026-12-04T00:00:00Z\","
          "\"binding_count\":52000,\"plan_count\":3,\"v6\":true,\"recheck\":4,"
          "\"protocols\":[1,3],\"signals\":[{\"kind\":\"rst\",\"human\":\"подделанный сброс\",\"seen\":9}]},"
          "{\"id\":\"box-legacy\",\"created\":\"2026-12-01T00:00:00Z\",\"updated\":\"2026-12-04T00:00:00Z\","
          "\"signals\":[],\"plans\":[],\"bindings\":[", f);
    /* Старый формат: привязки массивом. Такие снимки уже стоят на роутерах,
       и сводка обязана посчитать их, не загружая в память. */
    for (int i = 0; i < 3000; i++) {
        fprintf(f, "%s{\"kind\":\"name\",\"target\":\"legacy-%05d.long-target.example\","
                   "\"plan_id\":\"plan-x\",\"level\":3,\"successes\":1,\"enabled\":true,"
                   "\"transport\":6,\"family\":4,\"shape\":1}",
                i ? "," : "", i);
    }
    fputs("]}"
          "],\"groups\":[{\"suffix\":\"big.example\",\"evidence\":[", f);
    for (int i = 0; i < 60000; i++) {
        fprintf(f, "%s\"evidence-%05d.big.example\"", i ? "," : "", i);
    }
    fputs("],\"exceptions\":[]}],\"searches\":[],\"probes_used\":7}", f);
    assert(fclose(f) == 0);
    struct stat st;
    assert(stat(live, &st) == 0 && (uint64_t)st.st_size > 1024u * 1024u);

    d2k_panel_config cfg = {
        .live_path = live,
        .asset_dir = "panel/assets",
        .engine_pid_path = pid,
        .controller_pid_path = pid,
        .state_dir = dir,
        .mode = "apply",
        .started_epoch = 1,
    };
    static char response[65536];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"schema\":2") != NULL);
    assert(strstr(response, "\"snapshot_too_large\":true") != NULL);
    assert(strstr(response, "\"snapshot_note\":\"снимок слишком велик, показаны итоги\"") != NULL);
    assert(strstr(response, "\"binding_count\":52000") != NULL);
    assert(strstr(response, "\"id\":\"box-large\"") != NULL);
    assert(strstr(response, "\"id\":\"box-legacy\"") != NULL);
    assert(strstr(response, "\"binding_count\":3000") != NULL);
    assert(strstr(response, "\"linked\":true") != NULL);
    assert(strstr(response, "\"live_fresh\":true") != NULL);
    assert(strstr(response, "движок не отдаёт состояние") == NULL);
    unlink(pid);
    unlink(live);
    rmdir(dir);
}

/* ПОЛЕ 04.12.2026 (ревью Астры, блокер 3): снимок больше предела, но
   повреждён до ключа boxes. Ответ обязан быть 200, целым JSON и честно
   говорить, что список коробок не прочитан, — а не «нет свежего снимка». */
static void test_oversized_live_broken_before_boxes(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "broken");
    char live[PATH_MAX], pid[PATH_MAX];
    path_join(live, sizeof live, dir, "live.json");
    path_join(pid, sizeof pid, dir, "pid");
    FILE *pf = fopen(pid, "w"); assert(pf);
    fprintf(pf, "%ld\n", (long)getpid()); assert(fclose(pf) == 0);
    FILE *f = fopen(live, "wb"); assert(f);
    fputs("{\"schema\":2,\"linked\":true,\"catalog_at\":\"x.json\",\"pad\":\"", f);
    for (int i = 0; i < 1100000; i++) fputc('x', f);
    fputs("\",\"boxes\":[{\"id\":\"box-a\"", f);
    assert(fclose(f) == 0);
    struct stat st;
    assert(stat(live, &st) == 0 && (uint64_t)st.st_size > 1024u * 1024u);

    d2k_panel_config cfg = { .live_path = live, .engine_pid_path = pid,
        .controller_pid_path = pid, .state_dir = dir, .mode = "apply", .started_epoch = 1 };
    static char response[262144];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"snapshot_too_large\":true") != NULL);
    assert(strstr(response, "\"boxes_available\":false") != NULL);
    assert(strstr(response, "\"boxes_truncated\":true") != NULL);
    assert(strstr(response, "\"boxes\":[]") != NULL);
    assert(strstr(response, "Нет свежего снимка") == NULL);
    assert(response_body_is_json(response) == 1);
    /* Пустой фрагмент между запятыми — та самая поломка, из-за которой
       ответ переставал быть JSON. */
    assert(strstr(response, ",,") == NULL);
    assert(strstr(response, ",\"boxes\":[,") == NULL);
    unlink(live); unlink(pid); rmdir(dir);
}

/* Сводка коробок не помещается в отведённые 160 КиБ: показываем
   прочитанные записи и отдельный признак «список неполон», а не пустой
   каталог при ненулевом числе целей. */
static void test_oversized_live_summary_overflow(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "overflow");
    char live[PATH_MAX], pid[PATH_MAX];
    path_join(live, sizeof live, dir, "live.json");
    path_join(pid, sizeof pid, dir, "pid");
    FILE *pf = fopen(pid, "w"); assert(pf);
    fprintf(pf, "%ld\n", (long)getpid()); assert(fclose(pf) == 0);
    FILE *f = fopen(live, "wb"); assert(f);
    fputs("{\"schema\":2,\"linked\":true,\"catalog_at\":\"x.json\",\"pad\":\"", f);
    for (int i = 0; i < 800000; i++) fputc('y', f);
    fputs("\",\"boxes\":[", f);
    for (int i = 0; i < 4000; i++) {
        fprintf(f, "%s{\"id\":\"box-%05d\",\"name\":\"box-%05d\",\"binding_count\":3,"
                   "\"plan_count\":1,\"v6\":false,\"recheck\":0,\"disabled\":0,"
                   "\"created\":\"2026-12-01T00:00:00Z\",\"updated\":\"2026-12-04T00:00:00Z\"}",
                i ? "," : "", i, i);
    }
    fputs("]}", f);
    assert(fclose(f) == 0);
    struct stat st;
    assert(stat(live, &st) == 0 && (uint64_t)st.st_size > 1024u * 1024u);

    d2k_panel_config cfg = { .live_path = live, .engine_pid_path = pid,
        .controller_pid_path = pid, .state_dir = dir, .mode = "apply", .started_epoch = 1 };
    static char response[524288];
    (void)request(&cfg, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"snapshot_too_large\":true") != NULL);
    assert(strstr(response, "\"boxes_truncated\":true") != NULL);
    assert(strstr(response, "\"boxes_available\":true") != NULL);
    assert(strstr(response, "\"id\":\"box-00000\"") != NULL);
    assert(strstr(response, ",,") == NULL);
    assert(response_body_is_json(response) == 1);
    unlink(live); unlink(pid); rmdir(dir);
}

/* Допустимая запись движка: probe_path до 1023 байт и 20 планов. Страница
   обязана отдать их целиком, а лишние планы — пометить plans_truncated и
   отдать отдельной страницей (ревью Астры, пп. 8-9). */
static void test_catalog_long_fields_and_plans_page(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "long");
    char catalog[PATH_MAX], live[PATH_MAX];
    path_join(catalog, sizeof catalog, dir, "catalog.json");
    path_join(live, sizeof live, dir, "live.json");
    FILE *f = fopen(catalog, "w"); assert(f);
    fputs("{\"boxes\":[{\"id\":\"box-long\",\"created\":\"2026-12-01T00:00:00Z\","
          "\"updated\":\"2026-12-04T00:00:00Z\",\"plans\":[", f);
    for (int i = 0; i < 20; i++) {
        fprintf(f, "%s{\"id\":\"plan-%02d\",\"proto\":\"tls\",\"text\":\"d2k-plan %d\","
                   "\"added\":\"2026-12-01T00:00:00Z\",\"successes\":1,\"enabled\":true}",
                i ? "," : "", i, i);
    }
    fputs("],\"bindings\":[{\"kind\":\"name\",\"target\":\"long.example.com\","
          "\"plan_id\":\"plan-00\",\"level\":3,\"confirmed\":\"2026-12-03T00:00:00Z\","
          "\"successes\":1,\"enabled\":true,\"transport\":6,\"family\":4,\"shape\":1,"
          "\"probe_path\":\"/", f);
    for (int i = 0; i < 1000; i++) fputc('a', f);
    fputs("\"}]}]}", f);
    assert(fclose(f) == 0);
    FILE *lf = fopen(live, "w"); assert(lf);
    fprintf(lf, "{\"schema\":2,\"linked\":true,\"catalog_at\":\"%s\",\"boxes\":[]}", catalog);
    assert(fclose(lf) == 0);
    d2k_panel_config cfg = { .live_path = live, .state_dir = dir, .asset_dir = "panel/assets" };
    static char response[262144];
    (void)request(&cfg, "GET /api/catalog/box?index=0&limit=25 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"plans_total\":20") != NULL);
    assert(strstr(response, "\"plans_truncated\":true") != NULL);
    /* первый десяток в ответе, остальные — отдельной страницей */
    assert(strstr(response, "\"id\":\"plan-09\"") != NULL);
    assert(strstr(response, "\"id\":\"plan-10\"") == NULL);
    assert(strstr(response, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != NULL);

    (void)request(&cfg, "GET /api/catalog/box?index=0&section=plans&offset=10&limit=10 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"total\":20") != NULL);
    assert(strstr(response, "\"has_more\":false") != NULL);
    assert(strstr(response, "\"id\":\"plan-10\"") != NULL);
    assert(strstr(response, "\"id\":\"plan-09\"") == NULL);
    /* section=plans не обнуляет binding_count непустой коробки (п. 10). */
    assert(strstr(response, "\"binding_count\":1") != NULL);

    /* id с экранированием из encodeURIComponent: дефис — тот же id. */
    (void)request(&cfg, "GET /api/catalog/box?id=box%2Dlong&limit=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"id\":\"box-long\"") != NULL);
    unlink(live); unlink(catalog); rmdir(dir);
}

static int response_body_is_json(const char *response) {
    const char *body = strstr(response, "\r\n\r\n");
    if (!body) return 0;
    body += 4;
    char path[PATH_MAX];
    int fd = temp_create(path, sizeof path, "body");
    size_t len = strlen(body);
    if (write(fd, body, len) != (ssize_t)len) { close(fd); unlink(path); return 0; }
    lseek(fd, 0, SEEK_SET);
    pv_stream s = { .fd = fd };
    pv_ws(&s);
    int ok = pv_skip_value(&s, 0);
    pv_ws(&s);
    if (ok != 0 || pv_peek(&s) != -1) ok = -1;
    close(fd);
    unlink(path);
    return ok == 0;
}

static void write_catalog_fixture(const char *path) {
    FILE *f = fopen(path, "w");
    assert(f);
    fputs("{\n  \"schema\": 1,\n  \"updated\": \"2026-12-04T00:00:00Z\",\n  \"boxes\": [\n"
          "    {\"id\": \"box-a\", \"created\": \"2026-12-01T00:00:00Z\", \"updated\": \"2026-12-04T00:00:00Z\",\n"
          "     \"fingerprint\": {\"method\": 2, \"signals\": [{\"kind\": \"rst\", \"ttl\": 127,\n"
          "       \"ttl_delta\": -4, \"tos\": 136, \"ipid\": 54321, \"volume\": 0, \"seen\": 3}]},\n"
          "     \"plans\": [{\"id\": \"plan-a\", \"proto\": \"tls\", \"text\": \"d2k-plan 1 1\\nproto tcp tls\\nsplit payload_start +1\\n\",\n"
          "       \"added\": \"2026-12-01T00:00:00Z\", \"successes\": 4, \"enabled\": true}],\n"
          "     \"bindings\": [\n"
          "       {\"kind\": \"name\", \"target\": \"a.example.com\", \"plan_id\": \"plan-a\", \"level\": 3,\n"
          "        \"confirmed\": \"2026-12-03T00:00:00Z\", \"successes\": 2, \"enabled\": true,\n"
          "        \"transport\": 6, \"family\": 4, \"shape\": 1},\n"
          "       {\"kind\": \"name\", \"target\": \"b.example.com\", \"plan_id\": \"plan-a\", \"level\": 2,\n"
          "        \"confirmed\": \"2026-12-03T00:00:00Z\", \"successes\": 1, \"enabled\": true,\n"
          "        \"transport\": 6, \"family\": 6, \"shape\": 3, \"recheck_since\": \"2026-12-04T00:00:00Z\"}\n"
          "     ],\n"
          "     \"endpoints\": [\n"
          "       {\"kind\": \"service\", \"target\": \"c.example.com\", \"plan_id\": \"plan-a\", \"level\": 1,\n"
          "        \"confirmed\": \"2026-12-02T00:00:00Z\", \"successes\": 0, \"enabled\": false,\n"
          "        \"transport\": 6, \"family\": 4, \"shape\": 1, \"server_port\": 8443}\n"
          "     ]},\n"
          "    {\"id\": \"box-empty\", \"created\": \"2026-12-01T00:00:00Z\", \"updated\": \"2026-12-01T00:00:00Z\",\n"
          "     \"fingerprint\": {\"method\": 2, \"signals\": []}, \"plans\": [], \"bindings\": []}\n"
          "  ],\n  \"domain_groups\": [{\"suffix\":\"example.com\",\"plan_id\":\"plan-a\","
          "\"transport\":6,\"family\":4,\"shape\":1,\"probe_path\":\"/\","
          "\"ech_origin\":\"\",\"evidence_count\":2}],\n"
          "  \"domain_observations\": [\n"
          "    {\"name\":\"a.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\","
          "\"evidence\":1,\"at\":\"2026-12-03T00:00:00Z\"},\n"
          "    {\"name\":\"deep.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\","
          "\"evidence\":1,\"at\":\"2026-12-03T00:00:01Z\"},\n"
          "    {\"name\":\"b.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\","
          "\"evidence\":2,\"at\":\"2026-12-03T00:00:02Z\"},\n"
          "    {\"name\":\"other.example.org\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\","
          "\"evidence\":1,\"at\":\"2026-12-03T00:00:03Z\"}\n"
          "  ]\n}\n", f);
    assert(fclose(f) == 0);
}

static int json_string_field(const char *text, const char *key, char *out, size_t cap) {
    char pat[80];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(text, pat);
    if (!p) return -1;
    p += strlen(pat);
    size_t n = 0;
    while (p[n] && p[n] != '"' && n + 1 < cap) { out[n] = p[n]; n++; }
    out[n] = '\0';
    return 0;
}

/* ПОЛЕ 04.12.2026 (ревью Астры, п. 8): PLAN_FAILED — исключение только
   для своего plan_id. Отказ плана A не должен выглядеть отказом плана B. */
static void test_group_plan_failure_matches_plan_id(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "grp");
    char path[PATH_MAX];
    path_join(path, sizeof path, dir, "catalog.json");
    FILE *f = fopen(path, "w"); assert(f);
    fputs("{\"domain_groups\":[{\"suffix\":\"example.com\",\"plan_id\":\"plan-b\","
          "\"transport\":6,\"family\":4,\"shape\":1,\"probe_path\":\"/\","
          "\"ech_origin\":\"\",\"evidence_count\":1}],"
          "\"domain_observations\":["
          "{\"name\":\"same.example.com\",\"plan_id\":\"plan-b\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\",\"evidence\":4},"
          "{\"name\":\"other.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\",\"evidence\":4},"
          "{\"name\":\"direct.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\",\"evidence\":2},"
          "{\"name\":\"both.example.com\",\"plan_id\":\"plan-a\",\"transport\":6,"
          "\"family\":4,\"shape\":1,\"probe_path\":\"/\",\"ech_origin\":\"\",\"evidence\":6}"
          "]}", f);
    assert(fclose(f) == 0);
    char *out = NULL; size_t len = 0;
    int rc = catalog_group(path, 0, 1, 0, 50, "", &out, &len);
    assert(rc == 0 && out != NULL);
    assert(strstr(out, "\"total\":3") != NULL);
    assert(strstr(out, "\"same.example.com\"") != NULL);
    assert(strstr(out, "\"direct.example.com\"") != NULL);
    /* DIRECT_CLEAR|PLAN_FAILED со старым plan_id — всё ещё исключение. */
    assert(strstr(out, "\"both.example.com\"") != NULL);
    assert(strstr(out, "\"other.example.com\"") == NULL);
    free(out);
    unlink(path); rmdir(dir);
}

/* ПОЛЕ 04.12.2026: привязки и планы — отдельный постраничный запрос. Здесь
   проверяются лимит, продолжение, пустая страница, отсутствие коробок и id. */
static void test_catalog_page_limits_and_continuation(void) {
    char dir[PATH_MAX];
    make_temp_dir(dir, sizeof dir, "cat");
    char catalog[PATH_MAX], live[PATH_MAX];
    path_join(catalog, sizeof catalog, dir, "catalog.json");
    write_catalog_fixture(catalog);
    path_join(live, sizeof live, dir, "live.json");
    FILE *lf = fopen(live, "w");
    assert(lf);
    fprintf(lf, "{\"schema\":2,\"linked\":true,\"catalog_at\":\"%s\",\"boxes\":[]}", catalog);
    assert(fclose(lf) == 0);
    d2k_panel_config cfg = { .live_path = live, .state_dir = dir, .asset_dir = "panel/assets" };
    static char response[65536];

    (void)request(&cfg, "GET /api/catalog/box?index=0&offset=0&limit=2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
        assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"schema\":2") != NULL);
    assert(strstr(response, "\"id\":\"box-a\"") != NULL);
    assert(strstr(response, "\"total\":3") != NULL);
    assert(strstr(response, "\"has_more\":true") != NULL);
    assert(strstr(response, "\"target\":\"a.example.com\"") != NULL);
    assert(strstr(response, "\"target\":\"b.example.com\"") != NULL);
    assert(strstr(response, "\"target\":\"c.example.com\"") == NULL);
    assert(strstr(response, "\"level_name\":\"обмен прошёл\"") != NULL);
    assert(strstr(response, "\"recheck\":true") != NULL);
    assert(strstr(response, "d2k-plan 1 1") != NULL);

    (void)request(&cfg, "GET /api/catalog/box?index=0&offset=2&limit=2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"total\":3") != NULL);
    assert(strstr(response, "\"has_more\":false") != NULL);
    assert(strstr(response, "\"target\":\"c.example.com\"") != NULL);
    assert(strstr(response, "\"target\":\"a.example.com\"") == NULL);
    /* Сервисная привязка из endpoints идёт той же нумерацией и сохраняет
       server_port (ревью Астры, блокер 2). */
    assert(strstr(response, "\"server_port\":8443") != NULL);
    assert(strstr(response, "\"kind\":\"service\"") != NULL);

    /* Фильтр считает совпадения по всему каталогу, а не по первой странице. */
    (void)request(&cfg, "GET /api/catalog/box?index=0&q=b.example&offset=0&limit=2 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"total\":1") != NULL);
    assert(strstr(response, "\"filtered\":true") != NULL);
    assert(strstr(response, "\"target\":\"b.example.com\"") != NULL);
    assert(strstr(response, "\"target\":\"a.example.com\"") == NULL);

    /* Ревизия: продолжение с ней принимается; после изменения каталога —
       409, а не склейка двух ревизий (ревью Астры, п. 5). */
    char rev[32] = "";
    (void)request(&cfg, "GET /api/catalog/box?index=0&offset=0&limit=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(json_string_field(response, "revision", rev, sizeof rev) == 0);
    char req[256];
    snprintf(req, sizeof req, "GET /api/catalog/box?index=0&offset=1&limit=1&rev=%s HTTP/1.1\r\nHost: localhost\r\n\r\n", rev);
    (void)request(&cfg, req, response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    FILE *mut = fopen(catalog, "a");
    assert(mut); fputs(" ", mut); assert(fclose(mut) == 0);
    (void)request(&cfg, req, response, sizeof response);
    assert(strstr(response, "409 Conflict") != NULL && strstr(response, "catalog_changed") != NULL);

    /* Пустая страница за концом: это не ошибка и не «коробки нет». */
    (void)request(&cfg, "GET /api/catalog/box?index=0&offset=10&limit=25 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"total\":3") != NULL);
    assert(strstr(response, "\"bindings\":[]") != NULL);
    assert(strstr(response, "\"has_more\":false") != NULL);

    /* Коробка без привязок. */
    (void)request(&cfg, "GET /api/catalog/box?index=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"id\":\"box-empty\"") != NULL);
    assert(strstr(response, "\"total\":0") != NULL);
    assert(strstr(response, "\"bindings\":[]") != NULL);

    /* Запрос по id — тот же ответ, что по индексу. */
    (void)request(&cfg, "GET /api/catalog/box?id=box-a&limit=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"id\":\"box-a\"") != NULL);
    assert(strstr(response, "\"total\":3") != NULL);
    assert(strstr(response, "\"has_more\":true") != NULL);

    /* Предел страницы ограничен сверху: запрос «всё» не превращается в
       копию каталога на роутере. */
    (void)request(&cfg, "GET /api/catalog/box?index=0&limit=999 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"limit\":50") != NULL);

    /* Без номера и id, или с мусором вместо числа — 400. */
    (void)request(&cfg, "GET /api/catalog/box HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "400 Bad Request") != NULL);
    (void)request(&cfg, "GET /api/catalog/box?index=abc HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "400 Bad Request") != NULL);

    /* Нет такой коробки — 404, а не пустой экран с 200. */
    (void)request(&cfg, "GET /api/catalog/box?index=9 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "404 Not Found") != NULL && strstr(response, "box_not_found") != NULL);

    /* id+index и NUL в id — неоднозначный выбор, а не догадка (п. 12). */
    (void)request(&cfg, "GET /api/catalog/box?id=box-a&index=0 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "400 Bad Request") != NULL);
    (void)request(&cfg, "GET /api/catalog/box?id=box%00a HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "400 Bad Request") != NULL);

    /* Битый каталог — 500, а не 404 и не успешная пустая страница (п. 4). */
    FILE *broken = fopen(catalog, "w");
    assert(broken); fputs("{\"boxes\":[{\"id\":\"box-a\",\"bindings\":[}", broken);
    assert(fclose(broken) == 0);
    (void)request(&cfg, "GET /api/catalog/box?index=0 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "500 Internal Server Error") != NULL);
    assert(strstr(response, "catalog_unreadable") != NULL);
    write_catalog_fixture(catalog);

    /* Семейство: имена читаются по запросу, а не из снимка. */
    (void)request(&cfg, "GET /api/catalog/group?index=0&kind=evidence HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"total\":2") != NULL);
    assert(strstr(response, "\"deep.example.com\"") != NULL);
    assert(strstr(response, "\"other.example.org\"") == NULL);
    (void)request(&cfg, "GET /api/catalog/group?index=0&kind=exceptions HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "\"total\":1") != NULL);
    assert(strstr(response, "Напрямую работает") != NULL);
    assert(strstr(response, "\"group\":") != NULL && strstr(response, "\"revision\":") != NULL);

    /* Новая цепочка — отдельный файл рядом со снимком, снимок несёт счётчик. */
    char ncpath[PATH_MAX + 16];
    snprintf(ncpath, sizeof ncpath, "%s.newchain", live);
    FILE *ncf = fopen(ncpath, "w");
    assert(ncf);
    fputs("{\"schema\":2,\"count\":1,\"bindings\":[{\"name\":\"nc.example.com\","
          "\"source\":\"client\",\"knowledge\":1,\"box\":1,\"family\":4,"
          "\"protocol\":\"TLS1.3\",\"last_success_ms\":1700000000000}]}", ncf);
    assert(fclose(ncf) == 0);
    (void)request(&cfg, "GET /api/catalog/newchain HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "HTTP/1.1 200 OK") != NULL);
    assert(strstr(response, "\"count\":1") != NULL && strstr(response, "nc.example.com") != NULL);
    unlink(ncpath);

    /* Каталога нет вовсе. */
    char missing[PATH_MAX];
    path_join(missing, sizeof missing, dir, "missing.json");
    FILE *w = fopen(live, "w");
    assert(w);
    fprintf(w, "{\"schema\":2,\"linked\":true,\"catalog_at\":\"%s\",\"boxes\":[]}", missing);
    assert(fclose(w) == 0);
    (void)request(&cfg, "GET /api/catalog/box?index=0 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "503 Service Unavailable") != NULL);

    /* Каталог без коробок: тот же честный 404, не выдуманная запись. */
    w = fopen(missing, "w");
    assert(w);
    fputs("{\"schema\":1,\"boxes\":[]}", w);
    assert(fclose(w) == 0);
    (void)request(&cfg, "GET /api/catalog/box?index=0 HTTP/1.1\r\nHost: localhost\r\n\r\n",
                  response, sizeof response);
    assert(strstr(response, "404 Not Found") != NULL);

    unlink(live);
    unlink(catalog);
    unlink(missing);
    rmdir(dir);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_diagnostic_history_controls_and_download();
    test_api_exposes_live_knowledge();
    test_status_carries_summary_boxes();
    test_oversized_live_reports_summary_not_emptiness();
    test_oversized_live_broken_before_boxes();
    test_oversized_live_summary_overflow();
    test_catalog_long_fields_and_plans_page();
    test_group_plan_failure_matches_plan_id();
    test_catalog_page_limits_and_continuation();
    test_invalid_live_json_is_not_reported_as_empty_knowledge();
    test_telegram_status_is_dynamic_and_never_exposes_secret();
    test_update_state_is_served_from_file();
    test_unsupported_method_is_rejected();
    test_slow_control_does_not_block_status();
    test_panel_accepts_a_control_action_request();
    test_unknown_and_traversal_paths_are_not_served();
    test_oversized_request_header_gets_431();
    test_asset_symlink_cannot_escape_asset_directory();
    test_root_serves_static_offline_panel_shell();
    test_panel_javascript_is_served_same_origin();
    test_retired_slidoscope_assets_are_not_served();
    test_offline_text_fonts_are_served_as_woff2();
    test_vendored_animation_library_is_served_same_origin();
    test_static_assets_revalidate_with_etag();
    test_disconnected_client_cannot_sigpipe_server();
    puts("C panel HTTP contract: all checks passed");
    return 0;
}