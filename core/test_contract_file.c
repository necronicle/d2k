/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_contract_file.c — перечитывание контрактов прибора по содержимому.
 *
 * Ревью 02.12.2026 (P2): сравнение mtime+размер пропускало атомарную замену
 * файла в ту же секунду при той же длине. На диске была вторая подпись, а
 * контроллер продолжал работать с первой. Проверяются: первая загрузка,
 * повтор без изменений, замена ТОЙ ЖЕ длины с ТЕМ ЖЕ mtime (и через rename,
 * и записью на месте), исчезновение файла.
 */
/* funopen (macOS) и fopencookie (glibc/musl) видны только при расширенном
   наборе объявлений, а -std=c99 его прячет. Нужны они стенду: ошибку
   последнего чтения на обычной файловой системе не вызвать. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _GNU_SOURCE 1
#endif

/* Время файла ставится utime() с точностью до секунды — ровно та точность,
   с которой сравнивал прежний код, и ровно тот случай, что пропускал замену. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <utime.h>
#include <unistd.h>

#include "include/d2k_contract_file.h"

static int fails;
#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "contract-file:%d: %s\n", __LINE__, #expr); fails++; } } while (0)


/* Поток с подставленным чтением: данные отдаются из памяти, а после них —
   либо конец файла, либо ошибка EIO. Ошибка нужна ровно в той точке, где
   контроллер проверяет «файл кончился или в нём есть ещё данные». */
typedef struct {
    const char *data;
    size_t len, pos;
    int error_after;
} cookie_state;

static ssize_t cookie_read_impl(cookie_state *st, char *buf, size_t n) {
    if (st->pos >= st->len) {
        if (st->error_after) { errno = EIO; return -1; }
        return 0;
    }
    size_t left = st->len - st->pos;
    if (n > left) n = left;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (ssize_t)n;
}

#if defined(__APPLE__)
/* У funopen чтение объявлено как int (*)(void *, char *, int). */
static int cookie_read_cb(void *ctx, char *buf, int n) {
    if (n <= 0) return 0;
    return (int)cookie_read_impl((cookie_state *)ctx, buf, (size_t)n);
}
static FILE *cookie_stream(cookie_state *st) {
    return funopen(st, cookie_read_cb, NULL, NULL, NULL);
}
#else
static ssize_t cookie_read_cb(void *ctx, char *buf, size_t n) {
    return cookie_read_impl((cookie_state *)ctx, buf, n);
}
static FILE *cookie_stream(cookie_state *st) {
    cookie_io_functions_t fns;
    memset(&fns, 0, sizeof fns);
    fns.read = cookie_read_cb;
    return fopencookie(st, "r", fns);
}
#endif

static int write_bytes(const char *path, const char *data, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(data, 1, n, f);
    fclose(f);
    return w == n ? 0 : -1;
}

int main(void) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    char dir[512], a[600], b[600], c[600];
    snprintf(dir, sizeof dir, "%s/d2k-contract-file-%ld", tmp, (long)getpid());
    snprintf(a, sizeof a, "%s/volume-contract", dir);
    snprintf(b, sizeof b, "%s/volume-contract.new", dir);
    snprintf(c, sizeof c, "%s/moved", dir);
    mkdir(dir, 0700);

    /* Одна и та же длина у обеих подписей — иначе дефект не воспроизводится. */
    char first[129], second[129];
    memset(first, 'A', 128); first[128] = 0;
    memset(second, 'B', 128); second[128] = 0;

    CHECK(write_bytes(a, first, 128) == 0);
    struct utimbuf stamp;
    stamp.actime = 1700000000;
    stamp.modtime = 1700000000;
    CHECK(utime(a, &stamp) == 0);

    d2k_contract_cache cache;
    memset(&cache, 0, sizeof cache);
    const char *text = NULL;

    /* 1. Первая загрузка. */
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_CHANGED);
    CHECK(strcmp(text, first) == 0);

    /* 2. Повтор без изменений — делать нечего. */
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_SAME);

    /* 3. Атомарная замена: та же длина, тот же mtime (до секунды совпадает). */
    CHECK(write_bytes(b, second, 128) == 0);
    CHECK(utime(b, &stamp) == 0);
    struct stat new_st, old_st;
    CHECK(stat(b, &new_st) == 0 && (long)new_st.st_size == 128);
    CHECK(stat(a, &old_st) == 0 && (long)old_st.st_size == 128);
    CHECK(new_st.st_mtime == old_st.st_mtime);
    CHECK(rename(b, a) == 0);
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_CHANGED);
    CHECK(strcmp(text, second) == 0);

    /* 4. Запись на месте той же длины и с тем же временем. */
    CHECK(write_bytes(a, first, 128) == 0);
    CHECK(utime(a, &stamp) == 0);
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_CHANGED);
    CHECK(strcmp(text, first) == 0);

    /* 5. EMFILE после успешной загрузки (ревью 02.12.2026): файл на диске, но
       fopen не может его открыть. Прежняя подпись обязана остаться в работе:
       раньше любой отказ открытия очищал кэш и новые замеры шли без URL. */
    {
        struct rlimit saved, low;
        CHECK(getrlimit(RLIMIT_NOFILE, &saved) == 0);
        low = saved;
        low.rlim_cur = 64;
        if (low.rlim_cur > saved.rlim_cur) low.rlim_cur = saved.rlim_cur;
        CHECK(setrlimit(RLIMIT_NOFILE, &low) == 0);
        int fds[256], nfds = 0;
        while (nfds < (int)(sizeof fds / sizeof fds[0]) &&
               (fds[nfds] = open("/dev/null", O_RDONLY)) >= 0) nfds++;
        CHECK(errno == EMFILE || errno == ENFILE);
        CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_SAME);
        CHECK(strcmp(text, first) == 0);
        for (int i = 0; i < nfds; i++) close(fds[i]);
        CHECK(setrlimit(RLIMIT_NOFILE, &saved) == 0);
    }

    /* 6. Чтение восстановилось — новая подпись подхватывается. */
    CHECK(write_bytes(a, second, 128) == 0);
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_CHANGED);
    CHECK(strcmp(text, second) == 0);

    /* 7. Ошибка чтения не подменяет рабочий контракт (каталог вместо файла:
       fopen проходит, fread возвращает ошибку). */
    {
        char d[600];
        snprintf(d, sizeof d, "%s/as-dir", dir);
        CHECK(mkdir(d, 0700) == 0);
        CHECK(d2k_contract_file_sync(d, &cache, &text) == D2K_CONTRACT_SAME);
        CHECK(strcmp(text, second) == 0);
        rmdir(d);
    }

    /* 8. Ошибка ПОСЛЕДНЕГО чтения при заполненном буфере (ревью 02.12.2026).
       Контроллер добирает один байт, чтобы понять, кончился ли файл; ошибка
       этого чтения возвращает EOF, и раньше она принималась за конец файла —
       рабочий контракт заменялся первыми 10 239 байтами. */
    {
        static char big[D2K_CONTRACT_FILE_MAX];
        memset(big, 'C', sizeof big - 1);
        cookie_state st = { big, sizeof big - 1, 0, 1 };
        FILE *cf = cookie_stream(&st);
        CHECK(cf != NULL);
        const char *t = NULL;
        size_t keep_len = cache.len;
        CHECK(d2k_contract_file_take(cf, &cache, &t) == D2K_CONTRACT_SAME);
        CHECK(strcmp(t, second) == 0);
        CHECK(cache.len == keep_len);
        fclose(cf);
    }

    /* 9. Тот же поток без ошибки: конец файла ровно на границе буфера —
       законное содержимое, оно принимается. */
    {
        static char big2[D2K_CONTRACT_FILE_MAX];
        memset(big2, 'D', sizeof big2 - 1);
        cookie_state st = { big2, sizeof big2 - 1, 0, 0 };
        FILE *cf = cookie_stream(&st);
        CHECK(cf != NULL);
        const char *t = NULL;
        CHECK(d2k_contract_file_take(cf, &cache, &t) == D2K_CONTRACT_CHANGED);
        CHECK(cache.len == sizeof big2 - 1);
        CHECK(t[0] == 'D');
        fclose(cf);
    }

    /* 10. Файл исчез: контрактов больше нет, повтор молчит. */
    CHECK(rename(a, c) == 0);
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_GONE);
    CHECK(text && text[0] == '\0');
    CHECK(d2k_contract_file_sync(a, &cache, &text) == D2K_CONTRACT_SAME);

    unlink(c);
    rmdir(dir);
    if (fails) { printf("test_contract_file: провалов %d\n", fails); return 1; }
    puts("test_contract_file: перечитывание контрактов по содержимому — OK");
    return 0;
}
