/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* Перечитывание файла контрактов прибора (state/volume-contract).
 *
 * Решение «изменился ли файл» принимается по СОДЕРЖИМОМУ (ревью 02.12.2026):
 * сравнение mtime+размер пропускало атомарную замену в ту же секунду при той
 * же длине — на диске была новая подпись, а в работе прежняя. Время файловой
 * системы имеет точность до секунды, а две подписи часто совпадают по длине,
 * поэтому единственный честный признак — сами байты. Файл мал (несколько
 * контрактов), чтение раз в проверку дешевле пропущенного обновления.
 *
 * Заголовок header-only: логика нужна и контроллеру (core/d2kc.c), и
 * отдельному стенду (core/test_contract_file.c), а новых единиц трансляции
 * это не заводит.
 */
#ifndef D2K_CONTRACT_FILE_H
#define D2K_CONTRACT_FILE_H

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "d2k_contract.h"

#define D2K_CONTRACT_FILE_MAX (D2K_CONTRACT_PATH_MAX * 8 + 2048)

typedef struct {
    char   text[D2K_CONTRACT_FILE_MAX];
    size_t len;
} d2k_contract_cache;

enum {
    D2K_CONTRACT_SAME    = 0, /* то же содержимое (или файла нет и не было) */
    D2K_CONTRACT_CHANGED = 1, /* содержимое другое: text — новая строка */
    D2K_CONTRACT_GONE    = 2  /* файл исчез: контрактов больше нет */
};

/* Чтение уже открытого потока. Отделено от открытия, чтобы стенд мог
   подставить ошибку последнего чтения: на файловой системе такую ошибку не
   вызвать, а именно она отличает «файл кончился» от «чтение сорвалось». */
static inline int d2k_contract_file_take(FILE *cf, d2k_contract_cache *c,
                                        const char **text) {
    char buf[D2K_CONTRACT_FILE_MAX];
    size_t got = fread(buf, 1, sizeof buf - 1, cf);
    int failed = ferror(cf);
    int too_long = 0;
    if (!failed && got == sizeof buf - 1) {
        /* Буфер полон: конец файла или ещё данные. Ошибка этого последнего
           чтения — тоже не конец: fgetc вернёт EOF и выставит ferror
           (ревью 02.12.2026). Иначе первые 10 239 байт заменяли рабочий
           контракт. */
        int last = fgetc(cf);
        if (ferror(cf)) failed = 1;
        else if (last != EOF) too_long = 1;
    }
    if (failed || too_long) {
        *text = c->text;
        return D2K_CONTRACT_SAME;
    }
    buf[got] = '\0';
    if (got == c->len && (got == 0 || memcmp(buf, c->text, got) == 0)) {
        *text = c->text;
        return D2K_CONTRACT_SAME;
    }
    memcpy(c->text, buf, got + 1);
    c->len = got;
    *text = c->text;
    return D2K_CONTRACT_CHANGED;
}

/* 0 — менять нечего; 1 — text содержит новое содержимое; 2 — файла нет,
   text == "". Указатель *text всегда валиден для чтения.

   СБРОС — ТОЛЬКО ПО ПОДТВЕРЖДЁННОМУ ОТСУТСТВИЮ (ревью 02.12.2026): EMFILE,
   EACCES, ENFILE и прочие временные отказы открытия не означают, что владелец
   убрал контракт. Раньше любой неудачный fopen очищал кэш, и после
   исчерпания дескрипторов новые замеры шли без подписанного URL, хотя файл
   лежал на диске. Ошибка чтения (ferror) и обрезанный файл тоже оставляют в
   силе последнюю успешно загруженную версию: половина контракта хуже старого
   целого. */
static inline int d2k_contract_file_sync(const char *path, d2k_contract_cache *c,
                                        const char **text) {
    FILE *cf = fopen(path, "r");
    if (!cf) {
        /* Отсутствие подтверждается только ENOENT (и ENOTDIR для пути, часть
           которого — не каталог). Всё остальное — временный отказ. */
        if (errno != ENOENT && errno != ENOTDIR) {
            *text = c->text;
            return D2K_CONTRACT_SAME;
        }
        if (c->len) {
            c->len = 0;
            c->text[0] = '\0';
            *text = c->text;
            return D2K_CONTRACT_GONE;
        }
        *text = "";
        return D2K_CONTRACT_SAME;
    }
    int ev = d2k_contract_file_take(cf, c, text);
    fclose(cf);
    return ev;
}

#endif /* D2K_CONTRACT_FILE_H */
