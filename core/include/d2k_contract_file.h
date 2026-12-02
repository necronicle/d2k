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
    char buf[D2K_CONTRACT_FILE_MAX];
    size_t got = fread(buf, 1, sizeof buf - 1, cf);
    int failed = ferror(cf);
    /* Файл длиннее буфера: частично прочитанное не подменяет рабочий контракт. */
    int too_long = (!failed && got == sizeof buf - 1) ? (fgetc(cf) != EOF) : 0;
    fclose(cf);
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

#endif /* D2K_CONTRACT_FILE_H */
