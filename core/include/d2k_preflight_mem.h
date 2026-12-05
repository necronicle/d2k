/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 */

/* d2k_preflight_mem.h — память адресов, где клиент упёрся в тишину до SNI.
 *
 * Запись создаётся ТОЛЬКО клиентским наблюдением: поток без нашего плана
 * отправил приветствие и не получил ответа, и клиент повторил обращение к
 * тому же адресу. Собственная проба записей не создаёт.
 *
 * Запись не является привязкой: она лишь разрешает preflight на этом адресе.
 * Привязка по-прежнему требует подтверждённого плана.
 *
 * Срок обязателен: по истечении запись не используется, но остаётся в файле
 * как «устарела» и вытесняется только по KEEP. Принадлежность проверяется
 * отдельно (DNS-ответ или сертификат при первом preflight); несовпадение
 * помечает запись «опровергнута» с причиной.
 */
#ifndef D2K_PREFLIGHT_MEM_H
#define D2K_PREFLIGHT_MEM_H

#include <stddef.h>
#include <stdint.h>

#define D2K_PF_MEM_MAX 512
#define D2K_PF_MEM_NAME_MAX 256
#define D2K_PF_MEM_WHY_MAX 96
/* Свежесть записи: столько живёт разрешение на preflight. */
#define D2K_PF_MEM_TTL_S (30 * 60)
/* Устаревшая/опровергнутая запись хранится как свидетельство, не молча. */
#define D2K_PF_MEM_KEEP_S (24 * 60 * 60)
/* Сколько независимых клиентских SILENT-наблюдений делают запись пригодной. */
#define D2K_PF_MEM_MIN_OBS 2

enum {
    D2K_PFM_LIVE = 0,
    D2K_PFM_STALE = 1,
    D2K_PFM_REFUTED = 2
};

enum {
    D2K_PFM_VERIFY_NONE = 0,
    D2K_PFM_VERIFY_HELLO = 1, /* имя взято из ClientHello самого клиента */
    D2K_PFM_VERIFY_DNS = 2,   /* имя пришло в ответе DNS этому клиенту */
    D2K_PFM_VERIFY_CERT = 3   /* сертификат подтвердил имя при preflight */
};

/* Почему HELLO разрешает пробу (решение 05.12.2026, замечание Астры).
 *
 * Прежде usable() требовал DNS или CERT, а CERT выставлялся только после
 * успешного preflight — то есть CERT не мог стать первым доказательством, и
 * запись, чьё имя пришло лишь из ClientHello, не могла дойти до проверки
 * сертификатом. Но именно preflight и есть проверка принадлежности: он
 * поднимает настоящее TLS-соединение, и вердикт требует peer_authenticated.
 * Поэтому имя из ClientHello (повторённое клиентом) разрешает пробу, а
 * сертификат в её ходе либо подтверждает запись (D2K_PFM_VERIFY_CERT), либо
 * опровергает. Имя клиента само по себе не выдаётся за доказанное: до
 * сертификата запись помечена HELLO, и это видно в файле состояния. */

typedef struct {
    uint8_t  address[16];
    uint8_t  family;      /* 4 или 6 */
    uint8_t  state;       /* D2K_PFM_* */
    uint8_t  shape;       /* форма приветствия клиента, наблюдавшаяся */
    uint8_t  verify;      /* D2K_PFM_VERIFY_* */
    uint16_t port;        /* порядок хоста */
    uint16_t observations;
    int64_t  first_seen;  /* секунды эпохи */
    int64_t  last_seen;
    int64_t  expires;
    int64_t  verified_at;
    char     name[D2K_PF_MEM_NAME_MAX];
    char     refuted[D2K_PF_MEM_WHY_MAX];
} d2k_pf_addr;

typedef struct {
    d2k_pf_addr entries[D2K_PF_MEM_MAX];
    size_t      count;
    int         dirty;
} d2k_pf_mem;

/* Клиентское наблюдение тишины на (адрес, семейство, порт). name может быть
 * NULL/пустым — тогда запись хранится как свидетельство, но не используется.
 * Возвращает 1, если запись создана или обновлена. */
int d2k_pf_mem_observe(d2k_pf_mem *, const uint8_t *address, uint8_t family, uint16_t port,
                       const char *name, uint8_t shape, int64_t now);

/* 1 — есть живая, непросроченная, неопровергнутая запись с непустым именем,
 * совпадающим с name, и не меньше D2K_PF_MEM_MIN_OBS наблюдений. */
int d2k_pf_mem_live(const d2k_pf_mem *, const uint8_t *address, uint8_t family, uint16_t port,
                    const char *name, int64_t now);

/* 1 — на этом адресе/семействе/порте есть живая запись, чья принадлежность
 * подтверждена DNS или сертификатом, и наблюдений не меньше MIN_OBS. Имя не
 * требуется: так разрешается проба для потока, у которого SNI не был виден
 * (by_addr), но DNS этого же клиента связал имя и адрес. */
int d2k_pf_mem_live_addr(const d2k_pf_mem *, const uint8_t *address, uint8_t family,
                         uint16_t port, int64_t now);

/* Остаток срока в секундах; 0 — запись не пригодна. */
int64_t d2k_pf_mem_remaining(const d2k_pf_mem *, const uint8_t *address, uint8_t family,
                             uint16_t port, const char *name, int64_t now);

/* Принадлежность подтверждена: how — D2K_PFM_VERIFY_DNS (ответ DNS) или
 * D2K_PFM_VERIFY_CERT (сертификат первого preflight). port 0 — все порты с
 * этим адресом и именем. */
int d2k_pf_mem_confirm(d2k_pf_mem *, const uint8_t *address, uint8_t family, uint16_t port,
                       const char *name, uint8_t how, int64_t now);

/* Принадлежность не подтвердилась: запись помечается опровергнутой с причиной
 * и больше не разрешает preflight. */
int d2k_pf_mem_refute(d2k_pf_mem *, const uint8_t *address, uint8_t family, uint16_t port,
                      const char *name, const char *why, int64_t now);

int d2k_pf_mem_load(d2k_pf_mem *, const char *path, int64_t now);
int d2k_pf_mem_save(d2k_pf_mem *, const char *path, int64_t now);

const char *d2k_pf_mem_state_name(uint8_t state);

#endif
