/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 */

/* Память адресов preflight: только клиентские наблюдения, срок, принадлежность.
 * Сети нет: адрес и время заданы. */
#include "d2k_preflight_mem.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void addr4(uint8_t *a, unsigned b0, unsigned b1, unsigned b2, unsigned b3) {
    a[0] = (uint8_t)b0; a[1] = (uint8_t)b1; a[2] = (uint8_t)b2; a[3] = (uint8_t)b3;
}

int main(void) {
    const int64_t t0 = 1000;
    uint8_t ip[16];
    d2k_pf_mem m = {0};

    addr4(ip, 192, 0, 2, 10);

    /* Одно наблюдение — ещё не запись: нужен повтор на том же адресе. */
    assert(d2k_pf_mem_observe(&m, ip, 4, 443, "video.example", 1, t0) == 1);
    assert(!d2k_pf_mem_live(&m, ip, 4, 443, "video.example", t0 + 1));
    assert(d2k_pf_mem_observe(&m, ip, 4, 443, "video.example", 1, t0 + 10) == 1);
    /* Два наблюдения и имя из ClientHello уже разрешают пробу: принадлежность
       проверит сам preflight сертификатом (см. шапку d2k_preflight_mem.h). */
    assert(d2k_pf_mem_live(&m, ip, 4, 443, "video.example", t0 + 11));
    assert(d2k_pf_mem_confirm(&m, ip, 4, 443, "video.example", D2K_PFM_VERIFY_DNS, t0 + 11));
    assert(d2k_pf_mem_live(&m, ip, 4, 443, "video.example", t0 + 11));
    assert(d2k_pf_mem_remaining(&m, ip, 4, 443, "video.example", t0 + 11) > 0);

    /* Чужое имя, порт и семейство — не эта запись. */
    assert(!d2k_pf_mem_live(&m, ip, 4, 443, "other.example", t0 + 11));
    assert(!d2k_pf_mem_live(&m, ip, 4, 8443, "video.example", t0 + 11));
    assert(!d2k_pf_mem_live(&m, ip, 6, 443, "video.example", t0 + 11));

    /* Срок: после истечения запись не используется. */
    assert(!d2k_pf_mem_live(&m, ip, 4, 443, "video.example",
                            t0 + 10 + D2K_PF_MEM_TTL_S + 1));

    /* Повторное наблюдение продлевает срок. */
    assert(d2k_pf_mem_observe(&m, ip, 4, 443, "video.example", 1, t0 + 100) == 1);
    assert(d2k_pf_mem_live(&m, ip, 4, 443, "video.example", t0 + 101));
    assert(d2k_pf_mem_remaining(&m, ip, 4, 443, "video.example", t0 + 101) > 0);

    /* Безымянное наблюдение хранится, но не разрешает пробу; именованное
       дополняет ту же запись. */
    uint8_t ip2[16];
    addr4(ip2, 198, 51, 100, 20);
    assert(d2k_pf_mem_observe(&m, ip2, 4, 443, NULL, 1, t0) == 1);
    assert(d2k_pf_mem_observe(&m, ip2, 4, 443, NULL, 1, t0 + 1) == 1);
    assert(!d2k_pf_mem_live(&m, ip2, 4, 443, "", t0 + 2));
    assert(d2k_pf_mem_observe(&m, ip2, 4, 443, "cache.example", 1, t0 + 2) == 1);
    /* ИМЯ ИЗ CLIENTHELLO РАЗРЕШАЕТ ПРОБУ (замечание Астры): preflight сам
       проверяет принадлежность сертификатом, поэтому запись с verify=HELLO
       живёт до этой проверки. Прежде здесь ждали DNS, и CERT не мог стать
       первым доказательством. */
    assert(d2k_pf_mem_live(&m, ip2, 4, 443, "cache.example", t0 + 3));
    assert(d2k_pf_mem_confirm(&m, ip2, 4, 443, "cache.example", D2K_PFM_VERIFY_DNS, t0 + 3));
    assert(d2k_pf_mem_live(&m, ip2, 4, 443, "cache.example", t0 + 3));

    /* Принадлежность: подтверждение DNS и опровержение сертификатом. */
    assert(d2k_pf_mem_confirm(&m, ip2, 4, 443, "cache.example", D2K_PFM_VERIFY_DNS, t0 + 4));
    assert(d2k_pf_mem_live(&m, ip2, 4, 443, "cache.example", t0 + 5));
    /* Адресная проверка (by_addr) видит DNS-подтверждённую запись без имени. */
    assert(d2k_pf_mem_live_addr(&m, ip2, 4, 443, t0 + 5));
    assert(d2k_pf_mem_refute(&m, ip2, 4, 443, "cache.example", "сертификат чужой", t0 + 6));
    assert(!d2k_pf_mem_live(&m, ip2, 4, 443, "cache.example", t0 + 7));
    /* Опровергнутая запись не оживает от нового наблюдения. */
    assert(d2k_pf_mem_observe(&m, ip2, 4, 443, "cache.example", 1, t0 + 8) == 0);
    assert(!d2k_pf_mem_live(&m, ip2, 4, 443, "cache.example", t0 + 9));

    /* НО ЯВНОЕ ПОДТВЕРЖДЕНИЕ ЕЁ ВОССТАНАВЛИВАЕТ (замечание Астры). Прежде
       confirm молча пропускал REFUTED, и восстановление было недостижимо:
       адрес, однажды ответивший чужим сертификатом, оставался мёртвым
       навсегда, даже когда имя снова на него указывало. */
    uint8_t ip3[16];
    addr4(ip3, 203, 0, 113, 7);
    assert(d2k_pf_mem_observe(&m, ip3, 4, 443, "revive.example", 1, t0) == 1);
    assert(d2k_pf_mem_observe(&m, ip3, 4, 443, "revive.example", 1, t0 + 1) == 1);
    assert(d2k_pf_mem_confirm(&m, ip3, 4, 443, "revive.example", D2K_PFM_VERIFY_DNS, t0 + 1));
    assert(d2k_pf_mem_refute(&m, ip3, 4, 443, "revive.example", "сертификат чужой", t0 + 2));
    assert(!d2k_pf_mem_live(&m, ip3, 4, 443, "revive.example", t0 + 3));
    assert(d2k_pf_mem_confirm(&m, ip3, 4, 443, "revive.example", D2K_PFM_VERIFY_CERT, t0 + 4));
    assert(d2k_pf_mem_live(&m, ip3, 4, 443, "revive.example", t0 + 5));

    /* Адресная проверка (by_addr): запись только с именем из ClientHello
       пробу по адресу не разрешает — принадлежность не подтверждена. */
    uint8_t ip4[16];
    addr4(ip4, 203, 0, 113, 8);
    assert(d2k_pf_mem_observe(&m, ip4, 4, 443, "hello.example", 1, t0) == 1);
    assert(d2k_pf_mem_observe(&m, ip4, 4, 443, "hello.example", 1, t0 + 1) == 1);
    assert(d2k_pf_mem_live(&m, ip4, 4, 443, "hello.example", t0 + 2));
    assert(!d2k_pf_mem_live_addr(&m, ip4, 4, 443, t0 + 2));

    /* Перезапуск: живая запись и причина опровержения переживают файл. */
    const char *path = "/tmp/d2k-preflight-mem-test";
    assert(d2k_pf_mem_save(&m, path, t0 + 10) == 0);
    d2k_pf_mem r = {0};
    assert(d2k_pf_mem_load(&r, path, t0 + 11) == 0);
    assert(d2k_pf_mem_live(&r, ip, 4, 443, "video.example", t0 + 12));
    assert(!d2k_pf_mem_live(&r, ip2, 4, 443, "cache.example", t0 + 12));
    unlink(path);

    /* Просроченная запись при загрузке становится «устарела», но не теряется. */
    d2k_pf_mem old = {0};
    assert(d2k_pf_mem_observe(&old, ip, 4, 443, "video.example", 1, t0) == 1);
    assert(d2k_pf_mem_observe(&old, ip, 4, 443, "video.example", 1, t0 + 1) == 1);
    assert(d2k_pf_mem_save(&old, path, t0 + 2) == 0);
    d2k_pf_mem stale = {0};
    assert(d2k_pf_mem_load(&stale, path, t0 + D2K_PF_MEM_TTL_S + 100) == 0);
    assert(!d2k_pf_mem_live(&stale, ip, 4, 443, "video.example", t0 + D2K_PF_MEM_TTL_S + 101));
    assert(stale.count == 1 && stale.entries[0].state == D2K_PFM_STALE);
    unlink(path);

    puts("preflight memory ok");
    return 0;
}
