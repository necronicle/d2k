/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_match.c — узнавание коробки по примете: сравнение отпечатков ПО
 * СОВМЕСТИМОСТИ, а не по равенству (задача 2, круг правок 1).
 *
 * ПОЧЕМУ ПЕРЕПИСАНО. Первая редакция (коммит b15d72d) была дословным
 * прочтением исходного брифа задачи 2: требовала точного совпадения ЧИСЛА
 * сигналов и сравнивала их ПОЗИЦИОННО (sig[i] против sig[i]). Бриф разошёлся
 * с тем, что реально работает в бою — internal/catalog/catalog.go,
 * Fingerprint.Compatible (строка 167):
 *
 *   «Правило: ни один общий вид сигнала не должен ПРОТИВОРЕЧИТЬ. Отсутствие
 *   сигнала противоречием не является — за одну встречу видно не всё:
 *   коробка шлёт сброс не на каждую цель, а молчание в одном опыте не
 *   отменяет сброса в другом. А вот сброс с другим TTL и другим
 *   идентификатором IP — это уже другое поведение, и складывать их в одну
 *   модель нельзя.»
 *
 * Живая коробка копит по нескольку примет ОДНОГО рода с разными уликами
 * (см. testdata/catalog-real.json, box-ebdd4506 — четыре разных "rst" с
 * разным TTL/IPID), а свежая проба видит одну-две приметы за раз. При
 * позиционном сравнении с требованием равного числа сигналов такая коробка
 * не узнавалась бы НИКОГДА — это и есть регрессия, которую проверка №1 ниже
 * ловит явно (см. также internal/catalog/catalog_test.go,
 * TestУзнаваниеСмотритВсеПриметыОдногоВида — тот же случай на Go-стороне,
 * только с двумя приметами вместо четырёх).
 *
 * Фикстуры многих проверок ниже — прямой перенос
 * internal/catalog/catalog_test.go: TestПротиворечиеРазводитКоробки (rst,
 * other, quiet, onlySilent) и TestОбрывыБлизкогоОбъёмаЭтоОднаКоробка (числа
 * допуска объёма) — те же значения, тот же смысл, другой синтаксис.
 */
#include <stdio.h>
#include <string.h>

#include "d2k_catalog.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

/* --- конструкторы отпечатков -------------------------------------------
 * Мнемоника rst_fp(ttl, ipid, tos) — как fp(ttl, ipid, tos) в
 * internal/catalog/catalog_test.go: первый аргумент TTL САМОЙ ПОДДЕЛКИ, не
 * разность с сервером (см. её комментарий там же). method — 2, как
 * FingerprintMethod в Go и как во всех коробках testdata/catalog-real.json. */
static d2k_cat_fp rst_fp(uint8_t ttl, uint16_t ipid, uint8_t tos) {
    d2k_cat_fp f;
    memset(&f, 0, sizeof f);
    f.method = 2;
    f.n_sig = 1;
    strcpy(f.sig[0].kind, "rst");
    f.sig[0].ttl = ttl;
    f.sig[0].ipid = ipid;
    f.sig[0].tos = tos;
    return f;
}

/* Дописывает в отпечаток ЕЩЁ одну примету "rst" — накопленная коробка, а не
 * единственное наблюдение (как c.Boxes[0].Fingerprint.Signals, насильно
 * составленный в TestУзнаваниеСмотритВсеПриметыОдногоВида). */
static void add_rst(d2k_cat_fp *f, uint8_t ttl, uint16_t ipid, uint8_t tos) {
    d2k_cat_signal *s = &f->sig[f->n_sig++];
    memset(s, 0, sizeof *s);
    strcpy(s->kind, "rst");
    s->ttl = ttl;
    s->ipid = ipid;
    s->tos = tos;
}

/* Дописывает примету без числовых улик (как "silent" у Go: только kind и
 * факт встречи). */
static void add_kind(d2k_cat_fp *f, const char *kind) {
    d2k_cat_signal *s = &f->sig[f->n_sig++];
    memset(s, 0, sizeof *s);
    strcpy(s->kind, kind);
}

/* Дописывает примету обрыва по объёму (kb — килобайты). */
static void add_volume(d2k_cat_fp *f, int kb) {
    d2k_cat_signal *s = &f->sig[f->n_sig++];
    memset(s, 0, sizeof *s);
    strcpy(s->kind, "volume");
    s->volume = kb;
}

static void add_rx_volume(d2k_cat_fp *f, int kb) {
    d2k_cat_signal *s = &f->sig[f->n_sig++];
    memset(s, 0, sizeof *s);
    strcpy(s->kind, "rx-volume");
    s->volume = kb;
}

int main(void) {
    /* =====================================================================
     * 1. Узнавание смотрит ВСЕ приметы рода, а не первую попавшуюся.
     * Свежая примета из ОДНОГО сигнала против накопленной коробки из
     * ЧЕТЫРЁХ "rst" — совпадает ВТОРАЯ по списку, а не первая. Старая
     * (позиционная, с требованием n_sig ==) реализация на этом отклоняла
     * коробку ещё до сравнения улик — сама эта проверка о том и была.
     * ===================================================================== */
    {
        d2k_cat_fp box;
        memset(&box, 0, sizeof box);
        box.method = 2;
        add_rst(&box, 200, 1,     0x01); /* не совпадёт ни с чем */
        add_rst(&box, 127, 54321, 0x88); /* СОВПАДЁТ — вторая по списку */
        add_rst(&box, 90,  2,     0x02); /* не совпадёт */
        add_rst(&box, 50,  3,     0x03); /* не совпадёт */

        d2k_cat_fp probe = rst_fp(127, 54321, 0x88);
        CHECK(d2k_fp_same(&box, &probe) == 1,
              "накопленная коробка из четырёх примет не узнала свежую по второй в списке");
    }

    /* =====================================================================
     * 2. Отсутствие рода — не противоречие (обе стороны, как в
     * internal/catalog/catalog_test.go: !rst.Compatible(quiet) и
     * !quiet.Compatible(rst)).
     * ===================================================================== */
    {
        d2k_cat_fp rst = rst_fp(127, 54321, 0x88);
        d2k_cat_fp quiet;
        memset(&quiet, 0, sizeof quiet);
        quiet.method = 2;
        add_rst(&quiet, 127, 54321, 0x88); /* та же улика, что у rst */
        add_kind(&quiet, "silent");        /* рода, которого у rst вовсе нет */

        CHECK(d2k_fp_same(&rst, &quiet) == 1,
              "лишний род в новом наблюдении объявлен противоречием");
        CHECK(d2k_fp_same(&quiet, &rst) == 1,
              "недостающий у кандидата род объявлен противоречием");
    }

    /* =====================================================================
     * 3. Противоречие: тот же род, другие улики — НЕ узнаётся. Плюс
     * граничные значения допусков (те же числа, что были в первой
     * редакции: 126/127 и 126/120 для TTL, 19/23 и 19/40 для объёма —
     * допуски не отменяются, отменяется только позиционное сравнение).
     * ===================================================================== */
    {
        /* Go: rst.Compatible(other) — сброс с другим TTL и IPID. */
        d2k_cat_fp rst   = rst_fp(127, 54321, 0x88);
        d2k_cat_fp other = rst_fp(64, 111, 0x10);
        CHECK(d2k_fp_same(&rst, &other) == 0,
              "сброс с другими уликами объявлен тем же поведением");
    }
    {
        /* Противоречие ПЕРЕВЕШИВАЕТ согласие в другом роде: одиночного
         * "rst vs other" мало, чтобы отличить "вернули 0 из-за
         * противоречия" от "вернули 0 из-за нуля общих родов" — оба пути
         * дают одну и ту же 0 на одном роде. Здесь b согласен по volume
         * (это дало бы common>0) И противоречит по rst — итог обязан
         * остаться 0: одно совпавшее ещё не отменяет одно поспорившее. */
        d2k_cat_fp a, b;
        memset(&a, 0, sizeof a); a.method = 2;
        add_rst(&a, 127, 54321, 0x88);
        add_volume(&a, 19);
        memset(&b, 0, sizeof b); b.method = 2;
        add_rst(&b, 64, 111, 0x10); /* противоречит */
        add_volume(&b, 19);         /* согласился бы один */
        CHECK(d2k_fp_same(&a, &b) == 0,
              "согласие по объёму перевесило противоречие по сбросу");
    }
    {
        /* Граница допуска TTL: ±D2K_TTL_SLACK — да, за ним — нет. */
        d2k_cat_fp a = rst_fp(126, 0, 0);
        d2k_cat_fp b = rst_fp(127, 0, 0);
        CHECK(d2k_fp_same(&a, &b) == 1, "TTL 126 и 127 сочтены разными коробками");
        b.sig[0].ttl = 120;
        CHECK(d2k_fp_same(&a, &b) == 0, "TTL 126 и 120 сочтены одной коробкой");
    }
    {
        /* Граница допуска объёма: ровно D2K_VOLUME_SLACK — да, шире — нет. */
        d2k_cat_fp a, b;
        memset(&a, 0, sizeof a); a.method = 2; add_volume(&a, 19);
        memset(&b, 0, sizeof b); b.method = 2; add_volume(&b, 23);
        CHECK(d2k_fp_same(&a, &b) == 1, "19 и 23 КБ сочтены разными коробками");
        b.sig[0].volume = 40;
        CHECK(d2k_fp_same(&a, &b) == 0, "19 и 40 КБ сочтены одной коробкой");
    }
    {
        /* Старая коробка, у которой порог обрыва не записан (volume 0 —
           «корзина не измерена»), не поглощает новую измеренную коробку
           (задача 23): лучше завести новую, оставив старую нетронутой. */
        d2k_cat_fp old, cut;
        memset(&old, 0, sizeof old); old.method = 2; add_volume(&old, 0);
        memset(&cut, 0, sizeof cut); cut.method = 2; add_volume(&cut, 16);
        CHECK(d2k_fp_same(&old, &cut) == 0,
              "коробка с неизмеренным порогом поглотила обрыв 16 КБ");
    }
    {
        /* Направление — часть класса: исходящая лестница и обрыв входящего
           HTTP-тела нельзя склеить в одну коробку при равном объёме. */
        d2k_cat_fp a, b;
        memset(&a, 0, sizeof a); a.method = 2; add_volume(&a, 24);
        memset(&b, 0, sizeof b); b.method = 2; add_rx_volume(&b, 24);
        CHECK(d2k_fp_same(&a, &b) == 0, "TX и RX объём ошибочно сочлись одной коробкой");
        add_rx_volume(&a, 24);
        CHECK(d2k_fp_same(&a, &b) == 1, "одинаковый RX-объём не распознался");
    }

    /* =====================================================================
     * 4. Ноль общих родов — не узнаётся, даже если ничего не противоречит
     * (Go: rst.Compatible(onlySilent)).
     * ===================================================================== */
    {
        d2k_cat_fp rst = rst_fp(127, 54321, 0x88);
        d2k_cat_fp only_silent;
        memset(&only_silent, 0, sizeof only_silent);
        only_silent.method = 2;
        add_kind(&only_silent, "silent");

        CHECK(d2k_fp_same(&rst, &only_silent) == 0,
              "непересекающиеся наблюдения объявлены одним поведением");
    }

    /* =====================================================================
     * 5. method — отдельная проверка: полностью совпадающие улики, но
     * разный method, обязаны считаться разным поведением. Прежде эта
     * проверка ничем не была пришпилена (см. отчёт о задаче 2, круг 0).
     * ===================================================================== */
    {
        d2k_cat_fp a = rst_fp(126, 54321, 0x88);
        d2k_cat_fp b = rst_fp(126, 54321, 0x88);
        b.method = 3; /* тот же снимок улик, другой способ съёма */
        CHECK(d2k_fp_same(&a, &b) == 0, "разный method сочтён одним и тем же способом");
    }

    /* =====================================================================
     * 6. Настоящий каталог с роутера: узнаёт свою коробку, не узнаёт
     * выдуманную чужую — и, отдельно, узнаёт коробку по ОДНОЙ свежей
     * примете, совпавшей не с первой, а с ТРЕТЬЕЙ уликой в её истории
     * (box-ebdd4506 хранит четыре разных "rst" — см. её приметы в файле).
     * Раньше (n_sig 1 против 5) такая проба не узнавалась бы никогда.
     * ===================================================================== */
    {
        d2k_catalog c; char err[200] = {0};
        CHECK(d2k_catalog_load("testdata/catalog-real.json", &c, err, sizeof err) == 0, "загрузка");
        CHECK(c.n_boxes > 0, "нет коробок");
        CHECK(d2k_catalog_match(&c, &c.boxes[0].fp) == 0, "коробка не узнала саму себя");

        d2k_cat_fp alien = {0}; alien.method = 99; alien.n_sig = 1;
        strcpy(alien.sig[0].kind, "выдуманный"); alien.sig[0].ttl = 7;
        CHECK(d2k_catalog_match(&c, &alien) == -1, "чужая примета узнана как своя");

        /* box-ebdd4506 — четвёртая в файле (индекс 3): пять примет, из них
           четыре "rst" с разными ttl/tos/ipid. Берём ТРЕТЬЮ улику её
           истории (ttl=55, tos=112, ipid=48320) как единственный сигнал
           свежей пробы. */
        CHECK(c.n_boxes > 3 && strcmp(c.boxes[3].id, "box-ebdd4506") == 0,
              "индекс box-ebdd4506 в файле изменился — проверка бьёт не туда");
        {
            d2k_cat_fp probe = rst_fp(55, 48320, 112);
            int m = d2k_catalog_match(&c, &probe);
            CHECK(m == 3,
                  "накопленная коробка box-ebdd4506 не узнана по свежей однопримётной пробе");
        }
        d2k_catalog_free(&c);
    }

    {
        d2k_cat_fp a = {0}, b = {0}; a.method = b.method = 2;
        add_rx_volume(&a, 14); add_rx_volume(&b, 14);
        strcpy(a.sig[0].kind, "rx-volume-wire");
        CHECK(!d2k_fp_same(&a, &b), "ciphertext and body byte domains merged");
        strcpy(b.sig[0].kind, "rx-volume-wire");
        CHECK(d2k_fp_same(&a, &b), "same wire RX evidence did not match");
        b.sig[0].volume = 40;
        CHECK(!d2k_fp_same(&a, &b), "different wire RX cut sizes matched");
    }

    if (fails) { printf("ПРОВАЛОВ: %d\n", fails); return 1; }
    printf("узнавание: все проверки прошли\n");
    return 0;
}
