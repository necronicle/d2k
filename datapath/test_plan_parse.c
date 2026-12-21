/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_plan_parse.c — проверки разбора плана.
 *
 * Отказы проверяются раньше и подробнее успехов: вход исполнителя приходит из
 * сети, и всё, чего он не понимает целиком, обязано отвергаться. Пропустить
 * незнакомое молча значило бы исполнить не тот план, который измеряли.
 */
#include <stdio.h>
#include <string.h>
#include "d2k_plan.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

/* Минимальный правильный план: заголовок и одна запись ORDER. */
static const uint8_t good[] = {
    'D', '2', 'K', 'P', 0, 1, 0, 1, 0, 0, 0, 1,
    0x01, 0x03, 0x00, 0x01, 0x00
};

static int loads(const uint8_t *b, size_t n) {
    d2k_plan *p = NULL;
    char err[160];
    int rc = d2k_plan_load(b, n, &p, err, sizeof err);
    if (rc == 0) {
        d2k_plan_free(p);
    }
    return rc == 0;
}

int main(void) {
    uint8_t t[sizeof good];

    CHECK(loads(good, sizeof good), "правильный план не загрузился");

    /* lowport: исполнитель 25, точный выбор низкого исходного порта, только
       UDP/QUIC; старый исполнитель и не тот протокол отвергаются. */
    {
        uint8_t b[] = {'D','2','K','P',0,1,0,25,0,0,0,3,
                       0,2,0,2,17,2,
                       1,3,0,1,0,
                       1,0x18,0,1,1};
        d2k_plan *lp = NULL; char le[160];
        CHECK(d2k_plan_load(b, sizeof b, &lp, le, sizeof le) == 0 &&
              lp && d2k_plan_lowport(lp) == 1,
              "lowport plan did not load with accessor");
        d2k_plan_free(lp); lp = NULL;
        b[7] = 24;
        CHECK(!loads(b, sizeof b), "lowport plan accepted by executor 24");
        b[7] = 25; b[17] = 6;
        CHECK(!loads(b, sizeof b), "lowport plan accepted for TCP/TLS");
        b[17] = 2; b[27] = 2;
        CHECK(!loads(b, sizeof b), "lowport form 2 accepted");
        b[27] = 1; b[27] = 0;
        CHECK(!loads(b, sizeof b), "lowport form 0 accepted");
    }

    /* A five-byte TCP stream change must never be silently ignored by an
     * older executor or smuggled into a UDP/HTTP plan. */
    {
        uint8_t b[]={'D','2','K','P',0,1,0,22,0,0,0,3,
            0,2,0,2,6,1, 1,3,0,1,0, 1,23,0,2,0,20};
        CHECK(loads(b,sizeof b),"TLS record-boundary plan accepted by executor 22");
        d2k_plan *record=NULL; char record_err[160]; uint16_t offset=0;
        CHECK(d2k_plan_load(b,sizeof b,&record,record_err,sizeof record_err)==0 &&
              d2k_plan_record_boundary(record,&offset)==1 && offset==20,
              "TLS record-boundary offset available to stream owner");
        d2k_plan_free(record);
        b[27]=0x80;b[28]=2;record=NULL;
        CHECK(d2k_plan_load(b,sizeof b,&record,record_err,sizeof record_err)==0 && record,
              "SNI-relative record boundary accepted");
        CHECK(d2k_plan_record_boundary_at(record,100,20,&offset)==1 && offset==102 &&
              d2k_plan_record_boundary_at(record,140,20,&offset)==1 && offset==142 &&
              d2k_plan_record_boundary_at(record,100,2,&offset)==-1,
              "one measured SNI-relative plan resolves on two ClientHello layouts and refuses short SNI");
        d2k_plan_free(record);
        b[27]=0;b[28]=20;
        b[7]=21;CHECK(!loads(b,sizeof b),"older executor accepts stream-length change");
        b[7]=22;b[28]=8;CHECK(!loads(b,sizeof b),"boundary inside handshake header accepted");
        b[28]=20;b[16]=17;CHECK(!loads(b,sizeof b),"UDP record-boundary plan accepted");
        b[16]=6;b[17]=4;CHECK(!loads(b,sizeof b),"HTTP record-boundary plan accepted");
    }

    {
        uint8_t b[] = {'D','2','K','P',0,1,0,7,0,0,0,2,
                       0,2,0,2,17,2, 1,12,0,1,1};
        for (unsigned shape=1;shape<=4;shape++) {
            b[22]=(uint8_t)shape;
            CHECK(loads(b,sizeof b), "original IP fragment shape rejected");
        }
        b[22]=0; CHECK(!loads(b,sizeof b), "zero fragment shape accepted");
        b[22]=5; CHECK(!loads(b,sizeof b), "unknown fragment shape accepted");
        b[22]=1;b[7]=6;
        CHECK(!loads(b,sizeof b), "fragment requires executor 7");
        b[7]=7;b[16]=6;
        CHECK(!loads(b,sizeof b), "UDP fragment accepted for TCP");
        b[16]=0;
        CHECK(!loads(b,sizeof b), "fragment without transport accepted");
        b[16]=17;b[21]=0;
        CHECK(!loads(b,sizeof b-1), "empty fragment record accepted");
    }

    /* REC_QSPLIT (0x010f): разрез ClientHello на кадры CRYPTO (задача 40),
       исполнитель 10, только UDP, без фрагментации и удлинения. */
    {
        uint8_t b[] = {'D','2','K','P',0,1,0,10,0,0,0,3,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,15,0,1,1};
        CHECK(loads(b,sizeof b), "quicsplit plan rejected");
        b[7]=9; CHECK(!loads(b,sizeof b), "quicsplit requires executor 10");
        b[7]=10; b[27]=0; CHECK(!loads(b,sizeof b), "quicsplit form 0 accepted");
        b[27]=2; CHECK(!loads(b,sizeof b), "unmeasured quicsplit form accepted");
        b[27]=1; b[16]=6; CHECK(!loads(b,sizeof b), "quicsplit accepted for TCP");
        b[16]=17; b[22]=1; CHECK(!loads(b,sizeof b), "quicsplit with reverse order accepted");
        b[22]=0;
        uint8_t d[] = {'D','2','K','P',0,1,0,10,0,0,0,4,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,15,0,1,1, 1,15,0,1,1};
        CHECK(!loads(d,sizeof d), "repeated quicsplit accepted");
        uint8_t f[] = {'D','2','K','P',0,1,0,10,0,0,0,4,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,15,0,1,1, 1,12,0,1,1};
        CHECK(!loads(f,sizeof f), "quicsplit with ipfrag accepted");
        uint8_t u[] = {'D','2','K','P',0,1,0,10,0,0,0,4,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,15,0,1,1, 1,14,0,2,0,100};
        CHECK(!loads(u,sizeof u), "quicsplit with udplen accepted (combination never measured)");
    }

    /* REC_UDPLEN (0x010e): удлинение датаграммы, исполнитель 9, только UDP. */
    {
        uint8_t b[] = {'D','2','K','P',0,1,0,9,0,0,0,3,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,14,0,2,0,100};
        CHECK(loads(b,sizeof b), "udplen plan rejected");
        b[7]=8; CHECK(!loads(b,sizeof b), "udplen requires executor 9");
        b[7]=9; b[28]=0; CHECK(!loads(b,sizeof b), "zero udplen accepted");
        b[28]=100; b[16]=6; CHECK(!loads(b,sizeof b), "udplen accepted for TCP");
        b[16]=0; CHECK(!loads(b,sizeof b), "udplen without transport accepted");
        b[16]=17; b[22]=1; CHECK(!loads(b,sizeof b), "udplen with reverse order accepted");
        b[22]=0;
        uint8_t s[] = {'D','2','K','P',0,1,0,9,0,0,0,3,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,14,0,1,100};
        CHECK(!loads(s,sizeof s), "one-byte udplen record accepted");
        uint8_t d[] = {'D','2','K','P',0,1,0,9,0,0,0,4,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,14,0,2,0,100, 1,14,0,2,0,100};
        CHECK(!loads(d,sizeof d), "repeated udplen accepted");
        uint8_t f[] = {'D','2','K','P',0,1,0,9,0,0,0,4,
                       0,2,0,2,17,2, 1,3,0,1,0, 1,14,0,2,0,100, 1,12,0,1,1};
        CHECK(!loads(f,sizeof f), "udplen with ipfrag accepted (donor drop precedes udplen)");
    }

    {
        uint8_t b[] = {'D','2','K','P',0,1,0,4,0,0,0,2,
                       0,2,0,2,6,1, 1,9,0,1,D2K_WIRE_DETECT_TCP};
        CHECK(loads(b, sizeof b), "detect wire profile rejected");
        b[7] = 3;
        CHECK(!loads(b, sizeof b), "detect wire profile accepted with minexec=3");
        b[7] = 4; b[22] = 2;
        CHECK(!loads(b, sizeof b), "unknown wire profile accepted");
        b[22] = 1; b[16] = 17;
        CHECK(!loads(b, sizeof b), "TCP wire profile accepted for UDP");
        b[16] = 6; b[21] = 0;
        CHECK(!loads(b, sizeof b - 1), "empty wire profile accepted");
    }

    {
        uint8_t b[] = {'D','2','K','P',0,1,0,5,0,0,0,2,
                       0,2,0,2,6,1, 1,10,0,0,0};
        CHECK(loads(b, sizeof b - 1), "complete TLS input guard rejected");
        b[7] = 4;
        CHECK(!loads(b, sizeof b - 1), "TLS input guard accepted with minexec=4");
        b[7] = 5; b[16] = 17;
        CHECK(!loads(b, sizeof b - 1), "TLS input guard accepted for UDP");
        b[16] = 0;
        CHECK(!loads(b, sizeof b - 1), "TLS input guard accepted without transport");
        b[16] = 6; b[21] = 1;
        CHECK(!loads(b, sizeof b), "TLS input guard accepted unexpected body");
    }

    /* New measured-context records: validate length, value and minexec. */
    for (unsigned code = 6; code <= 8; code++) {
        uint8_t b[34] = {'D','2','K','P',0,1,0,3,0,0,0,2,0,2,0,2,6,1,1,0,0,0};
        size_t len = code == 6 ? 12 : 4;
        b[19] = (uint8_t)code; b[21] = (uint8_t)len; b[25] = 100;
        CHECK(loads(b, 22 + len), "valid measured record rejected");
        b[16] = 17;
        CHECK(!loads(b, 22 + len), "TCP operation accepted for UDP");
        b[16] = 0;
        CHECK(!loads(b, 22 + len), "TCP operation accepted for unspecified transport");
        b[16] = 6;
        b[7] = 2;
        CHECK(!loads(b, 22 + len), "measured record accepted with minexec=2");
        b[7] = 3; b[25] = 0;
        CHECK(!loads(b, 22 + len), "zero measured value accepted");
        b[25] = 100; b[21]--;
        CHECK(!loads(b, 21 + len), "short measured record accepted");
        b[21] = (uint8_t)len;
        if (code == 6) {
            b[29] = 99; b[33] = 2;
            CHECK(!loads(b, sizeof b), "SNI past end accepted");
        } else if (code == 8) {
            b[23] = 1;
            CHECK(!loads(b, 26), "segment over 65535 accepted");
        }
    }

    /* РАЗНОС ВО ВРЕМЕНИ (REC_PACE 0x0105): ровно 4 байта.
     *
     * Запись новая, и проверка длины у неё отдельная от прочих не случайно:
     * запись, принятая с чужой длиной, сдвинула бы разбор всех последующих, и
     * план исполнился бы не тем, чем его измеряли. Заодно здесь видно, что
     * новый код записи вообще ПРИНИМАЕТСЯ — иначе правка языка молча осталась
     * бы только в сборщике. */
    {
        static const uint8_t pace_ok[] = {
            'D', '2', 'K', 'P', 0, 1, 0, 1, 0, 0, 0, 1,
            0x01, 0x05, 0x00, 0x04, 0x00, 0x00, 0x2E, 0xE0   /* 12000 мкс */
        };
        static const uint8_t pace_short[] = {
            'D', '2', 'K', 'P', 0, 1, 0, 1, 0, 0, 0, 1,
            0x01, 0x05, 0x00, 0x02, 0x2E, 0xE0
        };
        CHECK(loads(pace_ok, sizeof pace_ok), "правильный разнос во времени не принят");
        CHECK(!loads(pace_short, sizeof pace_short), "разнос во времени принят с длиной 2 байта");
    }

    memcpy(t, good, sizeof good); t[0] = 'X';
    CHECK(!loads(t, sizeof good), "чужая магия принята");

    memcpy(t, good, sizeof good); t[5] = 99;
    CHECK(!loads(t, sizeof good), "схема из будущего принята");

    memcpy(t, good, sizeof good); t[7] = 99;
    CHECK(!loads(t, sizeof good), "план для более нового исполнителя принят");

    memcpy(t, good, sizeof good); t[9] = 1;
    CHECK(!loads(t, sizeof good), "ненулевые флаги приняты");

    memcpy(t, good, sizeof good); t[12] = 0x77;
    CHECK(!loads(t, sizeof good), "неизвестная запись пропущена молча");

    CHECK(!loads(good, sizeof good - 1), "обрезанный план принят");
    CHECK(!loads(good, 4), "огрызок заголовка принят");
    CHECK(!loads(NULL, 0), "пустой вход принят");

    /* Заявлено записей больше, чем есть: расхождение обязано ловиться, иначе
       план можно молча урезать по дороге. */
    memcpy(t, good, sizeof good); t[11] = 9;
    CHECK(!loads(t, sizeof good), "несовпадение числа записей пропущено");

    /* Длина записи выходит за буфер. */
    memcpy(t, good, sizeof good); t[15] = 0xff;
    CHECK(!loads(t, sizeof good), "запись длиннее буфера принята");

    if (fails) {
        printf("ПРОВАЛОВ: %d\n", fails);
        return 1;
    }
    printf("разбор: все проверки прошли\n");
    return 0;
}
