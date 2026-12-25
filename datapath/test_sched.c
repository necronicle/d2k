/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_sched.c — очередь отложенной отправки.
 *
 * Главное здесь — устойчивость порядка. Две копии фейка с одинаковой задержкой
 * обязаны уйти в том порядке, в котором их поставил план: §2.5 требует, чтобы
 * исполненное совпадало с измеренным, а обычная двоичная куча порядок равных
 * элементов не сохраняет. Поэтому вперемешку с проверками сроков идёт
 * случайный стресс со сверкой против независимо посчитанного эталона.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "d2k_sched.h"

static int fails;
#define CHECK(cond, msg)                                   \
    do {                                                   \
        if (!(cond)) {                                     \
            printf("ПРОВАЛ: %s\n", msg);                   \
            fails++;                                       \
        }                                                  \
    } while (0)

/* Опознавательный знак пакета — его номер в первых четырёх байтах. */
static void mark(uint8_t *b, size_t len, uint32_t id) {
    memset(b, 0xCC, len);
    b[0] = (uint8_t)(id >> 24); b[1] = (uint8_t)(id >> 16);
    b[2] = (uint8_t)(id >> 8);  b[3] = (uint8_t)id;
}
static uint32_t idof(const uint8_t *b) {
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 |
           (uint32_t)b[2] << 8 | b[3];
}

/* Метка посылки — ключ потока, к которому она относится. Для проверок
   порядка и сроков она безразлична, поэтому почти везде идёт одна и та же:
   отдельный блок ниже проверяет именно её доставку. */
static d2k_key any_key(uint8_t proto, uint16_t lowp) {
    d2k_key k;
    memset(&k, 0, sizeof k);
    k.proto = proto;
    k.low_port = lowp;
    return k;
}

int main(void) {
    uint8_t pkt[64], pkt2[64], got[64];
    size_t len = 0;
    d2k_key tag = any_key(6, 1);
    d2k_key back;

    /* Startup observed a tunnel MTU of 1280. The checked IPv4 route now
       accepts 1500 bytes. Preserve packet identity, order and a held ID. */
    {
        d2k_sched *s=d2k_sched_new(4,1280);
        uint8_t big[1500], out[1500];
        for(size_t i=0;i<sizeof big;i++) big[i]=(uint8_t)(i*31);
        CHECK(d2k_sched_push_owned(s,200,big,100,41)==0,"owned");
        CHECK(d2k_sched_push_routed(s,100,big,sizeof big,&tag,123)==0,"validated 1500 rejected after MTU change");
        CHECK(d2k_sched_push_routed(s,99,big,sizeof big,&tag,456)==-1,"must refuse atomically when only one slot remains");
        CHECK(d2k_sched_push_routed(s,100,big,1200,&tag,789)==0,"last free slot");
        CHECK(d2k_sched_count(s)==3 && d2k_sched_refusals(s)==1,"unexpected count");
        int owned=0;uint32_t id=0;uint64_t execution=0;
        memset(out,0,sizeof out);
        CHECK(d2k_sched_pop_due_ex(s,100,out,sizeof out,&len,&back,&execution,&owned,&id)==1 &&
              !owned && execution==123 && len==sizeof big && !memcmp(out,big,len) &&
              d2k_key_equal(&back,&tag),"bad reassembly or execution");
        CHECK(d2k_sched_pop_due_ex(s,100,out,sizeof out,&len,&back,&execution,&owned,&id)==1 &&
              !owned && execution==789 && len==1200 && !memcmp(out,big,len),"lost equal deadline");
        CHECK(d2k_sched_pop_due_ex(s,200,out,sizeof out,&len,&back,&execution,&owned,&id)==1 &&
              owned && id==41 && len==100 && !memcmp(out,big,len),"lost NFQUEUE owner");
        CHECK(d2k_sched_push_routed(s,1,big,sizeof big,&tag,987)==0,"reuse");
        CHECK(d2k_sched_pop_due(s,2,out,1200,&len,&back)==0 && !d2k_sched_count(s),"short output");
        for(int j=0;j<4;j++)CHECK(d2k_sched_push(s,3,big,1280,&tag)==0,"leaked slot");
        d2k_sched_free(s);
    }

    /* A fragmented free list, equal deadlines and a mix of one-, two- and
       many-slot packets. Compare against a simple ordered reference. */
    {
        enum { CAP=19, CELL=31 };
        struct stored { uint64_t id, at; size_t len; } ref[CAP];
        size_t n=0,used=0;
        uint32_t seed=7;
        d2k_sched *s=d2k_sched_new(CAP,CELL);
        for(uint64_t step=1;step<=12000;step++) {
            seed=seed*1664525u+1013904223u;
            uint8_t bytes[221], out[221];
            if((!n || (seed & 7u)<5) && step<11970) {
                size_t len0=1+(seed>>8)%sizeof bytes;
                for(size_t j=0;j<len0;j++)bytes[j]=(uint8_t)(step+j);
                size_t needed=(len0+CELL-1)/CELL;
                uint64_t at=1+(seed>>16)%9;
                int rc=d2k_sched_push_routed(s,at,bytes,len0,&tag,step);
                if(used+needed>CAP) CHECK(rc==-1,"overflow changed queue");
                else {
                    CHECK(!rc,"unexpected rejection");
                    ref[n++]=(struct stored){step,at,len0}; used+=needed;
                }
            } else if(n) {
                size_t j=0;
                for(size_t k=1;k<n;k++) if(ref[k].at<ref[j].at)j=k;
                uint64_t exec=0;
                CHECK(d2k_sched_pop_due_serial(s,10,out,sizeof out,&len,&back,&exec)==1 &&
                    len==ref[j].len && exec==ref[j].id,"lost serial or order");
                for(size_t k=0;k<ref[j].len;k++)CHECK(out[k]==(uint8_t)(ref[j].id+k),"data mismatch");
                used-=(ref[j].len+CELL-1)/CELL;
                memmove(ref+j,ref+j+1,(n-j-1)*sizeof *ref); n--;
            }
            CHECK(d2k_sched_count(s)==n,"incorrect active count");
            if(fails) break;
        }
        CHECK(!n && !used,"reference not drained");
        d2k_sched_free(s);
    }

    /* --- пустая очередь ---------------------------------------------------- */
    {
        d2k_sched *s = d2k_sched_new(4, 64);
        CHECK(s != NULL, "очередь не создалась");
        CHECK(d2k_sched_count(s) == 0, "новая очередь не пуста");
        CHECK(d2k_sched_next_ns(s) == 0, "у пустой очереди есть срок");
        CHECK(d2k_sched_pop_due(s, 1000, got, sizeof got, &len, &back) == 0,
              "из пустой очереди что-то забралось");
        d2k_sched_free(s);
    }

    /* --- срок соблюдается -------------------------------------------------- */
    {
        d2k_sched *s = d2k_sched_new(4, 64);
        mark(pkt, 10, 1);
        CHECK(d2k_sched_push(s, 5000, pkt, 10, &tag) == 0, "пакет не принят");
        CHECK(d2k_sched_next_ns(s) == 5000, "ближайший срок не тот");
        CHECK(d2k_sched_pop_due(s, 4999, got, sizeof got, &len, &back) == 0,
              "пакет выдан раньше срока");
        CHECK(d2k_sched_pop_due(s, 5000, got, sizeof got, &len, &back) == 1,
              "пакет не выдан в свой срок");
        CHECK(len == 10 && idof(got) == 1, "выдался не тот пакет");
        CHECK(d2k_sched_count(s) == 0, "счётчик после выдачи не обнулился");
        d2k_sched_free(s);
    }

    /* --- порядок по сроку, а не по постановке ------------------------------ */
    {
        d2k_sched *s = d2k_sched_new(8, 64);
        uint64_t due[5] = {900, 100, 500, 50, 700};
        for (uint32_t i = 0; i < 5; i++) {
            mark(pkt, 8, i);
            d2k_sched_push(s, due[i], pkt, 8, &tag);
        }
        uint32_t want[5] = {3, 1, 2, 4, 0};
        for (int i = 0; i < 5; i++) {
            CHECK(d2k_sched_pop_due(s, 100000, got, sizeof got, &len, &back) == 1,
                  "пакет не выдался");
            if (idof(got) != want[i]) {
                printf("ПРОВАЛ: на позиции %d ожидался пакет %u, пришёл %u\n",
                       i, want[i], idof(got));
                fails++;
            }
        }
        d2k_sched_free(s);
    }

    /* --- равные сроки: порядок постановки ---------------------------------- */
    {
        d2k_sched *s = d2k_sched_new(16, 64);
        for (uint32_t i = 0; i < 10; i++) {
            mark(pkt, 8, i);
            CHECK(d2k_sched_push(s, 1000, pkt, 8, &tag) == 0, "равные сроки: не принят");
        }
        for (uint32_t i = 0; i < 10; i++) {
            CHECK(d2k_sched_pop_due(s, 1000, got, sizeof got, &len, &back) == 1,
                  "равные сроки: не выдался");
            if (idof(got) != i) {
                printf("ПРОВАЛ: равные сроки переставлены: ждали %u, пришёл %u\n",
                       i, idof(got));
                fails++;
            }
        }
        d2k_sched_free(s);
    }

    /* --- переполнение: отказ, а не вытеснение ------------------------------- */
    {
        d2k_sched *s = d2k_sched_new(3, 64);
        for (uint32_t i = 0; i < 3; i++) {
            mark(pkt, 8, i);
            CHECK(d2k_sched_push(s, 1000 + i, pkt, 8, &tag) == 0, "не принят до предела");
        }
        mark(pkt, 8, 99);
        CHECK(d2k_sched_push(s, 1, pkt, 8, &tag) == -1, "переполнение не отказало");
        CHECK(d2k_sched_refusals(s) == 1, "отказ не посчитан");
        CHECK(d2k_sched_count(s) == 3, "отказ изменил содержимое очереди");
        /* Ранее принятые обязаны остаться нетронутыми. */
        for (uint32_t i = 0; i < 3; i++) {
            d2k_sched_pop_due(s, 100000, got, sizeof got, &len, &back);
            CHECK(idof(got) == i, "отказ вытеснил уже принятый пакет");
        }
        d2k_sched_free(s);
    }

    /* --- слоты переиспользуются -------------------------------------------- */
    {
        d2k_sched *s = d2k_sched_new(2, 64);
        for (uint32_t round = 0; round < 100; round++) {
            mark(pkt, 16, round);
            CHECK(d2k_sched_push(s, round, pkt, 16, &tag) == 0, "слот не освободился");
            CHECK(d2k_sched_pop_due(s, round, got, sizeof got, &len, &back) == 1,
                  "пакет не выдался в цикле переиспользования");
            CHECK(idof(got) == round && len == 16, "содержимое слота испортилось");
        }
        CHECK(d2k_sched_refusals(s) == 0, "в цикле переиспользования были отказы");
        d2k_sched_free(s);
    }

    /* --- пакет длиннее слота ------------------------------------------------ */
    {
        d2k_sched *s = d2k_sched_new(4, 16);
        uint8_t big[64];
        mark(big, sizeof big, 7);
        CHECK(d2k_sched_push(s, 1, big, sizeof big, &tag) == -2, "великан принят в слот");
        CHECK(d2k_sched_refusals(s) == 1, "отказ по размеру не посчитан");
        CHECK(d2k_sched_count(s) == 0, "великан всё-таки лёг в очередь");
        d2k_sched_free(s);
    }

    /* --- тесный буфер вызывающего: посылка ВЫБРАСЫВАЕТСЯ, очередь живёт -----
     *
     * Прежнее правило оставляло непоместившуюся посылку в очереди, чтобы «не
     * исполнить половину плана молча». Но очередь упорядочена по сроку, и
     * остаётся такая посылка В ГОЛОВЕ: каждая следующая выдача снова упирается
     * в неё. Одна слишком длинная посылка запирала ВСЮ очередь навсегда, и
     * доисполняться переставали все планы, а не только её собственный.
     *
     * Измерено лабораторией 13.09.2026: отложено 19, из очереди ушло 4, на
     * выходе в очереди осталось 15, доисполнено 5 планов из 13 — контроллер
     * почти не получал подтверждений, и КАЖДЫЙ кандидат выглядел неработающим.
     *
     * Теперь такая посылка выбрасывается и считается отказом. Половина плана
     * останется неисполненной в любом случае — но остальные планы живут, а
     * факт не потерян: он в счётчике отказов, и вызывающий его разбирает. */
    {
        d2k_sched *s = d2k_sched_new(4, 64);
        mark(pkt, 40, 5);
        d2k_sched_push(s, 100, pkt, 40, &tag);
        mark(pkt2, 24, 6);
        d2k_sched_push(s, 101, pkt2, 24, &tag);
        uint64_t refus_before = d2k_sched_refusals(s);
        uint8_t small[8];
        CHECK(d2k_sched_pop_due(s, 100, small, sizeof small, &len, &back) == 0,
              "пакет выдался в тесный буфер");
        CHECK(d2k_sched_count(s) == 1,
              "непоместившаяся посылка осталась в голове очереди — она заперла бы её целиком");
        CHECK(d2k_sched_refusals(s) == refus_before + 1,
              "посылка выброшена молча: факт потерян");
        /* И ГЛАВНОЕ: очередь продолжает работать. */
        CHECK(d2k_sched_pop_due(s, 101, got, sizeof got, &len, &back) == 1,
              "после непоместившейся посылки очередь заперта");
        CHECK(idof(got) == 6 && len == 24, "следующая посылка испорчена");
        d2k_sched_free(s);
    }

    /* --- случайный стресс со сверкой против эталона -------------------------
     * Куча ломается не на аккуратных случаях, а на кластерах равных ключей.
     * Ставим случайные сроки, забираем всё и сверяем с независимо посчитанным
     * порядком: сортировка вставками по паре (срок, номер постановки).
     * Генератор детерминированный — провал обязан воспроизводиться.          */
    {
        enum { N = 500 };
        static uint64_t due[N];
        static uint32_t order[N];
        d2k_sched *s = d2k_sched_new(N, 32);
        uint32_t rnd = 20260905u;

        for (uint32_t i = 0; i < N; i++) {
            rnd = rnd * 1103515245u + 12345u;
            /* Диапазон сроков намеренно узкий: нужны совпадения. */
            due[i] = (rnd >> 20) % 25;
            mark(pkt, 32, i);
            CHECK(d2k_sched_push(s, due[i], pkt, 32, &tag) == 0, "стресс: пакет не принят");
            order[i] = i;
        }

        /* Эталон: устойчивая сортировка вставками по (срок, номер). */
        for (uint32_t i = 1; i < N; i++) {
            uint32_t v = order[i];
            uint32_t j = i;
            while (j > 0 && due[order[j - 1]] > due[v]) {
                order[j] = order[j - 1];
                j--;
            }
            order[j] = v;
        }

        for (uint32_t i = 0; i < N; i++) {
            if (d2k_sched_pop_due(s, (uint64_t)-1, got, sizeof got, &len, &back) != 1) {
                printf("ПРОВАЛ: стресс: очередь опустела на %u из %u\n", i, (uint32_t)N);
                fails++;
                break;
            }
            if (idof(got) != order[i]) {
                printf("ПРОВАЛ: стресс: на позиции %u ждали %u, пришёл %u "
                       "(сроки %llu и %llu)\n",
                       i, order[i], idof(got),
                       (unsigned long long)due[order[i]],
                       (unsigned long long)due[idof(got)]);
                fails++;
                break;
            }
        }
        CHECK(d2k_sched_count(s) == 0, "стресс: очередь не опустела");
        d2k_sched_free(s);
    }

    /* --- длинная серия и отказ соседей ------------------------------------ */
    {
        enum { CAP=64, CELL=64, N=3000 };
        d2k_sched *s=d2k_sched_new(CAP,CELL);
        uint8_t data[1500],out[1500];
        size_t lens[N];uint32_t ids[N];int have=0;
        uint64_t refus=0,ex=0;
        for(uint32_t i=0;i<N;i++) {
            size_t len=1+(size_t)((i*37u+i/7u)%1500u);
            for(size_t j=0;j<len;j++)data[j]=(uint8_t)(i+j*13u);
            /* Hold at most 55 small packets; a large one alternates with
               neighbours and refusals must not corrupt accepted packets. */
            size_t need=(len<=CELL)?1:1+(len-1)/CELL;
            size_t used=0;
            for(int k=0;k<have;k++)used+=(lens[k]<=CELL)?1:1+(lens[k]-1)/CELL;
            int expect=(have+1<=55 && used+need<=CAP)?0:-1;
            int rc=d2k_sched_push_routed(s,1000+i%5,data,len,&tag,i);
            CHECK(rc==expect,"series push verdict");
            if(rc==0) {
                lens[have]=len;ids[have]=i;have++;CHECK(d2k_sched_count(s)==(size_t)have,"series count");
            } else refus++;
            CHECK(d2k_sched_refusals(s)==refus,"series refusal count");
            if(have>=55 || (i%17u)==0) {
                /* Pop the head (smallest due, then earliest insertion among
                   held) and verify exact bytes/size; this recycles slots. */
                size_t pick=0;
                for(size_t k=1;k<(size_t)have;k++) {
                    uint32_t a=ids[k],b=ids[pick];
                    if((a%5u)<(b%5u))pick=k;
                }
                CHECK(d2k_sched_pop_due_serial(s,100000,out,sizeof out,&len,&back,&ex)==1,"series pop");
                if(len!=lens[pick]) {CHECK(0,"series length");break;}
                uint32_t id=ids[pick];size_t want=(size_t)(1+(id*37u+id/7u)%1500u);
                if(len!=want){CHECK(0,"series size mismatch");break;}
                for(size_t j=0;j<len;j++)if(out[j]!=(uint8_t)(id+j*13u)){CHECK(0,"series bytes");break;}
                memmove(lens+pick,lens+pick+1,((size_t)have-pick-1)*sizeof *lens);
                memmove(ids+pick,ids+pick+1,((size_t)have-pick-1)*sizeof *ids);
                have--;
            }
            if(fails)break;
        }
        while(have>0) {
            size_t pick=0;
            for(size_t k=1;k<(size_t)have;k++)
                if((ids[k]%5u)<(ids[pick]%5u))pick=k;
            CHECK(d2k_sched_pop_due_serial(s,100000,out,sizeof out,&len,&back,&ex)==1,"series drain");
            uint32_t id=ids[pick];size_t want=(size_t)(1+(id*37u+id/7u)%1500u);
            if(len!=want){CHECK(0,"series drain size");break;}
            for(size_t j=0;j<len;j++)if(out[j]!=(uint8_t)(id+j*13u)){CHECK(0,"series drain bytes");break;}
            memmove(lens+pick,lens+pick+1,((size_t)have-pick-1)*sizeof *lens);
            memmove(ids+pick,ids+pick+1,((size_t)have-pick-1)*sizeof *ids);
            have--;
        }
        CHECK(d2k_sched_count(s)==0,"series not empty");
        d2k_sched_free(s);
    }

    /* --- вырожденные аргументы ---------------------------------------------- */
    {
        CHECK(d2k_sched_new(0, 64) == NULL, "очередь на ноль слотов создалась");
        CHECK(d2k_sched_new(4, 0) == NULL, "очередь с нулевым слотом создалась");
        d2k_sched_free(NULL);
        CHECK(d2k_sched_count(NULL) == 0, "счётчик нулевой очереди не ноль");
        CHECK(d2k_sched_next_ns(NULL) == 0, "срок нулевой очереди не ноль");
        d2k_sched *s = d2k_sched_new(2, 64);
        CHECK(d2k_sched_push(s, 1, NULL, 10, &tag) == -2, "принят нулевой указатель");
        CHECK(d2k_sched_push(s, 1, pkt, 0, &tag) == -2, "принят пакет нулевой длины");
        d2k_sched_free(s);
    }

    /* --- метка потока доезжает вместе с посылкой ---------------------------
     *
     * Созревшая отложенная посылка, которую ядро отвергло, обязана быть
     * приписана СВОЕМУ плану, а не «какому-то». К моменту созревания результат
     * пакетного пути давно забыт, поэтому ключ потока едет ВМЕСТЕ с байтами.
     * Очередь его не толкует — только везёт и отдаёт обратно; без этого
     * отказ созревшей посылки оставался бы безымянным счётчиком, то есть
     * ровно тем разрывом, ради которого метка и заведена
     * (docs/decisions/0006-proof-boundaries.md).
     *
     * Проверяется РАЗНЫМИ метками у посылок, лежащих в очереди одновременно:
     * одна метка на всех прошла бы и при очереди, которая просто помнит
     * последнюю. */
    {
        d2k_sched *s = d2k_sched_new(4, 64);
        d2k_key ka = any_key(6, 4001), kb = any_key(17, 4002);
        mark(pkt, 8, 77);
        CHECK(d2k_sched_push_serial(s, 200, pkt, 8, &ka, 123) == 0, "посылка с меткой A не принята");
        mark(pkt, 8, 88);
        CHECK(d2k_sched_push_serial(s, 100, pkt, 8, &kb, 456) == 0, "посылка с меткой B не принята");

        memset(&back, 0xFF, sizeof back);
        uint64_t execution = 0;
        CHECK(d2k_sched_pop_due_serial(s, 1000, got, sizeof got, &len, &back, &execution) == 1,
              "первая посылка не выдалась");
        CHECK(execution == 456, "ранний пакет потерял поколение исполнения");
        CHECK(idof(got) == 88, "порядок по сроку нарушился");
        CHECK(memcmp(&back, &kb, sizeof back) == 0,
              "с ранней посылкой приехала чужая метка потока");

        memset(&back, 0xFF, sizeof back);
        CHECK(d2k_sched_pop_due_serial(s, 1000, got, sizeof got, &len, &back, &execution) == 1,
              "вторая посылка не выдалась");
        CHECK(execution == 123, "поздний пакет наследовал чужое поколение");
        CHECK(idof(got) == 77, "порядок по сроку нарушился на второй");
        CHECK(memcmp(&back, &ka, sizeof back) == 0,
              "со второй посылкой приехала чужая метка потока");

        /* Метку можно и не спрашивать: вызывающему, которому она не нужна,
           не должно приходиться заводить переменную ради NULL-а. */
        mark(pkt, 8, 99);
        CHECK(d2k_sched_push(s, 300, pkt, 8, &ka) == 0, "посылка без спроса метки не принята");
        CHECK(d2k_sched_pop_due(s, 1000, got, sizeof got, &len, NULL) == 1,
              "выдача без запроса метки не сработала");

        d2k_sched_free(s);
    }

    /* --- посылка, владеющая ID очереди (ревью I-A, m-2) -------------------
     * Отложенный хвост UDP держит своё NFQUEUE-ID до выдачи: ушла — DROP,
     * не ушла — ACCEPT копии. Очередь возвращает ID вместе с посылкой, и
     * даже не влезшая в буфер посылка не теряет его. */
    {
        d2k_sched *s = d2k_sched_new(4, 64);
        mark(pkt, 20, 7);
        mark(pkt2, 20, 8);
        CHECK(d2k_sched_push_owned(s, 100, pkt, 20, 4242) == 0, "владеющая посылка не встала");
        CHECK(d2k_sched_push(s, 100, pkt2, 20, &tag) == 0, "обычная посылка не встала");
        int owned = -1;
        uint32_t qid = 0;
        uint64_t ex = 9;
        CHECK(d2k_sched_pop_due_ex(s, 100, got, sizeof got, &len, &back, &ex, &owned, &qid) == 1 &&
              owned == 1 && qid == 4242 && idof(got) == 7 && back.proto == 0 && ex == 0,
              "владеющая посылка вернулась со своим ID");
        CHECK(d2k_sched_pop_due_ex(s, 100, got, sizeof got, &len, &back, &ex, &owned, &qid) == 1 &&
              owned == 0 && idof(got) == 8, "обычная посылка — без ID");
        CHECK(d2k_sched_push_owned(s, 200, pkt, 20, 77) == 0, "вторая владеющая не встала");
        owned = -1;
        CHECK(d2k_sched_pop_due_ex(s, 200, got, 8, &len, &back, &ex, &owned, &qid) == -1 &&
              owned == 1 && qid == 77 && len == 0 && d2k_sched_count(s) == 0,
              "не влезшая владеющая посылка отдаёт ID, а не теряет его");
        d2k_sched_free(s);
    }

    if (fails) {
        printf("ПРОВАЛОВ: %d\n", fails);
        return 1;
    }
    printf("расписание: все проверки прошли\n");
    return 0;
}
