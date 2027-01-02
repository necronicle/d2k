/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* props.c — свойства сперва, стратегия — из них.
 *
 * Перенос internal/classify/compose.go эталона (propProbes, composeFromProps,
 * runProperties).
 *
 * ЧЕМ ЭТО ОТЛИЧАЕТСЯ ОТ ПЕРЕБОРА. Раньше свойства коробки записывались как
 * побочный продукт перебора: гоняли девяносто гипотез, а из исходов задним
 * числом узнавали, что коробка умеет. Порядок был обратный правильному, и
 * держался он на том, что список отсортирован по замеренной частоте попаданий
 * — то есть на подгонке под статистику, а не на выводе.
 *
 * Здесь сперва задаются ВОПРОСЫ, по одному на свойство, а стратегия
 * СОБИРАЕТСЯ из ответов. Перебор остаётся, но уже запасным путём.
 */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "d2k_detect.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* Какое поле вектора заполняет исход вопроса. В эталоне это замыкание set;
 * здесь — перечисление, потому что каждый случай записан явным литералом и
 * читать их полезнее списком, чем через указатель на функцию. */
typedef enum {
    SET_LEFT_OVERLAP,   /* ТОЛЬКО по проходу; промах неоднозначен */
    SET_REORDER,        /* ТОЛЬКО по проходу; промах неоднозначен */
    SET_CHECKSUM,       /* ТОЛЬКО по проходу */
    SET_PARSES_L7,      /* ТОЛЬКО по проходу */
    SET_DUPLICATES,     /* ТОЛЬКО по проходу */
    SET_SYN,            /* ТОЛЬКО по проходу */
    SET_MD5,            /* ТОЛЬКО по проходу */
    SET_SEQ_WINDOW,     /* ТОЛЬКО по проходу */
    SET_TIMESTAMPS,     /* ТОЛЬКО по проходу */
    SET_OVERLAP_SNI,    /* ТОЛЬКО по проходу */
    SET_DUP_DENSE,      /* ТОЛЬКО по проходу, то же поле, что SET_DUPLICATES */
    SET_WHITE_TS,       /* проход → не сверяет метку И разбирает L7 (белое имя) */
    SET_URGENT,         /* ТОЛЬКО по проходу: не учитывает срочный байт TCP */
    /* Замеры приёмов zapret2/byedpi/goodbyeDPI (14.12.2026): все пишутся
       положительным проходом (YES) и измеренным промахом (NO). */
    SET_SPLIT2,         /* разрез после двух байт нагрузки */
    SET_SPLIT_SNI_START,/* разрез перед именем */
    SET_SPLIT_SNI_MID,  /* разрез в середине имени */
    SET_TLSREC,         /* приветствие в двух TLS-записях */
    SET_BADSEQ,         /* сдвиг seq фальшивки внутри окна (-10000) */
    SET_NOACK,          /* фальшивка без флага ACK */
    SET_HOPBYHOP,       /* IPv6 hop-by-hop у фальшивки */
    SET_DESTOPT,        /* IPv6 destination options у фальшивки */
    SET_TLSMOD_RND,     /* фальшивка со случайным именем */
    SET_TLSMOD_DUPSID   /* фальшивка с копией session id клиента */
} prop_set;

typedef struct {
    const char *label;
    d2k_poison  p;
    prop_set    set;
} prop_probe;

/* СКОЛЬКО ВОПРОСОВ О СВОЙСТВАХ. Одна константа на массив, его обнуление и
   вызов: прежде число 12 стояло в четырёх местах, и добавление вопроса писало
   за границу массива молча. */
#define PROP_QUESTIONS 23

static int prop_probes(prop_probe *out, int cap)
{
    int k = 0;
    if (cap < PROP_QUESTIONS) {
        return 0;
    }
    memset(out, 0, sizeof(*out) * PROP_QUESTIONS);

    out[k].label = "перекрытие слева";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "seqovl-1");
    out[k].p.seqovl = 1;
    out[k].set = SET_LEFT_OVERLAP;
    k++;

    out[k].label = "порядок сегментов";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "disorder");
    out[k].p.disorder = 1;
    out[k].set = SET_REORDER;
    k++;

    /* СРОЧНЫЙ БАЙТ — ТРЕТЬИМ, И ЭТО МЕСТО ВЫБРАНО ЗАМЕРОМ (23.10.2026).
     *
     * Гистограмма 2933 полевых журналов (scripts/field19/sweep-histogram.py):
     * этим приёмом взято 111 целей из 124 ВСЕХ попаданий запасного перебора,
     * медиана шесть зондов. Вопроса о нём в опросе не было вовсе — значит
     * перебор был не страховкой, а основным поставщиком решений для этого
     * класса коробок, и каждое его попадание было промахом классификатора
     * (§0.1 ТЗ: повод добавить вопрос о свойстве, которое его объясняет).
     *
     * Пишется ТОЛЬКО по проходу: взяла зонд со срочным байтом в середине имени
     * — значит прочла имя с лишним байтом и не узнала его, тогда как сервер
     * этот байт из потока уберёт. Промах объясняется чем угодно (§2.4). */
    out[k].label = "срочный байт";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "oob");
    out[k].p.oob = 1;
    out[k].set = SET_URGENT;
    k++;

    /* Пишем ТОЛЬКО по проходу. Проход однозначен: коробка проглотила фальшивку
     * с битой суммой, значит сумму не сверяет. Промах объясняется и разбором
     * L7, и чем угодно ещё, поэтому поле остаётся неизмеренным. */
    out[k].label = "контрольная сумма";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "badsum");
    out[k].p.badsum = 1;
    out[k].set = SET_CHECKSUM;
    k++;

    /* Сюда доходим только после промаха зонда выше: набивку коробка не взяла.
     * Если теперь взяла ПРИВЕТСТВИЕ — значит разбирает L7, а заодно доказано,
     * что сумму она не сверяет. Предусловия «ValidatesChecksum == true» здесь
     * нет: оно было тавтологией с перевёрнутым знаком и заставляло отчёт
     * печатать «разбирает протокол: да» рядом с ложным «сумму проверяет: да». */
    out[k].label = "разбор протокола";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "badsum+hello");
    out[k].p.badsum = 1;
    out[k].p.decoy_hello = 1;
    out[k].set = SET_PARSES_L7;
    k++;

    out[k].label = "повтор как ретрансмит";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "badsum-x2-g20");
    out[k].p.badsum = 1;
    out[k].p.repeats = 2;
    out[k].p.gap_ms = 20;
    out[k].set = SET_DUPLICATES;
    k++;

    /* ПОЛЯ, КОТОРЫЕ УЗНАВАЛ ТОЛЬКО ПЕРЕБОР (§0.1 ТЗ, 07.10.2026). По вопросу
     * на поле и БЕЗ битой суммы: с ней проход значил бы лишь «сумму не
     * сверяет» (вопрос выше), а не ответ о самом поле. IP ID отдельно не
     * спрашивается: пакет с нулевым IP ID сервер принимает — это не приём. */
    out[k].label = "сверка MD5";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "md5");
    out[k].p.md5 = 1;
    out[k].set = SET_MD5;
    k++;

    out[k].label = "окно seq";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "seq-out-of-window");
    out[k].p.seq_shift = -66000;
    out[k].set = SET_SEQ_WINDOW;
    k++;

    out[k].label = "метка времени";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "ts");
    out[k].p.tcp_ts = 1;
    out[k].set = SET_TIMESTAMPS;
    k++;

    /* ОСИ `tcp_ts_up` И `ip_autottl` СПРАШИВАЛИСЬ ЗДЕСЬ И СНЯТЫ ПОЛЕМ.
     * Прогон 23.10.2026 `ttl-ae30825-1`: 12 провалов контроля из 56 против 10
     * у выпуска, и ни одного исполнения новых осей — все находки пути
     * «свойство» в раунде пришлись на ПЕРВЫЙ вопрос списка (`seqovl-1`), до
     * восьмого замер не дошёл ни на одной из 22 целей. Вопрос в конце списка
     * на этой линии стоит 2–4 зонда у глубоких целей и ответа не даёт.
     * Снят ВОПРОС, механизм остался: `ip_autottl` — запись языка плана
     * (REC_AUTOTTL, minexec 13), её выбирает RX-лестница для клиента без
     * метки времени (issue #7); `tcp_ts_up` — бит порчи. Вернуть вопрос,
     * когда поле покажет цель, доходящую до конца списка.
     * Регрессия: test_unreachable_axes_not_asked (detect/test_repeats.c). */

    /* Размер перекрытия не перебирается (прежде seqovl 2…681): длина —
     * до конца имени в приветствии, её задаёт run_properties по триггеру. */
    out[k].label = "перекрытие до конца имени";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "seqovl-sni");
    out[k].set = SET_OVERLAP_SNI;
    k++;

    /* Порог дубликатов: вопрос выше — две копии с паузой 20 мс; здесь —
     * плотная семёрка без паузы, а не сетка 4×4 копий и пауз. */
    out[k].label = "плотная серия";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "badsum-x7");
    out[k].p.badsum = 1;
    out[k].p.repeats = 7;
    out[k].set = SET_DUP_DENSE;
    k++;

    /* СОСТАВНОЙ ВОПРОС СЕМЕЙСТВА C: ECH-ПРИВЕТСТВИЕ ПОД МЕТКОЙ ВРЕМЕНИ, СЕРИЯ,
     * РАЗРЕЗ (поле 10.10.2026, разбор 2026-10-10-tcp-block-analysis.md, раздел
     * «Предложение»; уточнение владельца по ECH).
     *
     * КОРЕНЬ ДЫРЫ: коробка этих целей (rutracker.org и прочие за Cloudflare,
     * рукопожатие 0/3) поддаётся только ПРОИЗВЕДЕНИЮ множителей, а отдельные
     * вопросы «метка времени», «плотная серия», «разбор протокола» мерят каждый
     * ОТДЕЛЬНО и каждый промах. Этот вопрос мерит ВСЁ ВМЕСТЕ, одним приёмом:
     *   fake ECH-приветствие (opt->white — шаблон cloudflare-ech / fake_default_tls
     *     с ECH-расширением; коробка не читает в нём имя и не режет по нему)
     *   + poison tcpts (TS−1000, сервер отбросит по PAWS, коробка разберёт)
     *   + серия ×8 (одной копии мало — замерено полем)
     *   + split настоящего приветствия +2 (прямой порядок).
     * Это ровно рабочий plan-680fbe00 (ступень 0 RX-лестницы). Проход при
     * промахе «метки времени» значит: коробка принимает пакет со старой меткой
     * (метку не сверяет) И разбирает фальшивое ECH-приветствие (разбирает L7),
     * цепляясь за ECH-поток вместо имени. План из того же воздействия выразим
     * через мост (fake+tcpts, серия, split +2) — путь находки «свойство».
     *
     * Приманка — ECH-шаблон, а НЕ имя контроля: имя контроля коробка прочитает
     * и срежет. opt->white всегда несёт ECH-шаблон (планировщик строит его из
     * net.name либо из семени hcaptcha.com, см. core/sched.c, d2k_white_decoy_hello),
     * поэтому вопрос работает и с пустым каталогом. Задаётся ТОЛЬКО при наличии
     * ECH-приманки (opt->white). Это СЛОЙ РУКОПОЖАТИЯ; объёмный слой 16 КБ
     * (SNI-whitelist, «белое имя сети») снимает отдельный путь — RX-лестница,
     * здесь он не мерится и не предполагается снятым. Место — после «плотной
     * серии», перед «данными в SYN» (решение владельца 09.10: syndata последним). */
    out[k].label = "ECH-приветствие под меткой";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "white-hello-ts");
    out[k].p.tcp_ts = 1;
    out[k].p.decoy_hello = 1;
    out[k].p.repeats = 8;    /* серия: одной копии мало (поле 10.10) */
    out[k].p.split_pos = 2;  /* разрез настоящего приветствия +2, прямой порядок */
    out[k].set = SET_WHITE_TS;
    k++;

    /* ЗАМЕРЫ ПРИЁМОВ СОСЕДНИХ СИСТЕМ (14.12.2026). Каждый вопрос меняет одну
       вещь: где режется настоящее приветствие (первые 2 байта, перед именем,
       середина имени, границы TLS-записей), как устроена фальшивка (сдвиг seq
       в окне -10000 — умолчание zapret badseq; без ACK — fooling=datanoack;
       IPv6 hop-by-hop/destination options; случайное имя и копия session id)
       — и проверяет, пропускает ли коробка рукопожатие. Все идут до syndata:
       проход любого выразим план датапата (кроме границ TLS-записей — там
       отдельный зонд из двух записей). */
    out[k].label = "разрез после двух байт";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "split-2");
    out[k].p.split_pos = 2;
    out[k].set = SET_SPLIT2;
    k++;

    out[k].label = "разрез перед именем";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "frag-by-sni");
    out[k].p.split_sni_start = 1;
    out[k].set = SET_SPLIT_SNI_START;
    k++;

    out[k].label = "разрез в середине имени";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "split-sni-mid");
    out[k].p.split_sni_mid = 1;
    out[k].set = SET_SPLIT_SNI_MID;
    k++;

    out[k].label = "границы TLS-записей";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "tlsrec");
    out[k].p.record_boundary = 1;
    out[k].set = SET_TLSREC;
    k++;

    out[k].label = "сдвиг seq фальшивки";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "badseq-window");
    out[k].p.seq_shift = -10000;
    out[k].set = SET_BADSEQ;
    k++;

    out[k].label = "фальшивка без ACK";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "fake-noack");
    out[k].p.noack = 1;
    out[k].set = SET_NOACK;
    k++;

    out[k].label = "фальшивка hop-by-hop";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "fake-hopbyhop");
    out[k].p.hopbyhop = 1;
    out[k].set = SET_HOPBYHOP;
    k++;

    out[k].label = "фальшивка destination options";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "fake-destopt");
    out[k].p.destopt = 1;
    out[k].set = SET_DESTOPT;
    k++;

    out[k].label = "фальшивка со случайным именем";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "fake-tlsmod-rnd");
    out[k].p.decoy_hello = 1;
    out[k].p.tls_mod = 1u; /* D2K_ARM_TLSMOD_RND */
    out[k].set = SET_TLSMOD_RND;
    k++;

    out[k].label = "фальшивка с копией session id";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "fake-tlsmod-dupsid");
    out[k].p.decoy_hello = 1;
    out[k].p.tls_mod = 2u; /* D2K_ARM_TLSMOD_DUPSID */
    out[k].set = SET_TLSMOD_DUPSID;
    k++;

    /* SYN precedes the observed name in a live flow. Ask all questions
     * whose successful send can become a datapath plan before syndata
     * (owner decision 09.10.2026, plan items 2–3). */
    out[k].label = "данные в SYN";
    snprintf(out[k].p.name, sizeof(out[k].p.name), "syndata");
    out[k].p.syn_data = 1;
    out[k].set = SET_SYN;
    k++;

    /* Если вопрос добавили, а константу забыли — ломаемся здесь, а не молча
       за границей массива. */
    return k <= PROP_QUESTIONS ? k : 0;
}

static void apply_set(d2k_dprops *pr, prop_set s, int ok, const d2k_poison *p)
{
    switch (s) {
    case SET_LEFT_OVERLAP:
        if (ok) { pr->tolerates_left_overlap = D2K_TRI_FALSE; }
        break;
    case SET_REORDER:
        if (ok) { pr->tolerates_reorder = D2K_TRI_FALSE; }
        break;
    case SET_CHECKSUM:
        if (ok) {
            pr->validates_checksum = D2K_TRI_FALSE;
        }
        break;
    case SET_PARSES_L7:
        if (ok) {
            pr->parses_l7 = D2K_TRI_TRUE;
            pr->validates_checksum = D2K_TRI_FALSE;
        }
        break;
    case SET_DUPLICATES:
        if (ok) {
            pr->counts_duplicates = D2K_TRI_TRUE;
        }
        break;
    case SET_SYN:
        if (ok) {
            pr->inspects_syn = D2K_TRI_FALSE;
        }
        break;
    case SET_MD5:
        if (ok) { pr->validates_md5 = D2K_TRI_FALSE; }
        break;
    case SET_SEQ_WINDOW:
        if (ok) { pr->validates_seq_window = D2K_TRI_FALSE; }
        break;
    case SET_TIMESTAMPS:
        if (ok) { pr->validates_timestamps = D2K_TRI_FALSE; }
        break;
    case SET_OVERLAP_SNI:
        if (ok) { pr->overlap_covers_sni = D2K_TRI_TRUE; }
        break;
    case SET_DUP_DENSE:
        if (ok) { pr->counts_duplicates = D2K_TRI_TRUE; }
        break;
    case SET_URGENT:
        if (ok) { pr->handles_urgent = D2K_TRI_FALSE; }
        break;
    case SET_WHITE_TS:
        /* Проход: коробка разобрала фальшивое ECH-приветствие (разбирает L7),
         * зацепившись за ECH-поток вместо имени. Про ПОРЧУ утверждаем только
         * то, что в этом вопросе действительно было: у клиента без метки
         * времени её в зонде нет, и «метку не сверяет» по такому проходу —
         * выдумка о коробке (§2.4, замысел 2026-10-23 п. 5.2). Все выводы —
         * только по проходу. */
        if (ok) {
            pr->parses_l7 = D2K_TRI_TRUE;
            if (p && p->tcp_ts) { pr->validates_timestamps = D2K_TRI_FALSE; }
            if (p && p->badsum) { pr->validates_checksum = D2K_TRI_FALSE; }
        }
        break;
    case SET_SPLIT2:        pr->split2_unblocks = ok ? D2K_TRI_TRUE : D2K_TRI_FALSE; break;
    case SET_SPLIT_SNI_START: pr->sni_start_unblocks = ok ? D2K_TRI_TRUE : D2K_TRI_FALSE; break;
    case SET_SPLIT_SNI_MID: pr->sni_mid_unblocks = ok ? D2K_TRI_TRUE : D2K_TRI_FALSE; break;
    case SET_TLSREC:        if (ok) { pr->tlsrec_unblocks = D2K_TRI_TRUE; } break;
    case SET_BADSEQ:        if (ok) { pr->accepts_badseq = D2K_TRI_TRUE; } break;
    case SET_NOACK:         if (ok) { pr->accepts_fake_noack = D2K_TRI_TRUE; } break;
    case SET_HOPBYHOP:      if (ok) { pr->accepts_fake_hopbyhop = D2K_TRI_TRUE; } break;
    case SET_DESTOPT:       if (ok) { pr->accepts_fake_destopt = D2K_TRI_TRUE; } break;
    case SET_TLSMOD_RND:    if (ok) { pr->accepts_fake_tlsmod_rnd = D2K_TRI_TRUE; } break;
    case SET_TLSMOD_DUPSID:  if (ok) { pr->accepts_fake_tlsmod_dupsid = D2K_TRI_TRUE; } break;
    }
}

/* ЗНАНИЕ О КОРОБКЕ ВМЕСТО ПОВТОРНОГО ВОПРОСА (23.10.2026).
 *
 * Возвращает записанный ответ на вопрос s и кладёт в pass_v то значение
 * поля, которое означает ПРОХОД вопроса. D2K_PROP_UNKNOWN — знания нет.
 *
 * ПОЧЕМУ МИМО ПРОХОДИТ ТОЛЬКО ДВА ВОПРОСА. Промах пишется знанием лишь там,
 * где он однозначен: приём не ломает коробку — значит она к нему терпима
 * (d2k_note_props_miss). У остальных вопросов промах объясняется и разбором
 * L7, и чем угодно ещё, поэтому их поля ставятся ТОЛЬКО по проходу (§2.4), и
 * «известного промаха» у них не бывает по построению. Сокращать опрос
 * догадкой о тишине здесь нельзя — это ровно та ошибка, от которой защищает
 * тройственная логика. */
static int8_t known_of(const d2k_box_props *k, prop_set s, int8_t *pass_v)
{
    switch (s) {
    case SET_LEFT_OVERLAP: *pass_v = D2K_PROP_NO;  return k->tolerates_left_overlap;
    case SET_REORDER:      *pass_v = D2K_PROP_NO;  return k->tolerates_reorder;
    case SET_CHECKSUM:     *pass_v = D2K_PROP_NO;  return k->validates_checksum;
    case SET_SYN:          *pass_v = D2K_PROP_NO;  return k->inspects_syn;
    case SET_MD5:          *pass_v = D2K_PROP_NO;  return k->validates_md5;
    case SET_SEQ_WINDOW:   *pass_v = D2K_PROP_NO;  return k->validates_seq_window;
    case SET_TIMESTAMPS:   *pass_v = D2K_PROP_NO;  return k->validates_timestamps;
    case SET_DUPLICATES:
    case SET_DUP_DENSE:    *pass_v = D2K_PROP_YES; return k->counts_duplicates;
    case SET_OVERLAP_SNI:  *pass_v = D2K_PROP_YES; return k->overlap_covers_sni;
    case SET_URGENT:       *pass_v = D2K_PROP_NO;  return k->handles_urgent;
    case SET_SPLIT2:       *pass_v = D2K_PROP_YES; return k->split2_unblocks;
    case SET_SPLIT_SNI_START: *pass_v = D2K_PROP_YES; return k->sni_start_unblocks;
    case SET_SPLIT_SNI_MID: *pass_v = D2K_PROP_YES; return k->sni_mid_unblocks;
    case SET_TLSREC:       *pass_v = D2K_PROP_YES; return k->tlsrec_unblocks;
    case SET_BADSEQ:       *pass_v = D2K_PROP_YES; return k->accepts_badseq;
    case SET_NOACK:        *pass_v = D2K_PROP_YES; return k->accepts_fake_noack;
    case SET_HOPBYHOP:     *pass_v = D2K_PROP_YES; return k->accepts_fake_hopbyhop;
    case SET_DESTOPT:      *pass_v = D2K_PROP_YES; return k->accepts_fake_destopt;
    case SET_TLSMOD_RND:   *pass_v = D2K_PROP_YES; return k->accepts_fake_tlsmod_rnd;
    case SET_TLSMOD_DUPSID: *pass_v = D2K_PROP_YES; return k->accepts_fake_tlsmod_dupsid;
    /* Два вопроса пишут ДВА поля из ОДНОГО факта (разбор протокола — parses_l7
     * и сумму; ECH-приветствие под меткой — метку и parses_l7). По одному полю
     * исход такого вопроса не восстановим: parses_l7=да мог записать и сосед.
     * Поэтому знания о них здесь нет, и они задаются как раньше. */
    case SET_PARSES_L7:
    case SET_WHITE_TS:     break;
    }
    *pass_v = D2K_PROP_UNKNOWN;
    return D2K_PROP_UNKNOWN;
}

/* Кладёт записанный ответ в вектор ПРОГОНА: дальше план собирается из него
 * (d2k_compose_from_props), и потерять здесь знание значило бы снова
 * предлагать приём, про который уже известно, что он не проходит. */
static void known_into(d2k_dprops *pr, prop_set s, int8_t v)
{
    switch (s) {
    case SET_LEFT_OVERLAP: pr->tolerates_left_overlap = (d2k_tri)v; break;
    case SET_REORDER:      pr->tolerates_reorder = (d2k_tri)v; break;
    case SET_CHECKSUM:     pr->validates_checksum = (d2k_tri)v; break;
    case SET_SYN:          pr->inspects_syn = (d2k_tri)v; break;
    case SET_MD5:          pr->validates_md5 = (d2k_tri)v; break;
    case SET_SEQ_WINDOW:   pr->validates_seq_window = (d2k_tri)v; break;
    case SET_TIMESTAMPS:   pr->validates_timestamps = (d2k_tri)v; break;
    case SET_DUPLICATES:
    case SET_DUP_DENSE:    pr->counts_duplicates = (d2k_tri)v; break;
    case SET_OVERLAP_SNI:  pr->overlap_covers_sni = (d2k_tri)v; break;
    case SET_URGENT:       pr->handles_urgent = (d2k_tri)v; break;
    case SET_SPLIT2:       pr->split2_unblocks = (d2k_tri)v; break;
    case SET_SPLIT_SNI_START: pr->sni_start_unblocks = (d2k_tri)v; break;
    case SET_SPLIT_SNI_MID: pr->sni_mid_unblocks = (d2k_tri)v; break;
    case SET_TLSREC:       pr->tlsrec_unblocks = (d2k_tri)v; break;
    case SET_BADSEQ:       pr->accepts_badseq = (d2k_tri)v; break;
    case SET_NOACK:        pr->accepts_fake_noack = (d2k_tri)v; break;
    case SET_HOPBYHOP:     pr->accepts_fake_hopbyhop = (d2k_tri)v; break;
    case SET_DESTOPT:      pr->accepts_fake_destopt = (d2k_tri)v; break;
    case SET_TLSMOD_RND:   pr->accepts_fake_tlsmod_rnd = (d2k_tri)v; break;
    case SET_TLSMOD_DUPSID: pr->accepts_fake_tlsmod_dupsid = (d2k_tri)v; break;
    case SET_PARSES_L7:
    case SET_WHITE_TS:     break;
    }
}

/* РАССТОЯНИЕ ДО КОРОБКИ — ДВОИЧНЫМ ПОИСКОМ, А НЕ ЛЕСТНИЦЕЙ ИЗ СПИСКА
 * (23.10.2026).
 *
 * ЧТО НЕ ТАК БЫЛО. Расстояние до коробки — её собственное свойство: она стоит
 * на фиксированном числе хопов от нас, сколько бы целей за ней ни было. Но
 * измерялось оно случайно: hop_ttl писался лишь тогда, когда в запасном
 * переборе срабатывала одна из 19 гипотез с готовыми значениями TTL
 * (ttl-62, ttl-60, …, badsum+ttl-8, disorder+badsum+ttl-50). Числа взяты из
 * чужого поля, и на другой линии они мимо; а узнав рабочее значение, мы не
 * узнавали САМО РАССТОЯНИЕ и на следующей цели той же коробки перебирали
 * список заново.
 *
 * ЧТО ИЗМЕРЯЕМ. Фальшивка с TTL = T доходит до коробки, если T не меньше
 * расстояния до неё, и НЕ доходит до сервера, если T меньше расстояния до
 * сервера. Значит проход зонда — это отрезок [H, S−1], где H — расстояние до
 * коробки, S — до сервера. Нижняя граница отрезка и есть H.
 *
 * БИТАЯ СУММА ДЕЛАЕТ ПРОХОД МОНОТОННЫМ, И ЭТО ГЛАВНОЕ. Верхняя граница
 * отрезка существует только у ЧИСТОЙ фальшивки: доживи она до сервера, тот
 * примет её за данные соединения и поток сломается. Фальшивка с БИТОЙ СУММОЙ
 * безвредна и у сервера — он отбросит её сам, — поэтому проход у неё верен
 * для всех T не меньше расстояния до коробки. Монотонный предикат ищется
 * чистым делением: шесть зондов, ни одного числа из чужого поля.
 *
 * Битую сумму коробка должна глотать, и это известно из вектора: если она
 * сумму СВЕРЯЕТ, фальшивку с битой суммой она не возьмёт, и тогда остаётся
 * чистая — с отрезком вместо монотонности и с лестницей, которая этот отрезок
 * ищет. Лестница плотная сверху: там окно узкое (коробка близко к серверу), и
 * чисто геометрическая лестница окно [60, 61] пропускала целиком.
 *
 * ПОИСК — ОДНИМ ЗОНДОМ НА ШАГ, ИЗМЕРЕНИЕ — ЕДИНОГЛАСИЕМ. Шаги лестницы и
 * деления отвечают на вопрос «куда идти», и платить за каждый тремя зондами
 * значило бы втрое дороже за дорогу, а не за ответ: найденное число всё равно
 * проверяется повторами в конце, и невоспроизводимость там и видна. Разница
 * та же, что между поиском и замером во всём остальном коде.
 *
 * ЕДИНОГЛАСИЕ И НЕВОСПРОИЗВОДИМОСТЬ — ТЕМ ЖЕ ПРАВИЛОМ, ЧТО У ПОИСКА РАЗРЕЗА
 * (classify.c): шаг решён, только если прошли все повторы либо не прошёл ни
 * один. Разошлись — величина НЕ ИЗМЕРЕНА (возврат 0), а не усреднена:
 * фальшивка с усреднённым TTL либо не дойдёт до коробки, либо дойдёт до
 * сервера, и план по такому числу не исполнится ни в одном из двух случаев.
 * Локальный отказ зонда — тоже «не измерено» (§2.4). */
#define D2K_HOP_CEIL 62

/* Один шаг поиска: 1 — прошли все повторы, 0 — ни один, -1 — не решено
 * (повторы разошлись либо зонд не ушёл). */
static int hop_step(const uint8_t *ip4, uint8_t family, uint16_t port,
                    const d2k_trigger *tr, const d2k_opts *opt, d2k_result *res,
                    int ttl, int reps, int badsum, int64_t limit_ms)
{
    if (limit_ms > 0 && d2k_now_ms() >= limit_ms) return -1;
    d2k_poison p;
    d2k_obs *obs;
    char err[160];
    char label[160];
    int j, pass = 0, done = 0;

    if (reps <= 0) { reps = 1; }
    memset(&p, 0, sizeof p);
    p.ttl = ttl;
    p.badsum = badsum ? 1 : 0;
    snprintf(p.name, sizeof p.name, badsum ? "badsum+ttl-%d" : "ttl-%d", ttl);
    snprintf(label, sizeof label, "свойство:расстояние до коробки, TTL %d%s", ttl,
             badsum ? ", битая сумма" : "");
    obs = d2k_trace_add(res, label);
    struct { int kind, ttl, repeats, badsum; } cache_key = {4, ttl, reps, !!badsum};
    d2k_run_entry *cached = d2k_run_cache_get(opt->run_cache,
        &cache_key, sizeof cache_key, NULL, 0);
    if (cached && !d2k_detect_stopped(&opt->cancel) &&
        ((cached->pass == reps && cached->fail == 0) ||
         (cached->pass == 0 && cached->fail > 0))) {
        obs->pass = cached->pass;
        obs->fail = cached->fail;
        obs->seeded = 1;
        if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, obs); }
        return cached->pass == reps ? 1 : 0;
    }
    for (j = 0; j < reps; j++) {
        int rc = d2k_raw_probe_poison_family(ip4, family, port, tr, &p, opt->timeout_ms,
                                             opt->mark, &opt->cancel, err, sizeof err);
        res->probes++;
        done++;
        d2k_raw_note_rc(res, family, rc);
        if (rc < 0) {
            if (obs->err[0] == '\0') { snprintf(obs->err, sizeof obs->err, "%s", err); }
            obs->fail = done - pass;
            if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, obs); }
            return -1;
        }
        if (rc > 0) { pass++; continue; }
        /* ПЕРВЫЙ ПРОВАЛ РЕШАЕТ: единогласие уже недостижимо, и остальные
           повторы его не вернут — тем же правилом, что в переборе отрав. */
        break;
    }
    obs->pass = pass;
    obs->fail = done - pass;
    if (!d2k_detect_stopped(&opt->cancel) && (pass == reps || pass == 0)) {
        d2k_run_cache_put(opt->run_cache, &cache_key, sizeof cache_key,
                          NULL, 0, obs->pass, obs->fail);
    }
    if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, obs); }
    if (pass == reps) { return 1; }
    if (pass == 0) { return 0; }
    return -1; /* повторы разошлись — шаг не решён */
}

static int hop_search_until(const uint8_t *ip4, uint8_t family, uint16_t port,
                            const d2k_trigger *tr, const d2k_opts *opt, d2k_result *res,
                            int64_t limit_ms)
{
    /* Сумму коробка сверяет — битую фальшивку не возьмёт; иначе берём её и
       получаем монотонный проход. «Не измерено» здесь читается как «можно
       пробовать»: промах на первом же зонде стоит один зонд и сразу уводит на
       чистую фальшивку. */
    int badsum = opt && opt->known.validates_checksum != D2K_PROP_YES;
    if (badsum) {
        int lo = 0, hi = D2K_HOP_CEIL;
        if (d2k_detect_stopped(&opt->cancel)) { return 0; }
        /* Потолок обязан проходить: иначе фальшивку с битой суммой не глотает
           ни коробка (и тогда лестница ниже бесполезна), ни путь. */
        if (hop_step(ip4, family, port, tr, opt, res, hi, 1, 1, limit_ms) == 1) {
            while (hi - lo > 1) {
                int mid = (lo + hi) / 2;
                int rc;
                if (d2k_detect_stopped(&opt->cancel)) { return 0; }
                rc = hop_step(ip4, family, port, tr, opt, res, mid, 1, 1, limit_ms);
                if (rc < 0) { return 0; }
                if (rc > 0) { hi = mid; } else { lo = mid; }
            }
            if (hop_step(ip4, family, port, tr, opt, res, hi, opt->repeats, 1, limit_ms) != 1) { return 0; }
            res->props.hop_ttl = hi;
            /* Сумму коробка не сверяет — это тот же факт, добытый этим же
               зондом, и терять его незачем (§2.4: пишем только по проходу). */
            res->props.validates_checksum = D2K_TRI_FALSE;
            return hi;
        }
        /* Битую сумму не взяла — дальше чистой фальшивкой, с отрезком. */
    }

    /* ЛЕСТНИЦА ПОИСКА ОТРЕЗКА — ПЛОТНАЯ СВЕРХУ, РЕДКАЯ СНИЗУ.
     *
     * Верхняя граница отрезка — расстояние до СЕРВЕРА минус один, и его мы
     * пока не измеряем (TTL входящих пакетов снимает только путь QUIC,
     * core/quicprobe.c). Коробка у самого сервера даёт узкое окно: с чисто
     * геометрической лестницей (62, 32, 16, …) окно [60, 61] не попадалось
     * ни одной ступенью, и расстояние объявлялось неизмеренным. Поэтому
     * сверху ступени частые — там окно узкое, — а снизу редкие: там оно
     * широкое, и попасть в него легко.
     *
     * Это ЕДИНСТВЕННОЕ место, где остались значения не из замера, и они
     * выбирают только ПОРЯДОК ПОИСКА, а не ответ: ответ даёт деление отрезка
     * ниже. Полный промах всей лестницы — доказательство отсутствия отрезка,
     * и стоит он четырнадцати зондов против девятнадцати гипотез, которые
     * платили за то же (см. init_poisons, detect/poison.c).
     *
     * ЛЕСТНИЦА — НАДМНОЖЕСТВО УДАЛЁННОГО СПИСКА (ревью 24.10.2026). У ушедших
     * гипотез были значения ttls[] = {62, 60, 58, 55, 50, 40, 20, 8}, и пока
     * они существовали, окно шириной в ОДИН хоп на любом из этих чисел
     * бралось: гипотеза пробовалась как есть. Ступеней 40 и 20 у лестницы не
     * было, и окно [20, 20] объявлялось неизмеренным — рабочий приём
     * становился недостижимым. Два зонда в случае полного промаха дешевле
     * потерянного приёма.
     *
     * ЧЕГО ЛЕСТНИЦА НЕ ДАЁТ. Окно шириной в один хоп на значении ВНЕ списка
     * ступеней не найдётся: промах ступени неоднозначен, и сузить отрезок по
     * нему нечем. Честно закрыть это можно только измеренным верхом отрезка —
     * расстоянием до сервера, — а его TCP-зонд пока не снимает: TTL входящих
     * пакетов читает только путь QUIC (core/quicprobe.c), и живым потокам его
     * знает датапат (fl->rev_ttl), не сообщая контроллеру. */
    static const int ladder[] = { D2K_HOP_CEIL, 60, 58, 55, 50, 44, 40, 38, 32,
                                  24, 20, 16, 8, 2 };
    size_t k;
    int lo = 0, hi = 0;

    if (!opt || opt->repeats <= 0) { return 0; }
    for (k = 0; k < sizeof ladder / sizeof ladder[0]; k++) {
        int rc;
        if (d2k_detect_stopped(&opt->cancel)) { return 0; }
        rc = hop_step(ip4, family, port, tr, opt, res, ladder[k], 1, 0, limit_ms);
        if (rc < 0) { return 0; }
        if (rc > 0) { hi = ladder[k]; break; }
        /* ПРОМАХ НА ЛЕСТНИЦЕ НИЧЕГО НЕ ГОВОРИТ О ГРАНИЦЕ. Он объясняется и
           «слишком высоко» (фальшивка дошла до сервера, тот её отбросил), и
           «слишком низко» (не дошла до коробки). Различить нечем, поэтому
           нижняя граница остаётся нулём — вывод из неоднозначного промаха был
           бы ровно той ошибкой, от которой защищает тройственная логика. */
    }
    if (hi == 0) { return 0; } /* отрезка прохода не нашли — расстояние не измерено */
    /* lo не проходит (ноль хопов не бывает), hi проходит: граница между ними. */
    while (hi - lo > 1) {
        int mid = (lo + hi) / 2;
        int rc;
        if (d2k_detect_stopped(&opt->cancel)) { return 0; }
        rc = hop_step(ip4, family, port, tr, opt, res, mid, 1, 0, limit_ms);
        if (rc < 0) { return 0; }
        if (rc > 0) { hi = mid; } else { lo = mid; }
    }
    /* НАЙДЕННОЕ ЧИСЛО ПРОВЕРЯЕТСЯ ПОВТОРАМИ: до этой строки был поиск, здесь
       — замер. Не прошло единогласно — расстояние НЕ ИЗМЕРЕНО (§2.4), и
       гипотезы из него не берутся. */
    if (hop_step(ip4, family, port, tr, opt, res, hi, opt->repeats, 0, limit_ms) != 1) { return 0; }
    res->props.hop_ttl = hi;
    return hi;
}

/* runProperties задаёт вопросы и заполняет вектор. Возвращает первую
 * гипотезу, которая сама по себе сработала, если такая была. */
int d2k_hop_search(const uint8_t *ip4, uint8_t family, uint16_t port,
                   const d2k_trigger *tr, const d2k_opts *opt, d2k_result *res)
{
    return hop_search_until(ip4, family, port, tr, opt, res, 0);
}

int d2k_run_properties(const uint8_t ip4[4], uint16_t port,
    const d2k_trigger *tr, const d2k_opts *opt, d2k_result *res, d2k_poison *hit)
{
    return d2k_run_properties_family(ip4, 4, port, tr, opt, res, hit, 0);
}

/* Ответ этого вопроса уже получен прежним прогоном того же входа (этап 25):
 * тот же ярлык, то же число повторов. NULL — спрашивать. */
static const d2k_known_prop *known_answer(const d2k_opts *opt, const char *label)
{
    int k;
    if (!opt || opt->nknown <= 0 || opt->known_repeats != opt->repeats) {
        return NULL;
    }
    for (k = 0; k < opt->nknown && k < D2K_KNOWN_MAX; k++) {
        if (strcmp(opt->known_answers[k].label, label) == 0) {
            return &opt->known_answers[k];
        }
    }
    return NULL;
}

/* Only the questions listed together here have independent inputs. The
 * control, response, follow-up and distance questions keep their ordering.
 * New questions are sequential unless explicitly admitted here. */
static int property_group(prop_set set)
{
    switch (set) {
    case SET_LEFT_OVERLAP: case SET_REORDER: case SET_URGENT: return 1;
    case SET_MD5: case SET_SEQ_WINDOW: case SET_TIMESTAMPS: return 2;
    default: return 0;
    }
}

typedef struct { int kind; d2k_poison poison; } property_key;
static void property_key_init(property_key *key, const d2k_poison *p)
{
    memset(key, 0, sizeof *key);
    key->kind = 2;
    key->poison = *p;
    key->poison.decoy = NULL;
}

static int fresh_sibling(const prop_probe *q, const d2k_trigger *tr, const d2k_opts *opt)
{
    int8_t yes;
    int8_t known = known_of(&opt->known, q->set, &yes);
    if ((known != D2K_PROP_UNKNOWN && known != yes) || d2k_opts_skipped(opt, q->p.name) ||
        (q->p.tcp_ts && !d2k_trigger_offers_ts(tr))) return 0;
    if (!opt->run_cache) return known_answer(opt, q->label) == NULL;
    property_key key;
    property_key_init(&key, &q->p);
    return !d2k_run_cache_get(opt->run_cache, &key, sizeof key, NULL, 0);
}

typedef struct {
    const uint8_t *ip;
    uint8_t family;
    uint16_t port;
    const d2k_trigger *tr;
    const d2k_opts *opt;
    int64_t limit_ms;
    int stop;
    const prop_probe *first;
    pthread_mutex_t mu;
    pthread_cond_t ready;
    struct timespec until;
    int waiting;
} property_round;

typedef struct {
    property_round *round;
    const prop_probe *question;
    pthread_t thread;
    int exited, done, pass, error, cancelled;
    int rule_failed, dialled;
    char err[160];
} property_trial;

static int property_stop(void *ctx)
{
    property_round *r = ctx;
    return __atomic_load_n(&r->stop, __ATOMIC_RELAXED) || d2k_detect_stopped(&r->opt->cancel);
}

/* Give the first question one normal receive slice to finish cheaply.
 * A negative sample releases the other questions immediately. The owner
 * always wakes the helpers before joining, including on cancellation. */
static void property_wake(property_round *r)
{
    if (!r->first) return;
    pthread_mutex_lock(&r->mu);
    r->waiting = 0;
    pthread_cond_broadcast(&r->ready);
    pthread_mutex_unlock(&r->mu);
}

/* One trial owns all repetitions of a single question. Only the parent ever
 * touches the result, trace, acceptance filter, run cache and progress sink. */
static void *property_measure(void *arg)
{
    property_trial *a = arg;
    property_round *r = a->round;
    const d2k_opts *opt = r->opt;
    const d2k_trigger *tr = r->tr;
    const d2k_detect_stop cancel = {property_stop, r};
    unsigned long failures = d2k_raw_rst_fail_count(), dials = d2k_raw_dial_count();
    if (r->first && a->question != r->first) {
        pthread_mutex_lock(&r->mu);
        while (r->waiting && !pthread_cond_timedwait(&r->ready, &r->mu, &r->until)) {}
        pthread_mutex_unlock(&r->mu);
        if (r->limit_ms > 0 && d2k_now_ms() >= r->limit_ms) a->cancelled = 1;
    }
    for (int j = 0; !a->cancelled && j < opt->repeats; j++) {
        if (property_stop(r)) { a->cancelled = 1; break; }
        int rc;
        if (a->question->set == SET_TLSREC) {
            size_t cut = (size_t)tr->sni_off + (size_t)tr->sni_len / 2;
            rc = d2k_raw_probe_tlsrec_family(r->ip, r->family, r->port, tr, cut,
                 opt->timeout_ms, opt->mark, &cancel, a->err, sizeof a->err);
        } else {
            rc = d2k_raw_probe_poison_family(r->ip, r->family, r->port, tr, &a->question->p,
                 opt->timeout_ms, opt->mark, &cancel, a->err, sizeof a->err);
        }
        a->done++;
        if (property_stop(r)) { a->cancelled = 1; break; }
        if (rc < 0) { a->error = 1; break; }
        if (!rc && a->done == 1 && a->question == r->first) property_wake(r);
        if (rc > 0) a->pass++;
        if (d2k_prop_majority(a->pass, opt->repeats) ||
            !d2k_prop_majority(a->pass + opt->repeats - a->done, opt->repeats)) break;
    }
    a->rule_failed = d2k_raw_rst_fail_count() != failures;
    a->dialled = d2k_raw_dial_count() != dials;
    __atomic_store_n(&a->exited, 1, __ATOMIC_RELEASE);
    return NULL;
}

static int property_launch(property_trial trials[3], property_round *r,
                           const prop_probe *first, int remaining)
{
    const d2k_opts *opt = r->opt;
    int group = property_group(first->set);
    trials[0].round = r;
    trials[0].question = first;
    if (!opt->property_slot || !group || remaining < 2 || opt->repeats != 3) return 1;

    pthread_attr_t attr;
    if (pthread_attr_init(&attr)) return 1;
    int n = 1;
    /* Raw receive and plan buffers already live on the heap. A helper never
     * runs the classifier recursively. No fallback to an unbounded stack. */
    if (!pthread_attr_setstacksize(&attr, 256u * 1024u)) {
        while (n < 3 && n < remaining && property_group(first[n].set) == group &&
               fresh_sibling(first+n, r->tr, opt) && !property_stop(r) &&
               opt->property_slot(opt->property_slot_ctx, 1)) {
            if (n == 1) {
                if (clock_gettime(CLOCK_REALTIME, &r->until) || pthread_mutex_init(&r->mu, NULL)) {
                    opt->property_slot(opt->property_slot_ctx, 0);
                    break;
                }
                if (pthread_cond_init(&r->ready, NULL)) {
                    pthread_mutex_destroy(&r->mu);
                    opt->property_slot(opt->property_slot_ctx, 0);
                    break;
                }
                r->until.tv_nsec += D2K_RAW_RECV_SLICE_MS * 1000000L;
                r->until.tv_sec += r->until.tv_nsec / 1000000000L;
                r->until.tv_nsec %= 1000000000L;
                r->waiting = 1;
                r->first = first;
            }
            trials[n].round = r;
            trials[n].question = first+n;
            if (pthread_create(&trials[n].thread, &attr, property_measure, &trials[n])) {
                opt->property_slot(opt->property_slot_ctx, 0);
                break;
            }
            n++;
        }
    }
    pthread_attr_destroy(&attr);
    return n;
}

static void property_join(property_trial *a)
{
    const d2k_opts *opt = a->round->opt;
    if (pthread_join(a->thread, NULL)) {
        /* Stack-backed arguments must outlive the last child access. */
        while (!__atomic_load_n(&a->exited, __ATOMIC_ACQUIRE)) d2k_sleep_ms(1);
        pthread_detach(a->thread);
    }
    opt->property_slot(opt->property_slot_ctx, 0);
}

int d2k_run_properties_family(const uint8_t *ip4, uint8_t family, uint16_t port,
                       const d2k_trigger *tr, const d2k_opts *opt,
                       d2k_result *res, d2k_poison *hit, int64_t limit_ms)
{
    prop_probe pp[PROP_QUESTIONS];
    int n = prop_probes(pp, PROP_QUESTIONS);
    int i;

    for (i = 0; i < n; i++) {
        d2k_poison p = pp[i].p;
        d2k_obs *obs;
        char label[200];
        int pass = 0, got;
        int decoy_cloned = 0;

        if (d2k_detect_stopped(&opt->cancel)) {
            break;
        }
        if (limit_ms > 0 && d2k_now_ms() >= limit_ms) {
            /* Срок замера кончился. Каждый вопрос стоит полного ожидания
             * ответа, и на глухом адресе их набирается на минуты. Остановка
             * объявляется в трассе, а не выдаётся за «свойства нет». */
            d2k_obs *o = d2k_trace_add(res, "свойства:срок");
            snprintf(o->err, sizeof(o->err),
                     "срок замера истёк — вопросы о свойствах не досказаны");
            if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, o); }
            return 0; /* No distance probes after expiry. */
        }
        if (d2k_opts_skipped(opt, p.name)) {
            continue;
        }
        {
            /* ОТВЕТ УЖЕ ЕСТЬ И ОН ОЗНАЧАЕТ ПРОМАХ — вопрос не задаём: его
               повторы ушли бы на уже известный промах. Знание кладём в вектор
               прогона, чтобы план собирался из него.
               ОТВЕТ «ПРОХОДИТ» — ВОПРОС ЗАДАЁМ ВСЁ РАВНО: прошедший вопрос и
               есть доказательство приёма на проводе (§0.1 ТЗ), а
               доказательство обязано быть свежим для ЭТОЙ сети; иначе «обход
               найден» означало бы «когда-то работало». */
            int8_t pass_v = D2K_PROP_UNKNOWN;
            int8_t was = known_of(&opt->known, pp[i].set, &pass_v);
            if (was != D2K_PROP_UNKNOWN && was != pass_v) {
                snprintf(label, sizeof(label), "свойство:%s", pp[i].label);
                obs = d2k_trace_add(res, label);
                obs->from_known = 1;
                known_into(&res->props, pp[i].set, was);
                if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, obs); }
                continue;
            }
        }
        /* ВОПРОС ЗАДАЁТСЯ КАК КЛИЕНТ (замысел 2026-10-23, п. 5.1 и 5.2).
         *
         * Порча «метка времени назад» исполнима только на потоке, который
         * метку предлагает: датапат копирует опции потока и сдвигает метку в
         * них (datapath/wire.c, профиль tcp-template-v1). Клиенту без метки
         * одиночный вопрос о метке не задаётся вовсе — его «нет» говорило бы
         * о нашем зонде, а не о коробке.
         *
         * СОСТАВНОЙ ВОПРОС СЕМЕЙСТВА C при этом НЕ ПРОПАДАЕТ, А СОБИРАЕТСЯ:
         * множители (приманка ECH, серия ×8, разрез +2) остаются, а порча
         * берётся из того, что уже измерено, — тем же правилом, которым
         * d2k_compose_from_props берёт битую сумму (пробуем, пока коробка не
         * доказала, что сумму сверяет): нечем сделать фальшивку отвергаемой
         * сервером — вопрос не задаётся, потому что приём, который примет и
         * сервер, обходом не является.
         *
         * Оговорка про «доказала» сегодня не срабатывает ни разу: TRI_TRUE в
         * validates_checksum не пишет никто — по §2.4 свойство ставится только
         * по ПРОХОДУ, а проход доказывает обратное (сумму НЕ сверяет). Условие
         * оставлено как страховка на случай, когда появится источник такого
         * доказательства; сегодня подстановка битой суммы безусловна, и это
         * безопасно: сервер такую фальшивку бракует по построению. */
        if (p.tcp_ts && !d2k_trigger_offers_ts(tr)) {
            if (pp[i].set != SET_WHITE_TS) {
                continue;
            }
            p.tcp_ts = 0;
            if (res->props.validates_checksum == D2K_TRI_TRUE) {
                continue;
            }
            p.badsum = 1;
        }
        if (pp[i].set == SET_OVERLAP_SNI) {
            /* До конца имени: без имени в приветствии вопрос не задаётся. */
            if (tr->sni_len <= 0 || tr->sni_off <= 0 ||
                (size_t)(tr->sni_off + tr->sni_len) >= tr->len) {
                continue;
            }
            p.seqovl = tr->sni_off + tr->sni_len;
        }
        if (pp[i].set == SET_WHITE_TS) {
            /* Приманка — ECH-ПРИВЕТСТВИЕ (opt->white), не имя контроля: имя
             * контроля коробка прочитает и срежет, а имя в ECH-приветствии она
             * не читает и цепляется за поток. Нет ECH-приманки — нет вопроса
             * (планировщик всегда её даёт, с пустым каталогом — семя hcaptcha.com;
             * уточнение владельца по ECH, поле 10.10.2026). */
            if (opt->white.len < 2) {
                continue;
            }
            p.decoy = opt->white.payload;
            p.decoy_len = opt->white.len;
        } else if (p.decoy_hello) {
            const d2k_trigger *d = d2k_opts_decoy(opt);
            p.decoy = d->payload;
            p.decoy_len = d->len;
            decoy_cloned = d == &opt->decoy;
        }
        /* ПРОПУСКИ НОВЫХ ВОПРОСОВ (14.12.2026). Якорный разрез без имени и
           границы TLS-записей без имени не задаются; hopbyhop/destopt имеют
           смысл только в IPv6 (на IPv4 датапат их отказывает); фальшивка с
           tls_mod без пригодной приманки-приветствия не собирается. */
        if ((pp[i].set == SET_SPLIT_SNI_START || pp[i].set == SET_SPLIT_SNI_MID) &&
            (tr->sni_len <= 1 || tr->sni_off <= 0 ||
             (size_t)(tr->sni_off + tr->sni_len) >= tr->len)) {
            continue;
        }
        if (pp[i].set == SET_TLSREC) {
            size_t cut;
            if (tr->sni_len <= 1 || tr->sni_off <= 0 ||
                (size_t)(tr->sni_off + tr->sni_len) >= tr->len ||
                tr->len < 10 || tr->len > D2K_TRIGGER_MAX - 5) {
                continue;
            }
            cut = (size_t)tr->sni_off + (size_t)tr->sni_len / 2;
            if (cut < 9 || cut >= tr->len) { continue; }
        }
        if ((pp[i].set == SET_HOPBYHOP || pp[i].set == SET_DESTOPT) && family != 6) {
            continue;
        }
        if (pp[i].set == SET_TLSMOD_RND || pp[i].set == SET_TLSMOD_DUPSID) {
            const d2k_trigger *dm = d2k_opts_decoy(opt);
            /* Правка формы фальшивки имеет смысл только на приветствии,
               просящем TLS 1.3 (этого же требует план): иначе пакет формы
               другой и вопрос потратил бы зонд на отказ исполнителя. */
            if (!dm || dm->len < 10 || dm->sni_len <= 1 ||
                !d2k_raw_tls13_hello(tr->payload, tr->len)) { continue; }
        }
        /* Паузу и число копий кладём в наблюдение явно: без этого трасса
         * показывала «пауза=0мс» у зонда, который её честно выдерживает, и
         * читалась как поломка механизма. */
        /* ЯРЛЫК НАЗЫВАЕТ ТО, ЧТО УШЛО НА ПРОВОД (ревью ветки, находка 9).
         * Составной вопрос клиента без метки собран без неё: писать в трассу
         * «под меткой» значило бы назвать в журнале опыта воздействие,
         * которого не было. Имя гипотезы (p.name) при этом НЕ меняется — по
         * нему ведётся учёт заданных и пропущенных вопросов. */
        if (pp[i].set == SET_WHITE_TS && !p.tcp_ts) {
            snprintf(label, sizeof(label), "свойство:ECH-приветствие под битой суммой");
        } else if (decoy_cloned) {
            /* КАКОЙ ПРИМАНКОЙ ЗАДАН ВОПРОС — В ЗАПИСЬ ОПЫТА. Клон приветствия
             * клиента и встроенный шаблон (fallback) — разные стимулы для
             * коробки, разбирающей L7, и в журнале их обязано быть видно:
             * иначе два разных опыта выглядят одинаково (ТЗ §5). */
            snprintf(label, sizeof(label), "свойство:%s (приманка — клон клиента)",
                     pp[i].label);
        } else {
            snprintf(label, sizeof(label), "свойство:%s", pp[i].label);
        }
        obs = d2k_trace_add(res, label);
        obs->delay_ms = p.gap_ms;
        property_key cache_key;
        property_key_init(&cache_key, &p);
        {
            d2k_run_entry *cached = d2k_run_cache_get(opt->run_cache,
                &cache_key, sizeof cache_key, p.decoy, p.decoy_len);
            d2k_known_prop saved;
            memset(&saved, 0, sizeof saved);
            if (cached) { saved.pass = cached->pass; saved.fail = cached->fail; }
            /* ОТВЕТ УЖЕ ЕСТЬ (этап 25): прогон тем же входом был прерван
             * (уступка, отмена) после этого вопроса — его исход берётся как
             * измеренный, зондов не тратится, в трассе пометка seeded. */
            const d2k_known_prop *kn = cached ? &saved :
                (opt->run_cache ? NULL : known_answer(opt, pp[i].label));
            if (kn) {
                pass = kn->pass;
                obs->pass = pass;
                obs->fail = kn->fail;
                obs->seeded = 1;
                if (res->nanswered < D2K_ANSWERED_MAX) {
                    res->answered[res->nanswered++] = p;
                }
                if (opt->on_obs) { opt->on_obs(opt->on_obs_ctx, obs); }
                if (d2k_detect_stopped(&opt->cancel)) return 0;
                got = d2k_prop_majority(pass, opt->repeats);
                apply_set(&res->props, pp[i].set, got, &p);
                if (got && d2k_opts_acceptable(opt, &p)) {
                    *hit = p;
                    return 1;
                }
                continue;
            }
        }
        /* ОТВЕТ — БОЛЬШИНСТВОМ ПОВТОРОВ (поле 14.10.2026, fost.club с роутера,
         * d2k-detect с меткой замера): «ECH-приветствие под меткой» к одному
         * адресу дало 3/3, 0/1, 2/3, 1/2 — приём срабатывает в ~2 попытках из
         * 3 при любой приманке, и тот же план (680fbe00) через датапат сайт
         * открывал весь день. Прежнее единогласие с выходом на первом провале
         * делало из такого приёма «нет» в ~7 случаях из 10. Вопросы о свойствах
         * задаются при режущейся базе (0/N), так что проход приёма — эффект
         * приёма, а не случайность сервера. Повторы кончаются, как только исход
         * решён: большинство набрано или уже недостижимо. */
        pp[i].p = p;
        property_round round = {.ip=ip4, .family=family, .port=port, .tr=tr, .opt=opt,
                                .limit_ms=limit_ms};
        property_trial trials[3] = {0};
        int count = property_launch(trials, &round, pp+i, n-i);
        property_measure(&trials[0]);
        int selected = 0;
        for (int k = 0; k < count; k++) {
            property_trial *a = &trials[k];
            if (k == 1) property_wake(&round);
            if (k) property_join(a);
            res->probes += a->done;
            if (a->cancelled || d2k_detect_stopped(&opt->cancel)) {
                __atomic_store_n(&round.stop, 1, __ATOMIC_RELAXED);
                continue;
            }
            const prop_probe *q = a->question;
            if (__atomic_load_n(&round.stop, __ATOMIC_RELAXED)) {
                /* Only a previously completed answer can survive an earlier
                 * winner or expiry. Keep it in the exact run cache, outside
                 * the ordered observations and selected result. */
                if (opt->run_cache && !a->error && !a->rule_failed) {
                    property_key_init(&cache_key, &q->p);
                    d2k_run_cache_put(opt->run_cache, &cache_key, sizeof cache_key,
                                      q->p.decoy, q->p.decoy_len, a->pass, a->done - a->pass);
                }
                continue;
            }
            /* Commit only the ordered prefix, even when the last worker
             * finishes first. Late results cannot change the chosen plan. */
            if (k) {
                snprintf(label, sizeof label, "свойство:%s", q->label);
                obs = d2k_trace_add(res, label);
                obs->delay_ms = q->p.gap_ms;
                property_key_init(&cache_key, &q->p);
                res->helper_rule_failed |= a->rule_failed;
                res->helper_dialled |= a->dialled;
            }
            for (int j = 0; j < a->done; j++)
                d2k_raw_note_rc(res, family, a->error && j+1 == a->done ? -1 : 0);
            obs->pass = a->pass;
            obs->fail = a->done - a->pass;
            got = d2k_prop_majority(a->pass, opt->repeats);
            /* A silent socket after a local rule failure cannot seed a
             * future negative answer. Positive replies still stand. */
            int unreliable = opt->property_slot && a->rule_failed && !got;
            if (a->error) {
                snprintf(obs->err, sizeof obs->err, "%s", a->err[0] ? a->err : "local probe error");
            } else if (unreliable) {
                snprintf(obs->err, sizeof obs->err, "Не удалось подавить локальный RST");
            } else {
                if (res->nanswered < D2K_ANSWERED_MAX)
                    res->answered[res->nanswered++] = q->p;
                d2k_run_cache_put(opt->run_cache, &cache_key, sizeof cache_key,
                                  q->p.decoy, q->p.decoy_len, obs->pass, obs->fail);
            }
            if (opt->on_obs) opt->on_obs(opt->on_obs_ctx, obs);
            if (a->error || unreliable || property_stop(&round)) continue;
            apply_set(&res->props, q->set, got, &q->p);
            if (got && d2k_opts_acceptable(opt, &q->p)) {
                *hit = q->p;
                selected = 1;
                __atomic_store_n(&round.stop, 1, __ATOMIC_RELAXED);
            }
        }
        if (round.first) {
            pthread_cond_destroy(&round.ready);
            pthread_mutex_destroy(&round.mu);
        }
        if (selected) return 1;
        i += count - 1;
    }
    /* РАССТОЯНИЕ ДО КОРОБКИ — ПОСЛЕДНИЙ ВОПРОС ОПРОСА (23.10.2026).
     *
     * Последний по цене: он стоит нескольких зондов, тогда как каждый вопрос
     * выше — одного-трёх, и спрашивать его раньше значило бы платить за него
     * на целях, которые берёт первый же дешёвый приём.
     *
     * ЗНАНИЕ ИЗ КАТАЛОГА ПОИСК ОТМЕНЯЕТ, НО НЕ ДОКАЗАТЕЛЬСТВО. Расстояние —
     * свойство коробки, и измеренное один раз, оно верно для всех её целей:
     * искать его заново — те же зонды впустую. Но «коробка в 12 хопах» не
     * значит «фальшивка с TTL 12 снимает блок ЗДЕСЬ И СЕЙЧАС»: приём обязан
     * пройти на проводе (§0.1), поэтому одна гипотеза с известным числом
     * задаётся. Три зонда вместо девятнадцати гипотез запасного перебора. */
    if (opt->known.hops > 0) {
        d2k_poison kp;
        int kb = opt->known.validates_checksum != D2K_PROP_YES;
        res->props.hop_ttl = opt->known.hops;
        memset(&kp, 0, sizeof kp);
        kp.ttl = opt->known.hops;
        kp.badsum = kb ? 1 : 0;
        snprintf(kp.name, sizeof kp.name, kb ? "badsum+ttl-%d" : "ttl-%d", opt->known.hops);
        /* ОПРОВЕРГНУТОЕ ИМЯ НЕ ПРОВЕРЯЕМ ВОВСЕ. Зонд здесь покупает ровно одно
           — доказательство на проводе для кандидата, и если этого кандидата
           опрос больше не предлагает (доспрос пришёл с его именем в skip),
           то зонд повторяет проваленный опыт. Расстояние при этом остаётся в
           векторе: оно знание из каталога, а не находка этого зонда. */
        if (!d2k_opts_skipped(opt, kp.name) && !d2k_detect_stopped(&opt->cancel) &&
            hop_step(ip4, family, port, tr, opt, res, opt->known.hops, opt->repeats,
                     kb, limit_ms) > 0) {
            if (d2k_opts_acceptable(opt, &kp)) { *hit = kp; return 1; }
        }
    } else if (!d2k_detect_stopped(&opt->cancel)) {
        int hops = hop_search_until(ip4, family, port, tr, opt, res, limit_ms);
        if (hops > 0) {
            /* Последний шаг поиска прошёл единогласно — это и есть
               доказательство на проводе, второй раз его не покупаем. */
            d2k_poison hp;
            int hb = res->props.validates_checksum == D2K_TRI_FALSE;
            memset(&hp, 0, sizeof hp);
            hp.ttl = hops;
            hp.badsum = hb ? 1 : 0;
            snprintf(hp.name, sizeof hp.name, hb ? "badsum+ttl-%d" : "ttl-%d", hops);
            /* Измерение остаётся в векторе и тогда, когда имя опровергнуто:
               деление отрезка — замер свойства коробки, а не этот кандидат. */
            if (!d2k_opts_skipped(opt, hp.name) && d2k_opts_acceptable(opt, &hp)) {
                *hit = hp;
                return 1;
            }
        }
    }
    return 0;
}

static int tri_no(d2k_tri t)  { return t == D2K_TRI_FALSE; }
static int tri_yes(d2k_tri t) { return t == D2K_TRI_TRUE; }

/* composeFromProps строит кандидатов ИЗ ВЕКТОРА, а не берёт из списка.
 *
 * Правила размещения взяты из дампов боевых плеч, а не из головы: фальшивка
 * идёт отдельной посылкой ПЕРЕД перекрытием, приманкой служит целое
 * приветствие, а не огрызок, и число копий имеет порог. */
/* КОГДА НУЖЕН СОСТАВНОЙ ПРИЁМ (15.12.2026).
 *
 * Одиночный зонд отвечает за ОДНУ ось: либо где/как разорвать настоящее
 * приветствие (разрез, границы записей, срочный байт), либо чем испортить
 * буфер пересборки (фальшивка с порчей: сумма, MD5, seq, TTL, метка,
 * tls_mod, перекрытие). Коробка, которая пересобирает поток И разбирает L7
 * (parses_l7 = TRUE), после одиночного разреза сшивает ClientHello обратно, а
 * одиночную фальшивку либо глотает без последствий, либо настоящее приветствие
 * всё равно несёт имя. Тогда нужны ОБЕ оси сразу: фальшивка с принятой порчей
 * (коробка её глотает, сервер выбрасывает) плюс прямой мультиразрез в якорях
 * имени (поток коробки и поток сервера расходятся). Поле #25: одиночные
 * split-2/frag-by-sni/split-sni-mid = 0/3, а fake+multisplit-1,mid+md5 ×6
 * проходит. Условие: L7 разбирается, хоть одна ось порчи измерена как
 * принятая, а чистый TCP-разрез сам не проходит (иначе он и был бы ответом). */
int d2k_compose_composite_needed(const d2k_dprops *pr, d2k_poison *out, int cap)
{
    /* A successful overlap does not measure a different modifier. */
    int l7 = tri_yes(pr->parses_l7);
    int split_failed = tri_no(pr->split2_unblocks) || tri_no(pr->sni_start_unblocks) ||
                       tri_no(pr->sni_mid_unblocks);
    int tcp_split_ok = tri_yes(pr->split2_unblocks) || tri_yes(pr->sni_start_unblocks) ||
                       tri_yes(pr->sni_mid_unblocks);
    d2k_poison c;
    int n = 0;
    if (!out || cap <= 0 || !l7 || !split_failed || tcp_split_ok) { return 0; }
    memset(&c, 0, sizeof c);
    c.decoy_hello = 1;
    c.split_start1 = 1;
    c.split_sni_mid = 1;
    c.repeats = tri_yes(pr->counts_duplicates) ? 7 : 6;
    const char *modifier = NULL;
    if (tri_no(pr->validates_md5)) { c.md5 = 1; modifier = "md5"; }
    else if (tri_no(pr->validates_checksum)) { c.badsum = 1; modifier = "badsum"; }
    else if (tri_no(pr->validates_seq_window) || tri_yes(pr->accepts_badseq)) {
        c.seq_shift = -10000; modifier = "badseq";
    }
    if (modifier) {
        snprintf(c.name, sizeof c.name, "СОСТАВНОЙ: fake+multisplit-1,mid+%sx%d", modifier, c.repeats);
        out[n++] = c;
    }
    if (n < cap) {
        d2k_poison e = c;
        if (tri_yes(pr->accepts_fake_tlsmod_rnd)) e.tls_mod |= 1u;
        if (tri_yes(pr->accepts_fake_tlsmod_dupsid)) e.tls_mod |= 2u;
        if (tri_yes(pr->accepts_badseq)) e.seq_shift = -10000;
        if (tri_yes(pr->accepts_fake_noack)) e.noack = 1;
        if (e.tls_mod || e.noack || e.seq_shift != c.seq_shift) {
            snprintf(e.name, sizeof e.name, "СОСТАВНОЙ: fake+multisplit-1,mid+оси");
            out[n++] = e;
        }
    }
    return n;
}

int d2k_compose_from_props(const d2k_dprops *pr, const uint8_t *ctl, size_t ctl_len,
                           d2k_poison *out, int cap)
{
    d2k_poison base;
    int n = 0, i;

    memset(&base, 0, sizeof(base));
    /* Составной нужен раньше одиночных: если измерение доказало, что коробка
       пересобирает поток и разбирает L7, а чистый разрез не берёт, одиночные
       кандидаты этого класса уже проиграли по построению. */
    n = d2k_compose_composite_needed(pr, out, cap);
    /* Битую сумму пробуем и когда свойство НЕ ИЗМЕРЕНО: раньше здесь стояло
     * «нет», которое при «не измерено» давало ложь и выключало единственный
     * признак, работающий на коробках, не сверяющих сумму. */
    base.badsum = !tri_yes(pr->validates_checksum);
    /* ИЗМЕРЕННОЕ РАССТОЯНИЕ — В КАЖДУЮ СОБРАННУЮ ФАЛЬШИВКУ (23.10.2026).
     *
     * Фальшивка должна дойти до коробки и умереть перед сервером. Пока
     * расстояние не измерялось, собранные кандидаты шли БЕЗ TTL вовсе: они
     * держались только на том, что сервер отбросит их по битой сумме, а
     * коробка — нет. Теперь расстояние известно (d2k_hop_search либо запись
     * коробки), и фальшивка до сервера просто не доезжает — это и есть
     * механизм, который прежде изображали девятнадцать гипотез с готовыми
     * значениями TTL.
     *
     * Ноль — не измерено, и тогда поле остаётся нулём: выдумывать расстояние
     * нельзя, фальшивка с неверным TTL либо не дойдёт до коробки, либо
     * сломает поток у сервера. */
    if (pr->hop_ttl > 0) { base.ttl = pr->hop_ttl; }
    if (tri_yes(pr->parses_l7)) {
        base.decoy_hello = 1;
    }

    /* Дубликаты считаются как ретрансмиты — значит серия работает там, где
     * одиночная копия нет. Порог замерен: семь вплотную либо два с паузой. */
    if (tri_yes(pr->counts_duplicates) && n + 2 <= cap) {
        out[n] = base;
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: серия с паузой");
        out[n].repeats = 2;
        out[n].gap_ms = 20;
        n++;
        out[n] = base;
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: плотная серия");
        out[n].repeats = 7;
        n++;
    }

    /* Левое перекрытие не подрезается — добавляем его к фальшивке. Длину
     * берём равной приманке: в неё ложится целое приветствие. */
    if (tri_no(pr->tolerates_left_overlap) && n < cap) {
        out[n] = base;
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка + перекрытие");
        out[n].seqovl_exact = 1;
        out[n].decoy_hello = 1;
        out[n].repeats = 7;
        n++;
    }

    /* Порядок не держит — добавляем сбитый порядок к тому же. */
    if (tri_no(pr->tolerates_reorder) && n < cap) {
        out[n] = base;
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка + порядок");
        out[n].disorder = 1;
        out[n].repeats = 7;
        n++;
    }

    /* СРОЧНЫЙ БАЙТ КОРОБКА НЕ УЧИТЫВАЕТ — вставляем его в середину имени.
     * Фальшивки здесь нет и быть не может: приём не травит буфер, а ломает
     * РАЗБОР имени, и сервер тот же байт из потока уберёт сам. Поэтому
     * кандидат собирается не из base, а чистым. */
    if (tri_no(pr->handles_urgent) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: срочный байт");
        out[n].oob = 1;
        n++;
    }

    /* Ответы новых вопросов (14.12.2026) собираются в ТУ ЖЕ посылку, которую
       вопрос отправил на провод: чистый разрез, якорный разрез, фальшивка со
       сдвигом seq/без ACK/с заголовком IPv6/с правкой формы. Без списка
       перебора: проход вопроса — уже доказательство приёма на этой коробке. */
    if (tri_yes(pr->split2_unblocks) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: разрез +2");
        out[n].split_pos = 2;
        n++;
    }
    if (tri_yes(pr->sni_start_unblocks) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: разрез перед именем");
        out[n].split_sni_start = 1;
        n++;
    }
    if (tri_yes(pr->sni_mid_unblocks) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: разрез в середине имени");
        out[n].split_sni_mid = 1;
        n++;
    }
    if (tri_yes(pr->tlsrec_unblocks) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: границы TLS-записей");
        out[n].record_boundary = 1;
        n++;
    }
    if (tri_yes(pr->accepts_badseq) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: сдвиг seq фальшивки");
        out[n].seq_shift = -10000;
        n++;
    }
    if (tri_yes(pr->accepts_fake_noack) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка без ACK");
        out[n].noack = 1;
        n++;
    }
    if (tri_yes(pr->accepts_fake_hopbyhop) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка hop-by-hop");
        out[n].hopbyhop = 1;
        n++;
    }
    if (tri_yes(pr->accepts_fake_destopt) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка destopt");
        out[n].destopt = 1;
        n++;
    }
    if (tri_yes(pr->accepts_fake_tlsmod_rnd) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка tlsmod rnd");
        out[n].decoy_hello = 1;
        out[n].tls_mod = 1u; /* RND */
        n++;
    }
    if (tri_yes(pr->accepts_fake_tlsmod_dupsid) && n < cap) {
        memset(&out[n], 0, sizeof(out[n]));
        snprintf(out[n].name, sizeof(out[n].name), "СОБРАНО: фальшивка tlsmod dupsid");
        out[n].decoy_hello = 1;
        out[n].tls_mod = 2u; /* DUPSID */
        n++;
    }

    /* Ничего одиночного не сработало — пробуем всё вместе. Это последний
     * собранный кандидат перед падением в перебор. */
    if (n == 0 && cap > 0) {
        memset(&out[0], 0, sizeof(out[0]));
        snprintf(out[0].name, sizeof(out[0].name), "СОБРАНО: всё сразу");
        out[0].badsum = 1;
        out[0].decoy_hello = 1;
        out[0].seqovl_exact = 1;
        out[0].disorder = 1;
        out[0].repeats = 7;
        /* И здесь измеренное расстояние, если оно есть: «всё сразу» — тоже
           фальшивка, и ей тоже незачем доезжать до сервера. */
        if (pr->hop_ttl > 0) { out[0].ttl = pr->hop_ttl; }
        n = 1;
    }

    for (i = 0; i < n; i++) {
        if (out[i].decoy_hello) {
            out[i].decoy = ctl;
            out[i].decoy_len = ctl_len;
            if (out[i].seqovl_exact) {
                out[i].seqovl = (int)ctl_len;
            }
        }
    }
    return n;
}

/* This question uses raw episodes, not a poison candidate: it cannot be
 * represented by prop_set. Both successful carry and measured NO are known.
 * The caller has selected the compatible box/client shape; this does not
 * prove application success on the new target. An alternate ClientHello
 * must be measured again because the box record does not contain its name. */
int d2k_preflight_known(const d2k_box_props *k, d2k_preflight_meas *m, int *verdict)
{
    if (k->response_gate != D2K_PROP_YES ||
        (k->gate_carry != D2K_PROP_NO && k->gate_carry != D2K_PROP_YES)) return 0;
    if (k->gate_carry == D2K_PROP_YES &&
        (!k->gate_window || !k->gate_pieces || !k->gate_rtt_ms ||
         k->gate_hello_own != D2K_PROP_YES)) return 0;
    memset(m, 0, sizeof *m);
    m->response_gate = 1;
    /* pieces_pass also witnesses the hello source at the bridge. A prior
     * conflict can erase that tri without erasing the measured window. */
    m->pieces_pass = k->gate_window != 0 &&
        (k->gate_hello_own == D2K_PROP_NO || k->gate_hello_own == D2K_PROP_YES);
    m->window = k->gate_window;
    m->pieces_needed = k->gate_pieces;
    m->carry_over_rst = k->gate_carry == D2K_PROP_YES;
    m->hello_own = k->gate_hello_own == D2K_PROP_YES;
    m->rtt_ms = k->gate_rtt_ms;
    *verdict = m->carry_over_rst;
    if (!*verdict) snprintf(m->reason, sizeof m->reason, "известный промах: перенос через RST не наступил");
    return 1;
}
