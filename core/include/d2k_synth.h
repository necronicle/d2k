/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* d2k_synth.h — СИНТЕЗ ПЛАНА ИЗ ЗАМЕРА, А НЕ ВЫБОР ИЗ ЗАГОТОВОК.
 *
 * ЗАЧЕМ. До сих пор каждый новый класс трафика требовал своей ветки кода: у
 * QUIC — плечи, у голоса — свой путь, у чужого UDP — отдельный вопрос. Владелец
 * поставил задачу иначе (12.12.2026): движок должен сам собирать план для любого
 * класса по замеру, чтобы issues не правились по одному.
 *
 * ЧТО ЗДЕСЬ ЛЕЖИТ. Правила «измеренное расхождение → разрешённое преобразование»
 * как ДАННЫЕ: имя примитива, свойство коробки, на которое он опирается, значение
 * этого свойства, при котором примитив вообще допустим, и имя параметра, который
 * синтез обязан ВЫЧИСЛИТЬ (точка разреза, TTL и т.п.), а не взять из таблицы.
 *
 * ЧЕГО ЭТО НЕ ДЕЛАЕТ. Не перебирает варианты и не держит списка «работающих
 * приёмов»: правило без опоры на измеренное свойство не срабатывает вовсе, и
 * свойство со значением «не измерено» тоже не даёт права его применить (§2.4:
 * «не измерено» не подделывается «да»).
 *
 * ПОЧЕМУ ПРАВИЛА — ДАННЫЕ, А НЕ ВЕТКИ. Причина провала D2K-плана и причина, по
 * которой правило применимо, — одно и то же наблюдение. Ветка кода прячет это
 * соответствие, таблица его выставляет наружу и позволяет проверить тестом:
 * каждое правило обязано назвать свою опору.
 */
#ifndef D2K_SYNTH_H
#define D2K_SYNTH_H

#include <stddef.h>

#include "d2k_compose.h"

#define D2K_SYN_MAX_STEPS 8
#define D2K_SYN_WHY 256

/* Примитивы, которые движок умеет исполнять (см. docs/synthesis-primitives.md).
 * Примитив без исполнителя в таблицу не попадает: синтез обязан собрать план,
 * который датапат применит, а не пожелание. */
typedef enum {
    D2K_SYN_OP_NONE = 0,
    D2K_SYN_OP_SPLIT,        /* разрез записи/датаграммы в вычисленной точке */
    D2K_SYN_OP_REORDER,      /* сегменты не по порядку */
    D2K_SYN_OP_GARBAGE,      /* мусор поверх диапазона (сумма не сверяется) */
    D2K_SYN_OP_OVERLAP,      /* перезапись вида коробки перекрытием слева */
    D2K_SYN_OP_DUPLICATE,    /* навязать копией */
    D2K_SYN_OP_TLSREC,       /* переупаковать записи TLS */
    D2K_SYN_OP_IPFRAG        /* фрагментировать пакет/датаграмму */
} d2k_syn_op;

/* Опора правила — свойство коробки из измеренного вектора (d2k_props). */
typedef enum {
    D2K_SYN_BASIS_NONE = 0,
    D2K_SYN_BASIS_LEFT_OVERLAP,   /* tolerates_left_overlap */
    D2K_SYN_BASIS_REORDER,        /* tolerates_reorder */
    D2K_SYN_BASIS_CHECKSUM,       /* validates_checksum */
    D2K_SYN_BASIS_L7,             /* parses_l7 */
    D2K_SYN_BASIS_DUPLICATES      /* counts_duplicates */
} d2k_syn_basis;

typedef struct {
    const char   *name;        /* имя примитива в плане и в трассе */
    d2k_syn_op    op;
    d2k_syn_basis basis;       /* чем правило оправдано */
    d2k_pval      requires;    /* какое значение свойства делает правило применимым */
    int           needs_param; /* 1 — параметр обязан быть вычислен замером */
    const char   *param_name;  /* имя параметра (для плана и журнала) */
} d2k_syn_rule;

/* Таблица правил ДАННЫМИ. Порядок — приоритет: первое сработавшее остаётся
 * первым шагом плана. */
extern const d2k_syn_rule d2k_syn_rules[];
extern const size_t      d2k_syn_rule_count;

typedef struct {
    const d2k_syn_rule *rule;
    int  value;       /* вычисленный параметр (точка разреза, TTL, размер) */
    int  from_measure;/* 1 — значение выведено из замера */
} d2k_syn_step;

typedef struct {
    d2k_syn_step steps[D2K_SYN_MAX_STEPS];
    size_t       n;
    char         why[D2K_SYN_WHY]; /* чем собран план, для журнала: без этого
                                      вердикт не связать с замером (ТЗ: один
                                      plan hash опыт не идентифицирует) */
} d2k_syn_plan;

/* Вход синтеза: измеренный вектор коробки и то, что известно о байтах.
 * len/hello_len нужны, чтобы вычислять параметры по форме, а не по константам. */
typedef struct {
    const d2k_props *box;
    size_t           bytes_len;      /* длина приветствия/датаграммы клиента */
    size_t           signature_off;  /* где начинается сигнатура, если известна */
    int              transport;      /* 6 | 17 */
} d2k_syn_in;

/* Собрать план. Возврат: 0 — план собран (out->n > 0), <0 — опоры нет ни для
 * одного правила, и тогда out->why говорит, чего именно не хватает.
 * Параметр, который нельзя вычислить, правило НЕ выбрасывает молча: шаг не
 * добавляется, а причина называется в why. */
int d2k_syn_compose(const d2k_syn_in *in, d2k_syn_plan *out);

/* Значение свойства по опоре: для тестов и для трассы. Возвращает D2K_P_UNKNOWN,
 * если вектора нет или опора не названа. */
d2k_pval d2k_syn_basis_value(const d2k_props *box, d2k_syn_basis basis);

#endif /* D2K_SYNTH_H */
