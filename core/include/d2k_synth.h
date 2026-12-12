/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* d2k_synth.h — СИНТЕЗ ПЛАНА ИЗ ЗАМЕРА, А НЕ ВЫБОР ИЗ ЗАГОТОВОК.
 *
 * ЗАЧЕМ. До сих пор каждый новый класс трафика требовал своей ветки кода. Задача
 * владельца (12.12.2026): движок сам собирает план для любого класса по замеру,
 * чтобы issues не правились по одному.
 *
 * НА ЧЁМ СТОИТ. Опора правила — ИЗМЕРЕННЫЙ вектор коробки d2k_box_props
 * (core/include/d2k_boxprops.h): тот самый, что измеритель пишет в каталог и
 * сливает при повторной проверке. Своей второй модели у синтеза нет и быть не
 * может: иначе решение принималось бы по копии знания, а не по знанию.
 *
 * ЧТО ДАЁТ КАЖДОЕ ПРАВИЛО. Разрешение применить приём (измеренное «нет» —
 * значит коробка этого не делает) и, где приём параметрический, ЧИСЛО из того же
 * замера: порог пересборки (reasm_boundary) и расстояние до коробки (hops).
 * Число, придуманное в коде, — это константа из таблицы, то есть перебор.
 *
 * ЧЕГО ЭТО НЕ ДЕЛАЕТ. Не перебирает варианты, не держит списка «работающих
 * приёмов» и не срабатывает по «не измерено» (§2.4: «не измерено» не
 * подделывается ни «да», ни «нет»).
 */
#ifndef D2K_SYNTH_H
#define D2K_SYNTH_H

#include <stddef.h>

#include "d2k_boxprops.h"

#define D2K_SYN_MAX_STEPS 10
#define D2K_SYN_WHY 512

/* Примитивы, у которых есть исполнитель в движке
 * (docs/synthesis-primitives.md). Примитив без исполнителя в таблицу не
 * попадает: синтез обязан собрать план, который датапат применит. */
typedef enum {
    D2K_SYN_OP_NONE = 0,
    D2K_SYN_OP_SPLIT,        /* разрез в вычисленной точке */
    D2K_SYN_OP_REORDER,      /* сегменты не по порядку */
    D2K_SYN_OP_GARBAGE,      /* мусор поверх диапазона */
    D2K_SYN_OP_OVERLAP,      /* перезапись вида перекрытием слева */
    D2K_SYN_OP_DUPLICATE,    /* навязать копией */
    D2K_SYN_OP_SYNDATA,      /* сигнатура в SYN */
    D2K_SYN_OP_OOB,          /* байт вне полосы (URG) */
    D2K_SYN_OP_MD5OPT,       /* подпись/опция TCP, которой у клиента нет */
    D2K_SYN_OP_FAKETTL       /* подделка с малым TTL = расстоянию до коробки */
} d2k_syn_op;

/* Опора правила — ПОЛЕ измеренного вектора d2k_box_props. */
typedef enum {
    D2K_SYN_BASIS_NONE = 0,
    D2K_SYN_BASIS_REASSEMBLES,    /* reassembles */
    D2K_SYN_BASIS_REORDER,        /* tolerates_reorder */
    D2K_SYN_BASIS_LEFT_OVERLAP,   /* tolerates_left_overlap */
    D2K_SYN_BASIS_CHECKSUM,       /* validates_checksum */
    D2K_SYN_BASIS_L7,             /* parses_l7 */
    D2K_SYN_BASIS_DUPLICATES,     /* counts_duplicates */
    D2K_SYN_BASIS_SYN,            /* inspects_syn */
    D2K_SYN_BASIS_URGENT,         /* handles_urgent */
    D2K_SYN_BASIS_MD5,            /* validates_md5 */
    D2K_SYN_BASIS_HOPS            /* hops — величина, не признак */
} d2k_syn_basis;

/* Откуда берётся параметр. Число берётся ТОЛЬКО из замера; если замера нет,
 * шаг не добавляется. */
typedef enum {
    D2K_SYN_PARAM_NONE = 0,
    D2K_SYN_PARAM_REASM_BOUNDARY, /* reasm_boundary: измеренный порог пересборки */
    D2K_SYN_PARAM_HOPS,           /* hops: расстояние до коробки */
    D2K_SYN_PARAM_FORM_CUT        /* середина остатка за сигнатурой в байтах клиента */
} d2k_syn_param;

typedef struct {
    const char    *name;      /* имя примитива в плане и в трассе */
    d2k_syn_op     op;
    d2k_syn_basis  basis;     /* чем правило оправдано */
    int            requires;  /* D2K_PROP_YES / D2K_PROP_NO: какое значение
                                 свойства делает приём допустимым */
    d2k_syn_param  param;     /* чем правило параметризуется */
    const char    *param_name;
} d2k_syn_rule;

/* Таблица правил ДАННЫМИ. Порядок — приоритет. */
extern const d2k_syn_rule d2k_syn_rules[];
extern const size_t      d2k_syn_rule_count;

typedef struct {
    const d2k_syn_rule *rule;
    int  value;       /* вычисленный параметр (0 — приём без параметра) */
    int  from_measure;/* 1 — значение взято из замера */
} d2k_syn_step;

typedef struct {
    d2k_syn_step steps[D2K_SYN_MAX_STEPS];
    size_t       n;
    char         why[D2K_SYN_WHY]; /* чем собран план: без этого вердикт не
                                      связать с замером */
} d2k_syn_plan;

/* Вход синтеза: измеренный вектор и форма байтов клиента. */
typedef struct {
    const d2k_box_props *box;
    size_t               bytes_len;     /* длина приветствия/датаграммы */
    size_t               signature_off; /* где начинается сигнатура, если известна */
    size_t               payload_start_off; /* смещение начала полезной нагрузки в
                                               снятых байтах: якорь payload_start
                                               исполнителя (plantlv.c) считается от
                                               него; ноль — не известно */
    int                  transport;     /* 6 | 17 */
} d2k_syn_in;

/* Собрать план. 0 — план собран (out->n > 0); <0 — опоры нет ни для одного
 * правила, и out->why говорит, чего именно не хватает. */
int d2k_syn_compose(const d2k_syn_in *in, d2k_syn_plan *out);

/* Значение поля вектора по опоре; D2K_PROP_UNKNOWN, если опоры нет. */
int d2k_syn_basis_value(const d2k_box_props *box, d2k_syn_basis basis);

/* ПЕРЕВОД ПЛАНА В ТЕКСТ ДЛЯ ИСПОЛНИТЕЛЯ (plantlv.c).
 *
 * Синтез обязан выдать НЕ описание намерения, а план, который датапат
 * применит. Пока у приёма нет точной формы текста (нужен якорь и смещение,
 * которых у синтеза нет), план не выдаётся ВОВСЕ: Half-emitted план опаснее
 * отсутствующего — он выглядит рабочим.
 *
 * Геометрия разреза берётся из ЗАМЕРА: порог пересборки (reasm_boundary) —
 * первая позиция, которая уже не проходит (двоичный поиск дерева,
 * detect/classify.c). Рабочая точка — на байт левее порога: bisection доказал,
 * что она проходит. Абсолютную позицию переводим в смещение от якоря
 * payload_start вычитанием измеренного начала нагрузки — это ПЕРЕВОД, а не
 * константа.
 *
 * Возврат: 0 — текст собран; <0 — приём без формы или геометрия не измерена,
 * причина в err. */
int d2k_syn_emit(const d2k_syn_in *in, const d2k_syn_plan *plan,
                 char *buf, size_t cap, char *err, size_t errcap);

#endif /* D2K_SYNTH_H */
