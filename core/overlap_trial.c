/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* overlap_trial.c — сравнение трёх прогонов. */
/* Объявление nanosleep зависит от выбранного стандарта: без этого при строгом
   -std=c99 на musl сборка с -Werror падает. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

#include "d2k_overlap_trial.h"
#include "d2k_wireplan.h"
#include "d2k_tcpreplay.h"

static const char *name(int rc) {
    return rc < 0 ? "не состоялся" : rc ? "успех" : "нет";
}

d2k_trial_res d2k_overlap_trial(d2k_trial_run_fn single,
                                d2k_trial_run_fn same_twice,
                                d2k_trial_run_fn diff_twice,
                                void *ctx, char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!single || !same_twice || !diff_twice) {
        if (why && whycap) { snprintf(why, whycap, "опыт не состоялся: нет прогонов"); }
        return D2K_TRIAL_NO_DATA;
    }
    const int a = single(ctx);
    const int b = same_twice(ctx);
    const int c = diff_twice(ctx);

    /* Любой несостоявшийся прогон делает сравнение бессмысленным: разница
       между «нет успеха» и «прогон не шёл» — это не измерение. */
    if (a < 0 || b < 0 || c < 0) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "недостаточно данных: прогоны %s/%s/%s (один раз/дважды "
                     "одинаково/дважды разное)", name(a), name(b), name(c));
        }
        return D2K_TRIAL_NO_DATA;
    }
    /* Контроль обязан вести себя как исходная точка. Если повтор с одинаковым
       содержимым сам по себе меняет успех, различие содержимого тут ни при чём —
       и приписывать ему эффект нельзя. */
    if (b != a) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "недостаточно данных: повтор с одинаковым содержимым уже "
                     "меняет успех (%s против %s)", name(b), name(a));
        }
        return D2K_TRIAL_NO_DATA;
    }
    if (c == b) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "различие содержимого не изменило успех (%s в обоих прогонах) — "
                     "подстановка в таком виде не даёт ничего", name(c));
        }
        return D2K_TRIAL_UNCHANGED;
    }
    if (c > b) {
        if (why && whycap) {
            snprintf(why, whycap,
                     "различие содержимого дало успех там, где без него его не было "
                     "(%s против %s) — есть предмет для примитива", name(c), name(b));
        }
        return D2K_TRIAL_CHANGED;
    }
    if (why && whycap) {
        snprintf(why, whycap,
                 "различие содержимого ухудшило исход (%s против %s)", name(c), name(b));
    }
    return D2K_TRIAL_HURT;
}

int d2k_trial_build(const uint8_t *stream, size_t stream_len, size_t off, size_t len,
                    const uint8_t *decoy, size_t decoy_len,
                    d2k_trial_programs *out, char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!out || !decoy || !stream) {
        if (why && whycap) { snprintf(why, whycap, "программы опыта не собраны: нет данных"); }
        return -1;
    }
    /* Пустой участок — законный контроль: прибор ничего не подменяет, и поток
       уходит как есть. Три программы тогда совпадают, и опыт не может сказать
       ничего о различии содержимого — но он обязан поднимать соединение. */
    if (off + len > stream_len) {
        if (why && whycap) { snprintf(why, whycap, "участок выходит за снятые байты"); }
        return -1;
    }
    if (decoy_len != len) {
        if (why && whycap) {
            snprintf(why, whycap, "подстановка %zu байт при участке %zu — длины разойдутся",
                     decoy_len, len);
        }
        return -1;
    }
    if (stream_len > UINT16_MAX || off > UINT16_MAX) {
        if (why && whycap) { snprintf(why, whycap, "поток не помещается в программу"); }
        return -1;
    }
    d2k_wire_reset(&out->once, "опыт: один раз");
    d2k_wire_reset(&out->same, "опыт: дважды, содержимое одинаково");
    d2k_wire_reset(&out->differ, "опыт: дважды, содержимое разное");

    /* Общая часть всех трёх программ: срез до участка и срез после участка.
       Одинакова до последнего байта — иначе разница успеха не будет следствием
       различия содержимого. */
    /* ГРАНИЦА МЕЖДУ КУСКАМИ — КОНЕЦ УЧАСТКА, А НЕ НАЧАЛО. Тогда литерал с
       прежним сдвигом встаёт ровно на уже отправленные номера участка: конец
       видит ПОВТОР того, что у него уже есть, а не новые байты впереди. Иначе
       подмена уходит в чужие позиции, конец её не видит, и опыт ничего не
       проверяет. */
    const size_t cut = off + len;
    if (cut > 0) {
        if (d2k_wire_stream(&out->once, 0, (uint16_t)cut, 0) ||
            d2k_wire_stream(&out->same, 0, (uint16_t)cut, 0) ||
            d2k_wire_stream(&out->differ, 0, (uint16_t)cut, 0)) {
            if (why && whycap) { snprintf(why, whycap, "срез до участка не собран"); }
            return -1;
        }
    }
    /* Контроль: то же самое содержимое, что лежит в потоке на участке. Берётся
       байтами самого потока — это и есть «одинаково». */
    /* Контроль берёт БАЙТЫ САМОГО ПОТОКА на участке: только так «одинаково»
       значит «то же содержимое», а не «какие-то байты той же длины». */
    if (len && d2k_wire_literal(&out->same, stream + off, (uint16_t)len, 0)) {
        if (why && whycap) { snprintf(why, whycap, "контрольный литерал не собран"); }
        return -1;
    }
    if (len && d2k_wire_literal(&out->differ, decoy, (uint16_t)decoy_len, 0)) {
        if (why && whycap) { snprintf(why, whycap, "подстановка не собрана"); }
        return -1;
    }
    if (cut < stream_len &&
        (d2k_wire_stream(&out->same, (int32_t)cut, (uint16_t)(stream_len - cut), 0) ||
         d2k_wire_stream(&out->differ, (int32_t)cut, (uint16_t)(stream_len - cut), 0) ||
         d2k_wire_stream(&out->once, (int32_t)cut, (uint16_t)(stream_len - cut), 0))) {
        if (why && whycap) { snprintf(why, whycap, "срез после участка не собран"); }
        return -1;
    }
    return 0;
}

/* ТРИ ПРОГОНА НА ОДНОМ ПУТИ. Программы различаются только содержимым участка
   (это проверено для сборщика), поэтому и исход принадлежит этому различию. */
struct wire_ctx {
    const d2k_trial_wire_opt *o;
    const d2k_wire_program *p;
};

enum {
    RC_NOTRUN = -1,     /* прогон не состоялся: отмена, ошибка прибора */
    RC_NOCONN = 0,      /* соединение не поднялось: тайм-аут или отказ */
    RC_NOREPLY = 1,     /* данные ушли, ответа нет */
    RC_NOHANDSHAKE = 2, /* ответ есть, но рукопожатия в нём нет */
    RC_TLS = 3          /* разобрано рукопожатие */
};

static int run_program(const d2k_wire_program *p, const d2k_trial_wire_opt *o) {
    d2k_tcpreplay_opt t;
    memset(&t, 0, sizeof t);
    t.ip = o->ip;
    t.port = o->port;
    t.family = o->family;
    t.program = p;
    t.stream = o->hello;
    t.stream_len = o->hello_len;
    t.mark = o->mark;
    t.wait_ms = o->wait_ms;
    t.stop = o->stop;
    t.raw = o->raw;
    const d2k_tcpreplay_res r = d2k_tcpreplay(&t);
    /* Ответ — успех; тишина — неуспех; всё остальное (не отправлено, не
       наблюдали) — прогон не состоялся, и это не «нет». */
    /* Успех — пришёл ответ TLS, а не просто байты: иначе «коробка ответила и
       оборвала рукопожатие» выглядит как успех. */
    if (getenv("D2K_TRACE")) {
        fprintf(stderr, "  прогон: статус=%d ошибка=%d отправлено=%u ответов=%u байт=%zu tls=%d %uмс\n",
                (int)r.status, r.err, r.sent, r.replies, r.reply_bytes, r.tls, r.elapsed_ms);
    }
    /* Классы раздельные: «соединение не поднялось», «ответ без рукопожатия» и
       «ответ с рукопожатием» — разные вещи, и сводить их в один ноль значит
       делать вывод из разного. */
    if (r.status == D2K_TCPREPLAY_ANSWERED) { return r.tls ? RC_TLS : RC_NOHANDSHAKE; }
    if (r.status == D2K_TCPREPLAY_SILENT) { return RC_NOREPLY; }
    if (r.status == D2K_TCPREPLAY_NOSEND) { return RC_NOCONN; }
    return RC_NOTRUN;
}

d2k_trial_res d2k_trial_wire(const d2k_trial_wire_opt *o, char *why, size_t whycap) {
    if (why && whycap) { why[0] = '\0'; }
    if (!o || !o->ip || !o->port || !o->hello || !o->hello_len || !o->decoy) {
        if (why && whycap) { snprintf(why, whycap, "опыт не состоялся: нет адреса или байтов"); }
        return D2K_TRIAL_NO_DATA;
    }
    d2k_trial_programs t;
    char build_why[192];
    if (d2k_trial_build(o->hello, o->hello_len, o->name_off, o->name_len,
                        o->decoy, o->name_len, &t, build_why, sizeof build_why) != 0) {
        if (why && whycap) {
            snprintf(why, whycap, "опыт не состоялся: %s", build_why);
        }
        return D2K_TRIAL_NO_DATA;
    }
    /* БЛОКИ С ПЕРЕМЕШАННЫМ ПОРЯДКОМ: позиция прогона перестаёт совпадать с
       содержимым, а реакция конца на серию соединений видна как неустойчивость,
       а не как свойство содержимого. */
    const char *bg = getenv("D2K_TRIAL_BLOCKS");
    const unsigned blocks = bg ? (unsigned)atoi(bg) : 3u;
    const char *gg = getenv("D2K_TRIAL_GAP_MS");
    const unsigned gap = gg ? (unsigned)atoi(gg) : 800u;
    /* 0 — не состоялся, 1 — нет соединения, 2 — нет ответа, 3 — ответ без
       рукопожатия, 4 — рукопожатие. */
    unsigned cnt[3][5];
    memset(cnt, 0, sizeof cnt);
    const d2k_wire_program *arms[3] = { &t.once, &t.same, &t.differ };
    static const char *arm_name[3] = { "как есть", "дважды то же", "дважды другое" };
    srand((unsigned)(getenv("D2K_TRIAL_SEED") ? atoi(getenv("D2K_TRIAL_SEED")) : 1));
    unsigned order[3] = { 0, 1, 2 };
    for (unsigned blk = 0; blk < blocks; blk++) {
        /* Перемешивание Фишера — Йетса: каждая перестановка равновероятна. */
        for (unsigned i = 2; i > 0; i--) {
            const unsigned j = (unsigned)(rand() % (int)(i + 1));
            const unsigned tmp = order[i]; order[i] = order[j]; order[j] = tmp;
        }
        if (getenv("D2K_TRACE")) {
            fprintf(stderr, "блок %u: порядок %s, %s, %s\n", blk + 1,
                    arm_name[order[0]], arm_name[order[1]], arm_name[order[2]]);
        }
        for (unsigned i = 0; i < 3; i++) {
            const unsigned arm = order[i];
            if (o->stop && *o->stop) { return D2K_TRIAL_NO_DATA; }
            const int rc = run_program(arms[arm], o);
            cnt[arm][(unsigned)(rc + 1)]++;
            if (getenv("D2K_TRACE")) {
                fprintf(stderr, "  %s -> %s\n", arm_name[arm],
                        rc == RC_TLS ? "рукопожатие"
                        : rc == RC_NOHANDSHAKE ? "ответ без рукопожатия"
                        : rc == RC_NOREPLY ? "нет ответа"
                        : rc == RC_NOCONN ? "нет соединения" : "не состоялся");
            }
            if (gap) {
                struct timespec ts = { (time_t)(gap / 1000u), (long)(gap % 1000u) * 1000000L };
                nanosleep(&ts, NULL);
            }
        }
    }
    const unsigned once_tls = cnt[0][RC_TLS + 1], same_tls = cnt[1][RC_TLS + 1], diff_tls = cnt[2][RC_TLS + 1];
    /* Соединение поднялось — это не только рукопожатие: считаем и ответы без
       него, иначе «цель не пускает вообще» не отличить от «цель молчит». */
    const unsigned once_conn = blocks - cnt[0][RC_NOCONN + 1] - cnt[0][RC_NOTRUN + 1];
    if (why && whycap) {
        snprintf(why, whycap,
                 "блоков %u: рукопожатий как есть %u, дважды то же %u, дважды другое %u"
                 " (соединений в исходном %u из %u)",
                 blocks, once_tls, same_tls, diff_tls, once_conn, blocks);
    }
    if (once_tls != blocks) { return D2K_TRIAL_NO_DATA; }
    if (same_tls != blocks) { return D2K_TRIAL_NO_DATA; }
    if (diff_tls == blocks) { return D2K_TRIAL_UNCHANGED; }
    if (diff_tls == 0) { return D2K_TRIAL_HURT; }
    return D2K_TRIAL_NO_DATA;
}
