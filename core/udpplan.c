/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* One UDP hypothesis compiler, used by measurement and stored plans. */
#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include "d2k_compose.h"
#include "d2k_quic_arms.h"
#include "d2k_quicprobe.h"
#include "d2k_voice.h"

static int append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap - *pos) {
        return -1;
    }
    *pos += (size_t)n;
    return 0;
}

/* Общая шапка любого плана этого файла: во всех шести Schema=1, MinExec=1
 * (plan.SchemaCurrent, properties.go), а plan.ID у Go-стороны здесь везде
 * нулевой — ни один из шести конструкторов (overlapPlan..everythingPlan) не
 * заполняет поле ID, каталожный идентификатор ("plan-XXXXXXXX") считается
 * ПОЗЖЕ и ОТДЕЛЬНО хэшем текста (planID(text) в properties.go), а не хранится
 * в самом тексте плана. */
static int emit_header_proto(char *buf, size_t cap, size_t *pos, const char *proto) {
    static const char zero32[] = "00000000000000000000000000000000000000";
    if (append_fmt(buf, cap, pos, "d2k-plan 1 1\n") != 0) { return -1; }
    if (append_fmt(buf, cap, pos, "id %.32s\n", zero32) != 0) { return -1; }
    if (append_fmt(buf, cap, pos, "proto %s\n", proto) != 0) { return -1; }
    return 0;
}

static int append_hex(char *buf, size_t cap, size_t *pos,
                       const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (append_fmt(buf, cap, pos, "%02x", b[i]) != 0) { return -1; }
    }
    return 0;
}

/* Exactly the independent questions. Combining positive answers requires
 * another measured question; the compiler never invents their product. */
#define QUIC_JUNK_LEN 16u
#define QUIC_JUNK_REPEATS 1u
#define QUIC_UDPLEN_INCREMENT D2K_QUIC_LENGTH_INCREMENT

static int quic_arm_found(const d2k_quic_arm *a) {
    return a && (a->kind == D2K_QA_BLOB || a->kind == D2K_QA_COPIES ||
                 a->kind == D2K_QA_TTL || a->kind == D2K_QA_FRAG ||
                 a->kind == D2K_QA_SPLIT || a->kind == D2K_QA_UDPLEN);
}

/* Задача 40: разрез ClientHello на два кадра CRYPTO внутри того же Initial —
   ответ вопроса стратегии, исполнитель 10 (quicsplit 1). Одно действие: ни
   приманок, ни «длины» — с ними сочетание не мерили. */
static int quic_split_plan_text(char *buf, size_t cap, int form) {
    size_t pos = 0;
    if (form != 1 && form != 2) { return -1; }
    return append_fmt(buf, cap, &pos,
                      "d2k-plan 1 %d\nid 00000000000000000000000000000000\n"
                      "proto udp quic\nquicsplit %d\norder forward\n",
                      form == 2 ? 24 : 10, form);
}

/* Один сборщик QUIC-плана на оба входа (плечо askArms и свойства вопросника)
   — та же склейка, что у compose донора, а не два похожих сборщика.
   arm == NULL — плеча нет; junk/udplen — подтверждённые свойства. */
static int quic_plan_text(const d2k_quic_arm *arm, const uint8_t *blob, size_t blen,
                          int junk, unsigned udplen, char *buf, size_t cap) {
    static const uint8_t junk_bytes[QUIC_JUNK_LEN];
    unsigned repeats = 1;
    int ttl = 0, frag = 0, has_fake = 0;
    const uint8_t *fake = NULL;
    size_t flen = 0;

    if (arm) {
        switch (arm->kind) {
        case D2K_QA_SPLIT:
            if(!arm->original || arm->frag_kind || arm->ttl) return -1;
            break;
        case D2K_QA_BLOB:   break;
        case D2K_QA_COPIES:
            if (arm->copies <= 0 || arm->copies > 255) { return -1; }
            repeats = (unsigned)arm->copies;
            break;
        case D2K_QA_TTL:
            if (arm->ttl <= 0 || arm->ttl > 255) { return -1; }
            ttl = arm->ttl;
            break;
        case D2K_QA_FRAG:
            if (!arm->original || arm->len || blen || !arm->frag_kind) return -1;
            break;
        default:
            return -1;
        }
        /* Original compose combines fake and fragment; no invented fake for a
           fragment-only result. Survival on the neutral control is mandatory. */
        frag = arm->frag_kind;
        has_fake = arm->kind != D2K_QA_FRAG;
        if (frag && (!arm->original || frag < 1 || frag > 4 ||
                     arm->frag_survives != D2K_PROP_YES)) return -1;
        if (arm->original) {
            if (has_fake && (arm->copies <= 0 || arm->copies > 255 ||
                arm->len == 0 || arm->len > sizeof arm->bytes || !blob ||
                blen != arm->len || memcmp(blob, arm->bytes, blen) != 0)) return -1;
            repeats = (unsigned)arm->copies;
        }
        if (has_fake && (!blob || blen == 0)) { return -1; }
        if (has_fake) { fake = blob; flen = blen; }
    }
    /* switch донора (questions.go:301-320): фальшивка плеча, а если её нет —
       мусор. Фрагментация от этого не зависит и склеивается с любым. */
    if (!has_fake && junk) {
        has_fake = 1;
        fake = junk_bytes;
        flen = sizeof junk_bytes;
        repeats = QUIC_JUNK_REPEATS;
        ttl = 0;
    }
    /* ФРАГМЕНТАЦИЯ ГАСИТ ДЛИНУ. У донора строка идёт
       `fake … send:ipfrag … drop udplen:increment=100`: send уже выпустил
       фрагменты НЕизменённой датаграммы, drop снял оригинал, и udplen правит
       пакет, которого на проводе не будет — DROP в zapret липкий
       (nfq2/desync.c, verdict_aggregate: MODIFY после DROP остаётся DROP).
       План описывает провод, поэтому длины в нём нет. */
    if (frag) { udplen = 0; }
    if (!has_fake && !frag && !udplen) { return -1; }

    size_t pos = 0;
    if (arm && arm->kind==D2K_QA_SPLIT) {
        if(append_fmt(buf,cap,&pos,"d2k-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\nquicsplit 1\n")!=0) return -1;
    } else if (frag) {
        if (append_fmt(buf,cap,&pos,"d2k-plan 1 7\nid 00000000000000000000000000000000\n"
                                   "proto udp quic\nipfrag %d\n",frag)!=0) return -1;
    } else if (udplen) {
        /* minexec=9: старый исполнитель записи udplen не знает и откажет
           громко, а не выпустит датаграмму без удлинения. */
        if (append_fmt(buf, cap, &pos, "d2k-plan 1 9\nid 00000000000000000000000000000000\n"
                                       "proto udp quic\n") != 0) return -1;
    } else if (emit_header_proto(buf, cap, &pos, "udp quic") != 0) { return -1; }
    if (has_fake) {
        if (append_fmt(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
        if (append_hex(buf, cap, &pos, fake, flen) != 0) { return -1; }
        if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
        if (ttl) {
            if (append_fmt(buf, cap, &pos, "poison 1 ttl=%d\n", ttl) != 0) { return -1; }
        } else {
            if (append_fmt(buf, cap, &pos, "poison 1\n") != 0) { return -1; }
        }
        /* place=before и никакого «между»: между чем? Кусков у датаграммы нет.
           gap_us нулевой — паузы МЕЖДУ копиями донор не задаёт. У оригинального
           askArms нет дополнительной паузы перед правдой; pace только legacy. */
        if (append_fmt(buf, cap, &pos,
                       "fake payload=1 poison=1 repeats=%u gap_us=0 place=before\n",
                       repeats) != 0) {
            return -1;
        }
    }
    if (udplen) {
        /* The length question executes this same append action after the
           fresh Initial has been built; bytes inside the packet are intact. */
        if (append_fmt(buf, cap, &pos, "udplen %u\n", udplen) != 0) { return -1; }
    }
    if (append_fmt(buf, cap, &pos, "order forward\n") != 0) { return -1; }
    if (arm && !arm->original &&
        append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_SETTLE_US) != 0) {
        return -1;
    }
    return 0;
}

int d2k_quic_arm_plan(const d2k_quic_arm *arm, const uint8_t *blob, size_t blen,
                      char *buf, size_t cap) {
    if (!arm || !arm->original || !buf || cap == 0 || !quic_arm_found(arm)) { return -1; }
    if(arm->kind==D2K_QA_UDPLEN) {
        if(arm->udplen!=D2K_QUIC_LENGTH_INCREMENT || arm->len || blen ||
           arm->ttl || arm->frag_kind || arm->copies)return -1;
        return quic_plan_text(NULL,NULL,0,0,arm->udplen,buf,cap);
    }
    if(arm->udplen)return -1;
    if (arm->kind == D2K_QA_SPLIT && !arm->len) {
        return arm->original && !blen ? quic_split_plan_text(buf, cap, 1) : -1;
    }
    return quic_plan_text(arm, blob, blen, 0, 0, buf, cap);
}

int d2k_quic_compose_plan(const d2k_quic_arm *arm, const d2k_quic_props *p,
                          char *buf, size_t cap) {
    if (!p || !buf || cap == 0) { return -1; }
    if(arm && arm->udplen && arm->kind!=D2K_QA_UDPLEN)return -1;
    /* Метки опытов не подтверждены — верить нельзя ни плечу, ни свойствам
       того же прогона. */
    if (arm && arm->kind == D2K_QA_FLAKY) { return -1; }
    if (arm && arm->kind == D2K_QA_SPLIT && !arm->len) {
        return arm->original && arm->len == 0 ? quic_split_plan_text(buf, cap, 1) : -1;
    }
    const d2k_quic_arm *use = quic_arm_found(arm) ? arm : NULL;
    if(use)return d2k_quic_arm_plan(use,use->len?use->bytes:NULL,use->len,buf,cap);
    int junk=p->junk_ahead==D2K_PROP_YES;
    /* Only an unconfirmed candidate. Never combine independent successes.
       A measured, executable arm and the existing properties take priority. */
    if (!junk && p->longer != D2K_PROP_YES && arm && arm->original &&
        arm->kind == D2K_QA_NOT_FOUND && !arm->incomplete &&
        (p->split_datagrams == D2K_PROP_YES || p->low_source_port == D2K_PROP_YES)) {
        d2k_quic_actions actions = {0};
        d2k_quic_action one = {.kind = p->split_datagrams == D2K_PROP_YES
            ? D2K_QACT_SPLIT_DATAGRAMS : D2K_QACT_LOWPORT};
        if (d2k_quic_actions_push(&actions,&one)) return -1;
        return d2k_quic_actions_plan(&actions,buf,cap);
    }
    return quic_plan_text(NULL,NULL,0,junk,
        !junk && p->longer==D2K_PROP_YES?QUIC_UDPLEN_INCREMENT:0,buf,cap);
}

int d2k_quic_delay_plan(char *buf, size_t cap) {
    if (!buf || cap == 0) { return -1; }
    size_t pos = 0;
    /* minexec=6: выдержку перед единственной посылкой старый исполнитель не
       знает и молча выпустил бы её без паузы (см. d2k_plan.h). */
    if (append_fmt(buf, cap, &pos,
                   "d2k-plan 1 6\nid 00000000000000000000000000000000\n"
                   "proto udp quic\ndelay %u\n",
                   (unsigned)D2K_QUIC_DELAY_US) != 0) {
        return -1;
    }
    return 0;
}

int d2k_voice_arm_plan(const uint8_t *decoy, size_t dlen, unsigned copies,
                       char *buf, size_t cap) {
    if (!decoy || dlen == 0 || !buf || cap == 0 || copies == 0 || copies > 32) { return -1; }
    size_t pos = 0;
    if (emit_header_proto(buf, cap, &pos, "udp voice") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
    if (append_hex(buf, cap, &pos, decoy, dlen) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "\npoison 1\n") != 0) { return -1; }
    /* Та же фигура, что у плеча QUIC: перед правдой, без паузы между
       копиями, выдержка перед правдой — pace. */
    if (append_fmt(buf, cap, &pos,
                   "fake payload=1 poison=1 repeats=%u gap_us=0 place=before\n",
                   copies) != 0) {
        return -1;
    }
    if (append_fmt(buf, cap, &pos, "order forward\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_SETTLE_US) != 0) {
        return -1;
    }
    return 0;
}

int d2k_voice_plan(const uint8_t *decoy, size_t dlen, char *buf, size_t cap) {
    return d2k_voice_arm_plan(decoy, dlen, D2K_VOICE_DECOY_REPEATS, buf, cap);
}


#include "d2k_udpruntime.h"

void d2k_quic_actions_clear(d2k_quic_actions *a) {
    if (!a) { return; }
    memset(a, 0, sizeof *a);
}

int d2k_quic_actions_push(d2k_quic_actions *a, const d2k_quic_action *act) {
    if (!a || !act || a->n >= D2K_QUIC_ACTIONS_MAX) { return -1; }
    a->v[a->n++] = *act;
    return 0;
}

int d2k_quic_actions_from_question(const d2k_quic_arm_question *q,
                                   d2k_quic_actions *out) {
    if (!q || !out) { return -1; }
    d2k_quic_actions_clear(out);
    if (q->blob_len > sizeof ((d2k_quic_arm *)0)->bytes ||
        (q->blob_len && !q->blob) || q->copies < 0 || q->copies > 255 ||
        q->ttl < 0 || q->ttl > 255 || (q->frag && (q->split || q->blob_len)) ||
        q->split < 0 || q->split > 2) {
        return -1;
    }
    if (q->udplen) {
        if (q->udplen != D2K_QUIC_LENGTH_INCREMENT || q->blob_len || q->split ||
            q->ttl || q->frag || q->control || q->benign || q->copies > 1) {
            return -1;
        }
        d2k_quic_action a = {.kind = D2K_QACT_UDPLEN, .udplen = (uint16_t)q->udplen};
        return d2k_quic_actions_push(out, &a);
    }
    if (q->split == 2) {
        if (q->blob_len || q->ttl || q->frag || q->control || q->benign || q->copies > 1) {
            return -1;
        }
        d2k_quic_action a = {.kind = D2K_QACT_SPLIT_DATAGRAMS};
        return d2k_quic_actions_push(out, &a);
    }
    if (q->frag) {
        if (q->ttl || q->benign || q->copies > 1) { return -1; }
        d2k_quic_action a = {.kind = D2K_QACT_IPFRAG, .frag = (uint8_t)q->frag};
        return d2k_quic_actions_push(out, &a);
    }
    int copies = q->copies > 0 ? q->copies : 1;
    if (q->blob_len) {
        d2k_quic_action f = {.kind = D2K_QACT_FAKE, .copies = (uint8_t)copies,
            .ttl = (uint8_t)q->ttl, .blob = q->blob, .blob_len = q->blob_len,
            .gap_us = 0, .place = 0};
        if (d2k_quic_actions_push(out, &f) != 0) { return -1; }
    } else if (q->ttl) {
        return -1;
    }
    if (q->split == 1) {
        d2k_quic_action s = {.kind = D2K_QACT_SPLIT_CRYPTO};
        if (d2k_quic_actions_push(out, &s) != 0) { return -1; }
    }
    if (out->n == 0 && q->control) {
        /* control/benign без действия не меняют пакет; план-заголовок
           выражает это без потери параметров. */
    }
    return 0;
}

int d2k_quic_actions_plan(const d2k_quic_actions *a, char *text, size_t cap) {
    if (!a || !text || cap == 0 || a->n > D2K_QUIC_ACTIONS_MAX) { return -1; }
    size_t fake = 0, sc = 0, sd = 0, ul = 0, ipf = 0, lp = 0;
    int minexec = 1;
    const d2k_quic_action *f = NULL, *sp = NULL, *le = NULL, *fr = NULL;
    for (size_t i = 0; i < a->n; i++) {
        const d2k_quic_action *x = &a->v[i];
        if (i == 0 && x->kind != D2K_QACT_LOWPORT && x->kind != D2K_QACT_FAKE &&
            x->kind != D2K_QACT_SPLIT_CRYPTO && x->kind != D2K_QACT_SPLIT_DATAGRAMS &&
            x->kind != D2K_QACT_UDPLEN && x->kind != D2K_QACT_IPFRAG) {
            return -1;
        }
        switch (x->kind) {
        case D2K_QACT_LOWPORT:
            if (i != 0 || ++lp > 1) { return -1; }
            if (minexec < 25) { minexec = 25; }
            break;
        case D2K_QACT_FAKE:
            if (++fake > 1 || i != (lp ? 1u : 0u)) { return -1; }
            if (!x->blob || x->blob_len == 0 ||
                x->blob_len > sizeof ((d2k_quic_arm *)0)->bytes ||
                x->copies == 0 || x->ttl > 255 || x->gap_us != 0 || x->place != 0) {
                return -1;
            }
            f = x;
            break;
        case D2K_QACT_SPLIT_CRYPTO:
            if (++sc > 1 || x->blob_len || x->copies || x->ttl || x->frag ||
                x->udplen) { return -1; }
            /* сплит идёт после приманки, до полезной нагрузки */
            if (i != (lp ? 1u : 0u) + fake) { return -1; }
            if (minexec < 10) { minexec = 10; }
            sp = x;
            break;
        case D2K_QACT_SPLIT_DATAGRAMS:
            if (++sd > 1 || x->blob_len || x->copies || x->ttl || x->frag ||
                x->udplen) { return -1; }
            if (a->n != (size_t)1 + lp || fake || sc) { return -1; }
            if (minexec < 24) { minexec = 24; }
            sp = x;
            break;
        case D2K_QACT_UDPLEN:
            if (++ul > 1 || x->udplen != D2K_QUIC_LENGTH_INCREMENT ||
                x->blob_len || x->copies || x->ttl || x->frag) { return -1; }
            if (a->n != (size_t)1 + lp || fake || sc || sd || ipf) { return -1; }
            if (minexec < 9) { minexec = 9; }
            le = x;
            break;
        case D2K_QACT_IPFRAG:
            if (++ipf > 1 || x->frag < 1 || x->frag > 4 ||
                x->blob_len || x->copies || x->ttl || x->udplen) { return -1; }
            if (a->n != (size_t)1 + lp || fake || sc || sd || le) { return -1; }
            if (minexec < 7) { minexec = 7; }
            fr = x;
            break;
        default:
            return -1;
        }
    }
    size_t pos = 0;
    if (append_fmt(text, cap, &pos,
                   "d2k-plan 1 %d\nid 00000000000000000000000000000000\n"
                   "proto udp quic\n", minexec) != 0) { return -1; }
    if (lp) {
        if (append_fmt(text, cap, &pos, "lowport\n") != 0) { return -1; }
    }
    if (sp && sp->kind == D2K_QACT_SPLIT_CRYPTO) {
        if (append_fmt(text, cap, &pos, "quicsplit 1\n") != 0) { return -1; }
    } else if (sp && sp->kind == D2K_QACT_SPLIT_DATAGRAMS) {
        if (append_fmt(text, cap, &pos, "quicsplit 2\n") != 0) { return -1; }
    }
    if (f) {
        if (append_fmt(text, cap, &pos, "payload 1 ") != 0 ||
            append_hex(text, cap, &pos, f->blob, f->blob_len) != 0 ||
            append_fmt(text, cap, &pos, "\n") != 0) { return -1; }
        if (f->ttl) {
            if (append_fmt(text, cap, &pos, "poison 1 ttl=%u\n", f->ttl) != 0) { return -1; }
        } else if (append_fmt(text, cap, &pos, "poison 1\n") != 0) {
            return -1;
        }
        if (append_fmt(text, cap, &pos,
                       "fake payload=1 poison=1 repeats=%u gap_us=0 place=before\n",
                       f->copies) != 0) { return -1; }
    }
    if (fr) {
        if (append_fmt(text, cap, &pos, "ipfrag %u\n", fr->frag) != 0) { return -1; }
    }
    if (le) {
        if (append_fmt(text, cap, &pos, "udplen %u\n", le->udplen) != 0) { return -1; }
    }
    if (append_fmt(text, cap, &pos, "order forward\n") != 0) { return -1; }
    return 0;
}

int d2k_quic_question_plan(const d2k_quic_arm_question *q,char *text,size_t cap) {
    d2k_quic_actions acts;
    if (d2k_quic_actions_from_question(q, &acts) != 0) { return -1; }
    return d2k_quic_actions_plan(&acts, text, cap);
}
