/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* journal.c — кольцо наблюдений. Ни одного выделения памяти после создания. */
#include <stdlib.h>
#include <string.h>

#include "d2k_journal.h"

struct d2k_journal {
    d2k_jrn_entry *v;
    size_t         cap;
    size_t         n;      /* сколько занято, пока кольцо не заполнилось */
    size_t         head;   /* куда писать следующую */
    uint64_t       dropped;
    uint64_t       added;
};

d2k_journal *d2k_journal_new(size_t cap) {
    d2k_journal *j = calloc(1, sizeof *j);
    if (!j) {
        return NULL;
    }
    if (cap == 0) {
        return j;           /* журнал, который ничего не хранит */
    }
    j->v = calloc(cap, sizeof *j->v);
    if (!j->v) {
        free(j);
        return NULL;
    }
    j->cap = cap;
    return j;
}

void d2k_journal_free(d2k_journal *j) {
    if (!j) {
        return;
    }
    free(j->v);
    free(j);
}

const char *d2k_suspect_text(uint8_t code) {
    switch (code) {
    case D2K_SUSPECT_RST:     return "сброс в ответ на приветствие";
    case D2K_SUSPECT_REPEAT:  return "приветствие повторено";
    case D2K_SUSPECT_SILENT:  return "ответа на приветствие не было";
    case D2K_SUSPECT_RST_CUT: return "снят чужой сброс в ответ на приветствие";
    case D2K_SUSPECT_RST_AFTER_APP: return "сброс клиента или сервера после TLS app-data; проверить объём ответа";
    case D2K_SUSPECT_QUIC_STALL: return "QUIC: сервер замолчал после рукопожатия, клиент повторяет; проверить ответ своим запросом";
    case D2K_SUSPECT_TCP_STALL: return "TCP: сервер замолчал на бюджете коробки, соединение открыто; проверить объём ответа";
    case D2K_SUSPECT_LATE_SILENCE: return "TCP: сервер отвечал, затем замолчал за окном очереди, клиент шлёт; проверить объём ответа";
    case D2K_SUSPECT_FIN_RETRY: return "FIN клиента повторён без ответа после ответа сервера; проверить объём ответа";
    default:                  return "подозрение без кода";
    }
}

const char *d2k_refuse_text(uint8_t code) {
    switch (code) {
    case D2K_REFUSE_NONE:     return "причина не названа";
    case D2K_REFUSE_SEND:     return "ядро отвергло посылку";
    case D2K_REFUSE_QUEUE:    return "очередь отложенной отправки не приняла посылку";
    case D2K_REFUSE_TOO_LONG: return "посылка длиннее того, что унесёт способ отправки";
    case D2K_REFUSE_DAMAGED:  return "поток испорчен недоисполнением плана";
    case D2K_REFUSE_NOT_APPLIED:
        return "исполнитель отверг план на этом пакете (причина — в записи)";
    case D2K_REFUSE_CONTEXT:
        return "нет подтверждённого местного контекста исполнения";
    case D2K_REFUSE_FLOW_UNFIT:
        return "поток клиента не несёт того, что план требует (причина — в записи)";
    default:                  return "отказ без кода";
    }
}

/* Общая часть добавления. Возвращает занятую ячейку, чтобы вызывающий дописал
   в неё то, что есть только у его вида записи (сегодня — идентификатор плана).
   NULL, когда хранить негде: журнала нет вовсе или он выключен (cap == 0) —
   добавление при этом всё равно посчитано, «журнал полон» и «ничего не
   происходило» обязаны различаться. Голова кольца сдвигается здесь же:
   указатель на ячейку от этого не портится, она никуда не переезжает. */
static d2k_jrn_entry *add_entry(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                                uint8_t kind, uint8_t code, uint32_t num,
                                const d2k_jrn_detail *det,
                                const uint8_t *name, size_t name_len, const char *note) {
    if (!j) {
        return NULL;
    }
    j->added++;
    if (j->cap == 0) {
        return NULL;
    }
    if (j->n == j->cap) {
        j->dropped++;
    }

    d2k_jrn_entry *e = &j->v[j->head];
    memset(e, 0, sizeof *e);
    e->at_ns = at_ns;
    if (key) {
        e->key = *key;
    }
    e->kind = kind;
    e->code = code;
    e->num = num;
    if (det) {
        e->d_ttl = det->ttl;
        e->d_ref_ttl = det->ref_ttl;
        e->d_tos = det->tos;
        e->d_server_hello = det->server_hello;
        e->d_planned = det->planned;
        e->d_client_shape = det->client_shape;
        e->d_client_side = det->client_side;
        e->flow_incarnation=det->flow_incarnation;
        memcpy(e->flow_epoch,det->flow_epoch,16);
        e->d_ipid = det->ipid;
    }
    e->note = note ? note : (kind == D2K_JRN_SUSPECT ? d2k_suspect_text(code) : NULL);

    if (name && name_len) {
        size_t take = name_len > D2K_JRN_NAME_MAX ? D2K_JRN_NAME_MAX : name_len;
        /* Имя приходит из сети. В журнал оно попадает как есть, но байты, на
           которых печать сломалась бы, заменяются точкой: журнал печатается в
           терминал и в панель, и управляющие символы оттуда не должны
           доезжать. Экранирование для HTML — дело панели, а не датапата. */
        for (size_t i = 0; i < take; i++) {
            uint8_t c = name[i];
            e->name[i] = (c >= 0x20 && c < 0x7f) ? (char)c : '.';
        }
        e->name[take] = '\0';
        e->name_len = (uint8_t)take;
    }

    j->head = (j->head + 1) % j->cap;
    if (j->n < j->cap) {
        j->n++;
    }
    return e;
}

void d2k_journal_add(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                     uint8_t kind, uint8_t code, uint32_t num,
                     const d2k_jrn_detail *det,
                     const uint8_t *name, size_t name_len, const char *note) {
    (void)add_entry(j, at_ns, key, kind, code, num, det, name, name_len, note);
}

void d2k_journal_add_applied_note(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                                  const uint8_t *plan_id, const uint8_t *trial_id,
                                  uint16_t record_boundary, const char *note) {
    d2k_jrn_entry *e = add_entry(j, at_ns, key, D2K_JRN_PLAN_APPLIED, 0,
                                 record_boundary, NULL,
                                 NULL, 0, note);
    if (e && plan_id) {
        /* Как есть, байт в байт: идентификатор двоичный, и чистка под печать,
           которой проходит имя выше, испортила бы его молча. */
        memcpy(e->plan_id, plan_id, D2K_PLAN_ID_LEN);
    }
    if (e && trial_id) { memcpy(e->trial_id, trial_id, D2K_TRIAL_ID_LEN); }
}

void d2k_journal_add_applied(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                             const uint8_t *plan_id, const uint8_t *trial_id) {
    d2k_journal_add_applied_note(j, at_ns, key, plan_id, trial_id, 0, NULL);
}

void d2k_journal_add_refused(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                             uint8_t code, const uint8_t *plan_id,
                             const uint8_t *trial_id, const char *note) {
    d2k_jrn_entry *e = add_entry(j, at_ns, key, D2K_JRN_PLAN_REFUSED, code, 0,
                                 NULL, NULL, 0, note);
    if (e && plan_id) { memcpy(e->plan_id, plan_id, D2K_PLAN_ID_LEN); }
    if (e && trial_id) { memcpy(e->trial_id, trial_id, D2K_TRIAL_ID_LEN); }
}

void d2k_journal_add_suspect_request(d2k_journal *j, uint64_t at_ns,
    const d2k_key *key, uint8_t code, const d2k_jrn_detail *detail,
    const d2k_udp_request_context *request) {
    d2k_jrn_entry *e=add_entry(j,at_ns,key,D2K_JRN_SUSPECT,code,0,
                             detail,NULL,0,NULL);
    if(!e || !request)return;
    e->execution_id=request->execution_id;e->binding=request->binding;
    memcpy(e->plan_id,request->plan_id,D2K_PLAN_ID_LEN);
    memcpy(e->trial_id,request->trial_id,D2K_TRIAL_ID_LEN);
}

void d2k_journal_add_suspect_bound(d2k_journal *j, uint64_t at_ns,
    const d2k_key *key, uint8_t code, uint32_t num, const d2k_jrn_detail *detail,
    const d2k_flow *flow) {
    d2k_jrn_entry *e=add_entry(j,at_ns,key,D2K_JRN_SUSPECT,code,num,
                             detail,NULL,0,NULL);
    if (!e || !flow) return;
    e->flow_incarnation=flow->incarnation;
    memcpy(e->flow_epoch,flow->flow_epoch,16);
    e->execution_id=flow->execution_id;
    e->binding=flow->execution_binding;
    memcpy(e->plan_id,flow->execution_plan_id,D2K_PLAN_ID_LEN);
    memcpy(e->trial_id,flow->execution_trial_id,D2K_TRIAL_ID_LEN);
}

void d2k_journal_add_exchange_bound(d2k_journal *j, uint64_t at_ns,
    const d2k_key *key, uint8_t code, uint32_t num, const d2k_jrn_detail *detail,
    const d2k_flow *flow) {
    d2k_jrn_entry *e=add_entry(j,at_ns,key,D2K_JRN_EXCHANGE,code,num,
                             detail,NULL,0,NULL);
    if (!e || !flow) return;
    e->flow_incarnation=flow->incarnation;
    memcpy(e->flow_epoch,flow->flow_epoch,16);
    if (!flow->execution_id) return;
    e->execution_id=flow->execution_id;
    e->binding=flow->execution_binding;
    memcpy(e->plan_id,flow->execution_plan_id,D2K_PLAN_ID_LEN);
    memcpy(e->trial_id,flow->execution_trial_id,D2K_TRIAL_ID_LEN);
}

void d2k_journal_add_udp_proof(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                              uint8_t code, uint32_t bytes,
                              const d2k_udp_request_context *request) {
    d2k_jrn_entry *e=add_entry(j,at_ns,key,D2K_JRN_EXCHANGE,code,bytes,
                             NULL,NULL,0,NULL);
    if (!e || !request) return;
    e->execution_id=request->execution_id;
    e->binding=request->binding;
    memcpy(e->plan_id,request->plan_id,D2K_PLAN_ID_LEN);
    memcpy(e->trial_id,request->trial_id,D2K_TRIAL_ID_LEN);
    if (request->execution_id) e->d_planned=D2K_PLANNED_YES;
}

void d2k_journal_add_fate_bound(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                          uint8_t kind, uint8_t code, const uint8_t *plan_id,
                          const uint8_t *trial_id, uint64_t execution,
                          const d2k_binding_context *binding) {
    d2k_jrn_entry *e = add_entry(j, at_ns, key, kind, code, 0, NULL, NULL, 0,
                                 (kind == D2K_JRN_PLAN_UNSENT ||
                                  kind == D2K_JRN_PLAN_DAMAGED) ? d2k_refuse_text(code)
                                                             : "план доисполнен");
    if (e && plan_id) {
        /* Как есть, байт в байт — та же причина, что у d2k_journal_add_applied
           выше: идентификатор двоичный, и чистка под печать испортила бы его
           молча. */
        memcpy(e->plan_id, plan_id, D2K_PLAN_ID_LEN);
    }
    if (e && trial_id) { memcpy(e->trial_id, trial_id, D2K_TRIAL_ID_LEN); }
    if (e) { e->execution_id = execution; if (binding) e->binding = *binding; }
}

void d2k_journal_add_lateobs(d2k_journal *j, uint64_t at_ns, const d2k_key *key, uint8_t code,
                             uint32_t repeats, const d2k_jrn_detail *det,
                             const uint8_t token[D2K_TRIAL_ID_LEN]) {
    d2k_jrn_entry *e = add_entry(j, at_ns, key, D2K_JRN_LATE_OBS, code, repeats, det, NULL, 0, NULL);
    if (e && token) { memcpy(e->trial_id, token, D2K_TRIAL_ID_LEN); }
}

void d2k_journal_add_fate(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                          uint8_t kind, uint8_t code, const uint8_t *plan_id,
                          const uint8_t *trial_id) {
    d2k_journal_add_fate_bound(j, at_ns, key, kind, code, plan_id, trial_id, 0, NULL);
}

size_t d2k_journal_count(const d2k_journal *j) {
    return j ? j->n : 0;
}

const d2k_jrn_entry *d2k_journal_at(const d2k_journal *j, size_t i) {
    if (!j || i >= j->n) {
        return NULL;
    }
    /* От старой к новой. Пока кольцо не заполнилось, старая лежит в нуле;
       после — сразу за головой. */
    size_t start = (j->n == j->cap) ? j->head : 0;
    return &j->v[(start + i) % j->cap];
}

uint64_t d2k_journal_dropped(const d2k_journal *j) {
    return j ? j->dropped : 0;
}

uint64_t d2k_journal_added(const d2k_journal *j) {
    return j ? j->added : 0;
}

void d2k_journal_add_preflight(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
    uint8_t kind, uint32_t pieces, uint64_t elapsed_ns, uint8_t client_side,
    const uint8_t *plan_id, const uint8_t *trial_id,
    const d2k_binding_context *binding) {
    if (kind != D2K_JRN_PREFLIGHT_START && kind != D2K_JRN_PREFLIGHT_HANDOVER &&
        kind != D2K_JRN_PREFLIGHT_GAVE_UP) return;
    d2k_jrn_entry *e=add_entry(j,at_ns,key,kind,0,pieces,NULL,NULL,0,NULL);
    if (!e) return;
    e->preflight_elapsed_ns=elapsed_ns;
    e->d_client_side=client_side;
    if(plan_id) memcpy(e->plan_id,plan_id,D2K_PLAN_ID_LEN);
    if(trial_id) memcpy(e->trial_id,trial_id,D2K_TRIAL_ID_LEN);
    if(binding) e->binding=*binding;
}
