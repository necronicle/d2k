/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* sched.c — очередь отложенной отправки, двоичная куча по (срок, номер).
 *
 * Куча, а не линейный поиск, чтобы предел числа слотов можно было поднять, не
 * оглядываясь на цену обхода. Слоты и позиции в куче разведены: в куче лежат
 * записи с индексом слота, сами байты не двигаются.
 */
#include <stdlib.h>
#include <string.h>

#include "d2k_sched.h"

typedef struct {
    uint64_t due_ns;
    uint64_t seq;      /* номер постановки — устойчивость при равных сроках */
    size_t   slot;
    size_t   len;
    /* Чья это посылка. Очередь в ключ не заглядывает: он едет с посылкой и
       возвращается вместе с ней, чтобы отказ созревшей отправки было чем
       приписать плану (см. d2k_sched.h). */
    d2k_key  key;
    uint64_t execution;
    /* NFQUEUE-ID, которым посылка владеет до выдачи (отложенный хвост UDP,
       ревью I-A m-2): ушла — DROP копии, не ушла — ACCEPT. */
    uint32_t owner_id;
    uint8_t  owned;
} entry;

struct d2k_sched {
    size_t   cap;
    size_t   slot_size;
    uint8_t *mem;

    entry   *heap;
    size_t   n;

    /* The same links form the free list and each occupied packet chain.
       Its byte length determines where the chain ends. */
    size_t  *next;
    size_t   first;
    size_t   nfree;

    uint64_t next_seq;
    uint64_t refusals;
};

d2k_sched *d2k_sched_new(size_t slots, size_t slot_size) {
    if (slots == 0 || slot_size == 0) {
        return NULL;
    }
    /* Защита от переполнения при умножении: на 32-битной арке slots*slot_size
       способно завернуться, и тогда calloc выделит меньше, чем мы будем
       писать. */
    if (slots > (size_t)-1 / slot_size) {
        return NULL;
    }
    d2k_sched *s = calloc(1, sizeof *s);
    if (!s) {
        return NULL;
    }
    s->cap = slots;
    s->slot_size = slot_size;
    s->mem = calloc(slots, slot_size);
    s->heap = calloc(slots, sizeof *s->heap);
    s->next = calloc(slots, sizeof *s->next);
    if (!s->mem || !s->heap || !s->next) {
        d2k_sched_free(s);
        return NULL;
    }
    for (size_t i = 0; i < slots; i++) {
        s->next[i] = i + 1;
    }
    s->nfree = slots;
    return s;
}

void d2k_sched_free(d2k_sched *s) {
    if (!s) {
        return;
    }
    free(s->mem);
    free(s->heap);
    free(s->next);
    free(s);
}

/* Раньше — тот, у кого меньше срок; при равных сроках — тот, кого поставили
   раньше. Возвращает 1, если a должен уйти раньше b. */
static int earlier(const entry *a, const entry *b) {
    if (a->due_ns != b->due_ns) {
        return a->due_ns < b->due_ns;
    }
    return a->seq < b->seq;
}

static void sift_up(d2k_sched *s, size_t i) {
    while (i > 0) {
        size_t parent = (i - 1) / 2;
        if (!earlier(&s->heap[i], &s->heap[parent])) {
            break;
        }
        entry t = s->heap[i];
        s->heap[i] = s->heap[parent];
        s->heap[parent] = t;
        i = parent;
    }
}

static void sift_down(d2k_sched *s, size_t i) {
    for (;;) {
        size_t l = 2 * i + 1, r = l + 1, best = i;
        if (l < s->n && earlier(&s->heap[l], &s->heap[best])) {
            best = l;
        }
        if (r < s->n && earlier(&s->heap[r], &s->heap[best])) {
            best = r;
        }
        if (best == i) {
            return;
        }
        entry t = s->heap[i];
        s->heap[i] = s->heap[best];
        s->heap[best] = t;
        i = best;
    }
}

int d2k_sched_push(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                   const d2k_key *key) {
    return d2k_sched_push_serial(s, due_ns, data, len, key, 0);
}

static int push(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                const d2k_key *key, uint64_t execution, int owned, uint32_t id, int routed);

int d2k_sched_push_serial(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                          const d2k_key *key, uint64_t execution) {
    return push(s, due_ns, data, len, key, execution, 0, 0, 0);
}

int d2k_sched_push_routed(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                          const d2k_key *key, uint64_t execution) {
    return push(s, due_ns, data, len, key, execution, 0, 0, 1);
}

int d2k_sched_push_owned(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                         uint32_t id) {
    return push(s, due_ns, data, len, NULL, 0, 1, id, 0);
}

static int push(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                const d2k_key *key, uint64_t execution, int owned, uint32_t id, int routed) {
    if (!s || !data || len == 0) {
        return -2;
    }
    if (len > (routed ? D2K_SCHED_SLOT_MAX : s->slot_size)) {
        s->refusals++;
        return -2;
    }
    size_t need = len <= s->slot_size ? 1 : 1 + (len - 1) / s->slot_size;
    if (s->n >= s->cap || need > s->nfree) {
        s->refusals++;
        return -1;
    }
    size_t slot = s->first;
    for (size_t off = 0; off < len;) {
        size_t n = len - off < s->slot_size ? len - off : s->slot_size;
        memcpy(s->mem + s->first * s->slot_size, data + off, n);
        s->first = s->next[s->first];
        off += n;
    }
    s->nfree -= need;

    s->heap[s->n].due_ns = due_ns;
    s->heap[s->n].seq = s->next_seq++;
    s->heap[s->n].slot = slot;
    s->heap[s->n].len = len;
    s->heap[s->n].execution = execution;
    s->heap[s->n].owned = owned ? 1 : 0;
    s->heap[s->n].owner_id = id;
    if (key) {
        s->heap[s->n].key = *key;
    } else {
        memset(&s->heap[s->n].key, 0, sizeof s->heap[s->n].key);
    }
    s->n++;
    sift_up(s, s->n - 1);
    return 0;
}

int d2k_sched_pop_due(d2k_sched *s, uint64_t now_ns,
                      uint8_t *out, size_t outcap, size_t *len,
                      d2k_key *key) {
    return d2k_sched_pop_due_serial(s, now_ns, out, outcap, len, key, NULL);
}

int d2k_sched_pop_due_serial(d2k_sched *s, uint64_t now_ns,
                             uint8_t *out, size_t outcap, size_t *len,
                             d2k_key *key, uint64_t *execution) {
    return d2k_sched_pop_due_ex(s, now_ns, out, outcap, len, key, execution, NULL, NULL);
}

static void take_slots(d2k_sched *s, const entry *e, uint8_t *out) {
    size_t slot = e->slot;
    for (size_t off = 0; off < e->len;) {
        size_t n = e->len - off < s->slot_size ? e->len - off : s->slot_size;
        if (out) memcpy(out + off, s->mem + slot * s->slot_size, n);
        size_t next = s->next[slot];
        s->next[slot] = s->first;
        s->first = slot;
        s->nfree++;
        slot = next;
        off += n;
    }
}

int d2k_sched_pop_due_ex(d2k_sched *s, uint64_t now_ns,
                         uint8_t *out, size_t outcap, size_t *len,
                         d2k_key *key, uint64_t *execution,
                         int *owned, uint32_t *owner_id) {
    if (owned) { *owned = 0; }
    if (!s || s->n == 0 || !out) {
        return 0;
    }
    if (s->heap[0].due_ns > now_ns) {
        return 0;
    }
    if (s->heap[0].len > outcap) {
        /* БУФЕР ВЫЗЫВАЮЩЕГО МАЛ — И ЭТО ТУПИК, А НЕ ОЖИДАНИЕ.
           Прежняя редакция оставляла такой пакет в очереди, чтобы «не
           исполнить половину плана молча». Но он остаётся В ГОЛОВЕ: очередь
           упорядочена по сроку, и каждая следующая выдача снова упирается в
           него. Одна слишком длинная посылка навсегда запирала ВСЮ очередь,
           и все остальные планы переставали доисполняться.

           Замерено лабораторией 13.09.2026: отложено 19, из очереди ушло 4,
           в очереди на выходе осталось 15, доисполнено 5 из 13 — то есть
           контроллер почти не получал подтверждений, и каждый кандидат
           выглядел неработающим.

           Правильный исход — выбросить ЭТУ посылку и сказать об этом:
           половина плана останется неисполненной в любом случае, но остальные
           планы продолжат жить. Молчания при этом нет: отказ считается
           отдельно (d2k_sched_refusals) и разбирается вызывающим. */
        s->refusals++;
        int was_owned = s->heap[0].owned;
        if (was_owned) {
            /* Владеющая посылка отдаёт свой ID: вердикт ему обязан дать
               вызывающий (ACCEPT копии), иначе пакет повис бы в очереди ядра. */
            if (owned) { *owned = 1; }
            if (owner_id) { *owner_id = s->heap[0].owner_id; }
            if (len) { *len = 0; }
        }
        take_slots(s, &s->heap[0], NULL);
        s->n--;
        if (s->n > 0) {
            s->heap[0] = s->heap[s->n];
            sift_down(s, 0);
        }
        return was_owned ? -1 : 0;
    }
    take_slots(s, &s->heap[0], out);
    if (len) {
        *len = s->heap[0].len;
    }
    if (key) {
        *key = s->heap[0].key;
    }
    if (execution) { *execution = s->heap[0].execution; }
    if (owned) { *owned = s->heap[0].owned; }
    if (owner_id) { *owner_id = s->heap[0].owner_id; }

    s->n--;
    if (s->n > 0) {
        s->heap[0] = s->heap[s->n];
        sift_down(s, 0);
    }
    return 1;
}

uint64_t d2k_sched_next_ns(const d2k_sched *s) {
    return (s && s->n > 0) ? s->heap[0].due_ns : 0;
}

size_t d2k_sched_count(const d2k_sched *s) {
    return s ? s->n : 0;
}

uint64_t d2k_sched_refusals(const d2k_sched *s) {
    return s ? s->refusals : 0;
}
