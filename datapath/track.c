/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* track.c — таблица потоков с открытой адресацией.
 *
 * Открытая адресация, а не списки: списки требуют выделения на каждый новый
 * поток, а на пакетном пути выделений быть не должно. Вся память берётся один
 * раз при создании таблицы.
 *
 * Удаление — СДВИГОМ НАЗАД, без надгробий. Надгробия здесь были и оказались
 * ловушкой: они занимают место наравне с живыми записями, поэтому истечение
 * освобождало счётчик, но не освобождало таблицу, и она продолжала отказывать
 * после чистки. Чинить это подкруткой порога значило бы лечить следствие;
 * сдвиг назад сохраняет цепочку пробирования и не оставляет мусора вовсе.
 */
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "d2k_track.h"

/* All table mutations belong to the single packet-loop thread. Serial
   survives slot reuse; the table epoch separates process/table lifetimes. */
static uint64_t next_incarnation;
static uint64_t fresh_incarnation(void) {
    if (next_incarnation == UINT64_MAX) return 0;
    return ++next_incarnation;
}

int d2k_key_make(d2k_key *k, uint8_t proto, const uint8_t *src_ip4, const uint8_t *dst_ip4,
                 const uint8_t *src_port_be, const uint8_t *dst_port_be) {
    if (!k) {
        return 0;
    }
    /* Сравниваем шесть байт «адрес+порт» как они лежат в заголовке. Сравнение
       байтов одинаково на любой арке; сравнение чисел зависело бы от порядка
       байт хозяина, и на big-endian mips канон получился бы другим. Транспорт
       в этом сравнении не участвует: порядок low/high — свойство пары
       адрес+порт, а не транспорта. */
    uint8_t a[6], b[6];
    memcpy(a, src_ip4, 4);
    memcpy(a + 4, src_port_be, 2);
    memcpy(b, dst_ip4, 4);
    memcpy(b + 4, dst_port_be, 2);

    int src_is_low = memcmp(a, b, 6) <= 0;
    const uint8_t *lo = src_is_low ? a : b;
    const uint8_t *hi = src_is_low ? b : a;

    /* memset зануляет ВЕСЬ экземпляр, включая байты выравнивания за proto —
       см. большой комментарий у d2k_key в d2k_track.h про то, почему на эти
       байты в принципе нельзя полагаться где-либо ЕЩЁ, кроме этого зануления
       здесь: правильность key_eq/key_hash в track.c (сравнение и хеш по
       sizeof *k целиком) держится именно на том, что ключ ВСЕГДА собран
       через эту функцию, а не составлен по частям где-то ещё. */
    memset(k, 0, sizeof *k);
    memcpy(&k->low_ip, lo, 4);
    memcpy(&k->low_port, lo + 4, 2);
    memcpy(&k->high_ip, hi, 4);
    memcpy(&k->high_port, hi + 4, 2);
    k->proto = proto;
    return src_is_low;
}

enum { SLOT_FREE = 0, SLOT_USED = 1, SLOT_SCHEDULED = 2 };

int d2k_key_make_addr(d2k_key *k, uint8_t proto,
                     const d2k_addr *src, const d2k_addr *dst,
                     const uint8_t *sport_be, const uint8_t *dport_be) {
    if (!k || !src || !dst || !sport_be || !dport_be ||
        src->family != dst->family) return -1;
    if (src->family == 4)
        return d2k_key_make(k, proto, src->bytes, dst->bytes, sport_be, dport_be);
    if (src->family != 6) return -1;
    int order = memcmp(src->bytes, dst->bytes, 16);
    if (!order) order = memcmp(sport_be, dport_be, 2);
    int low = order <= 0;
    memset(k, 0, sizeof *k);
    k->family = 6;
    k->proto = proto;
    memcpy(k->low_ip6, low ? src->bytes : dst->bytes, 16);
    memcpy(k->high_ip6, low ? dst->bytes : src->bytes, 16);
    memcpy(&k->low_port, low ? sport_be : dport_be, 2);
    memcpy(&k->high_port, low ? dport_be : sport_be, 2);
    return low;
}

enum { REPLY_BUCKETS = 64 };

struct d2k_table {
    d2k_reply_binding *replies[REPLY_BUCKETS];
    uint8_t flow_epoch[16];
    d2k_flow *slots;
    d2k_flow_protocol_storage *storage;
    size_t    storage_bytes; /* размер одной записи storage (см. d2k_track_new_tcp) */
    uint8_t  *state;
    size_t    cap;  /* степень двойки */
    size_t    used;
    uint64_t  refusals;
};

static size_t round_pow2(size_t n) {
    size_t p = 16;
    while (p < n) {
        p <<= 1;
    }
    return p;
}

static int key_eq(const d2k_key *a, const d2k_key *b) {
    /* Побайтово, а не полями: сравнение полями пришлось бы отдельно править
       при каждом изменении структуры, а этому — нет. Дырки выравнивания в
       d2k_key ЕСТЬ (5 полей, 4+4+2+2+1 = 13 значащих байт при sizeof 16, см.
       большой комментарий у d2k_key в d2k_track.h) — правильность memcmp тут
       держится не на их отсутствии, а на том, что d2k_key_make ВСЕГДА
       зануляет их через memset ПЕРЕД заполнением полей, и других путей
       построить d2k_key в этом датапате нет. Раньше, при четырёх полях без
       дыры, эти два довода совпадали и было легко перепутать один с другим —
       после добавления proto они разошлись, и неверный (уже не действующий)
       остался бы в комментарии, если бы отсюда не убрать. */
    return memcmp(a, b, sizeof *a) == 0;
}

/* FNV-1a по байтам ключа. Ключ читается как байты, а не как числа: порядок
 * байт для хеша безразличен, а перекладывание уже стоило одной ошибки. */
static size_t key_hash(const d2k_key *k) {
    const uint8_t *b = (const uint8_t *)k;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < sizeof *k; i++) {
        h = (h ^ b[i]) * 16777619u;
    }
    return h;
}

/* ВЫРАВНИВАНИЕ ЯЧЕЙКИ. Запись TCP — это d2k_reply_binding: на 32-битных
 * сборках (arm, mipsel) 108 байт, а не кратное восьми. Читается она через
 * указатель на d2k_flow_protocol_storage, поэтому шаг между ячейками обязан
 * быть кратным выравниванию union: иначе каждый нечётный слот стоит на 4 байта
 * от требуемой границы, и обращение к нему — неопределённое поведение
 * (замечание ревью 08.12.2026). C99, поэтому выравнивание берём у struct-
 * зонда, а не у _Alignof. */
#define D2K_ALIGN_OF(type) offsetof(struct { char c; type member; }, member)

/* ЯЧЕЙКА STORAGE ПО НОМЕРУ. Таблица TCP заводит записи размером с
 * d2k_reply_binding, а не с весь union: QUIC-сборка и слоты STUN нужны только
 * UDP-потокам. Раньше обе таблицы (TCP и UDP) резервировали по 3184 байта на
 * поток — 6.4 МБ каждая при 2048, — а TCP пользуется только боковым
 * указателем ответа. */
static d2k_flow_protocol_storage *storage_at(const d2k_table *t, size_t i) {
    return (d2k_flow_protocol_storage *)((uint8_t *)t->storage + i * t->storage_bytes);
}

static d2k_table *track_new_sized(size_t capacity, size_t bytes) {
    size_t align = D2K_ALIGN_OF(d2k_flow_protocol_storage);
    if (align == 0) {
        align = 1;
    }
    if (bytes == 0) {
        return NULL;
    }
    /* Шаг округляется вверх до выравнивания union: 108 → 112 на 32-битных. */
    size_t storage_bytes = ((bytes + align - 1) / align) * align;
    if (capacity == 0) {
        return NULL;
    }
    d2k_table *t = calloc(1, sizeof *t);
    if (!t) {
        return NULL;
    }
    FILE *entropy = fopen("/dev/urandom", "rb");
    if (entropy) {
        if (fread(t->flow_epoch, 1, sizeof t->flow_epoch, entropy) != sizeof t->flow_epoch)
            memset(t->flow_epoch, 0, sizeof t->flow_epoch);
        fclose(entropy);
    }
    t->cap = round_pow2(capacity);
    t->slots = calloc(t->cap, sizeof *t->slots);
    t->state = calloc(t->cap, sizeof *t->state);
    t->storage_bytes = storage_bytes;
    t->storage = calloc(t->cap, storage_bytes);
    if (!t->slots || !t->state || !t->storage) {
        d2k_track_free(t);
        return NULL;
    }
    return t;
}

d2k_table *d2k_track_new(size_t capacity) {
    return track_new_sized(capacity, sizeof(d2k_flow_protocol_storage));
}

d2k_table *d2k_track_new_tcp(size_t capacity) {
    return track_new_sized(capacity, sizeof(d2k_reply_binding));
}

void d2k_track_free(d2k_table *t) {
    if (!t) {
        return;
    }
    free(t->storage);
    free(t->slots);
    free(t->state);
    free(t);
}

d2k_flow *d2k_track_find(d2k_table *t, const d2k_key *k) {
    if (!t || !k) {
        return NULL;
    }
    size_t mask = t->cap - 1;
    size_t i = key_hash(k) & mask;
    for (size_t probe = 0; probe < t->cap; probe++) {
        size_t s = (i + probe) & mask;
        if (t->state[s] == SLOT_FREE) {
            return NULL; /* свободная ячейка обрывает цепочку */
        }
        if (key_eq(&t->slots[s].key, k)) {
            return &t->slots[s];
        }
    }
    return NULL;
}

static d2k_reply_binding *reply_binding(d2k_table *table, const d2k_key *external) {
    size_t bucket = key_hash(external) % REPLY_BUCKETS;
    for (d2k_reply_binding *b = table->replies[bucket]; b; b = b->next) {
        if (key_eq(&b->external, external)) return b;
    }
    return NULL;
}

d2k_flow *d2k_track_find_reply(d2k_table *table, const d2k_key *external, int src_low) {
    d2k_reply_binding *b = reply_binding(table, external);
    return b && b->server_is_low == src_low ? d2k_track_find(table, &b->owner) : NULL;
}

void d2k_track_unbind_reply(d2k_flow *flow) {
    if (!flow || !flow->reply_indexed) return;
    d2k_reply_binding *b = &flow->storage->reply;
    *b->previous = b->next;
    if (b->next) b->next->previous = b->previous;
    flow->reply_indexed = 0;
}

int d2k_track_bind_reply(d2k_table *table, d2k_flow *flow,
                         const d2k_key *external, int server_is_low) {
    if (!table || !flow || !external || flow->key.proto != 6 || external->proto != 6 ||
        !flow->storage || flow->reply_indexed || reply_binding(table, external)) return 0;
    size_t bucket = key_hash(external) % REPLY_BUCKETS;
    d2k_reply_binding *b = &flow->storage->reply;
    b->external = *external;
    b->owner = flow->key;
    b->server_is_low = server_is_low;
    b->previous = &table->replies[bucket];
    b->next = *b->previous;
    if (b->next) b->next->previous = &b->next;
    *b->previous = b;
    flow->reply_indexed = 1;
    return 1;
}

/* Удаление сдвигом назад: сдвигаем те записи кластера, которые после освобождения
 * ячейки перестали бы находиться. Инвариант линейного пробирования при этом
 * сохраняется без надгробий. */
static void remove_at(d2k_table *t, size_t hole) {
    size_t mask = t->cap - 1;

    d2k_track_unbind_reply(&t->slots[hole]);
    t->state[hole] = SLOT_FREE;
    t->slots[hole].in_use = 0;
    t->used--;

    size_t j = hole;
    for (;;) {
        j = (j + 1) & mask;
        if (t->state[j] == SLOT_FREE) {
            return;
        }
        size_t home = key_hash(&t->slots[j].key) & mask;
        /* Запись можно двигать, если её «дом» не лежит внутри отрезка
           (hole, j] по кольцу — иначе она встанет раньше своего дома и
           потеряется. */
        int movable = (hole <= j) ? (home <= hole || home > j)
                                  : (home <= hole && home > j);
        if (movable) {
            d2k_flow_protocol_storage *vacant = t->slots[hole].storage;
            t->slots[hole] = t->slots[j];
            t->state[hole] = t->state[j];
            t->slots[j].storage = vacant;
            t->state[j] = SLOT_FREE;
            t->slots[j].in_use = 0;
            hole = j;
        }
    }
}

d2k_flow *d2k_track_get(d2k_table *t, const d2k_key *k, uint64_t now_ns) {
    if (!t || !k) {
        return NULL;
    }
    size_t mask = t->cap - 1;
    size_t i = key_hash(k) & mask;

    for (size_t probe = 0; probe < t->cap; probe++) {
        size_t s = (i + probe) & mask;
        if (t->state[s] != SLOT_FREE) {
            if (key_eq(&t->slots[s].key, k)) {
                t->slots[s].last_ns = now_ns;
                return &t->slots[s];
            }
            continue;
        }
        /* Свободная ячейка: этого ключа в таблице нет.
           Порог заполнения считается по ЖИВЫМ записям — надгробий больше нет,
           и мёртвый вес места не занимает. При плотности выше трёх четвертей
           линейное пробирование вырождается в перебор всей таблицы, поэтому
           отказ честнее незаметной деградации. */
        if (t->used + 1 > t->cap - t->cap / 4) {
            t->refusals++;
            return NULL;
        }
        t->state[s] = SLOT_USED;
        t->used++;
        d2k_flow_protocol_storage *storage = t->slots[s].storage;
        memset(&t->slots[s], 0, sizeof t->slots[s]);
        t->slots[s].storage = storage ? storage : storage_at(t, s);
        t->slots[s].key = *k;
        memcpy(t->slots[s].flow_epoch, t->flow_epoch, sizeof t->flow_epoch);
        t->slots[s].incarnation = fresh_incarnation();
        t->slots[s].in_use = 1;
        t->slots[s].first_ns = now_ns;
        t->slots[s].last_ns = now_ns;
        return &t->slots[s];
    }
    t->refusals++;
    return NULL;
}

void d2k_track_new_connection(d2k_flow *f) {
    if (!f) {
        return;
    }
    d2k_track_unbind_reply(f);
    d2k_flow keep = *f;
    memset(f, 0, sizeof *f);
    f->storage = keep.storage;
    f->key = keep.key;
    memcpy(f->flow_epoch, keep.flow_epoch, sizeof f->flow_epoch);
    f->incarnation = fresh_incarnation();
    f->in_use = keep.in_use;
    f->first_ns = keep.first_ns;
    f->last_ns = keep.last_ns;
    f->init_low = keep.init_low;
    f->dir_known = keep.dir_known;
    f->fwd_pkts = keep.fwd_pkts;
    f->rev_pkts = keep.rev_pkts;
    f->fwd_bytes = keep.fwd_bytes;
    f->rev_bytes = keep.rev_bytes;
    /* Учёт посылок переживает границу намеренно: посылки прошлого соединения
       могут ещё стоять в очереди отправки, и обнулить их счёт значит принять
       чужой ответ за свой. execution_id для того и хранится — он отличает
       попытку от попытки. */
    f->sends_left = keep.sends_left;
    f->sends_failed = keep.sends_failed;
    f->execution_id = keep.execution_id;
    f->execution_binding = keep.execution_binding;
    memcpy(f->execution_plan_id, keep.execution_plan_id, sizeof f->execution_plan_id);
    memcpy(f->execution_trial_id, keep.execution_trial_id, sizeof f->execution_trial_id);
}

void d2k_track_remove(d2k_table *t, const d2k_key *k) {
    if (!t || !k) {
        return;
    }
    d2k_flow *f = d2k_track_find(t, k);
    if (f) {
        remove_at(t, (size_t)(f - t->slots));
    }
}

void d2k_track_schedule(d2k_table *t, d2k_flow *f) {
    t->state[f - t->slots] = SLOT_SCHEDULED;
}

uint64_t d2k_track_run_scheduled(d2k_table *t, uint64_t (*fn)(void *, d2k_flow *), void *ctx) {
    /* Scan just the occupancy bytes. Do not load every flow for a timer. */
    uint64_t next = 0;
    uint8_t *p = t->state, *end = p + t->cap;
    while (p < end && (p = memchr(p, SLOT_SCHEDULED, (size_t)(end - p))) != NULL) {
        uint64_t due = fn(ctx, &t->slots[p - t->state]);
        if (!due) { *p = SLOT_USED; }
        else if (!next || due < next) { next = due; }
        p++;
    }
    return next;
}

void d2k_track_walk(d2k_table *t, void (*fn)(void *ctx, d2k_flow *f), void *ctx) {
    if (!t || !fn) {
        return;
    }
    for (size_t s = 0; s < t->cap; s++) {
        if (t->state[s] != SLOT_FREE) {
            fn(ctx, &t->slots[s]);
        }
    }
}

size_t d2k_track_expire(d2k_table *t, uint64_t now_ns, uint64_t idle_ns,
                        void (*on_expire)(void *ctx, const d2k_flow *f),
                        void *ctx) {
    if (!t) {
        return 0;
    }
    size_t freed = 0;
    /* Идём по всей таблице, но remove_at двигает записи назад, поэтому после
       удаления ячейку надо перепроверить: на её место могла приехать другая. */
    for (size_t s = 0; s < t->cap; s++) {
        /* Сравнение до вычитания, и это не перестраховка: вычитание
           беззнаковое, и при времени, ушедшем назад, разность становится
           огромной — истечение молча снесло бы ВСЮ таблицу. Часы обязаны быть
           монотонными, но обязанность и гарантия — разные вещи. */
        while (t->state[s] != SLOT_FREE &&
               !t->slots[s].late_watch &&
               (!t->slots[s].record_shift_active || t->slots[s].record_fin_acked == 3) &&
               now_ns >= t->slots[s].last_ns &&
               now_ns - t->slots[s].last_ns >= idle_ns) {
            if (on_expire) {
                /* До освобождения: это единственный момент, когда поток виден
                   целиком. «Приветствие было, ответа не пришло» становится
                   известно только здесь. */
                on_expire(ctx, &t->slots[s]);
            }
            remove_at(t, s);
            freed++;
        }
    }
    return freed;
}

size_t d2k_track_remove_if(d2k_table *t, int (*gone)(void *ctx, const d2k_flow *f),
                           void *ctx) {
    if (!t || !gone) {
        return 0;
    }
    size_t freed = 0;
    /* Как в d2k_track_expire: remove_at двигает записи назад, ячейку после
       удаления надо перепроверить. */
    for (size_t s = 0; s < t->cap; s++) {
        while (t->state[s] != SLOT_FREE && gone(ctx, &t->slots[s])) {
            remove_at(t, s);
            freed++;
        }
    }
    return freed;
}

size_t d2k_track_count(const d2k_table *t) {
    return t ? t->used : 0;
}

size_t d2k_track_capacity(const d2k_table *t) {
    return t ? t->cap : 0;
}

uint64_t d2k_track_refusals(const d2k_table *t) {
    return t ? t->refusals : 0;
}
