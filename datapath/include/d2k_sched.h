/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_sched.h — отложенная отправка.
 *
 * План умеет назначать пакетам относительное расписание: «копию сейчас, вторую
 * через 78 мс». Спать эти 78 мс в цикле очереди нельзя — встанет весь трафик
 * роутера, а не один поток. Поэтому отложенные пакеты кладутся сюда, а цикл
 * досыпает ровно до ближайшего срока и разгребает созревшее.
 *
 * Память выделяется один раз при создании. На пакетном пути выделений нет:
 * §5.2 требует пределов, а растущая очередь отправки — это не предел.
 * Переполнение ОТКАЗЫВАЕТ и считается; молчаливое вытеснение выглядело бы как
 * «план исполнился наполовину сам собой», и найти это было бы нечем.
 *
 * Порядок при равных сроках — порядок постановки. Куча сама по себе не
 * устойчива, поэтому сравнение идёт по паре (срок, номер постановки). Без
 * этого две копии с одинаковой задержкой могли бы уйти в обратном порядке, а
 * §2.5 требует, чтобы исполненное совпадало с измеренным.
 *
 * Времена — целые наносекунды. Плавающей арифметики на пакетном пути нет.
 */
#ifndef D2K_SCHED_H
#define D2K_SCHED_H

#include <stddef.h>
#include <stdint.h>

/* Только ради d2k_key: очередь возит метку потока вместе с посылкой (см.
 * d2k_sched_push ниже). Сама она в ключ не заглядывает ни разу. */
#include "d2k_track.h"

typedef struct d2k_sched d2k_sched;

/* slots — число заранее выделенных ячеек,
 * slot_size — размер ячейки и предел обычной постановки.
 *
 * slot_size — это «сколько байт унесёт способ отправки», а НЕ «сколько байт
 * пакета мы берём у ядра» (--copy-range). Две разные величины: первая про
 * исходящее, вторая про входящее, и посылка плана бывает длиннее того, что
 * пришло (перекрытие несёт приставку сверх нагрузки). Пока они были одним
 * числом, очередь отвергала посылку по чужому пределу. */
d2k_sched *d2k_sched_new(size_t slots, size_t slot_size);
void       d2k_sched_free(d2k_sched *s);

/*  0 — принято.
 * -1 — очередь полна.
 * -2 — пакет длиннее слота.
 * Оба отказа считаются: см. d2k_sched_refusals.
 *
 * key — метка: КОМУ принадлежит эта посылка. Очередь её не толкует, а только
 * везёт и отдаёт обратно при выдаче. Нужна затем, что к моменту созревания
 * результат пакетного пути давно забыт, а отказ отправки обязан быть приписан
 * своему плану: безымянный счётчик отказов — это ровно тот разрыв, из-за
 * которого «план применён» рос одновременно с «sendto: Message too large»
 * (docs/decisions/0006-proof-boundaries.md). На производственном пути нужны
 * serial-варианты: ключ переиспользуется после удаления потока, поэтому
 * вместе с ним передаётся execution_id. Обычные push/pop — для лаборатории. */
int d2k_sched_push(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                   const d2k_key *key);
/* Production path: preserve the incarnation, not just the reusable 5-tuple. */
int d2k_sched_push_serial(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                          const d2k_key *key, uint64_t execution);

/* Only after the sender validated this packet against the actual route.
 * The egress MTU may exceed the one used to size the queue at startup.
 * A larger packet uses several existing slots. No partial enqueue. */
int d2k_sched_push_routed(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                          const d2k_key *key, uint64_t execution);

/* Забирает один созревший пакет, копируя его в буфер вызывающего.
 * 1 — забрали, 0 — созревших нет либо буфер мал (тогда пакет снят).
 * key — куда положить метку, с которой пакет клали; NULL, если она не нужна. */
/* A deferred UDP tail that owns its NFQUEUE ID until it is emitted (review
 * I-A m-2): the caller gives that ID exactly one verdict when it pops it —
 * DROP once the raw send went out, ACCEPT of the queued copy otherwise. */
int d2k_sched_push_owned(d2k_sched *s, uint64_t due_ns, const uint8_t *data, size_t len,
                         uint32_t id);

/* d2k_sched_pop_due_serial that also returns ownership: *owned = 1 and
 * *owner_id for an owned entry.  1 — popped; 0 — nothing due; -1 — an owned
 * entry did not fit outcap and was dropped: its ID is returned (len 0) so
 * the caller can still ACCEPT it.  Only callers of this function may push
 * owned entries: the other pops would lose the ID. */
int d2k_sched_pop_due_ex(d2k_sched *s, uint64_t now_ns,
                         uint8_t *out, size_t outcap, size_t *len,
                         d2k_key *key, uint64_t *execution,
                         int *owned, uint32_t *owner_id);

int d2k_sched_pop_due(d2k_sched *s, uint64_t now_ns,
                      uint8_t *out, size_t outcap, size_t *len,
                      d2k_key *key);
int d2k_sched_pop_due_serial(d2k_sched *s, uint64_t now_ns,
                             uint8_t *out, size_t outcap, size_t *len,
                             d2k_key *key, uint64_t *execution);

/* Срок ближайшего пакета; 0 — очередь пуста. */
uint64_t d2k_sched_next_ns(const d2k_sched *s);

size_t   d2k_sched_count(const d2k_sched *s);
uint64_t d2k_sched_refusals(const d2k_sched *s);

/* Потолок вместимости одной ячейки очереди. Нужен тому, кто выдаёт: его буфер
 * обязан вмещать самую длинную посылку, какую очередь способна принять, иначе
 * выдача превращается в отказ. 65536 — предел длины пакета IPv4, то есть
 * заведомо больше любого MTU, включая петлю. */
#define D2K_SCHED_SLOT_MAX 65536

#endif /* D2K_SCHED_H */
