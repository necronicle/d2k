/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_journal.h — диагностический журнал наблюдений.
 *
 * Кольцо фиксированного размера в памяти. Ни одной записи на диск: §2.3
 * запрещает персистить отрицательный результат, а журнал наблюдений состоит
 * из них почти целиком — «увидели приветствие», «имени нет», «план не
 * применён». Пережить перезапуск он не должен и не будет.
 *
 * Зачем он вообще: §9 этапа C требует диагностического журнала, а §8 — вида
 * «сейчас в работе». Без него сводка отвечает «145 пакетов, 23 потока» и не
 * отвечает на вопрос «а что там было». Счётчики говорят сколько; журнал
 * говорит что именно.
 *
 * Кольцо, а не растущий список: §5.2 требует предела на размер истории. Когда
 * место кончилось, самая старая запись затирается, и число потерянных
 * считается — «журнал полон» и «ничего не происходило» обязаны различаться.
 *
 * Имя цели хранится обрезанным. Полное имя датапату не нужно ни для одного
 * решения, а хранить чужие доменные имена дольше и шире, чем требуется, —
 * лишний риск в публичном продукте.
 */
#ifndef D2K_JOURNAL_H
#define D2K_JOURNAL_H

#include <stddef.h>
#include <stdint.h>

#include "d2k_track.h"

/* Обрезка имени. 63 значащих байта покрывают почти все настоящие имена и
 * держат запись в пределах одной строки вывода. */
#define D2K_JRN_NAME_MAX 63

/* Коды причин подозрения. Код, а не строка: контроллер обязан РАЗЛИЧАТЬ
 * причины — они ведут к разным следующим шагам, — а сравнивать поведение по
 * человеческому тексту значит сломать логику при первой правке формулировки.
 * Текст выводится из кода, а не наоборот: источник истины один. */
#define D2K_SUSPECT_RST      1  /* сброс в ответ на приветствие */
#define D2K_SUSPECT_REPEAT   2  /* приветствие повторено */
#define D2K_SUSPECT_SILENT   3  /* ответа на приветствие не было */
#define D2K_SUSPECT_RST_CUT  4  /* чужой сброс снят защитой */
#define D2K_SUSPECT_RST_AFTER_APP 5 /* RST после TLS app-data в любом направлении; измерить RX */
#define D2K_SUSPECT_FIN_RETRY 6 /* повтор FIN клиента без ответа после ответа сервера
                                  (с планом и без); только RX-замер */
#define D2K_SUSPECT_QUIC_STALL 7 /* QUIC замолчал после рукопожатия: сервер молчит,
                                    клиент повторяет; только замер данными QUIC */
/* Номер 9 был у D2K_SUSPECT_QUIC_NO_PROOF — калитка «поток QUIC истёк без
   прикладного доказательства» снята по полевому замеру 12.10.2026v
   (docs/field/2026-10-12g): отличить молчащий поток от здорового
   наблюдаемыми датапата нечем. Номер НЕ переиспользовать: панель и журналы
   прежних прогонов его помнят. */
/* TCP ВСТАЛ НА БЮДЖЕТЕ КОРОБКИ (задача 56, поле 04.10: mailsuite.com,
   www.romfea.gr в Safari). Сервер прислал данные и замолчал дольше RTO, пока
   соединение установлено и клиент его не закрывает; число пакетов с данными
   обеих сторон к началу тишины — в полосе бюджета коробки (num записи и
   события). Только RX-замер, с повторяемостью — как у позднего закрытия. */
#define D2K_SUSPECT_TCP_STALL 8
/* ПОЗДНЯЯ ТИШИНА ЗА ОКНОМ ОЧЕРЕДИ (этап 49). Заводит КОНТРОЛЛЕР по счётчикам
   conntrack своего наблюдения потоков, датапат его не шлёт: сервер уже
   отвечал, затем ни одного его пакета дольше двух шагов наблюдения, пока
   клиент послал не меньше трёх, соединение ESTABLISHED. Числа пакетов, не
   байты: повтор именно данных клиента ими не доказан. Только RX-замер, как у
   TCP_STALL, но без полосы бюджета. */
#define D2K_SUSPECT_LATE_SILENCE 10

/* Бюджет потока коробки по умолчанию — поле 04.10 (task-55-facts §1.2: 25–27
   пакетов с данными обеих сторон в 18/18 оборванных потоках). Измеренные
   бюджеты присылает контроллер (D2K_CMD_SET_STALL_BUDGETS). Полоса —
   бюджет ± D2K_TCP_STALL_SLACK: тот же разброс одной коробки, что у RX-приметы
   (core/include/d2k_volume.h, D2K_VOLUME_PACKET_SLACK; совпадение проверяет
   core/sched.c). Полоса и отделяет обрыв от keep-alive после полного ответа:
   простаивает соединение на любом числе пакетов, встаёт на обрыве — на
   бюджете. */
#define D2K_TCP_STALL_FIELD_BUDGET 25
#define D2K_TCP_STALL_SLACK 3
/* Сколько бюджетов коробок держит датапат (предел команды
   D2K_CMD_SET_STALL_BUDGETS). */
#define D2K_STALL_BUDGETS_MAX 8

const char *d2k_suspect_text(uint8_t code);

/* Коды причины, по которой применённый план НЕ ДОИСПОЛНЕН — то есть хотя бы
 * одна его посылка не покинула машину. Едут наружу телом D2K_EV_REFUSED сразу
 * за ключом потока (datapath/ctlsrv.c) и разбираются на приёме
 * (core/link.c).
 *
 * Код, а не текст, по той же причине, что и у подозрений выше: контроллер
 * обязан РАЗЛИЧАТЬ причины, а не сравнивать человеческие формулировки.
 *
 * D2K_REFUSE_NONE выделен нарочно и значит «причина не кодирована»: так
 * выглядит и запись старого датапата, и обычный отказ ПРИМЕНИТЬ план («плана
 * для этой цели нет»), который случается на каждом транзитном потоке и ничего
 * не говорит о нашем зонде. Контроллер обязан читать ноль именно так: это НЕ
 * «отправка не удалась по неизвестной причине». Остальные три кода означают
 * ровно одно — ОТКАЗ НА НАШЕЙ СТОРОНЕ, и по такому исходу нельзя записывать
 * ни свойство коробки, ни негодность плана: измерения просто не было. */
#define D2K_REFUSE_NONE      0  /* причина не кодирована (в т.ч. план не применялся) */
#define D2K_REFUSE_SEND      1  /* ядро отвергло посылку */
#define D2K_REFUSE_QUEUE     2  /* очередь отложенной отправки не приняла посылку */
#define D2K_REFUSE_TOO_LONG  3  /* посылка длиннее того, что унесёт способ отправки */
/* ПОТОК ИСПОРЧЕН: часть плана ушла на провод, остаток не ушёл, и чистого
 * выхода нет — отпустить оригинал значит послать те же байты дважды, не
 * отпустить значит потерять остаток. Отдельный код, а не «не кодирована»:
 * контроллер обязан отличать это и от обычного «плана для цели нет» (код 0,
 * случается на каждом транзитном потоке), и от «посылка не ушла, но поток
 * цел». Испорченный поток не даёт ни успеха, ни неудачи коробки (§2.4), но
 * запрещает применять к нему что-либо ещё. */
#define D2K_REFUSE_DAMAGED   4
/* ИСПОЛНИТЕЛЬ ОТКАЗАЛСЯ ПРИМЕНИТЬ НАЙДЕННЫЙ ПЛАН К ЭТОМУ ПАКЕТУ: якорь
 * невычислим, форма приветствия не та, байты собраны под другой вход и так
 * далее (причина — строкой в note записи, d2k_plan_apply её называет всегда).
 *
 * Отличается от нуля тем, что ноль значит «плана для цели нет» — обычное
 * состояние любого транзитного потока. Здесь план НАЙДЕН и ОТВЕРГНУТ нами, и
 * для потока СВОЕГО ЗОНДА это и есть результат опыта: зонд ушёл голым, а
 * коробка срезала его как без обхода. Поле 13.10.2026, forum.ru-board.com:
 * такой отказ случался 10 раз за 15 минут, события о нём не было вовсе
 * (refuse() молчал о зондовых потоках), и контроллер после одного повтора
 * записывал НАШ отказ в вину кандидату — рабочий приём (плотная серия с
 * битой суммой, три ServerHello на проводе) был выброшен.
 *
 * Код постоянный: тот же план на том же приветствии будет отвергнут снова.
 * Свойство коробки по нему не пишется — измерения не было (§2.4). */
#define D2K_REFUSE_NOT_APPLIED 5
/* ПОТОК КЛИЕНТА НЕ НЕСЁТ ТОГО, ЧТО ПЛАН ТРЕБУЕТ: план объявляет требования
 * к потоку (d2k_plan_flow_needs — выводятся из бит порчи), а этот поток им
 * не отвечает: сдвиг метки времени назад просит метку, которой клиент не
 * предлагает. Поле issue #7, 22.10.2026: ПК без метки времени — 13 из 13
 * «план не применён», телефоны с меткой — план исполняется. Прежде это
 * было нулём d2k_wire_build и текстом «буфер отправки кончился».
 *
 * Отдельный код, а не NOT_APPLIED: тот говорит о ПАКЕТЕ (якорь, форма), этот
 * — о КЛИЕНТЕ. Постоянен для этого клиента: тот же план на том же потоке
 * будет отвергнут снова. Свойство коробки по нему не пишется — измерения не
 * было; для контроллера это знак перемерить цель для этого клиента, а не
 * докладывать «план подтверждён» (замысел 2026-10-23, п. 5.3). */
#define D2K_REFUSE_FLOW_UNFIT 6
/* Local prerequisite unavailable (e.g. confirmed NAT tuple for fragments).
 * Transient, not a property of the remote path or a permanent plan defect. */
#define D2K_REFUSE_CONTEXT 7

/* D2K_JRN_EXCHANGE code values for protocol-level UDP proofs. */
#define D2K_UDP_PROOF_NONE            0
#define D2K_UDP_PROOF_VOICE_DISCOVERY 1
#define D2K_UDP_PROOF_STUN            2

/* RAW path evidence, never protocol/application success. Values do not overlap
 * TLS record types or parsed UDP proofs on the existing EXCHANGE wire. */
#define D2K_RAW_PROOF_ECHO           64
#define D2K_RAW_PROOF_PROGRESS       65
/* Endpoint-trial RAW path evidence on TCP: the first server reply whose ACK
 * covers the client bytes executed under the installed plan. Proves the path
 * answered this execution only, not the application or protocol. Generic RAW
 * trials (proved by exact flow guard) still require ECHO/PROGRESS. */
#define D2K_RAW_PROOF_REPLY          66
/* Cumulative TCP data acknowledged by the trial client after ClientHello.
 * Transport progress only. No claim about the requested HTTPS object. */
#define D2K_TCP_RX_PROGRESS          67

const char *d2k_refuse_text(uint8_t code);

enum {
    /* Приветствие с именем — TLS (ClientHello) или QUIC (Initial). Транспорт
     * не различается видом события: он лежит в самом ключе (d2k_key.proto,
     * d2k_track.h) — заводить отдельный вид под QUIC незачем и опасно, это
     * разошлось бы при первой же правке, если бы кто-то забыл держать два
     * места в согласии. */
    D2K_JRN_HELLO_SNI = 1,
    /* Приветствие TLS без имени — нормально (§5.3). Только TLS: у QUIC
     * d2k_quic_sni не различает «имени нет» от «не расшифровалось этими
     * ключами» (см. d2k_quic.h) — и то, и другое просто НЕ порождает никакого
     * события журнала (см. session.c, handle_udp), а не этот вид. */
    D2K_JRN_HELLO_NONAME,
    /* План применён. Какой именно — в plan_id записи; кладёт его
     * d2k_journal_add_applied. */
    D2K_JRN_PLAN_APPLIED,
    D2K_JRN_PLAN_REFUSED,      /* план не применён, причина в note */
    /* Обмен пошёл: с обратной стороны пришла нагрузка после приветствия.
     * code — тип первой TLS-записи, num — сколько байт. Это НАБЛЮДЕНИЕ, а не
     * приговор «работает»: §4.2 требует различать уровни доказательства, и
     * различает их тот, кто принимает решение, а не тот, кто смотрит.
     * Для UDP: code=0, num — длина первой обратной датаграммы, в том числе
     * пустой; протокол ответа здесь НЕ проверен. */
    D2K_JRN_EXCHANGE,
    /* Пойманная форма приветствия. Байты лежат не здесь: журнал ограничен по
     * размеру записи, а приветствие бывает в килобайт. Здесь только отметка,
     * что поймано, а байты забирает d2k_session_shape. */
    D2K_JRN_SHAPE,
    /* Подозрение на сбой. Именно подозрение: §2.4 запрещает превращать
     * наблюдение в диагноз. Что именно замечено — в note. */
    D2K_JRN_SUSPECT,
    /* СУДЬБА ИСПОЛНЕНИЯ. PLAN_APPLIED остаётся локальной записью подготовки,
     * но не отправляется контроллеру как доказательство исполнения.
     * Только DONE преобразуется в D2K_EV_APPLIED (новый wire-код 0x0009):
     * ОС приняла все сырые посылки, включая отложенные, и вердикт оригинала.
     * UNSENT — когда хотя бы одна операция не выполнена; code несёт
     * D2K_REFUSE_*, plan_id — ID этой попытки. DONE не доказывает доставку. */
    D2K_JRN_PLAN_DONE,
    D2K_JRN_PLAN_UNSENT,
    /* Поток испорчен недоисполнением. Пишется В МОМЕНТ установления
       повреждения, а не при следующем пакете: замолчавший поток следующего
       пакета может не прислать вовсе, и факт потерялся бы. Один раз на
       попытку — события лосси по контракту (d2k_ctl.h). */
    D2K_JRN_PLAN_DAMAGED,
    /* ПОЯВЛЕНИЕ ПОТОКА БЕЗ РАСПОЗНАННОГО ПРОТОКОЛА (этап 42): первая нагрузка
       клиента TCP/UDP — не TLS/HTTP/QUIC/STUN/голос, не зонд. Один раз на
       поток, не на пакет; с наблюдённой стороной клиента (d_client_side, ноль
       — не известна). Это ФАКТ СУЩЕСТВОВАНИЯ: ни протокола, ни успеха, ни
       подозрения в нём нет, и подбора он не запускает. Объём ограничен в
       session.c (D2K_FLOW_FACT_*), подавленное считается. */
    D2K_JRN_FLOW,
    /* ИТОГ ПОЗДНЕГО НАБЛЮДЕНИЯ ТОЧНОГО ПОТОКА (этап 49): code — D2K_LATEOBS_*
       (d2k_lateobs.h), num — сколько повторов сегмента с данными видно,
       d_client_side — сторона клиента. Один на наблюдение. */
    D2K_JRN_LATE_OBS,
    D2K_JRN_PREFLIGHT_START,
    D2K_JRN_PREFLIGHT_HANDOVER,
    D2K_JRN_PREFLIGHT_GAVE_UP
};

/* Применялся ли план к потоку, о котором подозрение. Ноль — «не сказано»:
   так выглядит подозрение от службы, которая про это поле не знает. */
/* Observed initiating endpoint in the canonical flow key. */
#define D2K_CLIENT_SIDE_UNKNOWN 0
#define D2K_CLIENT_SIDE_LOW 1
#define D2K_CLIENT_SIDE_HIGH 2
#define D2K_PLANNED_UNKNOWN 0
#define D2K_PLANNED_YES     1
#define D2K_PLANNED_NO      2

#define D2K_JOURNAL_FLOW_IDENTITY 1
typedef struct {
    uint8_t flow_epoch[16];
    uint64_t flow_incarnation;
    uint64_t at_ns;
    uint64_t execution_id;
    d2k_binding_context binding;
    d2k_key  key;
    uint8_t  kind;
    /* Для D2K_JRN_SUSPECT — код причины подозрения (D2K_SUSPECT_*), для
     * D2K_JRN_PLAN_UNSENT — код причины недоисполнения (D2K_REFUSE_*). Для
     * остального ноль. Одно поле на два разных пространства кодов: их
     * различает вид записи, и без вида ни один из них не читается вовсе. */
    uint8_t  code;
    uint8_t  name_len;
    /* Число при записи: байты обмена для D2K_JRN_EXCHANGE, K для PREFLIGHT_*,
     * позиция разреза TLS для D2K_JRN_PLAN_APPLIED с record-boundary.
     * Ноль для остальных применений. */
    uint32_t num;
    uint64_t preflight_elapsed_ns; /* preflight: time since client SYN */

    /* Подробности наблюдения — то, ЧЕМ подозрительный пакет отличался от
     * остальных в том же потоке. Для подозрения по сбросу это и есть
     * отпечаток поведения (§3.3): без него в каталоге лежал бы факт «был
     * сброс», по которому одну коробку от другой не отличить.
     *
     * Ориентир (ref_ttl) взят из ЭТОГО ЖЕ потока, поэтому разность
     * осмысленна и на чужой линии, где абсолютные значения другие. */
    uint8_t  d_ttl;      /* TTL подозрительного пакета */
    uint8_t  d_ref_ttl;  /* TTL того, что отвечало по этому соединению */
    uint8_t  d_tos;
    uint16_t d_ipid;
    /* EXCHANGE: сервер прислал ServerHello (см. d2k_jrn_detail ниже). */
    uint8_t  d_server_hello;
    /* ПРИМЕНЯЛСЯ ЛИ ПЛАН К ЭТОМУ ПОТОКУ (D2K_PLANNED_*).
     *
     * Значимо у D2K_JRN_SUSPECT и заведено измеренной причиной. Поле
     * 18.09.2026: подозрение приходило через две секунды после подтверждения
     * плана — о потоке, начатом ДО того, как план доехал. Такой поток шёл без
     * обхода, и уликой против плана он не является; контроллер же считал его
     * деградацией и прекращал наблюдение.
     *
     * Три состояния, а не флаг: «не сказано» нужно старой службе, у которой
     * поля нет. Молча принять её ноль за «план не применялся» значило бы
     * сменить смысл её подозрений задним числом (§2.4). */
    uint8_t  d_planned;
    uint8_t  d_client_shape;
    uint8_t  d_client_side;
    /* Идентификатор применённого плана (REC_ID). Значим при
     * kind == D2K_JRN_PLAN_APPLIED и у записей о судьбе посылок
     * (D2K_JRN_PLAN_DONE/D2K_JRN_PLAN_UNSENT), у остального нули.
     *
     * Отдельным полем, а не через name: имя приходит из сети и потому
     * чистится под печать — всё вне 0x20..0x7e заменяется точкой (см.
     * d2k_journal_add ниже). Идентификатор двоичный, такая чистка испортила
     * бы его молча, и «план применился» приписалось бы не тому плану. */
    uint8_t  plan_id[D2K_PLAN_ID_LEN];
    uint8_t  trial_id[D2K_TRIAL_ID_LEN];
    char     name[D2K_JRN_NAME_MAX + 1];
    /* Строковый литерал причины. Владения нет и не нужно: причины приходят
     * литералами из датапата и живут столько же, сколько программа. */
    const char *note;
} d2k_jrn_entry;

typedef struct d2k_journal d2k_journal;

/* cap == 0 создаёт журнал, который ничего не хранит, и это законный режим:
 * на коробке со 128 МБ журнал можно выключить, не выключая наблюдение. */
d2k_journal *d2k_journal_new(size_t cap);
void         d2k_journal_free(d2k_journal *j);

/* name/name_len — имя цели, если оно есть. Обрезается молча: обрезка здесь
 * не потеря данных, а объявленное свойство. */
/* Подробности наблюдения. NULL, когда их нет. */
typedef struct {
    uint8_t  ttl;
    uint8_t  ref_ttl;
    uint8_t  tos;
    uint16_t ipid;
    /* EXCHANGE: сервер прислал ServerHello. Это приёмка вопроса, а не
       уровень доказательства: см. is_server_hello в d2k_tls.h. */
    uint8_t  server_hello;
    /* См. d_planned у записи: сюда его кладёт тот, кто подозрение поднимает. */
    uint8_t  planned;
    uint8_t  client_shape;
    uint8_t  client_side;
    uint8_t flow_epoch[16];
    uint64_t flow_incarnation;
} d2k_jrn_detail;

void d2k_journal_add(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                     uint8_t kind, uint8_t code, uint32_t num,
                     const d2k_jrn_detail *det,
                     const uint8_t *name, size_t name_len, const char *note);

/* Immutable preflight fact: num is K; side identifies the initiating endpoint
 * in the canonical key. Binding/trial are context, never application proof. */
void d2k_journal_add_preflight(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
    uint8_t kind, uint32_t pieces, uint64_t elapsed_ns, uint8_t client_side,
    const uint8_t *plan_id, const uint8_t *trial_id,
    const d2k_binding_context *binding);

/* Запись D2K_JRN_PLAN_APPLIED с идентификатором применённого плана
 * (d2k_plan_id, D2K_PLAN_ID_LEN байт; NULL — идентификатора нет, поле
 * останется нулевым).
 *
 * Своя функция, а не ещё один аргумент d2k_journal_add: идентификатор есть
 * ровно у одного вида записи, а добавленный всем аргумент пришлось бы
 * писать нулём в двух десятках вызовов, где он ничего не значит. */
void d2k_journal_add_applied(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                             const uint8_t *plan_id, const uint8_t *trial_id);
void d2k_journal_add_applied_note(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                                  const uint8_t *plan_id, const uint8_t *trial_id,
                                  uint16_t record_boundary, const char *note);

/* Запись D2K_JRN_PLAN_REFUSED с КОДОМ причины и идентификаторами попытки.
 *
 * Своя функция рядом с _applied и по той же причине: код и идентификаторы
 * значимы ровно у этого вида записи. d2k_journal_add оставлен для отказов без
 * кода («плана для этой цели нет»), которых на транзитном потоке большинство. */
void d2k_journal_add_refused(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                             uint8_t code, const uint8_t *plan_id,
                             const uint8_t *trial_id, const char *note);

/* Запись о судьбе посылок: kind — D2K_JRN_PLAN_DONE либо D2K_JRN_PLAN_UNSENT,
 * code — D2K_REFUSE_* (значим только у UNSENT), plan_id — тот же
 * идентификатор, что у APPLIED (NULL — его нет, поле останется нулевым).
 *
 * Не третий аргумент d2k_journal_add_applied: у той одна-единственная роль —
 * «план применён», и превратить её в общую функцию с видом записи значило бы
 * получить два вызова, отличающиеся одним числом, там, где смысл разный. */
void d2k_journal_add_fate(d2k_journal *j, uint64_t at_ns, const d2k_key *key,
                          uint8_t kind, uint8_t code, const uint8_t *plan_id,
                          const uint8_t *trial_id);

/* Итог позднего наблюдения (этап 49) с токеном наблюдения в trial_id. */
void d2k_journal_add_lateobs(d2k_journal *j, uint64_t at_ns, const d2k_key *key, uint8_t code,
                             uint32_t repeats, const d2k_jrn_detail *det,
                             const uint8_t token[D2K_TRIAL_ID_LEN]);

void d2k_journal_add_suspect_request(d2k_journal *, uint64_t, const d2k_key *,
    uint8_t, const d2k_jrn_detail *, const d2k_udp_request_context *);

/* Snapshot the observed execution before the flow can be replaced. */
void d2k_journal_add_suspect_bound(d2k_journal *, uint64_t, const d2k_key *,
    uint8_t, uint32_t, const d2k_jrn_detail *, const d2k_flow *);
/* Обмен (ответ сервера) с идентичностью исполнения ПОТОКА (этап 36): тот же
   снимок, что у подозрения — plan_id, trial_id, execution_id, binding в момент
   исполнения, не текущая запись таблицы. Поток без исполнения — без неё. */
void d2k_journal_add_exchange_bound(d2k_journal *j, uint64_t at_ns,
    const d2k_key *key, uint8_t code, uint32_t num, const d2k_jrn_detail *detail,
    const d2k_flow *flow);

/* Typed UDP response evidence keeps the matched request's context and size. */
void d2k_journal_add_udp_proof(d2k_journal *, uint64_t, const d2k_key *,
    uint8_t code, uint32_t bytes, const d2k_udp_request_context *);

/* Copies the context selected by the execution, never today's table entry. */
void d2k_journal_add_fate_bound(d2k_journal *, uint64_t, const d2k_key *,
    uint8_t kind, uint8_t code, const uint8_t *plan_id, const uint8_t *trial_id,
    uint64_t execution, const d2k_binding_context *);

/* Записи от старой к новой. i от 0 до d2k_journal_count()-1. */
size_t               d2k_journal_count(const d2k_journal *j);
const d2k_jrn_entry *d2k_journal_at(const d2k_journal *j, size_t i);

/* Сколько записей затёрто по кругу. */
uint64_t d2k_journal_dropped(const d2k_journal *j);

/* Сколько записей добавлено ЗА ВСЁ ВРЕМЯ. Нужно тому, кто вычитывает журнал
 * порциями: разница с прошлым разом говорит, сколько появилось нового, а если
 * нового больше, чем вмещает кольцо, — сколько он пропустил. Без этого счётчика
 * «журнал полон» и «ничего не происходило» для читателя неразличимы. */
uint64_t d2k_journal_added(const d2k_journal *j);

#endif /* D2K_JOURNAL_H */
