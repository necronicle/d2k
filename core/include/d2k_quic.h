/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_quic.h — разбор QUIC Initial: узнать пакет и достать имя сайта.
 *
 * Браузеры всё чаще ходят по HTTP/3 поверх QUIC/UDP, а не по TLS поверх TCP.
 * Чтобы привязать обход к имени сайта, как это уже делает datapath/tls.c для
 * TCP, имя нужно достать из QUIC — но там оно не лежит открытым текстом: имя
 * (SNI) — часть ClientHello, а ClientHello — часть первого пакета соединения
 * (Initial), который зашифрован.
 *
 * ПОЧЕМУ ЭТО ВООБЩЕ МОЖНО СДЕЛАТЬ БЕЗ УЧАСТИЯ СТОРОН. Ключи Initial выводятся
 * не из секрета, а из идентификатора соединения (DCID), который сам лежит в
 * заголовке открытым текстом (RFC 9001 §5.2). Расшифровать клиентский Initial
 * может кто угодно на пути — просто взяв DCID из того же пакета и повторив
 * HKDF. Это не дыра в протоколе, а осознанное свойство: защита здесь — не от
 * подглядывания (от него защиты и не обещано), а от порчи неверсионными
 * посредниками (RFC 9001 §5.2: "This protection is not intended to provide
 * confidentiality... It is provided to protect QUIC packets from middleboxes
 * ... injecting or modifying packets"). Коробки провайдера именно этим и
 * пользуются, чтобы достать SNI и решить, резать соединение или нет; этот
 * модуль делает ту же арифметику, только ради противоположной цели.
 *
 * ДВЕ ВЕРСИИ, ДВЕ КОНСТАНТЫ. RFC 9369 (QUIC v2) намеренно меняет соль вывода
 * ключей, метки HKDF и даже нумерацию битов типа пакета — ровно затем, чтобы
 * коробка, зашитая на v1, спотыкалась. Обе функции здесь различают версию по
 * полю Version и не предполагают v1 умолчанием: захардкоженная на v1 сборка
 * не узнала бы v2-пакет вовсе, что и есть та самая ловушка (см. test_quic.c —
 * оба вектора, RFC 9001 A.2 и RFC 9369 A.2, проверены по отдельности).
 *
 * Статические d2k_quic_sni/client_hello по-прежнему смотрят строго на один
 * буфер вызывающего. Для живого UDP-потока есть отдельный ограниченный
 * d2k_quic_assembly: он хранит Initial-контекст и карту CRYPTO, связывает
 * датаграммы по DCID/version и не смешивает потоки. При переполнении границы
 * он честно остаётся незавершённым — имя не выдумывается.
 */
#ifndef D2K_QUIC_H
#define D2K_QUIC_H

#include <stddef.h>
#include <stdint.h>

#include "d2k_crypto.h" /* D2K_WARN_UNUSED и примитивы, на которых стоит расшифровка */
#include "d2k_quicwire.h"

/* Верхняя граница состояния CRYPTO для одного живого QUIC-потока. Это не
 * попытка угадать размер ClientHello: при превышении границы сборка честно
 * остаётся незавершённой и датапат пропускает трафик. Размер фиксирован, чтобы
 * на горячем пути не было malloc/realloc. */
#define D2K_QUIC_ASSEMBLY_MAX 2048

typedef struct {
    uint8_t active;
    uint8_t early_sni; /* SNI complete before ClientHello in the first Initial of this DCID */
    uint32_t version;
    uint8_t dcid[D2K_QW_CID_MAX];
    size_t dcid_len;
    d2k_qw_keys keys;
    uint64_t largest_pn;
    uint8_t have_pn;
    uint8_t stream[D2K_QUIC_ASSEMBLY_MAX];
    uint8_t seen[(D2K_QUIC_ASSEMBLY_MAX + 7) / 8];
    /* Дальний конец кадров CRYPTO, в том числе не легших в буфер (задача 66):
       приветствие с постквантовым key_share длиннее буфера, и судить о его
       конце по одному префиксу нельзя. */
    uint64_t crypto_end;
} d2k_quic_assembly;

/* Узнаёт QUIC Initial ПО ЗАЩИЩЁННЫМ байтам — ключи не выводятся, крипто не
 * трогается вовсе. Работает потому, что защита заголовка (RFC 9001 §5.4.1)
 * закрывает только младшие 4 бита первого байта (зарезервированные биты и
 * длину номера пакета) и сам номер пакета — а два бита ТИПА длинного
 * заголовка (маска 0x30) остаются открытыми всегда, для ОБЕИХ версий.
 * Именно на этом стоит и датапат провайдера, и этот разбор.
 *
 * Возвращает 1, если p[0..n) — заголовок Initial версии 1 (RFC 9000) или
 * версии 2 (RFC 9369): длинный заголовок, тип "Initial" для СВОЕЙ версии
 * (типы перенумерованы между версиями — v1-Initial=0, v2-Initial=1, RFC 9369
 * §3.2), и все поля заголовка (DCID, SCID, токен, поле длины, да ещё и 16
 * байт на выборку для снятия защиты, RFC 9001 §5.4.2) целиком помещаются в n.
 *
 * Возвращает 0 на мусоре, на пакете другого типа (0-RTT/Handshake/Retry/
 * Version Negotiation) и на обрезанной датаграмме — все три варианта ЧЕСТНОЕ
 * «это не то, что мы умеем достать», а не ошибка использования: вызывающий
 * на горячем пути не обязан различать причину, только решить, пробовать ли
 * дальше d2k_quic_sni. */
int d2k_quic_is_initial(const uint8_t *p, size_t n);

/* Достаёт имя сайта (SNI) из ClientHello внутри QUIC Initial: снимает защиту
 * заголовка, выводит ключи ИЗ ЭТОГО ЖЕ DCID, расшифровывает, собирает кадры
 * CRYPTO по смещениям (они могут идти не по порядку передачи и с пропусками
 * — см. шапку quic.c) и разбирает ClientHello внутри получившегося потока.
 *
 * Возвращает 0 и заполняет out найденным именем (с завершающим нулём), ЕСЛИ
 * ВСЁ сразу: пакет — Initial, шифротекст проходит проверку тега AEAD ключами
 * из его же DCID, резервные биты заголовка после снятия обеих защит нулевые
 * (RFC 9000 §17.2 — иначе PROTOCOL_VIOLATION), кадры CRYPTO складываются в
 * ClientHello без разрыва хотя бы до конца расширения server_name, и это имя
 * целиком (вместе с завершающим нулём) помещается в cap байт out.
 *
 * Возвращает -1 во ВСЕХ остальных случаях — мусор, обрезанный вход,
 * неизвестная версия, чужой пакет, не раскрывшийся этими ключами (см.
 * предупреждение в шапке quic.c: пакет, ПОХОЖИЙ на нужный, но не
 * расшифровавшийся, — не более чем похож), ClientHello без имени (ECH,
 * возобновление сессии — законное состояние, не ошибка сети), разрыв в
 * кадрах CRYPTO раньше конца имени, имя не помещается в cap. out НЕ трогается
 * ни в одном из этих случаев — тот же контракт, что у d2k_aes128_gcm_decrypt
 * (d2k_crypto.h): молча принять нетронутый out за настоящее имя нельзя,
 * поэтому возврат отмечен D2K_WARN_UNUSED.
 *
 * Без выделений памяти: вся работа — на стеке фиксированного размера и по
 * буферу вызывающего, см. шапку файла и D2K_QUIC_MAX_DGRAM в quic.c. */
D2K_WARN_UNUSED
int d2k_quic_sni(const uint8_t *p, size_t n, char *out, size_t cap);

/* Достаёт ОТКРЫТЫЙ ClientHello целиком — тот же путь, что у d2k_quic_sni
 * (снять защиту, вывести ключи из DCID, расшифровать, собрать кадры CRYPTO),
 * но отдаёт не имя, а само сообщение рукопожатия: заголовок Handshake (тип
 * 0x01 и три байта длины) и тело.
 *
 * Нужен тому, кто собирает ДРУГОЙ Initial из этого (core/quichello.c): без
 * открытых байт приветствия подменить в нём имя нельзя, а собрать своё
 * приветствие вместо снятого значило бы мерить своей формой вместо
 * клиентской.
 *
 * Возвращает 0 и заполняет out/out_len, если сообщение собралось ЦЕЛИКОМ по
 * своей же заявленной длине. -1 — всё остальное, включая «собралось только
 * начало»: половина приветствия не приветствие, и достраивать её нечем. */
D2K_WARN_UNUSED
int d2k_quic_client_hello(const uint8_t *p, size_t n,
                          uint8_t *out, size_t cap, size_t *out_len);

/* 1 — датаграмма это расшифровываемый Initial, чьи кадры CRYPTO начинают
 * ClientHello, но его заявленная длина больше собранного: остаток приветствия
 * едет следующей датаграммой (браузер с постквантовым key_share). Такой
 * снимок — обрывок, а не форма клиента: мерить им цель нельзя. 0 — всё
 * остальное (целое приветствие, не Initial, не ClientHello). */
int d2k_quic_hello_incomplete(const uint8_t *p, size_t n);

/* 1 — датаграмма это Initial, в расшифрованных кадрах которого есть байт
 * потока CRYPTO со смещением 0. По нему датапат узнаёт НАЧАЛО полёта
 * приветствия (в том числе повтор после Retry/PTO), которому уже
 * установленный план обязан снова применить воздействие: замер применяет
 * приманку к каждому Initial, включая Retry (core/quicprobe.c, qp_arm_*).
 * 0 — всё остальное. */
D2K_WARN_UNUSED
int d2k_quic_initial_crypto_start(const uint8_t *p, size_t n);

/* ClientHello из НЕСКОЛЬКИХ Initial одного полёта (задача 66): приветствие
 * Chrome с ML-KEM едет двумя датаграммами. Все датаграммы обязаны нести один
 * DCID и одну версию — иначе это разные полёты (Retry), и склейки нет. 0 —
 * сообщение собрано целиком по своей заявленной длине; половина
 * приветствия — -1, out не трогается. */
D2K_WARN_UNUSED
int d2k_quic_dgrams_hello(const uint8_t *const *dg, const size_t *len, size_t n,
                          uint8_t *out, size_t cap, size_t *out_len);

/* Имя (SNI) из уже собранного ClientHello. 0 — успех, -1 — имени нет. */
D2K_WARN_UNUSED
int d2k_quic_hello_name(const uint8_t *ch, size_t n, char *out, size_t cap);
int d2k_quic_hello_sni_mid(const uint8_t *ch, size_t n, uint64_t *mid);

/* РАЗРЕЗ CLIENTHELLO НА КАДРЫ CRYPTO ВНУТРИ ОДНОГО INITIAL (задача 40).
 *
 * Раскрывает первый пакет датаграммы ключами из его DCID и перекладывает
 * CRYPTO: кадр, в котором лежит середина имени, режется надвое, хвост идёт
 * первым; прочие кадры CRYPTO и PING
 * сохраняются, место под заголовок нового кадра берётся из PADDING. Пакет
 * запечатывается теми же ключами с тем же номером: длина датаграммы,
 * версия, DCID, SCID, токен и номер пакета не меняются, склеенный за ним
 * хвост датаграммы переносится как есть. Одна функция для вопроса замера
 * (core/quicprobe.c) и для исполнителя плана (datapath/plan_apply.c): что
 * мерили, то и исполняется.
 *
 * Две датаграммы вместо одной здесь не делаются намеренно: второму пакету
 * нужен свой номер, а следующий номер уже принадлежит клиенту — сервер
 * отбросил бы его настоящий пакет как повтор.
 *
 * 0 — out[0..n) собран (cap >= n). D2K_QUIC_SPLIT_NO_NAME — имя не
 * собирается из CRYPTO ЭТОЙ датаграммы (ClientHello с ML-KEM, имя во второй
 * датаграмме): разрез вне имени никто не мерил, и имя всё равно ушло бы
 * целиком — отказ (задача 40, круг 1). -1 — не Initial v1/v2, тег не
 * сошёлся, в пакете кадр, кроме CRYPTO/PING/PADDING, или добивки не хватает
 * под заголовок второго кадра. При отказе out не считается собранным. */
#define D2K_QUIC_SPLIT_NO_NAME (-2)
/* Способ split_datagrams неприменим к этому входу: у клиента один Initial,
   второй датаграммы для разреза нет (не ошибка разбора и не «не повезло»). */
#define D2K_QUIC_SPLIT_NOT_APPLICABLE (-3)
D2K_WARN_UNUSED
int d2k_quic_initial_split_crypto(const uint8_t *in, size_t n,
                                  uint8_t *out, size_t cap, size_t *out_len);
/* Разрез по координате середины SNI из СОБРАННОГО ClientHello (поток CRYPTO,
   не с нуля этой датаграммы): для второй/следующей Initial пачки. */
int d2k_quic_initial_split_crypto_at(const uint8_t *in, size_t n, uint64_t sni_mid,
                                     uint8_t *out, size_t cap, size_t *out_len);
int d2k_quic_assembly_sni_mid(const d2k_quic_assembly *a, uint64_t *mid);

/* Разрез ClientHello ДВУМЯ датаграммами, когда обе уже прислал клиент.
 * Оба Initial одного полёта (один DCID/SCID/версия), их CRYPTO-поток
 * собирается и режется посередине SNI: хвост кладётся в одну датаграмму,
 * начало — в другую, с прежними номерами пакетов, длинами и заголовками.
 * Клиент действительно отправил оба номера, поэтому сервер вправе подтвердить
 * оба, а клиент не увидит подтверждения неотправленного пакета. Для одного
 * Initial невозможна: второго номера пакета у середины нет. */
D2K_WARN_UNUSED
int d2k_quic_initial_split_datagrams(const uint8_t *in0, size_t n0,
                                     const uint8_t *in1, size_t n1,
                                     uint8_t *tail, size_t tail_cap, size_t *tail_len,
                                     uint8_t *head, size_t head_cap, size_t *head_len);

/* То же для НЕСКОЛЬКИХ Initial клиента (2..8): выход в порядке входа,
 * tail_index — какая датаграмма первой несёт хвост с середины SNI. */
int d2k_quic_initial_split_datagrams_n(const uint8_t *const *dg, const size_t *len,
                                       size_t n, uint8_t *out, size_t out_cap,
                                       size_t out_stride, size_t *out_len,
                                       size_t *tail_index);
/* Проверка, что датаграмма — хвост такого разреза (Initial с CRYPTO, ни один
   кадр CRYPTO не начинается с нуля). Нужна исполнителю, чтобы qsplit=2 не
   выдавал нетронутый одиночный Initial за уже исполненную пару. */
D2K_WARN_UNUSED
int d2k_quic_initial_split_tail(const uint8_t *p, size_t n);

/* Stateful counterpart for a real UDP flow. Feed Initial datagrams in any
 * order; return 0 while the contiguous CRYPTO prefix has no SNI, 1 when the
 * ClientHello contains a complete SNI, and -1 for a packet that cannot belong
 * to this context. The context is owned by the caller and has no allocation. */
void d2k_quic_assembly_init(d2k_quic_assembly *a);
D2K_WARN_UNUSED
int d2k_quic_assembly_feed(d2k_quic_assembly *a, const uint8_t *p, size_t n,
                           char *out, size_t cap);

/* 1 — ClientHello «вероятно целый»: кадры CRYPTO дошли до конца, заявленного
 * заголовком Handshake, и в буфере нет дыр. Имя — не то же самое: Chrome
 * переставляет расширения, и имя бывает в первой датаграмме, а приветствие
 * кончается во второй. */
int d2k_quic_assembly_complete(const d2k_quic_assembly *a);
int d2k_quic_early_sni(const uint8_t *p, size_t n, const char *expected);

#endif
