/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

/* compose.c — свойства пересобирающей коробки и вывод плана для TCP.
 * Контракт и обоснования — в шапке d2k_compose.h; здесь реализация и то, что
 * относится именно к ней.
 *
 * ПОЧЕМУ D2K_PROPS_ASK ТЕПЕРЬ ШЛЁТ В СЕТЬ (задача 5, шаг 0).
 *
 * Пять Go-вопросов (internal/classify/properties.go, PropProbes) двойного
 * назначения: план, которым спрашивают, и есть план, которым обходят, если
 * вопрос пройдёт. На проводе это:
 *   - перекрытие слева — сегмент с seq ЛЕВЕЕ настоящих данных (seqovl);
 *   - счёт дубликатов, контрольная сумма, разбор протокола — фальшивка с
 *     ЗАВЕДОМО БИТОЙ TCP-суммой перед настоящей нагрузкой (poison badsum);
 *   - порядок сегментов — куски посланы НЕ в порядке их положения в потоке.
 * Всё это — управление seq/суммой/порядком отправки НИЖЕ уровня обычного
 * подключённого сокета: обычный SOCK_STREAM получает от ядра ПРАВИЛЬНУЮ сумму
 * на каждый сегмент автоматически, и подделать её без пакетного доступа
 * невозможно из пространства пользователя (см. d2k_meas — cuts_valid/
 * send_all там честно ограничены обычным возрастающим разрезом, meas.c).
 *
 * До этой задачи спросить было физически нечем: протокол связи с датапатом
 * (core/link.c, d2k_link.h) поднимала ПАРАЛЛЕЛЬНАЯ задача 4, и на момент
 * задачи 3 он не существовал — отсюда честный вектор из одних
 * D2K_P_UNKNOWN, который эта функция отдавала раньше (подробное рассуждение,
 * почему имитация измерения чужим приёмом была бы ХУЖЕ отказа, — в отчёте
 * задачи 3). Задача 4 эту связь дала (слияние 308cc44), и зависимость,
 * не объявленная в плане, закрывается здесь явно: d2k_props_ask ставит
 * план датапату командой SET_NAME (d2k_link_set_name), дожидается
 * подтверждения (D2K_EV_ACK), делает ОДНО обращение к цели СВОИМ вариантом
 * connect+одна посылка (props_ask_contact — не d2k_meas_once напрямую: тот
 * метит зонд, а этот обязан идти НЕПОМЕЧЕННЫМ, иначе план мимо очереди —
 * см. её большой комментарий и находку 2 ревью 11.09), и читает исход
 * СТРОГО по событию обмена ЭТОГО ЖЕ ПОТОКА (D2K_EV_EXCHANGE с ключом,
 * сверенным против местных и целевых адреса:порта — находка 1 того же
 * ревью, — и наблюдение d2k_ev_outer_appdata) — НЕ по тому, что вернул локальный
 * recv(): обратное направление почти всегда слепо для аппаратной разгрузки
 * роутера, а датапат (NFQUEUE) стоит ДО неё
 * (см. большой комментарий у seen_types/d2k_ev_outer_appdata, d2k_link.h).
 *
 * ПОЧЕМУ ПЛАНЫ СОБИРАЮТСЯ В TLV ЗДЕСЬ, А НЕ ЧЕРЕЗ *_plan_text НИЖЕ.
 * Функции ...plan_text в этом файле строят ЧЕЛОВЕЧЕСКУЮ форму плана
 * (d2k-plan N N\n...) — ту, что хранит каталог (d2k_cat_plan.text) и
 * печатает Go Plan.Text(). Исполнитель на датапате читает ТОЛЬКО
 * каноническую TLV-форму (datapath/include/d2k_plan.h: «разборщик текста
 * здесь был бы лишней поверхностью для ошибок в компоненте, чей вход
 * приходит из сети»), а компилятора «текст → TLV» на C-стороне нет и не
 * планируется (то же решение — docs/decisions/0002, зеркало Go, где этим
 * занимается ТОЛЬКО internal/plan, а не датапат). Строить текст, которому
 * всё равно нечем стать TLV, и парсить его тут же обратно — не перенос
 * логики, а лишний шов. Пяти зондам d2k_props_ask нужны ровно пять МАЛЫХ,
 * заранее известных по форме планов — они собираются в TLV прямо здесь,
 * маленькими помощниками ниже (tlv_rec/tlv_header и *_plan_tlv), по той же
 * раскладке полей, что datapath/plan_parse.c читает и internal/plan/tlv.go
 * пишет (коды записей и якоря — их приватное зеркало, не общий заголовок:
 * ни plan_internal.h, ни recID и т.п. в tlv.go не экспортированы НИКУДА —
 * см. комментарий у enum ниже). Совпадение раскладки проверяется тем же
 * способом, что и весь этот модуль с задачи 4 — настоящим ctlprobe
 * (test_compose.c), а не сравнением исходников на глаз.
 *
 * ПОЧЕМУ CONTROL ИДЁТ В ФАЛЬШИВКУ ВЕРБАТИМ, А НЕ ЧЕРЕЗ build_decoy_hello.
 * Вопросам «счёт дубликатов» и «разбор протокола» нужна приманка похожая на
 * целое приветствие (properties.go: duplicatesPlan/parseProtocolPlan берут
 * plan.Hello(decoy,0)). d2k_compose ниже синтезирует её профилем
 * (build_decoy_hello), потому что у него на входе только ИМЯ decoy строкой —
 * никаких снятых байт. У d2k_props_ask на входе НАСТОЯЩИЙ захват — control,
 * приветствие ДРУГОГО имени, снятое датапатом с живого клиента (того же
 * рода снимок, что и trigger). Синтезировать из него заново профилем —
 * отбросить более достоверные байты ради менее достоверных без единой
 * причины; этот модуль настаивает на настоящих байтах везде (см. шапку
 * d2k_meas.h про то, чего стоил самодельный hello 06.09.2026) — здесь тот же
 * принцип просто применён к байтам, которые уже есть на руках.
 *
 * ДВА ОСОЗНАННЫХ ДОЛГА этой реализации (снять в круге планировщика, задача 5
 * шаги 1-5, не здесь) — полное рассуждение в doc-комментарии d2k_props_ask,
 * d2k_compose.h: (1) план последнего проваленного зонда не снимается с
 * датапата при полном провале — DEL_NAME отсюда не зовётся; (2)
 * D2K_PROPS_ASK_WAIT_MS ниже — одно унаследованное число на два РАЗНОРОДНЫХ
 * ожидания (локальный ack и сетевой обмен), для этого применения не
 * измеренное.
 */
#define _POSIX_C_SOURCE 200809L
#include "../datapath/include/d2k_capture.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "d2k_compose.h"
#include "d2k_preflight_plan.h"
#include "d2k_compose_internal.h" /* прототипы четырёх сборщиков TLV ниже — не наложением, а для planlab, см. её шапку */
#include "d2k_hello.h"
#include "d2k_link.h"
#include "d2k_quicprobe.h" /* d2k_quic_arm: перевод подобранного плеча в текст плана */
#include "d2k_plan.h" /* datapath/include — D2K_POISON_BADSUM, тот же публичный контракт, что уже читает d2k_link.h через d2k_ctl.h */
/* 266 имён-кандидатов белого списка, сгенерированы core/Makefile'ом из
 * profiles/tcp1620_whitelist.txt (вывод сборки, в git не идёт — как
 * hello_profiles.inc). Объявляет d2k_tcp1620_whitelist[] и его размер. */
#include "tcp1620_whitelist.inc"

size_t d2k_net_whitelist_count(void) {
    return sizeof d2k_tcp1620_whitelist / sizeof d2k_tcp1620_whitelist[0];
}
const char *d2k_net_whitelist_name(size_t i) {
    return i < d2k_net_whitelist_count() ? d2k_tcp1620_whitelist[i] : NULL;
}

/* --------------------------------------------------------------------
 * Сборка канонической TLV-формы плана — см. большой комментарий в шапке
 * файла ("ПОЧЕМУ ПЛАНЫ СОБИРАЮТСЯ В TLV ЗДЕСЬ"). Коды записей и якоря —
 * ЗЕРКАЛО datapath/plan_internal.h (REC_*, ANCHOR_*, ORDER_*, PLACE_*) и
 * internal/plan/tlv.go (recID и т.п.) — значения подтверждены построчным
 * чтением plan_internal.h 11.09.2026, а не по памяти. Общего заголовка с
 * этими значениями нет НИ У ОДНОЙ стороны: plan_internal.h прямо говорит
 * "наружу торчит контракт из четырёх функций", а Go-константы в tlv.go —
 * package-private (lowercase); обе стороны держат свою копию, и совпадение
 * проверяет мостовой тест на их стороне и test_compose.c (настоящий
 * ctlprobe) на этой.
 * -------------------------------------------------------------------- */
enum {
    D2K_REC_PAYLOAD = 0x0010,
    D2K_REC_POISON  = 0x0011,
    D2K_REC_SPLIT   = 0x0100,
    D2K_REC_FAKE    = 0x0101,
    D2K_REC_SEQOVL  = 0x0102,
    D2K_REC_ORDER   = 0x0103,
    D2K_REC_PACE    = 0x0105
};
enum { D2K_REC_ID = 0x0001, D2K_REC_PROTO = 0x0002 };
enum { D2K_ANCHOR_PAYLOAD_START = 0, D2K_ANCHOR_SNI_MIDDLE = 5 };
enum { D2K_ORDER_FORWARD = 0, D2K_ORDER_REVERSE = 1 };
enum { D2K_PLACE_BEFORE = 0 };

/* Верхняя граница декой-приветствия. До задачи 5 здесь всегда стоял
 * LEGACY (210 байт «в живую», core/profiles/legacy.hex, замер) — потолок был
 * 600. Задача 5 (шаг 0б) снимает это ограничение: профиль теперь выбирается
 * ПО ВИДУ СНЯТОГО ПРИВЕТСТВИЯ ЦЕЛИ (см. build_decoy_hello), и MODERN весит
 * 1530 байт (замер: wc -c profiles/modern.hex после вырезания комментариев /
 * 2). Запас — 1530 + 253 (максимальная длина имени по RFC 1035, на случай
 * decoy длиннее метки __SNI__, которую он заменяет) = 1783, округлено вверх
 * до 1800. */
#define D2K_COMPOSE_HELLO_MAX 1800

static void wr16be(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint16_t rd16be(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }
static void wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

/* Дописывает одну запись TLV из ДВУХ частей подряд (a затем b), без сборки
 * временного буфера под их сумму — тот же приём, что d2k_emit.pre/pre_len
 * в datapath/include/d2k_plan.h (там ради packet-пути без выделений, тут
 * просто чтобы не копировать payload дважды: id-префикс да сами байты
 * приманки). b/blen может быть NULL/0 — тогда запись это просто a. */
static int tlv_rec(uint8_t *buf, size_t cap, size_t *pos, uint16_t typ,
                   const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    size_t vlen = alen + blen;
    if (vlen > 0xFFFFu || *pos + 4 > cap || cap - (*pos + 4) < vlen) { return -1; }
    buf[*pos + 0] = (uint8_t)(typ >> 8);
    buf[*pos + 1] = (uint8_t)typ;
    buf[*pos + 2] = (uint8_t)(vlen >> 8);
    buf[*pos + 3] = (uint8_t)vlen;
    if (alen) { memcpy(buf + *pos + 4, a, alen); }
    if (blen) { memcpy(buf + *pos + 4 + alen, b, blen); }
    *pos += 4 + vlen;
    return 0;
}

/* Заголовок (12 байт) плюс REC_ID (нулевой — идентификатор плана считает
 * каталог хэшем ТЕКСТА при сохранении, см. emit_header ниже; у зондов
 * d2k_props_ask текстовой формы и каталога вовсе нет, а плану на проводе
 * id всё равно только для чтения человеком) и REC_PROTO. n_records — уже
 * ИТОГОВОЕ число записей плана, включая эти две: у каждого из пяти зондов
 * оно известно заранее по форме (см. вызовы в *_plan_tlv ниже), поэтому
 * запись в один проход без второго прохода/патча длины постфактум. transport
 * всегда 6 (TCP) — d2k_props_ask, как и весь этот файл, только про TCP/TLS
 * (proto=1, см. emit_header). guards не бывают: minexec=1 достаточно
 * (Plan.NeedExec, plan.go — 2 только когда Guards!=0). */
static int tlv_header(uint8_t *buf, size_t cap, size_t *pos, uint16_t n_records) {
    if (*pos + 12 > cap) { return -1; }
    buf[*pos + 0] = 'D'; buf[*pos + 1] = '2'; buf[*pos + 2] = 'K'; buf[*pos + 3] = 'P';
    wr16be(buf + *pos + 4, 1); /* schema */
    wr16be(buf + *pos + 6, 1); /* minexec */
    wr16be(buf + *pos + 8, 0); /* флаги — обязаны быть 0 (plan_parse.c) */
    wr16be(buf + *pos + 10, n_records);
    *pos += 12;
    static const uint8_t id16[16] = { 0 };
    if (tlv_rec(buf, cap, pos, D2K_REC_ID, id16, sizeof id16, NULL, 0) != 0) { return -1; }
    uint8_t pr[2]; pr[0] = 6; pr[1] = 1; /* transport=TCP, proto=TLS */
    return tlv_rec(buf, cap, pos, D2K_REC_PROTO, pr, sizeof pr, NULL, 0);
}

/* Удостоверяет собранный TLV: считает идентификатор по его же байтам и
 * вписывает на место записи REC_ID.
 *
 * Зачем: без идентификатора событие «план применён» можно приписать только по
 * ключу потока, а этого мало — на том же ключе мог примениться другой план
 * (соседняя задача, прежняя попытка). Планировщик давно ставит идентификатор
 * кандидатам (plan_ident/stamp_plan_id, sched.c); опросник свойств этого не
 * делал, и его вопросы уходили на провод безымянными.
 *
 * Идентификатор ДЕТЕРМИНИРОВАН содержимым: тот же план даёт тот же
 * идентификатор, и это правильно — два одинаковых плана и есть один план.
 * Считается по байтам, в которых поле идентификатора ещё нулевое, иначе
 * значение зависело бы от самого себя.
 *
 * Раскладка фиксирована сборщиком выше: 12 байт заголовка, затем REC_ID —
 * тип(2) + длина(2) + 16 байт значения. Проверяем её, а не верим на слово:
 * запись не на месте означает, что сборщик изменился, и молча писать в чужие
 * байты нельзя. 0 — удостоверено, -1 — раскладка не та. */
int plan_tlv_stamp_ident(uint8_t *tlv, size_t len, uint8_t out_id[D2K_PLAN_ID_LEN]) {
    const size_t rec = 12;                 /* смещение записи REC_ID */
    const size_t val = rec + 4;            /* смещение её значения */
    if (!tlv || len < val + D2K_PLAN_ID_LEN) { return -1; }
    if (rd16be(tlv + rec) != D2K_REC_ID || rd16be(tlv + rec + 2) != D2K_PLAN_ID_LEN) {
        return -1;
    }
    /* FNV-1a, тот же, что у планировщика (fnv1a в sched.c): один способ
       считать идентичность плана на всё дерево. */
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        h ^= tlv[i];
        h *= 16777619u;
    }
    char text[32];
    snprintf(text, sizeof text, "plan-%08x", (unsigned)h);
    memset(out_id, 0, D2K_PLAN_ID_LEN);
    size_t n = strlen(text);
    if (n > D2K_PLAN_ID_LEN) { n = D2K_PLAN_ID_LEN; }
    memcpy(out_id, text, n);
    memcpy(tlv + val, out_id, D2K_PLAN_ID_LEN);
    return 0;
}

/* Вопрос 1 — перекрытие слева (overlapPlan, properties.go:234-242): та же
 * приставка {0x41}, что и в overlap_plan_text — длина перекрытия равна
 * длине приманки (Seqovl не хранит число, см. её же комментарий в plan.go),
 * decoy не нужен. Записей: ID, PROTO, PAYLOAD, SEQOVL, ORDER = 5.
 *
 * ORDER ЗДЕСЬ ОСТАВЛЕН, А НЕ УБРАН — ревью 11.09 заподозрило расхождение с
 * Go (properties.go:234 не задаёт Plan.Order явно), но это про ЛИТЕРАЛ
 * СТРУКТУРЫ, не про провод: MarshalTLV (internal/plan/tlv.go) пишет recOrder
 * БЕЗУСЛОВНО, `if` стоит только перед recGuard — незаданный Order Go
 * сериализует как 0 (forward) точно так же, как здесь. Убрать запись значило
 * бы БЫТЬ короче настоящего провода Go на одну запись, а не сойтись с ним.
 * Значение всё равно НАБЛЮДАЕМО НЕЙТРАЛЬНО для этого плана — проверено
 * planlab (test_compose.c): при нулевом числе разрезов кусок ровно один
 * (datapath/plan_apply.c: цикл переворота меняет местами куски НАГРУЗКИ,
 * а без разрезов их физически не два) — но нейтральность значения и его
 * присутствие на проводе — разные вопросы, путать их нельзя. */
int overlap_plan_tlv(uint8_t *buf, size_t cap, size_t *out_len) {
    size_t pos = 0;
    if (tlv_header(buf, cap, &pos, 5) != 0) { return -1; }
    uint8_t pid[2]; wr16be(pid, 1);
    uint8_t ovl = D2K_OVERLAP_FILLER;
    if (tlv_rec(buf, cap, &pos, D2K_REC_PAYLOAD, pid, sizeof pid, &ovl, 1) != 0) { return -1; }
    uint8_t so[4]; wr16be(so, 1); wr16be(so + 2, 0); /* payload_id=1, poison_id=0 */
    if (tlv_rec(buf, cap, &pos, D2K_REC_SEQOVL, so, sizeof so, NULL, 0) != 0) { return -1; }
    uint8_t ord = D2K_ORDER_FORWARD;
    if (tlv_rec(buf, cap, &pos, D2K_REC_ORDER, &ord, 1, NULL, 0) != 0) { return -1; }
    *out_len = pos;
    return 0;
}

/* Вопрос 3 — порядок сегментов (reorderPlan, properties.go:264-275): те же
 * два разреза, что и reorder_plan_text — {payload_start+1, sni_middle},
 * порядок reverse. decoy/якорь sni_middle не нужны здесь: якорь вычисляет
 * датапат из sni_off/sni_len ТЕКУЩЕГО пакета (anchor_offset, plan_apply.c).
 * Записей: ID, PROTO, SPLIT, SPLIT, ORDER, PACE = 6. */
int reorder_plan_tlv(uint8_t *buf, size_t cap, size_t *out_len) {
    size_t pos = 0;
    if (tlv_header(buf, cap, &pos, 6) != 0) { return -1; }
    uint8_t s1[4]; wr16be(s1, D2K_ANCHOR_PAYLOAD_START); wr16be(s1 + 2, 1);
    if (tlv_rec(buf, cap, &pos, D2K_REC_SPLIT, s1, sizeof s1, NULL, 0) != 0) { return -1; }
    uint8_t s2[4]; wr16be(s2, D2K_ANCHOR_SNI_MIDDLE); wr16be(s2 + 2, 0);
    if (tlv_rec(buf, cap, &pos, D2K_REC_SPLIT, s2, sizeof s2, NULL, 0) != 0) { return -1; }
    uint8_t ord = D2K_ORDER_REVERSE;
    if (tlv_rec(buf, cap, &pos, D2K_REC_ORDER, &ord, 1, NULL, 0) != 0) { return -1; }
    uint8_t pc[4]; wr32be(pc, D2K_PACE_PIECE_US);
    if (tlv_rec(buf, cap, &pos, D2K_REC_PACE, pc, sizeof pc, NULL, 0) != 0) { return -1; }
    *out_len = pos;
    return 0;
}

/* Общая форма вопросов 2, 4, 5 (badsumFakePlan, properties.go:321-333):
 * приманка с испорченной суммой ПЕРЕД настоящей нагрузкой, без TTL — тот же
 * смысл, что у badsum_fake_plan_text. Записей: ID, PROTO, PAYLOAD, POISON,
 * FAKE, ORDER, PACE = 7. */
int badsum_fake_plan_tlv(const uint8_t *payload, size_t paylen,
                         uint8_t repeats, uint32_t gap_us,
                         uint8_t *buf, size_t cap, size_t *out_len) {
    size_t pos = 0;
    if (tlv_header(buf, cap, &pos, 7) != 0) { return -1; }
    uint8_t pid[2]; wr16be(pid, 1);
    if (tlv_rec(buf, cap, &pos, D2K_REC_PAYLOAD, pid, sizeof pid, payload, paylen) != 0) { return -1; }
    uint8_t po[8];
    wr16be(po, 1); po[2] = 0; po[3] = D2K_POISON_BADSUM; wr32be(po + 4, 0);
    if (tlv_rec(buf, cap, &pos, D2K_REC_POISON, po, sizeof po, NULL, 0) != 0) { return -1; }
    uint8_t fk[10];
    wr16be(fk, 1); wr16be(fk + 2, 1); fk[4] = repeats; fk[5] = D2K_PLACE_BEFORE;
    wr32be(fk + 6, gap_us);
    if (tlv_rec(buf, cap, &pos, D2K_REC_FAKE, fk, sizeof fk, NULL, 0) != 0) { return -1; }
    uint8_t ord = D2K_ORDER_FORWARD;
    if (tlv_rec(buf, cap, &pos, D2K_REC_ORDER, &ord, 1, NULL, 0) != 0) { return -1; }
    uint8_t pc[4]; wr32be(pc, D2K_PACE_SETTLE_US);
    if (tlv_rec(buf, cap, &pos, D2K_REC_PACE, pc, sizeof pc, NULL, 0) != 0) { return -1; }
    *out_len = pos;
    return 0;
}

/* Вопрос 4 — контрольная сумма (checksumPlan, properties.go:285-288):
 * набивка 64×0x41, а НЕ приветствие — та же причина, что у checksum_plan_text
 * (коробка, что РАЗБИРАЕТ TLS, мусор проигнорирует и продолжит ждать
 * настоящее приветствие). */
int checksum_plan_tlv(uint8_t *buf, size_t cap, size_t *out_len) {
    uint8_t filler[64];
    memset(filler, D2K_OVERLAP_FILLER, sizeof filler);
    return badsum_fake_plan_tlv(filler, sizeof filler, 1, 0, buf, cap, out_len);
}

/* Кодирует байты в шестнадцатеричную строку нижнего регистра, тем же
 * алфавитом, что весь остальной провод этого дерева (см. datapath/
 * test_ctl.c, core/test_link.c). out обязан быть не короче 2*n+1. */
static void to_hex(const uint8_t *b, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 0xFu];
    }
    out[2 * n] = '\0';
}

/* Ключ потока — НЕУПОРЯДОЧЕННАЯ пара адрес:порт плюс транспорт, а не
 * канонический d2k_key (datapath/include/d2k_track.h): у события уже есть
 * канонический ключ (низкий/высокий конец, см. d2k_ev), но переносить сюда
 * саму канонизацию (d2k_key_make, datapath/track.c — сравнение шести байт
 * адреса и порта в сетевом порядке) означало бы её ВТОРУЮ реализацию, а
 * §2.5 запрещает вторую реализацию преобразований ровно за то, что они
 * расходятся молча. Сравнение НЕУПОРЯДОЧЕННОЙ пары даёт тот же ответ на
 * вопрос «это мой поток?» без канонизации вовсе: событию всё равно, какой
 * его конец досталось назвать низким. Тип d2k_flowkey и объявление этой
 * функции — в d2k_compose_internal.h (не наложением, а чтобы test_compose.c
 * проверял ЕЁ САМУ, а не копию, см. шапку заголовка). */
int ev_matches_flow(const d2k_ev *ev, const d2k_flowkey *k) {
    if (ev->transport != k->transport) { return 0; }
    uint8_t ef = ev->family ? ev->family : 4;
    uint8_t kf = k->family ? k->family : 4;
    if (ef != kf || (kf != 4 && kf != 6)) { return 0; }
    size_t n = kf == 6 ? 16 : 4;
    if (memcmp(ev->low_ip, k->a_ip, n) == 0 && ev->low_port == k->a_port &&
        memcmp(ev->high_ip, k->b_ip, n) == 0 && ev->high_port == k->b_port) {
        return 1;
    }
    if (memcmp(ev->low_ip, k->b_ip, n) == 0 && ev->low_port == k->b_port &&
        memcmp(ev->high_ip, k->a_ip, n) == 0 && ev->high_port == k->a_port) {
        return 1;
    }
    return 0;
}

/* Ждёт событие вида want (и, если code_filter >= 0, с этим кодом ev.code), не
 * дольше deadline_ms суммарно, пропуская мимо остальное — тот же приём, что
 * next_of_kind в test_link.c, но с бюджетом по ВРЕМЕНИ, а не по числу попыток:
 * число попыток ничего не говорит о реальной длительности, а датапат волен
 * прислать сколько угодно посторонних событий (HELLO/SUSPECT от чужого
 * трафика) между нужными нам ACK/EXCHANGE.
 *
 * flow — ДОПОЛНИТЕЛЬНЫЙ фильтр по ключу потока, NULL отключает его. ОБЯЗАН
 * быть задан для D2K_EV_EXCHANGE (ревью 11.09, круг правок 2, находка 1):
 * D2K_EV_EXCHANGE — НЕ адресный ответ на команду, а наблюдение датапата за
 * ЛЮБЫМ потоком, у которого было приветствие и пришла обратная нагрузка
 * (datapath/session.c: `if (fl->saw_hello && fl->rev_payload_after_hello >
 * 0) ...`, независимо от того, стоит ли на этом имени наш план), и ctlsrv.c
 * проталкивает его единственному клиенту без фильтрации по имени или плану.
 * Без ключа потока фоновый HTTPS-трафик того же роутера (обычное дело, не
 * край) засчитывался бы за ответ на СВОЙ зонд — ревьюер воспроизвёл это 5 из
 * 5 на недостижимом адресе, который ни разу не ответил. Для D2K_EV_ACK
 * ключ, наоборот, ВСЕГДА нулевой (ctlsrv.c: `ack()` заполняет тело
 * `memset(body, 0, sizeof body)` — подтверждение не про поток), и flow там
 * передаётся NULL: фильтровать по заведомо нулевому ключу бессмысленно, а
 * kind+code уже достаточно точны — на этом fd в это время нет никого, кто
 * мог бы прислать чужой ACK на нашу же команду.
 *
 * Возвращает 0 при находке (*out заполнен), -1 иначе (тайм-аут всего
 * бюджета, ошибка связи, обрыв). */
/* То же, но ЛОВИТ НЕСКОЛЬКО ВИДОВ СРАЗУ. Нужно там, где ожидание может
   закончиться не только тем, чего ждут: вопрос ждёт трёх разных фактов —
   применения плана к своему потоку, ответа сервера и отказа отправки, —
   и приходят они в любом порядке. Нулевой want означает «этого вида нет». */
static int wait_for_event3(int fd, uint16_t want_a, uint16_t want_b, uint16_t want_c,
                           int code_filter, const d2k_flowkey *flow,
                           uint32_t deadline_ms, d2k_ev *out,
                           char *err, size_t errcap) {
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long elapsed_ms = (now.tv_sec - t0.tv_sec) * 1000L +
                          (now.tv_nsec - t0.tv_nsec) / 1000000L;
        if (elapsed_ms < 0) { elapsed_ms = 0; }
        if (elapsed_ms >= (long)deadline_ms) { return -1; }
        int rc = d2k_link_next(fd, out, (int)((long)deadline_ms - elapsed_ms), err, errcap);
        if (rc != 0) { return -1; } /* тайм-аут этого чтения = тайм-аут всего бюджета, либо ошибка */
        if (out->kind != want_a && !(want_b && out->kind == want_b) &&
            !(want_c && out->kind == want_c)) { continue; }
        /* Фильтр по коду — только для основного вида: у второго код и есть
           то, ради чего его ловят. */
        if (code_filter >= 0 && out->kind == want_a &&
            out->code != (uint16_t)code_filter) { continue; }
        if (flow && !ev_matches_flow(out, flow)) { continue; }
        return 0;
    }
}

static int wait_for_event(int fd, uint16_t want, int code_filter,
                          const d2k_flowkey *flow,
                          uint32_t deadline_ms, d2k_ev *out,
                          char *err, size_t errcap) {
    return wait_for_event3(fd, want, 0, 0, code_filter, flow, deadline_ms, out,
                           err, errcap);
}

/* Потолок ожидания ОДНОГО шага (ack SET_NAME, connect цели, событие обмена)
 * — то же число, что WAIT_CEIL_MS в meas.c (5000мс), то же происхождение
 * (connectTimeout/transportCeiling Go-стороны) и тот же смысл: страховка, а
 * не ожидаемая длительность. Ack по AF_UNIX между двумя процессами на одной
 * машине — миллисекунды; connect и обмен с целью — сеть, которая может
 * молчать. Одно число на все три шага осознанно: изобретать второе-третье
 * без замера запрещено (проектное правило "числа только из замера или
 * наследования") — если на живой линии этот потолок окажется мал именно
 * для connect() или именно для обмена, чинить нужно здесь, числом из
 * замера, а не молчаливым дублированием константы. */
#define D2K_PROPS_ASK_WAIT_MS 5000

/* Одно обращение к цели — СВОЙ вариант d2k_meas_once (meas.c), а не он сам:
 * два отличия, и оба обязательны для смысла измерения (ревью 11.09, круг
 * правок 2, находки 1 и 2), а не удобства.
 *
 * 1. НЕПОМЕЧЕННЫЙ ПАКЕТ. d2k_meas_once метит зонд (d2k_mark_hook) — там это
 *    верно: дереву вердиктов метка нужна, чтобы датапат отпустил зонд БЕЗ
 *    очереди и измерил ГОЛУЮ линию, не искажённую уже действующим планом
 *    (files/S99d2k, ПЕРВОЕ правило исходящей цепочки: "iptables -t mangle
 *    -A $CHAIN_OUT -m mark --mark $MARK -j RETURN" — помеченный пакет уходит
 *    из цепочки ДО правила NFQUEUE). Опрос свойств спрашивает ОБРАТНОЕ: он
 *    сам только что поставил план-кандидат и должен дать датапату его
 *    применить — а не только что поставленный, отмеченный той же меткой,
 *    план прошёл бы мимо очереди НЕТРОНУТЫМ, и любой ответ был бы ответом
 *    на голое приветствие, выданным за ответ на приём (тот же класс ошибки,
 *    что в docs/field/2026-09-05-active-probe.md, с обратным знаком: там
 *    без метки мерили линию с обходом вместо голой, здесь с меткой мерили
 *    бы голую линию вместо линии с планом). §5.2/§7 требуют метку на ВСЕХ
 *    зондах ДЕРЕВА ВЕРДИКТОВ, чтобы не смешать два разных замера — опрос
 *    свойств не дерево вердиктов, у него другой вопрос, и правило сюда не
 *    относится, а не нарушается.
 *
 * 2. МЕСТНЫЙ АДРЕС И ПОРТ НАРУЖУ. d2k_meas_once закрывает сокет изнутри и
 *    ничего не отдаёт вызывающему, а wait_for_event выше обязан отличить
 *    обмен ПО ЭТОМУ соединению от обмена любого другого потока к тому же
 *    адресу и порту (см. её большой комментарий; браузер держит много
 *    параллельных потоков к одному хосту разом, и local — единственное,
 *    что делает пару адрес:порт уникальной ДО следующего connect()).
 *    Местные адрес и порт назначаются ядром внутри connect() и не
 *    существуют до этого момента — их нужно снять сразу же, getsockname().
 *
 * Без собственных разрезов, как d2k_meas_once с cuts=NULL: сегментацию
 * теперь делает поставленный план на пакетном пути, а не эта функция.
 * Возвращает 0 при успехе (местные адрес и порт заполнены), -1 иначе —
 * тот же смысл отказа, что у d2k_meas_once. */
/* ВОЗВРАЩАЕТ ОТКРЫТЫЙ СОКЕТ, а не закрывает его сам (out_fd) — иначе ни один
   вопрос не мог быть отвечен НИКОГДА, и это не домысел, а разобранный живой
   прогон 11.09 (docs/field/2026-09-11-first-c-ask.md): все пять зондов
   вернули "события обмена не пришло" при принятых датапатом планах и
   состоявшемся обращении. Причина в датапате, datapath/session.c:

       if (rst || fin) { ... d2k_track_remove(s->flows, &key); ... }

   close() сразу после send() шлёт FIN через микросекунды после приветствия,
   датапат по нему УДАЛЯЕТ ячейку потока, и ответ сервера, пришедший через
   RTT, попадает уже в чистую ячейку с saw_hello == 0 — а D2K_JRN_EXCHANGE
   журналируется ТОЛЬКО при saw_hello. Ждать после этого события обмена
   бессмысленно по устройству, а не по невезению.

   Читать из сокета по-прежнему не нужно (судит датапат по проводу, см. шапку
   файла): держать открытым и читать — разные вещи, и здесь нужно первое.
   Закрывает вызывающий, ПОСЛЕ ожидания обмена. */
static int props_bind_any(int type, uint8_t family, int *out_fd, uint16_t *sport_be) {
    if (out_fd) { *out_fd = -1; }
    if (family != 4 && family != 6) { return -1; }
    int af = family == 6 ? AF_INET6 : AF_INET;
    int fd = socket(af, type, 0);
    if (fd < 0) { return -1; }
    struct sockaddr_storage a;
    memset(&a, 0, sizeof a);
    socklen_t alen;
    if (family == 6) {
        ((struct sockaddr_in6 *)&a)->sin6_family = AF_INET6;
        alen = sizeof(struct sockaddr_in6);
        int one = 1;
        if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one) != 0) {
            close(fd); return -1;
        }
    } else {
        ((struct sockaddr_in *)&a)->sin_family = AF_INET;
        alen = sizeof(struct sockaddr_in);
    }
    if (bind(fd, (struct sockaddr *)&a, alen) != 0) { close(fd); return -1; }
    struct sockaddr_storage got;
    socklen_t gl = sizeof got;
    if (getsockname(fd, (struct sockaddr *)&got, &gl) != 0) { close(fd); return -1; }
    if (sport_be) {
        *sport_be = family == 6 ? ((struct sockaddr_in6 *)&got)->sin6_port
                               : ((struct sockaddr_in *)&got)->sin_port;
    }
    if (out_fd) { *out_fd = fd; } else { close(fd); return -1; }
    return 0;
}

int d2k_props_bind(int *out_fd, uint16_t *sport_be) {
    return d2k_props_bind_family(4, out_fd, sport_be);
}

int d2k_props_bind_family(uint8_t family, int *out_fd, uint16_t *sport_be) {
    return props_bind_any(SOCK_STREAM, family, out_fd, sport_be);
}

int d2k_props_bind_udp(int *out_fd, uint16_t *sport_be) {
    return d2k_props_bind_udp_family(4, out_fd, sport_be);
}

int d2k_props_bind_udp_family(uint8_t family, int *out_fd, uint16_t *sport_be) {
    return props_bind_any(SOCK_DGRAM, family, out_fd, sport_be);
}

int d2k_props_contact(const char *ip, uint16_t port, d2k_hello h,
                      uint8_t *local_ip4, uint16_t *local_port, int *out_fd) {
    return d2k_props_contact_on(-1, ip, port, h, local_ip4, local_port, out_fd);
}

int d2k_props_contact_on(int use_fd, const char *ip, uint16_t port, d2k_hello h,
                         uint8_t *local_ip4, uint16_t *local_port, int *out_fd) {
    return d2k_props_contact_on_family(use_fd, ip, port, h, 4, local_ip4,
                                      local_port, out_fd);
}

int d2k_props_contact_on_family(int use_fd, const char *ip, uint16_t port,
                               d2k_hello h, uint8_t family, uint8_t *local_addr,
                               uint16_t *local_port, int *out_fd) {
    if (out_fd) { *out_fd = -1; }
    if (!ip || strchr(ip, '%') || (family != 4 && family != 6)) {
        if (use_fd >= 0) { close(use_fd); } return -1;
    }
    /* Пустое приветствие законно, и это не послабление контракта, а второй
       его законный вход: зонд подтверждения (core/verify.c) ведёт СВОЁ
       рукопожатие TLS 1.3 своим ключом и чужих байт в начало потока не
       кладёт — ему от этой функции нужны ровно непомеченный сокет, открытый
       наружу, и местные адрес с портом. Отказать ему здесь значило бы
       завести второе обращение к цели рядом, а расходятся такие копии молча
       (см. шапку d2k_compose_internal.h). Указатель без длины — по-прежнему
       нарушение: это не «нечего слать», это испорченный вызов. */
    if (h.len > 0 && !h.bytes) { if (use_fd >= 0) { close(use_fd); } return -1; }

    int af = family == 6 ? AF_INET6 : AF_INET;
    int fd = use_fd >= 0 ? use_fd : socket(af, SOCK_STREAM, 0);
    if (fd < 0) { return -1; }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef SO_NOSIGPIPE
    /* Библиотека не имеет права убивать вызывающего. Сброс от цели посреди
       посылки — обычное дело для зонда (её ради этого и посылают), и без
       этого весь процесс получал бы SIGPIPE. d2kc ставит SIG_IGN сам, но
       полагаться на дисциплину каждого вызывающего нельзя: тест поймал это
       первым же прогоном. На Linux того же добивается MSG_NOSIGNAL ниже. */
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    struct timeval tv = { (time_t)(D2K_PROPS_ASK_WAIT_MS / 1000u),
                          (suseconds_t)(D2K_PROPS_ASK_WAIT_MS % 1000u) * 1000 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    struct sockaddr_storage a;
    memset(&a, 0, sizeof a);
    socklen_t alen;
    void *dst;
    if (family == 6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&a;
        v6->sin6_family = AF_INET6; v6->sin6_port = htons(port);
        dst = &v6->sin6_addr; alen = sizeof *v6;
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&a;
        v4->sin_family = AF_INET; v4->sin_port = htons(port);
        dst = &v4->sin_addr; alen = sizeof *v4;
    }
    if (inet_pton(af, ip, dst) != 1) { close(fd); return -1; }

    /* Неблокирующий connect с явным потолком — тот же смысл, что
       connect_bounded в meas.c (не она сама: static там, и вариант здесь не
       нуждается в её остальном контракте): SYN-чёрная-дыра без потолка
       съела бы умолчание ядра (минуты), а не D2K_PROPS_ASK_WAIT_MS. */
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&a, alen) != 0) {
        if (errno != EINPROGRESS) { close(fd); return -1; }
        struct pollfd pfd;
        pfd.fd = fd; pfd.events = POLLOUT; pfd.revents = 0;
        int pr = poll(&pfd, 1, (int)D2K_PROPS_ASK_WAIT_MS);
        if (pr <= 0) { close(fd); return -1; }
        int soerr = 0;
        socklen_t soerr_len = sizeof soerr;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &soerr_len) < 0 || soerr != 0) {
            close(fd);
            return -1;
        }
    }
    (void)fcntl(fd, F_SETFL, flags);

    struct sockaddr_storage local;
    socklen_t local_len = sizeof local;
    if (getsockname(fd, (struct sockaddr *)&local, &local_len) != 0) {
        close(fd);
        return -1;
    }
    if (local.ss_family != af) { close(fd); return -1; }
    if (family == 6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&local;
        if (local_addr) { memcpy(local_addr, &v6->sin6_addr, 16); }
        if (local_port) { *local_port = ntohs(v6->sin6_port); }
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&local;
        if (local_addr) { memcpy(local_addr, &v4->sin_addr, 4); }
        if (local_port) { *local_port = ntohs(v4->sin_port); }
    }

    size_t sent = 0;
    while (sent < h.len) {
#ifdef MSG_NOSIGNAL
        ssize_t n = send(fd, h.bytes + sent, h.len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = send(fd, h.bytes + sent, h.len - sent, 0);
#endif
        if (n <= 0) { break; }
        sent += (size_t)n;
    }
    /* Локальный recv не читается вовсе — судит только датапат по
       D2K_EV_EXCHANGE (см. шапку файла и wait_for_event выше). Сокет при
       этом остаётся ОТКРЫТЫМ: см. doc-комментарий выше про FIN и
       d2k_track_remove. */
    if (sent != h.len) {
        close(fd);
        return -1;
    }
    if (out_fd) {
        *out_fd = fd;
    } else {
        close(fd);
    }
    return 0;
}

/* ЧТО спрашивает вопрос q — отдельно от того, КТО и КОГДА его двигает.
 *
 * Двигать вопросы умеют теперь двое: блокирующая d2k_props_ask (для d2kask,
 * где блокировать некого) и планировщик d2kc, который не имеет права
 * блокировать цикл и потому кормит те же шаги событиями сам (см. правку плана
 * от 11.09 в docs/superpowers/plans/2026-09-07-engine-c-both-transports.md про
 * единственное управляющее подключение). Смысл вопроса при этом обязан жить в
 * ОДНОМ месте: две копии этой развилки разошлись бы молча, и вектор свойств
 * стал бы зависеть от того, кто спрашивал.
 *
 * Возвращает 0 — план собран, -1 — этот вопрос сегодня не задать (не измерено
 * само по себе, а не «нет»). */
/* ТЕЛО ФАЛЬШИВКИ — ДВОЙНАЯ ДЛИНА ПРАВДЫ, набивка 0x0f, приветствие только
 * там, где вопрос про разбор протокола.
 *
 * Длина не выбрана, а унаследована замером донора и прокомментирована в его
 * же коде (probePoison, raw_linux.go:511-524): «ФАЛЬШИВКА ДЛИННЕЕ ПРАВДЫ, и
 * это тоже из дампа: боевое плечо шлёт 677 байт на приветствие в 343, то есть
 * накрывает его целиком И заходит за край. Коробка, дочитывающая запись до
 * конца, на укороченной фальшивке осталась бы ждать продолжения и приняла бы
 * настоящие байты как это продолжение — отравление тогда не срабатывает».
 * Наши прежние 64 и «длина приветствия» давали фальшивку короче правды или
 * равную ей, то есть приём заведомо не работал (0008, расхождение 2).
 *
 * decoy кладётся В ГОЛОВУ и только у вопроса про разбор протокола: у донора
 * `copy(fake, p.decoyPayload)` срабатывает лишь когда у плеча decoy == "hello",
 * а это один-единственный зонд `badsum+hello` (compose.go:62). Вопрос про
 * дубликаты у него набивочный, и наш нёс приветствие зря: он мерил два фактора
 * сразу, и любой его исход был неоднозначен (0008, расхождение 4).
 *
 * Возвращает длину или 0, если не собрать. */
static size_t build_fake_body(uint8_t *dst, size_t cap, size_t truth_len,
                              d2k_hello decoy) {
    size_t want = truth_len * 2;
    if (truth_len == 0 || want > cap) { return 0; }
    memset(dst, D2K_OVERLAP_FILLER, want);
    if (decoy.bytes && decoy.len > 0) {
        size_t n = decoy.len < want ? decoy.len : want;
        memcpy(dst, decoy.bytes, n);
    }
    return want;
}

int d2k_props_question_plan(int q, d2k_hello control, size_t truth_len,
                            uint8_t *buf, size_t cap, size_t *out_len) {
    if (!buf || !out_len) { return -1; }
    /* Тело фальшивки собирается на стеке: 2× приветствия браузера — три
       килобайта, и держать их статически ради трёх вопросов незачем. */
    static uint8_t fake[2 * D2K_COMPOSE_HELLO_MAX];
    d2k_hello nodecoy = {0}; nodecoy.bytes = NULL; nodecoy.len = 0;
    size_t flen = 0;
    /* ПОРЯДОК — ДОНОРСКИЙ (propProbes, z2k-detect/internal/classify/
       compose.go:33-91): перекрытие, порядок сегментов, контрольная сумма,
       разбор протокола, счёт дубликатов. Порядок здесь не косметика:
       runProperties возвращается на ПЕРВОМ прошедшем вопросе, поэтому он
       решает, какое плечо станет стратегией, а не только скорость. Вдобавок
       вопрос про разбор протокола осмыслен лишь ПОСЛЕ промаха вопроса про
       сумму — у донора это сказано прямо в комментарии к его Set, и наш
       прежний порядок (дубликаты вторыми) эту связку не ломал только
       случайно. */
    switch (q) {
    case 0:
        return overlap_plan_tlv(buf, cap, out_len);
    case 1:
        return reorder_plan_tlv(buf, cap, out_len);
    case 2:
        flen = build_fake_body(fake, sizeof fake, truth_len, nodecoy);
        return flen ? badsum_fake_plan_tlv(fake, flen, 1, 0, buf, cap, out_len)
                    : -1;
    case 3:
        /* Разбор протокола: приветствие в голове фальшивки, хвост — набивка.
           Без control вопрос не задать: он ровно про то, берёт ли коробка
           осмысленное приветствие там, где набивку не взяла. */
        if (!control.bytes || control.len == 0) { return -1; }
        flen = build_fake_body(fake, sizeof fake, truth_len, control);
        return flen ? badsum_fake_plan_tlv(fake, flen, 1, 0, buf, cap, out_len)
                    : -1;
    case 4:
        /* Счёт дубликатов: НАБИВКА, а не приветствие — вопрос однофакторный
           (см. build_fake_body). Нужна только длина правды. */
        flen = build_fake_body(fake, sizeof fake, truth_len, nodecoy);
        return flen ? badsum_fake_plan_tlv(fake, flen, 2, 20000, buf, cap, out_len)
                    : -1;
    default:
        return -1;
    }
}

/* ЧТО означает проход вопроса q. Пишется ТОЛЬКО по проходу — промах не пишет
 * ничего (§2.4, каждый Set в Go начинается с `if !passed { return }`). */
void d2k_props_question_passed(int q, d2k_props *pr) {
    if (!pr) { return; }
    /* Порядок тот же, что у d2k_props_question_plan, и меняться они обязаны
       вместе: разойдясь, они стали бы писать свойство не того вопроса. */
    switch (q) {
    case 0: pr->tolerates_left_overlap = D2K_P_NO; break;
    case 1: pr->tolerates_reorder = D2K_P_NO; break;
    case 2: pr->validates_checksum = D2K_P_NO; break;
    case 3:
        /* Разбор протокола пишет ОБА поля из ОДНОГО факта (properties.go,
           комментарий у Set вопроса «разбор протокола»): коробка разобрала
           приманку как TLS И проглотила сегмент с битой суммой — иначе
           испорченный сегмент не дошёл бы до разбора. */
        pr->parses_l7 = D2K_P_YES;
        pr->validates_checksum = D2K_P_NO;
        break;
    case 4: pr->counts_duplicates = D2K_P_YES; break;
    default: break;
    }
}

/* --------------------------------------------------------------------
 * d2k_props_ask — см. большой комментарий в шапке файла.
 * -------------------------------------------------------------------- */

/* Снять пробу ОДНОГО вопроса ровно её ключом: имя, форма, семейство, порт
   вопроса (DEL_NAME_PROBE). Широкое снятие по имени уносило бы подтверждённое
   знание цели и пробы чужих задач (задача 21, D2K_SPEC §7). Отказ отправки
   ничего не меняет в наблюдении о коробке и в вектор не пишется. */
static void question_retire(int link_fd, const char *name, uint8_t shape,
                            uint16_t sport_be, uint8_t family) {
    char derr[128];
    (void)d2k_link_del_name_probe_family(link_fd, name, 6, shape, sport_be, family,
                                         derr, sizeof derr);
}

d2k_props d2k_props_ask(int link_fd, const char *ip, uint16_t port,
                        d2k_hello trigger, d2k_hello control, uint32_t mark) {
    return d2k_props_ask_traced(link_fd, ip, port, trigger, control, mark, NULL);
}

/* Записать исход шага в трассу. steps == NULL — вызов без трассы, и тогда это
   ровно то, чем d2k_props_ask была до трассы: ни одной лишней ветки в самом
   опросе. */
static void step_rc(d2k_props_step steps[D2K_PROPS_QUESTIONS], int i,
                    d2k_step_rc rc, const char *err) {
    if (!steps) {
        return;
    }
    steps[i].rc = rc;
    if (err && err[0]) {
        snprintf(steps[i].err, sizeof steps[i].err, "%s", err);
    }
}

d2k_props d2k_props_ask_traced(int link_fd, const char *ip, uint16_t port,
                               d2k_hello trigger, d2k_hello control, uint32_t mark,
                               d2k_props_step steps[D2K_PROPS_QUESTIONS]) {
    d2k_props pr;
    memset(&pr, 0, sizeof pr);
    if (steps) {
        memset(steps, 0, sizeof(d2k_props_step) * D2K_PROPS_QUESTIONS);
    }

    /* mark принят контрактом интерфейса (см. doc-комментарий d2k_props_ask,
       d2k_compose.h — там же честно названо, ПОЧЕМУ он здесь не идёт в
       сеть), а не мёртвый груз молча: props_ask_contact ниже ЗАВЕДОМО не
       метит зонд — та же явная развилка, что и в остальном ядре про
       параметры, которые не участвуют в наблюдении ни при каких условиях. */
    (void)mark;

    if (link_fd < 0 || !ip || ip[0] == '\0' || !trigger.bytes || trigger.len == 0) {
        /* Нечем спросить: без связи с датапатом или без адреса и байт
           триггера ни один из пяти вопросов не задать — тройственная
           логика: не измерено, а не «нет» (§2.4). */
        return pr;
    }
    uint8_t target_addr[16] = {0};
    uint8_t family = 4;
    if (strchr(ip, '%')) { return pr; }
    if (inet_pton(AF_INET, ip, target_addr) != 1) {
        if (inet_pton(AF_INET6, ip, target_addr) != 1) { return pr; }
        family = 6;
    }

    size_t sni_off = 0, sni_len = 0;
    char name[256];
    if (d2k_hello_sni(trigger.bytes, trigger.len, &sni_off, &sni_len) != 0 ||
        sni_len == 0 || sni_len >= sizeof name) {
        /* В триггере нет имени — адресная цель (этап 11, 28.10.2026). Ключ
           пробной записи вопроса — буквальный адрес: датапат ищет пробную
           запись потока без SNI только по её порту (plans.c), имя записи на
           провод не уходит, приветствие зонда остаётся без SNI. */
        if (!d2k_hello_complete(trigger.bytes, trigger.len) || strlen(ip) >= sizeof name) {
            return pr;
        }
        snprintf(name, sizeof name, "%s", ip);
    } else {
        memcpy(name, trigger.bytes + sni_off, sni_len);
        name[sni_len] = '\0';
    }

    for (int i = 0; i < D2K_PROPS_QUESTIONS; i++) {
        /* Тело фальшивки — ДВОЙНАЯ длина правды (build_fake_body), а правда
           бывает размером с приветствие браузера. Отсюда потолок: 2 ×
           D2K_COMPOSE_HELLO_MAX плюс заголовок и записи
           ID(20)+PROTO(6)+PAYLOAD-заголовок(6)+POISON(12)+FAKE(14)+ORDER(5)+
           PACE(8) = 71, округлено вверх. Статический, а не на стеке: четыре
           килобайта в кадре опросника — лишняя нагрузка на стек потока. */
        static uint8_t planbuf[2 * D2K_COMPOSE_HELLO_MAX + 256];
        size_t plan_len = 0;
        int built = d2k_props_question_plan(i, control, trigger.len,
                                            planbuf, sizeof planbuf, &plan_len);
        if (built != 0) {
            step_rc(steps, i, D2K_STEP_NOT_ASKED, NULL);
            continue; /* этот вопрос сегодня не собрать — не измерено, дальше */
        }
        /* Удостоверяем план: без идентификатора «применён» приписывается
           только по ключу потока, а на том же ключе мог примениться другой
           план. Раскладка не та — вопрос не задаём вовсе: испытание без
           идентичности слабее ровно в том месте, ради которого затевалось. */
        uint8_t qid[D2K_PLAN_ID_LEN];
        if (plan_tlv_stamp_ident(planbuf, plan_len, qid) != 0) {
            step_rc(steps, i, D2K_STEP_NOT_ASKED, NULL);
            continue;
        }
        if (steps) {
            steps[i].plan_len = plan_len;
        }

        char hexbuf[2 * sizeof planbuf + 1];
        to_hex(planbuf, plan_len, hexbuf);

        char err[128];
        /* Форма ПРИВЕТСТВИЯ ВОПРОСА: зонд пойдёт к цели ровно этим триггером,
           и план-вопрос не должен примениться к чужому обращению другой
           формы, случившемуся в то же время (0009, U5). */
        /* Форма приветствия ВОПРОСА. Считается по ПОЛНЫМ байтам триггера,
           которые мы сами сейчас и пошлём, поэтому обрыва здесь быть не
           может. Если форма всё же не разобралась, ограничивать нечем:
           объявляем дедушкино право — плану-вопросу иначе не примениться
           вовсе, а живёт он до конца опроса и снимается сразу после. */
        d2k_shape qsh = d2k_hello_shape(trigger.bytes, trigger.len);
        uint8_t qshape = (qsh == D2K_SHAPE_UNKNOWN)
                             ? (uint8_t)D2K_LINK_SHAPE_GRANDFATHER
                             : (uint8_t)qsh;
        /* ПОРТ ВОПРОСА ЗАНИМАЕТСЯ ДО УСТАНОВКИ ПЛАНА (0010, R1). Опросник из
           командной строки работает на ЖИВОЙ линии владельца, и его вопрос
           обязан действовать только на собственное обращение — иначе он
           ломает чужие соединения к той же цели ровно так же, как это делал
           планировщик. Порт не занялся — вопрос не задаётся: локальный отказ
           остаётся локальным и не превращается в план для всех. */
        int qfd = -1;
        uint16_t qsport = 0;
        if (d2k_props_bind_family(family, &qfd, &qsport) != 0 || qsport == 0) {
            step_rc(steps, i, D2K_STEP_SEND_FAIL, "порт для вопроса не занялся");
            continue;
        }
        if (d2k_link_set_name_family(link_fd, name, 6, hexbuf, qshape, qsport,
                                     family, err, sizeof err) != 0) {
            close(qfd);
            step_rc(steps, i, D2K_STEP_SEND_FAIL, err);
            continue; /* план не отправился вовсе — не измерено */
        }
        d2k_ev ack;
        /* Подтверждение ждём по ТОМУ ЖЕ типу команды, каким план и уехал:
           вопрос теперь ставится изолированной командой, и ожидание старого
           типа не дождалось бы ничего — каждый вопрос молча становился бы
           «не измерено». */
        if (wait_for_event(link_fd, D2K_EV_ACK, D2K_CMD_SET_NAME_PROBE, NULL,
                           D2K_PROPS_ASK_WAIT_MS, &ack, err, sizeof err) != 0) {
            /* Подтверждение могло потеряться при стоящем плане — снимаем
               ровно свою пробу (имя, форма, семейство, порт вопроса). */
            question_retire(link_fd, name, qshape, qsport, family);
            close(qfd);
            step_rc(steps, i, D2K_STEP_NO_ACK, err);
            continue; /* ack не пришёл в срок — не измерено */
        }
        if (steps) {
            steps[i].ack_ok = (uint8_t)((ack.num >> 8) & 0xFFu);
            steps[i].ack_code = (uint8_t)(ack.num & 0xFFu);
        }
        if (((ack.num >> 8) & 0xFFu) != 1) {
            /* Датапат отверг план (BAD_PLAN/BAD_ARGS/NO_ROOM) — это не
               наблюдение о коробке, а наш кандидат, которым сегодня нечем
               спросить (см. онAck в controller.go про то, почему причина
               отказа важна: NO_ROOM не по вине плана, но одинаково не даёт
               задать этот вопрос СЕЙЧАС). */
            close(qfd);
            step_rc(steps, i, D2K_STEP_REFUSED, NULL);
            continue;
        }

        /* Одно обращение к цели — см. большой комментарий у
           props_ask_contact про то, почему СВОЙ вариант, а не d2k_meas_once:
           непомеченный зонд (иначе план мимо очереди) и местные адрес+порт
           наружу (иначе обмен чужого потока неотличим от своего). */
        uint8_t local_addr[16] = {0};
        uint16_t local_port = 0;
        int contact_fd = -1;
        if (d2k_props_contact_on_family(qfd, ip, port, trigger, family, local_addr,
                                        &local_port, &contact_fd) != 0) {
            int contact_errno = errno;
            question_retire(link_fd, name, qshape, qsport, family);
            step_rc(steps, i, D2K_STEP_CONTACT_FAIL, strerror(contact_errno));
            continue; /* обращение не состоялось (транспорт) — не измерено */
        }
        if (steps) {
            steps[i].local_port = local_port;
        }

        d2k_flowkey fk = {0};
        memcpy(fk.a_ip, target_addr, sizeof fk.a_ip);
        fk.a_port = port;
        memcpy(fk.b_ip, local_addr, sizeof fk.b_ip);
        fk.b_port = local_port;
        fk.transport = 6;
        fk.family = family;

        /* ДВА события на один обмен, а не одно. Датапат сообщает ДВАЖДЫ
           (datapath/session.c, комментарий у D2K_JRN_EXCHANGE): сперва «обмен
           вообще пошёл», потом «в нём появились ПРИКЛАДНЫЕ данные» — это
           разные уровни доказательства (§4.2), и второй наступает ПОЗЖЕ
           первого. Брать первое попавшееся и судить по нему значит навсегда
           остаться на первом уровне — ровно то, от чего предостерегает тот
           комментарий. Живой прогон 11.09 это и показал: по двум вопросам из
           пяти пришло событие «1380 байт, тип 22, рукопожатие», и опрос счёл
           это промахом, не дождавшись прикладных данных, которые сервер шлёт
           следом сам, без единого действия клиента (TLS 1.3, RFC 8446 §5.1:
           весь второй полёт после ServerHello едет записями типа 23).

           Бюджет один на всё ожидание, а не на каждое событие: потолок
           D2K_PROPS_ASK_WAIT_MS — страховка от молчания, и продлевать её
           каждым пришедшим событием значило бы отменить её вовсе. */
        /* ТРИ ФАКТА, И ВСЕ ТРИ ОБЯЗАТЕЛЬНЫ.
         *
         *   applied — датапат применил ИМЕННО ЭТОТ план к ЭТОМУ потоку;
         *   hello   — сервер ответил ServerHello (приёмка вопроса);
         *   не было отказа отправки.
         *
         * Раньше здесь хватало подтверждения команды и внешнего типа записи
         * 23. Ни то, ни другое доказательством не было: ack говорит лишь, что
         * датапат план ПРИНЯЛ, а тип 23 в TLS 1.3 несёт весь второй полёт
         * рукопожатия (RFC 8446 §5.2) и появляется даже там, где сервер
         * только поздоровался. Планировщик требовал применения уже давно —
         * теперь у обоих опросников один контракт (0009, U1).
         *
         * Порядок фактов ЛЮБОЙ: применение объявляется после всех посылок
         * плана, включая отложенные, и ответ сервера вполне может опередить
         * его (0009, F3). Поэтому ждём оба, а не первый попавшийся. */
        d2k_ev exch;
        int got = 0, passed = 0, unsent = 0, applied = 0, hello = 0;
        {
            struct timespec t0;
            clock_gettime(CLOCK_MONOTONIC, &t0);
            for (;;) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                long spent = (now.tv_sec - t0.tv_sec) * 1000L +
                             (now.tv_nsec - t0.tv_nsec) / 1000000L;
                if (spent < 0) { spent = 0; }
                if (spent >= (long)D2K_PROPS_ASK_WAIT_MS) { break; }
                if (wait_for_event3(link_fd, D2K_EV_EXCHANGE, D2K_EV_REFUSED,
                                    D2K_EV_APPLIED, -1, &fk,
                                    (uint32_t)((long)D2K_PROPS_ASK_WAIT_MS - spent),
                                    &exch, err, sizeof err) != 0) {
                    break;
                }
                if (exch.kind == D2K_EV_APPLIED) {
                    /* Свой ли это план. Нули в событии означают «плану нечем
                       представиться» (d2k_link.h) и своим планом не считаются:
                       мы свой удостоверили сами чуть выше. */
                    if (memcmp(exch.plan_id, qid, D2K_PLAN_ID_LEN) == 0) {
                        applied = 1;
                        if (hello) { passed = 1; break; }
                    }
                    continue;
                }
                if (exch.kind == D2K_EV_REFUSED) {
                    /* НАША неудача, а не ответ коробки: посылка плана не
                       покинула машину (код в ev.code, D2K_REFUSE_*). Ждать
                       обмена дальше бессмысленно — воздействия на проводе не
                       было. Нулевой код сюда не относится: это обычный отказ
                       применить план к чужому потоку, и он к нашему ключу не
                       придёт. */
                    if (exch.code != 0) { unsent = 1; break; }
                    continue;
                }
                got = 1;
                if (steps) {
                    steps[i].seen_types = exch.seen_types;
                    steps[i].first_type = exch.code;
                    steps[i].bytes = exch.num;
                }
                if (exch.server_hello) {
                    hello = 1;
                    if (applied) { passed = 1; break; }
                }
            }
        }
        /* Только теперь — соединение было живо ровно столько, сколько длилось
           ожидание обмена (см. doc-комментарий props_ask_contact). */
        /* Не прошедший вопрос снимается СРАЗУ и ТОЧНО, до закрытия своего
           соединения (порт ещё наш): план, про который это же измерение
           сказало «не работает», не остаётся стоять. Прошедший остаётся —
           это и есть стратегия (двойное назначение, см. шапку файла). */
        if (!passed) {
            question_retire(link_fd, name, qshape, qsport, family);
        }
        if (contact_fd >= 0) {
            close(contact_fd);
        }
        if (unsent) {
            /* Опыта не было: воздействие не доехало до провода по НАШЕЙ
               причине. Отличается от промаха тем, что промах хотя бы
               состоялся; здесь коробке не показали ничего, и записывать ей
               нечего (§2.4). Свойство не пишется в обоих случаях, но трасса
               обязана различать их: иначе собственная поломка читается как
               «приём не сработал» и уводит поиск.  */
            step_rc(steps, i, D2K_STEP_UNSENT, NULL);
            if (steps) { steps[i].ack_code = (uint8_t)exch.code; }
            continue;
        }
        if (!passed) {
            /* Три разных «не прошло», и различать их обязательно: план не
               доехал до потока — это про нас; обмена не было — это про
               линию; обмен был без ответа сервера — это про коробку.
               Свойство не пишет ни один из трёх (§2.4), но объяснение у них
               разное, и слитое в одно оно уводит поиск. */
            d2k_step_rc why = !applied ? D2K_STEP_NO_APPLIED
                            : got      ? D2K_STEP_NO_SERVER_HELLO
                                       : D2K_STEP_NO_EXCHANGE;
            step_rc(steps, i, why, (why == D2K_STEP_NO_EXCHANGE) ? err : NULL);
            continue; /* промах — не пишет ничего (§2.4, каждый Set в Go
                          начинается с if !passed { return }) */
        }
        step_rc(steps, i, D2K_STEP_PASSED, NULL);

        d2k_props_question_passed(i, &pr);
        /* Вопрос прошёл — это уже стратегия (двойное назначение плана,
           см. шапку файла), второй вопрос той же цели не задаётся: тот же
           принцип, что в controller.go verdictCandidates про то, почему до
           сбора НЕСКОЛЬКИХ подтверждённых свойств в одном поиске дело
           физически не доходит. */
        break;
    }

    /* Широкого снятия по имени после цикла больше нет (задача 21): каждый
       не прошедший вопрос снят выше своим ключом. Прежняя DEL_NAME «всё имя»
       уносила и подтверждённое знание этой цели, и пробы чужих задач. */

    return pr;
}

/* --------------------------------------------------------------------
 * Сборка текста плана: append_fmt — единственная точка, где что-либо
 * пишется в буфер вызывающего, и единственная точка, где проверяется, что
 * это не вышло за cap. Переполнение — ОТКАЗ этого плана целиком (return -1),
 * а не усечение: усечённый план прочитать нельзя как правильный (то же
 * рассуждение, что у d2k_meas_once про точки разреза — тихая подмена на
 * похожее это тот же грех, что и пересборка, которую этот модуль как раз
 * измеряет).
 * -------------------------------------------------------------------- */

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

static int emit_header(char *buf, size_t cap, size_t *pos) {
    return emit_header_proto(buf, cap, pos, "tcp tls");
}

static int append_hex(char *buf, size_t cap, size_t *pos,
                       const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (append_fmt(buf, cap, pos, "%02x", b[i]) != 0) { return -1; }
    }
    return 0;
}

/* --------------------------------------------------------------------
 * Вопрос 1 — перекрытие слева (overlapPlan, properties.go:234-242).
 * decoy не нужен: приём про склейку потока, а не про имя.
 * -------------------------------------------------------------------- */
int overlap_plan_text(char *buf, size_t cap) {
    size_t pos = 0;
    if (emit_header(buf, cap, &pos) != 0) { return -1; }
    /* overlapByte = {0x41} — сама приставка перекрытия, длина = длине
       приманки (plan.Seqovl не хранит число: см. комментарий у Seqovl,
       plan.go). PoisonID=0 у Seqovl не задан Go-стороной — печатается как
       poison=0 безусловно (см. Text(), text.go:93). */
    if (append_fmt(buf, cap, &pos, "payload 1 0f\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "seqovl payload=1 poison=0\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "order forward\n") != 0) { return -1; }
    return 0;
}

/* --------------------------------------------------------------------
 * Вопрос 3 — порядок сегментов (reorderPlan, properties.go:264-275).
 *
 * ФОРМА ЗАФИКСИРОВАНА ЗАМЕРОМ ДОНОРА 07.09.2026 — НЕ ИЗОБРЕТАТЬ ЗАНОВО.
 * Резы {payload_start+1, sni_middle}, порядок reverse: три куска [0,1),
 * [1,mid), [mid,n) уходят на провод как [mid,n),[1,mid),[0,1) — хвост,
 * середина, голова. Первая редакция резала ОДНИМ AnchorHelloMiddle
 * (серединой ВСЕГО приветствия, а не имени) — донор совершил ту же ошибку
 * раньше (z2k-detect/internal/classify/raw_linux.go:667-690) и исправил её
 * тем же способом: рез по середине пакета чаще оставляет имя нетронутым в
 * одном куске, коробка получает осмысленное начало записи и спокойно ждёт
 * остаток. decoy не участвует: якорь sni_middle вычисляется датапатом из
 * sni_off/sni_len ТЕКУЩЕГО пакета, а не контроллером под конкретное имя. */
int reorder_plan_text(char *buf, size_t cap) {
    size_t pos = 0;
    if (emit_header(buf, cap, &pos) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "split payload_start +1\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "split sni_middle +0\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "order reverse\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_PIECE_US) != 0) { return -1; }
    return 0;
}

/* --------------------------------------------------------------------
 * Общая форма вопросов 2, 4, 5 (badsumFakePlan, properties.go:321-333):
 * приманка с испорченной суммой ПЕРЕД настоящей нагрузкой, без TTL (TTL там
 * нужен только боевому плечу как страховка — здесь вопрос именно про сумму
 * и про разбор, подмешивать вторую порчу значило бы спрашивать не то, что
 * названо).
 * -------------------------------------------------------------------- */
int badsum_fake_plan_text(const uint8_t *payload, size_t paylen,
                          unsigned repeats, uint32_t gap_us,
                          char *buf, size_t cap) {
    size_t pos = 0;
    if (emit_header(buf, cap, &pos) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
    if (append_hex(buf, cap, &pos, payload, paylen) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "poison 1 badsum\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos,
                    "fake payload=1 poison=1 repeats=%u gap_us=%u place=before\n",
                    repeats, (unsigned)gap_us) != 0) {
        return -1;
    }
    if (append_fmt(buf, cap, &pos, "order forward\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_SETTLE_US) != 0) { return -1; }
    return 0;
}

/* Вопрос 4 — контрольная сумма (checksumPlan, properties.go:285-288):
 * набивка 64×0x41, а НЕ приветствие — намеренно (task-4-plans.md, п.3):
 * коробка, что РАЗБИРАЕТ TLS, мусор проигнорирует и продолжит ждать
 * настоящее приветствие, и разница с вопросом «разбор протокола» именно в
 * этом, не косметическая. */
int checksum_plan_text(char *buf, size_t cap) {
    uint8_t filler[64];
    memset(filler, D2K_OVERLAP_FILLER, sizeof filler);
    return badsum_fake_plan_text(filler, sizeof filler, 1, 0, buf, cap);
}


/* Собирает приманку-приветствие для decoy ТЕМ ЖЕ путём, что и остальное
 * ядро — d2k_hello_from_profile (hello.c, задача 1), а не самодельными
 * байтами наподобие Go plan.Hello (build.go): самодельное приветствие уже
 * стоило каталога 06.09.2026 (см. шапку d2k_meas.h) — коробка сравнивает то,
 * что реально шлёт клиент, а не то, что "похоже на спецификацию".
 *
 * ВИД ПРИМАНКИ — ПО ВИДУ СНЯТОГО ПРИВЕТСТВИЯ ЦЕЛИ, А НЕ НАЗНАЧЕН (задача 5,
 * шаг 0б). До этой задачи здесь всегда стоял LEGACY — ограничение
 * интерфейса задачи 3, а не вывод: char out[][2048] (тогдашний буфер
 * d2k_compose) не вмещал MODERN — 1530 байт приветствия дают 3060
 * hex-символов в ОДНОЙ строке "payload 1 <hex>", а буфер расширен до 4096
 * именно шагом 0б. Теперь профиль решает shape — вид СНЯТОГО приветствия
 * цели (d2k_hello_shape, а не приманки): §6 спеки говорит, что коробка может
 * по-разному относиться к TLS 1.2 и 1.3, и подсовывать ей приманку не того
 * вида значит мерить не ту коробку, что видит настоящий клиент. shape
 * известен из снимка цели — выбирать наугад нечего.
 *
 * D2K_SHAPE_UNKNOWN падает на LEGACY (меньший профиль) — безопасный запасной
 * вариант, а не угаданное измерение: это выбор ФОРМЫ ПРИМАНКИ, а не диагноз
 * о коробке, тройственная логика d2k_props здесь не участвует вовсе (та
 * логика — про то, что записывается в d2k_props, а не про то, каким видом
 * собран decoy).
 *
 * Попутно: этот профиль — НАСТОЯЩИЙ захват (снят один раз с настоящего
 * клиента, файлы .hex в core/profiles), а Go-шная приманка (plan.Hello, build.go)
 * самодельная — по этому признаку C-сторона ближе к правилу «коробка
 * сравнивает то, что реально шлёт клиент», чем эталон. */
static int build_decoy_hello(d2k_shape shape, const char *decoy,
                             uint8_t *out, size_t cap, size_t *out_len) {
    if (!decoy || decoy[0] == '\0') { return -1; }
    if (shape != D2K_SHAPE_MODERN) { shape = D2K_SHAPE_LEGACY; }
    return d2k_hello_from_profile(shape, decoy, out, cap, out_len);
}

/* Вопрос 5 — разбор протокола (parseProtocolPlan, properties.go:293-299):
 * та же форма, что у checksumPlan, но приманка — целое правдоподобное
 * приветствие с decoy-именем, а не набивка. */
static int parse_protocol_plan_text(d2k_shape shape, const char *decoy, char *buf, size_t cap) {
    uint8_t hello[D2K_COMPOSE_HELLO_MAX];
    size_t hello_len;
    if (build_decoy_hello(shape, decoy, hello, sizeof hello, &hello_len) != 0) { return -1; }
    return badsum_fake_plan_text(hello, hello_len, 1, 0, buf, cap);
}

/* Вопрос 2 — счёт дубликатов (duplicatesPlan, properties.go:307-313): две
 * копии приманки с паузой 20000мкс — число и пауза наследованы из замера
 * донора (боевое плечо обходится ДВУМЯ копиями с разрывом, плотной очереди
 * нужно семь). */
static int duplicates_plan_text(d2k_shape shape, const char *decoy, char *buf, size_t cap) {
    uint8_t hello[D2K_COMPOSE_HELLO_MAX];
    size_t hello_len;
    if (build_decoy_hello(shape, decoy, hello, sizeof hello, &hello_len) != 0) { return -1; }
    return badsum_fake_plan_text(hello, hello_len, 2, 20000, buf, cap);
}

/* Сколько байт тела может унести посылка при объявленном пределе.
 *
 * Вычитаются МАКСИМАЛЬНЫЕ заголовки, а не типичные: поле длины заголовка и в
 * IPv4, и в TCP занимает четыре бита с шагом в четыре байта, то есть каждый
 * из них не длиннее шестидесяти (RFC 791 §3.1, RFC 793 §3.1). Оценка снизу
 * здесь и нужна: ошибка в эту сторону делает фальшивку короче, чем можно, а в
 * другую — отказ отправки посреди исполнения, где чистого выхода нет.
 *
 * Ноль означает «предел не объявлен» и отдаёт ноль же: вызывающий обязан
 * вести себя как раньше, а не считать, что можно сколько угодно. */
static size_t body_room(size_t send_cap) {
    const size_t heads = 60 + 60;
    if (send_cap <= heads) { return 0; }
    return send_cap - heads;
}

/* --------------------------------------------------------------------
 * everythingPlan (properties.go:369-394) — единственный честный кандидат при
 * ПОЛНОСТЬЮ неизмеренном векторе: перекрытие слева, разнесённая пара дублей
 * и порядок сегментов ОДНИМ планом. Разрез — тот же {payload_start+1,
 * sni_middle}, что и у reorder_plan_text (задача reorder-cut, ревью
 * 2026-09-06) — НЕ AnchorHelloMiddle, той же забракованной замером формы.
 * -------------------------------------------------------------------- */
static int everything_plan_text(d2k_shape shape, const char *decoy, size_t send_cap,
                                char *buf, size_t cap) {
    uint8_t hello[D2K_COMPOSE_HELLO_MAX];
    size_t hello_len;
    if (build_decoy_hello(shape, decoy, hello, sizeof hello, &hello_len) != 0) { return -1; }
    /* Тело фальшивки урезается по каналу — та же причина и та же оговорка, что
       у запасного перебора (см. body_room ниже): приманка в 1534 байта при
       канале в 1500 даёт отказ отправки, и плечо не исполняется вовсе. */
    size_t room = body_room(send_cap);
    if (room > 0 && hello_len > room) { hello_len = room; }

    size_t pos = 0;
    if (emit_header(buf, cap, &pos) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
    if (append_hex(buf, cap, &pos, hello, hello_len) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    /* payload 2 — приставка перекрытия, та же, что и у overlap_plan_text. */
    if (append_fmt(buf, cap, &pos, "payload 2 %02x\n",
                    (unsigned)D2K_OVERLAP_FILLER) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "poison 1 badsum\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "split payload_start +1\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "split sni_middle +0\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos,
                    "fake payload=1 poison=1 repeats=2 gap_us=20000 place=before\n") != 0) {
        return -1;
    }
    if (append_fmt(buf, cap, &pos, "seqovl payload=2 poison=0\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "order reverse\n") != 0) { return -1; }
    return 0;
}

/* --------------------------------------------------------------------
 * ЗАПАСНОЙ ПЕРЕБОР — третий источник кандидатов (0007 п.3, 0008 п.7).
 *
 * Донор после синтеза из вектора идёт по списку poisons()
 * (z2k-detect/internal/classify/classify.go:583-660) до успеха или конца
 * бюджета. У нас этого пути не было вовсе: синтез не помог — отдых.
 *
 * ПОРЯДОК — ЭТО СТОИМОСТЬ, и он донорский дословно: неудачный зонд ждёт весь
 * таймаут, удачный отвечает мгновенно и обрывает перебор. Поэтому первыми
 * идут гипотезы, которые уже брали живые коробки.
 *
 * ЭТО НЕ СПИСОК ДОМЕНОВ. Перечень вариантов ВОЗДЕЙСТВИЯ прямо разрешён
 * решением 0007 п.3 и ничего не знает ни об одном имени.
 *
 * ЧЕГО ЗДЕСЬ НЕТ И ПОЧЕМУ. Четыре донорских плеча не выразимы сегодняшним
 * языком Plan, и они ПРОПУЩЕНЫ, а не подменены похожими:
 *
 *   md5      — выражается измеренным сборщиком (detect-tcp-v1);
 *   syndata  — нужна посылка с флагом SYN поверх готового соединения;
 *   oob      — нужен срочный байт (URG) в середине имени;
 *   ipfrag   — нужна IP-фрагментация.
 *
 * Пропуск примитива — пробел РЕАЛИЗАЦИИ, а не отрицательное свойство коробки
 * (0007 п.3): промах непроверенного плеча ничего не говорит о DPI, и
 * записывать его в вектор нельзя.
 *
 * Возвращает 0 — план собран в out, -1 — этого плеча нет (индекс за концом
 * списка либо плечо не выразимо). Вызывающий идёт по индексам подряд и сам
 * решает, когда остановиться: общий бюджет зондов принадлежит ему.
 * -------------------------------------------------------------------- */

/* Одно плечо перебора. Поля — ровно те, что читает отправитель донора
   (probePoison, raw_linux.go): всё остальное было бы выдумкой.
   Объявление переехало в d2k_compose.h под именем d2k_arm: перенесённый
   измеритель (detect/) находит плечо САМ и приносит его сюда структурой, а не
   номером в этом списке — номера у него свои и другие. Второго сборщика плана
   заводить нельзя (§2.5: две формы одного плана — это записано одно,
   исполняется другое), поэтому сборщик здесь один, а входов у него два. */
typedef d2k_arm fb_arm;

/* Голова списка — дословно donor poisons()[0..7], без неподдержанных. */
static const fb_arm g_fb_head[] = {
    { .name="seqovl-1", .seqovl=1 },
    { .name="badsum-x2-g20", .badsum=1, .repeats=2, .gap_ms=20 },
    { .name="badsum-x2-g80", .badsum=1, .repeats=2, .gap_ms=80 },
    { .name="badsum-x7", .badsum=1, .repeats=7 },
    { .name="disorder", .disorder=1 },
    { .name = "disorder-pos2", .disorder=1, .disorder_pos = 2 },
    { .name="badsum", .badsum=1, .repeats=1 },
    { .name="seq-out-of-window", .repeats=1, .seq_out=1 },
    { .name="fakedsplit", .badsum=1, .repeats=1, .between=1 },
    { .name="fakedsplit-x7", .badsum=1, .repeats=7, .between=1 },
    { .name="seqovl-hello", .seqovl_hello=1 },
    { .name="seqovl-hello+disorder", .seqovl_hello=1, .disorder=1 },
    { .name="oob-sni-middle", .oob=1 },
};

/* Хвост — параметрические семейства донора в его же порядке. */
static const unsigned g_fb_fake_reps[] = { 7, 4, 2 };
static const unsigned g_fb_ovl_len[]   = { 2, 4, 8, 16, 64, 336, 681 };
static const unsigned g_fb_dup_gap[]   = { 0, 20, 80, 300 };
static const unsigned g_fb_dup_reps[]  = { 2, 3, 4, 7 };

#define FB_N_HEAD (sizeof g_fb_head / sizeof g_fb_head[0])
#define FB_N_FAKE (sizeof g_fb_fake_reps / sizeof g_fb_fake_reps[0])
#define FB_N_OVL  (sizeof g_fb_ovl_len / sizeof g_fb_ovl_len[0])
#define FB_N_DUP  ((sizeof g_fb_dup_gap / sizeof g_fb_dup_gap[0]) * \
                   (sizeof g_fb_dup_reps / sizeof g_fb_dup_reps[0]))

/* Сколько всего плеч в списке — см. контракт в d2k_compose.h. Складывается из
   тех же слагаемых, что и разбор индекса в fb_arm_at ниже. */
size_t d2k_fallback_arms(void) {
    return FB_N_HEAD + FB_N_FAKE + FB_N_FAKE + FB_N_OVL * 2 + FB_N_DUP;
}

/* Плечо по номеру. 0 — заполнено, -1 — номер за концом списка. */
static int fb_arm_at(size_t idx, fb_arm *a) {
    memset(a, 0, sizeof *a);
    if (idx < FB_N_HEAD) { *a = g_fb_head[idx]; return 0; }
    idx -= FB_N_HEAD;
    /* fake-xR + перекрытие длиной в приветствие — копия боевого плеча. */
    if (idx < FB_N_FAKE) {
        a->name = "fake+seqovl-hello";
        a->badsum = 1; a->repeats = g_fb_fake_reps[idx];
        a->seqovl_hello = 1; a->decoy_hello = 1;
        return 0;
    }
    idx -= FB_N_FAKE;
    if (idx < FB_N_FAKE) {
        a->name = "fake+ttl62+seqovl-hello";
        a->badsum = 1; a->repeats = g_fb_fake_reps[idx];
        a->seqovl_hello = 1; a->decoy_hello = 1; a->ttl = 62;
        return 0;
    }
    idx -= FB_N_FAKE;
    /* Перекрытие разной длины: набивкой и приветствием. */
    if (idx < FB_N_OVL * 2) {
        a->name = "seqovl-N";
        a->seqovl = g_fb_ovl_len[idx / 2];
        a->decoy_hello = (int)(idx % 2);
        return 0;
    }
    idx -= FB_N_OVL * 2;
    /* Дубликаты: число копий × пауза, обе оси. */
    if (idx < FB_N_DUP) {
        a->name = "badsum-xN-gG";
        a->badsum = 1;
        a->repeats = g_fb_dup_reps[idx % (sizeof g_fb_dup_reps / sizeof g_fb_dup_reps[0])];
        a->gap_ms = g_fb_dup_gap[idx / (sizeof g_fb_dup_reps / sizeof g_fb_dup_reps[0])];
        return 0;
    }
    return -1;
}

/* UDP hypothesis compilers are shared with measurement in udpplan.c. */
int d2k_fallback_plan(size_t idx, d2k_shape shape, const char *decoy,
                      size_t send_cap, char *buf, size_t cap) {
    fb_arm a;
    if (!buf || cap == 0) { return -1; }
    int arm_rc = fb_arm_at(idx, &a);
    if (arm_rc != 0) { return -1; }
    return d2k_arm_plan(&a, shape, decoy, send_cap, buf, cap);
}

/* ПЕРВОЕ ПЛЕЧО IPv6 — ФРАГМЕНТАЦИЯ СЕГМЕНТА TCP.
 *
 * Поле 05.12.2026, rutracker.org: на IPv6 коробка пересобирает TCP и решает
 * по ЦЕЛОЙ TLS-записи. SYN, SYN-ACK и первые 1348 байт ClientHello проходят,
 * завершающий сегмент записи (223 байта) молча отбрасывается на пяти
 * повторах; тот же адрес с чужим SNI отвечает за 0.17 с. Три готовых плана и
 * пять приёмов TCP-уровня провалились с вердиктом «решает содержимое».
 * Фрагмент IPv6 приходит отдельным пакетом: первый кончается ДО имени, и
 * коробка, решающая по нему, SNI не видит, а сервер собирает сегмент и
 * проверяет сумму по целому.
 *
 * Текст не несёт ни байтов, ни длины: режется ПАКЕТ, место имени берётся из
 * разбора этого же ClientHello (input tls-sni). wire tcp-template-v1 —
 * опции клиента: без метки времени сервер с включённой меткой отбросил бы
 * сегмент, и провал опыта был бы приписан коробке. minexec=23 — старый
 * исполнитель откажет, а не выпустит целую запись. */
static int ipfrag6_plan_text(char *buf, size_t cap) {
    static const char zero32[] = "00000000000000000000000000000000000000";
    size_t pos = 0;
    if (!buf || !cap) { return -1; }
    if (append_fmt(buf, cap, &pos, "d2k-plan 1 23\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "id %.32s\n", zero32) != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "proto tcp tls\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "wire tcp-template-v1\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "input tls-sni\n") != 0) { return -1; }
    if (append_fmt(buf, cap, &pos, "ipfrag 1\n") != 0) { return -1; }
    return 0;
}

size_t d2k_fallback_arms_family(uint8_t family) {
    /* Одно добавочное плечо только там, где его умеет исполнитель. */
    return d2k_fallback_arms() + (family == 6 ? 1u : 0u);
}

int d2k_fallback_plan_family(size_t idx, d2k_shape shape, const char *decoy,
                             size_t send_cap, uint8_t family, int content,
                             char *buf, size_t cap) {
    if (family == 6 && content) {
        if (idx == 0) { return ipfrag6_plan_text(buf, cap); }
        idx--;
    }
    return d2k_fallback_plan(idx, shape, decoy, send_cap, buf, cap);
}

/* First Z2K Googlevideo TCP arm, observed with preflight on 20.11.2026. */
int d2k_compose_gv_reference(size_t send_cap,char *buf,size_t cap) {
    unsigned seg=d2k_arm_segment(send_cap);
    if(!seg || !buf || !cap)return -1;
    size_t at=0;
    return append_fmt(buf,cap,&at,
        "d2k-plan 1 19\nid 00000000000000000000000000000000\n"
        "proto tcp tls\nwire detect-tcp-v1\ninput tls-sni\nsegment %u\n"
        "payload 1 0300002f2ae00000000000436f6f6b69653a206d737473686173683d5452444d5c576f726b0d0a010008000b000000\n"
        "poison 1 seqshift=-3000\n"
        "fake payload=1 poison=1 repeats=1 gap_us=0 place=before\n"
        "split payload_start +1\nsplit sni_start -4\nsplit sni_start +1\n"
        "split sld_middle -2\nsplit sld_middle +0\nsplit sld_middle +2\n"
        "split sni_end -1\norder reverse\n",seg);
}

int d2k_arm_plan(const d2k_arm *arm, d2k_shape shape, const char *decoy,
                 size_t send_cap, char *buf, size_t cap) {
    fb_arm a;
    if (!buf || cap == 0 || !arm) { return -1; }
    a = *arm;
    /* MD5 is expressed only by the measured/raw wire builder. */
    if (a.md5) { return -1; }
    /* Сегмент — под предел канала (d2k_arm_segment, поле 22.10.2026): при
       обычном канале прежние 1400, при узком — короче, а не отказ. */
    unsigned seg = d2k_arm_segment(send_cap);
    if (!seg) { return -1; }
    if (a.disorder_pos) {
        if (a.disorder_pos > D2K_ARM_DECOY_MAX || !a.disorder || a.seqovl ||
            a.seqovl_hello || a.badsum || a.repeats || a.gap_ms || a.between ||
            a.ttl || a.seq_out || a.decoy_hello || a.tcpts || a.ipidzero || a.oob) {
            return -1;
        }
        size_t plan_pos = 0;
        return append_fmt(buf, cap, &plan_pos,
            "d2k-plan 1 5\nid 00000000000000000000000000000000\nproto tcp tls\n"
            "wire detect-tcp-v1\ninput tls-sni\nsegment %u\nsplit payload_start +%u\n"
            "order reverse\n",
            seg, a.disorder_pos);
    }
    if (a.oob) {
        if (a.seqovl || a.seqovl_hello || a.badsum || a.repeats || a.gap_ms ||
            a.disorder || a.between || a.ttl || a.seq_out || a.decoy_hello ||
            a.tcpts || a.ipidzero) { return -1; }
        size_t pos = 0;
        return append_fmt(buf, cap, &pos,
            "d2k-plan 1 8\nid 00000000000000000000000000000000\nproto tcp tls\n"
            "wire detect-tcp-v1\ninput tls-sni\nsegment %u\noob sni_middle 0f\norder forward\n",
            seg);
    }

    uint8_t hello[D2K_COMPOSE_HELLO_MAX];
    size_t hello_len = 0;
    /* Приманка собирается и там, где телом не едет: из неё берётся ДЛИНА
       набивки (см. ниже). Раньше она собиралась только под decoy, и набивка
       молча падала на запасные 64 байта. */
    int need_hello = a.seqovl_hello || a.decoy_hello ||
                     a.badsum || a.repeats > 0 || a.between;
    if (need_hello &&
        build_decoy_hello(shape, decoy, hello, sizeof hello, &hello_len) != 0) {
        return -1;   /* приманку не собрать — плечо сегодня не задать */
    }
    /* ПЕРЕКРЫТИЕ ЦЕЛЫМ ПРИВЕТСТВИЕМ — ЦЕЛИКОМ ИЛИ НИКАК (задача 37).
       Приставка «seqovl-hello» — целое правильное приветствие-приманка
       (seqovlExact донора, classify.go): коробка разбирает его как чужой
       ClientHello. Урезанная приставка — огрызок, который коробка
       отбрасывает (замер донора 29.08), то есть уже ДРУГОЕ воздействие, и
       подменять им плечо нельзя. Посылка перекрытия несёт приставку и первый
       байт нагрузки (split payload_start +1); не помещается в объявленный
       канал — плечо не предлагается: датапат отверг бы его как BAD_PLAN
       (поле 02.10.2026: 1534 байта MODERN-приманки, посылка 1574 при 1500),
       и опыт всё равно не состоялся бы. Предел не объявлен — как раньше. */
    if (a.seqovl_hello && body_room(send_cap) > 0 &&
        hello_len + 1 > body_room(send_cap)) {
        return -1;
    }

    size_t pos = 0;
    if (emit_header(buf, cap, &pos) != 0) { return -1; }

    /* Single-cut TLS 1.3 multidisorder: preserve the selected split position
       and reverse order exactly, without the extra SNI-middle cut or pacing
       used by the separate generic disorder hypothesis. */
    if (a.disorder_pos) {
        if (shape != D2K_SHAPE_MODERN || a.disorder_pos < 1 ||
            a.disorder_pos >= D2K_ARM_DECOY_MAX) { return -1; }
        if (append_fmt(buf, cap, &pos, "wire detect-tcp-v1\ninput tls-sni\nsegment %u\n"
                       "split payload_start +%u\norder reverse\n",
                       seg, a.disorder_pos)) { return -1; }
        return 0;
    }

    /* payload 1 — тело фальшивки; payload 2 — приставка перекрытия. */
    int have_fake = a.badsum || a.repeats > 0 || a.between;
    if (have_fake) {
        if (append_fmt(buf, cap, &pos, "payload 1 ") != 0) { return -1; }
        if (a.decoy_hello) {
            /* ТЕЛО ФАЛЬШИВКИ УРЕЗАЕТСЯ ПО КАНАЛУ, и это не «молчаливое
               обрезание фальшивки», которое запрещает U3. Запрет там про
               ДАТАПАТ: он не вправе решать за план, что из него выбросить, уже
               на отправке. Здесь решает СБОРКА — до отправки, зная предел, и
               решение видно в тексте плана.

               Обрезанная приманка остаётся приманкой: её работа — занять
               смещения раньше правды, а не быть разобранной как приветствие.
               Альтернатива — не задавать плечо вовсе — измерена: при канале в
               1500 и приманке в 1534 байта отказ получают ВСЕ плечи с
               приманкой в теле (посылка 1574 байта), то есть семья пропадает
               целиком. */
            size_t room = body_room(send_cap);
            size_t n = (room > 0 && hello_len > room) ? room : hello_len;
            if (append_hex(buf, cap, &pos, hello, n) != 0) { return -1; }
        } else {
            /* ДЛИНА НАБИВКИ — САМОЕ ДОРОГОЕ ЧИСЛО В ЭТОМ ФАЙЛЕ.
               Набивка ВДВОЕ длиннее правды здесь недоступна: длина правды
               зависит от пакета. Берём длину приманки — это то же, что делает
               донор для плеч без decoy: у него фальшивка считается от длины
               триггера, а триггер и приманка одного порядка. Расхождение
               названо, а не замаскировано: см. 0008, расхождение 2.

               И УРЕЗАЕМ ПО КАНАЛУ. Приманка длиной 1534 байта даёт посылку в
               1574 при канале в 1500, и ВСЯ семья фальшивок перестаёт
               исполняться — измерено лабораторией 13.09.2026, когда набивку
               впервые связали с приманкой. Обратное — набивка в 64 байта —
               измерено там же: она перекрывает остаток имени на приветствии
               зонда и не перекрывает на приветствии браузера, и плечо
               оказывается переносимым СЛУЧАЙНО.

               Поэтому берётся МЕНЬШЕЕ из двух: сколько нужно (приманка) и
               сколько унесёт канал (body_room). Предел не объявлен — остаётся
               прежнее поведение: не выдумывать длину, которой не проверить. */
            /* ПОЧЕМУ НАБИВКА НЕ РАСТЁТ ДО ДЛИНЫ ПРИМАНКИ, ХОТЯ КАНАЛ ИЗВЕСТЕН.
               Потому что посылка несёт не одно тело: при `place=between` с ней
               едет кусок настоящей нагрузки, и сколько его — знает ПАКЕТ, а не
               сборка. Измерено 13.09.2026: набивка, поднятая до предела канала
               минус максимальные заголовки, всё равно давала «посылка 1574 при
               пределе 1500», и кандидаты уходили в «опыт невозможен» один за
               другим. Предел канала здесь — условие НЕОБХОДИМОЕ, но не
               достаточное, и притворяться обратным нельзя.

               Поэтому набивка остаётся прежней, а предел используется только
               на урезание: там, где тело заведомо не влезет одно (приманка в
               теле, ниже). Достаточное условие считает датапат, и правильное
               место для него — там же, где считаются настоящие длины. */
            size_t fill = hello_len ? 64 : 64;
            size_t room = body_room(send_cap);
            if (room > 0 && fill > room) { fill = room; }
            for (size_t i = 0; i < fill; i++) {
                if (append_fmt(buf, cap, &pos, "%02x", (unsigned)D2K_OVERLAP_FILLER) != 0) {
                    return -1;
                }
            }
        }
        if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    }
    if (a.seqovl_hello) {
        if (append_fmt(buf, cap, &pos, "payload 2 ") != 0) { return -1; }
        if (append_hex(buf, cap, &pos, hello, hello_len) != 0) { return -1; }
        if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    } else if (a.seqovl > 0) {
        if (append_fmt(buf, cap, &pos, "payload 2 ") != 0) { return -1; }
        for (unsigned i = 0; i < a.seqovl; i++) {
            if (append_fmt(buf, cap, &pos, "%02x", (unsigned)D2K_OVERLAP_FILLER) != 0) {
                return -1;
            }
        }
        if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    }

    if (have_fake || a.seq_out) {
        if (append_fmt(buf, cap, &pos, "poison 1") != 0) { return -1; }
        if (a.badsum && append_fmt(buf, cap, &pos, " badsum") != 0) { return -1; }
        /* Метка времени со сдвигом назад и обнулённый идентификатор — такие же
           измеренные признаки боевых плеч, как битая сумма, и язык плана их
           знает. В списке плеч этого файла таких гипотез нет, поэтому до сих
           пор их никто не печатал; перенесённый измеритель их задаёт
           (badsum+ts, badsum+ipid), и молча потерять их здесь значило бы
           поставить план, отличающийся от того, что прошло на замере. */
        if (a.tcpts && append_fmt(buf, cap, &pos, " tcpts") != 0) { return -1; }
        if (a.ipidzero && append_fmt(buf, cap, &pos, " ipidzero") != 0) { return -1; }
        if (a.ttl && append_fmt(buf, cap, &pos, " ttl=%u", a.ttl) != 0) { return -1; }
        /* Номер вне окна — донорский seqShift: -66000 (classify.go:597). */
        if (a.seq_out && append_fmt(buf, cap, &pos, " seqshift=-66000") != 0) { return -1; }
        if (append_fmt(buf, cap, &pos, "\n") != 0) { return -1; }
    }

    if (a.seqovl || a.seqovl_hello || a.disorder || a.between) {
        if (append_fmt(buf, cap, &pos, "split payload_start +1\n") != 0) { return -1; }
    }
    if (a.disorder || a.between) {
        if (append_fmt(buf, cap, &pos, "split sni_middle +0\n") != 0) { return -1; }
    }
    if (have_fake) {
        if (append_fmt(buf, cap, &pos,
                        "fake payload=1 poison=1 repeats=%u gap_us=%u place=%s\n",
                        a.repeats ? a.repeats : 1u, a.gap_ms * 1000u,
                        a.between ? "between" : "before") != 0) {
            return -1;
        }
    }
    if (a.seqovl_hello || a.seqovl > 0) {
        if (append_fmt(buf, cap, &pos, "seqovl payload=2 poison=0\n") != 0) { return -1; }
    }
    if (append_fmt(buf, cap, &pos, "order %s\n",
                    a.disorder ? "reverse" : "forward") != 0) {
        return -1;
    }
    /* Разнос во времени нужен там, где он есть у донора: между кусками при
       сбитом порядке и между фальшивкой и правдой. */
    if (a.disorder) {
        if (append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_PIECE_US) != 0) { return -1; }
    } else if (have_fake) {
        if (append_fmt(buf, cap, &pos, "pace %u\n", (unsigned)D2K_PACE_SETTLE_US) != 0) { return -1; }
    }
    return 0;
}

/* --------------------------------------------------------------------
 * d2k_compose — порт Go Compose (properties.go:153-223).
 *
 * Порядок веток — ИЗ GO-СТОРОНЫ буквально (см. её же комментарий на
 * properties.go:166-169: этот порядок СВОЙ, отличный от порядка опроса в
 * PropProbes — тот подчинён цене таймаута, а этот приоритету кандидата).
 * yes()/no() Go-стороны (nil-указатель на bool) здесь — прямое сравнение с
 * D2K_P_YES/D2K_P_NO: D2K_P_UNKNOWN не совпадает ни с тем, ни с другим,
 * ровно как nil не совпадал ни с *b==true, ни с *b==false.
 * -------------------------------------------------------------------- */
size_t d2k_compose(const d2k_props *pr, d2k_shape target_shape, const char *decoy,
                   size_t send_cap, char out[][4096], size_t cap) {
    if (!pr || !out || cap == 0) { return 0; }
    size_t n = 0;
    size_t buflen = sizeof(out[0]); /* не литерал: буфер вызывающего меняет размер вместе с сигнатурой, не порознь */

    if (pr->tolerates_left_overlap == D2K_P_NO && n < cap) {
        if (overlap_plan_text(out[n], buflen) == 0) { n++; }
    }
    if (pr->tolerates_reorder == D2K_P_NO && n < cap) {
        if (reorder_plan_text(out[n], buflen) == 0) { n++; }
    }
    if (pr->counts_duplicates == D2K_P_YES && n < cap) {
        if (duplicates_plan_text(target_shape, decoy, out[n], buflen) == 0) { n++; }
    }
    /* Сумма продолжает тот же список только если ValidatesChecksum=NO не
       пришло ВМЕСТЕ с ParsesL7=YES — properties.go:185-207 объясняет, почему:
       вопрос «разбор протокола» пишет оба поля из ОДНОГО факта, и когда оба
       поля стоят одновременно, откуда взялось ValidatesChecksum=NO — от
       собственного прохода вопроса о сумме или от побочного эффекта вопроса
       о разборе — неотличимо, а checksumPlan (голая набивка) на коробке, что
       РАЗБИРАЕТ TLS, заведомо не пройдёт. */
    if (pr->validates_checksum == D2K_P_NO && pr->parses_l7 != D2K_P_YES && n < cap) {
        if (checksum_plan_text(out[n], buflen) == 0) { n++; }
    }
    if (pr->parses_l7 == D2K_P_YES && n < cap) {
        if (parse_protocol_plan_text(target_shape, decoy, out[n], buflen) == 0) { n++; }
    }
    if (n == 0 && cap > 0) {
        /* Вектор пуст (или каждое подходящее плечо не собралось — см.
           doc-комментарий cap в d2k_compose.h): единственный честный
           кандидат — «всё сразу» (everythingPlan, properties.go:214-221),
           а не «плечей нет». */
        if (everything_plan_text(target_shape, decoy, send_cap, out[0], buflen) == 0) { n = 1; }
    }
    return n;
}


/* The plan carries the client's own ClientHello, never a substituted name.
 * A decoy SNI would answer a question about a different identity than the one
 * the client is cut on, so its success says nothing about this target. */
int d2k_compose_preflight_from_props(const d2k_box_props *pr,
    uint8_t window_scale, uint8_t family, uint8_t transport, const uint8_t *hello, size_t hello_len,
    char *out, size_t cap, char *err, size_t errcap) {
    if(err && errcap)err[0]=0;
    if(!out || !cap)return -1;
    out[0]=0;
    const char *why=NULL;
    if((family!=4 && family!=6) || transport!=6)why="preflight requires IPv4 or IPv6 TCP";
    else if(!pr || pr->response_gate!=D2K_PROP_YES || pr->gate_carry!=D2K_PROP_YES)
        why="preflight requires measured response gate and carry=YES";
    else if(!pr->gate_window || !pr->gate_pieces || pr->gate_pieces>255 || !pr->gate_rtt_ms ||
        (pr->gate_hello_own!=D2K_PROP_NO && pr->gate_hello_own!=D2K_PROP_YES))
        why="preflight measurements incomplete or not representable";
    else if(pr->gate_hello_own!=D2K_PROP_YES)
        why="preflight requires a measured answer to the client's own hello";
    else if(window_scale != D2K_GATE_MEASURED_WSCALE && window_scale != D2K_PF_REFERENCE_WSCALE)
        why="preflight window scale does not match the measured probe";
    if(!why && (!hello || !hello_len || hello_len>D2K_CAPTURE_BYTES))
        why="preflight hello must fit datapath capture (1..4096 bytes)";
    if(why) {if(err && errcap)snprintf(err,errcap,"%s",why);return 0;}
    uint64_t wait=(uint64_t)pr->gate_rtt_ms*8;
    if(wait<1000)wait=1000;
    if(wait>5000)wait=5000;
    uint64_t handover=wait+(uint64_t)D2K_PF_FALLBACK_RESYN_DELAY_MS*D2K_PF_FALLBACK_RESYN_SENDS;
    int reference=window_scale==D2K_PF_REFERENCE_WSCALE;
    uint64_t timeout=reference?D2K_PF_REFERENCE_TIMEOUT_MS:wait*((uint64_t)pr->gate_pieces+1)+handover;
    if(reference && handover>=timeout) handover=timeout-1;
    if(timeout>D2K_PF_EXEC_MAX_TIMEOUT_MS) {
        if(err && errcap)snprintf(err,errcap,"preflight K/RTT and handover exceed local SYN ownership budget");
        return 0;
    }
    int n=snprintf(out,cap,"d2k-plan 1 19\nid 00000000000000000000000000000000\nproto tcp tls\n"
        "preflight window=%u wscale=%u pieces=%u hello=own timeout=%u data=1 resyn_delay=%u resyn_sends=%u resyn_timeout=%u\n"
        "# resyn timing origin=fallback; finite retry budget, not a measured path property\npayload 1 ",
        pr->gate_window,window_scale,pr->gate_pieces,(unsigned)timeout,
        D2K_PF_FALLBACK_RESYN_DELAY_MS,D2K_PF_FALLBACK_RESYN_SENDS,(unsigned)handover);
    if(n<0 || (size_t)n>=cap) {
        out[0]=0;if(err && errcap)snprintf(err,errcap,"preflight plan buffer too small");return -1;
    }
    size_t pos=(size_t)n;
    if(append_hex(out,cap,&pos,hello,hello_len) || append_fmt(out,cap,&pos,"\n")) {
        out[0]=0;if(err && errcap)snprintf(err,errcap,"preflight hello plan buffer too small");return -1;
    }
    return 1;
}
int d2k_compose_preflight_candidate(const d2k_preflight_candidate *c,uint8_t family,
    uint8_t transport,char *out,size_t cap,char *err,size_t errcap) {
    if(err && errcap)err[0]=0;
    if(!out || !cap)return -1;
    out[0]=0;
    if(!c || !c->present || !c->response_bytes || !c->rtt_ms ||
       c->window!=1 || c->window_scale!=D2K_PF_REFERENCE_WSCALE || c->pieces!=1 ||
       (family!=4 && family!=6) || transport!=6 ||
       !memchr(c->name,0,sizeof c->name) ||
       !d2k_pf_name_valid((const uint8_t *)c->name,strlen(c->name))) {
        if(err && errcap)snprintf(err,errcap,"no repeated small-window reference evidence");
        return 0;
    }
    uint8_t hello[4096];size_t len=0;
    if(d2k_white_decoy_hello(c->name,hello,sizeof hello,&len))return 0;
    uint64_t wait=(uint64_t)c->rtt_ms*8;
    if(wait<1000)wait=1000;
    if(wait>5000)wait=5000;
    uint64_t handover=wait+(uint64_t)D2K_PF_FALLBACK_RESYN_DELAY_MS*D2K_PF_FALLBACK_RESYN_SENDS;
    if(handover>=D2K_PF_REFERENCE_TIMEOUT_MS)handover=D2K_PF_REFERENCE_TIMEOUT_MS-1;
    int n=snprintf(out,cap,"d2k-plan 1 19\nid 00000000000000000000000000000000\nproto tcp tls\n"
        "# origin=fallback; repeated small-window response, direct carry unconfirmed\n"
        "preflight window=%u wscale=%u pieces=%u hello=white name=%s timeout=%u data=1 resyn_delay=%u resyn_sends=%u resyn_timeout=%u\npayload 1 ",
        c->window,c->window_scale,c->pieces,c->name,D2K_PF_REFERENCE_TIMEOUT_MS,
        D2K_PF_FALLBACK_RESYN_DELAY_MS,D2K_PF_FALLBACK_RESYN_SENDS,(unsigned)handover);
    if(n<0 || (size_t)n>=cap) {
        out[0]=0;if(err && errcap)snprintf(err,errcap,"preflight candidate buffer too small");return -1;
    }
    size_t pos=(size_t)n;
    if(append_hex(out,cap,&pos,hello,len) || append_fmt(out,cap,&pos,"\n")) {
        out[0]=0;if(err && errcap)snprintf(err,errcap,"preflight candidate hello buffer too small");return -1;
    }
    return 1;
}
