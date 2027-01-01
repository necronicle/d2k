/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* d2k_link.h — связь с датапатом по управляющему сокету и порог успеха.
 *
 * Протокол не изобретается здесь: единственный источник истины —
 * datapath/include/d2k_ctl.h (кадры, номера событий и команд, коды
 * подтверждения). Этот заголовок только даёт разобранное представление
 * событий (d2k_ev) и функции, которые читают/пишут кадры по сокету —
 * побайтно, полями, тем же приёмом, что put_key в datapath/ctlsrv.c: наложение
 * структуры на буфер здесь запрещено ровно по той же причине, по которой оно
 * запрещено там (выравнивание, дыра, непереносимость).
 *
 * Ширина ключа НЕ зашивается числом. В этом проекте зашитая ширина уже
 * ломалась: когда в ключ добавили транспорт, нашлось шесть мест с литералом
 * 12, и их искали поштучно. Каноническая константа — D2K_KEY_WIRE_LEN
 * (datapath/include/d2k_ctlsrv.h) — используется в link.c напрямую; сюда,
 * в публичный заголовок, она не вынесена, потому что здесь не нужна ничья
 * реализация ключа, только его РАЗОБРАННЫЕ поля.
 */
#ifndef D2K_LINK_H
#define D2K_LINK_H

#include <stddef.h>
#include <stdint.h>
#include "d2k_preflight_lease.h"

int d2k_link_set_suffix_family(int, const char *, uint8_t transport,
    const char *plan_text, uint8_t shape, uint8_t family, char *, size_t);
int d2k_link_del_suffix_family(int, const char *, uint8_t transport,
    uint8_t shape, uint8_t family, char *, size_t);
int d2k_link_set_bypass_family(int, const char *, uint8_t transport,
    uint8_t shape, uint8_t family, char *, size_t);
int d2k_link_del_bypass_family(int, const char *, uint8_t transport,
    uint8_t shape, uint8_t family, char *, size_t);

/* Номера событий/команд и коды подтверждения — оттуда же, откуда их берёт
 * датапат. d2k_ev.kind сравнивается с D2K_EV_*, d2k_link_next возвращает
 * ошибки, различимые по D2K_ACK_* через err (см. ниже). */
#include "d2k_ctl.h"
#include "d2k_rawmeasure_wire.h"
#include "d2k_quicsnap.h"
#include "d2k_ctq.h"
#include "d2k_lateobs.h"

/* Разобранное событие датапата. Поля общие для всех видов события, но
 * заполнены только те, что данный вид события несёт (см. комментарии у
 * каждого поля и switch в link.c) — остальные явно занулены d2k_link_next,
 * а не оставлены мусором со стека.
 *
 * transport — ЕДИНСТВЕННОЕ, что различает TCP-поток и QUIC-поток к одному и
 * тому же адресу и порту (браузер гоняет их наперегонки, порты TCP и UDP —
 * независимые пространства нумерации, совпадение не запрещено ничем). Если
 * это поле потеряется при разборе, планы двух транспортов начнут перетирать
 * друг друга — и обнаружится это не сразу, а на живой линии.
 *
 * code/num переиспользуются по виду события — так же, как переиспользует их
 * тело события на проводе (см. d2k_ctl.h, комментарии к D2K_EV_SUSPECT/
 * D2K_EV_EXCHANGE/D2K_EV_ACK):
 *   D2K_EV_SUSPECT:  code — код причины (D2K_SUSPECT_* из d2k_journal.h);
 *                    num  — 0.
 *   D2K_EV_EXCHANGE: code — тип ПЕРВОЙ пришедшей TLS-записи (§8
 *                    спецификации) — НЕ порог успеха сам по себе, см.
 *                    seen_types и d2k_ev_outer_appdata внизу файла; num —
 *                    сколько байт нагрузки пришло после приветствия;
 *                    seen_types — битовая маска ВСТРЕЧЕННЫХ типов записей,
 *                    бит (тип-20). Для UDP: code=0, num — длина первой
 *                    обратной датаграммы (включая 0), протокольной проверки
 *                    в событии нет; это НЕ доказательство QUIC/STUN/голоса.
 *   D2K_EV_APPLIED:  ключ, plan_id и trial_id (16 байт каждый; trial_id — нули
 *                    для обычных планов); code/num/seen_types значения не несут.
 *   D2K_EV_REFUSED:  ключ, code — D2K_REFUSE_* (0: причина не кодирована),
 *                    plan_id и trial_id фиксированной ширины; нули, если
 *                    применённого кандидата нет.
 *   D2K_EV_ACK:      code — тип подтверждаемой команды (D2K_CMD_*);
 *                    num  — упаковка (ok<<8)|reason: старший из двух занятых
 *                    байт — признак успеха (0/1), младший — код причины
 *                    D2K_ACK_* (значим только при ok==0, как и на проводе).
 *                    Не отдельные поля структуры: контракт этой задачи не
 *                    даёт под ACK своих полей, а ok восстановим и без
 *                    упаковки (сервер, ctlsrv.c:ack(), при ok==1 всегда
 *                    шлёт reason==D2K_ACK_OK) — но полагаться на этот
 *                    инвариант молча означало бы читать код чужого модуля
 *                    как протокол, поэтому признак успеха везётся отдельным
 *                    байтом, как и на проводе.
 * Для D2K_EV_HELLO/D2K_EV_SUSPECT/D2K_EV_APPLIED/D2K_EV_REFUSED/D2K_EV_ACK
 * поля name/shape/shape_len значения не несут (name — пустая строка,
 * shape_len — 0). Для D2K_EV_SHAPE, наоборот, code/num/seen_types не несут
 * значения.
 *
 * PREFLIGHT_*: num — K, preflight_elapsed_ns — время с SYN, client_side —
 * инициатор; plan_id/trial_id/execution_binding — снимок контекста плана.
 * Это диагностические факты, не подтверждение исполнения или приложения.
 *
 * plan_id и trial_id значимы при D2K_EV_APPLIED/D2K_EV_REFUSED/PREFLIGHT_*; у остальных
 * событий нулевые. Для адресной пробы планировщик требует точный ненулевой
 * trial_id в дополнение к Plan ID и ключу потока.
 *
 * seen_types добавлено сверх контракта брифа задачи, измеренной причиной:
 * code (тип ПЕРВОЙ записи с обратной стороны) на проводе — липкое поле
 * (session.c: fl->rev_first_type пишется один раз, "if (fl->rev_first_type
 * == 0)", и дальше не меняется). Обмен сообщается ДВАЖДЫ (там же, большой
 * комментарий у d2k_journal_add): когда обмен вообще пошёл, и отдельно —
 * когда впервые встретились прикладные данные (23), если они пришли НЕ
 * первой записью. Во ВТОРОМ таком событии code всё равно показывает старый
 * первый тип (например, 22) — проверка «код первой записи == 23» на нём
 * дала бы ложь, хотя прикладные данные только что пришли. Отличить это
 * может только маска встреченных типов (rev_types/d_tos на проводе,
 * ctlsrv.c) — вот она и seen_types, а читает её d2k_ev_outer_appdata (внизу
 * файла) — НАБЛЮДЕНИЕ, а не порог успеха. Проверено на настоящем ctlprobe (см.
 * test_link.c: hello + два reply — 22, потом 23 — на одном потоке). */
typedef struct {
    uint8_t flow_epoch[16];
    uint64_t flow_incarnation;
    struct d2k_rawmeasure_report raw_measure;
    char release_id[65]; /* validated release greeting; empty for legacy */
    uint16_t kind;          /* D2K_EV_* */
    uint8_t  family;
    uint8_t  low_ip[16], high_ip[16];
    uint16_t low_port, high_port;
    uint8_t client_side; /* D2K_CLIENT_SIDE_*; observed, not inferred from ports */
    uint8_t  transport;     /* 6 TCP, 17 UDP — см. большой комментарий выше */
    uint16_t code;          /* SUSPECT: причина; EXCHANGE: тип TLS-записи; ACK: тип команды;
                               REFUSED: D2K_REFUSE_* — НЕНУЛЕВОЙ означает нашу
                               собственную неудачу (посылка не покинула машину),
                               а не решение коробки; ноль — «причина не
                               кодирована», обычный отказ применить план */
    uint32_t num;           /* EXCHANGE: сколько байт; ACK: (ok<<8)|reason;
                               SUSPECT (v12): у D2K_SUSPECT_TCP_STALL — оценка
                               пакетов с данными обеих сторон к началу тишины */
    uint8_t  seen_types;    /* EXCHANGE: маска встреченных типов, бит (тип-20) */
    /* SUSPECT: ПРИМЕНЯЛСЯ ЛИ ПЛАН К ПОТОКУ, о котором подозрение.
     *
     * 0 — не сказано (старая служба поля не шлёт), 1 — применялся, 2 — нет.
     * Числа те же, что D2K_PLANNED_* в datapath/d2k_journal.h.
     *
     * Без этого поля подозрение о потоке, начатом ДО установки плана, было
     * неотличимо от настоящей деградации подтверждённой цели: поле 18.09.2026
     * дало «подозрение при подтверждённом плане» через две секунды после
     * подтверждения, при том что клиент тут же получал 200. */
    uint8_t  planned;
#define D2K_LINK_PLANNED_UNKNOWN 0
#define D2K_LINK_PLANNED_YES     1
#define D2K_LINK_PLANNED_NO      2
    /* EXCHANGE: сервер прислал ServerHello — ПРИЁМКА вопроса.
     *
     * Отдельно от seen_types, потому что это другое утверждение: маска
     * говорит «такой тип записи встречался», а здесь «запись разобрана и это
     * ответ сервера». Внешний тип 23 приёмкой не является — в TLS 1.3 в него
     * завёрнут весь второй полёт рукопожатия (RFC 8446 §5.2), поэтому он
     * появляется и там, где сервер только поздоровался.
     *
     * Это НЕ уровень доказательства обхода: ServerHello значит, что сервер
     * ответил на наше приветствие, и ровно это (§4.2). */
    uint8_t  server_hello;
    uint8_t  client_shape; /* REFUSED v6: observed wire protocol context */
    /* APPLIED/REFUSED: идентификатор плана, 16 байт (REC_ID, тот же, что
     * в TLV — datapath/plan_parse.c). Значим при этих двух видах;
     * остальные события его зануляют, как и прочие
     * чужие поля. Ширина — из d2k_plan.h (он приезжает сюда транзитивно через
     * d2k_ctl.h), а не своим числом: у идентификатора один владелец формата,
     * как и у ширины ключа потока.
     *
     * Нужен затем, что без него событие «план применился» относится к цели, а
     * не к плану: планировщик меняет кандидата, а событие предыдущего приходит
     * позже и засчитывается новому. d2k_ctl.h объявляет APPLIED как «ключ + id
     * плана» с самого начала — до 12.09 ехал только ключ.
     *
     * Нули означают отсутствие идентичности. В версии 3 оба события требуют
     * полный Plan ID и trial ID на проводе. У обычного плана trial ID нулевой;
     * у адресной пробы он обязан совпасть с отдельным случайным поколением,
     * иначе кандидат не подтверждается. У плана без REC_ID ID плана нулевой,
     * и его нельзя приписать кандидату. */
    uint8_t  plan_id[D2K_PLAN_ID_LEN];
    uint8_t  trial_id[D2K_TRIAL_ID_LEN];
    uint64_t preflight_elapsed_ns; /* PREFLIGHT_*: num=K, client_side and IDs/binding */
    uint64_t execution_id; /* APPLIED/REFUSED: snapshot from the executed plan */
    d2k_binding_context execution_binding; /* table epoch + generation; not application proof */
    uint64_t live_execution; /* HTTP_PORTAL: completed request execution, 0 = unbound */
    uint64_t live_request_ms; /* monotonic start on the same host as controller */
    uint16_t live_http_status;
    uint64_t live_body_bytes, live_request_no;
    char live_http_path[1024]; /* replayable GET path; never cookies/query credentials */
    /* SUSPECT: чем подозрительный пакет отличался от остальных в этом же
     * потоке. Из этих байт складывается ОТПЕЧАТОК коробки, и без них каталог
     * хранил бы факт «был сброс», по которому одну коробку от другой не
     * отличить (datapath/ctlsrv.c, ветка D2K_JRN_SUSPECT — дословно та же
     * причина). До 11.09 разбор события их молча отбрасывал: на проводе
     * шесть байт, читался один. Значимы только при kind == D2K_EV_SUSPECT;
     * остальные события их зануляют, как и прочие чужие поля. */
    /* STATS: счётчики связи с датапатом. Значимы только при
     * kind == D2K_EV_STATS.
     *
     * dropped — сколько СОБЫТИЙ датапат не смог отдать. Он держит ровно один
     * исходящий кадр и теряет всё, что не поместилось (d2k_ctl.h: «Событие —
     * сообщение, а не обязательство»), и это осознанный предел, а не дефект.
     * Но контроллеру без этого числа пропавший обмен выглядит РОВНО как «план
     * не сработал» — и он выбрасывает рабочий план. Отсюда счётчик едет
     * наружу, а не только в сводку датапата. */
    uint32_t dropped, sent;
    /* PROTO: предел длины посылки, объявленный ДАТАПАТОМ (d2k_raw_maxlen);
     * 0 — предела нет. Значим только при kind == D2K_EV_PROTO.
     *
     * Нужен контроллеру затем, что планы собирает ОН, а длина собранного
     * должна помещаться в канал. Пока это число не ехало, длина набивки в
     * запасных плечах бралась с потолка, и переносимость плеча оказывалась
     * случайной (лаборатория 13.09.2026). */
    uint32_t send_maxlen;
    uint8_t  ttl;           /* TTL самой подделки — примета коробки */
    uint8_t  ref_ttl;       /* TTL сервера из ЭТОГО ЖЕ потока — ориентир */
    uint8_t  tos;
    uint16_t ipid;
    char     name[256];     /* HELLO, HTTP_PORTAL: имя цели, NUL-терминировано.
                               HTTP_PORTAL: low_* — клиент, high_* — сервер,
                               code — 1, если клиенту ушёл 307 на https */
    /* SHAPE: байты приветствия. У QUIC это пачка Initial-датаграмм клиента
       (d2k_quicsnap.h): приветствие Chrome с ML-KEM в одну не влезает. */
    uint8_t  shape[D2K_SHAPE_MAX];
    size_t   shape_len;
    /* CLIENT_TCP: набор опций TCP пакета-приветствия клиента, 0..40 байт
       (замысел 2026-10-23, п. 5.1). Едет ровно перед SHAPE того же потока;
       ноль байт — клиент без опций в данных, набор известен и пуст. */
    uint8_t  tcp_options[40];
    size_t   tcp_options_len;
} d2k_ev;

/* Открывает клиентское подключение к управляющему сокету датапата (AF_UNIX,
 * путь sock_path). Возвращает fd >= 0 при успехе, -1 при отказе с причиной в
 * err. Гонки с сервером, который ещё не вызвал accept(), здесь нет: слушающий
 * сокет уже поставлен в очередь (backlog) к моменту, когда датапат готов
 * принимать подключения, — connect() на AF_UNIX не ждёт accept() на другой
 * стороне, только listen(). */
int  d2k_link_open(const char *sock_path, char *err, size_t errcap);
void d2k_link_close(int fd);
/* Неблокирующе проверяет управляющее подключение: 0 — peer жив, 1 — peer
 * закрыл сокет/оборвал связь, -1 — ошибка проверки или неверный fd. */
int  d2k_link_peer_closed(int fd);

/* Читает и разбирает ОДНО событие. Кадр читается по длине (заголовок, потом
 * ровно объявленное число байт тела) — заголовок из потока не обязан прийти
 * одним чтением, и разбор, который на это надеется, ломается ровно тогда,
 * когда событие большое (например, D2K_EV_SHAPE).
 *
 * wait_ms — сколько ждать ПОЯВЛЕНИЯ события, той же семантики, что и у
 * poll(2): отрицательное значение — ждать неограниченно, 0 — не ждать вовсе,
 * положительное — потолок в миллисекундах. Если за это время не пришло ни
 * байта — возвращает 1, и это НЕ ошибка: событие — сообщение, а не
 * обязательство (см. d2k_ctl.h), датапату нечего было послать. Если событие
 * НАЧАЛО приходить (первый байт получен), дальнейшее чтение кадра целиком
 * ждёт не ограничиваясь wait_ms — на локальном сокете между двумя нашими же
 * процессами кадр, начавшийся приходить, но не дописанный, это не тайм-аут, а
 * порванное соединение или протокольная ошибка, и вернётся -1.
 *
 * Возвращает: 0 — событие разобрано и лежит в *out; 1 — тайм-аут, событий не
 * было; -1 — ошибка (причина в err), в том числе рванное соединение и
 * невозможная длина кадра. */
int  d2k_link_next(int fd, d2k_ev *out, int wait_ms, char *err, size_t errcap);

/* Приветствие датапата — первое событие нового соединения. Совместимая пара
 * — ТОЧНО своя версия провода (D2K_CTL_PROTO_VERSION) и свой выпуск
 * (D2K_RELEASE_ID): у чужой версии другая раскладка команд, а её ACK могут
 * не нести полей, по которым снимаются опыты (trial ID у DEL_ADDR_PROBE,
 * v23). Одно решение для всех клиентов канала (d2kc, d2kask).
 * 0 — совместимо, событие в *out (out может быть NULL); -1 — отказ, причина
 * в err: нет приветствия за wait_ms, первым пришло не приветствие, чужая
 * версия или чужой выпуск. */
int  d2k_link_greeting(int fd, int wait_ms, d2k_ev *out, char *err, size_t errcap);

/* Ставит план на имя цели: команда D2K_CMD_SET_NAME (длина имени, имя, план
 * TLV). plan_text — план в HEX (та же условность, что и везде в этом дереве
 * для двоичных вставок в текстовый протокол — см. datapath/ctlprobe.c,
 * команда "raw <hex>"): пустая строка — законный вход, ноль байт плана, и
 * ЭТО сервер отклонит причиной D2K_ACK_BAD_PLAN (d2k_plan_load отказывает
 * плану короче заголовка) — отказ принадлежит серверу, а не этой функции.
 *
 * transport (6 TCP, 17 UDP) проверяется здесь, потому что это единственное,
 * что о нём известно СЕГОДНЯ: команда D2K_CMD_SET_NAME на проводе не несёт
 * отдельного поля транспорта (см. d2k_ctl.h — тело буквально "длина имени,
 * имя, план TLV", проверено также по ЖИВОМУ разбору в ctlsrv.c:
 * d2k_ctlsrv_command), а таблица планов датапата ищет только по имени или
 * адресу, транспорт в поиске не участвует (d2k_plans.h). Это ограничение
 * СЕГОДНЯШНЕГО протокола, названное так же прямо в спецификации (§6:
 * «Сегодня ключ только имя или адрес, и телевизор перезаписал бы план
 * браузеру») — не то, что эта функция недоделывает. Значит транспорт здесь
 * ТОЛЬКО проверяется (6 или 17, отказ иначе) и никуда не отправляется: не
 * выдумывать для него место в кадре, которого протокол не даёт.
 *
 * Функция ТОЛЬКО отправляет команду (0 — ушла, -1 — отказ с причиной в err,
 * включая невалидные аргументы) и не ждёт подтверждения: D2K_EV_ACK приходит
 * тем же путём, что и любое другое событие, — через d2k_link_next в общем
 * цикле вызывающего. Ждать ack здесь означало бы читать чужой сокет за
 * спиной этого цикла и рисковать украсть у него событие (например,
 * D2K_EV_SHAPE, которое сервер может прислать ПЕРЕД ack на ARM_SHAPE, см.
 * d2k_link_arm_shape). */
/* shape — ФОРМА ПРИВЕТСТВИЯ, на которой план подтверждён
 * (D2K_PLAN_SHAPE_* из d2k_plans.h): 0 — не объявлена и совместима с любой,
 * 1 — MODERN (клиент объявил TLS 1.3), 2 — LEGACY. Датапат не применит план
 * к приветствию ДРУГОЙ объявленной формы: успех собственного зонда на
 * TLS 1.3 ничего не говорит про браузер с TLS 1.2 (0009, U5).
 *
 * Едет байтом ПЕРЕД планом: длина плана в теле не объявлена, план это «всё,
 * что осталось», и поле после него было бы съедено как его часть. Формат
 * тела сменился — d2kd и d2kc обязаны обновляться согласованно, как и с
 * кодом APPLIED (см. d2k_ctl.h). */
/* Дедушкино право на проводе — то же число, что D2K_PLAN_SHAPE_GRANDFATHER в
 * datapath/d2k_plans.h. Объявлено здесь своим именем, потому что контроллер
 * не включает заголовки таблицы планов датапата: у обеих сторон одно значение
 * и один смысл, а зависимости лишней не заводится. Расхождение поймает тест
 * управляющего протокола. */
#define D2K_LINK_SHAPE_GRANDFATHER 4

/* Форма приветствия QUIC на проводе — то же число, что D2K_PLAN_SHAPE_QUIC в
 * datapath/d2k_plans.h, и объявлено здесь по той же причине, что и дедушкино
 * право выше.
 *
 * Нужно затем, что перечисление d2k_shape (d2k_hello.h) знает только формы
 * TLS: 0 «не разобрано», 1 MODERN, 2 LEGACY. Значения 3 в нём нет, и пока
 * контроллер выводил форму только из него, план QUIC-задачи уезжал с формой
 * MODERN — а таблица планов датапата на UDP отдаёт план только форме QUIC или
 * дедушкиному праву. Собственный кандидат QUIC-задачи был НЕВИДИМ для
 * датаграмм, ради которых он и ставился, и молча увеличивал shape_misses. */
#define D2K_LINK_SHAPE_QUIC 3
/* Confirmed name only. SNI in the first, incomplete Initial. The
   controller's probe still occupies its own QUIC port slot. */
#define D2K_LINK_SHAPE_QUIC_EARLY 10

/* Форма и ярлык голоса Дискорда — те же значения, что D2K_PLAN_SHAPE_VOICE и
 * D2K_VOICE_CLASS в datapath/d2k_plans.h; почему ярлык класса, а не домен и не
 * адрес, — там же. */
#define D2K_LINK_SHAPE_VOICE 5
#define D2K_LINK_SHAPE_ECH_TCP 6
/* Открытый HTTP (v11, задача 51, шаг 4) — то же число, что D2K_PLAN_SHAPE_HTTP. */
#define D2K_LINK_SHAPE_HTTP 7
/* Нагрузка без распознанного протокола (не TLS, не QUIC, не STUN/голос):
 * только признак наблюдения в SUSPECT (client_shape), не ключ плана (этап 12). */
#define D2K_LINK_SHAPE_RAW 8
#define D2K_LINK_SHAPE_DNS 9
#define D2K_LINK_VOICE_CLASS "@discord-voice"

/* Имя с подтверждённым HTTPS на ttl_s секунд (D2K_CMD_SET_HTTPS, v10,
 * задача 51); ноль снимает. Подтверждение — обычным D2K_EV_ACK. */
int  d2k_link_set_https(int fd, const char *name, uint32_t ttl_s, char *err, size_t errcap);
/* Бюджеты потока коробок для детектора «TCP встал на бюджете» (v12, задача
   56): n значений (0..D2K_STALL_BUDGETS_MAX), каждый не ноль; n == 0 —
   полевой бюджет датапата. */
int  d2k_link_set_stall_budgets(int fd, const uint16_t *b, size_t n, char *err, size_t errcap);
/* Этап 49: понаблюдать точный поток TCP (кортеж orig клиент → сервер) не
 * дольше seconds (1..120) под токеном token (ненулевой). Итог придёт событием
 * D2K_EV_LATE_OBS: code — D2K_LATEOBS_*, num — повторы данных клиента,
 * client_side, trial_id — токен; ACK несёт токен в trial_id. */
/* Sends a read-only observation request, not a plan or application probe. */
#define D2K_LINK_RAW_PROBE 1
int d2k_link_set_raw_probe(int fd,const struct d2k_rawmeasure_report *,const uint8_t trial[16],
    uint32_t lease_ms,const char *plan_hex,char *err,size_t errcap);
int d2k_link_raw_measure(int fd, const struct d2k_rawmeasure_request *, char *err, size_t errcap);
int  d2k_link_late_observe(int fd, const d2k_ct_tuple *t, uint8_t seconds,
                           const uint8_t token[D2K_TRIAL_ID_LEN], char *err, size_t errcap);

int  d2k_link_set_name(int fd, const char *name, uint8_t transport,
                       const char *plan_text, uint8_t shape,
                       char *err, size_t errcap);

/* ПРОБНЫЙ план: действует ТОЛЬКО на поток с местным портом sport_be (сетевой
 * порядок). Ноль означает «всем» и шлёт обычный SET_NAME.
 *
 * Зачем: испытывает кандидата зонд, а платил за испытание пользователь — план
 * вставал по имени и доставался всем, кто шёл к этой цели, пока идёт перебор.
 * На роутере владельца 13.09.2026 поиск по i.ytimg.com шёл двадцать одну
 * минуту, и всё это время цель работала через раз. Хуже того, «цель молчит»
 * означало сразу две несовместимые вещи — «коробка режет» и «наш же кандидат
 * сломал», — и отличить их было нечем. */
int  d2k_link_set_name_probe(int fd, const char *name, uint8_t transport,
                             const char *plan_text, uint8_t shape,
                             uint16_t sport_be, char *err, size_t errcap);

/* Взводит ловушку формы приветствия для имени цели: команда
 * D2K_CMD_ARM_SHAPE. Как и d2k_link_set_name, только отправляет команду и не
 * ждёт ack — по той же причине: сервер может ответить формой (D2K_EV_SHAPE)
 * НЕМЕДЛЕННО, если она уже поймана (см. d2k_ctlsrv_command в ctlsrv.c), и это
 * событие придёт РАНЬШЕ ack на саму команду ARM_SHAPE — забирать его должен
 * вызывающий через d2k_link_next, а не эта функция впустую. */
int d2k_link_set_name_family(int fd, const char *name, uint8_t transport,
                             const char *plan_text, uint8_t shape,
                             uint16_t sport_be, uint8_t family,
                             char *err, size_t errcap);
/* То же для пробной установки, но с trial ID опыта (v8): датапат возвращает
 * его в D2K_EV_ACK (trial_id) и на успех, и на отказ — подтверждение
 * установки связывается со своим опытом, а не с любым ждущим (задача 19).
 * d2k_link_set_name_family с ненулевым портом шлёт нулевой trial ID. */
int d2k_link_set_name_bound(int,const char *,uint8_t,const char *,uint8_t,uint8_t,
    const uint8_t token[16],char *,size_t);
int d2k_link_del_name_bound(int,const char *,uint8_t,const d2k_binding_context *,char *,size_t);
int d2k_link_set_name_probe_trial(int fd, const char *name, uint8_t transport,
                                  const char *plan_text, uint8_t shape,
                                  uint16_t sport_be, uint8_t family,
                                  const uint8_t trial_id[D2K_TRIAL_ID_LEN],
                                  char *err, size_t errcap);
int  d2k_link_arm_shape(int fd, const char *name, uint8_t transport,
                        char *err, size_t errcap);
/* Cached SHAPE precedes ACK; the ACK echoes request_id even with no cached
 * shape. NULL retains the legacy uncorrelated request. */
/* Ordered no-op fence: deliberately invalid ARM_SHAPE transport/family.
 * Datapath echoes token with BAD_ARGS before touching its shape observer. */
int d2k_link_fence(int fd,const uint8_t token[16],char *err,size_t errcap);
int d2k_link_arm_shape_request(int fd, const char *name, uint8_t transport,
    uint8_t family, const uint8_t request_id[16], char *err, size_t errcap);
int d2k_link_arm_shape_family(int fd, const char *name, uint8_t transport,
                              uint8_t family, char *err, size_t errcap);

/* Снимает ПОСТОЯННЫЙ план имени цели ровно по ключу (имя, транспорт, форма,
 * семейство): команда D2K_CMD_DEL_NAME v9. Как и соседние функции, ТОЛЬКО
 * отправляет команду и не ждёт ack.
 *
 * Прежде команда снимала ВСЕ записи имени: пробу параллельной задачи другого
 * транспорта, подтверждённое знание других форм (TLS 1.2, ECH) и QUIC. Теперь
 * широкого снятия по имени на проводе нет вовсе (задача 21, D2K_SPEC §7):
 * пробный план снимает только d2k_link_del_name_probe_family своим портом, а
 * эта функция — одну постоянную запись. shape — форма на проводе (как у
 * SET_NAME; дедушкина запись — D2K_LINK_SHAPE_GRANDFATHER), ноль отвергается. */
int d2k_link_del_name_family(int fd, const char *name, uint8_t transport,
                             uint8_t shape, uint8_t family,
                             char *err, size_t errcap);
int d2k_link_del_name_probe_family(int fd, const char *name, uint8_t transport,
                                   uint8_t shape, uint16_t sport_be, uint8_t family,
                                   char *err, size_t errcap);
/* Conditional cleanup: the trailing trial token must still own this probe.
 * A peer without the extension rejects the longer body without deleting. */
int d2k_link_del_name_probe_trial(int fd,const char *name,uint8_t transport,
    uint8_t shape,uint16_t sport_be,uint8_t family,const uint8_t trial[D2K_TRIAL_ID_LEN],
    char *err,size_t errcap);
int  d2k_link_del_name_probe(int fd, const char *name, uint8_t transport,
                             uint8_t shape, uint16_t sport_be,
                             char *err, size_t errcap);

/* Ставит план на АДРЕС цели: команда D2K_CMD_SET_ADDR (адрес IPv4 четырьмя
 * байтами сетевого порядка, затем план TLV — d2k_ctl.h). Как и
 * d2k_link_set_name, только отправляет команду и не ждёт ack.
 *
 * Нужна не для симметрии: каталог хранит привязки двух видов, "name" и "addr"
 * (d2k_cat_binding.kind), и цель без имени — это НЕ вырожденный случай цели с
 * именем, а отдельный вид знания. Ставить её планы по имени нечем, пропускать
 * их — терять подтверждённое. */
/* shape — ФОРМА ПРОТОКОЛА привязки (D2K_LINK_SHAPE_*, v7): адресная запись
 * датапата — ключ (адрес, семейство, форма). QUIC, STUN/голос и TLS одного IP
 * не затирают друг друга и не применяются к чужим пакетам (D2K_SPEC §5).
 * Ноль и D2K_LINK_SHAPE_GRANDFATHER отвергаются (-1): «подходит всем
 * протоколам адреса» по сокету не ставится. DEL_ADDR снимает ровно эту форму. */
/* Permanent exact service binding. Address is 4/16 bytes, port network order.
 * No fallback to a whole-address command on an older peer. */
int d2k_link_set_endpoint(int fd, const uint8_t *address, uint8_t family,
    uint16_t port_be, uint8_t shape, const char *plan_text, char *err, size_t errcap);
int d2k_link_set_dns_endpoint(int,const uint8_t *,uint8_t,uint16_t,uint16_t,const char *,
    const uint8_t request[D2K_TRIAL_ID_LEN],char *,size_t);
int d2k_link_del_dns_endpoint(int,const uint8_t *,uint8_t,uint16_t,uint8_t,char *,size_t);
int d2k_link_set_endpoint_bound(int fd, const uint8_t *address, uint8_t family,
    uint16_t port_be, uint8_t shape, const char *plan_text,
    const uint8_t token[D2K_TRIAL_ID_LEN], char *err, size_t errcap);
int d2k_link_set_preflight_trial(int fd,const uint8_t *ip,uint8_t family,uint16_t port_be,uint16_t sport_be,
    uint8_t shape,const char *plan,const uint8_t token[D2K_TRIAL_ID_LEN],char *err,size_t errcap);
int d2k_link_set_preflight_lease(int,const d2k_pf_scope *,uint32_t,const char *,
    const uint8_t [16],char *,size_t);
int d2k_link_tcp16(int,const d2k_tcp16_scope *,uint32_t ms,const uint8_t id[16],
                   const uint8_t *tlv,size_t len,char *,size_t);
int d2k_link_set_rx_trial(int,const d2k_pf_scope *,uint32_t,uint32_t,const char *,
    const uint8_t [16],char *,size_t);
int d2k_link_keep_rx_trial(int,const d2k_pf_scope *,const uint8_t [16],char *,size_t);
int d2k_link_del_preflight_lease(int,const d2k_pf_scope *,const uint8_t [16],char *,size_t);
int d2k_link_commit_endpoint_trial(int, const uint8_t *, uint8_t, uint16_t, uint8_t,
    const uint8_t trial[16], char *, size_t);
int d2k_link_del_endpoint_trial(int, const uint8_t *, uint8_t, uint16_t, uint8_t,
    const uint8_t trial[16], char *, size_t);
int d2k_link_del_endpoint(int fd, const uint8_t *address, uint8_t family,
    uint16_t port_be, uint8_t shape, char *err, size_t errcap);
/* RAW service deletion carries explicit TCP/UDP transport. */
int d2k_link_del_raw_endpoint(int fd, const uint8_t *address, uint8_t family,
    uint16_t port_be, uint8_t transport, char *err, size_t errcap);
int  d2k_link_set_addr(int fd, const uint8_t ip4[4], uint8_t shape,
                       const char *plan_text, char *err, size_t errcap);
int d2k_link_set_addr_family(int fd, const uint8_t *ip, uint8_t family,
    uint8_t shape, const char *plan_text, char *err, size_t errcap);
int d2k_link_del_addr_family(int fd, const uint8_t *ip, uint8_t family,
    uint8_t shape, char *err, size_t errcap);

/* Временная адресная проба для одного UDP 5-tuple. Адреса/порты передаются
 * байтами сетевого порядка; trial_id — случайный ненулевой токен поколения,
 * lease_ms ограничен датапатом 120 секунд. */
int d2k_link_set_addr_probe_family(int fd, const uint8_t *src, uint16_t src_port_be,
    const uint8_t *dst, uint16_t dst_port_be, uint8_t transport, uint8_t family,
    const uint8_t trial_id[D2K_TRIAL_ID_LEN], uint32_t lease_ms,
    const char *plan_hex, char *err, size_t errcap);
int d2k_link_set_dns_probe(int,const uint8_t *,uint16_t,const uint8_t *,uint16_t,
    uint8_t,uint8_t,const uint8_t [16],uint32_t,const char *,uint16_t,const uint8_t [32],
    char *,size_t);
int d2k_link_del_addr_probe_family(int fd, const uint8_t *src, uint16_t src_port_be,
    const uint8_t *dst, uint16_t dst_port_be, uint8_t transport, uint8_t family,
    const uint8_t trial_id[D2K_TRIAL_ID_LEN], char *err, size_t errcap);
int  d2k_link_set_addr_probe(int fd, const uint8_t src_ip4[4], uint16_t src_port_be,
                             const uint8_t dst_ip4[4], uint16_t dst_port_be,
                             uint8_t transport, const uint8_t trial_id[D2K_TRIAL_ID_LEN],
                             uint32_t lease_ms, const char *plan_hex,
                             char *err, size_t errcap);
int  d2k_link_del_addr_probe(int fd, const uint8_t src_ip4[4], uint16_t src_port_be,
                             const uint8_t dst_ip4[4], uint16_t dst_port_be,
                             uint8_t transport, const uint8_t trial_id[D2K_TRIAL_ID_LEN],
                             char *err, size_t errcap);

/* Снимает только адресную запись (DEL_ADDR, четыре байта сетевого порядка).
 * Текстовый IP в DEL_NAME адресную таблицу не затрагивает. */
int  d2k_link_del_addr(int fd, const uint8_t ip4[4], uint8_t shape,
                       char *err, size_t errcap);

/* Типы TLS-записей, встречающиеся в EXCHANGE (§8 спецификации,
 * docs/spec/2026-09-06-c-engine-design.md). Это НЕ протокол управляющего
 * сокета — датапат здесь только наблюдает чужой протокол (TLS, RFC 8446
 * §5.1) и передаёт увиденные типы дальше; названы для читаемости, тем же
 * приёмом, что TLSChangeCipherSpec/TLSAlert/TLSHandshake/TLSAppData в
 * internal/control/control.go. */
#define D2K_TLS_CHANGE_CIPHER_SPEC 20
#define D2K_TLS_ALERT              21
#define D2K_TLS_HANDSHAKE          22
#define D2K_TLS_APPLICATION_DATA   23

/* ВНЕШНИЙ тип записи 23 в событии обмена — НАБЛЮДЕНИЕ, а не подтверждение.
 *
 * ЧТО ЭТА ФУНКЦИЯ ВИДИТ И ЧЕГО НЕ ВИДИТ. В TLS 1.3 типом 23 наружу едет ВЕСЬ
 * второй полёт рукопожатия — смена шифра, расширения, сертификат, подпись,
 * Finished (RFC 8446 §5.2): настоящий тип записи лежит ВНУТРИ шифротекста, и
 * наблюдателю на проводе он не виден вовсе. Значит «встретился тип 23»
 * означает «сервер ответил», то есть уровень 2 по §4.2, — и ничего о том,
 * заговорило ли ПРИЛОЖЕНИЕ. Отсюда и имя: outer_appdata, а не has_appdata.
 * Функция называлась has_appdata до 12.09 и читалась как порог успеха; на
 * этом пороге кандидат, доведший дело только до ответа коробки, записывался
 * в каталог рабочим.
 *
 * ГДЕ ТЕПЕРЬ ПОРОГ. Подтверждение даёт связка, которой на проводе не
 * подделать: событие применения ЭТОГО плана по ключу ЭТОГО потока
 * (D2K_EV_APPLIED с plan_id выше) плюс D2K_VER_APPLICATION от собственного
 * зонда, который ведёт СВОЁ рукопожатие своим ключом и разбирает ответ
 * приложения (core/verify.c, d2k_verify.h). Живёт эта связка в планировщике
 * (core/sched.c), а не здесь: здесь — только то, что видно с провода.
 *
 * ЗАЧЕМ НАБЛЮДЕНИЕ ВСЁ ЖЕ НУЖНО. Двум читателям. Вопросу о свойствах коробки
 * (compose.c): он спрашивает, ПРОПУСТИЛА ли коробка наш отравленный
 * ClientHello до сервера, и второй полёт сервера — прямой ответ на этот
 * вопрос, потому что завершать рукопожатие вопрос и не собирается. И
 * подтверждённой привязке: обмен по ПОСЛЕДУЮЩЕМУ живому соединению поднимает
 * уровень записи, но сам записи не заводит.
 *
 * МАСКА, А НЕ ЗНАЧЕНИЕ. Зеркало Go-донора (internal/control/control.go):
 *
 *     func (e Event) HasAppData() bool {
 *         return e.SeenTypes&(1<<(TLSAppData-20)) != 0
 *     }
 *
 * Раньше здесь стояла d2k_success(uint16_t) — принимала голый тип записи, а
 * не разобранное событие. Ревью нашло, чем это опасно: seen_types объявлено
 * uint8_t, молча продвигается до uint16_t и прошло бы в такую функцию БЕЗ
 * единого предупреждения компилятора — сравнивая битовую МАСКУ с одним
 * ЗНАЧЕНИЕМ типа записи, что почти всегда ложно. Две вещи, которые в точке
 * вызова компилятору нечем отличить друг от друга, — не два равноправных
 * способа спросить одно и то же, а ловушка; убрана, наблюдение живёт только
 * здесь.
 *
 * Тип ПЕРВОЙ записи (code) для этого не годится: он липкий (см. большой
 * комментарий у seen_types в d2k_ev выше), а seen_types растёт по мере
 * прихода записей. Семь байт, засчитанные донором за обмен по Дискорду, —
 * это, вероятнее всего, ровно 7-байтовый TLS Alert (заголовок записи 5 байт
 * + 2 байта тела), то есть отказ. */
/* Pure wire decoder, also used by network-free regressions. */
int d2k_link_decode(uint16_t,const uint8_t *,size_t,d2k_ev *,char *,size_t);
int d2k_ev_outer_appdata(const d2k_ev *ev);

/* v6 area commands carry a correlation ID echoed in ACK.trial_id. */
int d2k_link_area_identified(int fd, uint16_t cmd, const char *name,
    uint8_t transport, uint8_t shape, uint8_t family, const char *plan_text,
    const uint8_t id[D2K_TRIAL_ID_LEN], char *err, size_t errcap);
#endif /* D2K_LINK_H */
