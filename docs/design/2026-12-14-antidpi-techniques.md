# Приёмы соседних anti-DPI систем: что берём и что уже есть у D2K

Дата: 14.12.2026. Указание владельца: «Если уже речь пошла про наполнение движка
новыми планами — давай тырить всё из zapret, zapret2, byeDPI, byebyeDPI,
goodbyeDPI и других antidpi систем с разными архитектурами».

Список составлен по исходникам и документации самих систем, а не по памяти:

| система | откуда взято | архитектура |
|---|---|---|
| zapret (nfqws1) | `../zapret-z2k-mcp/knowledge`, клон bol-van/zapret: `nfq/desync.c`, `nfq/darkmagic.c`, `nfq/nfqws.c`, `docs/readme.md` | NFQUEUE, режимы `--dpi-desync=` |
| zapret2 (nfqws2) | локальный форк `../zapret2-z2k-fork`: `lua/zapret-antidpi.lua`, `docs/manual.md` | NFQUEUE + Lua-библиотека функций `--lua-desync=` |
| ByeDPI / ciadpi | клон hufrea/byedpi: `README.md`, `desync.c`, `params.h` | локальный SOCKS/прозрачный прокси, TCP-сокет «изнутри» |
| ByeByeDPI | клон romanvht/ByeByeDPI: `README*.md` | Android-обёртка над ciadpi (те же флаги) |
| GoodbyeDPI | клон ValdikSS/GoodbyeDPI: `README.md`, `src/` | WinDivert, перехват драйвером |
| SpoofDPI | клон xvzc/SpoofDPI: `README.md`, `docs/` | локальный HTTP-прокси, Go |

Правило то же, что в `docs/synthesis-primitives.md`: приём попадает в движок,
только если у него есть параметр, измеряемый эффект и место исполнения.
Ни одного нового домена/списка в перечне нет — это гипотезы воздействия.

## Примитивы по системам

### zapret (nfqws1)

Режимы `--dpi-desync=`: `synack`, `syndata`, `fake`, `fakeknown`, `rst`,
`rstack`, `hopbyhop`, `destopt`, `ipfrag1`, `ipfrag2`, `multisplit`,
`multidisorder`, `fakedsplit`, `hostfakesplit`, `fakeddisorder`, `udplen`,
`tamper` (nfq/desync.c:188-225).

Порча `--dpi-desync-fooling=`: `md5sig`, `ts`, `badsum`, `badseq`, `datanoack`,
`hopbyhop`, `hopbyhop2` (nfq/nfqws.c:1274-1286). Реализация в
nfq/darkmagic.c:132-176: `badseq` сдвигает seq/ack на `badseq-increment`;
`datanoack` снимает флаг ACK у данных без SYN/RST (сервер такой сегмент не
принимает); `md5sig` вставляет опцию TCP-MD5 (kind 19, 18 байт); `ts` правит
TSval; `hopbyhop` вставляет IPv6-заголовок Hop-by-Hop.

Полезности: `--dpi-desync-split-pos` (`1`, `midsld`, `host`, `endhost`,
`method+2` и т. п.), `--dpi-desync-seqovl`, `--dpi-desync-repeats`,
`--dpi-desync-fake-tls-mod=rnd,dupsid,sni=...`, `--dpi-desync-udplen`,
`--dpi-desync-autottl`, `--dpi-desync-badseq-increment`.

Рабочие рецепты из документации (docs/readme.md ~2089):
`fake,multisplit` + `split-pos=1,midsld` + `md5sig`;
`fake,multidisorder` + `split-pos=1,midsld` + `fooling=badseq,md5sig`.

### zapret2 (nfqws2, Lua)

Функции (lua/zapret-antidpi.lua): `drop`, `send` (dup), `pktmod` (orig),
`http_domcase`, `http_hostcase`, `http_methodeol`, `http_unixeol`,
`synack_split` (mode syn/synack/acksyn), `synack`, `wsize`, `wssize`,
`wssize_fixer`, `tls_client_hello_clone` (sni_del/sni_first/sni_last),
`syndata` (blob + tls_mod), `rst`/`rstack`, `fake` (blob, tls_mod, optional),
`multisplit` (pos, seqovl, seqovl_pattern), `multidisorder` (то же + порядок),
`hostfakesplit` (host, midhost, disorder_after), `fakedsplit`/`fakeddisorder`,
`tcpseg`, `oob` (char/byte/urp), `udplen` (increment, pattern), `dht_dn`.

Стандартные «fooling»-аргументы (шапка zapret-antidpi.lua:20-53): `ip_ttl`,
`ip6_ttl`, `ip_autottl`, `ip6_autottl`, `ip6_hopbyhop[2]`, `ip6_destopt[2]`,
`ip6_routing`, `ip6_ah`, `tcp_seq`, `tcp_ack`, `tcp_ts`, `tcp_md5`,
`tcp_flags_set/unset`, `tcp_ts_up`, `tcp_nop_del`, `badsum`, `repeats`,
`ip_id=seq|rnd|zero|none`, `ipfrag2` с произвольной позицией.

### ByeDPI / ciadpi

Флаги (README.md): `--split pos_t` (offset[:repeats:skip][+s|+h|+n][+e|+m]),
`--disorder` (часть уходит с TTL=1), `--oob`/`--disoob` (URG-байт, `-e`),
`--fake` (перед первой частью), `--ttl`, `--md5sig`, `--fake-offset`,
`--fake-data`, `--fake-sni` (`?`, `#`, `*` — случайные буква/цифра),
`--fake-tls-mod` (`rand`, `orig`, `msize=N`), `--mod-http`
(`hcsmix`, `dcsmix`, `rmspace`), `--tlsrec pos_t` (разбить ClientHello на
несколько TLS-записей), `--tlsminor`, `--udp-fake`, `--drop-sack`,
`--auto`/`--auto-mode` (группы опций по событиям torst/redirect/ssl_err).

### GoodbyeDPI

Флаги (README.md:25-99): `-f/-k/-n` HTTP-фрагментация и keep-alive,
`-e` HTTPS-фрагмент (по умолчанию в режимах `-5..-9` — 2 байта), `-r/-s/-m/-a`
правки заголовка Host (`hoSt`, убрать/добавить пробел, регистр),
`--frag-by-sni`, `--native-frag`, `--reverse-frag`, `--set-ttl`/`--auto-ttl`/
`--min-ttl` (Fake Request Mode), `--wrong-chksum`, `--wrong-seq`,
`--fake-from-hex`, `--fake-with-sni`, `--fake-gen`, `--fake-resend`,
`--max-payload`, `-q` (блокировка QUIC), `-p` (пассивный DPI),
`--dns-addr` (подмена DNS — вне задачи D2K).

### ByeByeDPI и SpoofDPI

ByeByeDPI — графическая оболочка к ciadpi, своей проводной техники не
добавляет: те же `--split/--disorder/--fake/--oob/--tlsrec/--md5sig`.

SpoofDPI — локальный прокси; приёмы: разрез по чанкам, disorder, fake-ответ,
отбрасывание QUIC. Те же семейства, отдельных новых примитивов нет.

## Сопоставление с D2K на 14.12.2026

| приём | zapret/zapret2/byedpi/GDPI | D2K до 14.12 | сейчас |
|---|---|---|---|
| разрез по якорям имени (SNI start/middle/end/sld middle, record end) | `split-pos=host/endhost/midsld`, byedpi `+s`, `+m` | якоря в языке плана есть; меритель знал только `+N` и «1+середина» | **добавлено**: оси `split_start1`, `split_sni_mid`, `split_sni_start`, `no_split1` в плече/гипотезах и сборщике `core/measured.c` |
| multisplit прямым порядком (`fake,multisplit split-pos=1,midsld`) | zapret2 | не собирался (был только reverse-disorder) | **добавлено**: гипотезы `fake+multisplit-1+mid+md5-x6/x11`, `+badsum-x6` |
| multidisorder с одним разрезом по имени (`pos=midsld`) | zapret2 | не собирался (disorder всегда резал +1 и середину) | **добавлено**: `fake+multidisorder-mid+md5+badseq-x6` |
| hostfakesplit | zapret `hostfakesplit`, zapret2 | отсутствовал | **добавлено приближение**: `hostfakesplit-1+mid+md5-x6` (фальшивка-приветствие + разрезы sni_start/sni_middle); генерация случайного имени в фальшивке — ещё нет |
| frag-by-sni / разрез перед именем | GoodbyeDPI `--frag-by-sni` | не было | **добавлено**: `frag-by-sni` |
| HTTPS-фрагмент `-e 2` / `--split 2` | GoodbyeDPI, byedpi | был только `split_pos` для семейства C; в гипотезах не было | **добавлено**: `split-2` |
| badseq с произвольным сдвигом | zapret `badseq-increment`, byedpi `--wrong-seq` | план умел `seqshift=N`; мост принимал только `-66000` | **добавлено**: любой `int32` `seq_shift` |
| tlsmod фальшивки `rnd/dupsid` | zapret2 `tls_mod`, byedpi `--fake-tls-mod rand` | план умел; плечо/гипотезы — нет | **добавлено поле** `tls_mod` в плече и сборщике; в новые гипотезы не включено, т. к. требует TLS-формы приманки (проверяется `plan_apply`) |
| MD5-подпись (TCP-MD5 option) | zapret `md5sig`, byedpi `--md5sig` | было (план, wire, меритель) | используется новыми гипотезами |
| seqovl/overlap, disorder, oob, udplen, autottl, ipidzero, tcpts/ts_up, record-boundary (tlsrec) | все системы | было | без изменений |
| `syndata` (данные в SYN) | zapret, zapret2 | НЕТ: язык плана не выражает | пробел |
| `synack`/`synack_split` (правка/разрез SYN-ACK) | zapret, zapret2 | НЕТ: датапат не правит входящие | пробел |
| `wsize`/`wssize`/`wssize_fixer` | zapret, zapret2 | НЕТ: окно TCP не правится | пробел |
| `datanoack` (фальшивка без ACK) | zapret fooling | НЕТ | **добавлено**: бит порчи `noack` (план, `plan_parse`, `wire.c`: у фальшивки с данными снимается ACK; minexec=23) |
| IPv6 ext-заголовки фальшивки (hopbyhop/destopt) | zapret, zapret2 | НЕТ | **добавлено**: биты `hopbyhop` (байт 3) и `destopt` (запись POISON длиной 13, второй байт флагов); `wire.c` вставляет 8-байтный заголовок расширения перед TCP, только IPv6 и измеренный профиль |
| `tcp_flags_set/unset`, `rst`/`rstack`, `tcp_nop_del` | zapret, zapret2 | НЕТ | пробел |
| IPv6 routing/ah заголовки | zapret2 | НЕТ | пробел |
| `tamper` (правка байт нагрузки) | zapret/zapret2 | НЕТ (см. `docs/synthesis-primitives.md`, замена не выразима) | пробел |
| HTTP-правки (`hostcase`, `domcase`, `methodeol`, `unixeol`, `hcsmix`, `dcsmix`, `rmspace`, лишний пробел) | zapret, zapret2, byedpi, GoodbyeDPI | НЕТ | пробел |
| `tlsminor` (смена версии записи) | byedpi | НЕТ | пробел |
| `fake-sni` с масками (`?`,`#`,`*`), `tls_mod sni=/rndsni/padencap/msize` | byedpi, zapret2 | частично: приманка профиля с чужим именем есть, масок нет | пробел |
| фальшивые полезные нагрузки DHT/STUN/Discord/unknown | zapret, zapret2 | профили QUIC/TLS есть; этих нет | пробел |
| `ipfrag2` с произвольной позицией (в т. ч. TCP) | zapret, zapret2 | есть `ipfrag` для QUIC-формы 1..4 | частично |
| `drop-sack` (игнорировать SACK), `--auto`-группы, DNS-подмена, block QUIC | byedpi, GoodbyeDPI | qdeny есть; остального нет (вне проводного воздействия) | вне/частично |

## Что вошло в код 14.12.2026

- `core/include/d2k_arm.h`: поля `split_start1`, `split_sni_mid`,
  `split_sni_start`, `no_split1`, `seq_shift`, `tls_mod`.
- `detect/include/d2k_detect.h`: те же оси у гипотезы `d2k_poison`.
- `core/measured.c`: сборка мультиразреза по якорям (прямой/обратный порядок),
  снятие реза `+1` у disorder, произвольный `seqshift=`, `tlsmod=` у
  фальшивки, `pace` не печатается при нулевой паузе.
- `detect/poison.c`: мост `d2k_arm_from_poison` (любой сдвиг seq, новые оси,
  `tls_mod`) и гипотезы: `fake+multisplit-1+mid+md5-x6/x11`,
  `fake+multisplit-1+mid+badsum-x6`, `fake+multidisorder-1+mid+md5-x11`,
  `fake+multidisorder-mid+md5+badseq-x6`, `hostfakesplit-1+mid+md5-x6`,
  `split-2`, `frag-by-sni`.
- `detect/tests/legacy_sends.h`: модель посылок для новых осей (оракул).
- `core/test_probe_plan.c`: сверка плана новых гипотез с моделью и проверка
  текста («split sni_middle +0», «poison 1 md5», «repeats=11» и т. п.);
  отдельная проверка записи POISON длиной 13 (minexec=23, биты noack/destopt
  доходят до посылки и до провода, minexec=22 отвергается).
- `datapath/include/d2k_plan.h`, `datapath/plan_internal.h`,
  `datapath/plan_parse.c`, `datapath/plan_apply.c`, `datapath/wire.c`,
  `core/plantlv.c`: порча `noack` (снятие ACK у фальшивки с данными),
  `hopbyhop` и `destopt` (IPv6-заголовок расширения перед TCP), второй байт
  флагов порчи (запись POISON длиной 13), `minexec=23`
  (`D2K_EXEC_FOOL_FILTERS`, исполнитель версии 23).
- `datapath/test_wire.c`: проверяются сам пакет (флаг ACK, следующий
  заголовок IPv6, длина, сумма) и отказ на IPv4.

## Следующие шаги (по убыванию пользы для текущей полевой задачи)

1. `tcp_flags_set/unset` (поставить RST/SYN фальшивке), `rst/rstack`,
   `tcp_nop_del`; IPv6 routing/ah.
2. HTTP-правки как отдельный преобразователь нагрузки (нужен примитив
   «план владеет нагрузкой и подменяет байты»).
3. `syndata`, `synack_split`, `wssize` — Biggest chinks in architecture,
   требуют правок session.c (посылка SYN с данными, правка входящего SYN-ACK
   и окна).
4. Уточнение `hostfakesplit`: генерация случайного имени фальшивки с масками
   byedpi (`?`,`#`,`*`).

## Замеры для выбора новых приёмов (14–15.12.2026)

Вопросы о свойствах (`detect/props.c`) выросли с 13 до 23. Каждый меняет одну
вещь, ответ пишется только по проходу (или по одному известному промаху через
`known_of`), поле хранится в `d2k_dprops` → `d2k_box_props` → каталоге JSON
(`properties.*`):

| вопрос (имя) | что шлёт | поле свойства |
|---|---|---|
| `split-2` | чистое приветствие, разрез после 2 байт (`payload_start +2`) | `split2_unblocks` |
| `frag-by-sni` | чистое приветствие, разрез перед именем (`sni_start +0`) | `sni_start_unblocks` |
| `split-sni-mid` | чистое приветствие, разрез в середине имени (`sni_middle +0`) | `sni_mid_unblocks` |
| `tlsrec` | то же приветствие в двух TLS-записях (разрез внутри имени; отдельный зонд `d2k_raw_probe_tlsrec_family`) | `tlsrec_unblocks` |
| `badseq-window` | фальшивка со сдвигом seq −10000 (умолчание zapret `--dpi-desync-badseq-increment`) | `accepts_badseq` |
| `fake-noack` | фальшивка без флага ACK (`fooling=datanoack`) | `accepts_fake_noack` |
| `fake-hopbyhop` | фальшивка с 8-байтным IPv6 Hop-by-Hop перед TCP; только family=6 | `accepts_fake_hopbyhop` |
| `fake-destopt` | фальшивка с IPv6 Destination Options; только family=6 | `accepts_fake_destopt` |
| `fake-tlsmod-rnd` | фальшивка-приветствие с рандомизированными random и session id (`tlsmod=rnd`) | `accepts_fake_tlsmod_rnd` |
| `fake-tlsmod-dupsid` | фальшивка с session id клиента (`tlsmod=dupsid`, minexec=8) | `accepts_fake_tlsmod_dupsid` |

Как это выбирает приём:
- `d2k_compose_from_props` собирает из положительных ответов ту же посылку,
  которую слал вопрос (разрез, сдвиг seq, фальшивка без ACK/с hop-by-hop/
  destopt/с tlsmod rnd или dupsid), без перебора каталога.
- `tlsrec` пока только измеряется и хранится: план `record-boundary` — свой
  тип плана (требует потока целиком), в `d2k_poison` он не выражается.
- `tlsmod=rnd,fresh` в измеренный профиль не входит: `plan_parse` требует для
  `fresh` профиль `tcp-template-v1`, поэтому вопрос `fake-tlsmod-fresh` заменён
  на `fake-tlsmod-dupsid` (выразим на `detect-tcp-v1`).
- Сырой зонд научился распознавать TLS 1.3 ClientHello (`d2k_raw_tls13_hello`,
  supported_versions 0x0304): прежде поле `pkt.is_tls13` не заполнялось и любая
  правка формы фальшивки отказывала «просит TLS 1.3».
- Сборщик `core/measured.c` для `tlsmod` строит тело фальшивки ровно из
  приманки (без набивки 2n), иначе `plan_apply` отвергал длину записи.

Пропуски вопросов: якорные разрезы и `tlsrec` — только при известном имени;
`hopbyhop`/`destopt` — только IPv6; `tlsmod` — только при пригодной приманке
с SNI и TLS 1.3-приветствии цели.

Проверки: `core/test_probe_plan` (12 входов, 75 гипотез, 23 вопроса, 0
расхождений; отдельные блоки — tlsmod-план на настоящем TLS 1.3 ClientHello,
запись POISON длиной 13, сборка из новых свойств, запись/чтение знания);
`detect/test_repeats` (цена сценариев пересчитана: rutracker 86, none-pass 116,
ctl-dead 119, errors 100, addr-silent-late 120, addr-ack-unseen 118,
addr-ack-err 119; syndata остаётся последним вопросом, 23 вопроса);
`datapath/test_wire`, `detect/test_bridge`, `test_raw`, `core/test_compose`,
`test_catalog`, `test_boxprops`, `test_plantlv`, `test_measured` — зелёные.
