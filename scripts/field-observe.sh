#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Полевое наблюдение d2kd на роутере.
#
# Собирает службу, кладёт её в tmpfs роутера, ставит правила, ждёт, снимает
# правила и забирает вывод. В режиме observe ни один пакет не меняется.
#
# Устройство и доступ берутся из окружения — репозиторий публичный:
#   D2K_ROUTER   адрес роутера   (обязательно)
#   D2K_SSH_PORT порт ssh        (222)
#   D2K_SSH_PASS пароль root     (если нет ключа)
#   D2K_SSH_CONTROL существующий SSH control socket (без передачи пароля)
#   D2K_LOAD     команда нагрузки, выполняется локально
#
# Что здесь защищает от уже сделанных ошибок:
#   * У каждого запуска СВОЙ жетон, и он проставлен комментарием в КАЖДОМ
#     правиле. Снимаются правила по жетону: читаем `-S`, меняем -A на -D.
#     Раньше правило ставилось с комментарием, а снималось без него — и
#     оставалось висеть. Сторож прошлого прогона однажды снял правила живого
#     посреди замера, и результат выглядел как «железо забрало всё».
#   * Уборка стоит на trap и срабатывает на любом выходе, включая ошибку.
#   * Привязка очереди проверяется ДО подачи нагрузки: иначе меряется тишина.
#   * `ssh -n` везде, кроме одной команды, которой stdin отдаётся намеренно.
#     Без -n ssh съедает stdin цикла; с -n и `< файл` на роутер уезжает пустой
#     файл. Оба случая уже происходили, поэтому размер сверяется после
#     доставки.
#   * `--queue-bypass` в правиле и fail-open в очереди: смерть службы
#     пропускает трафик, а не останавливает его.
#   * Всё в /tmp роутера (tmpfs). На флеш не пишется ничего.
set -eu

ROUTER=${D2K_ROUTER:?не задан D2K_ROUTER}
SSH_PORT=${D2K_SSH_PORT:-222}
QUEUE=${D2K_QUEUE:-537}
DUR=${D2K_DUR:-60}
# Field helper follows the service contract: observe every TCP/UDP destination
# and let d2kd classify the protocol. Use D2K_PORTS only for an explicitly
# narrowed diagnostic run.
PORTS=${D2K_PORTS:-0:65535}
MODE=${D2K_MODE:-observe}
CONNBYTES=${D2K_CONNBYTES:-0:8}
# Снимать ли аппаратный офлоад. Этап 0 показал, что первые пакеты КАЖДОГО
# направления доходят до очереди и без этого: железо забирает поток не сразу.
# Значит для наблюдения за установкой соединения де-оффлоад может быть не
# нужен — а он стоит 66 % процессора на полном окне. Проверяется замером.
PPE=${D2K_PPE:-1}
# Ставить ли зеркальное правило на обратное направление. Оно нужно, чтобы
# видеть сброс цензора: улику, которую в прямом направлении не видно вовсе.
# В PREROUTING обратный NAT ещё не отработал и адрес клиента там не виден,
# поэтому FORWARD.
# Обратное направление. Без него в очередь не приходит ни один пакет сервера, и
# датапат слеп на ту сторону: ни подделанного сброса, ни молчания увидеть
# нельзя. Прогон 06.09.2026 стоил трёх попыток именно на этом — «подозрений 0»
# означало «не смотрели», а не «нечего было видеть».
#
# При обучении обратная сторона обязательна: контроллер учится на том, что
# отвечает линия, а без неё учиться не на чем.
REV=${D2K_REV:-${D2K_LEARN:-0}}
# План в канонической форме (локальный путь). Текст плана в байты провода
# переводит core/plantlv.c; подкоманда `d2k plan compile` удалена вместе с
# Go-стороной движка 11.09.2026.
PLAN=${D2K_PLAN:-}
# Метка на собственных пакетах. В режиме apply обязательна: без неё
# собственные пакеты нечем исключить из своей же очереди (§5.5).
MARK=${D2K_MARK:-0}
# МЕТКА КОНТРОЛЛЕРА — ОТДЕЛЬНАЯ ОТ МЕТКИ ДАТАПАТА, и это не косметика.
# У метки датапата одна задача: не пускать его СОБСТВЕННЫЕ сырые посылки
# обратно в очередь (иначе петля). Правило исключения написано только для
# этой метки; controller probes получают свою метку и фильтруются datapath
# как active probes, не как новые пользовательские цели.
#
# Но зонд подтверждения от d2kc ходит обычным сокетом, и ему план НУЖЕН: он
# затем и существует, чтобы проверить план на себе. Одна метка на обоих
# означает, что зонд исключён из очереди вместе с посылками, пробный план
# (привязанный к ПОРТУ зонда) не достаётся никому, и рабочий план объявляется
# негодным. Ровно это и наблюдалось на живой линии 17.09: seqovl-1 пробивает
# коробку (проверено планом, 3/3), а подтверждение дало «зонд не дошёл до
# приложения» и план был выброшен.
CTL_MARK=${D2K_CTL_MARK:-0x2e}
# Марка для собственных измерительных проб классификатора: они должны выйти
# наружу без повторного попадания в измеряемый datapath. Проверочные пробы
# d2kc остаются на CTL_MARK и, наоборот, проходят через NFQUEUE.
MEASURE_MARK=${D2K_MEASURE_MARK:-0x2f}
# Сужение опыта. §2.6 требует ограничивать последствия: на роутере живут
# чужие устройства, и десинк всего 443-го порта — не эксперимент, а авария.
SRC=${D2K_SRC:-}
DST=${D2K_DST:-}
# Снимать ли трафик на WAN, чтобы увидеть собственный пакет на проводе.
DUMP_IF=${D2K_DUMP_IF:-}
DUMP_N=${D2K_DUMP_N:-40}
# Поднимать ли контроллер: он учится на подозрениях и строит каталог коробок.
LEARN=${D2K_LEARN:-0}
# Необязательный локальный seed/sink для каталога контроллера. Позволяет
# остановить временный контроллер и запустить новый с тем же знанием, не
# оставляя каталог на роутере и не записывая его в /opt/flash.
CATALOG=${D2K_CATALOG:-}
# Голос Дискорда: UDP на портах боевого профиля discord_udp, только первые
# пакеты каждого направления (как files/S99d2k). Сужается тем же SRC/DST.
VOICE=${D2K_VOICE:-0}
# QUIC: UDP на тех же портах PORTS, что и TCP. Туда — первые пакеты потока,
# оттуда — ответы (транзит на FORWARD, ответы собственному зонду на INPUT).
QUIC=${D2K_QUIC:-0}
UDP_REVERSE_OPT=
[ "$QUIC" = 1 ] && UDP_REVERSE_OPT=--udp-reverse-hook
VOICE_PORTS=50000:50099,1400,3478:3481,5349,19294:19344

REPO=$(cd "$(dirname "$0")/.." && pwd)
TOKEN="d2k$$"
# Путь к сокету мультиплексора ограничен ~104 байтами (sockaddr_un), а
# TMPDIR на маке длинный. Каталог короткий и имя сокета короткое.
SCRATCH=$(mktemp -d "/tmp/d2kf.XXXXXX")
STAMP=$(date +%Y%m%d-%H%M%S)
LOCAL_LOG="$REPO/docs/field/raw/observe-$STAMP.log"

# Все команды идут по ОДНОМУ соединению. Дюжина отдельных подключений подряд
# упирается в предел неаутентифицированных сессий dropbear, и очередная
# команда получает «Permission denied» на верном пароле.
MUX="-o ControlMaster=auto -o ControlPath=$SCRATCH/m -o ControlPersist=180"
BORROWED_SSH=0
say() { printf '%s\n' "$*" >&2; }
if [ -n "${D2K_SSH_CONTROL:-}" ]; then
    case "$D2K_SSH_CONTROL" in
        *[!a-zA-Z0-9_./-]*) say "недопустимый путь SSH control socket"; exit 2 ;;
    esac
    [ -S "$D2K_SSH_CONTROL" ] || { echo "нет SSH control socket" >&2; exit 2; }
    MUX="-o ControlMaster=no -o ControlPath=$D2K_SSH_CONTROL -o BatchMode=yes"
    BORROWED_SSH=1
fi

if [ -n "${D2K_SSH_PASS:-}" ] && [ "$BORROWED_SSH" = 0 ]; then
    # Do not put the password in argv (visible to process listings).
    SSHPASS=$D2K_SSH_PASS
    export SSHPASS
    SSH="sshpass -e ssh -n $MUX -p $SSH_PORT -o StrictHostKeyChecking=yes root@$ROUTER"
    SSH_IN="sshpass -e ssh $MUX -p $SSH_PORT -o StrictHostKeyChecking=yes root@$ROUTER"
else
    SSH="ssh -n $MUX -p $SSH_PORT root@$ROUTER"
    SSH_IN="ssh $MUX -p $SSH_PORT root@$ROUTER"
fi

# Снимает ВСЕ правила с нашим жетоном и гасит службу. Идемпотентно.
teardown() {
    # Обе цепочки: правило обратного направления живёт в FORWARD, и уборка,
    # смотрящая только в POSTROUTING, оставила бы его висеть.
    $SSH "
        echo \"--- счётчики правил перед снятием ---\"
        for ch in POSTROUTING FORWARD OUTPUT INPUT; do
            iptables -t mangle -L \$ch -v -n 2>/dev/null | grep -- '$TOKEN' || true
        done
        for ch in POSTROUTING FORWARD OUTPUT INPUT; do
            iptables -t mangle -S \$ch 2>/dev/null | grep -- '--comment $TOKEN' |
            sed 's/^-A /-D /' | while IFS= read -r r; do eval \"iptables -t mangle \$r\"; done
        done
        # MASQUERADE своих посылок по UDP живёт в nat — без этого прохода
        # правило с жетоном переживало бы опыт.
        iptables -t nat -S POSTROUTING 2>/dev/null | grep -- '--comment $TOKEN' |
        sed 's/^-A /-D /' | while IFS= read -r r; do eval \"iptables -t nat \$r\"; done
        [ -f /tmp/d2kd.$TOKEN.pid ] && kill \$(cat /tmp/d2kd.$TOKEN.pid) 2>/dev/null
        [ -f /tmp/d2k.$TOKEN.pid ] && kill \$(cat /tmp/d2k.$TOKEN.pid) 2>/dev/null
        [ -f /tmp/d2kd.$TOKEN.tcpdump.pid ] && kill \$(cat /tmp/d2kd.$TOKEN.tcpdump.pid) 2>/dev/null
        echo \"остаток правил с жетоном: \$(iptables -t mangle -S 2>/dev/null | grep -c -- '--comment $TOKEN') в mangle, \$(iptables -t nat -S 2>/dev/null | grep -c -- '--comment $TOKEN') в nat\"
    " >&2 || true
}
cleanup() {
    teardown
    # shellcheck disable=SC2086  # MUX — набор ключей, разворачивается намеренно
    if [ "$BORROWED_SSH" = 0 ]; then
        # shellcheck disable=SC2086
        ssh -O exit $MUX -p "$SSH_PORT" "root@$ROUTER" 2>/dev/null || true
    fi
    rm -rf "$SCRATCH"
}
trap 'cleanup' EXIT INT TERM

say "== сборка =="
make -C "$REPO/datapath" d2kd-linux-arm64 >/dev/null
BIN="$REPO/builds/d2kd-linux-arm64"
[ -s "$BIN" ] || { say "бинарник не собрался"; exit 1; }
LOCAL_SIZE=$(wc -c < "$BIN" | tr -d ' ')
say "  $LOCAL_SIZE байт"

say "== доставка =="
# Потоком через ssh, а не scp: у dropbear на Keenetic нет sftp-server.
# Здесь ssh БЕЗ -n — stdin отдаётся намеренно.
$SSH_IN "cat > /tmp/d2kd.$TOKEN" < "$BIN"
REMOTE_SIZE=$($SSH "wc -c < /tmp/d2kd.$TOKEN" | tr -d ' \r')
[ "$LOCAL_SIZE" = "$REMOTE_SIZE" ] || {
    say "доставка испорчена: у нас $LOCAL_SIZE, на роутере $REMOTE_SIZE"
    exit 1
}
say "  доставлено $REMOTE_SIZE байт, размер совпал"
$SSH "chmod +x /tmp/d2kd.$TOKEN && /tmp/d2kd.$TOKEN --help >/dev/null 2>&1 && echo '  служба запускается'"

if [ "$MODE" = apply ]; then
    # План берётся либо из файла, либо у контроллера. Без обоих исполнять
    # нечего.
    if [ -z "$PLAN" ] && [ "$LEARN" != 1 ]; then
        say "режим apply без D2K_PLAN и без D2K_LEARN ничего не сделал бы"
        exit 2
    fi
    [ "$MARK" != 0 ] || { say "режим apply без D2K_MARK запрещён: см. §5.5"; exit 2; }
    # Сужение обязательно, но годится любое: по клиенту или по цели. §2.6
    # требует ограничить последствия, а не непременно обе стороны — на
    # роутере живут чужие устройства, и десинк всего 443-го порта был бы не
    # экспериментом, а аварией.
    if [ -z "$SRC" ] && [ -z "$DST" ]; then
        say "режим apply без D2K_SRC и D2K_DST запрещён: опыт обязан быть узким (§2.6)"
        exit 2
    fi
    if [ -n "$PLAN" ]; then
        say "== доставка плана =="
        $SSH_IN "cat > /tmp/d2kd.$TOKEN.plan" < "$PLAN"
        PSIZE=$($SSH "wc -c < /tmp/d2kd.$TOKEN.plan" | tr -d ' \r')
        [ "$PSIZE" = "$(wc -c < "$PLAN" | tr -d ' ')" ] || { say "план доехал испорченным"; exit 1; }
        say "  план $PSIZE байт"
    fi
fi

if [ -n "$CATALOG" ]; then
    [ "$LEARN" = 1 ] || { say "D2K_CATALOG требует D2K_LEARN=1"; exit 2; }
    [ ! -e "$CATALOG" ] || [ -f "$CATALOG" ] || {
        say "D2K_CATALOG должен быть обычным файлом или новым путём"; exit 2;
    }
fi

if [ "$LEARN" = 1 ]; then
    say "== доставка контроллера =="
    # Контроллер — d2kc, на C. До 11.09.2026 здесь собирался Go-бинарник и
    # запускался подкомандой `control`; и бинарник, и подкоманда удалены
    # вместе с Go-стороной движка, так что эта ветка скрипта просто падала.
    make -C "$REPO/core" d2kc-linux-arm64 >/dev/null
    CSIZE=$(wc -c < "$REPO/builds/d2kc-linux-arm64" | tr -d ' ')
    $SSH_IN "cat > /tmp/d2k.$TOKEN" < "$REPO/builds/d2kc-linux-arm64"
    RSIZE=$($SSH "wc -c < /tmp/d2k.$TOKEN" | tr -d ' \r')
    [ "$CSIZE" = "$RSIZE" ] || { say "контроллер доехал испорченным: $CSIZE против $RSIZE"; exit 1; }
    $SSH "chmod +x /tmp/d2k.$TOKEN"
    say "  контроллер $RSIZE байт"
fi

# Сужение: и источник, и цель. Собственные пакеты исключаются по метке —
# иначе они вернутся в свою же очередь и система будет учиться на своём эхе.
NARROW=""
[ -n "$SRC" ] && NARROW="$NARROW -s $SRC"
[ -n "$DST" ] && NARROW="$NARROW -d $DST"
# Обратное направление сужается теми же концами, но наоборот. Без этого в
# очередь пошёл бы весь входящий 443-й порт роутера — а сужать опыт требует
# §2.6, и не ради вежливости: снятие сброса по чужому соединению было бы уже
# не экспериментом.
RNARROW=""
[ -n "$DST" ] && RNARROW="$RNARROW -s $DST"
[ -n "$SRC" ] && RNARROW="$RNARROW -d $SRC"
CTL_DST=""
CTL_SRC=""
[ -n "$DST" ] && CTL_DST="-d $DST"
[ -n "$DST" ] && CTL_SRC="-s $DST"
NOTSELF=""
[ "$MARK" != 0 ] && NOTSELF="-m mark ! --mark $MARK"
[ "$CTL_MARK" != "$MARK" ] || { say "D2K_CTL_MARK должен отличаться от D2K_MARK"; exit 2; }
{ [ "$MEASURE_MARK" != "$MARK" ] && [ "$MEASURE_MARK" != "$CTL_MARK" ]; } || {
    say "D2K_MEASURE_MARK должен отличаться от D2K_MARK и D2K_CTL_MARK"; exit 2;
}
NOTMEASURE="-m mark ! --mark $MEASURE_MARK"

say "== правила, жетон $TOKEN =="
# Порядок: сперва снять офлоад, потом отдать в очередь. Правило PPE матчит
# ОДНО направление — то, что в нём написано; обратное остаётся в железе.
$SSH "
set -e
if [ $PPE = 1 ]; then
    iptables -t mangle -I POSTROUTING -p tcp --dport $PORTS $NARROW -m connskip --connskip 1000000 -m comment --comment $TOKEN -j PPE
fi
iptables -t mangle -I POSTROUTING -p tcp -m conntrack --ctdir ORIGINAL --dport $PORTS $NARROW $NOTSELF $NOTMEASURE -m connbytes --connbytes $CONNBYTES --connbytes-dir original --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
if [ $REV = 1 ]; then
    iptables -t mangle -I FORWARD -p tcp -m conntrack --ctdir REPLY --sport $PORTS $RNARROW -m connbytes --connbytes $CONNBYTES --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
fi
if [ $LEARN = 1 ]; then
    # Исходящее локальное УЖЕ проходит POSTROUTING, как и транзит.
    # Второе NFQUEUE в OUTPUT отдало бы пакет тому же движку дважды.
    # Только ответы зонду нуждаются в дополнительном INPUT вместо FORWARD.
    # Router-originated probes не имеют LAN SRC/DST, поэтому сужать их INPUT
    # по RNARROW нельзя. Их SO_MARK сохраняется в conntrack на OUTPUT, а в
    # INPUT выбираются строго conntrack-потоки этой метки — чужие запросы
    # самого роутера не попадают в очередь.
    # Отдельное POSTROUTING также необходимо: обычное правило выше ограничено
    # LAN-источником SRC, которого у локального зонда нет. Только сокеты с
    # probe SO_MARK получают это исключение и попадают на datapath, чтобы
    # выбранный Plan действительно применился к собственному verifier-зонду.
    #
    # Сужение здесь ОБЯЗАТЕЛЬНО, и его отсутствие стоило прогона: 06.09.2026
    # опыт по linkedin собрал подозрения по facebook, потому что эти два
    # правила забирали ВЕСЬ 443-й порт самого роутера — а на нём живут и
    # вебпанель, и прокси, и обновления. §2.6 требует узкого опыта не ради
    # вежливости: применение плана к чужому соединению это уже не эксперимент.
    iptables -t mangle -I POSTROUTING -p tcp -m conntrack --ctdir ORIGINAL --dport $PORTS -m mark --mark $CTL_MARK -m connbytes --connbytes $CONNBYTES --connbytes-dir original --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    iptables -t mangle -I OUTPUT -m mark --mark $CTL_MARK -m comment --comment $TOKEN -j CONNMARK --save-mark
    iptables -t mangle -I INPUT -m connmark --mark $CTL_MARK -p tcp -m conntrack --ctdir REPLY --sport $PORTS -m connbytes --connbytes $CONNBYTES --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    if [ $QUIC = 1 ]; then
        # Собственный QUIC verifier-зонд — локально исходящий UDP, а не
        # транзитный клиент. Без отдельного помеченного правила он минует
        # datapath, и план испытывается на сокете «мимо обхода». Ответ
        # маршрутизатора-зонда возвращается в INPUT, не FORWARD; connmark
        # удерживает его в той же изолированной паре правил. В узком опыте
        # фиксируем целевой сервер тем же DST.
        iptables -t mangle -I POSTROUTING -p udp -m conntrack --ctdir ORIGINAL --dport $PORTS $CTL_DST -m mark --mark $CTL_MARK -m connbytes --connbytes $CONNBYTES --connbytes-dir original --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
        iptables -t mangle -I INPUT -p udp -m conntrack --ctdir REPLY --sport $PORTS $CTL_SRC -m connmark --mark $CTL_MARK -m connbytes --connbytes $CONNBYTES --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    fi
fi
if [ $VOICE = 1 ]; then
    # Первые пакеты туда: IP Discovery и повторы — по ним датапат узнаёт
    # голос и приговаривает «молчат». Первые оттуда: ответ сервера —
    # ЕДИНСТВЕННОЕ подтверждение приёма голоса, зонда у голоса нет.
    iptables -t mangle -I POSTROUTING -p udp -m conntrack --ctdir ORIGINAL -m multiport --dports $VOICE_PORTS $NARROW $NOTSELF -m connbytes --connbytes 0:4 --connbytes-dir original --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    iptables -t mangle -I FORWARD -p udp -m conntrack --ctdir REPLY -m multiport --sports $VOICE_PORTS $RNARROW -m connbytes --connbytes 0:4 --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
fi
if [ $QUIC = 1 ]; then
    iptables -t mangle -I POSTROUTING -p udp -m conntrack --ctdir ORIGINAL --dport $PORTS $NARROW $NOTSELF $NOTMEASURE -m connbytes --connbytes $CONNBYTES --connbytes-dir original --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    iptables -t mangle -I FORWARD -p udp -m conntrack --ctdir REPLY --sport $PORTS $RNARROW -m connbytes --connbytes $CONNBYTES --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    if [ $LEARN = 1 ]; then
        iptables -t mangle -I INPUT -p udp -m conntrack --ctdir REPLY --sport $PORTS $RNARROW -m connbytes --connbytes $CONNBYTES --connbytes-dir reply --connbytes-mode packets -m comment --comment $TOKEN -j NFQUEUE --queue-num $QUEUE --queue-bypass
    fi
fi
if [ $VOICE = 1 ] || [ $QUIC = 1 ]; then
    # Свои посылки по UDP уходят с локальным адресом клиента: первая
    # датаграмма и есть приветствие, записи conntrack под неё ещё нет (см.
    # files/S99d2k). Трансляцию заводит наша первая посылка.
    iptables -t nat -I POSTROUTING -p udp -m mark --mark $MARK -m comment --comment $TOKEN -j MASQUERADE
fi
for ch in POSTROUTING FORWARD OUTPUT INPUT; do
    n=\$(iptables -t mangle -S \$ch 2>/dev/null | grep -c -- '--comment $TOKEN' || true)
    [ \"\$n\" != 0 ] && printf '%s=%s ' \"\$ch\" \"\$n\"
done
n=\$(iptables -t nat -S POSTROUTING 2>/dev/null | grep -c -- '--comment $TOKEN' || true)
[ \"\$n\" != 0 ] && printf 'nat=%s ' \"\$n\"; echo
" | sed 's/^/  правил: /' >&2

# Сторож на случай, если управляющая сторона умрёт: снимает ТОЛЬКО свои
# правила и только по своему жетону.
$SSH "
( sleep $((DUR + 60))
  for ch in POSTROUTING FORWARD OUTPUT INPUT; do
    iptables -t mangle -S \$ch 2>/dev/null | grep -- '--comment $TOKEN' |
    sed 's/^-A /-D /' | while IFS= read -r r; do eval \"iptables -t mangle \$r\"; done
  done
  iptables -t nat -S POSTROUTING 2>/dev/null | grep -- '--comment $TOKEN' |
  sed 's/^-A /-D /' | while IFS= read -r r; do eval \"iptables -t nat \$r\"; done
  [ -f /tmp/d2kd.$TOKEN.pid ] && kill \$(cat /tmp/d2kd.$TOKEN.pid) 2>/dev/null
  [ -f /tmp/d2k.$TOKEN.pid ] && kill \$(cat /tmp/d2k.$TOKEN.pid) 2>/dev/null
  [ -f /tmp/d2kd.$TOKEN.tcpdump.pid ] && kill \$(cat /tmp/d2kd.$TOKEN.tcpdump.pid) 2>/dev/null
  rm -f /tmp/d2kd.$TOKEN /tmp/d2kd.$TOKEN.pid
) >/dev/null 2>&1 &
echo '  сторож взведён'
" >&2

say "== запуск службы =="
# nohup на BusyBox нет; start-stop-daemon есть и умеет отвязывать процесс.
$SSH "
start-stop-daemon -S -b -m -p /tmp/d2kd.$TOKEN.pid -x /tmp/d2kd.$TOKEN -- \
    --queue $QUEUE --mode $MODE --stats 15 --duration $DUR --mark $MARK --probe-mark $CTL_MARK \
    $UDP_REVERSE_OPT \
    ${PLAN:+--plan /tmp/d2kd.$TOKEN.plan} \
    ${LEARN:+--control /tmp/d2kd.$TOKEN.sock} \
    --log /tmp/d2kd.$TOKEN.out
sleep 1
echo \"  pid=\$(cat /tmp/d2kd.$TOKEN.pid 2>/dev/null)\"
" >&2

if [ "$LEARN" = 1 ]; then
    say "== запуск контроллера =="
    # Каталог кладём в /tmp: это опыт, а не эксплуатация, и на флеш роутера
    # ради него писать нечего. Конфигурационного файла d2kc не читает вовсе —
    # всё, что ему нужно, приходит ключами; поэтому прежний блок с D2K_CONFIG
    # здесь не нужен, а не «упущен».
    $SSH "mkdir -p /tmp/d2k.$TOKEN.state"
    if [ -n "$CATALOG" ] && [ -f "$CATALOG" ]; then
        say "== восстановление временного каталога =="
        $SSH_IN "cat > /tmp/d2k.$TOKEN.state/catalog.json" < "$CATALOG"
        LOCAL_CATALOG_SIZE=$(wc -c < "$CATALOG" | tr -d ' ')
        REMOTE_CATALOG_SIZE=$($SSH "wc -c < /tmp/d2k.$TOKEN.state/catalog.json" | tr -d ' \r')
        [ "$LOCAL_CATALOG_SIZE" = "$REMOTE_CATALOG_SIZE" ] || {
            say "каталог доставлен с ошибкой: $LOCAL_CATALOG_SIZE против $REMOTE_CATALOG_SIZE"; exit 1;
        }
        say "  каталог доставлен, размер совпал ($REMOTE_CATALOG_SIZE байт)"
    fi
    $SSH "
    start-stop-daemon -S -b -m -p /tmp/d2k.$TOKEN.pid -x /tmp/d2k.$TOKEN -- \
        --control /tmp/d2kd.$TOKEN.sock \
        --catalog /tmp/d2k.$TOKEN.state/catalog.json \
        --live /tmp/d2k.$TOKEN.state/live.json \
        --mark $CTL_MARK --measure-mark $MEASURE_MARK --log /tmp/d2k.$TOKEN.out
    sleep 2
    echo \"  контроллер: \$(head -3 /tmp/d2k.$TOKEN.out 2>/dev/null | tr '\n' ' ')\"
    " >&2
fi

say "== проверка привязки очереди =="
# Замер, начатый до привязки, измеряет тишину и выглядит убедительно.
BOUND=$($SSH "awk -v q=$QUEUE '\$1==q{print \$2}' /proc/net/netfilter/nfnetlink_queue 2>/dev/null" | tr -d ' \r')
if [ -z "$BOUND" ] || [ "$BOUND" = "0" ]; then
    say "ОЧЕРЕДЬ $QUEUE НЕ ПРИВЯЗАНА — нагрузку не подаём"
    $SSH "cat /tmp/d2kd.$TOKEN.log 2>/dev/null; ls -l /tmp/d2kd.$TOKEN*" >&2 || true
    exit 1
fi
say "  очередь $QUEUE привязана к процессу $BOUND"

if [ -n "$DUMP_IF" ]; then
    say "== снимок трафика на $DUMP_IF =="
    # -c ограничивает число пакетов: tcpdump без предела на роутере живёт
    # вечно и пишет, пока не кончится место.
    $SSH "start-stop-daemon -S -b -m -p /tmp/d2kd.$TOKEN.tcpdump.pid \
        -x /opt/bin/tcpdump -- -i $DUMP_IF -n -c $DUMP_N -w /tmp/d2kd.$TOKEN.pcap \
        ${DST:+host $DST and }tcp port $PORTS 2>/dev/null || echo '  tcpdump не запустился'"
    sleep 1
fi

say "== нагрузка =="
if [ -n "${D2K_LOAD:-}" ]; then
    sh -c "$D2K_LOAD" >&2 || say "  нагрузка вернула $?"
    # Нагрузка кончилась — мерить больше нечего. Раньше здесь стояло
    # ожидание всей длительности прогона: служба досиживала свои сорок пять
    # секунд впустую, и человек смотрел в замерший шелл минуты ради замера,
    # который занял доли секунды. Даём ей секунду добрать хвост событий и
    # снимаем.
    sleep 2
else
    say "  своей нагрузки нет — пользуйтесь интернетом как обычно, $DUR с"
    sleep $((DUR + 3))
fi

if [ -n "$DUMP_IF" ]; then
    $SSH "kill \$(cat /tmp/d2kd.$TOKEN.tcpdump.pid 2>/dev/null) 2>/dev/null; true"
    mkdir -p "$REPO/docs/field/raw"
    $SSH_IN "cat /tmp/d2kd.$TOKEN.pcap 2>/dev/null" > "$REPO/docs/field/raw/observe-$STAMP.pcap" || true
    say "  снимок: docs/field/raw/observe-$STAMP.pcap ($(wc -c < "$REPO/docs/field/raw/observe-$STAMP.pcap" | tr -d ' ') байт)"
    $SSH "rm -f /tmp/d2kd.$TOKEN.pcap /tmp/d2kd.$TOKEN.tcpdump.pid"
fi

if [ "$LEARN" = 1 ]; then
    say "== контроллер и каталог =="
    $SSH "kill \$(cat /tmp/d2k.$TOKEN.pid 2>/dev/null) 2>/dev/null; sleep 1; true"
    mkdir -p "$REPO/docs/field/raw"
    $SSH "cat /tmp/d2k.$TOKEN.out 2>/dev/null" > "$REPO/docs/field/raw/control-$STAMP.log" || true
    $SSH "cat /tmp/d2k.$TOKEN.state/catalog.json 2>/dev/null" > "$REPO/docs/field/raw/catalog-$STAMP.json" || true
    if [ -n "$CATALOG" ]; then
        CATALOG_TMP=$(mktemp "${CATALOG}.XXXXXX")
        $SSH "cat /tmp/d2k.$TOKEN.state/catalog.json 2>/dev/null" > "$CATALOG_TMP"
        [ -s "$CATALOG_TMP" ] || { rm -f "$CATALOG_TMP"; say "контроллер не сохранил каталог"; exit 1; }
        mv -f "$CATALOG_TMP" "$CATALOG"
        say "каталог опыта сохранён локально: $CATALOG"
    fi
    sed 's/^/  /' "$REPO/docs/field/raw/control-$STAMP.log" >&2 || true
    $SSH "rm -rf /tmp/d2k.$TOKEN /tmp/d2k.$TOKEN.* " || true
fi

say "== сбор вывода =="
mkdir -p "$(dirname "$LOCAL_LOG")"
$SSH "cat /tmp/d2kd.$TOKEN.out 2>/dev/null" > "$LOCAL_LOG" || true
teardown
$SSH "rm -f /tmp/d2kd.$TOKEN /tmp/d2kd.$TOKEN.pid /tmp/d2kd.$TOKEN.out /tmp/d2kd.$TOKEN.plan; ls /tmp/d2kd.* 2>/dev/null || echo '  на роутере чисто'" >&2
trap - EXIT
# shellcheck disable=SC2086  # MUX — набор ключей, разворачивается намеренно
if [ "$BORROWED_SSH" = 0 ]; then
    # shellcheck disable=SC2086
    ssh -O exit $MUX -p "$SSH_PORT" "root@$ROUTER" 2>/dev/null || true
fi
rm -rf "$SCRATCH"

say "== вывод: $LOCAL_LOG =="
cat "$LOCAL_LOG"
