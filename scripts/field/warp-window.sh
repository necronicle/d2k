#!/bin/sh
# ОКНО WARP НА МАКЕ С ГАРАНТИРОВАННЫМ ВЫКЛЮЧЕНИЕМ (12.12.2026).
#
# Зачем. WARP на Маке поднимает полный туннель. Если провайдер его режет,
# интернет на Машине пропадает — вместе с ssh до роутера, то есть замер
# обрывается на середине. Этот скрипт включает WARP на N секунд, затем
# ВЫКЛЮЧАЕТ его безусловно: по истечении срока, по сигналу и по ошибке.
#
# Использование:
#   sh scripts/field/warp-window.sh [секунды] [роутер] [порт-ssh]
#   по умолчанию: 90 секунд, root@192.168.1.1, порт 222
#
# Что делает по порядку:
#   1) метка времени до включения;
#   2) warp-cli connect;
#   3) сторожевой таймер: через N секунд warp-cli disconnect (в отдельном
#      процессе, чтобы сработал, даже если основной ждёт сеть);
#   4) ожидание срока;
#   5) disconnect + контроль статуса;
#   6) выгрузка строк журнала роутера за окно (если ssh уже вернулся).
#
# Правила: никаких паролей и ключей не читает и не печатает; журнал пишется
# рядом, в файл.

set -u

SECS=${1:-90}
ROUTER=${2:-root@192.168.1.1}
SSH_PORT=${3:-222}
OUT=${OUT:-/tmp/warp-window-$(date +%Y%m%d-%H%M%S).log}

say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }

cleanup() {
    say "выключаю WARP (безусловно)"
    warp-cli --accept-tos disconnect >/dev/null 2>&1 || true
    sleep 2
    warp-cli --accept-tos status 2>&1 | head -2 | tee -a "$OUT" >/dev/null
    say "готово; журнал окна: $OUT"
}
# Сторож на любой выход: Ctrl-C, ошибка, конец срока.
trap cleanup EXIT INT TERM HUP

command -v warp-cli >/dev/null 2>&1 || { say "warp-cli не найден"; exit 2; }

START_EPOCH=$(date +%s)
say "окно WARP: ${SECS}s, роутер $ROUTER:$SSH_PORT, журнал $OUT"

# Сторожевой таймер отдельным процессом: снимает туннель, даже если основной
# сценарий завис на сетевом вызове.
( sleep "$SECS"; warp-cli --accept-tos disconnect >/dev/null 2>&1; ) &
WATCHDOG=$!

say "подключаю WARP"
warp-cli --accept-tos connect 2>&1 | tail -1 | tee -a "$OUT" >/dev/null || true

sleep "$SECS"

say "срок вышел"
kill "$WATCHDOG" 2>/dev/null || true
warp-cli --accept-tos disconnect 2>&1 | tail -1 | tee -a "$OUT" >/dev/null || true
sleep 3
warp-cli --accept-tos status 2>&1 | head -2 | tee -a "$OUT" >/dev/null

# Связь с роутером вернулась — забираем окно журнала. Не вернулась — скажем.
START_HHMM=$(date -r "$START_EPOCH" +%H:%M 2>/dev/null || date +%H:%M)
if ssh -o ConnectTimeout=6 -o BatchMode=yes -p "$SSH_PORT" "$ROUTER" \
       "grep -E 'снят вход чужого UDP|вопрос для чужого протокола|ответ есть|молчит|stream-only|синтез' /opt/d2k/log/d2kc.log | tail -80" \
       >> "$OUT" 2>/dev/null; then
    say "журнал роутера забран (окно с $START_HHMM)"
else
    say "ssh до роутера не вернулся — журнал забрать не удалось"
fi
