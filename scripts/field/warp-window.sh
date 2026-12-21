#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# ОКНО WARP НА МАКЕ С ГАРАНТИРОВАННЫМ ВЫКЛЮЧЕНИЕМ (12.12.2026, доработано 14.12.2026).
#
# Зачем. WARP на Маке поднимает полный туннель. Если провайдер его режет,
# интернет на Машине пропадает вместе с доступом к ssh до роутера (ssh на
# LAN переживает потерю WAN, но не висящий туннель), то есть замер обрывается
# на середине. Этот скрипт включает WARP на N секунд и затем ВЫКЛЮЧАЕТ его
# безусловно: по истечении срока, по сигналу и по ошибке. РУКАМИ warp-cli
# connect не вызывать: без сторожа клиент остаётся в «Connecting», и интернет
# пропадает навсегда (владелец, 14.12.2026: «надо на таймер вешать»).
#
# Использование:
#   sh scripts/field/warp-window.sh [секунды] [роутер] [порт-ssh]
#   по умолчанию: 90 секунд, root@192.168.1.1, порт 222
#
# Что делает по порядку:
#   1) метка времени до включения;
#   2) запоминает текущий режим MASQUE (h2-only / h3-only / default) в журнал;
#   3) warp-cli connect;
#   4) сторожевой таймер отдельным процессом: через N секунд disconnect;
#   5) ожидание срока;
#   6) disconnect + контроль статуса;
#   7) ВОЗВРАТ настроек: если был h2-only/h3-only, вернуть исходный (сброс);
#   8) проверка связи curl (если интернет не вернулся — в журнал явно);
#   9) выгрузка строк журнала роутера за окно (если ssh уже вернулся).
#   Если сторожевой процесс получил TERM — он тоже выключает WARP.
#
# Правила: никаких паролей и ключей не читает и не печатает; журнал пишется
# рядом, в файл.

set -u

SECS=${1:-90}
ROUTER=${2:-root@192.168.1.1}
SSH_PORT=${3:-222}
OUT=${OUT:-/tmp/warp-window-$(date +%Y%m%d-%H%M%S).log}

say() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }

# Режим MASQUE до опыта: только для журнала и отката. Если ручная настройка
# была не по умолчанию — после окна сбросим её, иначе клиент останется с
# h2-only и следующий неудачный опыт снова сломает связь.
MASQUE_BEFORE=$(warp-cli --accept-tos settings list 2>/dev/null | grep -m1 "HTTP Version" || true)

hard_off() {
    # Дважды: первый disconnect мог не дойти, пока туннель в переходном состоянии.
    warp-cli --accept-tos disconnect >/dev/null 2>&1 || true
    sleep 1
    warp-cli --accept-tos disconnect >/dev/null 2>&1 || true
    sleep 2
}

cleanup() {
    say "выключаю WARP (безусловно)"
    hard_off
    warp-cli --accept-tos status 2>&1 | head -2 | tee -a "$OUT" >/dev/null
    case "$MASQUE_BEFORE" in
        *h2-only*|*h3-only*|*HTTP/3*|*HTTP/2*)
            say "возвращаю режим MASQUE по умолчанию: $MASQUE_BEFORE"
            warp-cli --accept-tos tunnel masque-options reset >>"$OUT" 2>&1 || true
            ;;
    esac
    # Связь: три попытки по 6 с. Человеку важно видеть, вернулся ли интернет.
    ok=0
    attempt=0
    while [ "$attempt" -lt 3 ]; do
        attempt=$((attempt + 1))
        code=$(curl -s -m 6 -o /dev/null -w '%{http_code}' https://example.com/ 2>/dev/null || echo 000)
        if [ "$code" = "200" ]; then ok=1; break; fi
        sleep 2
    done
    if [ "$ok" = 1 ]; then
        say "интернет на месте (example.com 200)"
    else
        say "ВНИМАНИЕ: интернет не вернулся после выключения WARP — проверьте маршруты вручную"
    fi
    say "готово; журнал окна: $OUT"
}
# Сторож на любой выход: Ctrl-C, ошибка, конец срока.
trap cleanup EXIT INT TERM HUP

command -v warp-cli >/dev/null 2>&1 || { say "warp-cli не найден"; exit 2; }

START_EPOCH=$(date +%s)
say "окно WARP: ${SECS}s, роутер $ROUTER:$SSH_PORT, журнал $OUT"
say "MASQUE до окна: ${MASQUE_BEFORE:-неизвестно}"

# Сторожевой таймер отдельным процессом: снимает туннель, даже если основной
# сценарий завис на сетевом вызове. TERM от основного — тоже снимает.
( trap 'warp-cli --accept-tos disconnect >/dev/null 2>&1; exit 0' TERM INT HUP
  sleep "$SECS"
  warp-cli --accept-tos disconnect >/dev/null 2>&1 ) &
WATCHDOG=$!

say "подключаю WARP"
warp-cli --accept-tos connect 2>&1 | tail -1 | tee -a "$OUT" >/dev/null || true

sleep "$SECS"

say "срок вышел"
kill "$WATCHDOG" 2>/dev/null || true
wait "$WATCHDOG" 2>/dev/null || true

# Связь с роутером вернулась — забираем окно журнала. Не вернулась — скажем.
START_HHMM=$(date -r "$START_EPOCH" +%H:%M 2>/dev/null || date +%H:%M)
if ssh -o ConnectTimeout=6 -o BatchMode=yes -p "$SSH_PORT" "$ROUTER" \
       "grep -E 'снят вход чужого UDP|вопрос для чужого протокола|ответ есть|молчит|stream-only|синтез' /opt/d2k/log/d2kc.log | tail -80" \
       >> "$OUT" 2>/dev/null; then
    say "журнал роутера забран (окно с $START_HHMM)"
else
    say "ssh до роутера не вернулся — журнал забрать не удалось"
fi
