#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# d2k-fw-heal.sh — восстановление правил NFQUEUE, когда их снесли.
#
# ЗАЧЕМ. Keenetic (NDM) периодически сбрасывает чужие правила iptables. Датапат
# при этом остаётся жив, очередь остаётся привязанной, служба рапортует
# «работает» — а в очередь не приходит НИ ОДНОГО пакета, и обход молча мёртв до
# ручного перезапуска. Поймано на роутере автора 12.09.2026: через 1 ч 40 мин
# после перезагрузки цепочки D2K_IN/D2K_OUT стояли подцепленными, а правил
# NFQUEUE внутри них не было ни одного; instagram не открывался вовсе.
#
# Механизм и его оговорки унаследованы у z2k (files/z2k-nfqueue-selfheal.sh и
# files/000-zapret2.sh), где они выведены полевыми отказами, а не рассуждением:
#
#   1. Событийное восстановление первично (хук netfilter.d), периодическое —
#      страховка на случай сброса, который хук не разбудил.
#   2. Действовать ТОЛЬКО когда правил действительно нет: иначе получается
#      шторм перезапусков, который сам рвёт соединения (z2k, r-60).
#   3. Не топтать свежее восстановление: общий замок и минимальный интервал.
#      Замок протухает, иначе упавший экземпляр запирает лечение навсегда.
#   4. PATH у cron и у NDM-хука не содержит /opt/bin, где лежит iptables
#      (reference_cron_path_entware) — дописываем сами.
#
# Всё переопределяемо окружением: этим пользуется проверка в контейнере
# (scripts/check_firewall.sh), которая гоняет настоящие правила, а не их разбор.

case ":${PATH}:" in
    *:/opt/sbin:*) ;;
    *) PATH="/opt/sbin:/opt/bin:/sbin:/usr/sbin:/bin:/usr/bin${PATH:+:}${PATH}" ;;
esac
export PATH

INIT_SCRIPT="${INIT_SCRIPT:-/opt/etc/init.d/S99d2k}"
HEAL_LOCK="${HEAL_LOCK:-/tmp/d2k-fw-heal.lock}"
HEAL_LAST="${HEAL_LAST:-/tmp/d2k-fw-heal.last}"
# Секунды. Оба числа унаследованы у z2k вместе со смыслом: 15 — чтобы не
# наступать на только что прошедшее восстановление, 60 — чтобы снять замок
# упавшего экземпляра.
MIN_INTERVAL="${MIN_INTERVAL:-15}"
LOCK_STALE="${LOCK_STALE:-60}"

now_s() { date +%s 2>/dev/null || echo 0; }

repair_due() {
    now=$(now_s)
    last=0
    if [ -f "$HEAL_LAST" ]; then read -r last < "$HEAL_LAST" || last=0; fi
    case "$last" in ''|*[!0-9]*) last=0 ;; esac
    [ "$now" -lt "$last" ] || [ $((now - last)) -ge "$MIN_INTERVAL" ]
}

repair_busy() {
    [ -d "$HEAL_LOCK" ] || return 1
    lock_age=$((now - $(date -r "$HEAL_LOCK" +%s 2>/dev/null || echo "$now")))
    if [ "$lock_age" -gt "$LOCK_STALE" ]; then
        rmdir "$HEAL_LOCK" 2>/dev/null && return 1
    fi
    return 0
}

# Служба сама знает, стоят ли её правила ЦЕЛИКОМ (fw_installed в S99d2k
# проверяет и зацепки цепочек, и правила очереди в обе стороны по обоим
# протоколам). Второй реализации этой проверки здесь нет намеренно: разойдись
# они — сторож лечил бы не то, что сломано.
[ -x "$INIT_SCRIPT" ] || exit 0

# Claim an eligible event before any slow work, including when it coincides
# with the periodic check. A deferred event stays pending. The periodic
# check must still reach recover even if a firewall repair is busy.
case ${D2K_HEAL_SOURCE:-} in
    ndm|watchdog)
        pending=${D2K_RUNTIME_DIR:-/tmp/d2k}/ndm-fw.pending
        if [ -f "$pending" ]; then
            if repair_due && ! repair_busy && rm "$pending" 2>/dev/null; then
                export D2K_HEAL_SOURCE=ndm
            elif [ "$D2K_HEAL_SOURCE" = ndm ]; then
                exit 0
            fi
        fi ;;
esac

# Упавший демон (этап 29): служба сама решает, поднимать ли его — только по
# намерению после штатного запуска, не после stop/engine-stop/обновления, с
# паузой между попытками и под замком переходов движка (занят — пропуск до
# следующего круга). Здоровый движок — одна проверка pid-файлов.
"$INIT_SCRIPT" recover >/dev/null 2>&1

# Состояние спрашивается один раз: status ходит в iptables, и делать это
# дважды на каждом круге сторожа незачем.
state=$("$INIT_SCRIPT" status 2>/dev/null)

# Датапат не работает — лечить нечего и не для кого: правила без него
# отправляли бы пакеты в никуда.
printf '%s\n' "$state" | grep -q "датапат: работает" || exit 0

# Правила на месте — выходим молча. Это самый частый случай, и он обязан быть
# самым дешёвым. Разгрузку ускорителя (d2k-ppe-deoffload.sh) NDM сносит вместе
# с остальным, но её отдельная пропажа очередь не ломает — её возвращаем
# точечно, без перестановки правил очереди. ppe-ensure сам ставит только
# недостающее и молчит, если цели PPE в прошивке нет.
if printf '%s\n' "$state" | grep -q "правила: стоят"; then
    "$INIT_SCRIPT" ppe-ensure >/dev/null 2>&1
    # DNS роутера (DoH/DoT) — исключение по адресам, которые меняются: сверка
    # каждый круг, недостающее ставится, устаревшее снимается (S99d2k).
    "$INIT_SCRIPT" dns-ensure >/dev/null 2>&1
    exit 0
fi

repair_due || exit 0
if ! mkdir "$HEAL_LOCK" 2>/dev/null; then
    repair_busy
    exit 0
fi

echo "$now" > "$HEAL_LAST"
"$INIT_SCRIPT" reapply auto >/dev/null 2>&1
rc=$?
rmdir "$HEAL_LOCK" 2>/dev/null

exit "$rc"
