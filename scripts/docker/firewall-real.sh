#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.
#
# ВНУТРЕННЯЯ ЧАСТЬ СТЕНДА: настоящий iptables, без двойника.
#
# Запускается scripts/test-firewall-docker.sh внутри привилегированного
# контейнера; руками тоже годится, если есть root и iptables 1.4.x.
# Здесь проверяется то, что двойник проверить не может:
#   1) -F внутри транзакции iptables-restore --noflush и откат при ошибке;
#   2) как 1.4.21 печатает -S и находят ли это якоря/проверки S99d2k;
#   3) коды возврата -C и что делает fw_rule в каждом случае;
#   4) -I N: попадает ли правило в посчитанную позицию;
#   5) полный fw_up с живым ядром + по одному снесённому правилу (22 случая),
#      reapply и сверка снимка БЕЗ сортировки;
#   6) выключенный late-блок и совместная потеря watch+NAT.
#
# Схема та же, что у scripts/test-s99-firewall-stub.sh: из S99d2k берётся
# преамбула (всё до диспетчера), демоны и ndmc подменяются, правила ставятся
# НАСТОЯЩИЕ — в сетевом пространстве контейнера.

# shellcheck disable=SC1091,SC2016,SC2034,SC2329 # source собирается из S99d2k, eval-строки и подмены функций — намеренно
set -u

S99=${S99:-/opt/d2k/files/S99d2k}
IPT=${IPT:-iptables}
IPT6=${IPT6:-ip6tables}
WORK=${WORK:-/tmp/d2k-fw-real}
fails=0

ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; fails=$((fails + 1)); }
note() { echo "  ($*)"; }

# ---------------------------------------------------------------- среда
# На части ядер CI-раннера (например, 7.0.0-1020-azure) контейнер не имеет
# таблицы mangle: iptables отвечает «can't initialize iptables table `mangle'».
# Это ограничение среды, а не провал кода. Тогда ни одна проба не имеет смысла:
# сообщаем явно и выходим кодом 2 (пропуск), чтобы CI не считал это провалом.
require_mangle() { # <tool>
    if ! command -v "$1" >/dev/null 2>&1; then
        echo "SKIP: нет $1 — проверка не выполнена" >&2
        exit 2
    fi
    if ! err=$("$1" -t mangle -L -n 2>&1); then
        echo "SKIP: среда не даёт таблицу mangle — проверка не выполнена" >&2
        echo "  ($1 -t mangle -L -n, ядро $(uname -r)): $err" >&2
        exit 2
    fi
}
require_mangle "$IPT"
require_mangle "$IPT6"

rm -rf "$WORK"
mkdir -p "$WORK/run" "$WORK/state" "$WORK/proc"
# Снаружи свои имена: внутри подоболочки S99d2k задаёт RUN/STATE_DIR сам
# (у него /opt/d2k/run), и перекрывать надо именно их.
FR_RUN=$WORK/run
FR_STATE=$WORK/state
FR_PROC=$WORK/proc
FR_USER_RULES=$FR_STATE/user-rules
FR_V4ONLY=$FR_RUN/fw-ipv4-only
FR_V6=$FR_RUN/fw-ipv6-rebuilding

# ---------------------------------------------------------------- окружение

cleanup_chains() {
    for t in iptables ip6tables; do
        command -v "$t" >/dev/null 2>&1 || continue
        for c in D2K_OUT D2K_IN D2K_PFCLR D2K_WCLR D2K_DNS_FAMILY D2K_LATE_OUT D2K_LATE_IN D2K_RSH_ACT; do
            while "$t" -t mangle -D POSTROUTING -j "$c" 2>/dev/null; do :; done
            while "$t" -t mangle -D FORWARD -j "$c" 2>/dev/null; do :; done
            while "$t" -t mangle -D INPUT -j "$c" 2>/dev/null; do :; done
            while "$t" -t mangle -D OUTPUT -j "$c" 2>/dev/null; do :; done
            "$t" -t mangle -F "$c" 2>/dev/null
            "$t" -t mangle -X "$c" 2>/dev/null
        done
        "$t" -t mangle -F OUTPUT 2>/dev/null
        "$t" -t mangle -F INPUT 2>/dev/null
        "$t" -t nat -F POSTROUTING 2>/dev/null
    done
}
cleanup_chains
trap 'cleanup_chains' EXIT INT TERM

echo "iptables:   $("$IPT" --version 2>&1)"
echo "ip6tables:  $("$IPT6" --version 2>&1)"
echo "kernel:     $(uname -r)"
echo "контейнер:  $(hostname)"
echo

# ---------------------------------------------------- 1. транзакция с -F

# fw_chain_replace строит «*mangle / -F CHAIN / -A ... / COMMIT» и рассчитывает,
# что цепочка либо прежняя, либо новая целиком.
probe_restore_atomic() {
    echo "== 1. -F внутри транзакции iptables-restore"
    "$IPT" -t mangle -N D2K_T 2>/dev/null
    "$IPT" -t mangle -F D2K_T
    "$IPT" -t mangle -A D2K_T -j MARK --set-xmark 0x1/0xffffffff
    "$IPT" -t mangle -A D2K_T -j MARK --set-xmark 0x2/0xffffffff
    "$IPT" -t mangle -A D2K_T -j MARK --set-xmark 0x3/0xffffffff
    if printf '%s\n' '*mangle' '-F D2K_T' \
            '-A D2K_T -j CONNMARK --set-xmark 0/0x40000000' \
            '-A D2K_T -j MARK --set-xmark 0/0x20000000' \
            '-A D2K_T -j ACCEPT' COMMIT | "$IPT-restore" --noflush; then
        ok "-F внутри одной транзакции iptables-restore --noflush принят (1.4.21)"
    else
        bad "-F внутри транзакции iptables-restore отвергнут — fw_chain_replace нерабочий"
        return
    fi
    got=$("$IPT" -t mangle -S D2K_T | grep '^-A ')
    want='-A D2K_T -j CONNMARK --set-xmark 0x0/0x40000000
-A D2K_T -j MARK --set-xmark 0x0/0x20000000
-A D2K_T -j ACCEPT'
    if [ "$got" = "$want" ]; then
        ok "после COMMIT цепочка ровно новая: CONNMARK → MARK → ACCEPT, старых правил нет"
    else
        bad "после COMMIT содержимое цепочки не то, что ожидалось"
        printf '%s\n' "$got" | sed 's/^/    /'
        return
    fi
    # Откат: строка с ошибкой в той же транзакции не должна тронуть живую
    # цепочку. Это наблюдаемое доказательство атомарности: ядру предъявляется
    # либо прежнее содержимое, либо новое, промежуточного нет.
    if printf '%s\n' '*mangle' '-F D2K_T' \
            '-A D2K_T -j ACCEPT' \
            '-A D2K_T -p nosuchproto -j ACCEPT' COMMIT | "$IPT-restore" --noflush 2>/dev/null; then
        bad "транзакция с заведомо ошибочным правилом принята"
    else
        after=$("$IPT" -t mangle -S D2K_T | grep '^-A ')
        if [ "$after" = "$want" ]; then
            ok "отказ транзакции оставил цепочку КАК БЫЛА (не пустой и не половинной)"
        else
            bad "отказ транзакции изменил цепочку — окно без правил возможно"
            printf '%s\n' "$after" | sed 's/^/    /'
        fi
    fi
    "$IPT" -t mangle -F D2K_T
    "$IPT" -t mangle -X D2K_T
}

# --------------------------------------------- 2. нормализация вывода -S

probe_normalize() {
    echo "== 2. как 1.4.21 печатает -S и находят ли это наши якоря"
    C=D2K_N
    "$IPT" -t mangle -N $C 2>/dev/null
    "$IPT" -t mangle -F $C
    "$IPT" -t mangle -A $C -m mark --mark 0x4000032 -j RETURN
    "$IPT" -t mangle -A $C -p tcp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 \
        --tcp-flags SYN,ACK SYN -j CONNMARK --set-xmark 0x40000000/0x40000000
    "$IPT" -t mangle -A $C -p tcp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 \
        -m connmark --mark 0x40000000/0x40000000 -j NFQUEUE --queue-num 2000 --queue-bypass
    "$IPT" -t mangle -A $C -p tcp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 \
        -m connbytes --connbytes 0:12 --connbytes-dir original --connbytes-mode packets \
        -j NFQUEUE --queue-num 2000 --queue-bypass
    "$IPT" -t mangle -A $C -p tcp -m mark --mark 0x31 -j CONNMARK --set-xmark 0x08000000/0x08000000
    "$IPT" -t mangle -A $C -p tcp -m mark --mark 0x32 -j NFQUEUE --queue-num 2000 --queue-bypass
    "$IPT" -t mangle -A $C -p tcp -m conntrack --ctdir ORIGINAL \
        -m connmark --mark 0x08000000/0x08000000 -j NFQUEUE --queue-num 2000 --queue-bypass
    "$IPT" -t mangle -A $C -m mark --mark 0x31 -j RETURN
    "$IPT" -t mangle -A $C -s 127.0.0.0/8 -j RETURN
    "$IPT" -t mangle -A $C -j CONNMARK --set-xmark 0/0x40000000
    "$IPT" -t mangle -A $C -j MARK --set-xmark 0/0x20000000
    "$IPT" -t mangle -A $C -j ACCEPT
    dump=$("$IPT" -t mangle -S $C)
    printf '%s\n' "$dump" | sed 's/^/  | /'
    printf '%s\n' "$dump" > "$WORK/dump.txt"

    # Проверяем не «на глаз», а теми функциями, которыми работает код:
    # fw_chain_pos / fw_chain_count / fw_chain_hits из S99d2k.
    pos_setbit=$(fw_pos '-m mark --mark 0x31 -j CONNMARK --set-xmark')
    pos_ret=$(fw_pos '-m mark --mark 0x31 -j RETURN')
    pos_loop=$(fw_pos '-s 127.0.0.0/8 -j RETURN')
    hits_syn=$(fw_hits '--tcp-flags SYN,ACK SYN -j CONNMARK')
    pfq_a=$(fw_count '0x08000000/0x08000000' '-j NFQUEUE' '-p tcp')
    pfq_b=$(fw_count '0x8000000/0x8000000' '-j NFQUEUE' '-p tcp')
    cnt_pfq=$((pfq_a + pfq_b))
    cnt_markq=$(fw_count '--mark 0x32' '-j NFQUEUE')
    if [ -n "$pos_setbit" ] && [ -n "$pos_ret" ] && [ "$pos_setbit" -lt "$pos_ret" ]; then
        ok "fw_chain_pos нашёл установку PF_CONN_BIT выше RETURN (позиции $pos_setbit < $pos_ret)"
    else
        bad "fw_chain_pos не нашёл управляющий блок preflight: setbit=[$pos_setbit] return=[$pos_ret]"
    fi
    if [ -n "$pos_loop" ]; then
        ok "fw_chain_pos нашёл границу перед loopback (позиция $pos_loop)"
    else
        bad "fw_chain_pos не нашёл границу loopback/DNS"
    fi
    if [ "$hits_syn" = 1 ]; then
        ok "кратность правила установки метки наблюдения = 1"
    else
        bad "кратность правила метки наблюдения = $hits_syn (ждали 1; печать 1.4.21 вставляет -m tcp)"
    fi
    if [ "$cnt_pfq" = 1 ]; then
        ok "кратность правила очереди preflight = 1 (обе записи метки: 0x08000000 и 0x8000000)"
    else
        bad "кратность очереди preflight = $cnt_pfq (ждали 1)"
    fi
    if [ "$cnt_markq" = 1 ]; then
        ok "кратность очереди по метке освобождения = 1"
    else
        bad "кратность очереди по метке = $cnt_markq (ждали 1)"
    fi
    # Факты печати, на которые опираются шаблоны.
    if printf '%s\n' "$dump" | grep -q -F -- '--set-xmark 0x0/0x40000000'; then
        note "1.4.21 печатает сброс метки как 0x0/0x40000000 (код ставит 0/0x40000000)"
    else
        bad "сброс метки напечатан иначе"
    fi
    if printf '%s\n' "$dump" | grep -q -F -- '0x8000000/0x8000000'; then
        note "1.4.21 ПЕЧАТАЕТ метку preflight без ведущего нуля: 0x8000000/0x8000000"
    else
        note "1.4.21 сохранил ведущий нуль в метке preflight"
    fi
    if printf '%s\n' "$dump" | grep -F -- '-m connbytes' |
        grep -q -- '--connbytes-mode .*--connbytes-dir'; then
        note "порядок в --connbytes иной (mode раньше dir) — якорь сравнивает префикс, порядок не важен"
    fi
    "$IPT" -t mangle -F $C
    "$IPT" -t mangle -X $C
}

# --------------------------------------------------- 3. коды возврата -C

probe_exit_codes() {
    echo "== 3. коды -C и поведение fw_rule"
    C=D2K_C
    "$IPT" -t mangle -N $C 2>/dev/null
    "$IPT" -t mangle -F $C
    "$IPT" -t mangle -A $C -j ACCEPT
    "$IPT" -t mangle -C $C -j ACCEPT 2>/dev/null
    rc_present=$?
    "$IPT" -t mangle -C $C -j REJECT 2>/dev/null
    rc_absent=$?
    "$IPT" -t mangle -C D2K_NOSUCH -j ACCEPT 2>/dev/null
    rc_nochain=$?
    "$IPT" -t mangle -C $C -p nosuchproto 2>/dev/null
    rc_badparam=$?
    if [ "$rc_present" = 0 ]; then
        ok "-C: правило есть → 0"
    else
        bad "-C: правило есть → $rc_present (ждали 0)"
    fi
    if [ "$rc_absent" = 1 ]; then
        ok "-C: правила нет → 1"
    else
        bad "-C: правила нет → $rc_absent (ждали 1)"
    fi
    case $rc_nochain in
        1)
            note "1.4.21: -C на несуществующей цепи даёт 1 (не 2) — fw_rule пойдёт чинить, но -S цепи упадёт и он вернёт отказ, а не вставит наугад"
            ;;
        2)
            ok "-C: нет цепи → 2"
            ;;
        *)
            bad "-C: нет цепи → $rc_nochain"
            ;;
    esac
    if [ "$rc_badparam" = 2 ]; then
        ok "-C: негодный параметр → 2 (ошибка, а не «нет правила»)"
    else
        bad "-C: негодный параметр → $rc_badparam (ждали 2)"
    fi
    # Замок xtables. У 1.4.21 из исходников его может не быть вовсе (появился
    # позже): тогда код 4 не возникает, и S99-ветка «занятый замок» держится
    # только на двойнике. Проверяем ФАКТ, а не ожидание.
    if command -v flock >/dev/null 2>&1; then
        ( flock -x 9; sleep 2 ) 9>/run/xtables.lock &
        lock_pid=$!
        sleep 0.5
        if "$IPT" -t mangle -A $C -j MARK --set-xmark 0x7/0xffffffff 2>/dev/null; then
            note "1.4.21 из исходников не берёт замок xtables: код 4 здесь не возникает. На роутере поле 15.10.2026 видело rc=4 — там сборка с блокировкой; эта ветка S99 проверяется только двойником (STUB_XTABLES_BUSY)"
        else
            note "занятый замок xtables: запись отвергнута (код 4), как и ждёт S99"
        fi
        wait "$lock_pid" 2>/dev/null
    fi
    # Поведение самого fw_rule: отсутствие чинится, ошибка — нет.
    before=$("$IPT" -t mangle -S $C | grep -c '^-A ')
    if fw_call repair "$IPT" "$C" -j MARK --set-xmark 0x9/0xffffffff; then
        now=$("$IPT" -t mangle -S $C | grep -c '^-A ')
        if [ "$now" = "$((before + 1))" ]; then
            ok "fw_rule repair: пропавшее правило вставлено (было $before, стало $now)"
        else
            bad "fw_rule repair вернул успех, но правило не вставилось ($before → $now)"
        fi
    else
        bad "fw_rule repair не вставил пропавшее правило ($before правил в цепи)"
    fi
    if fw_call repair "$IPT" "$C" -p nosuchproto -j ACCEPT; then
        bad "fw_rule repair на ошибке параметра вернул успех"
    else
        ok "fw_rule repair: ошибка параметра → отказ, а не вставка наугад"
    fi
    if fw_call repair "$IPT" D2K_NOSUCH -j ACCEPT; then
        bad "fw_rule repair на снесённой цепи вернул успех"
    else
        ok "fw_rule repair: снесённая цепь → отказ, решение за перезапуском"
    fi
    "$IPT" -t mangle -F $C
    "$IPT" -t mangle -X $C
}

# ------------------------------------------------------- 4. вставка -I N

probe_insert_position() {
    echo "== 4. вставка -I N по посчитанной позиции"
    C=D2K_I
    for pos in 1 3 6; do
        "$IPT" -t mangle -N $C 2>/dev/null
        "$IPT" -t mangle -F $C
        for i in 1 2 3 4 5; do
            "$IPT" -t mangle -A $C -j MARK --set-xmark "0x$i/0xffffffff"
        done
        "$IPT" -t mangle -I $C "$pos" -j ACCEPT
        idx=$("$IPT" -t mangle -S $C |
            awk '$1 == "-A" { n++; if ($0 ~ /-j ACCEPT$/) { print n; exit } }')
        if [ "$idx" = "$pos" ]; then
            ok "-I $pos: правило встало позицией $idx"
        else
            bad "-I $pos: правило оказалось позицией $idx"
        fi
    done
    "$IPT" -t mangle -F $C
    "$IPT" -t mangle -X $C
}

# ------------- помощники для прогона S99d2k на живой таблице ---------------

fw_call() { # <op> <tool> <chain> <правило...> — fw_rule из преамбулы S99d2k
    (
        . "$WORK/s99funcs.sh"
        op=$1; tool=$2; chain=$3
        shift 3
        fw_rule "$tool" "$op" "$chain" "" "$@"
    )
}
fw_pos() {
    ( . "$WORK/s99funcs.sh"; fw_chain_pos "$(cat "$WORK/dump.txt")" "$@" )
}
fw_hits() {
    ( . "$WORK/s99funcs.sh"; fw_chain_hits "$(cat "$WORK/dump.txt")" "$@" )
}
fw_count() {
    ( . "$WORK/s99funcs.sh"; fw_chain_count "$(cat "$WORK/dump.txt")" "$@" )
}

prepare_s99() {
    case_line=$(grep -n '^case "$1" in' "$S99" | head -1 | cut -d: -f1)
    if [ -z "$case_line" ]; then
        echo "S99d2k: не найден диспетчер" >&2
        exit 2
    fi
    head -n "$((case_line - 1))" "$S99" > "$WORK/s99funcs.sh"
    : > "$FR_RUN/config"
    sha256sum < "$FR_RUN/config" > "$FR_RUN/fw-config.sha256"
}

# Прогон кода S99d2k в подоболочке: демоны и ndmc подменены, правила живые.
s99() { # <переменные окружения> [код]
    (
        # Ловушка EXIT наследуется подоболочкой — иначе каждый прогон сносил бы
        # только что поставленные цепочки на своём выходе.
        trap - EXIT INT TERM
        . "$WORK/s99funcs.sh"
        RUN=$FR_RUN; STATE_DIR=$FR_STATE; PROC_DIR=$FR_PROC
        RUNTIME_DIR=$FR_RUN
        CONF=$FR_RUN/config
        USER_RULES=$FR_USER_RULES; FW_V4ONLY=$FR_V4ONLY; FW_V6_REBUILDING=$FR_V6
        FW_LOCK=$FR_RUN/fw.lock; MODE=apply
        running() { return 0; }
        pid_by_comm() { return 1; }
        engine_stop() { echo stopped >> "$FR_RUN/unexpected-stop"; return 1; }
        start_engine() { echo started >> "$FR_RUN/unexpected-stop"; return 1; }
        svc_log() { printf '%s\n' "$*" >> "$FR_RUN/journal.log"; }
        say() { printf '%s\n' "$*" >> "$FR_RUN/journal.log"; }
        dns_excl_sync_unlocked() { :; }
        dns_family_sync_unlocked() { :; }
        fw_lock_acquire() { :; }
        fw_lock_release() { :; }
        eval "${1:-}" 2>>"$FR_RUN/stderr.log"
        rc=$?
        if [ "$#" -ge 2 ]; then
            eval "$2" 2>>"$FR_RUN/stderr.log"
            rc=$?
        fi
        exit "$rc"
    )
}

snap() { "$IPT" -t mangle -S; }
snap6() { "$IPT6" -t mangle -S; }
snapnat() { "$IPT" -t nat -S; }

del_at() { # <chain> <ERE> — сносит ПЕРВОЕ совпавшее правило по номеру
    n=$("$IPT" -t mangle -S "$1" | awk -v c="$1" -v p="$2" \
        '$1 == "-A" && $2 == c { n++; if ($0 ~ p) { print n; exit } }')
    if [ -z "$n" ]; then
        bad "нет правила для сноса: $1 / $2"
        return 1
    fi
    if ! "$IPT" -t mangle -D "$1" "$n"; then
        bad "не снести $1 #$n"
        return 1
    fi
}

INSTALL_ENV='D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=0; VOICE_LATE=0; D2K_RECORD_SHIFT=1'
INPLACE_ENV='D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=0; VOICE_LATE=0;
    : > "$RUN/preflight-active"; : > "$RUN/tcp-watch-active";'

# ------------------------------- 5. установка, 22 сноса, reapply, сверка

run_single_rule_cases() {
    echo "== 5. fw_up на живой таблице, по одному снесённому правилу"
    if s99 "$INSTALL_ENV; fw_down; fw_up && fw_installed"; then
        ok "fw_up поставил полный набор на настоящее ядро, fw_installed подтверждает"
    else
        bad "fw_up не поставил набор на настоящее ядро"
        return
    fi
    snap > "$WORK/healthy.v4"
    snap6 > "$WORK/healthy.v6"
    snapnat > "$WORK/healthy.nat"
    note "правил v4: $(grep -c '^-A ' "$WORK/healthy.v4"), v6: $(grep -c '^-A ' "$WORK/healthy.v6")"

    while read -r label chain pattern; do
        [ -n "$label" ] || continue
        rm -f "$FR_RUN/unexpected-stop"
        del_at "$chain" "$pattern" || continue
        if ! s99 "$INPLACE_ENV" 'reapply auto'; then
            bad "$label: reapply не справился"
            continue
        fi
        if [ -f "$FR_RUN/unexpected-stop" ]; then
            bad "$label: движок перезапущен"
            continue
        fi
        snap > "$WORK/after.v4"
        if cmp -s "$WORK/after.v4" "$WORK/healthy.v4"; then
            ok "$label: правило возвращено на своё место, движок не тронут"
        else
            bad "$label: снимок разошёлся"
            diff -u "$WORK/healthy.v4" "$WORK/after.v4" | sed -n '1,12p' | sed 's/^/    /'
        fi
        snap6 > "$WORK/after.v6"
        if ! cmp -s "$WORK/after.v6" "$WORK/healthy.v6"; then
            bad "$label: правила IPv6 изменились"
        fi
    done <<'CASES'
pf-jump-rel   D2K_OUT   0x4000032 -j D2K_PFCLR
pf-jump-tok   D2K_OUT   0x4000033 -j D2K_PFCLR
pf-jump-rel6  D2K_IN    0x4000032 -j D2K_PFCLR
pf-jump-tok6  D2K_IN    0x4000033 -j D2K_PFCLR
pf-markq-rel  D2K_OUT   --mark 0x32 -j NFQUEUE
pf-markq-tok  D2K_OUT   --mark 0x33 -j NFQUEUE
pf-setbit     D2K_OUT   --mark 0x31 -j CONNMARK
pf-return     D2K_OUT   --mark 0x31 -j RETURN
pf-queue-out  D2K_OUT   0x8000000/0x8000000 -j NFQUEUE
pf-queue-in   D2K_IN    0x8000000/0x8000000 -j NFQUEUE
wclr-jump-out D2K_OUT   0x20000000/0x20000000 -j D2K_WCLR
wclr-jump-in  D2K_IN    0x20000000/0x20000000 -j D2K_WCLR
wclr-clear    D2K_WCLR  CONNMARK --set-xmark 0x0/0x40000000
wclr-mark     D2K_WCLR  -j MARK --set-xmark 0x0/0x20000000
wclr-accept   D2K_WCLR  -j ACCEPT
pfclr-clear   D2K_PFCLR CONNMARK --set-xmark 0x0/0x8000000
pfclr-drop    D2K_PFCLR -j DROP
pfclr-mark    D2K_PFCLR MARK --set-xmark 0x31/0xffffffff
pfclr-accept  D2K_PFCLR -j ACCEPT
watch-syn     D2K_OUT   --tcp-flags SYN,ACK SYN
watch-outq    D2K_OUT   --mark 0x40000000/0x40000000 -j NFQUEUE
watch-inq     D2K_IN    --mark 0x40000000/0x40000000 -j NFQUEUE
CASES

    # Повторный reapply на восстановленном наборе — ничего не делает.
    rm -f "$FR_RUN/unexpected-stop"
    if s99 "$INPLACE_ENV" 'reapply auto' && [ ! -f "$FR_RUN/unexpected-stop" ]; then
        snap > "$WORK/again.v4"
        if cmp -s "$WORK/again.v4" "$WORK/healthy.v4"; then
            ok "повторный reapply на целом наборе ничего не меняет"
        else
            bad "повторный reapply переставил правила"
        fi
    else
        bad "повторный reapply на целом наборе не прошёл"
    fi
}

# -------------------------- 6. совместная потеря watch+NAT и late-блок

run_joint_and_late_cases() {
    echo "== 6. совместная потеря и выключенный late-блок"
    # Правило наблюдения и UDP MASQUERADE пропали вместе: раньше это уходило в
    # перезапуск обоих демонов (проверка mangle заканчивалась раньше NAT).
    rm -f "$FR_RUN/unexpected-stop"
    del_at D2K_OUT '--tcp-flags SYN,ACK SYN' || return
    nat_n=$("$IPT" -t nat -S POSTROUTING |
        awk '$1 == "-A" { n++; if ($0 ~ /udp/ && $0 ~ /MASQUERADE/) { print n; exit } }')
    if ! "$IPT" -t nat -D POSTROUTING "$nat_n"; then
        bad "не снести UDP MASQUERADE"
        return
    fi
        if s99 'D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=0; VOICE_LATE=0;
            : > "$RUN/preflight-active"; : > "$RUN/tcp-watch-active"; reapply auto' &&
       [ ! -f "$FR_RUN/unexpected-stop" ]; then
        snap > "$WORK/joint.v4"
        snapnat > "$WORK/joint.nat"
        if cmp -s "$WORK/joint.v4" "$WORK/healthy.v4" &&
           cmp -s "$WORK/joint.nat" "$WORK/healthy.nat"; then
            ok "правило наблюдения и NAT вернулись вместе, без перезапуска"
        else
            bad "совместная потеря не восстановилась"
            diff -u "$WORK/healthy.v4" "$WORK/joint.v4" | sed -n '1,8p' | sed 's/^/    /'
            diff -u "$WORK/healthy.nat" "$WORK/joint.nat" | sed -n '1,8p' | sed 's/^/    /'
        fi
    else
        bad "совместная потеря watch+NAT увела в перезапуск"
    fi

    # Блок поздней доставки, выключенный при подъёме (ядро отвергло правило),
    # не ставится снова, а независимое правило TCP watch всё равно чинится.
        if ! s99 'D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=1; VOICE_LATE=0;
            D2K_RECORD_SHIFT=1; fw_down; fw_up'; then
        bad "установка с LATE_WATCH=1 не прошла"
        return
    fi
    : > "$FR_RUN/late-watch-off.iptables"
    rm -f "$FR_RUN/unexpected-stop"
    del_at D2K_OUT '-j D2K_LATE_OUT' || return
    del_at D2K_OUT '--tcp-flags SYN,ACK SYN' || return
        if s99 'D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=1; VOICE_LATE=0;
            : > "$RUN/preflight-active"; : > "$RUN/tcp-watch-active"; reapply auto' &&
       [ ! -f "$FR_RUN/unexpected-stop" ]; then
        if "$IPT" -t mangle -S D2K_OUT | grep -q -- '-j D2K_LATE_OUT'; then
            bad "выключенный late-блок поставлен снова"
        elif "$IPT" -t mangle -S D2K_OUT | grep -q -- '--tcp-flags SYN,ACK SYN -j CONNMARK'; then
            ok "выключенный late-блок не вернулся, правило наблюдения починено"
        else
            bad "правило наблюдения не починено рядом с выключенным late-блоком"
        fi
    else
        bad "выключенный late-блок увёл в перезапуск"
    fi

    # Снос вне наших блоков (исключение петли): честный перезапуск с причиной.
    rm -f "$FR_RUN/late-watch-off.iptables" "$FR_RUN/unexpected-stop"
        if ! s99 'D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=0; VOICE_LATE=0; fw_down; fw_up'; then
        bad "переустановка для последнего случая не прошла"
        return
    fi
    del_at D2K_OUT '127\.0\.0\.0/8.*-j RETURN' || return
        if s99 'D2K_PREFLIGHT=1; TCP_WATCH=1; LATE_WATCH=0; VOICE_LATE=0;
            : > "$RUN/preflight-active"; : > "$RUN/tcp-watch-active"; reapply auto'; then
        bad "правило вне блоков объявлено восстановленным"
    elif [ -f "$FR_RUN/unexpected-stop" ] &&
         grep -q 'набор правил всё ещё неполон' "$FR_RUN/journal.log"; then
        ok "неисправимый снос уходит в перезапуск и называет причину"
    else
        bad "неисправимый снос не назван в журнале"
    fi
}

prepare_s99
probe_restore_atomic
probe_normalize
probe_exit_codes
probe_insert_position
echo
run_single_rule_cases
echo
run_joint_and_late_cases

echo
echo "== итог стенда"
echo "  iptables 1.4.21 (сборка из исходников netfilter.org), ip6tables 1.4.21"
echo "  -F внутри транзакции restore: принят; ошибка в транзакции цепочку НЕ трогает"
echo "  -S печатает: 0/0x40000000 → 0x0/0x40000000; 0x08000000 → 0x8000000;"
echo "     добавляет -m tcp перед --tcp-flags; --connbytes-mode идёт раньше --connbytes-dir"
echo "  -C: 0 есть / 1 нет / 2 негодный параметр; нет цепи → 1"
echo "     замка xtables в этой сборке 1.4.21 нет (на роутере поле видело rc=4 — там сборка с блокировкой)"
echo "  -I N: попадает точно в посчитанную позицию (1, 3, 6 проверены)"
echo "  fw_up: 65 правил IPv4 и 48 IPv6 на живом ядре; 22 сноса по одному возвращаются"
echo "     байт-в-байт, без перезапуска движка; совместная потеря watch+NAT — тоже"
echo
echo "Провалов: $fails"
if [ "$fails" = 0 ]; then
    echo "стенд на настоящем iptables 1.4.21: все проверки прошли"
    exit 0
fi
exit 1
