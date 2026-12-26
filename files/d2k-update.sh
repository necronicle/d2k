#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# shellcheck disable=SC1090 # dynamic shell fixtures or runtime config
# Автообновление D2K.
#
#   check    узнать, есть ли новый выпуск (подпись обязательна)
#   install  поставить последний выпуск: проверка, копия текущих файлов,
#            установщик из выпуска, минута проверки служб; успех — копия
#            удаляется (остаётся только новая версия), отказ — возвращается
#   run      фоновый цикл: раз в сутки по расписанию проверка, при
#            AUTOUPDATE=1 — установка
#   auto on|off  включить или выключить установку
#   time HH:MM|default  время роутера или штатное окно 03:00–05:00
#
# Выпуск публикует .github/workflows/release.yml: latest.json с хешами
# архивов по аркам и его подпись Ed25519. Ключ закреплён здесь, а не берётся
# из сети. Архив — это сам выпуск с его установщиком (scripts/install.sh,
# D2K_LOCAL): ставится ровно так же, как ручной установкой.
set -u
export PATH="${D2K_STUB_PATH:+$D2K_STUB_PATH:}/opt/sbin:/opt/bin:/sbin:/usr/sbin:/bin:/usr/bin"

DIR=${D2K_DIR:-/opt/d2k}
CONF=$DIR/config
AUTOUPDATE=1
AUTOUPDATE_TIME=
# shellcheck disable=SC1090
[ ! -r "$CONF" ] || . "$CONF"
valid_time() {
    case "$1" in [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) return 0 ;; *) return 1 ;; esac
}
valid_time "$AUTOUPDATE_TIME" || AUTOUPDATE_TIME=
REPO=${D2K_REPO:-necronicle/d2k}
DOWNLOAD=${D2K_UPDATE_DOWNLOAD:-https://github.com/$REPO/releases/download}
LATEST=${D2K_UPDATE_LATEST:-https://github.com/$REPO/releases/latest/download}
KEY=${D2K_UPDATE_KEY:-MCowBQYDK2VwAyEAqZkq/DsxeFJ1MCEEyFa7yzm80XiWf+cHPR1JsybbMPQ=}
INIT=${D2K_INIT:-/opt/etc/init.d/S99d2k}
SBIN=${D2K_SBIN:-/opt/sbin}
NDM_HOOK=${D2K_NDM_HOOK:-/opt/etc/ndm/netfilter.d/001-d2k.sh}
ROOT=${D2K_FS_ROOT:-}
STATE=$DIR/state/update.json
WORK=$DIR/.update
# OpenWrt без USB-накопителя: /opt — каталог корневой ФС, то есть флеш.
# Архив, распаковка и копия прежней версии (~20 МБ) туда не помещаются или
# зря его изнашивают — они живут в RAM. Копия нужна только этому запуску.
if [ -f "${D2K_OPENWRT_RELEASE:-/etc/openwrt_release}" ] &&
   [ "$(df -P "$DIR" 2>/dev/null | awk 'NR == 2 { print $6 }')" = / ]; then
    WORK=${D2K_UPDATE_RAM:-/tmp/d2k-update}
    while [ "${WORK%/}" != "$WORK" ]; do WORK=${WORK%/}; done
fi
LOG=$DIR/log/update.log
HEALTH_WAIT=${D2K_UPDATE_HEALTH_WAIT:-60}
RUN_EVERY=${D2K_UPDATE_TICK:-60}

log() {
    mkdir -p "$DIR/log" 2>/dev/null || true
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >> "$LOG"
}
now() { date +%s; }
# Поле состояния из прежнего update.json: число или строка без кавычек.
field() { sed -n "s/.*\"$1\":\"\{0,1\}\([^\",}]*\).*/\1/p" "$STATE" 2>/dev/null | head -n 1; }
# Текст для JSON: кавычки и обратные косые экранируются, переводы строк — в пробел.
jtext() { printf '%s' "$1" | tr '\n\r\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g'; }

current_id() { head -n 1 "$DIR/release-id" 2>/dev/null; }
arch() { head -n 1 "$DIR/release-arch" 2>/dev/null; }

# Состояние для панели. Всё, что не передано, берётся из прежнего файла.
# $1 busy, $2 завершённая команда. Два результата могут прийти за одну секунду.
result_seq() {
    seq=$(field "$1_seq")
    case "$seq" in ''|*[!0-9]*|0?*|??????????*) seq=0 ;; esac
    if [ "$1" = "$2" ]; then seq=$(((seq + 1) % 1000000000)); fi
    printf '%s' "$seq"
}
write_state() {
    mkdir -p "$DIR/state" || return 1
    latest_json=null
    [ ! -s "$WORK/latest.json" ] || latest_json=$(tr -d '\n' < "$WORK/latest.json")
    tmp="$STATE.new.$$"
    printf '{"busy":"%s","check_seq":%s,"install_seq":%s,"current":"%s","arch":"%s","auto":%s,"auto_time":"%s","checked_utc":%s,"check_ok":%s,"check_error":"%s","latest":%s,"last_utc":%s,"last_ok":%s,"last_release":"%s","last_message":"%s","bad_release":"%s"}\n' \
        "$1" "$(result_seq check "${2:-}")" "$(result_seq install "${2:-}")" "$(jtext "$(current_id)")" "$(jtext "$(arch)")" \
        "$([ "$AUTOUPDATE" = 1 ] && echo true || echo false)" "$AUTOUPDATE_TIME" \
        "${S_CHECKED:-$(field checked_utc)}" "${S_CHECK_OK:-$(field check_ok)}" \
        "$(jtext "${S_CHECK_ERROR-$(field check_error)}")" "$latest_json" \
        "${S_LAST_UTC:-$(field last_utc)}" "${S_LAST_OK:-$(field last_ok)}" \
        "$(jtext "${S_LAST_RELEASE-$(field last_release)}")" \
        "$(jtext "${S_LAST_MESSAGE-$(field last_message)}")" \
        "$(jtext "${S_BAD-$(field bad_release)}")" > "$tmp" &&
        mv -f "$tmp" "$STATE"
}
# Пустые поля прежнего файла — не JSON: подставить значения по умолчанию.
defaults() {
    [ -n "$(field checked_utc)" ] || S_CHECKED=${S_CHECKED:-0}
    [ -n "$(field check_ok)" ] || S_CHECK_OK=${S_CHECK_OK:-false}
    [ -n "$(field last_utc)" ] || S_LAST_UTC=${S_LAST_UTC:-0}
    [ -n "$(field last_ok)" ] || S_LAST_OK=${S_LAST_OK:-false}
}

# Проводник через VPS — свой C-сервис D2K (relay-gate/): сперва через него
# (CONNECT, TLS сквозной до GitHub), затем напрямую. D2K_GATE= — без него.
GATE=${D2K_GATE-http://109.120.146.246:9444}
fetch() {
    { [ -n "$GATE" ] &&
        curl -fsL --proto '=https' --proxy "$GATE" --connect-timeout 8 \
             --max-time "${3:-120}" -o "$2" "$1"; } ||
        curl -fsL --proto '=https' --max-time "${3:-120}" -o "$2" "$1"
}

# Скачивает и проверяет latest.json в $WORK. Ноль — подпись сошлась.
check() {
    rm -f "$WORK/latest.json.new" "$WORK/latest.json.sig"
    if ! fetch "$LATEST/latest.json" "$WORK/latest.json.new" ||
       ! fetch "$LATEST/latest.json.sig" "$WORK/latest.json.sig"; then
        check_error="не удалось скачать сведения о выпуске"; return 1
    fi
    printf -- '-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n' "$KEY" > "$WORK/key.pem"
    if [ "$(wc -c < "$WORK/latest.json.sig" | tr -d ' ')" != 64 ] ||
       ! openssl pkeyutl -verify -pubin -inkey "$WORK/key.pem" -rawin \
            -in "$WORK/latest.json.new" -sigfile "$WORK/latest.json.sig" >/dev/null 2>&1; then
        rm -f "$WORK/latest.json.new"
        check_error="подпись выпуска не сошлась"; return 1
    fi
    mv -f "$WORK/latest.json.new" "$WORK/latest.json" || { check_error="не удалось сохранить сведения о выпуске"; return 1; }
    check_error=
}
latest_id() { sed -n 's/.*"release_id":"\([A-Za-z0-9][A-Za-z0-9._-]*\)".*/\1/p' "$WORK/latest.json" 2>/dev/null; }
latest_sum() { sed -n "s/.*\"$1\":{\"sha256\":\"\([0-9a-f]\{64\}\)\".*/\1/p" "$WORK/latest.json" 2>/dev/null; }

do_check() {
    defaults
    write_state checking
    if check && cleanup_staging; then
        S_CHECKED=$(now) S_CHECK_OK=true S_CHECK_ERROR='' write_state "" check
        log "проверка: последний выпуск $(latest_id), установлен ${current:-$(current_id)}"
        return 0
    fi
    check_error=${check_error:-не удалось очистить временные файлы проверки}
    S_CHECKED=$(now) S_CHECK_OK=false S_CHECK_ERROR=$check_error write_state "" check
    log "проверка не удалась: $check_error"
    return 1
}

# Файлы, которые меняет установщик. Состояние, журнал и каталог знаний — нет.
installed_paths() {
    for p in "$SBIN/d2kd" "$SBIN/d2kc" "$SBIN/d2kfetch" "$SBIN/d2kshadow" "$SBIN/d2khttp" "$SBIN/d2kpanel" "$SBIN/d2ktg" "$INIT" "$NDM_HOOK" \
             "$DIR/config" "$DIR/release-id" "$DIR/release-arch" "$DIR/panel" "$DIR/files"; do
        [ ! -e "$ROOT$p" ] || printf '%s\n' "${p#/}"
    done
    for p in "$ROOT$DIR"/*.sh; do [ ! -f "$p" ] || printf '%s\n' "${p#"$ROOT"/}"; done
}

health_sample() {
    health_proc=${D2K_PROC_DIR:-/proc}
    health_runtime=${D2K_RUNTIME_DIR:-/tmp/d2k}
    health_release=$(current_id)
    [ "$health_release" = "$rid" ] || { health_error="не совпал установленный выпуск"; return 1; }
    # Match S99d2k defaults and shell assignment semantics, including quoted
    # empty values, leading spaces and comments; print only fixed component names.
    health_optional=$(
        PANEL_LISTEN=127.0.0.1:8090
        TG_ENABLED=0
        [ ! -r "$CONF" ] || . "$CONF" >/dev/null 2>&1 || exit 1
        [ -z "$PANEL_LISTEN" ] || printf '%s\n' panel
        [ "$TG_ENABLED" != 1 ] || printf '%s\n' telegram
    ) || { health_error="не удалось прочитать настройки служб"; return 1; }
    set -- d2kd:d2kd.pid d2kc:d2k.pid
    case "$health_optional" in *panel*) set -- "$@" d2kpanel:d2k-panel.pid ;; esac
    health_components "$@" || return 1
    # S99d2k starts Telegram independently. Its watchdog owns recovery.
    health_tg=
    case "$health_optional" in
        *telegram*) health_tg=$(health_components d2ktg:d2ktg.pid) || health_tg=missing ;;
    esac
}

health_components() {
    for health_item in "$@"; do
        health_name=${health_item%:*}
        health_pid=$(cat "$DIR/run/${health_item#*:}" 2>/dev/null) || health_pid=
        case "$health_pid" in
            ''|0|*[!0-9]*) health_error="$health_name — нет корректного PID"; return 1 ;;
        esac
        kill -0 "$health_pid" 2>/dev/null || {
            health_error="$health_name — процесс PID $health_pid недоступен"; return 1
        }
        # A live PID or heartbeat alone cannot identify the installed executable.
        health_disk=$(openssl dgst -sha256 -r "$SBIN/$health_name" 2>/dev/null | cut -d' ' -f1)
        health_exe=$(openssl dgst -sha256 -r "$health_proc/$health_pid/exe" 2>/dev/null | cut -d' ' -f1)
        [ -n "$health_disk" ] && [ "$health_disk" = "$health_exe" ] || {
            health_error="$health_name — не подтверждён хеш запущенного файла"; return 1
        }
        health_row=$(awk -v pid="$health_pid" -v rid="$health_release" -v name="$health_name" '
          function fail(message) { row=""; print message; exit 1 }
          FILENAME==ARGV[1] {sub(/^.*\) /, ""); if($1!="Z" && $1!="X") start=$20; next}
          FILENAME==ARGV[2] {boot=$1; next}
          FILENAME==ARGV[3] {
            if(FNR!=1 || NF!=11 || $1!="D2KH1" || $4!~/^[0-9]+$/ || $4<1) fail("неверный формат heartbeat")
            if($2!=pid || start!~/^[0-9]+$/ || !start || $3!=start) fail("heartbeat от другого процесса")
            if($5!=boot) fail("heartbeat от другой загрузки роутера")
            if($6!=rid) fail("не совпала версия службы")
            if($7!~/^[0-9]+$/ || $7<1) fail("неверная версия протокола")
            if($10!=1) fail("служба не готова")
            if(name=="d2kc" && $8!=rid) fail("не совпала версия датапата")
            if(name=="d2kc" && $9!=1) fail("нет связи с датапатом")
            row=name " " pid " " start " " $4 " " $7
          }
          END {if(row) print row}
        ' "$health_proc/$health_pid/stat" "$health_proc/sys/kernel/random/boot_id" \
          "$health_runtime/$health_name.health" 2>/dev/null) || {
            health_error="$health_name — ${health_row:-не удалось прочитать heartbeat или данные процесса}"
            return 1
        }
        [ -n "$health_row" ] || { health_error="$health_name — пустой heartbeat"; return 1; }
        printf '%s\n' "$health_row" || return 1
    done
}

# Keep only the validated fields in update.log after staging cleanup.
health_snapshot() {
    health_error="не удалось сохранить снимок служб"
    health_sample > "$1" || return 1
    log "$(awk '{printf "%s%s pid=%s start=%s heartbeat=%s wire=%s", sep,$1,$2,$3,$4,$5; sep="; "}' "$1")" || :
}

# Only an unchanged heartbeat permits another sample (exit 10). Compare with
# the first stamp for progress and the most recent one for clock regression.
health_progress() {
    awk '
        function fail(message) {print message; bad=1; exit 1}
        NF!=5 {fail("неполный снимок служб")}
        version && version!=$5 {fail($1 " — не совпала версия протокола")}
        {version=$5}
        FILENAME==ARGV[1] {
            if(!($1 in stamp)) {
                pid[$1]=$2; start[$1]=$3; stamp[$1]=$4; count++
            }
            previous[$1]=$4; next
        }
        {
            if($2!=pid[$1] || $3!=start[$1]) fail($1 " — изменился процесс")
            if($4<previous[$1]) fail($1 " — heartbeat сдвинулся назад")
            if($4==stamp[$1]) pending=pending (pending ? " и " : "") $1
            seen++
        }
        END {
            if(bad) exit 1
            if(seen!=count || seen<2) fail("изменился состав служб")
            if(pending) {print pending " — не обновился heartbeat"; exit 10}
        }' "$WORK/health.before" "$WORK/health.after"
}

healthy() {
    health_error="не удалось дождаться запуска служб"
    sleep "$HEALTH_WAIT" || return 1
    health_snapshot "$WORK/health.before" || return 1
    tg_before=$health_tg
    # Same grace period as D2K_HEARTBEAT_STALE_MS. Never compare monotonic
    # stamps to /proc/uptime, which also counts time spent suspended.
    health_waited=0
    while :; do
        health_error="не удалось дождаться повторной проверки служб"
        sleep 2 || return 1
        health_waited=$((health_waited + 2))
        health_snapshot "$WORK/health.after" || return 1
        if health_error=$(health_progress); then
            break
        else
            health_rc=$?
        fi
        if [ "$health_rc" != 10 ]; then
            health_error=${health_error:-не удалось сравнить снимки служб}
            return 1
        fi
        health_error="$health_error за $health_waited с"
        [ "$health_waited" -lt 10 ] || return 1
        cat "$WORK/health.after" >> "$WORK/health.before" || {
            health_error="не удалось сохранить историю проверки служб"; return 1
        }
        log "$health_error; повторяю проверку"
    done
    if [ -n "$health_tg" ] && ! printf '%s\n%s\n' "$tg_before" "$health_tg" |
        awk 'NR==1 {pid=$2; start=$3; stamp=$4; wire=$5}
             NR==2 {ok=NF==5 && $2==pid && $3==start && $4>stamp && $5==wire}
             END {exit !ok}'; then
        log "предупреждение: работа d2ktg не подтверждена, проверьте журнал Telegram" || :
    fi
    return 0
}

# Publish a PID-specific claim before inspecting a stale legacy lock. Two
# simultaneous retries cannot both remove the lock and enter the workspace.
claim=$WORK/lock.$$
prepare_work() {
    # /tmp is shared. A configured path alone does not establish ownership
    # of the directory in which privileged cleanup will run.
    case "$WORK" in ''|.|..|*/.|*/..) return 1 ;; esac
    [ ! -L "$WORK" ] || return 1
    [ -d "$WORK" ] || mkdir -m 700 "$WORK" 2>/dev/null || [ -d "$WORK" ] || return 1
    [ ! -L "$WORK" ] || return 1
    work_uid=$(id -u) || return 1
    # Stock OpenWrt provides ls -n even on images without the stat applet.
    # shellcheck disable=SC2012  # Read only permissions and numeric uid of one directory.
    LC_ALL=C ls -ldn "$WORK" | awk -v uid="$work_uid" '
        NR==1 && $3==uid && substr($1,1,1)=="d" &&
            substr($1,6,1)!="w" && substr($1,9,1)!="w" {ok=1}
        END {exit !ok}'
}
cleanup_staging() {
    rm -rf "$WORK/release" &&
        rm -f "$WORK/release.tar.gz" "$WORK/previous.tar.new" "$WORK/previous.tar.retired" "$WORK/health.before" \
            "$WORK/health.after" "$WORK/key.pem" "$WORK/latest.json.sig" "$WORK/latest.json.new"
}
cleanup_failed() {
    defaults
    case "$action" in
        install) finish false "$(current_id)" "$1" ;;
        check) S_CHECKED=$(now) S_CHECK_OK=false S_CHECK_ERROR=$1 write_state "" check; log "$1" ;;
        *) log "$1" ;;
    esac
}
release_lock() {
    exit_status=$1
    trap - EXIT
    trap '' HUP INT TERM
    if [ "$(readlink "$WORK/lock" 2>/dev/null)" = "lock.$$" ]; then
        if ! cleanup_staging || ! rm -f "$STATE.new.$$" "$CONF.new.$$"; then
            if [ "$exit_status" = 0 ]; then cleanup_failed "не удалось очистить временные файлы"; fi
            exit_status=1
        fi
        if ! rm -f "$WORK/lock" "$claim/installer" "$claim/pid" || ! rmdir "$claim"; then
            cleanup_failed "не удалось очистить блокировку обновления"
            exit_status=1
        fi
    else
        rm -f "$claim/pid" && rmdir "$claim" || exit_status=1
    fi
    exit "$exit_status"
}
with_lock() {
    prepare_work && mkdir -m 700 "$claim" || return 1
    trap 'release_lock $?' EXIT
    trap 'exit 1' HUP INT TERM
    echo $$ > "$claim/pid" || return 1
    for other in "$WORK"/lock.*; do
        [ "$other" != "$claim" ] && [ -d "$other" ] && [ ! -L "$other" ] || continue
        owner=${other##*.}
        case "$owner" in ''|0|*[!0-9]*) continue ;; esac
        if kill -0 "$owner" 2>/dev/null; then
            log "обновление уже выполняется (pid $owner)"; return 1
        fi
        [ ! -L "$other/pid" ] && [ -f "$other/pid" ] &&
            [ "$(cat "$other/pid" 2>/dev/null)" = "$owner" ] || continue
        # install.sh may outlive an updater killed during file replacement.
        installer=$(cat "$other/installer" 2>/dev/null)
        case "$installer" in
            ''|*[!0-9]*) ;;
            *) ! kill -0 "$installer" 2>/dev/null || return 1
               rm -f "$other/installer" || return 1 ;;
        esac
        rm -f "$other/pid" || return 1
        rmdir "$other" 2>/dev/null || true
    done
    if [ -L "$WORK/lock" ]; then
        link=$(readlink "$WORK/lock") || return 1
        old=${link#lock.}
        case "$old" in ''|0|*[!0-9]*) return 1 ;; esac
        [ "$link" = "lock.$old" ] && ! kill -0 "$old" 2>/dev/null || return 1
        rm -f "$WORK/lock" || return 1
    elif [ -d "$WORK/lock" ]; then
        # The previous updater used a directory and a pid file.
        old=$(cat "$WORK/lock/pid" 2>/dev/null)
        case "$old" in ''|0|*[!0-9]*) return 1 ;; esac
        ! kill -0 "$old" 2>/dev/null || return 1
        rm -f "$WORK/lock/pid" && rmdir "$WORK/lock" || return 1
    fi
    ln -s "lock.$$" "$WORK/lock" || return 1
    cleanup_staging || { cleanup_failed "не удалось очистить рабочий каталог обновления"; return 1; }
    "$@"
}

do_install() {
    defaults
    write_state installing
    install_release "${1:-}"
}
finish() {
    # $1 ok, $2 выпуск, $3 сообщение, $4 плохой выпуск (или пусто).
    S_LAST_UTC=$(now) S_LAST_OK=$1 S_LAST_RELEASE=$2 S_LAST_MESSAGE=$3 S_BAD=${4-$(field bad_release)} write_state "" install
    log "$3"
}
# Once install health or rollback restart is confirmed, atomically separate
# the retired archive from a backup that is still needed for recovery.
retire_backup() {
    mv -f "$WORK/previous.tar" "$WORK/previous.tar.retired" && cleanup_staging
}
install_release() {
    check || { S_CHECKED=$(now) S_CHECK_OK=false S_CHECK_ERROR=$check_error write_state installing
               finish false "" "установка не начата: $check_error"; return 1; }
    S_CHECKED=$(now) S_CHECK_OK=true S_CHECK_ERROR=''
    rid=$(latest_id); a=$(arch)
    if [ -z "$rid" ] || [ -z "$a" ]; then
        finish false "$rid" "установка не начата: неизвестен выпуск или арка роутера"; return 1
    fi
    if [ "$rid" = "$(current_id)" ]; then
        if [ ! -f "$WORK/previous.tar" ]; then
            cleanup_staging || { cleanup_failed "выпуск $rid установлен, очистка не завершена"; return 1; }
            finish true "$rid" "выпуск $rid уже установлен"; return 0
        fi
        # release-id is written before install.sh finishes. Complete the
        # signed installation and check its health before retiring the backup.
    elif [ "$1" != manual ] && [ "$rid" = "$(field bad_release)" ]; then
        finish false "$rid" "выпуск $rid однажды не прошёл проверку — ночью не ставится, только вручную"; return 1
    fi
    sum=$(latest_sum "$a")
    [ -n "$sum" ] || { finish false "$rid" "в выпуске $rid нет сборки для $a"; return 1; }
    fetch "$DOWNLOAD/$rid/d2k-$a.tar.gz" "$WORK/release.tar.gz" 600 ||
        { finish false "$rid" "не удалось скачать выпуск $rid"; return 1; }
    got=$(openssl dgst -sha256 -r "$WORK/release.tar.gz" | cut -d' ' -f1)
    [ "$got" = "$sum" ] || { finish false "$rid" "архив выпуска $rid не совпал с подписанным хешем"; return 1; }
    rm -rf "$WORK/release"
    if ! mkdir -m 700 "$WORK/release" || ! tar -xzf "$WORK/release.tar.gz" -C "$WORK/release" ||
       ! chmod 700 "$WORK/release"; then
        finish false "$rid" "архив выпуска $rid не распаковался"; return 1
    fi

    rm -f "$WORK/release.tar.gz" || {
        finish false "$rid" "не удалось удалить распакованный архив выпуска"; return 1
    }

    # Копия того, что заменит установщик, — до первой замены.
    if [ ! -f "$WORK/previous.tar" ]; then
        # shellcheck disable=SC2046  # список путей без пробелов, нарочно словами
        if ! (umask 077; tar -cf "$WORK/previous.tar.new" -C "${ROOT:-/}" $(installed_paths)) ||
           ! mv -f "$WORK/previous.tar.new" "$WORK/previous.tar"; then
            finish false "$rid" "не удалось сохранить текущую версию — установка не начата"; return 1
        fi
    fi
    prev=$(current_id)
    log "ставлю выпуск $rid (был ${prev:-неизвестен})"
    install_rc=0
    D2K_LOCAL="$WORK/release" D2K_RELEASE_ID="$rid" D2K_UPDATING=1 \
           sh -c '
               echo $$ > "$1/installer" &&
                   kill -0 "$2" 2>/dev/null &&
                   [ "$(readlink "$3/lock")" = "lock.$2" ] || exit 1
               script=$D2K_LOCAL/scripts/install.sh
               if grep -Fqx "# D2K verified update workspace v1" "$script"; then
                   exec sh "$script" --verified-update "$2"
               fi
               exec sh "$script"
           ' sh "$claim" "$$" "$WORK" >> "$LOG" 2>&1 || install_rc=$?
    # Older installers leave the full extracted release on tmpfs. Drop it
    # before waiting for the live services or starting rollback.
    if ! rm -rf "$WORK/release"; then
        log "не удалось удалить распакованный выпуск $rid"
        if [ "$install_rc" = 0 ]; then
            finish false "$rid" "установщик завершился, очистка не удалась; проверка служб отложена"
            return 1
        fi
    fi
    if [ "$install_rc" = 0 ] && healthy; then
        if ! retire_backup; then
            finish false "$rid" "выпуск $rid прошёл проверку, очистка не завершена" ""
            return 1
        fi
        finish true "$rid" "установлен выпуск $rid" ""
        return 0
    fi
    if [ "$install_rc" != 0 ]; then
        failure="выпуск $rid — установщик завершился с ошибкой (код $install_rc)"
    else
        failure="выпуск $rid не прошёл проверку ($health_error)"
    fi
    log "$failure — возвращаю ${prev:-прежнюю версию}"
    if ! "$INIT" stop >> "$LOG" 2>&1; then
        finish false "$rid" "$failure; остановка не удалась; файлы не перезаписаны; копия: $WORK/previous.tar" "$rid"
        return 1
    fi
    if tar -xf "$WORK/previous.tar" -C "${ROOT:-/}" && "$INIT" start >> "$LOG" 2>&1; then
        if retire_backup; then
            finish false "$rid" "$failure; возвращена прежняя версия" "$rid"
        else
            finish false "$rid" "$failure; возвращена прежняя версия; очистка не завершена" "$rid"
        fi
    else
        finish false "$rid" "$failure; прежняя версия не вернулась; копия: $WORK/previous.tar" "$rid"
    fi
    return 1
}

# Only the worker holding the update lock can consume a scheduled run.
# A successful start-stop-daemon -b does not guarantee that exec succeeded.
scheduled() {
    stamp=$(date +%Y%m%d%H%M) || return 1
    [ -n "$1" ] && [ "$1" = "${stamp%????}" ] || return 1
    [ ! -L "$WORK/night" ] && { [ ! -e "$WORK/night" ] || [ -f "$WORK/night" ]; } || return 1
    [ "$(cat "$WORK/night" 2>/dev/null)" != "$1" ] || return 0
    echo "$1" > "$WORK/night" || { log "не удалось сохранить дату автообновления"; return 1; }
    if [ "$action" = install ] && [ "$AUTOUPDATE" = 1 ]; then
        do_install
    else
        do_check
    fi
}

# Один запуск за календарные сутки по часам роутера.
run() {
    trap 'exit 0' INT TERM HUP
    previous="" previous_time="" retry_slot="" retry_until=0
    pending_cleanup=1
    while :; do
        # The released updater can still be doing its health check when the
        # new service starts. Retry local cleanup on the existing tick.
        if [ "$pending_cleanup" = 1 ] && "$0" cleanup; then pending_cleanup=0; fi
        stamp=$(date +%Y%m%d%H%M)
        day=${stamp%????}
        clock=${stamp#"$day"}
        # Read the saved time each tick so changes apply without a restart.
        at=$(sed -n 's/^AUTOUPDATE_TIME=//p' "$CONF" 2>/dev/null | tail -n 1)
        due=0
        if valid_time "$at"; then
            target=${at%:*}${at#*:}
            # Prefix 1 avoids interpreting 08 and 09 as octal. A delayed
            # tick can cross the minute. Never backfill on boot or an edit.
            if [ "$clock" = "$target" ] ||
               { [ "$previous_time" = "$at" ] && [ "${previous%????}" = "$day" ] &&
                 [ "1${previous#"$day"}" -lt "1$target" ] && [ "1$clock" -gt "1$target" ]; }; then
                due=1
            fi
        else
            case "$clock" in 03??|04??) due=1 ;; esac
        fi
        # Keep a missed launch eligible for five minutes after a custom tick.
        # Never backfill a missed time on boot or after a schedule change.
        if [ -n "$retry_slot" ] && [ "$retry_slot" != "$day/$at" ]; then
            retry_slot=""
        elif [ -n "$retry_slot" ] && [ -n "$at" ] && [ "$(now)" -le "$retry_until" ]; then
            due=1
        fi
        previous=$stamp previous_time=$at
        if [ "$due" = 1 ]; then
            prepare_work && [ ! -L "$WORK/night" ] || return 1
            [ ! -e "$WORK/night" ] || [ -f "$WORK/night" ] || return 1
            if [ "$(cat "$WORK/night" 2>/dev/null)" != "$day" ]; then
                if [ -z "$retry_slot" ]; then
                    retry_slot=$day/$at
                    retry_until=$(( $(now) + 300 ))
                else
                    log "запуск автообновления не подтверждён, повторяю"
                fi
                # Тумблер меняет config, а цикл живёт с запуска службы:
                # значение при старте могло устареть (поле 10.10.2026).
                # shellcheck disable=SC1090
                AUTOUPDATE=$(AUTOUPDATE=1; [ ! -r "$CONF" ] || . "$CONF" >/dev/null 2>&1
                             echo "$AUTOUPDATE")
                if [ "$AUTOUPDATE" = 1 ]; then
                    # Отдельной сессией: установщик останавливает службу,
                    # а с ней и этот цикл.
                    start-stop-daemon -S -b -x "$0" -- install night "$day" ||
                        log "не удалось запустить автообновление (код $?)"
                else
                    "$0" check night "$day" || true
                fi
            else
                retry_slot=""
            fi
        fi
        sleep "$RUN_EVERY" & wait $!
    done
}

set_time() {
    at=$1
    [ "$at" != default ] || at=
    tmp_conf=$(mktemp "$CONF.XXXXXX") || return 1
    if ! awk -v t="$at" '!/^AUTOUPDATE_TIME=/ {print} END {if(t!="") print "AUTOUPDATE_TIME=" t}' "$CONF" > "$tmp_conf" ||
       ! mv -f "$tmp_conf" "$CONF"; then
        rm -f "$tmp_conf"
        return 1
    fi
    AUTOUPDATE_TIME=$at
    defaults
    write_state "" || return 1
    log "время обновления: ${at:-03:00–05:00}"
}

set_auto() {
    v=$1
    if grep -q '^AUTOUPDATE=' "$CONF" 2>/dev/null; then
        sed "s/^AUTOUPDATE=.*/AUTOUPDATE=$v/" "$CONF" > "$CONF.new.$$" && mv -f "$CONF.new.$$" "$CONF"
    else
        printf 'AUTOUPDATE=%s\n' "$v" >> "$CONF"
    fi
    AUTOUPDATE=$v; defaults; write_state ""
    log "автоматическая установка: $([ "$v" = 1 ] && echo включена || echo выключена)"
}

action=${1:-}
case "$action" in
    cleanup) with_lock : ;;
    check|install)
        if [ "${2:-}" = night ]; then with_lock scheduled "${3:-}"
        elif [ "$action" = check ]; then with_lock do_check
        else with_lock do_install "${2:-}"
        fi ;;
    run) run ;;
    time) [ "${2:-}" = default ] || valid_time "${2:-}" || exit 2
          with_lock set_time "$2" ;;
    auto) case "${2:-}" in on) with_lock set_auto 1 ;; off) with_lock set_auto 0 ;; *) exit 2 ;; esac ;;
    *) echo "usage: $0 {check|install [manual]|run|auto on|off|time HH:MM|default}" >&2; exit 2 ;;
esac
