#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Isolated boot test. Only lifecycle functions and dispatch come from S99.
# All router commands are replaced by file-based doubles.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
T=$(mktemp -d)
export T
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
echo 'tick() { if command -v usleep >/dev/null; then usleep 50000; else command sleep 0.05; fi; }' > "$T/tick"
# shellcheck disable=SC1091
. "$T/tick"
init=$T/init
s99=$ROOT/files/S99d2k
awk '/^(start_engine|start|startup_failed|retry_start|engine_unwant|engine_lock|locked|dir_lock_acquire|dir_lock_release|svc_log|die|die_with_log)\(\) / {show=1}
     show {print} /^}/ {show=0}' "$s99" > "$init"
{
cat <<'STUB'
. "$T/tick"
MODE=$(cat "$T/mode")
ENGINE_ACTION=$1
ENGINE_LOCK=$T/lock RUNTIME_DIR=$T RUN=$T DIR=$T LOG=$T
SERVICE_LOG=$T/service.log ENGINE_WANT=$T/want RECOVER_STATE=$T/recover
MARK=1 PROBE_MARK=2 MEASURE_MARK=3 QUEUE_NUM=2000 FW_BACKEND=iptables
BIN=/bin/sh DPBIN=/bin/sh DP_PID=$T/dp CT_PID=$T/ct SOCK=$T/socket
HEAL=$T/no-heal FW_V6_REBUILDING=$T/fw6 UPDATER=$T/no-updater CONF=$T/mode
RECOVER_MAX_S=900 D2K_WAIT_TICKS=1
wait_tenth() { tick; }
say() { :; }
prepare_runtime() { :; }
start_log_maintenance() { :; }
watch_validate() { :; }
preflight_validate() { :; }
record_shift_validate() { :; }
load_modules() { :; }
preflight_ipv6_available() { return 1; }
flowoffload_off() { :; }
shadow_reconcile() { :; }
running() { test -f "$1"; }
engine_stop() { [ ! -f "$T/cleanup-fail" ] || return 1; rm -f "$DP_PID" "$CT_PID"; }
spawn_datapath() {
    echo dp >> "$T/calls"
    touch "$DP_PID"
    if [ -f "$T/slow" ]; then bound=1443; return 2; fi
    return 0
}
fw_up() { test ! -f "$T/fw-fail"; }
spawn_controller() { touch "$CT_PID"; [ ! -f "$T/ct-fail" ] || return 2; }
telegram_start() { echo tg >> "$T/calls"; }
start_panel() { echo panel >> "$T/calls"; }
sleep() {
    echo "$1" >> "$T/delays"
    while [ -d "$T" ] && ! test -f "$T/go.$1"; do tick; done
    test -d "$T"
}
STUB
sed -n '/^case "\$1" in/,$p' "$s99"
cat <<'AFTER'
rc=$?
if [ "$1" = start-retry ]; then echo dispatched >> "$T/retried"; fi
exit "$rc"
AFTER
} >> "$init"
wait_for() {
    n=0
    while ! grep -qs "$1" "$2"; do
        n=$((n+1)); [ "$n" -lt 100 ] || fail "missing $1 in $2"
        tick
    done
}
echo apply > "$T/mode"
touch "$T/slow"
if sh "$init" start 2>"$T/error"; then fail 'early success'; fi
[ ! -e "$T/dp" ] && [ ! -e "$T/ct" ] || fail 'failed start leaked a daemon'
grep -q 'datapath.*queue=2000 peer=1443.*socket=0' "$T/service.log" || fail 'no readiness evidence'
wait_for '^5$' "$T/delays"
[ ! -d "$T/lock" ] || fail 'lock held during backoff'
rm "$T/slow"
touch "$T/cleanup-fail" "$T/go.5"
wait_for '^10$' "$T/delays"
rm "$T/cleanup-fail"
touch "$T/ct-fail" "$T/go.10"
wait_for '^20$' "$T/delays"
rm "$T/ct-fail"
touch "$T/go.20"
wait_for panel "$T/calls"
[ "$(cat "$T/calls")" = "$(printf 'dp\ndp\ndp\ntg\npanel')" ] || fail 'partial or duplicate launch'
[ -f "$T/want" ] || fail 'watchdog not armed'
sh "$init" engine-stop
rm "$T/go.5" "$T/go.10" "$T/go.20" "$T/delays"
touch "$T/fw-fail"
if sh "$init" start 2>"$T/error"; then fail 'firewall failure ignored'; fi
wait_for '^5$' "$T/delays"
sh "$init" engine-stop
rm -f "$T/fw-fail" "$T/retried"
touch "$T/go.5"
wait_for dispatched "$T/retried"
[ ! -e "$T/dp" ] && [ ! -e "$T/want" ] || fail 'retry undid stop'
echo off > "$T/mode"
rm "$T/delays"
if sh "$init" start; then fail 'MODE=off started service'; fi
[ ! -e "$T/delays" ] || fail 'MODE=off queued a retry'
echo 'S99 cold start retry and cancellation: PASS'
