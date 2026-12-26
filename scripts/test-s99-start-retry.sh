#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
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
awk '/^(xt_wait|start_engine|start|startup_failed|retry_start|engine_unwant|engine_lock|locked|dir_lock_acquire|dir_lock_release|svc_log|die|die_with_log|reapply)\(\) / {show=1}
     show {print} /^}/ {show=0}' "$s99" > "$init"
{
sed -n '/^ENGINE_ACTION=/,/^fi$/p' "$s99"
cat <<'STUB'
. "$T/tick"
MODE=$(cat "$T/mode")
ENGINE_LOCK=$T/lock RUNTIME_DIR=$T RUN=$T DIR=$T LOG=$T
SERVICE_LOG=$T/service.log ENGINE_WANT=$T/want RECOVER_STATE=$T/recover
MARK=1 PROBE_MARK=2 MEASURE_MARK=3 QUEUE_NUM=2000 FW_BACKEND=iptables
BIN=/bin/sh DPBIN=/bin/sh DP_PID=$T/dp CT_PID=$T/ct SOCK=$T/socket
HEAL=$T/no-heal FW_V6_REBUILDING=$T/fw6 UPDATER=$T/no-updater CONF=$T/mode
RECOVER_MAX_S=900 D2K_WAIT_TICKS=1
fw_installed() { return 1; }
fw_recover_mangle() { return 1; }
fw_recover_partial() { return 1; }
engine_evidence() { :; }
watch_contract_matches() { return 0; }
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
    echo 1443 > "$DP_PID"
    if [ -f "$T/slow" ]; then bound=1443; return 2; fi
    return 0
}
fw_up() {
    [ ! -f "$T/fw-fail" ] || return 1
    xt_wait iptables -t mangle -A D2K_IN -j RETURN
}
spawn_daemon() {
    [ -f "$T/fallback" ] && return 1
    [ "$7" = -- ] && [ "$8" = -c ] || exit 94
    "$6" -c '. "$T/sleep"
    '"$9" </dev/null >/dev/null 2>&1 &
}
spawn_controller() { echo 1554 > "$CT_PID"; [ ! -f "$T/ct-fail" ] || return 2; }
telegram_start() { echo tg >> "$T/calls"; }
start_panel() { echo panel >> "$T/calls"; }
STUB
mkdir "$T/bin"
export PATH="$T/bin:$PATH"
cat > "$T/bin/iptables" <<'SH'
#!/bin/sh
case "$*" in *" -C "*) test -e "$T/committed"; exit $? ;; esac
echo "$*" >> "$T/xt"
if [ -f "$T/busy" ]; then
    n=$(cat "$T/busy")
    if [ "$n" -gt 0 ]; then echo "$((n-1))" > "$T/busy"; exit 4; fi
fi
exit 0
SH
cat > "$T/sleep" <<'SH'
. "$T/tick"
sleep() {
    echo "$1" >> "$T/delays"
    while [ -d "$T" ] && ! test -f "$T/go.$1"; do tick; done
    test -d "$T"
}
SH
chmod +x "$T/bin/"*
printf '%s\n' ". \"$T/sleep\"" >> "$init"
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
echo 2 > "$T/busy"
sh "$init" start 2>"$T/error" || fail 'temporary xtables failure restarted datapath'
[ "$(wc -l < "$T/xt")" -eq 3 ] && [ "$(grep -c '^dp$' "$T/calls")" = 1 ] || fail 'wrong retry scope'
grep -q 'fw-install.*rc=4.*D2K_IN' "$T/service.log" || fail 'missing command'
sh "$init" engine-stop
rm "$T/calls"
# Refuse to append twice if a failed operation left a live rule.
touch "$T/committed"
echo 2 > "$T/busy"
if sh "$init" start 2>"$T/error"; then fail 'ambiguous commit reported ready'; fi
wait_for '^5$' "$T/delays"
[ "$(cat "$T/busy")" = 1 ] || fail 'duplicated existing rule'
old=$(cat "$T/start.retry")
sh "$init" start-retry stale
[ "$old" = "$(cat "$T/start.retry")" ] || fail 'stale worker took current ticket'
rm "$T/busy" "$T/committed" "$T/retried"
sh "$init" start
[ ! -f "$T/start.retry" ] || fail 'manual start left a timer'
touch "$T/go.5"
wait_for dispatched "$T/retried"
[ "$(grep -c '^dp$' "$T/calls")" = 2 ] || fail 'timer overrode manual start'
sh "$init" engine-stop
rm "$T/calls" "$T/go.5" "$T/delays" "$T/retried"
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
wait_for 'startup-ready action=start-retry.*dp_pid=1443 ct_pid=1554' "$T/service.log"
[ "$(cat "$T/calls")" = "$(printf 'dp\ndp\ndp\ntg\npanel')" ] || fail 'partial or duplicate launch'
[ -f "$T/want" ] || fail 'watchdog not armed'
sh "$init" engine-stop
rm "$T/go.5" "$T/go.10" "$T/go.20" "$T/delays"
touch "$T/fw-fail" "$T/fallback"
if sh "$init" start 2>"$T/error"; then fail 'firewall failure ignored'; fi
wait_for '^5$' "$T/delays"
sh "$init" engine-stop
rm -f "$T/fw-fail" "$T/retried"
touch "$T/go.5"
wait_for dispatched "$T/retried"
[ ! -e "$T/dp" ] && [ ! -e "$T/want" ] || fail 'retry undid stop'
rm "$T/delays" "$T/go.5" "$T/retried" "$T/fallback"
touch "$T/fw-fail"
if sh "$init" start 2>"$T/error"; then fail 'unexpected success'; fi
wait_for '^5$' "$T/delays"
echo off > "$T/mode"
rm "$T/fw-fail"
touch "$T/go.5"
wait_for dispatched "$T/retried"
grep -q 'startup-retry disabled' "$T/service.log" || fail 'off did not cancel pending worker'
[ ! -f "$T/dp" ] || fail 'worker started engine in off mode'
rm "$T/delays"
if sh "$init" start; then fail 'MODE=off started service'; fi
[ ! -e "$T/delays" ] || fail 'MODE=off queued a retry'

# An automatic firewall restart takes its watchdog down with the daemons.
# A failed restart must retain an independent, cancelable engine-only retry.
echo apply > "$T/mode"
rm -f "$T/retried" "$T/go.5" "$T/go.10" "$T/calls"
touch "$T/go.1"
sh "$init" engine-start || fail "engine restart fixture"
touch "$T/fw-fail" "$T/preflight-active"
if D2K_HEAL_SOURCE=watchdog sh "$init" reapply auto 2>"$T/error"; then fail "bad automatic restart reported ready"; fi
grep -q 'startup-failed .*action=reapply-auto-watchdog ' "$T/service.log" || fail "wrong watchdog action"
wait_for '^5$' "$T/delays"
touch "$T/go.5"
wait_for '^10$' "$T/delays"
rm "$T/fw-fail"
touch "$T/go.10"
wait_for '^1554$' "$T/ct"
wait_for dispatched "$T/retried"
test -f "$T/dp" && test -f "$T/want" || fail "missing daemons after automatic retry"
if grep -Eq '^(tg|panel)$' "$T/calls"; then fail "firewall recovery relaunched unrelated services"; fi
sh "$init" engine-stop
rm -f "$T/retried" "$T/go.5" "$T/delays"
sh "$init" engine-start || fail "engine retry cancellation fixture"
touch "$T/fw-fail" "$T/preflight-active"
if D2K_HEAL_SOURCE=ndm sh "$init" reapply auto 2>"$T/error"; then fail "missing automatic failure"; fi
grep -q 'startup-failed .*action=reapply-auto-ndm ' "$T/service.log" || fail "wrong NDM action"
wait_for '^5$' "$T/delays"
sh "$init" engine-stop
rm "$T/fw-fail"
touch "$T/go.5"
wait_for dispatched "$T/retried"
test ! -f "$T/dp" && test ! -f "$T/ct" || fail "timer undid engine-stop"
echo '#97 failed automatic restart retains a cancellable engine-only retry: PASS'
echo 'S99 cold start retry and cancellation: PASS'
