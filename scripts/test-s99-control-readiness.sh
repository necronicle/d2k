#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Queue binding precedes the control socket in d2kd. The service must wait for both.
# shellcheck disable=SC1091,SC2034,SC2329 # generated source function and fixture inputs
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
server=
cleanup() {
    [ -z "$server" ] || kill "$server" 2>/dev/null || :
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }

command awk '/^spawn_datapath\(\) \{/ {p=1} p {print} p && /^\}/ {exit}' \
    "$ROOT/files/S99d2k" > "$TMP/spawn_datapath.sh"
[ -s "$TMP/spawn_datapath.sh" ] || fail 'spawn_datapath function missing'
# shellcheck disable=SC1090
. "$TMP/spawn_datapath.sh"

RUN=$TMP/run; LOG=$TMP/log; STATE_DIR=$TMP/state; RUNTIME_DIR=$TMP/runtime
mkdir -p "$RUN" "$LOG" "$STATE_DIR" "$RUNTIME_DIR"
DP_PID=$RUN/d2kd.pid; SOCK=$RUN/d2kd.sock; DPBIN=$TMP/d2kd
MODE=apply; QUEUE_NUM=2000; MARK=45; PROBE_MARK=46; FLOWS=2048
D2K_RECORD_SHIFT=0; D2K_PREFLIGHT=0; D2K_PREFLIGHT_V6=0
TCP_WATCH=0; LATE_WATCH=0; EXP_CONTROL=0; STATS_SEC=900
D2K_WAIT_TICKS=1
policy_args() { :; }
spawn_daemon() { :; }
pid_stamp() { :; }
running() { return 1; }
# Simulate a queue already bound before d2kd finishes starting its socket.
awk() { printf '%s\n' 1; }
wait_tenth() { sleep 0.1; }

check_controller() (
    command awk '/^spawn_controller\(\) \{/ {p=1} p {print} p && /^\}/ {exit}' \
        "$ROOT/files/S99d2k" > "$TMP/spawn_controller.sh"
    # shellcheck disable=SC1090
    . "$TMP/spawn_controller.sh"
    CT_PID=$RUN/d2kc.pid; BIN=$TMP/d2kc; DIR=$TMP; LIVE=$TMP/live; MEASURE_MARK=47
    wait_running() { :; }
    spawn_daemon() { printf '%s\n' "$@" > "$TMP/args"; }
    wait_tenth() { :; }
    D2K_WAIT_TICKS=50
    RSH_CONN_BIT=0x10000000
    unset SYNTHESIS_ONLY SYNTHESIS_RECORD SYNTHESIS_HTTPS SHADOW NEWCHAIN
    unset D2K_SYNTHESIS_HTTPS

    D2K_RECORD_SHIFT=1
    rc=0
    spawn_datapath || rc=$?
    [ "$rc" = 2 ] || fail 'datapath readiness stub must time out without a socket'
    grep -qx -- --record-shift-bit "$TMP/args" || fail 'apply datapath missing record shift'
    grep -qx -- --udp-reverse-hook "$TMP/args" || fail 'default UDP hook missing'
    if grep -q -- --late- "$TMP/args"; then fail 'late watch enabled while off'; fi
    FW_BACKEND=iptables LATE_WATCH=1
    spawn_datapath || [ "$?" = 2 ] || fail 'default late watch'
    grep -qx -- --late-rules "$TMP/args" || fail 'default fallback missing'
    LATE_BACKEND=rules UDP_REVERSE_HOOK=0 spawn_datapath || [ "$?" = 2 ] || fail 'diagnostic launch'
    grep -A1 -x -- --late-backend "$TMP/args" | grep -qx rules || fail 'forced rules missing'
    if grep -Eq -- '--udp-reverse-hook|--late-rules' "$TMP/args"; then fail 'unwanted diagnostic flags'; fi
    LATE_WATCH=0
    spawn_controller || fail 'controller did not start in apply mode'
    grep -qx -- --synthesis-record "$TMP/args" || fail 'apply controller missing integral record synthesis'

    D2K_RECORD_SHIFT=0 spawn_controller || fail 'controller did not start with record shift off'
    if grep -qx -- --synthesis-record "$TMP/args"; then fail 'controller enabled record synthesis without record shift'; fi

    MODE=observe
    rc=0
    spawn_datapath || rc=$?
    [ "$rc" = 2 ] || fail 'observe datapath readiness stub must time out without a socket'
    if grep -qx -- --record-shift-bit "$TMP/args"; then fail 'observe datapath enabled record shift'; fi
    spawn_controller || fail 'controller did not start in observe mode'
    if grep -qx -- --synthesis-record "$TMP/args"; then fail 'controller enabled record synthesis in observe mode'; fi

    # Old owner opt-in/opt-out values cannot change the integral mode.
    MODE=apply D2K_RECORD_SHIFT=1 SYNTHESIS_RECORD=0 SYNTHESIS_HTTPS=1 \
        D2K_SYNTHESIS_HTTPS=1 spawn_controller || fail 'controller did not start with lingering owner flags'
    grep -qx -- --synthesis-record "$TMP/args" || fail 'owner opt-out changed the integral record mode'
    if grep -qx -- --synthesis-https "$TMP/args"; then fail 'controller started the optional HTTPS mode'; fi
    echo 'S99 controller and datapath record mode: PASS'
)

check_controller || exit 1
[ "${1:-}" != --controller-only ] || exit 0

python3 - "$SOCK" <<'PY' &
import socket, sys, time
time.sleep(0.3)
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind(sys.argv[1])
    listener.listen(1)
    time.sleep(2)
PY
server=$!
spawn_datapath || fail 'datapath did not become ready'
[ -S "$SOCK" ] || fail 'queue binding was mistaken for control readiness'
# Cold boot: a verified child needs six seconds to open its socket.
# Advance a synthetic clock so this adds no real delay.
mv "$SOCK" "$SOCK.pending"
D2K_WAIT_TICKS=10
i=0
running() { [ "$1" = "$DP_PID" ]; }
wait_tenth() { if [ "$i" -eq 50 ]; then mv "$SOCK.pending" "$SOCK"; fi; }
spawn_datapath || fail 'live datapath stopped after five seconds during boot'
[ "$i" -eq 60 ] || fail 'delayed readiness was not observed'
wait "$server"
server=
rm -f "$SOCK"

# A bound queue without a socket must time out rather than launch d2kc.
D2K_WAIT_TICKS=10
wait_tenth() { :; }
if spawn_datapath; then fail 'missing control socket was accepted'; fi
[ "$i" -le 300 ] || fail 'startup wait must stay bounded'
echo 'S99 control socket readiness: PASS'
