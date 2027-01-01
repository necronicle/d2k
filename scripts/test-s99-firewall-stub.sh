#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.0 AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# shellcheck disable=SC2016,SC2094 # dynamic shell fixtures or runtime config
# Unit-level check of files/S99d2k firewall bookkeeping with a stateful
# iptables/ip6tables double: IPv4-only start when ip6tables mangle is
# unusable (I4), and removal of leftover d2k-rst: RST-drop rules on stop.
# No Docker, no root, no netfilter: the real-iptables check stays
# scripts/check_firewall.sh (Docker). The double stores rules verbatim
# (minus "-m tcp" and quotes, as iptables -S normalises them) and matches
# -C/-D exactly, which is what these functions rely on.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
S99=$ROOT/files/S99d2k
TMP=$(mktemp -d)
SLEEPER=
HU_OTHER=
cleanup() {
    [ -z "$SLEEPER" ] || kill "$SLEEPER" 2>/dev/null || true
    [ -z "$HU_OTHER" ] || kill "$HU_OTHER" 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "PASS: $*"; }

mkdir -p "$TMP/bin" "$TMP/fw" "$TMP/run" "$TMP/proc"
cat > "$TMP/bin/iptables" <<'EOF'
#!/bin/sh
# Stateful double: $FW_STATE/<tool>/<table>/<chain> holds one rule per line.
tool=$(basename "$0")
table=filter
op= chain=
spec=
wait_lock=0
while [ $# -gt 0 ]; do
    case "$1" in
        -w) wait_lock=1; shift ;;
        -n) shift ;;
        -t) table=$2; shift 2 ;;
        -N|-A|-I|-C|-D|-F|-X|-L) op=$1; chain=${2:-}; shift; [ $# -gt 0 ] && shift; break ;;
        -S) op=-S; chain=${2:-}; break ;;
        -m) # capability probe: `iptables -m u32|connmark --help`; STUB_NO_U32=1 /
            # STUB_NO_CONNMARK=1 — расширения нет
            case "$2" in
                u32) [ "${STUB_NO_U32:-0}" = 1 ] && exit 2 || exit 0 ;;
                connmark) [ "${STUB_NO_CONNMARK:-0}" = 1 ] && exit 2 || exit 0 ;;
                *) echo "stub: unexpected $1 $2" >&2; exit 2 ;;
            esac ;;
        *) echo "stub: unexpected $1" >&2; exit 2 ;;
    esac
done
[ $# -eq 0 ] || spec=$(printf '%s ' "$@" | sed -e 's/ $//' -e 's/-m tcp //' -e 's/"//g')
# Чужой процесс держит блокировку xtables: настоящий iptables 1.4.21 без -w
# отвечает сразу кодом 4, с -w ждёт её (поле 15.10.2026, Keenetic).
if [ "${STUB_XTABLES_BUSY:-0}" = 1 ] && [ "$wait_lock" = 0 ]; then
    echo "Another app is currently holding the xtables lock. Perhaps you want to use the -w option?" >&2
    exit 4
fi
if [ "$tool" = ip6tables ] && [ "$table" = mangle ] && [ "${STUB_V6_MANGLE_BROKEN:-0}" = 1 ]; then
    echo "ip6tables v1.4.21: can't initialize ip6tables table \`mangle': Table does not exist" >&2
    exit 3
fi
case " $spec " in *" ${STUB_FAIL_MATCH:-@none@} "*) [ "$tool" = "${STUB_FAIL_TOOL:-ip6tables}" ] && [ "$op" = -A ] && exit 1;; esac
# #106. Справку даёт библиотека iptables даже до регистрации матча в ядре.
if [ "${STUB_COLD_U32:-0}" = 1 ] && [ "$op" = -A ]; then
    case " $spec " in
        *" -m u32 "*)
            family=ip; [ "$tool" != ip6tables ] || family=ip6
            grep -qx u32 "$FW_STATE/../proc/net/${family}_tables_matches" 2>/dev/null || exit 1 ;;
    esac
fi
if [ "$tool:$table" = iptables:nat ] && [ -f "$FW_STATE/nat-fail-once" ]; then
    case "$op" in -A|-I) rm -f "$FW_STATE/nat-fail-once"; exit 4 ;; esac
fi
if [ "$tool:$table:${STUB_NAT_WRITE_FAIL:-0}" = iptables:nat:1 ]; then
    case "$op" in -A|-I) exit 4 ;; esac
fi
if [ "$tool:$table:$op:${STUB_MANGLE_UNREADABLE:-0}" = iptables:mangle:-S:1 ]; then exit 4; fi
dir=$FW_STATE/$tool/$table
mkdir -p "$dir"
for builtin in PREROUTING INPUT FORWARD OUTPUT POSTROUTING; do [ -e "$dir/$builtin" ] || : > "$dir/$builtin"; done
f=$dir/$chain
case "$op" in
    -N) [ ! -e "$f" ] || exit 1; : > "$f"; : > "$f.user" ;;
    -A) [ -e "$f" ] || exit 1; printf '%s\n' "$spec" >> "$f" ;;
    -I) [ -e "$f" ] || exit 1
        # «-I цепочка 1 …»: номер — позиция, не часть правила (как у iptables -S).
        pos=1
        case "$spec" in [0-9]*' '*) pos=${spec%% *}; spec=${spec#* } ;; esac
        awk -v n="$pos" -v rule="$spec" 'NR==n {print rule} {print} END {if (NR<n) print rule}' "$f" > "$f.new"
        mv "$f.new" "$f" ;;
    -C) [ -e "$f" ] && grep -qxF -- "$spec" "$f" ;;
    -D) [ -e "$f" ] && grep -qxF -- "$spec" "$f" || exit 1
        awk -v s="$spec" '!d && $0==s {d=1; next} {print}' "$f" > "$f.new"; mv "$f.new" "$f" ;;
    -F) [ -e "$f" ] || exit 1; : > "$f" ;;
    -X) [ -e "$f.user" ] && [ ! -s "$f" ] || exit 1; rm -f "$f" "$f.user" ;;
    -L) [ -e "$f" ] ;;
    -S) if [ -n "$chain" ]; then
            [ -e "$f" ] || exit 1; sed "s/^/-A $chain /" "$f"
        else
            for c in "$dir"/*; do case "$c" in *.user|*.new) continue;; esac
                n=$(basename "$c"); [ -e "$c.user" ] && echo "-N $n"; sed "s/^/-A $n /" "$c"; done
        fi ;;
esac
EOF
chmod +x "$TMP/bin/iptables"
ln -s iptables "$TMP/bin/ip6tables"

# shellcheck disable=SC2016  # literal text searched for in S99d2k
CASE_LINE=$(grep -n '^case "$1" in' "$S99" | head -1 | cut -d: -f1)
[ -n "$CASE_LINE" ] || fail "S99d2k layout changed: no 'case \"\$1\" in'"
head -n "$((CASE_LINE - 1))" "$S99" > "$TMP/s99funcs.sh"

# Runs a snippet with the S99d2k functions, the doubles first on PATH and
# runtime paths inside the sandbox.
s99() {
    # shellcheck disable=SC2016  # expanded by the inner shell
    env FW_STATE="$TMP/fw" "$@" sh -c '
        . "$1/s99funcs.sh"
        PATH="$1/bin:$PATH"
        STATE_DIR=$1/state; RUN=$1/run; RUNTIME_DIR=$RUN; SERVICE_LOG=$RUN/test-service.log; FW_V4ONLY=$RUN/fw-ipv4-only; FW_V6_REBUILDING=$RUN/fw-ipv6-rebuilding; FW_LOCK=$1/fw.lock; PROC_DIR=$1/proc
        USER_RULES=$STATE_DIR/user-rules
        ENGINE_WANT=$RUN/engine.want; RECOVER_STATE=$RUN/recover.state
        MODE=observe
        # Most fixtures exercise an explicitly enabled candidate. The default
        # assertion below opts out of this test-only setting.
        [ "${D2K_RECORD_FIXTURE:-1}" != 1 ] || D2K_RECORD_SHIFT=1
        # preflight по умолчанию ВЫКЛЮЧЕН (указание владельца 06.12.2026);
        # стенд включает его явно, потому что проверяет именно его правила.
        [ "${D2K_PREFLIGHT_FIXTURE:-1}" != 1 ] || D2K_PREFLIGHT=1
        shift; eval "$1"' sh "$TMP" "$S99_SNIPPET"
}
rules() { FW_STATE="$TMP/fw" "$TMP/bin/$1" -t "$2" -S 2>/dev/null; }

# Exercise startup up to the actual daemon arguments. A missing policy must
# not abort the restart, even with optional packet watches explicitly on.
policy_start='
    RUN=$RUN/policy; DIR=$RUN; LOG=$RUN; SOCK=$RUN/policy.sock; DP_PID=$RUN/policy.pid
    MODE=apply; DPBIN=/bin/sh; BIN=/bin/sh; FW_BACKEND=iptables
    OPENWRT_RELEASE=$RUN/no-openwrt; KEENETIC_POLICY=Policy7
    TCP_WATCH=1; LATE_WATCH=1; D2K_PREFLIGHT=1
    ndmc() {
        case "$POLICY_FIXTURE" in
            removed) return 0 ;;
            transient) if [ ! -e "$RUN/read-$KEENETIC_POLICY_EXCLUDE" ]; then
                : > "$RUN/read-$KEENETIC_POLICY_EXCLUDE"; return 1
            fi ;;
        esac
        printf "%s\n" "policy, name = Policy7:" "  mark: aa"
    }
    say() { :; }; running() { return 1; }; start_log_maintenance() { :; }
    engine_stop() { :; }; load_modules() { :; }; preflight_ipv6_available() { return 1; }
    spawn_daemon() {
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --only-mark|--except-mark) echo "$1 $2" ;;
                --preflight|--watch-release-bit|--late-watch-mark) echo "$1" ;;
            esac
            shift
        done
        exit 0
    }
    start_engine'
for exclude in 0 1; do
    for fixture in removed transient; do
        keys=$(S99_SNIPPET="$policy_start" s99 KEENETIC_POLICY_EXCLUDE="$exclude" POLICY_FIXTURE="$fixture") ||
            fail "unavailable policy blocked startup ($fixture, exclude=$exclude)"
        [ "$keys" = "--only-mark none" ] || fail "unsafe unavailable policy: $keys"
    done
    keys=$(S99_SNIPPET="$policy_start" s99 KEENETIC_POLICY_EXCLUDE="$exclude" POLICY_FIXTURE=present) ||
        fail "available policy blocked startup"
    opt=--only-mark
    [ "$exclude" = 0 ] || opt=--except-mark
    printf '%s\n' "$keys" | grep -qxF -- "$opt 0xaa/0xffffffff" || fail "policy not restored: $keys"
done
ok "missing Keenetic policy: start without clients, restore selection at next start"

# The panel can outlive several engine restarts and edits to the config.
S99_SNIPPET='
    export KEENETIC_POLICY=Policy7 KEENETIC_POLICY_MARK=aa KEENETIC_POLICY_EXCLUDE=1
    PANELBIN=/bin/sh; start_log_maintenance() { :; }
    spawn_daemon() { sh -c "test -z \"\$KEENETIC_POLICY\$KEENETIC_POLICY_MARK\$KEENETIC_POLICY_EXCLUDE\""; }
    start_panel && [ "$KEENETIC_POLICY_MARK" = aa ]' s99 ||
    fail "panel carries an exported policy into future service restarts"

# The field sample must distinguish a failed listing from missing rules.
check_sample() (
    family=$1 expected=$2 prefix=$3; shift 3
    rc=0
    line=$(env FW_STATE="$TMP/fw" PATH="$TMP/bin:$PATH" "$@" \
        sh "$ROOT/scripts/check-keenetic-mangle.sh" "$family" 2>"$TMP/sample.err") || rc=$?
    case "$rc $line " in
        "$expected $family $prefix "*) ;;
        *) fail "$family sample expected $expected ($prefix), got $rc ($line)" ;;
    esac
)

# BusyBox on Entware can reject fractional sleep. Preserve the same elapsed
# startup budget and remember the supported interval within this command.
S99_SNIPPET='
    one_second_sleeps=0; fractional_attempts=0
    sleep() {
        case "$1" in
            0.1) fractional_attempts=$((fractional_attempts + 1)); return 1 ;;
            1) one_second_sleeps=$((one_second_sleeps + 1)); return 0 ;;
            *) return 2 ;;
        esac
    }
    running() { return 1; }
    pid_by_comm() { return 1; }
    if wait_running "$RUN/missing.pid" d2kc; then exit 1; fi
    [ "$one_second_sleeps" -eq 3 ] && [ "$fractional_attempts" -eq 1 ]
' s99 || fail "integer-only sleep must preserve the three-second startup budget"
ok "BusyBox integer-only sleep preserves the elapsed startup budget"

# On PPPoE an NFQUEUE verdict skips later rules in the mangle table.
mss_rule() {
    tool=$1; action=$2; shift 2
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle "$action" FORWARD "$@" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}
mss_rule ip6tables -A
# Task7: produce real rule output, then run packet fixtures through both backends.
S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0; fw_up && fw_installed; nft_ruleset > "$RUN/nft.rules"' s99 >/dev/null 2>&1 || fail "preflight rules install"
sed -n '2p' "$TMP/fw/ip6tables/mangle/FORWARD" | grep -qxF -- '-j D2K_IN' || fail "IPv6 SYN-ACK bypasses TCPMSS"
mss_rule ip6tables -D
cp "$TMP/run/nft.rules" "$TMP/fw/nft.rules"
python3 "$ROOT/scripts/test-preflight-firewall.py" "$TMP/fw" || fail "preflight packet contracts"
# WAN DHCP renewal on Keenetic: NDM has already removed every IPv4
# mangle chain while both D2K processes, IPv6 and NAT are still live.
cat > "$TMP/bin/iptables-restore" <<'RESTORE'
#!/bin/sh
set -eu
tool=${0##*/}; tool=${tool%-restore}
[ "$1" = --noflush ]
read -r table; [ "$table" = '*mangle' ]
while read -r op chain pos jump target; do
    [ "$op" != COMMIT ] || exit 0
    case "$op" in
        -N) "$tool" -t mangle -N "$chain"; continue ;;
        -A) echo "$chain" >> "$FW_STATE/batch-$tool"
            "$tool" -t mangle -A "$chain" "$pos" "$jump" $target; continue ;;
    esac
    if [ "$chain" = D2K_PFCLR ]; then
        [ "${STUB_CLEAR_FAIL:-0}" != 1 ] || exit 4
        case "$op" in
            -I) "$tool" -t mangle -I "$chain" "$pos" "$jump" $target ;;
            *) exit 1 ;;
        esac
        continue
    fi
    if [ "$chain" = POSTROUTING ] && [ -f "$FW_STATE/attach-fail-once" ]; then
        rm -f "$FW_STATE/attach-fail-once"
        exit 4
    fi
    if [ "$op" = -I ] && [ "$pos" = 1 ] && [ "$jump" = -p ]; then
        echo "$chain" >> "$FW_STATE/dns-hooks-$tool"
        "$tool" -t mangle -I "$chain" 1 -p $target
        continue
    fi
    [ "$op" = -I ] && [ "$jump" = -j ]
    "$tool" -t mangle -I "$chain" "$pos" -j "$target"
done
exit 1
RESTORE
chmod +x "$TMP/bin/iptables-restore"
ln -s iptables-restore "$TMP/bin/ip6tables-restore"
rules iptables nat > "$TMP/old-nat"
rules ip6tables mangle > "$TMP/old-ip6"
mkdir -p "$TMP/state"
renew_family_until=$(($(date +%s)+600))
printf '%s\n' "$renew_family_until 4 192.0.2.2 ru.numista.com" > "$TMP/state/ipv4-fallback"
S99_SNIPPET='dns_family_sync_unlocked' s99 || fail "renewal family lease install"
for cycle in 1 2; do
    mv "$TMP/fw/iptables/mangle" "$TMP/reset-$cycle"
    [ "$cycle" != 1 ] || : > "$TMP/fw/attach-fail-once"
    if [ "$cycle" = 2 ]; then
        mss_rule iptables -A -i ppp0
        mss_rule iptables -A -o ppp0
        # The datapath may already have recreated its dynamic chains.
        FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -N D2K_LATE_OUT
        FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -A D2K_LATE_OUT -j RETURN
        : > "$TMP/fw/iptables/nat/POSTROUTING"
        : > "$TMP/fw/nat-fail-once"
    fi
    S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
        RUNTIME_DIR=$RUN; CONF=$RUN/test-config; : > "$CONF"; sha256sum < "$CONF" > "$RUN/fw-config.sha256";
        mkdir -p "$STATE_DIR"; : > "$RUN/preflight-active";
        echo "iptables -A D2K_OUT -m comment --comment keep-owner -j RETURN" > "$USER_RULES";
        running() { return 0; }; engine_stop() { return 1; }; svc_log() { :; };
        dns_excl_sync_unlocked() { iptables -t mangle -I D2K_OUT 1 -d 192.0.2.53 -j RETURN; };
        (n=0; while [ ! -d "$RUN/d2kd.health.fw4" ] && [ "$n" -lt 150 ]; do n=$((n+1)); sleep .1; done;
            [ -d "$RUN/d2kd.health.fw4" ] || exit 1;
            iptables -t mangle -C D2K_OUT -m comment --comment keep-owner -j RETURN &&
            iptables -t mangle -C D2K_OUT -d 192.0.2.53 -j RETURN &&
            ! iptables -t mangle -C POSTROUTING -j D2K_OUT &&
            rmdir "$RUN/d2kd.health.fw4") & peer=$!;
        reapply auto && wait "$peer" && fw_installed' s99 > "$TMP/renew.log" 2>&1 ||
        { cat "$TMP/renew.log"; fail "DHCP renewal restarted healthy processes or lost rules"; }
    if [ "$cycle" = 2 ]; then
        sed -n '3p' "$TMP/fw/iptables/mangle/FORWARD" | grep -qxF -- '-j D2K_IN' || fail "recovery bypasses TCPMSS"
        mss_rule iptables -D -i ppp0
        mss_rule iptables -D -o ppp0
        grep -qxF -- '-j RETURN' "$TMP/fw/iptables/mangle/D2K_LATE_OUT" || fail "lost live late rules"
    fi
    [ -s "$TMP/fw/batch-iptables" ] || fail "static rules were not restored in one batch"
    [ "$(cat "$TMP/fw/dns-hooks-iptables")" = "$(printf 'INPUT\nOUTPUT')" ] || fail "DNS hooks not committed with forwarding hooks"
    rm -f "$TMP/fw/batch-iptables" "$TMP/fw/dns-hooks-iptables"
    rules iptables nat | cmp -s - "$TMP/old-nat" || fail "duplicated surviving NAT rule"
    rules ip6tables mangle | cmp -s - "$TMP/old-ip6" || fail "changed surviving IPv6 rules"
    rules iptables mangle | grep -q -- '-A D2K_DNS_FAMILY -d 192.0.2.2 -p udp --sport 53 -j NFQUEUE' ||
        fail "renewal lost the verified family lease"
done
: > "$TMP/state/ipv4-fallback"
S99_SNIPPET='dns_family_sync_unlocked' s99 || fail "renewal family lease removal"
ok "two WAN renewals restore wiped IPv4 mangle and preserve both processes"
# A single missing preflight queue rule is a partial IPv4 mangle loss. On a
# small router the old preflight fallback restarted both daemons every minute.
# Restore exactly that static rule in its original position while the engine
# and the owner's rule stay live.
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -I D2K_OUT 1 -m comment --comment keep-owner -j RETURN
rules iptables mangle > "$TMP/healthy-partial-v4"
for chain in D2K_OUT D2K_IN; do
    direction=ORIGINAL; [ "$chain" != D2K_IN ] || direction=REPLY
    FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D "$chain" -p tcp -m conntrack --ctdir "$direction" \
        -m connmark --mark 0x08000000/0x08000000 -j NFQUEUE --queue-num 2000 --queue-bypass
    S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
        RUNTIME_DIR=$RUN; CONF=$RUN/test-config; : > "$CONF"; sha256sum < "$CONF" > "$RUN/fw-config.sha256";
        : > "$RUN/preflight-active";
        running() { return 0; }; engine_stop() { return 1; }; svc_log() { :; };
        reapply auto && fw_installed' s99 > "$TMP/partial.log" 2>&1 ||
        { cat "$TMP/partial.log"; fail "partial IPv4 preflight rule restarted the engine or stayed missing: $chain"; }
    rules iptables mangle | cmp -s - "$TMP/healthy-partial-v4" ||
        fail "partial IPv4 repair changed rule order or owner's rule: $chain"
done
ok "partial IPv4 preflight loss restores exact rule order without restarting daemons"
# Field report 99611: a NAT-only failure must not deliver TERM to either daemon.
nat_auto='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
    RUNTIME_DIR=$RUN; CONF=$RUN/test-config; running() { return 0; };
    engine_stop() { echo stopped >> "$RUN/unexpected-stop"; return 1; };
    svc_log() { :; }; reapply auto'
# 14 Dec: a missing CONNMARK was the first failed check in four NDM events.
clear=$TMP/fw/iptables/mangle/D2K_PFCLR
for loss in first empty simultaneous; do
    case "$loss" in
        first) sed '1d' "$clear" > "$clear.new"; mv "$clear.new" "$clear" ;;
        empty) : > "$clear" ;;
        simultaneous) : > "$clear"; : > "$TMP/fw/iptables/nat/POSTROUTING" ;;
    esac
    S99_SNIPPET="$nat_auto" s99 > "$TMP/clear.log" 2>&1 ||
        { cat "$TMP/clear.log"; fail "PFCLR $loss triggered restart or failed repair"; }
    S99_SNIPPET="$nat_auto" s99 || fail "repeat after PFCLR loss"
    rules iptables mangle | cmp -s - "$TMP/healthy-partial-v4" || fail "PFCLR order or owner changed"
    rules iptables nat | cmp -s - "$TMP/old-nat" || fail "NAT after PFCLR loss"
    rules ip6tables mangle | cmp -s - "$TMP/old-ip6" || fail "PFCLR repair touched IPv6"
done
: > "$clear"
if S99_SNIPPET="$nat_auto" s99 STUB_CLEAR_FAIL=1; then fail "ignored PFCLR write failure"; fi
[ ! -s "$TMP/run/unexpected-stop" ] || fail "PFCLR write failure stopped daemons"
S99_SNIPPET="$nat_auto" s99 || fail "retry of PFCLR repair"
ok "NDM PFCLR loss, combined NAT loss and write failure keep both daemons"
for loss in tcp both; do
    FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t nat -D POSTROUTING -p tcp -m mark --mark 0x31 -j MASQUERADE
    if [ "$loss" = both ]; then
        FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t nat -D POSTROUTING -p udp -m mark --mark 0x2d -j MASQUERADE
    fi
    S99_SNIPPET="$nat_auto" s99 >/dev/null 2>&1 || fail "NAT-only $loss recovery failed"
    S99_SNIPPET="$nat_auto" s99 >/dev/null 2>&1 || fail "repeat NAT notification failed"
    rules iptables nat | cmp -s - "$TMP/old-nat" || fail "NAT rules duplicated or reordered"
    rules iptables mangle | cmp -s - "$TMP/healthy-partial-v4" || fail "NAT repair changed IPv4 mangle"
    rules ip6tables mangle | cmp -s - "$TMP/old-ip6" || fail "NAT repair changed IPv6"
done
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t nat -D POSTROUTING -p udp -m mark --mark 0x2d -j MASQUERADE
if S99_SNIPPET="$nat_auto" s99 STUB_NAT_WRITE_FAIL=1 >/dev/null 2>&1; then fail "failed NAT write looked healthy"; fi
[ ! -f "$TMP/run/unexpected-stop" ] || fail "NAT failure stopped the engine"
S99_SNIPPET="$nat_auto" s99 >/dev/null 2>&1 || fail "later NAT repair failed"
ok "NDM NAT rewrite restores owned rules in place and retries write failure without restart"

# #97. Both failures used to return "defer" forever with no IPv4 path.
# Keep the real installation and verification functions in the restart double.
mixed_auto='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
    CONF=$RUN/test-config; : > "$RUN/preflight-active"; : > "$ENGINE_WANT";
    ENGINE_ACTION=reapply-auto; running() { return 0; }; engine_evidence() { :; };
    svc_log() { echo "$*" >> "$SERVICE_LOG"; };
    engine_stop() { :; };
    start_engine() {
        echo restart >> "$RUN/restarts"; STUB_NAT_WRITE_FAIL=0
        fw_up && fw_installed
    };
    sleep() { :; }; reapply auto'
for loss in unreadable mixed nat empty; do
    mv "$TMP/fw/iptables/mangle" "$TMP/reset97-$loss"
    case "$loss" in
        unreadable)
            if S99_SNIPPET="$mixed_auto" s99 STUB_MANGLE_UNREADABLE=1; then fail "unreadable mangle looks healthy"; fi
            [ ! -e "$TMP/run/restarts" ] || fail "a failed listing is not proof of wiped mangle"
            mv "$TMP/fw/iptables/mangle" "$TMP/unreadable97"
            mv "$TMP/reset97-$loss" "$TMP/fw/iptables/mangle"
            continue ;;
        mixed)
            FW_STATE="$TMP/fw" "$TMP/bin/ip6tables" -t mangle -D POSTROUTING -j D2K_OUT
            check_sample iptables 1 'state=missing rc=0 post=0'
            check_sample ip6tables 1 'state=missing rc=0 post=0' ;;
        nat) : > "$TMP/fw/iptables/nat/POSTROUTING" ;;
        empty)
            for chain in D2K_IN D2K_OUT; do
                FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -N "$chain"
            done ;;
    esac
    rm -f "$TMP/run/recover.state" "$TMP/run/restarts"
    : > "$TMP/run/test-service.log"
    fail_nat=0; [ "$loss" != nat ] || fail_nat=1
    S99_SNIPPET="$mixed_auto && fw_installed" s99 STUB_NAT_WRITE_FAIL="$fail_nat" >"$TMP/loss97.log" 2>&1 ||
        { cat "$TMP/loss97.log" "$TMP/run/test-service.log"; fail "wiped IPv4 left deferred ($loss)"; }
    S99_SNIPPET="$mixed_auto && fw_installed" s99 || fail "second successful notification ($loss)"
    [ "$(wc -l < "$TMP/run/restarts")" -eq 1 ] || fail "unbounded restarts ($loss)"
    [ ! -f "$TMP/run/recover.state" ] || fail "a successful repair penalized future daemon recovery"
    rules iptables mangle | grep -qFx -- '-A POSTROUTING -j D2K_OUT' || fail "missing outbound hook ($loss)"
    rules iptables nat | cmp -s - "$TMP/old-nat" || fail "lost or duplicated NAT ($loss)"
    rules iptables mangle | grep -qF -- '--comment keep-owner' || fail "saved owner rule lost ($loss)"
done
# Rolling back a partial installation must not replace the owner's saved
# exceptions with a snapshot from before user_rules_restore.
owner_rebuild='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
    stop_pidfile() { :; }; fw_up'
if S99_SNIPPET="$owner_rebuild" s99 STUB_NAT_WRITE_FAIL=1 >/dev/null 2>&1; then
    fail "startup with failed NAT reported success"
fi
S99_SNIPPET="$owner_rebuild && fw_installed" s99 || fail "startup after failed NAT"
rules iptables mangle | grep -qF -- '--comment keep-owner' || fail "rollback discarded the saved exception"
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D D2K_OUT -m comment --comment keep-owner -j RETURN
S99_SNIPPET="FW_AUTO_RESTART=1; $owner_rebuild && fw_installed" s99 || fail "rebuild after owner removal"
if rules iptables mangle | grep -qF -- '--comment keep-owner'; then fail "deleted exception resurrected"; fi
ok "#97 confirmed mangle loss with partial IPv6 or NAT failure recovers, unknown state never restarts"
# Numeric aliases of the reserved marks are conflicts too.
if S99_SNIPPET='D2K_PREFLIGHT=1; MARK=49; preflight_validate' s99 >/dev/null 2>&1; then fail "preflight numeric mark collision accepted"; fi
S99_SNIPPET='[ "$D2K_RECORD_SHIFT" = 1 ] && [ "$(tcp_window)" = "$TCP_RECORD_CONNBYTES" ]' s99 D2K_RECORD_FIXTURE=0 >/dev/null 2>&1 ||
    fail "ступень 4 включена по умолчанию (решение владельца 29.11): ожидается окно TCP_RECORD_CONNBYTES"
S99_SNIPPET='MODE=apply; D2K_RECORD_SHIFT=1; KEENETIC_POLICY=Policy7; policy_mark() { echo 10000042; };
    record_shift_validate && [ "$D2K_RECORD_SHIFT" = 0 ]' s99 >/dev/null 2>&1 ||
    fail "record-shift bit must not overlap routing policy mark"
S99_SNIPPET='MODE=apply; D2K_RECORD_SHIFT=1; KEENETIC_POLICY=Policy7; policy_mark() { echo 00000042; };
    record_shift_validate && [ "$D2K_RECORD_SHIFT" = 1 ]' s99 >/dev/null 2>&1 ||
    fail "unrelated policy must retain record-shift support"
S99_SNIPPET='MODE=apply; D2K_RECORD_SHIFT=1; FW_BACKEND=nft; record_shift_validate && [ "$D2K_RECORD_SHIFT" = 0 ]' s99 >/dev/null 2>&1 ||
    fail "nft must give an explicit record-shift refusal"
S99_SNIPPET='MODE=observe; record_shift_validate && [ "$(tcp_window)" = 0:8 ]' s99 D2K_RECORD_FIXTURE=0 ||
    fail "observe mode must use the ordinary queue window"
for tool in iptables ip6tables; do
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t raw -N D2K_RSH_PRE
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t raw -A PREROUTING -j D2K_RSH_PRE
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t raw -A D2K_RSH_PRE -p tcp -j NFQUEUE --queue-num 34768
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t raw -N FOREIGN_RAW
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t raw -A FOREIGN_RAW -j RETURN
done
S99_SNIPPET='record_reply_rules_down' s99 >/dev/null 2>&1 || fail "record reply raw cleanup"
for tool in iptables ip6tables; do
    if rules "$tool" raw | grep -q 'D2K_RSH_PRE'; then fail "$tool: record reply raw hook remains"; fi
    rules "$tool" raw | grep -qF -- '-A FOREIGN_RAW -j RETURN' || fail "$tool: foreign raw chain changed"
done
ok "record reply raw hooks removed without touching foreign raw rules"
S99_SNIPPET='D2K_PREFLIGHT=1; KEENETIC_POLICY=Policy7;
    policy_mark() { echo 08000042; };
    preflight_validate && [ "$D2K_PREFLIGHT" = 0 ] &&
    [ "$(policy_args 2>/dev/null)" = "--only-mark 0x08000042/0xffffffff" ]' s99 ||
    fail "policy mark collision must keep ordinary processing for the selected policy"
S99_SNIPPET='D2K_PREFLIGHT=1; KEENETIC_POLICY=Policy7;
    policy_mark() { echo 04000042; };
    preflight_validate && [ "$D2K_PREFLIGHT" = 1 ]' s99 ||
    fail "an unrelated policy mark with the release bit must keep preflight enabled"
S99_SNIPPET='D2K_PREFLIGHT=1; KEENETIC_POLICY=Policy7;
    policy_mark() { echo 04000032; };
    preflight_validate && [ "$D2K_PREFLIGHT" = 0 ]' s99 ||
    fail "a policy cannot use the exact preflight SYN release mark"

# Every new iptables rule participates in the existing installed contract.
for chain in D2K_OUT D2K_IN D2K_PFCLR; do
    cp "$TMP/fw/iptables/mangle/$chain" "$TMP/pf-chain"
    while IFS= read -r pf_rule; do
        case "$pf_rule" in *D2K_PFCLR*|*0x08000000*|*0x04000000*|*0x31*|*0x32*|*0x33*|'-j ACCEPT') ;; *) continue ;; esac
        awk -v r="$pf_rule" '$0!=r' "$TMP/pf-chain" > "$TMP/fw/iptables/mangle/$chain"
        if S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0; fw_installed' s99 >/dev/null 2>&1; then fail "missing preflight rule accepted: $chain $pf_rule"; fi
        cp "$TMP/pf-chain" "$TMP/fw/iptables/mangle/$chain"
    done < "$TMP/pf-chain"
done
ok "iptables preflight missing rules detected"
# Removing a clear jump changes no queue count, but must trigger repair.
# shellcheck disable=SC2016
S99_SNIPPET='D2K_PREFLIGHT=1; nft_ruleset > "$RUN/nft-good.rules";
    nft_has() { return 0; }; nft() { cat "$RUN/nft-listed.rules"; };
    cp "$RUN/nft-good.rules" "$RUN/nft-listed.rules";
    fw_nft_installed || exit 1;
    for needle in "jump pf_clear" "ct direction original ct mark" "ct direction reply ct mark" "ct mark set ct mark &" "meta mark.*33.*drop" "meta mark set 0x31" "tcp.*31.*masquerade"; do
        sed "/$needle/d" "$RUN/nft-good.rules" > "$RUN/nft-listed.rules";
        if fw_nft_installed; then echo "missing nft preflight rule accepted: $needle"; exit 1; fi;
    done' s99 || fail "nft preflight completeness"
ok "nft preflight missing rules detected"
# shellcheck disable=SC2016  # variables belong to the shell running S99
S99_SNIPPET='D2K_PREFLIGHT=1; FW_BACKEND=nft; mkdir -p "$PROC_DIR/net"; : > "$PROC_DIR/net/if_inet6";
    ip6tables() { printf "%s\n" "$IP6_NAT"; }
    nft() { printf "%s\n" "$NFT_RULES"; }
    IP6_NAT=; NFT_RULES="table inet fw4 {
        chain srcnat {
            meta nfproto ipv4 masquerade
        }
    }";
    preflight_ipv6_available || exit 1;
    D2K_PREFLIGHT_V6=1;
    preflight_family ip6tables || exit 1;
    nft_ruleset > "$RUN/nft-routed.rules";
    grep -qE "^[[:space:]]+meta l4proto tcp ct direction reply ct mark .* queue " "$RUN/nft-routed.rules" || exit 1;
    grep -q "meta nfproto ipv4 meta l4proto tcp meta mark 0x31 masquerade" "$RUN/nft-routed.rules" || exit 1;
    if grep -qE "^[[:space:]]*meta (nfproto ipv6 meta )?l4proto tcp meta mark 0x31 masquerade" "$RUN/nft-routed.rules"; then exit 1; fi;
    IP6_NAT="-A POSTROUTING -s fd00::/64 -o eth0 -j MASQUERADE";
    preflight_ipv6_available || exit 1;
    IP6_NAT="-A POSTROUTING -s fd00::/64 -o eth0 -j SNAT --to-source fd01::1";
    preflight_ipv6_available || exit 1;
    IP6_NAT="-A POSTROUTING -s fd00::/64 -o eth0 -j NETMAP --to fd01::/64";
    preflight_ipv6_available || exit 1;
    IP6_NAT="-A POSTROUTING -s fd00::/64 -p tcp -j SNAT --to-source [fd01::1]:41500-41531";
    if preflight_ipv6_available; then exit 1; fi;
    IP6_NAT="-A POSTROUTING -p tcp -j MASQUERADE --to-ports 41500-41531";
    if preflight_ipv6_available; then exit 1; fi;
    IP6_NAT=; NFT_RULES="table inet fw4 {
        chain srcnat {
            oifname eth0 masquerade
        }
    }";
    preflight_ipv6_available || exit 1;
    NFT_RULES="table ip6 native {
        chain post {
            snat ip6 prefix to ip6 saddr map { fd00::/64 : fd01::/64 }
        }
    }";
    if preflight_ipv6_available; then exit 1; fi;
    NFT_RULES="table ip6 native {
        chain post {
            masquerade to :41500-41531
        }
    }";
    if preflight_ipv6_available; then exit 1; fi;
    rm -f "$PROC_DIR/net/if_inet6"' s99 || fail "IPv6 preflight NAT selection"
ok "IPv6 preflight: routed path, native source NAT and NETMAP; forced port translation excluded"
S99_SNIPPET='D2K_PREFLIGHT=0; fw_down' s99 >/dev/null 2>&1 || fail "preflight stop"
if rules iptables mangle | grep -qE 'D2K_PF|0x(08000000|04000000|31|32|33)'; then fail "preflight_rules_removed_on_stop"; fi
if rules iptables nat | grep -q '0x31'; then fail "preflight NAT remains after stop"; fi
ok "preflight_rules_removed_on_stop"
S99_SNIPPET='D2K_PREFLIGHT=0; MODE=apply; fw_up && fw_installed; nft_ruleset > "$RUN/nft-off.rules"' s99 >/dev/null 2>&1 || fail "preflight off install"
if { rules iptables mangle; rules iptables nat; cat "$TMP/run/nft-off.rules"; } | grep -qE 'D2K_PF|0x(08000000|04000000|31|32|33)|pf_clear'; then fail "preflight_off_no_rules"; fi
ok "preflight_off_no_rules"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1 || fail "preflight off stop"
# nft lifecycle is exercised only through a table-file double, never host nft.
# shellcheck disable=SC2016
S99_SNIPPET='FW_BACKEND=nft; D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
    nft() { case "$1" in
        list) [ -s "$RUN/nft-table" ] && cat "$RUN/nft-table" ;;
        -f) cp "$2" "$RUN/nft-table" ;;
        delete) rm -f "$RUN/nft-table" ;;
        *) return 2 ;;
    esac; };
    fw_up && fw_installed || exit 1;
    [ ! -e "$RUN/record-shift-active" ] || exit 2;
    D2K_PREFLIGHT=0; fw_down || exit 1;
    [ ! -e "$RUN/nft-table" ]' s99 D2K_RECORD_FIXTURE=0 >/dev/null 2>&1 || fail "nft lifecycle or unexpected record-shift marker"
ok "nft preflight_rules_removed_on_stop"
[ "${TASK07_ONLY:-0}" != 1 ] || exit 0

# PREFLIGHT ВКЛЮЧЁН ПО УМОЛЧАНИЮ (указание владельца 06.12.2026): без всякой
# настройки правила и цепочка ставятся, а командой off снимаются.
D2K_PREFLIGHT_FIXTURE=0 S99_SNIPPET='MODE=apply; [ "$D2K_PREFLIGHT" = 1 ] || exit 1; fw_up && fw_installed' \
    s99 >/dev/null 2>&1 || fail "preflight не включён по умолчанию"
ok "preflight по умолчанию включён"

# A new service invocation must resolve auto modes before checking rules.
S99_SNIPPET='MODE=apply; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "initial auto rules"
for tool in iptables ip6tables; do
    for chain in D2K_OUT D2K_IN; do
        for match in 'connmark --mark 0x40000000' '-m u32' '-j D2K_LATE_'; do
            rule_file=$TMP/fw/$tool/mangle/$chain
            cp "$rule_file" "$TMP/saved-rule-chain"
            awk -v s="$match" 'index($0,s)==0' "$rule_file" > "$rule_file.new"
            mv "$rule_file.new" "$rule_file"
            if S99_SNIPPET='MODE=apply; fw_installed' s99 >/dev/null 2>&1; then
                fail "missing $tool $chain $match accepted as complete"
            fi
            cp "$TMP/saved-rule-chain" "$rule_file"
            S99_SNIPPET='MODE=apply; fw_installed' s99 >/dev/null 2>&1 || fail "restored rules rejected"
        done
    done
done
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
ok "late delivery and STUN rules checked in both directions and families"

# --- ЖИВОСТЬ ПОСЛЕ ЗАПУСКА: PID-ФАЙЛ НЕ ЕДИНСТВЕННЫЙ СВИДЕТЕЛЬ -------------
# Поле 13.10.2026, OpenWrt 25.12 (mipsel): служба объявила «контроллер
# завершился сразу после запуска», а журнал контроллера говорит «запущен,
# сокет …» и следом «останавливаюсь» — остановили его мы. Проверялся один раз
# pid-файл чужого start-stop-daemon. Живой процесс обязан быть признан живым.
mkdir -p "$TMP/proc/4242"
echo d2kc > "$TMP/proc/4242/comm"
echo "4242 (d2kc) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0" > "$TMP/proc/4242/stat"
echo 99999 > "$TMP/run/d2kc.pid"   # номер мёртвого процесса
# shellcheck disable=SC2016  # $RUN раскрывает ВНУТРЕННЯЯ оболочка, не эта
S99_SNIPPET='wait_running "$RUN/d2kc.pid" d2kc' s99 >/dev/null 2>&1 \
    || fail "живой процесс по имени не признан живым"
[ "$(cat "$TMP/run/d2kc.pid")" = "4242" ] \
    || fail "pid-файл не поправлен на живой номер: $(cat "$TMP/run/d2kc.pid")"
# Процесса нет вовсе — отказ, а не выдумка.
rm -rf "$TMP/proc/4242"
echo 99999 > "$TMP/run/d2kc.pid"
# shellcheck disable=SC2016  # то же: раскрытие во внутренней оболочке
if S99_SNIPPET='wait_running "$RUN/d2kc.pid" d2kc' s99 >/dev/null 2>&1; then
    fail "wait_running признал живым то, чего нет"
fi
ok "живой процесс признаётся живым даже с негодным pid-файлом"

# --- ПРИЧИНА ОТКАЗА ЗАПУСКА — ИЗ ЖУРНАЛА УПАВШЕГО ---------------------------
# Поле 13.10.2026: у пользователя служба сказала «контроллер завершился сразу
# после запуска» и замолчала, хотя причина лежала в его же журнале строкой
# ниже. Диагноз пришлось воспроизводить под QEMU вместо того, чтобы прочитать.
mkdir -p "$TMP/log"
printf 'd2kc: каталога нет — начинаю с пустого\nd2kc: связь с датапатом: No such file or directory\n' \
    > "$TMP/log/d2kc.log"
out=$(S99_SNIPPET='die_with_log "контроллер завершился сразу после запуска" "'"$TMP"'/log/d2kc.log"' \
    s99 2>&1) && fail "die_with_log вернул успех"
printf '%s\n' "$out" | grep -q 'контроллер завершился сразу после запуска' \
    || fail "die_with_log не назвал сам отказ: $out"
printf '%s\n' "$out" | grep -q 'связь с датапатом' \
    || fail "die_with_log не показал причину из журнала: $out"
: > "$TMP/log/empty.log"
out=$(S99_SNIPPET='die_with_log "движок не встал" "'"$TMP"'/log/empty.log"' s99 2>&1) \
    && fail "die_with_log на пустом журнале вернул успех"
printf '%s\n' "$out" | grep -q 'журнал .* пуст' \
    || fail "пустой журнал не назван пустым: $out"
ok "отказ запуска печатает причину из журнала упавшего"

# --- I4: ip6tables mangle unusable → IPv4-only, with a clear warning --------
S99_SNIPPET='fw_up && fw_installed' s99 || fail "baseline fw_up failed"
rules ip6tables mangle | grep -q -- '-N D2K_OUT' || fail "baseline did not set up IPv6"
[ -z "$(rules iptables mangle | grep -- '-A D2K_DNS_FAMILY .*NFQUEUE' || :)" ] ||
    fail "ordinary DNS entered NFQUEUE before a verified fallback"
mkdir -p "$TMP/state"
family_until=$(($(date +%s)+600))
printf '%s\n' "$family_until 4 192.0.2.2 ru.numista.com" \
    "$family_until 6 2001:db8::2 ru.numista.com" > "$TMP/state/ipv4-fallback"
S99_SNIPPET='dns_family_sync_unlocked && fw_installed' s99 || fail "family DNS rule sync"
rules iptables mangle | grep -q -- '-A D2K_DNS_FAMILY -d 192.0.2.2 -p udp --sport 53 -j NFQUEUE' ||
    fail "verified IPv4 DNS client not queued"
rules iptables mangle | grep -q -- '-A D2K_DNS_FAMILY -s 192.0.2.2 -p udp --dport 53 -j NFQUEUE' ||
    fail "verified IPv4 DNS request not queued"
rules ip6tables mangle | grep -q -- '-A D2K_DNS_FAMILY -d 2001:db8::2 -p udp --sport 53 -j NFQUEUE' ||
    fail "verified IPv6 DNS client not queued"
rules ip6tables mangle | grep -q -- '-A D2K_DNS_FAMILY -s 2001:db8::2 -p udp --dport 53 -j NFQUEUE' ||
    fail "verified IPv6 DNS request not queued"
rm -f "$TMP/state/ipv4-fallback"
S99_SNIPPET='dns_family_sync_unlocked && fw_installed' s99 || fail "family DNS rule revocation"
[ -z "$(rules iptables mangle | grep -- '-A D2K_DNS_FAMILY .*NFQUEUE' || :)" ] ||
    fail "expired/removed family DNS rule remained in NFQUEUE"
ok "DNS family queue is scoped to verified clients and removed with the lease"
[ ! -e "$TMP/run/fw-ipv4-only" ] || fail "IPv4-only marker without a reason"
S99_SNIPPET='fw_down' s99
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"

out=$(S99_SNIPPET='fw_up && fw_installed && echo INSTALLED' s99 STUB_V6_MANGLE_BROKEN=1 2>&1) \
    || { echo "$out" >&2; fail "fw_up refused to start without ip6tables mangle"; }
printf '%s\n' "$out" | grep -q 'только по IPv4' || fail "no clear IPv4-only warning: $out"
printf '%s\n' "$out" | grep -q INSTALLED || fail "fw_installed rejects the IPv4-only state"
[ -e "$TMP/run/fw-ipv4-only" ] || fail "IPv4-only state is not recorded"
rules iptables mangle | grep -q -- '-A POSTROUTING -j D2K_OUT' || fail "IPv4 rules missing in IPv4-only mode"
rules iptables mangle | grep -q -- '--queue-bypass' || fail "IPv4 queue rules missing in IPv4-only mode"
# The heal watchdog still notices an IPv4 rule removed by NDM.
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D FORWARD -j D2K_IN
if S99_SNIPPET='fw_installed' s99 STUB_V6_MANGLE_BROKEN=1; then fail "IPv4-only fw_installed missed a removed IPv4 jump"; fi
S99_SNIPPET='fw_down' s99 STUB_V6_MANGLE_BROKEN=1
[ ! -e "$TMP/run/fw-ipv4-only" ] || fail "fw_down kept the IPv4-only marker"
[ -z "$(rules iptables mangle | grep D2K || true)" ] || fail "fw_down left IPv4 rules in IPv4-only mode"
if S99_SNIPPET='fw_installed' s99 STUB_V6_MANGLE_BROKEN=1; then fail "fw_installed true after fw_down"; fi
ok "without ip6tables mangle the service runs IPv4-only and says so"

RWIN=$(sed -n 's/^TCP_RECORD_CONNBYTES=//p' "$S99" | head -1)
RUP=${RWIN#0:}
case "$RWIN" in 0:*) ;; *) fail "TCP_RECORD_CONNBYTES is not a 0:N window: '$RWIN'" ;; esac
case "$RUP" in ''|*[!0-9]*) fail "TCP_RECORD_CONNBYTES upper bound is not a number: '$RWIN'" ;; esac
RLATE=$((RUP + 1))

# --- ICMP time-exceeded на свои фальшивки (поле 04.10.2026, icmp-rua.pcap) --
# В очередь — только TTL-истечение в пути (11/0, ICMPv6 3/0), только в
# ответной цепочке, с --queue-bypass; потеря правила видна сторожу; fw_down
# снимает его вместе с цепочкой.
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
S99_SNIPPET='fw_up && fw_installed' s99 || fail "fw_up with the ICMP rule failed"
for tool in iptables ip6tables; do
    rules "$tool" mangle | grep -qx -- '-A D2K_IN -p tcp -m conntrack --ctdir REPLY -m multiport --sports 80 -m connbytes --connbytes 9: --connbytes-dir reply --connbytes-mode packets -j NFQUEUE --queue-num 2000 --queue-bypass' || fail "$tool: late HTTP replies are invisible in observe mode"
done
rules iptables mangle | grep -qx -- '-A D2K_IN -p icmp --icmp-type 11/0 -j NFQUEUE --queue-num 2000 --queue-bypass' \
    || fail "IPv4 time-exceeded is not queued in D2K_IN"
rules ip6tables mangle | grep -qx -- '-A D2K_IN -p ipv6-icmp --icmpv6-type 3/0 -j NFQUEUE --queue-num 2000 --queue-bypass' \
    || fail "ICMPv6 time-exceeded is not queued in D2K_IN"
[ "$(rules iptables mangle | grep -c icmp)" -eq 1 ] || fail "IPv4: more than the one time-exceeded ICMP rule"
[ "$(rules ip6tables mangle | grep -c icmp)" -eq 1 ] || fail "IPv6: more than the one time-exceeded ICMP rule"
! rules iptables mangle | grep -- '-A D2K_OUT' | grep -q icmp || fail "ICMP rule leaked into D2K_OUT"
for tool in iptables ip6tables; do
    if [ "$tool" = iptables ]; then
        FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -D D2K_IN -p icmp --icmp-type 11/0 \
            -j NFQUEUE --queue-num 2000 --queue-bypass
    else
        FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -D D2K_IN -p ipv6-icmp --icmpv6-type 3/0 \
            -j NFQUEUE --queue-num 2000 --queue-bypass
    fi
    if S99_SNIPPET='fw_installed' s99; then fail "$tool: a lost ICMP rule went unnoticed"; fi
    S99_SNIPPET='fw_up' s99 || fail "$tool: fw_up did not restore the ICMP rule"
    S99_SNIPPET='fw_installed' s99 || fail "$tool: restored rules not recognised"
done
S99_SNIPPET='fw_down' s99
! rules iptables mangle | grep -q icmp || fail "fw_down left the IPv4 ICMP rule"
! rules ip6tables mangle | grep -q icmp || fail "fw_down left the IPv6 ICMP rule"
ok "time-exceeded ICMP is queued with bypass in both families and removed on stop"

# --- окно TCP при границах TLS-записей (ступень 4, поле 29.11.2026) ---------
# Обучение идёт по первому потоку цели, у которого плана ещё нет. При TLS 1.2
# с длинной цепочкой рукопожатие сервера занимает пять сегментов и отдельный
# билет сессии: прикладные данные ответа начинаются в 9-м пакете, а окно 0:8
# в обе стороны кончается на рукопожатии, и сброс после начала ответа события
# не даёт. С D2K_RECORD_SHIFT=1 TCP-окно расширяется до TCP_RECORD_CONNBYTES,
# поздние правила TCP начинаются сразу за ним; UDP своим окном не меняется.
[ "$RLATE" -gt 9 ] && [ "$RLATE" -le 65536 ] || fail "record window must be wider than 0:8 and fit connbytes"
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
# shellcheck disable=SC2016  # expanded by the inner shell
S99_SNIPPET='MODE=apply; FW_BACKEND=iptables; record_shift_validate && [ "$(tcp_window)" = "$TCP_RECORD_CONNBYTES" ] && [ "$(late_rst_from)" = '"$RLATE"' ] && fw_up && fw_installed' s99 D2K_RECORD_FIXTURE=0 ||
    fail "TCP window does not follow TLS record shift"
[ -f "$TMP/run/record-shift-active" ] || fail "fw_up did not mark installed record-shift rules"
for tool in iptables ip6tables; do
    rules "$tool" mangle | grep -qx -- "-A D2K_OUT -p tcp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 -m connbytes --connbytes $RWIN --connbytes-dir original --connbytes-mode packets -j NFQUEUE --queue-num 2000 --queue-bypass" ||
        fail "$tool: TCP window is not widened under TLS record shift"
    rules "$tool" mangle | grep -qx -- "-A D2K_IN -p tcp -m conntrack --ctdir REPLY -m multiport --sports 0:65535 -m connbytes --connbytes $RWIN --connbytes-dir reply --connbytes-mode packets -j NFQUEUE --queue-num 2000 --queue-bypass" ||
        fail "$tool: TCP reply window is not widened under TLS record shift"
    rules "$tool" mangle | grep -qx -- "-A D2K_IN -p tcp -m conntrack --ctdir REPLY -m multiport --sports 0:65535 -m connbytes --connbytes $RLATE: --connbytes-dir reply --connbytes-mode packets --tcp-flags RST RST -j NFQUEUE --queue-num 2000 --queue-bypass" ||
        fail "$tool: late TCP reset rule does not start after the widened window"
    rules "$tool" mangle | grep -qx -- "-A D2K_OUT -p udp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 -m connbytes --connbytes 0:8 --connbytes-dir original --connbytes-mode packets -j NFQUEUE --queue-num 2000 --queue-bypass" ||
        fail "$tool: UDP window changed under TLS record shift"
done
S99_SNIPPET='fw_down' s99
[ ! -e "$TMP/run/record-shift-active" ] || fail "fw_down kept the record-shift marker"
# Без ступени 4 окно прежнее: 0:8, поздние правила с 9-го пакета.
S99_SNIPPET='D2K_RECORD_SHIFT=0; record_shift_validate && [ "$(tcp_window)" = 0:8 ] && [ "$(late_rst_from)" = 9 ] && fw_up && fw_installed' s99 D2K_RECORD_FIXTURE=0 ||
    fail "явное выключение возвращает окно обычного потока: ожидается 0:8 и поздние правила с 9-го пакета"
for tool in iptables ip6tables; do
    rules "$tool" mangle | grep -qx -- "-A D2K_OUT -p tcp -m conntrack --ctdir ORIGINAL -m multiport --dports 0:65535 -m connbytes --connbytes 0:8 --connbytes-dir original --connbytes-mode packets -j NFQUEUE --queue-num 2000 --queue-bypass" ||
        fail "$tool: явное выключение возвращает окно обычного потока 0:8"
    for table in mangle raw; do
        ! rules "$tool" "$table" | grep -Eq 'D2K_RSH_|0x10000000/0x10000000' ||
            fail "$tool/$table: явное выключение возвращает окно обычного потока без правил границ TLS-записей"
    done
done
S99_SNIPPET='fw_down' s99
ok "TLS record shift widens only the TCP window, late rules follow it, UDP keeps 0:8"

printf '%s\n' PPE > "$TMP/proc/ip_tables_targets"
S99_SNIPPET='FW_BACKEND=iptables; MARK=0x1000002d;
    running() { [ "$1" = "$DP_PID" ]; }
    D2K_PPE_PROC=$PROC_DIR; D2K_PPE_CONFIG=$RUN/no-ppe-config; D2K_PPE_DEOFFLOAD=1;
    . "$PPE_TEST_LIB";
    ppe_ensure' s99 D2K_RECORD_FIXTURE=0 PPE_TEST_LIB="$ROOT/files/d2k-ppe-deoffload.sh" ||
    fail "ppe_ensure failed on a record-shift mark collision"
ppe_rules=$(rules iptables mangle)
if printf '%s\n' "$ppe_rules" | grep -q -- '--connskip 32 '; then
    fail "ppe_ensure installed the record-shift PPE window despite a mark collision"
fi
printf '%s\n' "$ppe_rules" | grep -q -- '--connskip 30 -m comment --comment d2k-ppe' ||
    fail "ppe_ensure did not install ordinary PPE rules after a record-shift refusal"
rm -f "$TMP/proc/ip_tables_targets"
ok "PPE watchdog keeps the ordinary window on a record-shift mark collision"

# --- Проброс портов (issue #23, Keenetic) ------------------------------------
# Соединение С WAN на проброшенный порт идёт по conntrack в направлении
# ORIGINAL и проходит POSTROUTING: правило D2K_OUT «--ctdir ORIGINAL» брало
# его как исходящее из LAN, и проброс на NAS переставал работать. Такие
# соединения несут признак DNAT в обоих направлениях. Исключение — в обеих
# цепочках, раньше любого правила очереди; сторож замечает его пропажу.
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
S99_SNIPPET='fw_up && fw_installed' s99 || fail "fw_up with the DNAT exclusion failed"
for tool in iptables ip6tables; do
    for ch in D2K_OUT D2K_IN; do
        rules "$tool" mangle | grep -- "-A $ch " | awk -v ch="$ch" '
            $0 == "-A " ch " -m conntrack --ctstate DNAT -j RETURN" { if (!q) seen = 1 }
            /NFQUEUE/ { q = 1 }
            END { exit !seen }' \
            || fail "$tool $ch: no DNAT RETURN before the first queue rule (port forwards get queued)"
    done
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -D D2K_OUT -m conntrack --ctstate DNAT -j RETURN
    if S99_SNIPPET='fw_installed' s99; then fail "$tool: a lost DNAT exclusion went unnoticed"; fi
    S99_SNIPPET='fw_up' s99 || fail "$tool: fw_up did not restore the DNAT exclusion"
done
S99_SNIPPET='fw_down' s99
ok "port-forwarded (DNAT) connections never enter the queue, in both directions"

# --- Проводник установки на VPS — канал самого D2K, не цель ------------------
# Поле 14.10.2026: туннель CONNECT к 109.120.146.246:9444 датапат принял за
# поток к «github.com», и контроллер начал искать обход своему же каналу.
# RETURN в обе стороны, раньше очереди, только IPv4; сторож замечает пропажу;
# пустой D2K_GATE исключение снимает.
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
S99_SNIPPET='fw_up && fw_installed' s99 || fail "fw_up with the gate exclusion failed"
for spec in "D2K_OUT -p tcp -d 109.120.146.246 --dport 9444 -j RETURN" \
            "D2K_IN -p tcp -s 109.120.146.246 --sport 9444 -j RETURN"; do
    ch=${spec%% *}
    rules iptables mangle | grep -- "-A $ch " | awk -v want="-A $spec" '
        $0 == want { if (!q) seen = 1 }
        /NFQUEUE/ { q = 1 }
        END { exit !seen }' || fail "iptables $ch: no gate RETURN before the first queue rule"
done
if rules ip6tables mangle | grep -q '109.120.146.246'; then fail "ip6tables must not carry an IPv4 gate rule"; fi
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D D2K_OUT -p tcp -d 109.120.146.246 --dport 9444 -j RETURN
if S99_SNIPPET='fw_installed' s99; then fail "a lost gate exclusion went unnoticed"; fi
S99_SNIPPET='fw_up' s99 || fail "fw_up did not restore the gate exclusion"
S99_SNIPPET='fw_down' s99
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
S99_SNIPPET='fw_up && fw_installed' s99 D2K_GATE= || fail "fw_up without a gate failed"
if rules iptables mangle | grep -q '9444'; then fail "empty D2K_GATE must leave no gate rule"; fi
S99_SNIPPET='fw_down' s99 D2K_GATE=
ok "the VPS install gate is D2K's own channel: never queued, in both directions"

# --- DNS роутера — не цель (поле 15.10.2026) ---------------------------------
# Keenetic резолвит через DoH (https-dns-proxy → geohide.ru:443). Поток к нему
# шёл через очередь D2K как обычный TLS; прокси при всплесках падал «too
# many». DNS роутера, какой ни заведён (DoH, DoT, обычный на нестандартном
# порту), исключается по адресу и порту из `ndmc show dns-proxy`: RETURN в
# обе стороны, раньше очереди, TCP и UDP. Адреса DoH сверяются на каждом
# круге сторожа; неразрешившееся имя прежних правил не снимает.
cat > "$TMP/bin/ndmc" <<'NDMC'
#!/bin/sh
printf '\033[K\n     proxy-status: \n              proxy-name: System\n\n'
printf 'timeout = 7000\n'
printf 'dns_server = 127.0.0.1:40508 . # https://doh.test/dns-query@dnsm\n'
printf 'dns_server = 127.0.0.1:40500 . # 9.9.9.9:853@dns.quad9.net\n'
printf 'dns_server = 192.0.2.53:5353 .\n'
printf 'static_a = my.keenetic.net 198.51.100.11 1\n'
[ ! -f "$NSL_FAIL" ] || printf 'static_a = doh.test 198.51.100.9 0\n'
NDMC
cat > "$TMP/bin/nslookup" <<'NSL'
#!/bin/sh
[ "$1" = doh.test ] || exit 1
if [ -f "$NSL_FAIL" ]; then
    [ -z "${NSL_CALLED:-}" ] || : > "$NSL_CALLED"
    exit 1
fi
printf 'Server:    127.0.0.1\nAddress 1: 127.0.0.1 localhost\n\nName:      doh.test\n'
i=1; for a in $(cat "$NSL_ADDRS"); do printf 'Address %d: %s\n' $i "$a"; i=$((i+1)); done
NSL
chmod +x "$TMP/bin/ndmc" "$TMP/bin/nslookup"
printf '198.51.100.7\n2001:db8::7\n' > "$TMP/nsl-addrs"
dns_before_queue() { # <tool> <chain> <spec>
    rules "$1" mangle | grep -- "-A $2 " | awk -v want="-A $2 $3" '
        $0 == want { if (!q) seen = 1 }
        /NFQUEUE/ { q = 1 }
        END { exit !seen }'
}
rm -rf "$TMP/fw" "$TMP/run/dns-excl"; mkdir -p "$TMP/fw"
S99_SNIPPET='fw_up && fw_installed' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail" \
    || fail "fw_up with router DNS exclusions failed"
for want in "iptables 198.51.100.7 443" "ip6tables 2001:db8::7 443" "iptables 9.9.9.9 853" \
            "iptables 192.0.2.53 5353"; do
    # Разбиение по словам намеренное: «инструмент адрес порт» в одной строке.
    # shellcheck disable=SC2086
    set -- $want
    for pr in tcp udp; do
        dns_before_queue "$1" D2K_OUT "-p $pr -d $2 --dport $3 -m mark ! --mark 0x2e -j RETURN" \
            || fail "$1: no $pr RETURN to router DNS $2:$3 before the queue"
        dns_before_queue "$1" D2K_IN "-p $pr -s $2 --sport $3 -j RETURN" \
            || fail "$1: no $pr RETURN from router DNS $2:$3 before the queue"
    done
done
if rules iptables mangle | grep -q '127.0.0.1 --dport 40508\|198.51.100.11'; then
    fail "local proxy port or static_a records must not become exclusions"
fi
# DoH сменил адрес — старое снято, новое стоит.
printf '198.51.100.8\n' > "$TMP/nsl-addrs"
S99_SNIPPET='dns_excl_sync' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail"
dns_before_queue iptables D2K_OUT "-p tcp -d 198.51.100.8 --dport 443 -m mark ! --mark 0x2e -j RETURN" \
    || fail "a new DoH address was not excluded"
if rules iptables mangle | grep -q '198.51.100.7'; then fail "a stale DoH address stayed excluded"; fi
if rules ip6tables mangle | grep -q '2001:db8::7'; then fail "a stale IPv6 DoH address stayed excluded"; fi
# Имя сейчас не разрешилось — прежнее исключение остаётся.
: > "$TMP/nsl-fail"
S99_SNIPPET='dns_excl_sync' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail" NSL_CALLED="$TMP/nsl-called"
dns_before_queue iptables D2K_OUT "-p tcp -d 198.51.100.8 --dport 443 -m mark ! --mark 0x2e -j RETURN" \
    || fail "a failed lookup removed the DoH exclusion"
dns_before_queue iptables D2K_OUT "-p tcp -d 198.51.100.9 --dport 443 -m mark ! --mark 0x2e -j RETURN" \
    || fail "the configured bootstrap address was lost when DNS failed"
[ ! -e "$TMP/nsl-called" ] || fail "bootstrap address must not depend on the failed resolver"
rm -f "$TMP/nsl-fail"
# Сброс извне снёс исключение — круг сторожа его возвращает.
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D D2K_OUT -p tcp -d 9.9.9.9 --dport 853 -m mark ! --mark 0x2e -j RETURN
S99_SNIPPET='dns_excl_sync' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail"
dns_before_queue iptables D2K_OUT "-p tcp -d 9.9.9.9 --dport 853 -m mark ! --mark 0x2e -j RETURN" \
    || fail "the watchdog round did not restore a lost DNS exclusion"
printf 'doh.test 198.51.100.8 443 tcp\n' > "$TMP/run/dns-routes"
S99_SNIPPET='dns_excl_sync' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail"
rules iptables mangle | grep -q -- '-A OUTPUT -p tcp -d 198.51.100.8 --dport 443 -m mark --mark 0 -m comment --comment d2k-dns-route -j MARK --set-xmark 0x2e/0xffffffff' || fail "router DNS cannot use its recovery program with a selected client policy"
dns_before_queue iptables D2K_OUT "-p tcp -d 198.51.100.8 --dport 443 -m mark ! --mark 0x2e -j RETURN" \
    || fail "automatic DoH recovery removed the forwarded TCP protection"
dns_before_queue iptables D2K_IN "-p tcp -s 198.51.100.8 --sport 443 -j RETURN" \
    || fail "automatic DoH recovery admitted forwarded TCP replies"
rules iptables mangle | grep -q -- '-A INPUT -p tcp -s 198.51.100.8 --sport 443 -m comment --comment d2k-dns-route -j NFQUEUE --queue-num 2000 --queue-bypass' \
    || fail "automatic DoH did not admit its local reply"
dns_before_queue iptables D2K_OUT "-p udp -d 198.51.100.8 --dport 443 -m mark ! --mark 0x2e -j RETURN" || fail "automatic TCP recovery removed UDP protection"
dns_before_queue iptables D2K_OUT "-p tcp -d 9.9.9.9 --dport 853 -m mark ! --mark 0x2e -j RETURN" || fail "automatic recovery touched a healthy upstream"
: > "$TMP/run/dns-routes"
S99_SNIPPET='dns_excl_sync' s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail"
dns_before_queue iptables D2K_OUT "-p tcp -d 198.51.100.8 --dport 443 -m mark ! --mark 0x2e -j RETURN" || fail "retired DNS recovery did not restore protection"
rm -f "$TMP/run/dns-routes"
S99_SNIPPET='dns_local_route_rule -A 192.0.2.90 853; user_rules_save' s99
if grep -q 'd2k-dns-route' "$TMP/state/user-rules"; then fail "owned DNS route was saved as an owner rule"; fi
S99_SNIPPET='fw_down'  s99 NSL_ADDRS="$TMP/nsl-addrs" NSL_FAIL="$TMP/nsl-fail"
if rules iptables mangle | grep -q 'd2k-dns-route'; then fail "stop left owned local DNS route rules"; fi
rm -f "$TMP/bin/ndmc" "$TMP/bin/nslookup" "$TMP/run/dns-excl"
ok "router DNS servers (DoH, DoT, plain) from ndmc are excluded both ways, kept fresh"

# A working ip6tables whose rule fails half-way is still a real error: both
# families roll back, as before.
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
if S99_SNIPPET='fw_up' s99 STUB_FAIL_MATCH=connbytes STUB_FAIL_TOOL=ip6tables >/dev/null 2>&1; then
    fail "a failing IPv6 rule was taken for a missing IPv6 table"
fi
[ -z "$(rules iptables mangle | grep D2K || true)$(rules ip6tables mangle | grep D2K || true)" ] \
    || fail "partial IPv6 failure did not roll back both families"
[ ! -e "$TMP/run/fw-ipv4-only" ] || fail "partial IPv6 failure set IPv4-only"
[ ! -e "$TMP/run/record-shift-active" ] || fail "partial IPv6 failure kept the record-shift marker"
ok "a partial IPv6 failure still rolls back both families"

# Прошивка без xt_addrtype (поле 03.10.2026, Keenetic mipsel 3.4_kn: «No
# chain/target/match by that name», служба не запускалась): исключения
# ставятся явными адресами, служба стартует и проверка правил её принимает.
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
out=$(S99_SNIPPET='fw_up && fw_installed && echo INSTALLED' s99 STUB_FAIL_MATCH=addrtype STUB_FAIL_TOOL=iptables 2>&1) \
    || { echo "$out" >&2; fail "fw_up refused to start without xt_addrtype"; }
printf '%s\n' "$out" | grep -q INSTALLED || { echo "$out" >&2; fail "rules without xt_addrtype not accepted as installed"; }
printf '%s\n' "$out" | grep -q "нет xt_addrtype" || fail "missing xt_addrtype not reported"
rules iptables mangle | grep -qx -- "-A D2K_OUT -d 255.255.255.255 -j RETURN" || fail "explicit broadcast RETURN missing"
! rules iptables mangle | grep -q addrtype || fail "addrtype rule present although unsupported"
[ ! -s "$TMP/run/fw-static.iptables" ] || fail "cached interface-specific broadcasts across DHCP changes"
ok "without xt_addrtype the service starts with explicit broadcast exclusions"

# --- Блокировка xtables занята чужим процессом (поле 15.10.2026) -------------
# Сразу после запуска Telegram и разгрузка PPE работают с iptables
# одновременно со сторожем. iptables без -w на занятой блокировке отвечает
# кодом 4 (на роутере 18 из 300 проверок): fw_installed принимал это за
# пропажу правил, сторож звал reapply, тот падал на том же и снимал всё —
# установка 15.10 оставила роутер без единого правила на 55 с.
S99_SNIPPET='fw_up && fw_installed' s99 STUB_XTABLES_BUSY=1 \
    || fail "busy xtables lock: fw_up/fw_installed must wait for it, not fail"
S99_SNIPPET='fw_down' s99 STUB_XTABLES_BUSY=1
for tool in iptables ip6tables; do
    if rules "$tool" mangle | grep -q 'NFQUEUE'; then fail "$tool: fw_down left queue rules under a busy lock"; fi
done
ok "a busy xtables lock is waited for, not mistaken for missing rules"

# Модули ядра лежат файлами в прошивке, но не загружены (Keenetic: modprobe из
# Entware ищет в /opt/lib/modules) — служба загружает их сама через insmod.
# Уже доступные (в /proc/net/ip_tables_matches) не трогаются.
mkdir -p "$TMP/mods/9.9-test" "$TMP/proc/net"
for m in xt_addrtype xt_comment xt_conntrack nf_conntrack_netlink xt_mark; do : > "$TMP/mods/9.9-test/$m.ko"; done
mkdir -p "$TMP/sysmod/xt_mark"   # встроен в ядро: есть в /sys/module, нет в lsmod
printf 'multiport\nconnbytes\nmark\nconnmark\n' > "$TMP/proc/net/ip_tables_matches"
printf 'NFQUEUE\nCONNMARK\n' > "$TMP/proc/net/ip_tables_targets"
cat > "$TMP/bin/uname" <<'EOF2'
#!/bin/sh
echo 9.9-test
EOF2
cat > "$TMP/bin/modprobe" <<'EOF2'
#!/bin/sh
exit 1
EOF2
cat > "$TMP/bin/insmod" <<'EOF2'
#!/bin/sh
echo "$1" >> "$INSMOD_LOG"
case "$1" in
    */xt_u32.ko)
        [ "${STUB_BAD_U32:-0}" != 1 ] || exit 1
        for family in ip ip6; do echo u32 >> "$FW_STATE/../proc/net/${family}_tables_matches"; done ;;
esac
EOF2
cat > "$TMP/bin/lsmod" <<'EOF2'
#!/bin/sh
exit 0
EOF2
chmod +x "$TMP/bin/uname" "$TMP/bin/modprobe" "$TMP/bin/insmod" "$TMP/bin/lsmod"
: > "$TMP/insmod.log"
out=$(S99_SNIPPET='load_modules' s99 D2K_MODULES_DIR="$TMP/mods" D2K_SYS_MODULE_DIR="$TMP/sysmod" INSMOD_LOG="$TMP/insmod.log" 2>&1) || { echo "$out" >&2; fail "load_modules failed"; }
for m in xt_addrtype xt_comment xt_conntrack nf_conntrack_netlink; do
    grep -q "/$m.ko$" "$TMP/insmod.log" || fail "$m not loaded from the firmware tree"
done
! grep -q "multiport\|connbytes\|NFQUEUE\|xt_mark" "$TMP/insmod.log" || fail "an already available module was reloaded"
printf '%s\n' "$out" | grep -q "загружен модуль ядра xt_addrtype" || fail "module load not reported"

# #106. Файл есть при первом запуске, modprobe Entware его не нашёл.
u32_boot() {
    s99 D2K_MODULES_DIR="$TMP/mods" D2K_SYS_MODULE_DIR="$TMP/sysmod" \
        INSMOD_LOG="$TMP/insmod.log" STUB_COLD_U32=1 "$@"
}
: > "$TMP/mods/9.9-test/xt_u32.ko"
S99_SNIPPET='MODE=apply; load_modules; fw_up && fw_installed' u32_boot >"$TMP/u32-first" 2>&1 ||
    fail "first boot with xt_u32.ko"
for tool in iptables ip6tables; do
    [ "$(rules "$tool" mangle | grep -c -- '-m u32 --u32 ')" = 6 ] ||
        fail "$tool: missing QUIC, STUN or Discovery rules on first boot"
done
S99_SNIPPET='load_modules; fw_down' u32_boot >/dev/null 2>&1 || fail "second module check"
[ "$(grep -c '/xt_u32.ko$' "$TMP/insmod.log")" = 1 ] || fail "xt_u32 loaded twice"
sed '/^u32$/d' "$TMP/proc/net/ip_tables_matches" > "$TMP/untouched"
mv "$TMP/untouched" "$TMP/proc/net/ip_tables_matches"
rm -f "$TMP/proc/net/ip6_tables_matches"
S99_SNIPPET='load_modules' u32_boot FW_BACKEND=nft >/dev/null 2>&1 || fail "nft module check"
[ "$(grep -c '/xt_u32.ko$' "$TMP/insmod.log")" = 1 ] || fail "nft requested xt_u32"
for missing in refused absent; do
    [ "$missing" != absent ] || rm -f "$TMP/mods/9.9-test/xt_u32.ko"
    S99_SNIPPET='MODE=apply; load_modules; fw_up && fw_installed && fw_down' \
        u32_boot STUB_BAD_U32=1 >"$TMP/u32-$missing" 2>&1 || fail "$missing xt_u32 broke basic startup"
    grep -q "xt_u32.*$([ "$missing" = refused ] && echo insmod || echo 'не найден')" "$TMP/u32-$missing" ||
        fail "no module diagnostic for $missing xt_u32"
done
ok "first boot loads xt_u32 once for both families, absent or refused module is optional"
rm -f "$TMP/bin/uname" "$TMP/bin/modprobe" "$TMP/bin/insmod" "$TMP/bin/lsmod"
ok "kernel modules present as files are loaded by the service itself"

# --- Leftover d2k-rst: rules (filter OUTPUT, both families) ------------------
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
sleep 300 >/dev/null 2>&1 & SLEEPER=$!
dead=999990
while kill -0 "$dead" 2>/dev/null; do dead=$((dead + 1)); done
mkdir -p "$TMP/proc/$$" "$TMP/proc/$SLEEPER"
printf 'd2k-detect\n' > "$TMP/proc/$$/comm"     # a live d2k process
printf 'sshd\n' > "$TMP/proc/$SLEEPER/comm"      # a live foreign process
for tool in iptables ip6tables; do
    t() { FW_STATE="$TMP/fw" "$TMP/bin/$tool" -w "$@"; }
    t -A OUTPUT -p tcp -m tcp --sport 40750 --tcp-flags RST RST -m comment --comment "d2k-rst:$dead" -j DROP
    t -A OUTPUT -p tcp -m tcp --sport 40751 --tcp-flags RST RST -m comment --comment "d2k-rst:$$" -j DROP
    t -A OUTPUT -p tcp -m tcp --sport 40752 --tcp-flags RST RST -m comment --comment "d2k-rst:$SLEEPER" -j DROP
    t -A OUTPUT -p tcp -m tcp --sport 40753 --tcp-flags RST RST -m comment --comment "other:$dead" -j DROP
    t -A OUTPUT -p tcp -m tcp --sport 22 --tcp-flags RST RST -m comment --comment "d2k-rst:$dead" -j DROP
    t -A OUTPUT -p tcp -m tcp --sport 40754 --tcp-flags RST RST -m comment --comment "d2k-rst:$dead" -j ACCEPT
done
# engine stop: only rules whose owner is gone (a live search keeps its own).
S99_SNIPPET='rst_rules_down dead' s99
for tool in iptables ip6tables; do
    r=$(rules "$tool" filter)
    ! printf '%s\n' "$r" | grep -q -- "--sport 40750 " || fail "$tool: rule of a dead owner survived engine stop"
    printf '%s\n' "$r" | grep -q -- "--sport 40751 " || fail "$tool: engine stop removed a live d2k process's rule"
done
# service stop / uninstall: every d2k-owned rule goes; foreign ones stay.
S99_SNIPPET='rst_rules_down all' s99
for tool in iptables ip6tables; do
    r=$(rules "$tool" filter)
    ! printf '%s\n' "$r" | grep -q -- "--sport 40751 " || fail "$tool: rule of a live d2k process survived service stop"
    printf '%s\n' "$r" | grep -q -- "--sport 40752 " || fail "$tool: rule owned by a non-d2k process was removed"
    printf '%s\n' "$r" | grep -q -- "--sport 40753 " || fail "$tool: rule with a foreign comment was removed"
    printf '%s\n' "$r" | grep -q -- "--sport 22 " || fail "$tool: rule outside the d2k port range was removed"
    printf '%s\n' "$r" | grep -q -- "--sport 40754 " || fail "$tool: rule with another target was removed"
done
grep -q 'rst_rules_down dead' "$S99" || fail "engine_stop does not clean dead-owner RST rules"
grep -q 'rst_rules_down all' "$S99" || fail "stop does not clean d2k RST rules"
ok "stop removes leftover d2k-rst: rules in both families and nothing else"

# --- Миграция с прокси d2khttp (задача 51) ------------------------------------
rm -rf "$TMP/fw"; mkdir -p "$TMP/fw"
v4() { FW_STATE="$TMP/fw" "$TMP/bin/iptables" -w "$@"; }
v4 -t nat -N D2K_HTTP
v4 -t nat -A D2K_HTTP -p tcp --dport 80 -j REDIRECT --to-ports 18080
v4 -t nat -I PREROUTING -j D2K_HTTP
v4 -t mangle -N D2K_HTTP_MARK
v4 -t mangle -A D2K_HTTP_MARK -m mark --mark 0x30 -j CONNMARK --save-mark
v4 -t mangle -I OUTPUT -j D2K_HTTP_MARK
v4 -t nat -A PREROUTING -j FOREIGN_NAT
S99_SNIPPET='fw_up && fw_installed' s99 || fail "fw_up over the old d2khttp rules failed"
! rules iptables nat | grep -q D2K_HTTP || fail "old nat D2K_HTTP survived fw_up"
! rules iptables mangle | grep -q D2K_HTTP_MARK || fail "old D2K_HTTP_MARK survived fw_up"
rules iptables nat | grep -qx -- '-A PREROUTING -j FOREIGN_NAT' || fail "migration removed a foreign nat rule"
! rules iptables mangle | grep -q 18080 || fail "the :18080 proxy exclusion is still installed"
! rules iptables nat | grep -q REDIRECT || fail "a port-80 REDIRECT is still installed"
S99_SNIPPET='fw_down' s99
ok "fw_up removes the old d2khttp nat/mangle rules and adds none"

# Старый pid-файл d2khttp: гасится только процесс с именем d2khttp (ревью M3).
sleep 300 >/dev/null 2>&1 & HU_OTHER=$!
mkdir -p "$TMP/proc/$HU_OTHER"
printf 'sshd\n' > "$TMP/proc/$HU_OTHER/comm"
printf '%s\n' "$HU_OTHER" > "$TMP/run/d2k-http.pid"
# shellcheck disable=SC2016  # раскрывает S99d2k, не этот скрипт
if S99_SNIPPET='HU_PID=$RUN/d2k-http.pid; legacy_http_present' s99; then
    kill "$HU_OTHER"; fail "a reused pid of a foreign process counted as d2khttp"
fi
# shellcheck disable=SC2016  # раскрывает S99d2k, не этот скрипт
S99_SNIPPET='HU_PID=$RUN/d2k-http.pid; legacy_http_stop' s99
kill -0 "$HU_OTHER" 2>/dev/null || fail "legacy cleanup killed a foreign process by a stale pid"
[ ! -e "$TMP/run/d2k-http.pid" ] || fail "stale d2khttp pid file kept"
printf 'd2khttp\n' > "$TMP/proc/$HU_OTHER/comm"
printf '%s\n' "$HU_OTHER" > "$TMP/run/d2k-http.pid"
# shellcheck disable=SC2016  # раскрывает S99d2k, не этот скрипт
S99_SNIPPET='HU_PID=$RUN/d2k-http.pid; legacy_http_present' s99 || fail "a live d2khttp not seen"
# shellcheck disable=SC2016  # раскрывает S99d2k, не этот скрипт
S99_SNIPPET='HU_PID=$RUN/d2k-http.pid; legacy_http_stop' s99
i=0; while kill -0 "$HU_OTHER" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$HU_OTHER" 2>/dev/null; then kill "$HU_OTHER"; fail "a live d2khttp was not stopped"; fi
ok "legacy d2khttp cleanup checks the process name, not the pid alone"

# --- Только политика Keenetic (задача 59) -------------------------------------
# Заглушка ndmc повторяет вывод роутера владельца 14.10.2026: управляющий
# символ в начале, внутреннее имя Policy0 и описание «VPN политика» с
# двоеточием в конце. Имя принимается в обоих видах; неизвестное — none и
# предупреждение; без KEENETIC_POLICY ключа нет.
printf '%s\n' '#!/bin/sh' "printf '\033[K\n           policy, name = Policy0, description = VPN политика: \n                 mark: ffffaaa\n               table4: 4096\n           policy, name = Policy1, description = D2K: \n                 mark: ffffaab\n           policy, name = D2Ktest: \n                 mark: ffffaac\n'" > "$TMP/bin/ndmc"
chmod +x "$TMP/bin/ndmc"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY=Policy0)" = "--only-mark 0xffffaaa/0xffffffff" ] \
    || fail "policy by internal name: wrong datapath key"
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY='VPN политика')" = "--only-mark 0xffffaaa/0xffffffff" ] \
    || fail "policy by its web-interface description: wrong datapath key"
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY=D2K)" = "--only-mark 0xffffaab/0xffffffff" ] \
    || fail "second policy: wrong mark"
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY=D2Ktest)" = "--only-mark 0xffffaac/0xffffffff" ] \
    || fail "a policy without a description (name ends with a colon) must be found"
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY=Нет)" = "--only-mark none" ] \
    || fail "unknown policy must serve no device"
S99_SNIPPET='policy_args 2>&1 >/dev/null' s99 KEENETIC_POLICY=Нет | grep -q 'не найдена' \
    || fail "unknown policy must be reported"
[ -z "$(S99_SNIPPET='policy_args 2>/dev/null' s99)" ] || fail "no KEENETIC_POLICY: no key"
rm -f "$TMP/bin/ndmc"
ok "KEENETIC_POLICY: the policy mark from ndmc goes to the datapath; unknown — none"


# Opt-in TCP watch: both families, full release contract, missing-rule heal,
# failed setup rollback and cleanup after configuration is disabled.
S99_SNIPPET='MODE=apply; TCP_WATCH=1; fw_up && fw_installed' s99 || fail "watch install"
for tool in iptables ip6tables; do
    rules "$tool" mangle | grep -q -- '-N D2K_WCLR' || fail "$tool watch release chain absent"
    rules "$tool" mangle | grep -q -- '--set-xmark 0/0x40000000' || fail "$tool watch clear missing"
    rules "$tool" mangle | grep -q -- '--set-xmark 0/0x20000000' || fail "$tool packet mark clear missing"
done
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -D D2K_WCLR -j MARK --set-xmark 0/0x20000000
if S99_SNIPPET='MODE=apply; TCP_WATCH=1; fw_installed' s99; then fail "missing release step accepted"; fi
S99_SNIPPET='MODE=apply; TCP_WATCH=1; fw_up && fw_installed; TCP_WATCH=0; fw_down' s99 || fail "watch repair/removal"
for tool in iptables ip6tables; do
    if rules "$tool" mangle | grep -q D2K_WCLR; then fail "$tool leaked release chain"; fi
done
for code in 'MODE=observe; TCP_WATCH=1' 'MODE=apply; TCP_WATCH=1; MARK=0x20000001' 'MODE=apply; TCP_WATCH=1; FW_BACKEND=nft'; do
    if S99_SNIPPET="$code; watch_validate" s99 >/dev/null 2>&1; then fail "invalid watch config accepted: $code"; fi
done

# Actual lifecycle functions, harmless substitutes for process/network effects.
# The snippet is evaluated inside S99d2k later, so $RUN must stay unexpanded.
# shellcheck disable=SC2016
order=$(S99_SNIPPET='mkdir -p "$RUN"; : > "$RUN/tcp-watch-active";
    HL_PID=heal; CT_PID=controller; DP_PID=datapath;
    stop_pidfile() { case "$1" in heal|controller|datapath) echo "stop:$1" ;; esac; }; fw_down() { echo firewall-down; };
    legacy_http_stop() { :; }; fastnat_restore() { :; }; flowoffload_restore() { :; };
    rst_rules_down() { :; }; say() { :; }; SOCK=$RUN/no-socket;
    engine_stop' s99)
[ "$order" = "stop:heal
stop:controller
stop:datapath
firewall-down
stop:controller
stop:datapath" ] || fail "watch stop removes firewall before datapath: $order"
if S99_SNIPPET='MODE=apply; TCP_WATCH=1; fw_up' s99 STUB_FAIL_MATCH=0/0x20000000 STUB_FAIL_TOOL=ip6tables; then
    fail "watch install ignored IPv6 release failure"
fi
for tool in iptables ip6tables; do
    if rules "$tool" mangle | grep -q D2K_WCLR; then fail "partial install left watch rules"; fi
done
S99_SNIPPET='TCP_WATCH=1; TG_ENABLED=0; engine_stop() { return 99; }; start_engine() { return 99; }; telegram_reapply' s99 || fail "Telegram heal must not restart datapath"
ok "TCP watch: lifecycle, missing-rule detection, both families and mark validation"

# Поздние STUN-запросы (этап 13, opt-in VOICE_LATE): с xt_u32 — правила по
# magic cookie за окном в обе стороны; без модуля — правил нет, журнал говорит
# об этом, подъём правил не падает (fallback — только окно).
S99_SNIPPET='MODE=apply; VOICE_LATE=1; fw_up && fw_installed; fw_down' s99 >"$TMP/late.out" 2>&1 || fail "VOICE_LATE install/check/down"
S99_SNIPPET='MODE=apply; VOICE_LATE=1; fw_up' s99 >/dev/null 2>&1 || fail "VOICE_LATE fw_up"
for tool in iptables ip6tables; do
    discovery='0>>22&0x3C@4>>16=82&&0>>22&0x3C@8'
    [ "$tool" != ip6tables ] || discovery='4>>8&0xFF=17&&44>>16=82&&48'
    rules "$tool" mangle | grep -Fq -- "--connbytes 5: --connbytes-dir original --connbytes-mode packets -m u32 --u32 $discovery=0x00010046" || fail "$tool: late Discovery request"
    rules "$tool" mangle | grep -Fq -- "--connbytes 5: --connbytes-dir reply --connbytes-mode packets -m u32 --u32 $discovery=0x00020046" || fail "$tool: late Discovery reply"
    cookie='0>>22&0x3C@12=0x2112A442'
    [ "$tool" != ip6tables ] || cookie='4>>8&0xFF=17&&52=0x2112A442'
    rules "$tool" mangle | grep -Fq -- "--connbytes 5: --connbytes-dir original --connbytes-mode packets -m u32 --u32 $cookie" \
        || fail "$tool: late STUN request rule absent with VOICE_LATE=1"
    rules "$tool" mangle | grep -Fq -- "--connbytes 5: --connbytes-dir reply --connbytes-mode packets -m u32 --u32 $cookie" \
        || fail "$tool: late STUN reply rule absent with VOICE_LATE=1"
done
S99_SNIPPET='MODE=apply; VOICE_LATE=1; fw_down' s99 >/dev/null 2>&1 || fail "VOICE_LATE fw_down"
S99_SNIPPET='MODE=apply; VOICE_LATE=1; fw_up && fw_installed' s99 STUB_NO_U32=1 >"$TMP/late-nou32.out" 2>&1 || fail "VOICE_LATE without xt_u32 must still bring rules up"
if rules iptables mangle | grep -q -- 'u32'; then fail "late STUN rule installed without xt_u32"; fi
grep -q "xt_u32" "$TMP/late-nou32.out" || fail "missing xt_u32 fallback was not reported"
S99_SNIPPET='MODE=apply; VOICE_LATE=0; fw_down; fw_up' s99 >/dev/null 2>&1 || fail "VOICE_LATE=0 fw_up"
# QUIC Initial uses the same module independently of VOICE_LATE.
for tool in iptables ip6tables; do
    if rules "$tool" mangle | grep -Eq -- '-m u32 --u32 .*=(0x2112A442|0x00010046|0x00020046) '; then
        fail "$tool: late STUN/Discovery rule installed with VOICE_LATE=0"
    fi
    rules "$tool" mangle | grep -Fq -- '0xf0000000=0xc0000000' || fail "$tool: VOICE_LATE=0 disabled QUIC Initial"
done
S99_SNIPPET='MODE=apply; fw_down' s99 >/dev/null 2>&1 || true
ok "late STUN visibility: opt-in rules with xt_u32, honest fallback without it"

# Поздняя доставка (этап 17, opt-in LATE_WATCH): пакеты записей conntrack с
# битом 0x40000000 — в очередь (TCP и UDP, обе стороны); при TCP_WATCH=1
# TCP-правила общие (без дубликата); d2kd получает --late-watch-mark; метки,
# пересекающиеся со служебными битами, отвергаются; LATE_WATCH=0 — правил нет.
S99_SNIPPET='MODE=apply; LATE_WATCH=1; fw_up && fw_installed; fw_down' s99 >"$TMP/lw.out" 2>&1 || fail "LATE_WATCH install/check/down"
S99_SNIPPET='MODE=apply; LATE_WATCH=1; fw_up' s99 >/dev/null 2>&1 || fail "LATE_WATCH fw_up"
for tool in iptables ip6tables; do
    for pr in tcp udp; do
        [ "$(rules "$tool" mangle | grep -c -- "-p $pr .*--ctdir ORIGINAL.*-m connmark --mark 0x40000000/0x40000000 -j NFQUEUE")" = 1 ] \
            || fail "$tool: $pr late-watch client rule absent/duplicated with LATE_WATCH=1"
        [ "$(rules "$tool" mangle | grep -c -- "-p $pr .*--ctdir REPLY.*-m connmark --mark 0x40000000/0x40000000 -j NFQUEUE")" = 1 ] \
            || fail "$tool: $pr late-watch reply rule absent/duplicated with LATE_WATCH=1"
    done
    # Проверяем, что в каждой цепочке правило метки стоит перед обычным окном TCP.
    rules "$tool" mangle | awk -v window="$RWIN" '
        $1 == "-A" && ($2 == "D2K_OUT" || $2 == "D2K_IN") && $3 == "-p" && $4 == "tcp" {
            if (/connmark --mark 0x40000000\/0x40000000 -j NFQUEUE/) seen[$2] = 1
            if (index($0, "--connbytes " window " ") && /-j NFQUEUE/) {
                found[$2] = 1
                if (!seen[$2]) bad = 1
            }
        }
        END { exit (bad || !found["D2K_OUT"] || !found["D2K_IN"]) }
    ' || fail "$tool: missing TCP window or late-watch rule after it"
done
S99_SNIPPET='MODE=apply; LATE_WATCH=1; fw_down' s99 >/dev/null 2>&1 || fail "LATE_WATCH fw_down"
S99_SNIPPET='MODE=apply; LATE_WATCH=1; TCP_WATCH=1; fw_up' s99 >/dev/null 2>&1 || fail "LATE_WATCH+TCP_WATCH fw_up"
[ "$(rules iptables mangle | grep -c -- "-p tcp .*--ctdir ORIGINAL.*-m connmark --mark 0x40000000/0x40000000 -j NFQUEUE")" = 1 ] \
    || fail "LATE_WATCH+TCP_WATCH: duplicate tcp connmark rule"
[ "$(rules iptables mangle | grep -c -- "-p udp .*-m connmark --mark 0x40000000/0x40000000 -j NFQUEUE")" = 2 ] \
    || fail "LATE_WATCH+TCP_WATCH: udp connmark rules absent"
S99_SNIPPET='MODE=apply; LATE_WATCH=1; TCP_WATCH=1; fw_down' s99 >/dev/null 2>&1 || true
if S99_SNIPPET='MODE=apply; LATE_WATCH=1; MARK=0x40000001; fw_up' s99 >/dev/null 2>&1; then fail "LATE_WATCH accepted a mark overlapping the service bits"; fi
if S99_SNIPPET='MODE=observe; LATE_WATCH=1; fw_up' s99 >/dev/null 2>&1; then fail "LATE_WATCH accepted MODE=observe"; fi
S99_SNIPPET='MODE=apply; LATE_WATCH=0; fw_down; fw_up' s99 >/dev/null 2>&1 || fail "LATE_WATCH=0 fw_up"
if rules iptables mangle | grep -q -- 'connmark --mark 0x40000000'; then fail "late-watch rule installed with LATE_WATCH=0"; fi

# Этап 33: LATE_WATCH=auto и VOICE_LATE=auto — по умолчанию. Включаются там,
# где выполнимы (iptables, MODE=apply, метки не пересекаются, расширение есть),
# и НЕ срывают запуск там, где нет. Ядро отвергло правило — режим auto
# выключается с меткой, fw_installed это учитывает (иначе сторож гонял бы
# reapply каждый круг); явное значение 1 по-прежнему отказывает громко.
# Убираем внешние флаги стенда. Для отдельного сценария передаём их
# аргументами s99, чтобы состояние не зависело от оболочки.
unset STUB_NO_U32 STUB_NO_CONNMARK
lw_rules() { rules iptables mangle | grep -c -- 'connmark --mark 0x40000000/0x40000000'; }
S99_SNIPPET='MODE=apply; LATE_WATCH=auto; fw_down; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "LATE_WATCH=auto: fw_up/fw_installed"
[ "$(lw_rules)" -ge 2 ] || fail "LATE_WATCH=auto под iptables+apply: правил поздней доставки нет"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=observe; LATE_WATCH=auto; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "LATE_WATCH=auto сорвал MODE=observe"
[ "$(lw_rules)" = 0 ] || fail "LATE_WATCH=auto поставил правила в MODE=observe"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; LATE_WATCH=auto; MARK=0x40000001; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "LATE_WATCH=auto сорвал запуск при пересечении меток"
[ "$(lw_rules)" = 0 ] || fail "LATE_WATCH=auto поставил правила при пересечении меток"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; LATE_WATCH=auto; fw_up && fw_installed' s99 STUB_NO_CONNMARK=1 >/dev/null 2>&1 || fail "LATE_WATCH=auto без xt_connmark сорвал запуск"
[ "$(lw_rules)" = 0 ] || fail "LATE_WATCH=auto без xt_connmark поставил правила"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; LATE_WATCH=auto; fw_up && fw_installed' s99 STUB_FAIL_MATCH=0x40000000/0x40000000 STUB_FAIL_TOOL=iptables >/dev/null 2>&1 \
    || fail "LATE_WATCH=auto: отвергнутое ядром правило сорвало fw_up или fw_installed (шторм reapply)"
[ "$(lw_rules)" = 0 ] || fail "LATE_WATCH=auto: после отказа ядра остались правила поздней доставки"
S99_SNIPPET='MODE=apply; fw_installed' s99 >/dev/null 2>&1 || fail "LATE_WATCH=auto: после отказа ядра fw_installed ложно (шторм reapply)"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
if S99_SNIPPET='MODE=apply; LATE_WATCH=1; fw_up' s99 STUB_FAIL_MATCH=0x40000000/0x40000000 STUB_FAIL_TOOL=iptables >/dev/null 2>&1; then
    fail "LATE_WATCH=1 (явно): отвергнутое правило принято молча"
fi
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
u32_rules() { rules iptables mangle | grep -c -- '-m u32'; }
S99_SNIPPET='MODE=apply; VOICE_LATE=auto; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "VOICE_LATE=auto: fw_up/fw_installed"
[ "$(rules iptables mangle | grep -Fc -- '=0x2112A442 ')" -ge 2 ] || fail "VOICE_LATE=auto с xt_u32: правил поздних STUN нет"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; VOICE_LATE=auto; fw_up && fw_installed' s99 STUB_NO_U32=1 >/dev/null 2>&1 || fail "VOICE_LATE=auto без xt_u32 сорвал запуск"
[ "$(u32_rules)" = 0 ] || fail "VOICE_LATE=auto без xt_u32 поставил правила"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; VOICE_LATE=auto; fw_up && fw_installed' s99 STUB_FAIL_MATCH=--u32 STUB_FAIL_TOOL=iptables >/dev/null 2>&1 \
    || fail "VOICE_LATE=auto: отвергнутое ядром правило сорвало fw_up или fw_installed (шторм reapply)"
S99_SNIPPET='MODE=apply; fw_installed' s99 >/dev/null 2>&1 || fail "VOICE_LATE: после отказа ядра fw_installed ложно (шторм reapply)"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
ok "late delivery/STUN auto: on where possible, never blocks start, kernel rejection degrades without reapply storm"
S99_SNIPPET='MODE=apply; fw_down' s99 >/dev/null 2>&1 || true
ok "late delivery: opt-in connmark queue rules before the connbytes window, no duplicates with TCP_WATCH, bits validated"

# Повторный QUIC Initial (Retry/PTO) за окном CONNBYTES: правило по заголовку
# QUIC v1 Initial в обеих семьях; без xt_u32 и при отказе ядра старт не
# срывается, fw_installed учитывает метку (без шторма reapply).
quic_init_rules() { rules "$1" mangle | grep -c -- '-m u32 --u32 .*0xf0000000=0xc0000000.*-j NFQUEUE'; }
quic_init_v2_rules() { rules "$1" mangle | grep -c -- '-m u32 --u32 .*0xf0000000=0xd0000000.*0x6b3343.*-j NFQUEUE'; }
S99_SNIPPET='MODE=apply; fw_down; fw_up && fw_installed' s99 >/dev/null 2>&1 || fail "QUIC Initial: fw_up/fw_installed"
[ "$(quic_init_rules iptables)" = 1 ] || fail "QUIC Initial: ipv4 v1 rule absent/duplicated"
[ "$(quic_init_rules ip6tables)" = 1 ] || fail "QUIC Initial: ipv6 v1 rule absent/duplicated"
[ "$(quic_init_v2_rules iptables)" = 1 ] || fail "QUIC Initial: ipv4 v2 rule absent/duplicated"
[ "$(quic_init_v2_rules ip6tables)" = 1 ] || fail "QUIC Initial: ipv6 v2 rule absent/duplicated"
rules ip6tables mangle | grep -qF -- '0x4>>0x8&0xff=0x11&&0x30&0xf0000000=0xc0000000&&0x30&0xffffff=0&&0x34>>24=1' \
    || fail "QUIC Initial: ipv6 v1 u32 expression changed"
rules ip6tables mangle | grep -qF -- '0x4>>0x8&0xff=0x11&&0x30&0xf0000000=0xd0000000&&0x30&0xffffff=0x6b3343&&0x34>>24=0xcf' \
    || fail "QUIC Initial: ipv6 v2 u32 expression changed"
rules iptables mangle | grep -qF -- '0>>22&0x3C@8&0xf0000000=0xd0000000&&0>>22&0x3C@8&0xffffff=0x6b3343&&0>>22&0x3C@12>>24=0xcf' \
    || fail "QUIC Initial: ipv4 v2 u32 expression changed"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; fw_up && fw_installed' s99 STUB_NO_U32=1 >/dev/null 2>&1 \
    || fail "QUIC Initial: без xt_u32 сорвал запуск"
[ "$(quic_init_rules iptables)" = 0 ] || fail "QUIC Initial: правило поставлено без xt_u32"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
S99_SNIPPET='MODE=apply; fw_up && fw_installed' s99 STUB_FAIL_MATCH=--u32 STUB_FAIL_TOOL=iptables >/dev/null 2>&1 \
    || fail "QUIC Initial: отказ ядра сорвал fw_up/fw_installed (шторм reapply)"
[ "$(quic_init_rules iptables)" = 0 ] || fail "QUIC Initial: правило осталось после отказа ядра"
S99_SNIPPET='fw_down' s99 >/dev/null 2>&1
ok "QUIC Retry/PTO: late Initial header rule, honest fallback without xt_u32 or on kernel refusal"

# Этап 53 (ревью 30.10.2026): содержимое D2K_LATE_OUT/IN — живое состояние
# d2kd (правила точного кортежа его наблюдений, он подтвердил их готовность).
# reapply (сторож NDM, d2k-fw-heal) при живом d2kd пересобирает цепочки
# службы и прежде стирал и эти — наблюдение считалось доставляемым, а правил
# не было. Служба не трогает их содержимое, пока d2kd жив; снимает их после
# его остановки; остатки упавшего d2kd снимаются, как прежде.
rm -rf "$TMP/fw" "$TMP/run"; mkdir -p "$TMP/fw" "$TMP/run"
# DP_PID вычислен при чтении S99d2k от настоящего RUN — во фрагментах свой.
# shellcheck disable=SC2016  # раскрывает внутренняя оболочка
LWS='MODE=apply; LATE_WATCH=1; DP_PID=$RUN/d2kd.pid; STATE_DIR=$RUN/state; USER_RULES=$STATE_DIR/user-rules;'
mkdir -p "$TMP/proc/5151"
echo d2kd > "$TMP/proc/5151/comm"
echo "5151 (d2kd) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0" > "$TMP/proc/5151/stat"
echo 5151 > "$TMP/run/d2kd.pid"; echo 777 > "$TMP/run/d2kd.pid.start"
LW_OBS='-p tcp -m conntrack --ctdir ORIGINAL --ctproto 6 --ctorigsrc 192.168.1.20 --ctorigdst 203.0.113.7 --ctorigsrcport 42001 --ctorigdstport 443 -j NFQUEUE --queue-num 200 --queue-bypass'
lw_obs_count() { rules "$1" mangle | grep -cxF -- "-A $2 $LW_OBS"; }
lw_jumps() { rules "$1" mangle | grep -cxF -- "-A $2 -j $3"; }
S99_SNIPPET="$LWS fw_up" s99 >/dev/null 2>&1 || fail "LATE_WATCH fw_up (живой d2kd)"
for tool in iptables ip6tables; do
    # shellcheck disable=SC2086  # спецификация правила — отдельными словами
    for ch in D2K_LATE_OUT D2K_LATE_IN; do FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -A "$ch" $LW_OBS; done
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -N FOREIGN
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -A FOREIGN -j RETURN
done
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -I D2K_OUT 1 -s 192.168.1.50 -m comment --comment owner -j RETURN
for round in 1 2; do
    S99_SNIPPET="$LWS fw_up" s99 >/dev/null 2>&1 || fail "reapply $round (живой d2kd)"
    for tool in iptables ip6tables; do
        [ "$(lw_obs_count "$tool" D2K_LATE_OUT)" = 1 ] && [ "$(lw_obs_count "$tool" D2K_LATE_IN)" = 1 ] \
            || fail "$tool: reapply $round при живом d2kd стёр правила его наблюдений: $(rules "$tool" mangle | grep D2K_LATE)"
        [ "$(lw_jumps "$tool" D2K_OUT D2K_LATE_OUT)" = 1 ] && [ "$(lw_jumps "$tool" D2K_IN D2K_LATE_IN)" = 1 ] \
            || fail "$tool: reapply $round: переход в свои цепочки d2kd не ровно один"
        [ "$(rules "$tool" mangle | grep -cxF -- '-A FOREIGN -j RETURN')" = 1 ] || fail "$tool: reapply задел чужую цепочку"
    done
    rules iptables mangle | grep -qF -- '-A D2K_OUT -s 192.168.1.50 -m comment --comment owner -j RETURN' \
        || fail "reapply $round: исключение владельца потеряно"
done
# Откат неудавшегося reapply (fw_down) при живом d2kd — правила наблюдений целы.
S99_SNIPPET="$LWS fw_down" s99 >/dev/null 2>&1 || fail "fw_down (живой d2kd)"
for tool in iptables ip6tables; do
    [ "$(lw_obs_count "$tool" D2K_LATE_OUT)" = 1 ] || fail "$tool: fw_down при живом d2kd стёр правила его наблюдений"
done
# Остановка движка: цепочки d2kd снимаются, когда d2kd остановлен; чужое цело.
# shellcheck disable=SC2016  # раскрывает внутренняя оболочка
S99_SNIPPET="$LWS"' HL_PID=heal; CT_PID=controller;
    stop_pidfile() { [ "$1" != "$DP_PID" ] || rm -rf "$PROC_DIR/5151"; };
    legacy_http_stop() { :; }; fastnat_restore() { :; }; flowoffload_restore() { :; };
    rst_rules_down() { :; }; say() { :; }; SOCK=$RUN/no-socket;
    engine_stop' s99 >/dev/null 2>&1 || fail "engine_stop"
for tool in iptables ip6tables; do
    if rules "$tool" mangle | grep -q D2K_LATE; then fail "$tool: после остановки d2kd его цепочки остались: $(rules "$tool" mangle | grep D2K_LATE)"; fi
    [ "$(rules "$tool" mangle | grep -cxF -- '-A FOREIGN -j RETURN')" = 1 ] || fail "$tool: остановка задела чужую цепочку"
done
# Упавший d2kd (процесса нет): остатки его правил снимаются пересборкой.
S99_SNIPPET="$LWS fw_up" s99 >/dev/null 2>&1 || fail "fw_up после остановки"
# shellcheck disable=SC2086
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -A D2K_LATE_OUT $LW_OBS
S99_SNIPPET="$LWS fw_up" s99 >/dev/null 2>&1 || fail "fw_up после падения d2kd"
[ "$(lw_obs_count iptables D2K_LATE_OUT)" = 0 ] || fail "остатки упавшего d2kd пережили пересборку"
[ "$(lw_jumps iptables D2K_OUT D2K_LATE_OUT)" = 1 ] || fail "после падения d2kd переход в его цепочку не ровно один"
S99_SNIPPET='MODE=apply; fw_down' s99 >/dev/null 2>&1 || true
rm -f "$TMP/run/d2kd.pid" "$TMP/run/d2kd.pid.start"
ok "late delivery rules of a live d2kd survive reapply/rollback; removed after its stop; crash leftovers cleaned"

# Full and partial IPv6 recovery uses the same live-engine contract as IPv4.
# Keep a saved owner rule in both families and compare every rule and its order.
: > "$TMP/state/user-rules"
S99_SNIPPET='D2K_PREFLIGHT=1; D2K_PREFLIGHT_V6=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
    preflight_ipv6_available() { return 0; }; dns_excl_sync_unlocked() { :; }; fw_up' s99 >/dev/null 2>&1 || fail "IPv6 preflight setup"
for tool in iptables ip6tables; do
    check_sample "$tool" 0 'state=ok rc=0' STUB_XTABLES_BUSY=1
done
check_sample iptables 2 'state=unknown rc=4' STUB_MANGLE_UNREADABLE=1
check_sample ip6tables 2 'state=unknown rc=3' STUB_V6_MANGLE_BROKEN=1
ok "field checks wait for xtables and keep read errors separate from missing rules"
FW_STATE="$TMP/fw" "$TMP/bin/iptables" -t mangle -I D2K_OUT 1 -m comment --comment keep-owner -j RETURN
FW_STATE="$TMP/fw" "$TMP/bin/ip6tables" -t mangle -I D2K_OUT 1 -m comment --comment keep-owner -j RETURN
printf '%s\n' 'iptables -A D2K_OUT -m comment --comment keep-owner -j RETURN' \
    'ip6tables -A D2K_OUT -m comment --comment keep-owner -j RETURN' > "$TMP/state/user-rules"
rules iptables mangle | grep -vE '^-[NA] FOREIGN' > "$TMP/healthy-both-v4"
# NDM's full-table reset also erased the unrelated FOREIGN chain left by an
# earlier fixture. Compare every D2K rule and hook; D2K cannot restore it.
rules ip6tables mangle | grep -vE '^-[NA] FOREIGN' > "$TMP/healthy-both-v6"
for lost in v6 both; do
    mv "$TMP/fw/ip6tables/mangle" "$TMP/reset-$lost-v6"
    if [ "$lost" = both ]; then mv "$TMP/fw/iptables/mangle" "$TMP/reset-$lost-v4"; fi
    S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
        RUNTIME_DIR=$RUN; CONF=$RUN/test-config; : > "$CONF"; sha256sum < "$CONF" > "$RUN/fw-config.sha256";
        : > "$RUN/preflight-active"; : > "$RUN/preflight-v6-active";
        preflight_ipv6_available() { return 0; };
        running() { return 0; }; engine_stop() { return 1; }; svc_log() { :; };
        dns_excl_sync_unlocked() { :; };
        (n=0; while [ ! -d "$RUN/d2kd.health.fw6" ] && [ "$n" -lt 150 ]; do n=$((n+1)); sleep .1; done;
            [ -d "$RUN/d2kd.health.fw6" ] || exit 1; rmdir "$RUN/d2kd.health.fw6") & peer6=$!;
        if [ "$LOST" = both ]; then
            (n=0; while [ ! -d "$RUN/d2kd.health.fw4" ] && [ "$n" -lt 150 ]; do n=$((n+1)); sleep .1; done;
                [ -d "$RUN/d2kd.health.fw4" ] || exit 1; rmdir "$RUN/d2kd.health.fw4") & peer4=$!;
        fi;
        reapply auto && wait "$peer6" && { [ "$LOST" != both ] || wait "$peer4"; } && fw_installed' s99 "LOST=$lost" > "$TMP/renew-$lost.log" 2>&1 ||
        { cat "$TMP/renew-$lost.log"; fail "$lost full mangle loss restarted daemons or left rules incomplete"; }
    rules iptables mangle | grep -vE '^-[NA] FOREIGN' > "$TMP/repaired-v4"
    cmp -s "$TMP/repaired-v4" "$TMP/healthy-both-v4" ||
        { diff -u "$TMP/healthy-both-v4" "$TMP/repaired-v4" || :; fail "$lost repair changed IPv4 rules"; }
    rules ip6tables mangle | grep -vE '^-[NA] FOREIGN' > "$TMP/repaired-v6"
    cmp -s "$TMP/repaired-v6" "$TMP/healthy-both-v6" ||
        { diff -u "$TMP/healthy-both-v6" "$TMP/repaired-v6" || :; fail "$lost repair changed IPv6 rules"; }
done
ok "full IPv6 and simultaneous IPv4/IPv6 wipes preserve daemons and owner rules"
for tool in ip6tables iptables; do
    : > "$TMP/fw/$tool/mangle/D2K_PFCLR"
    check_sample "$tool" 1 'state=missing rc=0'
    FW_STATE="$TMP/fw" "$TMP/bin/$tool" -t mangle -D D2K_OUT -p tcp -m conntrack --ctdir ORIGINAL \
        -m connmark --mark 0x08000000/0x08000000 -j NFQUEUE --queue-num 2000 --queue-bypass
    S99_SNIPPET='D2K_PREFLIGHT=1; MODE=apply; LATE_WATCH=0; VOICE_LATE=0;
        RUNTIME_DIR=$RUN; CONF=$RUN/test-config; : > "$CONF"; sha256sum < "$CONF" > "$RUN/fw-config.sha256";
        : > "$RUN/preflight-active"; : > "$RUN/preflight-v6-active";
        preflight_ipv6_available() { return 0; };
        running() { return 0; }; engine_stop() { return 1; }; svc_log() { :; };
        reapply auto && fw_installed' s99 > "$TMP/partial-v6.log" 2>&1 ||
        { cat "$TMP/partial-v6.log"; fail "partial $tool preflight loss restarted the engine"; }
    rules iptables mangle | grep -vE '^-[NA] FOREIGN' | cmp -s - "$TMP/healthy-both-v4" || fail "partial repair changed IPv4 order"
    rules ip6tables mangle | grep -vE '^-[NA] FOREIGN' | cmp -s - "$TMP/healthy-both-v6" || fail "partial repair changed IPv6 order"
done
ok "partial preflight loss restores IPv4 and IPv6 rule order without restarting daemons"
FW_STATE="$TMP/fw" "$TMP/bin/ip6tables" -t mangle -D D2K_OUT -m comment --comment keep-owner -j RETURN
: > "$TMP/run/fw-ipv6-rebuilding"
S99_SNIPPET='user_rules_save' s99 >/dev/null 2>&1 || fail "owner snapshot during IPv6 fallback"
grep -qxF 'ip6tables -A D2K_OUT -m comment --comment keep-owner -j RETURN' "$TMP/state/user-rules" ||
    fail "saved IPv6 owner rule was lost while its family was rebuilding"
rm -f "$TMP/run/fw-ipv6-rebuilding"
ok "IPv6 fallback retains saved owner rules during a partial rebuild"

cat > "$TMP/bin/version-check" <<'VERSION'
#!/bin/sh
[ "$1" = --version ] && echo "d2kc release=test wire=1"
VERSION
chmod +x "$TMP/bin/version-check"
S99_SNIPPET='BIN=$RUN/../bin/version-check; running() { return 1; }; status' s99 |
    grep -q 'd2kc release=test wire=1' || fail 'status missing version'

echo "S99d2k firewall (stub): all checks passed"
