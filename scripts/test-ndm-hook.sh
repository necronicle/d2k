#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# See LICENSE and THIRD_PARTY_NOTICES.md.

# No real init, network, firewall, or router paths. Exercise the installed
# hook contract and the two service loops, with a controlled clock.
set -eu
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
mkdir "$t/bin" "$t/runtime" "$t/log" "$t/state"
D2K_RUNTIME_DIR=$t/runtime
HEAL=$t/heal
INIT_SCRIPT=$t/init
HEAL_LOCK=$t/repair.lock
HEAL_LAST=$t/repair.last
export t D2K_RUNTIME_DIR HEAL INIT_SCRIPT HEAL_LOCK HEAL_LAST
cp "$root/files/d2k-fw-heal.sh" "$HEAL"
# Route even the old, synchronous Telegram call to a double.
sed "s|/opt/etc/init.d/S99d2k|$INIT_SCRIPT|g" "$root/files/001-d2k.sh" > "$t/hook"
cat > "$INIT_SCRIPT" <<'EOF'
#!/bin/sh
echo "${D2K_HEAL_SOURCE:-tg} $*" >> "$t/calls"
case "$1" in
    status)
        echo 'датапат: работает'
        if [ ! -f "$t/missing" ]; then echo 'правила: стоят'; fi ;;
    reapply) rm "$t/missing" ;;
    dns-ensure|telegram-reapply)
        if [ "$1" = "${REPEAT:-}" ] && [ ! -f "$t/again" ]; then
            : > "$t/again"
            table=nat sh "$t/hook"
            exit 1
        fi
        if [ "$1" = "${STALL:-}" ]; then
            sleep 1
            echo "$1" >> "$t/waited"
        fi ;;
esac
EOF
chmod +x "$INIT_SCRIPT" "$HEAL"
hook() { table="$1" type="${2:-iptables}" sh "$t/hook"; }
: > "$t/calls"
(STALL=dns-ensure hook mangle)
(STALL=telegram-reapply hook nat ip6tables)
if [ -s "$t/waited" ]; then cat "$t/waited" >&2; fail "NDM waited for slow work"; fi
[ ! -s "$t/calls" ] || fail "NDM invoked a service"
echo 'NDM returns before DNS and Telegram checks: PASS'

fw=$D2K_RUNTIME_DIR/ndm-fw.pending
tg=$D2K_RUNTIME_DIR/ndm-tg.pending
[ -f "$fw" ] && [ -f "$tg" ] || fail "nat notifications"
rm "$fw" "$tg"
for tbl in '' filter raw security; do hook "$tbl"; done
[ ! -e "$fw" ] && [ ! -e "$tg" ] || fail "unrelated table"
(D2K_RUNTIME_DIR="$t/absent" hook nat)
[ ! -e "$t/absent" ] || fail "created runtime while stopped"
ln -s "$D2K_RUNTIME_DIR" "$t/link"
(D2K_RUNTIME_DIR="$t/link" hook nat)
[ ! -e "$fw" ] && [ ! -e "$tg" ] || fail "followed runtime symlink"
echo keep > "$t/other"
ln -s "$t/other" "$fw"
hook mangle
[ "$(cat "$t/other")" = keep ] || fail "followed flag symlink"
rm "$fw"
hook mangle ip6tables
[ -f "$fw" ] && [ ! -e "$tg" ] || fail "mangle must only wake D2K"
# No commands from Entware should be needed inside the callback.
table=nat PATH=/nonexistent /bin/sh "$t/hook"
[ -f "$tg" ] || fail "minimal NDM PATH"
echo 'NDM tables, stopped service and private runtime: PASS'

# Run the exact loop passed to sh -c by S99. Control only its sleep.
sed -n '/^    WATCHLOOP="/,/^    done"$/p' "$root/files/S99d2k" > "$t/watch-def"
[ -s "$t/watch-def" ] || fail "missing S99 watch loop"
RUNTIME_DIR=$D2K_RUNTIME_DIR
RUN=$t
FW_BACKEND=iptables
HEAL_EVERY=6
export RUNTIME_DIR RUN FW_BACKEND HEAL_EVERY
# shellcheck disable=SC1091
. "$t/watch-def"
# The last fake sleep exits the loop, not the child process.
run_loop() {
    : > "$t/ticks"
    TICKS=$1 sh -c '
        sleep() {
            echo "$1" >> "$t/ticks"
            TICKS=$((TICKS - 1))
            [ "$TICKS" -gt 0 ] || exit 0
        }
    '"$WATCHLOOP"
}
run_loop 1
[ ! -e "$fw" ] && [ -f "$tg" ] || fail "D2K failed to claim only its own event"
grep -qx 'ndm dns-ensure' "$t/calls" || fail "missing NDM check"
# Concurrent triggers must leave one request for each worker.
: > "$t/calls"
i=0
while [ "$i" -lt 24 ]; do
    hook nat &
    i=$((i + 1))
done
wait
[ ! -s "$t/calls" ] || fail "burst started service inside hook"
(REPEAT=dns-ensure; export REPEAT; run_loop 5)
[ "$(grep -cx 'ndm dns-ensure' "$t/calls")" = 2 ] || fail "coalesced or repeated D2K event"
[ "$(grep -cx 'watchdog dns-ensure' "$t/calls")" = 1 ] || fail "periodic D2K check"
[ ! -e "$fw" ] && [ -f "$tg" ] || fail "D2K consumed Telegram request"
echo 'D2K concurrent events, second reset during failure and periodic check: PASS'

# Use the real Telegram watchdog with no external traffic or delays.
# A single transport probe is allowed per minute, even with NDM events.
rm "$t/again"
: > "$t/calls"
cat > "$t/bin/curl" <<'EOF'
#!/bin/sh
echo probe >> "$t/calls"
exit 0
EOF
cat > "$t/d2k-tg-firewall.sh" <<'EOF'
#!/bin/sh
echo "firewall $*" >> "$t/calls"
EOF
chmod +x "$t/bin/curl" "$t/d2k-tg-firewall.sh"
printf '%s\n' "$(( $(date +%s) + 3600 ))" > "$D2K_RUNTIME_DIR/tg-general.map"
sed -e "s@^PATH=.*@PATH=$t/bin:/opt/bin:/usr/bin:/bin@" -e "s@^DIR=.*@DIR=$t@" \
    -e "s@^INIT=.*@INIT=$INIT_SCRIPT@" -e "s@/opt/etc/ndm/netfilter.d/001-d2k.sh@$t/hook@g" \
    "$root/files/d2k-tg-watchdog.sh" > "$t/tg-watch"
chmod +x "$t/hook"
REPEAT=telegram-reapply sh -c '
    slept=0
    sleep() {
        slept=$((slept + $1))
        if [ "$slept" -gt 60 ]; then exit 0; fi
    }
    . "$t/tg-watch"
'
[ "$(grep -cx 'tg telegram-reapply' "$t/calls")" = 2 ] || fail "Telegram event or retry lost"
[ ! -e "$tg" ] && [ -f "$fw" ] || fail "Telegram consumed D2K request"
[ "$(grep -cx probe "$t/calls")" = 2 ] || fail "Telegram probe cadence changed"
[ "$(grep -cx 'firewall heal' "$t/calls")" = 2 ] || fail "periodic Telegram heal"
echo 'Telegram independent events, second reset during failure and periodic probe: PASS'

# The preceding repair can still hold the lock, or have just released it.
# Advance the timestamp instead of sleeping for the 15 s cooldown.
: > "$t/calls"
: > "$t/missing"
date +%s > "$HEAL_LAST"
run_loop 2
[ -f "$fw" ] && [ -f "$t/missing" ] || fail "event lost during repair cooldown"
echo 0 > "$HEAL_LAST"
mkdir "$HEAL_LOCK"
run_loop 2
[ -f "$fw" ] && [ -f "$t/missing" ] || fail "event lost during active repair"
rmdir "$HEAL_LOCK"
run_loop 2
[ ! -e "$fw" ] && [ ! -e "$t/missing" ] || fail "second repair never ran"
[ "$(grep -cx 'ndm reapply auto' "$t/calls")" = 1 ] || fail "duplicate repair"
echo 'D2K event survives cooldown and active repair: PASS'
echo 0 > "$HEAL_LAST"
: > "$t/missing"
mkdir "$HEAL_LOCK"
hook mangle
sleep 1
(LOCK_STALE=0; export LOCK_STALE; run_loop 3)
[ ! -d "$HEAL_LOCK" ] && [ ! -e "$fw" ] && [ ! -e "$t/missing" ] ||
    fail "abandoned lock prevented the next repair"
echo 'D2K stale lock recovery: PASS'

# A busy repair lock must not suppress the ordinary crash and health checks.
: > "$t/calls"
echo 0 > "$HEAL_LAST"
mkdir "$HEAL_LOCK"
hook mangle
run_loop 4
[ -f "$fw" ] || fail "pending retry discarded by periodic pass"
[ "$(grep -cx 'watchdog recover' "$t/calls")" = 2 ] ||
    fail "pending NDM retry starved the independent watchdog"
rmdir "$HEAL_LOCK"
run_loop 1
[ ! -e "$fw" ] || fail "pending event not claimed after lock release"
echo 'Periodic D2K recovery continues during NDM deferral: PASS'
