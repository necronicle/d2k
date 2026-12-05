#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

# Issue 63: on KeeneticOS 5.01 `ndmc -c "show ip policy"` started from the
# Entware environment dies with «Cli::Main: failed to initialize» — Entware's
# LD_PRELOAD/LD_LIBRARY_PATH make ndmc initialise with foreign libraries. The
# service must therefore repeat an empty read from a cleaned environment, and
# the owner must be able to give the mark by hand (KEENETIC_POLICY_MARK) when
# ndmc cannot be started at all.
#
# The ndmc double below behaves like the router: it refuses to answer while any
# Entware variable is set, and only answers when PATH is the cleaned one. That
# is the whole point of the test — a double which always answers would pass
# with the old code too.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
S99=$ROOT/files/S99d2k
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "PASS: $*"; }

mkdir -p "$TMP/bin" "$TMP/state"
cat > "$TMP/bin/ndmc" <<'EOF'
#!/bin/sh
[ -n "${NDMC_LOG:-}" ] && printf '%s\n' "$*" >> "$NDMC_LOG"
# NDMC_BROKEN=1 — ndmc never starts, as on the owner's router (issue 63).
[ -n "${NDMC_BROKEN:-}" ] && { echo "ndm: ndmc: system failed [0xffd0062]. Cli::Main: failed to initialize" >&2; exit 1; }
if [ -n "${LD_PRELOAD:-}${LD_LIBRARY_PATH:-}${LD_LIBRARY_PATH_OPT:-}${PYTHONPATH:-}${PYTHONHOME:-}" ]; then
    echo "ndm: ndmc: system failed [0xffd0062]. Cli::Main: failed to initialize" >&2
    exit 1
fi
[ "$PATH" = /usr/sbin:/usr/bin:/sbin:/bin ] || { echo "ndmc: PATH is not cleaned: $PATH" >&2; exit 3; }
[ "$1" = -c ] && [ "$2" = 'show ip policy' ] || exit 2
printf '%s\n' \
    '           policy, name = Policy0, description = VPN политика: ' \
    '                 mark: ffffaaa' \
    '           policy, name = D2Ktest: ' \
    '                 mark: ffffaac'
EOF
chmod +x "$TMP/bin/ndmc"

# Only the function part of the service script is sourced: the rest starts
# processes and touches the router.
# shellcheck disable=SC2016  # literal text searched for in S99d2k
CASE_LINE=$(grep -n '^case "$1" in' "$S99" | head -1 | cut -d: -f1)
[ -n "$CASE_LINE" ] || fail "S99d2k layout changed: no 'case \"\$1\" in'"
head -n "$((CASE_LINE - 1))" "$S99" > "$TMP/s99funcs.sh"

# Runs a snippet with the S99d2k functions. The caller's Entware variable is
# set for the whole inner shell, exactly as it is when the service starts from
# /opt/etc/init.d; PATH is put back in front after sourcing because S99d2k
# assigns its own.
s99() {
    # shellcheck disable=SC2016  # expanded by the inner shell
    env LD_LIBRARY_PATH_OPT=/opt/lib "$@" sh -c '
        . "$1/s99funcs.sh"
        PATH="$1/bin:$PATH"
        export PATH
        OPENWRT_RELEASE=/nonexistent
        CONF=/nonexistent/config
        shift
        eval "$1"
    ' sh "$TMP" "$S99_SNIPPET"
}

# --- (a) ndmc from Entware's environment dies, the cleaned retry answers -----
: > "$TMP/ndmc.log"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark Policy0' s99 NDMC_LOG="$TMP/ndmc.log" 2>/dev/null)" = ffffaaa ] \
    || fail "the cleaned ndmc retry must return the policy mark"
[ "$(wc -l < "$TMP/ndmc.log" | tr -d ' ')" = 2 ] \
    || fail "ndmc must be asked twice: dirty environment first, then cleaned"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark "VPN политика"' s99 NDMC_LOG="$TMP/ndmc.log" 2>/dev/null)" = ffffaaa ] \
    || fail "the policy description must resolve through the cleaned retry"
ok "ndmc: an empty read is repeated without Entware's environment"

# --- (b) manual mark: no ndmc at all ----------------------------------------
: > "$TMP/ndmc.log"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=0xffffaaa NDMC_LOG="$TMP/ndmc.log" 2>/dev/null)" = ffffaaa ] \
    || fail "KEENETIC_POLICY_MARK=0xffffaaa must be used as the mark"
[ ! -s "$TMP/ndmc.log" ] || fail "a manual mark must not start ndmc at all"
# shellcheck disable=SC2016  # expanded by the inner shell
S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=0xffffaaa 2>&1 >/dev/null | grep -q 'ручная' \
    || fail "the journal must say why the mark was taken (manual mark)"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=0XFFFFAAA 2>/dev/null)" = FFFFAAA ] \
    || fail "0X prefix and upper case hex are a valid manual mark"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 KEENETIC_POLICY_MARK=ffffaaa)" = "--only-mark 0xffffaaa/0xffffffff" ] \
    || fail "a manual mark alone must restrict the datapath to that mark"
ok "KEENETIC_POLICY_MARK: the owner's mark works without ndmc"

# --- (c) garbage in the key: ignored with a warning -------------------------
# A bad value is not used, but it does not disable the ndmc path either.
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=zzz 2>/dev/null)" = ffffaaa ] \
    || fail "a non-hex KEENETIC_POLICY_MARK must be ignored, not used"
# shellcheck disable=SC2016  # expanded by the inner shell
S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=zzz 2>&1 >/dev/null | grep -q 'не hex-метка' \
    || fail "a non-hex KEENETIC_POLICY_MARK must be reported"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=123456789 2>/dev/null)" = ffffaaa ] \
    || fail "a mark wider than 32 bits must be ignored"
# shellcheck disable=SC2016  # expanded by the inner shell
S99_SNIPPET='policy_mark Policy0' s99 KEENETIC_POLICY_MARK=123456789 2>&1 >/dev/null | grep -q 'не hex-метка' \
    || fail "a mark wider than 32 bits must be reported"
ok "KEENETIC_POLICY_MARK: a non-hex value is ignored and reported"

# --- (d) neither path works: empty, and the message names both --------------
# shellcheck disable=SC2016  # expanded by the inner shell
[ -z "$(S99_SNIPPET='policy_mark Policy0' s99 NDMC_BROKEN=1 2>/dev/null)" ] \
    || fail "without a manual mark a broken ndmc must give no mark"
# shellcheck disable=SC2016  # expanded by the inner shell
[ "$(S99_SNIPPET='policy_args 2>/dev/null' s99 NDMC_BROKEN=1 KEENETIC_POLICY=Policy0)" = "--only-mark none" ] \
    || fail "an unknown policy must serve no device"
# shellcheck disable=SC2016  # expanded by the inner shell
message=$(S99_SNIPPET='policy_args 2>&1 >/dev/null' s99 NDMC_BROKEN=1 KEENETIC_POLICY=Policy0)
case $message in
    *KEENETIC_POLICY_MARK*) ;;
    *) fail "the failure message must name KEENETIC_POLICY_MARK: $message" ;;
esac
case $message in
    *ndmc*) ;;
    *) fail "the failure message must name ndmc: $message" ;;
esac
# shellcheck disable=SC2016  # expanded by the inner shell
[ -z "$(S99_SNIPPET='policy_args 2>/dev/null' s99)" ] || fail "no policy keys: no datapath key"
ok "no mark at all: nothing is filtered and both remedies are named"

# --- status: the same two remedies, and the manual mark is shown ------------
# shellcheck disable=SC2016  # expanded by the inner shell
line=$(S99_SNIPPET='policy_status_line' s99 KEENETIC_POLICY_MARK=0xffffaaa 2>/dev/null)
case $line in
    *"ручная метка 0xffffaaa"*) ;;
    *) fail "status must show the manual mark: $line" ;;
esac
# shellcheck disable=SC2016  # expanded by the inner shell
line=$(S99_SNIPPET='policy_status_line' s99 KEENETIC_POLICY=Policy0 2>/dev/null)
case $line in
    *"«Policy0»"*"метка 0xffffaaa"*) ;;
    *) fail "status must show the policy and its mark: $line" ;;
esac
# shellcheck disable=SC2016  # expanded by the inner shell
line=$(S99_SNIPPET='policy_status_line' s99 KEENETIC_POLICY=Nope 2>/dev/null)
case $line in
    *ndmc*KEENETIC_POLICY_MARK*) ;;
    *) fail "status must name ndmc and KEENETIC_POLICY_MARK: $line" ;;
esac
ok "status: the manual mark is shown, and both remedies are named"

echo "s99 policy mark PASS"
