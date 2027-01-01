#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# shellcheck disable=SC1091,SC2329,SC2034 # dynamic shell fixtures or runtime config
set -eu
task_tmp=$(mktemp -d)
trap 'rm -rf "$task_tmp"' EXIT HUP INT TERM
# The service initialises this path before dispatch. Start on a Keenetic fixture.
OPENWRT_RELEASE=$task_tmp/openwrt_release
awk '/^(policy_mark|policy_args|openwrt_selector|openwrt_mark_number|openwrt_firewall_policy)\(\)/,/^}/' files/S99d2k > "$task_tmp/functions"
. "$task_tmp/functions"
ndmc() { cat "$task_tmp/input"; }
cat > "$task_tmp/input" <<'FIXTURE'
policy, name = Policy7, description = D2Ktest:
  mark: aa
policy, name = D2Ktest, description = Work:
  mark: bb
FIXTURE
[ "$(policy_mark D2Ktest)" = bb ] || { echo 'ID/description collision selected a different policy' >&2;exit 1; }
[ "$(policy_mark Work)" = bb ]
cat > "$task_tmp/input" <<'FIXTURE'
policy, name = Policy7, description = Shared:
  mark: aa
policy, name = Policy8, description = Shared:
  mark: bb
FIXTURE
[ -z "$(policy_mark Shared)" ] || { echo 'ambiguous description must fail closed' >&2;exit 1; }
[ "$(policy_mark Policy7)" = aa ]
KEENETIC_POLICY=Policy7
KEENETIC_POLICY_EXCLUDE=1
[ "$(policy_args)" = '--except-mark 0xaa/0xffffffff' ]
CONF=$task_tmp/config
ndmc() { cat "$task_tmp/input"; return 1; }
[ "$(policy_args)" = '--only-mark none' ]
KEENETIC_POLICY_EXCLUDE=0
[ -z "$(policy_mark Policy7)" ] || { echo 'failed ndmc read selected a policy from partial output' >&2;exit 1; }
printf '%s\n' 'policy selection: exact ID wins; unique description retained; ambiguous description is refused'

touch "$OPENWRT_RELEASE"
# BusyBox test may compare integers as signed 32-bit even on ARM64.
[ "$(openwrt_mark_number 65536)" = 10000 ]
[ "$(openwrt_mark_number 2147483648)" = 80000000 ]
[ "$(openwrt_mark_number 4294967295)" = ffffffff ]
for value in 4294967296 4294967300 9999999999 10000000000 0x100000000; do
    if openwrt_mark_number "$value" >/dev/null; then
        echo "out-of-range OpenWrt mark accepted: $value" >&2
        exit 1
    fi
done
# Exercise the native MARK reader with the same field accessors used by UCI.
config_get_bool() { enabled=1; }
config_get() {
    case "$3" in
        target) target=MARK ;;
        set_mark) value=65536/0xff0000 ;;
    esac
}
openwrt_policies() {
    openwrt_firewall_policy lan_clients
    printf 'route.pbr_wan\tpbr_wan\t20000/0xff0000\n'
}
KEENETIC_POLICY=mark.10000.ff0000
[ "$(policy_args)" = '--only-mark 0x10000/0xff0000' ]
KEENETIC_POLICY=route.pbr_wan
[ "$(policy_args)" = '--only-mark 0x20000/0xff0000' ]
KEENETIC_POLICY_EXCLUDE=1
[ "$(policy_args)" = '--except-mark 0x20000/0xff0000' ]
KEENETIC_POLICY=route.removed
[ "$(policy_args)" = '--only-mark none' ]
printf '%s\n' 'OpenWrt: native group and routing-table masks preserved; missing selection serves no clients'

# ISSUE #63: KeeneticOS 5.01 — ndmc из Entware не инициализируется, метку
# задают вручную в /opt/d2k/config. Значение принимается с 0x и без.
KEENETIC_POLICY_MARK=0xffffaaa
[ "$(policy_mark Policy0)" = ffffaaa ] || { echo 'manual policy mark with 0x was not used' >&2; exit 1; }
KEENETIC_POLICY_MARK=ffffaaa
[ "$(policy_mark Policy0)" = ffffaaa ] || { echo 'manual policy mark without 0x was not used' >&2; exit 1; }
KEENETIC_POLICY_MARK=zzz
[ -z "$(policy_mark Policy0)" ] || { echo 'invalid manual policy mark was accepted' >&2; exit 1; }
unset KEENETIC_POLICY_MARK
printf '%s\n' 'manual policy mark (issue #63): ok'
