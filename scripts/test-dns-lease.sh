#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Local mock only. No arguments. No router or real firewall changes.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export LOG="$tmp/log"
for tool in iptables ipset conntrack; do
    cat > "$tmp/$tool" <<'STUB'
#!/bin/sh
echo "${0##*/} $*" >> "$LOG"
STUB
    chmod +x "$tmp/$tool"
done
export PATH="$tmp:$PATH"
helper=$(dirname "$0")/../files/d2k-dns-lease.sh
for mode in all only:0xffffaaa except:0xffffaaa; do
    : >"$LOG"
    printf '25\n28\n0\n' | sh "$helper" br0 192.168.1.1 "$mode" 50123
    [ "$(grep -c 'iptables -t nat -I PREROUTING' "$LOG")" = 2 ]
    [ "$(grep -c 'iptables -t nat -D PREROUTING' "$LOG")" = 2 ]
    [ "$(grep -c 'ipset add d2k_dns_50123 192.168.1.1 timeout' "$LOG")" = 2 ]
    [ "$(grep -c 'conntrack -D .* --reply-port-src 50123' "$LOG")" = 2 ]
    if grep -Eq ' -s |--orig-src|NFQUEUE' "$LOG"; then exit 1; fi
    case "$mode" in
        all) if grep -q -- '--mark' "$LOG"; then exit 1; fi ;;
        only:*) grep -q -- '-m mark --mark 0xffffaaa/0xffffffff' "$LOG" ;;
        except:*) grep -q -- '-m mark ! --mark 0xffffaaa/0xffffffff' "$LOG" ;;
    esac
done
for mode in none '' only:0x0 except:0xinvalid; do
    : >"$LOG"
    if echo 10 | sh "$helper" br0 192.168.1.1 "$mode" 50123; then exit 1; fi
    [ ! -s "$LOG" ]
done
: >"$LOG"
printf '25\n0\n' | sh "$helper" br0 192.168.1.1 default 50123
[ "$(grep -c -- '-m mark --mark 0x0/0xffffffff' "$LOG")" = 4 ]
cp "$tmp/iptables" "$tmp/ip6tables"
: >"$LOG"
printf '28\n0\n' | D2K_DNS_PILOT_LAN6=fe80::1 sh "$helper" br0 192.168.1.1 default 50123
[ "$(grep -c 'ip6tables -t nat -I PREROUTING .* -d fe80::1 .*--dport 53 .*--to-destination \[fe80::1\]:50123' "$LOG")" = 2 ]
[ "$(grep -c 'ip6tables -t nat -D PREROUTING' "$LOG")" = 2 ]
# Simulate a competing xtables writer at the last TCP deletion.
cat >"$tmp/iptables" <<'MOCK'
#!/bin/sh
case "$*" in
    *' -D PREROUTING '*' -p tcp '*)
        if [ ! -e "$LOG.busy" ]; then touch "$LOG.busy"; exit 4; fi ;;
esac
echo "iptables $*" >> "$LOG"
MOCK
: >"$LOG"
printf '25\n0\n26\n0\n' | sh "$helper" br0 192.168.1.1 default 50123
[ "$(grep -c 'iptables -t nat -D PREROUTING' "$LOG")" = 4 ]
echo 'shared DNS lease OK'
# Simulate a firewall reload between renewals. A temporary check/list
# error must not duplicate a surviving rule. A renewal can repair one
# missing rule, or a complete loss, without a new controller.
cat > "$tmp/ipset" <<'MOCK'
#!/bin/sh
echo "ipset $*" >> "$LOG"
if [ "$1 $2" = 'add d2k_dns_50123' ];then
    echo "$5" > "$LOG.ttl"
    case "$5" in
        27) rm "$LOG.ip6tables.udp" ;;
        26) rm "$LOG.iptables.tcp" "$LOG.iptables.udp" ;;
    esac
fi
MOCK
cat > "$tmp/iptables" <<'MOCK'
#!/bin/sh
set -eu
tool=${0##*/}
echo "$tool $*" >> "$LOG"
ttl=$(cat "$LOG.ttl" 2>/dev/null || echo 0)
case "$3" in
    -S)
        [ "$ttl" != 25 ] || exit 1
        echo '-P PREROUTING ACCEPT'
        for p in udp tcp;do
            f=$LOG.$tool.$p
            if [ -f "$f" ];then cat "$f";fi
        done
        exit 0 ;;
esac
case " $* " in
    *' -p tcp '*) proto=tcp ;;
    *' -p udp '*) proto=udp ;;
    *) exit 2 ;;
esac
f=$LOG.$tool.$proto
case "$3" in
    -C) [ "$ttl" != 24 ] && [ "$ttl" != 25 ] && [ -f "$f" ] ;;
    -I) [ ! -f "$f" ] || { echo 'duplicate' >> "$LOG";exit 1; }
        shift 3;echo "-A $*" > "$f" ;;
    -D) rm "$f" ;;
    *) exit 2 ;;
esac
MOCK
cp "$tmp/iptables" "$tmp/ip6tables"
: > "$LOG"
printf '27\n26\n25\n24\n23\n22\n0\n' | D2K_DNS_PILOT_LAN6=fe80::1 sh "$helper" br0 192.168.1.1 default 50123
[ "$(grep -c '^iptables -t nat -I PREROUTING' "$LOG")" = 4 ]
[ "$(grep -c '^ip6tables -t nat -I PREROUTING' "$LOG")" = 3 ]
[ "$(grep -c '^ip6tables -t nat -I PREROUTING .* -p tcp ' "$LOG")" = 1 ]
[ "$(grep -c '^ip6\{0,1\}tables -t nat -D PREROUTING' "$LOG")" = 4 ]
[ "$(grep -c 'duplicate' "$LOG")" = 0 ]
echo 'DNS renewal repairs partial and full reloads without duplicates OK'
