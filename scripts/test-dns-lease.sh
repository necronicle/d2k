#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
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
