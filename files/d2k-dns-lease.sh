#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Pilot: d2k-dns-lease.sh BRIDGE ROUTER POLICY PORT
# POLICY is default, all, only:0xHEX or except:0xHEX. An unresolved policy disables the pilot.
# A single timed destination entry enables DNS for the selected bridge.
set -eu
[ "$#" = 4 ] || exit 2
bridge=$1 localip=$2 policy=$3 port=$4
case "$bridge" in br[0-9]|br[0-9][0-9]) ;; *) exit 2;; esac
case "$port" in ''|*[!0-9]*) exit 2;; esac
[ "$port" -gt 1023 ] && [ "$port" -le 65535 ] || exit 2
case "$localip" in ''|*[!0-9.]*) exit 2;; esac
awk -v ip="$localip" 'BEGIN{
    if(split(ip,a,".")!=4)exit 1
    for(i=1;i<=4;i++)if(a[i]==""||a[i]>255)exit 1
    if(!(a[1]==10||(a[1]==172&&a[2]>=16&&a[2]<=31)||(a[1]==192&&a[2]==168)))exit 1
}' || exit 2
case "$policy" in
    default|all) ;;
    only:0x*|except:0x*)
        hex=${policy#*:0x}
        case "$hex" in ''|*[!0-9a-fA-F]*) exit 2;; esac
        [ "${#hex}" -le 8 ] && [ "$((0x$hex))" -ne 0 ] || exit 2 ;;
    *) exit 2 ;;
esac
setname=d2k_dns_$port
set6=d2k_dns6_$port
ip6=${D2K_DNS_PILOT_LAN6:-}
case "$ip6" in '') ;; *[!0-9a-fA-F:]*) exit 2;; fe80:*) ;; *) exit 2;; esac
# Keenetic xtables 1.4.21 has only unlimited -w. Never block teardown
# indefinitely. Retry resource contention in this helper, off the event loop.
xt() {
    tries=0
    while :; do
        "$@" && return 0
        rc=$?
        [ "$rc" = 4 ] && [ "$tries" -lt 8 ] || return "$rc"
        tries=$((tries+1))
        if command -v usleep >/dev/null; then usleep 100000; else sleep 1; fi
    done
}
rule() {
    op=$1 proto=$2
    set -- -i "$bridge" -d "${3:-$localip}" -p "$proto" --dport 53
    case "$policy" in
        default) set -- "$@" -m mark --mark 0x0/0xffffffff ;;
        only:*) set -- "$@" -m mark --mark "0x$hex/0xffffffff" ;;
        except:*) set -- "$@" -m mark ! --mark "0x$hex/0xffffffff" ;;
    esac
    if [ "$4" = "$localip" ]; then
        xt iptables -t nat "$op" PREROUTING "$@" -m set --match-set "$setname" dst -j REDIRECT --to-ports "$port"
    else
        xt ip6tables -t nat "$op" PREROUTING "$@" -m set --match-set "$set6" dst -j DNAT --to-destination "[$ip6]:$port"
    fi
}
repair() {
    # A router firewall reload can drop just one family while leaving
    # the timed sets alive. Treat a failed check as inconclusive until
    # a complete listing confirms that this set/protocol pair is absent.
    if rule -C "$1" "$2" 2>/dev/null; then return 0; else status=$?; fi
    [ "$status" = 1 ] || return 0
    listing=$(xt "$3" -t nat -S PREROUTING 2>/dev/null) || return 0
    case "$listing" in '-P PREROUTING '*) ;; *) return 0 ;; esac
    while IFS= read -r entry; do
        case " $entry " in
            *" --match-set $4 dst "*)
                case " $entry " in *" -p $1 "*) return 0 ;; esac ;;
        esac
    done <<RULES
$listing
RULES
    rule -I "$1" "$2" 2>/dev/null || :
}
remove_set() {
    # A failed delete can leave the set referenced even after a flush.
    # Reconcile only our exact two rules before giving up the name.
    ipset destroy "$1" 2>/dev/null && return 0
    for proto in udp tcp; do
        if rule -C "$proto" "$2" 2>/dev/null; then
            rule -D "$proto" "$2" 2>/dev/null || :
        fi
    done
    ipset destroy "$1" 2>/dev/null || :
}
cleanup() {
    trap - EXIT INT TERM HUP
    if [ -n "$ip6" ]; then
        ipset flush "$set6" 2>/dev/null || :
        for proto in udp tcp; do
            rule -D "$proto" "$ip6" 2>/dev/null || :
            conntrack -D -f ipv6 -p "$proto" --orig-dst "$ip6" --orig-port-dst 53 \
                --reply-src "$ip6" --reply-port-src "$port" >/dev/null 2>&1 || :
        done
        remove_set "$set6" "$ip6"
    fi
    ipset flush "$setname" 2>/dev/null || :
    for proto in udp tcp; do
        rule -D "$proto" 2>/dev/null || :
        conntrack -D -p "$proto" --orig-dst "$localip" --orig-port-dst 53 \
            --reply-src "$localip" --reply-port-src "$port" >/dev/null 2>&1 || :
    done
    remove_set "$setname" "$localip"
}
if [ "${D2K_DNS_RECOVER:-0}" = 1 ]; then cleanup; exit; fi
command -v conntrack >/dev/null
installed=0
while read -r ttl; do
    case "$ttl" in ''|*[!0-9]*) exit 2;; esac
    [ "$ttl" -le 30 ] || exit 2
    if [ "$ttl" -eq 0 ]; then
        if [ "$installed" = 1 ]; then cleanup; installed=0; fi
        continue
    fi
    if [ "$installed" = 0 ]; then
        ipset create "$setname" hash:ip family inet hashsize 64 maxelem 1 timeout 30
        trap cleanup EXIT
        trap 'exit 1' INT TERM HUP
        if [ -n "$ip6" ]; then
            ipset create "$set6" hash:ip family inet6 hashsize 64 maxelem 1 timeout 30
            rule -I udp "$ip6"
            rule -I tcp "$ip6"
        fi
        rule -I udp
        rule -I tcp
        installed=1
    else
        for proto in udp tcp; do
            repair "$proto" "$localip" iptables "$setname"
            if [ -n "$ip6" ]; then repair "$proto" "$ip6" ip6tables "$set6"; fi
        done
    fi
    if [ -n "$ip6" ]; then ipset add "$set6" "$ip6" timeout "$ttl" -exist; fi
    ipset add "$setname" "$localip" timeout "$ttl" -exist
done
