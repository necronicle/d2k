#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Set up the Home resolver environment for start-stop-daemon. A missing
# prerequisite leaves native DNS and legacy ownership records untouched.
set -eu
[ "$#" -gt 0 ] || exit 2
dir=$(dirname "$0")
unset D2K_DNS_MIGRATE D2K_DNS_PILOT_HOSTS D2K_DNS_PILOT_LAN6
prepare_dns() {
    for tool in ndmc ip iptables ipset conntrack curl; do
        command -v "$tool" >/dev/null || return 1
    done
    [ -x "$dir/d2k-dns-lease.sh" ] && [ -s "$dir/files/meta-ranges.txt" ] || return 1
    home=$(LD_LIBRARY_PATH='' ndmc -c 'show interface Home') || return 1
    addr=$(printf '%s\n' "$home" | awk '$1=="address:" && $2 ~ /^[0-9.]+$/ {print $2;exit}')
    [ -n "$addr" ] || return 1
    link=$(ip -o -4 addr show | awk -v ip="$addr" '
        $2~/^br[0-9][0-9]?$/ && $3=="inet" && split($4,a,"/")==2 && a[1]==ip {n++;v=$2":"a[2]}
        END{if(n!=1)exit 1;print v}') || return 1
    cfg=$(LD_LIBRARY_PATH='' ndmc -c 'show running-config') || return 1
    [ -n "$cfg" ] || return 1
    hosts=$(printf '%s\n' "$cfg" | awk '$1=="ip" && $2=="host" && !seen[$3]++ {print $3}') || return 1
    unset cfg home
    [ "${#hosts}" -lt 65536 ] || return 1
    export D2K_DNS_PILOT_HOSTS="$hosts" D2K_DNS_PILOT_LAN="$addr"
    export D2K_DNS_PILOT_BRIDGE="${link%:*}" D2K_DNS_PILOT_PREFIX="${link#*:}"
    export D2K_DNS_PILOT_LEASE="$dir/d2k-dns-lease.sh" D2K_DNS_PILOT_POLICY=default
    v6=$(ip -o -6 addr show "$D2K_DNS_PILOT_BRIDGE" scope link | awk '$3=="inet6" && $4~/^fe80:/ {split($4,a,"/");print a[1];exit}')
    if [ -n "$v6" ]; then export D2K_DNS_PILOT_LAN6="$v6"; fi
    for file in dns-legacy-wa.pending instagram-ip-hosts.tsv thumbnail-dns.owner instagram-ip-hosts.tsv.save-pending; do
        if [ -f "$dir/state/$file" ]; then
            export D2K_DNS_MIGRATE="$dir/d2k-dns-migrate.sh"
            break
        fi
    done
}
prepare_dns || echo 'd2k: DNS cache unavailable, keeping native DNS and ip host' >&2
exec "$@"
