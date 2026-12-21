#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Retire legacy ip host pairs only. --hosts returns the protected names
# to the controller after NDM has confirmed the migration.
set -eu
umask 077
state=${D2K_DIR:-/opt/d2k}/state
manifest=$state/instagram-ip-hosts.tsv
thumb=$state/thumbnail-dns.owner
foreign=${D2K_Z2K_PINS:-/opt/zapret2/.z2k-meta-media-owned}
pending=$manifest.save-pending
legacy=$state/dns-legacy-wa.pending
[ -f "$manifest" ] || [ -f "$thumb" ] || [ -f "$pending" ] || [ "${1:-}" = --hosts ] || exit 0
work=$(mktemp -d /tmp/d2k-dns-migrate.XXXXXX)
trap 'rm -rf "$work"' EXIT
ndm() { LD_LIBRARY_PATH='' ndmc -c "$1"; }
snapshot() {
    cfg=$(ndm 'show running-config') || return 1
    [ -n "$cfg" ] || return 1
    printf '%s\n' "$cfg" | awk '$1=="ip" && $2=="host" && NF>=4 {print $3,$4}' >"$work/live"
    unset cfg
}
snapshot
: > "$work/foreign"
if [ -e "$foreign" ]; then
    awk 'NF>=2 {print tolower($1),$2}' "$foreign" >"$work/foreign"
fi
: > "$work/owned"
if [ -e "$manifest" ]; then
    awk '
        NF==2 && $1~/(^|[.])(instagram[.]com|cdninstagram[.]com|facebook[.]com|fbcdn[.]net|whatsapp[.](com|net))$/ {
            if ($1~/(^|[.])whatsapp[.](com|net)$/ && ($2=="109.120.146.246" || $2=="85.192.60.175")) next
            print $1,$2
        }' "$manifest" > "$work/owned"
fi
# Only the first field is committed. The second may be a proposed address
# whose addition never succeeded. "manual manual" never conveys ownership.
if [ -e "$thumb" ]; then
    awk 'NR!=1 || NF!=2 {exit 1}
         $1!="manual" && $1!="-" {print "i.ytimg.com",$1}' "$thumb" >> "$work/owned"
fi
# Only an upgrade from a pin-writing version arms the WhatsApp sweep.
# Narrow it to the two DNS suffixes and the shipped Meta IPv4 prefixes.
ranges=/dev/null
if [ -f "$legacy" ] && [ "${1:-}" != remove ]; then
    ranges=${D2K_DIR:-/opt/d2k}/files/meta-ranges.txt
    [ -s "$ranges" ] || exit 1
fi
awk '
    function valid(ip,a,i) {
        if(split(ip,a,".")!=4)return 0
        for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/ || a[i]>255 || a[i]~/^0[0-9]/)return 0
        return 1
    }
    function number(ip,a){split(ip,a,".");return ((a[1]*256+a[2])*256+a[3])*256+a[4]}
    function meta(ip, v,i){
        v=number(ip)
        for(i=1;i<=count;i++)if(v>=base[i] && v<limit[i])return 1
        return 0
    }
    FILENAME==ARGV[1] {other[$0]=1;next}
    FILENAME==ARGV[2] {owned[$0]=1;next}
    FILENAME==ARGV[3] {
        if(!NF || $1~/^#/)next
        if(split($1,c,"/")!=2 || !valid(c[1]) || c[2]!~/^[0-9]+$/ || c[2]<8 || c[2]>32)exit 1
        width=2^(32-c[2]); v=number(c[1]); if(v%width)exit 1
        base[++count]=v;limit[count]=v+width;next
    }
    {
        h=tolower($1);sub(/[.]$/,"",h)
        if(h!~/^[a-z0-9.-]+$/ || h~/^[-.]|[.][.]|[-][.]|[.]-|[-.]$/ || length(h)>253 || !valid($2))next
        n=split(h,b,".");for(i=1;i<=n;i++)if(length(b[i])>63)next
        key=h FS $2
        if((key in other) || seen[$0]++)next
        if((key in owned) || (h~/(^|[.])whatsapp[.](com|net)$/ && meta($2))) print
    }
    END{if(ARGV[3]!="/dev/null" && !count)exit 1}
' "$work/foreign" "$work/owned" "$ranges" "$work/live" > "$work/drop"
if [ -s "$work/drop" ]; then
    : > "$pending"
    while read -r name ip; do
        ndm "no ip host $name $ip" >/dev/null
    done < "$work/drop"
    awk 'FILENAME==ARGV[1]{drop[$0]=1;next} !($0 in drop)' "$work/drop" "$work/live" > "$work/keep"
    snapshot
    awk 'FILENAME==ARGV[1]{drop[$0]=1;next}
         FILENAME==ARGV[2]{keep[$0]=1;next}
         ($0 in drop){exit 1}
         {delete keep[$0]}
         END{for(k in keep)exit 1}' "$work/drop" "$work/keep" "$work/live"
fi
if [ -f "$pending" ]; then ndm 'system configuration save' >/dev/null; fi
rm -f "$manifest" "$thumb" "$pending" "$legacy" "$state/instagram-dns-pending" "$state/instagram-dns-verified.tsv"
if [ "${1:-}" = --hosts ]; then awk '!seen[$1]++{print $1}' "$work/live"; fi
