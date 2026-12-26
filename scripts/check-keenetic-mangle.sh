#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# See LICENSE and THIRD_PARTY_NOTICES.md.

# One read-only sample for the Keenetic field test with preflight enabled.
# Exit 0 for intact rules, 1 for a mismatch, 2 for an unavailable reading.
set -eu
case ${1-} in
    iptables|ip6tables) tool=$1 ;;
    *) echo "usage: $0 iptables|ip6tables" >&2; exit 2 ;;
esac

# Wait for xtables as S99d2k does. Check the reader before parsing anything:
# even partial stdout from a failed -S cannot tell us which rules survived.
rules=$("$tool" -w -t mangle -S) || {
    echo "$tool state=unknown rc=$?"
    exit 2
}
printf '%s\n' "$rules" | awk -v tool="$tool" '
    /^-A POSTROUTING -j D2K_OUT$/ {post++}
    /^-A FORWARD -j D2K_IN$/      {fwd++}
    /^-A INPUT -j D2K_IN$/        {input++}
    /^-A D2K_IN .* -j NFQUEUE /   {inq++}
    /^-A D2K_OUT .* -j NFQUEUE /  {outq++}
    /^-A D2K_PFCLR /              {clear++}
    END {
        ok = (post == 1 && fwd == 1 && input == 1 && inq && outq && clear)
        printf "%s state=%s rc=0 post=%d forward=%d input=%d inq=%d outq=%d pfclr=%d\n",
               tool, (ok ? "ok" : "missing"), post, fwd, input, inq, outq, clear
        exit !ok
    }'
