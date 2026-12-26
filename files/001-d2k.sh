#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# NDM waits for netfilter.d hooks and can kill the entire Opkg shell group.
# Only shell builtins and the service's private tmpfs directory here. No
# subprocess, /opt lookup, service lock, iptables or call back into ndmc.
case ${table:-} in mangle|nat) ;; *) exit 0 ;; esac
runtime=${D2K_RUNTIME_DIR:-/tmp/d2k}
[ -d "$runtime" ] && [ ! -L "$runtime" ] || exit 0
umask 077
set -C
pending() {
    # The watchdog removes the flag BEFORE checking. Events during a check
    # request another pass, while a burst before it costs one pass in total.
    [ -e "$1" ] || [ -L "$1" ] || printf '' 2>/dev/null > "$1" || :
}

pending "$runtime/ndm-fw.pending"
if [ "$table" = nat ]; then
    pending "$runtime/ndm-tg.pending"
fi
exit 0
