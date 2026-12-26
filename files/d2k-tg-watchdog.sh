#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Active transport probe for the TCP Telegram relay. HTTP error status is
# still a server response; only transport failures count toward restart.
set -u
PATH=/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

DIR=/opt/d2k
INIT=/opt/etc/init.d/S99d2k
STATE=$DIR/state/telegram-health.failures
PROBE_URL=https://core.telegram.org/
# Telegram's HTTPS endpoint, as in z2k. A native MTProto DC does not speak
# HTTPS and would trigger periodic restarts of a healthy tunnel.
PROBE_IP=149.154.167.99

log_health() {
    printf '%s d2k-tg-watchdog: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "$DIR/log/telegram.log"
}

refresh_general_map() {
    map=${D2K_RUNTIME_DIR:-/tmp/d2k}/tg-general.map
    [ -d "$(dirname "$map")" ] || return 0
    now=$(date +%s)
    if [ -s "$map" ] && [ ! -f "$map.refresh" ]; then
        read -r expiry < "$map" || expiry=0
        case "$expiry" in ''|*[!0-9]*) expiry=0 ;; esac
        [ "$expiry" -le "$((now + 120 + $$ % 240))" ] || return 0
    fi
    # Stagger expiry checks across routers. Only HTTPS to our existing D2K
    # listener, with certificate verification even on the secondary address.
    tmp=$(mktemp "$map.XXXXXX") || return 1
    host=109.120.146.246.nip.io
    for ip in 109.120.146.246 85.192.60.175; do
        if code=$(curl -q -fs --noproxy '*' --http1.1 --connect-timeout 3 --max-time 6 \
            --max-filesize 16384 --resolve "$host:9443:$ip" -o "$tmp" -w '%{http_code}' \
            "https://$host:9443/telegram-map/v1") && [ "$code" = 200 ] &&
            /opt/sbin/d2ktg --check-dc-map "$tmp" && mv -f "$tmp" "$map"; then
            rm -f "$map.refresh"
            return 0
        fi
    done
    rm -f "$tmp"
    return 1
}

# Telegram can run with the engine stopped. Handle its own NDM events
# between probes without counting an extra transport failure or restart.
wait_for_nat() {
    if [ ! -x /opt/etc/ndm/netfilter.d/001-d2k.sh ]; then
        sleep 60
        return
    fi
    pending=${D2K_RUNTIME_DIR:-/tmp/d2k}/ndm-tg.pending
    elapsed=0
    while [ "$elapsed" -lt 60 ]; do
        if [ -f "$pending" ] && rm "$pending" 2>/dev/null; then
            "$INIT" telegram-reapply >/dev/null 2>&1 || true
        fi
        sleep 2
        elapsed=$((elapsed + 2))
    done
}

failures=0
unavailable_rc=
while :; do
    refresh_general_map || true
    if [ -x "$DIR/d2k-tg-firewall.sh" ]; then "$DIR/d2k-tg-firewall.sh" heal >/dev/null 2>&1 || true; fi
    if code=$(curl --connect-timeout 8 --max-time 15 -s -o /dev/null -w '%{http_code}' \
        --resolve "core.telegram.org:443:$PROBE_IP" "$PROBE_URL" 2>/dev/null); then
        [ "$failures" -eq 0 ] || log_health "probe recovered: http=$code preceding_failures=$failures"
        failures=0
        unavailable_rc=
        rm -f "$STATE"
    else
        rc=$?
        case "$rc" in
            7|28|52|55|56)
                # Connection refused, timeout, empty reply or socket I/O failure.
                unavailable_rc=
                failures=$((failures + 1))
                log_health "probe failed: curl_rc=$rc http=$code consecutive=$failures"
                echo "$failures" > "$STATE"
                if [ "$failures" -ge 3 ]; then
                    log_health "restart requested: three consecutive transport failures"
                    if "$INIT" telegram-restart >/dev/null 2>&1; then
                        log_health "restart command completed"
                    else
                        log_health "restart command failed: rc=$?"
                    fi
                    failures=0
                    rm -f "$STATE"
                fi
                ;;
            *)
                # A local execution, configuration or certificate error cannot
                # establish that restarting the Telegram process will help.
                if [ "$unavailable_rc" != "$rc" ]; then
                    log_health "probe unavailable: curl_rc=$rc; tunnel left running"
                fi
                unavailable_rc=$rc
                failures=0
                rm -f "$STATE"
                ;;
        esac
    fi
    wait_for_nat
done
