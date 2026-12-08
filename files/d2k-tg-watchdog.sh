#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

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
    if [ -s "$map" ]; then
        read -r expiry < "$map" || expiry=0
        case "$expiry" in ''|*[!0-9]*) expiry=0 ;; esac
        [ "$expiry" -le "$((now + 120))" ] || return 0
    fi
    tmp=$(mktemp "$map.XXXXXX") || return 1
    if curl -qfsS --connect-timeout 3 --max-time 8 --max-filesize 4096 \
        https://raw.githubusercontent.com/necronicle/d2k/telegram-dc-map/general.map -o "$tmp" &&
        awk -v now="$now" '
            NR==1 { if ($0 !~ /^[0-9]+$/ || $1 <= now || $1 > now+86400) bad=1; next }
            { if (NF!=1 || split($1,a,".")!=4) bad=1
              for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/ || a[i]>255) bad=1 }
            END { exit (bad || NR<2 || NR>129) }
        ' "$tmp"; then
        mv -f "$tmp" "$map"
    else
        rm -f "$tmp"
    fi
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
    sleep 60
done
