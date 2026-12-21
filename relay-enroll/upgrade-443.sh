#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Run on the existing D2K enrollment VPS as root.
# Apply: sh upgrade-443.sh /absolute/path/to/new/d2k-enroll /root/new-backup-directory
# Undo:  sh upgrade-443.sh --rollback /root/same-backup-directory
set -eu
umask 077
[ "$#" = 2 ] && [ "$(id -u)" = 0 ] || { echo 'usage (root): upgrade-443.sh BINARY|--rollback BACKUP_DIRECTORY' >&2; exit 2; }
backup=$2
case "$backup" in /*) ;; *) echo 'absolute backup path required' >&2; exit 2 ;; esac
bin=/usr/local/bin/d2k-enroll
conf=/etc/nginx/nginx.conf
dropdir=/etc/systemd/system/d2k-enroll.service.d
override=$dropdir/60-d2k-enroll-443.conf
name=109.120.146.246.nip.io
exec 9>/run/lock/d2k-enroll-upgrade.lock
flock -n 9 || exit 1

replace() {
    staged=$(mktemp "$(dirname "$2")/.d2k-443.XXXXXX") || return 1
    if ! cp -p "$1" "$staged" || ! mv -f "$staged" "$2"; then
        rm -f "$staged"
        return 1
    fi
}

wait_idle() {
    for _ in $(seq 1 30); do
        parent=$(systemctl show d2k-enroll -p MainPID --value)
        if [ "$parent" = 0 ] || ! pgrep -P "$parent" >/dev/null; then return 0; fi
        sleep 1
    done
    echo 'enrollment requests still active' >&2; return 1
}

restore() {
    nginx_ok=true
    if "$nginx_changed" && ! cmp -s "$conf" "$backup/nginx.conf"; then
        if cmp -s "$conf" "$backup/new-nginx.conf"; then
            if ! replace "$backup/nginx.conf" "$conf" || ! nginx -t || ! systemctl reload nginx; then
                echo 'nginx restore failed; keeping the current enrollment listener available' >&2
                return 1
            fi
        else
            echo 'leaving independently edited nginx configuration in place' >&2
            # An operator may still route connections to the new socket.
            # Reverting to a binary without that listener would strand them.
            if [ ! -r "$conf" ] || grep -Fq '/run/d2k-enroll/nginx.sock' "$conf"; then
                echo 'keeping the current enrollment listener until nginx is reconciled' >&2; return 1
            fi
            nginx_ok=false
        fi
    fi
    replace "$backup/d2k-enroll" "$bin" || return 1
    if [ -e "$backup/old-override" ]; then
        replace "$backup/old-override" "$override" || return 1
    else
        rm -f "$override" || return 1
    fi
    systemctl daemon-reload && wait_idle && systemctl restart d2k-enroll && "$nginx_ok"
}

if [ "$1" = --rollback ]; then
    [ -s "$backup/nginx.conf" ] && [ -x "$backup/d2k-enroll" ] || exit 1
    nginx_changed=false
    [ ! -f "$backup/nginx-installed" ] || nginx_changed=true
    restore
    exit
fi

[ -x "$1" ] && systemctl is-active --quiet d2k-enroll && systemctl is-active --quiet nginx || exit 1
[ -f "$conf" ] && [ ! -L "$conf" ] || exit 1
mkdir -m 0700 "$backup"
cp -p "$conf" "$backup/nginx.conf"
cp -p "$bin" "$backup/d2k-enroll"
if [ -f "$override" ]; then cp -p "$override" "$backup/old-override"; fi
cp -p "$conf" "$backup/new-nginx.conf"
python3 - "$backup/new-nginx.conf" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
conf = path.read_text()
backend = 'unix:/run/d2k-enroll/nginx.sock'
for map_name, key in (('map $ssl_preread_server_name $z2k_upstream', '109.120.146.246.nip.io'),
                      ('map $z2k_upstream $z2k_route', backend)):
    pattern = re.compile(r'^([ \t]*' + re.escape(map_name) + r'[ \t]*\{[ \t]*\n)(.*?)(^[ \t]*\})', re.M | re.S)
    matches = list(pattern.finditer(conf))
    if len(matches) != 1:
        sys.exit('expected one nginx ' + map_name)
    block = matches[0]
    entries = re.findall(r'^[ \t]*"?' + re.escape(key) + r'"?\s+([^;]+);', block[2], re.M)
    if entries:
        if entries != [backend]:
            sys.exit('conflicting nginx mapping for ' + key)
        continue
    at = block.end(1)
    conf = conf[:at] + f'        "{key}"    {backend};\n' + conf[at:]
path.write_text(conf)
PY
cat > "$backup/new-override" <<'UNIT'
[Service]
RuntimeDirectory=d2k-enroll
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=no
ExecStartPre=/usr/bin/rm -f /run/d2k-enroll/nginx.sock
ExecStart=
ExecStart=/usr/local/bin/d2k-enroll --bootstrap-file ${CREDENTIALS_DIRECTORY}/bootstrap --proxy-socket /run/d2k-enroll/nginx.sock --proxy-user www-data
UNIT
chmod 0644 "$backup/new-override"
mkdir -p "$dropdir"
wait_idle
nginx_changed=false
rollback_on_failure() {
    result=$?
    trap - EXIT HUP INT TERM
    if [ "$result" != 0 ]; then
        echo 'upgrade failed; restoring enrollment and nginx' >&2
        restore || { echo "rollback incomplete; snapshot: $backup" >&2; exit 1; }
    fi
    exit "$result"
}
trap rollback_on_failure EXIT
trap 'exit 1' HUP INT TERM
replace "$1" "$bin"
replace "$backup/new-override" "$override"
systemctl daemon-reload
systemctl restart d2k-enroll
for _ in $(seq 1 30); do
    [ -S /run/d2k-enroll/nginx.sock ] && break
    sleep 1
done
[ -S /run/d2k-enroll/nginx.sock ]
cmp -s "$conf" "$backup/nginx.conf"
if ! cmp -s "$conf" "$backup/new-nginx.conf"; then
    replace "$backup/new-nginx.conf" "$conf"
    nginx_changed=true
    touch "$backup/nginx-installed"
    nginx -t
    systemctl reload nginx
fi
for port in 9443 443; do
    passed=false
    for _ in $(seq 1 10); do
        status=$(curl --noproxy '*' -s --max-time 4 --resolve "$name:$port:127.0.0.1" \
            --output /dev/null --write-out '%{http_code}' "https://$name:$port/health") || status=000
        if [ "$status" = 204 ]; then passed=true; break; fi
        sleep 1
    done
    "$passed"
done
trap - EXIT HUP INT TERM
echo "Enrollment healthy on both ports; rollback snapshot: $backup"
