#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# shellcheck disable=SC2016 # fixture strings are expanded by the child shell
set -eu
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/state" "$root/log"
export root
sed -e 's@^PATH=.*@PATH=$root/bin:/usr/bin:/bin@' -e 's@^DIR=.*@DIR=$root@' \
    -e 's@^INIT=.*@INIT=$root/bin/restart@' \
    -e 's@/opt/sbin/d2ktg@$root/bin/d2ktg@' files/d2k-tg-watchdog.sh > "$root/watch"
printf '%s\n' '#!/bin/sh' 'echo restart >> "$root/calls"' > "$root/bin/restart"
cat > "$root/bin/curl" <<'EOF'
#!/bin/sh
case "$*" in
    *https://109.120.146.246.nip.io:9443/telegram-map/v1) ;;
    *) exit "$PROBE_RC" ;;
esac
echo "$*" >> "$root/map-calls"
case "$*" in
    *109.120.146.246.nip.io:9443:109.120.146.246*) [ "${FAIL_PRIMARY:-0}" = 0 ] || exit 28 ;;
esac
while [ "$1" != -o ]; do shift; done
printf '%s\n' "$(($(date +%s) + 3600))" 149.154.167.50 > "$2"
printf '%s' "${CODE:-200}"
EOF
# End after three passes without sleeping.
sed -i.bak 's/^    wait_for_nat$/    rounds=$((${rounds:-0}+1)); [ "$rounds" -lt 3 ] || exit 0/' "$root/watch"
cat > "$root/bin/d2ktg" <<'EOF'
#!/bin/sh
[ "$1" = --check-dc-map ] && [ -s "$2" ] && [ "${INVALID:-0}" = 0 ]
EOF
mkdir "$root/runtime"
export D2K_RUNTIME_DIR="$root/runtime"
printf '%s\n' 1 149.154.167.50 > "$D2K_RUNTIME_DIR/tg-general.map"
chmod +x "$root/bin/"*
for rc in 127 126 60 0 28; do
    : > "$root/calls"
    PROBE_RC=$rc sh "$root/watch"
    if [ "$rc" = 28 ]; then [ "$(wc -l < "$root/calls")" -eq 1 ]; else [ ! -s "$root/calls" ]; fi
done
[ "$(wc -l < "$root/map-calls")" -eq 1 ]
touch "$D2K_RUNTIME_DIR/tg-general.map.refresh"
PROBE_RC=0 sh "$root/watch"
[ "$(wc -l < "$root/map-calls")" -eq 2 ]
[ ! -e "$D2K_RUNTIME_DIR/tg-general.map.refresh" ]
map=$D2K_RUNTIME_DIR/tg-general.map
cp "$map" "$root/before"
touch "$map.refresh"
PROBE_RC=0 INVALID=1 sh "$root/watch"
cmp "$map" "$root/before"
[ -e "$map.refresh" ]
PROBE_RC=0 CODE=302 sh "$root/watch"
cmp "$map" "$root/before"
[ -e "$map.refresh" ]
PROBE_RC=0 FAIL_PRIMARY=1 sh "$root/watch"
[ ! -e "$map.refresh" ]
tail -1 "$root/map-calls" | grep -q '9443:85.192.60.175'
echo 'Telegram map: HTTPS, reuse, refresh, failed validation and secondary IP OK'
echo 'Telegram watchdog: unavailable probe leaves the tunnel up; three timeouts trigger recovery'
