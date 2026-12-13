#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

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
printf '%s\n' '#!/bin/sh' 'exit "$PROBE_RC"' > "$root/bin/curl"
# End after three passes without sleeping.
sed -i.bak 's/^    sleep 60$/    rounds=$((${rounds:-0}+1)); [ "$rounds" -lt 3 ] || exit 0/' "$root/watch"
cat > "$root/bin/d2ktg" <<'EOF'
#!/bin/sh
[ "$1" = --refresh-dc-map ] || exit 2
printf '%s\n' "$2" >> "$root/map-calls"
printf '%s\n' "$(($(date +%s) + 3600))" 149.154.167.50 > "$2"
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
echo 'Telegram watchdog refreshes the expired map through the local client'
echo 'Telegram watchdog: unavailable probe leaves the tunnel up; three timeouts trigger recovery'
