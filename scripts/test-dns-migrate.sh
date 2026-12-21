#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Isolated Keenetic migration fixture. No router access.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export D2K_DIR="$dir" PATH="$dir:$PATH" D2K_Z2K_PINS="$dir/foreign"
mkdir "$dir/state" "$dir/files"
cp "$(dirname "$0")/../files/meta-ranges.txt" "$dir/files/"
touch "$dir/state/dns-legacy-wa.pending"
helper=$(dirname "$0")/../files/d2k-dns-migrate.sh
cat > "$dir/ndmc" <<'STUB'
#!/bin/sh
set -eu
cd "$D2K_DIR"
echo "$2" >>calls
case "$2" in
 'show interface Home') echo 'address: 192.168.17.1' ;;
 'show running-config') [ ! -e fail-read ] && cat hosts ;;
 'system configuration save') [ ! -e fail-save ] ;;
 'no ip host '*)
   [ ! -e reject ] || exit 1
   [ ! -e ignore ] || exit 0
   awk -v line="${2#no }" '$0!=line' hosts >next && mv next hosts ;;
 *) exit 1 ;;
esac
STUB
chmod +x "$dir/ndmc"
m=$dir/state/instagram-ip-hosts.tsv
o=$dir/state/thumbnail-dns.owner
cat > "$dir/expected" <<'DATA'
system
ip host whatsapp.net.example.org 57.144.0.1
ip host notwhatsapp.com 57.144.0.1
ip host whatsapp.com 57.148.0.1:80
ip host api.whatsapp.net 57.140.255.255
ip host whatsapp.net 2001:db8::1
ip host graph.whatsapp.com 203.0.113.7
ip host instagram.com 57.144.0.1
ip host instagram.com 1.1.1.1
ip host api.instagram.com 2.2.2.2
ip host i.ytimg.com 3.3.3.3
ip host web.whatsapp.com 109.120.146.246
ip host notinstagram.com 4.4.4.4
ip host unrelated.example 5.5.5.5
ip host instagram.com 2001:db8::1
DATA
cp "$dir/expected" "$dir/hosts"
echo 'api.instagram.com 2.2.2.2' > "$dir/foreign"
printf 'instagram.com 6.6.6.6\nvideo.xx.fbcdn.net 7.7.7.7\n' >"$m"
cat >>"$m" <<'DATA'
api.instagram.com 2.2.2.2
web.whatsapp.com 109.120.146.246
notinstagram.com 4.4.4.4
unrelated.example 5.5.5.5
instagram.com 1.1.1.1 extra
DATA
printf 'ip host instagram.com 6.6.6.6\nip host video.xx.fbcdn.net 7.7.7.7\nip host i.ytimg.com 8.8.8.8\n' >>"$dir/hosts"
printf 'ip host whatsapp.com 57.144.0.1\nip host static.whatsapp.net 57.147.255.254\nip host GRAPH.WhatsApp.com. 31.13.24.1\n' >>"$dir/hosts"
echo '8.8.8.8 8.8.8.8' >"$o"
for error in fail-read reject ignore fail-save; do
 touch "$dir/$error"
 if sh "$helper"; then echo "missed $error"; exit 1; fi
 test -s "$m"
 rm "$dir/$error"
done
sh "$helper"
cmp "$dir/expected" "$dir/hosts"
test ! -e "$m" && test ! -e "$o" || exit 1
cp "$dir/calls" "$dir/before"
sh "$helper"
cmp "$dir/calls" "$dir/before"
for mark in 'manual manual' '- 3.3.3.3'; do
 echo "$mark" >"$o"
 sh "$helper"
 cmp "$dir/expected" "$dir/hosts"
done
echo 'ip host web.whatsapp.com 57.144.245.32' >> "$dir/hosts"
sh "$helper" --hosts | grep -qx web.whatsapp.com
grep -qx 'ip host web.whatsapp.com 57.144.245.32' "$dir/hosts"
touch "$dir/state/dns-legacy-wa.pending"
sh "$helper" --hosts >/dev/null
cmp "$dir/expected" "$dir/hosts"
# Run the actual launcher with an isolated Home interface and NDM.
cp "$(dirname "$helper")/d2k-dns-cache.sh" "$dir/"
for tool in iptables ipset conntrack curl d2k-dns-lease.sh; do
    printf '#!/bin/sh\nexit 0\n' > "$dir/$tool"
    chmod +x "$dir/$tool"
done
cat > "$dir/ip" <<'STUB'
#!/bin/sh
if [ "$2" = -4 ]; then echo '7: br2 inet 192.168.17.1/24 scope global br2'; fi
STUB
chmod +x "$dir/ip"
touch "$dir/state/dns-legacy-wa.pending"
cat > "$dir/check" <<'STUB'
#!/bin/sh
printf '%s\n' "$D2K_DNS_PILOT_BRIDGE" "$D2K_DNS_PILOT_PREFIX" "$D2K_DNS_MIGRATE"
STUB
sh "$dir/d2k-dns-cache.sh" sh "$dir/check" > "$dir/env"
grep -qx 'br2' "$dir/env"
grep -qx '24' "$dir/env"
grep -qx "$dir/d2k-dns-migrate.sh" "$dir/env"
touch "$dir/fail-read"
if sh "$dir/d2k-dns-cache.sh" printenv D2K_DNS_MIGRATE >/dev/null; then exit 1; fi
test -f "$dir/state/dns-legacy-wa.pending"
echo 'DNS ownership migration OK'
