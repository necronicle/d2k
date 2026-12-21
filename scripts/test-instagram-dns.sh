#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Regression tests for the installer-owned Instagram/WhatsApp static DNS lifecycle.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
SCRIPT=$ROOT/files/d2k-instagram-dns.sh
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "PASS: $*"; }

[ -x "$SCRIPT" ] || fail "Instagram resolver lifecycle script is missing or not executable"

# The router request and the shared built-in host list must agree.
EXPECTED='instagram.com www.instagram.com graph.instagram.com api.instagram.com i.instagram.com instagram.c10r.instagram.com static.cdninstagram.com scontent.cdninstagram.com static.xx.fbcdn.net scontent.xx.fbcdn.net'
c_hosts() {
    sed -n '/META_HOSTS_BEGIN/,/META_HOSTS_END/p' "$1" | grep -o '"[a-z0-9.-]*"' | tr -d '"' | tr '\n' ' ' | sed 's/ $//'
}
script_hosts=$(sed -n "s/^HOSTS='\(.*\)'$/\1/p" "$SCRIPT")
[ "$script_hosts" = "$EXPECTED" ] || fail "router script host list differs: $script_hosts"
[ "$(c_hosts "$ROOT/runtime/d2k_meta_names.h")" = "$EXPECTED" ] || fail "shared built-in Meta list differs"
[ "$(echo "$EXPECTED" | wc -w | tr -d ' ')" = 10 ] || fail "host list must contain 10 names"
! grep -n 'instagram.com|www.instagram.com|' "$SCRIPT" >/dev/null || fail "managed_host carries a second hand-written host list"
ok "router and shared built-in Meta list contain the same 10 names"

mkdir -p "$TMP/bin" "$TMP/d2k/state" "$TMP/d2k/files" "$TMP/d2k/log"
printf 'D2K_RESOLVE_SECRET="test-secret"\nZ2K_RESOLVE_SECRET="old-secret"\n' > "$TMP/d2k/config"
printf '157.240.0.0/16\n57.144.0.0/14\n' > "$TMP/d2k/files/meta-ranges.txt"
cat > "$TMP/ndmc-state" <<'EOF'
ip host www.instagram.com 157.240.9.175
ip host notinstagram.com 203.0.113.10
ip host unrelated.example 192.0.2.7
EOF

cat > "$TMP/bin/ndmc" <<'EOF'
#!/bin/sh
case "$*" in
    *"show running-config"*) [ "${NDMC_FAIL_SHOW:-0}" = 1 ] && exit 7; [ "${NDMC_EMPTY_SHOW:-0}" = 1 ] && exit 0; cat "$NDMC_STATE" ;;
    *"system configuration save"*) [ "${NDMC_FAIL_SAVE:-0}" = 1 ] && exit 8; printf '%s\n' "$*" >> "$NDMC_CALLS" ;;
    "-c ip host "*)
        if [ "${NDMC_TERM_DURING_ADD:-0}" = 1 ]; then
            printf '%s\n' "$*" >> "$NDMC_CALLS"
            kill -TERM "$PPID"; sleep 1
            printf 'ip host %s %s\n' "$(echo "$2" | awk '{print $3}')" "$(echo "$2" | awk '{print $4}')" >> "$NDMC_STATE"
            exit 0
        fi
        [ "${NDMC_SILENT:-0}" = 1 ] && exit 0
        [ "${NDMC_FAIL_ADD:-0}" = 1 ] && exit 6
        printf '%s\n' "$*" >> "$NDMC_CALLS"
        printf 'ip host %s %s\n' "$(echo "$2" | awk '{print $3}')" "$(echo "$2" | awk '{print $4}')" >> "$NDMC_STATE"
        # Simulates uninstall stopping a background refresh right after NDM
        # accepted a record.
        [ "${NDMC_KILL_AFTER_ADD:-0}" = 1 ] && kill -9 "$PPID"
        :
        ;;
    "-c no ip host "*)
        printf '%s\n' "$*" >> "$NDMC_CALLS"
        host=$(echo "$2" | awk '{print $4}')
        ip=$(echo "$2" | awk '{print $5}')
        awk -v h="$host" -v ip="$ip" '!( $1=="ip" && $2=="host" && $3==h && $4==ip )' "$NDMC_STATE" > "$NDMC_STATE.new"
        mv "$NDMC_STATE.new" "$NDMC_STATE"
        ;;
    *) printf 'unexpected ndmc call: %s\n' "$*" >&2; exit 2 ;;
esac
EOF
cat > "$TMP/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$CURL_CALLS"
case "$*" in
    */resolve*)
        [ "${RESOLVE_FAIL:-0}" = 1 ] && exit 22
        calls=$(grep -c '/resolve' "$CURL_CALLS" 2>/dev/null || echo 0)
        [ "$calls" -le "${RESOLVE_FAIL_FIRST:-0}" ] && exit 28
        if [ -n "${RESOLVE_BODY:-}" ]; then printf '%s' "$RESOLVE_BODY"; exit 0; fi
        printf '{"results":{"instagram.com":["%s","8.8.8.8","%s","157.240.9.177","157.240.9.178"],"www.instagram.com":["157.240.9.175"],"not-instagram.example":["157.240.9.179"],"i.instagram.com":["157.240.9.63"],"static.xx.fbcdn.net":["%s"],"scontent.xx.fbcdn.net":["%s"],"web.whatsapp.com":["%s","57.144.245.33"],"v.whatsapp.com":[],"static.whatsapp.net":["57.144.245.32"],"evil.whatsapp.com":["57.144.245.40"]}}' \
            "${VPS_IP1:-157.240.9.174}" "${VPS_IP2:-157.240.9.176}" "${FB_IP:-157.240.205.11}" "${FB_IP:-157.240.205.11}" "${WA_IP:-57.144.245.32}"
        ;;
    *) exit 2 ;;
esac
EOF
cat > "$TMP/bin/openssl" <<'EOF'
#!/bin/sh
printf 'openssl %s\n' "$*" >> "$OPENSSL_KEY"
exit 1
EOF
cat > "$TMP/bin/d2ktg" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$CURL_CALLS"
case "$1" in
    --meta-tcp) case " ${DEAD:-} " in *" $2 "*) exit 1;; *) exit 0;; esac ;;
    --meta-cert) [ "$3" = "${CERT_OK:-}" ] && exit 0; exit 1 ;;
esac
exit 2
EOF
chmod +x "$TMP/bin/ndmc" "$TMP/bin/curl" "$TMP/bin/openssl" "$TMP/bin/d2ktg"
export D2K_Z2K_PINS="$TMP/foreign"
printf 'old.facebook.com 192.0.2.1\n' > "$D2K_Z2K_PINS"
regional_test() {
    export D2K_DIR="$TMP/edge" D2K_RUNTIME_DIR="$TMP/edge" D2K_STUB_PATH="$TMP/bin"
    export NDMC_STATE="$TMP/edge.ndm" NDMC_CALLS="$TMP/edge.calls" CURL_CALLS="$TMP/edge.curl"
    export D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" D2K_RESOLVE_ATTEMPTS=1
    mkdir -p "$D2K_DIR/state"
    h=scontent-hel3-1.cdninstagram.com
    echo "$h" > "$D2K_DIR/live.json.meta-hosts"
    echo "ip host $h 157.240.205.63" > "$NDMC_STATE"
    echo "$h 157.240.205.63" > "$D2K_DIR/state/instagram-ip-hosts.tsv"
    edge_reply='{"results":{"instagram.com":[],"static.cdninstagram.com":["157.240.0.63"],"scontent-hel3-1.cdninstagram.com":["157.240.205.63"],"scontent-fra9-1.cdninstagram.com":["57.144.34.191","57.144.34.192"],"static.xx.fbcdn.net":["157.240.0.6"]}}'
    export DEAD="157.240.205.63" CERT_OK="57.144.34.192"
    RESOLVE_BODY="$edge_reply" sh "$SCRIPT" refresh
    grep -Fxq "ip host $h 57.144.34.192" "$NDMC_STATE" || fail "hel3 did not get verified fra9"
    grep -q '"scontent-fra9-1.cdninstagram.com"' "$CURL_CALLS" || fail "no regional answer requested"
    ! grep -Eq 'fra9|205.63|34.191' "$NDMC_STATE" || fail "reserve, dead or mismatched IP pinned"
    grep -Fq -- "--meta-cert $h 57.144.34.192" "$CURL_CALLS" || fail "wrong certificate hostname"
    ! grep -Fq -- "--meta-cert $h 157.240.0.63" "$CURL_CALLS" || fail "generic CDN checked before regional media"
    ! grep -Fq -- "--meta-cert $h 157.240.0.6" "$CURL_CALLS" || fail "borrowed fbcdn for Instagram"
    : > "$NDMC_CALLS"
    DEAD='' CERT_OK='' RESOLVE_BODY="$edge_reply" sh "$SCRIPT" refresh
    [ ! -s "$NDMC_CALLS" ] || fail "working replacement churn"
    DEAD="157.240.205.63 57.144.34.192" CERT_OK='' RESOLVE_BODY="$edge_reply" sh "$SCRIPT" refresh
    [ ! -s "$NDMC_CALLS" ] || fail "lost prior pin when all replacements failed"
    grep -Fxq "$h" "$D2K_DIR/state/instagram-dns-pending" || fail "no retry on failure"
}
(regional_test)
ok "independent regional CDN replacement and stable pin"
(
    export D2K_DIR="$TMP/full" D2K_RUNTIME_DIR="$TMP/full" D2K_STUB_PATH="$TMP/bin"
    export NDMC_STATE="$TMP/full/state.txt" NDMC_CALLS="$TMP/full/calls" CURL_CALLS="$TMP/full/curl"
    export D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" D2K_RESOLVE_ATTEMPTS=1
    mkdir -p "$D2K_DIR/state"
    awk 'BEGIN {for(i=1;i<=45;i++) print "ip host " i "-netseer-ipaddr-assoc.x.fbcdn.net 192.0.2." i}' > "$NDMC_STATE"
    cat >> "$NDMC_STATE" <<'EOS'
ip host old.facebook.com 192.0.2.1
ip host old.facebook.com 192.0.2.2
ip host static.whatsapp.net 109.120.146.246
ip host instagram.com 203.0.113.9
ip host notinstagram.com 192.0.2.2
ip host a.instagram.com.example 192.0.2.3
ip host abc.instagram.com 2001:db8::1
EOS
    printf 'web.whatsapp.com 157.240.0.60\nmedia-old.whatsapp.net 157.240.0.60\nstatic.whatsapp.net 109.120.146.246\npps.whatsapp.net 57.144.245.32\n' > "$D2K_DIR/state/instagram-ip-hosts.tsv"
    printf 'pps.whatsapp.net 57.144.245.32\n' >> "$D2K_Z2K_PINS"
    printf 'ip host web.whatsapp.com 157.240.0.60\nip host media-old.whatsapp.net 157.240.0.60\nip host pps.whatsapp.net 57.144.245.32\nip host web.whatsapp.com 192.0.2.20\n' >> "$NDMC_STATE"
    cp "$NDMC_STATE" "$TMP/before"
    export RESOLVE_BODY='{"results":{"instagram.com":["157.240.9.1"],"static.whatsapp.net":["57.144.245.32"]}}'
    D2K_INSTA_IP_REFRESH=0 sh "$SCRIPT" refresh
    cmp "$TMP/before" "$NDMC_STATE"
    if RESOLVE_FAIL=1 sh "$SCRIPT" refresh; then fail "offline"; fi
    cmp "$TMP/before" "$NDMC_STATE"
    if RESOLVE_BODY='{"results":{"instagram.com":["157.240.9.1"]' sh "$SCRIPT" refresh; then fail "partial response"; fi
    cmp "$TMP/before" "$NDMC_STATE"
    if NDMC_SILENT=1 sh "$SCRIPT" refresh; then fail "silent rejection"; fi
    cmp "$TMP/before" "$NDMC_STATE"
    for round in 1 2 3; do
        echo 'abc-netseer-ipaddr-assoc.x.fbcdn.net' > "$D2K_DIR/live.json.meta-hosts"
        body='{"results":{"instagram.com":["157.240.9.1"],"static.whatsapp.net":["57.144.245.32"]'
        for prefix in video-1 scontent-2 static-3 video-4 scontent-5; do
            h="$prefix-$round.xx.fbcdn.net"
            echo "$h" >> "$D2K_DIR/live.json.meta-hosts"
            body="$body,"'"'"$h"'":["157.240.9.1","157.240.9.2","157.240.9.3"]'
        done
        RESOLVE_BODY="$body}}"
        sh "$SCRIPT" refresh
        [ "$(grep -c 'xx.fbcdn.net ' "$NDMC_STATE")" = 4 ] || fail "media cap"
        ! grep -Eq 'netseer|scontent-5|203.0.113.9|old.facebook.com 192.0.2.2|157.240.0.60' "$NDMC_STATE" || fail "stale pins"
        [ "$(wc -l < "$NDMC_STATE")" -eq 12 ] || fail "unexpected pin count"
        tail -11 "$TMP/before" | grep -Ev '203.0.113.9|old.facebook.com 192.0.2.2|157.240.0.60' | while read -r line; do grep -Fxq "$line" "$NDMC_STATE" || fail "protected $line"; done
    done
    ! grep -q whatsapp "$D2K_DIR/state/instagram-ip-hosts.tsv" "$CURL_CALLS" || fail "WhatsApp still managed"
    : > "$NDMC_CALLS"
    sh "$SCRIPT" refresh
    [ ! -s "$NDMC_CALLS" ] || fail "repeat wrote config"
    printf 'abc-netseer-ipaddr-assoc.x.fbcdn.net\nvideo-1-1.xx.fbcdn.net\n' > "$D2K_DIR/state/instagram-dns-pending"
    : > "$CURL_CALLS"
    sh "$SCRIPT" retry
    [ ! -s "$CURL_CALLS" ] || fail "obsolete retry"
    printf 'ip host old.facebook.com 192.0.2.11\n' >> "$NDMC_STATE"
    if NDMC_FAIL_SAVE=1 sh "$SCRIPT" refresh; then fail "failed save accepted"; fi
    : > "$NDMC_CALLS"
    sh "$SCRIPT" refresh
    [ "$(grep -c 'system configuration save' "$NDMC_CALLS")" = 1 ] || fail "save not retried"
    : > "$NDMC_CALLS"
    sh "$SCRIPT" refresh
    [ ! -s "$NDMC_CALLS" ] || fail "repeated save"
)
ok "45 orphan pins, silent NDM failure, relay, rotation, boundary, retry"


env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" D2K_CONFIG="$TMP/d2k/config" \
    D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" \
    CURL_CALLS="$TMP/curl-calls" OPENSSL_KEY="$TMP/openssl-key" \
    D2K_INSTAGRAM_LOG="$TMP/refresh.log" sh "$SCRIPT" refresh || fail "refresh failed"

grep -q '^ip host instagram.com 157.240.9.174$' "$TMP/ndmc-state" || { cat "$TMP/refresh.log" >&2; cat "$TMP/ndmc-calls" >&2; fail "VPS Instagram address was not added"; }
[ "$(grep -c '^ip host instagram.com ' "$TMP/ndmc-state")" = 1 ] || fail "more than one live edge"
grep -q '^ip host notinstagram.com 203.0.113.10$' "$TMP/ndmc-state" || fail "pre-existing user mapping was changed"
grep -q '^ip host www.instagram.com 157.240.9.175$' "$TMP/ndmc-state" || fail "identical pre-existing mapping was lost"
! grep -q '8.8.8.8\|not-instagram.example' "$TMP/ndmc-calls" || fail "untrusted or non-Instagram answer reached ndmc"
grep -q '^instagram.com 157.240.9.174$' "$TMP/d2k/state/instagram-ip-hosts.tsv" || fail "ownership manifest omitted added address"
! grep -q '^www.instagram.com ' "$TMP/d2k/state/instagram-ip-hosts.tsv" || fail "pre-existing mapping was incorrectly claimed"
! grep -qi 'X-Z2K-Auth\|hmac\|test-secret\|old-secret' "$TMP/curl-calls" || fail "d2k resolver request still carries z2k HMAC authentication"
[ ! -e "$TMP/openssl-key" ] || fail "refresh still computes an HMAC with openssl"
body=$(printf '{"hosts":["%s"]}' "$(echo "$EXPECTED" | sed 's/ /","/g')")
grep -qF -- "--data $body" "$TMP/curl-calls" || fail "VPS request did not contain all 10 names in order"
grep -q '^ip host i.instagram.com 157.240.9.63$' "$TMP/ndmc-state" || fail "i.instagram.com was not pinned"
grep -q '^ip host static.xx.fbcdn.net 157.240.205.11$' "$TMP/ndmc-state" || fail "static.xx.fbcdn.net was not pinned"
grep -q '^ip host scontent.xx.fbcdn.net 157.240.205.11$' "$TMP/ndmc-state" || fail "scontent.xx.fbcdn.net was not pinned"
! grep -q 'whatsapp' "$TMP/ndmc-state" "$TMP/d2k/state/instagram-ip-hosts.tsv" "$TMP/curl-calls" || fail "WhatsApp pin, claim or request"



grep -q '^static.xx.fbcdn.net 157.240.205.11$' "$TMP/d2k/state/instagram-ip-hosts.tsv" || fail "manifest does not own the fbcdn pin"
! grep -q 'evil.whatsapp.com\|57.144.245.40' "$TMP/ndmc-calls" "$TMP/curl-calls" || fail "a name outside the list reached ndmc"
! grep -q -- '--check-instagram-ip' "$TMP/curl-calls" || fail "DNS refresh still calls the local TLS probe"
ok "refresh applies Instagram and fbcdn only"

# Without an override the router asks d2k's own C resolver on the enrollment
# port, pinning the nip.io name to its literal address on that same port.
DEF="$TMP/default"
mkdir -p "$DEF/d2k/state" "$DEF/d2k/files" "$DEF/d2k/log"
: > "$DEF/d2k/config"; cp "$TMP/d2k/files/meta-ranges.txt" "$DEF/d2k/files/"
printf 'system name test-router\n' > "$DEF/ndmc-state"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$DEF/d2k" D2K_CONFIG="$DEF/d2k/config" \
    D2K_META_RANGES="$DEF/d2k/files/meta-ranges.txt" \
    NDMC_STATE="$DEF/ndmc-state" NDMC_CALLS="$DEF/ndmc-calls" \
    CURL_CALLS="$DEF/curl-calls" OPENSSL_KEY="$DEF/openssl-key" \
    D2K_INSTAGRAM_LOG="$DEF/refresh.log" sh "$SCRIPT" refresh || { cat "$DEF/refresh.log" >&2; fail "refresh against the default resolver failed"; }
grep -q -- '--resolve 109.120.146.246.nip.io:9443:109.120.146.246 -X POST https://109.120.146.246.nip.io:9443/resolve' "$DEF/curl-calls" \
    || { cat "$DEF/curl-calls" >&2; fail "default resolver is not d2k's own https://109.120.146.246.nip.io:9443/resolve"; }
! grep -q 'nip.io/resolve\|:443:' "$DEF/curl-calls" || fail "refresh still calls the z2k relay /resolve on 443"
ok "default resolver is d2k's own C /resolve on port 9443 without authentication"

: > "$TMP/curl-calls"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" D2K_CONFIG="$TMP/d2k/config" \
    D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" D2K_RELAY_URL=https://resolve.example/resolve \
    DEAD=157.240.9.174 VPS_IP1=157.240.9.180 VPS_IP2=157.240.9.181 \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    OPENSSL_KEY="$TMP/openssl-key" D2K_INSTAGRAM_LOG="$TMP/replace.log" sh "$SCRIPT" refresh \
    || fail "refresh could not replace old D2K-owned pairs"
grep -q '^ip host instagram.com 157.240.9.180$' "$TMP/ndmc-state" || fail "new edge was not installed"
! grep -q '^ip host instagram.com 157.240.9.174$\|^ip host instagram.com 157.240.9.176$' "$TMP/ndmc-state" || fail "stale D2K-owned edges survived replacement"
grep -q '^ip host notinstagram.com 203.0.113.10$' "$TMP/ndmc-state" || fail "replacement removed a user-owned record"
grep -q '^instagram.com 157.240.9.180$' "$TMP/d2k/state/instagram-ip-hosts.tsv" || fail "manifest lacks the refreshed edge"
! grep -q '^instagram.com 157.240.9.174$\|^instagram.com 157.240.9.176$' "$TMP/d2k/state/instagram-ip-hosts.tsv" || fail "manifest retained stale edges"
ok "successful refresh replaces stale D2K-owned pairs without touching user DNS"

cp "$TMP/ndmc-state" "$TMP/before-add-failure"
if env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" NDMC_FAIL_ADD=1 DEAD=157.240.9.180 \
    D2K_RELAY_URL=https://resolve.example/resolve VPS_IP1=157.240.9.182 VPS_IP2=157.240.9.183 \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    OPENSSL_KEY="$TMP/openssl-key" D2K_INSTAGRAM_LOG="$TMP/add-failure.log" sh "$SCRIPT" refresh; then
    fail "refresh reported success although NDM rejected new pins"
fi
cmp -s "$TMP/before-add-failure" "$TMP/ndmc-state" || fail "old working pins removed despite failure to install replacements"
ok "failed NDM additions preserve previous pins and report failure"

env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" D2K_CONFIG="$TMP/d2k/config" \
    D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    D2K_INSTAGRAM_LOG="$TMP/remove.log" sh "$SCRIPT" remove || fail "remove failed"

! grep -q '^ip host instagram.com 157.240.9.180$\|^ip host instagram.com 157.240.9.181$' "$TMP/ndmc-state" || fail "D2K-owned mappings survived removal"
! grep -q 'whatsapp\|fbcdn\|i.instagram.com' "$TMP/ndmc-state" || fail "D2K-owned WhatsApp/fbcdn/i.instagram pins survived removal"
grep -q '^ip host notinstagram.com 203.0.113.10$' "$TMP/ndmc-state" || fail "removal deleted a user-owned mapping"
grep -q '^ip host www.instagram.com 157.240.9.175$' "$TMP/ndmc-state" || fail "removal deleted a pre-existing identical mapping"
[ ! -e "$TMP/d2k/state/instagram-ip-hosts.tsv" ] || fail "ownership manifest survived removal"
ok "remove deletes exact D2K-owned pairs and preserves user mappings"

cp "$TMP/ndmc-state" "$TMP/before-failed-refresh"
: > "$TMP/curl-calls"
if env D2K_STUB_PATH="$TMP/bin" RESOLVE_FAIL=1 D2K_DIR="$TMP/d2k" D2K_CONFIG="$TMP/d2k/config" \
    D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" D2K_RELAY_URL=https://resolve.example/resolve \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" OPENSSL_KEY="$TMP/openssl-key" \
    D2K_RESOLVE_RETRY_DELAY=0 \
    D2K_INSTAGRAM_LOG="$TMP/failure.log" sh "$SCRIPT" refresh; then
    fail "refresh treated unavailable VPS as successful"
fi
cmp -s "$TMP/before-failed-refresh" "$TMP/ndmc-state" || fail "VPS failure changed static DNS records"
[ "$(grep -c '/resolve' "$TMP/curl-calls")" = 3 ] || fail "resolver failure did not use the configured retry budget"
grep -q 'текущие DNS-записи не изменены' "$TMP/failure.log" || fail "VPS failure was not clearly logged"
ok "resolver failure retries three times and leaves all DNS records untouched"

: > "$TMP/curl-calls"
env D2K_STUB_PATH="$TMP/bin" RESOLVE_FAIL_FIRST=2 D2K_RESOLVE_RETRY_DELAY=0 \
    D2K_DIR="$TMP/d2k" D2K_CONFIG="$TMP/d2k/config" D2K_META_RANGES="$TMP/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve NDMC_STATE="$TMP/ndmc-state" \
    NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" OPENSSL_KEY="$TMP/openssl-key" \
    D2K_INSTAGRAM_LOG="$TMP/retry.log" sh "$SCRIPT" refresh || fail "refresh did not recover after transient VPS failures"
[ "$(grep -c '/resolve' "$TMP/curl-calls")" = 3 ] || fail "refresh did not recover on its third VPS attempt"
grep -q '^ip host instagram.com 157.240.9.174$' "$TMP/ndmc-state" || fail "recovered VPS answer was not applied"
! grep -Eqi 'fallback|резервн' "$TMP/retry.log" || fail "refresh introduced a hard-coded fallback"
ok "resolver retry recovers and applies only live VPS results"

env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" NDMC_STATE="$TMP/ndmc-state" \
    NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    D2K_INSTAGRAM_LOG="$TMP/retry-remove.log" sh "$SCRIPT" remove || fail "retry-result cleanup failed"

printf 'ip host instagram.com 157.240.9.174\n' >> "$TMP/ndmc-state"
printf 'instagram.com 157.240.9.174\n' > "$TMP/d2k/state/instagram-ip-hosts.tsv"
if env D2K_STUB_PATH="$TMP/bin" NDMC_FAIL_SAVE=1 D2K_DIR="$TMP/d2k" \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    D2K_INSTAGRAM_LOG="$TMP/remove-failure.log" sh "$SCRIPT" remove; then
    fail "remove hid an NDM save failure"
fi
[ -s "$TMP/d2k/state/instagram-ip-hosts.tsv" ] || fail "failed cleanup discarded ownership manifest"
ok "failed NDM save keeps the ownership manifest for retry"

env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$TMP/d2k" \
    NDMC_STATE="$TMP/ndmc-state" NDMC_CALLS="$TMP/ndmc-calls" CURL_CALLS="$TMP/curl-calls" \
    D2K_INSTAGRAM_LOG="$TMP/remove-retry.log" sh "$SCRIPT" remove || fail "cleanup retry failed"
[ ! -e "$TMP/d2k/state/instagram-ip-hosts.tsv" ] || fail "successful cleanup retry kept the manifest"
ok "cleanup retry persists removal and then clears the manifest"

# A refresh killed right after NDM accepted a pin (service stop, uninstall)
# must already own it, so remove can take it back.
KILL="$TMP/killed"
mkdir -p "$KILL/d2k/state" "$KILL/d2k/files" "$KILL/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$KILL/d2k/files/"
printf 'ip host unrelated.example 192.0.2.7\n' > "$KILL/ndmc-state"
if (env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$KILL/d2k" D2K_META_RANGES="$KILL/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve NDMC_KILL_AFTER_ADD=1 \
    NDMC_STATE="$KILL/ndmc-state" NDMC_CALLS="$KILL/ndmc-calls" CURL_CALLS="$KILL/curl-calls" \
    D2K_INSTAGRAM_LOG="$KILL/refresh.log" sh "$SCRIPT" refresh; exit $?) 2>/dev/null; then
    fail "killed refresh reported success"
fi
added=$(awk '$1=="ip"&&$2=="host"&&$3!="unrelated.example"{print $3" "$4}' "$KILL/ndmc-state")
[ -n "$added" ] || fail "kill simulation did not add a record"
[ "$(cat "$KILL/d2k/state/instagram-ip-hosts.tsv" 2>/dev/null)" = "$added" ] || fail "pin added before the kill is not in the ownership manifest"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$KILL/d2k" NDMC_STATE="$KILL/ndmc-state" NDMC_CALLS="$KILL/ndmc-calls" \
    D2K_INSTAGRAM_LOG="$KILL/remove.log" sh "$SCRIPT" remove || fail "remove after an interrupted refresh failed"
[ "$(cat "$KILL/ndmc-state")" = 'ip host unrelated.example 192.0.2.7' ] || fail "interrupted refresh left an unowned pin"
ok "a refresh interrupted after an NDM add already owns that pin"

# A stop request (TERM from the scheduler during uninstall) while NDM is still
# applying an add: the helper lets that add finish, then exits without any
# further change, so the removal that follows sees and removes the pin.
STOP="$TMP/stopped"
mkdir -p "$STOP/d2k/state" "$STOP/d2k/files" "$STOP/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$STOP/d2k/files/"
printf 'ip host unrelated.example 192.0.2.7\n' > "$STOP/ndmc-state"
rc=0
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$STOP/d2k" D2K_META_RANGES="$STOP/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve NDMC_TERM_DURING_ADD=1 \
    NDMC_STATE="$STOP/ndmc-state" NDMC_CALLS="$STOP/ndmc-calls" CURL_CALLS="$STOP/curl-calls" \
    D2K_INSTAGRAM_LOG="$STOP/refresh.log" sh "$SCRIPT" refresh || rc=$?
[ "$rc" -ne 0 ] || fail "stopped refresh reported success"
[ "$(grep -c '^-c ip host ' "$STOP/ndmc-calls")" = 1 ] || fail "refresh continued adding after a stop request"
added=$(awk '$1=="ip"&&$2=="host"&&$3!="unrelated.example"{print $3" "$4}' "$STOP/ndmc-state")
[ -n "$added" ] || fail "helper exited before the in-flight NDM add finished"
[ "$(cat "$STOP/d2k/state/instagram-ip-hosts.tsv")" = "$added" ] || fail "in-flight add is not owned"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$STOP/d2k" NDMC_STATE="$STOP/ndmc-state" NDMC_CALLS="$STOP/ndmc-calls" \
    D2K_INSTAGRAM_LOG="$STOP/remove.log" sh "$SCRIPT" remove || fail "remove after a stopped refresh failed"
[ "$(cat "$STOP/ndmc-state")" = 'ip host unrelated.example 192.0.2.7' ] || fail "stopped refresh left an unowned pin"
ok "a stop request lets the in-flight NDM add finish, then exits; removal takes the pin back"

# A pair claimed by a refresh that died before NDM received it is dropped by
# the next refresh, so it can never cover the user's own later pin.
CLAIM="$TMP/claimed"
mkdir -p "$CLAIM/d2k/state" "$CLAIM/d2k/files" "$CLAIM/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$CLAIM/d2k/files/"
printf 'system name test-router\n' > "$CLAIM/ndmc-state"
printf 'graph.instagram.com 157.240.9.199\n' > "$CLAIM/d2k/state/instagram-ip-hosts.tsv"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$CLAIM/d2k" D2K_META_RANGES="$CLAIM/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve \
    NDMC_STATE="$CLAIM/ndmc-state" NDMC_CALLS="$CLAIM/ndmc-calls" CURL_CALLS="$CLAIM/curl-calls" \
    D2K_INSTAGRAM_LOG="$CLAIM/refresh.log" sh "$SCRIPT" refresh || fail "refresh with a stale claim failed"
! grep -q '^graph.instagram.com 157.240.9.199$' "$CLAIM/d2k/state/instagram-ip-hosts.tsv" || fail "claim of a pair absent from NDM survived a refresh"
printf 'ip host graph.instagram.com 157.240.9.199\n' >> "$CLAIM/ndmc-state"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$CLAIM/d2k" NDMC_STATE="$CLAIM/ndmc-state" NDMC_CALLS="$CLAIM/ndmc-calls" \
    D2K_INSTAGRAM_LOG="$CLAIM/remove.log" sh "$SCRIPT" remove || fail "remove failed"
grep -q '^ip host graph.instagram.com 157.240.9.199$' "$CLAIM/ndmc-state" || fail "a stale claim removed the user's own later pin"
ok "a claim that never reached NDM is dropped at the next refresh"

# NDM answering an empty configuration with exit 0 is a read failure, not
# "no pins": every owned claim must survive it.
EMPTY="$TMP/empty-show"
mkdir -p "$EMPTY/d2k/state" "$EMPTY/d2k/files" "$EMPTY/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$EMPTY/d2k/files/"
printf 'ip host graph.instagram.com 157.240.9.199\n' > "$EMPTY/ndmc-state"
printf 'graph.instagram.com 157.240.9.199\n' > "$EMPTY/d2k/state/instagram-ip-hosts.tsv"
cp "$EMPTY/d2k/state/instagram-ip-hosts.tsv" "$EMPTY/manifest-before"
if env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$EMPTY/d2k" D2K_META_RANGES="$EMPTY/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve NDMC_EMPTY_SHOW=1 \
    NDMC_STATE="$EMPTY/ndmc-state" NDMC_CALLS="$EMPTY/ndmc-calls" CURL_CALLS="$EMPTY/curl-calls" \
    D2K_INSTAGRAM_LOG="$EMPTY/refresh.log" sh "$SCRIPT" refresh; then
    fail "refresh treated an empty NDM configuration as valid"
fi
cmp -s "$EMPTY/manifest-before" "$EMPTY/d2k/state/instagram-ip-hosts.tsv" || fail "empty NDM read dropped owned claims"
[ ! -s "$EMPTY/ndmc-calls" ] || fail "empty NDM read still changed DNS"
ok "an empty NDM configuration read is a failure and keeps every claim"

# The resolver can return up to eight addresses. Only the last one works.
JUNK="$TMP/junk"
mkdir -p "$JUNK/d2k/state" "$JUNK/d2k/files" "$JUNK/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$JUNK/d2k/files/"
printf 'system name test-router\n' > "$JUNK/ndmc-state"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$JUNK/d2k" D2K_META_RANGES="$JUNK/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve DEAD="157.240.9.174 157.240.9.175 157.240.9.176 157.240.9.177 157.240.9.178" \
    RESOLVE_BODY='{"results":{"instagram.com":["8.8.8.8","157.240.9.174","157.240.9.175","157.240.9.176","157.240.9.177","157.240.9.178","9.9.9.9","157.240.9.179"]}}' \
    NDMC_STATE="$JUNK/ndmc-state" NDMC_CALLS="$JUNK/ndmc-calls" CURL_CALLS="$JUNK/curl-calls" \
    D2K_INSTAGRAM_LOG="$JUNK/refresh.log" sh "$SCRIPT" refresh || { cat "$JUNK/refresh.log" >&2; fail "refresh with junk answers failed"; }
[ "$(grep -c '^ip host instagram.com 157\.240\.9\.' "$JUNK/ndmc-state")" -eq 1 ] || fail "unreachable addresses were installed"
grep -q '^ip host instagram.com 157.240.9.179$' "$JUNK/ndmc-state" || fail "last VPS address was omitted"
! grep -Eq '8\.8\.8\.8|9\.9\.9\.9' "$JUNK/ndmc-calls" || fail "non-Meta address reached ndmc"
ok "Instagram selects the reachable VPS address after dead entries"

# A refresh that changes nothing does not write the router's flash: NDM's
# configuration is saved only after an add or a removal; the success mark
# carries the date and the time of the success.
SAVE="$TMP/save"
mkdir -p "$SAVE/d2k/state" "$SAVE/d2k/files" "$SAVE/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$SAVE/d2k/files/"
printf 'system name test-router\n' > "$SAVE/ndmc-state"
save_refresh() {
    env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$SAVE/d2k" D2K_META_RANGES="$SAVE/d2k/files/meta-ranges.txt" \
        D2K_RELAY_URL=https://resolve.example/resolve \
        RESOLVE_BODY='{"results":{"instagram.com":["157.240.9.174"],"web.whatsapp.com":["57.144.245.32"],"scontent-fra3-1.cdninstagram.com":["157.240.9.63"],"test-gateway.instagram.com":["157.240.9.64"],"api-v2.instagram.com":["157.240.9.65"],"edge-new.cdninstagram.com":["157.240.9.66"],"assets-new.xx.fbcdn.net":["157.240.9.67"],"media-new.whatsapp.net":["157.240.9.68"],"chat-new.whatsapp.com":["157.240.9.69"]}}' \
        NDMC_STATE="$SAVE/ndmc-state" NDMC_CALLS="$SAVE/ndmc-calls" CURL_CALLS="$SAVE/curl-calls" \
        D2K_INSTAGRAM_LOG="$SAVE/refresh.log" sh "$SCRIPT" refresh
}
save_refresh || { cat "$SAVE/refresh.log" >&2; fail "first refresh failed"; }
[ "$(grep -c 'system configuration save' "$SAVE/ndmc-calls")" = 1 ] || fail "a changing refresh did not save NDM exactly once"
[ "$(sed -n 2p "$SAVE/d2k/state/instagram-dns-last-success")" -gt 1700000000 ] 2>/dev/null || fail "success mark lacks the success time"
: > "$SAVE/ndmc-calls"
save_refresh || fail "unchanged refresh failed"
! grep -q 'system configuration save' "$SAVE/ndmc-calls" || fail "a refresh without changes saved NDM configuration (flash write)"
ok "NDM configuration is saved only when a pin changed"

retry="$SAVE/d2k/state/instagram-dns-pending"
grep -qx 'graph.instagram.com' "$retry" || fail 'partially successful refresh did not queue missing name'
! grep -qx 'web.whatsapp.com' "$retry" || fail 'working WhatsApp address was queued'
printf 'web.whatsapp.com\ngraph.instagram.com\nmedia-new.whatsapp.net\n' > "$retry"
: > "$SAVE/curl-calls"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$SAVE/d2k" D2K_META_RANGES="$SAVE/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve \
    RESOLVE_BODY='{"results":{"graph.instagram.com":["157.240.9.175"]}}' \
    NDMC_STATE="$SAVE/ndmc-state" NDMC_CALLS="$SAVE/ndmc-calls" CURL_CALLS="$SAVE/curl-calls" \
    D2K_INSTAGRAM_LOG="$SAVE/refresh.log" sh "$SCRIPT" retry || fail 'targeted retry failed'
grep '/resolve' "$SAVE/curl-calls" | grep -Fq '{"hosts":["graph.instagram.com"]}' || fail 'request was not targeted'
grep -qx 'ip host graph.instagram.com 157.240.9.175' "$SAVE/ndmc-state" || fail 'targeted retry did not install the address'
! grep -q 'whatsapp' "$SAVE/ndmc-state" "$SAVE/curl-calls" || fail 'retry restored WhatsApp'
[ ! -s "$retry" ] || fail 'resolved name remained pending'
ok "partial success is retried by exact unresolved name"
mkdir -p "$SAVE/runtime"
printf '%s\n' 'scontent-fra3-1.cdninstagram.com' 'video-edge.xx.fbcdn.net' \
    'test-gateway.instagram.com' 'i-fallback.instagram.com' 'graph-fallback.instagram.com' \
    'api-v2.instagram.com' 'edge-new.cdninstagram.com' 'assets-new.xx.fbcdn.net' \
    'media-new.whatsapp.net' 'chat-new.whatsapp.com' 'www.instagram.com' 'notinstagram.com' \
    'scontent-fra3-1.cdninstagram.com.example.org' 'scontent-fra3-.cdninstagram.com' \
    'test-gateway.instagram.com.example.org' \
    > "$SAVE/runtime/live.json.meta-hosts"
: > "$SAVE/curl-calls"
D2K_RUNTIME_DIR="$SAVE/runtime" save_refresh || fail 'refresh with observed names failed'
grep '/resolve' "$SAVE/curl-calls" | grep -Fq '"scontent-fra3-1.cdninstagram.com"' || fail 'observed Instagram media name was not sent to VPS'
grep '/resolve' "$SAVE/curl-calls" | grep -Fq '"video-edge.xx.fbcdn.net"' || fail 'observed fbcdn name was not sent to VPS'
! grep '/resolve' "$SAVE/curl-calls" | grep -Eq '(example\.org|fra3-\.)' || fail 'invalid observed names were forwarded'
grep -qx 'ip host scontent-fra3-1.cdninstagram.com 157.240.9.63' "$SAVE/ndmc-state" || fail 'observed edge was not installed'
! grep -q '^ip host video-edge.xx.fbcdn.net ' "$SAVE/ndmc-state" || fail 'observed name without its own DNS answer was installed'
for host in test-gateway.instagram.com i-fallback.instagram.com graph-fallback.instagram.com; do
    grep '/resolve' "$SAVE/curl-calls" | grep -Fq "\"$host\"" || fail "observed app host $host was not sent to VPS"
done
grep -qx 'ip host test-gateway.instagram.com 157.240.9.64' "$SAVE/ndmc-state" || fail 'app edge was not installed'
! grep -q '^ip host i-fallback.instagram.com ' "$SAVE/ndmc-state" || fail 'app host without its own DNS answer was installed'
for pair in 'api-v2.instagram.com 157.240.9.65' 'edge-new.cdninstagram.com 157.240.9.66' \
    'assets-new.xx.fbcdn.net 157.240.9.67'; do

    grep -Fqx "ip host $pair" "$SAVE/ndmc-state" || fail "new Meta name was not installed: $pair"
done
! grep -Fq 'notinstagram.com' "$SAVE/curl-calls" || fail 'a lookalike root was forwarded'
! grep -q 'whatsapp' "$SAVE/ndmc-state" "$SAVE/curl-calls" "$retry" || fail "observed WhatsApp leaked"
ok "observed Instagram and CDN names only"

# A snapshot can hold more long names than fit in a single request. An
# omitted name is still observed and its existing pin must survive.
label=$(printf '%063d' 0 | tr 0 x)
long_meta_name() { printf 'edge-%s.%s.%s.%s.instagram.com\n' "$1" "$label" "$label" "$label"; }
awk 'BEGIN {for (i=1;i<=14;i++) print i}' |
    while read -r index; do long_meta_name "$index"; done > "$SAVE/runtime/live.json.meta-hosts"
omitted=$(long_meta_name 14)
printf 'ip host %s 157.240.9.168\n' "$omitted" >> "$SAVE/ndmc-state"
printf '%s 157.240.9.168\n' "$omitted" >> "$SAVE/d2k/state/instagram-ip-hosts.tsv"
: > "$SAVE/curl-calls"
env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$SAVE/d2k" D2K_RUNTIME_DIR="$SAVE/runtime" \
    D2K_RELAY_URL=https://resolve.example/resolve \
    RESOLVE_BODY="{\"results\":{\"$(long_meta_name 1)\":[\"157.240.9.169\"]}}" \
    NDMC_STATE="$SAVE/ndmc-state" NDMC_CALLS="$SAVE/ndmc-calls" CURL_CALLS="$SAVE/curl-calls" \
    D2K_INSTAGRAM_LOG="$SAVE/refresh.log" sh "$SCRIPT" refresh || fail "refresh with long observed names failed"
request=$(sed -n 's/^.* --data //p' "$SAVE/curl-calls")
[ "${#request}" -le 2048 ] || fail "request exceeds the VPS byte limit"
printf '%s\n' "$request" | grep -Fq "\"$(long_meta_name 1)\"" || fail "highest priority observed name was omitted"
! printf '%s\n' "$request" | grep -Fq "\"$omitted\"" || fail "long request was not bounded"
grep -Fqx "ip host $omitted 157.240.9.168" "$SAVE/ndmc-state" || fail "omitted observed name lost its pin"
ok "long observed names respect the request limit without expiring omitted pins"

# A missing answer only affects that name. Each returned Meta address is
# installed for its own name, and existing pins survive empty answers.
FAMS="$TMP/families"
mkdir -p "$FAMS/d2k/state" "$FAMS/d2k/files" "$FAMS/d2k/log"
cp "$TMP/d2k/files/meta-ranges.txt" "$FAMS/d2k/files/"
cat > "$FAMS/d2k/state/instagram-ip-hosts.tsv" <<'EOF'
i.instagram.com 157.240.9.60
scontent.cdninstagram.com 157.240.9.61
pps.whatsapp.net 57.144.249.32
web.whatsapp.com 57.144.245.31
static.xx.fbcdn.net 157.240.205.10
EOF
sed 's/^/ip host /' "$FAMS/d2k/state/instagram-ip-hosts.tsv" > "$FAMS/ndmc-state"
printf '1796900000\ni.instagram.com 157.240.9.60\n' > "$FAMS/d2k/state/instagram-dns-verified.tsv"
env DEAD="157.240.9.60 157.240.205.10" D2K_STUB_PATH="$TMP/bin" D2K_DIR="$FAMS/d2k" D2K_META_RANGES="$FAMS/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve \
    RESOLVE_BODY='{"results":{"instagram.com":[],"i.instagram.com":["157.240.9.63"],"web.whatsapp.com":["57.144.245.32"],"static.xx.fbcdn.net":["157.240.205.11"],"pps.whatsapp.net":[],"mmg.whatsapp.net":["8.8.4.4"]}}' \
    NDMC_STATE="$FAMS/ndmc-state" NDMC_CALLS="$FAMS/ndmc-calls" CURL_CALLS="$FAMS/curl-calls" \
    D2K_INSTAGRAM_LOG="$FAMS/refresh.log" sh "$SCRIPT" refresh || { cat "$FAMS/refresh.log" >&2; fail "other DNS names failed to refresh without instagram.com"; }
! grep -q 'whatsapp' "$FAMS/ndmc-state" "$FAMS/curl-calls" "$FAMS/d2k/state/instagram-ip-hosts.tsv" || fail "legacy WhatsApp pins or claims survived"
grep -q '^ip host static.xx.fbcdn.net 157.240.205.11$' "$FAMS/ndmc-state" || fail "fbcdn pin depended on instagram.com"
! grep -Eq '^ip host (web\.whatsapp\.com 57\.144\.245\.31|static\.xx\.fbcdn\.net 157\.240\.205\.10)$' "$FAMS/ndmc-state" || fail "old WhatsApp or fbcdn pin survived replacement"
grep -q '^ip host i.instagram.com 157.240.9.63$' "$FAMS/ndmc-state" || fail "missing instagram.com answer blocked the API refresh"
! grep -q '^ip host i.instagram.com 157.240.9.60$' "$FAMS/ndmc-state" || fail "old API address was not replaced"
grep -q '^ip host scontent.cdninstagram.com 157.240.9.61$' "$FAMS/ndmc-state" || fail "missing CDN answer removed its previously owned record"
[ ! -e "$FAMS/d2k/state/instagram-dns-verified.tsv" ] || fail "legacy local verification survived the switch to VPS answers"

! grep -q '^ip host mmg.whatsapp.net ' "$FAMS/ndmc-state" || fail "WhatsApp with an invalid answer got a borrowed address"
! grep -q -- '--check-instagram-ip' "$FAMS/curl-calls" || fail "legacy TLS probe ran"
ok "Meta names refresh independently and keep prior pins for missing names"

# Even a retryable resolver outage must leave all owned DNS records intact.
cp "$FAMS/ndmc-state" "$FAMS/ndmc-before-outage"
cp "$FAMS/d2k/state/instagram-ip-hosts.tsv" "$FAMS/manifest-before-outage"
: > "$FAMS/ndmc-calls"
if env D2K_STUB_PATH="$TMP/bin" D2K_DIR="$FAMS/d2k" D2K_META_RANGES="$FAMS/d2k/files/meta-ranges.txt" \
    D2K_RELAY_URL=https://resolve.example/resolve D2K_RESOLVE_RETRY_DELAY=0 RESOLVE_FAIL=1 \
    NDMC_STATE="$FAMS/ndmc-state" NDMC_CALLS="$FAMS/ndmc-calls" CURL_CALLS="$FAMS/curl-calls" \
    D2K_INSTAGRAM_LOG="$FAMS/outage.log" sh "$SCRIPT" refresh; then
    fail "refresh without the VPS reported success"
fi
cmp -s "$FAMS/ndmc-before-outage" "$FAMS/ndmc-state" || fail "a VPS outage changed router DNS records"
cmp -s "$FAMS/manifest-before-outage" "$FAMS/d2k/state/instagram-ip-hosts.tsv" || fail "a VPS outage changed ownership"
[ ! -s "$FAMS/ndmc-calls" ] || fail "a VPS outage attempted to change or save settings"
ok "resolver outage preserves every Meta DNS record and its ownership"

echo "Instagram DNS lifecycle: all checks passed"
