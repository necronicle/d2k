#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

# Resolve Instagram/fbcdn A records through d2k's own C resolver
# on the VPS (d2k-enroll POST /resolve) and reconcile IPv4 pins during a full refresh.
# Removal on uninstall is restricted to D2K-owned pairs.
set -eu
# A stop request (service stop, uninstall) takes effect only after the
# current command: an in-flight ndmc add finishes and stays owned, and no
# further change follows.
trap 'exit 143' TERM INT HUP
export PATH="${D2K_STUB_PATH:+$D2K_STUB_PATH:}/opt/sbin:/opt/bin:/sbin:/usr/sbin:/bin:/usr/bin"
DIR=${D2K_DIR:-/opt/d2k}
META_RANGES=${D2K_META_RANGES:-$DIR/files/meta-ranges.txt}
MANIFEST=${D2K_INSTAGRAM_MANIFEST:-$DIR/state/instagram-ip-hosts.tsv}
PENDING=$(dirname "$MANIFEST")/instagram-dns-pending
INSTAGRAM_VERIFIED=$(dirname "$MANIFEST")/instagram-dns-verified.tsv
LOG=${D2K_INSTAGRAM_LOG:-$DIR/log/instagram-dns.log}
RELAY_URL=${D2K_RELAY_URL:-https://109.120.146.246.nip.io:9443/resolve}
# Keep these names in sync with runtime/d2k_meta_names.h.
HOSTS='instagram.com www.instagram.com graph.instagram.com api.instagram.com i.instagram.com instagram.c10r.instagram.com static.cdninstagram.com scontent.cdninstagram.com static.xx.fbcdn.net scontent.xx.fbcdn.net'
mkdir -p "$(dirname "$LOG")" "$(dirname "$MANIFEST")" 2>/dev/null || true
log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" >>"$LOG"; }
mark_refresh_success() {
    state=${D2K_INSTAGRAM_SCHED_STATE:-$DIR/state/instagram-dns-last-success}
    tmp="$state.new.$$"
    # Date for the scheduler, time for the installer (an upgrade keeps a mark
    # younger than a day instead of refreshing the whole fleet at once).
    if printf '%s\n%s\n' "$(date +%Y-%m-%d)" "$(date +%s)" > "$tmp" && mv -f "$tmp" "$state"; then
        :
    else
        rm -f "$tmp"
        log 'не удалось записать дату успешного обновления; планировщик может повторить его сегодня'
    fi
}
BUILTIN_HOSTS=$HOSTS
FOREIGN=${D2K_Z2K_PINS:-/opt/zapret2/.z2k-meta-media-owned}
WA_RELAY='whatsapp.com whatsapp.net g.whatsapp.net static.whatsapp.net mmg.whatsapp.net pps.whatsapp.net dit.whatsapp.net v.whatsapp.net crashlogs.whatsapp.net'
builtin_host() { case " $BUILTIN_HOSTS " in *" $1 "*) return 0;; *) return 1;; esac; }
observed_meta_names() {
    # Same DNS label and zone boundaries as d2k_meta_observed_name().
    awk -v fixed="$BUILTIN_HOSTS" -v uninstall="${1:-0}" '
    BEGIN {n=split(fixed,h," ");for(i=1;i<=n;i++) base[h[i]]=1}
    !uninstall && (/-netseer-ipaddr-assoc\./ || /(^|[.])whatsapp[.](com|net)$/) {next}
    /(^|\.)(instagram\.com|cdninstagram\.com|fbcdn\.net|whatsapp\.(com|net))$/ && length<=253 {
        n=split($0, labels, ".");
        for(i=1;i<=n;i++) if(length(labels[i])>63 || labels[i]!~/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) next;
        if(seen[$0]++) next
        if(!($0 in base) && /^(scontent|video|static)[.-]/ && ++media>4) next
        print
    }'
}
managed_host() { builtin_host "$1" || [ -n "$(printf '%s\n' "$1" | observed_meta_names 1)" ]; }
valid_ipv4() {
    case "$1" in *[!0-9.]*|*..*|.*|*.) return 1;; esac
    awk -F. 'NF==4 {for(i=1;i<=4;i++) if($i !~ /^[0-9]+$/ || $i>255) exit 1; exit 0} {exit 1}' <<EOF_IP
$1
EOF_IP
}
is_meta_ip() {
    valid_ipv4 "$1" || return 1
    awk -v ip="$1" 'function n(s,a){split(s,a,".");return ((a[1]*256+a[2])*256+a[3])*256+a[4]} BEGIN{v=n(ip);ok=0} /^[[:space:]]*#/||/^[[:space:]]*$/ {next} {split($0,p,"/");if(p[2]!~/^[0-9]+$/||p[2]<0||p[2]>32)next;s=2^(32-p[2]);if(int(v/s)==int(n(p[1])/s))ok=1} END{exit !ok}' "$META_RANGES" 2>/dev/null
}
running_config() {
    _cfg=$(LD_LIBRARY_PATH='' ndmc -c 'show running-config' 2>/dev/null) || return 1
    [ -n "$_cfg" ] || return 1
    printf '%s\n' "$_cfg"
}
# One configuration dump per refresh, read again only after a change of ours.
ndm_cfg=
ndm_cfg_ok=0
ndm_changed=0
save_pending="$MANIFEST.save-pending"
ndm_config() {
    [ "$ndm_cfg_ok" = 1 ] && return 0
    ndm_cfg=$(running_config) || return 1
    ndm_cfg_ok=1
}
ndm_touched() { ndm_cfg_ok=0; ndm_changed=1; }
# Saving writes the router's flash: only after an add or a removal.
ndm_save_if_changed() {
    [ "$ndm_changed" = 1 ] || [ -f "$save_pending" ] || return 0
    if ! LD_LIBRARY_PATH='' ndmc -c 'system configuration save' >/dev/null 2>&1; then
        : > "$save_pending"
        return 1
    fi
    rm -f "$save_pending"
}
record_exists() {
    ndm_config || return 2
    printf '%s\n' "$ndm_cfg" | awk -v h="$1" -v ip="$2" \
        '$1=="ip"&&$2=="host"&&$3==h&&$4==ip {f=1} END{exit !f}'
}
remove_owned() {
    [ -s "$MANIFEST" ] || { rm -f "$MANIFEST" "$INSTAGRAM_VERIFIED"; log 'нет D2K-owned DNS-записей Instagram/fbcdn'; return 0; }
    command -v ndmc >/dev/null 2>&1 || { log 'ndmc отсутствует; manifest оставлен'; return 1; }
    while read -r host ip _extra; do
        if [ -f "$FOREIGN" ] && awk -v h="$host" -v ip="$ip" '$1==h && $2==ip{ok=1} END{exit !ok}' "$FOREIGN"; then continue; fi
        case " $WA_RELAY " in *" $host "*) case "$ip" in 109.120.146.246|85.192.60.175) continue;; esac;; esac
        { [ -n "${host:-}" ] && [ -n "${ip:-}" ]; } || continue
        if ! managed_host "$host" || ! valid_ipv4 "$ip"; then
            log 'игнорирую некорректную строку manifest'
            continue
        fi
        if record_exists "$host" "$ip"; then
            LD_LIBRARY_PATH='' ndmc -c "no ip host $host $ip" >/dev/null 2>&1 || { log "ошибка удаления $host $ip"; return 1; }
            ndm_touched
            log "удалена D2K-запись $host $ip"
        else
            rc=$?
            [ "$rc" = 1 ] || { log "не удалось проверить NDM перед удалением $host $ip"; return 1; }
        fi
    done < "$MANIFEST"
    if ! ndm_save_if_changed; then
        log 'не удалось сохранить конфигурацию NDM; manifest оставлен для повтора'
        return 1
    fi
    rm -f "$MANIFEST" "$INSTAGRAM_VERIFIED"
}
# Read only validated, exact IPv4 pairs. Never interpolate raw NDM text.
snapshot() {
    ndm_config || return 1
    printf '%s\n' "$ndm_cfg" | awk '
        $1=="ip" && $2=="host" && NF==4 {
            h=tolower($3); sub(/[.]$/,"",h)
            if(h !~ /(^|[.])(instagram[.]com|cdninstagram[.]com|facebook[.]com|fbcdn[.]net|whatsapp[.](com|net))$/ ||
               h !~ /^[a-z0-9.-]+$/ || h ~ /^[-.]|[.][.]|[.]-|-[.]/ || length(h)>253) next
            n=split($4,a,"."); if(n!=4) next
            for(i=1;i<=4;i++) if(a[i]!~/^[0-9]+$/ || a[i]>255) next
            if(!seen[h FS $4]++) print h,$4
        }' > "$work/current"
}
# Query spare regional nodes only for an active CDN. They never become
# managed names merely by appearing in the reply.
REGIONAL='scontent-fra9-1.cdninstagram.com scontent-arn2-1.cdninstagram.com scontent-hel3-1.cdninstagram.com'
regional_pool() {
    use_region=0
    for node in $HOSTS; do
        case "$node" in scontent-*.cdninstagram.com|video-*.cdninstagram.com|static-*.cdninstagram.com) use_region=1; break;; esac
    done
    [ "$use_region" = 1 ] || return 0
    for node in $REGIONAL; do
        case " $requested_pool " in *" $node "*) continue;; esac
        [ "$request_count" -lt 32 ] && [ $((${#body} + ${#node} + 5)) -le 2048 ] || break
        body="$body,\"$node\""
        requested_pool="$requested_pool $node"
        request_count=$((request_count+1))
    done
}

# Test each unique IP once per refresh, retry a failed TCP connection once.
# A certificate is specific to the requested name and never shared across it.
reachable() {
    case " $down " in *" $1 "*) return 1;; esac
    case " $up " in *" $1 "*) return 0;; esac
    if d2ktg --meta-tcp "$1" || d2ktg --meta-tcp "$1"; then
        up="$up $1"
        return 0
    fi
    down="$down $1"
    return 1
}

select_edges() {
    ca=/opt/etc/ssl/certs/ca-certificates.crt
    [ -r "$ca" ] || ca=/etc/ssl/certs/ca-certificates.crt
    up=''; down=''; picked=''
    # Only names with a current, in-range answer are eligible. Prefer our
    # installed address, then native answers, then other nodes of this family.
    printf '%s\n' "$filtered" | awk -v active="$HOSTS" -v regional="$REGIONAL" '
        function family(h) {
            if(h ~ /[.]fbcdn[.]net$/) return "fbcdn"
            if(h ~ /[.]cdninstagram[.]com$/) return "cdn"
            return "instagram"
        }
        FILENAME==ARGV[1]{old[$1,++count[$1]]=$2;next}
        NF==2 {host[++n]=$1; ip[n]=$2; has[$1]=1}
        END {
            r=split(regional,region," ")
            m=split(active,names,/[[:space:]]+/)
            for(i=1;i<=m;i++){
                h=names[i]; if(!has[h])continue
                for(j=1;j<=count[h];j++){
                    a=old[h,j]
                    if(!seen[h,a]++)print h,a,"prior"
                }
                for(j=1;j<=n;j++)
                    if(host[j]==h && !seen[h,ip[j]]++)print h,ip[j],"native"
                if(family(h)=="cdn")
                    for(k=1;k<=r;k++)
                        for(j=1;j<=n;j++)
                            if(host[j]==region[k] && !seen[h,ip[j]]++)print h,ip[j],"reserve"
                for(j=1;j<=n;j++)
                    if(family(host[j])==family(h) && !seen[h,ip[j]]++)print h,ip[j],"reserve"
            }
        }' "$work/owned" - > "$work/options" || return 1
    : > "$work/target"
    while read -r name addr kind; do
        [ "$picked" != "$name" ] || continue
        if [ "$kind" = prior ]; then is_meta_ip "$addr" || continue; fi
        reachable "$addr" || continue
        # A rotating DNS answer or a failed TLS probe alone cannot evict
        # an installed pin. Check the certificate only before borrowing.
        if [ "$kind" = reserve ]; then
            d2ktg --meta-cert "$name" "$addr" "$ca" || continue
            log "проверен резервный адрес $name $addr"
        fi
        printf '%s %s\n' "$name" "$addr" >> "$work/target" || return 1
        picked=$name
    done < "$work/options"
    filtered=$(cat "$work/target") || return 1
    if [ -z "$filtered" ]; then
        log 'нет доступных адресов, текущие записи сохранены'
        return 1
    fi
}

reconcile() {
    work=$(mktemp -d /tmp/d2k-meta.XXXXXX) || return 1
    trap 'rm -rf "$work"' EXIT
    snapshot || return 1
    cp "$work/current" "$work/before"
    : > "$work/foreign"
    if [ -e "$FOREIGN" ]; then awk 'NF==2{print $1,$2}' "$FOREIGN" > "$work/foreign" || return 1; fi
    : > "$work/owned"
    if [ -f "$MANIFEST" ]; then
        awk 'FILENAME==ARGV[1]{seen[$0]=1;next} ($1 FS $2) in seen {print $1,$2}' \
            "$work/before" "$MANIFEST" > "$work/owned"
    fi
    select_edges || return 1
    awk 'FILENAME==ARGV[1]{seen[$0]=1;next} !($0 in seen)' "$work/before" "$work/target" > "$work/add"
    if [ -s "$work/add" ]; then
        # Repeated rejections must not accumulate speculative claims.
        cp "$work/owned" "$MANIFEST.new.$$"
        mv -f "$MANIFEST.new.$$" "$MANIFEST"
    fi
    while read -r host ip; do
        printf '%s %s\n' "$host" "$ip" >> "$MANIFEST"
        if ! LD_LIBRARY_PATH='' ndmc -c "ip host $host $ip" >/dev/null 2>&1; then
            ndm_save_if_changed || true
            log "ошибка добавления $host $ip"; return 1
        fi
        ndm_touched
        printf '%s %s\n' "$host" "$ip" >> "$work/owned"
    done < "$work/add"
    # ndmc can exit successfully without applying the requested change.
    snapshot || return 1
    if ! awk 'FILENAME==ARGV[1]{seen[$0]=1;next} !($0 in seen){exit 1}' "$work/current" "$work/target"; then
        log 'NDM не подтвердил новые адреса, прежние сохранены'; return 1
    fi
    awk -v full="$action" -v keep="$BUILTIN_HOSTS $observed_hosts" -v wa="$WA_RELAY" '
        BEGIN {
            n=split(keep,h,/[[:space:]]+/);for(i=1;i<=n;i++) active[h[i]]=1
            n=split(wa,h," ");for(i=1;i<=n;i++) relay[h[i]]=1
        }
        FILENAME==ARGV[1]{foreign[$0]=1;next}
        FILENAME==ARGV[2]{owned[$0]=1;next}
        FILENAME==ARGV[3]{fresh[$1]=1;target[$0]=1;next}
        ($0 in foreign) || ($0 in target) {next}
        ($1 in relay) && ($2=="109.120.146.246" || $2=="85.192.60.175") {next}
        # Retire only exact legacy D2K pairs. Never manage WhatsApp again.
        $1 ~ /(^|[.])whatsapp[.](com|net)$/ {
            if(full=="refresh" && ($0 in owned))print
            next
        }
        full=="refresh" ? (($1 in fresh) || !($1 in active)) : (($1 in fresh) && ($0 in owned)) {print}
    ' "$work/foreign" "$work/owned" "$work/target" "$work/before" > "$work/drop"
    while read -r host ip; do
        if ! LD_LIBRARY_PATH='' ndmc -c "no ip host $host $ip" >/dev/null 2>&1; then
            log "ошибка удаления $host $ip"; return 1
        fi
        ndm_touched
    done < "$work/drop"
    if [ -s "$work/drop" ]; then
        snapshot || return 1
        awk 'FILENAME==ARGV[1]{seen[$0]=1;next}
             FILENAME==ARGV[2]{if($0 in seen) exit 1;next}
             !($0 in seen){exit 1}' "$work/current" "$work/drop" "$work/target" || return 1
    fi
    ndm_save_if_changed || return 1
    awk 'FILENAME==ARGV[1]{foreign[$0]=1;next}
         FILENAME==ARGV[2]{owned[$0]=1;next}
         $1 ~ /(^|[.])whatsapp[.](com|net)$/ {next}
         ($0 in owned) && !($0 in foreign)' "$work/foreign" "$work/owned" "$work/current" | sort -u > "$work/next"
    if ! cmp -s "$work/next" "$MANIFEST"; then
        cp "$work/next" "$MANIFEST.new.$$" && mv -f "$MANIFEST.new.$$" "$MANIFEST"
    fi
}
update_pending() {
    unresolved=$(printf '%s\n' "$filtered" | awk -v hosts="$HOSTS" '
        NF==2 { covered[$1]=1 }
        END {
            n=split(hosts, requested, /[[:space:]]+/);
            for(i=1;i<=n;i++) if(requested[i]!="" && !covered[requested[i]]) print requested[i];
        }') || return 1
    if [ -z "$unresolved" ]; then rm -f "$PENDING"; return $?; fi
    [ "$unresolved" != "$(cat "$PENDING" 2>/dev/null)" ] || return 0
    pending_tmp=$(mktemp "$PENDING.XXXXXX") || return 1
    if printf '%s\n' "$unresolved" > "$pending_tmp" && mv -f "$pending_tmp" "$PENDING"; then return 0; fi
    rm -f "$pending_tmp"
    return 1
}
refresh() {
    action=$1
    [ "${D2K_INSTA_IP_REFRESH:-1}" != 0 ] && [ "${D2K_INSTA_DNS:-1}" != 0 ] || return 0
    observed="${D2K_RUNTIME_DIR:-/tmp/d2k}/live.json.meta-hosts"
    if [ -r "$observed" ]; then
        observed_hosts=$(observed_meta_names < "$observed" | tr '\n' ' ')
    else
        observed_hosts=
    fi
    if [ "$action" = retry ]; then
        [ -s "$PENDING" ] || return 0
        requested=$(observed_meta_names < "$PENDING" | awk -v keep="$BUILTIN_HOSTS $observed_hosts" '
            BEGIN{n=split(keep,h,/[[:space:]]+/);for(i=1;i<=n;i++) active[h[i]]=1}
            $0 in active {printf "%s ",$0}')
        if [ -z "$requested" ]; then rm -f "$PENDING"; return 0; fi
        HOSTS=$requested
    else
        # Keep the full observations for expiry. Pack only the names that fit
        # the VPS request limits, prioritizing them in publisher order.
        requested=$(printf '%s\n' "$observed_hosts" | tr ' ' '\n' | awk -v builtins="$BUILTIN_HOSTS" '
            BEGIN {
                bytes=11
                count=split(builtins, names, " ")
                for(i=1;i<=count;i++){seen[names[i]]=1; bytes+=length(names[i])+3}
            }
            NF && !seen[$0]++ && count<32 && bytes+length($0)+3<=2048 {
                printf "%s ", $0
                count++
                bytes+=length($0)+3
            }')
        HOSTS="$HOSTS $requested"
    fi
    if ! command -v ndmc >/dev/null 2>&1; then log 'ndmc отсутствует — пропускаю (не Keenetic)'; return 0; fi
    [ -s "$META_RANGES" ] || { log "нет списка диапазонов Meta: $META_RANGES"; return 1; }
    # No credential: the VPS answers public DNS data for allowed Meta names.
    RELAY_AUTHORITY=${RELAY_URL#*://}; RELAY_AUTHORITY=${RELAY_AUTHORITY%%/*}
    RELAY_HOST=${RELAY_AUTHORITY%%:*}
    RELAY_PORT=443
    case "$RELAY_AUTHORITY" in *:*) RELAY_PORT=${RELAY_AUTHORITY##*:};; esac
    RESOLVE_IP=
    case "$RELAY_HOST" in *.nip.io) _nip=${RELAY_HOST%.nip.io}; case "$_nip" in *[!0-9.]*|*..*|.*|*.) ;; *.*.*.*.*) ;; *.*.*.*) RESOLVE_IP=$_nip;; esac;; esac
    requested_pool=$HOSTS
    request_count=0
    body='{"hosts":['; first=1
    for host in $HOSTS; do request_count=$((request_count+1)); [ "$first" = 1 ] || body="$body,"; body="$body\"$host\""; first=0; done
    regional_pool
    body="$body]}"
    attempts=${D2K_RESOLVE_ATTEMPTS:-3}
    attempt=1
    response=
    while [ "$attempt" -le "$attempts" ]; do
        if [ -n "$RESOLVE_IP" ]; then
            response=$(curl -fsS --connect-timeout "${D2K_RESOLVE_CONNECT_TIMEOUT:-5}" \
                --max-time "${D2K_RESOLVE_TIMEOUT:-15}" --resolve "$RELAY_HOST:$RELAY_PORT:$RESOLVE_IP" \
                -X POST "$RELAY_URL" -H 'Content-Type: application/json' \
                --data "$body" 2>>"$LOG") && break
        else
            response=$(curl -fsS --connect-timeout "${D2K_RESOLVE_CONNECT_TIMEOUT:-5}" \
                --max-time "${D2K_RESOLVE_TIMEOUT:-15}" -X POST "$RELAY_URL" \
                -H 'Content-Type: application/json' \
                --data "$body" 2>>"$LOG") && break
        fi
        log "VPS /resolve: попытка $attempt/$attempts не удалась"
        attempt=$((attempt + 1))
        [ "$attempt" -le "$attempts" ] && sleep "${D2K_RESOLVE_RETRY_DELAY:-3}"
    done
    if [ "$attempt" -gt "$attempts" ] || [ -z "$response" ]; then
        log 'VPS /resolve не ответил после повторов; текущие DNS-записи не изменены'
        return 1
    fi
    log "VPS /resolve ответил (попытка $attempt/$attempts)"
    case "$response" in
        '{"results":{'*'}}') ;;
        *) log 'неполный ответ VPS'; return 1 ;;
    esac
    parsed=$(printf '%s' "$response" | sed -e 's/.*"results":{//' -e 's/}}$//' -e 's/\],/\n/g' -e 's/\]$//' | awk '{n1=index($0,"\"");if(!n1)next;r=substr($0,n1+1);n2=index(r,"\"");if(!n2)next;h=substr(r,1,n2-1);ips=substr(r,n2+1);gsub(/[^0-9.,]/,"",ips);n=split(ips,a,",");for(i=1;i<=n;i++)if(a[i]~/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)print h" "a[i]}')
    [ -n "$parsed" ] || { log 'не удалось разобрать ответ VPS'; return 1; }
    filtered=$(printf '%s\n' "$parsed" | awk -v hosts="$requested_pool" '
        BEGIN {
            n=split(hosts, names, /[[:space:]]+/)
            for(i=1;i<=n;i++) requested[names[i]]=1
        }
        $1 in requested && !seen[$0]++' | while read -r host ip; do
        if is_meta_ip "$ip"; then
            printf '%s %s\n' "$host" "$ip"
        else
            log "отброшен адрес вне диапазонов Meta: $host $ip"
        fi
    done)
    if [ -z "$filtered" ]; then
        log 'VPS ответил, но нет подходящих адресов Meta для записи'
        return 1
    fi
    reconcile
    rm -f "$INSTAGRAM_VERIFIED"
    log 'обновление DNS Instagram/fbcdn завершено'
    update_pending || { log 'не удалось сохранить список имён для повтора'; return 1; }
    if [ "$action" = refresh ]; then mark_refresh_success; fi
}
case "${1:-}" in refresh|retry) refresh "$1";; remove) remove_owned && rm -f "$PENDING";; *) echo "usage: $0 {refresh|retry|remove}" >&2; exit 2;; esac
