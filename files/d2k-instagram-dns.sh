#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

# Resolve Instagram/fbcdn/WhatsApp Web A records through d2k's own C resolver
# on the VPS (d2k-enroll POST /resolve) and manage only the exact static DNS
# pairs owned by this D2K installation.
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
HOSTS='instagram.com www.instagram.com graph.instagram.com api.instagram.com i.instagram.com instagram.c10r.instagram.com static.cdninstagram.com scontent.cdninstagram.com static.xx.fbcdn.net scontent.xx.fbcdn.net web.whatsapp.com www.whatsapp.com scontent.whatsapp.net graph.whatsapp.com v.whatsapp.com static.whatsapp.net mmg.whatsapp.net pps.whatsapp.net'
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
builtin_host() { case " $BUILTIN_HOSTS " in *" $1 "*) return 0;; *) return 1;; esac; }
observed_meta_names() {
    # Same DNS label and zone boundaries as d2k_meta_observed_name().
    awk '/(^|\.)(instagram\.com|cdninstagram\.com|fbcdn\.net|whatsapp\.(com|net))$/ && length<=253 {
        n=split($0, labels, ".");
        for(i=1;i<=n;i++) if(length(labels[i])>63 || labels[i]!~/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) next;
        if(!seen[$0]++) print;
    }'
}
managed_host() { builtin_host "$1" || [ -n "$(printf '%s\n' "$1" | observed_meta_names)" ]; }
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
ndm_config() {
    [ "$ndm_cfg_ok" = 1 ] && return 0
    ndm_cfg=$(running_config) || return 1
    ndm_cfg_ok=1
}
ndm_touched() { ndm_cfg_ok=0; ndm_changed=1; }
# Saving writes the router's flash: only after an add or a removal.
ndm_save_if_changed() {
    [ "$ndm_changed" = 1 ] || return 0
    LD_LIBRARY_PATH='' ndmc -c 'system configuration save' >/dev/null 2>&1
}
record_exists() {
    ndm_config || return 2
    printf '%s\n' "$ndm_cfg" | awk -v h="$1" -v ip="$2" \
        '$1=="ip"&&$2=="host"&&$3==h&&$4==ip {f=1} END{exit !f}'
}
remove_owned() {
    [ -s "$MANIFEST" ] || { rm -f "$MANIFEST" "$INSTAGRAM_VERIFIED"; log 'нет D2K-owned DNS-записей Instagram/WhatsApp'; return 0; }
    command -v ndmc >/dev/null 2>&1 || { log 'ndmc отсутствует; manifest оставлен'; return 1; }
    while read -r host ip _extra; do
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
retired_observed_host() {
    [ "$retire_observed" = yes ] && ! builtin_host "$1" || return 1
    for name in $observed_hosts; do [ "$name" != "$1" ] || return 1; done
    return 0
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
    observed="${D2K_RUNTIME_DIR:-/tmp/d2k}/live.json.meta-hosts"
    if [ -r "$observed" ]; then
        observed_hosts=$(observed_meta_names < "$observed")
    else
        observed_hosts=
    fi
    if [ "$action" = retry ]; then
        [ -s "$PENDING" ] || return 0
        requested=
        while read -r name; do
            if managed_host "$name"; then requested="$requested $name"; fi
        done < "$PENDING"
        [ -n "$requested" ] || return 0
        HOSTS=$requested
    else
        # Keep the full observations for expiry. Pack only the names that fit
        # the VPS request limits, prioritizing them in publisher order.
        requested=$(printf '%s\n' "$observed_hosts" | awk -v builtins="$BUILTIN_HOSTS" '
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
    body='{"hosts":['; first=1
    for host in $HOSTS; do [ "$first" = 1 ] || body="$body,"; body="$body\"$host\""; first=0; done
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
    if [ -z "$response" ]; then
        log 'VPS /resolve не ответил после повторов; текущие DNS-записи не изменены'
        return 1
    fi
    log "VPS /resolve ответил (попытка $attempt/$attempts)"
    printf '%s' "$response" | grep -q '"results"' || { log 'ответ VPS не содержит results'; return 1; }
    parsed=$(printf '%s' "$response" | sed -e 's/.*"results":{//' -e 's/}}$//' -e 's/\],/\n/g' -e 's/\]$//' | awk '{n1=index($0,"\"");if(!n1)next;r=substr($0,n1+1);n2=index(r,"\"");if(!n2)next;h=substr(r,1,n2-1);ips=substr(r,n2+1);gsub(/[^0-9.,]/,"",ips);n=split(ips,a,",");for(i=1;i<=n;i++)if(a[i]~/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/)print h" "a[i]}')
    [ -n "$parsed" ] || { log 'не удалось разобрать ответ VPS'; return 1; }
    filtered=$(printf '%s\n' "$parsed" | awk -v hosts="$HOSTS" '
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
    next="$MANIFEST.new.$$"; : > "$next"
    if [ -f "$MANIFEST" ]; then
        # Keep owning only pairs NDM actually has: a claim written by a refresh
        # that died before its add (or a pin the user deleted) is dropped, so
        # it can never cover the user's own later identical pin.
        ndm_config || { rm -f "$next"; log 'не удалось прочитать NDM перед обновлением'; return 1; }
        while read -r host ip _extra; do
            { [ -n "${host:-}" ] && [ -n "${ip:-}" ]; } || continue
            if ! managed_host "$host" || ! valid_ipv4 "$ip"; then continue; fi
            if printf '%s\n' "$ndm_cfg" | awk -v h="$host" -v ip="$ip" '$1=="ip"&&$2=="host"&&$3==h&&$4==ip {f=1} END{exit !f}'; then
                printf '%s %s\n' "$host" "$ip" >> "$next"
            else
                log "владение снято: записи $host $ip нет в NDM"
            fi
        done < "$MANIFEST"
    fi
    add_failed=0
    for host in $HOSTS; do
        for ip in $(printf '%s\n' "$filtered" | awk -v h="$host" '$1==h{print $2}' | sort -u); do
            # Existing records remain user-owned unless our manifest already claims them.
            if record_exists "$host" "$ip"; then
                continue
            else
                rc=$?
                [ "$rc" = 1 ] || { rm -f "$next"; log "не удалось проверить NDM перед добавлением $host $ip"; return 1; }
            fi
            # Claim the absent pair before adding it: a refresh stopped at any
            # point (service stop, uninstall) still leaves it removable, and
            # remove skips a claimed pair that NDM never received.
            printf '%s %s\n' "$host" "$ip" >> "$MANIFEST"
            if LD_LIBRARY_PATH='' ndmc -c "ip host $host $ip" >/dev/null 2>&1; then
                ndm_touched
                printf '%s %s\n' "$host" "$ip" >> "$next"; log "добавлена D2K-запись $host $ip"
            else ndm_touched; add_failed=1; log "ошибка добавления $host $ip"; fi
        done
    done
    if [ "$add_failed" = 1 ]; then
        # Remember any partial additions so uninstall still owns them, but
        # never retire previous pins when replacement failed.
        sort -u "$next" > "$MANIFEST"; rm -f "$next"
        ndm_save_if_changed || true
        log 'NDM не принял новые записи; прежние адреса сохранены, обновление не завершено'
        return 1
    fi
    # Replace an owned pair only after installing a fresh answer for its name.
    # Full refreshes also retire names that left the observed-name list.
    retire_observed=no
    if [ "$action" = refresh ] && [ -n "$observed_hosts" ]; then
        for name in $observed_hosts; do
            if printf '%s\n' "$filtered" | awk -v h="$name" '$1==h {ok=1} END{exit !ok}'; then
                retire_observed=yes
                break
            fi
        done
    fi
    if [ -f "$MANIFEST" ]; then
        stale_removed=0
        while read -r host ip _extra; do
            { [ -n "${host:-}" ] && [ -n "${ip:-}" ]; } || continue
            if ! managed_host "$host"; then continue; fi
            if ! valid_ipv4 "$ip"; then continue; fi
            fresh=$(printf '%s\n' "$filtered" | awk -v h="$host" '$1==h{print $2}' | tr '\n' ' ')
            [ -n "$fresh" ] || retired_observed_host "$host" || continue
            case " $fresh " in *" $ip "*) continue;; esac
            if record_exists "$host" "$ip"; then
                if LD_LIBRARY_PATH='' ndmc -c "no ip host $host $ip" >/dev/null 2>&1; then
                    ndm_touched
                    log "удалена устаревшая D2K-запись $host $ip"
                    stale_removed=1
                else
                    rm -f "$next"; log "ошибка удаления устаревшей записи $host $ip"; return 1
                fi
            else
                rc=$?
                [ "$rc" = 1 ] || { rm -f "$next"; log "не удалось проверить NDM перед заменой $host $ip"; return 1; }
                stale_removed=1
            fi
        done < "$MANIFEST"
        if [ "$stale_removed" = 1 ]; then
            kept="$next.kept"
            : > "$kept"
            while read -r host ip _extra; do
                { [ -n "${host:-}" ] && [ -n "${ip:-}" ]; } || continue
                fresh=$(printf '%s\n' "$filtered" | awk -v h="$host" '$1==h{print $2}' | tr '\n' ' ')
                if [ -n "$fresh" ]; then case " $fresh " in *" $ip "*) :;; *) continue;; esac; fi
                retired_observed_host "$host" && continue
                printf '%s %s\n' "$host" "$ip" >> "$kept"
            done < "$next"
            mv -f "$kept" "$next"
        fi
    fi
    sort -u "$next" > "$next.sorted"; mv -f "$next.sorted" "$MANIFEST"; rm -f "$next"
    if ! ndm_save_if_changed; then
        log 'не удалось сохранить конфигурацию NDM'
        return 1
    fi
    rm -f "$INSTAGRAM_VERIFIED"
    log 'обновление DNS Instagram/WhatsApp завершено'
    update_pending || { log 'не удалось сохранить список имён для повтора'; return 1; }
    if [ "$action" = refresh ]; then mark_refresh_success; fi
}
case "${1:-}" in refresh|retry) refresh "$1";; remove) remove_owned && rm -f "$PENDING";; *) echo "usage: $0 {refresh|retry|remove}" >&2; exit 2;; esac
