#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.
#
# СТЕНД НА НАСТОЯЩЕМ iptables 1.4.21 (как на Entware/Keenetic).
#
# Зачем: scripts/test-s99-firewall-stub.sh проверяет логику на двойнике, а
# восстановление правил зависит от поведения настоящего iptables — принимает ли
# 1.4.21 «-F» внутри транзакции restore, как печатает -S, какие коды отдаёт -C,
# куда попадает -I N. Этот стенд собирает iptables 1.4.21 из исходников в
# контейнере и гоняет те же 22 случая потери правила на живой таблице ядра.
#
#   sh scripts/test-firewall-docker.sh            # собрать (если нужно) и прогнать
#   sh scripts/test-firewall-docker.sh --rebuild  # пересобрать образ
#   IMAGE=... sh scripts/test-firewall-docker.sh  # свой образ
#
# Нужен Docker с правом --privileged: правила ставятся в сетевом пространстве
# контейнера, хостовые таблицы не затрагиваются. Код возврата: 0 — всё зелено,
# 1 — есть провалы, 2 — проверить нельзя (нет Docker/сети для сборки, либо
# среда не даёт таблицу mangle). Код 2 — пропуск, а не провал кода.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
IMAGE=${IMAGE:-d2k-firewall-1421}
TARBALL=iptables-1.4.21.tar.bz2
# Опубликованная контрольная сумма архива netfilter.org: подмену видно сразу.
SHA256=52004c68021da9a599feed27f65defcfb22128f7da2c0531c0f75de0f479d3e0
REBUILD=0
[ "${1:-}" != --rebuild ] || REBUILD=1

command -v docker >/dev/null 2>&1 || { echo "нет docker" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "docker-сервер не отвечает" >&2; exit 2; }

have_image=0
docker image inspect "$IMAGE" >/dev/null 2>&1 && have_image=1
if [ "$REBUILD" = 1 ] || [ "$have_image" = 0 ]; then
    CTX=$(mktemp -d)
    trap 'rm -rf "$CTX"' EXIT HUP INT TERM
    if [ ! -f "$ROOT/scripts/docker/$TARBALL" ]; then
        echo "== скачиваю $TARBALL"
        curl -fsSL -o "$CTX/$TARBALL" "https://www.netfilter.org/projects/iptables/files/$TARBALL" ||
            curl -fsSL -o "$CTX/$TARBALL" "https://ftp.netfilter.org/pub/iptables/$TARBALL" ||
            { echo "не скачать $TARBALL (нет сети?)" >&2; exit 2; }
    else
        cp "$ROOT/scripts/docker/$TARBALL" "$CTX/$TARBALL"
    fi
    got=$(shasum -a 256 "$CTX/$TARBALL" 2>/dev/null | cut -d' ' -f1)
    [ "$got" = "$SHA256" ] || got=$(sha256sum "$CTX/$TARBALL" | cut -d' ' -f1)
    [ "$got" = "$SHA256" ] || { echo "контрольная сумма $TARBALL не сошлась: $got" >&2; exit 2; }
    cat > "$CTX/Dockerfile" <<'DOCKER'
# iptables 1.4.21 — та же ветка, что в Entware и на Keenetic (1.4.x, legacy API).
# На современном ядре он работает через ip_tables, не через nf_tables.
FROM debian:bookworm-slim
RUN apt-get -qq update && \
    apt-get -q -y install --no-install-recommends \
        gcc make libc6-dev bzip2 ca-certificates iproute2 procps >/dev/null
COPY iptables-1.4.21.tar.bz2 /tmp/
RUN tar -xjf /tmp/iptables-1.4.21.tar.bz2 -C /tmp && \
    cd /tmp/iptables-1.4.21 && \
    ./configure --prefix=/opt/iptables-1.4.21 --libdir=/opt/iptables-1.4.21/lib >/tmp/cfg.log 2>&1 && \
    make -j"$(nproc)" >/tmp/make.log 2>&1 && \
    make install >/tmp/inst.log 2>&1 || \
    { tail -30 /tmp/cfg.log /tmp/make.log /tmp/inst.log; exit 1; }
# S99d2k ставит PATH как на Entware: /opt/sbin:/opt/bin:... Поэтому бинарники
# 1.4.21 кладутся туда же симлинками — ровно как в прошивке роутера.
RUN mkdir -p /opt/sbin /opt/bin && \
    ln -sf /opt/iptables-1.4.21/sbin/iptables /opt/sbin/iptables && \
    ln -sf /opt/iptables-1.4.21/sbin/iptables-restore /opt/sbin/iptables-restore && \
    ln -sf /opt/iptables-1.4.21/sbin/iptables-save /opt/sbin/iptables-save && \
    ln -sf /opt/iptables-1.4.21/sbin/ip6tables /opt/sbin/ip6tables && \
    ln -sf /opt/iptables-1.4.21/sbin/ip6tables-restore /opt/sbin/ip6tables-restore && \
    ln -sf /opt/iptables-1.4.21/sbin/ip6tables-save /opt/sbin/ip6tables-save
ENV PATH=/opt/iptables-1.4.21/sbin:$PATH
CMD ["/bin/sh"]
DOCKER
    echo "== собираю образ $IMAGE (iptables 1.4.21 из исходников)"
    docker build -q -t "$IMAGE" "$CTX" >/dev/null || { echo "сборка образа не удалась" >&2; exit 2; }
    rm -rf "$CTX"; trap - EXIT HUP INT TERM
fi

echo "== прогон в привилегированном контейнере"
set +e
docker run --rm --privileged \
    -v "$ROOT:/opt/d2k:ro" \
    -e S99=/opt/d2k/files/S99d2k \
    "$IMAGE" sh /opt/d2k/scripts/docker/firewall-real.sh
rc=$?
set -e
case $rc in
    0) echo "== стенд на настоящем iptables: всё зелено" ;;
    2) echo "== стенд пропущен: проверить нельзя (код 2), это не провал" ;;
    *) echo "== стенд на настоящем iptables: есть провалы (код $rc)" ;;
esac
exit "$rc"
