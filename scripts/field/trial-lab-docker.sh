#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Проверка прибора на Linux: сборка с -Werror и лаборатория внутри контейнера.
# Зачем: на маке не видно ни usleep-совместимости, ни SO_MARK, ни поведения
# сырых сокетов. Контейнер даёт Linux без риска для рабочей сети.
set -e
repo=$(cd "$(dirname "$0")/../.." && pwd)
# Docker на маке видит только разрешённые каталоги: /Library в них не входит,
# поэтому стенд копируется в домашний каталог, а не подключается напрямую.
stage="$HOME/.d2k-lab-stage"
rm -rf "$stage"; mkdir -p "$stage"
( cd "$repo" && tar -cf - --exclude=builds --exclude=dist --exclude=dist2 --exclude=dist3 --exclude=.git . ) | tar -xf - -C "$stage"
# Стенд собирается с нуля: чужие объектные файлы и двоичные файлы хоста в
# контейнере дают "Exec format error" и ложное «уже собрано».
find "$stage" -type f \( -name '*.o' -o -name '*.a' \) -delete
# Двоичные файлы хоста в контейнере дают "Exec format error": удаляем только
# исполняемые (скрипты и исходники остаются).
find "$stage" -type f -perm -u+x ! -name '*.sh' ! -name '*.py' -delete
img=${IMG:-d2k-labbuild}
if ! docker image inspect "$img" >/dev/null 2>&1; then
    printf 'FROM debian:stable-slim\nRUN apt-get update && apt-get install -y --no-install-recommends build-essential python3 ca-certificates && rm -rf /var/lib/apt/lists/*\n' | docker build -q -t "$img" -
fi
docker run --rm -v "$stage:/src" -w /src "$img" sh -lc '
    set -e
    make -C core libd2k_udp.a >/dev/null
    make -C core d2k-trial-wire >/dev/null
    echo "сборка на Linux: ок"
    make -C core test-tcpreplay 2>&1 | tail -2
    python3 scripts/field/trial-lab.py core/d2k-trial-wire 2>&1 | tail -6
'
