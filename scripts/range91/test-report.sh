#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: LicenseRef-D2K-PL-1.1
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Локальная проверка только функции collect, без служб и монтирований.
set -eu
export LC_ALL=C
src=${1:?Передайте путь к run.sh из архива range91-3e1844b}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$src" "$tmp/run.sh"
patch -s -d "$tmp" -p1 < "$(dirname "$0")/report.patch"
sed -n '/^collect() {/,/^}/p' "$tmp/run.sh" > "$tmp/collect.sh"
cd "$tmp"
# shellcheck disable=SC1091
. ./collect.sh
inode() { echo test; }
bytes() { wc -c < "$1" | tr -d ' '; }
log=controller
report=report.txt
export logkey="test" skip=0 elapsed=10
echo '10:49:14 по example.test прямой замер (HTTP 200, обрыв после рукопожатия не воспроизвёлся)' > "$log"
collect
if grep -q 'cut count' "$report"; then echo 'false QUIC cut'; exit 1; fi
printf '%02000d\n' 0 >> "$log"
echo '10:50:00 HTTP example.test: обрыв после 16384 байт тела, заявленная длина не достигнута' >> "$log"
collect
tail -1 "$log" > copy
cat copy > "$log"
echo '10:50:01 HTTP example.test: клиент получил 16384 байт, зонд 16000/90000' >> "$log"
collect
if [ "$(grep -c 'cut count=1' "$report")" != 1 ]; then echo 'duplicate cut'; exit 1; fi
grep -q 'measured count=1' "$report"
printf '10:50:02 HTTP example.test: обрыв после 21000 байт' >> "$log"
collect
{
printf ' тела, заявленная длина не достигнута\n'
echo '10:50:03 HTTP example.test Range, id=1, границы и версия совпали'
echo '10:50:04 HTTP example.test: выбор доставки — диапазоны, опыт 1'
echo 'd2kc: HTTP доставка example.test: выдано, байт 90000 из 90000, запросов 6, первый 10 мс, всего 100 мс'
} >> "$log"
collect
collect
cat "$report"
[ "$(grep -c 'cut count=1' "$report")" = 2 ]
for k in measured range_ok selected delivered; do grep -q " $k count=1" "$report"; done
! grep -q 'example.test' "$report" || exit 1
echo PASS
