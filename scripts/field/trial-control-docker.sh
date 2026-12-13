#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# КОНТРОЛЬ ПРИБОРА: заведомо работающий адрес, известный порт.
# Зачем: если прибор не работает даже здесь — виноват прибор, а не путь.
# Адрес не печатается: печатается только исход.
set -e
repo=$(cd "$(dirname "$0")/../.." && pwd)
stage="$HOME/.d2k-lab-stage"
rm -rf "$stage"; mkdir -p "$stage"
( cd "$repo" && tar -cf - --exclude=builds --exclude=dist --exclude=dist2 --exclude=dist3 --exclude=.git . ) | tar -xf - -C "$stage"
find "$stage" -type f \( -name '*.o' -o -name '*.a' \) -delete
find "$stage" -type f -perm -u+x ! -name '*.sh' ! -name '*.py' -delete
cid=${CTRL_IP:?нужен контрольный адрес}
# Имя разрешается на хосте: в контейнере нужен уже адрес, иначе опыт смешается
# с вопросом «а работает ли DNS».
IP=$(python3 -c 'import socket,sys; print(socket.gethostbyname(sys.argv[1]))' "$cid")
printf 'цель: %s -> %s\n' "$cid" "$IP"

docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN -e TARGET="$IP" -e NAME="$cid" -v "$stage:/src" -w /src d2k-labbuild sh -c '
set -e
# Ядро отвечает RST на SYN-ACK для соединения, которого не знает, и конец
# закрывает опыт. Гасим сбросы на время опыта — иначе измеряется не путь, а
# наше же ядро.
apt-get update >/dev/null 2>&1 && apt-get install -y --no-install-recommends iptables >/dev/null 2>&1 || true
iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP || true
make -C core libd2k_udp.a >/dev/null
make -C core d2k-trial-wire >/dev/null
echo "сборка: ок"
python3 - <<PY
import ssl, os
ctx = ssl.create_default_context(); inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
o = ctx.wrap_bio(inc, out, server_hostname=os.environ.get("NAME","control"))
try: o.do_handshake()
except ssl.SSLWantReadError: pass
import os
name = os.environ["NAME"].encode()
d = out.read(); open("/tmp/h.bin","wb").write(d)
# Координаты имени берутся поиском в самих байтах: иначе участок будет не тем,
# что видит конец, и опыт превратится в порчу начала записи.
i = d.find(name)
print("приветствие:", len(d), "байт; имя на", i, "длиной", len(name))
# Перевод строки обязателен: read на файле без него возвращает ошибку, а set -e
# молча обрывает весь опыт.
open("/tmp/sni.txt","w").write("%d %d\n" % (i, len(name)))
PY
echo "--- штатный путь, без подстановки (контроль):"
read OFF LEN < /tmp/sni.txt
echo "участок имени: $OFF..$((OFF+LEN))"
D2K_TRACE=1 core/d2k-trial-wire --ip "$TARGET" --port 443 --file /tmp/h.bin --off 0 --len 0 --wait 2000 || true
echo "--- сырой путь, наши номера:"
D2K_TRACE=1 core/d2k-trial-wire --ip "$TARGET" --port 443 --file /tmp/h.bin --off "$OFF" --len "$LEN" --wait 2000 --raw || true
'
