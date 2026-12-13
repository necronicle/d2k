#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Сырая отправка в изоляции: контейнер с NET_RAW/NET_ADMIN, локальный TLS-сервер,
# гашение локальных сбросов на время опыта. Внешняя сеть не используется.
set -e
repo=$(cd "$(dirname "$0")/../.." && pwd)
stage="$HOME/.d2k-lab-stage"
rm -rf "$stage"; mkdir -p "$stage"
( cd "$repo" && tar -cf - --exclude=builds --exclude=dist --exclude=dist2 --exclude=dist3 --exclude=.git . ) | tar -xf - -C "$stage"
find "$stage" -type f \( -name '*.o' -o -name '*.a' \) -delete
find "$stage" -type f -perm -u+x ! -name '*.sh' ! -name '*.py' -delete

docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN -v "$stage:/src" -w /src d2k-labbuild sh -lc '
set -e
apt-get update >/dev/null 2>&1 && apt-get install -y --no-install-recommends iptables openssl >/dev/null 2>&1
make -C core libd2k_udp.a >/dev/null
make -C core d2k-trial-wire >/dev/null
echo "сборка: ок"

openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -subj "/CN=lab" >/dev/null 2>&1
python3 - <<PY &
import ssl, socket
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/tmp/c.pem", "/tmp/k.pem")
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", 8443)); s.listen(8)
while True:
    try: c, _ = s.accept()
    except OSError: break
    try:
        t = ctx.wrap_socket(c, server_side=True)
        data = t.recv(8192)
        print("СЕРВЕР: получил", len(data), "байт", flush=True)
        t.close()
    except Exception as e:
        print("СЕРВЕР: отказ:", type(e).__name__, e, flush=True)
PY >/tmp/srv.log 2>&1 &
srv=$!
# Ядро ответит RST на SYN-ACK чужого соединения и оборвёт опыт: гасим на время.
iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP || true

python3 - <<PY
import ssl
ctx = ssl.create_default_context(); inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
o = ctx.wrap_bio(inc, out, server_hostname="lab")
try: o.do_handshake()
except ssl.SSLWantReadError: pass
open("/tmp/hello.bin","wb").write(out.read())
print("приветствие:", len(out.read() or b""))
PY
ls -l /tmp/hello.bin
D2K_TRACE=1 core/d2k-trial-wire --ip 127.0.0.1 --port 8443 --file /tmp/hello.bin --off 0 --len 3 --wait 1500 --raw || true
kill $srv 2>/dev/null || true
echo "--- сервер:"; cat /tmp/srv.log 2>/dev/null || true
'
