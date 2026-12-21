# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
"""Exercise the shipped CLI with a real UDP resolver and isolated curl/NDM."""
import os
from pathlib import Path
import socketserver
import socket
import subprocess
import sys
import tempfile
import threading
import time

binary = Path(sys.argv[1]).resolve()
scheduler = Path(__file__).resolve().parents[1] / "files/d2k-instagram-dns-scheduler.sh"
host = "i.ytimg.com"
edge = "142.251.154.13"
other = "142.251.147.6"


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        answer = bytes.fromhex("c00c000100010000003c0004") + socket.inet_aton(other)
        sock.sendto(query[:2] + bytes.fromhex("81800001000100000000") + query[12:] + answer,
                    self.client_address)


with tempfile.TemporaryDirectory() as tmp, socketserver.UDPServer(("127.0.0.1", 0), Resolver) as dns:
    threading.Thread(target=dns.serve_forever, daemon=True).start()
    root = Path(tmp)
    def put(name, content):
        (root / name).write_text(content)
    def command(name, body):
        put(name, "#!/bin/sh\nset -eu\n" + body)
        (root / name).chmod(0o755)
    command("ndmc", '''
echo "$2" >> commands
case "$2" in
 "show dns-proxy") cat dns ;;
 "show running-config") echo 'hostname fixture'; cat running ;;
 "ip host "*) echo "$2" >> running ;;
 "no ip host "*) grep -Fxv "${2#no }" running > new || :; mv new running ;;
 "system configuration save") [ ! -e fail-save ]; cp running saved ;;
 *) exit 1 ;;
esac
''')
    command("curl", r'''
ip=default
case "$*" in
    *"--tlsv1.2 --tls-max 1.2"*) tls=12 ;;
    *"--tlsv1.3 --tls-max 1.3"*) tls=13 ;;
    *) tls=auto ;;
esac
while [ "$#" -gt 0 ]; do
    if [ "$1" = --resolve ]; then shift; ip=${1##*:}; fi
    shift
done
echo "$ip:$tls" >> probes
[ ! -e "fail-$ip-$tls" ] || exit 35
if [ -f interrupt ] && [ "$ip" = 142.251.147.6 ]; then
    kill -KILL "$(cat interrupt)"
    exit 28
fi
if [ -f "body-$ip" ]; then cat "body-$ip"; exit 0; fi
[ -f "ok-$ip" ] || exit 28
printf '\377\330\377test\377\331200'
''')
    def run(action="refresh", ok=True):
        proc = subprocess.Popen([binary, "--thumbnail-dns", action, tmp], cwd=tmp,
                                env=dict(os.environ, PATH=tmp + ":" + os.environ["PATH"]))
        if action == "refresh" and (root / "arm").exists():
            put("interrupt", str(proc.pid))
        rc = proc.wait(timeout=20)
        assert (rc == 0) == ok, rc
    def record(ip):
        return f"ip host {host} {ip}\n"
    put("dns", f"dns_server = 127.0.0.1:{dns.server_address[1]} .\n")
    put("running", "")
    put("ok-default", "")
    run()
    assert (root/"probes").read_text() == "default:12\ndefault:13\n"
    assert not (root/"saved").exists()
    (root/"ok-default").unlink()
    # Neither a truncated HTTP 200 JPEG nor an image on an HTTP error qualifies.
    (root / ("body-" + edge)).write_bytes(b"\xff\xd8\xfftruncated200")
    (root / ("body-" + other)).write_bytes(b"\xff\xd8\xfftest\xff\xd9403")
    run()
    assert not (root/"saved").exists()
    for ip in (edge, other):
        (root / ("body-" + ip)).unlink()
    put("ok-" + edge, "")
    put("fail-save", "")
    run(ok=False)
    (root/"fail-save").unlink()
    run()
    assert (root/"saved").read_text() == record(edge)
    put("arm", "")
    run(ok=False)
    for name in ("arm", "interrupt"):
        (root/name).unlink()
    run()
    for name in ("running", "saved"):
        assert (root/name).read_text() == record(edge)
    put("ok-" + other, "")
    for tls in ("12", "13"):
        put(f"fail-{other}-{tls}", "")
        run()
        assert (root/"running").read_text() == record(edge)
        (root/f"fail-{other}-{tls}").unlink()
    run()
    assert (root/"saved").read_text() == ""
    put("running", record("9.9.9.9"))
    run()
    run("remove")
    assert (root/"running").read_text() == record("9.9.9.9")
    # A failed explicit resolver forbids releasing the pin as "recovered".
    # If the pinned edge dies, install the verified alternative first.
    put("running", "")
    upstream = (root / "dns").read_text()
    put("dns", upstream + "dns_server = 127.0.0.1:53 .\n")
    (root / ("ok-" + other)).unlink()
    run()
    assert (root/"saved").read_text() == record(edge)
    (root / ("ok-" + edge)).unlink()
    put("ok-" + other, "")
    put("commands", "")
    run()
    operations = (root/"commands").read_text().splitlines()
    assert operations.index(record(other).strip()) < operations.index("no " + record(edge).strip())
    assert (root/"saved").read_text() == record(other)
    put("running", record(other) + record("9.9.9.9"))
    run("remove")
    assert (root/"saved").read_text() == record("9.9.9.9")
    put("dns", upstream)
    put("ok-" + edge, "")
    # Manual removal of a committed pin must survive subsequent checks.
    put("running", "")
    (root / ("ok-" + other)).unlink()
    run()
    assert (root/"saved").read_text() == record(edge)
    put("running", "")
    run()
    run()
    assert (root/"running").read_text() == ""
    # Fresh install through the real service scheduler. A healthy check costs
    # one GET per TLS version even when the daily Meta job has already completed.
    (root / "thumbnail-dns.owner").unlink()
    put("ok-default", "")
    put("probes", "")
    install = root / "opt/d2k"
    install.mkdir(parents=True)
    (install / "state").symlink_to(root)
    (root / "opt/sbin").mkdir()
    (root / "opt/sbin/d2kfetch").symlink_to(binary)
    put("instagram-dns-last-success", time.strftime("%Y-%m-%d") + "\n")
    env = dict(os.environ, D2K_DIR=str(install), D2K_STUB_PATH=tmp,
               D2K_SCHEDULER_INTERVAL="1", D2K_INSTAGRAM_REFRESH_AT="0000",
               D2K_INSTAGRAM_SCHED_ATTEMPT=str(root/"meta-attempt"))
    worker = subprocess.Popen(["sh", scheduler, "run"], env=env)
    try:
        for _ in range(50):
            if (root/"probes").read_text(): break
            time.sleep(0.1)
        time.sleep(1.2)
        assert (root/"probes").read_text() == "default:12\ndefault:13\n"
    finally:
        worker.terminate()
        worker.wait(timeout=5)
    dns.shutdown()
    print("PASS: healthy default, verified pin, interrupted renewal, recovery, add-before-remove, manual records")
