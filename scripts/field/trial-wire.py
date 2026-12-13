#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
"""Тройной опыт на живом пути: настоящее приветствие, три прогона, один исход.

Приветствие берётся у настоящего клиента TLS (здесь — из стандартного модуля,
без отправки: байты складываются в буфер). Координаты имени читаются из них же,
чтобы прибор мерил участок, который действительно есть в байтах.
"""
import argparse, socket, ssl, subprocess, sys

def real_hello(host):
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    obj = ctx.wrap_bio(inc, out, server_hostname=host)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()

def name_range(hello, host):
    # ищем байты имени в приветствии: они там ровно один раз в явном виде
    off = hello.find(host.encode())
    if off < 0:
        return None
    return off, len(host)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--wait", type=int, default=1500)
    ap.add_argument("--cli", default="core/d2k-trial-wire")
    a = ap.parse_args()

    hello = real_hello(a.host)
    rng = name_range(hello, a.host)
    if not rng:
        print("имени в приветствии нет — мерить нечего")
        return 2
    off, ln = rng
    try:
        ip = socket.getaddrinfo(a.host, a.port, socket.AF_INET)[0][4][0]
    except OSError as e:
        print("адрес не разобран:", e); return 2
    open("/tmp/trial-hello.bin", "wb").write(hello)
    print(f"приветствие {len(hello)} байт, имя {off}..{off+ln}, адрес {ip}:{a.port}")
    p = subprocess.run([a.cli, "--ip", ip, "--port", str(a.port),
                        "--file", "/tmp/trial-hello.bin", "--off", str(off),
                        "--len", str(ln), "--wait", str(a.wait)],
                       capture_output=True, text=True)
    print(p.stdout.strip() or p.stderr.strip())
    return p.returncode

if __name__ == "__main__":
    sys.exit(main())
