#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
"""Лаборатория для тройного опыта: четыре поведения конца и проверка исходов.

Смысл: до поля убедиться, что прибор различает исходы именно по тому признаку,
который заявлен, а не по случайности. Никакой сети наружу — только петля.
"""
import subprocess, socket, sys, threading, time, os

CLI = sys.argv[1] if len(sys.argv) > 1 else "core/d2k-trial-wire"
HELLO = b"hello-probe-bytes"
OFF, LEN = 0, 5
DECOY = b"X" * LEN

def serve(mode, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(8)
    def handle(c):
        chunks = []
        c.settimeout(0.4)
        try:
            while True:
                d = c.recv(64)
                if not d: break
                chunks.append(d)
                # Читаем до паузы: куски разделяются паузами отправки, а не суммой.
                pass
        except socket.timeout:
            pass
        reply = False
        if mode == "always":
            reply = True
        elif mode == "never":
            reply = False
        elif mode == "differs":
            # ответить только если содержимое второго куска отличается от первого
            reply = len(chunks) >= 2 and chunks[0] != HELLO[OFF:OFF + LEN]
        elif mode == "twice":
            # ответить только если кусков два, независимо от содержимого —
            # это контроль: эффект должен уйти в «недостаточно данных»
            reply = len(chunks) >= 2
        if reply:
            # Настоящая запись с ServerHello: 0x16, версия 0x0303, тип рукопожатия 0x02.
            c.sendall(b"\x16\x03\x03\x00\x04\x02\x00\x00\x00")
        c.close()
    def loop():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            threading.Thread(target=handle, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s

def run(port):
    p = subprocess.run([CLI, "--ip", "127.0.0.1", "--port", str(port),
                        "--file", "/tmp/trial-hello.bin", "--off", str(OFF),
                        "--len", str(LEN), "--wait", "700"],
                       capture_output=True, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()

open("/tmp/trial-hello.bin", "wb").write(HELLO)

# Прогоны с приставкой прибор честно отвергает: обычный поток не умеет
# повтор номеров, и выдать вставку за перекрытие он не имеет права.
# ВАЖНО: опыт требует приставки, а путь через обычное соединение её не выражает
# (приставка стала бы вставкой в поток, а не повтором номеров TCP). Поэтому
# прибор на этом пути обязан отказывать, а не мерить суррогат.
cases = [("always", "-1"), ("never", "-1"), ("differs", "-1"), ("twice", "-1")]
fails = 0
for i, (mode, want) in enumerate(cases):
    port = 47001 + i
    serve(mode, port); time.sleep(0.2)
    rc, out, err = run(port)
    ok = f"исход={want} " in out
    print(f"{mode}: {out[:95]}{err[:40]} -> {'ОК' if ok else 'ПРОВАЛ'}")
    fails += 0 if ok else 1

# отказ соединения — отдельный исход, а не тишина
rc, out, err = run(47099)
ok = "исход=-1" in out and "недостаточно" in out
print(f"refused: rc={rc} {out[:90]} -> {'ОК' if ok else 'ПРОВАЛ'}")
fails += 0 if ok else 1

print("ЛАБОРАТОРИЯ: всё сошлось" if not fails else f"ЛАБОРАТОРИЯ: провалов {fails}")
sys.exit(1 if fails else 0)
