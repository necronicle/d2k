# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

"""Local TLS 1.3 / HTTP/2 peer for the form-aware stage-4 measurement."""
import socket
import ssl
import subprocess
import tempfile
import threading
from pathlib import Path


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def read_exact(sock, count):
    data = bytearray()
    while len(data) < count:
        block = sock.recv(count - len(data))
        if not block:
            raise EOFError("HTTP/2 request ended early")
        data.extend(block)
    return bytes(data)


def serve(listener, context, errors):
    try:
        for _ in range(2):
            conn, _ = listener.accept()
            with context.wrap_socket(conn, server_side=True) as peer:
                peer.settimeout(5)
                assert peer.selected_alpn_protocol() == "h2"
                assert read_exact(peer, 24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                while True:
                    head = read_exact(peer, 9)
                    length = int.from_bytes(head[:3], "big")
                    read_exact(peer, length)
                    if head[3] == 1 and int.from_bytes(head[5:9], "big") == 1:
                        break
                peer.sendall(frame(4, 0, 0))
                peer.sendall(frame(1, 4, 1, b"\x88"))  # indexed :status 200
                body = bytes(range(256)) * 256
                for offset in range(0, len(body), 16384):
                    end = offset + 16384 == len(body)
                    peer.sendall(frame(0, 1 if end else 0, 1, body[offset:offset + 16384]))
                # Wait for the probe to close so unread SETTINGS/WINDOW_UPDATE
                # cannot turn server close into a TCP reset of the last DATA frame.
                try:
                    while peer.recv(4096):
                        pass
                except ssl.SSLEOFError:
                    pass
    except BaseException as exc:
        errors.append(exc)


def main():
    with tempfile.TemporaryDirectory(prefix="d2k-stage4-h2-") as directory:
        cert = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost", "-days", "1",
        ], check=True, capture_output=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_alpn_protocols(["h2"])
        context.load_cert_chain(cert, key)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            errors = []
            thread = threading.Thread(target=serve, args=(listener, context, errors))
            thread.start()
            binary = Path(__file__).resolve().parents[1] / "core" / "test_tls12_live"
            trial = subprocess.run([str(binary), "--h2-port", str(listener.getsockname()[1])],
                                   check=False, timeout=15)
            thread.join(timeout=5)
            if thread.is_alive() or errors or trial.returncode:
                raise RuntimeError(f"HTTP/2 local trial: exit={trial.returncode}, peer={errors}")
    print("stage 4 form-aware HTTP/2: full response and owned request events PASS")


if __name__ == "__main__":
    main()
