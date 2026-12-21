# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

"""Exercise the record encoder against an independent TLS server on real loopback sockets."""
import ctypes
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BODY = bytes(range(256)) * 257
REQUEST = b"GET /fixture HTTP/1.1\r\nHost: record.test\r\nConnection: close\r\n\r\n"
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY


def server(listener, context):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        with context.wrap_socket(conn, server_side=True) as tls:
            request = b""
            while len(request) < len(REQUEST):
                block = tls.recv(len(REQUEST) - len(request))
                assert block, "truncated HTTP request"
                request += block
            assert request == REQUEST
            tls.sendall(RESPONSE)


def exchange(address, version, cert, key, encoder):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    client_context = ssl.create_default_context(cafile=str(cert))
    for context in (server_context, client_context):
        context.minimum_version = context.maximum_version = version

    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = client_context.wrap_bio(incoming, outgoing, server_hostname="record.test")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind((address, 0))
        listener.listen(1)
        listener.settimeout(5)
        future = pool.submit(server, listener, server_context)
        with socket.create_connection(listener.getsockname()[:2], timeout=5) as conn:
            try:
                tls.do_handshake()
            except ssl.SSLWantReadError:
                pass
            hello = outgoing.read()
            split = 9  # after the TLS record and handshake headers
            buf = ctypes.create_string_buffer(len(hello) + 5)
            size, why = ctypes.c_size_t(), ctypes.c_char_p()
            rc = encoder(hello, len(hello), split, buf, len(buf),
                         ctypes.byref(size), ctypes.byref(why))
            assert rc == 0, why.value
            wire = buf.raw[:size.value]
            assert len(wire) == len(hello) + 5
            assert struct.unpack_from(">H", wire, 3)[0] == split - 5
            assert wire[split:split+3] == hello[:3]
            assert struct.unpack_from(">H", wire, split+3)[0] == len(hello) - split
            assert wire[5:split] + wire[split+5:] == hello[5:]
            conn.sendall(wire)

            def drive(operation):
                while True:
                    try:
                        result = operation()
                    except ssl.SSLWantReadError:
                        conn.sendall(outgoing.read())
                        data = conn.recv(16384)
                        if not data:
                            raise EOFError("peer closed before completing TLS/HTTP")
                        incoming.write(data)
                    else:
                        conn.sendall(outgoing.read())
                        return result

            drive(tls.do_handshake)
            assert tls.version() == version.name.replace("_", ".")
            assert drive(lambda: tls.write(REQUEST)) == len(REQUEST)
            response = bytearray()
            while len(response) < len(RESPONSE):
                chunk = drive(lambda: tls.read(16384))
                assert chunk, "incomplete HTTP response"
                response.extend(chunk)
            assert response == RESPONSE
        future.result()
    print(address, tls.version(), "ClientHello", len(hello), "->", len(wire),
          "HTTP body verified", len(BODY))


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        cert, key, lib = work / "cert.pem", work / "key.pem", work / "record.so"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", key, "-out", cert, "-subj", "/CN=record.test",
                        "-addext", "subjectAltName=DNS:record.test", "-days", "1"],
                       check=True, capture_output=True)
        subprocess.run(["cc", "-shared", "-fPIC", "-I", ROOT / "datapath/include",
                        ROOT / "datapath/tls_record_boundary.c", "-o", lib], check=True)
        encoder = ctypes.CDLL(str(lib)).d2k_tls_record_boundary
        encoder.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_size_t,
                            ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
                            ctypes.POINTER(ctypes.c_char_p)]
        for address in ("127.0.0.1", "::1"):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                exchange(address, version, cert, key, encoder)


if __name__ == "__main__":
    main()
