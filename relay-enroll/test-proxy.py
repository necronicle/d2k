# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
"""Exercise both enrollment listeners using ephemeral local credentials."""
import errno
import os
import pathlib
import pwd
import socket
import ssl
import subprocess
import sys
import tempfile
import time


def run(directory):
    pem = directory / "test.pem"
    key = directory / "test.key"
    credential = directory / "credential"
    path = str(directory / "nginx.sock")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-subj", "/CN=localhost", "-keyout", str(key),
                    "-out", str(pem)], check=True, stderr=subprocess.DEVNULL)
    credential.write_text("test-only")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    command = [sys.argv[1], "--certificate", str(pem), "--key", str(key),
               "--bootstrap-file", str(credential), "--port", str(port),
               "--proxy-socket", path, "--proxy-user"]
    tls = ssl._create_unverified_context()
    header = b"PROXY TCP4 127.0.0.1 192.0.2.2 52345 443\r\n"

    def connect(via_proxy):
        if via_proxy:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(3)
            conn.connect(path)
        else:
            conn = socket.create_connection(("127.0.0.1", port), timeout=3)
        return conn

    def request(via_proxy, prefix=None, health=False, resolve=False):
        with connect(via_proxy) as conn:
            if prefix is not None:
                conn.sendall(prefix)
            with tls.wrap_socket(conn, server_hostname="localhost") as secure:
                secure.sendall(b"GET /health HTTP/1.1\r\n\r\n" if health else
                               b"POST /resolve HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}" if resolve else
                               b"POST /register HTTP/1.1\r\nContent-Length: 120\r\n\r\n" +
                               bytes(120))
                return int(secure.recv(1024).split()[1])

    def rejected(via_proxy, prefix):
        try:
            request(via_proxy, prefix)
        except socket.timeout:
            raise
        except (ssl.SSLError, ConnectionError):
            return
        except OSError as exc:
            if exc.errno != errno.EINVAL or sys.platform != "darwin":
                raise
            return  # Darwin getpeername() on a closed Unix socket
        raise AssertionError("unexpected TLS response to untrusted header")

    for trusted in (True, False):
        account = pwd.getpwuid(os.getuid()).pw_name
        different = "nobody" if os.getuid() != pwd.getpwnam("nobody").pw_uid else "root"
        server = subprocess.Popen(command + [account if trusted else different])
        try:
            for _ in range(200):
                assert server.poll() is None, "service exited before opening both listeners"
                if os.path.exists(path):
                    break
                time.sleep(.01)
            assert os.path.exists(path)
            if trusted:
                assert request(True, header, resolve=True) == 404
                rejected(False, header)
                rejected(True, b"PROXY UNKNOWN\r\n")
                rejected(True, b"PROXY TCP4 127.0.0.1 192.0.2.2 1 99999\r\n")
                with connect(False) as direct, connect(True) as proxied:
                    proxied.sendall(header)
                    with tls.wrap_socket(direct, server_hostname="localhost"), \
                         tls.wrap_socket(proxied, server_hostname="localhost"):
                        rejected(True, header)
                for _ in range(100):
                    try:
                        if request(False, health=True) == 204:
                            break
                    except (ssl.SSLError, ConnectionError):
                        time.sleep(.01)
                # Avoid crossing the fixed one-minute rate window in this test.
                if time.time() % 60 > 58:
                    time.sleep(2)
                # One source opens connections over both listeners, one counter.
                for via in (False, True) * 3:
                    assert request(via, header if via else None) == 400
                assert request(True, header) == 429
                assert request(True, header.replace(b"127.0.0.1", b"192.0.2.7")) == 400
            else:
                rejected(True, header)
        finally:
            server.terminate()
            server.wait(timeout=5)


with tempfile.TemporaryDirectory(prefix="enroll-", dir="/tmp") as tmp:
    run(pathlib.Path(tmp))
