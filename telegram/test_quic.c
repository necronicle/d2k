/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _POSIX_C_SOURCE 200809L
#include "tg_quic.h"
#include <assert.h>
#include <openssl/opensslv.h>
#include <openssl/opensslconf.h>
#include <stdio.h>
#if OPENSSL_VERSION_NUMBER >= 0x30500000L && !defined(OPENSSL_NO_QUIC)
#include <arpa/inet.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <openssl/quic.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static const unsigned char protocol[] = "\x12" "z2k-relay-stream/1";
static int select_protocol(SSL *ssl, const unsigned char **out, unsigned char *len,
                           const unsigned char *in, unsigned int n, void *arg) {
    (void)ssl;
    (void)arg;
    if (n != sizeof(protocol) - 1 || memcmp(in, protocol, n) != 0)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = protocol + 1;
    *len = protocol[0];
    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *server_context(const char *path) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *cert = X509_new();
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    assert(key && cert && ctx);
    X509_NAME *name = X509_NAME_new();
    assert(name);
    assert(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                      (const unsigned char *)"localhost", -1, -1, 0));
    assert(X509_set_subject_name(cert, name) && X509_set_issuer_name(cert, name));
    X509_NAME_free(name);
    assert(ASN1_INTEGER_set(X509_get_serialNumber(cert), 1));
    assert(X509_gmtime_adj(X509_getm_notBefore(cert), -60));
    assert(X509_gmtime_adj(X509_getm_notAfter(cert), 3600));
    assert(X509_set_version(cert, 2));
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, NULL, NID_subject_alt_name,
                                              "DNS:localhost");
    assert(san && X509_add_ext(cert, san, -1));
    X509_EXTENSION_free(san);
    assert(X509_set_pubkey(cert, key) && X509_sign(cert, key, EVP_sha256()) > 0);
    FILE *f = fopen(path, "w");
    assert(f && PEM_write_X509(f, cert) && fclose(f) == 0);
    assert(SSL_CTX_use_certificate(ctx, cert) && SSL_CTX_use_PrivateKey(ctx, key));
    SSL_CTX_set_alpn_select_cb(ctx, select_protocol, NULL);
    EVP_PKEY_free(key);
    X509_free(cert);
    return ctx;
}

/* Echo > 16 KiB with a fragment size independent of the bridge's buffers. */
static void serve(SSL_CTX *ctx, int sock) {
    SSL *listener = SSL_new_listener(ctx, 0);
    assert(listener && SSL_set_fd(listener, sock) && SSL_listen(listener));
    SSL *conn = SSL_accept_connection(listener, 0);
    if (conn) {
        unsigned char data[1907];
        size_t n, sent;
        while (SSL_read_ex(conn, data, sizeof(data), &n) == 1)
            assert(SSL_write_ex(conn, data, n, &sent) == 1 && sent == n);
    }
    SSL_free(conn);
    SSL_free(listener);
}

static void check_connection(SSL_CTX *ctx, const char *ca, int valid) {
    struct sockaddr_in addr = {.sin_family = AF_INET};
    assert(inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    socklen_t len = sizeof(addr);
    assert(sock >= 0 && bind(sock, (struct sockaddr *)&addr, len) == 0);
    assert(getsockname(sock, (struct sockaddr *)&addr, &len) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        alarm(12);
        serve(ctx, sock);
        _exit(0);
    }
    close(sock);
    int fd = tg_quic_connect("127.0.0.1", ntohs(addr.sin_port),
                             valid ? "localhost" : "invalid.example", ca);
    if (!valid) {
        assert(fd == -2);
        /* accept_connection may still be waiting after a rejected handshake. */
        kill(pid, SIGTERM);
    } else {
        unsigned char data[32777], echo[sizeof(data)];
        assert(fd >= 0);
        for (size_t i = 0; i < sizeof(data); i++) data[i] = (unsigned char)i;
        for (size_t offset = 0; offset < sizeof(data);) {
            ssize_t n = write(fd, data + offset, sizeof(data) - offset);
            assert(n > 0);
            offset += (size_t)n;
        }
        for (size_t offset = 0; offset < sizeof(echo);) {
            ssize_t n = read(fd, echo + offset, sizeof(echo) - offset);
            assert(n > 0);
            offset += (size_t)n;
        }
        assert(memcmp(data, echo, sizeof(data)) == 0);
        close(fd);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid);
    if (valid) assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    char ca[] = "/tmp/d2k-quic-ca-XXXXXX";
    int tmp = mkstemp(ca);
    assert(tmp >= 0);
    close(tmp);
    SSL_CTX *ctx = server_context(ca);
    check_connection(ctx, ca, 0);
    check_connection(ctx, ca, 1);
    SSL_CTX_free(ctx);
    unlink(ca);
    puts("QUIC loopback, relay ALPN, certificate rejection, stream echo and close OK");
    return 0;
}
#else
int main(void) {
    assert(tg_quic_connect("127.0.0.1", 443, "localhost", NULL) == -1);
    puts("OpenSSL without QUIC support reports transport unavailable");
    return 0;
}
#endif
