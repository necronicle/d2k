/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 */
#define _POSIX_C_SOURCE 200809L
#include "d2k_dns_message.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define HOST "i.ytimg.com"
#define OWNER "thumbnail-dns.owner"
#define NONE "-"
#define MANUAL "manual"
typedef char ip4[INET_ADDRSTRLEN];

static int public_ip(const char *s) {
    struct in_addr addr;
    if (inet_pton(AF_INET, s, &addr) != 1) return 0;
    uint32_t v = ntohl(addr.s_addr), a = v >> 24, b = (v >> 16) & 255;
    return a && a != 10 && a != 127 && a < 224 &&
        !(a == 100 && b >= 64 && b <= 127) && !(a == 169 && b == 254) &&
        !(a == 172 && b >= 16 && b <= 31) && !(a == 192 && b == 168) &&
        !(a == 198 && (b == 18 || b == 19)) &&
        (v >> 8) != 0xc00000 && (v >> 8) != 0xc00002 &&
        (v >> 8) != 0xc63364 && (v >> 8) != 0xcb0071;
}

/* curl checks the server certificate for HOST even with --resolve. Keep the
 * final JPEG marker separate from curl's HTTP status. No image on flash. */
static int jpeg_tls(const char *ip, const char *tls) {
    char cmd[512], resolve[80] = "";
    if (ip) {
        if (!public_ip(ip)) return 0;
        snprintf(resolve, sizeof resolve, "--resolve " HOST ":443:%s", ip);
    }
    snprintf(cmd, sizeof cmd, "curl -q -4 --noproxy '*' -s --connect-timeout 3 "
             "--max-time 7 --max-filesize 524288 --tlsv%s --tls-max %s %s -w '%%{http_code}' "
             "https://" HOST "/vi/dQw4w9WgXcQ/hqdefault.jpg", tls, tls, resolve);
    FILE *fp = popen(cmd, "r");
    if (!fp) return 0;
    unsigned char first[3], tail[5] = {0}, buf[4096];
    size_t total = 0, n;
    while ((n = fread(buf, 1, sizeof buf, fp)) != 0) {
        if (total < sizeof first) {
            size_t take = sizeof first - total;
            memcpy(first + total, buf, n < take ? n : take);
        }
        if (n >= sizeof tail) memcpy(tail, buf + n - sizeof tail, sizeof tail);
        else {
            memmove(tail, tail + n, sizeof tail - n);
            memcpy(tail + sizeof tail - n, buf, n);
        }
        total += n;
        if (total > 524288 + 3) break;
    }
    int complete = feof(fp) && !ferror(fp);
    return pclose(fp) == 0 && complete && total >= 8 && total <= 524288 + 3 &&
        !memcmp(first, "\xff\xd8\xff", 3) && !memcmp(tail, "\xff\xd9""200", 5);
}

struct candidates { ip4 ip[32]; size_t count; };
static int append(struct candidates *set, const char *ip) {
    if (!public_ip(ip)) return 0;
    for (size_t i = 0; i < set->count; ++i)
        if (!strcmp(ip, set->ip[i])) return 1;
    if (set->count == sizeof set->ip / sizeof set->ip[0]) return 0;
    strcpy(set->ip[set->count++], ip);
    return 1;
}

/* Query the actual forwarding socket (including Keenetic's local DoH/DoT
 * adapter), preserving its port and DNS policy while bypassing ip host. */
static int query(char *server, struct candidates *set) {
    char *port = "53", *host = server;
    if (*host == '[') {
        char *end = strchr(++host, ']');
        if (!end || (end[1] && end[1] != ':')) return 0;
        if (end[1]) port = end + 2;
        *end = 0;
    } else {
        char *sep = strchr(host, ':');
        if (sep && !strchr(sep + 1, ':')) { *sep = 0; port = sep + 1; }
    }
    if (!*port || strspn(port, "0123456789") != strlen(port) ||
        strlen(port) > 5 || !atoi(port) || atoi(port) > 65535) return 0;
    struct addrinfo hints = {0}, *ai;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(host, port, &hints, &ai)) return 0;
    /* The front-end resolver can see the override; it cannot prove recovery. */
    int frontend = !strcmp(port, "53") &&
        ((ai->ai_family == AF_INET &&
          ntohl(((struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr) >> 24 == 127) ||
         (ai->ai_family == AF_INET6 &&
          IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr)));
    int fd = frontend ? -1 : socket(ai->ai_family, SOCK_DGRAM, 0);
    unsigned char q[64], reply[4096];
    uint16_t id;
    int rng = open("/dev/urandom", O_RDONLY);
    size_t qlen = 0;
    if (rng >= 0) {
        if (read(rng, &id, sizeof id) == sizeof id)
            qlen = d2k_dns_question(HOST, 1, id, q, sizeof q);
        close(rng);
    }
    ssize_t got = -1;
    struct pollfd event = {fd, POLLIN, 0};
    if (fd >= 0 && qlen && !connect(fd, ai->ai_addr, ai->ai_addrlen) &&
        send(fd, q, qlen, 0) == (ssize_t)qlen && poll(&event, 1, 1500) > 0)
        got = recv(fd, reply, sizeof reply, 0);
    if (fd >= 0) close(fd);
    freeaddrinfo(ai);
    struct d2k_dns_address rr[32];
    size_t count = 0;
    if (got <= 0 || (size_t)got == sizeof reply ||
        d2k_dns_answer_addresses(q, qlen, reply, (size_t)got, rr, 32, &count, 128)
            != D2K_DNS_ADDRESS_OK || !count) return 0;
    int complete = 1;
    for (size_t i = 0; i < count; ++i) {
        ip4 ip;
        if (!inet_ntop(AF_INET, rr[i].address, ip, sizeof ip) || !append(set, ip))
            complete = 0;
    }
    return complete;
}

static int upstream_answers(struct candidates *set) {
    FILE *fp = popen("LD_LIBRARY_PATH='' ndmc -c 'show dns-proxy'", "r");
    if (!fp) return 0;
    char *line = NULL;
    size_t cap = 0;
    int complete = 1, seen = 0;
    while (getline(&line, &cap, fp) >= 0) {
        char key[32], address[96], zone[256] = "";
        int n = sscanf(line, " %31s = %95s %255s", key, address, zone);
        if (n < 1 || strcmp(key, "dns_server")) continue;
        /* Unknown or scoped resolver policies cannot certify default DNS. */
        if (n < 2 || (n == 3 && strcmp(zone, ".") && zone[0] != '#')) {
            complete = 0;
            continue;
        }
        seen = 1;
        if (!query(address, set)) complete = 0;
    }
    complete = complete && feof(fp) && !ferror(fp);
    free(line);
    return pclose(fp) == 0 && seen && complete;
}

/* Atomic write-ahead record: old==next is committed. A transition installs
 * next before retiring old and stays pending until NDM has saved it. */
struct ownership { ip4 old, next; };
static int token(const char *s) { return !strcmp(s, NONE) || public_ip(s); }
static int read_owner(struct ownership *o) {
    FILE *fp = fopen(OWNER, "r");
    if (!fp) return errno == ENOENT;
    char extra;
    int ok = fscanf(fp, "%15s %15s %c", o->old, o->next, &extra) == 2 &&
        ((token(o->old) && token(o->next)) ||
         (!strcmp(o->old, MANUAL) && !strcmp(o->next, MANUAL)));
    fclose(fp);
    return ok;
}
static int write_owner(const char *old, const char *next) {
    FILE *fp = fopen(OWNER ".new", "w");
    if (!fp) return 0;
    int ok = fprintf(fp, "%s %s\n", old, next) > 0 && !fflush(fp) && !fsync(fileno(fp));
    if (fclose(fp) || !ok || rename(OWNER ".new", OWNER)) return 0;
    int fd = open(".", O_RDONLY);
    if (fd < 0) return 0;
    ok = fsync(fd) == 0;
    close(fd);
    return ok;
}

struct records { int old, next, manual; };
static int records(const struct ownership *o, struct records *r) {
    FILE *fp = popen("LD_LIBRARY_PATH='' ndmc -c 'show running-config'", "r");
    if (!fp) return 0;
    memset(r, 0, sizeof *r);
    char *line = NULL;
    size_t cap = 0;
    int seen = 0;
    while (getline(&line, &cap, fp) >= 0) {
        char a[16], b[16], name[256], ip[64];
        if (sscanf(line, "%15s", a) == 1) seen = 1;
        if (sscanf(line, "%15s %15s %255s %63s", a, b, name, ip) != 4 ||
            strcmp(a, "ip") || strcmp(b, "host") || strcasecmp(name, HOST)) continue;
        if (!strcmp(ip, o->old)) r->old = 1;
        if (!strcmp(ip, o->next)) r->next = 1;
        if (strcmp(ip, o->old) && strcmp(ip, o->next)) r->manual = 1;
    }
    seen = seen && feof(fp) && !ferror(fp);
    free(line);
    return pclose(fp) == 0 && seen;
}

static int change(const char *action, const char *ip) {
    if (!public_ip(ip)) return 0;
    char cmd[128];
    snprintf(cmd, sizeof cmd, "LD_LIBRARY_PATH='' ndmc -c '%sip host " HOST " %s' >/dev/null", action, ip);
    return system(cmd) == 0;
}
static int save(void) {
    return system("LD_LIBRARY_PATH='' ndmc -c 'system configuration save' >/dev/null") == 0;
}

static int jpeg(const char *ip) {
    return jpeg_tls(ip, "1.2") && jpeg_tls(ip, "1.3");
}

static int finish(const struct ownership *o, int remove) {
    struct records r;
    if (!records(o, &r)) return 0;
    if (!remove && strcmp(o->old, NONE) && strcmp(o->next, NONE) && !r.old && !r.next)
        return write_owner(MANUAL, MANUAL);
    int install = !remove && !r.manual && strcmp(o->next, NONE);
    if (install && (!r.next || r.old)) {
        if (!jpeg(o->next)) {
            /* An interrupted addition may be retried after its candidate
             * has died. Retain the old record and allow a fresh choice. */
            if (r.next && !change("no ", o->next)) return 0;
            const char *prior = r.old ? o->old : NONE;
            return save() && write_owner(prior, prior);
        }
        if (!records(o, &r) || r.manual || (strcmp(o->old, NONE) && !r.old)) return 0;
        if ((!r.next && !change("", o->next)) || !records(o, &r) || !r.next)
            return 0;
    }
    if (!install && r.next && strcmp(o->old, o->next) && !change("no ", o->next)) return 0;
    if (r.old && !change("no ", o->old)) return 0;
    if (!records(o, &r) || r.old || r.next != !!install || !save()) return 0;
    const char *result = install ? o->next : NONE;
    return write_owner(result, result);
}

static int refresh(int remove) {
    struct ownership o = {NONE, NONE};
    struct records r;
    if (!read_owner(&o)) return 0;
    if (!strcmp(o.old, MANUAL)) return 1;
    if (strcmp(o.old, o.next)) return finish(&o, remove);
    int owned = strcmp(o.old, NONE) != 0;
    if (!owned && (remove || jpeg(NULL))) return 1;
    if (!records(&o, &r)) return 0;
    if (owned && !r.old) return write_owner(MANUAL, MANUAL);
    if (!owned && r.manual) return 1;

    ip4 chosen = NONE;
    if (!remove && !r.manual) {
        struct candidates set = {0};
        int ordinary_ok = upstream_answers(&set);
        /* Every A from every applicable resolver must pass to release a pin. */
        for (size_t i = 0; i < set.count; ++i) {
            if (jpeg(set.ip[i])) {
                if (!strcmp(chosen, NONE)) strcpy(chosen, set.ip[i]);
            } else ordinary_ok = 0;
        }
        if (owned && ordinary_ok) strcpy(chosen, NONE);
        else {
            if (owned && jpeg(o.old)) return 1;
            if (!strcmp(chosen, NONE)) {
                /* Field observations published with Z2K p-88.30 (ytimg refresh).
                 * They have no standing without a local HTTPS measurement. */
                const char *edges[] = {"142.251.154.13", "142.251.147.6"};
                for (size_t i = 0; i < sizeof edges / sizeof edges[0]; ++i)
                    if (jpeg(edges[i])) { strcpy(chosen, edges[i]); break; }
            }
            if (!strcmp(chosen, NONE)) return 1;
        }
    }
    if (!strcmp(o.old, chosen)) return 1;
    if (!records(&o, &r) || (owned && !r.old) || (r.manual && strcmp(chosen, NONE))) return 0;
    strcpy(o.next, chosen);
    return write_owner(o.old, o.next) && finish(&o, remove);
}

int d2k_thumbnail_dns(const char *action, const char *state) {
    int remove = !strcmp(action, "remove");
    if (!remove && strcmp(action, "refresh")) return 2;
    if (chdir(state)) return 1;
    umask(077);
    int fd = open("thumbnail-dns.lock", O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return 1;
    struct flock lock = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    int ok = fcntl(fd, F_SETLKW, &lock) == 0 && refresh(remove);
    close(fd);
    return ok ? 0 : 1;
}
