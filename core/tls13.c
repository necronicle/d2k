/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* tls13.c — минимальный клиент TLS 1.3. См. d2k_tls13.h: зачем он есть и чего
 * он намеренно не делает.
 *
 * КЛЮЧЕВОЕ РАСПИСАНИЕ (RFC 8446 §7.1) целиком:
 *
 *   early   = HKDF-Extract(salt=0,      IKM=0)
 *   derived = Derive-Secret(early,      "derived", "")
 *   hs      = HKDF-Extract(salt=derived, IKM=ECDHE)
 *   c_hs    = Derive-Secret(hs, "c hs traffic", CH..SH)
 *   s_hs    = Derive-Secret(hs, "s hs traffic", CH..SH)
 *   derived2= Derive-Secret(hs,         "derived", "")
 *   master  = HKDF-Extract(salt=derived2, IKM=0)
 *   c_ap    = Derive-Secret(master, "c ap traffic", CH..server Finished)
 *   s_ap    = Derive-Secret(master, "s ap traffic", CH..server Finished)
 *
 * Транскрипт — SHA-256 по СООБЩЕНИЯМ рукопожатия (без заголовков записей и без
 * шифрования), и порядок в нём тот, в каком они пришли на провод.
 *
 * ЧТО МЫ НЕ ПРОВЕРЯЕМ И ПОЧЕМУ ЭТО НАЗВАНО ЗДЕСЬ, А НЕ СКРЫТО: подпись
 * сертификата, цепочку доверия, имя в сертификате и Finished сервера. Сессия
 * служит ОДНОЙ цели — протолкнуть по линии десятки килобайт и посмотреть, на
 * каком объёме её оборвут. Подмена сервера этому измерению не мешает: коробка
 * на линии и есть предмет измерения. Проверять Finished было бы дёшево, но
 * бессмысленно без проверки подписи, а та требует X.509 и цепочки доверия —
 * это отдельный модуль, которого у проекта нет и который эта задача не
 * оправдывает.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "d2k_crypto.h"
#include "d2k_tls13.h"
#include "d2k_tls13core.h"
#include "d2k_tls12.h"
#include "d2k_mlkem.h"
#include "d2k_p256.h"
#include "d2k_suite.h"

#define REC_CCS       20
#define REC_ALERT     21
#define REC_HANDSHAKE 22
#define REC_APPDATA   23

#define HS_CLIENT_HELLO 1
#define HS_SERVER_HELLO 2
#define HS_FINISHED     20
#define HS_CERTIFICATE  11

/* Предел одной записи TLS (RFC 8446 §5.1: 2^14 открытого текста плюс накладные). */
#define REC_MAX 18432

struct d2k_tls_probe_seed {uint8_t private_key[32],public_key[32],random[32];};
int d2k_tls_probe_seed_random(const d2k_tls_probe_seed *s,uint8_t out[32]) {
    if(!s || !out)return -1;
    memcpy(out,s->random,32);return 0;
}
d2k_tls_probe_seed *d2k_tls_probe_seed_new(void) {
    d2k_tls_probe_seed *s=calloc(1,sizeof *s);if(!s)return NULL;
    if(d2k_t13_random(s->private_key,32) || d2k_t13_random(s->random,32) ||
       d2k_x25519_base(s->public_key,s->private_key)) {
        d2k_tls_probe_seed_free(s);return NULL;
    }
    return s;
}
void d2k_tls_probe_seed_free(d2k_tls_probe_seed *s) {
    if(!s)return;
    volatile uint8_t *p=(volatile uint8_t *)s;
    for(size_t i=0;i<sizeof *s;i++)p[i]=0;
    free(s);
}
size_t d2k_tls_probe_hello(const d2k_tls_probe_seed *s,const char *name,size_t wire,
    const uint8_t *alpn,size_t alpn_len,uint8_t *out,size_t cap) {
    if(!s || !out || cap<5 || (alpn_len && !alpn))return 0;
    d2k_t13_ch_opts o={0};o.sni=name;o.pub=s->public_key;o.random=s->random;
    o.session_id_len=32;o.alpn_wire=alpn;o.alpn_wire_len=alpn_len;
    o.pad_to=wire>5?wire-5:0;
    size_t room=cap-5;if(room>4096)room=4096;
    size_t n=d2k_t13_ch_build(&o,out+5,room);if(!n)return 0;
    out[0]=REC_HANDSHAKE;out[1]=3;out[2]=1;out[3]=(uint8_t)(n>>8);out[4]=(uint8_t)n;
    return n+5;
}

struct d2k_tls {
    int      fd;
    d2k_tls_io io;
    uint64_t rx_wire_bytes;
    uint32_t rx_record_missing;
    uint8_t rx_eof;
    uint8_t rx_alert;
    uint8_t  c_key[32], c_iv[12];
    uint8_t  s_key[32], s_iv[12];
    d2k_suite suite;   /* шифр, выбранный сервером; без формы — всегда 0x1301 */
    uint64_t c_seq, s_seq;
    /* Каждый параллельный зонд владеет своим транскриптом. Не static и не
       большой буфер на стеке рабочего потока роутера. */
    uint8_t  transcript[REC_MAX * 4];
    /* Сверка имени из сертификата сервера: 1 совпало, 0 не совпало,
       -1 сказать нечего. См. большой комментарий у cert_name_ok. */
    int      peer_name;
    int      ech_accepted;
    uint8_t  raw[REC_MAX], wire[REC_MAX + 5];

    /* Остаток прочитанного, ещё не отданный вызывающему. */
    uint8_t  plain[REC_MAX];
    size_t   plain_len, plain_off;
    /* Сервер выбрал TLS 1.2 на наше приветствие с обеими версиями: сессию
       ведёт клиент 1.2, чтение и запись идут через него. */
    d2k_tls12 *v12;
    /* Режим «форма клиента»: свои ключи для групп key_share клиента. */
    int      form;
    int      fk_x, fk_mk, fk_p;
    uint16_t group;    /* группа, которую выбрал сервер (режим формы) */
    char     alpn[32]; /* протокол из EncryptedExtensions сервера; "" — не согласован */
    uint8_t  fk_x_priv[32], fk_hx_priv[32], fk_p_priv[32];
    uint8_t  fk_dk[D2K_MLKEM768_DK];
};
struct d2k_tls_form_probe {
    d2k_tls initial;
    uint8_t hello[4101];
    size_t length;
};

static void say(char *err, size_t cap, const char *fmt, ...) {
    if (!err || cap == 0) { return; }
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, cap, fmt, ap);
    va_end(ap);
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* Читает ровно n байт с потолком по времени. 0 — прочитано, -1 — отказ. */
/* Чем закончилось последнее чтение сокета в этом потоке выполнения:
   0 — успехом, ETIMEDOUT — срок, -1 — закрытие сервером (FIN), иначе errno
   (ECONNRESET — сброс). Исполнителю опыта нужен исход, а не текст. */
static __thread int last_read_errno;
int d2k_tls_last_read_errno(void) { return last_read_errno; }

static int read_exact(d2k_tls *t, uint8_t *buf, size_t n, int body, int64_t deadline,
                      char *err, size_t errcap) {
    size_t got = 0;
    t->rx_record_missing = body ? (uint32_t)n : 0;
    while (got < n) {
        int64_t left = deadline - now_ms();
        if (left <= 0) {
            say(err, errcap, "не дождались %zu байт за отведённое время", n - got);
            last_read_errno = ETIMEDOUT;
            return -1;
        }
        if(t->io.read) {
            long r=t->io.read(t->io.context,buf+got,n-got,
                left>INT32_MAX?INT32_MAX:(int)left,err,errcap);
            if(r<=0 || (size_t)r>n-got) {
                if (!r) t->rx_eof = 1;
                last_read_errno = r==0 ? -1 : (r<0 ? errno : EINVAL);
                if(r==0)say(err,errcap,"measurement transport closed during TLS record");
                else if(r>0)say(err,errcap,"measurement transport returned an invalid length");
                return -1;
            }
            got+=(size_t)r;t->rx_wire_bytes+=(uint64_t)r;
            if(body)t->rx_record_missing=(uint32_t)(n-got);
            continue;
        }
        struct pollfd p;
        p.fd = t->fd; p.events = POLLIN; p.revents = 0;
        int pr = poll(&p, 1, (int)(left > 1000 ? 1000 : left));
        if (pr < 0) {
            if (errno == EINTR) { continue; }
            say(err, errcap, "poll: %s", strerror(errno));
            return -1;
        }
        if (pr == 0) { continue; }
        ssize_t r = recv(t->fd, buf + got, n - got, 0);
        if (r == 0) {
            t->rx_eof = 1;
            say(err, errcap, "соединение закрыто на %zu-м байте из %zu", got, n);
            last_read_errno = -1;
            return -1;
        }
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN) { continue; }
            last_read_errno = errno;
            say(err, errcap, "чтение: %s", strerror(errno));
            return -1;
        }
        got += (size_t)r;
        t->rx_wire_bytes += (uint64_t)r;
        if(body)t->rx_record_missing=(uint32_t)(n-got);
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t n, char *err, size_t errcap) {
    size_t sent = 0;
    while (sent < n) {
#ifdef MSG_NOSIGNAL
        ssize_t w = send(fd, buf + sent, n - sent, MSG_NOSIGNAL);
#else
        ssize_t w = send(fd, buf + sent, n - sent, 0);
#endif
        if (w <= 0) {
            if (w < 0 && (errno == EINTR || errno == EAGAIN)) { continue; }
            say(err, errcap, "запись: %s", strerror(errno));
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

static int transport_write(d2k_tls *t,const uint8_t *buf,size_t n,char *err,size_t cap) {
    if(t->io.write)return t->io.write(t->io.context,buf,n,err,cap)==0?0:-1;
    return write_all(t->fd,buf,n,err,cap);
}

/* Случайные байты из ядра. Своего генератора не заводим: 32 байта на сессию —
   не та частота, ради которой стоит держать собственный поток случайности, а
   предсказуемый client_random сделал бы сессию воспроизводимой для того, кто
   слушает линию. */
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

/* --- работа с записями --------------------------------------------------- */

static void nonce_of(const uint8_t iv[12], uint64_t seq, uint8_t out[12]) {
    memcpy(out, iv, 12);
    for (int i = 0; i < 8; i++) {
        out[11 - i] ^= (uint8_t)(seq >> (8 * i));
    }
}

/* Читает ОДНУ запись. type/payload/len — наружу. Для зашифрованных записей
   снимает защиту и отдаёт ВНУТРЕННИЙ тип (RFC 8446 §5.2: настоящий тип —
   последний ненулевой байт открытого текста). */
static int read_record(d2k_tls *t, int encrypted, uint8_t *type,
                       uint8_t *payload, size_t cap, size_t *len,
                       int64_t deadline, char *err, size_t errcap) {
    uint8_t hdr[5];
    if (read_exact(t, hdr, 5, 0, deadline, err, errcap) != 0) { return -1; }
    /* На TLS/443 сетевой узел иногда отвечает открытым HTTP (на Rutracker
       Cloudflare прислал HTTP/1.1 400). Не интерпретировать P/ из HTTP/ как
       TLS length=20527: это другой протокол, а не oversized TLS record. */
    if (memcmp(hdr, "HTTP/", 5) == 0) {
        say(err, errcap,
            "не TLS: открытый HTTP-ответ вместо TLS (заголовок %02x %02x %02x %02x %02x)",
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4]);
        return -1;
    }
    size_t rlen = get16(hdr + 3);
    if (rlen == 0 || rlen > REC_MAX) {
        say(err, errcap,
            "не TLS-заголовок %02x %02x %02x %02x %02x: длина %zu вне предела",
            hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], rlen);
        return -1;
    }
    uint8_t *raw = t->raw;
    if (read_exact(t, raw, rlen, 1, deadline, err, errcap) != 0) { return -1; }

    if (hdr[0] == REC_CCS) {
        /* Смена шифра в TLS 1.3 — пустая формальность совместимости
           (RFC 8446 §5), содержимого не несёт и в транскрипт не идёт. */
        *type = REC_CCS;
        *len = 0;
        return 0;
    }
    if (!encrypted || hdr[0] != REC_APPDATA) {
        if (rlen > cap) { say(err, errcap, "запись не помещается"); return -1; }
        memcpy(payload, raw, rlen);
        *type = hdr[0];
        *len = rlen;
        return 0;
    }

    uint8_t nonce[12];
    nonce_of(t->s_iv, t->s_seq, nonce);
    if (rlen < 17 || rlen - 16 > cap) {
        say(err, errcap, "зашифрованная запись длиной %zu не разбирается", rlen);
        return -1;
    }
    if (d2k_suite_open(&t->suite, t->s_key, nonce, hdr, 5, raw, rlen, payload) != 0) {
        say(err, errcap, "тег записи не сошёлся (номер %llu)", (unsigned long long)t->s_seq);
        return -1;
    }
    t->s_seq++;
    size_t n = rlen - 16;
    while (n > 0 && payload[n - 1] == 0) { n--; }   /* набивка нулями, §5.2 */
    if (n == 0) {
        say(err, errcap, "запись без внутреннего типа");
        return -1;
    }
    *type = payload[n - 1];
    *len = n - 1;
    return 0;
}

static int write_record(d2k_tls *t, uint8_t type, const uint8_t *data, size_t n,
                        char *err, size_t errcap) {
    if (n + 1 + 16 > REC_MAX) { say(err, errcap, "запись длиннее предела"); return -1; }
    uint8_t *buf = t->wire;
    uint8_t inner[REC_MAX];
    memcpy(inner, data, n);
    inner[n] = type;                               /* настоящий тип внутри, §5.2 */

    buf[0] = REC_APPDATA;                          /* снаружи всегда 23, §5.2 */
    put16(buf + 1, 0x0303);
    put16(buf + 3, (uint16_t)(n + 1 + 16));

    uint8_t nonce[12];
    nonce_of(t->c_iv, t->c_seq, nonce);
    if (d2k_suite_seal(&t->suite, t->c_key, nonce, buf, 5, inner, n + 1, buf + 5) != 0) {
        say(err, errcap, "не зашифровалось");
        return -1;
    }
    t->c_seq++;
    return transport_write(t, buf, 5 + n + 1 + 16, err, errcap);
}

static int traffic_keys(const d2k_tls *t, const uint8_t *secret, uint8_t *key, uint8_t iv[12]) {
    return d2k_suite_traffic(&t->suite, secret, key, iv);
}

/* ФОРМА КЛИЕНТА (ТЗ §4.3, §11.1): байты его ClientHello, в которых
   заменены только поля, обязанные быть новыми у нового соединения: Random,
   session_id той же длины, открытые ключи key_share тех же групп и длин
   (X25519, X25519MLKEM768, P-256 — свои ключи; прочие, в том числе GREASE,
   — свои случайные байты). Порядок и размеры расширений — клиента.
   ALPS заменяется равным по длине GREASE, см. ниже.
   A captured PSK ticket is not ours. Replace its opaque identity with fresh
   bytes of the same length: the server must ignore an unknown ticket and use
   the offered full handshake. Preserve the observed extension layout. */
static size_t form_prepare(d2k_tls *t, const uint8_t *form, size_t n,
                           uint8_t *ch, size_t cap, char *err, size_t errcap) {
    if (!form || n < 9 || form[0] != REC_HANDSHAKE || form[1] != 3 ||
        (form[2] != 1 && form[2] != 3) || form[5] != HS_CLIENT_HELLO) {
        say(err, errcap, "форма клиента: не запись TLS с ClientHello"); return 0;
    }
    size_t rec = (size_t)form[3] << 8 | form[4];
    size_t hs = (size_t)form[6] << 16 | (size_t)form[7] << 8 | form[8];
    if (5 + rec != n || 4 + hs != rec || rec < 39 || rec > cap) {
        say(err, errcap, "форма клиента: ровно одна запись с одним ClientHello не сходится по длинам");
        return 0;
    }
    memcpy(ch, form + 5, rec);
    size_t q = 4 + 2;
    if (d2k_t13_random(ch + q, 32) != 0) { say(err, errcap, "нет случайности"); return 0; }
    q += 32;
    if (q + 1 > rec || q + 1 + ch[q] > rec || ch[q] > 32) goto bad;
    if (ch[q] && d2k_t13_random(ch + q + 1, ch[q]) != 0) { say(err, errcap, "нет случайности"); return 0; }
    q += 1 + ch[q];
    if (q + 2 > rec) goto bad;
    q += 2 + ((size_t)ch[q] << 8 | ch[q + 1]);
    if (q + 1 > rec) goto bad;
    q += 1 + ch[q];
    if (q + 2 > rec) goto bad;
    size_t end = q + 2 + ((size_t)ch[q] << 8 | ch[q + 1]);
    q += 2;
    if (end != rec) goto bad;
    int offers_tls13 = 0;
    unsigned grease_used = 0;
    size_t settings[2] = {0};
    while (q + 4 <= end) {
        unsigned et = (unsigned)ch[q] << 8 | ch[q + 1];
        size_t el = (size_t)ch[q + 2] << 8 | ch[q + 3];
        if ((et & 0x0f0f) == 0x0a0a && (et >> 8) == (et & 255))
            grease_used |= 1u << (et >> 12);
        if (et == 17513 || et == 17613) {
            unsigned slot = et == 17613;
            if (settings[slot]) goto bad;
            settings[slot] = q;
        }
        q += 4;
        if (q + el > end) goto bad;
        /* SessionTicket (RFC 5077) can be nonempty even on a client
           offering TLS 1.3. Never present the originating session's ticket. */
        if (et == 35 && el && d2k_t13_random(ch + q, el)) goto rnd;
        /* Ordinary HTTPS reaches this form only for GREASE. A real ECH
           exchange uses the separate configured-origin path. Do not carry
           the observed encapsulation or encrypted payload into a new flow. */
        if (et == 0xfe0d) {
            if (el < 10 || ch[q] != 0) goto bad;
            size_t enc = get16(ch + q + 6);
            if (enc > el - 10) goto bad;
            size_t payload = get16(ch + q + 8 + enc);
            if (!payload || payload != el - 10 - enc) goto bad;
            if (d2k_t13_random(ch + q + 5, 1) ||
                (enc && d2k_t13_random(ch + q + 8, enc)) ||
                d2k_t13_random(ch + q + 10 + enc, payload)) goto rnd;
        }
        /* A retry cookie, early data or renegotiation belongs to an
           existing connection and is not an independent full handshake. */
        if (et == 44 || et == 42 || (et == 0xff01 && (el != 1 || ch[q]))) goto bad;
        if (et == 43) { /* ClientHello.supported_versions */
            if (el < 3 || ch[q] != el - 1 || (ch[q] & 1)) goto bad;
            for (size_t i = q + 1; i < q + el; i += 2)
                if (get16(ch + i) == 0x0304) offers_tls13 = 1;
        }
        if (et == 41) {
            /* RFC 8446 §4.2.11: pre_shared_key is last. We cannot know the
               client's ticket secret or compute its binder. A fresh unknown
               identity makes this an ordinary full handshake with the same
               ClientHello layout, key shares and application protocol. */
            if (q + el != end || el < 2) goto bad;
            size_t ids_end = q + 2 + get16(ch + q);
            if (ids_end > q + el - 2) goto bad;
            size_t at = q + 2, identities = 0;
            while (at + 6 <= ids_end) {
                size_t il = get16(ch + at);at += 2;
                if (!il || at + il + 4 > ids_end) goto bad;
                if (d2k_t13_random(ch + at, il)) goto rnd;
                at += il;
                memset(ch + at, 0, 4);at += 4;
                identities++;
            }
            if (at != ids_end || !identities || ids_end + 2 + get16(ch + ids_end) != q + el)
                goto bad;
            at = ids_end + 2;
            size_t binders = 0;
            while (at < q + el) {
                size_t bl = ch[at++];
                if ((bl != 32 && bl != 48) || at + bl > q + el) goto bad;
                if (d2k_t13_random(ch + at, bl)) goto rnd;
                at += bl;binders++;
            }
            if (at != q + el || binders != identities) goto bad;
        }
        if (et == 0x0033) {
            if (el < 2 || ((size_t)ch[q] << 8 | ch[q + 1]) + 2 != el) goto bad;
            size_t k = q + 2;
            while (k + 4 <= q + el) {
                unsigned g = (unsigned)ch[k] << 8 | ch[k + 1];
                size_t kl = (size_t)ch[k + 2] << 8 | ch[k + 3];
                uint8_t *key = ch + k + 4;
                if (k + 4 + kl > q + el) goto bad;
                if (g == 0x001d && kl == 32 && !t->fk_x) {
                    if (d2k_t13_random(t->fk_x_priv, 32) || d2k_x25519_base(key, t->fk_x_priv)) goto rnd;
                    t->fk_x = 1;
                } else if (g == 0x11ec && kl == D2K_MLKEM768_EK + 32 && !t->fk_mk) {
                    uint8_t dz[64];
                    if (d2k_t13_random(dz, 64) || d2k_t13_random(t->fk_hx_priv, 32)) goto rnd;
                    d2k_mlkem768_keygen(dz, dz + 32, key, t->fk_dk);
                    memset(dz, 0, sizeof dz);
                    if (d2k_x25519_base(key + D2K_MLKEM768_EK, t->fk_hx_priv)) goto rnd;
                    t->fk_mk = 1;
                } else if (g == 0x0017 && kl == 65 && !t->fk_p) {
                    if (d2k_p256_keypair(t->fk_p_priv, key)) goto rnd;
                    t->fk_p = 1;
                } else if (kl && d2k_t13_random(key, kl)) {
                    goto rnd;
                }
                k += 4 + kl;
            }
            if (k != q + el) goto bad;
        }
        q += el;
    }
    if (q != end) goto bad;
    /* ALPS would require a client EncryptedExtensions before Finished.
       Don't promise that flight. RFC 8701 §3.1 permits arbitrary GREASE
       contents. Pick unused codes only after seeing the whole extension
       vector, leaving ALPN, SNI, padding and all offsets untouched. */
    for (unsigned i = 0; i < 2; i++) {
        if (!settings[i]) continue;
        unsigned slot = 0;
        while (slot < 16 && (grease_used & (1u << slot))) slot++;
        if (slot == 16) goto bad;
        grease_used |= 1u << slot;
        uint8_t *ext = ch + settings[i];
        put16(ext, (uint16_t)(0x0a0a + slot * 0x1010));
        memset(ext + 4, 0, get16(ext + 2));
    }
    if (offers_tls13 && !t->fk_x && !t->fk_mk && !t->fk_p) {
        say(err, errcap, "форма клиента: в key_share нет группы, для которой у нас есть ключ");
        return 0;
    }
    t->form = 1;
    return rec;
bad:
    say(err, errcap, "форма клиента нарушает грамматику ClientHello");
    return 0;
rnd:
    say(err, errcap, "ключ для формы клиента не посчитался");
    return 0;
}
d2k_tls_form_probe *d2k_tls_form_probe_new(const uint8_t *form,size_t length,
    char *err,size_t cap) {
    d2k_tls_form_probe *p=calloc(1,sizeof *p);
    if(!p){say(err,cap,"нет памяти для формы TLS");return NULL;}
    size_t n=form_prepare(&p->initial,form,length,p->hello+5,sizeof p->hello-5,err,cap);
    if(!n){d2k_tls_form_probe_free(p);return NULL;}
    p->length=n+5;
    memcpy(p->hello,form,3);
    put16(p->hello+3,(uint16_t)n);
    return p;
}
const uint8_t *d2k_tls_form_probe_hello(const d2k_tls_form_probe *p,size_t *length) {
    if(length)*length=p?p->length:0;
    return p?p->hello:NULL;
}
void d2k_tls_form_probe_free(d2k_tls_form_probe *p) {
    if(!p)return;
    volatile uint8_t *v=(volatile uint8_t *)p;
    for(size_t i=0;i<sizeof *p;i++)v[i]=0;
    free(p);
}

/* Общий секрет по группе, которую выбрал сервер. 0 — посчитан. */
static int form_shared(d2k_tls *t, const uint8_t *sh, size_t sh_len,
                       uint8_t ikm[64], size_t *ikm_len, char *err, size_t errcap) {
    /* Our renewed opaque ticket is deliberately unknown. A server selecting
       any PSK would require a secret we do not possess; never continue with
       a full-handshake key schedule in that case. */
    size_t ext = 4 + 2 + 32;
    if (ext + 1 > sh_len) return -1;
    ext += 1 + sh[ext];
    if (ext + 5 > sh_len) return -1;
    ext += 3;
    size_t end = ext + 2 + get16(sh + ext);
    ext += 2;
    if (end > sh_len) return -1;
    while (ext + 4 <= end) {
        unsigned type = get16(sh + ext), length = get16(sh + ext + 2);
        ext += 4;
        if (ext + length > end) return -1;
        if (type == 41) {
            say(err, errcap, "сервер выбрал PSK, секрет чужого билета недоступен");
            return -1;
        }
        ext += length;
    }
    if (ext != end) return -1;
    uint16_t g = 0;
    const uint8_t *key = NULL;
    size_t kl = 0;
    uint16_t suite = 0;
    if (d2k_t13_sh_share(sh, sh_len, &g, &suite, &key, &kl, err, errcap) != 0) return -1;
    if (d2k_suite_of(suite, &t->suite) != 0) {
        say(err, errcap, "сервер выбрал шифр 0x%04x вне TLS 1.3", (unsigned)suite);
        return -1;
    }
    t->group = g;
    if (g == 0x001d && kl == 32 && t->fk_x) {
        if (d2k_x25519(ikm, t->fk_x_priv, key)) goto small;
        *ikm_len = 32;
        return 0;
    }
    if (g == 0x11ec && kl == D2K_MLKEM768_CT + 32 && t->fk_mk) {
        /* X25519MLKEM768: секрет ML-KEM, затем X25519. */
        d2k_mlkem768_decaps(t->fk_dk, key, ikm);
        if (d2k_x25519(ikm + 32, t->fk_hx_priv, key + D2K_MLKEM768_CT)) goto small;
        *ikm_len = 64;
        return 0;
    }
    if (g == 0x0017 && kl == 65 && t->fk_p) {
        if (d2k_p256_ecdh(t->fk_p_priv, key, ikm)) goto small;
        *ikm_len = 32;
        return 0;
    }
    say(err, errcap, "сервер выбрал группу 0x%04x, ключа которой в форме у нас нет", (unsigned)g);
    return -1;
small:
    say(err, errcap, "общий секрет не посчитался (ключ сервера негоден)");
    return -1;
}

static int tls_connect_internal(int fd, const char *sni, int deadline_ms,
    size_t want_wire, const d2k_ech_config *ech,
    int client_alpn, const uint8_t *alpn_list, size_t alpn_len,
    const d2k_tls_io *io,const d2k_tls_probe_seed *seed,
    const uint8_t *form, size_t form_len,const d2k_tls_form_probe *prepared,
    int grease,d2k_tls **out, char *err, size_t errcap) {
    if (err && errcap) { err[0] = '\0'; }
    last_read_errno = 0;
    if(out)*out=NULL;
    if (!out || (io?(!io->read || !io->write):(fd<0))) {
        say(err, errcap, "нечем поднимать сессию"); return -1;
    }
    int64_t deadline = now_ms() + (deadline_ms > 0 ? deadline_ms : 8000);

    uint8_t priv[32], pub[32], rnd[32], p256_priv[32], p256_pub[65];
    int have_p256 = 0;
    if(seed) {
        memcpy(priv,seed->private_key,32);memcpy(pub,seed->public_key,32);memcpy(rnd,seed->random,32);
    } else {
      if (d2k_t13_random(priv, 32) != 0 || d2k_t13_random(rnd, 32) != 0) {
        say(err, errcap, "нет случайности: /dev/urandom недоступен");
        return -1;
      }
      if (d2k_x25519_base(pub, priv) != 0) {
        say(err, errcap, "открытый ключ не посчитался");
        return -1;
      }
    }

    /* Транскрипт: сообщения рукопожатия подряд, без заголовков записей. */
    d2k_tls *t = calloc(1, sizeof *t);
    if (!t) { say(err, errcap, "не хватило памяти"); return -1; }
    if(prepared)memcpy(t,&prepared->initial,sizeof *t);
    t->fd = fd;
    if(io)t->io=*io;
    t->peer_name = -1;   /* пока не смотрели — «сказать нечего», а не «нет» */
    d2k_suite_of(0x1301, &t->suite);
    uint8_t *tr = t->transcript;
    size_t tr_len = 0;

    /* Две с половиной тысячи, а не тысяча: приветствие теперь добивается до
       длины клиентского, а снимок приветствия с провода бывает до 2048 байт
       (d2k_ev.shape). */
    uint8_t ch[4096], inner[2048];
    size_t inner_len = 0;
    d2k_t13_ch_opts cho;
    memset(&cho, 0, sizeof cho);
    cho.sni = sni;
    cho.pub = pub;
    cho.random = rnd;
    cho.session_id_len = 32;      /* совместимость: так ходит браузер по TCP */
    /* ALPN — ФОРМА КЛИЕНТА, а не удобная фиксированная (задача 37, F3).
       Прежде здесь всегда стоял http/1.1, и сервер не-HTTP протокола (MQTT
       поверх TLS) отвечал тревогой 120 на КАЖДОЕ испытание: план пропускал
       приветствие, а зонд спрашивал не тот протокол. Без client_alpn —
       прежний HTTP-зонд. */
    if (client_alpn) {
        cho.alpn = NULL;
        cho.alpn_wire = alpn_len ? alpn_list : NULL;
        cho.alpn_wire_len = alpn_len;
    } else {
        cho.alpn = "http/1.1";
    }
    /* Добивка у ядра считается БЕЗ заголовка записи — его тут пять байт. */
    cho.pad_to = want_wire > 5 ? want_wire - 5 : 0;
    /* И 1.3, и 1.2, как браузер (поле 07.10.2026: сервера «только 1.2»
       отвечали тревогой 70). ECH — только 1.3 по определению. */
    cho.offer_tls12 = ech == NULL && io == NULL;
    if (cho.offer_tls12 && !prepared && !form) {
        if (d2k_p256_keypair(p256_priv, p256_pub) != 0) {
            say(err, errcap, "ключ secp256r1 для приветствия не собрался");
            free(t); return -1;
        }
        cho.pub_p256 = p256_pub;
        have_p256 = 1;
    }
    /* This public transfer tests the wire form of an offer. The server
     * and the test client still negotiate ordinary HTTPS. The extension is
     * independent of the handshake key share and of any real ECH config.
     * Keep its bytes unchanged if the server requests another ClientHello. */
    uint8_t offer[46+176+256];
    if (grease) {
        size_t name_len=sni?strlen(sni):0;
        if(name_len>255 || ech || prepared || form || io) {
            say(err,errcap,"incompatible GREASE control"); free(t);return -1;
        }
        /* A padded inner size in 32-byte bands plus the AEAD expansion. */
        size_t payload=176+32*(name_len/32);
        d2k_tls_probe_seed *dummy=d2k_tls_probe_seed_new();
        if(!dummy || d2k_t13_random(offer+46,payload)) {
            d2k_tls_probe_seed_free(dummy);say(err,errcap,"GREASE unavailable");free(t);return -1;
        }
        put16(offer,0xfe0d);put16(offer+2,(uint16_t)(42+payload));
        offer[4]=0;put16(offer+5,1);put16(offer+7,1);
        offer[9]=dummy->random[0];
        put16(offer+10,32);memcpy(offer+12,dummy->public_key,32);
        put16(offer+44,(uint16_t)payload);
        d2k_tls_probe_seed_free(dummy);
        cho.extra=offer;
        cho.extra_len=46+payload;
    }
    size_t ch_len;
    if (prepared) {
        ch_len=prepared->length-5;
        memcpy(ch,prepared->hello+5,ch_len);
        memcpy(rnd,ch+6,32);
    } else if (form) {
        ch_len = form_prepare(t, form, form_len, ch, sizeof ch, err, errcap);
        if (ch_len == 0) { free(t); return -1; }
        memcpy(rnd, ch + 6, 32);
    } else if (ech) {
        uint8_t hpke_priv[32], outer_random[32];
        if (d2k_t13_random(hpke_priv, 32) || d2k_t13_random(outer_random, 32)) {
            say(err, errcap, "нет случайности для ECH"); free(t); return -1;
        }
        ch_len = d2k_t13_ech_build(&cho, ech, hpke_priv, outer_random,
            ch, sizeof ch, inner, sizeof inner, &inner_len);
        memset(hpke_priv, 0, sizeof hpke_priv);
    } else ch_len = d2k_t13_ch_build(&cho, ch, sizeof ch);
    if (ch_len == 0) { say(err, errcap, "приветствие не собралось"); free(t); return -1; }

    uint8_t rec[5 + sizeof ch];
    rec[0] = REC_HANDSHAKE;
    put16(rec + 1, prepared ? ((uint16_t)prepared->hello[1]<<8 | prepared->hello[2]) :
        form ? ((uint16_t)form[1]<<8 | form[2]) : 0x0301);
    put16(rec + 3, (uint16_t)ch_len);
    memcpy(rec + 5, ch, ch_len);
    if (transport_write(t, rec, 5 + ch_len, err, errcap) != 0) { free(t); return -1; }
    memcpy(tr, ech ? inner : ch, ech ? inner_len : ch_len);
    tr_len = ech ? inner_len : ch_len;

    /* Assemble handshake bytes across record boundaries. Keep trailing
       messages for the TLS1.2 fallback when the peer coalesces its flight. */
    uint8_t sh[REC_MAX];
    size_t sh_len = 0;
    uint8_t type = 0;
    uint8_t hrr_cookie[256];
    size_t hrr_cookie_len = 0;
    int use_p256 = 0;
    int hrr_round = 0;
    for (int round = 0; round < 2; round++) {
    sh_len = 0;
    for (;;) {
        size_t part = 0;
        if (read_record(t, 0, &type, sh + sh_len, sizeof sh - sh_len, &part,
                        deadline, err, errcap) != 0) {
            free(t);
            return -1;
        }
        if (type == REC_CCS) {
            if (sh_len) {
                say(err, errcap, "CCS внутри незавершённого ServerHello");
                free(t); return -1;
            }
            continue;
        }
        if (type == REC_ALERT) {
            say(err, errcap, "сервер прервал рукопожатие тревогой %u",
                part >= 2 ? (unsigned)sh[sh_len + 1] : 0u);
            free(t);
            return -1;
        }
        if (type != REC_HANDSHAKE || (!sh_len && part && sh[0] != HS_SERVER_HELLO)) {
            say(err, errcap, "вместо ServerHello пришло другое (тип %u)", (unsigned)type);
            free(t);
            return -1;
        }
        sh_len += part;
        if (sh_len < 4) continue;
        size_t need = 4 + ((size_t)sh[1] << 16) + ((size_t)sh[2] << 8) + sh[3];
        if (need > sizeof sh) {
            say(err, errcap, "ServerHello не помещается в буфер сборки");
            free(t); return -1;
        }
        if (sh_len >= need) break;
    }
    /* HelloRetryRequest: сервер просит другой ключ (RFC 8446 §4.1.3).
       Зонд, предлагающий TLS 1.2, обязан предлагать secp256r1 в
       supported_groups; сервер вправе выбрать его через HRR. Без ветки
       ответное ServerHello считалось «ключа X25519 нет», и план,
       работающий на проводе, браковался. Один повтор: ключ P-256, та же
       случайность/сессия, транскрипт — message_hash(ClientHello) + HRR. */
    {
        static const uint8_t hrr_magic[32] = {
            0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
            0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C};
        if (sh_len >= 38 && memcmp(sh + 6, hrr_magic, 32) == 0) {
            if (hrr_round || ech || t->form || prepared) {
                say(err, errcap, "HelloRetryRequest: повтор невозможен в этом режиме");
                free(t); return -1;
            }
            hrr_round = 1;
            uint16_t hrr_suite = 0, hrr_group = 0;
            size_t q = 4 + 2 + 32;
            if (q + 1 > sh_len) { say(err, errcap, "HRR обрезан"); free(t); return -1; }
            q += 1 + sh[q];
            if (q + 5 > sh_len) { say(err, errcap, "HRR обрезан"); free(t); return -1; }
            hrr_suite = (uint16_t)((sh[q] << 8) | sh[q + 1]); q += 3;
            size_t extend = q + 2 + ((size_t)sh[q] << 8 | sh[q + 1]);
            q += 2;
            if (extend > sh_len) { say(err, errcap, "HRR: расширения обрезаны"); free(t); return -1; }
            hrr_cookie_len = 0;
            while (q + 4 <= extend) {
                uint16_t et = (uint16_t)((sh[q] << 8) | sh[q + 1]);
                uint16_t el = (uint16_t)((sh[q + 2] << 8) | sh[q + 3]);
                q += 4;
                if (q + el > extend) { break; }
                if (et == 0x0033 && el == 2) {
                    hrr_group = (uint16_t)((sh[q] << 8) | sh[q + 1]);
                } else if (et == 0x002c && el >= 2) {
                    size_t cl = ((size_t)sh[q] << 8) | sh[q + 1];
                    if (cl > sizeof hrr_cookie || cl + 2 != el) {
                        say(err, errcap, "HRR: cookie не помещается");
                        free(t); return -1;
                    }
                    memcpy(hrr_cookie, sh + q + 2, cl);
                    hrr_cookie_len = cl;
                }
                q += el;
            }
            if (hrr_suite != 0x1301) {
                say(err, errcap, "HRR: шифр 0x%04x не поддержан", (unsigned)hrr_suite);
                free(t); return -1;
            }
            if (hrr_group != 0x0017) {
                say(err, errcap, "HRR: сервер просит группу 0x%04x, поддержан только secp256r1",
                    (unsigned)hrr_group);
                free(t); return -1;
            }
            if (d2k_p256_keypair(p256_priv, p256_pub) != 0) {
                say(err, errcap, "HRR: ключ secp256r1 не собрался");
                free(t); return -1;
            }
            uint8_t hash[32], mh[36];
            d2k_sha256(tr, tr_len, hash);
            mh[0] = 254; mh[1] = mh[2] = 0; mh[3] = 32;
            memcpy(mh + 4, hash, 32);
            memcpy(tr, mh, 36); tr_len = 36;
            memcpy(tr + tr_len, sh, sh_len); tr_len += sh_len;
            cho.ks_p256 = p256_pub;
            cho.cookie = hrr_cookie_len ? hrr_cookie : NULL;
            cho.cookie_len = hrr_cookie_len;
            ch_len = d2k_t13_ch_build(&cho, ch, sizeof ch);
            if (ch_len == 0) { say(err, errcap, "второе приветствие не собралось"); free(t); return -1; }
            uint8_t rec2[5 + sizeof ch];
            rec2[0] = REC_HANDSHAKE;
            put16(rec2 + 1, 0x0303);
            put16(rec2 + 3, (uint16_t)ch_len);
            memcpy(rec2 + 5, ch, ch_len);
            if (transport_write(t, rec2, 5 + ch_len, err, errcap) != 0) { free(t); return -1; }
            memcpy(tr + tr_len, ch, ch_len); tr_len += ch_len;
            use_p256 = 1;
            continue;
        }
    }
    break;
    }
    if (!ech && d2k_t13_sh_version(sh, sh_len) == 0x0303) {
        /* Транспорт измерения 1.2 не ведёт; форма клиента — ведёт: сервер
           вправе ответить 1.2, и проверка приложением обязана дойти до
           ответа (поле 11.11, flibusta.is — только TLS 1.2). */
        if(io && !t->form) {
            say(err,errcap,"measurement transport requires TLS1.3; peer selected TLS1.2");
            free(t);return -1;
        }
        /* Сервер выбрал 1.2: рукопожатие доводит клиент 1.2 с тем же
           приветствием и уже прочитанной записью сервера. */
        int64_t left = deadline - now_ms();
        d2k_tls12 *v = NULL;
        if ((io ? d2k_tls12_resume_io(io, sni, left > 0 ? (int)left : 1, rnd, ch, ch_len,
                                      sh, sh_len, &v, err, errcap)
                : d2k_tls12_resume(fd, sni, left > 0 ? (int)left : 1, rnd, ch, ch_len,
                                   sh, sh_len, &v, err, errcap)) != 0) {
            free(t);
            return -1;
        }
        t->v12 = v;
        t->peer_name = d2k_tls12_peer_name(v);
        *out = t;
        return 0;
    }
    if (ech && !d2k_t13_ech_accepted(inner, inner_len, sh, sh_len)) {
        say(err, errcap, "ECH не принят сервером: публичное имя не подтверждает origin");
        free(t); return -1;
    }
    t->ech_accepted = ech != NULL;
    memcpy(tr + tr_len, sh, sh_len);
    tr_len += sh_len;

    uint8_t shared[64];
    size_t shared_len = 32;
    if (t->form) {
        if (form_shared(t, sh, sh_len, shared, &shared_len, err, errcap) != 0) {
            free(t);
            return -1;
        }
    } else if (use_p256 || have_p256) {
        const uint8_t *peer = NULL;
        size_t kl = 0;
        uint16_t g = 0, suite = 0;
        if (d2k_t13_sh_share(sh, sh_len, &g, &suite, &peer, &kl, err, errcap) != 0) {
            free(t);
            return -1;
        }
        if (g == 0x001d && kl == 32) {
            if (d2k_x25519(shared, priv, peer) != 0) {
                say(err, errcap, "общий секрет не посчитался (точка малого порядка)");
                free(t); return -1;
            }
        } else if (g == 0x0017 && kl == 65) {
            if (d2k_p256_ecdh(p256_priv, peer, shared) != 0) {
                say(err, errcap, "ключ secp256r1 не сошёлся");
                free(t); return -1;
            }
        } else {
            say(err, errcap, "сервер выбрал группу 0x%04x, ключа которой нет", (unsigned)g);
            free(t); return -1;
        }
    } else {
        const uint8_t *peer = NULL;
        if (d2k_t13_sh_parse(sh, sh_len, &peer, err, errcap) != 0) {
            free(t);
            return -1;
        }
        if (d2k_x25519(shared, priv, peer) != 0) {
            say(err, errcap, "общий секрет не посчитался (точка малого порядка)");
            free(t);
            return -1;
        }
    }

    uint8_t hs[D2K_HASH_MAX], c_hs[D2K_HASH_MAX], s_hs[D2K_HASH_MAX];
    if (d2k_suite_schedule_hs(&t->suite, shared, shared_len, tr, tr_len, c_hs, s_hs, hs) != 0 ||
        traffic_keys(t, c_hs, t->c_key, t->c_iv) != 0 ||
        traffic_keys(t, s_hs, t->s_key, t->s_iv) != 0) {
        say(err, errcap, "ключи рукопожатия не собрались"); free(t); return -1;
    }
    t->c_seq = t->s_seq = 0;

    /* Флайт сервера: всё под ключами рукопожатия, до его Finished включительно.
       Содержимое не проверяем (см. шапку файла), но в транскрипт кладём — от
       него зависят прикладные ключи. */
    for (;;) {
        uint8_t msg[REC_MAX];
        size_t mlen = 0;
        if (read_record(t, 1, &type, msg, sizeof msg, &mlen, deadline, err, errcap) != 0) {
            free(t);
            return -1;
        }
        if (type == REC_CCS) { continue; }
        if (type == REC_ALERT) {
            say(err, errcap, "сервер прервал рукопожатие тревогой %u",
                mlen >= 2 ? (unsigned)msg[1] : 0u);
            free(t);
            return -1;
        }
        if (type != REC_HANDSHAKE) {
            say(err, errcap, "в рукопожатии запись типа %u", (unsigned)type);
            free(t);
            return -1;
        }
        if (tr_len + mlen > sizeof t->transcript) {
            say(err, errcap, "транскрипт рукопожатия длиннее предела");
            free(t);
            return -1;
        }
        memcpy(tr + tr_len, msg, mlen);
        tr_len += mlen;

        /* Одна запись может нести несколько сообщений — ищем Finished среди
           них по заголовкам, а не по первому байту записи. */
        int done = 0;
        size_t o = 0;
        uint8_t mt = 0;
        while (d2k_t13_flight_next(msg, mlen, &o, &mt, NULL, NULL)) {
            if (mt == D2K_T13_FINISHED) { done = 1; }
        }
        if (done) { break; }
    }

    if (ech) {
        size_t at = 0, previous = 0;
        uint8_t mt = 0, expected[D2K_HASH_MAX];
        const uint8_t *body = NULL;
        size_t blen = 0;
        int finished_ok = 0;
        while (d2k_t13_flight_next(tr, tr_len, &at, &mt, &body, &blen)) {
            if (mt == D2K_T13_FINISHED) {
                if (blen == t->suite.hash_len && !d2k_suite_finished(&t->suite, s_hs, tr, previous, expected)) {
                    unsigned diff = 0;
                    for (size_t i = 0; i < blen; i++) diff |= body[i] ^ expected[i];
                    finished_ok = diff == 0;
                }
                break;
            }
            previous = at;
        }
        if (!finished_ok) {
            say(err, errcap, "ECH: серверный Finished не подтверждён"); free(t); return -1;
        }
    }

    /* ИМЯ СЕРВЕРА — из транскрипта, а не из отдельной записи: сообщение
       рукопожатия вправе быть разрезано между записями, и разбор по одной
       записи нашёл бы половину сертификата. Транскрипт же собран подряд и
       без заголовков записей — по нему сообщения ходятся заголовками. */
    if (sni && sni[0]) {
        size_t o = 0;
        uint8_t mt = 0;
        const uint8_t *body = NULL;
        size_t blen = 0;
        while (d2k_t13_flight_next(tr, tr_len, &o, &mt, &body, &blen)) {
            if (mt == D2K_T13_CERTIFICATE) {
                t->peer_name = d2k_t13_cert_name_ok(body, blen, sni);
                break;
            }
        }
    }

    /* ALPN, выбранный сервером (RFC 7301): EncryptedExtensions, расширение 16.
       Говорить с сервером надо на нём, а не на том, что удобнее нам. */
    {
        size_t o = 0;
        uint8_t mt = 0;
        const uint8_t *body = NULL;
        size_t blen = 0;
        while (d2k_t13_flight_next(tr, tr_len, &o, &mt, &body, &blen)) {
            if (mt != D2K_T13_ENCRYPTED_EXT || blen < 2) continue;
            size_t q = 2, end = 2 + get16(body);
            if (end > blen) break;
            while (q + 4 <= end) {
                unsigned et = get16(body + q), el = get16(body + q + 2);
                q += 4;
                if (q + el > end) break;
                if (et == 16 && el >= 3 && get16(body + q) + 2u == el &&
                    body[q + 2] + 3u == el && body[q + 2] < sizeof t->alpn) {
                    memcpy(t->alpn, body + q + 3, body[q + 2]);
                    t->alpn[body[q + 2]] = '\0';
                }
                q += el;
            }
            break;
        }
    }

    /* Прикладные ключи считаются от транскрипта ДО нашего Finished. */
    uint8_t c_ap[D2K_HASH_MAX], s_ap[D2K_HASH_MAX];
    if (d2k_suite_schedule_ap(&t->suite, hs, tr, tr_len, c_ap, s_ap) != 0) {
        say(err, errcap, "прикладные ключи не собрались"); free(t); return -1;
    }

    /* Наш Finished — под ключами РУКОПОЖАТИЯ, поэтому шлём до смены ключей. */
    uint8_t verify[D2K_HASH_MAX];
    if (d2k_suite_finished(&t->suite, c_hs, tr, tr_len, verify) != 0) {
        say(err, errcap, "ключ подтверждения не собрался"); free(t); return -1;
    }
    size_t hl = t->suite.hash_len;
    uint8_t fin[4 + D2K_HASH_MAX];
    fin[0] = D2K_T13_FINISHED; fin[1] = 0; fin[2] = 0; fin[3] = (uint8_t)hl;
    memcpy(fin + 4, verify, hl);

    /* Пустая смена шифра перед Finished — совместимость со «средними ящиками»
       (RFC 8446 §D.4). Ровно то, что шлёт браузер; без неё часть сетевого
       оборудования рвёт сессию, и мы измеряли бы это вместо блока по объёму. */
    uint8_t ccs[6] = { REC_CCS, 0x03, 0x03, 0x00, 0x01, 0x01 };
    if (transport_write(t, ccs, sizeof ccs, err, errcap) != 0) { free(t); return -1; }
    if (write_record(t, REC_HANDSHAKE, fin, 4 + hl, err, errcap) != 0) {
        free(t);
        return -1;
    }

    /* Смена на прикладные ключи — в обе стороны, счётчики с нуля (§5.3). */
    if (traffic_keys(t, c_ap, t->c_key, t->c_iv) != 0 ||
        traffic_keys(t, s_ap, t->s_key, t->s_iv) != 0) {
        say(err, errcap, "прикладные ключи не развернулись"); free(t); return -1;
    }
    t->c_seq = t->s_seq = 0;

    *out = t;
    return 0;
}

int d2k_tls_connect(int fd, const char *sni, int deadline_ms, size_t want_wire,
                    d2k_tls **out, char *err, size_t errcap) {
    return tls_connect_internal(fd, sni, deadline_ms, want_wire, NULL, 0, NULL, 0,
                                NULL,NULL,NULL,0,NULL,0,out, err, errcap);
}

int d2k_tls_connect_grease(int fd,const char *sni,int deadline_ms,size_t want_wire,
                           d2k_tls **out,char *err,size_t errcap) {
    return tls_connect_internal(fd,sni,deadline_ms,want_wire,NULL,0,NULL,0,
                                NULL,NULL,NULL,0,NULL,1,out,err,errcap);
}

int d2k_tls_connect_alpn(int fd, const char *sni, int deadline_ms, size_t want_wire,
                         const uint8_t *alpn_list, size_t alpn_len,
                         d2k_tls **out, char *err, size_t errcap) {
    return tls_connect_internal(fd, sni, deadline_ms, want_wire, NULL, 1,
                                alpn_list, alpn_len, NULL,NULL,NULL,0,NULL,0,out, err, errcap);
}

int d2k_tls_connect_io(const d2k_tls_io *io,const char *sni,int deadline_ms,size_t wire,
    const uint8_t *alpn,size_t alpn_len,d2k_tls **out,char *err,size_t cap) {
    if(!io || (alpn_len && !alpn)) {
        if(out)*out=NULL;
        say(err,cap,"invalid TLS measurement transport or ALPN");return -1;
    }
    return tls_connect_internal(-1,sni,deadline_ms,wire,NULL,1,alpn,alpn_len,io,NULL,NULL,0,NULL,0,out,err,cap);
}
int d2k_tls_connect_probe(const d2k_tls_io *io,const d2k_tls_probe_seed *seed,const char *sni,
    int deadline_ms,size_t wire,const uint8_t *alpn,size_t alpn_len,d2k_tls **out,char *err,size_t cap) {
    if(!io || !seed || (alpn_len && !alpn)) {
        if(out)*out=NULL;
        say(err,cap,"invalid controlled TLS probe input");return -1;
    }
    return tls_connect_internal(-1,sni,deadline_ms,wire,NULL,1,alpn,alpn_len,io,seed,NULL,0,NULL,0,out,err,cap);
}

int d2k_tls_connect_ech(int fd, const char *origin, const d2k_ech_config *config,
    int deadline_ms, size_t want_wire, d2k_tls **out, char *err, size_t errcap) {
    if (!config || !origin || !origin[0]) {
        if (out) *out = NULL;
        say(err, errcap, "ECH требует origin и конфигурацию"); return -1;
    }
    return tls_connect_internal(fd, origin, deadline_ms, want_wire, config, 0, NULL, 0,
                                NULL,NULL,NULL,0,NULL,0,out, err, errcap);
}

int d2k_tls_connect_form(int fd, const d2k_tls_io *io, const char *sni,
    const uint8_t *form, size_t form_len, int deadline_ms, d2k_tls **out,
    char *err, size_t errcap) {
    if (!form || !form_len) {
        if (out) *out = NULL;
        say(err, errcap, "нет формы клиента"); return -1;
    }
    return tls_connect_internal(fd, sni, deadline_ms, 0, NULL, 1, NULL, 0, io, NULL,
                                form, form_len, NULL,0,out, err, errcap);
}
int d2k_tls_connect_form_probe(const d2k_tls_io *io,const d2k_tls_form_probe *probe,
    const char *sni,int deadline_ms,d2k_tls **out,char *err,size_t cap) {
    if(!io || !probe){if(out)*out=NULL;say(err,cap,"нет подготовленной формы TLS");return -1;}
    return tls_connect_internal(-1,sni,deadline_ms,0,NULL,1,NULL,0,io,NULL,
        NULL,0,probe,0,out,err,cap);
}

int d2k_tls_group(const d2k_tls *t) { return t ? t->group : 0; }
const char *d2k_tls_alpn(const d2k_tls *t) { return !t ? "" : t->v12 ? d2k_tls12_alpn(t->v12) : t->alpn; }

int d2k_tls_ech_accepted(const d2k_tls *t) { return t && t->ech_accepted; }

int d2k_tls_write(d2k_tls *t, const uint8_t *buf, size_t n, char *err, size_t errcap) {
    if (!t) { say(err, errcap, "сессии нет"); return -1; }
    if (t->v12) { return d2k_tls12_write(t->v12, buf, n, err, errcap); }
    while (n > 0) {
        size_t take = n > 16384 ? 16384 : n;
        if (write_record(t, REC_APPDATA, buf, take, err, errcap) != 0) { return -1; }
        buf += take;
        n -= take;
    }
    return 0;
}

long d2k_tls_read(d2k_tls *t, uint8_t *buf, size_t cap, int wait_ms,
                  char *err, size_t errcap) {
    if (!t) { say(err, errcap, "сессии нет"); return -1; }
    if (t->v12) { return d2k_tls12_read(t->v12, buf, cap, wait_ms, err, errcap); }
    if (t->plain_off < t->plain_len) {
        size_t take = t->plain_len - t->plain_off;
        if (take > cap) { take = cap; }
        memcpy(buf, t->plain + t->plain_off, take);
        t->plain_off += take;
        return (long)take;
    }
    int64_t deadline = now_ms() + (wait_ms > 0 ? wait_ms : 8000);
    for (;;) {
        uint8_t type = 0;
        size_t len = 0;
        if (read_record(t, 1, &type, t->plain, sizeof t->plain, &len,
                        deadline, err, errcap) != 0) {
            return -1;
        }
        if (type == REC_CCS) { continue; }
        if (type == REC_ALERT) {
            /* close_notify (уровень 1, описание 0) — законный конец потока, а
               не отказ: сервер сказал «я всё». Остальные тревоги — отказ. */
            if (len >= 2 && t->plain[1] == 0) { return 0; }
            if (len >= 2) t->rx_alert = t->plain[1];
            say(err, errcap, "тревога %u", len >= 2 ? (unsigned)t->plain[1] : 0u);
            return -1;
        }
        if (type == REC_HANDSHAKE) {
            continue; /* билеты возобновления — нам не нужны, пропускаем */
        }
        if (type != REC_APPDATA) { continue; }
        t->plain_len = len;
        t->plain_off = 0;
        if (len == 0) { continue; }
        size_t take = len > cap ? cap : len;
        memcpy(buf, t->plain, take);
        t->plain_off = take;
        return (long)take;
    }
}

int d2k_tls_peer_name(const d2k_tls *t) { return t ? t->peer_name : -1; }

void d2k_tls_free(d2k_tls *t) {
    if (t && t->v12) { d2k_tls12_free(t->v12); }
    free(t);
}

uint64_t d2k_tls_rx_wire_bytes(const d2k_tls *t) { return t ? t->rx_wire_bytes + (t->v12 ? d2k_tls12_rx_wire_bytes(t->v12) : 0) : 0; }
int d2k_tls_rx_eof(const d2k_tls *t) { return t && (t->v12 ? d2k_tls12_rx_eof(t->v12) : t->rx_eof); }
uint8_t d2k_tls_rx_alert(const d2k_tls *t) { return t ? (t->v12 ? d2k_tls12_rx_alert(t->v12) : t->rx_alert) : 0; }
uint32_t d2k_tls_rx_record_missing(const d2k_tls *t) { return t ? (t->v12 ? d2k_tls12_rx_record_missing(t->v12) : t->rx_record_missing) : 0; }

uint16_t d2k_tls_version(const d2k_tls *t) { return t ? (t->v12 ? 0x0303 : 0x0304) : 0; }
