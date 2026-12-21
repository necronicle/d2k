/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* tls13core.c — ядро TLS 1.3 без транспорта. Контракт — в d2k_tls13core.h.
 *
 * Здесь нет ни одного системного вызова, кроме чтения случайности: всё
 * остальное — арифметика над байтами. Это и делает ядро пригодным обоим
 * транспортам сразу.
 */
#include <fcntl.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "d2k_crypto.h"
#include "d2k_mlkem.h"
#include "d2k_tls13core.h"

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint16_t get16(const uint8_t *p) { return (uint16_t)((uint16_t)p[0] << 8 | p[1]); }

/* --- случайность --------------------------------------------------------- */

int d2k_t13_random(uint8_t *b, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) { return -1; }
    size_t got = fread(b, 1, n, f);
    fclose(f);
    return got == n ? 0 : -1;
}

/* --- ИМЯ В СЕРТИФИКАТЕ СЕРВЕРА ------------------------------------------
 *
 * ЧТО ЭТО И ЧЕГО ЭТО НЕ ДЕЛАЕТ. Здесь сверяется имя, которым сервер
 * ПРЕДСТАВИЛСЯ, с именем, которое мы спросили. Это НЕ проверка подлинности:
 * цепочка не строится, доверенных корней у нас нет, и самоподписанный
 * сертификат с правильным именем проверку пройдёт. Уровень доказательства от
 * этого не растёт и расти не может (§4.2: зонд как был на третьем, так и
 * остался) — задача ровно одна, зато важная в поле: не записать в
 * «подтверждено» разговор с ЧУЖИМ сервером.
 *
 * Зачем это нужно именно на цензурируемой линии. Коробка, которая
 * ТЕРМИНИРУЕТ TLS и отдаёт страницу блокировки, даёт зонду ровно ту же
 * картину, что рабочий обход: рукопожатие сошлось, HTTP ответил 200. Без
 * сверки имени такой ответ записывается успехом плана, и каталог наполняется
 * «обходами», которые ведут в страницу блокировки. Различить это дёшево:
 * у своего сертификата коробки в SAN будет не то имя.
 *
 * Ответ трёхзначный, как и всё в этом проекте: 1 — имя совпало, 0 — имя
 * НЕ совпало, -1 — сказать нечего (сертификата не было, SAN не нашлось,
 * разбор не сошёлся). «Не измерено» не превращается в «нет» (§2.4). */

/* Длина DER по месту. 0 — разобрать не вышло; *hdr — сколько байт занял сам
   заголовок длины. Неопределённая длина (0x80) в DER запрещена, и здесь она
   считается ошибкой, а не «до конца». */
static size_t der_len(const uint8_t *p, size_t avail, size_t *hdr) {
    if (avail < 1) { return 0; }
    if (p[0] < 0x80) { *hdr = 1; return p[0]; }
    size_t n = (size_t)(p[0] & 0x7F);
    if (n == 0 || n > 4 || avail < 1 + n) { return 0; }
    size_t v = 0;
    for (size_t i = 0; i < n; i++) { v = (v << 8) | p[1 + i]; }
    *hdr = 1 + n;
    return v;
}

static int ascii_lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

/* Совпадает ли имя из сертификата с тем, что мы спросили.
 *
 * Подстановочный знак — ТОЛЬКО в первой метке и только целой меткой
 * (RFC 6125 §6.4.3): "*.example.com" покрывает "a.example.com" и не покрывает
 * ни "example.com", ни "a.b.example.com". Частичные вида "w*.example.com" не
 * поддерживаются намеренно: они выведены из обращения и их поддержка
 * расширяла бы совпадение там, где сегодня оно сузилось бы честно. */
static int name_matches(const char *pat, size_t plen, const char *host) {
    size_t hlen = strlen(host);
    if (plen == 0 || hlen == 0) { return 0; }
    /* Общий фронтенд: сертификат выпущен на служебное имя (masque.example),
       а клиент пришёл на префиксную служебную метку того же имени
       (consumer-masque.example) на том же фронтенде: это общее имя службы,
       а не «чужое имя» и не заглушка коробки. Узкое правило: все метки
       после первой совпадают, а первая метка запрошенного имени оканчивается
       на "-<метка сертификата>"; голый домен и произвольные соседние имена
       по-прежнему не принимаются. */
    if (plen > 2 && pat[0] != '*') {
        const char *pd = memchr(pat, '.', plen);
        const char *hd = strchr(host, '.');
        if (pd && hd) {
            size_t pf = (size_t)(pd - pat);
            size_t hf = (size_t)(hd - host);
            size_t pr = plen - pf - 1;
            size_t hr = strlen(hd + 1);
            int same_parent = pr == hr && pr > 0;
            if (same_parent) {
                for (size_t i = 0; i < pr; i++) {
                    if (ascii_lower((unsigned char)pd[1 + i]) !=
                        ascii_lower((unsigned char)hd[1 + i])) { same_parent = 0; break; }
                }
            }
            if (same_parent && memchr(pd + 1, '.', pr) != NULL &&
                hf > pf + 1 && host[hf - pf - 1] == '-') {
                size_t off = hf - pf;
                int eq = 1;
                for (size_t i = 0; i < pf; i++) {
                    if (ascii_lower((unsigned char)host[off + i]) !=
                        ascii_lower((unsigned char)pat[i])) { eq = 0; break; }
                }
                if (eq) { return 1; }
            }
        }
    }
    if (plen > 2 && pat[0] == '*' && pat[1] == '.') {
        const char *dot = strchr(host, '.');
        if (!dot || dot == host) { return 0; }
        const char *rest = dot + 1;
        size_t rlen = strlen(rest);
        if (rlen != plen - 2) { return 0; }
        for (size_t i = 0; i < rlen; i++) {
            if (ascii_lower((unsigned char)rest[i]) != ascii_lower((unsigned char)pat[2 + i])) {
                return 0;
            }
        }
        return 1;
    }
    if (plen != hlen) { return 0; }
    for (size_t i = 0; i < hlen; i++) {
        if (ascii_lower((unsigned char)host[i]) != ascii_lower((unsigned char)pat[i])) {
            return 0;
        }
    }
    return 1;
}

/* Ищет расширение subjectAltName в DER сертификата и сверяет его dNSName с
   host. OID 2.5.29.17 на проводе — 06 03 55 1D 11.

   Поиск идёт ПО БАЙТАМ, а не полным обходом X.509: полный обход означал бы
   разбор всей структуры сертификата ради одного поля, а совпадение этих пяти
   байт вне расширения возможно только в данных, которые мы всё равно не
   примем за SAN — следом обязаны идти OCTET STRING и SEQUENCE нужной формы,
   иначе разбор честно отвечает «сказать нечего». */
static int cert_name_ok(const uint8_t *der, size_t len, const char *host) {
    static const uint8_t oid[] = { 0x06, 0x03, 0x55, 0x1D, 0x11 };
    if (!host || !host[0]) { return -1; }
    uint8_t host_ip[16];
    size_t host_ip_len = 0;
    if (inet_pton(AF_INET, host, host_ip) == 1) {
        host_ip_len = 4;
    } else if (inet_pton(AF_INET6, host, host_ip) == 1) {
        host_ip_len = 16;
    }
    for (size_t i = 0; i + sizeof oid <= len; i++) {
        if (memcmp(der + i, oid, sizeof oid) != 0) { continue; }
        size_t q = i + sizeof oid;
        /* Необязательный признак critical. */
        if (q + 3 <= len && der[q] == 0x01 && der[q + 1] == 0x01) { q += 3; }
        if (q >= len || der[q] != 0x04) { continue; }     /* OCTET STRING */
        size_t hdr = 0;
        size_t olen = der_len(der + q + 1, len - q - 1, &hdr);
        if (olen == 0 || q + 1 + hdr + olen > len) { continue; }
        const uint8_t *gn = der + q + 1 + hdr;
        size_t gnlen = olen;
        if (gnlen < 2 || gn[0] != 0x30) { continue; }     /* GeneralNames */
        size_t shdr = 0;
        size_t slen = der_len(gn + 1, gnlen - 1, &shdr);
        if (slen == 0 || 1 + shdr + slen > gnlen) { continue; }
        const uint8_t *e = gn + 1 + shdr;
        size_t left = slen;
        int saw_dns = 0, saw_ip = 0;
        while (left >= 2) {
            uint8_t tag = e[0];
            size_t ehdr = 0;
            size_t elen = der_len(e + 1, left - 1, &ehdr);
            if (1 + ehdr + elen > left) { break; }
            if (tag == 0x82) {                            /* dNSName */
                saw_dns = 1;
                if (!host_ip_len &&
                    name_matches((const char *)(e + 1 + ehdr), elen, host)) { return 1; }
            } else if (tag == 0x87) {                     /* iPAddress */
                saw_ip = 1;
                if (host_ip_len == elen &&
                    memcmp(e + 1 + ehdr, host_ip, host_ip_len) == 0) { return 1; }
            }
            e += 1 + ehdr + elen;
            left -= 1 + ehdr + elen;
        }
        return (saw_dns || saw_ip) ? 0 : -1;
    }
    return -1;
}

/* Достаёт ЛИСТОВОЙ сертификат из сообщения Certificate (TLS 1.3, RFC 8446
   §4.4.2) и сверяет его имя. Тело: длина контекста (байт), затем список,
   каждая запись — трёхбайтная длина, DER, двухбайтные расширения. Нужен
   только первый: подписывает ответ сервера именно он. */
/* Первый сертификат из списка TLS 1.2 (RFC 5246 §7.4.2): трёхбайтовая длина
 * списка, затем трёхбайтовая длина первого сертификата. Контекста запроса и
 * расширений записи, которые есть в 1.3, здесь нет вовсе — потому это и
 * отдельный вход, а не «тот же разбор с поправкой». Сама сверка имени одна на
 * оба: второй её экземпляр означал бы, что терминирующая коробка отличима в
 * одной версии протокола и неотличима в другой. */
int d2k_t13_cert_name_ok12(const uint8_t *body, size_t len, const char *host) {
    if (len < 6) { return -1; }
    size_t list = (size_t)body[0] << 16 | (size_t)body[1] << 8 | body[2];
    size_t o = 3;
    if (list < 3 || o + list > len) { return -1; }
    size_t clen = (size_t)body[o] << 16 | (size_t)body[o + 1] << 8 | body[o + 2];
    o += 3;
    if (clen == 0 || o + clen > len) { return -1; }
    return cert_name_ok(body + o, clen, host);
}

int d2k_t13_cert_name_ok(const uint8_t *body, size_t len, const char *host) {
    if (len < 1) { return -1; }
    size_t ctx = body[0];
    size_t o = 1 + ctx;
    if (o + 3 > len) { return -1; }
    size_t list = (size_t)body[o] << 16 | (size_t)body[o + 1] << 8 | body[o + 2];
    o += 3;
    if (list < 3 || o + list > len) { return -1; }
    size_t clen = (size_t)body[o] << 16 | (size_t)body[o + 1] << 8 | body[o + 2];
    o += 3;
    if (clen == 0 || o + clen > len) { return -1; }
    return cert_name_ok(body + o, clen, host);
}
/* --- сборка ClientHello -------------------------------------------------- */

/* Собирает ClientHello с НАШИМ ключом. Приветствия из core/hello.c сюда не
   годятся: там реальные захваты чужих сессий, и закрытого ключа к их key_share
   у нас нет по определению. Форма здесь минимальная и своя — её задача
   договориться, а не обмануть коробку (обманывает план в датапате, и этот
   зонд ходит НЕПОМЕЧЕННЫМ именно затем, чтобы план к нему применился). */
size_t d2k_t13_ch_build(const d2k_t13_ch_opts *o, uint8_t *out, size_t cap) {
    if (!o || !out || !o->pub || !o->random || cap < 512) { return 0; }
    const char *sni = o->sni;
    const uint8_t *pub = o->pub;
    const uint8_t *rnd = o->random;
    size_t want_wire = o->pad_to;
    size_t sni_len = sni ? strlen(sni) : 0;
    size_t p = 0;

    out[p++] = D2K_T13_CLIENT_HELLO;
    size_t len_at = p; p += 3;                    /* длина тела — впишем в конце */
    put16(out + p, 0x0303); p += 2;               /* legacy_version = TLS 1.2 */
    memcpy(out + p, rnd, 32); p += 32;            /* random */
    /* legacy_session_id. У TLS поверх TCP это 32 байта «совместимости», у
       QUIC он ОБЯЗАН быть пустым (RFC 9001 §8.4: «MUST be set to a
       zero-length value»), и сервер вправе оборвать соединение, увидев
       непустой. Поэтому длина приходит опцией, а не зашита. */
    if (o->session_id_len > 32) { return 0; }
    out[p++] = (uint8_t)o->session_id_len;
    if (o->session_id_len) {
        memcpy(out + p, rnd, o->session_id_len); p += o->session_id_len;
    }
    if (o->offer_tls12) {
        put16(out + p, 6); p += 2;                /* cipher_suites: 1.3 + 1.2 */
        put16(out + p, 0x1301); p += 2;           /* TLS_AES_128_GCM_SHA256 */
        put16(out + p, 0xc02b); p += 2;           /* ECDHE_ECDSA_AES128_GCM_SHA256 */
        put16(out + p, 0xc02f); p += 2;           /* ECDHE_RSA_AES128_GCM_SHA256 */
    } else {
        put16(out + p, 2); p += 2;                /* cipher_suites */
        put16(out + p, 0x1301); p += 2;           /* TLS_AES_128_GCM_SHA256 */
    }
    out[p++] = 1; out[p++] = 0;                   /* compression: null */

    size_t ext_at = p; p += 2;                    /* длина расширений */

    if (sni_len > 0 && sni_len < 256) {           /* server_name */
        put16(out + p, 0x0000); p += 2;
        put16(out + p, (uint16_t)(sni_len + 5)); p += 2;
        put16(out + p, (uint16_t)(sni_len + 3)); p += 2;
        out[p++] = 0;
        put16(out + p, (uint16_t)sni_len); p += 2;
        memcpy(out + p, sni, sni_len); p += sni_len;
    }
    put16(out + p, 0x000b); p += 2;               /* ec_point_formats */
    put16(out + p, 2); p += 2; out[p++] = 1; out[p++] = 0;

    put16(out + p, 0x000a); p += 2;               /* supported_groups */
    if (o->pub_mlkem) {
        put16(out + p, 4); p += 2; put16(out + p, 2); p += 2;
        put16(out + p, 0x11ec); p += 2;           /* X25519MLKEM768 */
    } else if (o->offer_tls12) {
        /* secp256r1 — ради TLS 1.2: обмен на ней и кривая сертификата
           (RFC 4492 §5.1). В 1.3 ключ один — X25519 (key_share ниже). */
        put16(out + p, 6); p += 2; put16(out + p, 4); p += 2;
        put16(out + p, 0x001d); p += 2;           /* x25519 */
        put16(out + p, 0x0017); p += 2;           /* secp256r1 */
    } else {
        put16(out + p, 4); p += 2; put16(out + p, 2); p += 2;
        put16(out + p, 0x001d); p += 2;           /* x25519 */
    }

    /* signature_algorithms — набор браузера, а не минимальный из трёх.
       Минимальный работал на Google, Cloudflare и Microsoft и получал
       handshake_failure от Akamai (проверено на example.com): сервер вправе
       отказать, если ни один предложенный алгоритм ему не подходит, и узкий
       список превращает измерение в лотерею по тому, чья это сеть. */
    put16(out + p, 0x000d); p += 2;
    put16(out + p, 20); p += 2; put16(out + p, 18); p += 2;
    put16(out + p, 0x0403); p += 2;               /* ecdsa_secp256r1_sha256 */
    put16(out + p, 0x0503); p += 2;               /* ecdsa_secp384r1_sha384 */
    put16(out + p, 0x0603); p += 2;               /* ecdsa_secp521r1_sha512 */
    put16(out + p, 0x0804); p += 2;               /* rsa_pss_rsae_sha256 */
    put16(out + p, 0x0805); p += 2;               /* rsa_pss_rsae_sha384 */
    put16(out + p, 0x0806); p += 2;               /* rsa_pss_rsae_sha512 */
    put16(out + p, 0x0401); p += 2;               /* rsa_pkcs1_sha256 */
    put16(out + p, 0x0501); p += 2;               /* rsa_pkcs1_sha384 */
    put16(out + p, 0x0601); p += 2;               /* rsa_pkcs1_sha512 */

    put16(out + p, 0x002b); p += 2;               /* supported_versions */
    if (o->offer_tls12) {
        put16(out + p, 5); p += 2; out[p++] = 4;
        put16(out + p, 0x0304); p += 2;           /* TLS 1.3 */
        put16(out + p, 0x0303); p += 2;           /* TLS 1.2 */
    } else {
        put16(out + p, 3); p += 2; out[p++] = 2;
        put16(out + p, 0x0304); p += 2;           /* TLS 1.3 */
    }

    /* ALPN и psk_key_exchange_modes — то, что шлёт браузер. Формально для
       обмена ключами не нужны; практически часть сетей отвечает
       handshake_failure на приветствие, непохожее на браузерное, и тогда
       проба меряла бы нашу непохожесть вместо блока по объёму. */
    if (o->alpn_wire && o->alpn_wire_len) {
        size_t al = o->alpn_wire_len;
        if (al > 256) { return 0; }       /* под cap >= 512 выше */
        put16(out + p, 0x0010); p += 2;           /* application_layer_protocol_negotiation */
        put16(out + p, (uint16_t)(al + 2)); p += 2;
        put16(out + p, (uint16_t)al); p += 2;
        memcpy(out + p, o->alpn_wire, al); p += al;
    } else if (o->alpn && o->alpn[0]) {
        size_t al = strlen(o->alpn);
        if (al > 255) { return 0; }
        put16(out + p, 0x0010); p += 2;           /* application_layer_protocol_negotiation */
        put16(out + p, (uint16_t)(al + 3)); p += 2;
        put16(out + p, (uint16_t)(al + 1)); p += 2;
        out[p++] = (uint8_t)al; memcpy(out + p, o->alpn, al); p += al;
    }

    put16(out + p, 0x002d); p += 2;               /* psk_key_exchange_modes */
    put16(out + p, 2); p += 2; out[p++] = 1; out[p++] = 1; /* psk_dhe_ke */

    /* Cookie из HelloRetryRequest — второе приветствие обязано его вернуть
       дословно (RFC 8446 §4.2.2). */
    if (o->cookie && o->cookie_len) {
        if (o->cookie_len > 0xFFFF || p + 4 + 2 + o->cookie_len > cap) { return 0; }
        put16(out + p, 0x002c); p += 2;
        put16(out + p, (uint16_t)(2 + o->cookie_len)); p += 2;
        put16(out + p, (uint16_t)o->cookie_len); p += 2;
        memcpy(out + p, o->cookie, o->cookie_len); p += o->cookie_len;
    }

    /* Готовые байты дополнительных расширений. Через них едет
       quic_transport_parameters (0x0039): собирать их здесь значило бы
       затащить транспорт QUIC в общее ядро TLS. */
    if (o->extra && o->extra_len) {
        /* key_share still follows, including its 4-byte extension header. */
        if (p + 42 > cap || o->extra_len > cap - p - 42) { return 0; }
        memcpy(out + p, o->extra, o->extra_len); p += o->extra_len;
    }

    put16(out + p, 0x0033); p += 2;               /* key_share */
    if (o->pub_mlkem) {
        /* Один гибридный ключ: ML-KEM-768 EK (1184) || X25519 pub (32). */
        if (p + 4 + 2 + 2 + 2 + (D2K_MLKEM768_EK + 32) > cap) { return 0; }
        put16(out + p, (uint16_t)(2 + 2 + 2 + D2K_MLKEM768_EK + 32)); p += 2;
        put16(out + p, (uint16_t)(2 + 2 + D2K_MLKEM768_EK + 32)); p += 2;
        put16(out + p, 0x11ec); p += 2;
        put16(out + p, (uint16_t)(D2K_MLKEM768_EK + 32)); p += 2;
        memcpy(out + p, o->pub_mlkem, D2K_MLKEM768_EK + 32); p += D2K_MLKEM768_EK + 32;
    } else if (o->ks_p256) {
        /* HRR попросил secp256r1: в key_share только эта группа, иначе
           сервер снова увидит не тот ключ. */
        if (p + 4 + 2 + 2 + 2 + 65 > cap) { return 0; }
        put16(out + p, 71); p += 2; put16(out + p, 69); p += 2;
        put16(out + p, 0x0017); p += 2; put16(out + p, 65); p += 2;
        memcpy(out + p, o->ks_p256, 65); p += 65;
    } else if (o->pub_p256) {
        /* Два ключа сразу: X25519 и P-256. */
        if (p + 4 + 2 + 36 + 69 > cap) { return 0; }
        put16(out + p, 107); p += 2; put16(out + p, 105); p += 2;
        put16(out + p, 0x001d); p += 2; put16(out + p, 32); p += 2;
        memcpy(out + p, pub, 32); p += 32;
        put16(out + p, 0x0017); p += 2; put16(out + p, 65); p += 2;
        memcpy(out + p, o->pub_p256, 65); p += 65;
    } else {
        if (p + 38 > cap) { return 0; }
        put16(out + p, 38); p += 2; put16(out + p, 36); p += 2;
        put16(out + p, 0x001d); p += 2; put16(out + p, 32); p += 2;
        memcpy(out + p, pub, 32); p += 32;
    }

    /* ДОБИВКА ДО ДЛИНЫ ПРИВЕТСТВИЯ КЛИЕНТА (RFC 7685).
       Зонд подтверждения ходит СВОИМ приветствием — чужое сюда не годится,
       закрытого ключа к чужому key_share у нас нет. Но своё приветствие
       вчетверо короче браузерного, и на этом ломается переносимость: план,
       чьи куски помещаются в посылку на коротком приветствии зонда, на
       длинном приветствии браузера не помещается вовсе. В каталоге
       «подтверждено», у человека обхода нет (лаборатория 13.09.2026, седьмая
       находка).

       Поэтому длина выравнивается по приветствию, которое датапат СНЯЛ С
       КЛИЕНТА. Расширение padding выбрано не за отсутствием идей: это
       единственный штатный способ добрать длину, ничего не сообщив о себе
       (RFC 7685), и браузеры пользуются им ровно за этим же. Нули внутри
       значения не несут.

       Добивается длина САМОГО СООБЩЕНИЯ: заголовка записи у QUIC нет вовсе,
       и считать его в общем ядре значило бы зашить сюда чужой транспорт.
       Вызывающий, у которого записи есть, вычитает их сам.
       Четыре байта — заголовок самого расширения; если до цели меньше,
       добивать нечем и незачем, разница в четыре байта ни на какой предел
       отправки не влияет. */
    if (want_wire > 0) {
        size_t have = p;
        if (want_wire > have + 4 && want_wire - have - 4 <= 0xFFFF &&
            p + 4 + (want_wire - have - 4) <= cap) {
            size_t pad = want_wire - have - 4;
            put16(out + p, 0x0015); p += 2;
            put16(out + p, (uint16_t)pad); p += 2;
            memset(out + p, 0, pad); p += pad;
        }
    }

    put16(out + ext_at, (uint16_t)(p - ext_at - 2));
    size_t body = p - len_at - 3;
    out[len_at] = (uint8_t)(body >> 16);
    out[len_at + 1] = (uint8_t)(body >> 8);
    out[len_at + 2] = (uint8_t)body;
    return p;
}

/* --- ключевое расписание -------------------------------------------------- */

int d2k_t13_derive_secret(const uint8_t secret[32], const char *label,
                          const uint8_t *msgs, size_t n, uint8_t out[32]) {
    uint8_t th[32];
    d2k_sha256(msgs, n, th);
    return d2k_hkdf_expand_label_ctx(secret, label, th, 32, out, 32);
}

int d2k_t13_schedule_hs(const uint8_t shared[32], const uint8_t *tr, size_t tr_len,
                        uint8_t c_hs[32], uint8_t s_hs[32], uint8_t hs_out[32]) {
    return d2k_t13_schedule_hs_ikm(shared, 32, tr, tr_len, c_hs, s_hs, hs_out);
}

/* Общий секрет любой длины: у гибрида X25519MLKEM768 он 64 байта
   (секрет ML-KEM, затем X25519). */
int d2k_t13_schedule_hs_ikm(const uint8_t *shared, size_t shared_len,
                            const uint8_t *tr, size_t tr_len,
                            uint8_t c_hs[32], uint8_t s_hs[32], uint8_t hs_out[32]) {
    uint8_t zero[32], early[32], derived[32], hs[32];
    memset(zero, 0, sizeof zero);
    d2k_hkdf_extract(zero, 32, zero, 32, early);
    if (d2k_t13_derive_secret(early, "derived", NULL, 0, derived) != 0) { return -1; }
    d2k_hkdf_extract(derived, 32, shared, shared_len, hs);
    if (d2k_t13_derive_secret(hs, "c hs traffic", tr, tr_len, c_hs) != 0 ||
        d2k_t13_derive_secret(hs, "s hs traffic", tr, tr_len, s_hs) != 0) {
        return -1;
    }
    if (hs_out) { memcpy(hs_out, hs, 32); }
    return 0;
}

int d2k_t13_schedule_ap(const uint8_t hs[32], const uint8_t *tr, size_t tr_len,
                        uint8_t c_ap[32], uint8_t s_ap[32]) {
    uint8_t zero[32], derived[32], master[32];
    memset(zero, 0, sizeof zero);
    if (d2k_t13_derive_secret(hs, "derived", NULL, 0, derived) != 0) { return -1; }
    d2k_hkdf_extract(derived, 32, zero, 32, master);
    if (d2k_t13_derive_secret(master, "c ap traffic", tr, tr_len, c_ap) != 0 ||
        d2k_t13_derive_secret(master, "s ap traffic", tr, tr_len, s_ap) != 0) {
        return -1;
    }
    return 0;
}

int d2k_t13_finished_mac(const uint8_t secret[32], const uint8_t *tr, size_t tr_len,
                         uint8_t out[32]) {
    uint8_t fin_key[32], th[32];
    if (d2k_hkdf_expand_label(secret, "finished", fin_key, 32) != 0) { return -1; }
    d2k_sha256(tr, tr_len, th);
    d2k_hmac_sha256(fin_key, 32, th, 32, out);
    return 0;
}

/* --- разбор ServerHello ---------------------------------------------------- */

unsigned d2k_t13_sh_version(const uint8_t *sh, size_t sh_len) {
    size_t q = 4 + 2 + 32;
    if (!sh || q + 1 > sh_len) { return 0; }
    unsigned legacy = get16(sh + 4);
    q += 1 + sh[q];
    if (q + 3 > sh_len) { return 0; }
    q += 3;                                        /* шифр и сжатие */
    if (q + 2 > sh_len) { return legacy; }         /* без расширений — 1.2 */
    size_t end = q + 2 + get16(sh + q);
    q += 2;
    if (end > sh_len) { end = sh_len; }
    while (q + 4 <= end) {
        uint16_t et = get16(sh + q), el = get16(sh + q + 2);
        q += 4;
        if (q + el > end) { break; }
        if (et == 0x002b && el == 2) { return get16(sh + q); }
        q += el;
    }
    return legacy;
}

int d2k_t13_sh_parse(const uint8_t *sh, size_t sh_len, const uint8_t **peer_key,
                     char *err, size_t errcap) {
    if (!sh || !peer_key) { return -1; }
    *peer_key = NULL;
    /* Из ServerHello нужен ровно один байт смысла — общий ключ. Разбираем
       ровно до него, не притворяясь полным разбором. */
    size_t q = 4 + 2 + 32;                         /* тип+длина, версия, random */
    if (q + 1 > sh_len) { goto trunc; }
    q += 1 + sh[q];                                /* legacy_session_id_echo */
    if (q + 3 > sh_len) { goto trunc; }
    uint16_t suite = get16(sh + q); q += 2;
    q += 1;                                        /* compression */
    if (suite != 0x1301) {
        if (err && errcap) {
            snprintf(err, errcap,
                     "сервер выбрал шифр 0x%04x, а поддержан только 0x1301",
                     (unsigned)suite);
        }
        return -1;
    }
    if (q + 2 > sh_len) {
        if (err && errcap) { snprintf(err, errcap, "ServerHello без расширений"); }
        return -1;
    }
    size_t ext_end = q + 2 + get16(sh + q);
    q += 2;
    if (ext_end > sh_len) { ext_end = sh_len; }

    while (q + 4 <= ext_end) {
        uint16_t et = get16(sh + q), el = get16(sh + q + 2);
        q += 4;
        if (q + el > ext_end) { break; }
        if (et == 0x0033 && el >= 36 && get16(sh + q) == 0x001d && get16(sh + q + 2) == 32) {
            *peer_key = sh + q + 4;
        }
        q += el;
    }
    if (!*peer_key) {
        if (err && errcap) {
            snprintf(err, errcap, "сервер не прислал ключ X25519 — TLS 1.3 не согласован");
        }
        return -1;
    }
    return 0;
trunc:
    if (err && errcap) { snprintf(err, errcap, "ServerHello обрезан"); }
    return -1;
}

/* key_share сервера любой группы. HelloRetryRequest узнаётся по
   особому Random (RFC 8446 §4.1.3) и отвергается отдельной причиной. */
int d2k_t13_sh_share(const uint8_t *sh, size_t sh_len, uint16_t *group, uint16_t *suite_out,
                     const uint8_t **key, size_t *key_len, char *err, size_t errcap) {
    static const uint8_t hrr[32] = {
        0xCF,0x21,0xAD,0x74,0xE5,0x9A,0x61,0x11,0xBE,0x1D,0x8C,0x02,0x1E,0x65,0xB8,0x91,
        0xC2,0xA2,0x11,0x16,0x7A,0xBB,0x8C,0x5E,0x07,0x9E,0x09,0xE2,0xC8,0xA8,0x33,0x9C};
    if (!sh || !group || !key || !key_len) { return -1; }
    *key = NULL; *key_len = 0; *group = 0;
    if (sh_len < 4 + 2 + 32) { goto trunc; }
    if (memcmp(sh + 6, hrr, 32) == 0) {
        if (err && errcap) { snprintf(err, errcap, "HelloRetryRequest: сервер просит другую группу ключей"); }
        return -1;
    }
    size_t q = 4 + 2 + 32;
    if (q + 1 > sh_len) { goto trunc; }
    q += 1 + sh[q];
    if (q + 3 > sh_len) { goto trunc; }
    uint16_t suite = get16(sh + q); q += 3;
    if (suite < 0x1301 || suite > 0x1303) {
        if (err && errcap) {
            snprintf(err, errcap, "сервер выбрал шифр 0x%04x, поддержаны 0x1301-0x1303", (unsigned)suite);
        }
        return -1;
    }
    if (suite_out) { *suite_out = suite; }
    if (q + 2 > sh_len) { goto trunc; }
    size_t ext_end = q + 2 + get16(sh + q);
    q += 2;
    if (ext_end > sh_len) { goto trunc; }
    while (q + 4 <= ext_end) {
        uint16_t et = get16(sh + q), el = get16(sh + q + 2);
        q += 4;
        if (q + el > ext_end) { goto trunc; }
        if (et == 0x0033 && el >= 4 && (size_t)get16(sh + q + 2) + 4 == el) {
            *group = get16(sh + q);
            *key = sh + q + 4;
            *key_len = get16(sh + q + 2);
        }
        q += el;
    }
    if (!*key) {
        if (err && errcap) { snprintf(err, errcap, "сервер не прислал key_share — TLS 1.3 не согласован"); }
        return -1;
    }
    return 0;
trunc:
    if (err && errcap) { snprintf(err, errcap, "ServerHello обрезан"); }
    return -1;
}

/* --- ход по флайту --------------------------------------------------------- */

int d2k_t13_flight_next(const uint8_t *buf, size_t len, size_t *off,
                        uint8_t *type, const uint8_t **body, size_t *blen) {
    if (!buf || !off || *off + 4 > len) { return 0; }
    size_t o = *off;
    size_t n = (size_t)buf[o + 1] << 16 | (size_t)buf[o + 2] << 8 | buf[o + 3];
    if (o + 4 + n > len) { return 0; }   /* хвост обрезан — следующего нет */
    if (type) { *type = buf[o]; }
    if (body) { *body = buf + o + 4; }
    if (blen) { *blen = n; }
    *off = o + 4 + n;
    return 1;
}

static int ech_host_ok(const uint8_t *p, size_t n) {
    if (!n || n > 253 || p[0] == '.' || p[n - 1] == '.') return 0;
    size_t label = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned c = p[i];
        if (c == '.') {
            if (!label || label > 63 || p[i - 1] == '-') return 0;
            label = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-')) return 0;
            if (!label && c == '-') return 0;
            label++;
        }
    }
    return label && label <= 63 && p[n - 1] != '-';
}

int d2k_ech_config_parse(const uint8_t *list, size_t len, d2k_ech_config *out) {
    if (!list || !out || len < 2 || get16(list) != len - 2) return -1;
    d2k_ech_config selected;
    memset(&selected, 0, sizeof selected);
    size_t at = 2;
    int have = 0;
    while (at < len) {
        if (len - at < 4) return -1;
        size_t end = at + 4 + get16(list + at + 2);
        if (end > len) return -1;
        if (get16(list + at) != 0xfe0d) { at = end; continue; }
        size_t p = at + 4;
        if (end - p < 5) return -1;
        uint8_t id = list[p++];
        unsigned kem = get16(list + p); p += 2;
        size_t key_len = get16(list + p); p += 2;
        if (key_len > end - p) return -1;
        const uint8_t *key = list + p; p += key_len;
        if (end - p < 2) return -1;
        size_t suites = get16(list + p); p += 2;
        if (!suites || suites % 4 || suites > end - p) return -1;
        int suite_ok = 0;
        for (size_t q = p; q < p + suites; q += 4)
            if (get16(list + q) == 1 && get16(list + q + 2) == 1) suite_ok = 1;
        p += suites;
        if (end - p < 2) return -1;
        uint8_t max_name = list[p++];
        size_t name_len = list[p++];
        if (name_len > end - p || !ech_host_ok(list + p, name_len)) return -1;
        const uint8_t *name = list + p; p += name_len;
        if (end - p < 2) return -1;
        size_t extensions = get16(list + p); p += 2;
        if (extensions != end - p) return -1;
        int mandatory_unknown = 0;
        while (p < end) {
            if (end - p < 4) return -1;
            unsigned kind = get16(list + p);
            size_t n = get16(list + p + 2); p += 4;
            if (n > end - p) return -1;
            if (kind & 0x8000) mandatory_unknown = 1;
            p += n;
        }
        if (!have && kem == 0x20 && key_len == 32 && suite_ok &&
            !mandatory_unknown && end - at <= sizeof selected.wire) {
            selected.wire_len = end - at;
            memcpy(selected.wire, list + at, selected.wire_len);
            memcpy(selected.public_key, key, 32);
            memcpy(selected.public_name, name, name_len);
            selected.config_id = id;
            selected.maximum_name_length = max_name;
            have = 1;
        }
        at = end;
    }
    if (!have) return -1;
    *out = selected;
    return 0;
}

/* HPKE labels have their own suite domain separation, not TLS's tls13 prefix. */
static int hpke_extract(const uint8_t *salt, size_t salt_len,
    const uint8_t *suite, size_t suite_len, const char *label,
    const uint8_t *ikm, size_t ikm_len, uint8_t out[32]) {
    uint8_t b[768];
    size_t l = strlen(label), n = 7 + suite_len + l + ikm_len;
    if (n > sizeof b) return -1;
    memcpy(b, "HPKE-v1", 7); memcpy(b + 7, suite, suite_len);
    memcpy(b + 7 + suite_len, label, l);
    if (ikm_len) memcpy(b + 7 + suite_len + l, ikm, ikm_len);
    d2k_hkdf_extract(salt, salt_len, b, n, out);
    return 0;
}

static int hpke_expand(const uint8_t prk[32], const uint8_t *suite, size_t suite_len,
    const char *label, const uint8_t *info, size_t info_len,
    uint8_t *out, size_t out_len) {
    uint8_t b[768], block[32];
    size_t l = strlen(label), n = 2 + 7 + suite_len + l + info_len;
    if (!out_len || out_len > 32 || n + 1 > sizeof b) return -1;
    put16(b, (uint16_t)out_len); memcpy(b + 2, "HPKE-v1", 7);
    memcpy(b + 9, suite, suite_len); memcpy(b + 9 + suite_len, label, l);
    if (info_len) memcpy(b + 9 + suite_len + l, info, info_len);
    b[n] = 1;
    d2k_hmac_sha256(prk, 32, b, n + 1, block);
    memcpy(out, block, out_len);
    return 0;
}

static int ech_hpke(const d2k_ech_config *c, const uint8_t priv[32],
    uint8_t enc[32], uint8_t key[16], uint8_t nonce[12]) {
    const uint8_t kem_suite[] = {'K','E','M',0,0x20};
    const uint8_t suite[] = {'H','P','K','E',0,0x20,0,1,0,1};
    uint8_t dh[32], context[64], eae[32], shared[32], info[520];
    uint8_t psk_hash[32], info_hash[32], schedule[65], secret[32];
    if (!c || c->wire_len > 512 || !c->wire_len ||
        d2k_x25519_base(enc, priv) || d2k_x25519(dh, priv, c->public_key)) return -1;
    memcpy(context, enc, 32); memcpy(context + 32, c->public_key, 32);
    memcpy(info, "tls ech", 7); info[7] = 0; memcpy(info + 8, c->wire, c->wire_len);
    if (hpke_extract(NULL, 0, kem_suite, sizeof kem_suite, "eae_prk", dh, 32, eae) ||
        hpke_expand(eae, kem_suite, sizeof kem_suite, "shared_secret", context, 64, shared, 32) ||
        hpke_extract(NULL, 0, suite, sizeof suite, "psk_id_hash", NULL, 0, psk_hash) ||
        hpke_extract(NULL, 0, suite, sizeof suite, "info_hash", info, c->wire_len + 8, info_hash) ||
        hpke_extract(shared, 32, suite, sizeof suite, "secret", NULL, 0, secret)) return -1;
    schedule[0] = 0; memcpy(schedule + 1, psk_hash, 32); memcpy(schedule + 33, info_hash, 32);
    int rc = hpke_expand(secret, suite, sizeof suite, "key", schedule, 65, key, 16) ||
             hpke_expand(secret, suite, sizeof suite, "base_nonce", schedule, 65, nonce, 12);
    memset(dh, 0, sizeof dh); memset(eae, 0, sizeof eae);
    memset(shared, 0, sizeof shared); memset(secret, 0, sizeof secret);
    return rc ? -1 : 0;
}

size_t d2k_t13_ech_build(const d2k_t13_ch_opts *o, const d2k_ech_config *c,
    const uint8_t priv[32], const uint8_t outer_random[32],
    uint8_t *outer, size_t cap, uint8_t *inner, size_t inner_cap, size_t *inner_len) {
    if (!o || !c || !priv || !outer_random || !outer || !inner || !inner_len ||
        !o->sni || !ech_host_ok((const uint8_t *)o->sni, strlen(o->sni)) ||
        o->extra_len || o->session_id_len > 32 || o->pad_to > cap ||
        !c->public_name[0]) return 0;
    *inner_len = 0;
    uint8_t enc[32], key[16], nonce[12], encoded[1024], extension[1100];
    if (ech_hpke(c, priv, enc, key, nonce)) return 0;
    const uint8_t inner_ext[] = {0xfe,0x0d,0,1,1};
    d2k_t13_ch_opts opts = *o;
    opts.extra = inner_ext; opts.extra_len = sizeof inner_ext; opts.pad_to = 0;
    size_t n = d2k_t13_ch_build(&opts, inner, inner_cap);
    size_t sid = o->session_id_len;
    if (!n || n < 39 + sid || n - 4 - sid > sizeof encoded) return 0;
    /* Reconstructed inner transcript uses the outer's compatibility session ID. */
    if (sid) memcpy(inner + 39, outer_random, sid);
    memcpy(encoded, inner + 4, 35); encoded[34] = 0;
    memcpy(encoded + 35, inner + 39 + sid, n - 39 - sid);
    size_t plain_len = n - 4 - sid;
    size_t host_len = strlen(o->sni);
    if (c->maximum_name_length > host_len) plain_len += c->maximum_name_length - host_len;
    plain_len = (plain_len + 31) & ~(size_t)31;
    if (plain_len + 16 + 46 > sizeof extension || plain_len > sizeof encoded) return 0;
    memset(encoded + n - 4 - sid, 0, plain_len - (n - 4 - sid));
    put16(extension, 0xfe0d); put16(extension + 2, (uint16_t)(42 + plain_len + 16));
    extension[4] = 0; put16(extension + 5, 1); put16(extension + 7, 1);
    extension[9] = c->config_id; put16(extension + 10, 32);
    memcpy(extension + 12, enc, 32); put16(extension + 44, (uint16_t)(plain_len + 16));
    memset(extension + 46, 0, plain_len + 16);
    opts = *o; opts.sni = c->public_name; opts.random = outer_random;
    opts.extra = extension; opts.extra_len = 46 + plain_len + 16;
    size_t outer_len = d2k_t13_ch_build(&opts, outer, cap);
    if (!outer_len) return 0;
    /* Locate the extension rather than assuming ordering in the TLS builder. */
    size_t p = 39 + sid;
    if (p + 2 > outer_len) return 0;
    p += 2 + get16(outer + p);
    if (p >= outer_len) return 0;
    p += 1 + outer[p];
    if (p + 2 > outer_len) return 0;
    p += 2;
    while (p + 4 <= outer_len) {
        size_t elen = get16(outer + p + 2);
        if (elen > outer_len - p - 4) return 0;
        if (get16(outer + p) == 0xfe0d) {
            if (elen != 42 + plain_len + 16) return 0;
            uint8_t tag[16], ciphertext[1024];
            int rc = d2k_aes128_gcm_encrypt(key, nonce, outer + 4, outer_len - 4,
                encoded, plain_len, ciphertext, tag);
            memset(key, 0, sizeof key);
            if (rc) return 0;
            memcpy(outer + p + 46, ciphertext, plain_len);
            memcpy(outer + p + 46 + plain_len, tag, 16);
            *inner_len = n;
            return outer_len;
        }
        p += 4 + elen;
    }
    return 0;
}

int d2k_t13_ech_accepted(const uint8_t *inner, size_t n,
                         const uint8_t *sh, size_t sn) {
    if (!inner || !sh || n < 38 || n > 4096 || sn < 38 || sn > 4096 ||
        inner[0] != 1 || sh[0] != 2) return 0;
    const uint8_t *peer = NULL;
    char err[80];
    if (d2k_t13_sh_parse(sh, sn, &peer, err, sizeof err)) return 0;
    uint8_t tr[8192], hash[32], secret[32], expected[8];
    memcpy(tr, inner, n); memcpy(tr + n, sh, sn); memset(tr + n + 30, 0, 8);
    d2k_sha256(tr, n + sn, hash);
    d2k_hkdf_extract(NULL, 0, inner + 6, 32, secret);
    if (d2k_hkdf_expand_label_ctx(secret, "ech accept confirmation", hash, 32,
                                 expected, 8)) return 0;
    unsigned diff = 0;
    for (size_t i = 0; i < 8; i++) diff |= expected[i] ^ sh[30 + i];
    memset(secret, 0, sizeof secret);
    return diff == 0;
}
