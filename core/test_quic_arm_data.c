/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

/* test_quic_arm_data.c — честный замер плеча QUIC (задача 39).
 *
 * 1. Ответ плечу засчитывается ТОЛЬКО привязанный к нашему Initial: Retry
 *    (даже с верным тегом), Version Negotiation, Initial на ключах приманки
 *    и Initial не нашему SCID — не успех. Настоящие сокеты на 127.0.0.1.
 * 2. Прошедшее фильтр плечо засчитывается, только если после рукопожатия
 *    прошло не меньше D2K_QUIC_ARM_DATA_BYTES данных: обрыв на 6 КБ — не
 *    прошло, ответ, кончившийся до порога, — «не измерено», не успех.
 * 3. Каждая попытка (повтор фильтра, плечо, этап данных) — на своём местном
 *    порту; уже выданный порт за окно остаточной блокировки не повторяется.
 *
 * -DHEAD_API собирает только то, что компилируется против кода до задачи 39
 * (для доказательства RED): там фильтр засчитывал Retry/VN, а лестница —
 * плечо без данных. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "d2k_quic.h"
#include "d2k_quichello.h"
#include "d2k_quicprobe.h"
#include "d2k_quic_arms.h"
#include "d2k_quicwire.h"
#include "d2k_quicsnap.h"
#include "test_quic_pq.h"
#ifndef HEAD_API
#include "d2k_meas.h"
#endif

static int fails;
#define CHECK(x, what) do { if (!(x)) { printf("FAIL %s (line %d)\n", what, __LINE__); fails++; } \
                            else { printf("ok   %s\n", what); } } while (0)

#define TARGET "arm.example"

/* --- стенд: UDP-сервер с режимами ответа ------------------------------- */

enum { M_SILENT, M_BOUND, M_RETRY, M_RETRY_BADTAG, M_RETRY_FOREIGN, M_RETRY_NOTOKEN, M_RETRY_NOSCID,
       M_RETRY_SCID_IS_DCID, M_RETRY_BIG, M_VN, M_FAKE_KEYS, M_WRONG_CID, M_HELLO_ONLY,
       M_ONE_HELLO, M_TOGETHER, M_SNAP_RETRY, M_SNAP_OTHER, M_SNAP_CANCEL };

#define MAX_SEEN 256
static volatile int g_mode;
static volatile sig_atomic_t snap_cancel;
static int g_fd = -1;
static uint16_t g_seen_port[MAX_SEEN];
static size_t g_seen_token[MAX_SEEN]; /* длина токена Initial (после Retry) */
static size_t g_seen_len[MAX_SEEN];
static size_t g_seen_packet_len[MAX_SEEN];
static int g_seen_zero_tail[MAX_SEEN];
/* SCID и номер пакета Initial — для проверки неизменности после Retry
   (RFC 9000 §17.2.5.2–3). */
static uint8_t g_seen_scid[MAX_SEEN][20];
static size_t g_seen_scid_len[MAX_SEEN];
static int g_seen_pn_ok[MAX_SEEN];
static uint64_t g_seen_pn[MAX_SEEN];
static int g_seen_ours[MAX_SEEN];
static int g_seen_split[MAX_SEEN]; /* первый кадр CRYPTO с ненулевым смещением */
static volatile int g_seen_n;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

/* Initial сервера: ключи — из key_dcid (серверная сторона), заголовок
   адресован to_dcid. Тело — ACK и PADDING. */
static size_t server_initial(const uint8_t *key_dcid, size_t key_len,
                             const uint8_t *to_dcid, size_t to_len,
                             uint8_t *out, size_t cap) {
    uint8_t secret[32];
    d2k_qw_keys k;
    if (d2k_qw_initial_secret(D2K_QW_V1, key_dcid, key_len, D2K_QW_SERVER, secret) != 0 ||
        d2k_qw_keys_from_secret(D2K_QW_V1, secret, &k) != 0) return 0;
    uint8_t body[40] = {0x02, 0x00, 0x00, 0x00, 0x00}; /* ACK 0, далее PADDING */
    if (g_mode == M_HELLO_ONLY || g_mode == M_ONE_HELLO || g_mode == M_TOGETHER ||
        g_mode == M_SNAP_RETRY || g_mode == M_SNAP_OTHER) {
        /* CRYPTO offset 0, начало ServerHello. Сервер не отправляет HTTP. */
        const uint8_t start[] = {6, 0, 4, 2, 0, 0, 80};
        memcpy(body, start, sizeof start);
    }
    static const uint8_t scid[8] = {0x5e, 0x5e, 0x5e, 0x5e, 0x5e, 0x5e, 0x5e, 0x5e};
    uint8_t hdr[64];
    size_t hl = d2k_qw_long_hdr(hdr, sizeof hdr, D2K_QW_V1, D2K_QW_LT_INITIAL,
                                to_dcid, to_len, scid, sizeof scid, 1, sizeof body);
    if (!hl) return 0;
    return d2k_qw_seal(&k, 1, hdr, hl, 0, 1, body, sizeof body, out, cap);
}

/* Смещение первого кадра CRYPTO в клиентском Initial (-1 — не Initial или
   не раскрылся). Хвост первым — признак разреза задачи 40. */
static long first_crypto_off(const uint8_t *p, size_t n) {
    d2k_qw_hdr h;
    if (d2k_qw_hdr_parse(p, n, 0, &h) != 0 || !h.long_hdr || h.type != D2K_QW_LT_INITIAL) return -1;
    uint8_t sec[32], plain[2048];
    d2k_qw_keys k;
    size_t pl = 0;
    uint64_t pn = 0;
    if (d2k_qw_initial_secret(h.version, p + h.dcid_off, h.dcid_len, D2K_QW_CLIENT, sec) != 0 ||
        d2k_qw_keys_from_secret(h.version, sec, &k) != 0 ||
        h.packet_len > sizeof plain || d2k_qw_open(&k, &h, p, 0, plain, &pl, &pn) != 0) return -1;
    size_t i = 0;
    while (i < pl && (plain[i] == 0x00 || plain[i] == 0x01)) i++;
    if (i >= pl || plain[i] != 0x06) return -1;
    uint64_t off = 0;
    size_t w = 0;
    if (d2k_qw_varint_read(plain + i + 1, pl - i - 1, &off, &w) != 0) return -1;
    return (long)off;
}

static void *stand_run(void *arg) {
    (void)arg;
    struct sockaddr_in pending[D2K_QUIC_REPEATS];
    uint8_t replies[D2K_QUIC_REPEATS][128];
    size_t sizes[D2K_QUIC_REPEATS];
    int arrived=0;
    for (;;) {
        uint8_t buf[2048];
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(g_fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) return NULL;
        char sni[256] = {0};
        int ours = d2k_quic_sni(buf, (size_t)n, sni, sizeof sni) == 0 && strcmp(sni, TARGET) == 0;
        pthread_mutex_lock(&g_mu);
        if (g_seen_n < MAX_SEEN) {
            g_seen_port[g_seen_n] = ntohs(from.sin_port);
            g_seen_len[g_seen_n] = (size_t)n;
            g_seen_ours[g_seen_n] = ours;
            g_seen_token[g_seen_n] = 0;
            g_seen_split[g_seen_n] = first_crypto_off(buf, (size_t)n) > 0;
            {
                d2k_qw_hdr th;
                if (d2k_qw_hdr_parse(buf, (size_t)n, 0, &th) == 0 && th.long_hdr &&
                    th.type == D2K_QW_LT_INITIAL) {
                    g_seen_token[g_seen_n] = th.token_len;g_seen_packet_len[g_seen_n]=th.packet_len;
                    g_seen_zero_tail[g_seen_n]=1;
                    for(size_t k=th.packet_len;k<(size_t)n;k++)if(buf[k])g_seen_zero_tail[g_seen_n]=0;
                    g_seen_scid_len[g_seen_n] = th.scid_len <= sizeof g_seen_scid[0] ? th.scid_len : 0;
                    if (g_seen_scid_len[g_seen_n])
                        memcpy(g_seen_scid[g_seen_n], buf + th.scid_off, g_seen_scid_len[g_seen_n]);
                    {
                        uint8_t sec[32], plain[2048];
                        d2k_qw_keys keys;
                        size_t pl = 0;
                        uint64_t pn = 0;
                        if (d2k_qw_initial_secret(th.version, buf + th.dcid_off, th.dcid_len,
                                                  D2K_QW_CLIENT, sec) == 0 &&
                            d2k_qw_keys_from_secret(th.version, sec, &keys) == 0 &&
                            th.packet_len <= sizeof plain &&
                            d2k_qw_open(&keys, &th, buf, 0, plain, &pl, &pn) == 0) {
                            g_seen_pn_ok[g_seen_n] = 1;
                            g_seen_pn[g_seen_n] = pn;
                        } else {
                            g_seen_pn_ok[g_seen_n] = 0;
                        }
                    }
                }
            }
            g_seen_n++;
        }
        pthread_mutex_unlock(&g_mu);
        d2k_qw_hdr h;
        if (d2k_qw_hdr_parse(buf, (size_t)n, 0, &h) != 0 || !h.long_hdr ||
            h.type != D2K_QW_LT_INITIAL) continue;
        const uint8_t *dcid = buf + h.dcid_off, *scid = buf + h.scid_off;
        uint8_t out[1500];
        size_t ol = 0;
        static const uint8_t other[8] = {9, 9, 9, 9, 9, 9, 9, 9};
        switch (g_mode) {
        case M_TOGETHER: {
            if(first_crypto_off(buf,(size_t)n)!=0)break;
            int i=0;
            while(i<arrived && pending[i].sin_port!=from.sin_port)i++;
            if(i<arrived)break;
            pending[i]=from;
            sizes[i]=server_initial(dcid,h.dcid_len,scid,h.scid_len,replies[i],sizeof replies[i]);
            if(++arrived==D2K_QUIC_REPEATS) {
                /* A sequential implementation has already closed the first
                   two sockets by the time this barrier releases. */
                for(int j=arrived-1;j>=0;j--)
                    (void)sendto(g_fd,replies[j],sizes[j],0,(struct sockaddr *)&pending[j],fl);
                arrived=0;
            }
            break;
        }
        case M_SNAP_RETRY:
            if(first_crypto_off(buf,(size_t)n)!=0)break;
            if(!h.token_len) {
                uint8_t id[8]={3,2,1};
                memcpy(id+3,&from.sin_port,2);
                ol=d2k_qw_retry_build(out,sizeof out,D2K_QW_V1,dcid,h.dcid_len,scid,h.scid_len,
                                      id,sizeof id,id+3,2);
            } else if(h.token_len==2 && !memcmp(buf+h.token_off,&from.sin_port,2) &&
                      h.dcid_len==8 && !memcmp(dcid+3,&from.sin_port,2))
                ol=server_initial(dcid,h.dcid_len,scid,h.scid_len,out,sizeof out);
            break;
        case M_SNAP_OTHER:
            ol=server_initial(dcid,h.dcid_len,other,sizeof other,out,sizeof out);
            break;
        case M_SNAP_CANCEL:
            if(first_crypto_off(buf,(size_t)n)==0)__atomic_store_n(&snap_cancel,1,__ATOMIC_RELAXED);
            break;
        case M_ONE_HELLO:
            /* A previous 3/3 series can still have its trailing datagram
               waiting on the stand when the first new packet arrives. */
            if (first_crypto_off(buf, (size_t)n) != 0) break;
            /* fall through */
        case M_HELLO_ONLY:
            ol = server_initial(dcid, h.dcid_len, scid, h.scid_len, out, sizeof out);
            if (g_mode == M_ONE_HELLO) g_mode = M_SILENT;
            break;
        case M_BOUND:
            if (ours) ol = server_initial(dcid, h.dcid_len, scid, h.scid_len, out, sizeof out);
            break;
        case M_RETRY_NOTOKEN:
        case M_RETRY_NOSCID:
        case M_RETRY_SCID_IS_DCID:
            /* Верный тег, наш SCID, но пустой токен / пустой SCID / SCID,
               равный DCID нашего Initial — RFC 9000 §17.2.5.2: отбросить. */
            if (ours && h.token_len == 0) {
                const uint8_t *rs = g_mode == M_RETRY_SCID_IS_DCID ? dcid : other;
                size_t rsl = g_mode == M_RETRY_NOSCID ? 0
                           : g_mode == M_RETRY_SCID_IS_DCID ? h.dcid_len : sizeof other;
                size_t tl = g_mode == M_RETRY_NOTOKEN ? 0 : 3;
                ol = d2k_qw_retry_build(out, sizeof out, D2K_QW_V1, dcid, h.dcid_len,
                                        scid, h.scid_len, rs, rsl, (const uint8_t *)"tok", tl);
            }
            break;
        case M_RETRY:
        case M_RETRY_BADTAG:
        case M_RETRY_FOREIGN:
            /* Retry нашему SCID с верным тегом от нашего DCID (M_RETRY);
               с испорченным тегом; адресованный чужому CID. Отвечаем только
               на Initial без токена: Initial после Retry стенд принимает
               молча (повторный Retry клиент обязан отвергнуть). */
            if (ours && h.token_len == 0) {
                int foreign = g_mode == M_RETRY_FOREIGN;
                ol = d2k_qw_retry_build(out, sizeof out, D2K_QW_V1, dcid, h.dcid_len,
                                        foreign ? other : scid, foreign ? sizeof other : h.scid_len,
                                        other, sizeof other, (const uint8_t *)"tok", 3);
                if (ol && g_mode == M_RETRY_BADTAG) out[ol - 1] ^= 0x01;
            }
            break;
        case M_RETRY_BIG: {
            /* Retry как у Cloudflare (поле 14.12.2026, WARP): свой SCID 20
               байт, токен 45. Заголовок Initial с токеном длиннее 64 байт —
               прежний буфер первого прохода его не вмещал, и Initial после
               Retry не уходил вовсе («заголовок не собрался»). */
            if (ours && h.token_len == 0) {
                static const uint8_t rs[20] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20};
                uint8_t tok[45];
                for (size_t i = 0; i < sizeof tok; i++) tok[i] = (uint8_t)(0x40 + i);
                ol = d2k_qw_retry_build(out, sizeof out, D2K_QW_V1, dcid, h.dcid_len,
                                        scid, h.scid_len, rs, sizeof rs, tok, sizeof tok);
            }
            break;
        }
        case M_VN:
            if (ours) {
                size_t o = 0;
                out[o++] = 0x80; out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 0;
                out[o++] = (uint8_t)h.scid_len; memcpy(out + o, scid, h.scid_len); o += h.scid_len;
                out[o++] = (uint8_t)h.dcid_len; memcpy(out + o, dcid, h.dcid_len); o += h.dcid_len;
                out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 1;
                ol = o;
            }
            break;
        case M_FAKE_KEYS:
            /* Сервер отвечает ПРИМАНКЕ (не нашему Initial): её ключи, её CID. */
            if (!ours) ol = server_initial(dcid, h.dcid_len, scid, h.scid_len, out, sizeof out);
            break;
        case M_WRONG_CID:
            /* Наши ключи, но адресован не нашему SCID. */
            if (ours) ol = server_initial(dcid, h.dcid_len, other, sizeof other, out, sizeof out);
            break;
        default:
            break;
        }
        if (ol) (void)sendto(g_fd, out, ol, 0, (struct sockaddr *)&from, fl);
    }
}

static uint16_t stand_start(void) {
    g_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7f000001);
    if (g_fd < 0 || bind(g_fd, (struct sockaddr *)&a, sizeof a) != 0) return 0;
    socklen_t al = sizeof a;
    if (getsockname(g_fd, (struct sockaddr *)&a, &al) != 0) return 0;
    pthread_t t;
    if (pthread_create(&t, NULL, stand_run, NULL) != 0) return 0;
    pthread_detach(t);
    return ntohs(a.sin_port);
}

static void seen_reset(void) {
    pthread_mutex_lock(&g_mu);
    g_seen_n = 0;
    pthread_mutex_unlock(&g_mu);
}

static d2k_quic_arm_question quic5_question(void) {
    d2k_quic_arm_question q;
    memset(&q, 0, sizeof q);
    q.label = "фальшивка quic5";
    q.addr = "127.0.0.1";
    q.blob = d2k_quic_original_blob(0, &q.blob_len, NULL);
    q.copies = 2;
    return q;
}

/* --- 1. только привязанный к нашему Initial ответ -------------------------- */

static void test_bound_replies_only(uint16_t port) {
    static const struct { int mode; int want; const char *what; } cases[] = {
        {M_BOUND, 3, "привязанный Initial: плечо проходит фильтр 3/3 (стенд исправен)"},
        {M_RETRY, 3, "Retry нашему SCID с верным тегом от нашего DCID проходит фильтр"},
        {M_RETRY_BADTAG, 0, "Retry с неверным тегом не проходит фильтр"},
        {M_RETRY_FOREIGN, 0, "Retry чужому CID не проходит фильтр"},
        {M_RETRY_NOTOKEN, 0, "Retry с пустым токеном не проходит фильтр (RFC 9000 §17.2.5.2)"},
        {M_RETRY_NOSCID, 0, "Retry с пустым SCID не проходит фильтр"},
        {M_RETRY_SCID_IS_DCID, 0, "Retry, чей SCID равен DCID нашего Initial, не проходит фильтр"},
        {M_VN, 0, "Version Negotiation не делает плечо успешным"},
        {M_FAKE_KEYS, 0, "ответ на приманку (её ключи и CID) не засчитывается"},
        {M_WRONG_CID, 0, "Initial на наших ключах, но не нашему SCID, не засчитывается"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        g_mode = cases[i].mode;
        d2k_quic_arm_question q = quic5_question();
        int sent = 0;
        d2k_tally t = d2k_quic_ask_arm_hook(&q, TARGET, port, 150, 0, &sent);
        if (t.pass != cases[i].want) printf("     pass=%d sent=%d\n", t.pass, sent);
        CHECK(sent == 3 && t.pass == cases[i].want, cases[i].what);
    }
}

/* --- 2. лестница: плечо, прошедшее фильтр, без данных — не плечо ---------- */

static void test_ladder_handshake_without_data(uint16_t port) {
    /* Стенд отвечает привязанным Initial и на фильтр, и на первый Initial
       этапа данных, но рукопожатия не ведёт: прежде это было плечо 3/3. */
    g_mode = M_BOUND;
    uint8_t trig[1500];
    size_t tl = 0;
    if (d2k_quic_probe_initial(TARGET, trig, sizeof trig, &tl) != 0) {
        CHECK(0, "триггер собран");
        return;
    }
    static const char pool[1][D2K_QUIC_ADDR_LEN] = {"127.0.0.1"};
    d2k_quic_arm_context c;
    memset(&c, 0, sizeof c);
    c.pool = pool; c.n_pool = 1; c.marked = 1;
    d2k_hello trigger = {trig, tl, NULL, 0, 0, 0}, control = {NULL, 0, NULL, 0, 0, 0};
    d2k_quic_arm r = d2k_quic_original_measure(&c, port, trigger, control, 100, 0);
    int filter_passes = 0;
    for (size_t i = 0; i < r.n_trace; i++) {
        if (r.trace[i].answered == D2K_QUIC_REPEATS) filter_passes++;
    }
    CHECK(filter_passes > 0, "фильтр плеч проходит (сервер отвечает на наш Initial)");
    CHECK(r.kind != D2K_QA_COPIES && r.kind != D2K_QA_TTL && r.kind != D2K_QA_BLOB,
          "ответ на Initial без рукопожатия и данных не делает плечо найденным");
#ifndef HEAD_API
    int no_hs = 0, other = 0;
    for (size_t i = 0; i < r.n_trace; i++) {
        if (r.trace[i].data == D2K_QAD_NO_HANDSHAKE) no_hs++;
        else if (r.trace[i].data != 0) other++;
    }
    CHECK(no_hs > 0 && other == 0,
          "прошедшее фильтр плечо доведено до этапа данных: рукопожатия нет");
#endif
}

#ifndef HEAD_API
/* --- 2б. судья и лестница с подменённым этапом данных -------------------- */

static void test_judge(void) {
    d2k_qw_ranges r;
    /* Полный короткий ответ: FIN, все байты 0..3000 — прошло. */
    d2k_qw_ranges_reset(&r);
    d2k_qw_ranges_add(&r, 1000, 2000, 1);
    d2k_qw_ranges_add(&r, 0, 1000, 0);
    CHECK(d2k_qw_ranges_complete(&r) && d2k_qw_ranges_bytes(&r) == 3000, "FIN и все байты до него — ответ целиком");
    CHECK(d2k_quic_arm_data_judge(1, 200, d2k_qw_ranges_bytes(&r), d2k_qw_ranges_complete(&r)) == D2K_QAD_PASS,
          "полный короткий ответ (3 КБ) — прошло");
    /* Дыра перед FIN — не целиком, ниже порога — обрыв. */
    d2k_qw_ranges_reset(&r);
    d2k_qw_ranges_add(&r, 0, 1000, 0);
    d2k_qw_ranges_add(&r, 2000, 1000, 1);
    CHECK(!d2k_qw_ranges_complete(&r) && d2k_qw_ranges_bytes(&r) == 2000, "дыра перед FIN — ответ не целиком");
    CHECK(d2k_quic_arm_data_judge(1, 200, d2k_qw_ranges_bytes(&r), d2k_qw_ranges_complete(&r)) == D2K_QAD_CUT,
          "дыра перед FIN — не прошло");
    /* Поток встал на 6 КБ без FIN — обрыв. */
    d2k_qw_ranges_reset(&r);
    for (uint64_t off = 0; off < 6144; off += 1024) d2k_qw_ranges_add(&r, off, 1024, 0);
    d2k_qw_ranges_add(&r, 0, 1024, 0); /* повтор не считается дважды */
    CHECK(d2k_qw_ranges_bytes(&r) == 6144 && r.n == 1, "повтор кадра не раздувает счёт");
    CHECK(d2k_quic_arm_data_judge(1, 200, d2k_qw_ranges_bytes(&r), d2k_qw_ranges_complete(&r)) == D2K_QAD_CUT,
          "рукопожатие есть, поток встал на 6 КБ без FIN — не прошло");
    CHECK(d2k_quic_arm_data_judge(1, 200, D2K_QUIC_ARM_DATA_BYTES, 0) == D2K_QAD_PASS,
          "не меньше порога без FIN — прошло");
    CHECK(d2k_quic_arm_data_judge(1, 200, D2K_QUIC_ARM_DATA_BYTES - 1, 0) == D2K_QAD_CUT,
          "на байт меньше порога без FIN — обрыв");
    CHECK(d2k_quic_arm_data_judge(0, 200, 100000, 1) == D2K_QAD_NO_HANDSHAKE,
          "без рукопожатия данных не бывает");
    /* Пустой поток с FIN — не ответ; без HEADERS нет ответа — правило
       плеча совпадает с проверкой плана (verify.c ждёт код ответа). */
    d2k_qw_ranges_reset(&r);
    d2k_qw_ranges_add(&r, 0, 0, 1);
    CHECK(!d2k_qw_ranges_complete(&r), "пустой поток с FIN — не ответ целиком");
    CHECK(d2k_quic_arm_data_judge(1, 0, 3000, 1) == D2K_QAD_CUT,
          "полный поток без заголовков HTTP/3 — не прошло (как у проверки плана)");
    CHECK(d2k_quic_arm_data_judge(1, 0, D2K_QUIC_ARM_DATA_BYTES, 0) == D2K_QAD_CUT,
          "порог данных без заголовков — не прошло");
    CHECK(d2k_quic_arm_data_judge(1, 451, 3000, 1) == D2K_QAD_CUT,
          "HTTP 451 — отказ, не успех плеча");
    /* Задача 44: заголовки длиннее нашего буфера — не измеренный обрыв. */
    CHECK(d2k_quic_arm_data_judge_limited(1, 0, 70000, 0, 1) == D2K_QAD_NOT_RUN,
          "заголовки не поместились в наш буфер — этап не проведён, не CUT");
    CHECK(d2k_quic_arm_data_judge_limited(1, 0, 3000, 0, 0) == D2K_QAD_CUT,
          "без признака предела пустые заголовки по-прежнему обрыв");
    CHECK(d2k_quic_arm_data_judge_limited(1, 200, 40000, 0, 1) == D2K_QAD_PASS,
          "разобранные заголовки признак предела не отменяет");
    CHECK(d2k_quic_arm_data_judge_limited(0, 0, 0, 0, 1) == D2K_QAD_NO_HANDSHAKE,
          "без рукопожатия предел заголовков ничего не меняет");
    CHECK(D2K_QUIC_ARM_DATA_BYTES >= 16384 && D2K_QUIC_ARM_DATA_BYTES <= 32768,
          "порог в пределах 16–32 КБ");
}

static int g_calls, g_data_calls;
static d2k_quic_arm_data_verdict g_data_verdict;
static uint32_t g_spent;

static d2k_tally all_pass(const d2k_quic_arm_question *q, void *u, int *sent) {
    (void)q; (void)u;
    g_calls++;
    d2k_tally t = {0};
    t.marked = 1; t.pass = 3; *sent = 3;
    return t;
}

static d2k_quic_arm_data fixed_data(const d2k_quic_arm_question *q, void *u) {
    (void)q; (void)u;
    g_data_calls++;
    d2k_quic_arm_data d;
    memset(&d, 0, sizeof d);
    d.verdict = g_data_verdict;
    if (d.verdict == D2K_QAD_NO_HANDSHAKE) {
        strcpy(d.reason, "handshake deadline");
        strcpy(d.note, "client profile");
    } else if (d.verdict == D2K_QAD_NOT_RUN) {
        strcpy(d.reason, "TLS certificate_required (372)");
    }
    d.app_bytes = g_data_verdict == D2K_QAD_PASS ? 3000 :
                  g_data_verdict == D2K_QAD_CUT ? 6144 : 0;
    return d;
}

static void spent(void *u, uint32_t ms) { (void)u; g_spent += ms + 1; }

static void test_ladder_with_data_stage(void) {
    static const char pool[1][D2K_QUIC_ADDR_LEN] = {"127.0.0.1"};
    d2k_quic_arm_context c;
    memset(&c, 0, sizeof c);
    c.pool = pool; c.n_pool = 1; c.marked = 1;
    c.probe = all_pass; c.data = fixed_data; c.spent = spent;

    g_data_verdict = D2K_QAD_CUT; g_calls = g_data_calls = 0; g_spent = 0;
    d2k_quic_arm r = d2k_quic_original_arms(&c);
    CHECK(r.kind == D2K_QA_NOT_FOUND || r.kind == D2K_QA_FRAG,
          "все плечи 3/3, но поток оборван после 6 КБ — фальшивка не выбрана");
    CHECK(r.len == 0, "фальшивка оборванного плеча в план не попала");
    CHECK(g_data_calls > 0 && g_data_calls == g_calls - 1,
          "этап данных — у каждого прошедшего фильтр плеча, кроме контроля фрагментов");
    CHECK(g_spent >= (uint32_t)g_data_calls, "время этапа данных продлевает бюджет Run");
    int cut_steps = 0;
    for (size_t i = 0; i < r.n_trace; i++) cut_steps += r.trace[i].data == D2K_QAD_CUT;
    CHECK(cut_steps == g_data_calls, "трасса несёт исход этапа данных");

    g_data_verdict = D2K_QAD_NOT_RUN;
    r = d2k_quic_original_arms(&c);
    CHECK(r.n_trace && r.trace[0].not_measured == 3 && r.incomplete &&
          r.trace[0].data == D2K_QAD_NOT_RUN &&
          strstr(r.trace[0].data_note, "certificate_required"),
          "certificate refusal is unmeasured and keeps its reason");

    g_data_verdict = D2K_QAD_NO_HANDSHAKE;
    r = d2k_quic_original_arms(&c);
    CHECK(r.n_trace && r.trace[0].answered == 3 &&
          r.trace[0].data == D2K_QAD_NO_HANDSHAKE &&
          strstr(r.trace[0].data_note, "handshake deadline") &&
          strstr(r.trace[0].data_note, "client profile"),
          "QUIC: после 3/3 потеряна причина отказа рукопожатия");

    g_data_verdict = D2K_QAD_PASS; g_calls = g_data_calls = 0;
    r = d2k_quic_original_arms(&c);
    CHECK(r.kind == D2K_QA_COPIES && r.copies == 1 && !r.ttl &&
          r.len == 1200 && strcmp(r.blob_name, "quic5") == 0 &&
          g_calls == 1 && g_data_calls == 1,
          "первое плечо с прошедшим этапом данных завершает поиск");

    g_data_verdict = D2K_QAD_SERVER_HELLO;
    r = d2k_quic_original_arms(&c);
    CHECK(r.kind == D2K_QA_COPIES && r.n_trace && r.trace[0].data == D2K_QAD_SERVER_HELLO &&
          r.trace[0].data_bytes == 0,
          "ServerHello оставляет кандидата с явным уровнем доказательства");
    c.need_complete = 1;
    r = d2k_quic_original_arms(&c);
    CHECK(r.incomplete && !r.len, "ServerHello не подтверждает восстановление передачи");
    c.need_complete = 0;
    c.budget_pk = 25;
    r = d2k_quic_original_arms(&c);
    CHECK(r.incomplete && !r.len, "ServerHello не подтверждает бюджет передачи");
    c.budget_pk = 0;
    c.data = NULL;
    g_calls = g_data_calls = 0;
    r = d2k_quic_original_arms(&c);
    CHECK(r.kind == D2K_QA_COPIES && r.copies == 1 && r.len == 1200 &&
          !strcmp(r.blob_name, "quic5") && g_calls == 1 && !g_data_calls,
          "без этапа данных (только юнит-оракул) — остановка на первом ответе");
}

/* --- 3. свежая четвёрка -------------------------------------------------- */

static int all_distinct(const uint16_t *p, int n) {
    for (int i = 0; i < n; i++)
        for (int j = i + 1; j < n; j++)
            if (p[i] == p[j]) return 0;
    return 1;
}

static void test_fresh_ports(uint16_t port) {
    g_mode = M_SILENT;
    seen_reset();
    d2k_quic_arm_question q = quic5_question();
    int sent = 0;
    (void)d2k_quic_ask_arm_hook(&q, TARGET, port, 60, 0, &sent);
    (void)d2k_quic_ask_arm_hook(&q, TARGET, port, 60, 0, &sent);
    d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, TARGET, NULL, port, 60, 0);
    {
        struct timespec nap = {0, 50000000L};
        (void)nanosleep(&nap, NULL);
    }
    CHECK(d.verdict == D2K_QAD_NO_HANDSHAKE, "этап данных без ответа: Initial ушёл, рукопожатия нет");
    uint16_t ports[16];
    int np = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n && np < 16; i++) {
        if (!g_seen_ours[i]) continue;
        /* Повторы Initial по таймеру в одном соединении — тот же порт. */
        int dup = 0;
        for (int j = 0; j < np; j++) dup |= ports[j] == g_seen_port[i];
        if (!dup) ports[np++] = g_seen_port[i];
    }
    int data_prefix = 0, data_initial_at = -1;
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_port[i] != d.local_port) continue;
        if (g_seen_ours[i]) { if (data_initial_at < 0) data_initial_at = data_prefix; }
        else if (data_initial_at < 0) data_prefix++;
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(np == 7, "семь попыток с нашим Initial: 2×3 повтора фильтра и этап данных");
    CHECK(all_distinct(ports, np), "каждый повтор, каждое плечо и этап данных — свой местный порт");
    if (data_prefix != 2 || data_initial_at != 2) printf("     port=%u prefix=%d initial_at=%d\n", d.local_port, data_prefix, data_initial_at);
    CHECK(d.local_port != 0 && data_prefix == 2 && data_initial_at == 2,
          "этап данных: 2 копии приманки перед первым Initial на той же четвёрке");

    /* Учёт выданных портов: свежий записывается, повторный отвергается. */
    d2k_udp_port_forget_all();
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(0x7f000001); a.sin_port = htons(port);
    int okc = s >= 0 && connect(s, (struct sockaddr *)&a, sizeof a) == 0;
    CHECK(okc && d2k_udp_port_claim(s) == 0, "свежий порт записан за зондом");
    CHECK(okc && d2k_udp_port_claim(s) == 1, "тот же порт за окно остаточной блокировки отвергнут");
    if (s >= 0) close(s);
    CHECK(D2K_UDP_RESIDUAL_MS >= 420000u, "окно не короче 420 с остаточной блокировки");
}
#endif

/* Retry, прошедший фильтр, ведёт этап данных: d2k_qc идёт за его токеном
   на той же свежей четвёрке. Стенд второй Retry не шлёт и рукопожатия не
   ведёт — исход «рукопожатия нет», но Initial с токеном обязан уйти. */
static void test_data_stage_follows_retry(uint16_t port) {
    g_mode = M_RETRY;
    seen_reset();
    d2k_quic_arm_question q = quic5_question();
    d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, TARGET, "/big.css", port, 100, 0);
    struct timespec nap = {0, 50000000L};
    (void)nanosleep(&nap, NULL);
    int plain = 0, with_token = 0, decoys_before = 0, decoys_after_retry = 0;
    uint8_t scid_plain[20], scid_retry[20];
    size_t scid_plain_len = 0, scid_retry_len = 0;
    int pn_plain_ok = 0, pn_retry_ok = 0;
    uint64_t pn_plain = 0, pn_retry = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_port[i] != d.local_port) continue;
        if (!g_seen_ours[i]) {
            if (with_token || plain) decoys_after_retry++; else decoys_before++;
            continue;
        }
        if (g_seen_token[i] == 3) {
            with_token++;
            if (!scid_retry_len) {
                scid_retry_len = g_seen_scid_len[i];
                memcpy(scid_retry, g_seen_scid[i], scid_retry_len);
                pn_retry_ok = g_seen_pn_ok[i]; pn_retry = g_seen_pn[i];
            }
        } else if (g_seen_token[i] == 0) {
            plain++;
            if (!scid_plain_len) {
                scid_plain_len = g_seen_scid_len[i];
                memcpy(scid_plain, g_seen_scid[i], scid_plain_len);
                pn_plain_ok = g_seen_pn_ok[i]; pn_plain = g_seen_pn[i];
            }
        }
    }
    pthread_mutex_unlock(&g_mu);
    /* RFC 9000 §17.2.5.2: клиент не меняет свой SCID после Retry (сервер
       может сверять по нему токен), §17.2.5.3: нумерация пакетов не
       сбрасывается. */
    CHECK(scid_plain_len > 0 && scid_retry_len == scid_plain_len &&
          memcmp(scid_plain, scid_retry, scid_plain_len) == 0,
          "после Retry клиентский SCID не изменён (RFC 9000 §17.2.5.2)");
    CHECK(pn_plain_ok && pn_retry_ok && pn_retry == pn_plain + 1,
          "после Retry номер пакета Initial продолжает нумерацию (RFC 9000 §17.2.5.3)");
    /* Воздействие (две копии приманки) уходит перед КАЖДЫМ Initial — и на
       первом полёте, и на Initial с токеном после Retry: иначе DPI видит
       голый Initial с токеном и режет его (поле 14.12.2026, WARP). */
    CHECK(decoys_before == 2 && decoys_after_retry == 2,
          "после Retry Initial с токеном уходит с той же приманкой, что и первый");
    CHECK(strstr(d.note, "воздействие перед каждым Initial, включая Retry") != NULL,
          "трасса говорит, что воздействие уходит перед каждым Initial");
    CHECK(d.local_port && plain >= 1 && with_token >= 1,
          "этап данных идёт за верным Retry: Initial с его токеном на той же четвёрке");
    CHECK(d.verdict == D2K_QAD_NO_HANDSHAKE, "Retry без рукопожатия плечо не засчитывает");
    CHECK(strstr(d.note, "d2k_qc") && strstr(d.note, "/big.css"),
          "трасса этапа: каким приветствием и по какому пути");
}

/* Retry с большим токеном и длинным SCID сервера, как у Cloudflare (токен 45,
   SCID 20): после Retry заголовок Initial с токеном длиннее 64 байт. Первый
   проход сборки заголовка (для добивки) обязан его вмещать, иначе Initial
   после Retry не уходит, а рукопожатия нет по нашей вине. */
static void test_data_stage_follows_big_retry(uint16_t port) {
    g_mode = M_RETRY_BIG;
    seen_reset();
    d2k_quic_arm_question q = quic5_question();
    d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, TARGET, "/big.css", port, 100, 0);
    struct timespec nap = {0, 50000000L};
    (void)nanosleep(&nap, NULL);
    int plain = 0, with_token = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_port[i] != d.local_port || !g_seen_ours[i]) continue;
        if (g_seen_token[i] == 45) with_token++;
        else if (g_seen_token[i] == 0) plain++;
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(plain >= 1 && with_token >= 1,
          "Retry с токеном 45 байт: Initial после Retry уходит целиком");
    CHECK(strstr(d.reason, "не собрался") == NULL &&
          strstr(d.note, "не собрался") == NULL,
          "заголовок Initial с токеном Retry собирается (буфер первого прохода)");
    CHECK(d.verdict == D2K_QAD_NO_HANDSHAKE,
          "Retry с большим токеном без рукопожатия плечо не засчитывает");
}

#ifndef HEAD_API
/* --- задача 40: вопросы стратегии на проводе ----------------------------- */

static void test_strategy_questions_on_wire(uint16_t port) {
    g_mode = M_BOUND;
    /* Разрез CRYPTO: три свежих Initial, у каждого хвост первым, сервер
       собирает имя и отвечает на НАШ Initial. */
    seen_reset();
    d2k_quic_arm_question q;
    memset(&q, 0, sizeof q);
    q.label = "разрез CRYPTO"; q.addr = "127.0.0.1"; q.split = 1;
    int sent = 0;
    d2k_tally t = d2k_quic_ask_arm_hook(&q, TARGET, port, 150, 0, &sent);
    struct timespec nap = {0, 50000000L};
    (void)nanosleep(&nap, NULL);
    int ours = 0, split = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n; i++) { ours += g_seen_ours[i]; split += g_seen_ours[i] && g_seen_split[i]; }
    pthread_mutex_unlock(&g_mu);
    CHECK(sent == 3 && t.pass == 3, "разрез CRYPTO: сервер собирает имя и отвечает 3/3");
    CHECK(ours == 3 && split == 3, "разрез CRYPTO: каждый Initial фильтра — хвостом первым");

    /* Этап данных разреза: первый Initial соединения разрезан, тем же
       кодом, что у датапата. */
    seen_reset();
    d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, TARGET, NULL, port, 100, 0);
    (void)nanosleep(&nap, NULL);
    int first_split = -1;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_port[i] == d.local_port && g_seen_ours[i]) { first_split = g_seen_split[i]; break; }
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(d.local_port && first_split == 1, "этап данных: первый Initial соединения разрезан");
    CHECK(d.verdict == D2K_QAD_NO_HANDSHAKE, "этап данных разреза: стенд без рукопожатия — не прошло");

    /* Adaptive fake x split: same eleven prefixes before the reshaped
       Initial on all three filter ports and on the data-stage port. */
    q.blob=d2k_quic_original_blob(3,&q.blob_len,NULL); q.copies=11;
    seen_reset();
    t=d2k_quic_ask_arm_hook(&q,TARGET,port,150,0,&sent);
    (void)nanosleep(&nap,NULL);
    CHECK(sent==3 && t.pass==3, "fake x split filter must run 3/3");
    int good=0;
    pthread_mutex_lock(&g_mu);
    for(int i=0;i<g_seen_n;i++) if(g_seen_ours[i]) {
        int prefixes=0;
        for(int j=0;j<i;j++) if(g_seen_port[j]==g_seen_port[i] && g_seen_len[j]==620) prefixes++;
        good += prefixes==11 && g_seen_split[i];
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(good==3,"fake x split: exact prefixes and CRYPTO order on filter wire");
    seen_reset();
    d=d2k_quic_arm_data_hook(&q,TARGET,NULL,port,100,0);
    (void)nanosleep(&nap,NULL);
    good=0;
    pthread_mutex_lock(&g_mu);
    for(int i=0;i<g_seen_n;i++) if(g_seen_port[i]==d.local_port && g_seen_ours[i]) {
        int prefixes=0;
        for(int j=0;j<i;j++) if(g_seen_port[j]==d.local_port && g_seen_len[j]==620) prefixes++;
        good=prefixes==11 && g_seen_split[i]; break;
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(good,"fake x split: same question on data-stage wire");

    /* Остаточное разрешение: ровно одна безобидная датаграмма, затем Initial
       на той же четвёрке — и в фильтре, и на этапе данных. */
    memset(&q, 0, sizeof q);
    q.label = "разрешение"; q.addr = "127.0.0.1"; q.benign = 1;
    q.blob = d2k_quic_benign; q.blob_len = D2K_QUIC_BENIGN_LEN; q.copies = 1;
    seen_reset();
    t = d2k_quic_ask_arm_hook(&q, TARGET, port, 150, 0, &sent);
    CHECK(sent == 3 && t.pass == 3, "разрешение: фильтр 3/3 на привязанный ответ");
    /* Круг 1 (M3a): и в фильтре безобидная датаграмма и Initial — одна
       четвёрка: на каждом порту ровно одна 16-байтная датаграмма, затем наш
       Initial; порты попыток разные. */
    (void)nanosleep(&nap, NULL);
    {
        uint16_t fp[8];
        int nfp = 0, good = 0;
        pthread_mutex_lock(&g_mu);
        for (int i = 0; i < g_seen_n && nfp < 8; i++) {
            if (!g_seen_ours[i]) continue;
            int benign_before = 0;
            for (int j = 0; j < i; j++)
                if (g_seen_port[j] == g_seen_port[i] && !g_seen_ours[j] &&
                    g_seen_len[j] == D2K_QUIC_BENIGN_LEN) benign_before++;
            if (benign_before == 1) good++;
            fp[nfp++] = g_seen_port[i];
        }
        pthread_mutex_unlock(&g_mu);
        CHECK(nfp == 3 && good == 3 && all_distinct(fp, nfp),
              "разрешение, фильтр: на каждой свежей четвёрке одна безобидная датаграмма, затем Initial");
    }
    seen_reset();
    d = d2k_quic_arm_data_hook(&q, TARGET, NULL, port, 100, 0);
    (void)nanosleep(&nap, NULL);
    int before = 0, at = -1;
    size_t blen = 0;
    pthread_mutex_lock(&g_mu);
    for (int i = 0; i < g_seen_n; i++) {
        if (g_seen_port[i] != d.local_port) continue;
        if (g_seen_ours[i]) { at = before; break; }
        before++; blen = g_seen_len[i];
    }
    pthread_mutex_unlock(&g_mu);
    CHECK(d.local_port && at == 1 && before == 1 && blen == D2K_QUIC_BENIGN_LEN,
          "разрешение: одна безобидная датаграмма 16 байт, затем Initial той же четвёрки");
}
#endif

static void test_length_runtime(uint16_t port){
    uint8_t initial[4096];size_t n=0;
    CHECK(!d2k_quic_probe_initial(TARGET,initial,sizeof initial,&n),"length input builds");
    g_mode=M_BOUND;g_seen_n=0;int sent=0;
    d2k_tally t=d2k_quic_ask_longer_hook("127.0.0.1",port,NULL,0,(d2k_hello){initial, n, NULL, 0, 0, 0},
        400,0,3,NULL,NULL,&sent,NULL);
    CHECK(t.pass==3 && sent==3,"runtime length question receives bound replies 3/3");
    pthread_mutex_lock(&g_mu);
    CHECK(g_seen_n==3,"length sends one datagram per fresh flow");
    for(int i=0;i<g_seen_n;i++)CHECK(g_seen_len[i]==n+100 && g_seen_packet_len[i]==n && g_seen_zero_tail[i],
        "length question appends100 outside Initial, exactly as installed Plan");
    pthread_mutex_unlock(&g_mu);
}

#ifndef HEAD_API
#include "d2k_quic_finish.h"
static void test_certificate_request(void) {
    uint8_t secret[32]={0}, tr[12]={20,0,0,0}, out[44]={0}, mac[32];
    const uint8_t empty[]={11,0,0,4,0,0,0,0};
    CHECK(qc_finish(secret,tr,4,sizeof tr,0,out)==36 && out[0]==20,
          "no unsolicited Certificate");
    CHECK(qc_finish(secret,tr,4,sizeof tr,1,out)==44 &&
          !memcmp(out,empty,8) && out[8]==20, "Certificate precedes Finished");
    memcpy(tr+4,empty,8);
    CHECK(!d2k_t13_finished_mac(secret,tr,sizeof tr,mac) &&
          !memcmp(mac,out+12,32),"Finished covers empty Certificate");
    CHECK(!qc_finish(secret,tr,4,11,1,out),"no space for Certificate");
}
#endif

static char g_plan_seen[16384];
static int g_plan_calls;
static int capture_plan_send(int fd, const char *plan, const uint8_t *payload,
                             size_t len, uint32_t mark) {
    (void)fd; (void)payload; (void)len; (void)mark;
    g_plan_calls++;
    if (plan) snprintf(g_plan_seen, sizeof g_plan_seen, "%s", plan);
    return 0;
}

/* Этап данных на многодатаграммной пачке клиента обязан применять
 * воздействие к голове пачки (включая ipfrag), а не отправлять её сырой:
 * иначе замер подтверждает форму клиента, а датапат с той же формой не
 * получает воздействия. */
static void test_snap_frag_plan(uint16_t port) {
    uint8_t d1[1500], d2[1500];
    size_t l1 = 0, l2 = 0;
    CHECK(d2k_test_pq_initials(TARGET, d1, &l1, d2, &l2) == 0, "пачка клиента собралась");
    const uint8_t *dg[2] = {d1, d2};
    size_t len[2] = {l1, l2};
    uint8_t snap[4096];
    size_t snap_len = d2k_qsnap_pack(dg, len, 2, snap, sizeof snap);
    CHECK(snap_len > 0, "пачка упакована");
    d2k_quic_form form = {2, 1200, (uint16_t)(l1 + l2 - 256)};
    d2k_quic_arm_question q;
    memset(&q, 0, sizeof q);
    q.addr = "127.0.0.1";
    q.frag = 1;
    q.form = &form;
    q.snap = snap;
    q.snap_len = snap_len;
    q.copies = 1;
    g_plan_calls = 0; g_plan_seen[0] = '\0';
    d2k_quic_plan_send_hook = capture_plan_send;
    d2k_quic_arm_data d = d2k_quic_arm_data_hook(&q, TARGET, "/", port, 30, 0);
    d2k_quic_plan_send_hook = NULL;
    CHECK(g_plan_calls == D2K_QUIC_REPEATS && strstr(g_plan_seen, "\nipfrag 1") != NULL,
          "этап данных пачки не собрал план ipfrag для головы");
    CHECK(strstr(d.note, "план на первой датаграмме") != NULL &&
          d.snap_sent == D2K_QUIC_REPEATS && !d.snap_pass,
          "пачка не пошла путём снимка клиента");
    CHECK(d.verdict == D2K_QAD_NO_HANDSHAKE || d.verdict == D2K_QAD_NOT_RUN,
          "без ответа сервера этап данных не объявил успех");
    q.frag = 0;
    g_mode = M_HELLO_ONLY;
    d = d2k_quic_arm_data_hook(&q, TARGET, "/", port, 100, 0);
    g_mode = M_SILENT;
    CHECK(strstr(d.reason, "ServerHello 3/3") != NULL &&
          strstr(d.note, "прямой повтор") && d.snap_sent == 3 && d.snap_pass == 3,
          "снимок получил три ServerHello");
    CHECK(d.verdict == D2K_QAD_SERVER_HELLO && !d.app_bytes,
          "три ServerHello без HTTP/3 не доказывают передачу данных");
    g_mode = M_ONE_HELLO;
    d = d2k_quic_arm_data_hook(&q, TARGET, "/", port, 60, 0);
    g_mode = M_SILENT;
    CHECK(d.verdict == D2K_QAD_MIXED && !d.app_bytes && d.snap_sent == 3 && d.snap_pass == 1,
          "один ServerHello из трёх не доказывает устойчивый срыв или успех");
    g_mode=M_TOGETHER;
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,100,0);
    CHECK(d.verdict==D2K_QAD_SERVER_HELLO && !d.app_bytes,
          "сервер дождался трёх разных портов и ответил всем в обратном порядке");
    g_mode=M_SNAP_RETRY;
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,100,0);
    CHECK(d.verdict==D2K_QAD_SERVER_HELLO,"каждый Retry продолжен на своём порту с собственным токеном");
    g_mode=M_SNAP_OTHER;
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,35,0);
    CHECK(d.verdict==D2K_QAD_NO_HANDSHAKE,"ответы для чужого CID не подтверждают снимок");
    g_mode=M_SILENT;
    struct timespec a,b;
    clock_gettime(CLOCK_MONOTONIC,&a);
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,120,0);
    clock_gettime(CLOCK_MONOTONIC,&b);
    CHECK(d.verdict==D2K_QAD_NO_HANDSHAKE,"при тишине все три попытки исчерпали срок");
    printf("snapshot silence: 3 attempts x 120 ms, elapsed %.1f ms\n",
           (b.tv_sec-a.tv_sec)*1000.0+(b.tv_nsec-a.tv_nsec)/1e6);
    g_mode=M_SNAP_CANCEL;
    d2k_quic_set_cancel(&snap_cancel);
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,120,0);
    CHECK(d.verdict==D2K_QAD_NOT_RUN,"отмена во время ожидания не считается отсутствием ответа");
    g_mode=M_SILENT;
    q.frag=1;g_plan_calls=0;d2k_quic_plan_send_hook=capture_plan_send;
    d=d2k_quic_arm_data_hook(&q,TARGET,"/",port,40,0);
    CHECK(!g_plan_calls && d.verdict==D2K_QAD_NOT_RUN,"после отмены ничего не отправлено");
    d2k_quic_plan_send_hook=NULL;
    d2k_quic_set_cancel(NULL);
}

int main(void) {
#ifndef HEAD_API
    test_certificate_request();
#endif
    int old_local = d2k_quic_allow_local;
    d2k_quic_allow_local = 1;
    uint16_t port = stand_start();
    if (!port) { puts("FAIL stand"); return 1; }
    test_snap_frag_plan(port);
    test_length_runtime(port);
    test_bound_replies_only(port);
    test_ladder_handshake_without_data(port);
#ifndef HEAD_API
    test_judge();
    test_ladder_with_data_stage();
    test_fresh_ports(port);
    test_data_stage_follows_retry(port);
    test_data_stage_follows_big_retry(port);
    test_strategy_questions_on_wire(port);
#endif
    d2k_quic_allow_local = old_local;
    if (fails) { printf("test_quic_arm_data: %d FAIL\n", fails); return 1; }
    puts("test_quic_arm_data: all passed");
    return 0;
}
