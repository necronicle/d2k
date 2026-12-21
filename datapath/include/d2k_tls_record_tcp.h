/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TLS_RECORD_TCP_H
#define D2K_TLS_RECORD_TCP_H
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t first_seq;
    uint32_t split_seq;
    uint32_t hello_end;
    uint32_t highest_client_end;
    uint8_t past_hello_window;
    uint8_t first_len_hi,first_len_lo;
    uint8_t second_header[5];
} d2k_tls_record_tcp;

/* Prepare a five-byte insertion point for a complete, one-record ClientHello.
 * Caller guarantees TCP ownership of the full flow before first application. */
int d2k_tls_record_tcp_init(d2k_tls_record_tcp *m,const uint8_t *hello,
    size_t len,uint32_t first_seq,size_t split,const char **why);

/* Map a client SEQ or a server ACK across the inserted record header. */
uint32_t d2k_tls_record_tcp_seq(const d2k_tls_record_tcp *m,uint32_t seq);
uint32_t d2k_tls_record_tcp_ack(const d2k_tls_record_tcp *m,uint32_t ack);

/* Repack any original client segment, including retransmissions that cover
 * only a slice of ClientHello. Output SEQ is the server-side coordinate. */
int d2k_tls_record_tcp_payload(const d2k_tls_record_tcp *m,uint32_t seq,
    const uint8_t *in,size_t len,uint8_t *out,size_t cap,
    uint32_t *wire_seq,size_t *wire_len,const char **why);

/* Rewrite one complete, unfragmented IPv4 or plain IPv6 TCP packet. reply=0
 * maps client SEQ and ClientHello bytes, reply=1 maps ACK/SACK from server.
 * Return zero on success; refusal writes no packet and names its reason. */
int d2k_tls_record_tcp_packet(d2k_tls_record_tcp *m,int reply,
    const uint8_t *in,size_t len,uint8_t *out,size_t cap,
    size_t *wire_len,const char **why);
#endif
