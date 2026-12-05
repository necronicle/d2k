/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * Source: https://github.com/necronicle/d2k
 * When copying or porting substantial portions of this code,
 * retain the copyright notice and the full MIT license text.
 */

#ifndef D2K_IPFRAG_H
#define D2K_IPFRAG_H
#include <stddef.h>
#include <stdint.h>

/* Port of quicprobe/frag.go. Positions are relative to the UDP HEADER,
 * not the QUIC payload. These are IP fragments, not split UDP messages. */
typedef struct {
    uint16_t pos1, pos2, overlap12, overlap23;
    uint8_t three, reverse;
} d2k_ipfrag_plan;
typedef struct { size_t off, len; } d2k_ipfrag_span;

/* Cuts in logical order; build emits them in requested transmission order. */
size_t d2k_ipfrag_cuts(size_t total, const d2k_ipfrag_plan *plan,
                     d2k_ipfrag_span cuts[3]);
/* Exact original askArms shapes 1..4; 0/unknown is not a fragment plan. */
int d2k_ipfrag_shape(int shape, d2k_ipfrag_plan *plan);
/* Concatenated complete IPv4 fragments in out; spans refer into out.
 * Returns 2/3, or 0 without emitting a partial result. Source/dest are
 * network-order bytes, ports/id host-order. id must be nonzero. */
size_t d2k_udpfrag_build(const uint8_t src[4], const uint8_t dst[4],
    uint16_t sport, uint16_t dport, const uint8_t *payload, size_t len,
    const d2k_ipfrag_plan *plan, uint16_t id, uint8_t *out, size_t cap,
    d2k_ipfrag_span spans[3]);
/* Same cuts/checksums for live packets; preserve their IPv4 TTL and TOS.
 * The measurement wrapper above deliberately uses the donor's 64/0. */
size_t d2k_udpfrag_build_ex(const uint8_t src[4], const uint8_t dst[4],
    uint16_t sport, uint16_t dport, const uint8_t *payload, size_t len,
    const d2k_ipfrag_plan *plan, uint16_t id, uint8_t ttl, uint8_t tos,
    uint8_t *out, size_t cap, d2k_ipfrag_span spans[3]);
/* Native IPv6 Fragment headers, with the same measured cuts/order. Overlap
 * shapes remain experiments: building them does not imply peer acceptance. */
size_t d2k_udpfrag6_build_ex(const uint8_t src[16], const uint8_t dst[16],
    uint16_t sport, uint16_t dport, const uint8_t *payload, size_t len,
    const d2k_ipfrag_plan *plan, uint32_t id, uint8_t hop, uint8_t traffic_class,
    uint32_t flow_label, uint8_t *out, size_t cap, d2k_ipfrag_span spans[3]);

/* TCP over IPv6: a ClientHello segment is cut into IP fragments so that the
 * first fragment ends BEFORE the host name. A box that reassembles TCP but
 * decides on the first fragment (or on a fragment it can parse alone) never
 * sees the SNI; the server reassembles the segment and verifies the TCP
 * checksum over the whole of it. */
#define D2K_TCPFRAG_MAX 24
/* Cuts of a complete TCP segment (header + payload) at 8-byte fragment
 * offsets. sni_abs is the name's offset from the segment start. Every cut
 * but the last is a multiple of 8, the first fragment ends at or before
 * sni_abs, and the whole header stays in it. Returns the number of cuts, or
 * 0 when this segment/MTU/name cannot be cut. */
size_t d2k_tcpfrag6_cuts(size_t seg_len, size_t tcp_hdr, size_t sni_abs,
                         size_t mtu, d2k_ipfrag_span cuts[], size_t max_cuts);
/* Builds independent IPv6 fragments of one TCP segment. The TCP header is
 * rebuilt with the client's own options (wire tcp-template-v1 semantics) and
 * the checksum covers the whole segment, so reassembly yields a valid
 * segment. sni_off is the name's offset from the payload start. Returns the
 * fragment count, or 0 without emitting a partial result. */
size_t d2k_ip6_tcpfrag_build(const uint8_t src[16], const uint8_t dst[16],
    uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint16_t window,
    const uint8_t *opts, size_t opt_len, uint8_t hop, uint8_t traffic_class,
    uint32_t flow_label, const uint8_t *payload, size_t len, size_t sni_off,
    size_t mtu, uint32_t id, uint8_t *out, size_t cap,
    d2k_ipfrag_span spans[], size_t max_spans);
#endif
