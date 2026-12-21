/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#ifndef D2K_TG_TUNNEL_H
#define D2K_TG_TUNNEL_H

#include "tg_ws.h"
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>

typedef int (*tg_original_dst_fn)(int fd,uint8_t ipv4[4],uint16_t *port,void *ctx);
typedef struct {
    SSL *relay_ssl; int listener_fd,listener6; uint16_t listen_port;
    int protocol_v2; uint32_t window; volatile sig_atomic_t *stop;
    /* A second relay consumes accepted sockets from an internal datagram queue. */
    int (*take_client)(int queue);
    int (*offer_client)(void *ctx,int fd,const uint8_t ip[4],uint16_t port);
    void (*observe_destination)(void *,const uint8_t *,size_t);
    uint16_t (*port6)(void *,const uint8_t *);
    void (*media_result)(void *,const uint8_t *,const uint8_t *,int,size_t);
    /* 0: unavailable, 1: backup, 2: temporarily preferred. */
    int (*alternative)(void *ctx,const uint8_t *,uint8_t *,size_t);
    void *lane_ctx;
    atomic_int *cancel;
    tg_original_dst_fn resolve_dst; void *resolve_dst_ctx;
} tg_tunnel_config;

/* Runs one relay session and services redirected local TCP connections until
 * stop is set or the relay session is lost. The caller owns SSL/listener_fd. */
#define TG_TUNNEL_DENIED (-2)
void tg_progress_publish(const char *health_path);
int tg_tunnel_run(const tg_tunnel_config *config);

#endif
