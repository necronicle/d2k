/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include "src/tunnel.c"

/* Exercise the event handler with real socketpairs and real queue ownership.
 * Including tunnel.c keeps its private handler out of the production API. */
static void test_close(short events, int queue_full, int pending) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    tg_stream_table table;
    tg_stream_table_init(&table, 2, 65536, 0);
    tg_stream *s = tg_stream_open(&table), *other = tg_stream_open(&table);
    assert(s && other);
    uint16_t id = s->id, other_id = other->id;
    s->fd = sockets[0];
    assert(set_nonblocking(s->fd) == 0);
    assert(tg_stream_connect_begin(&table, s) == 0);
    assert(tg_stream_connect_ok(&table, s, UINT32_MAX) == 0);
    tg_ws_pump pump = {0};
    if (queue_full) {
        uint8_t payload[16384] = {0};
        while (tg_ws_pump_queue_binary(&pump, payload, sizeof payload) == 0) {}
        /* Fill the remaining space too, so even a tiny DATA frame fails. */
        while (tg_ws_pump_queue_binary(&pump, payload, 1) == 0) {}
        assert(write(sockets[1], "x", 1) == 1);
    } else {
        assert(shutdown(sockets[1], SHUT_WR) == 0);
    }
    if (pending) {
        s->local_pending[0] = 'p';
        s->local_pending_len = 1;
        assert(tg_stream_queue_remote_data(s, (const uint8_t *)"q", 1) == 0);
    }
    tg_tunnel_config cfg = {0};
    service_local_fd(&cfg, &table, &pump, s, events);
    if (!queue_full) {
        assert(tg_stream_find(&table, id) == s && s->local_eof);
        /* The peer can still read after shutdown(SHUT_WR). */
        if (pending) {
            service_local_fd(&cfg, &table, &pump, s, POLLOUT);
            char data[2];
            assert(recv(sockets[1], data, 2, MSG_WAITALL) == 2);
            assert(memcmp(data, "pq", 2) == 0);
        }
        assert(tg_stream_remote_close(s) == 0);
        service_local_fd(&cfg, &table, &pump, s, 0);
    }
    assert(tg_stream_find(&table, id) == NULL);
    assert(tg_stream_table_count(&table) == 1);
    assert(tg_stream_find(&table, other_id) == other);
    assert(table.queued_bytes == 0);
    tg_ws_pump_destroy(&pump);
    tg_stream_table_destroy(&table);
    close(sockets[1]);
}

static void test_remote_close_drains_pending(void) {
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0);
    tg_stream_table table;
    tg_stream_table_init(&table, 1, 65536, 0);
    tg_stream *s = tg_stream_open(&table);
    assert(s); s->fd = sockets[0];
    uint16_t id = s->id;
    assert(tg_stream_queue_remote_data(s, (const uint8_t *)"pending", 7) == 0);
    assert(tg_stream_remote_close(s) == 0);
    tg_ws_pump pump = {0};
    tg_tunnel_config cfg = {0};
    service_local_fd(&cfg, &table, &pump, s, 0);
    assert(tg_stream_find(&table, id) == s);
    service_local_fd(&cfg, &table, &pump, s, POLLOUT);
    assert(tg_stream_find(&table, id) == NULL);
    char data[7];
    assert(read(sockets[1], data, sizeof data) == sizeof data);
    assert(memcmp(data, "pending", sizeof data) == 0);
    tg_stream_table_destroy(&table); close(sockets[1]);
}

/* A full transmit queue must not consume receive credit. Once space is
 * available the relay needs a WINDOW even if no more LAN bytes arrive. */
static void test_window_after_backpressure(void) {
    tg_stream_table table;
    tg_stream_table_init(&table, 1, 64, 8);
    tg_stream *stream = tg_stream_open(&table);
    assert(stream);
    tg_tunnel_config cfg = {.protocol_v2 = 1};
    tg_ws_pump pump = {0};
    uint8_t payload[16384] = {0};
    while (tg_ws_pump_queue_binary(&pump, payload, sizeof payload) == 0) {}
    while (tg_ws_pump_queue_binary(&pump, payload, 1) == 0) {}

    stream->recv_unacked = 8;
    send_window_if_due(&cfg, &pump, stream, 8);
    assert(stream->recv_ack_pending == 8);
    tg_ws_pump_destroy(&pump);
    send_window_if_due(&cfg, &pump, stream, 0);
    assert(stream->recv_ack_pending == 0 && pump.tx_bytes > 0);
    size_t queued = pump.tx_bytes;
    send_window_if_due(&cfg, &pump, stream, 0);
    assert(pump.tx_bytes == queued);
    tg_ws_pump_destroy(&pump);
    tg_stream_table_destroy(&table);
}

static int alternate(void *unused,const uint8_t *ip,uint8_t *out,size_t width) {
    (void)unused;
    memcpy(out,ip,width);
    out[width-1]++;
    return 1;
}

static void test_retry_open(int v6) {
    int fd[2]; assert(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0);
    tg_stream_table t;
    tg_stream_table_init(&t,4,65536,1024);
    tg_ws_pump pump={0};
    tg_tunnel_config cfg={.alternative=alternate,.protocol_v2=1};
    relay_ctx ctx={.streams=&t,.config=&cfg,.pump=&pump};
    tg_stream *s=tg_stream_open(&t);
    assert(s && tg_stream_connect_begin(&t,s)==0);
    uint16_t id=s->id;
    s->fd=fd[0];
    if (v6) s->target_ipv6[0]=0x20;
    s->target_ipv4[0]=192;
    s->target_ipv4[2]=2;
    s->target_port=443;
    assert(!retry_open(&ctx,s));
    uint64_t deadline=monotonic_ms()+10000;
    s->connect_deadline_ms=deadline;
    s->stats.up=1;
    assert(!retry_open(&ctx,s));
    s->stats.up=0;
    assert(write(fd[1],"x",1)==1);
    uint8_t frame[8];
    uint8_t failure=5;
    size_t n=tg_mux_encode(frame,sizeof frame,id,MUX_CONNECT_FAIL,&failure,1);
    assert(n && relay_message(&ctx,frame,n)==0);
    assert(!tg_stream_find(&t,id) && t.count==1 && t.connecting==1);
    assert(relay_message(&ctx,frame,n)==0);
    tg_stream *next=tg_stream_find(&t,t.next_id);
    assert(next && next->retried && next->connect_deadline_ms==deadline);
    assert((v6?next->target_ipv6[15]:next->target_ipv4[3])==1 && !retry_open(&ctx,next));
    char c; assert(read(next->fd,&c,1)==1 && c=='x');
    n=tg_mux_encode(frame,sizeof frame,next->id,MUX_CONNECT_FAIL,NULL,0);
    assert(relay_message(&ctx,frame,n)==0 && !t.count && !t.connecting);
    close(fd[1]); tg_stream_table_destroy(&t); tg_ws_pump_destroy(&pump);
}

static void test_throttle_no_retry(void) {
    tg_stream_table t;
    tg_stream_table_init(&t,4,65536,1024);
    tg_ws_pump pump={0};
    tg_tunnel_config cfg={.alternative=alternate,.protocol_v2=1};
    relay_ctx ctx={.streams=&t,.config=&cfg,.pump=&pump};
    tg_stream *s=tg_stream_open(&t);
    assert(s && !tg_stream_connect_begin(&t,s));
    s->target_port=443;
    s->target_ipv4[0]=192;
    s->connect_deadline_ms=monotonic_ms()+10000;
    uint8_t frame[8],reason=6;
    size_t n=tg_mux_encode(frame,sizeof frame,s->id,MUX_CONNECT_FAIL,&reason,1);
    assert(n && !relay_message(&ctx,frame,n));
    assert(!t.count && !pump.tx_bytes);
    tg_stream_table_destroy(&t);
    tg_ws_pump_destroy(&pump);
}

static void test_open_budget(void) {
    tg_stream_table t;
    tg_stream_table_init(&t,2,65536,1024);
    tg_ws_pump pump={0};
    tg_stream *s=tg_stream_open(&t);
    s->target_port=443;

    s->connect_deadline_ms=monotonic_ms()+10000;
    uint64_t deadline=s->connect_deadline_ms;
    assert(send_connect(s,&t,&pump)==0);
    assert(s->connect_deadline_ms==deadline);
    tg_stream_table_destroy(&t);
    tg_ws_pump_destroy(&pump);
}

static void test_progress(void) {
    tg_stream s = {0};
    s.stats.opened = 100;
    track_up(&s, 110, 64);
    track_up(&s, 120, 32);
    track_down(&s, 140, 4);
    track_down(&s, 145, 12);
    assert(s.stats.first_ms == 30 && s.stats.up == 96 && s.stats.down == 16);
    assert(!s.stats.delivered);
    assert(s.stats.peak==16);
}

int main(void) {
    test_retry_open(0);
    test_retry_open(1);
    test_throttle_no_retry();
    test_open_budget();
    test_progress();
    test_window_after_backpressure();
    test_close(POLLHUP, 0, 1);
    test_close(POLLIN | POLLHUP, 1, 1);
    test_close(POLLIN, 1, 0);
    test_close(POLLIN | POLLHUP, 0, 0);
    test_remote_close_drains_pending();
    puts("tunnel lifetime tests: ok");
    return 0;
}
