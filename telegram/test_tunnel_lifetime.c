/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT AND LicenseRef-D2K-PL-1.1
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. D2K changes after a1e60f12: LicenseRef-D2K-PL-1.1.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include "src/tunnel.c"

static long resident_kib(void) {
#ifdef __linux__
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return -1;
    long pages = 0;
    int ok = fscanf(f, "%*s %ld", &pages);
    fclose(f);
    return ok == 1 ? pages * (sysconf(_SC_PAGESIZE) / 1024) : -1;
#else
    return -1;
#endif
}

static void check_rss(const char *name, long before, long limit_kib) {
    long after = resident_kib();
    if (before < 0 || after < 0) return;
    fprintf(stderr, "%s RSS (KiB): %ld -> %ld\n", name, before, after);
    assert(after - before < limit_kib);
}

/* Each wave holds the same 8 MiB. The router must not keep a high-water
 * allocation for every frame size after all streams have drained. */
static void test_incoming_frames_release_memory(void) {
    enum { clients = 8, volume = 1024 * 1024 };
    const size_t sizes[] = {14120, 7400, 3900, 1920, 960};
    uint8_t data[14120], out[4093];
    tg_stream_table t;
    tg_stream_table_init(&t, clients, TG_STREAM_MEMORY_LIMIT, 2 * volume);
    size_t base = t.memory_bytes;
    long before = resident_kib();
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        tg_stream *s[clients];
        for (unsigned j = 0; j < clients; j++) {
            s[j] = tg_stream_open(&t);
            assert(s[j]);
        }
        for (size_t pos = 0; pos < volume; pos += sizes[i]) {
            size_t len = volume - pos < sizes[i] ? volume - pos : sizes[i];
            for (unsigned j = 0; j < clients; j++) {
                memset(data, (int)(pos / sizes[i] + j), len);
                assert(tg_stream_queue_remote_data(s[j], data, len) == 0);
            }
        }
        assert(t.queued_bytes == clients * volume && t.memory_bytes <= t.memory_cap);
        for (unsigned j = 0; j < clients; j++) {
            assert(tg_stream_remote_close(s[j]) == 0);
            for (size_t pos = 0; pos < volume;) {
                size_t n = 0, left = sizes[i] - pos % sizes[i];
                if (left > volume - pos) left = volume - pos;
                assert(tg_stream_pop_local(s[j], out, sizeof out, &n) == 0);
                assert(n == (left > sizeof out ? sizeof out : left));
                memset(data, (int)(pos / sizes[i] + j), n);
                assert(!memcmp(out, data, n));
                pos += n;
            }
            assert(tg_stream_ready_to_close(s[j]));
            tg_stream_remove(&t, s[j]);
        }
        assert(t.queued_bytes == 0 && t.memory_bytes == base && t.count == 0);
    }
    check_rss("drained queue", before, clients * volume / 1024);
    tg_stream_table_destroy(&t);
}

/* Short connections have no second frame. Both the first frame and the
 * stream's local pending buffer must be released after a burst of clients. */
static void test_single_frame_streams(void) {
    enum { clients = 256 };
    tg_stream_table t;
    tg_stream_table_init(&t, clients, TG_STREAM_MEMORY_LIMIT, 0);
    tg_stream *s[clients];
    uint8_t data[16384] = {1};
    size_t base = t.memory_bytes;
    long before = resident_kib();
    for (size_t len = sizeof data; len >= 1024; len /= 2) {
        for (unsigned i = 0; i < clients; ++i) {
            s[i] = tg_stream_open(&t);
            assert(s[i] && tg_stream_queue_remote_data(s[i], data, len) == 0);
        }
        for (unsigned i = 0; i < clients; ++i) {
            size_t n;
            assert(tg_stream_pop_local(s[i], s[i]->local_pending, sizeof data, &n) == 0);
            assert(n == len && !memcmp(data, s[i]->local_pending, n));
            tg_stream_remove(&t, s[i]);
        }
        assert(t.count == 0 && !t.queued_bytes && t.memory_bytes == base);
    }
    check_rss("single frames", before, clients * sizeof data / 1024);
    tg_stream_table_destroy(&t);
}

/* A small unread tail on each connection must not pin the entire burst
 * that preceded it. Leave the last bytes pending through session loss. */
static void test_many_short_tails(void) {
    enum { clients = 128 };
    tg_stream_table t;
    tg_stream_table_init(&t, clients, TG_STREAM_MEMORY_LIMIT, 0);
    size_t base = t.memory_bytes;
    tg_stream *s[clients];
    for (unsigned i = 0; i < clients; ++i) {
        s[i] = tg_stream_open(&t);
        assert(s[i]);
    }
    long before = resident_kib();
    uint8_t data[14120], out[sizeof data];
    for (unsigned i = 0; i < clients; ++i) {
        memset(data, (int)i, sizeof data);
        for (unsigned k = 0; k < 5; ++k)
            assert(tg_stream_queue_remote_data(s[i], data, sizeof data) == 0);
        assert(tg_stream_queue_remote_data(s[i], data, 30) == 0);
        for (unsigned k = 0; k < 5; ++k) {
            size_t n;
            assert(tg_stream_pop_local(s[i], out, sizeof out, &n) == 0);
            assert(n == sizeof data && !memcmp(data, out, n));
        }
    }
    assert(t.queued_bytes == 30 * clients);
    /* Even 30 bytes take a page. Some router kernels use 64 KiB pages. */
    long page_kib = sysconf(_SC_PAGESIZE) / 1024;
    check_rss("short tails", before, clients * (page_kib > 16 ? 2 * page_kib : 32));
    for (unsigned i = 0; i < clients; ++i) {
        size_t n;
        assert(tg_stream_pop_local(s[i], out, 1, &n) == 0 && n == 1 && out[0] == i);
    }
    tg_stream_table_session_lost(&t);
    assert(!t.count && !t.queued_bytes && t.memory_bytes == base);
    tg_stream_table_destroy(&t);
}

/* Exercise the opposite direction separately. Warm up the websocket
 * encoder before measuring so OpenSSL initialisation is outside the test. */
static void test_outgoing_frames_release_memory(void) {
    const size_t sizes[] = {14120, 7400, 3900, 1920, 960};
    uint8_t data[14120] = {1};
    tg_ws_pump pump = {0};
    assert(tg_ws_pump_queue_binary(&pump, data, 128) == 0);
    tg_ws_pump_destroy(&pump);
    long before = resident_kib();
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        for (size_t left = 3u * 1024 * 1024; left >= sizes[i]; left -= sizes[i])
            assert(tg_ws_pump_queue_binary(&pump, data, sizes[i]) == 0);
        size_t memory = pump.tx_memory_bytes, wire = pump.tx_bytes;
        assert(wire > 0 && memory <= 4u * 1024 * 1024);
        assert(tg_ws_pump_queue_ping(&pump, data, 126) != 0);
        assert(pump.tx_memory_bytes == memory && pump.tx_bytes == wire);
        tg_ws_pump_destroy(&pump);
        assert(!pump.tx_head && !pump.tx_tail && !pump.tx_bytes && !pump.tx_memory_bytes);
    }
    check_rss("destroyed websocket", before, 3 * 1024);
}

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
    test_single_frame_streams();
    test_incoming_frames_release_memory();
    test_outgoing_frames_release_memory();
    test_many_short_tails();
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
