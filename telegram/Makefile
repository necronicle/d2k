# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Werror -pedantic
RELEASE_ID ?= dev
CPPFLAGS += -D_POSIX_C_SOURCE=200809L -Iinclude -DD2K_RELEASE_ID='"$(RELEASE_ID)"'
BUILD_DIR ?= build
OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl 2>/dev/null)
OPENSSL_LIBS ?= $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)

.PHONY: test test-wire test-relay test-tls test-session test-streams test-config clean arm64 d2ktg

test: test-wire test-relay test-tls test-session test-streams test-config test-enroll

test-enroll: $(BUILD_DIR)/test-enroll
	./$(BUILD_DIR)/test-enroll

$(BUILD_DIR)/test-enroll: test_enroll.c src/enroll.c src/identity.c include/tg_enroll.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ test_enroll.c src/enroll.c src/identity.c $(OPENSSL_LIBS)

test-wire: $(BUILD_DIR)/test-wire
	./$(BUILD_DIR)/test-wire

test-relay: $(BUILD_DIR)/test-relay
	./$(BUILD_DIR)/test-relay

test-tls: $(BUILD_DIR)/test-tls
	./$(BUILD_DIR)/test-tls

test-session: $(BUILD_DIR)/test-session
	./$(BUILD_DIR)/test-session

test-streams: $(BUILD_DIR)/test-streams
	./$(BUILD_DIR)/test-streams

test-config: $(BUILD_DIR)/test-config
	./$(BUILD_DIR)/test-config

d2ktg: $(BUILD_DIR)/d2ktg

DC_MAP_SRC = src/general_map.c src/dc_map.c src/mtproto_auth.c src/mtproto_config.c src/mtproto_crypto.c src/mtproto_encrypted.c src/mtproto_probe.c
CLIENT_SRC = $(DC_MAP_SRC) src/quic.c src/config.c src/tls.c src/ws.c src/ws_pump.c src/identity.c src/register.c src/enroll.c src/net.c src/wire.c src/tunnel.c src/listener.c src/streams.c src/queue.c src/session.c
CLIENT_HDR = ../runtime/d2k_meta_names.h src/mtproto_auth_keys.inc $(wildcard include/*.h) ../runtime/d2k_runtime.h ../runtime/d2k_protocol.h

.PHONY: test-client
test: test-client
test-client: $(BUILD_DIR)/test-client
	./$(BUILD_DIR)/test-client
$(BUILD_DIR)/test-client: test_client.c src/main.c $(CLIENT_SRC) $(CLIENT_HDR)
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -pthread -o $@ test_client.c $(CLIENT_SRC) $(OPENSSL_LIBS) -lz

$(BUILD_DIR)/d2ktg: $(CLIENT_HDR) src/main.c $(CLIENT_SRC)
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -pthread -o $@ $(filter %.c,$^) $(OPENSSL_LIBS) -lz

$(BUILD_DIR)/test-wire: test_wire.c src/wire.c include/tg_wire.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_wire.c src/wire.c

$(BUILD_DIR)/test-relay: test_relay.c src/ws.c src/identity.c src/net.c include/tg_ws.h include/tg_identity.h include/tg_net.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ test_relay.c src/ws.c src/identity.c src/net.c $(OPENSSL_LIBS)


$(BUILD_DIR)/test-tls: test_tls.c ../files/tg-roots.pem src/tls.c src/ws.c src/ws_pump.c src/identity.c src/register.c src/enroll.c src/net.c src/wire.c src/tunnel.c src/listener.c src/streams.c src/queue.c src/session.c include/tg_tls.h include/tg_ws.h include/tg_register.h include/tg_identity.h include/tg_net.h include/tg_tunnel.h include/tg_streams.h include/tg_listener.h include/tg_session.h include/tg_wire.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -pthread -o $@ test_tls.c src/tls.c src/ws.c src/ws_pump.c src/identity.c src/register.c src/enroll.c src/net.c src/wire.c src/tunnel.c src/listener.c src/streams.c src/queue.c src/session.c $(OPENSSL_LIBS)

$(BUILD_DIR)/test-session: test_session.c src/session.c src/wire.c src/identity.c include/tg_session.h include/tg_wire.h include/tg_identity.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ test_session.c src/session.c src/wire.c src/identity.c $(OPENSSL_LIBS)

$(BUILD_DIR)/test-streams: test_streams.c src/listener.c src/streams.c src/queue.c include/tg_listener.h include/tg_streams.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ test_streams.c src/listener.c src/streams.c src/queue.c

$(BUILD_DIR)/test-config: test_config.c src/config.c include/tg_config.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ test_config.c src/config.c $(OPENSSL_LIBS)

arm64:
	../scripts/build-openssl-tg.sh

clean:
	rm -rf $(BUILD_DIR)

# GCC проверяет весь runtime и тесты с теми же строгими предупреждениями.
.PHONY: gcc-warn
gcc-warn:
	$(MAKE) clean
	$(MAKE) CC=gcc test d2ktg

.PHONY: test-identity
test: test-identity
test-identity: $(BUILD_DIR)/test-identity
	./$(BUILD_DIR)/test-identity
$(BUILD_DIR)/test-identity: test_identity.c src/identity.c include/tg_identity.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ test_identity.c src/identity.c $(OPENSSL_LIBS)

# Real local socket closure and output backpressure exercise private ownership.
TUNNEL_TEST_SRC = test_tunnel_lifetime.c src/ws.c src/ws_pump.c src/listener.c src/streams.c src/queue.c src/wire.c src/session.c src/identity.c
TUNNEL_TEST_HDR = include/tg_tunnel.h include/tg_ws.h include/tg_streams.h include/tg_listener.h include/tg_session.h include/tg_wire.h
.PHONY: test-tunnel-lifetime san-tunnel-lifetime
test: test-tunnel-lifetime
test-tunnel-lifetime: $(BUILD_DIR)/test-tunnel-lifetime
	./$(BUILD_DIR)/test-tunnel-lifetime
$(BUILD_DIR)/test-tunnel-lifetime: $(TUNNEL_TEST_SRC) src/tunnel.c $(TUNNEL_TEST_HDR)
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -o $@ $(TUNNEL_TEST_SRC) $(OPENSSL_LIBS)
san-tunnel-lifetime: $(BUILD_DIR)/test-tunnel-lifetime-san
	./$(BUILD_DIR)/test-tunnel-lifetime-san
$(BUILD_DIR)/test-tunnel-lifetime-san: $(TUNNEL_TEST_SRC) src/tunnel.c $(TUNNEL_TEST_HDR)
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -o $@ $(TUNNEL_TEST_SRC) $(OPENSSL_LIBS)

.PHONY: test-quic
test: test-quic
test-quic: $(BUILD_DIR)/test-quic
	./$(BUILD_DIR)/test-quic
$(BUILD_DIR)/test-quic: test_quic.c src/quic.c include/tg_quic.h
	mkdir -p $(BUILD_DIR)
	$(CC) $(CPPFLAGS) $(OPENSSL_CFLAGS) $(CFLAGS) -pthread -o $@ $(filter %.c,$^) $(OPENSSL_LIBS)
