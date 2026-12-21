# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

CC ?= cc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Werror -pedantic
OPENSSL_CFLAGS ?= $(shell pkg-config --cflags openssl)
OPENSSL_LIBS ?= $(shell pkg-config --libs openssl)
SOURCES = ../telegram/src/identity.c ../telegram/src/net.c
OUT = ../build/relay-enroll

.PHONY: all test
all: $(OUT)/d2k-enroll
$(OUT)/d2k-enroll: main.c ../runtime/d2k_meta_names.h $(SOURCES)
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -I../telegram/include $(OPENSSL_CFLAGS) -o $@ main.c $(SOURCES) $(OPENSSL_LIBS)

test: $(OUT)/test-enroll-server $(OUT)/d2k-enroll
	$(OUT)/test-enroll-server
	python3 test-proxy.py $(OUT)/d2k-enroll
$(OUT)/test-enroll-server: test.c main.c ../runtime/d2k_meta_names.h $(SOURCES) ../telegram/src/enroll.c
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -I../telegram/include $(OPENSSL_CFLAGS) -o $@ test.c $(SOURCES) ../telegram/src/enroll.c $(OPENSSL_LIBS)

.PHONY: map
map: $(OUT)/d2k-map
MAP_SRC = ../telegram/src/general_map.c ../telegram/src/dc_map.c $(wildcard ../telegram/src/mtproto_*.c)
$(OUT)/d2k-map: map.c $(MAP_SRC) $(wildcard ../telegram/include/*.h) ../telegram/src/mtproto_auth_keys.inc
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -I../telegram/include $(OPENSSL_CFLAGS) -o $@ map.c $(MAP_SRC) $(OPENSSL_LIBS) -lz

.PHONY: test-map
test: test-map
test-map: $(OUT)/test-map $(OUT)/d2k-map
	$(OUT)/test-map
$(OUT)/test-map: test-map.c map.c ../telegram/src/general_map.c ../telegram/src/dc_map.c
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) -I../telegram/include -o $@ test-map.c ../telegram/src/general_map.c ../telegram/src/dc_map.c
