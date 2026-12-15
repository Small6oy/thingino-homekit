# SPDX-License-Identifier: GPL-3.0-or-later
# Host (x86) builds of h2put.c (+ h2c.c), hksv3_crypto.c and ingest.c + their tests, against the same mbedTLS
# sources and configuration rhkd uses.   make -> out/h2put_test out/crypto_test out/ingest_test
SRC := ../../src
MBED := $(SRC)/mbedtls
OUT := out
CC ?= cc
CFLAGS := -O2 -g -Wall -Wno-unused-parameter -std=gnu11 -I$(MBED)/include -I$(SRC)/config -DMBEDTLS_CONFIG_FILE='"rhkd_mbedtls_config.h"' -I$(SRC)/rhkd
MBED_SRCS := $(wildcard $(MBED)/library/*.c)
MOD_SRCS := $(SRC)/rhkd/h2put.c $(SRC)/rhkd/h2c.c $(SRC)/rhkd/hksv3_crypto.c $(SRC)/rhkd/ingest.c
obj = $(patsubst $(SRC)/%.c,$(OUT)/obj/%.o,$(1))
LIBS := $(call obj,$(MBED_SRCS))

all: $(OUT)/h2put_test $(OUT)/crypto_test $(OUT)/ingest_test

$(OUT)/h2put_test: $(OUT)/obj/h2put_test.o $(call obj,$(SRC)/rhkd/h2put.c $(SRC)/rhkd/h2c.c) $(LIBS)
	$(CC) -o $@ $^
$(OUT)/crypto_test: $(OUT)/obj/crypto_test.o $(call obj,$(SRC)/rhkd/hksv3_crypto.c) $(LIBS)
	$(CC) -o $@ $^ -pthread
$(OUT)/ingest_test: $(OUT)/obj/ingest_test.o $(call obj,$(MOD_SRCS)) $(LIBS)
	$(CC) -o $@ $^ -pthread

$(OUT)/obj/%_test.o: %_test.c $(wildcard $(SRC)/rhkd/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(call obj,$(MOD_SRCS)): CFLAGS += -DH2PUT_STANDALONE -Wextra -Wno-unused-parameter -Wno-sign-compare
$(call obj,$(MOD_SRCS)): $(wildcard $(SRC)/rhkd/*.h)
$(call obj,$(MBED_SRCS)): CFLAGS += -w

$(OUT)/obj/%.o: $(SRC)/%.c
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -rf $(OUT)
.PHONY: all clean
