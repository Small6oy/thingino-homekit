# SPDX-License-Identifier: GPL-3.0-or-later
# Host (x86) tests of the HKSV3 pieces without HomeKitADK: hksv3_proto.c (tier table, TLV8 values, commands,
# provisioning) and fmp4.c (H.264 output byte-identical to the last commit's fmp4.c, hvc1/hvcC, prft).
#   make && ./out/hksv3_test      (or ./run.sh)
SRC := ../../src
MBED := $(SRC)/mbedtls
OUT := out
CC ?= cc
CFLAGS := -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -std=gnu11 -I$(MBED)/include -I$(SRC)/config -DMBEDTLS_CONFIG_FILE='"rhkd_mbedtls_config.h"' -I$(SRC)/rhkd
MBED_SRCS := $(wildcard $(MBED)/library/*.c)
MBED_OBJS := $(patsubst $(SRC)/%.c,$(OUT)/obj/%.o,$(MBED_SRCS))
MODS := hksv3_proto tlvb hksv3_crypto fmp4
MOD_OBJS := $(patsubst %,$(OUT)/obj/rhkd/%.o,$(MODS))
# The previous fmp4.c (FMP4_BASE), its symbols renamed old_*, to check that the H.264 path did not change.
OLD_RENAMES := -Dfmp4_buf_free=old_fmp4_buf_free -Dfmp4_find_params=old_fmp4_find_params \
  -Dfmp4_init_segment=old_fmp4_init_segment -Dfmp4_fragment=old_fmp4_fragment
# 4f029aa (v0.11.0): the last commit with the H.264-only fmp4.c.
FMP4_BASE ?= 4f029aa

all: $(OUT)/hksv3_test

$(OUT)/hksv3_test: $(OUT)/obj/hksv3_test.o $(OUT)/obj/fmp4_old.o $(MOD_OBJS) $(MBED_OBJS)
	$(CC) -o $@ $^ -pthread

$(OUT)/fmp4_old.c:
	@mkdir -p $(OUT)
	git show $(FMP4_BASE):src/rhkd/fmp4.c > $@

$(OUT)/obj/fmp4_old.o: $(OUT)/fmp4_old.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -w $(OLD_RENAMES) -c $< -o $@

$(OUT)/obj/hksv3_test.o: hksv3_test.c $(wildcard $(SRC)/rhkd/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/obj/rhkd/%.o: $(SRC)/rhkd/%.c $(wildcard $(SRC)/rhkd/*.h)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/obj/mbedtls/%.o: $(MBED)/%.c
	@mkdir -p $(dir $@)
	@$(CC) $(CFLAGS) -w -c $< -o $@

clean:
	rm -rf $(OUT)
.PHONY: all clean
