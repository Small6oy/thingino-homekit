# SPDX-License-Identifier: GPL-3.0-or-later
# Host tests of h2c.c (HTTP/2 client engine of h2put) with ASan + UBSan, and its libFuzzer target.
#   make            -> out/h2c_test
#   make fuzz       -> out/h2c_fuzz (needs clang with libFuzzer; run.sh builds it in a container)
SRC := ../../src
OUT := out
CC ?= cc
SAN := -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer
CFLAGS := -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -std=gnu11 -I$(SRC)/rhkd $(SAN)

all: $(OUT)/h2c_test

$(OUT)/h2c_test: h2c_test.c $(SRC)/rhkd/h2c.c $(SRC)/rhkd/h2c.h
	@mkdir -p $(OUT)
	$(CC) $(CFLAGS) -o $@ h2c_test.c $(SRC)/rhkd/h2c.c

fuzz: $(OUT)/h2c_fuzz
$(OUT)/h2c_fuzz: h2c_fuzz.c $(SRC)/rhkd/h2c.c $(SRC)/rhkd/h2c.h
	@mkdir -p $(OUT)
	clang -O1 -g -std=gnu11 -I$(SRC)/rhkd -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined \
	  -o $@ h2c_fuzz.c $(SRC)/rhkd/h2c.c

clean:
	rm -rf $(OUT)
.PHONY: all fuzz clean
