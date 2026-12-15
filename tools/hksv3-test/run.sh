#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds and runs the HKSV3 host tests. Needs the host cc and deps.sh's mbedTLS in src/mbedtls.
set -e
cd "$(dirname "$0")"
rm -f out/fmp4_old.c
make -s
./out/hksv3_test
