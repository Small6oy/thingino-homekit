#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Accessory database check on the host: runs a cross-built rhkd with --check-db under qemu-user, in both modes with the
# doorbell on and off (every class sensor slot in use). Fails on a duplicate IID or more attributes than kAttributeCount.
#   ./run.sh [path/to/rhkd]    (default ../../build/out/rhkd, T31 mipsel)
set -eu
cd "$(dirname "$0")"
BIN=$(realpath "${1:-../../build/out/rhkd}")
IMG=rhkd-qemu-user
docker image inspect $IMG >/dev/null 2>&1 || docker build -q -t $IMG . >/dev/null
fail=0
for mode in classic hksv3; do
	for bell in false true; do
		out=$(docker run --rm -v "$BIN:/rhkd:ro" -e RHKD_MODE=$mode -e RHKD_DOORBELL=$bell $IMG \
			qemu-mipsel-static /rhkd --check-db 2>&1) || fail=1
		printf '%s\n' "$out" | grep -E "mode, doorbell|IID|attributes" || { printf '%s\n' "$out" | tail -3; fail=1; }
	done
done
[ $fail = 0 ] && echo "db-check: all 4 combinations OK" || { echo "db-check: FAILED"; exit 1; }
