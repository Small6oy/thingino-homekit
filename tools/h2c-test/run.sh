#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# h2c host tests: unit cases + differential HPACK vectors (python-hyper hpack in a python:3.12-slim container),
# then (with "fuzz") libFuzzer in a clang container.
#   ./run.sh               unit tests + vectors
#   ./run.sh fuzz [SECS]   also fuzz for SECS seconds (default 600), corpus kept in out/corpus
set -eu
cd "$(dirname "$0")"
make -s
mkdir -p out
if [ ! -s out/vectors.txt ]; then
	docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/tmp/py -v "$PWD:/t" -w /t python:3.12-slim \
		sh -c 'pip install -q --target /tmp/py hpack >/dev/null 2>&1 && python gen_vectors.py 7 > out/vectors.txt'
fi
./out/h2c_test out/vectors.txt
[ "${1:-}" = fuzz ] || exit 0
SECS=${2:-600}
IMG=h2c-fuzz-clang
docker image inspect $IMG >/dev/null 2>&1 || printf 'FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --no-install-recommends clang libclang-rt-18-dev make python3 && rm -rf /var/lib/apt/lists/*\n' |
	docker build -q -t $IMG - >/dev/null
mkdir -p out/corpus
docker run --rm --name h2c-fuzz -u "$(id -u):$(id -g)" -v "$PWD/../..:/w" -w /w/tools/h2c-test $IMG sh -c "
	python3 make_seeds.py out/seeds && make -s fuzz &&
	./out/h2c_fuzz -max_total_time=$SECS -max_len=4096 -print_final_stats=1 out/corpus out/seeds 2>&1 | tail -25"
