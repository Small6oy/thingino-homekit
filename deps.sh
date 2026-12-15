#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Fetch rhkd's third-party sources into src/ at pinned commits and apply our patches.
# Our own code (src/rhkd, src/pal-thingino) is tracked in this repo; everything fetched here is not.
#
#   ./deps.sh            build dependencies (HomeKitADK, mbedtls, raptor-ipc, opus, faac)
#   ./deps.sh --ref      also the reference-only sources (raptor, raptor-hal, raptor-common)
set -eu
cd "$(dirname "$0")/src"

fetch() { # name url commit
	if [ ! -d "$1/.git" ]; then
		git clone -q "$2" "$1"
	fi
	git -C "$1" fetch -q origin "$3" 2>/dev/null || git -C "$1" fetch -q origin
	git -C "$1" checkout -q "$3"
	echo "$1 @ $(git -C "$1" rev-parse --short HEAD)"
}

fetch_tar() { # name url sha256   (release tarball, checked against its sha256)
	if [ "$(cat "$1/.sha256" 2>/dev/null)" != "$3" ]; then
		rm -rf "$1" "$1.tar.tmp"
		curl -fsSL "$2" -o "$1.tar.tmp"
		if command -v sha256sum >/dev/null; then sum=$(sha256sum "$1.tar.tmp"); else sum=$(shasum -a 256 "$1.tar.tmp"); fi
		if [ "${sum%% *}" != "$3" ]; then
			echo "$1: sha256 mismatch (${sum%% *})" >&2
			rm -f "$1.tar.tmp"
			exit 1
		fi
		mkdir "$1"
		tar -xf "$1.tar.tmp" -C "$1" --strip-components=1
		rm -f "$1.tar.tmp"
		echo "$3" > "$1/.sha256"
	fi
	echo "$1 @ $(basename "$2")"
}

patch_dir() { # name
	for p in ../patches/"$1"/*.patch; do
		[ -f "$p" ] || continue
		git -C "$1" -c user.name=deps -c user.email=deps@localhost am -q "$PWD/$p"
		echo "  applied $(basename "$p")"
	done
}

# Build dependencies
fetch HomeKitADK https://github.com/apple/HomeKitADK.git fb201f98f5fdc7fef6a455054f08b59cca5d1ec8
patch_dir HomeKitADK
fetch mbedtls https://github.com/Mbed-TLS/mbedtls.git 2fc8413bfcb51354c8e679141b17b3f1a5942561 # v2.28.10
fetch raptor-ipc https://github.com/gtxaspec/raptor-ipc.git 00810bb7b91c3e21210b5a76d43748a23758f36a
# HKSV audio: Opus (raptor's live-view ring) -> PCM -> AAC-LC; Opus decode is also what talkback needs.
fetch opus https://github.com/xiph/opus.git ddbe48383984d56acd9e1ab6a090c54ca6b735a6 # v1.5.2
fetch faac https://github.com/knik0/faac.git 78d8e0141600ac006a94ac6fd5601f599fa5b65b # 1_30

# Reference only (protocol/ring behaviour, upstream fixes). Fixes go on branches in the fork clones
# under workspace/projects/ — see ../upstream/upstream.md (Repos and workflow).
if [ "${1:-}" = "--ref" ]; then
	fetch raptor https://github.com/gtxaspec/raptor.git 101fb359f941d4f8724c74af8617477f00bd4520
	fetch raptor-hal https://github.com/gtxaspec/raptor-hal.git 9f096647a17e45abb638d89dbd502022c782be0f
	fetch raptor-common https://github.com/gtxaspec/raptor-common.git ab1f9fd40dc917388449c201a0945c051587f4fb
fi
