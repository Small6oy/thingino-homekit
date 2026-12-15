# SPDX-License-Identifier: GPL-3.0-or-later
# Seed corpus for h2c_fuzz: well-formed server byte streams (and Huffman strings) the fuzzer mutates from.
import os, struct, sys

d = sys.argv[1]
os.makedirs(d, exist_ok=True)


def fr(t, fl, sid, p=b""):
    return struct.pack(">I", len(p))[1:] + bytes([t, fl]) + struct.pack(">I", sid) + p


H = bytes.fromhex
st201 = b"\x08\x03201"
seeds = {
    "ok201": fr(1, 5, 1, st201),
    "ok201_body": fr(1, 4, 1, st201) + fr(0, 1, 1, b"created"),
    "settings_ping": fr(4, 0, 0, H("000400100000000500004000000300000064")) + fr(6, 0, 0, b"12345678") + fr(4, 1, 0),
    "windows": fr(8, 0, 0, H("00010000")) + fr(8, 0, 1, H("00010000")) + fr(1, 4, 1, b"\x88") + fr(0, 9, 1, b"\x02ab\0\0"),
    "continuation": fr(1, 0, 1, H("828684418cf1e3")) + fr(9, 0, 1, H("c2e5f23a")) + fr(9, 4, 1, H("6ba0ab90f4ff")) +
                    fr(0, 1, 1, b""),
    "rfc_c6": fr(1, 4, 1, H("3fe101488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad"
                            "171863c78f0b97c8e9ae82ae43d3")) + fr(0, 1, 1, b"x"),
    "priority_pad": fr(1, 0x2d, 1, b"\x02\0\0\0\x01\x10\x8d\0\0"),
    "early_rst": fr(1, 5, 1, b"\x08\x03401") + fr(3, 0, 1, H("00000000")),
    "goaway": fr(1, 5, 1, st201) + fr(7, 0, 0, H("000000010000000068656c6c6f")),
    "two": fr(1, 5, 1, st201) + fr(1, 4, 3, b"\x08\x03100") + fr(1, 5, 3, b"\x8d"),
    "indexing": fr(1, 5, 1, H("400a637573746f6d2d6b65790d637573746f6d2d686561646572") + b"\x88") +
                fr(1, 5, 3, b"\xbe\x88"),
}
for k, v in seeds.items():
    open(os.path.join(d, k), "wb").write(b"\x00\x40" + v)  # mode byte (even) + read size
    open(os.path.join(d, k + "_bytewise"), "wb").write(b"\x00\x00" + v)
open(os.path.join(d, "huff1"), "wb").write(b"\x01" + H("f1e3c2e5f23a6ba0ab90f4ff"))
open(os.path.join(d, "huff2"), "wb").write(b"\x01" + H("a8eb10649cbf"))
