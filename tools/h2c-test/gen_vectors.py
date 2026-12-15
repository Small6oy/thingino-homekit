# SPDX-License-Identifier: GPL-3.0-or-later
# Differential HPACK vectors for h2c_test: header lists encoded by python-hyper's hpack (an independent encoder),
# with and without Huffman, with incremental indexing, never-indexed fields, table size updates and evictions.
# Output (stdout), one record per line:
#   C              a new connection (fresh decoder)
#   B <hex>        a header block
#   H <hex> <hex>  a field the block must decode to (name, value), in order
#   E              end of the block's fields
import random, sys
from hpack import Encoder
from hpack.struct import NeverIndexedHeaderTuple

rnd = random.Random(int(sys.argv[1]) if len(sys.argv) > 1 else 1)
COMMON = [b":status", b"content-type", b"server", b"date", b"content-length", b"x-request-id", b"cache-control",
          b"set-cookie", b"strict-transport-security", b"x-amz-id-2", b"apple-seq", b"via", b"etag"]
VALUES = [b"201", b"200", b"503", b"text/plain", b"application/json", b"nginx", b"h2o/2.3", b"Caddy", b"0",
          b"max-age=31536000; includeSubDomains", b"no-cache", b"Tue, 15 Dec 2026 10:00:00 GMT"]


def rbytes(n, full):
    if full:
        return bytes(rnd.randrange(256) for _ in range(n))
    return bytes(rnd.choice(b"abcdefghijklmnopqrstuvwxyz0123456789-_.:/ =;,") for _ in range(n))


def field():
    r = rnd.random()
    if r < 0.4:
        n = rnd.choice(COMMON)
    else:
        n = rbytes(rnd.randrange(1, 40), False).lower()
    if rnd.random() < 0.4:
        v = rnd.choice(VALUES)
    else:
        v = rbytes(rnd.randrange(0, rnd.choice([10, 100, 600])), rnd.random() < 0.3)
    if rnd.random() < 0.1:
        return NeverIndexedHeaderTuple(n, v)
    return (n, v)


out = []
for conn in range(60):
    out.append("C")
    enc = Encoder()
    for blk in range(rnd.randrange(1, 25)):
        if rnd.random() < 0.15:
            enc.header_table_size = rnd.choice([0, 64, 256, 1024, 4096])
        hdrs = [field() for _ in range(rnd.randrange(0, 20))]
        b = enc.encode(hdrs, huffman=rnd.random() < 0.7)
        out.append("B " + b.hex())
        for h in hdrs:
            out.append("H %s %s" % (bytes(h[0]).hex() or "-", bytes(h[1]).hex() or "-"))
        out.append("E")
print("\n".join(out))
