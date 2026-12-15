// SPDX-License-Identifier: GPL-3.0-or-later
// libFuzzer target for h2c.c: everything a server sends is untrusted.
// Input byte 0 picks the mode:
//   even: a connection after the server's SETTINGS with a request in flight (stream 1, 64 KB body pending);
//         the rest is the server's byte stream, cut into reads whose sizes come from byte 1. After every read
//         the harness takes h2c's output, sends DATA while the windows allow and, once a response ended,
//         starts the next request, so the request/response paths run too.
//   odd:  Huffman decoding of the rest into a buffer of exactly the documented size.
#include "h2c.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;
    if (data[0] & 1) {
        size_t n = size - 1;
        char* out = malloc(n * 8 / 5 + 1);
        if (out) {
            long r = h2c_huff_decode(data + 1, n, out);
            if (r > (long) (n * 8 / 5 + 1))
                abort();
            free(out);
        }
        return 0;
    }
    static uint8_t body[65536];
    static const h2c_nv req[] = { { ":method", "PUT" },  { ":scheme", "https" },   { ":authority", "x.example" },
                                  { ":path", "/a/b/c" }, { "content-length", "65536" } };
    h2c_t c;
    if (h2c_init(&c)) {
        h2c_free(&c);
        return 0;
    }
    const uint8_t settings[9] = { 0, 0, 0, 4, 0, 0, 0, 0, 0 };
    h2c_recv(&c, settings, 9);
    h2c_request(&c, req, 5, 1);
    size_t step = (size_t) data[1] % 64 + 1, sent = 0;
    for (size_t off = 2; off < size && !c.dead;) {
        size_t k = size - off < step ? size - off : step;
        h2c_recv(&c, data + off, k);
        off += k;
        size_t n;
        h2c_out(&c, &n);
        h2c_sent(&c, n);
        size_t room = h2c_data_room(&c, sizeof body - sent);
        if (room) {
            if (h2c_data(&c, body + sent, room, sent + room == sizeof body) == 0)
                sent += room;
        }
        if (c.remote_end || c.reset) {
            h2c_end_request(&c, H2C_CANCEL);
            if (h2c_can_request(&c)) {
                h2c_request(&c, req, 5, 1);
                sent = 0;
            }
        }
        h2c_out(&c, &n);
        h2c_sent(&c, n);
    }
    h2c_free(&c);
    return 0;
}
