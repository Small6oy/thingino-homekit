# h2c host tests

`src/rhkd/h2c.c` is the small HTTP/2 client engine behind `h2put.c` (the HKSV3 upload). It replaced nghttp2:
rhkd only PUTs one object at a time, so it needs the client side of RFC 9113 and the HPACK decoder (RFC 7541) for
the server's answers, nothing else. What the server sends is untrusted, so the decoder and the frame parser are
tested and fuzzed here.

```sh
./run.sh               # unit cases + differential vectors (ASan + UBSan, gcc)
./run.sh fuzz 600      # also libFuzzer for 600 s (clang in a container, image h2c-fuzz-clang)
```

- Unit cases (`h2c_test.c`): Huffman (RFC 7541 C.4 strings, padding rules, EOS), the C.4 request blocks with the
  dynamic table carried over, SETTINGS/PING/WINDOW_UPDATE answers, flow control (stream window from SETTINGS,
  INITIAL_WINDOW_SIZE change on an open stream), padded DATA and HEADERS, 1xx before the final status, an answer
  before the body is complete (RST_STREAM CANCEL), GOAWAY below and at our stream, 40 KB header blocks out as
  HEADERS + CONTINUATION, our request block decoded back, byte-by-byte input, and 33 malformed frames, each with
  the error code RFC 9113 gives it.
- Differential vectors (`gen_vectors.py`): header lists encoded by python-hyper's `hpack` (Huffman on and off,
  incremental indexing, never-indexed fields, table size updates down to 0, evictions, values with every byte
  value), fed as HEADERS or HEADERS + CONTINUATION; every field must come out the same.
- Fuzzing (`h2c_fuzz.c`): the server's byte stream after SETTINGS with a request in flight (the harness keeps
  sending DATA within the windows and starts the next request when a response ends), cut into reads of 1-64
  bytes; and Huffman decoding into a buffer of exactly the documented size. Seeds: `make_seeds.py`.

Server interop (TLS + client certificate, PUT bodies checked by SHA-256): `../h2put-test/run.sh` (hypercorn)
and `../h2put-test/interop.sh` (nginx, h2o, Caddy as HTTP/2 front ends).
