# SPDX-License-Identifier: GPL-3.0-or-later
# Test server for h2put / ingest: HTTP/2 over TLS, client certificate REQUIRED (hypercorn, see run.sh).
# h2put mode (request has x-content-sha256): 201 when sha256(body) matches the header, else 422.
# ingest mode (no such header): every object is stored as out/recv/NNNN and logged to out/recv/log.txt as
#   "NNNN status path content-type x-extinf-duration". Paths under /deny/ get 401; under /flaky/ every
#   odd-numbered request for a path gets 503 (so each object succeeds on its retry).
import hashlib, os, sys, collections

RECV = os.environ.get("RECV", "/t/out/recv")
counter = 0
seen = collections.Counter()


async def app(scope, receive, send):
    global counter
    if scope["type"] == "lifespan":
        while True:
            m = await receive()
            if m["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif m["type"] == "lifespan.shutdown":
                await send({"type": "lifespan.shutdown.complete"})
                return
    h = hashlib.sha256()
    chunks = []
    n = 0
    while True:
        m = await receive()
        body = m.get("body", b"")
        h.update(body)
        chunks.append(body)
        n += len(body)
        if not m.get("more_body"):
            break
    hdrs = {k.decode(): v.decode() for k, v in scope["headers"]}
    path = scope["path"]
    if "x-content-sha256" in hdrs:
        want = hdrs["x-content-sha256"]
        got = h.hexdigest()
        ok = scope["method"] == "PUT" and got == want and int(hdrs.get("content-length", -1)) == n
        status = 201 if ok else 422
        print(f"SERVER {scope['method']} {path} HTTP/{scope['http_version']} conn={scope['client'][1]} "
              f"bytes={n} sha256={got[:16]} match={got == want} ua={hdrs.get('user-agent')!r} -> {status}",
              file=sys.stderr, flush=True)
    else:
        seen[path] += 1
        if "/deny/" in path:
            status = 401
        elif "/flaky/" in path and seen[path] % 2 == 1:
            status = 503
        elif scope["method"] != "PUT" or not hdrs.get("user-agent", "").startswith("HKSV/3.0 "):
            status = 400
        else:
            status = 201
        counter += 1
        os.makedirs(RECV, exist_ok=True)
        with open(f"{RECV}/{counter:04d}", "wb") as f:
            f.write(b"".join(chunks))
        with open(f"{RECV}/log.txt", "a") as f:
            f.write(f"{counter:04d} {status} {path} {hdrs.get('content-type', '-')} "
                    f"{hdrs.get('x-extinf-duration', '-')}\n")
        print(f"INGEST {counter:04d} HTTP/{scope['http_version']} conn={scope['client'][1]} {path} "
              f"{n} bytes -> {status}", file=sys.stderr, flush=True)
    await send({"type": "http.response.start", "status": status, "headers": [(b"content-type", b"text/plain")]})
    await send({"type": "http.response.body", "body": b"" if status < 300 else b"refused"})
