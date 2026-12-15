#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# h2put against real HTTP/2 servers as TLS front ends (client certificate required), each proxying to server.py
# (HTTP/1.1, 127.0.0.1:18446), which checks every body against its x-content-sha256: nginx, h2o, Caddy.
# h2o (2.2.6 with LibreSSL: no ECDSA keys, no client-certificate check) and nginx on 18453 use an RSA server
# certificate (ECDHE-RSA, RSA chain check). Also: an RSA server certificate (ECDHE-RSA, RSA chain check), and an answer that comes before the body is in
# (Caddy answers /deny/ with 401 without reading the body).
# Containers (host network) are removed at the end. Run ./run.sh once first (it makes out/pki and the binaries).
set -u
cd "$(dirname "$0")"
make -s || exit 1
P=out/pki
[ -f $P/ca.pem ] || { echo "run ./run.sh first (PKI)"; exit 1; }
# RSA PKI for the ECDHE-RSA case
if [ ! -f $P/rsa-ca.pem ]; then
	openssl req -x509 -newkey rsa:3072 -nodes -keyout $P/rsa-ca.key -subj /CN=h2put-rsa-ca -days 30 -out $P/rsa-ca.pem
	openssl req -newkey rsa:2048 -nodes -keyout $P/rsa-server.key -subj /CN=localhost -out $P/rsa-server.csr
	printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > $P/rsa-server.ext
	openssl x509 -req -sha384 -in $P/rsa-server.csr -CA $P/rsa-ca.pem -CAkey $P/rsa-ca.key -CAcreateserial -days 30 \
		-extfile $P/rsa-server.ext -out $P/rsa-server.pem
	chmod a+r $P/*
fi 2>/dev/null
mkdir -p out/interop
cat > out/interop/nginx.conf <<'CONF'
worker_processes 1;
error_log /dev/stderr warn;
pid /tmp/nginx.pid;
events {}
http {
    access_log off;
    client_body_temp_path /tmp/nginx-body;
    proxy_temp_path /tmp/nginx-proxy;
    client_max_body_size 0;
    ssl_client_certificate /t/out/pki/ca.pem;
    ssl_verify_client on;
    server {
        listen 127.0.0.1:18450 ssl;
        http2 on;
        ssl_certificate /t/out/pki/server.pem;
        ssl_certificate_key /t/out/pki/server.key;
        location / { proxy_pass http://127.0.0.1:18446; }
    }
    server {
        listen 127.0.0.1:18453 ssl;
        http2 on;
        ssl_certificate /t/out/pki/rsa-server.pem;
        ssl_certificate_key /t/out/pki/rsa-server.key;
        location / { proxy_pass http://127.0.0.1:18446; }
    }
}
CONF
cat > out/interop/h2o.conf <<'CONF'
listen:
  host: 127.0.0.1
  port: 18451
  ssl:
    certificate-file: /t/out/pki/rsa-server.pem
    key-file: /t/out/pki/rsa-server.key
hosts:
  default:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:18446/
CONF
cat > out/interop/Caddyfile <<'CONF'
{
	auto_https off
	admin off
}
https://localhost:18452 {
	bind 127.0.0.1
	tls /t/out/pki/server.pem /t/out/pki/server.key {
		client_auth {
			mode require_and_verify
			trust_pool file /t/out/pki/ca.pem
		}
	}
	handle /deny/* {
		respond "denied" 401
	}
	reverse_proxy 127.0.0.1:18446
}
CONF
N="h2put-interop"
cleanup() { for s in be nginx h2o caddy; do docker rm -f $N-$s >/dev/null 2>&1; done; }
cleanup
trap cleanup EXIT
mkdir -p out/recv
docker run -d --name $N-be --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/tmp/py \
	-v "$PWD:/t:ro" -v "$PWD/out/recv:/t/out/recv" -w /t python:3.12-slim sh -c '
	pip install -q --target /tmp/py hypercorn >/dev/null 2>&1 &&
	exec python -m hypercorn --bind 127.0.0.1:18446 server:app' >/dev/null
docker run -d --name $N-nginx --network host -v "$PWD:/t:ro" nginx:alpine nginx -c /t/out/interop/nginx.conf -g 'daemon off;' >/dev/null
docker run -d --name $N-h2o --network host -v "$PWD:/t:ro" lkwg82/h2o-http2-server h2o -c /t/out/interop/h2o.conf >/dev/null
docker run -d --name $N-caddy --network host -v "$PWD:/t:ro" caddy:alpine caddy run --config /t/out/interop/Caddyfile --adapter caddyfile >/dev/null
for i in $(seq 90); do
	(echo | openssl s_client -connect 127.0.0.1:18446 >/dev/null 2>&1; curl -s -o /dev/null http://127.0.0.1:18446/) && break
	sleep 1
done
sleep 3
T=out/h2put_test
for s in "nginx 18450 $P/ca.pem" "h2o 18451 $P/rsa-ca.pem" "caddy 18452 $P/ca.pem" "nginx-rsa 18453 $P/rsa-ca.pem"; do
	set -- $s
	echo "== $1: 2 MB PUT, then 12 x 300 KB and 2 empty bodies on one connection each"
	$T localhost $2 $3 $P/client.der $P/client.p8.der 2097152 1 | grep -E 'RESULT|connected|E:'
	$T localhost $2 $3 $P/client.pem $P/client.key 300000 12 2>&1 | grep -E 'RESULT|E:'
	$T localhost $2 $3 $P/client.pem $P/client.key 0 2 2>&1 | grep -E 'RESULT|E:'
done
echo "== caddy: 401 before the 4 MB body is in (3 PUTs on one connection)"
H2PUT_PREFIX=/deny H2PUT_EXPECT=401 $T localhost 18452 $P/ca.pem $P/client.pem $P/client.key 4194304 3 2>&1 | grep -E 'RESULT|E:|answered'
echo "== nginx: no client certificate"
$T localhost 18450 $P/ca.pem - - 1000 1 2>&1 | grep -E 'RESULT|E:'
echo "== backend log (bodies checked)"
docker logs $N-be 2>&1 | grep -c 'match=True' | sed 's/^/bodies with a matching sha256: /'
docker logs $N-be 2>&1 | grep 'SERVER' | grep -vc 'match=True' | sed 's/^/bodies that did not match: /'
for s in nginx h2o caddy; do docker logs $N-$s 2>&1 | grep -iE 'error|crit|alert' | grep -v 'client sent no required SSL certificate' | head -3 | sed "s/^/$s log: /"; done
