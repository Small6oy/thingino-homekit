#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Host tests for h2put.c, hksv3_crypto.c and ingest.c: throwaway PKI, an HTTP/2 server that requires a client
# certificate (hypercorn in a python:3.12-slim container on the host network, removed at the end), then the cases.
#   ./run.sh            all
#   ./run.sh h2put|crypto|ingest
set -u
cd "$(dirname "$0")"
WHAT=${1:-all}
make -s -j"$(nproc)" || exit 1
P=out/pki
mkdir -p $P out/csr
if [ ! -f $P/ca.der ]; then
	openssl ecparam -name prime256v1 -genkey -noout -out $P/ca.key
	openssl req -x509 -new -key $P/ca.key -subj /CN=h2put-test-ca -days 30 -out $P/ca.pem
	openssl x509 -in $P/ca.pem -outform DER -out $P/ca.der
	openssl ecparam -name prime256v1 -genkey -noout -out $P/server.key
	openssl req -new -key $P/server.key -subj /CN=localhost -out $P/server.csr
	printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > $P/server.ext
	openssl x509 -req -in $P/server.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -days 30 -extfile $P/server.ext -out $P/server.pem
	# Client: P-256 like the hub-issued one; DER cert + PKCS#8 DER key (the form the hub flow hands over) and PEM too.
	openssl ecparam -name prime256v1 -genkey -noout -out $P/client.key
	openssl req -new -key $P/client.key -subj /CN=h2put-test-camera -out $P/client.csr
	printf 'extendedKeyUsage=clientAuth\n' > $P/client.ext
	openssl x509 -req -in $P/client.csr -CA $P/ca.pem -CAkey $P/ca.key -CAcreateserial -days 30 -extfile $P/client.ext -out $P/client.pem
	openssl x509 -in $P/client.pem -outform DER -out $P/client.der
	openssl pkcs8 -topk8 -nocrypt -in $P/client.key -outform DER -out $P/client.p8.der
	# A second CA the server does not know, for the "wrong CA" case.
	openssl ecparam -name prime256v1 -genkey -noout -out $P/other.key
	openssl req -x509 -new -key $P/other.key -subj /CN=other-ca -days 30 -out $P/other.pem
	chmod a+r $P/*
fi 2>/dev/null
printf 'alpn_protocols = ["http/1.1"]\n' > $P/h1.toml

if [ "$WHAT" = all ] || [ "$WHAT" = crypto ]; then
	echo "== hksv3_crypto"
	out/crypto_test | tee out/crypto.txt
	want=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:$(printf '07%.0s' $(seq 32)) \
		-kdfopt 'info:HomeKit 1.0 CMAF Content' HKDF | tr -d ':\n' | tr A-F a-f)
	got=$(sed -n 's/^CONTENTKEY //p' out/crypto.txt)
	[ "$want" = "$got" ] && echo "ok   content key = openssl HKDF ($got)" || echo "FAIL content key $got vs openssl $want"
	openssl req -inform DER -in out/csr/csr.der -verify -noout -subject 2>&1 | sed 's/^/     openssl req: /'
	openssl req -inform DER -in out/csr/csr.der -pubkey -noout > out/csr/pub.pem
	openssl ec -inform DER -in out/csr/key.der -pubout 2>/dev/null | cmp -s - out/csr/pub.pem \
		&& echo "ok   key.der (SEC1) holds the CSR's public key" || echo "FAIL key.der does not match the CSR"
	python3 -c '
import sys
raw = open("out/csr/sig.bin","rb").read()
def i(b):
    b = b.lstrip(b"\0") or b"\0"
    if b[0] & 0x80: b = b"\0" + b
    return b"\x02" + bytes([len(b)]) + b
body = i(raw[:32]) + i(raw[32:])
open("out/csr/sig.der","wb").write(b"\x30" + bytes([len(body)]) + body)'
	openssl dgst -sha256 -verify out/csr/pub.pem -signature out/csr/sig.der out/csr/nonce.bin | sed 's/^/     nonce r||s signature: /'
fi

[ "$WHAT" = crypto ] && exit 0

NAME=h2put-test-server
rm -rf out/recv && mkdir -p out/recv
docker rm -f $NAME >/dev/null 2>&1
docker run -d --name $NAME --network host -u "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/tmp/py \
	-v "$PWD:/t:ro" -v "$PWD/out/recv:/t/out/recv" -w /t python:3.12-slim sh -c '
	pip install -q --target /tmp/py hypercorn >/dev/null 2>&1 &&
	(python -m hypercorn --bind 127.0.0.1:18444 --certfile out/pki/server.pem --keyfile out/pki/server.key \
		--ca-certs out/pki/ca.pem --verify-mode CERT_REQUIRED --config out/pki/h1.toml server:app &) &&
	exec python -m hypercorn --bind 127.0.0.1:18443 --certfile out/pki/server.pem --keyfile out/pki/server.key \
		--ca-certs out/pki/ca.pem --verify-mode CERT_REQUIRED server:app' >/dev/null
BLACKHOLE=
trap 'docker rm -f $NAME >/dev/null 2>&1; [ -n "$BLACKHOLE" ] && kill $BLACKHOLE 2>/dev/null' EXIT
for i in $(seq 90); do
	(echo | openssl s_client -connect 127.0.0.1:18443 >/dev/null 2>&1) && break
	sleep 1
done

if [ "$WHAT" = all ] || [ "$WHAT" = h2put ]; then
	# A port that accepts TCP and never says a word: the dead-link case.
	python3 -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1",18445)); s.listen(4); time.sleep(60)' &
	BLACKHOLE=$!
	T=out/h2put_test
	echo "== h2put 1. one 2 MB PUT (DER client cert + PKCS#8 DER key)"
	$T localhost 18443 $P/ca.pem $P/client.der $P/client.p8.der 2097152 1
	echo "== h2put 2. eight 300 KB PUTs on one connection (PEM client cert + key)"
	$T localhost 18443 $P/ca.pem $P/client.pem $P/client.key 300000 8
	echo "== h2put 3. no client certificate"
	$T localhost 18443 $P/ca.pem - - 1000 1
	echo "== h2put 4. HTTP/1.1-only server (ALPN http/1.1)"
	$T localhost 18444 $P/ca.pem $P/client.der $P/client.p8.der 1000 1
	echo "== h2put 5. server certificate from an unknown CA"
	$T localhost 18443 $P/other.pem $P/client.der $P/client.p8.der 1000 1
	echo "== h2put 6. dead link (TCP accepted, no TLS answer), timeout 5000 ms"
	$T localhost 18445 $P/ca.pem $P/client.der $P/client.p8.der 1000 1
	echo "== h2put 7. empty body"
	$T localhost 18443 $P/ca.pem $P/client.der $P/client.p8.der 0 2
fi

if [ "$WHAT" = all ] || [ "$WHAT" = ingest ]; then
	echo "== ingest"
	out/ingest_test 18443 $P
fi
echo "== server log"
docker logs $NAME 2>&1 | grep -E 'SERVER|INGEST|Error|error' | grep -v 'Running on'
