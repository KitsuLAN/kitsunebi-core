#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
node=$(cd "${1:-../../kitsunebi}" && pwd)
bench=$PWD/tests/http2
features=http2
flags=
if [ "${KN_WSS:-0}" = 1 ]; then
    features=http2,wss
    flags=-DKN_WSS
fi
cargo build --locked --release -p kitsunebi-http-ffi --features "$features"
lib=$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${CXX:-c++}" -std=c++17 -DKN_HTTP2 $flags -O2 -Wall -Wextra -Werror -pedantic -pthread -Iffi/include "$bench/client.cpp" -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/client"
cd "$work"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=kn-test-ca -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout key.pem -out req.pem 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n' >extensions
openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -CAcreateserial -out cert.pem -days 1 -extfile extensions
cd "$node"
MIX_ENV=test mix run --no-start "$bench/run.exs" "$work"
