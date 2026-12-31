#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
set --
if [ "${KN_TEST_ALL:-0}" = 1 ]; then set -- --all-features; fi
cargo build --locked -p kitsunebi-http-ffi "$@" --target-dir "${CARGO_TARGET_DIR:-target}"
lib=$(cd "${CARGO_TARGET_DIR:-target}/debug" && pwd)
build() {
    if [ "${KN_TEST_ALL:-0}" = 1 ]; then
        set -- "$@" -DKN_SWARM_TCP -DKN_LAN_PAIR -DKN_RECOVERY -DKN_BITTORRENT -DKN_WSS -DKN_HTTP2 -DKN_VAULT
    fi
    "$@" -Wall -Wextra -Werror -pedantic -Iffi/include -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi
}
if [ "${KN_TEST_ALL:-0}" = 1 ]; then
    build "${CXX:-c++}" -std=c++17 ffi/tests/lan.cpp -o "$work/lan"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=test.local \
        -keyout "$work/key.pem" -outform DER -out "$work/card.der" 2>"$work/openssl.log"
    pin=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$work/card.der")
    "$work/lan" "$work" "$pin"
fi
build "${CXX:-c++}" -std=c++17 ffi/tests/relay.cpp -o "$work/relay"
build "${CXX:-c++}" -std=c++17 ffi/tests/portable.cpp -o "$work/portable"
"$work/portable" "$work/assembly"
build "${CXX:-c++}" -std=c++17 ffi/examples/portable.cpp -o "$work/transport"
"$work/transport" "$work/assembly/source" "$work/carrier" "$work/restored"
cmp "$work/assembly/source" "$work/restored"
build "${CC:-cc}" -std=c11 ffi/tests/client.c -o "$work/c"
build "${CXX:-c++}" -std=c++17 ffi/tests/client.cpp -o "$work/cpp"
build "${CC:-cc}" -std=c11 ffi/tests/delivery.c -o "$work/delivery-c"
build "${CXX:-c++}" -std=c++17 -pthread ffi/tests/delivery.cpp -o "$work/delivery-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/global.cpp -o "$work/global-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/history.cpp -o "$work/history-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/journal.cpp -o "$work/journal-cpp"
cargo build --locked -p kitsunebi-http --example ffi-contacts --target-dir "${CARGO_TARGET_DIR:-target}"
python3 ffi/tests/server.py "$work" "$lib/examples/ffi-contacts"
cargo build --locked -p kitsunebi-http --bin kn-update --target-dir "${CARGO_TARGET_DIR:-target}"
build "${CXX:-c++}" -std=c++17 ffi/tests/delta.cpp -o "$work/apply"
python3 ffi/tests/delta.py "$work" "$lib"
sh ffi/tests/publisher.sh --built
