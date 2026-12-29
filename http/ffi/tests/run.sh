#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo build --locked -p kitsunebi-http-ffi --target-dir "${CARGO_TARGET_DIR:-target}"
lib=$(cd "${CARGO_TARGET_DIR:-target}/debug" && pwd)
build() {
    "$@" -Wall -Wextra -Werror -pedantic -Iffi/include -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi
}
build "${CC:-cc}" -std=c11 ffi/tests/client.c -o "$work/c"
build "${CXX:-c++}" -std=c++17 ffi/tests/client.cpp -o "$work/cpp"
build "${CC:-cc}" -std=c11 ffi/tests/delivery.c -o "$work/delivery-c"
build "${CXX:-c++}" -std=c++17 ffi/tests/delivery.cpp -o "$work/delivery-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/global.cpp -o "$work/global-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/history.cpp -o "$work/history-cpp"
build "${CXX:-c++}" -std=c++17 ffi/examples/journal.cpp -o "$work/journal-cpp"
python3 ffi/tests/server.py "$work"
cargo build --locked -p kitsunebi-http --bin kn-update --target-dir "${CARGO_TARGET_DIR:-target}"
build "${CXX:-c++}" -std=c++17 ffi/tests/delta.cpp -o "$work/apply"
python3 ffi/tests/delta.py "$work" "$lib"
