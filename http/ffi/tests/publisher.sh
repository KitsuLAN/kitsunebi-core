#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=${CARGO_TARGET_DIR:-target}
if [ "${1:-}" != --built ]; then
    cargo build --locked -p kitsunebi-http-ffi --target-dir "$target"
    cargo build --locked -p kitsunebi-http --bin kn-update --target-dir "$target"
fi
lib=$(cd "$target/debug" && pwd)
set -- -Wall -Wextra -Werror -pedantic -Iffi/include -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi
"${CC:-cc}" -std=c11 ffi/tests/publisher.c "$@" -o "$work/c"
"${CXX:-c++}" -std=c++17 ffi/tests/publisher.cpp "$@" -o "$work/cpp"
"${CXX:-c++}" -std=c++17 ffi/examples/publisher.cpp "$@" -o "$work/example"
python3 ffi/tests/publisher.py "$lib/kn-update" "$work/c" "$work/cpp" "$work/example"
