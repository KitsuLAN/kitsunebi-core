#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo build --locked -p kitsunebi-http-ffi --release
lib=$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd)
case $(uname) in
  Darwin) ext=dylib ;;
  *) ext=so ;;
esac
export KITSUNEBI_HTTP_LIBRARY="$lib/libkitsunebi_http_ffi.$ext"
build() {
    "$@" -Wall -Wextra -Werror -pedantic -Iffi/include -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi
}
build "${CC:-cc}" -std=c11 tests/leader/check.c -o "$work/c"
build "${CXX:-c++}" -std=c++17 tests/leader/check.cpp -o "$work/cpp"
cargo test --locked --test leader -- --ignored
"$work/c"
"$work/cpp"
PYTHONPATH=python/src PYTHONDONTWRITEBYTECODE=1 "${PYTHON:-python3}" tests/leader/check.py
