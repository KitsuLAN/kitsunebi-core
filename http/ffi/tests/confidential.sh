#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=${CARGO_TARGET_DIR:-target}
for feature in confidential vault; do
    cargo build --locked -p kitsunebi-http-ffi --features "$feature" --target-dir "$target"
    lib=$(cd "$target/debug" && pwd)
    set -- -Wall -Wextra -Werror -pedantic -Iffi/include -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi
    if [ "$feature" = vault ]; then
        "${CXX:-c++}" -std=c++17 ffi/examples/vault.cpp "$@" -o "$work/vault"
        python3 ffi/tests/vault.py "$work/vault"
        set -- -DKN_VAULT "$@"
    fi
    "${CC:-cc}" -std=c11 ffi/tests/confidential.c "$@" -o "$work/c"
    "$work/c"
    "${CXX:-c++}" -std=c++17 ffi/examples/confidential.cpp "$@" -o "$work/cpp"
    python3 ffi/tests/vault.py "$work/cpp" confidential
done
