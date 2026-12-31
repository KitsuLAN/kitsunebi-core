#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=${CARGO_TARGET_DIR:-target}
cargo build --locked -p kitsunebi-http-ffi --features recovery --target-dir "$target"
lib=$(cd "$target/debug" && pwd)
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -pedantic -DKN_RECOVERY -Iffi/include \
  ffi/tests/portable.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/test"
"$work/test" "$work/recovery"
