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
cargo build --locked -p kitsunebi-http --example ffi-contacts --target-dir "$target"
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -pedantic -DKN_RECOVERY -Iffi/include \
  ffi/tests/campaign.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/campaign"
"$work/campaign" "$work/state" prepare
"$lib/examples/ffi-contacts" http://127.0.0.1:8080 "$work/state"
"$work/campaign" "$work/state" run
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -DKN_RECOVERY -Iffi/include \
  ffi/tests/keepers.c -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/keepers"
"$work/keepers" "$work/dest" "$work/keeper-journal"
