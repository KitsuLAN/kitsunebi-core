#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
node=$(cd "${1:-../../kitsunebi}" && pwd)
case "${KN_ROUTING_CLIENT:-rust}" in
  rust)
    cargo build --locked --release --example routed
    exe="$(cd "${CARGO_TARGET_DIR:-target}/release/examples" && pwd)/routed"
    ;;
  cpp)
    cargo build --locked --release -p kitsunebi-http-ffi
    lib=$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd)
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    exe="$work/routed"
    "${CXX:-c++}" -std=c++17 -O2 -Wall -Wextra -Werror -pedantic -Iffi/include \
      ffi/examples/routed.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$exe"
    ;;
  *) echo "KN_ROUTING_CLIENT must be rust or cpp" >&2; exit 2 ;;
esac
script="$PWD/tests/routing/node.exs"
cd "$node"
MIX_ENV=test mix run --no-start "$script" "$exe"
