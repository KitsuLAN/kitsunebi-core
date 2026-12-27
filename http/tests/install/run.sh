#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
node=$(cd "${1:-../../kitsunebi}" && pwd)
cargo build --locked --release -p kitsunebi-http-ffi
lib=$(cd "${CARGO_TARGET_DIR:-target}/release" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
"${CXX:-c++}" -std=c++17 -O2 -Wall -Wextra -Werror -pedantic -pthread -Iffi/include tests/install/client.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/client"
cd "$node"
MIX_ENV=test mix run --no-start bench/install.exs "$work/client"
