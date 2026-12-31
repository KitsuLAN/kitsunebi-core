#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=${CARGO_TARGET_DIR:-target}
set -- --all-features
vault=-DKN_VAULT
if [ "${KN_SWARM_NO_VAULT:-0}" = 1 ]; then
    set -- --features swarm-tcp
    vault=
fi
cargo build --locked -p kitsunebi-http-ffi "$@" --target-dir "$target"
cargo build --locked -p kitsunebi-http --example ffi-contacts --target-dir "$target"
lib=$(cd "$target/debug" && pwd)
"${CC:-cc}" -std=c11 -Wall -Wextra -Werror -pedantic -DKN_SWARM_TCP -Iffi/include ffi/tests/swarm.c \
    -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/swarm-c"
"$work/swarm-c"
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -pedantic -pthread -DKN_SWARM_TCP $vault \
    -Iffi/include ffi/tests/swarm.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/swarm"
mkdir "$work/state"
"$work/swarm" "$work/state" prepare
"$lib/examples/ffi-contacts" http://127.0.0.1:8080 "$work/state"
"$work/swarm" "$work/state" run
