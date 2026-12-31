#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Build the SDK, move its install tree and test without using the source headers.
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cache=${CARGO_TARGET_DIR:-"$work/cargo"}
for mode in all base swarm; do
    case "$mode" in
        all) features=all; require='vault;http2;wss;swarm-tcp;bittorrent;lan-pair;confidential;recovery'; mask=7eff
             if [ "$(uname -s)" = Darwin ]; then mask=7fff; fi ;;
        base) features=; require=; mask=0 ;;
        swarm) features=swarm-tcp; require='swarm-tcp;recovery'; mask=7e28 ;;
    esac
    build="$work/build-$mode"
    prefix="$work/relocated sdk $mode"
    cmake -S ffi -B "$build" -DKITSUNEBI_FEATURES="$features" -DKITSUNEBI_CARGO_TARGET_DIR="$cache"
    cmake --build "$build"
    cmake --install "$build" --prefix "$work/install"
    mv "$work/install" "$prefix"
    app="$work/client-$mode"
    cmake -S "$prefix/share/Kitsunebi/examples/cmake" -B "$app" -DCMAKE_PREFIX_PATH="$prefix" -DREQUIRED_FEATURES="$require"
    cmake --build "$app" --parallel 2
    ctest --test-dir "$app" --output-on-failure
    for exe in c_http cpp_http c_http_static cpp_http_static; do
        "$app/$exe" | grep "features=0x$mask$"
    done
    if [ "$mode" = base ]; then
        if cmake -S ffi/examples/cmake -B "$work/no-vault" -DCMAKE_PREFIX_PATH="$prefix" \
            -DREQUIRED_FEATURES=vault > "$work/missing.log" 2>&1; then
            echo "Unexpected vault in base SDK" >&2
            exit 1
        fi
        grep 'lacks component vault' "$work/missing.log"
    fi
done
