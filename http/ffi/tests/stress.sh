#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
target=${CARGO_TARGET_DIR:-target}
cargo build --locked -p kitsunebi-http --example ffi-stress --target-dir "$target"
if [ -z "${KN_STRESS_LIB:-}" ]; then
    cargo build --locked --release -p kitsunebi-http-ffi --all-features --target-dir "$target"
fi
lib=$(cd "${KN_STRESS_LIB:-$target/release}" && pwd)
case "${1:-all}" in
    all) apps="tests/stress examples/journal tests/faults" ;;
    faults) apps=tests/faults ;;
    *) echo "usage: sh ffi/tests/stress.sh [all|faults]" >&2; exit 2 ;;
esac
for app in $apps; do
    "${CXX:-c++}" -std=c++17 -O2 -Wall -Wextra -Werror -pedantic -pthread -Iffi/include \
        "ffi/$app.cpp" -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/${app##*/}"
done
root=$("$target/debug/examples/ffi-stress" "$work/object")
if [ "${1:-all}" = all ]; then
    python3 ffi/tests/stress.py "$work" "$root"
fi
python3 ffi/tests/faults.py "$work" "$root"
