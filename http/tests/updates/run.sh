#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
profile=${KN_PROFILE:-debug}
case "$profile" in
  release) cargo build --release --locked -p kitsunebi-http-ffi -p kitsunebi-delta ;;
  debug) cargo build --locked -p kitsunebi-http-ffi -p kitsunebi-delta ;;
  *) exit 2 ;;
esac
lib=$(cd "${CARGO_TARGET_DIR:-target}/$profile" && pwd)
"${CXX:-c++}" -std=c++17 -Wall -Wextra -Werror -Iffi/include tests/updates/client.cpp -L"$lib" -Wl,-rpath,"$lib" -lkitsunebi_http_ffi -o "$work/client"
cd "${1:-../../kitsunebi}"
KN_TEST_WORKER="$lib/kn-update-worker" MIX_ENV=test mix test test/kitsunebi/updates_test.exs
KITSUNEBI_UPDATE_WORKER="$lib/kn-update-worker" MIX_ENV=test mix run bench/updates.exs "$work"
