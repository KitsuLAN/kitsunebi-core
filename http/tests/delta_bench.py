# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from http after building kn-update in release mode. No network."""
import os
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import zlib


def cases():
    size = 16 << 20
    a = hashlib.shake_256(b"delta-1").digest(size)
    b = bytearray(a)
    for i in range(0, size, 16384):
        b[i] ^= 1
    yield "scatter", a, b
    yield "rotate", a, a[-1:] + a[:-1]
    yield "unrelated", a, hashlib.shake_256(b"delta-2").digest(size)
    a = b"".join(hashlib.sha256(i.to_bytes(4, "big")).digest() * 32
                 for i in range(1, 16385))
    mid = size // 2
    b = a[:mid] + b"*" * 2048 + a[mid + 2048:]
    yield "edit", a, b
    yield "deflate6", zlib.compress(a, 6), zlib.compress(b, 6)
    yield "deflate1-9", zlib.compress(a, 1), zlib.compress(a, 9)
    def blocks(data):
        return b"".join(zlib.compress(data[i:i+65536], 6)
                        for i in range(0, len(data), 65536))
    yield "blocks", blocks(a), blocks(b)


with tempfile.TemporaryDirectory() as work:
    src, dst, patch = (Path(work) / p for p in ("a", "b", "patch"))
    print("zlib", zlib.ZLIB_RUNTIME_VERSION)
    print("case target aligned mapped patch proof route ms")
    for case, a, b in cases():
        src.write_bytes(a)
        dst.write_bytes(b)
        start = time.monotonic()
        result = json.loads(subprocess.check_output(
            ["target/release/kn-update", "delta", src, dst, patch]))
        elapsed = (time.monotonic() - start) * 1000
        assert patch.stat().st_size == result["patch"]["size"]
        print(case, len(b), result["analysis"]["aligned"]["data_bytes"],
              result["analysis"]["mapped"]["data_bytes"], patch.stat().st_size,
              result["delta"]["proof_bytes"], result["route"], round(elapsed, 1))
        patch.unlink()

# Optional larger case. Two complete synthetic inputs, generation in 1 MiB windows.
if os.environ.get("KN_DELTA_GIB") == "1":
    with tempfile.TemporaryDirectory() as work:
        src, dst, patch = (Path(work) / p for p in ("a", "b", "patch"))
        with src.open("wb") as old, dst.open("wb") as new:
            for i in range(1024):
                block = bytearray(hashlib.shake_256(i.to_bytes(4, "big")).digest(1 << 20))
                old.write(block)
                for pos in range(0, len(block), 16384):
                    block[pos] ^= 1
                new.write(block)
        start = time.monotonic()
        result = json.loads(subprocess.check_output(
            ["target/release/kn-update", "delta", src, dst, patch]))
        print("GiB", json.dumps(result), "seconds", round(time.monotonic() - start, 3))
