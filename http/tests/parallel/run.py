# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run from http with a test build of the adjacent Kitsunebi node."""
from contextlib import ExitStack
from pathlib import Path
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(os.getenv("NODE_DIR", "../../kitsunebi")) / "examples/download_bench"))
sys.path.insert(0, "python/src")
from parallel import node, relay
from kitsunebi_http import Blob, Client


def check(path, binary):
    path = path / (binary.name + "-nodes" if binary else "python-nodes")
    path.mkdir()
    with ExitStack() as stack:
        nodes = [stack.enter_context(node(path / str(i))) for i in range(3)]
        info = nodes[0][0]
        assert all(n["hash"] == info["hash"] for n, _ in nodes)
        urls = [stack.enter_context(relay(*n, 0.002, i == 1)) for i, n in enumerate(nodes)]
        out = path / "file"
        if binary:
            subprocess.run([binary, info["hash"], str(info["size"]), out, *urls],
                           check=True, timeout=60)
        else:
            with Client(urls[0]) as client:
                blob = Blob(bytes.fromhex(info["hash"]), info["size"])
                report = client.download_parallel(blob, out, urls[1:])
            assert [s.failed for s in report.sources] == [False, True, False]
            assert all(0 < s.unique_bytes <= s.payload_bytes <= s.body_bytes for s in report.sources)
            assert sum(s.unique_bytes for s in report.sources) == blob.size
        assert out.stat().st_size == info["size"]
        assert nodes[1][1].wait(timeout=5) != 0
        print(binary.name if binary else "Python", "OK", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        lib = Path(os.environ.get("CARGO_TARGET_DIR", work / "target")).resolve()
        subprocess.run(["cargo", "build", "--release", "--locked", "-p", "kitsunebi-http-ffi",
                        "--target-dir", lib], check=True)
        lib = lib / "release"
        suffix = "dylib" if sys.platform == "darwin" else "so"
        os.environ["KITSUNEBI_HTTP_LIBRARY"] = str(lib / f"libkitsunebi_http_ffi.{suffix}")
        for compiler, lang, standard in [("cc", "c", "c11"), ("c++", "c++", "c++17")]:
            binary = work / standard
            subprocess.run([compiler, "-x", lang, "-std=" + standard, "-Wall", "-Wextra", "-Werror",
                            "-pedantic", "tests/parallel/check.c", "-Iffi/include", f"-L{lib}",
                            f"-Wl,-rpath,{lib}", "-lkitsunebi_http_ffi", "-o", binary], check=True)
            check(work, binary)
        check(work, None)
