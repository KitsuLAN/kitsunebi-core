# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cli, c, cpp, example = (Path(arg).resolve() for arg in sys.argv[1:])
with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    def run(*args):
        return subprocess.check_output(args, cwd=work, text=True, timeout=60)
    old = hashlib.shake_256(b"publisher-v1").digest(2**21 + 731)
    new = bytes(16384) + old
    for name, data in {"a":old, "b":new, "short":bytes(731), "empty":b"",
                       "left":old[:32768], "right":old[16384:32768]+old[:16384]}.items():
        (work/name).write_bytes(data)
    run(c)
    assert (work/"c-out").read_bytes() == new
    run(cpp)
    report = json.loads(run(cli,"delta","a","b","cli"))
    result = run(example,"a","b","cpp","cpp-out")
    assert result.split()[0] == report["route"]
    assert (work/"cli").read_bytes() == (work/"cpp").read_bytes()
    assert (work/"cpp-out").read_bytes() == new
    print("C11 / C++17 / kn-update OK",result.strip())
