# SPDX-License-Identifier: AGPL-3.0-or-later
import hashlib
import json
from pathlib import Path
import subprocess
import sys

work, lib = map(Path, sys.argv[1:])
a, b, p, dest = (work / name for name in ("old", "new", "delta", "dest"))
data = bytearray(hashlib.shake_256(b"ffi").digest(16384))
a.write_bytes(data)
data[4] ^= 1
b.write_bytes(data)
dest.write_bytes(b"keep")
result = json.loads(subprocess.check_output([lib / "kn-update", "delta", a, b, p]))
info = result["analysis"]
subprocess.run([work / "apply", info["previous"], str(a.stat().st_size), info["target"],
                str(info["size"]), result["patch"]["root"], str(result["patch"]["size"]),
                a, p, dest], check=True)
assert dest.read_bytes() == b.read_bytes()
