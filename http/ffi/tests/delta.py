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

# One-group verified replies for the two pinned patches.
import struct
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

c, q = work / "last", work / "second-patch"
data[300] ^= 1
c.write_bytes(data)
second = json.loads(subprocess.check_output([lib / "kn-update", "delta", b, c, q]))
routes = {}
for doc, path in [(result, p), (second, q)]:
    old, new = doc["analysis"]["previous"], doc["analysis"]["target"]
    digest = doc["patch"]["root"]
    base = f"/v1/public/{new}/updates/{old}"
    routes[base] = json.dumps({
        "format": "kitsunebi-update/1", "from": {"blake3": old, "size": len(data)},
        "to": {"blake3": new, "size": len(data)},
        "artifacts": {"knd1": {"blake3": digest, "size": path.stat().st_size}}
    }).encode()
    routes[f"{base}/knd1/{digest}/verified"] = struct.pack("<Q", path.stat().st_size) + path.read_bytes()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = routes.get(self.path, b"")
        self.send_response(200 if body else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


with HTTPServer(("127.0.0.1", 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        subprocess.run([work / "apply", f"http://127.0.0.1:{server.server_port}",
                        info["previous"], info["target"], second["analysis"]["target"],
                        a, dest], check=True, timeout=15)
        assert dest.read_bytes() == c.read_bytes()
    finally:
        server.shutdown()
        thread.join()
