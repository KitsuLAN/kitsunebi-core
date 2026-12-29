# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serve the public v1 fixture, including a one-group Bao response."""
import json
import os
import struct
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sample = json.loads(Path("tests/release.json").read_text())
data = b"Kitsunebi v1\n"
abc = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
work = Path(sys.argv[1])


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        status = 200
        if self.path.startswith("/v1/ns/"):
            if self.headers["Authorization"] == "Bearer fixture":
                body = struct.pack("<Q", len(data)) + data
            else:
                assert self.headers["Authorization"] == "Bearer bad"
                status, body = 401, b""
        elif self.path.startswith("/v1/public/releases/"):
            body = json.dumps({"pointers": [sample[self.server.token]]}).encode()
        elif self.path.endswith(f"/{abc}/verified"):
            body = struct.pack("<Q", 3) + b"abc"
        elif self.path.endswith("/verified"):
            body = struct.pack("<Q", len(data)) + data
        else:
            body = sample["manifest"].encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Unavailable(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_error(503)


with HTTPServer(("127.0.0.1", 0), Handler) as server, HTTPServer(("127.0.0.1", 0), Unavailable) as bad:
    threading.Thread(target=bad.serve_forever, daemon=True).start()
    mirror = f"http://127.0.0.1:{bad.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        digest = json.loads(sample["manifest"])["files"][0]["blake3"]
        subprocess.run([work / "cpp", f"http://127.0.0.1:{server.server_port}",
                        sample["issuer"], "private", digest, mirror], check=True, timeout=30,
                       env=dict(os.environ, KN_TEST_TICKET="fixture"))
        for name, args in [("delivery-c", []), ("delivery-cpp", [work / "local.bin"]),
                           ("global-cpp", [abc, work / "absent.bin"])]:
            if (work / name).exists():
                subprocess.run([work / name, f"http://127.0.0.1:{server.server_port}",
                                digest, *args], check=True, timeout=30)
        for phase in ("live", "withdrawn"):
            server.token = "pointer" if phase == "live" else "withdrawal"
            for binary in ("c", "cpp"):
                out = work / (binary + ".bin")
                subprocess.run([work / binary, f"http://127.0.0.1:{server.server_port}",
                                sample["issuer"], phase, out, mirror], check=True, timeout=30)
                assert out.read_bytes() == data
    finally:
        server.shutdown()
        bad.shutdown()
