# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the C++17 example in independent processes against a one-group loopback fixture."""
import http.server
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time

class Node(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        assert self.path == "/v1/ns/closed/blob"
        data = self.rfile.read(int(self.headers["Content-Length"]))
        assert len(data) == 747 and bytes([57])*32 not in data
        self.server.ciphertext = data
        self.server.root = (self.server.work / "root").read_bytes().hex()
        self.reply(201, ('{"size":747,"blake3":"%s"}' % self.server.root).encode())

    def do_GET(self):
        assert self.path == "/v1/ns/closed/blob/" + self.server.root + "/verified"
        if self.headers["Authorization"] == "Bearer revoked":
            self.reply(401, b"")
            return
        assert self.headers["Authorization"] == "Bearer synthetic"
        self.reply(200, (747).to_bytes(8, "little") + self.server.ciphertext)

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp, http.server.HTTPServer(("127.0.0.1", 0), Node) as server:
    server.work = work = Path(tmp)
    url = "http://127.0.0.1:%s" % server.server_port
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def run(mode):
        start = time.monotonic()
        subprocess.run([binary, mode, url], cwd=work, check=True, timeout=90)
        print(mode, round((time.monotonic()-start)*1000), "ms")

    try:
        run("send")
        if sys.argv[2:] == ["confidential"]:
            run("restore")
        else:
            shutil.copytree(work/"phone", work/"restored")
            shutil.rmtree(work/"phone")
            run("password")
            (work/"key").unlink()
            run("personal")
            shutil.rmtree(work/"restored")
            (work/"replacement").unlink()
            run("account")
    finally:
        server.shutdown()
