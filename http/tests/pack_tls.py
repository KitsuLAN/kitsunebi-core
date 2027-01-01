# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run after cargo build --bin kn-pack. No external network or persistent keys."""
import http.server
import json
import os
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile
import threading

kn = Path(__file__).resolve().parents[1] / "target/debug/kn-pack"


class Upload(http.server.BaseHTTPRequestHandler):
    def answer(self, body, status, mime):
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        assert self.headers["Authorization"] == "Bearer fixture"
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert body == pack.read_bytes()
        self.answer(json.dumps(dict(blake3=root, size=len(body))).encode(), 201, "application/json")

    def do_POST(self):
        assert self.path == "/v1/ns/demo/batch/upload"
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert body.startswith(b"KNB1") and body.endswith(b"abc")
        self.answer(body[:38] + struct.pack(">HI", 201, 0), 200, "application/octet-stream")


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    tree = path / "tree"
    tree.mkdir()
    (tree / "one").write_bytes(b"abc")
    pack = path / "one.knf"
    root = subprocess.check_output([kn, "create", tree, pack], text=True).strip()
    for name in ("local", "other"):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=" + name, "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:FALSE", "-keyout", name + ".key",
                        "-out", name + ".pem"], cwd=tmp, stderr=subprocess.PIPE, check=True)
    (path / "bad").write_text("no cert")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path / "local.pem", path / "local.key")
    with http.server.HTTPServer(("127.0.0.1", 0), Upload) as server:
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        for host, ca, ok in [("127.0.0.1", None, False), ("127.0.0.1", "other.pem", False),
                             ("localhost", "local.pem", False), ("127.0.0.1", "bad", False),
                             ("127.0.0.1", "local.pem", True)]:
            env = dict(os.environ)
            env.pop("SSL_CERT_FILE", None)
            if ca:
                env["SSL_CERT_FILE"] = str(path / ca)
            url = f"https://{host}:{server.server_port}"
            for cmd in ["upload", "import"]:
                args = [kn, cmd, pack, root, url, "demo"]
                if cmd == "import":
                    args.append("2097152")
                r = subprocess.run(args, input=b"fixture\n", capture_output=True, env=env, timeout=15)
                assert (r.returncode == 0) == ok, (host, ca, cmd, r.stderr)
                assert b"fixture" not in r.stderr
        server.shutdown()
print("kn-pack TLS: upload + batch import OK")
