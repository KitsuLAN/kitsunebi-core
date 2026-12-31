# SPDX-License-Identifier: AGPL-3.0-or-later
"""Serve the public v1 fixture, including a one-group Bao response."""
import json
import os
import struct
import subprocess
import sys
import threading
import time
import statistics
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sample = json.loads(Path("tests/release.json").read_text())
data = b"Kitsunebi v1\n"
abc = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
work = Path(sys.argv[1])


class Handler(BaseHTTPRequestHandler):
    def do_PUT(self):
        assert self.path.startswith("/v1/ns/demo/packs/") and self.path.endswith("/unpack")
        assert self.headers["Authorization"] == "Bearer fixture"
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert body.startswith(b"KNF1") and body.endswith(b"abc")
        # Echo the correct container and count but substitute the manifest.
        result = json.dumps({"pack": self.path.split("/")[-2], "files": 2,
                             "manifest": "0"*64, "unique": 1}).encode()
        self.send_response(201)
        self.send_header("Content-Length", str(len(result)))
        self.end_headers()
        self.wfile.write(result)

    def do_POST(self):
        assert self.path == "/v1/ns/demo/batch/upload"
        assert self.headers["Authorization"] == "Bearer fixture"
        body = self.rfile.read(int(self.headers["Content-Length"]))
        assert body == b"KNB1\0\1" + bytes.fromhex(abc) + struct.pack(">I", 3) + b"abc"
        result = body[:38] + struct.pack(">HI", 201, 0)
        self.send_response(200)
        self.send_header("Content-Length", str(len(result)))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self.wfile.write(result)

    def do_GET(self):
        if getattr(self.server, "staging", False):
            self.server.received.append(self.path.split("/")[-2])
            if len(self.server.received) == 2:
                self.server.blocked.set()
                self.server.release.wait(15)
                return
        if getattr(self.server, "measure", False):
            self.server.requests += 1
            time.sleep(0.020)
        status = 200
        if self.path.startswith("/v1/ns/"):
            if self.headers["Authorization"] == "Bearer fixture":
                body = struct.pack("<Q", len(data)) + data
            else:
                assert self.headers["Authorization"] == "Bearer bad"
                status, body = 401, b""
        elif self.path == "/v1/public/releases/public/demo":
            body = json.dumps({"pointers": [contacts["pointer"]]}).encode()
        elif self.path == "/v1/public/sources/public":
            body = json.dumps({"sources": [contacts["sources"]]}).encode()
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
        contacts = json.loads(subprocess.check_output(
            [sys.argv[2], f"http://127.0.0.1:{server.server_port}"], timeout=10))
        os.environ["KN_FIXTURE_ISSUER"] = contacts["issuer"]
        (work / "relay-state").mkdir()
        (work / "relay-state" / "manifest").write_bytes(sample["manifest"].encode())
        subprocess.run([work / "relay", work / "relay-state", f"http://127.0.0.1:{server.server_port}",
                        contacts["issuer"]], check=True, timeout=30)
        digest = json.loads(sample["manifest"])["files"][0]["blake3"]
        tree = work / "pack-fixture"
        tree.mkdir()
        (tree / "a").write_bytes(b"abc")
        (tree / "b").write_bytes(b"abc")
        os.environ["KN_TEST_PACK_TREE"] = str(tree)
        subprocess.run([work / "cpp", f"http://127.0.0.1:{server.server_port}",
                        sample["issuer"], "private", digest, mirror], check=True, timeout=30,
                       env=dict(os.environ, KN_TEST_TICKET="fixture"))
        for name, args in [("delivery-c", []), ("delivery-cpp", [work / "local.bin"]),
                           ("global-cpp", [abc, work / "absent.bin"])]:
            if (work / name).exists():
                subprocess.run([work / name, f"http://127.0.0.1:{server.server_port}",
                                digest, *args], check=True, timeout=30)
        if (work / "history-cpp").exists():
            server.measure = True
            server.requests = 0
            local = work / "history.bin"
            local.write_bytes(data)
            times = {21: [], 0: []}
            for i in range(5):
                for expected in (21, 0):
                    before = server.requests
                    out = subprocess.check_output(
                        [work / "history-cpp", f"http://127.0.0.1:{server.server_port}",
                         digest, local, work / f"profile-{i}"], timeout=30)
                    estimate, charged, us = map(int, out.split())
                    assert estimate == charged == expected
                    assert server.requests - before == int(expected > 0)
                    times[expected].append(us)
            server.measure = False
            for n, samples in times.items():
                print(f"history bytes={n} median_us={statistics.median(samples)} runs={samples}")
        if (work / "journal-cpp").exists():
            server.staging = True
            server.received = []
            server.blocked = threading.Event()
            server.release = threading.Event()
            dest = work / "installed"
            dest.write_bytes(b"previous")
            cmd = [work / "journal-cpp", f"http://127.0.0.1:{server.server_port}",
                   digest, abc, work / "journal", dest]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE) as child:
                try:
                    assert server.blocked.wait(10)
                finally:
                    child.kill()
                    child.wait(timeout=5)
                    server.release.set()
                assert child.stdout.read().strip() == b"pending=16 network=32 journal=80"
            assert dest.read_bytes() == b"previous"
            assert subprocess.check_output(cmd, timeout=15).strip() == b"pending=3 network=11 journal=35"
            assert dest.read_bytes() == data
            assert subprocess.check_output(cmd, timeout=15).strip() == b"pending=0 network=0 journal=0"
            assert subprocess.check_output(cmd + ["compact"], timeout=15).strip() == b"pending=0 network=0 journal=0"
            assert dest.read_bytes() == data
            stage = work / "journal"
            assert not [p for p in stage.glob("*.knj1") if not p.name.endswith(".tags.knj1")]
            assert [p.stat().st_size for p in stage.glob("*.part")] == [3]
            assert [p.stat().st_size for p in stage.glob("*.tags.knj1")] == [32]
            assert server.received == [digest, abc, abc]
            # A consumed target is staged anew, the other remains available.
            assert subprocess.check_output(cmd + ["compact"], timeout=15).strip() == b"pending=13 network=21 journal=45"
            assert server.received == [digest, abc, abc, digest]
            assert dest.read_bytes() == data
            packed = cmd + ["packed"]
            assert subprocess.check_output(packed, timeout=15).strip() == b"pending=16 network=32 journal=160"
            assert [p.stat().st_size for p in stage.glob("packed-*.knj1")] == [160]
            assert subprocess.check_output(packed, timeout=15).strip() == b"pending=0 network=0 journal=0"
            assert subprocess.check_output(cmd + ["promote"], timeout=15).strip() == b"promoted"
            assert sum(p.stat().st_size for p in stage.glob("packed-*.knj1")) == 0
            assert server.received == [digest, abc, abc, digest, digest, abc]
            assert dest.read_bytes() == data
            server.staging = False
            print("journal crash + retry + offline replay + compact + packed OK")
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
