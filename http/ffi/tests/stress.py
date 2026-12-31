# SPDX-License-Identifier: AGPL-3.0-or-later
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import signal
import struct
import threading
from pathlib import Path
import subprocess
import sys

work = Path(sys.argv[1])
subprocess.run([work / "stress", work / "object", sys.argv[2],
                os.getenv("KN_STRESS_CYCLES", "100"), os.getenv("KN_STRESS_THREADS", "8"),
                os.getenv("KN_STRESS_RSS", "33554432")],
               check=True, timeout=int(os.getenv("KN_STRESS_TIMEOUT", "300")))

# The journal example stages two objects in order. Interrupt the second
# HTTP response only after the SDK has durably staged the first object.
manifest = json.loads(json.loads(Path("tests/release.json").read_text())["manifest"])
first = manifest["files"][0]["blake3"]
second = "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
objects = {first: b"Kitsunebi v1\n", second: b"abc"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        root = self.path.split("/")[-2]
        self.server.requests.append(root)
        if root not in objects or not self.path.endswith("/verified"):
            self.send_error(404)
            return
        if len(self.server.requests) == 2:
            self.server.blocked.set()
            self.server.release.wait(15)
            return
        data = objects[root]
        response = struct.pack("<Q", len(data)) + data
        self.send_response(200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def crash_test(server, directory, mode):
    directory.mkdir()
    dest = directory / "installed"
    dest.write_bytes(b"previous")
    server.requests = []
    server.blocked = threading.Event()
    server.release = threading.Event()
    cmd = [work / "journal", f"http://127.0.0.1:{server.server_port}",
           first, second, directory / "journal", dest]
    if mode != "standard":
        cmd.append(mode)
    with subprocess.Popen(cmd, stdout=subprocess.PIPE) as child:
        try:
            if not server.blocked.wait(10):
                raise TimeoutError(f"{mode}: no second request, exit={child.poll()}")
            child.kill()
            if child.wait(timeout=5) != -signal.SIGKILL:
                raise RuntimeError(f"{mode}: unexpected exit")
        finally:
            server.release.set()
            if child.poll() is None:
                child.kill()
    if dest.read_bytes() != b"previous" or server.requests != [first, second]:
        raise RuntimeError(f"{mode}: invalid state at interruption")
    # Compact transfers ownership to dest. Submitting the unchanged plan
    # again without telling the planner about dest must fetch first again.
    requests = [first, second, second]
    for pending, network in [(3, 11), (13, 21) if mode == "compact" else (0, 0)]:
        if pending == 13:
            requests.append(first)
        output = subprocess.check_output(cmd, timeout=15, text=True)
        if not output.startswith(f"pending={pending} network={network} "):
            raise RuntimeError(f"{mode}: unexpected plan {output}")
        if dest.read_bytes() != objects[first] or server.requests != requests:
            raise RuntimeError(f"{mode}: publication or traffic mismatch")


repeats = int(os.getenv("KN_STRESS_RESTARTS", "3"))
if repeats < 1:
    raise ValueError("KN_STRESS_RESTARTS must be positive")
with HTTPServer(("127.0.0.1", 0), Handler) as server:
    thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    try:
        for mode in ("standard", "compact", "packed"):
            for i in range(repeats):
                crash_test(server, work / f"{mode}-{i}", mode)
            replay = 13 if mode == "compact" else 0
            print(f"{mode}: {repeats} SIGKILL recoveries, 3 payload bytes per retry, {replay} on unchanged replay")
    finally:
        server.shutdown()
        thread.join()
