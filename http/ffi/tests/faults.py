# SPDX-License-Identifier: AGPL-3.0-or-later
"""Three loopback origins with a shared, request-ordered fault schedule."""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

work, root = Path(sys.argv[1]), sys.argv[2]
offline = int(os.getenv("KN_STRESS_OFFLINE", "3"))
if offline < 2:
    raise ValueError("KN_STRESS_OFFLINE must allow at least 2 seconds for cooldown")
whole = "bytes=0-32767"
suffix = "bytes=16384-32767"
bodies = {key: (work / "object" / f"verified-{start}").read_bytes()
          for key, start in [(whole, 0), (suffix, 16384)]}


def network(mode):
    calls = []
    lock = threading.Lock()
    finished = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            requested = self.headers.get("Range")
            with lock:
                calls.append((self.server.server_port, requested, time.monotonic()))
                turn = len(calls)
            if self.path != f"/v1/public/{root}/verified" or requested not in bodies:
                self.send_error(400)
                return
            if mode == "outage" and turn > 1 and (
                turn <= 3 or time.monotonic() - calls[2][2] < offline
            ):
                self.send_error(503)
                return
            body = bodies[requested]
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                if mode == "outage" and turn == 1:
                    # Cut the socket inside the second leaf, after the first proof.
                    self.wfile.write(body[:-8192])
                elif mode == "slow" and turn == 1:
                    self.wfile.write(body[:8])
                    finished.wait(6)
                elif mode == "slow" and turn == 2:
                    for byte in body[:120]:
                        self.wfile.write(bytes([byte]))
                        if finished.wait(0.05):
                            break
                else:
                    self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # The SDK abandons slow peers when their budgets expire.

    with ExitStack() as stack:
        urls = []
        for _ in range(3):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
            thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            urls.append(f"http://127.0.0.1:{server.server_port}")
        stack.callback(finished.set)
        subprocess.run([work / "faults", mode, root, *urls, str(offline)],
                       timeout=offline+10, check=True)
    expected = [whole, suffix, suffix, suffix] if mode == "outage" else [whole]*3
    if [r for _, r, _ in calls] != expected or len({p for p, _, _ in calls[:3]}) != 3:
        raise RuntimeError(f"{mode}: unexpected requests {calls}")
    print(f"{mode}: requests={len(calls)} elapsed={calls[-1][2]-calls[0][2]:.3f}s", flush=True)


subprocess.run([work / "faults", "disk", root, work / "object"], timeout=20, check=True)
network("slow")
network("outage")
