# SPDX-License-Identifier: AGPL-3.0-or-later
import copy
import json
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from kitsunebi_http import Access, Blob, Client, Code, Error

SAMPLE = json.loads((Path(__file__).resolve().parents[2] / "tests/release.json").read_text())
DATA = b"Kitsunebi v1\n"
ISSUER = SAMPLE["issuer"]
NS = "pagucha:demo"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        status = 200
        auth = self.headers.get("Authorization")
        self.server.requests.append((self.path, auth))
        if self.path.startswith("/v1/public/releases/"):
            body = json.dumps({"pointers": [SAMPLE[self.server.token]]}).encode()
        elif self.path.startswith("/v1/ns/") and auth != "Bearer fixture":
            status, body = 403, b""
        elif self.path.endswith("/verified"):
            body = struct.pack("<Q", len(DATA)) + self.server.content
        else:
            body = SAMPLE["manifest"].encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.server.server_close)
        cls.addClassCleanup(cls.server.shutdown)

    def setUp(self):
        self.server.content = DATA
        self.server.token = "pointer"
        self.server.requests = []
        self.client = Client(self.base)
        self.addCleanup(self.client.close)
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.out = Path(directory.name) / "файл.txt"

    def release(self, minimum=0):
        return self.client.release(ISSUER, NS, "demo", minimum)

    def test_parallel(self):
        blob = self.release().files[0].blob
        self.out.write_bytes(b"old")
        with self.assertRaises(Error) as err:
            self.client.download_parallel(blob, self.out, [], progress=lambda n, _: not n)
        self.assertEqual(err.exception.code, Code.CANCELLED)
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.client.download_parallel(blob, self.out, [], progress=lambda *_: self.client.close())
        with self.assertRaises(ValueError):
            self.client.download_parallel(blob, self.out, [self.base] * 8)
        with self.assertRaises(TypeError):
            self.client.download_parallel(blob, self.out, self.base)
        self.assertEqual(self.out.read_bytes(), b"old")
        with HTTPServer(("127.0.0.1", 0), Handler) as bad:
            bad.requests = []
            bad.content = b"X" * len(DATA)
            threading.Thread(target=bad.serve_forever, daemon=True).start()
            try:
                events = []
                with Client(f"http://127.0.0.1:{bad.server_port}") as client:
                    report = client.download_parallel(blob, self.out, [self.base],
                                                      progress=lambda n, _: events.append(n))
            finally:
                bad.shutdown()
        self.assertEqual(events, [0, len(DATA)])
        self.assertEqual(self.out.read_bytes(), DATA)
        failed, good = report.sources
        self.assertTrue(failed.failed)
        self.assertFalse(good.failed)
        self.assertEqual((failed.unique_bytes, good.unique_bytes), (0, len(DATA)))
        self.assertEqual((good.requests, good.shortened, report.duplicate_bytes), (1, 0, 0))
        self.assertEqual((good.body_bytes, good.payload_bytes), (8 + len(DATA), len(DATA)))

    def test_release_lifetime_and_cache(self):
        release = self.release()
        self.assertEqual((release.name, release.sequence, release.version), ("demo", 1, "1"))
        self.assertEqual(release.includes, ())
        self.assertEqual(self.client.manifest(release.root).files, release.files)
        self.client.close()
        file, = release.files
        self.assertEqual(file.path, "demo.txt")
        with Client(self.base, cache=self.out.parent / "cache") as client:
            self.assertEqual(client.read(file.blob, 1, 4), b"itsu")
            client.download(file.blob, self.out)
            count = len(self.server.requests)
            client.download(file.blob, self.out)
            self.assertEqual(len(self.server.requests), count)
        self.assertEqual(self.out.read_bytes(), DATA)

    def test_sequence_and_identity(self):
        with self.assertRaises(Error) as err:
            self.client.release("wrong", NS, "demo", 0)
        self.assertEqual(err.exception.code, Code.NO_RELEASE)
        with self.assertRaises(Error) as err:
            self.release(2)
        self.assertEqual(err.exception.code, Code.STALE)
        self.server.token = "withdrawal"
        with self.assertRaises(Error) as err:
            self.release()
        self.assertEqual((err.exception.code, err.exception.sequence), (Code.WITHDRAWN, 2))

    def test_access(self):
        blob = self.release().files[0].blob
        access = Access(ISSUER, "1", NS, "demo", "fixture")
        self.assertNotIn("fixture", repr(access))
        self.assertEqual(self.client.read(blob, 0, len(DATA), access=access), DATA)
        self.client.download(blob, self.out, access=access)
        self.assertEqual(self.out.read_bytes(), DATA)
        with self.assertRaises(Error) as err:
            self.client.read(blob, 0, 1, access=Access(ISSUER, "1", NS, "demo", "expired"))
        self.assertEqual((err.exception.code, err.exception.http_status), (Code.HTTP, 403))
        self.client.read(blob, 0, 1)
        self.assertIsNone(self.server.requests[-1][1])
        self.assertFalse(any("fixture" in path for path, _ in self.server.requests))

    def test_progress_cancel_corruption_and_reentry(self):
        blob = self.release().files[0].blob
        self.out.write_bytes(b"old")
        with self.assertRaises(Error) as err:
            self.client.download(blob, self.out, progress=lambda n, _: n == 0)
        self.assertEqual(err.exception.code, Code.CANCELLED)
        with self.assertRaisesRegex(RuntimeError, "busy"):
            self.client.download(blob, self.out, progress=lambda *_: self.client.close())
        self.server.content = b"x" * len(DATA)
        with self.assertRaises(Error) as err:
            self.client.download(blob, self.out)
        self.assertEqual(err.exception.code, Code.INTEGRITY)
        self.assertEqual(self.out.read_bytes(), b"old")
        self.server.content = DATA
        events = []
        self.client.download(blob, self.out, progress=lambda *pair: events.append(pair))
        self.assertEqual(events, [(0, 13), (13, 13)])

    def test_inputs(self):
        with self.assertRaises(ValueError):
            Client(self.base, library="relative.so")
        with self.assertRaises(ValueError):
            self.client.manifest(b"short")
        with self.assertRaises(ValueError):
            self.release(2**64)
        blob = Blob(bytes(32), 13)
        for start, size in [(-1, 0), (0, -1), (2**64, 1), (0, 1024**2+1)]:
            with self.assertRaises(ValueError):
                self.client.read(blob, start, size)
        with self.assertRaises(ValueError):
            self.client.download(blob, "dest\0x")
        with self.assertRaises(TypeError):
            copy.copy(self.client)
        self.client.close()
        self.client.close()
        with self.assertRaisesRegex(RuntimeError, "closed"):
            self.release()
        self.assertFalse(self.server.requests)
