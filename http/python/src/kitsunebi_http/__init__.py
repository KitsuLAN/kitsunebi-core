# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synchronous verified downloads and private snapshots via Kitsunebi HTTP ABI v1."""
from __future__ import annotations

import ctypes as c
import os
import threading
import weakref
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Generic, TypeVar

from . import _abi as abi

__all__ = ["Access", "Blob", "Client", "Code", "Error", "File", "Manifest",
           "Branch", "Snapshot", "SnapshotEvent", "Subscription", "Publication", "Page", "BatchItem", "BatchError", "SourceReport", "ParallelReport"]
_Path = str | os.PathLike[str]


class Code(IntEnum):
    INVALID = 1
    TRANSPORT = 2
    HTTP = 3
    LIMIT = 4
    INTEGRITY = 5
    NO_RELEASE = 6
    WITHDRAWN = 7
    STALE = 8
    CANCELLED = 9
    IO = 10
    PANIC = 11
    CONFLICT = 12
    OPERATION_REUSED = 13
    PUBLIC_NAMESPACE = 14


class Error(Exception):
    def __init__(self, result: abi.Result):
        self.code = Code(result.code)
        self.http_status = result.http_status
        self.sequence = result.sequence
        self.current = result.sequence if self.code == Code.CONFLICT else None
        detail = self.current if self.current is not None else self.http_status or self.sequence
        super().__init__(self.code.name + (f" {detail}" if detail else ""))


@dataclass(frozen=True)
class BatchItem:
    hash: bytes
    status: int
    data: bytes = field(repr=False)

    @property
    def ok(self) -> bool:
        return self.status in (200, 201)


class BatchError(Error):
    def __init__(self, result: abi.Result, completed: tuple[BatchItem, ...]):
        super().__init__(result)
        self.completed = completed


def _check(result):
    if result.code:
        raise Error(result)


def _text(value: str) -> bytes:
    if not isinstance(value, str) or "\0" in value:
        raise ValueError("Expected a string without NUL")
    return value.encode("utf-8")


def _uint(value: int, maximum: int = 2**64 - 1) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"Expected an integer in [0, {maximum}]")
    return value


def _hash(root: bytes) -> abi.Hash:
    if not isinstance(root, bytes) or len(root) != 32:
        raise ValueError("Expected 32 bytes of BLAKE3 digest")
    return abi.Hash.from_buffer_copy(root)


@dataclass(frozen=True)
class Blob:
    root: bytes
    size: int

    def _native(self):
        return abi.Blob(_hash(self.root), _uint(self.size))


@dataclass(frozen=True)
class File:
    path: str
    blob: Blob


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    notes: str
    sequence: int
    root: bytes
    files: tuple[File, ...]
    includes: tuple[bytes, ...]


@dataclass(frozen=True)
class Access:
    issuer: str
    owner: str
    namespace: str
    scope: str
    passport: str = field(repr=False)


def _credentials(access):
    if access is None:
        return None
    return abi.Access(_text(access.issuer), _text(access.owner), _text(access.namespace),
                      _text(access.scope), _text(access.passport))


def _copy_manifest(lib, handle):
    info = abi.Info()
    _check(lib.kn_manifest_info(handle, c.byref(info)))
    files, includes = [], []
    for i in range(info.files):
        item = abi.File()
        _check(lib.kn_manifest_file(handle, i, c.byref(item)))
        files.append(File(item.path.copy(), Blob(bytes(item.blob.root.data), item.blob.size)))
    for i in range(info.includes):
        digest = abi.Hash()
        _check(lib.kn_manifest_include(handle, i, c.byref(digest)))
        includes.append(bytes(digest.data))
    return Manifest(info.name.copy(), info.version.copy(), info.notes.copy(),
                    info.sequence, bytes(info.root.data), tuple(files), tuple(includes))


@dataclass(frozen=True)
class Branch:
    branch: str
    revision: int


@dataclass(frozen=True)
class Snapshot:
    branch: str
    revision: int
    manifest: bytes
    author: str
    created_at: int
    restored_from: int | None


@dataclass(frozen=True)
class Publication:
    snapshot: Snapshot
    replayed: bool


_T = TypeVar("_T")
_C = TypeVar("_C")


@dataclass(frozen=True)
class Page(Generic[_T, _C]):
    items: tuple[_T, ...]
    next: _C | None


def _snapshot(s):
    return Snapshot(s.branch.decode(), s.revision, bytes(s.manifest.data),
                    bytes(s.author[:s.author_len]).decode(), s.created_at, s.restored_from or None)


def _revision(n):
    if not _uint(n, 2**63 - 1):
        raise ValueError("Revision numbers start at one")
    return n


class _Owner:
    def __copy__(self):
        raise TypeError("Native handles cannot be copied")

    def __enter__(self):
        if not self._free.alive:
            raise RuntimeError("Handle is closed")
        return self

    def __exit__(self, *_):
        self.close()

    @contextmanager
    def _exclusive(self):
        # CDLL releases the GIL. Reject concurrent close and callback reentry.
        if not self._lock.acquire(blocking=False):
            raise RuntimeError("Handle is busy")
        try:
            yield
        finally:
            self._lock.release()

    def close(self) -> None:
        with self._exclusive():
            self._free()

    @contextmanager
    def _operation(self):
        with self._exclusive():
            if not self._free.alive:
                raise RuntimeError("Handle is closed")
            yield self._handle


@dataclass(frozen=True)
class SnapshotEvent:
    reset: bool
    snapshot: Snapshot | None

    @property
    def revision(self) -> int:
        return self.snapshot.revision if self.snapshot else 0


class Subscription(_Owner):
    """Call ack after applying an event. Close between polls to cancel."""

    def __init__(self, client: Client, namespace: str, passport: str, branch: str, after: int | None):
        if hasattr(self, "_lock"):
            raise RuntimeError("Subscription already initialized")
        self._lib = client._lib
        self._lock = threading.Lock()
        self._handle = abi.Handle()
        cursor = 2**64 - 1 if after is None else _uint(after, 2**63 - 1)
        with client._operation() as handle:
            _check(self._lib.kn_subscribe(handle, _text(namespace), _text(passport),
                                         _text(branch), cursor, c.byref(self._handle)))
        self._free = weakref.finalize(self, self._lib.kn_subscription_free, self._handle)
        self._free.atexit = False

    def poll(self, timeout_ms: int = 1000) -> SnapshotEvent | None:
        event = abi.Event()
        with self._operation() as handle:
            _check(self._lib.kn_subscription_poll(handle, _uint(timeout_ms, 2**32 - 1), c.byref(event)))
        if not event.kind:
            return None
        return SnapshotEvent(event.kind == 2, _snapshot(event.snapshot) if event.snapshot.revision else None)

    def ack(self, revision: int) -> None:
        with self._operation() as handle:
            _check(self._lib.kn_subscription_ack(handle, _uint(revision, 2**63 - 1)))

    def renew(self, passport: str) -> None:
        with self._operation() as handle:
            _check(self._lib.kn_subscription_renew(handle, _text(passport)))

    @property
    def cursor(self) -> int | None:
        out = c.c_uint64()
        with self._operation() as handle:
            _check(self._lib.kn_subscription_cursor(handle, c.byref(out)))
        return None if out.value == 2**64 - 1 else out.value


@dataclass(frozen=True)
class SourceReport:
    requests: int
    body_bytes: int
    payload_bytes: int
    unique_bytes: int
    shortened: int
    failed: bool


@dataclass(frozen=True)
class ParallelReport:
    sources: tuple[SourceReport, ...]
    duplicate_bytes: int


class Client(_Owner):
    """One synchronous operation per client. Use a context manager for cleanup."""

    def __init__(self, base: str, *, cache: _Path | None = None, library: _Path | None = None):
        if hasattr(self, "_lock"):
            raise RuntimeError("Client already initialized")
        self._lib = abi.load(library)
        self._lock = threading.Lock()
        self._handle = abi.Handle()
        directory = None if cache is None else _text(os.fspath(cache))
        _check(self._lib.kn_client_new(_text(base), directory, c.byref(self._handle)))
        self._free = weakref.finalize(self, self._lib.kn_client_free, self._handle)
        # A daemon thread may still be inside a GIL-free native call at exit.
        self._free.atexit = False

    def _document(self, fn, *args):
        with self._operation() as client:
            handle = abi.Handle()
            try:
                _check(fn(client, *args, c.byref(handle)))
                return _copy_manifest(self._lib, handle)
            finally:
                self._lib.kn_manifest_free(handle)

    def release(self, issuer: str, namespace: str, name: str, minimum: int) -> Manifest:
        """Pass the highest sequence already observed for this publisher, namespace and name."""
        return self._document(self._lib.kn_release, _text(issuer), _text(namespace),
                              _text(name), _uint(minimum))

    def manifest(self, root: bytes) -> Manifest:
        return self._document(self._lib.kn_manifest_get, _hash(root))

    def _request(self, fn, result, namespace, passport, *args):
        with self._operation() as client:
            _check(fn(client, _text(namespace), _text(passport), *args, c.byref(result)))
        return result

    def _batch(self, fn, namespace, passport, inputs, *extra):
        with self._operation() as client:
            handle = abi.Handle()
            try:
                result = fn(client, _text(namespace), _text(passport), inputs, len(inputs),
                            *extra, c.byref(handle))
                items = []
                for i in range(self._lib.kn_batch_count(handle)):
                    row = abi.BatchItem()
                    _check(self._lib.kn_batch_get(handle, i, c.byref(row)))
                    data = c.string_at(row.bytes.data, row.bytes.len) if row.bytes.len else b""
                    items.append(BatchItem(bytes(row.hash.data), row.status, data))
                if result.code:
                    raise BatchError(result, tuple(items))
                return tuple(items)
            finally:
                self._lib.kn_batch_free(handle)

    def upload_batch(self, namespace: str, passport: str, data: Iterable[bytes], *,
                     max_bytes: int = 2**21) -> tuple[BatchItem, ...]:
        """Pass the per-request byte limit granted by the upload passport."""
        buffers = tuple(data)
        if not all(type(buf) is bytes for buf in buffers):
            raise TypeError("Expected bytes for each upload")
        inputs = (abi.Bytes * len(buffers))()
        for i, buf in enumerate(buffers):
            # buffers owns the original byte strings until the native call returns.
            inputs[i] = abi.Bytes(c.cast(c.c_char_p(buf), c.c_void_p), len(buf))
        return self._batch(self._lib.kn_upload_batch, namespace, passport, inputs,
                           _uint(max_bytes, c.c_size_t(-1).value))

    def download_batch(self, namespace: str, passport: str,
                       hashes: Iterable[bytes]) -> tuple[BatchItem, ...]:
        """Read full objects, preserving the order and duplicates in hashes."""
        roots = [_hash(h) for h in hashes]
        return self._batch(self._lib.kn_download_batch, namespace, passport,
                           (abi.Hash * len(roots))(*roots))

    def upload(self, namespace: str, passport: str, data: bytes) -> bytes:
        if not isinstance(data, bytes):
            raise TypeError("Expected bytes")
        return bytes(self._request(self._lib.kn_upload, abi.Hash(), namespace, passport,
                                   data, len(data)).data)

    def private_manifest(self, namespace: str, passport: str, root: bytes) -> Manifest:
        return self._document(self._lib.kn_private_manifest, _text(namespace), _text(passport), _hash(root))

    def branches(self, namespace: str, passport: str, after: str | None = None) -> Page[Branch, str]:
        page = self._request(self._lib.kn_branches, abi.BranchPage(), namespace, passport,
                             None if after is None else _text(after))
        return Page(tuple(Branch(b.branch.decode(), b.revision) for b in page.items[:page.count]),
                    page.next.decode() or None)

    def subscribe(self, namespace: str, passport: str, branch: str,
                  after: int | None = None) -> Subscription:
        return Subscription(self, namespace, passport, branch, after)

    def snapshot(self, namespace: str, passport: str, branch: str, revision: int | None = None) -> Snapshot:
        return _snapshot(self._request(self._lib.kn_snapshot_get, abi.Snapshot(), namespace, passport,
                                       _text(branch), 0 if revision is None else _revision(revision)))

    def history(self, namespace: str, passport: str, branch: str,
                before: int | None = None) -> Page[Snapshot, int]:
        page = self._request(self._lib.kn_history, abi.HistoryPage(), namespace, passport,
                             _text(branch), 0 if before is None else _revision(before))
        return Page(tuple(_snapshot(s) for s in page.items[:page.count]), page.next or None)

    def _write(self, namespace, passport, branch, expected, operation, root, revision):
        p = self._request(self._lib.kn_publish, abi.Publication(), namespace, passport,
                          _text(branch), _uint(expected, 2**63 - 2), _text(operation), root, revision)
        return Publication(_snapshot(p.snapshot), bool(p.replayed))

    def publish(self, namespace: str, passport: str, branch: str, expected: int,
                operation: str, root: bytes) -> Publication:
        return self._write(namespace, passport, branch, expected, operation, _hash(root), 0)

    def restore(self, namespace: str, passport: str, branch: str, expected: int,
                operation: str, revision: int) -> Publication:
        return self._write(namespace, passport, branch, expected, operation, None, _revision(revision))

    def read(self, blob: Blob, offset: int, length: int, *, access: Access | None = None) -> bytes:
        """Read exactly length verified bytes, up to 1 MiB."""
        buffer = (c.c_uint8 * _uint(length, 1024 * 1024))()
        with self._operation() as client:
            _check(self._lib.kn_read(client, blob._native(), _credentials(access),
                                     _uint(offset), buffer, length))
        return bytes(buffer)

    def download(self, blob: Blob, destination: _Path, *, access: Access | None = None,
                 progress: Callable[[int, int], bool | None] | None = None) -> None:
        """Return False from progress to cancel. Callback exceptions propagate after Rust returns."""
        self._transfer(self._lib.kn_download, blob, destination, progress, (_credentials(access),))

    def download_parallel(self, blob: Blob, destination: _Path, mirrors: Iterable[str], *,
                          progress: Callable[[int, int], bool | None] | None = None) -> ParallelReport:
        """Verified public download. The primary precedes mirrors in the returned report."""
        if not hasattr(self._lib, "kn_download_parallel"):
            raise RuntimeError("Rebuild kitsunebi-http-ffi with parallel download support")
        if isinstance(mirrors, (str, bytes)):
            raise TypeError("Expected an iterable of mirror URLs")
        urls = []
        for url in mirrors:
            if len(urls) >= 7:
                raise ValueError("At most seven mirrors")
            urls.append(_text(url))
        raw = abi.ParallelReport()
        array = (c.c_char_p * len(urls))(*urls)
        self._transfer(self._lib.kn_download_parallel, blob, destination, progress,
                       (array, len(urls)), c.byref(raw))
        sources = tuple(SourceReport(s.requests, s.body_bytes, s.payload_bytes, s.unique_bytes,
                                     s.shortened, bool(s.failed))
                        for s in raw.sources[:raw.source_count])
        return ParallelReport(sources, raw.duplicate_bytes)

    def _transfer(self, fn, blob, destination, progress, args, *outputs):
        failure = None

        def invoke(_, done, total):
            nonlocal failure
            try:
                return int(progress(done, total) is not False)
            except BaseException as exc:
                failure = exc
                return 0

        callback = abi.Progress() if progress is None else abi.Progress(invoke)
        with self._operation() as client:
            result = fn(client, blob._native(), *args, _text(os.fspath(destination)),
                        callback, None, *outputs)
        if failure is not None:
            raise failure
        _check(result)
