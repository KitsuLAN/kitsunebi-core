# SPDX-License-Identifier: AGPL-3.0-or-later
"""Private declarations matching http/ffi/include/kitsunebi.h."""
import ctypes as c
import os
from pathlib import Path

Handle = c.c_void_p
Progress = c.CFUNCTYPE(c.c_int32, Handle, c.c_uint64, c.c_uint64)


class SourceReport(c.Structure):
    _fields_ = [("requests", c.c_uint64), ("body_bytes", c.c_uint64),
                ("payload_bytes", c.c_uint64), ("unique_bytes", c.c_uint64),
                ("shortened", c.c_uint64), ("failed", c.c_uint32)]


class ParallelReport(c.Structure):
    _fields_ = [("sources", SourceReport * 8), ("duplicate_bytes", c.c_uint64),
                ("source_count", c.c_uint32)]


class Result(c.Structure):
    _fields_ = [("code", c.c_uint32), ("http_status", c.c_uint32), ("sequence", c.c_uint64)]


class Hash(c.Structure):
    _fields_ = [("data", c.c_uint8 * 32)]


class Bytes(c.Structure):
    _fields_ = [("data", c.c_void_p), ("len", c.c_size_t)]


class BatchItem(c.Structure):
    _fields_ = [("hash", Hash), ("status", c.c_uint16), ("bytes", Bytes)]


class Blob(c.Structure):
    _fields_ = [("root", Hash), ("size", c.c_uint64)]


class Text(c.Structure):
    _fields_ = [("data", c.c_void_p), ("length", c.c_size_t)]

    def copy(self):
        return c.string_at(self.data, self.length).decode("utf-8")


class Info(c.Structure):
    _fields_ = [
        ("name", Text), ("version", Text), ("notes", Text),
        ("sequence", c.c_uint64), ("files", c.c_size_t), ("includes", c.c_size_t),
        ("root", Hash),
    ]


class File(c.Structure):
    _fields_ = [("path", Text), ("blob", Blob)]


class Access(c.Structure):
    _fields_ = [(name, c.c_char_p) for name in ("issuer", "owner", "ns", "scope", "passport")]


class Snapshot(c.Structure):
    _fields_ = [
        ("manifest", Hash), ("revision", c.c_uint64), ("created_at", c.c_uint64),
        ("restored_from", c.c_uint64), ("branch", c.c_char * 129),
        ("author", c.c_uint8 * 128), ("author_len", c.c_size_t),
    ]


class Branch(c.Structure):
    _fields_ = [("branch", c.c_char * 129), ("revision", c.c_uint64)]


class BranchPage(c.Structure):
    _fields_ = [("items", Branch * 100), ("count", c.c_size_t), ("next", c.c_char * 129)]


class HistoryPage(c.Structure):
    _fields_ = [("items", Snapshot * 100), ("count", c.c_size_t), ("next", c.c_uint64)]


class Event(c.Structure):
    _fields_ = [("snapshot", Snapshot), ("kind", c.c_uint32)]


class Publication(c.Structure):
    _fields_ = [("snapshot", Snapshot), ("replayed", c.c_uint32)]


def load(path):
    if path is None:
        path = os.environ.get("KITSUNEBI_HTTP_LIBRARY")
    if not path or not Path(path).is_absolute():
        raise ValueError("Provide an absolute library path or set KITSUNEBI_HTTP_LIBRARY")
    lib = c.CDLL(os.fspath(path))

    def bind(name, result, *args):
        fn = getattr(lib, "kn_" + name)
        fn.argtypes = args
        fn.restype = result
        return fn

    if bind("abi_version", c.c_uint32)() != 1:
        raise RuntimeError("Expected Kitsunebi HTTP ABI v1")
    text, out = c.c_char_p, c.POINTER(Handle)
    bind("client_new", Result, text, text, out)
    bind("client_free", None, Handle)
    bind("release", Result, Handle, text, text, text, c.c_uint64, out)
    bind("manifest_get", Result, Handle, c.POINTER(Hash), out)
    bind("manifest_free", None, Handle)
    bind("manifest_info", Result, Handle, c.POINTER(Info))
    bind("manifest_file", Result, Handle, c.c_size_t, c.POINTER(File))
    bind("manifest_include", Result, Handle, c.c_size_t, c.POINTER(Hash))
    blob = (Handle, c.POINTER(Blob), c.POINTER(Access))
    bind("read", Result, *blob, c.c_uint64, c.POINTER(c.c_uint8), c.c_size_t)
    bind("download", Result, *blob, text, Progress, Handle)
    if hasattr(lib, "kn_download_parallel"):
        bind("download_parallel", Result, Handle, c.POINTER(Blob), c.POINTER(text),
             c.c_size_t, text, Progress, Handle, c.POINTER(ParallelReport))
    if not hasattr(lib, "kn_snapshot_get"):
        raise RuntimeError("Rebuild kitsunebi-http-ffi with snapshot support")
    auth = (Handle, text, text)
    bind("upload", Result, *auth, c.c_char_p, c.c_size_t, c.POINTER(Hash))
    bind("private_manifest", Result, *auth, c.POINTER(Hash), out)
    bind("branches", Result, *auth, text, c.POINTER(BranchPage))
    if not hasattr(lib, "kn_subscribe"):
        raise RuntimeError("Rebuild kitsunebi-http-ffi with subscriptions (0.4.0+)")
    bind("subscribe", Result, *auth, text, c.c_uint64, out)
    bind("subscription_free", None, Handle)
    bind("subscription_poll", Result, Handle, c.c_uint32, c.POINTER(Event))
    bind("subscription_ack", Result, Handle, c.c_uint64)
    bind("subscription_cursor", Result, Handle, c.POINTER(c.c_uint64))
    bind("subscription_renew", Result, Handle, text)
    bind("snapshot_get", Result, *auth, text, c.c_uint64, c.POINTER(Snapshot))
    bind("history", Result, *auth, text, c.c_uint64, c.POINTER(HistoryPage))
    bind("publish", Result, *auth, text, c.c_uint64, text, c.POINTER(Hash),
         c.c_uint64, c.POINTER(Publication))
    if not hasattr(lib, "kn_upload_batch"):
        raise RuntimeError("Rebuild kitsunebi-http-ffi with batch support (0.3.0+)")
    bind("upload_batch", Result, *auth, c.POINTER(Bytes), c.c_size_t, c.c_size_t, out)
    bind("download_batch", Result, *auth, c.POINTER(Hash), c.c_size_t, out)
    bind("batch_count", c.c_size_t, Handle)
    bind("batch_get", Result, Handle, c.c_size_t, c.POINTER(BatchItem))
    bind("batch_free", None, Handle)
    return lib
