# SPDX-License-Identifier: AGPL-3.0-or-later
from concurrent.futures import ThreadPoolExecutor
from os import environ as env

from kitsunebi_http import Access, BatchError, Client, Code, Error

ns, read, url = env["KN_NS"], env["KN_READ"], env["KN_URL"]
with Client(url) as c:
    token = env["KN_UPLOAD"]
    assert c.upload_batch(ns, token, []) == c.download_batch(ns, read, []) == ()
    values = [b"a\0b", b"", b"private"] + [i.to_bytes(2, "big") for i in range(129)]
    up = c.upload_batch(ns, token, iter(values), max_bytes=1_000_000)
    assert len(up) == len(values) and all(item.status == 201 for item in up)
    files = c.download_batch(ns, env["KN_DOWNLOAD"], (item.hash for item in up))
    assert [item.data for item in files] == values and all(item.ok for item in files)
    scoped = c.download_batch(ns, read, [up[0].hash, up[2].hash, up[0].hash])
    assert [item.status for item in scoped] == [200, 403, 200]
    retry = c.download_batch(ns, env["KN_DOWNLOAD"], [i.hash for i in scoped if not i.ok])
    assert len(retry) == 1 and retry[0].data == b"private"
    block = bytes(65536)
    big = c.upload_batch(ns, token, [block, block + b"x", block], max_bytes=1_000_000)
    assert [i.status for i in big] == [201, 413, 201]
    filled = c.download_batch(ns, env["KN_DOWNLOAD"], [big[0].hash] * 34)
    assert len(filled) == 34 and all(i.data == block for i in filled)
    try:
        c.upload_batch(ns, env["KN_TINY"], [b"abc", b"1234"], max_bytes=4)
        raise AssertionError("Expected HTTP 413")
    except BatchError as e:
        assert e.http_status == 413 and len(e.completed) == 1 and e.completed[0].ok
    assert [b.branch for b in c.branches(ns, env["KN_ALL"]).items] == ["draft", "main"]
    assert c.branches(ns, env["KN_ALL"], "draft").items == c.branches(ns, read).items
    try:
        c.snapshot(ns, read, "draft")
        raise AssertionError("Wrong branch accepted")
    except Error as e:
        assert e.http_status == 403
    with c.subscribe(ns, read, "draft", after=2) as stream:
        try:
            stream.poll(3000)
            raise AssertionError("Wrong scope")
        except Error as e:
            assert e.http_status == 403
        stream.renew(env["KN_ALL"])
        event = stream.poll(3000)
        assert event.reset and event.revision == 1 and stream.cursor == 2
        assert stream.poll(0) == event
        stream.ack(1)
        assert stream.cursor == 1
    with c.subscribe(ns, read, "main", after=0) as stream:
        for i in [1, 2]:
            event = stream.poll(3000)
            assert not event.reset and event.snapshot == c.snapshot(ns, read, "main", i)
            stream.ack(event.revision)
        assert stream.poll(10) is None
    original = c.snapshot(ns, read, "main", 1)
    assert original.author == "автор"
    doc = c.private_manifest(ns, read, original.manifest)
    access = Access(env["KN_ISSUER"], "b", ns, "main", read)
    assert c.read(doc.files[0].blob, 0, 3, access=access) == b"a\0b"
    assert c.upload(ns, env["KN_UPLOAD"], b"a\0b") == doc.files[0].blob.root
    restored = c.restore(ns, env["KN_RESTORE"], "main", 2, "undo", 1)
    assert restored.snapshot.manifest == original.manifest
    assert restored.snapshot.restored_from == 1 and restored.snapshot.revision == 3
    assert c.restore(ns, env["KN_RESTORE"], "main", 2, "undo", 1).replayed
    replay = c.publish(ns, env["KN_A"], "main", 0, "init", original.manifest)
    assert replay.replayed and replay.snapshot == original
    second = c.snapshot(ns, read, "main", 2)
    assert second.manifest != original.manifest
    assert c.history(ns, read, "main", 3).items == (second, original)


def race(job):
    token, operation, root = job
    with Client(url) as c:
        try:
            return c.publish(ns, token, "main", 3, operation, root).snapshot.revision
        except Error as e:
            assert e.code == Code.CONFLICT and e.current == 4
            return 0


with ThreadPoolExecutor(2) as pool:
    jobs = [(env["KN_A"], "job1", original.manifest), (env["KN_B"], "job2", second.manifest)]
    assert sorted(pool.map(race, jobs)) == [0, 4]

with Client(url) as c:
    for n in range(4, 101):
        c.publish(ns, env["KN_A"], "main", n, f"page-{n}", original.manifest)
    page = c.history(ns, read, "main")
    assert len(page.items) == 100 and page.next == 2
    tail = c.history(ns, read, "main", page.next)
    assert tail.items == (original,) and tail.next is None

print("Rust, C, C++, Python: snapshots, batches and SSE OK")

if env.get("KN_BATCH_BENCH") == "1":
    from time import perf_counter

    values = [(i.to_bytes(8, "big") + (1).to_bytes(8, "big")) * 16 for i in range(1, 100_001)]
    with Client(url) as c:
        start = perf_counter()
        up = c.upload_batch(ns, token, values, max_bytes=1_000_000)
        written = perf_counter()
        assert len(up) == len(values) and all(item.status == 201 for item in up)
        hashes = [item.hash for item in up]
        assert len(set(hashes)) == len(values)
        before = perf_counter()
        received = c.download_batch(ns, env["KN_DOWNLOAD"], hashes)
        end = perf_counter()
        assert len(received) == len(values)
        assert all(item.status == 200 and item.data == value for item, value in zip(received, values))
        print(f"100000 objects: upload {written-start:.3f}s, download {end-before:.3f}s")
