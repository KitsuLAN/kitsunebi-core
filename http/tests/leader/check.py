# SPDX-License-Identifier: AGPL-3.0-or-later
from concurrent.futures import ThreadPoolExecutor
from os import environ as env

from kitsunebi_http import Access, Client, Code, Error

ns, read, url = env["KN_NS"], env["KN_READ"], env["KN_URL"]
with Client(url) as c:
    assert [b.branch for b in c.branches(ns, env["KN_ALL"]).items] == ["draft", "main"]
    assert c.branches(ns, env["KN_ALL"], "draft").items == c.branches(ns, read).items
    try:
        c.snapshot(ns, read, "draft")
        raise AssertionError("Wrong branch accepted")
    except Error as e:
        assert e.http_status == 403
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

print("Rust, C, C++, Python: snapshot interoperability OK")
