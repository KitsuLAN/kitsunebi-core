// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <cstdlib>

int main() {
    kitsunebi::Client c(std::getenv("KN_URL"));
    const std::string ns = std::getenv("KN_NS"), read = std::getenv("KN_READ");
    const std::string doc = std::getenv("KN_SECOND"), b = std::getenv("KN_B");
    auto up = c.upload_batch(ns, std::getenv("KN_UPLOAD"), {{97, 0, 98}, {}, {42}});
    assert(up.size() == 3 && up[0].ok());
    auto files = c.download_batch(ns, read, {up[0].hash, up[1].hash, up[0].hash});
    assert(files[0].data == std::vector<uint8_t>({97, 0, 98}));
    assert(files[1].status == 403 && !files[1].ok() && files[2].data == files[0].data);
    try {
        c.upload_batch(ns, std::getenv("KN_TINY"), {{1, 2, 3}, {1, 2, 3, 4}}, 4);
        assert(false);
    } catch (const kitsunebi::BatchError& e) {
        assert(e.result.http_status == 413 && e.completed.size() == 1);
    }
    auto root = c.upload(ns, std::getenv("KN_UPLOAD"), {doc.begin(), doc.end()});
    try {
        c.publish(ns, b, "main", 0, "stale", root);
        assert(false);
    } catch (const kitsunebi::Error& e) {
        assert(e.result.code == KN_CONFLICT && e.result.sequence == 1);
    }
    auto head = c.snapshot(ns, read, "main");
    assert(head.author == "автор");
    auto stream = c.subscribe(ns, read, "main", 1);
    assert(!stream.poll(100));
    auto p = c.publish(ns, b, "main", head.revision, "edit", root);
    auto event = stream.poll(3000);
    assert(event && !event->reset && event->snapshot && event->revision() == 2);
    stream.ack(event->revision());
    assert(stream.cursor() == 2);
    stream.close();
    assert(!p.replayed && p.snapshot.revision == 2);
    assert(c.private_manifest(ns, read, root).version == "2");
    assert(c.history(ns, read, "main").items.size() == 2);
    assert(c.publish(ns, std::getenv("KN_FORK"), "draft", 0, "fork", root).snapshot.revision == 1);
    assert(c.branches(ns, read).items.size() == 1);
}
