// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <cstdlib>

int main() {
    kitsunebi::Client c(std::getenv("KN_URL"));
    const std::string ns = std::getenv("KN_NS"), read = std::getenv("KN_READ");
    const std::string doc = std::getenv("KN_SECOND"), b = std::getenv("KN_B");
    auto root = c.upload(ns, std::getenv("KN_UPLOAD"), {doc.begin(), doc.end()});
    try {
        c.publish(ns, b, "main", 0, "stale", root);
        assert(false);
    } catch (const kitsunebi::Error& e) {
        assert(e.result.code == KN_CONFLICT && e.result.sequence == 1);
    }
    auto head = c.snapshot(ns, read, "main");
    assert(head.author == "автор");
    auto p = c.publish(ns, b, "main", head.revision, "edit", root);
    assert(!p.replayed && p.snapshot.revision == 2);
    assert(c.private_manifest(ns, read, root).version == "2");
    assert(c.history(ns, read, "main").items.size() == 2);
    assert(c.publish(ns, std::getenv("KN_FORK"), "draft", 0, "fork", root).snapshot.revision == 1);
    assert(c.branches(ns, read).items.size() == 1);
}
