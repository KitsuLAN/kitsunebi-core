// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <iostream>

int main(int argc, char** argv) try {
    if (argc != 5) {
        std::cerr << "publisher OLD NEW PATCH RESTORED\n";
        return 2;
    }
    using namespace kitsunebi;
    auto map = Update::build(argv[1], argv[2]).refine(argv[1], argv[2]);
    auto costs = map.analyze(argv[1], argv[2]);
    auto patch = map.patch(argv[1], argv[2], argv[3]);
    const std::vector<kn_delivery_offer> offers{costs.full, costs.aligned, costs.mapped, patch.offer};
    const char* names[] = {"full", "aligned", "mapped", "delta"};
    auto best = choose_delivery(offers);
    std::cout << names[best] << " data=" << offers[best].data_bytes
              << " moved=" << costs.moved_bytes << " patch=" << patch.blob.size << '\n';
    // Exercise offline replay even when another route costs less.
    Update::replay(map.previous(), map.target(), patch.blob, argv[1], argv[3], argv[4]);
    return 0;
} catch (const kitsunebi::Error& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
