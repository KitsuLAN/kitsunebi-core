// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
#include <iostream>

static kn_blob object(const std::string& hex, const char* size) {
    assert(hex.size() == 64);
    kn_blob b{};
    b.size = std::stoull(size);
    for (size_t i = 0; i < 32; ++i)
        b.root.bytes[i] = static_cast<uint8_t>(std::stoul(hex.substr(i*2, 2), nullptr, 16));
    return b;
}

int main(int argc, char** argv) {
    if (argc != 10) return 2;
    const auto previous = object(argv[1], argv[2]);
    const auto target = object(argv[3], argv[4]);
    const auto patch = object(argv[5], argv[6]);
    // The test supplies trusted local objects. Real clients pin hashes in the release.
    kitsunebi::Client client("http://127.0.0.1:1");
    auto session = client.session(target, 0);
    const std::vector<kn_delivery_offer> offers{
        {target.size, 8, 0, 1, 0, target.size},
        {patch.size, 8, 0, 1, previous.size*2 + patch.size*2, target.size + patch.size}
    };
    assert(kitsunebi::choose_delivery(offers) == 1);
    assert(kitsunebi::choose_delivery(offers, {0, 0, UINT64_MAX, target.size}) == 0);
    try {
        session.apply_delta(previous, patch, argv[7], argv[8], argv[9],
                            [](uint64_t done, uint64_t total) { return done < total; });
        return 3;
    } catch (const kitsunebi::Error& e) {
        if (e.result.code != KN_CANCELLED) throw;
    }
    std::ifstream kept(argv[9]);
    std::string line;
    std::getline(kept, line);
    assert(line == "keep");
    kept.close();
    session.apply_delta(previous, patch, argv[7], argv[8], argv[9]);
    std::cout << "KND1 cancel/retry OK\n";
}
