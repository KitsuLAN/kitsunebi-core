// SPDX-License-Identifier: AGPL-3.0-or-later
// Synthetic crash/restart fixture. Run via sh ffi/tests/run.sh.
#include "kitsunebi.hpp"
#include <iostream>

using namespace kitsunebi;

static kn_delivery_config config(const std::string& digest, uint64_t size) {
    if (digest.size() != 64) throw std::invalid_argument("digest");
    kn_delivery_config c{};
    for (size_t i = 0; i < 32; ++i)
        c.target.root.bytes[i] = uint8_t(std::stoul(digest.substr(i*2, 2), nullptr, 16));
    c.target.size = size;
    c.revision.installation = 42;
    c.network_bps = c.disk_bps = c.verify_bps = c.decode_bps = 1000000;
    c.buffer_budget = 16384;
    c.network_budget = size + 8;
    return c;
}

int main(int argc, char** argv) {
    if (argc != 6 && argc != 7) return 2;
    Client client(argv[1]);
    auto a = config(argv[2], 13);
    auto b = config(argv[3], 3);
    auto first = client.session({a.target.root, a.target.size}, 0);
    auto second = client.session({b.target.root, b.target.size}, 0);
    InstallQueue queue(1, 16384);
    std::vector<kn_delivery_binding> bindings{DeliveryPlan::bind(first, a),
                                              DeliveryPlan::bind(second, b)};
    DeliveryPlan desired(a.revision, {{a.target, 0, 13, 1, 1, 0}, {b.target, 0, 3, 2, 0, 0}});
    // Test key only. Applications load a persistent random secret from secure storage.
    kn_hash secret{};
    secret.bytes[0] = 42;
    if (argc == 7 && std::string(argv[6]) == "promote") {
        DeliveryJournal startup(DeliveryJournal::Packed{2}, argv[4], a.revision.installation, secret);
        DeliveryJournal install(DeliveryJournal::Compact{}, argv[4], a.revision.installation, secret);
        auto remaining = install.promote(startup, queue, desired);
        if (remaining.estimate().pending || startup.resume(desired).estimate().pending != 16)
            return 6;
        install.publish(queue, a.revision, a.target, argv[5]);
        std::cout << "promoted" << std::endl;
        return 0;
    }
    const bool packed = argc == 7 && std::string(argv[6]) == "packed";
    auto journal = packed
        ? DeliveryJournal(DeliveryJournal::Packed{2}, argv[4], a.revision.installation, secret)
        : argc == 7
        ? DeliveryJournal(DeliveryJournal::Compact{}, argv[4], a.revision.installation, secret)
        : DeliveryJournal(argv[4], a.revision.installation, secret);
    if (argc == 7 && !packed) {
        journal.migrate(queue, a.revision, a.target);
        journal.migrate(queue, b.revision, b.target);
    }
    auto work = journal.resume(desired);
    auto disk = DeliveryJournal::bytes(work);
    kn_delivery_set_options opts{32, 16384, 0, 100, 1, 1, 1, KN_GOAL_COMPLETE, KN_SET_ADAPTIVE};
    auto preview = work.preview_set(queue, bindings, opts);
    if (!preview.summary().feasible || disk > (packed ? 160u : 80u)) return 3;
    opts.network = preview.summary().network;
    std::cout << "pending=" << work.estimate().pending << " network=" << opts.network
              << " journal=" << disk << std::endl;
    DeliverySetReport report;
    journal.stage(work, queue, bindings, opts, disk, report);
    if (journal.resume(desired).estimate().pending != 0) return 4;
    auto bytes = journal.read_group(b.target, 0);
    if (std::string(bytes.begin(), bytes.end()) != "abc") return 5;
    journal.publish(queue, a.revision, a.target, argv[5]);
}
