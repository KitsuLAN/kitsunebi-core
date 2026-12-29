// SPDX-License-Identifier: AGPL-3.0-or-later
// Built and invoked by KN_ROUTING_CLIENT=cpp sh tests/routing/run.sh.
#include "kitsunebi.hpp"
#include <cassert>
#include <chrono>
#include <iostream>

using namespace kitsunebi;

int main(int argc, char** argv) {
    if (argc != 4 || std::string(argv[2]).size() != 64) return 2;
    constexpr uint64_t group = 16384, mib = 1 << 20;
    const std::string mode(argv[3]);
    kn_delivery_config cfg{};
    auto& target = cfg.target;
    target.size = mib;
    for (size_t i = 0; i < 32; ++i)
        target.root.bytes[i] = uint8_t(std::stoul(std::string(argv[2] + 2*i, 2), nullptr, 16));
    cfg.revision = {target.root, 1, 0};
    cfg.network_bps = 10*mib;
    cfg.disk_bps = 500*mib;
    cfg.decode_bps = 200*mib;
    cfg.verify_bps = 1000*mib;
    cfg.latency_us = 20000;
    cfg.seek_us = 100;
    cfg.network_budget = 50000;
    cfg.buffer_budget = mib;
    cfg.knr1 = mode == "knr1" || mode == "gone" || mode == "deny";
    cfg.bridge_budget = mode == "bridge" ? group : 0;
    cfg.max_replans = 1;

    Client client(argv[1]);
    auto session = client.session({target.root, target.size}, 0);
    InstallQueue queue(1, mib);
    DeliveryPlan plan(cfg.revision, {{target, 0, 3*group, 0, 1, 0}},
                      cfg.revision, {{target, group, group}});
    auto preview = plan.compare(queue, session, cfg);
    auto selected = preview.summary().selected;
    assert(selected != SIZE_MAX && preview.quote(selected).rejected == KN_REJECT_NONE);

    DeliveryReport report;
    std::vector<uint64_t> offsets;
    const auto start = std::chrono::steady_clock::now();
    try {
        plan.execute(queue, session, cfg, report, [&](kn_delivery_piece piece, const uint8_t* b, size_t n) {
            assert(n == group);
            for (size_t i = 0; i < n; ++i) assert(b[i] == piece.offset / group);
            offsets.push_back(piece.offset);
            return KN_OK;
        });
        assert(mode != "deny" && offsets.size() == 2 && offsets[0] == 0 && offsets[1] == 2*group);
        assert(report.consumer(0).status.code == KN_OK);
    } catch (const Error& e) {
        if (mode != "deny" || e.result.code != KN_HTTP || e.result.http_status != 403) throw;
        assert(offsets.empty());
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start).count();
    auto summary = report.summary();
    assert(summary.replans == (mode == "gone" ? 1u : 0u));
    assert(session.stats().repeated_bytes == 0);
    std::cout << elapsed << ',' << summary.charged << ',' << session.stats().data_bytes
              << ',' << summary.replans << '\n';
}
