// SPDX-License-Identifier: AGPL-3.0-or-later
// Run twice with the same profile via ffi/tests/run.sh. No content cache.
#include "kitsunebi.hpp"
#include <chrono>
#include <iostream>

using namespace kitsunebi;

int main(int argc, char** argv) {
    if (argc != 5) return 2;
    Client client(argv[1]);
    kn_delivery_config c{};
    const std::string digest(argv[2]);
    if (digest.size() != 64) return 2;
    for (size_t i = 0; i < 32; ++i)
        c.target.root.bytes[i] = uint8_t(std::stoul(digest.substr(i*2, 2), nullptr, 16));
    c.target.size = 13;
    c.buffer_budget = 16384;
    c.network_budget = 21;
    c.network_bps = c.disk_bps = c.decode_bps = c.verify_bps = 1000000;
    c.seek_us = 5000; // Initial model favors HTTP over the local file.
    kn_delivery_span range{0, 13};
    kn_delivery_input local{};
    local.kind = KN_INPUT_LOCAL;
    local.data = argv[3];
    local.ranges = &range;
    local.count = 1;
    c.inputs = &local;
    c.input_count = 1;
    auto session = client.session({c.target.root, c.target.size}, 0);
    InstallQueue queue(1, c.buffer_budget);
    DeliveryPlan plan(c.revision, {{c.target, 0, 13, 1, 1, 0}});
    std::vector<kn_delivery_binding> bindings{DeliveryPlan::bind(session, c)};
    kn_delivery_set_options options{21, 16384, 0, 100, 1, 1, 1, KN_GOAL_COMPLETE, KN_SET_ADAPTIVE};
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    DeliveryHistory history(argv[4], 3600);
    auto preview = plan.preview_set_with_history(history, queue, bindings, options);
    if (!preview.summary().feasible) return 3;
    DeliverySetReport report;
    std::string received;
    plan.execute_set_with_history(history, queue, bindings, options, report,
        [&](auto, auto, const uint8_t* bytes, size_t n) {
            received.append(reinterpret_cast<const char*>(bytes), n);
            return KN_OK;
        });
    if (received != "Kitsunebi v1\n" || history.save() != 1) return 4;
    auto us = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
    std::cout << preview.summary().network << ' ' << report.summary().charged << ' ' << us << '\n';
}
