// SPDX-License-Identifier: AGPL-3.0-or-later
// Built and run on synthetic public objects by sh ffi/tests/run.sh.
#include "kitsunebi.hpp"
#include <cassert>
#include <iostream>
#include <type_traits>
using namespace kitsunebi;

static kn_delivery_config config(const std::string& digest, uint64_t size) {
    if (digest.size() != 64) throw std::invalid_argument("digest");
    kn_delivery_config c{};
    for (size_t i = 0; i < 32; ++i)
        c.target.root.bytes[i] = uint8_t(std::stoul(digest.substr(2*i, 2), nullptr, 16));
    c.target.size = size;
    c.revision.installation = 1;
    c.network_bps = c.disk_bps = c.decode_bps = c.verify_bps = 1000000;
    c.latency_us = 20000;
    c.network_budget = size + 8;
    c.buffer_budget = 16384;
    c.max_replans = 1;
    return c;
}

int main(int argc, char** argv) {
    static_assert(!std::is_copy_constructible_v<DeliverySetReport>);
    if (argc != 5) return 2;
    Client client(argv[1]);
    auto a = config(argv[2], 13);
    auto b = config(argv[3], 3);
    auto first = client.session({a.target.root, a.target.size}, 0);
    auto second = client.session({b.target.root, b.target.size}, 0);
    InstallQueue queue(2, 32768);
    // The local candidate is absent. Reserve enough to allow a verified GET.
    kn_delivery_span range{0, 3};
    kn_delivery_input local{};
    local.kind = KN_INPUT_LOCAL;
    local.ranges = &range;
    local.count = 1;
    local.data = argv[4];
    b.inputs = &local;
    b.input_count = 1;
    DeliveryPlan plan(a.revision, {{a.target, 0, 13, 1, 1, 0}, {b.target, 0, 3, 1, 0, 1}});
    std::vector<kn_delivery_binding> bindings{DeliveryPlan::bind(first, a),
                                              DeliveryPlan::bind(second, b)};
    kn_delivery_set_options options{};
    options.goal = KN_GOAL_LAUNCH;
    options.network = 32;
    options.buffer = 32768;
    options.max_states = 1000;
    options.mode = KN_SET_ADAPTIVE;
    options.workers = 2;
    options.every_steps = 1;
    options.max_updates = 4;
    auto preview = plan.preview_set(queue, bindings, options);
    if (!preview.summary().feasible) return 3;
    assert(preview.summary().routes == 2 && preview.summary().network == 21);
    DeliverySetReport report;
    std::string text;
    plan.execute_set(queue, bindings, options, report,
        [&](kn_delivery_target target, kn_delivery_piece piece, const uint8_t* bytes, size_t n) {
            assert(piece.consumer == 1 && piece.offset == 0 && n == target.size);
            text.append(reinterpret_cast<const char*>(bytes), n);
            return KN_OK;
        });
    const auto totals = report.summary();
    assert(text == "Kitsunebi v1\nabc");
    assert(totals.steps == 2 && totals.samples == 2 && totals.updates == 1);
    assert(report.update(0).changed == 1 && report.update(0).after == 11);
    assert(report.step(0).required && !report.step(1).required);
    assert(report.sample(1).network_bytes == 11 && totals.charged == 32);
    for (size_t i = 0; i < totals.steps; ++i) {
        auto detail = report.detail(i);
        if (detail.consumer(0).status.code != KN_OK) return 4;
    }
    std::cout << "steps=" << totals.steps << " charged=" << totals.charged
              << " changed=" << report.update(0).changed << '\n';
}
