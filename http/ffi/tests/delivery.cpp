// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
#include <type_traits>
using namespace kitsunebi;

int main(int argc, char** argv) {
    static_assert(!std::is_copy_constructible_v<DeliveryPlan>);
    static_assert(!std::is_copy_constructible_v<DeliveryReport>);
    static_assert(!std::is_copy_constructible_v<DeliveryCancel>);
    assert(argc == 4);
    Client client(argv[1]);
    kn_delivery_config cfg{};
    auto& t = cfg.target;
    t.size = 13;
    for (size_t i = 0; i < 32; ++i)
        t.root.bytes[i] = uint8_t(std::stoul(std::string(argv[2]+2*i,2),nullptr,16));
    auto session = client.session({t.root,t.size},0);
    InstallQueue queue(1,16384,0);
    cfg.network_bps = cfg.disk_bps = cfg.decode_bps = cfg.verify_bps = 1000000;
    cfg.buffer_budget = 16384;
    cfg.latency_us = 20000;
    cfg.max_replans = 1;
    kn_delivery_span span{0,13};
    kn_delivery_input input{};
    input.kind = KN_INPUT_LOCAL;
    input.ranges = &span;
    input.count = 1;
    input.data = argv[3];
    cfg.inputs = &input;
    cfg.input_count = 1;
    DeliveryPlan plan(cfg.revision, {{t,0,13,1,1,0},{t,0,13,2,0,0}});
    assert(plan.estimate().unique_payload == 13 && plan.run(0).required);
    auto preview = plan.compare(queue,session,cfg);
    assert(preview.quote(preview.summary().selected).source == KN_ORIGIN_LOCAL);
    DeliveryReport report;
    auto ok = [](kn_delivery_piece, const uint8_t* b, size_t n) {
        assert(std::string(reinterpret_cast<const char*>(b),n) == "Kitsunebi v1\n");
        return KN_OK;
    };
    try {
        plan.execute(queue,session,cfg,report,ok);
        assert(false);
    } catch (const Error& e) { assert(e.result.code == KN_LIMIT); }
    assert(report && report.summary().replans == 1 && report.summary().has_needed);
    assert(report.summary().needed == 21 && report.summary().charged == 0);
    cfg.network_budget = report.summary().needed;
    plan.execute(queue,session,cfg,report,ok);
    assert(report.summary().quotes == 2 && report.summary().charged == 21);
    assert(report.quote(1).transport == KN_WIRE_VERIFIED);
    assert(report.completed(0).len == 13);
    std::ofstream(argv[3],std::ios::binary) << "Kitsunebi v1\n";
    cfg.network_budget = 0;
    try {
        plan.execute(queue,session,cfg,report,[&](auto piece, auto b, size_t n) {
            if (piece.consumer == 1) throw std::runtime_error("writer");
            return ok(piece,b,n);
        });
        assert(false);
    } catch (const std::runtime_error& e) { assert(std::string(e.what()) == "writer"); }
    assert(report.consumer(0).status.code == KN_IO && report.consumer(1).delivered == 13);
    assert(report.summary().charged == 0);
    DeliveryCancel cancel;
    plan.execute(queue,session,cfg,report,[&](auto piece,auto b,size_t n) {
        assert(piece.consumer == 1);
        cancel.cancel();
        return ok(piece,b,n);
    }, {cancel.bind(2)});
    assert(report.consumer(1).status.code == KN_CANCELLED);
    // Retry just the cancelled destination. A completion span alone does
    // not prove that the previous writer committed its bytes.
    DeliveryPlan retry(cfg.revision, {{t,0,13,2,1,0}});
    DeliveryCancel fresh;
    retry.execute(queue,session,cfg,report,ok,{fresh.bind(2)});
    assert(report.summary().consumers == 1 && report.consumer(0).consumer == 2);
    assert(report.consumer(0).status.code == KN_OK && report.consumer(0).delivered == 13);
    assert(report.summary().charged == 0);
    DeliveryReport partial;
    retry.execute(queue,session,cfg,partial,[](auto, auto, size_t) { return KN_IO; });
    assert(partial.consumer(0).status.code == KN_IO && partial.consumer(0).delivered == 0);
    cfg.revision.installation++;
    try { plan.compare(queue,session,cfg); assert(false); }
    catch (const Error& e) { assert(e.result.code == KN_STALE); }
    cfg.revision.installation--;
    queue.freeze();
    try { plan.execute(queue,session,cfg,report,ok); assert(false); }
    catch (const Error& e) { assert(e.result.code == KN_STALE); }
    queue.resume(1);
    try { plan.execute(queue,session,cfg,report,ok); assert(false); }
    catch (const Error& e) { assert(e.result.code == KN_STALE); }
    auto moved = std::move(preview);
    assert(moved.summary().quotes == 2);
}
