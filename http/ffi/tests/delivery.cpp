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
    static_assert(!std::is_copy_constructible_v<DeliverySetReport>);
    auto second = client.session({t.root,t.size},0);
    auto cfg2 = cfg;
    cfg2.target.scope.bytes[0] = 1;
    DeliveryPlan pair(cfg.revision, {{t,0,13,1,1,0},{cfg2.target,0,13,2,1,0}});
    InstallQueue parallel(2,32768,0);
    kn_delivery_set_options opts{0,32768,0,100,2,0,0,KN_GOAL_COMPLETE,KN_SET_PARALLEL};
    const auto one = DeliveryPlan::bind(session,cfg);
    const auto two = DeliveryPlan::bind(second,cfg2);
    auto set_preview = pair.preview_set(parallel,{two,one},opts);
    assert(set_preview.summary().routes == 2 && set_preview.route(1).target.scope.bytes[0] == 1);
    assert(set_preview.route(0).quote.source == KN_ORIGIN_LOCAL);
    try { pair.preview_set(parallel,{one,one},opts); assert(false); }
    catch (const Error& e) { assert(e.result.code == KN_INVALID); }
    DeliverySetReport group;
    try {
        pair.execute_set(parallel,{one,two},opts,group,[&](auto target,auto piece,auto bytes,size_t n) {
            if (target.scope.bytes[0]) throw std::runtime_error("parallel writer");
            return ok(piece,bytes,n);
        });
        assert(false);
    } catch (const std::runtime_error& e) { assert(std::string(e.what()) == "parallel writer"); }
    assert(group && group.summary().steps == 2 && group.summary().peak_active >= 1);
    for (size_t i=0; i<2; ++i) {
        const auto status = group.detail(i).consumer(0).status;
        assert(status.code == (group.step(i).target.scope.bytes[0] ? KN_IO : KN_OK));
    }
    try { group.sample(0); assert(false); }
    catch (const Error& e) { assert(e.result.code == KN_INVALID); }
    DeliveryCancel stop;
    stop.cancel();
    auto write_set = [&](auto,auto piece,auto bytes,size_t n) { return ok(piece,bytes,n); };
    try {
        retry.execute_set(parallel,{one},opts,group,write_set,{stop.bind(2)});
        assert(false);
    } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
    assert(group && group.summary().steps == 1);
    auto stopped = group.detail(0);
    DeliveryCancel again;
    retry.execute_set(parallel,{one},opts,group,write_set,{again.bind(2)});
    assert(group.detail(0).consumer(0).delivered == 13);
    assert(stopped.consumer(0).status.code == KN_CANCELLED);
    static_assert(!std::is_copy_constructible_v<DeliveryHistory>);
    const auto directory = std::string(argv[3]) + ".history";
    DeliveryHistory history(directory, 600);
    opts.mode = KN_SET_ADAPTIVE;
    opts.every_steps = opts.max_updates = 1;
    retry.execute_set_with_history(history, parallel, {one}, opts, group, write_set);
    assert(group.sample(0).local_bytes == 13 && history.save() == 1);
    DeliveryHistory reopened(directory, 600);
    auto warm = retry.preview_set_with_history(reopened, parallel, {one}, opts);
    assert(reopened.save() == 1 && warm.route(0).quote.source == KN_ORIGIN_LOCAL);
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
