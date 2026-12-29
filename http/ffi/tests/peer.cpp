// SPDX-License-Identifier: AGPL-3.0-or-later
#define KN_BITTORRENT
#include "kitsunebi.hpp"
#include <cassert>
#include <random>
#include <cstdlib>

// Synthetic single-file fixture "abc". No outboard or HTTP server needed.
int main(int argc, char** argv) {
    if (argc < 2 || argc > 4) return 2;
    const kn_blob blob{{{0x64,0x37,0xb3,0xac,0x38,0x46,0x51,0x33,
                         0xff,0xb6,0x3b,0x75,0x27,0x3a,0x8d,0xb5,
                         0x48,0xc5,0x58,0x46,0x5d,0x79,0xdb,0x03,
                         0xfd,0x35,0x9c,0x6c,0xd5,0xbd,0x9d,0x85}},3};
    kitsunebi::Client client("http://127.0.0.1:1");
    auto session = client.session(blob, 0);
    kn_peer_options opts{};
    for (auto& b : opts.info_hash) b = 3;
    if (argc == 3) {
        const std::string hex = argv[2];
        if (hex.size() != 40) return 2;
        for (size_t i = 0; i < 20; ++i) opts.info_hash[i] = static_cast<uint8_t>(std::stoul(hex.substr(i*2, 2), nullptr, 16));
    }
    std::random_device random;
    for (auto& b : opts.peer_id) b = static_cast<uint8_t>(random());
    opts.piece_length = 262144;
    opts.timeout_ms = 2000;
    opts.payload_budget = 3;
    kn_peer_report report{};
    const std::vector<kn_extent> ranges{{1,1,0}};
    try {
        session.prefetch_peers(opts, ranges, {argv[1]}, report, [](auto,auto){ return false; });
        return 3;
    } catch (const kitsunebi::Error& e) {
        assert(e.result.code == KN_CANCELLED && report.connections == 0);
    }
    if (argc == 4) {
        const auto port = static_cast<uint16_t>(std::stoul(argv[3]));
        const auto reply = session.announce_udp(argv[2], opts, {0,3,0,42,2,port});
        assert(reply.count == 1 && reply.interval == 120 && reply.seeders == 1);
        // Only use the loopback address explicitly approved by the fixture.
        if (std::string(reply.peers[0]) != argv[1]) return 4;
        if (std::getenv("KN_TEST_ROUTED")) {
            kn_delivery_config c{};
            c.target.root = blob.root;
            c.target.size = blob.size;
            c.network_bps = c.disk_bps = c.verify_bps = c.decode_bps = 1000000;
            c.network_budget = 3;
            c.buffer_budget = 16384;
            kn_metadata_cost cost{};
            kitsunebi::DeliveryPeer peer(session, c.target, opts, reply.peers[0], ranges,
                                         10000000, 50, cost);
            auto input = peer.input();
            c.inputs = &input;
            c.input_count = 1;
            c.paid_metadata = cost.request_bytes + cost.response_bytes;
            kitsunebi::InstallQueue queue(2, 32768);
            kitsunebi::DeliveryPlan plan(c.revision, {{c.target, 0, 3, 1, 1, 0}});
            std::vector<kn_delivery_binding> bindings{kitsunebi::DeliveryPlan::bind(session,c)};
            kn_delivery_set_options limits{3, 32768, 0, 100, 2, 1, 1, KN_GOAL_COMPLETE, KN_SET_ADAPTIVE};
            auto preview = plan.preview_set(queue, bindings, limits);
            assert(preview.summary().network == 3 && preview.route(0).quote.source == KN_ORIGIN_PEER);
            assert(peer.report().connections == 0);
            kitsunebi::DeliverySetReport result;
            std::string text;
            plan.execute_set(queue, bindings, limits, result,
                [&](auto, auto, const uint8_t* bytes, size_t n) {
                    text.append(reinterpret_cast<const char*>(bytes), n);
                    return KN_OK;
                });
            assert(text == "abc" && result.summary().charged == 3);
            report = peer.report();
        } else {
            session.prefetch_peers_parallel(opts, ranges, {reply.peers[0]}, 2, report);
        }
    } else if (argc == 3) {
        kn_adaptive_report adaptive{};
        session.prefetch_adaptive_parallel(opts, ranges, "", {argv[1]}, 3, 2, adaptive);
        const auto stats = session.adaptive_stats();
        assert(stats.tcp.verified_bytes == 3 && stats.peak_in_flight == 1);
        assert(adaptive.tcp.verified_bytes == 3 && adaptive.http.attempts == 0);
        report = adaptive.peer;
    } else {
        session.prefetch_peers(opts, ranges, {argv[1]}, report);
    }
    assert(report.accepted_bytes == 3 && report.requests == 1 && report.metadata_requests == 0);
    assert(session.read(1,1).at(0) == 'b');
    kn_adaptive_report warm{};
    session.prefetch_adaptive(opts, ranges, "", {}, 0, warm);
    assert(warm.peer.cached_bytes == 3 && warm.http.attempts == 0);
}
