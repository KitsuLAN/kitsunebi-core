// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstring>
#include <fstream>
#include <future>
#include <iostream>
using namespace kitsunebi;
using Clock = std::chrono::steady_clock;
constexpr uint64_t G = 16384, M = 1 << 20, N = 2 * M + 731;

template <class F> void measure(const char *label, F run) {
    std::vector<double> times;
    run();
    auto begin = Clock::now();
    for (int i = 0; i < 24; i++)
        times.push_back(run());
    auto ms = std::chrono::duration<double, std::milli>(Clock::now() - begin).count();
    std::sort(times.begin(), times.end());
    std::cout << label << " p50=" << times[11] << " p95=" << times[22] << " total=" << ms
              << std::endl;
}
template <class F> double timed(F f) {
    auto t = Clock::now();
    f();
    return std::chrono::duration<double, std::milli>(Clock::now() - t).count();
}
int main(int argc, char **argv) {
    assert(argc == 5);
    std::ifstream in(argv[2]);
    std::string pem((std::istreambuf_iterator<char>(in)), {});
    kn_blob b{{}, N};
    for (int i = 0; i < 32; i++)
        b.root.bytes[i] = std::stoul(std::string(argv[3] + 2 * i, 2), nullptr, 16);
    Client origin(argv[1]);
#ifdef KN_WSS
    if (std::string(argv[4]) == "ws") {
        auto channel = origin.wss(pem);
        auto urgent = origin.wss(pem);
        auto read = [&](Client::Wss &source, uint64_t off) {
            auto s = source.session(b);
            assert(s.read(off, G) == std::vector<uint8_t>(G, 47));
        };
        measure("KNW1", [&] { return timed([&] { read(channel, G); }); });
        measure("KNW1-three", [&] {
            return timed([&] {
                auto one = std::async(std::launch::async, [&] { read(channel, G); });
                auto two = std::async(std::launch::async, [&] { read(channel, 64 * G); });
                assert(channel.session(b).read(N - 731, 731) == std::vector<uint8_t>(731, 47));
                one.get();
                two.get();
            });
        });
        for (bool separate : {false, true}) {
            measure(separate ? "dedicated" : "shared", [&] {
                std::vector<std::future<void>> bg;
                for (int i = 0; i < 3; i++)
                    bg.push_back(std::async(std::launch::async, [&, i] { read(channel, i * G); }));
                auto ms = timed([&] { read(separate ? urgent : channel, 4 * G); });
                for (auto &task : bg)
                    task.get();
                return ms;
            });
        }
        auto s = channel.session(b);
        assert(s.read(N - 731, 731) == std::vector<uint8_t>(731, 47));
        kn_blob absent{{}, N};
        try {
            channel.session(absent).read(0, 1);
            assert(false);
        } catch (const Error &e) {
            assert(e.result.code == KN_HTTP && e.result.http_status == 404);
        }
        return 0;
    }
    if (std::string(argv[4]) == "faults") {
        auto channel = origin.wss(pem);
        auto s = channel.session(b);
        for (auto status : {KN_HTTP, KN_TRANSPORT, KN_INTEGRITY}) {
            try {
                s.read(0, 1);
                assert(false);
            } catch (const Error &e) {
                assert(e.result.code == status);
            }
        }
        auto slow = channel.session(b);
        slow.set_source_timeout(100);
        auto call = std::async(std::launch::async, [&] {
            try {
                slow.read(G, 1);
                assert(false);
            } catch (const Error &e) {
                assert(e.result.code == KN_TRANSPORT);
            }
        });
        assert(s.read(0, 1).at(0) == 47);
        call.get();
        slow.set_source_timeout(5000);
        auto retry = std::async(std::launch::async, [&] {
            try {
                slow.read(G, 1);
                assert(false);
            } catch (const Error &e) {
                assert(e.result.code == KN_CANCELLED);
            }
        });
        for (int i = 0;
             i < 100 && retry.wait_for(std::chrono::milliseconds(10)) != std::future_status::ready;
             i++)
            slow.cancel_source();
        retry.get();
        assert(s.read(2 * G, 1).at(0) == 47);
        return 0;
    }
#endif
    try {
        origin.with_http2().read(b, 0, 1);
        assert(false);
    } catch (const Error &e) {
        assert(e.result.code == KN_TRANSPORT);
    }
    auto client = origin.with_http2(pem);
    auto urgent = origin.with_http2(pem);
    auto read = [&](Client &c, uint64_t offset) {
        auto s = c.session(b, 0);
        auto bytes = s.read(offset, G);
        assert(bytes == std::vector<uint8_t>(G, 47));
    };
    measure("verified", [&] { return timed([&] { read(client, G); }); });
    const std::vector<kn_extent> ranges{{G, G, 0}, {G * 64, G, 0}, {N - 731, 731, 0}};
    measure("KNR1", [&] {
        return timed([&] {
            auto s = client.session(b, 4 * M);
            s.prefetch_ranges(ranges);
            assert(s.stats().data_bytes == 33499);
        });
    });
    measure("KNP1", [&] {
        return timed([&] {
            auto s = client.session(b, 0);
            Scan reader{[](uint64_t, uint8_t *buf, size_t n) -> int64_t {
                            std::memset(buf, 47, n);
                            return n;
                        },
                        {},
                        {}};
            kn_metadata_cost cost{};
            auto report = s.verify_local(ranges, {b.root, M, N, M}, reader, cost);
            assert(report.verified == 33499 && cost.method == KN_META_PAIRS &&
                   cost.response_bytes < 8192 && cost.response_bytes > 0);
        });
    });
    for (bool separate : {false, true}) {
        measure(separate ? "dedicated" : "shared", [&] {
            std::vector<std::future<void>> bg;
            for (int i = 0; i < 3; i++)
                bg.push_back(std::async(std::launch::async, [&, i] { read(client, i * G); }));
            auto ms = timed([&] { read(separate ? urgent : client, 4 * G); });
            for (auto &task : bg)
                task.get();
            return ms;
        });
    }
    bool h2 = std::string(argv[4]) == "true";
    for (auto c : {&client, &urgent}) {
        auto [one, two] = c->protocol_counts();
        assert((h2 ? one : two) == 0 && (h2 ? two : one) == (c == &client ? 252 : 25));
    }
}
