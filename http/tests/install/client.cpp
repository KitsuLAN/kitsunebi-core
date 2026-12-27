// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <future>
#include <iostream>
#include <sstream>
#include <sys/resource.h>
using namespace kitsunebi;
using Clock = std::chrono::steady_clock;
constexpr uint64_t G = 16384, M = 1 << 20, N = 2 * M + 731, L = (1ULL << 32) + 731;
static std::vector<double> times;
static double elapsed(Clock::time_point t) {
    return std::chrono::duration<double, std::micro>(Clock::now() - t).count();
}
template <class F> void measure(F fn) {
    auto t = Clock::now();
    fn();
    times.push_back(elapsed(t));
}
static std::vector<kn_hash> hashes(const char *key) {
    std::istringstream input(std::getenv(key));
    std::vector<kn_hash> out;
    for (std::string str; std::getline(input, str, ',');) {
        assert(str.size() == 64);
        kn_hash h{};
        for (int i = 0; i < 32; ++i)
            h.bytes[i] = static_cast<uint8_t>(std::stoul(str.substr(i * 2, 2), nullptr, 16));
        out.push_back(h);
    }
    return out;
}
static void stats(const Client::Session &s) {
    auto r = s.stats();
    std::cout << " data=" << r.data_bytes << " body=" << r.response_bytes
              << " repeated=" << r.repeated_bytes;
}
static void scan(Client &c, kn_blob blob, const std::string &path, bool big, bool dense,
                 bool automatic) {
    auto s = c.session(blob, 0);
    std::vector<kn_extent> runs;
    std::vector<kn_extent> ranges{{0, 2 * M, 0}, {2 * M, 731, KN_MISSING}};
    std::fstream sparse;
    if (big) {
        sparse.open(path, std::ios::out | std::ios::in | std::ios::binary | std::ios::trunc);
        sparse.seekp(L - 1);
        sparse.put(0);
        sparse.flush();
        ranges = {{0, M, 0}, {L - 731 - M, M + 731, 0}};
        if (dense)
            ranges = {{0, L, 0}};
    }
    kn_scan_options opts{blob.root, 32 * M, blob.size, M};
    uint64_t callbacks = 0;
    Scan input{[&](uint64_t off, uint8_t *buf, size_t n) -> int64_t {
                   ++callbacks;
                   if (big) {
                       sparse.seekg(off);
                       sparse.read(reinterpret_cast<char *>(buf), n);
                       return sparse.gcount();
                   }
                   for (size_t i = 0; i < n; i += G)
                       std::memset(buf + i, (12340 + (off + i) / G) % 256, G);
                   buf[off == 0 ? G : 0] ^= 1;
                   return n;
               },
               [&](kn_extent e, bool need) {
                   ++callbacks;
                   if (need)
                       runs.push_back(e);
                   return true;
               },
               [&](uint64_t, uint64_t) {
                   ++callbacks;
                   return true;
               }};
    kn_scan_report plan{};
    kn_metadata_cost cost{};
    auto verify = [&] {
        return automatic ? s.verify_local(ranges, opts, input, cost)
                         : s.verify_ranges(ranges, opts, input);
    };
    measure([&] { plan = verify(); });
    if (automatic)
        std::cout << " method=" << cost.method << " up=" << cost.request_bytes
                  << " raw=" << cost.required_bytes;
    assert(s.stats().data_bytes == 0);
    std::cout << " cold_us=" << times.back() << " reader=" << plan.calls << " callbacks=" << callbacks
              << " metadata=" << plan.metadata_bytes << " delta=" << plan.data_bytes;
    if (big)
        assert(plan.verified == (dense ? L : 2 * M + 731) && plan.data_bytes == 0);
    else
        assert(plan.data_bytes == 33499 && runs.size() == 3 && runs[0].offset == G &&
               runs[1].offset == 64 * G && runs[2].offset == 128 * G);
    measure([&] {
        auto r = verify();
        assert(r.metadata_bytes == 0);
    });
    std::cout << " warm_us=" << times.back();
}
static void resume(Client &c, kn_blob blob, const std::string &path) {
    auto s = c.session(blob, 4 * M);
    kn_scan_options opts{blob.root, M, N, M};
    std::vector<kn_extent> ranges{{0, 2 * M, 0}, {2 * M, 731, KN_MISSING}};
    Scan source{[](uint64_t off, uint8_t *buf, size_t n) -> int64_t {
                    for (size_t i = 0; i < n; i += G)
                        std::memset(buf + i, (12340 + (off + i) / G) % 256, G);
                    buf[off == 0 ? G : 0] ^= 1;
                    return n;
                },
                {},
                {}};
    auto plan = s.verify_ranges(ranges, opts, source);
    std::ofstream(path) << "old";
    source.progress = [](uint64_t done, uint64_t total) { return total != 33499 || done < G; };
    try {
        s.execute_plan(ranges, opts, source, plan, path);
        assert(false);
    } catch (const Error &e) {
        assert(e.result.code == KN_CANCELLED);
    }
    assert(s.stats().data_bytes == G);
    std::string old;
    std::ifstream(path) >> old;
    assert(old == "old");
    source.progress = {};
    auto next = c.session(blob, 4 * M);
    auto remaining = next.verify_ranges(ranges, opts, source);
    assert(remaining.cached == G && remaining.data_bytes == 17115);
    auto result = next.execute_plan(ranges, opts, source, remaining, path);
    assert(result.published && next.stats().data_bytes == 17115);
    std::cout << " before=" << s.stats().data_bytes << " after=" << next.stats().data_bytes;
}
static void route(Client &c, bool automatic) {
    auto roots = hashes("KN_ROUTE");
    assert(roots.size() == 16);
    uint64_t full = 0, raw = 0, up = 0, down = 0, requests = 0, verified = 0, runs = 0;
    double cold = 0, warm = 0;
    for (size_t i = 0; i < 16; ++i) {
        uint64_t groups = 65376 + (i < 6), tail = 8935 + (i == 15);
        kn_blob blob{roots[i], groups * G + tail};
        auto s = c.session(blob, 0);
        uint64_t count = 69 + (i < 3), total = 529 + (i < 2);
        std::vector<kn_extent> map;
        for (uint64_t j = 0; j < count; ++j) {
            uint64_t n = total / count + (j < total % count);
            // Non-overlapping disjoint runs, the last one includes the short tail.
            if (j + 1 == count)
                map.push_back({(groups + 1 - n) * G, (n - 1) * G + tail, 0});
            else
                map.push_back({(j * groups / count + (12340 + i * 7) % 97) * G, n * G, 0});
        }
        runs += map.size();
        Scan reader{[&](uint64_t off, uint8_t *buf, size_t n) -> int64_t {
                        std::memset(buf, 0, n);
                        if (off + n == blob.size)
                            std::memset(buf + n - tail, static_cast<int>(i + 1), tail);
                        return n;
                    },
                    {},
                    {}};
        kn_scan_options opts{blob.root, 8 * M, blob.size, M};
        for (int pass = 0; pass < 2; ++pass) {
            kn_metadata_cost cost{};
            auto start = Clock::now();
            auto report = automatic ? s.verify_local(map, opts, reader, cost)
                                    : s.verify_ranges(map, opts, reader);
            auto duration = elapsed(start);
            assert(!report.data_bytes && !report.unchecked && !s.stats().data_bytes);
            assert(report.verified == (total - 1) * G + tail);
            if (pass == 0) {
                cold += duration;
                full += groups * 64;
                raw += automatic ? cost.required_bytes : report.metadata_bytes;
                requests += automatic ? cost.requests : 1;
                up += cost.request_bytes;
                down += report.metadata_bytes;
                verified += report.verified;
            } else {
                warm += duration;
                assert(!report.metadata_bytes && !cost.requests);
            }
        }
    }
    assert(verified == 138587761 && runs == 1107 && full == 66945408);
    std::cout << " cold_us=" << cold << " warm_us=" << warm << " verified=" << verified
              << " raw=" << raw << " up=" << up << " down=" << down << " calls=" << requests;
}

int main(int argc, char **argv) try {
    assert(argc == 3);
    const std::string mode = argv[2], base = argv[1], dir = std::getenv("KN_DIR"), ns = "bench:install";
    const auto roots = hashes("KN_ROOTS"), small = hashes("KN_SMALL");
    auto issuer = std::getenv("KN_ISSUER");
    Client c(base);
    kn_blob b{roots[0], N}, big{hashes("KN_BIG")[0], L};
    const std::string file = dir + "/stage";
    if (mode == "route-auto" || mode == "route-full") {
        route(c, mode == "route-auto");
    } else if (mode == "split") {
        auto s = c.session(big, 0);
        kn_metadata_cost cost{};
        Scan source{[](uint64_t, uint8_t *dst, size_t n) -> int64_t {
                        std::memset(dst, 0, n);
                        return n;
                    },
                    {},
                    {}};
        kn_scan_options opts{big.root, M, big.size, M};
        auto plan = s.verify_local({{0, 5000 * G, 0}}, opts, source, cost);
        assert(plan.verified == 5000 * G && cost.requests == 3 && !s.stats().data_bytes);
        assert(cost.required_bytes > 4096 * 64 && cost.method == KN_META_PAIRS);
    } else if (mode == "probe48") {
        for (int i = 0; i < 48; ++i) {
            auto s = c.session(b, 0);
            s.prefetch_ranges({{G, G, 0}});
            assert(s.stats().data_bytes == G);
        }
    } else if (mode == "pin") {
        auto doc = c.release(issuer, ns, "suite", 1);
        assert(doc.version == "A");
        std::ofstream(dir + "/pin", std::ios::binary).write(reinterpret_cast<char *>(&doc.root), 32);
    } else if (mode == "components") {
        kn_hash pinned{};
        std::ifstream(dir + "/pin", std::ios::binary).read(reinterpret_cast<char *>(&pinned), 32);
        auto current = c.release(issuer, ns, "suite", 2);
        auto a = c.manifest(pinned);
        assert(current.version == "B" && a.version == "A");
        auto h = a.includes;
        std::vector<kn_component> select{{h[0], 1}, {h[2], 1}, {h[4], 0}};
        std::vector<kn_hash> have;
        for (auto &f : a.files)
            have.push_back(f.blob.root);
        for (auto i : {0, 2, 4})
            for (auto &f : c.manifest(h[i]).files)
                have.push_back(f.blob.root);
        auto p = c.plan_set(pinned, "A", select, have);
        assert(p.objects == 5 && p.complete && p.playable && !p.delta);
        select[2].root = h[5];
        auto voice = c.plan_set(pinned, "A", select, have);
        assert(voice.playable && !voice.complete && voice.missing == 1 && voice.delta == 22);
        select.push_back({h[6], 0});
        select[0].root = h[1];
        auto other = c.plan_set(current.root, "B", select, have);
        assert(other.missing == 4 && !other.playable);
        try {
            c.plan_set(pinned, "B", select, have);
            assert(false);
        } catch (const Error &e) {
            assert(e.result.code == KN_STALE);
        }
    } else if (mode == "withdrawn") {
        try {
            c.release(issuer, ns, "suite", 1);
            assert(false);
        } catch (const Error &e) {
            assert(e.result.code == KN_WITHDRAWN && e.result.sequence == 3);
        }
        try {
            c.manifest(kn_hash{});
            assert(false);
        } catch (const Error &e) {
            assert(e.result.http_status == 404);
        }
        assert(c.session({hashes("KN_EMPTY")[0], 0}, 0).read(0, 0).empty());
    } else if (mode == "private") {
        const std::string ticket = std::getenv("KN_TOKEN");
        Access auth{issuer, "bench", ns, "scope", ticket};
        auto s = c.session(b, 0, &auth);
        std::vector<kn_extent> r{{G, G, 0}, {64 * G, G, 0}, {G, G, 0}, {N - 731, 731, 0}};
        kn_scan_options opts{b.root, M, N, M};
        Scan input{[](uint64_t, uint8_t *dst, size_t n) -> int64_t {
                       std::memset(dst, 12340 % 256, n);
                       return n;
                   },
                   {},
                   {}};
        kn_metadata_cost cost{};
        for (int i = 0; i < 2; ++i) {
            auto report = s.verify_local({{0, G, 0}}, opts, input, cost, ticket);
            assert(report.verified == G && cost.requests == (i ? 1 : 3));
        }
        try {
            s.verify_local({{0, G, 0}}, opts, input, cost, "expired");
            assert(false);
        } catch (const Error &e) {
            assert(e.result.http_status == 401 || e.result.http_status == 403);
            assert(cost.unchecked == G);
        }
        for (int i = 0; i < 2; ++i) {
            auto report = s.verify_ranges({{0, G, 0}}, opts, input, ticket);
            assert(report.verified == G && report.metadata_bytes == (i ? 0 : 8192));
        }
        try {
            s.verify_ranges({{0, G, 0}}, opts, input, "expired");
            assert(false);
        } catch (const Error &e) {
            assert(e.result.http_status == 401 || e.result.http_status == 403);
        }
        assert(s.stats().data_bytes == 0);
        s.prefetch_ranges(r, {}, ticket);
        assert(s.stats().data_bytes == 33499);
        try {
            s.prefetch_ranges(r, {}, "expired");
            assert(false);
        } catch (const Error &e) {
            assert(e.result.http_status == 401 || e.result.http_status == 403);
        }
        stats(s);
    } else if (mode == "diagnose" || mode == "big" || mode == "dense" || mode == "dense-auto" ||
               mode == "big-auto")
        scan(c, mode == "diagnose" ? b : big, file, mode != "diagnose",
             mode == "dense" || mode == "dense-auto", mode == "dense-auto" || mode == "big-auto");
    else if (mode == "resume") {
        Client cached(base, dir + "/cache" + base.substr(base.rfind(':') + 1));
        resume(cached, b, file);
    } else if (mode == "objects" || mode == "urgent") {
        auto t = Clock::now();
        auto bg = std::async(std::launch::async, [&] {
            auto items = c.download_batch(ns, std::getenv("KN_TOKEN"), small);
            assert(items.size() == 400);
            for (const auto &item : items)
                assert(item.ok() && item.data.size() == 1024);
        });
        if (mode == "urgent") {
            Client interactive(base);
            auto s = interactive.session(b, 0);
            measure([&] { assert(s.read(G, 1).size() == 1); });
            stats(s);
            assert(bg.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready);
            std::cout << " first_us=" << times.back();
        }
        bg.get();
        if (mode == "objects")
            times.push_back(elapsed(t));
    } else if (mode == "series-read" || mode == "series-batch") {
        std::vector<kn_extent> r{{G, G, 0}, {64 * G, G, 0}, {G, G, 0}, {N - 731, 731, 0}};
        for (int i = 0; i < 20; ++i) {
            auto s = c.session(b, 0);
            measure([&] {
                if (mode == "series-batch")
                    s.prefetch_ranges(r);
                else
                    for (auto e : r)
                        assert(s.read(e.offset, e.len).size() == e.len);
            });
            assert(s.stats().data_bytes == 33499 && s.stats().repeated_bytes == 0);
        }
    } else if (mode == "queue" || mode == "containers") {
        InstallQueue q(4, 4 * M, 8 * M);
        std::vector<Client::Session> sessions;
        for (auto h : roots)
            sessions.push_back(c.session({h, N}, 0));
        for (auto h : small)
            sessions.push_back(c.session({h, 1024}, 0));
        if (mode == "queue") {
            q.pause(true);
            q.freeze();
            auto items = c.download_batch(ns, std::getenv("KN_TOKEN"), small);
            for (size_t i = 0; i < items.size(); ++i) {
                auto &bytes = items[i].data;
                assert(sessions[17 + i].import_range(0, bytes.data(), bytes.size(), 0).accepted_bytes ==
                       1024);
                assert(q.read(sessions[17 + i], {0, 1024, 0, 1, 1}) == bytes);
            }
            auto pending =
                std::async(std::launch::async, [&] { return q.read(sessions[0], {0, G, 0, 2, 5}); });
            auto writer = std::async(std::launch::async, [&] {
                std::vector<uint8_t> data(G, 12340 % 256);
                std::ofstream(file, std::ios::binary).write(reinterpret_cast<char *>(data.data()), G);
            });
            for (int i = 0; i < 1502; ++i)
                measure([&] {
                    auto got = q.read(sessions[i % 17], {G, 1, 0, 0, 0});
                    assert(got[0] == (12341 + i % 17) % 256);
                });
            assert(!q.stats().calls[2]);
            try {
                q.stage(sessions[0], {0, G, 0, 1, 0}, file);
                assert(false);
            } catch (const Error &e) {
                assert(e.result.code == KN_STALE);
            }
            writer.get();
            std::vector<uint8_t> data(G);
            std::ifstream(file, std::ios::binary).read(reinterpret_cast<char *>(data.data()), G);
            assert(sessions[0].import_range(0, data.data(), G, M).accepted_bytes == G);
            q.resume(1);
            assert(q.stats().calls[2] == 0);
            assert(pending.wait_for(std::chrono::milliseconds(2)) == std::future_status::timeout);
            auto before = sessions[0].stats().data_bytes;
            q.pause(false);
            assert(pending.get() == data);
            assert(sessions[0].stats().data_bytes == before);
            q.stage(sessions[0], {0, G, 1, 1, 0}, file);
            assert(q.stats().calls[0] == 1502 && q.stats().calls[1] == 401);
        } else
            for (int i = 0; i < 17; ++i)
                measure([&] { assert(q.read(sessions[i], {G, G, 0, 2, 0}).size() == G); });
        uint64_t data = 0, body = 0, repeat = 0;
        for (const auto &s : sessions) {
            auto r = s.stats();
            data += r.data_bytes;
            body += r.response_bytes;
            repeat += r.repeated_bytes;
        }
        std::cout << " data=" << data << " body=" << body << " repeated=" << repeat;
    } else {
        bool large = mode == "big-read" || mode == "big-batch";
        auto s = c.session(large ? big : b, 0);
        std::vector<kn_extent> r{{G, G, 0}, {64 * G, G, 0}, {G, G, 0}, {(large ? L : N) - 731, 731, 0}};
        if (mode == "verified" || mode == "big-read") {
            auto start = Clock::now();
            for (auto e : r)
                measure([&] { assert(s.read(e.offset, e.len).size() == e.len); });
            std::cout << " total_us=" << elapsed(start);
        } else {
            if (mode == "cancel") {
                try {
                    s.prefetch_ranges(r, [](auto n, auto) { return n == 0; });
                    assert(false);
                } catch (const Error &e) {
                    assert(e.result.code == KN_CANCELLED);
                }
                assert(s.stats().data_bytes == G);
            }
            measure([&] { s.prefetch_ranges(r); });
            s.prefetch_ranges(r);
        }
        assert(s.stats().data_bytes == 33499 && !s.stats().repeated_bytes);
        stats(s);
    }
    if (!times.empty()) {
        std::sort(times.begin(), times.end());
        std::cout << " n=" << times.size() << " p50_us=" << times[(times.size() - 1) / 2]
                  << " p95_us=" << times[(times.size() * 95 - 1) / 100];
    }
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    std::cout << " maxrss=" << usage.ru_maxrss << "\n";
} catch (const Error &e) {
    std::cerr << "SDK error " << e.result.code << " HTTP " << e.result.http_status << "\n";
    return 1;
}
