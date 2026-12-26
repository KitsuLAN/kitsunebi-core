// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
#include <cstdlib>
#include <type_traits>
using namespace kitsunebi;

int main(int argc, char **argv) {
    static_assert(!std::is_copy_constructible_v<Client>);
    assert(argc == 6);
    Client original(argv[1]);
    Client client(std::move(original));
    if (std::string(argv[3]) == "private") {
        const char* token = std::getenv("KN_TEST_TICKET");
        assert(token);
        Access access{argv[2], "1", "pagucha:demo", "demo.txt", token};
        kn_blob blob{};
        blob.size = 13;
        const std::string hex(argv[4]);
        assert(hex.size() == 64);
        for (size_t i = 0; i < 32; ++i)
            blob.root.bytes[i] = static_cast<uint8_t>(std::stoul(hex.substr(2*i, 2), nullptr, 16));
        auto bytes = client.read(blob, 0, 13, &access);
        assert(std::string(bytes.begin(), bytes.end()) == "Kitsunebi v1\n");
        auto session = client.session(blob, 0, &access);
        assert(session.read(0, 13, token) == bytes);
        try {
            session.read(0, 13, "bad");
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_HTTP && e.result.http_status == 401); }
        return 0;
    }
    try {
        auto release = client.release(argv[2], "pagucha:demo", "demo", 1);
        assert(std::string(argv[3]) == "live");
        auto doc = client.manifest(release.root);
        assert(release.sequence == 1 && doc.sequence == 0);
        assert(doc.files.at(0).path == "demo.txt");
        auto blob = doc.files.at(0).blob;
        auto bytes = client.read(blob, 1, 4);
        assert(std::string(bytes.begin(), bytes.end()) == "itsu");
        // The target is the first 12 bytes of the previous 13-byte object.
        const std::string cache = std::string(argv[4]) + ".cache";
        {
            Client seed(argv[1], cache);
            assert(seed.session(blob, 65536).read(1, 4) == bytes);
        }
        kn_blob target{};
        target.size = 12;
        const std::string digest = "5b4d7fc1b2c134bcf25b8b6d108e9a1407d3a9ab7be02b42e628d91dae48aa65";
        for (size_t i = 0; i < 32; ++i)
            target.root.bytes[i] = static_cast<uint8_t>(std::stoul(digest.substr(2*i, 2), nullptr, 16));
        Client reopened(argv[1], cache);
        auto reused = reopened.session_from(target, 65536, {blob, 65536, 0, 0});
        assert(reused.read(1, 4) == bytes);
        assert(reused.reuse_stats().accepted_bytes == 12 && reused.stats().response_bytes == 0);
        auto session = client.session(blob, 0);
        session.pause(true);
        assert(session.read(1, 4) == bytes);
        session.pause(false);
        session.download(argv[4]);
        assert(session.stats().hit_groups == 1 && session.stats().published_bytes == 13);
        auto next = client.session(blob, 0);
        assert(next.outboard_len() == 0 && next.prepare_import(0).outboard_bytes == 0);
        auto local = session.read(0, 13);
        assert(next.import_range(0, local.data(), local.size(), 0).accepted_bytes == 13);
        local[3] ^= 1;
        assert(next.import_range(0, local.data(), local.size(), 0).rejected_bytes == 13);
        assert(next.repair(argv[4], argv[4], 0).accepted_bytes == 13);
        assert(next.stats().response_bytes == 0);
        std::ofstream(argv[4]) << "old";
        try {
            client.download(blob, argv[4], [](auto done, auto) { return done == 0; });
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
        struct Stop {};
        try {
            client.download(blob, argv[4], [](auto, auto) -> bool { throw Stop{}; });
            assert(false);
        } catch (const Stop&) {}
        try {
            client.download_parallel(blob, argv[4], {argv[5]}, [](auto n, auto) { return !n; });
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
        try {
            client.download_parallel(blob, argv[4], {}, [](auto, auto) -> bool { throw Stop{}; });
            assert(false);
        } catch (const Stop&) {}
        std::string old;
        std::ifstream(argv[4]) >> old;
        assert(old == "old");
        client.download(blob, argv[4]);
        try {
            client.download(blob, std::string("abc\0xyz", 7));
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_INVALID); }
        Client bad(argv[5]);
        auto report = bad.download_parallel(blob, argv[4], {argv[1]});
        assert(report.sources.size() == 2 && !report.duplicate_bytes);
        assert(report.sources[0].failed && !report.sources[1].failed);
        assert(report.sources[1].unique_bytes == 13 && report.sources[1].requests == 1);
        Access invalid{"issuer", "owner", "pagucha:demo", "scope", "bad"};
        try {
            client.read(blob, 0, 4, &invalid);
            assert(false);
        } catch (const Error& e) {
            assert(e.result.code == KN_HTTP && e.result.http_status == 401);
        }
    } catch (const Error& e) {
        assert(std::string(argv[3]) == "withdrawn");
        assert(e.result.code == KN_WITHDRAWN && e.result.sequence == 2);
    }
}
