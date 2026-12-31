// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <chrono>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/resource.h>
#include <thread>

using namespace kitsunebi;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
constexpr size_t G = 16384, N = 128 * G + 731;

static void check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

static void verify(const std::vector<uint8_t>& bytes, size_t offset, size_t length) {
    check(bytes.size() == length, "unexpected size");
    for (size_t i = 0; i < length; ++i)
        check(bytes[i] == (offset + i) % 251, "wrong data");
}

static void idle(const Client& client, const Client::Session& session) {
    check(!session.stats().active_reads, "reader left active");
    for (const auto& source : client.source_stats())
        check(!source.active, "source left active");
}

static void network(kn_blob blob, const std::string& mode, char** args) {
    bool outage = mode == "outage";
    auto client = Client(args[0]).with_mirrors({args[1], args[2]}).with_recovery(3, 1600);
    auto session = client.session(blob, 0);
    if (outage) {
        try {
            session.read(0, 2*G);
            throw std::runtime_error("incomplete range accepted");
        } catch (const Error& e) {
            check(e.result.code == KN_HTTP && e.result.http_status == 503, "expected HTTP 503");
        }
        idle(client, session);
        for (auto s : client.source_stats())
            check(s.requests == 1 && s.failures == 1, "unexpected retries");
        check(session.stats().data_bytes == G, "verified prefix lost");
        auto until = Clock::now() + std::chrono::seconds(std::stoul(args[3]));
        size_t local = 0;
        do {
            verify(session.read(0, G), 0, G);
            ++local;
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        } while (Clock::now() < until);
        std::cout << "offline_cache_reads=" << local << std::endl;
    }
    auto start = Clock::now();
    verify(session.read(0, 2*G), 0, 2*G);
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
    idle(client, session);
    auto report = session.stats();
    check(report.data_bytes == 2*G && report.repeated_bytes == 0, "verified data refetched");
    check(elapsed < 2200000, "recovery deadline exceeded");
    std::cout << mode << " read_us=" << elapsed << " repeated=" << report.repeated_bytes
              << " response_bytes=" << report.response_bytes << std::endl;
}

static void disk(kn_blob blob, const fs::path& dir) {
    const auto data = (dir/"data").string(), tree = (dir/"tree").string();
    auto open = [&] {
        return Client::Session::from_files(blob, data, tree, (dir/"cache").string(), 4*1024*1024);
    };
    {
        auto session = open();
        for (size_t i = 0; i < N; i += G)
            verify(session.read(i, 1), i, 1);
        // 129 groups evict group zero from the 128-entry memory cache.
        auto path = fs::directory_iterator(dir/"cache")->path();
        std::fstream file(path, std::ios::in | std::ios::out | std::ios::binary);
        file.exceptions(std::ios::failbit | std::ios::badbit);
        file.seekg(8192);
        char byte = char(file.get());
        file.seekp(8192);
        file.put(char(byte ^ 1));
        file.close();
        auto before = session.stats().data_bytes;
        verify(session.read(0, G), 0, G);
        check(session.stats().data_bytes - before == G, "cache repair was not isolated");
    }
    auto reopened = open();
    verify(reopened.read(0, 2*G), 0, 2*G);
    check(!reopened.stats().response_bytes, "cache repair not persisted");

    const auto output = dir/"output";
    fs::create_directory(output);
    auto dest = (output/"installed").string();
    std::ofstream(dest) << "previous";
    auto session = Client::Session::from_files(blob, data, tree);
    // Limit only the test process. The SDK must handle a partial write in block two.
    struct rlimit original{};
    check(getrlimit(RLIMIT_FSIZE, &original) == 0, "getrlimit");
    auto limit = original;
    limit.rlim_cur = 1024*1024 + 731;
    check(std::signal(SIGXFSZ, SIG_IGN) != SIG_ERR, "signal");
    check(setrlimit(RLIMIT_FSIZE, &limit) == 0, "setrlimit");
    try {
        session.download(dest);
        throw std::runtime_error("file limit ignored");
    } catch (const Error& e) {
        check(e.result.code == KN_IO, "wrong output error");
    }
    check(setrlimit(RLIMIT_FSIZE, &original) == 0, "restore limit");
    std::string previous;
    std::ifstream(dest) >> previous;
    check(previous == "previous" && fs::file_size(dest) == 8, "old file lost");
    check(std::distance(fs::directory_iterator(output), fs::directory_iterator{}) == 1,
          "temporary output leaked");
    check(!session.stats().published_bytes, "failed publication charged");
    session.download(dest);
    std::ifstream result(dest, std::ios::binary);
    verify({std::istreambuf_iterator<char>(result), std::istreambuf_iterator<char>()}, 0, N);
    check(session.stats().published_bytes == N, "retry not published");
    std::cout << "cache_repaired=16384 file_limit=KN_IO retry_bytes=" << N << std::endl;
}

int main(int argc, char** argv) try {
    if (argc != 4 && argc != 7) return 2;
    kn_blob blob{};
    blob.size = N;
    std::string hex = argv[2];
    for (size_t i = 0; i < 32; ++i)
        blob.root.bytes[i] = uint8_t(std::stoul(hex.substr(i*2,2), nullptr, 16));
    if (argc == 4 && std::string(argv[1]) == "disk") disk(blob, argv[3]);
    else if (argc == 7) network(blob, argv[1], argv+3);
    else return 2;
} catch (const std::exception& e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
