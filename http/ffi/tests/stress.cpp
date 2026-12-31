// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <algorithm>
#include <chrono>
#include <dirent.h>
#include <fstream>
#include <future>
#include <iostream>
#include <sys/resource.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach/mach.h>
#endif

using namespace kitsunebi;
using Clock = std::chrono::steady_clock;
constexpr size_t group = 16384, size = 128 * group + 731;

static uint64_t resident() {
#ifdef __APPLE__
    mach_task_basic_info_data_t info{};
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  reinterpret_cast<task_info_t>(&info), &count) != KERN_SUCCESS)
        throw std::runtime_error("task_info");
    return info.resident_size;
#else
    uint64_t total, pages;
    if (!(std::ifstream("/proc/self/statm") >> total >> pages)) throw std::runtime_error("statm");
    return pages * sysconf(_SC_PAGESIZE);
#endif
}

static size_t descriptors() {
#ifdef __APPLE__
    const char* path = "/dev/fd";
#else
    const char* path = "/proc/self/fd";
#endif
    DIR* dir = opendir(path);
    if (!dir) throw std::runtime_error("opendir");
    size_t count = 0;
    while (auto entry = readdir(dir))
        if (entry->d_name[0] != '.') ++count;
    closedir(dir);
    return count - 1; // Exclude the directory used for this measurement.
}

struct Sample {
    uint64_t bytes = 0;
    std::vector<uint64_t> us;
};

static Sample cycle(const kn_blob& blob, const std::string& path, unsigned round, unsigned threads) {
    auto session = Client::Session::from_files(blob, path+"/data", path+"/tree",
                                              path+"/cache", 8 * (group + 8 + 32 * 64));
    std::vector<std::future<Sample>> tasks;
    for (unsigned worker = 0; worker < threads; ++worker) {
        tasks.push_back(std::async(std::launch::async, [&,worker] {
            Sample sample;
            for (unsigned i = 0; i < 32; ++i) {
                // Shared cold group, short tail, and divergent cross-group reads.
                size_t offset = i == 0 ? round % 128 * group : i == 1 ? size - 731 :
                    ((round * 31 + i * 19 + worker * 17) % 128) * group + group - 127;
                size_t len = std::min(size - offset, size_t(4096));
                auto start = Clock::now();
                auto bytes = session.read(offset, len);
                sample.us.push_back(std::chrono::duration_cast<std::chrono::microseconds>(
                    Clock::now() - start).count());
                if (bytes.size() != len) throw std::runtime_error("short read");
                for (size_t j = 0; j < len; ++j)
                    if (bytes[j] != (offset+j)%251) throw std::runtime_error("wrong data");
                sample.bytes += len;
            }
            return sample;
        }));
    }
    Sample result;
    for (auto& task : tasks) {
        auto part = task.get();
        result.bytes += part.bytes;
        result.us.insert(result.us.end(), part.us.begin(), part.us.end());
    }
    try {
        session.read(size, 1);
        throw std::runtime_error("invalid range accepted");
    } catch (const Error& e) {
        if (e.result.code != KN_INVALID) throw;
    }
    auto stats = session.stats();
    if (stats.active_reads || stats.read_bytes != result.bytes)
        throw std::runtime_error("inconsistent read counters");
    return result;
}

int main(int argc, char** argv) try {
    if (argc != 6) return 2;
    kn_blob blob{};
    blob.size = size;
    std::string hex = argv[2];
    for (size_t i = 0; i < 32; ++i)
        blob.root.bytes[i] = uint8_t(std::stoul(hex.substr(2*i,2), nullptr, 16));
    unsigned rounds = std::stoul(argv[3]), threads = std::stoul(argv[4]);
    uint64_t budget = std::stoull(argv[5]);
    if (!rounds || !threads || threads > 64) return 2;
    for (unsigned i = 0; i < 5; ++i) cycle(blob, argv[1], i, threads);
    const auto fd = descriptors();
    const auto rss = resident();
    uint64_t high = rss, bytes = 0;
    // Keep only the most recent 256 cycles, independent of run duration.
    std::vector<Sample> window(256);
    auto start = Clock::now();
    for (unsigned i = 0; i < rounds; ++i) {
        auto& sample = window[i % window.size()];
        sample = cycle(blob, argv[1], i+5, threads);
        bytes += sample.bytes;
        if (descriptors() != fd) throw std::runtime_error("descriptor count changed after teardown");
        high = std::max(high, resident());
        if (high - rss > budget) throw std::runtime_error("resident memory growth exceeded budget");
    }
    auto elapsed = std::chrono::duration<double>(Clock::now()-start).count();
    auto end = resident();
    struct rusage usage{};
    if (getrusage(RUSAGE_SELF, &usage)) throw std::runtime_error("getrusage");
    uint64_t peak = usage.ru_maxrss;
#ifndef __APPLE__
    peak *= 1024;
#endif
    std::vector<uint64_t> times;
    for (const auto& sample : window)
        times.insert(times.end(), sample.us.begin(), sample.us.end());
    std::sort(times.begin(), times.end());
    std::cout << "cycles=" << rounds << " threads=" << threads << " reads=" << 32ULL*threads*rounds
              << " bytes=" << bytes << " seconds=" << elapsed << " p50_us=" << times[(times.size()-1)/2]
              << " p95_us=" << times[(times.size()*95-1)/100] << " fd_start=" << fd
              << " fd_end=" << descriptors() << " rss_start=" << rss << " rss_end=" << end
              << " rss_peak=" << peak << " max_growth=" << high-rss << std::endl;
} catch (const std::exception& e) {
    std::cerr << e.what() << std::endl;
    return 1;
}
