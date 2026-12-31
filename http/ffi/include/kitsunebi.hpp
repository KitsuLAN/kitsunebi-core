// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include "kitsunebi.h"
#include <array>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace kitsunebi {
class Error : public std::runtime_error {
    static std::string message(kn_result r) {
        switch (r.code) {
        case KN_INVALID: return "Invalid Kitsunebi argument";
        case KN_TRANSPORT: return "Transport failed";
        case KN_HTTP: return "HTTP " + std::to_string(r.http_status);
        case KN_LIMIT: return "Response exceeds limit";
        case KN_INTEGRITY: return "Verification failed";
        case KN_NO_RELEASE: return "No matching signed release";
        case KN_WITHDRAWN: return "Release withdrawn at sequence " + std::to_string(r.sequence);
        case KN_STALE: return "Stale release";
        case KN_CANCELLED: return "Download cancelled";
        case KN_CONFLICT: return "Conflict at revision " + std::to_string(r.sequence);
        case KN_OPERATION_REUSED: return "Operation key already used";
        case KN_PUBLIC_NAMESPACE: return "Namespace is public";
        case KN_VAULT_UNAVAILABLE: return "Recovery unavailable";
        case KN_VAULT_DENIED: return "Vault operation denied";
        case KN_RANDOM: return "Random generator unavailable";
        case KN_IO: return "Local I/O failed";
        default: return "Internal Kitsunebi error";
        }
    }
public:
    const kn_result result;
    explicit Error(kn_result r) : std::runtime_error(message(r)), result(r) {}
};

namespace detail {
inline void check(kn_result r) { if (r.code != KN_OK) throw Error(r); }
inline const char* text(const std::string& s) {
    if (s.find('\0') != std::string::npos) throw Error({KN_INVALID, 0, 0});
    return s.c_str();
}
inline std::string copy(kn_text t) { return std::string(t.data, t.len); }
} // namespace detail

class StartupProfile {
    std::unique_ptr<kn_profile, decltype(&kn_profile_free)> handle_{nullptr, kn_profile_free};
public:
    explicit StartupProfile(size_t max_groups, const std::string& path = {}) {
        kn_profile* p = nullptr;
        detail::check(kn_profile_new(max_groups, path.empty() ? nullptr : detail::text(path), &p));
        handle_.reset(p);
    }
    const kn_profile* get() const { return handle_.get(); }
    void begin_run() { detail::check(kn_profile_begin(get())); }
    uint64_t end_run() {
        uint64_t dropped = 0;
        detail::check(kn_profile_end(get(), &dropped));
        return dropped;
    }
    void save(const std::string& path) const { detail::check(kn_profile_save(get(), detail::text(path))); }
    std::vector<kn_startup_range> plan(uint64_t budget) const {
        size_t n = 0;
        detail::check(kn_profile_plan(get(), budget, nullptr, 0, &n));
        std::vector<kn_startup_range> rows(n);
        if (n) {
            detail::check(kn_profile_plan(get(), budget, rows.data(), rows.size(), &n));
            rows.resize(n);
        }
        return rows;
    }
};

struct File { std::string path; kn_blob blob; };
struct Manifest {
    std::string name, version, notes;
    uint64_t sequence;
    kn_hash root;
    std::vector<File> files;
    std::vector<kn_hash> includes;
};
struct Access { std::string issuer, owner, ns, scope, passport; };
using Progress = std::function<bool(uint64_t, uint64_t)>;

inline size_t choose_delivery(const std::vector<kn_delivery_offer>& offers,
                              kn_delivery_policy policy = {0, 0, UINT64_MAX, UINT64_MAX}) {
    size_t index = 0;
    detail::check(kn_choose_delivery(offers.data(), offers.size(), &policy, &index));
    return index;
}

struct Scan {
    std::function<int64_t(uint64_t,uint8_t*,size_t)> read;
    std::function<bool(kn_extent,bool)> emit;
    Progress progress;
};

struct Branch { std::string branch; uint64_t revision; };
struct Snapshot {
    std::string branch, author;
    kn_hash manifest;
    uint64_t revision, created_at;
    std::optional<uint64_t> restored_from;
};
struct Publication { Snapshot snapshot; bool replayed; };
template<class T, class Cursor>
struct Page { std::vector<T> items; std::optional<Cursor> next; };

struct BatchItem {
    kn_hash hash;
    uint16_t status;
    std::vector<uint8_t> data;
    bool ok() const noexcept { return status == 200 || status == 201; }
};

class BatchError : public Error {
public:
    std::vector<BatchItem> completed;
    BatchError(kn_result result, std::vector<BatchItem> items)
        : Error(result), completed(std::move(items)) {}
};

namespace detail {
inline Snapshot copy(const kn_snapshot& s) {
        return {s.branch, std::string(s.author, s.author_len), s.manifest, s.revision,
                s.created_at, s.restored_from ? std::optional<uint64_t>(s.restored_from) : std::nullopt};
    }
} // namespace detail

struct SnapshotEvent {
    bool reset;
    std::optional<Snapshot> snapshot;
    uint64_t revision() const { return snapshot ? snapshot->revision : 0; }
};

class Subscription {
    friend class Client;
    std::unique_ptr<kn_subscription, decltype(&kn_subscription_free)> stream_;
    explicit Subscription(kn_subscription* p) : stream_(p, kn_subscription_free) {}
public:
    std::optional<SnapshotEvent> poll(uint32_t timeout_ms) {
        kn_event e{};
        detail::check(kn_subscription_poll(stream_.get(), timeout_ms, &e));
        if (e.kind == KN_EVENT_TIMEOUT) return std::nullopt;
        SnapshotEvent event{e.kind == KN_EVENT_RESET, std::nullopt};
        if (e.snapshot.revision) event.snapshot = detail::copy(e.snapshot);
        return event;
    }
    void ack(uint64_t revision) { detail::check(kn_subscription_ack(stream_.get(), revision)); }
    void renew(const std::string& passport) {
        detail::check(kn_subscription_renew(stream_.get(), detail::text(passport)));
    }
    std::optional<uint64_t> cursor() const {
        uint64_t n;
        detail::check(kn_subscription_cursor(stream_.get(), &n));
        return n == KN_HEAD ? std::nullopt : std::optional<uint64_t>(n);
    }
    void close() { stream_.reset(); }
};

struct ParallelReport {
    std::vector<kn_source_report> sources;
    uint64_t duplicate_bytes;
};

class DeliveryPlan;
class InstallQueue;
class DeliveryJournal;
class Client {
    friend class Vault;
    friend class DeliveryJournal;
    explicit Client(kn_client* raw) { client_.reset(raw); }


    static std::vector<BatchItem> unpack_batch(kn_result result, kn_batch* raw) {
        std::unique_ptr<kn_batch, decltype(&kn_batch_free)> handle(raw, kn_batch_free);
        std::vector<BatchItem> items;
        const auto count = kn_batch_count(raw);
        items.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            kn_batch_item item{};
            detail::check(kn_batch_get(raw, i, &item));
            items.push_back({item.hash, item.status, {}});
            if (item.bytes.len)
                items.back().data.assign(item.bytes.data, item.bytes.data + item.bytes.len);
        }
        if (result.code != KN_OK) throw BatchError(result, std::move(items));
        return items;
    }

    Publication write(const std::string& ns, const std::string& passport, const std::string& branch,
                      uint64_t expected, const std::string& operation, const kn_hash* root, uint64_t rev) const {
        kn_publication p{};
        detail::check(kn_publish(client_.get(), detail::text(ns), detail::text(passport),
                                 detail::text(branch), expected, detail::text(operation), root, rev, &p));
        return {detail::copy(p.snapshot), p.replayed != 0};
    }

    std::unique_ptr<kn_client, decltype(&kn_client_free)> client_{nullptr, kn_client_free};

    static Manifest unpack(kn_manifest* raw) {
        std::unique_ptr<kn_manifest, decltype(&kn_manifest_free)> handle(raw, kn_manifest_free);
        kn_info info{};
        detail::check(kn_manifest_info(raw, &info));
        Manifest result{detail::copy(info.name), detail::copy(info.version),
                        detail::copy(info.notes), info.sequence, info.root, {}, {}};
        result.files.reserve(info.files);
        for (size_t i = 0; i < info.files; ++i) {
            kn_file f{};
            detail::check(kn_manifest_file(raw, i, &f));
            result.files.push_back({detail::copy(f.path), f.blob});
        }
        result.includes.resize(info.includes);
        for (size_t i = 0; i < info.includes; ++i)
            detail::check(kn_manifest_include(raw, i, &result.includes[i]));
        return result;
    }

    static kn_access credentials(const Access* a) {
        if (!a) return {};
        return {detail::text(a->issuer), detail::text(a->owner), detail::text(a->ns),
                detail::text(a->scope), detail::text(a->passport)};
    }

    struct Callback {
        const Progress& progress;
        std::exception_ptr failure;
        static int32_t invoke(void* ctx, uint64_t done, uint64_t total) noexcept {
            auto& self = *static_cast<Callback*>(ctx);
            try {
                return self.progress(done, total) ? 1 : 0;
            } catch (...) {
                self.failure = std::current_exception();
                return 0;
            }
        }
    };

public:
#ifdef KN_WSS
    class Wss;
#endif
    class Session {
        friend class DeliveryJournal;
#ifdef KN_WSS
        friend class Wss;
#endif
        friend class DeliveryPlan;
        friend class InstallQueue;
#ifdef KN_BITTORRENT
        friend class DeliveryPeer;
#endif
        friend class Client;
    public:
        using SourceReader = std::function<int64_t(uint32_t,uint64_t,uint8_t*,size_t)>;
    private:
        std::unique_ptr<SourceReader> reader_;
        static int64_t invoke_source(void* ctx,uint32_t part,uint64_t offset,
                                     uint8_t* dst,size_t capacity) noexcept {
            try { return (*static_cast<SourceReader*>(ctx))(part,offset,dst,capacity); }
            catch (...) { return -1; }
        }
        std::unique_ptr<kn_session, decltype(&kn_session_free)> handle_;
        explicit Session(kn_session* raw) : handle_(raw, kn_session_free) {}
    public:
        void cancel_source() const { detail::check(kn_session_cancel_source(handle_.get())); }
        void set_source_timeout(uint32_t ms) const {
            detail::check(kn_session_set_source_timeout(handle_.get(),ms));
        }
        static Session from_files(const kn_blob& blob,const std::string& data,
                                  const std::string& outboard={},const std::string& cache={},
                                  uint64_t disk_bytes=0) {
            kn_session* raw=nullptr;
            detail::check(kn_session_from_files(&blob,detail::text(data),
                outboard.empty()?nullptr:detail::text(outboard),
                cache.empty()?nullptr:detail::text(cache),disk_bytes,&raw));
            return Session(raw);
        }
        static Session from_reader(const kn_blob& blob,SourceReader read,
                                   const std::string& cache={},uint64_t disk_bytes=0) {
            if (!read) throw Error({KN_INVALID,0,0});
            auto reader=std::make_unique<SourceReader>(std::move(read));
            kn_session* raw=nullptr;
            detail::check(kn_session_from_reader(&blob,invoke_source,reader.get(),
                cache.empty()?nullptr:detail::text(cache),disk_bytes,&raw));
            Session result(raw);
            result.reader_=std::move(reader);
            return result;
        }
        std::vector<uint8_t> read(uint64_t offset, size_t length,
                                  const std::string& passport = {}) const {
            if (length > KN_MAX_READ) throw Error({KN_INVALID, 0, 0});
            std::vector<uint8_t> bytes(length);
            detail::check(kn_session_read(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                                          offset, bytes.data(), length));
            return bytes;
        }

        void download(const std::string& destination, const Progress& progress = {},
                      const std::string& passport = {}) const {
            Callback cb{progress, {}};
            auto result = kn_session_download(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                                              detail::text(destination), progress ? Callback::invoke : nullptr, &cb);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(result);
        }

        uint64_t outboard_len() const {
            uint64_t length{};
            detail::check(kn_session_outboard_len(handle_.get(), &length));
            return length;
        }

        kn_import_report prepare_import(uint64_t budget, const std::string& passport = {}) const {
            kn_import_report report{};
            detail::check(kn_session_prepare_import(handle_.get(),
                          passport.empty() ? nullptr : detail::text(passport), budget, &report));
            return report;
        }

        kn_import_report import_range(uint64_t offset, const uint8_t* data, size_t length,
                                      uint64_t budget, const std::string& passport = {}) const {
            kn_import_report report{};
            detail::check(kn_session_import_range(handle_.get(),
                          passport.empty() ? nullptr : detail::text(passport),
                          offset, data, length, budget, &report));
            return report;
        }

        class InstallPlan {
            friend class DeliveryJournal;
            friend class DeliveryPlan;
            friend class Session;
            std::unique_ptr<kn_install_plan, decltype(&kn_install_plan_free)> plan_;
            explicit InstallPlan(kn_install_plan* p) : plan_(p, kn_install_plan_free) {}
        public:
            std::vector<kn_chain_step> chain_steps() const {
                size_t count = 0;
                detail::check(kn_install_chain_count(plan_.get(), &count));
                std::vector<kn_chain_step> steps(count);
                for (size_t i = 0; i < count; ++i)
                    detail::check(kn_install_chain_step(plan_.get(), i, &steps[i]));
                return steps;
            }
            kn_install_coverage coverage() const {
                kn_install_coverage out{};
                detail::check(kn_install_coverage_get(plan_.get(), &out));
                return out;
            }
            kn_install_estimate estimate() const {
                kn_install_estimate out{};
                detail::check(kn_install_estimate_get(plan_.get(), &out));
                return out;
            }
            void execute(const Session& session, const std::string& destination = {},
                         const Progress& progress = {}, const std::string& passport = {}) const {
                Callback cb{progress, {}};
                auto status = kn_install_execute(plan_.get(), session.handle_.get(),
                    passport.empty()?nullptr:detail::text(passport),
                    destination.empty()?nullptr:detail::text(destination),
                    progress?Callback::invoke:nullptr, &cb);
                if (cb.failure) std::rethrow_exception(cb.failure);
                detail::check(status);
            }
        };
        InstallPlan plan_chain(const kn_install_options& opts, const kn_blob& previous,
                const std::string& source, const std::vector<kn_blob>& intermediates,
                const Progress& progress = {}, const std::string& passport = {}) const {
            kn_install_plan* out = nullptr;
            Callback cb{progress, {}};
            auto status = kn_plan_chain(handle_.get(), passport.empty()?nullptr:detail::text(passport),
                &opts, &previous, detail::text(source), intermediates.data(), intermediates.size(),
                progress?Callback::invoke:nullptr, &cb, &out);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
            return InstallPlan(out);
        }
        InstallPlan plan_install(const kn_install_options& opts,
                const StartupProfile* profile = nullptr, uint64_t selected = 0,
                const kn_blob* previous = nullptr, const std::string& source = {},
                const Progress& progress = {}, const std::string& passport = {}) const {
            kn_install_plan* out = nullptr;
            Callback cb{progress, {}};
            auto status = kn_plan_install(handle_.get(), passport.empty()?nullptr:detail::text(passport),
                &opts, profile?profile->get():nullptr, selected, previous,
                source.empty()?nullptr:detail::text(source), progress?Callback::invoke:nullptr, &cb, &out);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
            return InstallPlan(out);
        }

        kn_bootstrap_report prefetch_bootstrap(uint64_t offset, uint64_t length, uint64_t tree_bytes,
                const Progress& progress = {}, const std::string& passport = {}) const {
            kn_bootstrap_report report{};
            Callback cb{progress, {}};
            auto status = kn_prefetch_bootstrap(handle_.get(), passport.empty()?nullptr:detail::text(passport),
                offset, length, tree_bytes, progress?Callback::invoke:nullptr, &cb, &report);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
            return report;
        }

        void apply_bootstrap(const kn_blob& patch, const std::string& path, const std::string& dest,
                             const Progress& progress = {}, const std::string& passport = {}) const {
            Callback cb{progress, {}};
            auto status = kn_session_apply_bootstrap(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                &patch, detail::text(path), detail::text(dest), progress ? Callback::invoke : nullptr, &cb);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
        }

        kn_import_report apply_range_patch(uint64_t offset, const uint8_t* source, size_t len,
                const kn_blob& patch, const std::string& path, uint64_t metadata_budget,
                const std::string& passport = {}) const {
            kn_import_report report{};
            detail::check(kn_session_apply_range_patch(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                offset, source, len, &patch, detail::text(path), metadata_budget, &report));
            return report;
        }

        void apply_delta(const kn_blob& previous, const kn_blob& patch, const std::string& source,
                         const std::string& delta, const std::string& destination,
                         const Progress& progress = {}, const std::string& passport = {}) const {
            Callback cb{progress, {}};
            auto status = kn_session_apply_delta(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                &previous, &patch, detail::text(source), detail::text(delta), detail::text(destination),
                progress ? Callback::invoke : nullptr, &cb);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
        }

        kn_import_report repair(const std::string& source, const std::string& destination,
                                uint64_t budget, const Progress& progress = {},
                                const std::string& passport = {}) const {
            kn_import_report report{};
            Callback cb{progress, {}};
            auto result = kn_session_repair(handle_.get(), passport.empty() ? nullptr : detail::text(passport),
                                            detail::text(source), detail::text(destination), budget,
                                            progress ? Callback::invoke : nullptr, &cb, &report);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(result);
            return report;
        }

        void set_adaptive_ranges(uint64_t maximum, uint32_t target_ms) const {
            detail::check(kn_session_set_adaptive_ranges(handle_.get(),maximum,target_ms));
        }
        kn_range_report range_stats() const {
            kn_range_report report{};
            detail::check(kn_session_range_stats(handle_.get(),&report));
            return report;
        }
        void set_readahead(uint64_t max_window, uint64_t budget) const {
            detail::check(kn_session_set_readahead(handle_.get(),max_window,budget));
        }
        kn_readahead_report readahead_stats() const {
            kn_readahead_report report{};
            detail::check(kn_readahead_stats(handle_.get(),&report));
            return report;
        }
        uint64_t readahead(uint32_t wait_ms = 0, const std::string& passport = {}) const {
            uint64_t done = 0;
            detail::check(kn_readahead(handle_.get(), passport.empty()?nullptr:detail::text(passport),wait_ms,&done));
            return done;
        }
        void pause(bool paused) const { detail::check(kn_session_pause(handle_.get(), paused)); }

        kn_scan_report verify_ranges(const std::vector<kn_extent>& ranges, kn_scan_options opts,
                                     const Scan& scan, const std::string& passport = {}) const {
            return scan_impl(ranges,opts,scan,passport,nullptr,nullptr);
        }
        kn_scan_report verify_local(const std::vector<kn_extent>& ranges, kn_scan_options opts,
                                    const Scan& scan, kn_metadata_cost& cost,
                                    const std::string& passport = {}) const {
            cost = {};
            return scan_impl(ranges, opts, scan, passport, nullptr, nullptr, &cost);
        }
        kn_scan_report execute_plan(const std::vector<kn_extent>& ranges, kn_scan_options opts,
                                    const Scan& scan, const kn_scan_report& plan,
                                    const std::string& dest, const std::string& passport = {}) const {
            return scan_impl(ranges,opts,scan,passport,&plan,detail::text(dest));
        }
        kn_scan_report verify_update(const kn_blob& previous, const std::vector<uint8_t>& map,
                                     kn_scan_options opts, const Scan& scan,
                                     const std::string& passport = {}) const {
            return scan_impl({}, opts, scan, passport, nullptr, nullptr, nullptr, &previous, &map);
        }
        kn_scan_report execute_update(const kn_blob& previous, const std::vector<uint8_t>& map,
                                      kn_scan_options opts, const Scan& scan, const kn_scan_report& plan,
                                      const std::string& dest, const std::string& passport = {}) const {
            return scan_impl({}, opts, scan, passport, &plan, detail::text(dest), nullptr, &previous, &map);
        }
    private:
        kn_scan_report scan_impl(const std::vector<kn_extent>& ranges, kn_scan_options opts,
                                 const Scan& scan, const std::string& passport,
                                 const kn_scan_report* plan, const char* dest,
                                 kn_metadata_cost* cost = nullptr,
                                 const kn_blob* previous = nullptr,
                                 const std::vector<uint8_t>* map = nullptr) const {
            struct Context { const Scan& s; std::exception_ptr failure; } ctx{scan,{}};
            kn_scan_reader reader{&ctx,
                [](void* p, uint64_t a, uint8_t* b, size_t n) noexcept -> int64_t {
                    auto& c = *static_cast<Context*>(p);
                    try { return c.s.read(a,b,n); }
                    catch (...) { c.failure=std::current_exception(); return -2; }
                },
                [](void* p, kn_extent e, uint32_t need) noexcept -> int32_t {
                    auto& c = *static_cast<Context*>(p);
                    try { return !c.s.emit || c.s.emit(e,need!=0); }
                    catch (...) { c.failure=std::current_exception(); return 0; }
                },
                [](void* p, uint64_t a, uint64_t b) noexcept -> int32_t {
                    auto& c = *static_cast<Context*>(p);
                    try { return !c.s.progress || c.s.progress(a,b); }
                    catch (...) { c.failure=std::current_exception(); return 0; }
                }};
            kn_scan_report report{};
            auto token = passport.empty() ? nullptr : detail::text(passport);
            auto status = previous
                ? kn_scan_update(handle_.get(), token, previous, map->data(), map->size(),
                                 &opts, &reader, plan, dest, &report)
                : cost
                ? kn_verify_local(handle_.get(), token, ranges.data(), ranges.size(), &opts, &reader,
                                  cost, &report)
                : kn_scan(handle_.get(), token, ranges.data(), ranges.size(), &opts, &reader,
                          plan, dest, &report);
            if (ctx.failure) std::rethrow_exception(ctx.failure);
            detail::check(status);
            return report;
        }
    public:

        void track(const StartupProfile* profile) const {
            detail::check(kn_session_track(handle_.get(), profile ? profile->get() : nullptr));
        }
        uint64_t prefetch_profile(const StartupProfile& profile, uint64_t budget,
                                  const Progress& progress = {}, const std::string& passport = {}) const {
            uint64_t selected = 0;
            Callback cb{progress, {}};
            auto status = kn_prefetch_profile(handle_.get(), passport.empty()?nullptr:detail::text(passport),
                profile.get(), budget, progress?Callback::invoke:nullptr, &cb, &selected);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
            return selected;
        }

#ifdef KN_BITTORRENT
        void prefetch_peers(const kn_peer_options& opts, const std::vector<kn_extent>& ranges,
                            const std::vector<std::string>& allowed, kn_peer_report& report,
                            const Progress& progress = {}, const std::string& ns = {},
                            const std::string& grant = {}) const {
            prefetch_peers_parallel(opts, ranges, allowed, 1, report, progress, ns, grant);
        }

        kn_udp_reply announce_udp(const std::string& tracker, const kn_peer_options& opts,
                                  const kn_udp_announce& announce) const {
            kn_udp_reply reply{};
            detail::check(kn_announce_udp(handle_.get(), detail::text(tracker), &opts, &announce, &reply));
            return reply;
        }

        void prefetch_adaptive(const kn_peer_options& opts, const std::vector<kn_extent>& ranges,
                               const std::string& local, const std::vector<std::string>& allowed,
                               uint64_t http_budget, kn_adaptive_report& report,
                               const Progress& progress = {}, const std::string& ns = {},
                               const std::string& grant = {}) const {
            prefetch_adaptive_parallel(opts, ranges, local, allowed, http_budget, 1, report, progress, ns, grant);
        }

        kn_adaptive_stats_t adaptive_stats() const {
            kn_adaptive_stats_t stats{};
            detail::check(kn_adaptive_stats(handle_.get(), &stats));
            return stats;
        }

        void prefetch_adaptive_parallel(const kn_peer_options& opts, const std::vector<kn_extent>& ranges,
                               const std::string& local, const std::vector<std::string>& allowed,
                               uint64_t http_budget, size_t parallelism, kn_adaptive_report& report,
                               const Progress& progress = {}, const std::string& ns = {},
                               const std::string& grant = {}) const {
            Callback cb{progress, {}};
            std::vector<const char*> peers;
            for (const auto& address : allowed) peers.push_back(detail::text(address));
            auto status = kn_prefetch_adaptive_parallel(handle_.get(), &opts, local.empty()?nullptr:detail::text(local),
                http_budget, ranges.data(), ranges.size(), peers.data(), peers.size(),
                ns.empty()?nullptr:detail::text(ns), grant.empty()?nullptr:detail::text(grant),
                parallelism, progress?Callback::invoke:nullptr, &cb, &report);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
        }

        void prefetch_peers_parallel(const kn_peer_options& opts, const std::vector<kn_extent>& ranges,
                            const std::vector<std::string>& allowed, size_t parallelism, kn_peer_report& report,
                            const Progress& progress = {}, const std::string& ns = {},
                            const std::string& grant = {}) const {
            Callback cb{progress, {}};
            std::vector<const char*> peers;
            for (const auto& address : allowed) peers.push_back(detail::text(address));
            auto status = kn_prefetch_peers_parallel(handle_.get(), &opts, ranges.data(), ranges.size(),
                peers.data(), peers.size(), ns.empty()?nullptr:detail::text(ns),
                grant.empty()?nullptr:detail::text(grant), parallelism, progress?Callback::invoke:nullptr, &cb, &report);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
        }
#endif

        void prefetch_ranges(const std::vector<kn_extent>& ranges, const Progress& progress = {},
                             const std::string& passport = {}) const {
            Callback cb{progress, {}};
            auto status = kn_prefetch_ranges(handle_.get(), passport.empty()?nullptr:detail::text(passport),
                                             ranges.data(), ranges.size(), progress?Callback::invoke:nullptr, &cb);
            if (cb.failure) std::rethrow_exception(cb.failure);
            detail::check(status);
        }

        std::vector<uint8_t> read_item(uint64_t offset, size_t length, const kn_hash& expected,
                                       const std::string& pass = {}) const {
            if (length>KN_MAX_READ) throw Error({KN_INVALID,0,0});
            std::vector<uint8_t> data(length);
            detail::check(kn_read_item(handle_.get(),pass.empty()?nullptr:detail::text(pass),
                                       offset,length,&expected,data.data()));
            return data;
        }

        kn_reuse_report reuse_stats() const {
            kn_reuse_report report{};
            detail::check(kn_session_reuse_stats(handle_.get(), &report));
            return report;
        }

        kn_session_report stats() const {
            kn_session_report report{};
            detail::check(kn_session_stats(handle_.get(), &report));
            return report;
        }
    };

    Session session(const kn_blob& blob, uint64_t disk_bytes, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        detail::check(kn_session_new(client_.get(), &blob, access ? &auth : nullptr, disk_bytes, &raw));
        return Session(raw);
    }

    class LocalIndex {
        friend class Client;
        std::unique_ptr<kn_block_index, decltype(&kn_local_index_free)> index_;
        explicit LocalIndex(kn_block_index* raw) : index_(raw, kn_local_index_free) {}
    public:
        LocalIndex(LocalIndex&&) = default;
        LocalIndex& operator=(LocalIndex&&) = default;
    };

    LocalIndex local_index(const std::vector<std::string>& paths, const kn_index_options& options,
            kn_index_report& report, const Progress& progress = {}, const Access* access = nullptr) const {
        auto auth = credentials(access);
        std::vector<const char*> names;
        names.reserve(paths.size());
        for (const auto& path : paths) names.push_back(detail::text(path));
        kn_block_index* raw = nullptr;
        Callback cb{progress, {}};
        auto status = kn_local_index(client_.get(), access ? &auth : nullptr,
            names.data(), names.size(), &options, progress?Callback::invoke:nullptr, &cb, &report, &raw);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
        return LocalIndex(raw);
    }

    Session session_from_index(const kn_blob& blob, const LocalIndex& index,
            uint64_t disk_bytes, uint64_t tree_bytes, uint64_t index_bytes, uint64_t read_bytes,
            kn_shift_report& report, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        detail::check(kn_session_from_index(client_.get(), &blob, access ? &auth : nullptr,
            index.index_.get(), disk_bytes, tree_bytes, index_bytes, read_bytes, &report, &raw));
        return Session(raw);
    }

    Session session_from_shifted(const kn_blob& blob, const std::string& path,
            const kn_shift_options& options, kn_shift_report& report,
            const Progress& progress = {}, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        Callback cb{progress, {}};
        auto status = kn_session_from_shifted(client_.get(), &blob, access ? &auth : nullptr,
            detail::text(path), &options, progress?Callback::invoke:nullptr, &cb, &report, &raw);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
        return Session(raw);
    }

    Session session_from_directory(const kn_blob& blob, uint64_t disk_bytes, uint64_t tree_bytes,
            const std::string& path, size_t max_files, uint64_t read_bytes, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        detail::check(kn_session_from_directory(client_.get(), &blob, access ? &auth : nullptr,
                      disk_bytes, tree_bytes, detail::text(path), max_files, read_bytes, &raw));
        return Session(raw);
    }

    Session session_from_many(const kn_blob& blob, uint64_t disk_bytes, uint64_t tree_bytes,
                              const std::vector<kn_seed>& seeds, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        detail::check(kn_session_from_many(client_.get(), &blob, access ? &auth : nullptr,
                      disk_bytes, tree_bytes, seeds.data(), seeds.size(), &raw));
        return Session(raw);
    }

    Session session_from(const kn_blob& blob, uint64_t disk_bytes,
                         const kn_local_source& local, const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_session* raw = nullptr;
        detail::check(kn_session_from(client_.get(), &blob, access ? &auth : nullptr,
                                      disk_bytes, &local, &raw));
        return Session(raw);
    }

    kn_set_plan plan_set(const kn_hash& snapshot,const std::string& build,
                         const std::vector<kn_component>& selected,const std::vector<kn_hash>& have) const {
        kn_set_plan plan{};
        detail::check(kn_plan_set(client_.get(),&snapshot,detail::text(build),selected.data(),
                                  selected.size(),have.data(),have.size(),&plan));
        return plan;
    }

#ifdef KN_WSS
    class Wss {
        friend class Client;
        std::unique_ptr<kn_wss, decltype(&kn_wss_free)> handle_;
        explicit Wss(kn_wss* raw) : handle_(raw, kn_wss_free) {}
    public:
        Session session(const kn_blob& blob, const std::string& cache = {}, uint64_t bytes = 0) const {
            kn_session* raw = nullptr;
            detail::check(kn_wss_session(handle_.get(), &blob,
                cache.empty() ? nullptr : detail::text(cache), bytes, &raw));
            return Session(raw);
        }
    };
    Wss wss(const std::string& ca_pem = {}) const {
        kn_wss* raw = nullptr;
        detail::check(kn_client_wss(client_.get(),
            ca_pem.empty() ? nullptr : detail::text(ca_pem), &raw));
        return Wss(raw);
    }
#endif

#ifdef KN_HTTP2
    Client with_http2(const std::string& ca_pem = {}) const {
        kn_client* raw = nullptr;
        detail::check(kn_client_with_http2(client_.get(),
            ca_pem.empty() ? nullptr : detail::text(ca_pem), &raw));
        return Client(raw);
    }
    std::pair<uint64_t, uint64_t> protocol_counts() const {
        uint64_t n[2]{};
        detail::check(kn_client_protocol_counts(client_.get(), &n));
        return {n[0], n[1]};
    }
#endif

    Client with_proxy(const std::string& endpoint, const std::string& user = {},
                      const std::string& password = {}) const {
        kn_client* raw = nullptr;
        detail::check(kn_client_with_proxy(client_.get(), detail::text(endpoint),
            user.empty() ? nullptr : detail::text(user),
            password.empty() ? nullptr : detail::text(password), &raw));
        return Client(raw);
    }

    Client with_mirrors(const std::vector<std::string>& mirrors) const {
        if (mirrors.size() >= KN_MAX_SOURCES) throw Error({KN_INVALID,0,0});
        std::vector<const char*> urls;
        for (const auto& url : mirrors) urls.push_back(detail::text(url));
        kn_client* raw = nullptr;
        detail::check(kn_client_with_mirrors(client_.get(), urls.data(), urls.size(), &raw));
        return Client(raw);
    }

    Client with_recovery(uint32_t attempts, uint32_t budget_ms) const {
        kn_client* raw = nullptr;
        detail::check(kn_client_with_recovery(client_.get(), attempts, budget_ms, &raw));
        return Client(raw);
    }

    std::vector<kn_mirror_stats> source_stats() const {
        kn_mirror_report report{};
        detail::check(kn_client_source_stats(client_.get(), &report));
        return {report.sources, report.sources + report.count};
    }

    std::vector<kn_mirror_stats> source_stats_for(uint32_t traffic) const {
        kn_mirror_report report{};
        detail::check(kn_client_source_stats_for(client_.get(), traffic, &report));
        return {report.sources, report.sources + report.count};
    }

    explicit Client(const std::string& base, const std::string& cache = {}) {
        if (kn_abi_version() != KN_ABI_VERSION)
            throw std::runtime_error("Kitsunebi ABI mismatch");
        kn_client* raw = nullptr;
        detail::check(kn_client_new(detail::text(base), cache.empty() ? nullptr : detail::text(cache), &raw));
        client_.reset(raw);
    }

    std::vector<BatchItem> upload_batch(const std::string& ns, const std::string& passport,
                                        const std::vector<std::vector<uint8_t>>& data,
                                        size_t max_bytes = 2097152) const {
        std::vector<kn_bytes> inputs;
        inputs.reserve(data.size());
        for (const auto& buf : data) inputs.push_back({buf.data(), buf.size()});
        kn_batch* raw = nullptr;
        const auto result = kn_upload_batch(client_.get(), detail::text(ns), detail::text(passport),
                                            inputs.data(), inputs.size(), max_bytes, &raw);
        return unpack_batch(result, raw);
    }

    std::vector<BatchItem> download_batch(const std::string& ns, const std::string& passport,
                                          const std::vector<kn_hash>& hashes) const {
        kn_batch* raw = nullptr;
        const auto result = kn_download_batch(client_.get(), detail::text(ns), detail::text(passport),
                                              hashes.data(), hashes.size(), &raw);
        return unpack_batch(result, raw);
    }

    kn_hash upload(const std::string& ns, const std::string& passport,
                   const std::vector<uint8_t>& data) const {
        kn_hash hash{};
        detail::check(kn_upload(client_.get(), detail::text(ns), detail::text(passport),
                                data.data(), data.size(), &hash));
        return hash;
    }

    Manifest private_manifest(const std::string& ns, const std::string& passport, const kn_hash& hash) const {
        kn_manifest* raw = nullptr;
        detail::check(kn_private_manifest(client_.get(), detail::text(ns), detail::text(passport), &hash, &raw));
        return unpack(raw);
    }

    Page<Branch, std::string> branches(const std::string& ns, const std::string& passport,
                                       const std::optional<std::string>& after = {}) const {
        kn_branch_page page{};
        detail::check(kn_branches(client_.get(), detail::text(ns), detail::text(passport),
                                  after ? detail::text(*after) : nullptr, &page));
        Page<Branch, std::string> result;
        for (size_t i = 0; i < page.count; ++i)
            result.items.push_back({page.items[i].branch, page.items[i].revision});
        if (page.next[0]) result.next = page.next;
        return result;
    }

    Subscription subscribe(const std::string& ns, const std::string& passport, const std::string& branch,
                           std::optional<uint64_t> after = std::nullopt) const {
        if (after == KN_HEAD) throw Error({KN_INVALID, 0, 0});
        kn_subscription* stream = nullptr;
        detail::check(kn_subscribe(client_.get(), detail::text(ns), detail::text(passport),
                                   detail::text(branch), after.value_or(KN_HEAD), &stream));
        return Subscription(stream);
    }

    Snapshot snapshot(const std::string& ns, const std::string& passport, const std::string& branch,
                      std::optional<uint64_t> revision = {}) const {
        if (revision == 0) throw Error({KN_INVALID, 0, 0});
        kn_snapshot s{};
        detail::check(kn_snapshot_get(client_.get(), detail::text(ns), detail::text(passport),
                                      detail::text(branch), revision.value_or(0), &s));
        return detail::copy(s);
    }

    Page<Snapshot, uint64_t> history(const std::string& ns, const std::string& passport,
                                     const std::string& branch, std::optional<uint64_t> before = {}) const {
        if (before == 0) throw Error({KN_INVALID, 0, 0});
        kn_history_page page{};
        detail::check(kn_history(client_.get(), detail::text(ns), detail::text(passport),
                                 detail::text(branch), before.value_or(0), &page));
        Page<Snapshot, uint64_t> result;
        for (size_t i = 0; i < page.count; ++i) result.items.push_back(detail::copy(page.items[i]));
        if (page.next) result.next = page.next;
        return result;
    }

    Publication publish(const std::string& ns, const std::string& passport, const std::string& branch,
                        uint64_t expected, const std::string& operation, const kn_hash& root) const {
        return write(ns, passport, branch, expected, operation, &root, 0);
    }

    Publication restore(const std::string& ns, const std::string& passport, const std::string& branch,
                        uint64_t expected, const std::string& operation, uint64_t revision) const {
        return write(ns, passport, branch, expected, operation, nullptr, revision);
    }

    Manifest release(const std::string& issuer, const std::string& ns,
                     const std::string& name, uint64_t minimum) const {
        kn_manifest* raw = nullptr;
        detail::check(kn_release(client_.get(), detail::text(issuer), detail::text(ns),
                                 detail::text(name), minimum, &raw));
        return unpack(raw);
    }

    Manifest manifest(const kn_hash& hash) const {
        kn_manifest* raw = nullptr;
        detail::check(kn_manifest_get(client_.get(), &hash, &raw));
        return unpack(raw);
    }

    std::vector<uint8_t> read(const kn_blob& blob, uint64_t offset, size_t length,
                              const Access* access = nullptr) const {
        if (length > KN_MAX_READ) throw Error({KN_INVALID, 0, 0});
        std::vector<uint8_t> bytes(length);
        auto auth = credentials(access);
        detail::check(kn_read(client_.get(), &blob, access ? &auth : nullptr,
                              offset, bytes.data(), bytes.size()));
        return bytes;
    }

    kn_blob stage_variant(const kn_blob* previous, const kn_blob& target, uint64_t offset, uint64_t length,
                          const std::string& destination = {}, uint64_t max_bytes = UINT64_MAX,
                          const Progress& progress = {}, const Access* access = nullptr) const {
        auto auth = credentials(access);
        Callback cb{progress, {}};
        kn_blob result{};
        auto status = kn_stage_variant(client_.get(), previous, &target, access ? &auth : nullptr, offset, length,
            destination.empty() ? nullptr : detail::text(destination), max_bytes,
            progress ? Callback::invoke : nullptr, &cb, &result);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
        return result;
    }

    kn_update_catalog updates(const kn_blob& previous, const kn_blob& target,
                              const Access* access = nullptr) const {
        auto auth = credentials(access);
        kn_update_catalog catalog{};
        detail::check(kn_updates(client_.get(), &previous, &target, access ? &auth : nullptr, &catalog));
        return catalog;
    }

    void download_update(const kn_blob& previous, const kn_blob& target, uint32_t kind,
                         const kn_blob& artifact, const std::string& destination,
                         const Progress& progress = {}, const Access* access = nullptr) const {
        auto auth = credentials(access);
        Callback cb{progress, {}};
        auto result = kn_download_update(client_.get(), &previous, &target, access ? &auth : nullptr,
            kind, &artifact, detail::text(destination), progress ? Callback::invoke : nullptr, &cb);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(result);
    }

    ParallelReport download_parallel(const kn_blob& blob, const std::string& destination,
                                     const std::vector<std::string>& mirrors,
                                     const Progress& progress = {}) const {
        if (mirrors.size() >= KN_MAX_SOURCES) throw Error({KN_INVALID, 0, 0});
        std::vector<const char*> urls;
        for (const auto& url : mirrors) urls.push_back(detail::text(url));
        Callback cb{progress, {}};
        kn_parallel_report report{};
        auto result = kn_download_parallel(client_.get(), &blob, urls.data(), urls.size(),
                                           detail::text(destination), progress ? Callback::invoke : nullptr,
                                           &cb, &report);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(result);
        return {{report.sources, report.sources + report.source_count}, report.duplicate_bytes};
    }

    void download(const kn_blob& blob, const std::string& destination,
                  const Progress& progress = {}, const Access* access = nullptr) const {
        auto auth = credentials(access);
        Callback cb{progress, {}};
        auto result = kn_download(client_.get(), &blob, access ? &auth : nullptr,
                                  detail::text(destination), progress ? Callback::invoke : nullptr, &cb);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(result);
    }
};
class InstallQueue {
    friend class DeliveryJournal;
    friend class DeliveryPlan;
    std::unique_ptr<kn_queue,decltype(&kn_queue_free)> q_{nullptr,kn_queue_free};
    void control(uint32_t op,uint64_t epoch=0) const {
        detail::check(kn_queue_control(q_.get(),op,epoch));
    }
public:
    InstallQueue(uint64_t parallel,uint64_t bytes,uint64_t rate=0) {
        kn_queue* raw=nullptr;
        detail::check(kn_queue_new(parallel,bytes,rate,&raw));
        q_.reset(raw);
    }
    InstallQueue(uint64_t parallel,uint64_t bytes,uint64_t rate,uint64_t minimum) {
        kn_queue* raw=nullptr;
        detail::check(kn_queue_new_adaptive(parallel,bytes,rate,minimum,&raw));
        q_.reset(raw);
    }
    uint32_t save_tuning(const Client::Session& s, const std::string& directory) const {
        uint32_t mask=0;
        detail::check(kn_queue_save_tuning(q_.get(),s.handle_.get(),detail::text(directory),&mask));
        return mask;
    }
    uint32_t restore_tuning(const Client::Session& s, const std::string& directory, uint32_t ttl_seconds) const {
        uint32_t mask=0;
        detail::check(kn_queue_restore_tuning(q_.get(),s.handle_.get(),detail::text(directory),ttl_seconds,&mask));
        return mask;
    }
    void set_balance(uint64_t interactive_rate,uint32_t hold_ms,uint32_t ramp_ms) const {
        detail::check(kn_queue_set_balance(q_.get(),interactive_rate,hold_ms,ramp_ms));
    }
    kn_queue_balance_report balance_stats() const {
        kn_queue_balance_report r{};
        detail::check(kn_queue_balance_stats(q_.get(),&r));
        return r;
    }
    kn_queue_adaptive_report adaptive_stats() const {
        kn_queue_adaptive_report r{};
        detail::check(kn_queue_adaptive_stats(q_.get(),&r));
        return r;
    }
    void pause(bool on) const { control(on?1:0); }
    void freeze() const { control(2); }
    void resume(uint64_t generation) const { control(3,generation); }
    void cancel() const { control(4); }
    kn_queue_report stats() const {
        kn_queue_report r{};
        detail::check(kn_queue_stats(q_.get(),&r));
        return r;
    }
    std::vector<uint8_t> read(const Client::Session& s,kn_job job,const std::string& pass={}) const {
        if (job.len>KN_MAX_READ) throw Error({KN_INVALID,0,0});
        std::vector<uint8_t> data(static_cast<size_t>(job.len));
        detail::check(kn_queue_run(q_.get(),s.handle_.get(),pass.empty()?nullptr:detail::text(pass),
                                   job,data.data(),nullptr));
        return data;
    }
    uint64_t readahead(const Client::Session& s, const std::string& passport = {}) const {
        uint64_t done = 0;
        detail::check(kn_queue_readahead(q_.get(),s.handle_.get(),passport.empty()?nullptr:detail::text(passport),&done));
        return done;
    }
    void stage(const Client::Session& s,kn_job job,const std::string& path,const std::string& pass={}) const {
        detail::check(kn_queue_run(q_.get(),s.handle_.get(),pass.empty()?nullptr:detail::text(pass),
                                   job,nullptr,detail::text(path)));
    }
};

class DeliveryCancel {
    friend class DeliveryJournal;
    std::unique_ptr<kn_delivery_cancel, decltype(&kn_delivery_cancel_free)>
        token_{nullptr, kn_delivery_cancel_free};
public:
    DeliveryCancel() {
        kn_delivery_cancel* p = nullptr;
        detail::check(kn_delivery_cancel_new(&p));
        token_.reset(p);
    }
    void cancel() const { detail::check(kn_delivery_cancel_request(token_.get())); }
    kn_delivery_token bind(uint64_t consumer) const & { return {consumer, token_.get()}; }
    kn_delivery_token bind(uint64_t) const && = delete;
};

class DeliveryReport {
    friend class DeliverySetReport;
    friend class DeliveryPlan;
    std::unique_ptr<kn_delivery_report, decltype(&kn_delivery_report_free)>
        report_{nullptr, kn_delivery_report_free};
public:
    explicit operator bool() const noexcept { return bool(report_); }
    kn_delivery_summary summary() const {
        kn_delivery_summary out{};
        detail::check(kn_delivery_summary_get(report_.get(), &out));
        return out;
    }
    kn_delivery_quote quote(size_t i) const {
        kn_delivery_quote out{};
        detail::check(kn_delivery_quote_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_consumer consumer(size_t i) const {
        kn_delivery_consumer out{};
        detail::check(kn_delivery_consumer_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_span completed(size_t i) const {
        kn_delivery_span out{};
        detail::check(kn_delivery_completed_get(report_.get(), i, &out));
        return out;
    }
};

class DeliverySetReport {
    friend class DeliveryJournal;
    friend class DeliveryPlan;
    std::unique_ptr<kn_delivery_set_report, decltype(&kn_delivery_set_report_free)>
        report_{nullptr, kn_delivery_set_report_free};
public:
    explicit operator bool() const noexcept { return bool(report_); }
    kn_delivery_set_summary summary() const {
        kn_delivery_set_summary out{};
        detail::check(kn_delivery_set_summary_get(report_.get(), &out));
        return out;
    }
    kn_delivery_target blocked(size_t i) const {
        kn_delivery_target out{};
        detail::check(kn_delivery_set_blocked_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_set_route route(size_t i) const {
        kn_delivery_set_route out{};
        detail::check(kn_delivery_set_route_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_set_step step(size_t i) const {
        kn_delivery_set_step out{};
        detail::check(kn_delivery_set_step_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_set_sample sample(size_t i) const {
        kn_delivery_set_sample out{};
        detail::check(kn_delivery_set_sample_get(report_.get(), i, &out));
        return out;
    }
    kn_delivery_set_update update(size_t i) const {
        kn_delivery_set_update out{};
        detail::check(kn_delivery_set_update_get(report_.get(), i, &out));
        return out;
    }
    DeliveryReport detail(size_t i) const {
        DeliveryReport result;
        kn_delivery_report* p = nullptr;
        auto status = kn_delivery_set_detail_get(report_.get(), i, &p);
        result.report_.reset(p);
        detail::check(status);
        return result;
    }
};

#ifdef KN_BITTORRENT
class DeliveryPeer {
    std::unique_ptr<kn_delivery_peer, decltype(&kn_delivery_peer_free)>
        peer_{nullptr, kn_delivery_peer_free};
public:
    DeliveryPeer(const Client::Session& session, kn_delivery_target target,
                 const kn_peer_options& opts, const std::string& address,
                 const std::vector<kn_extent>& ranges, uint64_t bps,
                 uint64_t latency_us, kn_metadata_cost& cost) {
        kn_delivery_peer* p = nullptr;
        detail::check(kn_delivery_peer_prepare(session.handle_.get(), target, &opts,
            detail::text(address), ranges.data(), ranges.size(), bps, latency_us, &cost, &p));
        peer_.reset(p);
    }
    kn_delivery_input input() const & {
        kn_delivery_input out{};
        detail::check(kn_delivery_peer_input(peer_.get(), &out));
        return out;
    }
    kn_delivery_input input() const && = delete;
    kn_peer_report report() const {
        kn_peer_report out{};
        detail::check(kn_delivery_peer_report(peer_.get(), &out));
        return out;
    }
};
#endif

class DeliveryHistory {
    friend class DeliveryJournal;
    friend class DeliveryPlan;
    std::unique_ptr<kn_delivery_history, decltype(&kn_delivery_history_free)>
        history_{nullptr, kn_delivery_history_free};
public:
    DeliveryHistory(const std::string& directory, uint32_t ttl_seconds) {
        kn_delivery_history* h = nullptr;
        detail::check(kn_delivery_history_open(detail::text(directory), ttl_seconds, &h));
        history_.reset(h);
    }
    size_t save() const {
        size_t count = 0;
        detail::check(kn_delivery_history_save(history_.get(), &count));
        return count;
    }
};

class DeliveryPlan {
    friend class DeliveryJournal;
public:
    using SetWriter = std::function<uint32_t(kn_delivery_target, kn_delivery_piece,
                                             const uint8_t*, size_t)>;
    using Writer = std::function<uint32_t(kn_delivery_piece, const uint8_t*, size_t)>;
private:
    std::unique_ptr<kn_delivery_plan, decltype(&kn_delivery_plan_free)>
        plan_{nullptr, kn_delivery_plan_free};
    explicit DeliveryPlan(kn_delivery_plan* p) { plan_.reset(p); }
    struct SetCallback {
        const SetWriter& write;
        std::exception_ptr failure;
        static uint32_t invoke(void* ctx, kn_delivery_target target, kn_delivery_piece piece,
                               const uint8_t* bytes, size_t n) noexcept {
            auto& cb = *static_cast<SetCallback*>(ctx);
            try { return cb.write(target, piece, bytes, n); }
            catch (...) {
                if (!cb.failure) cb.failure = std::current_exception();
                return KN_IO;
            }
        }
    };
    struct Callback {
        const Writer& write;
        std::exception_ptr failure;
        static uint32_t invoke(void* ctx, kn_delivery_piece piece, const uint8_t* bytes, size_t n) noexcept {
            auto& cb = *static_cast<Callback*>(ctx);
            try { return cb.write(piece, bytes, n); }
            catch (...) {
                if (!cb.failure) cb.failure = std::current_exception();
                return KN_IO;
            }
        }
    };
public:
    DeliveryPlan(kn_delivery_revision revision, const std::vector<kn_delivery_request>& requests)
        : DeliveryPlan(revision, requests, revision, {}) {}
    DeliveryPlan(kn_delivery_revision revision, const std::vector<kn_delivery_request>& requests,
                 kn_delivery_revision coverage, const std::vector<kn_delivery_verified>& verified) {
        kn_delivery_plan* p = nullptr;
        detail::check(kn_delivery_plan_new(revision, requests.data(), requests.size(),
                                           coverage, verified.data(), verified.size(), &p));
        plan_.reset(p);
    }
    kn_delivery_estimate estimate() const {
        kn_delivery_estimate out{};
        detail::check(kn_delivery_estimate_get(plan_.get(), &out));
        return out;
    }
    kn_delivery_run run(size_t i) const {
        kn_delivery_run out{};
        detail::check(kn_delivery_run_get(plan_.get(), i, &out));
        return out;
    }
    // Both the install plan and scratch string must outlive the call using this input.
    static kn_delivery_input install(const Client::Session::InstallPlan& p, const char* scratch,
                                     uint64_t disk_read, uint64_t seeks) {
        return {KN_INPUT_INSTALL, nullptr, 0, nullptr, nullptr, p.plan_.get(), scratch, disk_read, seeks};
    }
    // The session and nested inputs must remain alive through preview/execute.
    static kn_delivery_binding bind(const Client::Session& session, kn_delivery_config config) {
        return {session.handle_.get(), config};
    }
    static kn_delivery_binding bind(const Client::Session&&, kn_delivery_config) = delete;
    DeliverySetReport preview_set(const InstallQueue& queue,
                                  const std::vector<kn_delivery_binding>& bindings,
                                  const kn_delivery_set_options& options) const {
        DeliverySetReport result;
        kn_delivery_set_report* p = nullptr;
        auto status = kn_delivery_set_preview(plan_.get(), queue.q_.get(), bindings.data(),
                                              bindings.size(), &options, &p);
        result.report_.reset(p);
        detail::check(status);
        return result;
    }
    void execute_set(const InstallQueue& queue, const std::vector<kn_delivery_binding>& bindings,
                     const kn_delivery_set_options& options, DeliverySetReport& result,
                     const SetWriter& writer, const std::vector<kn_delivery_token>& tokens = {}) const {
        SetCallback cb{writer, {}};
        kn_delivery_set_report* p = nullptr;
        auto status = kn_delivery_set_execute(plan_.get(), queue.q_.get(), bindings.data(),
            bindings.size(), &options, tokens.data(), tokens.size(),
            writer ? SetCallback::invoke : nullptr, &cb, &p);
        result.report_.reset(p);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
    }
    DeliverySetReport preview_set_with_history(const DeliveryHistory& history, const InstallQueue& queue,
                                  const std::vector<kn_delivery_binding>& bindings,
                                  const kn_delivery_set_options& options) const {
        DeliverySetReport result;
        kn_delivery_set_report* p = nullptr;
        auto status = kn_delivery_set_preview_with_history(history.history_.get(), plan_.get(), queue.q_.get(), bindings.data(),
                                              bindings.size(), &options, &p);
        result.report_.reset(p);
        detail::check(status);
        return result;
    }
    void execute_set_with_history(const DeliveryHistory& history, const InstallQueue& queue, const std::vector<kn_delivery_binding>& bindings,
                     const kn_delivery_set_options& options, DeliverySetReport& result,
                     const SetWriter& writer, const std::vector<kn_delivery_token>& tokens = {}) const {
        SetCallback cb{writer, {}};
        kn_delivery_set_report* p = nullptr;
        auto status = kn_delivery_set_execute_with_history(history.history_.get(), plan_.get(), queue.q_.get(), bindings.data(),
            bindings.size(), &options, tokens.data(), tokens.size(),
            writer ? SetCallback::invoke : nullptr, &cb, &p);
        result.report_.reset(p);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
    }
    DeliveryReport compare(const InstallQueue& queue, const Client::Session& session,
                           const kn_delivery_config& options) const {
        DeliveryReport result;
        kn_delivery_report* p = nullptr;
        auto status = kn_delivery_compare(plan_.get(), queue.q_.get(), session.handle_.get(), &options, &p);
        result.report_.reset(p);
        detail::check(status);
        return result;
    }
    void execute(const InstallQueue& queue, const Client::Session& session,
                 const kn_delivery_config& options, DeliveryReport& result,
                 const Writer& writer, const std::vector<kn_delivery_token>& tokens = {}) const {
        Callback cb{writer, {}};
        kn_delivery_report* p = nullptr;
        auto status = kn_delivery_execute(plan_.get(), queue.q_.get(), session.handle_.get(),
            &options, tokens.data(), tokens.size(), writer ? Callback::invoke : nullptr, &cb, &p);
        result.report_.reset(p);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
    }
};

class DeliveryJournal {
    std::unique_ptr<kn_delivery_journal, decltype(&kn_delivery_journal_free)>
        journal_{nullptr, kn_delivery_journal_free};
public:
    struct Packed { uint64_t capacity_groups; };
    DeliveryJournal(Packed packed, const std::string& directory, uint64_t installation, const kn_hash& secret) {
        kn_delivery_journal* p = nullptr;
        detail::check(kn_delivery_journal_open_packed(detail::text(directory), installation, &secret,
            packed.capacity_groups, &p));
        journal_.reset(p);
    }
    Client::Session::InstallPlan plan_chain(const Client::Session& session, kn_delivery_target target,
            const kn_install_options& opts, const kn_blob& previous, const std::string& source,
            const std::vector<kn_blob>& intermediates, const Progress& progress = {}) const {
        kn_install_plan* out = nullptr;
        Client::Callback cb{progress, {}};
        auto status = kn_plan_chain_resumable(session.handle_.get(), journal_.get(), target,
            &opts, &previous, detail::text(source), intermediates.data(), intermediates.size(),
            progress?Client::Callback::invoke:nullptr, &cb, &out);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(status);
        return Client::Session::InstallPlan(out);
    }
    struct Compact {};
    DeliveryJournal(Compact, const std::string& directory, uint64_t installation, const kn_hash& secret) {
        kn_delivery_journal* p = nullptr;
        detail::check(kn_delivery_journal_open_compact(detail::text(directory), installation, &secret, &p));
        journal_.reset(p);
    }
    void migrate(const InstallQueue& queue, kn_delivery_revision revision, kn_delivery_target target,
                 const DeliveryCancel* stop = nullptr) const {
        detail::check(kn_delivery_journal_migrate(journal_.get(), queue.q_.get(), revision, target,
            stop ? stop->token_.get() : nullptr));
    }
    DeliveryJournal(const std::string& directory, uint64_t installation, const kn_hash& secret) {
        kn_delivery_journal* p = nullptr;
        detail::check(kn_delivery_journal_open(detail::text(directory), installation, &secret, &p));
        journal_.reset(p);
    }
    DeliveryPlan promote(const DeliveryJournal& packed, const InstallQueue& queue,
                         const DeliveryPlan& plan, const DeliveryCancel* stop = nullptr) const {
        kn_delivery_plan* p = nullptr;
        detail::check(kn_delivery_journal_promote(journal_.get(), packed.journal_.get(),
            queue.q_.get(), plan.plan_.get(), stop ? stop->token_.get() : nullptr, &p));
        return DeliveryPlan(p);
    }
    DeliveryPlan resume(const DeliveryPlan& plan, const DeliveryCancel* stop = nullptr) const {
        kn_delivery_plan* p = nullptr;
        detail::check(kn_delivery_journal_resume(journal_.get(), plan.plan_.get(),
                                                  stop ? stop->token_.get() : nullptr, &p));
        return DeliveryPlan(p);
    }
    static uint64_t bytes(const DeliveryPlan& resumed) {
        uint64_t n = 0;
        detail::check(kn_delivery_journal_bytes(resumed.plan_.get(), &n));
        return n;
    }
    void stage(const DeliveryPlan& resumed, const InstallQueue& queue,
               const std::vector<kn_delivery_binding>& bindings,
               const kn_delivery_set_options& options, uint64_t journal_budget,
               DeliverySetReport& report, const std::vector<kn_delivery_token>& tokens = {},
               const DeliveryHistory* history = nullptr) const {
        kn_delivery_set_report* p = nullptr;
        auto status = kn_delivery_journal_stage(journal_.get(), journal_budget,
            history ? history->history_.get() : nullptr, resumed.plan_.get(), queue.q_.get(),
            bindings.data(), bindings.size(), &options, tokens.data(), tokens.size(), &p);
        report.report_.reset(p);
        detail::check(status);
    }
    std::vector<uint8_t> read_group(kn_delivery_target target, uint64_t offset) const {
        if (offset >= target.size) throw std::invalid_argument("group offset");
        auto n = target.size - offset;
        std::vector<uint8_t> data(n < 16384 ? n : 16384);
        detail::check(kn_delivery_journal_read(journal_.get(), target, offset, data.data(), data.size()));
        return data;
    }
    void publish(const InstallQueue& queue, kn_delivery_revision revision, kn_delivery_target target,
                 const std::string& destination, const DeliveryCancel* stop = nullptr) const {
        detail::check(kn_delivery_journal_publish(journal_.get(), queue.q_.get(), revision, target,
            detail::text(destination), stop ? stop->token_.get() : nullptr));
    }
};

#ifdef KN_VAULT
class Vault {
    std::unique_ptr<kn_vault, decltype(&kn_vault_free)> handle_{nullptr, kn_vault_free};
    explicit Vault(kn_vault* raw) { handle_.reset(raw); }
public:
    using Secret = std::array<uint8_t, 32>;
    using Package = std::array<uint8_t, KN_VAULT_PACKAGE>;
    using Bytes = std::vector<uint8_t>;
    struct Sealed { kn_blob blob; Bytes ciphertext; };
    static Vault open(const std::string& dir, kn_hash account, uint32_t method, const Secret& secret) {
        kn_vault* p = nullptr;
        detail::check(kn_vault_open(detail::text(dir), &account, method, secret.data(), &p));
        return Vault(p);
    }
#if defined(__APPLE__) && defined(TARGET_OS_OSX) && TARGET_OS_OSX
    static Vault keychain(const std::string& dir, kn_hash account, bool create = false) {
        kn_vault* p = nullptr;
        detail::check(kn_vault_keychain(detail::text(dir), &account, create, &p));
        return Vault(p);
    }
#endif
    static Vault recover(const std::string& dir, kn_hash account, const Bytes& password, const Package& package) {
        kn_vault* p = nullptr;
        detail::check(kn_vault_import(detail::text(dir), &account, password.data(), password.size(), package.data(), &p));
        return Vault(p);
    }
    Package protect(const Bytes& password) const {
        Package package{};
        detail::check(kn_vault_export(handle_.get(), password.data(), password.size(), package.data()));
        return package;
    }
    Sealed seal(kn_hash id, const Bytes& data, const Vault* backup = nullptr) const {
        const size_t count = data.empty() ? 1 : (data.size() - 1) / 16368 + 1;
        if (count > UINT32_MAX || count > (SIZE_MAX - data.size()) / 16) throw Error({KN_LIMIT,0,0});
        Sealed s{{}, Bytes(data.size() + 16 * count)};
        detail::check(kn_vault_seal(handle_.get(), backup ? backup->handle_.get() : nullptr, &id,
                                   data.data(), data.size(), s.ciphertext.data(), s.ciphertext.size(), &s.blob));
        return s;
    }
    void verify(kn_hash id, kn_hash root) const {
        detail::check(kn_vault_verify(handle_.get(), &id, &root));
    }
    void transfer(kn_hash id, kn_hash root, const Vault& to) const {
        detail::check(kn_vault_transfer(handle_.get(), to.handle_.get(), &id, &root));
    }
    void upload(const Client& c, kn_hash id, const Sealed& s, const std::string& ns, const std::string& pass) const {
        detail::check(kn_vault_upload(handle_.get(), c.client_.get(), &id, &s.blob.root, detail::text(ns),
                                     detail::text(pass), s.ciphertext.data(), s.ciphertext.size()));
    }
    Bytes read(const Client& c, kn_hash id, kn_hash root, const Access& access,
               uint64_t start, size_t n, uint64_t disk = 0) const {
        if (n > 64 * 16368) throw Error({KN_LIMIT,0,0});
        const auto credentials = Client::credentials(&access);
        Bytes data(n);
        detail::check(kn_vault_read(handle_.get(), c.client_.get(), &id, &root, &credentials, disk, start, data.data(), n));
        return data;
    }
};
#endif
} // namespace kitsunebi
