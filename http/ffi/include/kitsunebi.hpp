// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include "kitsunebi.h"
#include <algorithm>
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

struct SdkInfo {
    uint32_t abi_version, api_revision;
    uint64_t features;
    std::string version;
    bool supports(uint64_t required) const noexcept {
        return abi_version == KN_ABI_VERSION && api_revision >= KN_API_REVISION &&
               (features & required) == required;
    }
};
inline SdkInfo sdk_info() {
    kn_sdk_info s{};
    detail::check(kn_sdk_query(&s));
    return {s.abi_version, s.api_revision, s.features, std::string(s.version.data, s.version.len)};
}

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
    uint64_t dropped() const {
        uint64_t n = 0;
        detail::check(kn_profile_dropped(get(), &n));
        return n;
    }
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
class GetWindow {
    friend class Client;
    std::unique_ptr<kn_get_window,decltype(&kn_get_window_free)> handle_{nullptr,kn_get_window_free};
public:
    explicit GetWindow(size_t limit) {
        kn_get_window* p=nullptr;
        detail::check(kn_get_window_new(limit,&p));
        handle_.reset(p);
    }
    struct Permit {
        std::unique_ptr<kn_get_permit,decltype(&kn_get_permit_free)> handle;
        uint64_t remaining_ns;
    };
    Permit acquire(uint32_t budget_ms) const {
        kn_get_permit* p=nullptr;
        uint64_t ns=0;
        detail::check(kn_get_window_acquire(handle_.get(),budget_ms,&ns,&p));
        return {{p,kn_get_permit_free},ns};
    }
};

namespace detail {
inline std::vector<const char*> bases(const std::vector<std::string>& allowed) {
    if (allowed.size()>KN_CONTACT_LIMIT) throw Error({KN_INVALID,0,0});
    std::vector<const char*> urls;
    for (const auto& base:allowed) urls.push_back(text(base));
    return urls;
}
}
class LanBrowser;
class PairedNode;
class Discovery {
    friend class LanBrowser;
    friend class Client;
    friend class Catalog;
    std::unique_ptr<kn_discovery,decltype(&kn_discovery_free)> handle_{nullptr,kn_discovery_free};
    explicit Discovery(kn_discovery* p) { handle_.reset(p); }
public:
    Discovery(const std::vector<std::string>& allowed,uint32_t budget_ms) {
        auto urls=detail::bases(allowed);
        kn_discovery* p=nullptr;
        detail::check(kn_discovery_new(urls.data(),urls.size(),budget_ms,&p));
        handle_.reset(p);
    }
    void offer(uint32_t provider,const std::string& base,uint32_t ttl_ms) const {
        detail::check(kn_discovery_offer(handle_.get(),provider,detail::text(base),ttl_ms));
    }
    void cancel() const { detail::check(kn_discovery_cancel(handle_.get())); }
    std::string wait_first() const {
        kn_contact result{};
        detail::check(kn_discovery_wait_first(handle_.get(),&result));
        return result;
    }
    std::vector<std::string> snapshot() const {
        kn_contacts list{};
        detail::check(kn_discovery_snapshot(handle_.get(),&list));
        return {list.urls,list.urls+list.count};
    }
};

class ResolvedSet;
struct PackEntry {
    std::string name;
    uint64_t offset;
    uint32_t size;
    kn_hash hash;
};

class FilePack {
    friend class Client;
    std::unique_ptr<kn_pack, decltype(&kn_pack_free)> pack_{nullptr, kn_pack_free};
public:
    static kn_hash create(const std::string& dir, const std::string& dest) {
        kn_hash hash{};
        detail::check(kn_pack_create(detail::text(dir), detail::text(dest), &hash));
        return hash;
    }
    FilePack(const std::string& path, const kn_hash& root) {
        kn_pack* raw = nullptr;
        detail::check(kn_pack_open(detail::text(path), &root, &raw));
        pack_.reset(raw);
    }
    size_t size() const { return kn_pack_count(pack_.get()); }
    PackEntry entry(size_t i) const {
        kn_pack_entry row{};
        detail::check(kn_pack_entry_at(pack_.get(), i, &row));
        return {std::string(row.name, row.name_len), row.offset, row.size, row.hash};
    }
    std::vector<uint8_t> read(size_t i) {
        std::vector<uint8_t> data(entry(i).size);
        detail::check(kn_pack_read(pack_.get(), i, data.data(), data.size()));
        return data;
    }
};

class UploadQueue {
    friend class Client;
    std::unique_ptr<kn_upload_queue, decltype(&kn_upload_queue_free)> queue_;
    explicit UploadQueue(kn_upload_queue* q) : queue_(q, kn_upload_queue_free) {}
public:
    size_t push(const uint8_t* data, size_t len) {
        size_t index = 0;
        detail::check(kn_upload_queue_push(queue_.get(), data, len, &index));
        return index;
    }
    size_t push(const std::vector<uint8_t>& bytes) { return push(bytes.data(), bytes.size()); }

    std::vector<kn_upload_row> flush() {
        const kn_upload_row* rows = nullptr;
        size_t count = 0;
        detail::check(kn_upload_queue_flush(queue_.get(), &rows, &count));
        if (!count) return {};
        return {rows, rows + count};
    }
};

class Client {
    friend class Update;
    friend class Attachment;
    friend class VerifiedBackup;
    friend class LanBrowser;
    friend class Exporter;
    friend class Assembly;
    friend class Catalog;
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
        friend class PairedNode;
        friend class PortablePlan;
        friend class Assembly;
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
        struct RangeSource {
            using Pull = std::function<size_t(uint8_t*,size_t,const kn_control*)>;
            std::function<Pull(kn_blob,uint64_t,uint64_t,const kn_control*)> open;
            Pull outboard;
            static void check(const kn_control* c) { detail::check(kn_control_check(c)); }
        };
        using SourceReader = std::function<int64_t(uint32_t,uint64_t,uint8_t*,size_t)>;
    private:
        std::unique_ptr<RangeSource> source_;
        std::unique_ptr<SourceReader> reader_;
        template<class F> static uint32_t wire_call(F f) noexcept {
            try { f(); return KN_OK; }
            catch (const Error& e) { return e.result.code ? e.result.code : uint32_t(KN_INVALID); }
            catch (...) { return KN_IO; }
        }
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
        static Session from_source(const kn_blob& blob, RangeSource source,
                                   const std::string& cache={}, uint64_t disk_bytes=0) {
            if (!source.open) throw Error({KN_INVALID,0,0});
            auto owner = std::make_unique<RangeSource>(std::move(source));
            using Pull = RangeSource::Pull;
            kn_range_source cb{};
            cb.ctx = owner.get();
            cb.open = [](void* ctx,kn_blob b,uint64_t start,uint64_t end,const kn_control* c,void** out) noexcept {
                return wire_call([&]{
                    auto stream = static_cast<RangeSource*>(ctx)->open(b,start,end,c);
                    if (!stream) throw Error({KN_INVALID,0,0});
                    *out = new Pull(std::move(stream));
                });
            };
            cb.read = [](void* stream,uint8_t* dst,size_t cap,const kn_control* c,size_t* n) noexcept {
                return wire_call([&]{ *n = (*static_cast<Pull*>(stream))(dst,cap,c); });
            };
            cb.close = [](void* stream) noexcept { delete static_cast<Pull*>(stream); };
            if (owner->outboard) cb.outboard = [](void* ctx,uint8_t* dst,size_t cap,const kn_control* c,size_t* n) noexcept {
                return wire_call([&]{ *n = static_cast<RangeSource*>(ctx)->outboard(dst,cap,c); });
            };
            kn_session* raw = nullptr;
            detail::check(kn_session_from_source(&blob,&cb,cache.empty()?nullptr:detail::text(cache),disk_bytes,&raw));
            Session result(raw);
            result.source_ = std::move(owner);
            return result;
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

    ResolvedSet resolve_set(kn_hash snapshot, const std::string& build,
                            const std::vector<kn_component>& selected = {}) const;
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

    Client with_get_window(const GetWindow& window) const {
        kn_client* raw=nullptr;
        detail::check(kn_client_with_get_window(client_.get(),window.handle_.get(),&raw));
        return Client(raw);
    }
    Client with_discovery(const Discovery& d) const {
        kn_client* raw=nullptr;
        detail::check(kn_client_with_discovery(client_.get(),d.handle_.get(),&raw));
        return Client(raw);
    }
    Session discovered_session(const Discovery& d,const kn_blob& blob,uint64_t disk_bytes=0) const {
        kn_session* raw=nullptr;
        detail::check(kn_discovered_session(client_.get(),d.handle_.get(),&blob,disk_bytes,&raw));
        return Session(raw);
    }
    void download_streaming(const kn_blob& blob,const std::string& destination,
                            uint32_t block_mib=KN_BLOCK_MIB1,const Progress& progress={},
                            const Access* access=nullptr) const {
        auto auth=credentials(access);
        Callback cb{progress,{}};
        auto result=kn_download_streaming(client_.get(),&blob,access ? &auth : nullptr,
                      detail::text(destination),block_mib,progress ? Callback::invoke : nullptr,&cb);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(result);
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

    static Client with_ca_file(const std::string& base, const std::string& ca_file, const std::string& cache = {}) {
        if (kn_abi_version() != KN_ABI_VERSION)
            throw std::runtime_error("Kitsunebi ABI mismatch");
        kn_client* raw = nullptr;
        detail::check(kn_client_new_with_ca_file(detail::text(base), detail::text(ca_file), cache.empty() ? nullptr : detail::text(cache), &raw));
        return Client(raw);
    }

    explicit Client(const std::string& base, const std::string& cache = {}) {
        if (kn_abi_version() != KN_ABI_VERSION)
            throw std::runtime_error("Kitsunebi ABI mismatch");
        kn_client* raw = nullptr;
        detail::check(kn_client_new(detail::text(base), cache.empty() ? nullptr : detail::text(cache), &raw));
        client_.reset(raw);
    }

    std::vector<uint8_t> present_batch(const std::string& ns, const std::string& read_token,
                                        const std::string& write_token, const std::vector<kn_hash>& hashes) const {
        std::vector<uint8_t> found(hashes.size());
        detail::check(kn_present_batch(client_.get(), detail::text(ns), detail::text(read_token),
                                       detail::text(write_token), hashes.data(), hashes.size(), found.data()));
        return found;
    }
    kn_hash unpack(FilePack& pack, const std::string& ns, const std::string& write_token) const {
        kn_hash hash{};
        detail::check(kn_pack_unpack(pack.pack_.get(), client_.get(), detail::text(ns),
                                     detail::text(write_token), &hash));
        return hash;
    }
    kn_hash upload_pack(FilePack& pack, const std::string& ns, const std::string& write_token) const {
        kn_hash hash{};
        detail::check(kn_pack_upload(pack.pack_.get(), client_.get(), detail::text(ns),
                                     detail::text(write_token), &hash));
        return hash;
    }
    kn_pack_report import_pack(FilePack& pack, const std::string& ns, const std::string& write_token,
                               size_t budget, const std::string& read_token = {}) const {
        kn_pack_report result{};
        detail::check(kn_pack_import(pack.pack_.get(), client_.get(), detail::text(ns),
                                     read_token.empty() ? nullptr : detail::text(read_token),
                                     detail::text(write_token), budget, &result));
        return result;
    }

    UploadQueue upload_queue(const std::string& ns, const std::string& passport,
                             size_t max_bytes = 2097152, uint32_t wait_ms = 10,
                             size_t workers = 4) const {
        kn_upload_queue* raw = nullptr;
        detail::check(kn_upload_queue_new(client_.get(), detail::text(ns), detail::text(passport),
                                          max_bytes, wait_ms, workers, &raw));
        return UploadQueue(raw);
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
#ifdef KN_LAN_PAIR
class Advertisement {
    std::unique_ptr<kn_lan_advertisement,decltype(&kn_lan_advertisement_free)> handle_{nullptr,kn_lan_advertisement_free};
public:
    Advertisement(const std::vector<std::string>& names,const std::string& host,uint16_t port,
                  const std::optional<std::string>& ip=std::nullopt) {
        auto list=detail::bases(names);
        kn_lan_advertisement* raw=nullptr;
        detail::check(kn_lan_advertise(list.data(),list.size(),detail::text(host),port,
                                        ip?detail::text(*ip):nullptr,&raw));
        handle_.reset(raw);
    }
};
struct LanCandidate { std::string instance,url,address; };
struct LanPeer { const PairedNode* node; std::string address; };
class LanBrowser {
    friend class PairedNode;
    std::unique_ptr<kn_lan_browser,decltype(&kn_lan_browser_free)> handle_{nullptr,kn_lan_browser_free};
public:
    explicit LanBrowser(const std::vector<std::string>& names) {
        auto list=detail::bases(names);
        kn_lan_browser* raw=nullptr;
        detail::check(kn_lan_browse(list.data(),list.size(),&raw));
        handle_.reset(raw);
    }
    void attach(const Discovery& d) { detail::check(kn_lan_attach(handle_.get(),d.handle_.get())); }
    void detach() { detail::check(kn_lan_attach(handle_.get(),nullptr)); }
    bool poll(uint32_t wait_ms) {
        uint32_t changed=0;
        detail::check(kn_lan_poll(handle_.get(),wait_ms,&changed));
        return changed!=0;
    }
    std::vector<LanCandidate> candidates() const {
        struct State { std::vector<LanCandidate> list; std::exception_ptr error; } state{};
        auto cb=[](void* ctx,kn_text instance,kn_text url,kn_text addr) noexcept -> int32_t {
            auto& s=*static_cast<State*>(ctx);
            try { s.list.push_back({detail::copy(instance),detail::copy(url),detail::copy(addr)});return 1; }
            catch(...) { s.error=std::current_exception();return 0; }
        };
        auto result=kn_lan_candidates(handle_.get(),cb,&state);
        if(state.error) std::rethrow_exception(state.error);
        detail::check(result);
        return std::move(state.list);
    }
    size_t download_nearby(const std::vector<LanPeer>& peers,const kn_blob& blob,
                           const std::string& dest,const Progress& progress={});
};
class PairedNode {
    friend class LanBrowser;
    std::unique_ptr<kn_lan_node,decltype(&kn_lan_node_free)> handle_{nullptr,kn_lan_node_free};
    PairedNode(const std::string& dir,const std::string& host,uint16_t port,const char* card,const char* pin) {
        kn_lan_node* raw=nullptr;
        detail::check(kn_lan_pair(detail::text(dir),detail::text(host),port,card,pin,&raw));
        handle_.reset(raw);
    }
public:
    static PairedNode load(const std::string& dir,const std::string& host,uint16_t port) {
        return PairedNode(dir,host,port,nullptr,nullptr);
    }
    static PairedNode pair(const std::string& dir,const std::string& host,uint16_t port,
                           const std::string& card,const std::string& fingerprint) {
        return PairedNode(dir,host,port,detail::text(card),detail::text(fingerprint));
    }
    std::string url() const {
        kn_contact result{};
        detail::check(kn_lan_url(handle_.get(),&result));
        return result;
    }
    Client::Session session(const LanBrowser& browser,const LanCandidate& c,const kn_blob& blob) const {
        if(c.url!=url()) throw Error({KN_INVALID,0,0});
        kn_session* raw=nullptr;
        detail::check(kn_lan_session(handle_.get(),browser.handle_.get(),detail::text(c.instance),
                                     detail::text(c.address),&blob,&raw));
        return Client::Session(raw);
    }
    Client::Session direct_session(const std::string& address,const kn_blob& blob) const {
        kn_session* raw=nullptr;
        detail::check(kn_lan_session(handle_.get(),nullptr,nullptr,detail::text(address),&blob,&raw));
        return Client::Session(raw);
    }
};
inline size_t LanBrowser::download_nearby(const std::vector<LanPeer>& peers,const kn_blob& blob,
                                          const std::string& dest,const Progress& progress) {
    if(peers.size()>16) throw Error({KN_INVALID,0,0});
    std::vector<kn_lan_peer> items;
    for(const auto& p:peers) items.push_back({p.node?p.node->handle_.get():nullptr,detail::text(p.address)});
    Client::Callback cb{progress,{}};
    size_t index=0;
    auto r=kn_lan_download(handle_.get(),items.data(),items.size(),&blob,detail::text(dest),
                           progress?Client::Callback::invoke:nullptr,&cb,&index);
    if(cb.failure) std::rethrow_exception(cb.failure);
    detail::check(r);
    return index;
}
#endif

struct CatalogPolicy {
    int64_t now;
    uint64_t max_age, minimum_release, minimum_sources;
    std::vector<std::string> allowed;
};
struct Resolution {
    Client client;
    Manifest manifest;
    uint64_t sources_seq;
    std::string endpoint;
};
class Catalog {
    friend class PublicExchange;
#ifdef KN_SWARM_TCP
    friend class Gossip;
    explicit Catalog(kn_catalog* raw):handle_(raw,kn_catalog_free){}
#endif
    std::unique_ptr<kn_catalog,decltype(&kn_catalog_free)> handle_{nullptr,kn_catalog_free};
    struct Rules {
        std::vector<const char*> urls;
        kn_catalog_policy policy;
        explicit Rules(const CatalogPolicy& p) : urls(detail::bases(p.allowed)),
            policy{p.now,p.max_age,p.minimum_release,p.minimum_sources,urls.data(),urls.size()} {}
    };
public:
    Catalog(const std::string& dir,const std::string& issuer,const std::string& ns,const std::string& name) {
        kn_catalog* raw=nullptr;
        detail::check(kn_catalog_new(detail::text(dir),detail::text(issuer),detail::text(ns),detail::text(name),&raw));
        handle_.reset(raw);
    }
    void refresh(const Client& c) const { detail::check(kn_catalog_refresh(handle_.get(),c.client_.get())); }
    void refresh_sources(const Client& c) const { detail::check(kn_catalog_refresh_sources(handle_.get(),c.client_.get())); }
    void import_contacts(const std::vector<uint8_t>& data) const {
        detail::check(kn_catalog_import(handle_.get(),data.data(),data.size()));
    }
    std::vector<uint8_t> export_contacts() const {
        std::vector<uint8_t> data(KN_CATALOG_BYTES);
        size_t n=0;
        detail::check(kn_catalog_export(handle_.get(),data.data(),data.size(),&n));
        data.resize(n);
        return data;
    }
    kn_catalog_info inspect(const CatalogPolicy& policy) const {
        kn_catalog_info info{};
        const Rules rules(policy);
        detail::check(kn_catalog_inspect(handle_.get(),&rules.policy,&info));
        return info;
    }
    Discovery discover(const CatalogPolicy& policy,uint32_t budget_ms) const {
        const Rules rules(policy);
        kn_discovery* raw=nullptr;
        detail::check(kn_discovery_from_catalog(handle_.get(),&rules.policy,budget_ms,&raw));
        return Discovery(raw);
    }
    Resolution resolve(const Client& transport,const CatalogPolicy& policy) const {
        kn_resolution out{};
        const Rules rules(policy);
        detail::check(kn_catalog_resolve(handle_.get(),transport.client_.get(),&rules.policy,&out));
        Client client(out.client);
        return {std::move(client),Client::unpack(out.manifest),out.sources_seq,out.endpoint};
    }
};
class Exporter {
    std::unique_ptr<kn_exporter,decltype(&kn_exporter_free)> handle_{nullptr,kn_exporter_free};
    using Callback=Client::Callback;
public:
    Exporter(const std::string& path,uint64_t metadata_budget,const Progress& progress={}) {
        Callback cb{progress,{}};
        kn_exporter* p=nullptr;
        auto r=kn_exporter_open(detail::text(path),metadata_budget,progress ? Callback::invoke : nullptr,&cb,&p);
        handle_.reset(p);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
    }
    kn_blob identity() const {
        kn_blob b{};
        detail::check(kn_exporter_identity(handle_.get(),&b));
        return b;
    }
    uint64_t write(const std::string& file,uint64_t start,uint64_t end,const Progress& progress={}) {
        Callback cb{progress,{}};
        uint64_t bytes=0;
        auto r=kn_exporter_write(handle_.get(),detail::text(file),start,end,
                                 progress ? Callback::invoke : nullptr,&cb,&bytes);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return bytes;
    }
#ifdef KN_RECOVERY
    static uint64_t encoded_bytes(uint64_t size) {
        uint64_t n=0;
        detail::check(kn_recovery_encoded_bytes(size,&n));
        return n;
    }
    kn_recovery_lanes write_recovery(const std::string& dir,uint64_t budget,const Progress& progress={}) {
        Callback cb{progress,{}};
        kn_recovery_lanes lanes{};
        auto r=kn_exporter_write_recovery(handle_.get(),detail::text(dir),budget,
                                          progress ? Callback::invoke : nullptr,&cb,&lanes);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return lanes;
    }
#endif
};

class Assembly {
    friend class KeeperSet;
    friend class Volunteer;
    friend class PortablePlan;
    friend class PublicExchange;
public:
    using Notify=std::function<bool(kn_assembly_stats)>;
private:
    using Callback=Client::Callback;
    std::unique_ptr<kn_assembly,decltype(&kn_assembly_free)> handle_{nullptr,kn_assembly_free};
    Assembly()=default;
    struct Watch {
        const Notify& callback;
        std::exception_ptr failure;
        static int32_t invoke(void* ctx,kn_assembly_stats stats) noexcept {
            auto& w=*static_cast<Watch*>(ctx);
            try { return w.callback(stats) ? 1 : 0; }
            catch(...) { w.failure=std::current_exception(); return 0; }
        }
        void check(kn_result r) const {
            if(failure) std::rethrow_exception(failure);
            detail::check(r);
        }
    };
public:
    Assembly(const std::string& dest,const kn_blob& blob) {
        kn_assembly* p=nullptr;
        detail::check(kn_assembly_new(detail::text(dest),&blob,&p));
        handle_.reset(p);
    }
    static Assembly resume(const std::string& dest,kn_delivery_target target,const std::string& dir,
                           uint64_t installation,const kn_hash& secret,uint64_t slots,const Progress& progress={}) {
        Assembly result;
        Callback cb{progress,{}};
        kn_assembly* p=nullptr;
        auto r=kn_assembly_resume(detail::text(dest),target,detail::text(dir),installation,&secret,slots,
                                  progress ? Callback::invoke : nullptr,&cb,&p);
        result.handle_.reset(p);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return result;
    }
    void checkpoint() const { detail::check(kn_assembly_checkpoint(handle_.get())); }
    kn_assembly_stats report() const {
        kn_assembly_stats s{};
        detail::check(kn_assembly_report(handle_.get(),&s));
        return s;
    }
    kn_assembly_stats scan(const std::string& dir,const Notify& cb={}) {
        Watch w{cb,{}};
        kn_assembly_stats s{};
        w.check(kn_assembly_scan(handle_.get(),detail::text(dir),cb ? Watch::invoke : nullptr,&w,&s));
        return s;
    }
    kn_assembly_stats fill(const Client::Session& session,const Notify& cb={}) {
        Watch w{cb,{}};
        kn_assembly_stats s{};
        w.check(kn_assembly_fill(handle_.get(),session.handle_.get(),cb ? Watch::invoke : nullptr,&w,&s));
        return s;
    }
    void retain_proofs(uint64_t budget) { detail::check(kn_assembly_retain_proofs(handle_.get(),budget)); }
    kn_import_report restore_proofs(const Client::Session& session,uint64_t budget,const Progress& progress={}) {
        Callback cb{progress,{}};
        kn_import_report report{};
        auto r=kn_assembly_restore_proofs(handle_.get(),session.handle_.get(),budget,
                                          progress ? Callback::invoke : nullptr,&cb,&report);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return report;
    }
    kn_assembly_stats publish(const Progress& progress={}) {
        Callback cb{progress,{}};
        kn_assembly_stats s{};
        auto r=kn_assembly_publish(handle_.get(),progress ? Callback::invoke : nullptr,&cb,&s);
        if(cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return s;
    }
#ifdef KN_RECOVERY
    using Need=std::function<bool(uint64_t,size_t,const std::vector<uint64_t>&,uint64_t)>;
    void recovery_needs(const Need& fn) const {
        if(!fn) throw Error({KN_INVALID,0,0});
        struct State { const Need& fn; std::exception_ptr failure; } state{fn,{}};
        auto visit=[](void* ctx,uint64_t stripe,size_t missing,const uint64_t* meta,size_t n,uint64_t footer) noexcept -> int32_t {
            auto& s=*static_cast<State*>(ctx);
            try { return s.fn(stripe,missing,std::vector<uint64_t>(meta,meta+n),footer) ? 1 : 0; }
            catch(...) { s.failure=std::current_exception(); return 0; }
        };
        auto r=kn_assembly_recovery_needs(handle_.get(),visit,&state);
        if(state.failure) std::rethrow_exception(state.failure);
        detail::check(r);
    }
private:
    static std::vector<kn_recovery_input> recovery_inputs(const std::vector<std::string>& files,
                                                        const std::vector<const Assembly*>& packed) {
        if(files.size()>4 || packed.size()>4-files.size()) throw Error({KN_LIMIT,0,0});
        std::vector<kn_recovery_input> inputs;
        for(const auto& f:files) inputs.push_back({detail::text(f),nullptr});
        for(auto* a:packed) inputs.push_back({nullptr,a ? a->handle_.get() : nullptr});
        return inputs;
    }
public:
    kn_recovery_report recover(const std::vector<std::string>& files,
                               const std::vector<const Assembly*>& packed={},const Notify& cb={}) {
        auto inputs=recovery_inputs(files,packed);
        Watch w{cb,{}};
        kn_recovery_report report{};
        w.check(kn_assembly_recover(handle_.get(),inputs.data(),inputs.size(),cb ? Watch::invoke : nullptr,&w,&report));
        return report;
    }
#endif
};
class InstallQueue {
    friend class DeliveryExecutor;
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
    bool cancelled() const {
        uint32_t flag = 0;
        detail::check(kn_delivery_cancelled(token_.get(), &flag));
        return flag != 0;
    }
    kn_delivery_token bind(uint64_t consumer) const & { return {consumer, token_.get()}; }
    kn_delivery_token bind(uint64_t) const && = delete;
};

#ifdef KN_RECOVERY
class Volunteer {
    friend class KeeperSet;
    friend class Placement;
    std::unique_ptr<kn_volunteer,decltype(&kn_volunteer_free)> handle_{nullptr,kn_volunteer_free};
public:
    Volunteer(const kn_blob& blob,const kn_recovery_lanes& lanes,const std::string& id,
              const std::string& domain,uint64_t capacity) {
        kn_volunteer* v=nullptr;
        detail::check(kn_volunteer_new(&blob,&lanes,detail::text(id),detail::text(domain),capacity,&v));
        handle_.reset(v);
    }
    void observe(const Assembly& packed,const DeliveryCancel* stop=nullptr) {
        detail::check(kn_volunteer_observe(handle_.get(),packed.handle_.get(),stop?stop->bind(0).cancel:nullptr));
    }
    std::vector<uint8_t> snapshot(uint64_t round) const {
        size_t n=0;
        detail::check(kn_volunteer_snapshot(handle_.get(),round,nullptr,0,&n));
        std::vector<uint8_t> bytes(n);
        detail::check(kn_volunteer_snapshot(handle_.get(),round,bytes.data(),bytes.size(),&n));
        return bytes;
    }
    void import_snapshot(uint64_t round,const std::vector<uint8_t>& bytes) {
        detail::check(kn_volunteer_import(handle_.get(),round,bytes.data(),bytes.size()));
    }
};
class Placement {
    friend class Work;
    explicit Placement(kn_placement* p) { handle_.reset(p); }
    friend class PublicExchange;
    std::unique_ptr<kn_placement,decltype(&kn_placement_free)> handle_{nullptr,kn_placement_free};
public:
    Placement(const std::vector<const Volunteer*>& members,uint8_t participants,uint8_t domains,
              const DeliveryCancel* stop=nullptr) {
        if(members.size()>100) throw Error({KN_INVALID,0,0});
        std::vector<const kn_volunteer*> items;
        for(auto v:members) items.push_back(v?v->handle_.get():nullptr);
        kn_placement* p=nullptr;
        detail::check(kn_placement_plan(items.data(),items.size(),participants,domains,
                                        stop?stop->bind(0).cancel:nullptr,&p));
        handle_.reset(p);
    }
    kn_placement_stats summary() const {
        kn_placement_stats out{};
        detail::check(kn_placement_summary(handle_.get(),&out));
        return out;
    }
    kn_loss loss(bool projected,bool domains) const {
        kn_loss out{};
        detail::check(kn_placement_loss(handle_.get(),projected,domains,&out));
        return out;
    }
    kn_loss_wide loss_wide(bool projected,bool domains) const {
        kn_loss_wide out{};
        detail::check(kn_placement_loss_wide(handle_.get(),projected,domains,&out));
        return out;
    }
    kn_blob object(size_t index, size_t slot) const {
        kn_blob out{};
        detail::check(kn_placement_object(handle_.get(), index, slot, &out));
        return out;
    }
    bool meets(bool projected, uint8_t participants, uint8_t domains) const {
        uint32_t out = 0;
        detail::check(kn_placement_meets(handle_.get(), projected, participants, domains, &out));
        return out != 0;
    }
    kn_assignment assignment(size_t i) const {
        kn_assignment out{};
        detail::check(kn_placement_assignment(handle_.get(),i,&out));
        return out;
    }
    void groups(size_t i,size_t slot,const std::function<bool(uint64_t)>& visit) const {
        struct State { const std::function<bool(uint64_t)>& fn; std::exception_ptr error; } state{visit,{}};
        auto cb=[](void* ctx,uint64_t g) noexcept -> int32_t {
            auto& s=*static_cast<State*>(ctx);
            try { return s.fn(g)?1:0; }
            catch(...) { s.error=std::current_exception(); return 0; }
        };
        auto result=kn_placement_groups(handle_.get(),i,slot,cb,&state);
        if(state.error) std::rethrow_exception(state.error);
        detail::check(result);
    }
};
#endif

class DeliveryReport {
    friend class DeliveryExecutor;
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
    uint64_t joins() const {
        uint64_t count = 0;
        detail::check(kn_delivery_report_joins(report_.get(), &count));
        return count;
    }
    kn_quote_detail quote_detail(size_t i) const {
        kn_quote_detail out{};
        detail::check(kn_delivery_quote_detail(report_.get(), i, &out));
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
    friend class PortablePlan;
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
    friend class DeliveryExecutor;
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
    kn_delivery_revision revision() const {
        kn_delivery_revision v{};
        detail::check(kn_delivery_revision_get(plan_.get(), &v));
        return v;
    }
    std::vector<kn_delivery_request> requests() const {
        size_t n = 0;
        detail::check(kn_delivery_request_count(plan_.get(), &n));
        std::vector<kn_delivery_request> requests(n);
        for (size_t i = 0; i < n; ++i)
            detail::check(kn_delivery_request_get(plan_.get(), i, &requests[i]));
        return requests;
    }
    using Visitor = std::function<bool(kn_delivery_span, kn_delivery_piece, uint64_t)>;
    void window(size_t run, uint64_t first, size_t limit, const Visitor& visit) const {
        if (!visit) throw Error({KN_INVALID,0,0});
        struct State { const Visitor& visit; std::exception_ptr error; } state{visit,{}};
        auto r = kn_delivery_window(plan_.get(), run, first, limit,
            [](void* ctx, kn_delivery_span group, kn_delivery_piece piece, uint64_t len) noexcept -> int32_t {
                auto& s = *static_cast<State*>(ctx);
                try { return s.visit(group, piece, len); }
                catch (...) { s.error = std::current_exception(); return 0; }
            }, &state);
        if (state.error) std::rethrow_exception(state.error);
        detail::check(r);
    }
    DeliveryReport compare_offline(const kn_delivery_offline& input) const {
        kn_delivery_report* p = nullptr;
        detail::check(kn_delivery_compare_offline(plan_.get(), &input, &p));
        DeliveryReport r;
        r.report_.reset(p);
        return r;
    }
    DeliverySetReport optimize_set(const std::vector<kn_delivery_offline>& inputs,
                                   const kn_delivery_set_options& options) const {
        kn_delivery_set_report* p = nullptr;
        detail::check(kn_delivery_optimize_set(plan_.get(), inputs.data(), inputs.size(), &options, &p));
        DeliverySetReport r;
        r.report_.reset(p);
        return r;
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

class Meeting {
    friend class Work;
    friend class PublicExchange;
    std::unique_ptr<kn_meeting,decltype(&kn_meeting_free)> handle_;
    explicit Meeting(kn_meeting* p) : handle_(p,kn_meeting_free) {}
public:
#ifdef KN_RECOVERY
    kn_recovery_report recovery() const {
        kn_recovery_report out{};
        detail::check(kn_meeting_recovery(handle_.get(),&out));
        return out;
    }
#endif
    // health.copies is a view into this meeting.
    kn_meeting_stats summary() const & {
        kn_meeting_stats s{};
        detail::check(kn_meeting_summary(handle_.get(),&s));
        return s;
    }
    kn_meeting_stats summary() const && = delete;
    std::pair<std::string,kn_relay_stats> outgoing(size_t index) const {
        kn_text name{};
        kn_relay_stats stats{};
        detail::check(kn_meeting_outgoing(handle_.get(),index,&name,&stats));
        return {detail::copy(name),stats};
    }
};

struct RelaySettings {
    std::string id;
    std::vector<std::string> peers;
    std::string spool;
    uint64_t cache_bytes;
    uint32_t lifetime_seconds, hops;
    std::vector<kn_hash> wanted;
};

// The catalog must outlive the exchange. Update policy.now before each round.
class PublicExchange {
    friend class Gossip;
    friend class Campaign;
    friend class Work;
    friend class PortablePlan;
    const Catalog& catalog_;
    struct View {
        Catalog::Rules rules;
        std::vector<const char*> peers;
        kn_relay raw{};
        View(const PublicExchange& e,const RelaySettings* r) : rules(e.policy) {
            raw.store={e.catalog_.handle_.get(),&rules.policy,detail::text(e.objects),
                       e.quota,e.priority.data(),e.priority.size()};
            if(!r) return;
            for(const auto& p:r->peers) peers.push_back(detail::text(p));
            raw.id=detail::text(r->id);
            raw.peers=peers.data();
            raw.peer_count=peers.size();
            raw.spool=detail::text(r->spool);
            raw.cache_bytes=r->cache_bytes;
            raw.lifetime_seconds=r->lifetime_seconds;
            raw.hops=r->hops;
            raw.wanted=r->wanted.data();
            raw.wanted_count=r->wanted.size();
        }
        View(const View&)=delete;
        View& operator=(const View&)=delete;
    };
    static const kn_delivery_cancel* token(const DeliveryCancel* c) {
        return c ? c->bind(0).cancel : nullptr;
    }
public:
    CatalogPolicy policy;
    std::string objects;
    uint64_t quota;
    std::vector<kn_hash> priority;
    PublicExchange(const Catalog& c,CatalogPolicy p,std::string dir,uint64_t limit)
        : catalog_(c),policy(std::move(p)),objects(std::move(dir)),quota(limit) {}
    PublicExchange(Catalog&&,CatalogPolicy,std::string,uint64_t)=delete;
    kn_exchange_stats sync(uint32_t side,const std::string& path,const DeliveryCancel* stop=nullptr) const {
        View v(*this,nullptr);
        kn_exchange_stats out{};
        detail::check(kn_exchange_sync(&v.raw.store,side,detail::text(path),token(stop),&out));
        return out;
    }
    void request(const RelaySettings& r,const kn_blob& blob,uint32_t op) const {
        View v(*this,&r);
        detail::check(kn_relay_request(&v.raw,&blob,op));
    }
    kn_relay_stats transfer(const RelaySettings& r,uint32_t direction,const std::string& peer,
                            const std::string& path,const DeliveryCancel* stop=nullptr) const {
        View v(*this,&r);
        kn_relay_stats out{};
        detail::check(kn_relay_transfer(&v.raw,direction,detail::text(peer),detail::text(path),token(stop),&out));
        return out;
    }
    Meeting meet(const RelaySettings& r,const std::string& dir,uint32_t mode=KN_MEET_OBJECTS,
                 Assembly* a=nullptr,const kn_preservation* limits=nullptr,
                 const DeliveryCancel* stop=nullptr) const {
        View v(*this,&r);
        kn_meeting* raw=nullptr;
        detail::check(kn_relay_meet(&v.raw,detail::text(dir),mode,a ? a->handle_.get() : nullptr,limits,token(stop),&raw));
        return Meeting(raw);
    }
#ifdef KN_RECOVERY
    Meeting place(const RelaySettings& r,const std::string& dir,Assembly& a,const Placement& plan,
                  size_t index,const kn_preservation& limits,const DeliveryCancel* stop=nullptr) const {
        View v(*this,&r);
        kn_meeting* raw=nullptr;
        detail::check(kn_relay_place(&v.raw,detail::text(dir),a.handle_.get(),plan.handle_.get(),
                                     index,&limits,token(stop),&raw));
        return Meeting(raw);
    }
    Meeting heal(const RelaySettings& r,const std::string& dir,Assembly& a,
                 const std::vector<std::string>& files,const std::vector<const Assembly*>& packed={},
                 const DeliveryCancel* stop=nullptr) const {
        auto inputs=Assembly::recovery_inputs(files,packed);
        View v(*this,&r);
        kn_meeting* raw=nullptr;
        detail::check(kn_relay_heal(&v.raw,detail::text(dir),a.handle_.get(),inputs.data(),inputs.size(),
                                    token(stop),&raw));
        return Meeting(raw);
    }
#endif
};

#ifdef KN_RECOVERY
#include "kitsunebi_upkeep.hpp"
#endif

// Bound sessions and peers must outlive the plan.
class PortablePlan {
    std::vector<kn_portable_route> routes_;
public:
    std::vector<std::string> media;
    bool urgent=false;
    uint64_t remote_bytes=0,remote_reads=0;
    void add(const Client::Session& s,uint32_t kind) {
        routes_.push_back({s.handle_.get(),kind,nullptr});
    }
    void add(Client::Session&&,uint32_t)=delete;
#ifdef KN_BITTORRENT
    void add_peer(const Client::Session& s,const DeliveryPeer& peer) {
        routes_.push_back({s.handle_.get(),KN_ROUTE_PEER,peer.peer_.get()});
    }
    void add_peer(Client::Session&&,const DeliveryPeer&)=delete;
    void add_peer(const Client::Session&,DeliveryPeer&&)=delete;
#endif
    kn_portable_outcome deliver(Assembly& a,const Assembly::Notify& cb={},
                                const PublicExchange* exchange=nullptr,const RelaySettings* relay=nullptr) const {
        return with_plan(exchange,relay,[&](const kn_portable_plan& input){
            kn_portable_outcome out{};
            Assembly::Watch w{cb,{}};
            w.check(kn_assembly_deliver(a.handle_.get(),&input,cb ? Assembly::Watch::invoke : nullptr,&w,&out));
            return out;
        });
    }
#ifdef KN_RECOVERY
    kn_resilient_outcome deliver_resilient(Assembly& a,const std::vector<std::string>& files={},
            const std::vector<const Assembly*>& packed={},const Assembly::Notify& cb={},
            const PublicExchange* exchange=nullptr,const RelaySettings* relay=nullptr) const {
        auto lanes=Assembly::recovery_inputs(files,packed);
        return with_plan(exchange,relay,[&](const kn_portable_plan& input){
            kn_resilient_outcome out{};
            Assembly::Watch w{cb,{}};
            w.check(kn_assembly_deliver_resilient(a.handle_.get(),&input,lanes.data(),lanes.size(),
                cb ? Assembly::Watch::invoke : nullptr,&w,&out));
            return out;
        });
    }
#endif
private:
    template<class F>
    auto with_plan(const PublicExchange* exchange,const RelaySettings* relay,F f) const
        -> decltype(f(std::declval<const kn_portable_plan&>())) {
        if(bool(exchange)!=bool(relay)) throw Error({KN_INVALID,0,0});
        std::optional<PublicExchange::View> view;
        if(exchange) view.emplace(*exchange,relay);
        std::vector<const char*> dirs;
        for(const auto& dir:media) dirs.push_back(detail::text(dir));
        kn_portable_plan input{dirs.data(),dirs.size(),routes_.data(),routes_.size(),urgent?1u:0u,
                               remote_bytes,remote_reads,view ? &view->raw : nullptr};
        return f(input);
    }
};

#include "kitsunebi_selection.hpp"
#include "kitsunebi_publisher.hpp"
#ifdef KN_CONFIDENTIAL
#include "kitsunebi_confidential.hpp"
#endif
#ifdef KN_VAULT
class Vault {
    friend class Gossip;
    std::unique_ptr<kn_vault, decltype(&kn_vault_free)> handle_{nullptr, kn_vault_free};
    explicit Vault(kn_vault* raw) { handle_.reset(raw); }
public:
    using Secret = std::array<uint8_t, 32>;
    using Package = std::array<uint8_t, KN_VAULT_PACKAGE>;
    using Bytes = std::vector<uint8_t>;
    struct Sealed { kn_blob blob; Bytes ciphertext; };
    static Vault connect(const std::string& dir, kn_hash account, uint32_t method, Provider& provider) {
        detail::KeyCallbacks cb(provider);
        kn_vault* p = nullptr;
        cb.check(kn_vault_connect(detail::text(dir), &account, method, &cb.source, &p));
        return Vault(p);
    }
    Attachment restore_attachment(kn_hash id, kn_hash root) const {
        kn_attachment* p = nullptr;
        detail::check(kn_vault_restore_attachment(handle_.get(), &id, &root, &p));
        return Attachment(p);
    }
    VerifiedBackup confirm(kn_hash id, kn_hash root) const {
        kn_verified_backup* p = nullptr;
        detail::check(kn_vault_confirm(handle_.get(), &id, &root, &p));
        return VerifiedBackup(p);
    }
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
    VerifiedBackup seal_stream(kn_hash id, uint64_t size, const ByteSource& read,
                               const ByteConsumer& write, const std::function<void()>& flush = {}) const {
        detail::AttachmentIO io(write, &read, &flush);
        kn_attachment_io callbacks{&io, io.read, io.write, io.finish};
        kn_verified_backup* p = nullptr;
        io.check(kn_vault_seal_stream(handle_.get(), &id, size, &callbacks, &p));
        return VerifiedBackup(p);
    }
    void verify(const std::vector<kn_vault_entry>& entries) const {
        detail::check(kn_vault_verify_many(handle_.get(), entries.data(), entries.size()));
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
#ifdef KN_SWARM_TCP
#include "kitsunebi_swarm.hpp"
#endif
} // namespace kitsunebi
