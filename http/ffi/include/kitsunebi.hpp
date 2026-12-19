// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once
#include "kitsunebi.h"
#include <exception>
#include <functional>
#include <memory>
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

class Client {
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
    explicit Client(const std::string& base, const std::string& cache = {}) {
        if (kn_abi_version() != KN_ABI_VERSION)
            throw std::runtime_error("Kitsunebi ABI mismatch");
        kn_client* raw = nullptr;
        detail::check(kn_client_new(detail::text(base), cache.empty() ? nullptr : detail::text(cache), &raw));
        client_.reset(raw);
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
} // namespace kitsunebi
