// SPDX-License-Identifier: AGPL-3.0-or-later
// Included inside namespace kitsunebi.
inline kn_delivery_offer delivery_full_cost(uint64_t size, uint64_t max_requests) {
    kn_delivery_offer offer{};
    detail::check(kn_delivery_full_cost(size, max_requests, &offer));
    return offer;
}
inline kn_delivery_value delivery_score(const kn_delivery_offer& offer, const kn_delivery_policy& policy) {
    kn_delivery_value value{};
    detail::check(kn_delivery_score(&offer, &policy, &value));
    return value;
}

class Update {
    std::unique_ptr<kn_update, decltype(&kn_update_free)> map_;
    explicit Update(kn_update* p) : map_(p, kn_update_free) {}
    kn_update_view view() const {
        kn_update_view v{};
        detail::check(kn_update_info(map_.get(), &v));
        return v;
    }
public:
    using Bytes = std::vector<uint8_t>;
    static Update build(const std::string& old_path, const std::string& new_path) {
        kn_update* p = nullptr;
        detail::check(kn_update_build(detail::text(old_path), detail::text(new_path), &p));
        return Update(p);
    }
    static Update from_indexes(kn_blob previous, kn_blob target,
                               const std::string& old_index, const std::string& new_index) {
        kn_update* p = nullptr;
        detail::check(kn_update_from_indexes(&previous, &target, detail::text(old_index),
                                             detail::text(new_index), &p));
        return Update(p);
    }
    static Update decode(kn_blob previous, kn_blob target, const Bytes& data) {
        kn_update* p = nullptr;
        detail::check(kn_update_decode(&previous, &target, data.data(), data.size(), &p));
        return Update(p);
    }
    Update refine(const std::string& old_path, const std::string& new_path) const {
        kn_update* p = nullptr;
        detail::check(kn_update_refine(map_.get(), detail::text(old_path), detail::text(new_path), &p));
        return Update(p);
    }
    kn_blob previous() const { return view().previous; }
    kn_blob target() const { return view().target; }
    size_t run_count() const { return view().runs; }
    Bytes encode() const {
        const auto v = view();
        return Bytes(v.data, v.data + v.len);
    }
    std::vector<kn_extent> ranges() const {
        const auto v = view();
        if (!v.count) return {};
        return std::vector<kn_extent>(v.ranges, v.ranges + v.count);
    }
    Bytes read_candidate(uint64_t offset, size_t length, const Scan& scan) const {
        if (length > KN_MAX_READ) throw Error({KN_LIMIT,0,0});
        struct State { const Scan& scan; std::exception_ptr error; } state{scan,{}};
        kn_scan_reader reader{&state, [](void* ctx, uint64_t at, uint8_t* dst, size_t n) noexcept -> int64_t {
            auto& s = *static_cast<State*>(ctx);
            try { return s.scan.read(at, dst, n); }
            catch (...) { s.error = std::current_exception(); return -2; }
        }, nullptr, nullptr};
        Bytes data(length);
        size_t actual = 0;
        auto r = kn_update_read(map_.get(), &reader, offset, data.data(), length, &actual);
        if (state.error) std::rethrow_exception(state.error);
        detail::check(r);
        data.resize(actual);
        return data;
    }
    kn_update_analysis analyze(const std::string& old_path, const std::string& new_path) const {
        kn_update_analysis a{};
        detail::check(kn_update_analyze(map_.get(), detail::text(old_path), detail::text(new_path), &a));
        return a;
    }
    kn_delta_patch patch(const std::string& old_path, const std::string& new_path,
                         const std::string& path) const {
        kn_delta_patch p{};
        detail::check(kn_delta_build(map_.get(), detail::text(old_path), detail::text(new_path),
                                     detail::text(path), &p));
        return p;
    }
    static kn_delta_patch patch_with_spans(kn_blob previous, kn_blob target,
                                           const std::string& old_path, const std::string& new_path,
                                    const std::string& path, const std::vector<kn_delta_span>& spans) {
        kn_delta_patch p{};
        detail::check(kn_delta_build_with_spans(&previous, &target, detail::text(old_path), detail::text(new_path),
                                                detail::text(path), spans.data(), spans.size(), &p));
        return p;
    }
    static void replay(kn_blob previous, kn_blob target, kn_blob patch, const std::string& old_path,
                       const std::string& path, const std::string& destination, const Progress& progress = {}) {
        Client::Callback cb{progress, {}};
        auto r = kn_delta_replay(&previous, &target, &patch, detail::text(old_path), detail::text(path),
                                 detail::text(destination), progress ? Client::Callback::invoke : nullptr, &cb);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
    }
    static void bootstrap_index(kn_blob target, kn_blob patch, const std::string& path,
                                const std::string& destination) {
        detail::check(kn_bootstrap_index(&target, &patch, detail::text(path), detail::text(destination)));
    }
    static Bytes bootstrap_record(const Bytes& record, kn_blob expected) {
        if (expected.size > KN_MAX_READ) throw Error({KN_LIMIT,0,0});
        Bytes data(static_cast<size_t>(expected.size));
        detail::check(kn_bootstrap_record(record.data(), record.size(), &expected, data.data(), data.size()));
        return data;
    }
};
