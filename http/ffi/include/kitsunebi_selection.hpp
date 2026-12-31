// SPDX-License-Identifier: AGPL-3.0-or-later
// Included inside namespace kitsunebi.
class ResolvedSet {
    friend class Client;
    std::unique_ptr<kn_resolved, decltype(&kn_resolved_free)> set_;
    explicit ResolvedSet(kn_resolved* p) : set_(p, kn_resolved_free) {}
public:
    struct Entry { File file; bool required; };
    size_t size() const {
        size_t n = 0;
        detail::check(kn_resolved_count(set_.get(), &n));
        return n;
    }
    Entry file(size_t i) const {
        kn_resolved_file f{};
        detail::check(kn_resolved_file_get(set_.get(), i, &f));
        return {{std::string(f.file.path.data, f.file.path.len), f.file.blob}, f.required != 0};
    }
    kn_set_plan summary(const std::vector<kn_hash>& have = {}) const {
        kn_set_plan p{};
        detail::check(kn_resolved_summary(set_.get(), have.data(), have.size(), &p));
        return p;
    }
    std::vector<kn_delivery_request> delivery_requests(kn_delivery_revision rev, kn_hash scope,
                                                        uint32_t representation = 0) const {
        std::vector<kn_delivery_request> requests(size());
        detail::check(kn_resolved_requests(set_.get(), rev, &scope, representation, requests.data(), requests.size()));
        return requests;
    }
};
inline ResolvedSet Client::resolve_set(kn_hash snapshot, const std::string& build,
                                       const std::vector<kn_component>& selected) const {
    kn_resolved* p = nullptr;
    detail::check(kn_resolve_set(client_.get(), &snapshot, detail::text(build), selected.data(), selected.size(), &p));
    return ResolvedSet(p);
}

// Own all borrowed dependencies. The executor must be destroyed first.
class DeliveryExecutor {
public:
    using Binding = std::pair<kn_delivery_target, Client::Session>;
private:
    InstallQueue queue_;
    std::vector<Binding> sessions_;
    std::unique_ptr<kn_executor, decltype(&kn_executor_free)> executor_{nullptr, kn_executor_free};
public:
    DeliveryExecutor(InstallQueue queue, kn_delivery_revision revision, std::vector<Binding> sessions)
        : queue_(std::move(queue)), sessions_(std::move(sessions)) {
        std::vector<kn_delivery_binding> bindings;
        for (const auto& pair : sessions_) {
            kn_delivery_config c{};
            c.revision = revision;
            c.target = pair.first;
            bindings.push_back(DeliveryPlan::bind(pair.second, c));
        }
        kn_executor* p = nullptr;
        detail::check(kn_executor_new(queue_.q_.get(), revision, bindings.data(), bindings.size(), &p));
        executor_.reset(p);
    }
    DeliveryExecutor(DeliveryExecutor&&) = default;
    DeliveryExecutor& operator=(DeliveryExecutor&&) = delete;
    const InstallQueue& queue() const & { return queue_; }
    uint64_t joins() const {
        uint64_t n = 0;
        detail::check(kn_executor_joins(executor_.get(), &n));
        return n;
    }
    DeliveryReport execute(const DeliveryPlan& plan, const DeliveryPlan::SetWriter& writer,
                           const std::vector<kn_delivery_token>& tokens = {}) const {
        DeliveryPlan::SetCallback cb{writer, {}};
        kn_delivery_report* p = nullptr;
        auto r = kn_executor_execute(executor_.get(), plan.plan_.get(), tokens.data(), tokens.size(),
                                     writer ? DeliveryPlan::SetCallback::invoke : nullptr, &cb, &p);
        DeliveryReport result;
        result.report_.reset(p);
        if (cb.failure) std::rethrow_exception(cb.failure);
        detail::check(r);
        return result;
    }
};
