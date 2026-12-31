// SPDX-License-Identifier: AGPL-3.0-or-later
// Included inside namespace kitsunebi.
using Envelope = std::array<uint8_t, KN_ENVELOPE_SIZE>;
using ByteConsumer = std::function<void(const uint8_t*, size_t)>;
using ByteSource = std::function<size_t(uint8_t*, size_t)>;

namespace detail {
struct KeyCallbacks;
struct AttachmentCallbacks {
    std::exception_ptr error;
    template<class F> uint32_t call(F f) noexcept {
        try { f(); return KN_OK; }
        catch (...) { error = std::current_exception(); return KN_CANCELLED; }
    }
    void check(kn_result r) const {
        if (error) std::rethrow_exception(error);
        detail::check(r);
    }
};
struct AttachmentIO : AttachmentCallbacks {
    const ByteConsumer& sink;
    const ByteSource* source;
    const std::function<void()>* flush;
    explicit AttachmentIO(const ByteConsumer& output, const ByteSource* input = nullptr,
                          const std::function<void()>* finish = nullptr)
        : sink(output), source(input), flush(finish) {}
    static uint32_t write(void* ctx, const uint8_t* data, size_t n) noexcept {
        auto& self = *static_cast<AttachmentIO*>(ctx);
        return self.call([&]{ self.sink(data, n); });
    }
    static uint32_t read(void* ctx, uint8_t* data, size_t cap, size_t* n) noexcept {
        auto& self = *static_cast<AttachmentIO*>(ctx);
        return self.call([&]{ *n = (*self.source)(data, cap); });
    }
    static uint32_t finish(void* ctx) noexcept {
        auto& self = *static_cast<AttachmentIO*>(ctx);
        return self.call([&]{ if (*self.flush) (*self.flush)(); });
    }
};
}

class VaultKey {
    friend struct detail::KeyCallbacks;
    std::unique_ptr<kn_vault_key, decltype(&kn_vault_key_free)> key_;
    explicit VaultKey(kn_vault_key* p) : key_(p, kn_vault_key_free) {}
public:
    static VaultKey generate() {
        kn_vault_key* p = nullptr;
        detail::check(kn_vault_key_generate(&p));
        return VaultKey(p);
    }
    static VaultKey from_secret(const std::array<uint8_t, 32>& secret) {
        kn_vault_key* p = nullptr;
        detail::check(kn_vault_key_from_secret(secret.data(), &p));
        return VaultKey(p);
    }
    void for_storage(const ByteConsumer& sink) const {
        detail::AttachmentIO io(sink);
        io.check(kn_vault_key_store(key_.get(), io.write, &io));
    }
};
struct Provider {
    virtual ~Provider() = default;
    virtual VaultKey unlock(uint32_t method) = 0;
};
struct Backup : Provider {
    virtual void save_new(uint32_t method, kn_hash id, const Envelope& data) = 0;
    virtual Envelope load(uint32_t method, kn_hash id) = 0;
};

namespace detail {
struct KeyCallbacks : AttachmentCallbacks {
    Provider& provider;
    Backup* store;
    kn_provider source{this, unlock};
    kn_backup backup{source, save, load};
    explicit KeyCallbacks(Provider& p) : provider(p), store(nullptr) {}
    explicit KeyCallbacks(Backup& b) : provider(b), store(&b) {}
    static uint32_t unlock(void* ctx, uint32_t method, kn_vault_key** out) noexcept {
        auto& self = *static_cast<KeyCallbacks*>(ctx);
        return self.call([&]{ *out = self.provider.unlock(method).key_.release(); });
    }
    static uint32_t save(void* ctx, uint32_t method, const kn_hash* id, const uint8_t* data, size_t n) noexcept {
        auto& self = *static_cast<KeyCallbacks*>(ctx);
        Envelope env{};
        if (n != env.size()) return KN_INVALID;
        std::copy_n(data, n, env.begin());
        return self.call([&]{ self.store->save_new(method, *id, env); });
    }
    static uint32_t load(void* ctx, uint32_t method, const kn_hash* id, uint8_t* data,
                         size_t cap, size_t* n) noexcept {
        auto& self = *static_cast<KeyCallbacks*>(ctx);
        return self.call([&]{
            const auto env = self.store->load(method, *id);
            if (cap < env.size()) throw Error({KN_LIMIT,0,0});
            std::copy(env.begin(), env.end(), data);
            *n = env.size();
        });
    }
};
}

class VerifiedBackup {
    friend class Gossip;
    friend class Vault;
    friend class Attachment;
    std::unique_ptr<kn_verified_backup, decltype(&kn_verified_backup_free)> backup_;
    explicit VerifiedBackup(kn_verified_backup* p) : backup_(p, kn_verified_backup_free) {}
public:
    kn_hash root() const {
        kn_hash h{};
        detail::check(kn_verified_backup_root(backup_.get(), &h));
        return h;
    }
    kn_hash upload(const Client& c, const std::string& ns, const std::string& passport,
                   const std::vector<uint8_t>& ciphertext) const {
        kn_hash h{};
        detail::check(kn_verified_backup_upload(backup_.get(), c.client_.get(), detail::text(ns),
                      detail::text(passport), ciphertext.data(), ciphertext.size(), &h));
        return h;
    }
};

class Reader {
    friend class Attachment;
    struct Close {
        std::shared_ptr<kn_attachment> file;
        void operator()(kn_reader* p) const noexcept { kn_reader_free(p); }
    };
    std::unique_ptr<kn_reader, Close> reader_;
    Reader(kn_reader* p, std::shared_ptr<kn_attachment> file) : reader_(p, Close{std::move(file)}) {}
public:
    void read(uint64_t start, size_t n, const std::string& passport, const ByteConsumer& sink) const {
        detail::AttachmentIO io(sink);
        io.check(kn_reader_read(reader_.get(), detail::text(passport), start, n, io.write, &io));
    }
};

class Attachment {
    friend class Vault;
    std::shared_ptr<kn_attachment> file_;
    explicit Attachment(kn_attachment* p) : file_(p, kn_attachment_free) {}
public:
    static uint64_t stored_size(uint64_t size) {
        uint64_t n = 0;
        detail::check(kn_attachment_stored_size(size, &n));
        return n;
    }
    static Attachment seal(const std::vector<uint8_t>& input, std::vector<uint8_t>& output) {
        const auto n = stored_size(input.size());
        if (n > output.max_size()) throw Error({KN_LIMIT,0,0});
        std::vector<uint8_t> data(static_cast<size_t>(n));
        kn_attachment* p = nullptr;
        detail::check(kn_attachment_seal(input.data(), input.size(), data.data(), data.size(), &p));
        Attachment result(p);
        output = std::move(data);
        return result;
    }
    static Attachment seal_stream(uint64_t size, const ByteSource& read, const ByteConsumer& write,
                                  const std::function<void()>& flush = {}) {
        detail::AttachmentIO io(write, &read, &flush);
        kn_attachment_io callbacks{&io, io.read, io.write, io.finish};
        kn_attachment* p = nullptr;
        io.check(kn_attachment_seal_stream(size, &callbacks, &p));
        return Attachment(p);
    }
    kn_attachment_stats info() const {
        kn_attachment_stats stats{};
        detail::check(kn_attachment_info(file_.get(), &stats));
        return stats;
    }
    Envelope wrap(Provider& provider, uint32_t method, kn_hash id) const {
        detail::KeyCallbacks cb(provider);
        Envelope env{};
        cb.check(kn_attachment_wrap(file_.get(), &cb.source, method, &id, env.data(), env.size()));
        return env;
    }
    static Attachment recover(Provider& provider, uint32_t method, kn_hash id, const Envelope& env,
                              const kn_hash* expected = nullptr) {
        detail::KeyCallbacks cb(provider);
        kn_attachment* p = nullptr;
        cb.check(kn_attachment_recover(&cb.source, method, &id, env.data(), env.size(), expected, &p));
        return Attachment(p);
    }
    VerifiedBackup backup(Backup& store, uint32_t method, kn_hash id) const {
        detail::KeyCallbacks cb(store);
        kn_verified_backup* p = nullptr;
        cb.check(kn_attachment_backup(file_.get(), &cb.backup, method, &id, &p));
        return VerifiedBackup(p);
    }
    static Attachment restore(Backup& store, uint32_t method, kn_hash id, const kn_hash* expected = nullptr) {
        detail::KeyCallbacks cb(store);
        kn_attachment* p = nullptr;
        cb.check(kn_attachment_restore(&cb.backup, method, &id, expected, &p));
        return Attachment(p);
    }
    Reader session(const Client& c, const Access& access, uint64_t disk = 0) const {
        const auto auth = Client::credentials(&access);
        kn_reader* p = nullptr;
        detail::check(kn_attachment_session(file_.get(), c.client_.get(), &auth, disk, &p));
        return Reader(p, file_);
    }
};
