// SPDX-License-Identifier: AGPL-3.0-or-later
// Included by kitsunebi.hpp inside namespace kitsunebi with KN_SWARM_TCP.
namespace detail {
template<class F> std::string swarm_json(F fn) {
    size_t n=0;
    check(fn(nullptr,0,&n));
    std::string s(n,'\0');
    check(fn(reinterpret_cast<uint8_t*>(s.data()),s.size(),&n));
    s.resize(n);
    return s;
}
}
class SwarmKey {
    friend class Gossip;
    std::unique_ptr<kn_swarm_key,decltype(&kn_swarm_key_free)> handle_{nullptr,kn_swarm_key_free};
public:
    explicit SwarmKey(const std::array<uint8_t,32>& seed) {
        kn_swarm_key* raw=nullptr;
        detail::check(kn_swarm_key_new(seed.data(),&raw));
        handle_.reset(raw);
    }
    kn_hash public_key() const {
        kn_hash key{};
        detail::check(kn_swarm_public(handle_.get(),&key));
        return key;
    }
};
class TcpListener {
    friend class SwarmNode;
    std::unique_ptr<kn_tcp_listener,decltype(&kn_tcp_listener_free)> handle_{nullptr,kn_tcp_listener_free};
public:
    explicit TcpListener(const std::string& address) {
        kn_tcp_listener* raw=nullptr;
        detail::check(kn_tcp_listen(detail::text(address),&raw));
        handle_.reset(raw);
    }
    std::string address() const {
        kn_tcp_addr out{};
        detail::check(kn_tcp_address(handle_.get(),&out));
        return out;
    }
};
struct TcpEndpoint { std::string id,address; };
class SwarmNode {
    friend class Gossip;
    kn_node* node_;
    explicit SwarmNode(kn_node* n):node_(n){}
    static const kn_delivery_cancel* token(const DeliveryCancel* c) {
        return c?c->bind(0).cancel:nullptr;
    }
public:
    SwarmNode(const SwarmNode&)=delete;
    SwarmNode& operator=(const SwarmNode&)=delete;
    void enable_lan_discovery(const std::string& group) {
        detail::check(kn_node_enable_lan_discovery(node_,detail::text(group)));
    }
    void set_time(int64_t now) { detail::check(kn_node_set_time(node_,now)); }
    kn_node_counters stats() const {
        kn_node_counters s{};
        detail::check(kn_node_stats(node_,&s));
        return s;
    }
    std::string peers_json() const {
        return detail::swarm_json([&](uint8_t* p,size_t cap,size_t* n){return kn_node_peers(node_,p,cap,n);});
    }
    std::string accept(const TcpListener& l,const DeliveryCancel* stop=nullptr) {
        kn_peer_id peer{};
        detail::check(kn_node_exchange(node_,l.handle_.get(),nullptr,token(stop),&peer));
        return peer;
    }
    std::string connect(const TcpEndpoint& endpoint,const DeliveryCancel* stop=nullptr) {
        kn_peer_id peer{};
        kn_tcp_endpoint e{detail::text(endpoint.id),detail::text(endpoint.address)};
        detail::check(kn_node_exchange(node_,nullptr,&e,token(stop),&peer));
        return peer;
    }
    bool advance(KeeperSet& sites,size_t i,const KeeperSet::Open& open={},const DeliveryCancel* stop=nullptr) {
        KeeperSet::Factory factory{open,{}};
        uint32_t healthy=0;
        factory.check(kn_node_advance(node_,sites.sites_.get(),i,open?KeeperSet::Factory::invoke:nullptr,
                                      &factory,token(stop),&healthy));
        return healthy!=0;
    }
    using Clock=std::function<int64_t()>;
    using Observer=std::function<bool(const kn_node_counters&,bool)>;
    void run(const TcpListener& listener,const std::vector<TcpEndpoint>& endpoints,
             KeeperSet& sites,size_t i,const DeliveryCancel& stop,const KeeperSet::Open& open={},
             const Observer& observer={},const Clock& clock={}) {
        if(endpoints.size()>32) throw Error({KN_LIMIT,0,0});
        std::vector<kn_tcp_endpoint> peers;
        for(auto& e:endpoints) peers.push_back({detail::text(e.id),detail::text(e.address)});
        struct Hooks { const Observer& observe; const Clock& time; std::exception_ptr error; } hooks{observer,clock,{}};
        kn_node_clock now=[](void* ctx) noexcept -> int64_t {
            auto& h=*static_cast<Hooks*>(ctx);
            try { return h.time(); }
            catch(...) { h.error=std::current_exception();return -1; }
        };
        kn_node_observer visit=[](void* ctx,const kn_node_counters* stats,uint32_t healthy) noexcept -> int32_t {
            auto& h=*static_cast<Hooks*>(ctx);
            try { return h.observe(*stats,healthy!=0)?1:0; }
            catch(...) { h.error=std::current_exception();return 0; }
        };
        KeeperSet::Factory factory{open,{}};
        auto r=kn_node_run(node_,listener.handle_.get(),peers.data(),peers.size(),sites.sites_.get(),i,
                           open?KeeperSet::Factory::invoke:nullptr,&factory,clock?now:nullptr,
                           observer?visit:nullptr,&hooks,token(&stop));
        if(hooks.error) std::rethrow_exception(hooks.error);
        factory.check(r);
    }
};
struct SwarmPeer { std::string id; kn_hash public_key; };
class Gossip {
    using View=PublicExchange::View;
    struct Close {
        std::shared_ptr<kn_campaign> owner;
        void operator()(kn_gossip* p) const noexcept { kn_gossip_free(p); }
    };
    std::unique_ptr<kn_gossip,Close> handle_;
public:
    using Acl=std::vector<kn_authority>;
    using Update=std::vector<uint8_t>;
    static Update sign_archive_permit(const SwarmKey& issuer,const std::string& name,
                                      uint64_t seq,kn_hash manifest,int64_t until) {
        Update data(108);
        size_t n=0;
        detail::check(kn_archive_sign_permit(issuer.handle_.get(),detail::text(name),seq,
                                            &manifest,until,data.data(),data.size(),&n));
        data.resize(n);
        return data;
    }
    static Catalog archive_view(const Catalog& source,const Update& permit) {
        kn_catalog* raw=nullptr;
        detail::check(kn_archive_view(source.handle_.get(),permit.data(),permit.size(),&raw));
        return Catalog(raw);
    }
    static kn_preserved_release preserved_release(const Catalog& view,const CatalogPolicy& policy) {
        const Catalog::Rules rules(policy);
        kn_preserved_release result{};
        detail::check(kn_archive_preserved_release(view.handle_.get(),&rules.policy,&result));
        return result;
    }
    static std::pair<Update,kn_hash> archive_decision(const std::vector<Update>& votes) {
        if(votes.size()>16) throw Error({KN_LIMIT,0,0});
        std::vector<kn_bytes> views;
        for(const auto& item:votes) views.push_back({item.data(),item.size()});
        Update data(65536);
        size_t n=0;
        kn_hash head{};
        detail::check(kn_swarm_archive_decision(views.data(),views.size(),data.data(),data.size(),&n,&head));
        data.resize(n);
        return {std::move(data),head};
    }
    enum class Governance { Standard, CommunityArchive };
    // nullopt selects public inventory. An explicitly empty ACL is invalid.
    Gossip(const Campaign& c,const PublicExchange& e,const RelaySettings& r,const std::string& state,
           uint32_t ttl,const std::vector<SwarmPeer>& keys,const std::optional<Acl>& acl,
           Governance mode=Governance::Standard)
        :handle_(nullptr,Close{c.handle_}) {
        View v(e,&r);
        if(keys.size()>100) throw Error({KN_INVALID,0,0});
        std::vector<kn_swarm_peer> peers;
        for(const auto& k:keys) peers.push_back({detail::text(k.id),k.public_key});
        kn_gossip_options opts{detail::text(state),ttl,peers.data(),peers.size(),
                               mode==Governance::CommunityArchive?2u:(acl?1u:0u),
                               acl?acl->data():nullptr,acl?acl->size():0};
        kn_gossip* raw=nullptr;
        detail::check(kn_gossip_open(c.handle_.get(),&v.raw,&opts,&raw));
        handle_.reset(raw);
    }
    static void validate(const Acl& acl,const kn_hash* manager=nullptr) {
        detail::check(kn_swarm_check_acl(acl.data(),acl.size(),manager));
    }
    static Update sign_change(kn_hash parent,const SwarmKey& manager,const Acl& acl,
                              const std::string& membership={}) {
        Update data(65536);
        size_t n=0;
        detail::check(kn_swarm_sign_change(&parent,manager.handle_.get(),acl.data(),acl.size(),
            reinterpret_cast<const uint8_t*>(membership.data()),membership.size(),data.data(),data.size(),&n));
        data.resize(n);
        return data;
    }
    static std::pair<Update,kn_hash> sign_renewal(kn_hash parent,const SwarmKey& manager,
              const Acl& acl,int64_t opens,int64_t expires) {
        Update data(65536);
        size_t n=0;
        kn_hash head{};
        detail::check(kn_swarm_sign_renewal(&parent,manager.handle_.get(),acl.data(),acl.size(),
            opens,expires,data.data(),data.size(),&n,&head));
        data.resize(n);
        return {std::move(data),head};
    }
    static std::pair<Update,kn_hash> sign_archive_renewal(kn_hash parent,const SwarmKey& manager,
              const Acl& acl,int64_t opens,int64_t expires) {
        Update data(65536);
        size_t n=0;
        kn_hash head{};
        detail::check(kn_swarm_sign_archive_renewal(&parent,manager.handle_.get(),acl.data(),acl.size(),
            opens,expires,data.data(),data.size(),&n,&head));
        data.resize(n);
        return {std::move(data),head};
    }
    void renew(const PublicExchange& e,const RelaySettings& r,const std::vector<Update>& records,kn_hash expected) {
        if(records.size()>256) throw Error({KN_LIMIT,0,0});
        View v(e,&r);
        std::vector<kn_bytes> views;
        for(const auto& item:records) views.push_back({item.data(),item.size()});
        detail::check(kn_gossip_renew(handle_.get(),&v.raw,views.data(),views.size(),&expected));
    }
    kn_policy_tip tip() const {
        kn_policy_tip out{};
        detail::check(kn_gossip_tip(handle_.get(),&out));
        return out;
    }
    void require_checkpoint(kn_policy_tip t) const {
        detail::check(kn_gossip_require_checkpoint(handle_.get(),t.revision,&t.head));
    }
    void refresh() { detail::check(kn_gossip_refresh(handle_.get())); }
    std::string inspect_json() const {
        return detail::swarm_json([&](uint8_t* p,size_t cap,size_t* n){
            return kn_gossip_inspect(handle_.get(),p,cap,n);
        });
    }
    uint32_t rights(kn_hash key) const {
        uint32_t mask=0;
        detail::check(kn_gossip_rights(handle_.get(),&key,&mask));
        return mask;
    }
    void authorize(const PublicExchange& e,const RelaySettings& r,const SwarmKey& key,uint32_t right) const {
        View v(e,&r);
        detail::check(kn_gossip_authorize(handle_.get(),&v.raw,key.handle_.get(),right));
    }
    void apply(const PublicExchange& e,const RelaySettings& r,const Update& data) {
        View v(e,&r);
        detail::check(kn_gossip_apply(handle_.get(),&v.raw,data.data(),data.size()));
    }
    uint64_t announce(const PublicExchange& e,const RelaySettings& r,const KeeperSet& sites,size_t site,
                      const SwarmKey& key,const DeliveryCancel* stop=nullptr) const {
        View v(e,&r);
        uint64_t seq=0;
        detail::check(kn_gossip_announce(handle_.get(),&v.raw,sites.sites_.get(),site,key.handle_.get(),
                                         PublicExchange::token(stop),&seq));
        return seq;
    }
    kn_gossip_traffic exchange(const PublicExchange& e,const RelaySettings& r,const std::string& dir,
                               const DeliveryCancel* stop=nullptr) const {
        View v(e,&r);
        kn_gossip_traffic out{};
        detail::check(kn_gossip_exchange(handle_.get(),&v.raw,detail::text(dir),PublicExchange::token(stop),&out));
        return out;
    }
    Work lease(const PublicExchange& e,const RelaySettings& r,const DeliveryCancel* stop=nullptr) const {
        View v(e,&r);
        kn_work* raw=nullptr;
        detail::check(kn_gossip_lease(handle_.get(),&v.raw,PublicExchange::token(stop),&raw));
        return Work(raw);
    }
    void consent(uint32_t op,kn_hash head,uint64_t retain=0) {
        detail::check(kn_gossip_consent(handle_.get(),op,&head,retain));
    }
    void cancel_handoff() { detail::check(kn_gossip_consent(handle_.get(),KN_HANDOFF_CANCEL,nullptr,0)); }
    kn_handoff_state state(int64_t now) const {
        kn_handoff_state out{};
        detail::check(kn_gossip_state(handle_.get(),now,&out));
        return out;
    }
    bool can_leave(const PublicExchange& e,const RelaySettings& r,const KeeperSet& sites,size_t site) const {
        View v(e,&r);
        uint32_t out=0;
        detail::check(kn_gossip_can_leave(handle_.get(),&v.raw,sites.sites_.get(),site,&out));
        return out!=0;
    }
    using Drive=std::function<void(SwarmNode&)>;
    void tcp(const PublicExchange& e,const RelaySettings& r,const SwarmKey& key,
             const std::string& staging,const kn_tcp_options& opts,const Drive& drive) {
        View v(e,&r);
        struct State { const Drive& fn; std::exception_ptr error; } state{drive,{}};
        auto invoke=[](void* ctx,kn_node* raw) noexcept -> int32_t {
            auto& s=*static_cast<State*>(ctx);
            try { SwarmNode node(raw);s.fn(node);return 1; }
            catch(...) { s.error=std::current_exception();return 0; }
        };
        auto result=kn_gossip_tcp(handle_.get(),&v.raw,key.handle_.get(),detail::text(staging),&opts,invoke,&state);
        if(state.error) std::rethrow_exception(state.error);
        detail::check(result);
    }
#ifdef KN_VAULT
    struct Reader { kn_hash key; const Vault* vault; };
    void grant_read(const PublicExchange& e,const RelaySettings& r,const SwarmKey& manager,
                    const Vault& source,kn_hash id,Reader target) const {
        View v(e,&r);
        kn_swarm_reader reader{target.key,target.vault?target.vault->handle_.get():nullptr};
        detail::check(kn_gossip_grant_read(handle_.get(),&v.raw,manager.handle_.get(),source.handle_.get(),&id,&reader));
    }
    VerifiedBackup seal_stream(const PublicExchange& e, const RelaySettings& r, const SwarmKey& manager,
                               const Vault& source, kn_hash id, uint64_t size, const ByteSource& read,
                               const ByteConsumer& write, const std::vector<Reader>& readers,
                               const std::function<void()>& flush = {}) const {
        View v(e,&r);
        if (readers.empty() || readers.size()>256) throw Error({KN_INVALID,0,0});
        std::vector<kn_swarm_reader> list;
        for (auto& t:readers) list.push_back({t.key,t.vault?t.vault->handle_.get():nullptr});
        detail::AttachmentIO io(write, &read, &flush);
        kn_attachment_io callbacks{&io, io.read, io.write, io.finish};
        kn_verified_backup* p = nullptr;
        io.check(kn_gossip_seal_stream(handle_.get(), &v.raw, manager.handle_.get(), source.handle_.get(),
                 &id, size, &callbacks, list.data(), list.size(), &p));
        return VerifiedBackup(p);
    }
    Vault::Sealed seal_for_readers(const PublicExchange& e,const RelaySettings& r,const SwarmKey& manager,
                                   const Vault& source,kn_hash id,const Vault::Bytes& data,
                                   const std::vector<Reader>& readers) const {
        View v(e,&r);
        if(readers.empty()||readers.size()>256) throw Error({KN_INVALID,0,0});
        std::vector<kn_swarm_reader> list;
        for(auto& t:readers) list.push_back({t.key,t.vault?t.vault->handle_.get():nullptr});
        const size_t count=data.empty()?1:(data.size()-1)/16368+1;
        if(count>UINT32_MAX||count>(SIZE_MAX-data.size())/16) throw Error({KN_LIMIT,0,0});
        Vault::Sealed out{{},Vault::Bytes(data.size()+count*16)};
        detail::check(kn_gossip_seal_readers(handle_.get(),&v.raw,manager.handle_.get(),source.handle_.get(),
            &id,data.data(),data.size(),list.data(),list.size(),out.ciphertext.data(),out.ciphertext.size(),&out.blob));
        return out;
    }
#endif
};
