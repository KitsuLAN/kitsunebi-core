// SPDX-License-Identifier: AGPL-3.0-or-later
// Included by kitsunebi.hpp inside namespace kitsunebi under KN_RECOVERY.
class KeeperSet {
    friend class Gossip;
    friend class SwarmNode;
    friend class Campaign;
    friend class Work;
    std::unique_ptr<kn_keepers,decltype(&kn_keepers_free)> sites_{nullptr,kn_keepers_free};
    static auto roster(const std::vector<const Volunteer*>& members) {
        if(members.size()>100) throw Error({KN_INVALID,0,0});
        std::vector<const kn_volunteer*> items;
        for(auto v:members) items.push_back(v?v->handle_.get():nullptr);
        return items;
    }
public:
    using Open=std::function<Assembly(const std::string&,size_t)>;
private:
    struct Factory {
        const Open& open;
        std::exception_ptr error;
        static kn_assembly* invoke(void* ctx,kn_text id,size_t slot) noexcept {
            auto& f=*static_cast<Factory*>(ctx);
            try { return f.open(detail::copy(id),slot).handle_.release(); }
            catch(...) { f.error=std::current_exception(); return nullptr; }
        }
        void check(kn_result result) const {
            if(error) std::rethrow_exception(error);
            detail::check(result);
        }
    };
public:
    explicit KeeperSet(const std::vector<const Volunteer*>& members) {
        auto list=roster(members);
        kn_keepers* p=nullptr;
        detail::check(kn_keepers_new(list.data(),list.size(),&p));
        sites_.reset(p);
    }
    kn_keeper_stats info(size_t site) const {
        kn_keeper_stats out{};
        detail::check(kn_keeper_info(sites_.get(),site,&out));
        return out;
    }
    size_t attach(size_t site,Assembly&& a) {
        size_t slot=0;
        detail::check(kn_keeper_attach(sites_.get(),site,a.handle_.get(),&slot));
        a.handle_.reset();
        return slot;
    }
    Assembly detach(size_t site,size_t slot) {
        Assembly a;
        kn_assembly* p=nullptr;
        detail::check(kn_keeper_detach(sites_.get(),site,slot,&p));
        a.handle_.reset(p);
        return a;
    }
    kn_assembly_stats report(size_t site,size_t slot) const {
        kn_assembly_stats out{};
        detail::check(kn_keeper_report(sites_.get(),site,slot,&out));
        return out;
    }
    uint64_t seed_file(size_t site,size_t slot,const std::string& path,const DeliveryCancel* stop=nullptr) {
        uint64_t bytes=0;
        detail::check(kn_keeper_seed(sites_.get(),site,slot,detail::text(path),
                                     stop?stop->bind(0).cancel:nullptr,&bytes));
        return bytes;
    }
    kn_repair_round maintain(uint8_t participants,uint8_t domains,kn_repair_budget budget,
                             const Open& open={},const DeliveryCancel* stop=nullptr) {
        Factory f{open,{}};
        kn_repair_round out{};
        f.check(kn_keepers_maintain(sites_.get(),participants,domains,budget,open?Factory::invoke:nullptr,
                                    &f,stop?stop->bind(0).cancel:nullptr,&out));
        return out;
    }
    kn_repair_round_wide maintain_wide(uint8_t participants,uint8_t domains,kn_repair_budget budget,
                             const Open& open={},const DeliveryCancel* stop=nullptr) {
        Factory f{open,{}};
        kn_repair_round_wide out{};
        f.check(kn_keepers_maintain_wide(sites_.get(),participants,domains,budget,open?Factory::invoke:nullptr,
                                    &f,stop?stop->bind(0).cancel:nullptr,&out));
        return out;
    }
};

class Work {
    friend class Gossip;
    friend class Campaign;
    std::unique_ptr<kn_work,decltype(&kn_work_free)> handle_;
    explicit Work(kn_work* w):handle_(w,kn_work_free){}
public:
    kn_work_stats info() const {
        kn_work_stats out{};
        detail::check(kn_work_info(handle_.get(),&out));
        return out;
    }
    kn_work_stats_wide info_wide() const {
        kn_work_stats_wide out{};
        detail::check(kn_work_info_wide(handle_.get(),&out));
        return out;
    }
    Placement placement(bool include_helper=false) const {
        kn_placement* p=nullptr;
        detail::check(kn_work_placement(handle_.get(),include_helper,&p));
        return Placement(p);
    }
    Meeting meet(const PublicExchange& e,const RelaySettings& r,const std::string& dir,
                 KeeperSet& sites,size_t site,size_t slot,const kn_preservation& limits,
                 const DeliveryCancel* stop=nullptr) const {
        PublicExchange::View view(e,&r);
        kn_meeting* raw=nullptr;
        detail::check(kn_work_meet(handle_.get(),&view.raw,detail::text(dir),sites.sites_.get(),
                                   site,slot,&limits,PublicExchange::token(stop),&raw));
        return Meeting(raw);
    }
    kn_rebuild_stats rebuild(const PublicExchange& e,const RelaySettings& r,const std::string& dir,
                             KeeperSet& sites,size_t site,kn_repair_budget budget,
                             const KeeperSet::Open& open={},const DeliveryCancel* stop=nullptr) const {
        PublicExchange::View view(e,&r);
        KeeperSet::Factory f{open,{}};
        kn_rebuild_stats out{};
        f.check(kn_work_rebuild(handle_.get(),&view.raw,detail::text(dir),sites.sites_.get(),site,
                                budget,open?KeeperSet::Factory::invoke:nullptr,&f,PublicExchange::token(stop),&out));
        return out;
    }
};

class Campaign {
    friend class Gossip;
    std::shared_ptr<kn_campaign> handle_;
public:
#ifdef KN_SWARM_TCP
    struct CommunityArchive {};
    Campaign(CommunityArchive,const kn_campaign_schedule& times,const std::vector<const Volunteer*>& keepers,
             const std::vector<const Volunteer*>& helpers={}) {
        auto k=KeeperSet::roster(keepers),h=KeeperSet::roster(helpers);
        kn_campaign* p=nullptr;
        detail::check(kn_archive_campaign_new(&times,k.data(),k.size(),h.data(),h.size(),&p));
        handle_.reset(p,kn_campaign_free);
    }
#endif
    Campaign(const kn_campaign_schedule& times,const std::vector<const Volunteer*>& keepers,
             const std::vector<const Volunteer*>& helpers={}) {
        auto k=KeeperSet::roster(keepers),h=KeeperSet::roster(helpers);
        kn_campaign* p=nullptr;
        detail::check(kn_campaign_new(&times,k.data(),k.size(),h.data(),h.size(),&p));
        handle_.reset(p,kn_campaign_free);
    }
    void announce(const PublicExchange& e,const RelaySettings& r,const std::string& dir,
                  const KeeperSet& sites,size_t site,const DeliveryCancel* stop=nullptr) const {
        PublicExchange::View view(e,&r);
        detail::check(kn_campaign_announce(handle_.get(),&view.raw,detail::text(dir),sites.sites_.get(),
                                           site,PublicExchange::token(stop)));
    }
    Work seal(const PublicExchange& e,const RelaySettings& r,const std::string& dir,
              const DeliveryCancel* stop=nullptr) const {
        PublicExchange::View view(e,&r);
        kn_work* w=nullptr;
        detail::check(kn_campaign_seal(handle_.get(),&view.raw,detail::text(dir),PublicExchange::token(stop),&w));
        return Work(w);
    }
};
