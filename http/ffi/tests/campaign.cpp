// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iterator>

using namespace kitsunebi;
namespace fs=std::filesystem;
static std::string read_file(const std::string& path) {
    std::ifstream in(path,std::ios::binary);
    return {std::istreambuf_iterator<char>(in),{}};
}
template<class F> void expect(uint32_t code,F fn) {
    try { fn(); assert(false); }
    catch(const Error& e){assert(e.result.code==code);}
}
int main(int argc,char** argv) {
    assert(argc==3);
    const std::string dir=argv[1],source=dir+"/original",round=dir+"/round";
    if(std::string(argv[2])=="prepare") {
        assert(fs::create_directory(dir));
        std::ofstream(source)<<"Kitsunebi v1\n";
        Exporter(source,4096).write_recovery(dir,1<<20);
        return 0;
    }
    assert(std::string(argv[2])=="run");
    auto blob=Exporter(source,4096).identity();
    kn_recovery_lanes lanes{};
    for(int k=0;k<4;++k) lanes.lanes[k]=Exporter(dir+"/"+std::to_string(k)+".kne1",4096).identity();
    Volunteer a(blob,lanes,"A","west",1<<20),b(blob,lanes,"B","east",1<<20);
    Volunteer h(blob,lanes,"H","temporary",1<<20),z(blob,lanes,"Z","offline",1<<20);
    KeeperSet sites({&a,&b}),helper({&h});
    auto open=[&](const std::string& id,size_t k) {
        auto object=k?lanes.lanes[k-1]:blob;
        kn_delivery_target t{};
        t.scope.bytes[0]=1;t.root=object.root;t.size=object.size;
        kn_hash key{};key.bytes[0]=7;
        auto prefix=dir+"/"+id+std::to_string(k);
        auto job=Assembly::resume(prefix+".bin",t,prefix+".journal",1,key,16);
        job.retain_proofs(4096);
        return job;
    };
    assert(sites.attach(0,open("A",0))==0);
    auto duplicate=open("D",0);
    expect(KN_INVALID,[&]{sites.attach(0,std::move(duplicate));});
    assert(duplicate.report().missing_bytes==13);
    expect(KN_INTEGRITY,[&]{sites.seed_file(0,0,dir+"/0.kne1");});
    assert(sites.seed_file(0,0,source)==13 && !sites.seed_file(0,0,source));
    assert(sites.info(0).packed_bytes && sites.info(0).slot_mask==1);
    assert(!sites.report(0,0).missing_bytes);
    Catalog catalog(dir+"/catalog",read_file(dir+"/issuer"),"public","demo");
    auto envelope=read_file(dir+"/contacts");
    catalog.import_contacts({envelope.begin(),envelope.end()});
    PublicExchange e(catalog,{110,100,7,3,{"http://127.0.0.1:8080"}},dir+"/objects",1<<20);
    RelaySettings ar{"A",{"H"},dir+"/spoolA",1<<20,60,3,{}};
    RelaySettings br{"B",{"H"},dir+"/spoolB",1<<20,60,3,{}};
    RelaySettings hr{"H",{"A","B"},dir+"/spoolH",1<<20,60,3,{}};
    fs::create_directory(round);
    Campaign campaign({71,109,111,130,1,1},{&a,&b,&z},{&h});
    expect(KN_STALE,[&]{campaign.seal(e,ar,round);});
    DeliveryCancel stop;
    stop.cancel();
    expect(KN_CANCELLED,[&]{campaign.announce(e,ar,round,sites,0,&stop);});
    campaign.announce(e,ar,round,sites,0);
    campaign.announce(e,br,round,sites,1);
    campaign.announce(e,hr,round,helper,0);
    e.policy.now=111;
    auto work=campaign.seal(e,hr,round);
    auto info=work.info();
    assert(info.expires==130 && info.absent_count==1 && std::string(info.absent[0])=="Z");
    assert(std::string(info.helper)=="H" && !info.copies_only);
    assert(work.placement().summary().assignments==2);
    auto full=work.placement(true);
    assert(full.summary().assignments==3 && std::string(full.assignment(2).participant)=="H");
    kn_repair_budget budget{1<<20,10};
    assert(work.rebuild(e,hr,round,helper,0,budget,open).pending_inputs==1);
    helper.attach(0,open("H",0));
    kn_preservation limits{2,1<<20,1<<20,1<<20};
    for(int i=0;i<4 && helper.report(0,0).missing_bytes;++i) {
        work.meet(e,ar,round,sites,0,0,limits);
        work.meet(e,hr,round,helper,0,0,limits);
    }
    assert(!helper.report(0,0).missing_bytes);
    assert(work.rebuild(e,hr,round,helper,0,{0,0},open).budget_limited);
    assert(work.rebuild(e,hr,round,helper,0,budget,open).rebuilt_bytes==lanes.lanes[0].size);
    assert(!work.rebuild(e,hr,round,helper,0,budget,open).rebuilt_bytes);
    // Separate slot, separate spool. Rebuild on H, forward to B, verify the published bytes.
    hr.spool=dir+"/spoolH1";
    br.spool=dir+"/spoolB1";
    KeeperSet receiver({&b});
    assert(receiver.attach(0,open("peerB",1))==1);
    for(int i=0;i<6 && receiver.report(0,1).missing_bytes;++i) {
        work.meet(e,hr,round,helper,0,1,limits);
        work.meet(e,br,round,receiver,0,1,limits);
    }
    assert(!receiver.report(0,1).missing_bytes);
    receiver.detach(0,1).publish();
    assert(read_file(dir+"/peerB1.bin")==read_file(dir+"/0.kne1"));
    e.policy.now=130;
    expect(KN_STALE,[&]{work.rebuild(e,hr,round,helper,0,budget,open);});
    expect(KN_CANCELLED,[&]{sites.maintain(1,1,budget,open,&stop);});
    assert(sites.maintain(1,1,{0,0},open).budget_limited);
    struct Stop {};
    try { sites.maintain(1,1,budget,[](const auto&,size_t)->Assembly{throw Stop{};});assert(false); }
    catch(const Stop&) {}
    auto report=sites.maintain(1,1,budget,open);
    assert(report.before[0].count==1 && report.after[0].count==2 && report.after[1].count==2);
    assert(report.rebuilt_bytes==lanes.lanes[0].size);
    assert(!sites.maintain(1,1,budget).rebuilt_bytes);
    auto restored=sites.detach(1,1);
    restored.publish();
    assert(read_file(dir+"/B1.bin")==read_file(dir+"/0.kne1"));
    assert(!sites.info(1).slot_mask);
    expect(KN_INVALID,[&]{sites.detach(1,1);});
}
