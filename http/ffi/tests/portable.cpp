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
    assert(argc==2);
    const std::string dir=argv[1], media=dir+"/media",dest=dir+"/dest",path=dir+"/source";
    fs::create_directories(media);
    constexpr uint64_t g=16384;
    std::string data(10*g+731,'x');
    for(size_t i=0;i<data.size();++i)data[i]=static_cast<char>((i*31)^(i>>12));
    std::ofstream(path,std::ios::binary).write(data.data(),data.size());
    std::ofstream(dest)<<"previous";
    expect(KN_LIMIT,[&]{Exporter insufficient(path,0);});
    Exporter exporter(path,4096);
    auto blob=exporter.identity();
    assert(blob.size==data.size());
    expect(KN_INVALID,[&]{exporter.write(media+"/bad.knt",1,g);});
    assert(exporter.write(media+"/head.knt",0,6*g)>6*g);
    expect(KN_IO,[&]{exporter.write(media+"/head.knt",0,g);});
    Assembly job(dest,blob);
    expect(KN_CANCELLED,[&]{job.scan(media,[](auto){return false;});});
    assert(job.scan(media).missing_bytes==4*g+731);
    expect(KN_STALE,[&]{job.publish();});
    assert(job.report().media_bytes==6*g && read_file(dest)=="previous");
#ifdef KN_RECOVERY
    auto budget=Exporter::encoded_bytes(blob.size);
    expect(KN_LIMIT,[&]{exporter.write_recovery(dir,budget-1);});
    auto lanes=exporter.write_recovery(dir,budget);
    assert(lanes.lanes[0].size*4==budget);
    {
        assert(sdk_info().supports(KN_FEATURE_RESILIENT));
        PortablePlan plan;
        plan.media={dir+"/unmounted",media};
        Assembly test(dir+"/resilient",blob);
        expect(KN_INVALID,[&]{plan.deliver_resilient(test,{},{&test});});
        expect(KN_LIMIT,[&]{plan.deliver_resilient(test,std::vector<std::string>(5,"lane"));});
        expect(KN_CANCELLED,[&]{plan.deliver_resilient(test,{},{},[](auto){return false;});});
        auto partial=plan.deliver_resilient(test,{dir+"/0.kne1"});
        assert(partial.delivery.reads==0 && partial.delivery.charged_bytes==0);
        assert(partial.delivery.failed_routes==1 && partial.delivery.last_error.code==KN_IO);
        assert(partial.delivery.media_bytes==6*g && partial.recovery.restored_bytes==731);
        assert(partial.delivery.missing_bytes==4*g && partial.recovery.missing_bytes==4*g);
        expect(KN_STALE,[&]{test.publish();});
        auto done=plan.deliver_resilient(test,{dir+"/0.kne1",dir+"/1.kne1",dir+"/2.kne1",dir+"/3.kne1"});
        assert(done.delivery.missing_bytes==0 && done.recovery.restored_groups==4);
        assert(done.delivery.failed_routes==0 && done.delivery.media_bytes==0);
        test.publish();
        assert(read_file(dir+"/resilient")==data);
    }
    Volunteer a(blob,lanes,"a","west",1<<20),b(blob,lanes,"b","east",1<<20);
    a.import_snapshot(7,a.snapshot(7));
    expect(KN_STALE,[&]{a.import_snapshot(8,a.snapshot(7));});
    expect(KN_STALE,[&]{b.import_snapshot(7,a.snapshot(7));});
    expect(KN_INVALID,[&]{Placement duplicate({&a,&a},0,0);});
    DeliveryCancel stop;
    stop.cancel();
    expect(KN_CANCELLED,[&]{Placement cancelled({&a,&b},1,1,&stop);});
    Placement plan({&a,&b},1,1);
    assert(plan.summary().assignments==2 && plan.summary().additional_bytes>=blob.size);
    assert(!plan.meets(false,1,1) && plan.meets(true,1,1));
    assert(plan.object(0,0).size==blob.size && plan.object(1,4).size==lanes.lanes[3].size);
    expect(KN_INVALID,[&]{plan.object(0,5);});
    assert(!plan.loss(false,false).count && plan.loss(true,true).count==2);
    size_t groups=0;
    for(size_t i=0;i<2;++i) {
        assert(plan.assignment(i).storage_bytes>0);
        for(size_t k=0;k<5;++k) plan.groups(i,k,[&](uint64_t){++groups;return true;});
    }
    assert(groups>=20);
    expect(KN_INVALID,[&]{plan.assignment(2);});
    size_t needs=0;
    job.recovery_needs([&](uint64_t stripe,size_t n,const auto& meta,auto footer){
        assert(!meta.empty() && meta.back()==footer && n==(stripe==0?4u:1u));
        ++needs;
        return true;
    });
    assert(needs==2);
    expect(KN_INVALID,[&]{job.recover({},{&job});});
    auto partial=job.recover({dir+"/0.kne1"});
    assert(partial.restored_bytes==731 && partial.missing_bytes==4*g);
    auto final=job.recover({dir+"/0.kne1",dir+"/1.kne1",dir+"/2.kne1",dir+"/3.kne1"});
    assert(final.restored_groups==4 && final.missing_bytes==0);
#else
    exporter.write(media+"/tail.knt",6*g,blob.size);
    assert(job.scan(media).missing_bytes==0);
#endif
    struct Stop {};
    try { job.publish([](auto,auto)->bool{throw Stop{};}); assert(false); }
    catch(const Stop&) {}
    expect(KN_INVALID,[&]{job.report();});
    assert(read_file(dest)=="previous");
    kn_delivery_target target{};
    target.scope.bytes[0]=1; target.root=blob.root; target.size=blob.size;
    kn_hash secret{};
    secret.bytes[0]=7;
    const auto resume=[&]{return Assembly::resume(dest,target,dir+"/journal",1,secret,32);};
    {
        auto packed=resume();
        packed.retain_proofs(4096);
        packed.scan(media);
        packed.checkpoint();
#ifdef KN_RECOVERY
        a.observe(packed);
        a.import_snapshot(8,a.snapshot(8));
#endif
    }
    fs::remove(media+"/head.knt");
    auto packed=resume();
#ifdef KN_RECOVERY
    assert(packed.report().missing_bytes==4*g+731);
    exporter.write(media+"/tail.knt",6*g,blob.size);
    assert(packed.scan(media).missing_bytes==0);
#else
    assert(packed.report().missing_bytes==0);
#endif
    assert(packed.publish().missing_bytes==0 && read_file(dest)==data);
}
