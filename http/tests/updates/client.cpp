// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <algorithm>
#include <chrono>
#include <fstream>
#include <filesystem>
#include <iostream>

static kn_blob blob(const std::string& hex, const char* size) {
    kn_blob b{};
    b.size = std::stoull(size);
    for (size_t i=0; i<32; ++i)
        b.root.bytes[i] = static_cast<uint8_t>(std::stoul(hex.substr(i*2,2),nullptr,16));
    return b;
}

static void startup(kitsunebi::Client& client, const kn_blob& b, const std::string& dir) {
    constexpr uint64_t group = 16384, half = 524288, budget = 2 * half;
    auto training = client.session(b, 0);
    kitsunebi::StartupProfile profile(128);
    training.track(&profile);
    std::vector<uint8_t> expected;
    for (int run = 0; run < 2; ++run) {
        profile.begin_run();
        expected = training.read(0, half);
        training.read(b.size - half, half);
        training.read(0, 100);
        assert(profile.end_run() == 0);
    }
    training.track(nullptr);
    profile.save(dir + "/route");
    kitsunebi::StartupProfile replay(128, dir + "/route");
    auto plan = replay.plan(budget);
    assert(plan.size() == budget / group && plan[0].runs == 2 && plan[0].hits == 4);
    // The test fixture rotates the old file by one byte. Only use its prefix
    // and the suffix from a different local file, with disjoint target ranges.
    std::string old = dir + "/old", staged = dir + "/out";
    kn_seed left{}, right{};
    left.path = old.c_str();
    left.source = 1;
    left.len = half;
    right.path = staged.c_str();
    right.source = right.target = b.size - half;
    right.len = half;
    auto local = client.session_from_many(b, 0, 1 << 20, {left, right});
    auto cold = client.session(b, 0);
    assert(cold.prefetch_profile(replay, budget) == budget);
    assert(local.prefetch_profile(replay, budget) == budget);
    auto prior = local.stats().response_bytes;
    assert(local.read(0, half) == expected);
    assert(local.read(b.size - half, half) == cold.read(b.size - half, half));
    assert(local.prefetch_profile(replay, budget) == budget);
    assert(local.stats().response_bytes == prior);
    assert(local.reuse_stats().accepted_bytes == budget);
    assert(local.stats().data_bytes == 0 && cold.stats().data_bytes == budget);
    std::filesystem::create_directories(dir+"/seeds/nested");
    std::filesystem::copy_file(staged, dir+"/seeds/nested/renamed");
    auto discovered = client.session_from_directory(b, 0, 6000, dir+"/seeds", 8, budget);
    assert(discovered.prefetch_profile(replay, budget) == budget);
    assert(discovered.read(0, half) == expected);
    assert(discovered.stats().data_bytes == 0);
    assert(discovered.reuse_stats().accepted_bytes == budget);
    assert(discovered.reuse_stats().outboard_bytes < 6000);
    std::cout << "Directory KNP1 " << discovered.reuse_stats().outboard_bytes << "\n";
    std::cout << "Startup groups " << plan.size() << " cold " << cold.stats().data_bytes
              << " reused " << local.reuse_stats().accepted_bytes
              << " metadata " << local.reuse_stats().outboard_bytes
              << " warm " << local.stats().response_bytes - prior << "\n";
}

static void selective(const char* url, const kn_blob& object, const std::string& dir) {
    constexpr uint64_t mib = 1 << 20;
    kitsunebi::Client client(url, dir+"/blocks");
    auto full = client.stage_variant(nullptr,object,0,object.size);
    auto session = client.session(object,16*mib);
    auto piece = session.prefetch_bootstrap(2*mib+3,mib-6,8192);
    assert(piece.frames==1 && piece.imported_bytes==mib && !piece.fallback_bytes);
    assert(piece.patch_bytes>0 && piece.patch_bytes<full.size && session.stats().data_bytes==0);
    auto again = session.prefetch_bootstrap(2*mib,mib,8192);
    assert(!again.patch_bytes && !again.catalog_bytes && !again.fallback_bytes);
    try {
        session.prefetch_bootstrap(0,2*mib,8192,[](auto done,auto){return done==0;});
        assert(false);
    } catch (const kitsunebi::Error& e) { assert(e.result.code==KN_CANCELLED); }
    auto resumed=client.session(object,16*mib);
    auto rest=resumed.prefetch_bootstrap(0,3*mib,8192);
    assert(rest.frames==1 && rest.imported_bytes==mib);
    auto tiny=resumed.prefetch_bootstrap(3*mib,1,8192);
    assert(tiny.fallback_bytes==16384 && !tiny.patch_bytes);
    auto tail=resumed.prefetch_bootstrap(object.size-731,731,8192);
    assert(tail.fallback_bytes+tail.imported_bytes==731);
    resumed.download(dir+"/completed");
    assert(resumed.stats().data_bytes==object.size-3*mib-tail.imported_bytes);
    std::cout << "Indexed bootstrap full " << full.size << " patch " << piece.patch_bytes
              << " catalog " << piece.catalog_bytes << " index " << piece.index_bytes
              << " metadata " << piece.metadata_bytes << " retry " << rest.imported_bytes << "\n";
}

static void adaptive(const char *url, const kn_blob& object, const kn_blob& a,
                     const kn_blob& b, const std::string& dir) {
    constexpr uint64_t mib=1<<20;
    kitsunebi::Client client(url);
    auto training=client.session(object,0);
    kitsunebi::StartupProfile profile(64);
    training.track(&profile);
    profile.begin_run();
    auto expected=training.read(2*mib,mib);
    assert(profile.end_run()==0);
    kn_install_options opts{16*mib,16*mib,64*mib,mib,10*mib,0,500*mib};
    auto session=client.session(object,0);
    auto warm=session.plan_install(opts,&profile,mib);
    auto e=warm.estimate();
    auto coverage=warm.coverage();
    assert(coverage.requested_bytes==mib && coverage.memory_only_bytes==mib);
    assert(!coverage.disk_bytes && !coverage.deferred_bytes && !coverage.slot_conflicts);
    assert(e.strategy==KN_INSTALL_INDEXED && e.frames==1 && e.fits && e.transfer_bytes<mib);
    assert(!session.stats().data_bytes);
    warm.execute(session);
    assert(session.read(2*mib,mib)==expected && session.stats().data_bytes==0);
    auto hit=session.plan_install(opts,&profile,mib).estimate();
    assert(hit.local_bytes==mib && !hit.transfer_bytes && !hit.metadata_bytes);
    auto other=client.session(object,0);
    try {warm.execute(other);assert(false);} catch(const kitsunebi::Error& ex){assert(ex.result.code==KN_INVALID);}
    opts.latency_us=200000;
    auto slow=other.plan_install(opts,&profile,mib);
    assert(slow.estimate().strategy==KN_INSTALL_DIRECT);
    slow.execute(other);
    assert(other.stats().data_bytes==mib);
    opts.network_budget=mib/2;
    auto capped=client.session(object,0);
    auto reduced=capped.plan_install(opts,&profile,mib).estimate();
    assert(reduced.fits && reduced.strategy==KN_INSTALL_INDEXED);
    opts.latency_us=0;
    opts.network_budget=100;
    auto target=client.session(object,0);
    auto denied=target.plan_install(opts);
    assert(!denied.estimate().fits);
    auto dest=dir+"/planned";
    std::ofstream(dest)<<"previous";
    try {denied.execute(target,dest);assert(false);}catch(const kitsunebi::Error& ex){assert(ex.result.code==KN_LIMIT);}
    opts.network_budget=16*mib;
    auto whole=target.plan_install(opts);
    assert(whole.estimate().strategy==KN_INSTALL_BOOTSTRAP);
    whole.execute(target,dir+"/whole");
    opts.disk_budget=object.size;
    auto install=target.plan_install(opts);
    assert(install.estimate().frames==6);
    try {install.execute(target,dest,[](auto d,auto){return d==0;});assert(false);}
    catch(const kitsunebi::Error& ex){assert(ex.result.code==KN_CANCELLED);}
    std::string prior;
    std::ifstream(dest)>>prior;
    assert(prior=="previous");
    auto retry=target.plan_install(opts);
    assert(retry.estimate().local_bytes==mib);
    retry.execute(target,dest);
    assert(std::filesystem::file_size(dest)==object.size);
    opts.disk_budget=16*mib;
    auto next=client.session(b,0);
    auto mapped=next.plan_install(opts,nullptr,0,&a,dir+"/old");
    assert(mapped.estimate().strategy==KN_INSTALL_MAP);
    mapped.execute(next,dir+"/mapped");
    auto delta=client.session(b,0);
    opts.decode_bytes_per_second=0;
    auto update=delta.plan_install(opts,nullptr,0,&a,dir+"/old");
    assert(update.estimate().strategy==KN_INSTALL_DELTA);
    std::filesystem::copy_file(dir+"/old",dir+"/candidate");
    auto stale=delta.plan_install(opts,nullptr,0,&a,dir+"/candidate");
    std::ofstream(dir+"/candidate")<<"changed";
    try {stale.execute(delta,dir+"/upgraded");assert(false);}
    catch(const kitsunebi::Error& ex){assert(ex.result.code==KN_STALE);}
    assert(!std::filesystem::exists(dir+"/upgraded"));
    update.execute(delta,dir+"/upgraded");
    std::cout<<"Adaptive profile metadata "<<e.metadata_bytes<<" wire "<<e.transfer_bytes
             <<" requests "<<e.planning_requests+e.transfer_requests<<" us "<<e.estimated_us
             <<" direct "<<slow.estimate().transfer_bytes<<" full "<<install.estimate().transfer_bytes
             <<" delta "<<update.estimate().transfer_bytes<<"\n";
}

static void inventory(const char *url, const kn_blob& b, const std::string& dir) {
    using Clock = std::chrono::steady_clock;
    constexpr uint64_t mib = 1 << 20, group = 16384;
    auto cache = dir + "/inventory";
    std::string data(b.size, 0);
    assert(std::ifstream(dir+"/clean", std::ios::binary).read(data.data(), data.size()));
    std::vector<std::string> paths{dir+"/duplicate", dir+"/install-a", dir+"/install-b"};
    std::ofstream(paths[0],std::ios::binary).write(data.data(), group);
    std::ofstream(paths[1],std::ios::binary).write(data.data()+mib, mib+731);
    std::ofstream(paths[2],std::ios::binary).write(data.data(), mib);
    kn_index_report cold{}, warm{}, refreshed{};
    auto start = Clock::now();
    {
        kitsunebi::Client client(url,cache);
        auto index = client.local_index(paths,{mib,4*mib},cold);
        assert(cold.scanned_bytes==b.size+group && cold.files==3);
        assert(cold.groups==130 && cold.unique_groups==129);
    }
    auto built = Clock::now();
    kitsunebi::Client restarted(url,cache);
    auto index = restarted.local_index(paths,{mib,0},warm);
    auto reopened = Clock::now();
    assert(warm.scanned_bytes==0 && warm.reused_files==3);
    kn_shift_report hints{};
    auto session = restarted.session_from_index(b,index,4*mib,mib,mib,4*mib,hints);
    assert(hints.candidate_bytes==b.size);
    // The first location is no longer usable. The second copy must still work.
    std::ofstream(paths[0],std::ios::binary).put(data[0]^1);
    auto plan = session.plan_install({4*mib,4*mib,64*mib,mib,10*mib,0,500*mib});
    auto e = plan.estimate();
    assert(e.local_bytes==b.size && !e.transfer_bytes);
    plan.execute(session,dir+"/from-index");
    assert(session.stats().data_bytes==0 && session.reuse_stats().probes==130);
    std::string actual(data.size(),0);
    assert(std::ifstream(dir+"/from-index",std::ios::binary).read(actual.data(),actual.size()));
    assert(actual==data);
    auto next = restarted.local_index(paths,{mib,1},refreshed);
    assert(refreshed.scanned_bytes==1 && refreshed.reused_files==2);
    std::cout << "KLI1 bytes " << cold.index_bytes << " cold_read " << cold.scanned_bytes
              << " warm_read " << warm.scanned_bytes << " rebuild_read " << refreshed.scanned_bytes
              << " cold_us " << std::chrono::duration_cast<std::chrono::microseconds>(built-start).count()
              << " warm_us " << std::chrono::duration_cast<std::chrono::microseconds>(reopened-built).count()
              << " metadata " << hints.metadata_bytes+e.metadata_bytes << " local " << e.local_bytes << "\n";
}

static void shifted(const char* url,const kn_blob& b,const std::string& dir){
    constexpr uint64_t mib=1<<20;
    kitsunebi::Client client(url,dir+"/shift-cache");
    kn_shift_options opts{4*mib,mib,4*mib,mib};
    kn_shift_report r{};
    auto path=dir+"/source";
    auto begin=std::chrono::steady_clock::now();
    auto session=client.session_from_shifted(b,path,opts,r);
    auto us=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-begin).count();
    assert(r.candidate_bytes==b.size && r.shifted_bytes==b.size);
    assert(r.index_bytes==2108 && r.scanned_bytes==b.size+160 && r.requests==2);
    kn_install_options policy{4*mib,4*mib,64*mib,mib,10*mib,0,500*mib};
    kitsunebi::Client clean_client(url,dir+"/clean-cache");
    kn_shift_report clean_report{};
    auto clean=clean_client.session_from_shifted(b,path,opts,clean_report);
    auto clean_plan=clean.plan_install(policy);
    assert(clean_plan.estimate().local_bytes==b.size && !clean_plan.estimate().transfer_bytes);
    clean_plan.execute(clean,dir+"/clean");
    assert(!clean.stats().data_bytes && clean.reuse_stats().moved_bytes==b.size);
    std::cout<<"KRS1 clean metadata "<<clean_report.metadata_bytes+clean_plan.estimate().metadata_bytes<<"\n";
    inventory(url,b,dir);
    // The local file can change after discovery. Only the damaged group must come from B.
    {
        std::fstream f(path,std::ios::in|std::ios::out|std::ios::binary);
        f.seekg(mib+160);
        char c=0;
        f.get(c); f.seekp(mib+160); f.put(c^1);
        assert(f);
    }
    auto plan=session.plan_install(policy);
    auto e=plan.estimate();
    assert(e.local_bytes==b.size-16384 && session.stats().data_bytes==0);
    plan.execute(session,dir+"/shifted");
    assert(session.stats().data_bytes==16384 && session.reuse_stats().moved_bytes==b.size-16384);
    std::cout<<"KRS1 scan_us "<<us<<" read "<<r.scanned_bytes<<" discovery "<<r.metadata_bytes
             <<" proof "<<e.metadata_bytes<<" local "<<e.local_bytes<<" transfer "<<e.transfer_bytes<<"\n";
}

static void readahead(const char* url, const kn_blob& b) {
    constexpr uint64_t group=16384;
    assert(b.size==128*group);
    kitsunebi::Client client(url);
    std::vector<uint8_t> reference;
    for(int mode=0; mode<3; ++mode) {
        auto s=client.session(b,0);
        kitsunebi::InstallQueue queue(1,16*group);
        if(mode) s.set_readahead(16*group,b.size);
        uint64_t demand=0;
        auto start=std::chrono::steady_clock::now();
        for(uint64_t i=0; i<128; ++i) {
            uint64_t offset=(mode==2 ? (i*37)%128 : i)*group;
            auto before=s.stats().data_bytes;
            auto data=s.read(offset,group);
            if(s.stats().data_bytes!=before) ++demand;
            if(!mode) reference.insert(reference.end(),data.begin(),data.end());
            else assert(std::equal(data.begin(),data.end(),reference.begin()+offset));
            // Deterministic service between reads, including the cost of the worker.
            if(mode==1) queue.readahead(s);
            if(mode==2) assert(s.readahead()==0);
        }
        auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now()-start).count();
        auto a=s.readahead_stats();
        assert(s.stats().data_bytes==b.size && !s.stats().repeated_bytes);
        if(mode==1) {
            assert(demand==3 && demand+a.requests<32);
            assert(a.verified_bytes==a.used_bytes && a.used_bytes==125*group);
        } else assert(demand==128 && a.requests==0);
        std::cout<<"Readahead mode "<<mode<<" demand "<<demand<<" background "<<a.requests
                 <<" used "<<a.used_bytes<<" responses "<<s.stats().response_bytes
                 <<" elapsed_us "<<elapsed<<"\n";
    }
}

int main(int argc, char** argv) {
    assert(argc==9 || argc==10);
    kitsunebi::Client client(argv[1]);
    const auto a=blob(argv[2],argv[4]), b=blob(argv[3],argv[4]);
    const std::string dir=argv[5];
    assert(client.source_stats().empty());
    auto routed=client.with_mirrors({"https://unused.invalid"});
    auto resilient=routed.with_recovery(3,8000);
    assert(resilient.session(b,0).read(0,1).size()==1);
    try {
        client.with_recovery(0,100);
        assert(false);
    } catch (const kitsunebi::Error& e) {assert(e.result.code==KN_INVALID);}
    assert(routed.source_stats_for(KN_MIRROR_FOREGROUND).size()==2);
    assert(routed.source_stats_for(KN_MIRROR_BACKGROUND).size()==2);
    assert(routed.source_stats_for(KN_MIRROR_FOREGROUND)[0].verified_bytes==16384);
    assert(routed.source_stats_for(KN_MIRROR_BACKGROUND)[0].requests==0);
    try {
        routed.source_stats_for(2);
        assert(false);
    } catch (const kitsunebi::Error& e) {assert(e.result.code==KN_INVALID);}
    auto stats=routed.source_stats();
    assert(stats.size()==2 && stats[0].verified_bytes==16384 && stats[1].requests==0);
    kitsunebi::InstallQueue adaptive_queue(4,4*16384,0,1);
    auto queued=client.session(b,0);
    kn_job background{0,16384,0,2,0};
    auto first=adaptive_queue.read(queued,background);
    assert(adaptive_queue.read(queued,background)==first);
    auto window=adaptive_queue.adaptive_stats();
    assert(window.limit==1 && window.samples==1 && window.active_background==0);
    assert(adaptive_queue.balance_stats().phase==KN_BALANCE_OFF);
    adaptive_queue.set_balance(262144,5000,1000);
    assert(adaptive_queue.balance_stats().phase==KN_BALANCE_IDLE);
    assert(adaptive_queue.read(queued,kn_job{0,16384,0,0,0})==first);
    auto balance=adaptive_queue.balance_stats();
    assert(balance.phase==KN_BALANCE_ACTIVE && balance.bytes_per_second==262144);
    adaptive_queue.set_balance(0,0,0);
    assert(adaptive_queue.balance_stats().phase==KN_BALANCE_OFF);
    auto sized=client.session(b,0);
    sized.set_adaptive_ranges(16384,40);
    assert(sized.read(0,32768).size()==32768);
    auto ranges=sized.range_stats();
    assert(ranges.limit_bytes==16384 && ranges.samples==2);
    const auto hints=dir+"/performance";
    assert(adaptive_queue.save_tuning(sized,hints)==(KN_TUNING_QUEUE|KN_TUNING_RANGE));
    kitsunebi::InstallQueue fresh_queue(2,4*16384,0,1);
    auto restored=client.session(b,0);
    restored.set_adaptive_ranges(65536,80);
    assert(fresh_queue.restore_tuning(restored,hints,600)==(KN_TUNING_QUEUE|KN_TUNING_RANGE));
    assert(restored.range_stats().limit_bytes==16384 && restored.range_stats().samples==0);
    sized.set_adaptive_ranges(0,0);
    assert(sized.range_stats().limit_bytes==0);
    readahead(argv[1],b);
    if(argc==10) shifted(argv[1],blob(argv[9],"2097883"),dir);
    selective(argv[1],blob(argv[7],argv[8]),dir);
    adaptive(argv[1],blob(argv[7],argv[8]),a,b,dir);
    auto cat=client.updates(a,b);
    assert(cat.knm1.size && cat.knd1.size);
    client.download_update(a,b,KN_UPDATE_MAP,cat.knm1,dir+"/map");
    client.download_update(a,b,KN_UPDATE_DELTA,cat.knd1,dir+"/patch");
    auto session=client.session(b,0);
    session.apply_delta(a,cat.knd1,dir+"/old",dir+"/patch",dir+"/out");
    startup(client, b, dir);
    const auto fresh=blob(argv[6],argv[4]);
    auto offer=client.stage_variant(nullptr,fresh,0,fresh.size);
    assert(offer.size && offer.size<fresh.size);
    try {
        client.stage_variant(nullptr,fresh,0,fresh.size,dir+"/boot",offer.size-1);
        assert(false);
    } catch (const kitsunebi::Error& e) {assert(e.result.code==KN_LIMIT);}
    assert(!std::ifstream(dir+"/boot"));
    auto bootstrap=client.stage_variant(nullptr,fresh,0,fresh.size,dir+"/boot",offer.size);
    std::ofstream(dir+"/installed") << "previous";
    auto initial=client.session(fresh,0);
    try {
        initial.apply_bootstrap(bootstrap,dir+"/boot",dir+"/installed",[](auto,auto){return false;});
        assert(false);
    } catch (const kitsunebi::Error& e) {assert(e.result.code==KN_CANCELLED);}
    std::string preserved;
    std::ifstream(dir+"/installed") >> preserved;
    assert(preserved=="previous");
    initial.apply_bootstrap(bootstrap,dir+"/boot",dir+"/installed");
    constexpr size_t offset=16384, length=524288;
    auto partial=client.stage_variant(&a,b,offset,length,dir+"/partial",length);
    assert(partial.size && partial.size<length);
    assert(client.stage_variant(&a,b,0,length).size==0);
    std::vector<uint8_t> bytes(length);
    std::ifstream old(dir+"/old",std::ios::binary);
    old.seekg(offset);
    old.read(reinterpret_cast<char*>(bytes.data()),length);
    assert(old);
    bytes.front()^=1;
    try {
        session.apply_range_patch(offset,bytes.data(),length,partial,dir+"/partial",4096);
        assert(false);
    } catch(const kitsunebi::Error& e) {assert(e.result.code==KN_STALE);}
    bytes.front()^=1;
    try {
        session.apply_range_patch(offset,bytes.data(),length,partial,dir+"/partial",0);
        assert(false);
    } catch(const kitsunebi::Error& e) {assert(e.result.code==KN_LIMIT);}
    auto report=session.apply_range_patch(offset,bytes.data(),length,partial,dir+"/partial",4096);
    assert(report.accepted_bytes==length && !report.rejected_bytes);
    auto before=session.stats().response_bytes;
    auto read=session.read(offset,length);
    std::vector<uint8_t> expected(length);
    std::ifstream output(dir+"/out",std::ios::binary);
    output.seekg(offset);
    output.read(reinterpret_cast<char*>(expected.data()),length);
    assert(output && read==expected);
    assert(session.stats().response_bytes==before);
    auto again=session.apply_range_patch(offset,bytes.data(),length,partial,dir+"/partial",4096);
    assert(again.accepted_bytes==length && again.outboard_bytes==0);
    std::cout << "Bootstrap " << bootstrap.size << " range " << partial.size << " metadata " << report.outboard_bytes << "\n";
    std::cout << "KNM1 " << cat.knm1.size << " KND1 " << cat.knd1.size << "\n";
}
