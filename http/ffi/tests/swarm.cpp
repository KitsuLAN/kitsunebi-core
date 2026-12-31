// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <iostream>

namespace fs=std::filesystem;
using namespace kitsunebi;
static std::string read_file(const std::string& path) {
    std::ifstream in(path,std::ios::binary);
    return {std::istreambuf_iterator<char>(in),{}};
}
template<class F> void expect(uint32_t code,F fn) {
    try { fn(); assert(false); }
    catch(const Error& e){assert(e.result.code==code);}
}
// Synthetic fixture keys, including the test issuer from contacts.rs.
static std::array<uint8_t,32> seed(uint8_t value) {
    std::array<uint8_t,32> bytes{};
    bytes.fill(value);
    return bytes;
}
int main(int argc,char** argv) {
    assert(argc==3);
    const std::string dir=argv[1];
    auto folder=[&](const std::string& name){
        auto path=dir+"/"+name;
        fs::create_directories(path);
        return path;
    };
    SwarmKey ka(seed(1)),kb(seed(2)),issuer(seed(56));
    const auto source=dir+"/original";
#ifdef KN_VAULT
    auto src=Vault::open(folder("source"),issuer.public_key(),KN_PERSONAL,seed(5));
    auto dst=Vault::open(folder("target"),kb.public_key(),KN_PERSONAL,seed(6));
    kn_hash pinned{};
    pinned.bytes[0]=23;
#endif
    if(std::string(argv[2])=="prepare") {
        {
            std::ofstream out(source,std::ios::binary);
#ifdef KN_VAULT
            auto file=src.seal(pinned,{1,2,3,4,5});
            out.write(reinterpret_cast<const char*>(file.ciphertext.data()),file.ciphertext.size());
#else
            out<<"Kitsunebi v1\n";
#endif
        }
        Exporter(source,4096).write_recovery(dir,1<<20);
        return 0;
    }
    assert(std::string(argv[2])=="run");
    auto blob=Exporter(source,4096).identity();
    kn_recovery_lanes lanes{};
    for(int k=0;k<4;++k) lanes.lanes[k]=Exporter(dir+"/"+std::to_string(k)+".kne1",4096).identity();
    Volunteer a(blob,lanes,"A","west",1<<20),b(blob,lanes,"B","east",1<<20);
    Campaign campaign({72,109,111,200,0,0},{&a,&b});
    KeeperSet alice({&a}),bob({&b});
    Catalog catalog(dir+"/catalog",read_file(dir+"/issuer"),"public","demo");
    auto envelope=read_file(dir+"/contacts");
    catalog.import_contacts({envelope.begin(),envelope.end()});
    PublicExchange e(catalog,{112,100,7,3,{"http://127.0.0.1:8080"}},dir+"/objects",65536);
    std::vector<SwarmPeer> keys{{"A",ka.public_key()},{"B",kb.public_key()}};
    Gossip::Acl acl{{issuer.public_key(),KN_RIGHT_PUBLISH|KN_RIGHT_MANAGE},
                    {ka.public_key(),KN_RIGHT_STORE|KN_RIGHT_RELAY|KN_RIGHT_MANAGE},
                    {kb.public_key(),KN_RIGHT_STORE|KN_RIGHT_READ}};
    auto admin=ka.public_key();
    Gossip::validate(acl,&admin);
    auto bad=acl;
    bad.push_back(acl[0]);
    expect(KN_INVALID,[&]{Gossip::validate(bad);});
    kn_tcp_options opts{4<<20,1<<20,3000,25,100,KN_TCP_TLS,0,
                        {1,1<<20,1<<20,1<<20},{1<<20,4}};
    for(bool restricted:{false,true}) {
        auto root=restricted?"tls/":"public/";
        auto sub=[&](const std::string& name){return folder(root+name);};
        RelaySettings ar{"A",{"B"},sub("spoolA"),1<<20,60,3,{}};
        RelaySettings br{"B",{"A"},sub("spoolB"),1<<20,60,3,{}};
        auto rights=restricted?std::optional<Gossip::Acl>(acl):std::nullopt;
        Gossip ga(campaign,e,ar,sub("stateA"),20,keys,rights);
        Gossip gb(campaign,e,br,sub("stateB"),20,keys,rights);
        expect(KN_INVALID,[&]{ga.announce(e,ar,alice,0,kb);});
        assert(ga.announce(e,ar,alice,0,ka)==1);
        assert(gb.announce(e,br,bob,0,kb)==1);
        assert(ga.lease(e,ar).info().absent_count==1);
        auto medium=sub("medium");
        opts.mode=KN_TCP_PUBLIC_PLAIN;
        if(!restricted) {
            assert(ga.exchange(e,ar,medium).exported==1);
            assert(gb.exchange(e,br,medium).imported==1);
            ga.exchange(e,ar,medium);
            assert(ga.lease(e,ar).info().absent_count==0);
        } else {
            expect(KN_INVALID,[&]{ga.exchange(e,ar,medium);});
            expect(KN_INVALID,[&]{ga.tcp(e,ar,ka,sub("stageA"),opts,[](auto&){assert(false);});});
            opts.mode=KN_TCP_TLS;
            ga.authorize(e,ar,kb,KN_RIGHT_READ);
            expect(KN_INVALID,[&]{ga.authorize(e,ar,kb,KN_RIGHT_MANAGE);});
            assert(ga.inspect_json().find("west")!=std::string::npos);
#ifdef KN_VAULT
            ga.grant_read(e,ar,ka,src,pinned,{kb.public_key(),&dst});
            dst.verify(pinned,blob.root);
            kn_hash id{};
            id.bytes[0]=42;
            auto sealed=ga.seal_for_readers(e,ar,issuer,src,id,{1,2,3},{{kb.public_key(),&dst}});
            dst.verify(id,sealed.blob.root);
            kn_hash stream_id{{43}}, empty_id{{44}};
            size_t remaining=16369, written=0;
            auto read=[&](uint8_t* data,size_t n){
                n=std::min(n,remaining);
                std::fill_n(data,n,42);
                remaining-=n;
                return n;
            };
            auto write=[&](const uint8_t*,size_t n){written+=n;};
            auto backup=ga.seal_stream(e,ar,issuer,src,stream_id,remaining,read,write,{{kb.public_key(),&dst}});
            assert(written==16401 && remaining==0);
            dst.verify({{id,sealed.blob.root},{stream_id,backup.root()}});
            auto empty=src.seal_stream(empty_id,0,read,write);
            assert(written==16417);
            src.verify({{empty_id,empty.root()},{stream_id,backup.root()}});
            expect(KN_INVALID,[&]{src.verify({});});
            expect(KN_VAULT_DENIED,[&]{ga.grant_read(e,ar,ka,src,id,{ka.public_key(),&dst});});
#endif
        }
        TcpListener listener("127.0.0.1:0");
        auto address=listener.address();
        expect(KN_INVALID,[&]{ga.tcp(e,ar,kb,sub("stageA"),opts,[](auto&){assert(false);});});
        auto incoming=std::async(std::launch::async,[&]{
            gb.tcp(e,br,kb,sub("stageB"),opts,[&](SwarmNode& node){
                assert(node.accept(listener)=="A");
                assert(node.stats().received>0);
            });
        });
        ga.tcp(e,ar,ka,sub("stageA"),opts,[&](SwarmNode& node){
            node.set_time(112);
            assert(node.connect({"B",address})=="B");
            assert(node.stats().sent>0 && node.stats().received>0);
            assert(node.peers_json().find("\"B\":112")!=std::string::npos);
            DeliveryCancel stop;
            stop.cancel();
            expect(KN_CANCELLED,[&]{node.advance(alice,0,{},&stop);});
        });
        incoming.get();
        assert(!ga.lease(e,ar).info().absent_count);
        ga.tcp(e,ar,ka,sub("stageA"),opts,[&](SwarmNode& node){
            DeliveryCancel stop;
            bool observed=false;
            node.run(listener,{},alice,0,stop,{},[&](const auto&,bool){
                observed=true; stop.cancel();return true;
            },[]{return 113;});
            assert(observed);
        });
        std::cout<<(restricted?"TLS":"public TCP")<<" loopback OK"<<std::endl;
        if(!restricted) continue;
        // run() issued an inventory at 113. An older application clock must fail closed.
        expect(KN_STALE,[&]{ga.lease(e,ar);});
        e.policy.now=114;
        auto initial=ga.tip();
        auto replacement=acl;
        replacement[2].rights=KN_RIGHT_STORE;
        auto unauthorized=Gossip::sign_change(initial.head,kb,replacement);
        expect(KN_INVALID,[&]{ga.apply(e,ar,unauthorized);});
        auto change=Gossip::sign_change(initial.head,ka,replacement,
            R"({"handoff":{"from":"A","to":"B","bytes":100}})");
        auto broken=change;
        broken.back()^=1;
        expect(KN_INTEGRITY,[&]{ga.apply(e,ar,broken);});
        ga.apply(e,ar,change);
        expect(KN_STALE,[&]{ga.apply(e,ar,change);});
        expect(KN_INVALID,[&]{ga.authorize(e,ar,kb,KN_RIGHT_READ);});
        assert(ga.rights(kb.public_key())==KN_RIGHT_STORE && ga.tip().revision==1);
        ga.require_checkpoint(initial);
        auto sync=std::async(std::launch::async,[&]{
            gb.tcp(e,br,kb,sub("stageB"),opts,[&](SwarmNode& node){
                assert(node.accept(listener)=="A");
                assert(node.stats().policy_received==1);
            });
        });
        ga.tcp(e,ar,ka,sub("stageA"),opts,[&](SwarmNode& node){
            assert(node.connect({"B",address})=="B");
            assert(node.stats().policy_sent==1);
        });
        sync.get();
        gb.require_checkpoint(ga.tip());
        expect(KN_INVALID,[&]{gb.authorize(e,br,kb,KN_RIGHT_READ);});
        assert(gb.rights(kb.public_key())==KN_RIGHT_STORE);
#ifdef KN_VAULT
        expect(KN_VAULT_DENIED,[&]{gb.grant_read(e,br,ka,src,pinned,{kb.public_key(),&dst});});
        dst.verify(pinned,blob.root); // Revocation cannot recall a previously granted key.
#endif
        std::cout<<"TLS policy replication and revocation OK"<<std::endl;
        assert(!ga.state(114).allowed);
        expect(KN_STALE,[&]{ga.consent(KN_HANDOFF_RETAIN,initial.head,200);});
        ga.consent(KN_HANDOFF_RETAIN,ga.tip().head,200);
        assert(ga.state(114).allowed && ga.state(114).target==200 && !ga.can_leave(e,ar,alice,0));
        ga.cancel_handoff();
        assert(!ga.state(114).allowed);
        auto balance=Gossip::sign_change(ga.tip().head,ka,replacement,
            R"({"quotas":{"A":1048576},"handoff":{"from":"@quorum","to":"*","bytes":100}})");
        ga.apply(e,ar,balance);
        assert(!ga.state(114).balancing);
        ga.consent(KN_BALANCE_ALLOW,ga.tip().head);
        auto state=ga.state(114);
        assert(state.balancing && state.has_quorum_status && state.required==2 && !state.owned);
        replacement[2].rights=0;
        auto retirement=Gossip::sign_change(ga.tip().head,ka,replacement,R"({"retire":["B"]})");
        ga.apply(e,ar,retirement);
        assert(!ga.state(114).allowed && ga.inspect_json().find("east")==std::string::npos);
        Gossip reopened(campaign,e,ar,sub("stateA"),20,keys,rights);
        reopened.require_checkpoint(ga.tip());
        assert(reopened.tip().revision==3 && !reopened.rights(kb.public_key()));
        e.policy.now=200;
        expect(KN_STALE,[&]{ga.lease(e,ar);});
    }
}
