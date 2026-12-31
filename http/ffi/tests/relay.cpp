// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iterator>

using namespace kitsunebi;
namespace fs=std::filesystem;
static std::string hex(kn_hash h) {
    std::string out;
    for(auto byte:h.bytes) {
        out+="0123456789abcdef"[byte>>4];
        out+="0123456789abcdef"[byte&15];
    }
    return out;
}
static std::string read_file(const std::string& path) {
    std::ifstream in(path,std::ios::binary);
    return {std::istreambuf_iterator<char>(in),{}};
}
int main(int argc,char** argv) {
    assert(argc==4);
    const std::string dir=argv[1], a=dir+"/a", b=dir+"/b", medium=dir+"/meeting";
    fs::create_directories(a);
    fs::create_directories(b);
    fs::create_directories(medium);
    Client origin(argv[2]);
    Catalog ca(dir+"/ca",argv[3],"public","demo"), cb(dir+"/cb",argv[3],"public","demo");
    CatalogPolicy policy{110,10,7,3,{argv[2]}};
    ca.refresh(origin);
    const auto doc=ca.resolve(origin,policy).manifest;
    const auto blob=doc.files.at(0).blob;
    fs::copy_file(dir+"/manifest",a+"/"+hex(doc.root));
    std::ofstream(b+"/"+hex(blob.root))<<"Kitsunebi v1\n";
    PublicExchange left(ca,policy,a,65536), right(cb,policy,b,65536);
    DeliveryCancel stop;
    stop.cancel();
    const auto carrier=dir+"/exchange.knx";
    try { left.sync(KN_SIDE_A,carrier,&stop);assert(false); }
    catch(const Error& e){assert(e.result.code==KN_CANCELLED && !fs::exists(carrier));}
    assert(left.sync(KN_SIDE_A,carrier).missing==1);
    assert(right.sync(KN_SIDE_B,carrier).sent==13);
    assert(left.sync(KN_SIDE_A,carrier).received==13);
    const auto path=a+"/"+hex(blob.root);
    assert(read_file(path)=="Kitsunebi v1\n");
    fs::remove(path);
    RelaySettings ar{"A",{"B"},dir+"/spoolA",65536,600,3,{blob.root}};
    RelaySettings br{"B",{"A"},dir+"/spoolB",65536,600,3,{}};
    left.request(ar,blob,KN_REQUEST_URGENT);
    auto request=dir+"/request",reply=dir+"/reply";
    assert(left.transfer(ar,KN_RELAY_SEND,"B",request).requests==1);
    right.transfer(br,KN_RELAY_RECEIVE,"A",request);
    assert(right.transfer(br,KN_RELAY_SEND,"A",reply).payload==13);
    assert(left.transfer(ar,KN_RELAY_RECEIVE,"B",reply).payload==13);
    assert(read_file(path)=="Kitsunebi v1\n");
    Assembly from_relay(dir+"/out",blob);
    PortablePlan plan;
    assert(plan.deliver(from_relay,{},&left,&ar).relay_bytes==13);
    from_relay.publish();
    auto first=left.meet(ar,medium);
    assert(first.summary().neighbors==0);
    auto second=right.meet(br,medium);
    assert(second.summary().neighbors==1);
    for(size_t i=0;i<second.summary().outgoing;++i)assert(second.outgoing(i).first=="A");
    kn_delivery_target target{};
    target.scope.bytes[0]=1; target.root=blob.root; target.size=13;
    kn_hash secret{};
    secret.bytes[0]=1;
    auto packed=Assembly::resume(dir+"/out-b",target,dir+"/journal",1,secret,4);
    packed.retain_proofs(0);
    kn_preservation limits{2,65536,65536,65536};
    auto meeting=left.meet(ar,medium,KN_MEET_PRESERVE,&packed,&limits);
    assert(meeting.summary().has_health);
#ifdef KN_RECOVERY
    Exporter exporter(path,1024);
    auto lanes=exporter.write_recovery(dir,Exporter::encoded_bytes(blob.size));
    Volunteer v(blob,lanes,"A","west",1<<20);
    Placement allocation({&v},0,0);
    // The pinned manifest contains the object but not its four freshly created lanes.
    try { left.place(ar,medium,packed,allocation,0,limits);assert(false); }
    catch(const Error& e){assert(e.result.code==KN_STALE);}
    try { left.heal(ar,medium,packed,{},{&packed});assert(false); }
    catch(const Error& e){assert(e.result.code==KN_INVALID);}
    auto healed=left.heal(ar,medium,packed,{dir+"/0.kne1"});
    assert(healed.recovery().missing_bytes==0);
#endif
    auto session=origin.session(blob,0);
    Assembly dest(dir+"/output",blob);
    plan.add(session,KN_ROUTE_HTTP);
    auto skipped=plan.deliver(dest);
    assert(skipped.missing_bytes==13 && !skipped.reads);
    plan.remote_bytes=13; plan.remote_reads=1;
    const auto done=plan.deliver(dest);
    assert(done.http_bytes==13 && done.charged_bytes==13 && done.reads==1 && !done.missing_bytes);
    dest.publish();
    assert(read_file(dir+"/output")=="Kitsunebi v1\n");
}
