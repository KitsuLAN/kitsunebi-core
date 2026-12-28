// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
#include <iostream>

static kn_blob blob(const std::string& hex, const char* size) {
    kn_blob b{};
    b.size = std::stoull(size);
    for (size_t i=0; i<32; ++i)
        b.root.bytes[i] = static_cast<uint8_t>(std::stoul(hex.substr(i*2,2),nullptr,16));
    return b;
}

int main(int argc, char** argv) {
    assert(argc==7);
    kitsunebi::Client client(argv[1]);
    const auto a=blob(argv[2],argv[4]), b=blob(argv[3],argv[4]);
    const std::string dir=argv[5];
    auto cat=client.updates(a,b);
    assert(cat.knm1.size && cat.knd1.size);
    client.download_update(a,b,KN_UPDATE_MAP,cat.knm1,dir+"/map");
    client.download_update(a,b,KN_UPDATE_DELTA,cat.knd1,dir+"/patch");
    auto session=client.session(b,0);
    session.apply_delta(a,cat.knd1,dir+"/old",dir+"/patch",dir+"/out");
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
