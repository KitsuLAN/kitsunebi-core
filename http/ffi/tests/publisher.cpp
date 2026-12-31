// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace kitsunebi;
using Bytes = Update::Bytes;
template<class F> void expect(uint32_t code, F fn) {
    try { fn(); assert(false); }
    catch (const Error& e) {
        if (e.result.code != code) std::cerr << "expected " << code << ", got " << e.result.code << '\n';
        assert(e.result.code == code);
    }
}
Bytes load(const char* path) {
    std::ifstream in(path, std::ios::binary);
    assert(in.good());
    return {std::istreambuf_iterator<char>(in), {}};
}
void save(const char* path, const Bytes& data) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(data.data()), data.size());
    assert(out.good());
}
void index(const char* path, kn_blob id) {
    Bytes row(id.root.bytes,id.root.bytes+32);
    for (unsigned i=0;i<8;i++) row.push_back(uint8_t(id.size>>(8*i)));
    save(path,row);
}
int main() {
    auto map = Update::build("a","b").refine("a","b");
    const auto a = map.previous(), b = map.target();
    assert(delivery_full_cost(b.size,3).requests==3);
    expect(KN_LIMIT,[&]{ delivery_full_cost(b.size,2); });
    assert(map.run_count()>0 && !map.ranges().empty());
    auto data = map.encode();
    assert(Update::decode(a,b,data).encode()==data);
    data.pop_back();
    expect(KN_INVALID,[&]{ Update::decode(a,b,data); });
    expect(KN_STALE,[&]{ map.analyze("b","b"); });
    expect(KN_INTEGRITY,[&]{ map.patch("a","a","bad"); });
    assert(!std::filesystem::exists("bad"));
    auto p = Update::patch_with_spans(a,b,"a","b","spans",{{0,16384,a.size}});
    assert(p.copied==a.size && p.offer.temp_bytes==b.size+p.blob.size);
    expect(KN_INVALID,[&]{ Update::patch_with_spans(a,b,"a","b","bad",{{0,0,5},{0,4,8}}); });
    assert(!std::filesystem::exists("bad"));
    auto replay = [&](const char* path, const char* dst, const Progress& cb = {}) {
        Update::replay(a,b,p.blob,"a",path,dst,cb);
    };
    expect(KN_CANCELLED,[&]{ replay("spans","out",[&](uint64_t n,uint64_t total){
        assert(total==a.size+b.size+p.blob.size);
        return n<=a.size+p.blob.size;
    }); });
    assert(!std::filesystem::exists("out"));
    try {
        replay("spans","out",[](uint64_t,uint64_t)->bool{ throw 42; });
        assert(false);
    } catch (int n) { assert(n==42); }
    auto broken = load("spans");
    broken.back() ^= 1;
    save("broken",broken);
    expect(KN_INTEGRITY,[&]{ replay("broken","out"); });
    assert(!std::filesystem::exists("out"));
    save("keep",{9});
    expect(KN_IO,[&]{ replay("spans","keep"); });
    assert(load("keep")==Bytes{9});
    replay("spans","out");
    assert(load("out")==load("b"));

    // One CDC row per small input. Both identities come from the original files.
    auto small = Update::build("short","short");
    auto id = small.target();
    index("idx",id);
    assert(Update::from_indexes(id,id,"idx","idx").encode()==small.encode());
    expect(KN_INVALID,[&]{ Update::from_indexes(id,id,"idx","broken"); });

    // An explicit map with two adjacent 16 KiB regions in reverse order.
    auto swapped = Update::build("left","right");
    auto hints = swapped.encode();
    hints.resize(84);
    for (uint64_t word : {16384,0,16384,0,16384,16384})
        for (unsigned i=0;i<8;i++) hints.push_back(uint8_t(word>>(8*i)));
    auto reverse = Update::decode(swapped.previous(),swapped.target(),hints);
    auto src = load("left");
    Scan input{};
    input.read = [&](uint64_t at,uint8_t* dst,size_t n){
        assert(at+n<=src.size());
        std::copy_n(src.data()+at,n,dst);
        return int64_t(n);
    };
    assert(reverse.read_candidate(0,32768,input)==load("right"));
    assert(reverse.analyze("left","right").moved_bytes==32768);
    input.read = [](uint64_t,uint8_t*,size_t){ return -2; };
    expect(KN_CANCELLED,[&]{ reverse.read_candidate(0,1,input); });
    input.read = [](uint64_t,uint8_t*,size_t n){ return int64_t(n+1); };
    expect(KN_INVALID,[&]{ reverse.read_candidate(0,1,input); });

    auto empty = Update::build("empty","empty");
    assert(empty.ranges().empty());
    auto first = Update::build("empty","short");
    auto patch = first.patch("empty","short","boot");
    Update::bootstrap_index(id,patch.blob,"boot","kbi");
    auto kbi = load("kbi");
    assert(kbi.size()==100 && std::equal(kbi.begin(),kbi.begin()+4,"KBI1"));
    auto raw = load("boot");
    Bytes record(raw.begin()+84,raw.end());
    assert(Update::bootstrap_record(record,id)==load("short"));
    id.root.bytes[0]^=1;
    expect(KN_INTEGRITY,[&]{ Update::bootstrap_record(record,id); });
    patch.blob.root.bytes[0]^=1;
    expect(KN_INTEGRITY,[&]{ Update::bootstrap_index(first.target(),patch.blob,"boot","invalid"); });
    assert(!std::filesystem::exists("invalid"));
}
