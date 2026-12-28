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
    assert(argc==6);
    kitsunebi::Client client(argv[1]);
    const auto a=blob(argv[2],argv[4]), b=blob(argv[3],argv[4]);
    const std::string dir=argv[5];
    auto cat=client.updates(a,b);
    assert(cat.knm1.size && cat.knd1.size);
    client.download_update(a,b,KN_UPDATE_MAP,cat.knm1,dir+"/map");
    client.download_update(a,b,KN_UPDATE_DELTA,cat.knd1,dir+"/patch");
    auto session=client.session(b,0);
    session.apply_delta(a,cat.knd1,dir+"/old",dir+"/patch",dir+"/out");
    std::cout << "KNM1 " << cat.knm1.size << " KND1 " << cat.knd1.size << "\n";
}
