// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <filesystem>

using namespace kitsunebi;
int main(int argc,char** argv) {
    assert(argc==3);
    const std::string dir=argv[1],card=dir+"/card.der",host="test.local";
    try { LanBrowser empty(std::vector<std::string>{});assert(false); }
    catch(const Error& e){assert(e.result.code==KN_INVALID);}
    try { Advertisement bad({"lo0"},host,443,"0.0.0.0");assert(false); }
    catch(const Error& e){assert(e.result.code==KN_INVALID);}
    try { PairedNode::pair(dir,host,8443,card,std::string(64,'0'));assert(false); }
    catch(const Error& e){assert(e.result.code==KN_INTEGRITY);}
    assert(!std::filesystem::exists(dir+"/test.local-8443.der"));
    auto node=PairedNode::pair(dir,host,8443,card,argv[2]);
    assert(node.url()=="https://test.local:8443");
    auto saved=PairedNode::load(dir,host,8443);
    assert(saved.url()==node.url());
    kn_blob blob{};
    blob.size=1;
    try { node.direct_session("127.0.0.1:443",blob);assert(false); }
    catch(const Error& e){assert(e.result.code==KN_INVALID);}
    auto session=saved.direct_session("127.0.0.1:8443",blob);
}
