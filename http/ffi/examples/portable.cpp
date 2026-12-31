// SPDX-License-Identifier: AGPL-3.0-or-later
// Supply a trusted, nonempty source and a fresh directory on another medium.
#include <kitsunebi.hpp>
#include <filesystem>
#include <iostream>

int main(int argc,char** argv) {
    if(argc!=4) {
        std::cerr<<"usage: portable SOURCE NEW_MEDIA_DIR DESTINATION\n";
        return 2;
    }
    using namespace kitsunebi;
    try {
        Exporter source(argv[1],64u*1024*1024);
        const auto blob=source.identity();
        if(!blob.size || !std::filesystem::create_directory(argv[2])) return 2;
        const std::string media=argv[2];
        constexpr uint64_t chunk=1024*1024;
        for(uint64_t at=0; at<blob.size;) {
            const auto end=blob.size-at>chunk ? at+chunk : blob.size;
            source.write(media+"/"+std::to_string(at)+".knt",at,end);
            at=end;
        }
        // On a separate receiver obtain blob from a trusted signed manifest.
        Assembly receiver(argv[3],blob);
        const auto state=receiver.scan(media);
        if(state.missing_bytes) {
            std::cerr<<state.missing_bytes<<" bytes still missing\n";
            return 1;
        }
        receiver.publish();
        std::cout<<blob.size<<" bytes verified\n";
    } catch(const std::exception& e) {
        std::cerr<<e.what()<<'\n';
        return 1;
    }
}
