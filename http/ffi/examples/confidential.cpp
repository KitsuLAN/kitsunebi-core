// SPDX-License-Identifier: AGPL-3.0-or-later
// Loopback fixture only. Synthetic keys and single-writer storage, never use in production.
#define KN_CONFIDENTIAL 1
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
using namespace kitsunebi;

struct Fixture : Backup {
    bool corrupt = false;
    VaultKey unlock(uint32_t method) override {
        return VaultKey::from_secret({static_cast<uint8_t>(method)});
    }
    std::string path(uint32_t method, kn_hash id) {
        assert(id.bytes[0] == 2);
        return "backup-" + std::to_string(method);
    }
    void save_new(uint32_t method, kn_hash id, const Envelope& data) override {
        const auto file = path(method, id);
        if (std::ifstream(file)) throw Error({KN_CONFLICT,0,0});
        std::ofstream out(file, std::ios::binary);
        out.exceptions(std::ios::badbit | std::ios::failbit);
        out.write(reinterpret_cast<const char*>(data.data()), data.size());
        out.close();
    }
    Envelope load(uint32_t method, kn_hash id) override {
        Envelope data{};
        std::ifstream in(path(method,id), std::ios::binary);
        in.exceptions(std::ios::badbit | std::ios::failbit);
        in.read(reinterpret_cast<char*>(data.data()), data.size());
        if (corrupt) data.back() ^= 1;
        return data;
    }
};
template<class F> void expect(uint32_t code, F f) {
    try { f(); assert(false); }
    catch (const Error& e) { assert(e.result.code == code); }
}
int main(int argc, char** argv) {
    assert(argc == 3);
    const Client client(argv[2]);
    const kn_hash id{{2}}, other{{4}};
    Fixture store;
    kn_hash root{};
    if (std::string(argv[1]) == "send") {
        VaultKey::generate().for_storage([](const uint8_t* p, size_t n){ assert(p && n==32); });
        size_t left = 16369, written = 0;
        bool flushed = false;
        const auto stream = Attachment::seal_stream(left, [&](uint8_t* p, size_t n){
            n = std::min({n, left, size_t(73)});
            std::fill_n(p,n,57);
            left -= n;
            return n;
        }, [&](const uint8_t*,size_t n){ written += n; }, [&]{ flushed = true; });
        assert(flushed && written == 16401 && stream.info().blob.size == written);
        expect(KN_IO, []{
            Attachment::seal_stream(1, [](uint8_t*,size_t){ return 0; }, [](const uint8_t*,size_t){});
        });
        std::vector<uint8_t> encrypted;
        auto file = Attachment::seal(std::vector<uint8_t>(731,57), encrypted);
        root = file.info().blob.root;
        std::ofstream("root",std::ios::binary).write(reinterpret_cast<const char*>(&root),sizeof root);
        auto env = file.wrap(store, KN_PERSONAL, id);
        assert(Attachment::recover(store, KN_PERSONAL, id, env, &root).info().size == 731);
        expect(KN_INTEGRITY,[&]{ Attachment::recover(store, KN_PERSONAL, other, env); });
        expect(KN_INTEGRITY,[&]{ Attachment::recover(store, KN_PERSONAL, id, env, &other); });
        expect(KN_INTEGRITY,[&]{ Attachment::recover(store, KN_ACCOUNT_SERVER, id, env); });
        store.corrupt = true;
        expect(KN_INTEGRITY,[&]{ file.backup(store, KN_PERSONAL, id); });
        store.corrupt = false;
        expect(KN_CONFLICT,[&]{ file.backup(store, KN_PERSONAL, id); });
        // A failed readback may leave a valid copy. Check it before publishing.
        Attachment::restore(store, KN_PERSONAL, id, &root);
        auto receipt = file.backup(store, KN_ACCOUNT_SERVER, id);
        file.backup(store, KN_EXTERNAL_SERVICE, id);
        assert(std::equal(root.bytes,root.bytes+32,receipt.root().bytes));
        encrypted.back() ^= 1;
        expect(KN_INTEGRITY,[&]{ receipt.upload(client,"closed","synthetic",encrypted); });
        encrypted.back() ^= 1;
        receipt.upload(client,"closed","synthetic",encrypted);
#ifdef KN_VAULT
        auto vault = Vault::connect("local", other, KN_PERSONAL, store);
        const auto sealed = vault.seal(id, {1,2,3});
        assert(vault.restore_attachment(id,sealed.blob.root).info().size == 3);
        vault.confirm(id,sealed.blob.root);
#endif
        return 0;
    }
    std::ifstream in("root",std::ios::binary);
    in.read(reinterpret_cast<char*>(&root),sizeof root);
    assert(in.good());
    Access auth{"test","user","closed","fixture","synthetic"};
    for (auto m : {KN_PERSONAL, KN_ACCOUNT_SERVER, KN_EXTERNAL_SERVICE}) {
        auto reader = Attachment::restore(store,m,id,&root).session(client,auth);
        size_t seen = 0;
        reader.read(7,724,"synthetic",[&](const uint8_t* p,size_t n){
            assert(std::all_of(p,p+n,[](uint8_t x){return x==57;}));
            seen += n;
        });
        assert(seen == 724);
        expect(KN_HTTP,[&]{ reader.read(7,724,"revoked",[](const uint8_t*,size_t){ assert(false); }); });
    }
}
