// SPDX-License-Identifier: AGPL-3.0-or-later
// Synthetic credentials for tests only. Never embed production keys or passwords.
#define KN_VAULT
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
using namespace kitsunebi;

template<class T> void save(const char* path, const T& value) {
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(&value), sizeof value);
    assert(out.good());
}
template<class T> T load(const char* path) {
    T value{};
    std::ifstream in(path, std::ios::binary);
    in.read(reinterpret_cast<char*>(&value), sizeof value);
    assert(in.good());
    return value;
}
int main(int argc, char** argv) {
    assert(argc == 3);
    const std::string mode = argv[1];
    const Client client(argv[2]);
    const kn_hash account{{1}}, id{{2}};
    const Vault::Bytes first(20, 'a'), second(22, 'b');
    const Vault::Bytes payload(731, 57);
    const Access auth{"test", "user", "closed", "fixture", "synthetic"};
    if (mode == "send") {
        auto phone = Vault::open("phone", account, KN_PERSONAL, Vault::Secret{3});
        auto backup = Vault::open("service", account, KN_ACCOUNT_SERVER, Vault::Secret{4});
        auto s = phone.seal(id, payload, &backup);
        backup.verify(id, s.blob.root);
        save("root", s.blob.root);
        save("key", phone.protect(first));
        phone.upload(client, id, s, "closed", "synthetic");
        return 0;
    }
    const auto root = load<kn_hash>("root");
    if (mode == "password") {
        auto old = Vault::recover("restored", account, first, load<Vault::Package>("key"));
        old.verify(id, root);
        auto next = old.protect(second);
        auto check = Vault::recover("restored", account, second, next);
        check.verify(id, root);
        save("replacement", next);
        return 0;
    }
    if (mode == "personal") {
        auto pack = load<Vault::Package>("replacement");
        try {
            Vault::recover("restored", account, first, pack);
            return 2;
        } catch (const Error& e) { assert(e.result.code == KN_INTEGRITY); }
        auto restored = Vault::recover("restored", account, second, pack);
        assert(restored.read(client, id, root, auth, 0, payload.size()) == payload);
        return 0;
    }
    assert(mode == "account");
    auto remote = Vault::open("service", account, KN_ACCOUNT_SERVER, Vault::Secret{4});
    auto phone = Vault::open("new-phone", account, KN_PERSONAL, Vault::Secret{5});
    remote.transfer(id, root, phone);
    assert(phone.read(client, id, root, auth, 0, payload.size()) == payload);
}
