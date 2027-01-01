// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.hpp"
#include <cassert>
#include <fstream>
#include <filesystem>
#include <cstdlib>
#include <type_traits>
using namespace kitsunebi;

int main(int argc, char **argv) {
    static_assert(!std::is_copy_constructible_v<Client>);
    assert(argc == 6);
    try {
        auto invalid = Client::with_ca_file("https://localhost", "");
        (void)invalid;
        assert(false);
    } catch (const Error& e) { assert(e.result.code != KN_OK); }
    Client original(argv[1]);
    Client client(std::move(original));
    if (std::string(argv[3]) == "private") {
        const char* token = std::getenv("KN_TEST_TICKET");
        assert(token);
        auto queue = client.upload_queue("demo", token);
        static_assert(!std::is_copy_constructible_v<UploadQueue>);
        assert(queue.push({'a','b','c'}) == 0);
        auto rows = queue.flush();
        assert(rows.size() == 1 && rows[0].result.code == KN_OK && rows[0].status == 201);
        assert(queue.flush().empty());
        const std::filesystem::path tree(std::getenv("KN_TEST_PACK_TREE"));
        auto dest = tree.string() + ".knf";
        auto root = FilePack::create(tree.string(), dest);
        FilePack pack(dest, root);
        assert(pack.size() == 2 && pack.entry(0).name == "a");
        assert(pack.entry(0).offset == pack.entry(1).offset);
        assert(pack.read(1) == std::vector<uint8_t>({'a','b','c'}));
        try {
            client.unpack(pack, "demo", token);
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_INTEGRITY); }
        auto imported = client.import_pack(pack, "demo", token, 32);
        assert(imported.unique == 1 && imported.uploaded_bytes == 3 && imported.uploaded == 1);
        Access access{argv[2], "1", "pagucha:demo", "demo.txt", token};
        kn_blob blob{};
        blob.size = 13;
        const std::string hex(argv[4]);
        assert(hex.size() == 64);
        for (size_t i = 0; i < 32; ++i)
            blob.root.bytes[i] = static_cast<uint8_t>(std::stoul(hex.substr(2*i, 2), nullptr, 16));
        auto bytes = client.read(blob, 0, 13, &access);
        assert(std::string(bytes.begin(), bytes.end()) == "Kitsunebi v1\n");
        auto session = client.session(blob, 0, &access);
        assert(session.read(0, 13, token) == bytes);
        try {
            session.read(0, 13, "bad");
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_HTTP && e.result.http_status == 401); }
        return 0;
    }
    try {
        auto release = client.release(argv[2], "pagucha:demo", "demo", 1);
        assert(std::string(argv[3]) == "live");
        auto doc = client.manifest(release.root);
        assert(release.sequence == 1 && doc.sequence == 0);
        assert(doc.files.at(0).path == "demo.txt");
        auto blob = doc.files.at(0).blob;
        auto set = client.resolve_set(release.root, doc.version);
        assert(set.size() == 1 && set.file(0).file.path == "demo.txt" && set.file(0).required);
        assert(set.summary().required_delta == 13 && set.summary({blob.root}).complete);
        auto demands = set.delivery_requests({release.root,2,3}, {}, 7);
        assert(demands.size()==1 && demands[0].target.representation==7 && demands[0].consumer==0);
        try { set.delivery_requests({}, {}); assert(false); }
        catch (const Error& e) { assert(e.result.code==KN_STALE); }
        StartupProfile profile(8);
        profile.begin_run();
        assert(profile.dropped()==0 && profile.end_run()==0);
        using Source = Client::Session::RangeSource;
        Source wire;
        std::weak_ptr<int> active;
        bool corrupt = false;
        wire.open = [&](kn_blob id,uint64_t start,uint64_t end,const kn_control* control) {
            assert(id.size==13 && start==0 && end==13);
            Source::check(control);
            auto owned=std::make_shared<int>(0);
            active=owned;
            std::string body(8,'\0');
            body[0]=13;
            body+="Kitsunebi v1\n";
            if (corrupt) body.back()^=1;
            return [body,owned](uint8_t* dst,size_t cap,const kn_control* c) {
                Source::check(c);
                const auto n=std::min({size_t(3),cap,body.size()-*owned});
                std::copy_n(body.data()+*owned,n,dst);
                *owned+=int(n);
                return n;
            };
        };
        auto streamed=Client::Session::from_source(blob,wire);
        auto part=streamed.read(1,4);
        assert(std::string(part.begin(),part.end())=="itsu" && active.expired());
        corrupt=true;
        try { Client::Session::from_source(blob,wire).read(0,13); assert(false); }
        catch (const Error& e) { assert(e.result.code==KN_INTEGRITY && active.expired()); }
        wire.open = [](kn_blob,uint64_t,uint64_t,const kn_control*) {
            return [](uint8_t*,size_t,const kn_control*)->size_t { throw Error({KN_CANCELLED,0,0}); };
        };
        try { Client::Session::from_source(blob,wire).read(0,13); assert(false); }
        catch (const Error& e) { assert(e.result.code==KN_CANCELLED); }
        GetWindow window(1);
        { auto permit=window.acquire(100); assert(permit.remaining_ns>0); }
        auto limited=client.with_get_window(window);
        Discovery discovery({argv[1]},1000);
        assert(discovery.snapshot().empty());
        try { discovery.offer(KN_PROVIDER_APP,argv[5],1000); assert(false); }
        catch(const Error& e){assert(e.result.code==KN_INVALID);}
        discovery.offer(KN_PROVIDER_LOCAL,argv[1],30000);
        discovery.offer(KN_PROVIDER_APP,argv[1],30000);
        discovery.offer(KN_PROVIDER_LOCAL,argv[1],0);
        assert(discovery.snapshot().size()==1 && discovery.wait_first()==argv[1]);
        auto metadata=limited.with_discovery(discovery);
        auto public_session=limited.discovered_session(discovery,blob);
        assert(public_session.read(0,13).size()==13);
        discovery.cancel();
        try {discovery.wait_first(); assert(false);}
        catch(const Error& e){assert(e.result.code==KN_CANCELLED);}
        const std::string issuer=std::getenv("KN_FIXTURE_ISSUER");
        const auto state=std::string(argv[4])+".catalog";
        Catalog catalog(state,issuer,"public","demo");
        catalog.refresh(client);
        catalog.refresh_sources(client);
        auto envelope=catalog.export_contacts();
        Catalog offline(state+"-copy",issuer,"public","demo");
        offline.import_contacts(envelope);
        CatalogPolicy policy{110,10,7,3,{argv[1]}};
        auto info=offline.inspect(policy);
        assert(info.release_seq==7 && info.sources_seq==3 && info.contacts.count==1);
        assert(offline.discover(policy,1000).wait_first()==argv[1]);
        auto resolved=offline.resolve(client,policy);
        assert(resolved.endpoint==argv[1] && resolved.manifest.sequence==7);
        assert(resolved.client.read(resolved.manifest.files.at(0).blob,0,13).size()==13);
        ++policy.now;
        try {offline.inspect(policy);assert(false);}catch(const Error& e){assert(e.result.code==KN_STALE);}
        envelope[0]=0;
        try {offline.import_contacts(envelope);assert(false);}catch(const Error& e){assert(e.result.code==KN_INVALID);}
        auto routed = client.with_proxy(argv[5]);
        try {
            routed.read(blob, 1, 4);
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_TRANSPORT); }
        auto bytes = client.read(blob, 1, 4);
        assert(std::string(bytes.begin(), bytes.end()) == "itsu");
        // The target is the first 12 bytes of the previous 13-byte object.
        const std::string cache = std::string(argv[4]) + ".cache";
        {
            Client seed(argv[1], cache);
            assert(seed.session(blob, 65536).read(1, 4) == bytes);
        }
        kn_blob target{};
        target.size = 12;
        const std::string digest = "5b4d7fc1b2c134bcf25b8b6d108e9a1407d3a9ab7be02b42e628d91dae48aa65";
        for (size_t i = 0; i < 32; ++i)
            target.root.bytes[i] = static_cast<uint8_t>(std::stoul(digest.substr(2*i, 2), nullptr, 16));
        // One-group KNM1 fixture. Real applications use the publisher's map.
        auto update = client.session(target, 0);
        std::vector<uint8_t> hints{'K','N','M','1'};
        auto put = [&](uint64_t n) {
            for (int i = 0; i != 8; ++i) hints.push_back(static_cast<uint8_t>(n >> (8*i)));
        };
        for (auto object : {blob, target}) {
            hints.insert(hints.end(), object.root.bytes, object.root.bytes + 32);
            put(object.size);
        }
        put(1); put(0); put(12);
        Scan input{};
        input.read = [](uint64_t at, uint8_t* buf, size_t n) -> int64_t {
            const std::string source = "Kitsunebi v1\n";
            return source.copy(reinterpret_cast<char*>(buf), n, at);
        };
        kn_scan_options opts{};
        opts.buffer_bytes = 16384;
        opts.read_bytes = target.size;
        // A structurally valid but false hint must not bypass the target hash.
        assert(update.verify_update(blob,hints,opts,input).mismatch == 12);
        hints[84] = 0;
        auto plan = update.verify_update(blob,hints,opts,input);
        assert(plan.verified == 12 && plan.data_bytes == 0);
        const auto dest = std::string(argv[4]) + ".update";
        input.progress = [](uint64_t, uint64_t) { return false; };
        try {
            update.execute_update(blob,hints,opts,input,plan,dest);
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
        input.progress = {};
        assert(update.execute_update(blob,hints,opts,input,plan,dest).published);
        Client reopened(argv[1], cache);
        auto reused = reopened.session_from(target, 65536, {blob, 65536, 0, 0});
        assert(reused.read(1, 4) == bytes);
        assert(reused.reuse_stats().accepted_bytes == 12 && reused.stats().response_bytes == 0);
        auto session = client.session(blob, 0);
        session.pause(true);
        assert(session.read(1, 4) == bytes);
        session.pause(false);
        session.download(argv[4]);
        auto file=Client::Session::from_files(blob,argv[4]);
        assert(file.read(1,4)==bytes);
        auto reader=Client::Session::from_reader(blob,
            [data=std::string("Kitsunebi v1\n")](uint32_t part,uint64_t at,uint8_t* dst,size_t n)->int64_t{
                assert(part==KN_SOURCE_DATA);
                return data.copy(reinterpret_cast<char*>(dst),n,at);
            });
        auto moved=std::move(reader);
        assert(moved.read(1,4)==bytes);
        auto failure=Client::Session::from_reader(blob,
            [](uint32_t,uint64_t,uint8_t*,size_t)->int64_t{throw std::runtime_error("read");});
        try { failure.read(0,1); assert(false); }
        catch(const Error& e){assert(e.result.code==KN_IO);}
        assert(session.stats().hit_groups == 1 && session.stats().published_bytes == 13);
        auto next = client.session(blob, 0);
        assert(next.outboard_len() == 0 && next.prepare_import(0).outboard_bytes == 0);
        auto local = session.read(0, 13);
        assert(next.import_range(0, local.data(), local.size(), 0).accepted_bytes == 13);
        local[3] ^= 1;
        assert(next.import_range(0, local.data(), local.size(), 0).rejected_bytes == 13);
        assert(next.repair(argv[4], argv[4], 0).accepted_bytes == 13);
        assert(next.stats().response_bytes == 0);
        std::ofstream(argv[4]) << "old";
        try {
            client.download(blob, argv[4], [](auto done, auto) { return done == 0; });
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
        struct Stop {};
        try {
            client.download(blob, argv[4], [](auto, auto) -> bool { throw Stop{}; });
            assert(false);
        } catch (const Stop&) {}
        try {
            client.download_parallel(blob, argv[4], {argv[5]}, [](auto n, auto) { return !n; });
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_CANCELLED); }
        try {
            client.download_parallel(blob, argv[4], {}, [](auto, auto) -> bool { throw Stop{}; });
            assert(false);
        } catch (const Stop&) {}
        try {
            limited.download_streaming(blob,argv[4],KN_BLOCK_MIB4,[](auto n,auto) -> bool {
                if(n) throw Stop{};
                return true;
            });
            assert(false);
        } catch(const Stop&) {}
        std::string old;
        std::ifstream(argv[4]) >> old;
        assert(old == "old");
        client.download(blob, argv[4]);
        try {
            client.download(blob, std::string("abc\0xyz", 7));
            assert(false);
        } catch (const Error& e) { assert(e.result.code == KN_INVALID); }
        Client bad(argv[5]);
        auto report = bad.download_parallel(blob, argv[4], {argv[1]});
        assert(report.sources.size() == 2 && !report.duplicate_bytes);
        assert(report.sources[0].failed && !report.sources[1].failed);
        assert(report.sources[1].unique_bytes == 13 && report.sources[1].requests == 1);
        Access invalid{"issuer", "owner", "pagucha:demo", "scope", "bad"};
        try {
            client.read(blob, 0, 4, &invalid);
            assert(false);
        } catch (const Error& e) {
            assert(e.result.code == KN_HTTP && e.result.http_status == 401);
        }
    } catch (const Error& e) {
        assert(std::string(argv[3]) == "withdrawn");
        assert(e.result.code == KN_WITHDRAWN && e.result.sequence == 2);
    }
}
