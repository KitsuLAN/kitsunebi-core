// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <string.h>

static int64_t source_read(void *ctx,uint32_t part,uint64_t offset,uint8_t *dst,size_t cap) {
    assert(part==KN_SOURCE_DATA && cap && offset<13);
    if(!ctx) return -2;
    dst[0]=((const uint8_t *)ctx)[offset];
    return 1;
}

static int32_t progress(void *context, uint64_t done, uint64_t total) {
    assert(total == 13 && done <= total);
    *(uint64_t *)context = done;
    return 1;
}

static int32_t cancel(void *context, uint64_t done, uint64_t total) {
    progress(context, done, total);
    return done == 0;
}

int main(int argc, char **argv) {
    assert(argc == 6 && KN_ABI_VERSION == kn_abi_version());
    kn_client *c = NULL;
    kn_manifest *m = NULL;
    assert(kn_client_new(NULL, NULL, &c).code == KN_INVALID && !c);
    assert(kn_client_new(argv[1], NULL, NULL).code == KN_INVALID);
    assert(kn_client_new(argv[1], NULL, &c).code == KN_OK);
    kn_client *route = NULL;
    const char *proxy = "socks5://127.0.0.1:1080";
    assert(kn_client_with_proxy(c, proxy, NULL, "p", &route).code == KN_INVALID && !route);
    assert(kn_client_with_proxy(c, proxy, "u", "p", &route).code == KN_OK && route);
    kn_client_free(route);
    kn_result r = kn_release(c, argv[2], "pagucha:demo", "demo", 1, &m);
    if (!strcmp(argv[3], "withdrawn")) {
        assert(r.code == KN_WITHDRAWN && r.sequence == 2 && !m);
        kn_client_free(c);
        return 0;
    }
    assert(r.code == KN_OK && m);
    kn_info info;
    kn_file f;
    kn_hash h;
    assert(kn_manifest_info(m, &info).code == KN_OK);
    assert(info.sequence == 1 && info.files == 1 && info.includes == 0);
    assert(kn_manifest_include(m, 0, &h).code == KN_INVALID);
    assert(kn_manifest_file(m, 1, &f).code == KN_INVALID);
    assert(kn_manifest_file(m, 0, &f).code == KN_OK);
    assert(f.path.len == 8 && !memcmp(f.path.data, "demo.txt", 8));
    kn_manifest_free(m);
    uint8_t bytes[4] = {0};
    assert(kn_read(c, &f.blob, NULL, UINT64_MAX, bytes, 4).code == KN_INVALID);
    assert(kn_read(c, &f.blob, NULL, 0, NULL, 4).code == KN_INVALID);
    assert(kn_read(c, &f.blob, NULL, 0, NULL, 0).code == KN_OK);
    assert(kn_read(c, &f.blob, NULL, 1, bytes, 4).code == KN_OK);
    assert(!memcmp(bytes, "itsu", 4));
    kn_session *offline=NULL;
    char fixture[]="Kitsunebi v1\n";
    assert(kn_session_from_reader(&f.blob,NULL,NULL,NULL,0,&offline).code==KN_INVALID);
    assert(kn_session_from_reader(&f.blob,source_read,NULL,NULL,0,&offline).code==KN_OK);
    assert(kn_session_read(offline,NULL,1,bytes,4).code==KN_CANCELLED);
    kn_session_free(offline);
    assert(kn_session_from_reader(&f.blob,source_read,fixture,NULL,0,&offline).code==KN_OK);
    assert(kn_session_read(offline,NULL,1,bytes,4).code==KN_OK && !memcmp(bytes,"itsu",4));
    kn_session_free(offline);
    uint64_t done = 0;
    assert(kn_download(c, &f.blob, NULL, argv[4], progress, &done).code == KN_OK);
    assert(done == 13);
    kn_parallel_report report = {0};
    const char *urls[] = {argv[1]};
    assert(kn_download_parallel(c, &f.blob, NULL, 1, argv[4], NULL, NULL, &report).code == KN_INVALID);
    assert(kn_download_parallel(c, &f.blob, urls, 8, argv[4], NULL, NULL, &report).code == KN_INVALID);
    assert(kn_download_parallel(c, &f.blob, urls, 1, argv[4], NULL, NULL, &report).code == KN_INVALID);
    assert(kn_download_parallel(c, &f.blob, NULL, 0, argv[4], NULL, NULL, NULL).code == KN_INVALID);
    done = 0;
    assert(kn_download_parallel(c, &f.blob, NULL, 0, argv[4], cancel, &done, &report).code == KN_CANCELLED);
    assert(done == 13 && report.source_count == 0);
    kn_client *bad = NULL;
    assert(kn_client_new(argv[5], NULL, &bad).code == KN_OK);
    done = 0;
    assert(kn_download_parallel(bad, &f.blob, urls, 1, argv[4], progress, &done, &report).code == KN_OK);
    assert(done == 13 && report.source_count == 2 && !report.duplicate_bytes);
    assert(report.sources[0].failed && !report.sources[0].unique_bytes);
    assert(report.sources[1].requests == 1 && report.sources[1].unique_bytes == 13);
    assert(report.sources[1].body_bytes == 21 && report.sources[1].payload_bytes == 13);
    kn_client_free(bad);
    kn_client_free(c);
    kn_client_free(NULL);
    kn_manifest_free(NULL);
}
