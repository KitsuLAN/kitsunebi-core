// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <string.h>

static int32_t progress(void *context, uint64_t done, uint64_t total) {
    assert(total == 13 && done <= total);
    *(uint64_t *)context = done;
    return 1;
}

int main(int argc, char **argv) {
    assert(argc == 5 && KN_ABI_VERSION == kn_abi_version());
    kn_client *c = NULL;
    kn_manifest *m = NULL;
    assert(kn_client_new(NULL, NULL, &c).code == KN_INVALID && !c);
    assert(kn_client_new(argv[1], NULL, NULL).code == KN_INVALID);
    assert(kn_client_new(argv[1], NULL, &c).code == KN_OK);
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
    uint64_t done = 0;
    assert(kn_download(c, &f.blob, NULL, argv[4], progress, &done).code == KN_OK);
    assert(done == 13);
    kn_client_free(c);
    kn_client_free(NULL);
    kn_manifest_free(NULL);
}
