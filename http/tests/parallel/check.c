// SPDX-License-Identifier: AGPL-3.0-or-later
// Compile once as C11 and once as C++17 against the same ABI.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __cplusplus
#include "kitsunebi.hpp"
#else
#include "kitsunebi.h"
#endif

int main(int argc, char **argv) {
    assert(argc == 7);
    kn_blob blob;
    for (size_t i = 0; i < 32; ++i)
        assert(sscanf(argv[1] + 2*i, "%2hhx", &blob.root.bytes[i]) == 1);
    blob.size = strtoull(argv[2], NULL, 10);
#ifdef __cplusplus
    kitsunebi::Client client(argv[4]);
    auto report = client.download_parallel(blob, argv[3], {argv[5], argv[6]});
    assert(report.sources.size() == 3);
#else
    kn_client *client = NULL;
    assert(kn_client_new(argv[4], NULL, &client).code == KN_OK);
    const char *urls[] = {argv[5], argv[6]};
    kn_parallel_report report;
    assert(kn_download_parallel(client, &blob, urls, 2, argv[3], NULL, NULL, &report).code == KN_OK);
    kn_client_free(client);
    assert(report.source_count == 3);
#endif
    uint64_t sum = 0;
    for (size_t i = 0; i < 3; ++i) {
        kn_source_report s = report.sources[i];
        assert(s.failed == (i == 1) && s.requests && s.unique_bytes);
        assert(s.unique_bytes <= s.payload_bytes && s.payload_bytes <= s.body_bytes);
        sum += s.unique_bytes;
    }
    assert(sum == blob.size);
    return 0;
}
