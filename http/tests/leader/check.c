// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    kn_client *c;
    const char *ns = getenv("KN_NS"), *read = getenv("KN_READ"), *a = getenv("KN_A");
    assert(kn_client_new(getenv("KN_URL"), NULL, &c).code == KN_OK);
    kn_batch *batch = NULL;
    kn_bytes data[] = {{(const uint8_t *)"a\0b", 3}, {NULL, 0}};
    assert(kn_upload_batch(c, ns, getenv("KN_UPLOAD"), data, 2, 3, &batch).code == KN_OK);
    assert(kn_batch_count(batch) == 2);
    kn_batch_item item;
    kn_hash hashes[2];
    for (size_t i = 0; i < 2; ++i) {
        assert(kn_batch_get(batch, i, &item).code == KN_OK && item.status == 201);
        hashes[i] = item.hash;
    }
    assert(kn_batch_get(batch, 2, &item).code == KN_INVALID);
    kn_batch_free(batch);
    assert(kn_download_batch(c, ns, read, hashes, 2, &batch).code == KN_OK);
    assert(kn_batch_get(batch, 0, &item).code == KN_OK && item.status == 200);
    assert(item.bytes.len == 3 && memcmp(item.bytes.data, "a\0b", 3) == 0);
    assert(kn_batch_get(batch, 1, &item).code == KN_OK && item.status == 403);
    kn_batch_free(batch);
    data[1] = (kn_bytes){(const uint8_t *)"1234", 4};
    assert(kn_upload_batch(c, ns, getenv("KN_TINY"), data, 2, 4, &batch).http_status == 413);
    assert(kn_batch_count(batch) == 1);
    kn_batch_free(batch);
    assert(kn_download_batch(c, ns, read, NULL, 1, &batch).code == KN_INVALID && !batch);
    kn_batch_free(batch);
    kn_snapshot s;
    assert(kn_snapshot_get(c, ns, read, "main", 1, &s).code == KN_OK);
    assert(s.revision == 1 && s.author_len == strlen("автор"));
    kn_publication p;
    assert(kn_publish(c, ns, a, "main", 0, "init", &s.manifest, 0, &p).code == KN_OK);
    assert(p.replayed && p.snapshot.revision == 1);
    kn_result r = kn_publish(c, ns, a, "main", 0, "new", &s.manifest, 0, &p);
    assert(r.code == KN_CONFLICT && r.sequence == 1 && r.http_status == 409);
    assert(kn_publish(c, ns, a, "main", 1, "init", &s.manifest, 0, &p).code == KN_OPERATION_REUSED);
    assert(kn_publish(c, ns, a, "main", 1, "oops", &s.manifest, 1, &p).code == KN_INVALID);
    kn_history_page page;
    assert(kn_history(c, ns, read, "main", 0, &page).code == KN_OK && page.count == 1);
    kn_client_free(c);
}
