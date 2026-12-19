// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    kn_client *c;
    const char *ns = getenv("KN_NS"), *read = getenv("KN_READ"), *a = getenv("KN_A");
    assert(kn_client_new(getenv("KN_URL"), NULL, &c).code == KN_OK);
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
