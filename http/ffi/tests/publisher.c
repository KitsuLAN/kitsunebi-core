// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
int main(void) {
    kn_update *map=NULL, *copy=NULL;
    kn_update_view v;
    assert(kn_update_build(NULL, "b", &map).code==KN_INVALID && !map);
    assert(!kn_update_build("a", "b", &map).code);
    assert(!kn_update_info(map,&v).code);
    assert(v.len==84+24*v.runs && !memcmp(v.data,"KNM1",4));
    assert(kn_update_decode(&v.target,&v.previous,v.data,v.len,&copy).code==KN_STALE && !copy);
    assert(!kn_update_decode(&v.previous,&v.target,v.data,v.len,&copy).code);
    kn_update_free(map);
    assert(!kn_update_info(copy,&v).code);
    kn_update_analysis a;
    assert(!kn_update_analyze(copy,"a","b",&a).code);
    assert(a.full.data_bytes==v.target.size);
    kn_delta_patch patch;
    assert(!kn_delta_build(copy,"a","b","from-c",&patch).code);
    assert(!kn_delta_replay(&v.previous,&v.target,&patch.blob,"a","from-c","c-out",NULL,NULL).code);
    kn_delivery_offer o={0,0,0,UINT64_MAX,0,0};
    kn_delivery_policy p={UINT64_MAX,0,UINT64_MAX,UINT64_MAX};
    kn_delivery_value value;
    assert(!kn_delivery_score(&o,&p,&value).code && value.hi==UINT64_MAX-1 && value.lo==1);
    kn_update_free(copy);
    return 0;
}
