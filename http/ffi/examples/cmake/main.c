// SPDX-License-Identifier: AGPL-3.0-or-later
#include <kitsunebi.h>
#include <inttypes.h>
#include <stdio.h>

int main(void) {
    kn_sdk_info sdk;
    if (kn_abi_version() != KN_ABI_VERSION || kn_sdk_query(&sdk).code != KN_OK ||
        sdk.abi_version != KN_ABI_VERSION || sdk.api_revision < KN_API_REVISION)
        return 1;
    printf("Kitsunebi %.*s ABI %u API %u features=0x%" PRIx64 "\n",
           (int)sdk.version.len, sdk.version.data, sdk.abi_version, sdk.api_revision, sdk.features);
    kn_delivery_offer cost;
    if (kn_delivery_full_cost(731, 1, &cost).code != KN_OK || cost.data_bytes != 731)
        return 2;
    if (kn_sdk_query(NULL).code != KN_INVALID) return 3;
    return 0;
}
