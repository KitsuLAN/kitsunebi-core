// SPDX-License-Identifier: AGPL-3.0-or-later
#define KN_CONFIDENTIAL
#include "kitsunebi.h"
#include <assert.h>
#include <string.h>

static uint32_t unlock(void *ctx, uint32_t m, kn_vault_key **key) {
    assert(m == KN_PERSONAL);
    const uint8_t secret[32] = {1};
    assert(!kn_vault_key_from_secret(secret,key).code);
    return *(uint32_t*)ctx;
}
static uint32_t save(void *ctx, uint32_t m, const kn_hash *id, const uint8_t *data, size_t n) {
    assert(ctx && m==1 && id->bytes[0]==3 && data && n==KN_ENVELOPE_SIZE);
    return KN_OK;
}
static uint32_t load(void *ctx, uint32_t m, const kn_hash *id, uint8_t *data, size_t cap, size_t *n) {
    assert(ctx && m==1 && id->bytes[0]==3 && data && cap==KN_ENVELOPE_SIZE);
    *n = cap-1;
    return KN_OK;
}
static uint32_t read_data(void *ctx, uint8_t *data, size_t cap, size_t *n) {
    assert(data && cap);
    *n = cap+1;
    return *(uint32_t*)ctx;
}
static uint32_t reject(void *ctx, const uint8_t *data, size_t n) {
    (void)ctx;
    assert(data && n);
    return KN_CANCELLED;
}
int main(void) {
    uint8_t enc[16], env[KN_ENVELOPE_SIZE];
    const kn_hash id={{3}};
    uint32_t rc=KN_VAULT_DENIED;
    kn_backup b={{&rc,unlock},save,load};
    kn_attachment *a=NULL, *copy=NULL;
    kn_verified_backup *receipt=NULL;
    assert(kn_attachment_seal(NULL,0,enc,15,&a).code==KN_LIMIT && !a);
    assert(!kn_attachment_seal(NULL,0,enc,sizeof enc,&a).code);
    assert(kn_attachment_wrap(a,&b.provider,1,&id,env,sizeof env).code==KN_VAULT_DENIED);
    rc=KN_VAULT_UNAVAILABLE;
    assert(kn_attachment_backup(a,&b,1,&id,&receipt).code==rc && !receipt);
    rc=KN_OK;
    assert(kn_attachment_backup(a,&b,1,&id,&receipt).code==KN_INTEGRITY && !receipt);
    assert(!kn_attachment_wrap(a,&b.provider,1,&id,env,sizeof env).code);
    assert(!kn_attachment_recover(&b.provider,1,&id,env,sizeof env,NULL,&copy).code);
    kn_attachment_free(copy);
    kn_attachment_io io={&rc,read_data,reject,NULL};
    assert(kn_attachment_seal_stream(1,&io,&copy).code==KN_INVALID && !copy);
    assert(kn_attachment_seal_stream(0,&io,&copy).code==KN_CANCELLED && !copy);
    kn_attachment_free(a);
    return 0;
}
