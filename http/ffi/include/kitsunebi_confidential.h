// SPDX-License-Identifier: AGPL-3.0-or-later
/* Included by kitsunebi.h with KN_CONFIDENTIAL. */
enum { KN_PERSONAL=1, KN_ACCOUNT_SERVER=2, KN_EXTERNAL_SERVICE=3 };
#define KN_ENVELOPE_SIZE 124u
typedef struct kn_vault_key kn_vault_key;
typedef struct kn_attachment kn_attachment;
typedef struct kn_verified_backup kn_verified_backup;
typedef struct kn_reader kn_reader;
typedef struct { kn_blob blob; uint64_t size; } kn_attachment_stats; /* ciphertext, plaintext length */

/* Synchronous callbacks return a KN_* code. Buffers are borrowed for one call.
   unlock transfers a fresh owned key (even if it returns an error). */
typedef uint32_t (*kn_consume_fn)(void*, const uint8_t*, size_t);
typedef struct {
    void *ctx;
    uint32_t (*unlock)(void*, uint32_t method, kn_vault_key**);
} kn_provider;
typedef struct {
    kn_provider provider;
    uint32_t (*save_new)(void*, uint32_t, const kn_hash*, const uint8_t*, size_t);
    uint32_t (*load)(void*, uint32_t, const kn_hash*, uint8_t*, size_t, size_t *actual);
} kn_backup;
typedef struct {
    void *ctx;
    uint32_t (*read)(void*, uint8_t*, size_t capacity, size_t *actual); /* zero bytes at EOF */
    kn_consume_fn write;
    uint32_t (*flush)(void*); /* optional */
} kn_attachment_io;

kn_result kn_vault_key_generate(kn_vault_key**);
kn_result kn_vault_key_from_secret(const uint8_t secret[32], kn_vault_key**);
kn_result kn_vault_key_store(const kn_vault_key*, kn_consume_fn, void*);
void kn_vault_key_free(kn_vault_key*);
kn_result kn_attachment_stored_size(uint64_t size, uint64_t *stored);
/* Input and output must not overlap. Discard partial output on failure. */
kn_result kn_attachment_seal(const uint8_t*, size_t, uint8_t*, size_t, kn_attachment**);
kn_result kn_attachment_seal_stream(uint64_t size, const kn_attachment_io*, kn_attachment**);
kn_result kn_attachment_info(const kn_attachment*, kn_attachment_stats*);
void kn_attachment_free(kn_attachment*);
kn_result kn_attachment_wrap(const kn_attachment*, const kn_provider*, uint32_t, const kn_hash *id,
                             uint8_t*, size_t);
kn_result kn_attachment_recover(const kn_provider*, uint32_t, const kn_hash*, const uint8_t*, size_t,
                                const kn_hash *expected_or_null, kn_attachment**);
kn_result kn_attachment_backup(const kn_attachment*, const kn_backup*, uint32_t, const kn_hash*, kn_verified_backup**);
kn_result kn_attachment_restore(const kn_backup*, uint32_t, const kn_hash*, const kn_hash *expected_or_null, kn_attachment**);
void kn_verified_backup_free(kn_verified_backup*);
kn_result kn_verified_backup_root(const kn_verified_backup*, kn_hash*);
kn_result kn_verified_backup_upload(const kn_verified_backup*, const kn_client*, const char *ns,
                                    const char *passport, const uint8_t*, size_t, kn_hash*);
/* Keep the attachment alive until every reader has been freed. */
kn_result kn_attachment_session(const kn_attachment*, const kn_client*, const kn_access*, uint64_t disk, kn_reader**);
void kn_reader_free(kn_reader*);
kn_result kn_reader_read(const kn_reader*, const char *passport, uint64_t start, size_t length, kn_consume_fn, void*);
#ifdef KN_VAULT
typedef struct { kn_hash id, root; } kn_vault_entry;
kn_result kn_vault_verify_many(const kn_vault *, const kn_vault_entry *, size_t count);
kn_result kn_vault_seal_stream(const kn_vault *, const kn_hash *id, uint64_t size,
                               const kn_attachment_io *, kn_verified_backup **);
kn_result kn_vault_connect(const char *dir, const kn_hash *account, uint32_t, const kn_provider*, kn_vault**);
kn_result kn_vault_restore_attachment(const kn_vault*, const kn_hash *id, const kn_hash *root, kn_attachment**);
kn_result kn_vault_confirm(const kn_vault*, const kn_hash *id, const kn_hash *root, kn_verified_backup**);
#endif
