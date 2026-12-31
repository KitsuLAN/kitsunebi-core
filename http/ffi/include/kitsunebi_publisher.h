// SPDX-License-Identifier: AGPL-3.0-or-later
/* Included by kitsunebi.h. Offline publisher, UTF-8 paths, immutable inputs.
   All output paths must be new. No destination is replaced on conflict. */
typedef struct kn_update kn_update;
typedef struct {
    kn_blob previous, target;
    size_t runs;
    const uint8_t *data;
    size_t len;
    const kn_extent *ranges;
    size_t count;
} kn_update_view;
typedef struct {
    uint64_t moved_bytes;
    kn_delivery_offer full, aligned, mapped;
} kn_update_analysis;
typedef struct { uint64_t source, target, len; } kn_delta_span;
typedef struct {
    kn_blob blob;
    uint64_t copied, raw, compressed, xor_bytes;
    kn_delivery_offer offer;
} kn_delta_patch;
typedef struct { uint64_t hi, lo; } kn_delivery_value;

kn_result kn_update_build(const char *old_path, const char *new_path, kn_update **out);
kn_result kn_update_from_indexes(const kn_blob *previous, const kn_blob *target,
                                 const char *old_index, const char *new_index, kn_update **out);
kn_result kn_update_decode(const kn_blob *previous, const kn_blob *target,
                           const uint8_t *data, size_t length, kn_update **out);
kn_result kn_update_refine(const kn_update *, const char *old_path, const char *new_path, kn_update **out);
void kn_update_free(kn_update *);
/* Both pointers in the view are borrowed until kn_update_free. Ranges are hints only. */
kn_result kn_update_info(const kn_update *, kn_update_view *out);
/* Reads candidate bytes in target coordinates. Stops on the first short read.
   Only the read callback is used. Verify candidates before consumption. */
kn_result kn_update_read(const kn_update *, kn_scan_reader *, uint64_t offset,
                         uint8_t *dst, size_t length, size_t *actual);
kn_result kn_update_analyze(const kn_update *, const char *old_path, const char *new_path, kn_update_analysis *);
/* Cap computation by the maximum number of 1 MiB requests to price. */
kn_result kn_delivery_full_cost(uint64_t size, uint64_t max_requests, kn_delivery_offer *);
kn_result kn_delivery_score(const kn_delivery_offer *, const kn_delivery_policy *, kn_delivery_value *);
/* Compare full, aligned, mapped and patch.offer via kn_choose_delivery. */
kn_result kn_delta_build(const kn_update *, const char *old_path, const char *new_path,
                         const char *patch_path, kn_delta_patch *out);
kn_result kn_delta_build_with_spans(const kn_blob *previous, const kn_blob *target, const char *old_path, const char *new_path,
                                    const char *patch_path, const kn_delta_span *, size_t count, kn_delta_patch *out);
kn_result kn_delta_replay(const kn_blob *previous, const kn_blob *target, const kn_blob *patch,
                          const char *old_path, const char *patch_path, const char *destination, kn_progress, void *);
kn_result kn_bootstrap_index(const kn_blob *target, const kn_blob *patch,
                             const char *patch_path, const char *index_path);
/* expected identifies the uncompressed record, not the enclosing object. */
kn_result kn_bootstrap_record(const uint8_t *record, size_t length, const kn_blob *expected,
                              uint8_t *dst, size_t capacity);
