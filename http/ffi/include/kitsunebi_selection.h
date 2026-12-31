// SPDX-License-Identifier: AGPL-3.0-or-later
/* Included by kitsunebi.h. The resolved selection owns paths and outlives
   the client. A consumer ID is the file index within this selection. */
typedef struct kn_resolved kn_resolved;
typedef struct { kn_file file; uint32_t required; } kn_resolved_file;
kn_result kn_resolve_set(const kn_client *, const kn_hash *, const char *build,
                         const kn_component *, size_t, kn_resolved **);
void kn_resolved_free(kn_resolved *);
kn_result kn_resolved_count(const kn_resolved *, size_t *);
kn_result kn_resolved_file_get(const kn_resolved *, size_t, kn_resolved_file *);
kn_result kn_resolved_summary(const kn_resolved *, const kn_hash *have, size_t, kn_set_plan *);
/* Allocate count entries. A short buffer returns KN_LIMIT without writes. */
kn_result kn_resolved_requests(const kn_resolved *, kn_delivery_revision, const kn_hash *scope,
                               uint32_t representation, kn_delivery_request *, size_t capacity);
kn_result kn_delivery_revision_get(const kn_delivery_plan *, kn_delivery_revision *);
kn_result kn_delivery_request_count(const kn_delivery_plan *, size_t *);
kn_result kn_delivery_request_get(const kn_delivery_plan *, size_t, kn_delivery_request *);
/* first is relative to run. Visit every consumer slice in up to 64 groups.
   Both offsets are absolute. Return zero to cancel. No payload is read. */
typedef int32_t (*kn_slice_visit)(void *, kn_delivery_span group, kn_delivery_piece, uint64_t len);
kn_result kn_delivery_window(const kn_delivery_plan *, size_t run, uint64_t first,
                             size_t limit, kn_slice_visit, void *);
kn_result kn_delivery_cancelled(const kn_delivery_cancel *, uint32_t *);
typedef struct { uint64_t network, required_network, required_extra; } kn_quote_detail;
kn_result kn_delivery_report_joins(const kn_delivery_report *, uint64_t *);
kn_result kn_delivery_quote_detail(const kn_delivery_report *, size_t, kn_quote_detail *);

/* Pure estimates. Use KN_ORIGIN_CACHE/LOCAL with ranges, KBI1 with frames,
   or KN_ORIGIN_NONE with an install plan plus disk_read and seeks.
   Metadata and metadata_requests are additional future costs. */
typedef struct { kn_delivery_span output, encoded; } kn_delivery_frame;
typedef struct {
    uint32_t origin;
    const kn_delivery_span *ranges;
    size_t count;
    const kn_delivery_frame *frames;
    size_t frame_count;
    uint64_t patch_size;
    const kn_install_plan *install;
    uint64_t disk_read, seeks, metadata, metadata_requests;
} kn_delivery_candidate;
typedef struct {
    kn_delivery_config config; /* input_count must be zero */
    const kn_delivery_candidate *offers;
    size_t count;
} kn_delivery_offline;
kn_result kn_delivery_compare_offline(const kn_delivery_plan *, const kn_delivery_offline *, kn_delivery_report **);
kn_result kn_delivery_optimize_set(const kn_delivery_plan *, const kn_delivery_offline *, size_t,
                                   const kn_delivery_set_options *, kn_delivery_set_report **);

/* Borrow queue and public sessions until executor_free. Only the revision
   and target of each binding are used. Concurrent calls may share reads.
   Join every caller before releasing the executor or its dependencies. */
typedef struct kn_executor kn_executor;
kn_result kn_executor_new(const kn_queue *, kn_delivery_revision, const kn_delivery_binding *, size_t, kn_executor **);
void kn_executor_free(kn_executor *);
kn_result kn_executor_joins(const kn_executor *, uint64_t *);
kn_result kn_executor_execute(const kn_executor *, const kn_delivery_plan *, const kn_delivery_token *, size_t,
                              kn_delivery_set_write, void *, kn_delivery_report **);
