// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef KITSUNEBI_HTTP_H
#define KITSUNEBI_HTTP_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#if defined(KN_SWARM_TCP) && !defined(KN_RECOVERY)
#define KN_RECOVERY 1
#endif
#if defined(KN_VAULT) && !defined(KN_CONFIDENTIAL)
#define KN_CONFIDENTIAL 1
#endif
#define KN_ABI_VERSION 1
#define KN_MAX_READ 1048576u
uint32_t kn_abi_version(void);

typedef struct kn_client kn_client;
typedef struct kn_manifest kn_manifest;
enum {
    KN_OK = 0, KN_INVALID = 1, KN_TRANSPORT = 2, KN_HTTP = 3, KN_LIMIT = 4,
    KN_INTEGRITY = 5, KN_NO_RELEASE = 6, KN_WITHDRAWN = 7, KN_STALE = 8,
    KN_CANCELLED = 9, KN_IO = 10, KN_PANIC = 11,
    KN_CONFLICT = 12, KN_OPERATION_REUSED = 13, KN_PUBLIC_NAMESPACE = 14,
    KN_VAULT_UNAVAILABLE = 15, KN_VAULT_DENIED = 16, KN_RANDOM = 17
};
/* http_status for KN_HTTP and 409 errors, sequence for KN_WITHDRAWN and KN_CONFLICT. */
typedef struct { uint32_t code, http_status; uint64_t sequence; } kn_result;
typedef struct { uint8_t bytes[32]; } kn_hash;
typedef struct { kn_hash root; uint64_t size; } kn_blob;
typedef struct { const char *data; size_t len; } kn_text;
/* SDK capabilities describe this library, not the remote node. The
   version string is borrowed until unload and is not NUL-terminated. */
#define KN_API_REVISION 1u
#define KN_FEATURE_HTTP2        (UINT64_C(1) << 0)
#define KN_FEATURE_WSS          (UINT64_C(1) << 1)
#define KN_FEATURE_BITTORRENT   (UINT64_C(1) << 2)
#define KN_FEATURE_RECOVERY     (UINT64_C(1) << 3)
#define KN_FEATURE_LAN_PAIR     (UINT64_C(1) << 4)
#define KN_FEATURE_SWARM_TCP    (UINT64_C(1) << 5)
#define KN_FEATURE_CONFIDENTIAL (UINT64_C(1) << 6)
#define KN_FEATURE_VAULT        (UINT64_C(1) << 7)
#define KN_FEATURE_KEYCHAIN     (UINT64_C(1) << 8)
#define KN_FEATURE_WIDE_CAMPAIGN (UINT64_C(1) << 14)
#define KN_FEATURE_ARCHIVE_PERMIT (UINT64_C(1) << 13)
#define KN_FEATURE_COMMUNITY_ARCHIVE (UINT64_C(1) << 12)
#define KN_FEATURE_RENEWAL      (UINT64_C(1) << 11)
#define KN_FEATURE_LAN_DISCOVERY (UINT64_C(1) << 10)
#define KN_FEATURE_RESILIENT    (UINT64_C(1) << 9)
typedef struct {
    uint32_t abi_version, api_revision;
    uint64_t features;
    kn_text version;
} kn_sdk_info;
kn_result kn_sdk_query(kn_sdk_info *out);

typedef struct {
    kn_text name, version, notes;
    uint64_t sequence; /* zero for a manifest requested by hash */
    size_t files, includes;
    kn_hash root;
} kn_info;
typedef struct { kn_text path; kn_blob blob; } kn_file;
typedef struct { const char *issuer, *owner, *ns, *scope, *passport; } kn_access;
/* Optional callback runs on the calling thread. Return 0 to cancel.
   Never throw or longjmp across this boundary. */
typedef int32_t (*kn_progress)(void *context, uint64_t done, uint64_t total);

/* Synchronous. Input strings are NUL-terminated UTF-8, borrowed for the call.
   Outputs must be writable and must not overlap inputs. Except for batches, on failure handles
   are set to NULL. Release each handle once, after all calls using it return.
   Passing NULL to any free function is allowed. */
/* Specific PEM roots for the HTTPS agent. HTTP/2 trust is configured separately. */
kn_result kn_client_new_with_ca_file(const char *base, const char *ca_file, const char *cache_or_null, kn_client **out);
kn_result kn_client_new(const char *base, const char *cache_or_null, kn_client **out);
#ifdef KN_HTTP2
/* Build the library with --features http2. Optional additional root for GET/KNR1/KNP1. */
kn_result kn_client_with_http2(const kn_client *, const char *ca_pem_or_null, kn_client **out);
/* Responses in negotiated mode, HTTP/1.x then HTTP/2. */
kn_result kn_client_protocol_counts(const kn_client *, uint64_t (*out)[2]);
#endif
/* New client, mandatory HTTP CONNECT or SOCKS5 route, target DNS at proxy.
   Endpoint includes scheme, host and port. Pass both credentials or two NULLs. */
kn_result kn_client_with_proxy(const kn_client *, const char *endpoint, const char *user,
                               const char *password, kn_client **out);
void kn_client_free(kn_client *);
kn_result kn_release(const kn_client *, const char *issuer, const char *ns,
                     const char *name, uint64_t minimum, kn_manifest **out);
kn_result kn_manifest_get(const kn_client *, const kn_hash *, kn_manifest **out);
void kn_manifest_free(kn_manifest *);
/* kn_text views are valid until kn_manifest_free, not NUL-terminated.
   Indices are zero-based. Only use value outputs after KN_OK. */
kn_result kn_manifest_info(const kn_manifest *, kn_info *out);
kn_result kn_manifest_file(const kn_manifest *, size_t index, kn_file *out);
kn_result kn_manifest_include(const kn_manifest *, size_t index, kn_hash *out);

/* NULL access selects public data. Read exactly len bytes (<= KN_MAX_READ).
   The caller owns dst; NULL is valid for len == 0. */
kn_result kn_read(const kn_client *, const kn_blob *, const kn_access *access,
                  uint64_t offset, uint8_t *dst, size_t len);
/* Shared across calling threads. Free only after all calls have returned.
   No borrowed fields retained. Supply a current passport on every private
   read/download, NULL on public calls. Zero disk_bytes disables persistence. */
typedef struct kn_session kn_session;
typedef struct {
    uint64_t read_bytes, published_bytes, response_bytes, data_bytes;
    uint64_t repeated_bytes, hit_groups, queue_ns, active_reads;
} kn_session_report;
/* Shared GET admission. Bind before mirrors or discovery. Client clones keep
   the window alive. Manual permits are for external transports only. */
typedef struct kn_get_window kn_get_window;
typedef struct kn_get_permit kn_get_permit;
kn_result kn_get_window_new(size_t limit, kn_get_window **out);
void kn_get_window_free(kn_get_window *);
kn_result kn_client_with_get_window(const kn_client *, const kn_get_window *, kn_client **out);
kn_result kn_get_window_acquire(const kn_get_window *, uint32_t budget_ms,
                                uint64_t *remaining_ns, kn_get_permit **out);
void kn_get_permit_free(kn_get_permit *); /* release upon response headers */
enum { KN_BLOCK_MIB1=1, KN_BLOCK_MIB4=4 };
kn_result kn_download_streaming(const kn_client *, const kn_blob *, const kn_access *,
                                const char *destination, uint32_t block_mib,
                                kn_progress progress, void *context);

/* One discovery generation. Exact allowed bases, 1..16 entries, 1..120000 ms.
   Provider TTL 0 withdraws only this provider. Cancel wakes waiting callers.
   URL outputs are owned by the caller and NUL terminated. */
typedef struct kn_discovery kn_discovery;
typedef struct kn_catalog kn_catalog;
enum { KN_PROVIDER_CATALOG=0, KN_PROVIDER_LOCAL=1, KN_PROVIDER_APP=2,
       KN_CONTACT_LIMIT=16, KN_CONTACT_BYTES=513, KN_CATALOG_BYTES=16384 };
typedef char kn_contact[KN_CONTACT_BYTES];
typedef struct { size_t count; kn_contact urls[KN_CONTACT_LIMIT]; } kn_contacts;
kn_result kn_discovery_new(const char *const *allowed, size_t count, uint32_t budget_ms,
                            kn_discovery **out);
kn_result kn_discovery_offer(const kn_discovery *, uint32_t provider, const char *base, uint32_t ttl_ms);
kn_result kn_discovery_snapshot(const kn_discovery *, kn_contacts *out);
kn_result kn_discovery_wait_first(const kn_discovery *, kn_contact *out);
kn_result kn_discovery_cancel(const kn_discovery *);
void kn_discovery_free(kn_discovery *);
/* Client binding routes public metadata. Use discovered_session to route public data too. */
kn_result kn_client_with_discovery(const kn_client *, const kn_discovery *, kn_client **out);
kn_result kn_discovered_session(const kn_client *, const kn_discovery *, const kn_blob *,
                                uint64_t disk_bytes, kn_session **out);

#ifdef KN_LAN_PAIR
/* Feature lan-pair. Select 1..16 interfaces. Only advertise a running HTTPS
   listener. Candidates are untrusted. Callback texts expire on return. */
typedef struct kn_lan_advertisement kn_lan_advertisement;
typedef struct kn_lan_browser kn_lan_browser;
typedef struct kn_lan_node kn_lan_node;
typedef struct { const kn_lan_node *node; const char *address; } kn_lan_peer;
typedef int32_t (*kn_lan_visit)(void *, kn_text instance, kn_text url, kn_text address);
kn_result kn_lan_advertise(const char *const *, size_t, const char *host, uint16_t port,
                           const char *bound_ip_or_null, kn_lan_advertisement **);
void kn_lan_advertisement_free(kn_lan_advertisement *);
kn_result kn_lan_browse(const char *const *, size_t, kn_lan_browser **);
kn_result kn_lan_attach(kn_lan_browser *, const kn_discovery *or_null_to_detach);
kn_result kn_lan_poll(kn_lan_browser *, uint32_t wait_ms, uint32_t *changed);
kn_result kn_lan_candidates(const kn_lan_browser *, kn_lan_visit, void *);
void kn_lan_browser_free(kn_lan_browser *);
/* Both NULL loads the existing pin. Otherwise require a DER certificate
   and its independently obtained SHA-256 hex fingerprint. */
kn_result kn_lan_pair(const char *dir, const char *host, uint16_t port, const char *card,
                      const char *fingerprint, kn_lan_node **);
kn_result kn_lan_url(const kn_lan_node *, kn_contact *out);
void kn_lan_node_free(kn_lan_node *);
/* Both browser and instance NULL for an explicitly selected direct address.
   Numeric socket address includes port and IPv6 zone where required. */
kn_result kn_lan_session(const kn_lan_node *, const kn_lan_browser *, const char *instance,
                         const char *address, const kn_blob *, kn_session **);
kn_result kn_lan_download(kn_lan_browser *, const kn_lan_peer *, size_t count, const kn_blob *,
                          const char *destination, kn_progress, void *, size_t *selected_index);
#endif

/* One writer process per private state directory. Local trust policy uses
   Unix seconds. Inspection returns signed contacts, including unapproved ones.
   Discovery and resolution use only approved signed contacts initially. */
typedef struct {
    int64_t now;
    uint64_t max_age, minimum_release, minimum_sources;
    const char *const *allowed;
    size_t count;
} kn_catalog_policy;
typedef struct {
    kn_hash root;
    uint64_t release_seq, sources_seq;
    int64_t issued_at, sources_issued_at;
    kn_contacts contacts;
} kn_catalog_info;
typedef struct {
    kn_client *client;
    kn_manifest *manifest;
    uint64_t sources_seq;
    kn_contact endpoint;
} kn_resolution;
kn_result kn_catalog_new(const char *dir, const char *issuer, const char *ns,
                          const char *name, kn_catalog **out);
void kn_catalog_free(kn_catalog *);
kn_result kn_catalog_refresh(const kn_catalog *, const kn_client *);
kn_result kn_catalog_refresh_sources(const kn_catalog *, const kn_client *);
kn_result kn_catalog_import(const kn_catalog *, const uint8_t *data, size_t len);
/* NULL,0 queries size. On KN_LIMIT the required size is returned, no partial write. */
kn_result kn_catalog_export(const kn_catalog *, uint8_t *dst, size_t capacity, size_t *len);
kn_result kn_catalog_inspect(const kn_catalog *, const kn_catalog_policy *, kn_catalog_info *out);
/* Success transfers both handles to caller. Use kn_client_free and kn_manifest_free. */
kn_result kn_catalog_resolve(const kn_catalog *, const kn_client *, const kn_catalog_policy *,
                             kn_resolution *out);
kn_result kn_discovery_from_catalog(const kn_catalog *, const kn_catalog_policy *,
                                     uint32_t budget_ms, kn_discovery **out);

kn_result kn_session_new(const kn_client *, const kn_blob *, const kn_access *,
                         uint64_t disk_bytes, kn_session **out);
/* Public, offline. Root and size must be pinned independently. Raw outboard
   contains post-order pairs only. NULL outboard path allowed for <=16 KiB.
   For both constructors use NULL,0 to disable the local verified cache. */
enum { KN_SOURCE_DATA=0, KN_SOURCE_OUTBOARD=1 };
/* ctx and read remain borrowed until kn_session_free. Must be thread-safe.
   Write up to capacity bytes, return count (short reads allowed), 0 EOF,
   -1 I/O, -2 cancel. Do not retain dst, reenter the session, throw or longjmp. */
typedef int64_t (*kn_source_read)(void *ctx, uint32_t part, uint64_t offset,
                                  uint8_t *dst, size_t capacity);
#ifdef KN_WSS
/* Lazy, public only. Sessions retain the shared channel after kn_wss_free. */
typedef struct kn_wss kn_wss;
kn_result kn_client_wss(const kn_client *, const char *ca_pem_or_null, kn_wss **out);
kn_result kn_wss_session(const kn_wss *, const kn_blob *, const char *cache, uint64_t bytes, kn_session **out);
void kn_wss_free(kn_wss *);
#endif
kn_result kn_session_from_files(const kn_blob *, const char *data, const char *outboard,
                                const char *cache, uint64_t disk_bytes, kn_session **out);
/* Verified wire format, public objects only. Thread-safe callbacks return
   KN_OK or a KN_* error. Context lives until session_free. Control and
   buffers are borrowed only during the callback. Each successful open
   transfers a stream to be closed exactly once, including on failure. */
typedef struct kn_control kn_control;
kn_result kn_control_check(const kn_control *);
typedef uint32_t (*kn_wire_pull)(void *, uint8_t *, size_t capacity, const kn_control *, size_t *written);
typedef struct {
    void *ctx;
    uint32_t (*open)(void *, kn_blob, uint64_t start, uint64_t end, const kn_control *, void **stream);
    kn_wire_pull read; /* stream, short reads allowed, 0 bytes at EOF */
    void (*close)(void *stream);
    kn_wire_pull outboard; /* optional, ctx, fill the entire buffer */
} kn_range_source;
kn_result kn_session_from_source(const kn_blob *, const kn_range_source *, const char *cache,
                                 uint64_t disk_bytes, kn_session **);
kn_result kn_session_from_reader(const kn_blob *, kn_source_read read, void *ctx,
                                 const char *cache, uint64_t disk_bytes, kn_session **out);

/* Cooperative, external sessions only. Zero timeout disables the per-range deadline. */
kn_result kn_session_cancel_source(const kn_session *);
kn_result kn_session_set_source_timeout(const kn_session *, uint32_t ms);
enum { KN_VERIFIED=0, KN_MISMATCH=1, KN_MISSING=2, KN_UNREADABLE=3, KN_UNCHECKED=4 };
typedef struct { uint64_t offset, len; uint32_t status; } kn_extent;
typedef struct { kn_hash snapshot; uint64_t tree_bytes, read_bytes, buffer_bytes; } kn_scan_options;
typedef struct {
    kn_hash root, snapshot;
    uint64_t size, verified, mismatch, missing, unreadable, unchecked, cached, cache_read_bytes;
    uint64_t data_bytes, proof_bytes, metadata_bytes, temp_bytes, read_bytes, calls;
    uint32_t changed, published;
} kn_scan_report;
/* read returns actual bytes, -1 unreadable, -2 cancel. emit and step return 0 to cancel.
   Callbacks and all buffers borrowed only during kn_scan. Never unwind across C. */
typedef struct {
    void *context;
    int64_t (*read)(void *, uint64_t, uint8_t *, size_t);
    int32_t (*emit)(void *, kn_extent, uint32_t);
    kn_progress step;
} kn_scan_reader;
/* NULL approved and destination select read-only diagnosis. Output must be distinct. */
kn_result kn_scan(const kn_session *, const char *, const kn_extent *, size_t,
                  const kn_scan_options *, kn_scan_reader *, const kn_scan_report *approved,
                  const char *destination, kn_scan_report *out);

/* KNM1 map, at most 98388 bytes. read uses previous-file offsets, emit uses
   target offsets. As in kn_scan, pass both approved and destination or neither. */
kn_result kn_scan_update(const kn_session *, const char *, const kn_blob *previous,
                         const uint8_t *map, size_t map_size, const kn_scan_options *,
                         kn_scan_reader *, const kn_scan_report *approved,
                         const char *destination, kn_scan_report *out);

enum { KN_META_NONE=0, KN_META_FULL=1, KN_META_PAIRS=2 };
typedef struct {
    uint64_t full_bytes, required_bytes, working_bytes, request_bytes, response_bytes, requests, unchecked;
    uint32_t method;
} kn_metadata_cost;
/* Read-only. Cost remains available on KN_LIMIT and proof errors. */
kn_result kn_verify_local(const kn_session *, const char *, const kn_extent *, size_t,
                          const kn_scan_options *, kn_scan_reader *, kn_metadata_cost *, kn_scan_report *);

kn_result kn_prefetch_ranges(const kn_session *, const char *, const kn_extent *, size_t,
                             kn_progress, void *);

#ifdef KN_BITTORRENT
typedef struct {
    uint8_t info_hash[20], peer_id[20];
    uint32_t piece_length, timeout_ms;
    uint64_t tree_bytes, payload_budget;
} kn_peer_options;
typedef struct {
    uint64_t selected_bytes, cached_bytes, accepted_bytes, rejected_bytes,
             payload_bytes, received_bytes, sent_bytes, metadata_bytes,
             metadata_requests, connections, requests, failures,
             handshake_us, first_verified_us;
} kn_peer_report;
/* Public only. Numeric IP:port allowlist (1..8). Supply both namespace
   and grant for tracker filtering, both NULL for independent public peers.
   Report includes partial transfers even on error. */
kn_result kn_prefetch_peers(const kn_session *, const kn_peer_options *, const kn_extent *, size_t,
    const char *const *, size_t, const char *, const char *, kn_progress, void *, kn_peer_report *);
kn_result kn_prefetch_peers_parallel(const kn_session *, const kn_peer_options *, const kn_extent *, size_t,
    const char *const *, size_t, const char *, const char *, size_t, kn_progress, void *, kn_peer_report *);
typedef struct { uint64_t attempts, failures, verified_bytes, elapsed_us; } kn_route_stats;
typedef struct {
    kn_peer_report peer;
    kn_route_stats local, tcp, http;
    uint64_t http_reserved, http_body_bytes, switches, proof_fallbacks;
} kn_adaptive_report;
/* Public HTTP session. Optional local path. Zero addresses disables peers.
   HTTP budget counts requested content, excluding metadata and proofs. */
kn_result kn_prefetch_adaptive(const kn_session *, const kn_peer_options *, const char *, uint64_t,
    const kn_extent *, size_t, const char *const *, size_t, const char *, const char *,
    kn_progress, void *, kn_adaptive_report *);
/* 1..8 concurrent routes. Existing prefetch_adaptive uses one. */
kn_result kn_prefetch_adaptive_parallel(const kn_session *, const kn_peer_options *, const char *, uint64_t,
    const kn_extent *, size_t, const char *const *, size_t, const char *, const char *,
    size_t, kn_progress, void *, kn_adaptive_report *);
typedef struct {
    kn_route_stats local, tcp, http;
    uint64_t reused_estimates, peak_in_flight, joined_reads;
} kn_adaptive_stats_t;
kn_result kn_adaptive_stats(const kn_session *, kn_adaptive_stats_t *);
/* Explicit public BEP 15 announce. Publishes a real listening port.
   Event 0 periodic, 1 completed, 2 started, 3 stopped. Filter peers before use. */
typedef struct {
    uint64_t downloaded, left, uploaded;
    uint32_t key, event;
    uint16_t port;
} kn_udp_announce;
typedef struct {
    uint32_t interval, leechers, seeders, count;
    char peers[32][64];
} kn_udp_reply;
kn_result kn_announce_udp(const kn_session *, const char *, const kn_peer_options *,
                          const kn_udp_announce *, kn_udp_reply *);
#endif

typedef struct kn_queue kn_queue;
typedef struct { uint64_t offset, len, generation; uint32_t priority_class, rank; } kn_job;
typedef struct { uint64_t calls[3], bytes[3], peak_bytes, peak_jobs; } kn_queue_report;
kn_result kn_queue_new(uint64_t parallel, uint64_t bytes, uint64_t background_bytes_per_sec, kn_queue **);
/* Only class 2 adapts. minimum=0 selects fixed admission. */
typedef struct {
    uint64_t minimum, limit, active_background, samples, increases, slowdowns, errors, urgent_cuts;
} kn_queue_adaptive_report;
kn_result kn_queue_new_adaptive(uint64_t parallel, uint64_t bytes, uint64_t background_bytes_per_sec,
                                uint64_t minimum, kn_queue **);
kn_result kn_queue_adaptive_stats(const kn_queue *, kn_queue_adaptive_report *);
/* Rate applies to class 2. Three zeros disable automatic balancing. */
enum { KN_BALANCE_OFF=0, KN_BALANCE_IDLE=1, KN_BALANCE_ACTIVE=2, KN_BALANCE_RAMP=3 };
typedef struct {
    uint64_t phase, bytes_per_second, active_urgent, limited_jobs, limited_bytes;
} kn_queue_balance_report;
kn_result kn_queue_set_balance(const kn_queue *, uint64_t interactive_rate, uint32_t hold_ms, uint32_t ramp_ms);
kn_result kn_queue_balance_stats(const kn_queue *, kn_queue_balance_report *);
/* Optional public performance hints. Restore before use. Zero mask means cold start. */
enum { KN_TUNING_SOURCES=1, KN_TUNING_RANGE=2, KN_TUNING_QUEUE=4 };
kn_result kn_queue_save_tuning(const kn_queue *, const kn_session *, const char *directory, uint32_t *mask);
kn_result kn_queue_restore_tuning(const kn_queue *, const kn_session *, const char *directory,
                                  uint32_t ttl_seconds, uint32_t *mask);
void kn_queue_free(kn_queue *);
/* 0 unpause, 1 pause, 2 freeze writes and drain, 3 resume new generation, 4 cancel */
kn_result kn_queue_control(const kn_queue *, uint32_t op, uint64_t generation);
kn_result kn_queue_stats(const kn_queue *, kn_queue_report *);
/* NULL staging path: dst writable for job.len bytes. Otherwise writes a staging file. */
kn_result kn_queue_run(const kn_queue *, const kn_session *, const char *, kn_job, uint8_t *dst, const char *path);

typedef struct { kn_hash root; uint32_t required; } kn_component;
typedef struct {
    uint64_t bytes, delta, required_bytes, required_delta, objects, missing;
    uint32_t playable, complete;
} kn_set_plan;
kn_result kn_plan_set(const kn_client *, const kn_hash *, const char *build,
                      const kn_component *, size_t, const kn_hash *have, size_t, kn_set_plan *);
kn_result kn_read_item(const kn_session *, const char *, uint64_t offset, size_t len,
                       const kn_hash *expected, uint8_t *dst);

/* Up to 64 ordered seeds. NULL path selects a same-context SDK cache.
   Otherwise map [source,source+len) from a regular file to target. */
typedef struct {
    kn_blob blob;
    uint64_t disk_bytes;
    uint32_t radius;
    const char *path;
    uint64_t source, target, len;
} kn_seed;
kn_result kn_session_from_many(const kn_client *, const kn_blob *, const kn_access *,
    uint64_t disk_bytes, uint64_t tree_bytes, const kn_seed *, size_t count, kn_session **out);

/* Trusted directory, up to 64 candidate files, cumulative local read budget. */
kn_result kn_session_from_directory(const kn_client *, const kn_blob *, const kn_access *,
    uint64_t disk_bytes, uint64_t tree_bytes, const char *path, size_t max_files,
    uint64_t read_bytes, kn_session **out);

/* KRS1. scan_bytes limits the initial local prefix. Subsequent reads verify
   candidates against the pinned target and are separate from that scan. */
typedef struct { uint64_t disk_bytes, tree_bytes, scan_bytes, index_bytes; } kn_shift_options;
typedef struct {
    uint64_t scanned_bytes, candidate_bytes, shifted_bytes, metadata_bytes, requests, index_bytes;
} kn_shift_report;
kn_result kn_session_from_shifted(const kn_client *, const kn_blob *, const kn_access *,
    const char *path, const kn_shift_options *, kn_progress, void *, kn_shift_report *, kn_session **);

/* Complete list of application-owned files for the current cache and access
   context. Empty input clears this context's snapshot. Sessions retain a
   reference to their immutable snapshot after kn_local_index_free. */
typedef struct kn_block_index kn_block_index;
typedef struct { uint64_t index_bytes, scan_bytes; } kn_index_options;
typedef struct {
    uint64_t files, reused_files, scanned_bytes, groups, unique_groups, index_bytes;
} kn_index_report;
kn_result kn_local_index(const kn_client *, const kn_access *, const char *const *paths,
    size_t count, const kn_index_options *, kn_progress, void *, kn_index_report *, kn_block_index **);
void kn_local_index_free(kn_block_index *);
/* index_bytes limits the target KRS1 payload. read_bytes limits all candidate
   probes in this session. Every match must still pass target Bao verification. */
kn_result kn_session_from_index(const kn_client *, const kn_blob *, const kn_access *,
    const kn_block_index *, uint64_t disk_bytes, uint64_t tree_bytes,
    uint64_t index_bytes, uint64_t read_bytes, kn_shift_report *, kn_session **);

typedef struct kn_profile kn_profile;
typedef struct {
    kn_hash root;
    uint64_t size, offset, len, runs, hits, first;
} kn_startup_range;
/* NULL path creates an empty profile. Stop before saving. NULL rows queries count. */
kn_result kn_profile_new(size_t max_groups, const char *path, kn_profile **out);
void kn_profile_free(kn_profile *);
kn_result kn_profile_begin(const kn_profile *);
kn_result kn_profile_dropped(const kn_profile *, uint64_t *dropped);
kn_result kn_profile_end(const kn_profile *, uint64_t *dropped);
kn_result kn_profile_save(const kn_profile *, const char *path);
kn_result kn_profile_plan(const kn_profile *, uint64_t budget, kn_startup_range *rows,
                          size_t capacity, size_t *count);
/* Session shares ownership. Pass NULL to detach. */
kn_result kn_session_track(const kn_session *, const kn_profile *);
kn_result kn_prefetch_profile(const kn_session *, const char *passport, const kn_profile *,
    uint64_t budget, kn_progress, void *, uint64_t *selected);

/* Previous object in the same access context. disk_bytes is its original
   cache budget. radius 0 checks only equal offsets, maximum 8. */
typedef struct {
    kn_blob blob;
    uint64_t disk_bytes, tree_bytes;
    uint32_t radius;
} kn_local_source;
typedef struct {
    uint64_t accepted_bytes, rejected_bytes, moved_bytes, probes;
    uint64_t outboard_bytes, fetch_ns, verify_ns, auth_bytes, required_tree_bytes;
    uint32_t tree_limit, source_unavailable;
} kn_reuse_report;
kn_result kn_session_from(const kn_client *, const kn_blob *, const kn_access *,
                          uint64_t disk_bytes, const kn_local_source *, kn_session **out);
kn_result kn_session_reuse_stats(const kn_session *, kn_reuse_report *out);
void kn_session_free(kn_session *);
kn_result kn_session_read(const kn_session *, const char *passport, uint64_t offset,
                          uint8_t *dst, size_t len);
kn_result kn_session_download(const kn_session *, const char *passport, const char *destination,
                              kn_progress progress, void *context);
/* Session verified GET sizing. Whole 16 KiB groups up to 1 MiB, (0,0) disables. */
typedef struct {
    uint64_t limit_bytes, ahead_limit_bytes, latency_us, bytes_per_second;
    uint64_t samples, increases, decreases, waste_cuts;
} kn_range_report;
kn_result kn_session_set_adaptive_ranges(const kn_session *, uint64_t maximum, uint32_t target_ms);
kn_result kn_session_range_stats(const kn_session *, kn_range_report *);
/* Optional sequential read-ahead. Use (0,0) to disable. The budget counts
   speculative payload requested, including failed requests. Run one step
   on an application worker. A zero result means no work was performed. */
typedef struct {
    uint64_t window_bytes, remaining_bytes, requests, requested_bytes;
    uint64_t verified_bytes, used_bytes, evicted_bytes, resets, errors;
} kn_readahead_report;
kn_result kn_session_set_readahead(const kn_session *, uint64_t max_window, uint64_t budget);
kn_result kn_readahead_stats(const kn_session *, kn_readahead_report *);
kn_result kn_readahead(const kn_session *, const char *passport, uint32_t wait_ms, uint64_t *processed);
kn_result kn_queue_readahead(const kn_queue *, const kn_session *, const char *passport, uint64_t *processed);

kn_result kn_session_pause(const kn_session *, int32_t paused);
kn_result kn_session_stats(const kn_session *, kn_session_report *out);

/* budget is the maximum outboard size in bytes, independent of disk cache.
   A successful call can reject individual groups. Inspect rejected_bytes. */
typedef struct {
    uint64_t outboard_bytes, fetch_ns, verify_ns, accepted_bytes, rejected_bytes;
} kn_import_report;
kn_result kn_session_outboard_len(const kn_session *, uint64_t *out);
kn_result kn_session_prepare_import(const kn_session *, const char *passport,
                                    uint64_t budget, kn_import_report *out);
/* data must stay readable and unchanged for len bytes. Use whole 16 KiB
   groups at the target offset, including the exact short final group. */
kn_result kn_session_import_range(const kn_session *, const char *passport, uint64_t offset,
                                  const uint8_t *data, size_t len, uint64_t budget,
                                  kn_import_report *out);
/* KNU1. A zero size denotes an absent variant, including old nodes. */
typedef struct { kn_blob knm1, knd1; } kn_update_catalog;
enum { KN_UPDATE_MAP = 1, KN_UPDATE_DELTA = 2 };
kn_result kn_updates(const kn_client *, const kn_blob *previous, const kn_blob *target,
                     const kn_access *, kn_update_catalog *out);
kn_result kn_download_update(const kn_client *, const kn_blob *previous, const kn_blob *target,
                             const kn_access *, uint32_t kind, const kn_blob *artifact,
                             const char *destination, kn_progress, void *);

typedef struct {
    uint64_t frames, imported_bytes, fallback_bytes, catalog_bytes;
    uint64_t index_bytes, patch_bytes, metadata_bytes;
} kn_bootstrap_report;
/* Planning may fetch metadata and verify local sources. No content download.
   Provide a profile for warm-up only, or NULL for a complete installation.
   The same session must be supplied at execution. No passport is retained. */
typedef struct kn_install_plan kn_install_plan;
typedef struct {
    uint64_t network_budget, disk_budget, memory_budget, tree_bytes;
    uint64_t bytes_per_second, latency_us, decode_bytes_per_second;
} kn_install_options;
enum { KN_INSTALL_DIRECT=0, KN_INSTALL_INDEXED=1, KN_INSTALL_DELTA=2, KN_INSTALL_MAP=3, KN_INSTALL_BOOTSTRAP=4, KN_INSTALL_CHAIN=5 };
typedef struct {
    uint64_t selected_bytes, local_bytes, metadata_bytes, planning_requests;
    uint64_t transfer_bytes, transfer_requests, frames, temp_bytes, memory_bytes, estimated_us;
    uint32_t strategy, fits;
} kn_install_estimate;
kn_result kn_plan_install(const kn_session *, const char *passport, const kn_install_options *,
    const kn_profile *, uint64_t selected, const kn_blob *previous, const char *source,
    kn_progress, void *, kn_install_plan **out);
/* Optional complete-object planner. At most six pinned intermediate objects
   in release order, excluding both endpoints. Use kn_install_execute/free.
   Full download has no steps. A direct patch has one step. */
#define KN_HAS_INSTALL_CHAIN 1
typedef struct { kn_blob from, to, patch; } kn_chain_step;
kn_result kn_plan_chain(const kn_session *, const char *passport, const kn_install_options *,
    const kn_blob *previous, const char *source, const kn_blob *intermediates, size_t count,
    kn_progress, void *, kn_install_plan **out);
kn_result kn_install_chain_count(const kn_install_plan *, size_t *);
kn_result kn_install_chain_step(const kn_install_plan *, size_t index, kn_chain_step *);
/* Startup only. Payload bytes, excluding proofs. A full publication returns zeros.
   selected_bytes = disk_bytes + memory_only_bytes. fits checks admitted work only. */
typedef struct {
    uint64_t requested_bytes, disk_bytes, memory_only_bytes, deferred_bytes, slot_conflicts;
} kn_install_coverage;
kn_result kn_install_coverage_get(const kn_install_plan *, kn_install_coverage *);
kn_result kn_install_estimate_get(const kn_install_plan *, kn_install_estimate *);
kn_result kn_install_execute(const kn_install_plan *, const kn_session *, const char *passport,
    const char *destination, kn_progress, void *);
void kn_install_plan_free(kn_install_plan *);

/* Warm rounded groups, with ordinary verified fallback for unsupported nodes. */
kn_result kn_prefetch_bootstrap(const kn_session *, const char *passport, uint64_t offset,
    uint64_t length, uint64_t tree_bytes, kn_progress, void *, kn_bootstrap_report *out);

/* NULL previous selects bootstrap (offset=0,length=target size).
   NULL destination probes only. Absent variant returns size zero. */
kn_result kn_stage_variant(const kn_client *, const kn_blob *previous, const kn_blob *target,
    const kn_access *, uint64_t offset, uint64_t length, const char *destination,
    uint64_t max_bytes, kn_progress, void *, kn_blob *out);
kn_result kn_session_apply_bootstrap(const kn_session *, const char *passport,
    const kn_blob *patch, const char *path, const char *destination, kn_progress, void *);
kn_result kn_session_apply_range_patch(const kn_session *, const char *passport,
    uint64_t offset, const uint8_t *source, size_t length, const kn_blob *patch,
    const char *path, uint64_t metadata_budget, kn_import_report *out);

/* KND1. Both files are local. Progress counts patch + source + target.
   The target session checks access before opening either input. */
kn_result kn_session_apply_delta(const kn_session *, const char *passport,
    const kn_blob *previous, const kn_blob *patch, const char *source, const char *delta,
    const char *destination, kn_progress, void *);
typedef struct {
    uint64_t data_bytes, proof_bytes, metadata_bytes, requests, local_bytes, temp_bytes;
} kn_delivery_offer;
typedef struct { uint64_t request_price, read_mib_price, max_data, max_temp; } kn_delivery_policy;
/* First cheapest feasible index. UINT64_MAX disables a cap. No match: KN_LIMIT. */
kn_result kn_choose_delivery(const kn_delivery_offer *, size_t, const kn_delivery_policy *, size_t *out);

kn_result kn_session_repair(const kn_session *, const char *passport, const char *source,
                            const char *destination, uint64_t budget, kn_progress progress,
                            void *context, kn_import_report *out);
#define KN_MAX_SOURCES 8u
/* Public Session verified GETs only. The new client owns its routing history. */
typedef struct {
    uint64_t requests, successes, failures, verified_bytes, header_us, bytes_per_second, active;
} kn_mirror_stats;
typedef struct {
    kn_mirror_stats sources[KN_MAX_SOURCES];
    uint32_t count;
} kn_mirror_report;
kn_result kn_client_with_mirrors(const kn_client *, const char *const *mirrors, size_t count, kn_client **out);
/* New client. Per public Session range, including first GET: 1..16 attempts, 1..120000 ms. */
kn_result kn_client_with_recovery(const kn_client *, uint32_t attempts, uint32_t budget_ms, kn_client **out);
kn_result kn_client_source_stats(const kn_client *, kn_mirror_report *out);
/* Traffic classes, distinct from queue job classes. Foreground includes launch. */
enum { KN_MIRROR_FOREGROUND = 0, KN_MIRROR_BACKGROUND = 1 };
kn_result kn_client_source_stats_for(const kn_client *, uint32_t traffic, kn_mirror_report *out);

typedef struct {
    uint64_t requests, body_bytes, payload_bytes, unique_bytes, shortened;
    uint32_t failed;
} kn_source_report;
typedef struct {
    kn_source_report sources[KN_MAX_SOURCES];
    uint64_t duplicate_bytes;
    uint32_t source_count;
} kn_parallel_report;

/* Public only. Borrow 0..7 mirror base URLs (NULL array allowed for zero).
   Required out is written only on success. Primary first, then mirrors in order.
   No allocations to free. Progress runs on the calling thread. */
kn_result kn_download_parallel(const kn_client *, const kn_blob *, const char *const *mirrors,
                               size_t count, const char *destination, kn_progress progress,
                               void *context, kn_parallel_report *out);

kn_result kn_download(const kn_client *, const kn_blob *, const kn_access *access,
                      const char *destination, kn_progress progress, void *context);

/* Snapshot calls use bearer passports. Branches are NUL-terminated.
   Author is UTF-8 of length author_len. Zero restored_from means absent.
   Pages are caller-owned values, next is empty or zero at the end. */
typedef struct {
    kn_hash manifest;
    uint64_t revision, created_at, restored_from;
    char branch[129], author[128];
    size_t author_len;
} kn_snapshot;
typedef struct { char branch[129]; uint64_t revision; } kn_branch;
typedef struct { kn_branch items[100]; size_t count; char next[129]; } kn_branch_page;
typedef struct { kn_snapshot items[100]; size_t count; uint64_t next; } kn_history_page;
typedef struct { kn_snapshot snapshot; uint32_t replayed; } kn_publication;

/* data must be readable for len bytes. NULL allowed only for zero bytes. */
kn_result kn_upload(const kn_client *, const char *ns, const char *passport,
                    const uint8_t *data, size_t len, kn_hash *out);
kn_result kn_private_manifest(const kn_client *, const char *ns, const char *passport,
                              const kn_hash *root, kn_manifest **out);
kn_result kn_branches(const kn_client *, const char *ns, const char *passport,
                      const char *after_or_null, kn_branch_page *out);
/* Independent, single-owner subscription. No concurrent calls or free during
   poll. Use a short timeout to support cancellation. All inputs are copied.
   KN_HEAD starts at the latest snapshot, 0 requests the entire replay window.
   Poll repeats until ack. For an empty reset acknowledge revision 0. */
typedef struct kn_subscription kn_subscription;
#define KN_HEAD UINT64_MAX
enum { KN_EVENT_TIMEOUT = 0, KN_EVENT_SNAPSHOT = 1, KN_EVENT_RESET = 2 };
typedef struct { kn_snapshot snapshot; uint32_t kind; } kn_event;
kn_result kn_subscribe(const kn_client *, const char *ns, const char *passport,
                       const char *branch, uint64_t after, kn_subscription **out);
kn_result kn_subscription_poll(kn_subscription *, uint32_t timeout_ms, kn_event *out);
kn_result kn_subscription_ack(kn_subscription *, uint64_t revision);
kn_result kn_subscription_cursor(const kn_subscription *, uint64_t *out);
kn_result kn_subscription_renew(kn_subscription *, const char *passport);
void kn_subscription_free(kn_subscription *);

kn_result kn_snapshot_get(const kn_client *, const char *ns, const char *passport,
                          const char *branch, uint64_t revision_or_zero_for_head, kn_snapshot *out);
kn_result kn_history(const kn_client *, const char *ns, const char *passport,
                     const char *branch, uint64_t before_or_zero, kn_history_page *out);
/* Supply (root, 0) or (NULL, positive restore revision).
   KN_CONFLICT reports the current revision in kn_result.sequence. */
kn_result kn_publish(const kn_client *, const char *ns, const char *passport,
                     const char *branch, uint64_t expected, const char *operation,
                     const kn_hash *root, uint64_t restore, kn_publication *out);

/* KNB1. Input arrays are borrowed for the call, NULL only for zero length.
   Each upload buffer must be readable for len bytes. max_bytes is the
   passport budget per request. Output is NULL for zero completed items.
   IMPORTANT: on error *out may still own the completed prefix. Inspect and
   free it even on failure. Item bytes are borrowed until kn_batch_free.
   A 200 download may have zero bytes. 201 is a successful upload. */
typedef struct kn_batch kn_batch;
typedef struct { const uint8_t *data; size_t len; } kn_bytes;
typedef struct { kn_hash hash; uint16_t status; kn_bytes bytes; } kn_batch_item;
kn_result kn_upload_batch(const kn_client *, const char *ns, const char *passport,
                          const kn_bytes *items, size_t count, size_t max_bytes, kn_batch **out);
kn_result kn_download_batch(const kn_client *, const char *ns, const char *passport,
                            const kn_hash *hashes, size_t count, kn_batch **out);
size_t kn_batch_count(const kn_batch *); /* NULL yields 0 */
kn_result kn_batch_get(const kn_batch *, size_t index, kn_batch_item *out);
void kn_batch_free(kn_batch *); /* NULL allowed */

/* KNH1: 1..4096 hashes, out has count bytes (0/1). Both grants required. */
kn_result kn_present_batch(const kn_client *, const char *ns, const char *read_token,
                           const char *write_token, const kn_hash *hashes, size_t count, uint8_t *out);

/* KNF1: UTF-8 paths, serial use. Entry name borrowed until free, no trailing NUL.
   Read requires exactly entry.size bytes (NULL only if zero). A NULL read_token
   disables preflight on import. Upload stores the entire file as one CAS blob. */
typedef struct kn_pack kn_pack;
typedef struct { const char *name; size_t name_len; uint64_t offset; uint32_t size; kn_hash hash; } kn_pack_entry;
typedef struct { uint64_t unique, present, uploaded, uploaded_bytes; } kn_pack_report;
kn_result kn_pack_create(const char *dir, const char *dest, kn_hash *root);
kn_result kn_pack_open(const char *path, const kn_hash *root, kn_pack **out);
void kn_pack_free(kn_pack *);
size_t kn_pack_count(const kn_pack *);
kn_result kn_pack_entry_at(const kn_pack *, size_t index, kn_pack_entry *out);
kn_result kn_pack_read(kn_pack *, size_t index, uint8_t *out, size_t size);
kn_result kn_pack_unpack(kn_pack *, const kn_client *, const char *ns, const char *write_token, kn_hash *out);
kn_result kn_pack_upload(kn_pack *, const kn_client *, const char *ns, const char *write_token, kn_hash *out);
kn_result kn_pack_import(kn_pack *, const kn_client *, const char *ns, const char *read_token,
                         const char *write_token, size_t budget, kn_pack_report *out);

/* Automatic KNB1 upload. Serial calls only. Credentials and data are copied.
   workers 1..16, wait_ms 1..1000. push may block; index is relative to flush.
   KN_LIMIT rejects an item > min(max_bytes,65536) or a 4097th pending item.
   flush returns ordered rows borrowed until the next flush or free (NULL if empty).
   Only result.code == KN_OK AND status == 201 confirms an upload.
   free waits for queued work and discards results. It does not cancel writes. */
typedef struct kn_upload_queue kn_upload_queue;
typedef struct { kn_result result; kn_hash hash; uint16_t status; } kn_upload_row;
kn_result kn_upload_queue_new(const kn_client *, const char *ns, const char *passport,
                              size_t max_bytes, uint32_t wait_ms, size_t workers, kn_upload_queue **out);
kn_result kn_upload_queue_push(kn_upload_queue *, const uint8_t *data, size_t len, size_t *index);
kn_result kn_upload_queue_flush(kn_upload_queue *, const kn_upload_row **rows, size_t *count);
void kn_upload_queue_free(kn_upload_queue *);

/* Optional delivery API. Opaque handles own their output data. All input arrays,
   strings, session, queue, install plans and tokens are borrowed for one call.
   Zero counts allow NULL. Flags must be 0 or 1. Indices start at zero. */
#define KN_DELIVERY_API 1
typedef struct kn_delivery_plan kn_delivery_plan;
typedef struct kn_delivery_report kn_delivery_report;
typedef struct kn_delivery_cancel kn_delivery_cancel;
typedef struct { kn_hash snapshot; uint64_t installation, generation; } kn_delivery_revision;
typedef struct { kn_hash scope, root; uint64_t size; uint32_t representation; } kn_delivery_target;
typedef struct {
    kn_delivery_target target;
    uint64_t offset, len, consumer;
    uint32_t required, rank;
} kn_delivery_request;
typedef struct { kn_delivery_target target; uint64_t offset, len; } kn_delivery_verified;
typedef struct {
    kn_delivery_target target;
    uint64_t offset, len;
    uint32_t required, rank, verified;
} kn_delivery_run;
typedef struct {
    uint64_t unique_payload, local_verified, pending, required_payload, required_pending;
    uint64_t requests, proof, transport_body;
    size_t runs;
} kn_delivery_estimate;
typedef struct { uint64_t offset, len; } kn_delivery_span;
enum { KN_INPUT_CACHE=1, KN_INPUT_LOCAL=2, KN_INPUT_INSTALL=3 };
typedef struct {
    uint32_t kind;
    const kn_delivery_span *ranges;
    size_t count;
    const char *data, *outboard;
    const kn_install_plan *install;
    const char *scratch;
    uint64_t disk_read, seeks;
} kn_delivery_input;
#ifdef KN_BITTORRENT
#define KN_HAS_DELIVERY_PEER 1
typedef struct kn_delivery_peer kn_delivery_peer;
/* One numeric, explicitly approved public peer. May fetch proof metadata.
   Include cost.request_bytes + cost.response_bytes in paid_metadata. */
kn_result kn_delivery_peer_prepare(const kn_session *, kn_delivery_target,
    const kn_peer_options *, const char *address, const kn_extent *, size_t,
    uint64_t bytes_per_second, uint64_t latency_us, kn_metadata_cost *, kn_delivery_peer **);
/* The tagged input borrows the peer handle. Do not construct it manually or
   interpret its opaque data field as text. Retain the handle until return. */
kn_result kn_delivery_peer_input(const kn_delivery_peer *, kn_delivery_input *);
kn_result kn_delivery_peer_report(const kn_delivery_peer *, kn_peer_report *);
void kn_delivery_peer_free(kn_delivery_peer *);
#endif
/* Rates in bytes/s, delays in microseconds, budgets in bytes per target.
   Zero budget forbids spending. Enable knr1 only on a supporting node. */
typedef struct {
    kn_delivery_revision revision;
    kn_delivery_target target;
    uint64_t network_bps, disk_bps, decode_bps, verify_bps, latency_us, seek_us;
    uint64_t network_budget, buffer_budget, temporary_budget, paid_metadata, bridge_budget;
    uint32_t knr1, max_replans;
    const kn_delivery_input *inputs;
    size_t input_count;
} kn_delivery_config;
typedef struct { uint64_t consumer; const kn_delivery_cancel *cancel; } kn_delivery_token;
enum { KN_REASON_EXECUTION=0, KN_REASON_NO_FIT=1, KN_REASON_ONLY=2, KN_REASON_FASTER=3,
       KN_REASON_EARLIER=4, KN_REASON_TRAFFIC=5, KN_REASON_TIE=6 };
/* Preview lists alternatives. Execution lists choices in order, including replans.
   selected is SIZE_MAX for execution or no feasible route. */
typedef struct {
    uint64_t charged, needed, reads;
    uint32_t replans, has_needed, reason;
    size_t selected, quotes, consumers, completed;
} kn_delivery_summary;
enum { KN_ORIGIN_NONE=0, KN_ORIGIN_CACHE=1, KN_ORIGIN_LOCAL=2, KN_ORIGIN_KBI1=3,
       KN_ORIGIN_KND1=4, KN_ORIGIN_KNM1=5, KN_ORIGIN_BOOTSTRAP=6, KN_ORIGIN_PEER=7 };
enum { KN_WIRE_NONE=0, KN_WIRE_VERIFIED=1, KN_WIRE_KNR1=2, KN_WIRE_BRIDGE=3 };
enum { KN_REJECT_NONE=0, KN_REJECT_NETWORK=1, KN_REJECT_BUFFER=2,
       KN_REJECT_TEMPORARY=3, KN_REJECT_WHOLE_FILE=4 };
typedef struct {
    size_t offer; /* index in inputs or SIZE_MAX */
    uint32_t source, transport, rejected;
    uint64_t supplied, extra, batches, total_us, required_us;
    uint64_t transfer, metadata, requests, disk_read, seeks, decode, verify, buffer, temporary;
} kn_delivery_quote;
typedef struct { uint64_t consumer, delivered; kn_result status; } kn_delivery_consumer;
typedef struct { uint64_t consumer, offset; uint32_t required, rank; } kn_delivery_piece;
/* Borrowed verified slice at an absolute offset. Return KN_OK, KN_CANCELLED
   or KN_IO per consumer. Do not reenter the queue or throw across the ABI. */
typedef uint32_t (*kn_delivery_write)(void *, kn_delivery_piece, const uint8_t *, size_t);
kn_result kn_delivery_plan_new(kn_delivery_revision, const kn_delivery_request *, size_t,
                               kn_delivery_revision, const kn_delivery_verified *, size_t,
                               kn_delivery_plan **);
void kn_delivery_plan_free(kn_delivery_plan *);
kn_result kn_delivery_estimate_get(const kn_delivery_plan *, kn_delivery_estimate *);
kn_result kn_delivery_run_get(const kn_delivery_plan *, size_t, kn_delivery_run *);
kn_result kn_delivery_cancel_new(kn_delivery_cancel **);
kn_result kn_delivery_cancel_request(const kn_delivery_cancel *); /* thread-safe, one-shot */
void kn_delivery_cancel_free(kn_delivery_cancel *);
kn_result kn_delivery_compare(const kn_delivery_plan *, const kn_queue *, const kn_session *,
                              const kn_delivery_config *, kn_delivery_report **);
/* Even on failure *out may contain a report. Always free it. Also inspect
   per-consumer status on success. Completed spans do not prove durable writes. */
kn_result kn_delivery_execute(const kn_delivery_plan *, const kn_queue *, const kn_session *,
                              const kn_delivery_config *, const kn_delivery_token *, size_t,
                              kn_delivery_write, void *, kn_delivery_report **out);
void kn_delivery_report_free(kn_delivery_report *);
kn_result kn_delivery_summary_get(const kn_delivery_report *, kn_delivery_summary *);
kn_result kn_delivery_quote_get(const kn_delivery_report *, size_t, kn_delivery_quote *);
kn_result kn_delivery_consumer_get(const kn_delivery_report *, size_t, kn_delivery_consumer *);
kn_result kn_delivery_completed_get(const kn_delivery_report *, size_t, kn_delivery_span *);

/* Multi-target delivery. All bindings and nested inputs are borrowed through
   the synchronous call. Provide one distinct public HTTP session per target. */
#define KN_HAS_DELIVERY_SET 1
#define KN_HAS_DELIVERY_HISTORY 1
typedef struct kn_delivery_history kn_delivery_history;
/* Trusted UTF-8 directory, TTL 1..86400 seconds. Shared until all calls return.
   Explicit atomic save returns the number of unexpired profiles. */
kn_result kn_delivery_history_open(const char *, uint32_t, kn_delivery_history **);
kn_result kn_delivery_history_save(const kn_delivery_history *, size_t *);
void kn_delivery_history_free(kn_delivery_history *);
typedef struct kn_delivery_set_report kn_delivery_set_report;
typedef struct { const kn_session *session; kn_delivery_config config; } kn_delivery_binding;
enum { KN_GOAL_LAUNCH=0, KN_GOAL_COMPLETE=1 };
enum { KN_SET_SERIAL=0, KN_SET_PARALLEL=1, KN_SET_ADAPTIVE=2 };
typedef struct {
    uint64_t network, buffer, temporary;
    size_t max_states, workers, every_steps, max_updates;
    uint32_t goal, mode;
} kn_delivery_set_options;
typedef struct {
    uint64_t paid_metadata, minimum_network, network, required_us, total_us, requests;
    uint64_t planned_buffer, planned_temporary, charged, peak_buffer, peak_temporary;
    size_t states, blocked, routes, steps, peak_active, samples, updates;
    uint32_t has_preview, has_minimum, feasible;
} kn_delivery_set_summary;
typedef struct {
    kn_delivery_target target;
    kn_delivery_quote quote;
    uint64_t required_network, required_extra;
} kn_delivery_set_route;
typedef struct {
    kn_delivery_target target;
    uint64_t reserved, charged;
    uint32_t required;
} kn_delivery_set_step;
typedef struct {
    uint64_t network_bytes, network_ns, opens, open_ns, local_bytes, local_ns;
    uint64_t decoded_bytes, apply_ns;
    uint32_t unsupported_batch;
} kn_delivery_set_sample;
typedef struct {
    size_t after_steps, targets, changed;
    uint64_t before, after;
    uint32_t skipped;
} kn_delivery_set_update;
/* Same return codes as kn_delivery_write. Parallel/adaptive calls are serialized
   on worker threads. Context must be transferable and live until return.
   Never retain the bytes, reenter the queue or unwind across this boundary. */
typedef uint32_t (*kn_delivery_set_write)(void *, kn_delivery_target, kn_delivery_piece,
                                          const uint8_t *, size_t);
/* Preview uses only budgets, max_states and goal. Check feasible on KN_OK. */
kn_result kn_delivery_set_preview(const kn_delivery_plan *, const kn_queue *,
                                  const kn_delivery_binding *, size_t,
                                  const kn_delivery_set_options *, kn_delivery_set_report **);
kn_result kn_delivery_set_preview_with_history(const kn_delivery_history *,
                                  const kn_delivery_plan *, const kn_queue *,
                                  const kn_delivery_binding *, size_t,
                                  const kn_delivery_set_options *, kn_delivery_set_report **);
/* Even on error, free any non-null partial report returned in out. */
kn_result kn_delivery_set_execute(const kn_delivery_plan *, const kn_queue *,
                                  const kn_delivery_binding *, size_t,
                                  const kn_delivery_set_options *, const kn_delivery_token *, size_t,
                                  kn_delivery_set_write, void *, kn_delivery_set_report **out);
kn_result kn_delivery_set_execute_with_history(const kn_delivery_history *,
                                  const kn_delivery_plan *, const kn_queue *,
                                  const kn_delivery_binding *, size_t,
                                  const kn_delivery_set_options *, const kn_delivery_token *, size_t,
                                  kn_delivery_set_write, void *, kn_delivery_set_report **out);
/* Restartable staging of public groups. Private application directory, single
   writer, persistent random secret held separately. No callbacks or passports.
   Resume returns a new owned plan. Stage accepts KN_SET_ADAPTIVE only, history
   and cancellation are optional. Free non-null partial reports on error. */
#define KN_HAS_DELIVERY_JOURNAL 1
typedef struct kn_delivery_journal kn_delivery_journal;
kn_result kn_delivery_journal_open(const char *directory, uint64_t installation,
                                   const kn_hash *secret, kn_delivery_journal **);
/* Compact publication consumes staging by rename on the same filesystem.
   Migrate classic records before resume. Retry migration after interruption. */
#define KN_HAS_COMPACT_JOURNAL 1
kn_result kn_delivery_journal_open_compact(const char *directory, uint64_t installation,
                                           const kn_hash *secret, kn_delivery_journal **);
kn_result kn_delivery_journal_migrate(const kn_delivery_journal *, const kn_queue *,
                                      kn_delivery_revision, kn_delivery_target,
                                      const kn_delivery_cancel *);
/* KNJ1 packed size classes. Capacity counts groups across public targets.
   Staging may evict groups absent from the entire supplied plan. */
#define KN_HAS_PACKED_JOURNAL 1
kn_result kn_delivery_journal_open_packed(const char *directory, uint64_t installation,
    const kn_hash *secret, uint64_t capacity_groups, kn_delivery_journal **);
/* Move verified groups in request from packed to compact. Returns a new
   owned compact plan. Repeat after interruption with the original request. */
#define KN_HAS_JOURNAL_PROMOTE 1
kn_result kn_delivery_journal_promote(const kn_delivery_journal *compact,
    const kn_delivery_journal *packed, const kn_queue *, const kn_delivery_plan *request,
    const kn_delivery_cancel *, kn_delivery_plan **out);
/* KNJ1 compact only, public objects. Repeat planning after each interruption. */
#define KN_HAS_RESUMABLE_CHAIN 1
kn_result kn_plan_chain_resumable(const kn_session *, const kn_delivery_journal *,
    kn_delivery_target, const kn_install_options *, const kn_blob *previous,
    const char *source, const kn_blob *intermediates, size_t count,
    kn_progress, void *, kn_install_plan **out);
void kn_delivery_journal_free(kn_delivery_journal *);
kn_result kn_delivery_journal_resume(const kn_delivery_journal *, const kn_delivery_plan *,
                                     const kn_delivery_cancel *, kn_delivery_plan **);
kn_result kn_delivery_journal_bytes(const kn_delivery_plan *resumed, uint64_t *);
kn_result kn_delivery_journal_stage(const kn_delivery_journal *, uint64_t journal_budget,
                                    const kn_delivery_history *, const kn_delivery_plan *resumed,
                                    const kn_queue *, const kn_delivery_binding *, size_t,
                                    const kn_delivery_set_options *, const kn_delivery_token *, size_t,
                                    kn_delivery_set_report **);
/* One whole group. Aligned offset, exact writable length including a short tail. */
kn_result kn_delivery_journal_read(const kn_delivery_journal *, kn_delivery_target,
                                   uint64_t offset, uint8_t *, size_t);
kn_result kn_delivery_journal_publish(const kn_delivery_journal *, const kn_queue *,
                                      kn_delivery_revision, kn_delivery_target,
                                      const char *destination, const kn_delivery_cancel *);
void kn_delivery_set_report_free(kn_delivery_set_report *);
kn_result kn_delivery_set_summary_get(const kn_delivery_set_report *, kn_delivery_set_summary *);
kn_result kn_delivery_set_blocked_get(const kn_delivery_set_report *, size_t, kn_delivery_target *);
kn_result kn_delivery_set_route_get(const kn_delivery_set_report *, size_t, kn_delivery_set_route *);
kn_result kn_delivery_set_step_get(const kn_delivery_set_report *, size_t, kn_delivery_set_step *);
/* Owned copy of one step. Release separately with kn_delivery_report_free. */
kn_result kn_delivery_set_detail_get(const kn_delivery_set_report *, size_t, kn_delivery_report **);
kn_result kn_delivery_set_sample_get(const kn_delivery_set_report *, size_t, kn_delivery_set_sample *);
kn_result kn_delivery_set_update_get(const kn_delivery_set_report *, size_t, kn_delivery_set_update *);
/* KNT1 public objects only. Each exporter/assembly is exclusive during a call,
   including callbacks. Never reenter or free an active handle. The trusted
   blob is supplied independently. Offsets in bytes, end exclusive. */
typedef struct kn_exporter kn_exporter;
typedef struct kn_assembly kn_assembly;
typedef struct {
    uint64_t media_bytes, session_bytes, missing_bytes, duplicate_bytes, corrupt_groups, skipped_files;
} kn_assembly_stats;
typedef int32_t (*kn_assembly_progress)(void *, kn_assembly_stats);
kn_result kn_exporter_open(const char *file, uint64_t metadata_budget, kn_progress, void *, kn_exporter **);
kn_result kn_exporter_identity(const kn_exporter *, kn_blob *);
kn_result kn_exporter_write(kn_exporter *, const char *path, uint64_t start, uint64_t end,
                            kn_progress, void *, uint64_t *written);
void kn_exporter_free(kn_exporter *);
kn_result kn_assembly_new(const char *dest, const kn_blob *, kn_assembly **);
/* Opens an exclusive packed KNJ1 journal. Capacity is in group slots. */
kn_result kn_assembly_resume(const char *dest, kn_delivery_target, const char *journal,
                             uint64_t installation, const kn_hash *secret, uint64_t capacity,
                             kn_progress, void *, kn_assembly **);
kn_result kn_assembly_checkpoint(const kn_assembly *);
kn_result kn_assembly_report(const kn_assembly *, kn_assembly_stats *);
kn_result kn_assembly_scan(kn_assembly *, const char *dir, kn_assembly_progress, void *, kn_assembly_stats *);
kn_result kn_assembly_fill(kn_assembly *, const kn_session *, kn_assembly_progress, void *, kn_assembly_stats *);
kn_result kn_assembly_retain_proofs(kn_assembly *, uint64_t budget);
kn_result kn_assembly_restore_proofs(kn_assembly *, const kn_session *, uint64_t budget,
                                     kn_progress, void *, kn_import_report *);
/* Missing bytes: KN_STALE, still usable. Once complete, publication consumes
   the working state even on cancellation. Always free the handle afterwards. */
kn_result kn_assembly_publish(kn_assembly *, kn_progress, void *, kn_assembly_stats *);
void kn_assembly_free(kn_assembly *);

#ifdef KN_RECOVERY
/* Build with --features recovery. Lanes 0..3, each a separate public blob. */
typedef struct { kn_blob lanes[4]; } kn_recovery_lanes;
typedef struct { const char *file; const kn_assembly *packed; } kn_recovery_input;
typedef struct {
    uint64_t restored_bytes, restored_groups, missing_bytes, insufficient_stripes, unverified_stripes;
    size_t rejected_files;
    uint64_t rejected_candidates;
} kn_recovery_report;
/* Group numbers, not bytes. metadata is borrowed only during this callback. */
typedef int32_t (*kn_need_fn)(void *, uint64_t stripe, size_t missing_groups,
                               const uint64_t *metadata, size_t count, uint64_t footer_group);
kn_result kn_recovery_encoded_bytes(uint64_t size, uint64_t *out);
kn_result kn_exporter_write_recovery(kn_exporter *, const char *dir, uint64_t budget,
                                     kn_progress, void *, kn_recovery_lanes *);
kn_result kn_assembly_recovery_needs(const kn_assembly *, kn_need_fn, void *);
/* Up to four inputs, each either a file or another live packed assembly. */
kn_result kn_assembly_recover(kn_assembly *, const kn_recovery_input *, size_t count,
                             kn_assembly_progress, void *, kn_recovery_report *);

/* KNE1 placement. Snapshots are untrusted hints bound to a round.
   Keep the same pinned (blob, lanes) for all members. */
typedef struct kn_volunteer kn_volunteer;
typedef struct kn_placement kn_placement;
typedef struct { uint64_t additional_bytes; size_t assignments; } kn_placement_stats;
typedef struct { uint64_t stripe; size_t count; char lost[33][129]; } kn_loss;
typedef struct { char participant[33]; uint64_t storage_bytes, object_bytes[5]; } kn_assignment;
typedef int32_t (*kn_group_fn)(void *, uint64_t group);
kn_result kn_volunteer_new(const kn_blob *, const kn_recovery_lanes *, const char *id,
                           const char *domain, uint64_t capacity, kn_volunteer **);
kn_result kn_volunteer_observe(kn_volunteer *, const kn_assembly *, const kn_delivery_cancel *);
kn_result kn_volunteer_snapshot(const kn_volunteer *, uint64_t round, uint8_t *, size_t capacity, size_t *len);
kn_result kn_volunteer_import(kn_volunteer *, uint64_t round, const uint8_t *, size_t len);
void kn_volunteer_free(kn_volunteer *);
/* Plan copies 1..100 volunteers. Goals are tolerated simultaneous losses. */
kn_result kn_placement_plan(const kn_volunteer *const *, size_t count, uint8_t participants,
                            uint8_t domains, const kn_delivery_cancel *, kn_placement **);
kn_result kn_placement_summary(const kn_placement *, kn_placement_stats *);
/* Legacy queries return KN_LIMIT for more than 33 names. */
typedef struct { uint64_t stripe; size_t count; char lost[100][129]; } kn_loss_wide;
kn_result kn_placement_loss_wide(const kn_placement *, uint32_t projected, uint32_t domains, kn_loss_wide *);
kn_result kn_placement_loss(const kn_placement *, uint32_t projected, uint32_t domains, kn_loss *);
kn_result kn_placement_object(const kn_placement *, size_t index, size_t slot, kn_blob *);
kn_result kn_placement_meets(const kn_placement *, uint32_t projected, uint8_t participants, uint8_t domains, uint32_t *);
kn_result kn_placement_assignment(const kn_placement *, size_t index, kn_assignment *);
/* Slot 0 = original, 1..4 = lanes. Return zero to cancel iteration. */
kn_result kn_placement_groups(const kn_placement *, size_t index, size_t slot, kn_group_fn, void *);
void kn_placement_free(kn_placement *);
#endif

/* Dedicated, redistributable CAS only. Borrow all strings, arrays, catalog
   and policy for the call. Exclusive writer per store/spool/carrier.
   Pass NULL for an optional cancellation token. */
typedef struct {
    const kn_catalog *catalog;
    const kn_catalog_policy *policy;
    const char *objects;
    uint64_t quota;
    const kn_hash *priority;
    size_t priority_count;
} kn_exchange;
typedef struct {
    uint64_t sequence;
    uint32_t withdrawn;
    size_t objects, missing;
    uint64_t received, sent;
    size_t damaged, deferred, oversized;
    uint64_t carrier_bytes;
} kn_exchange_stats;
enum { KN_SIDE_A=0, KN_SIDE_B=1 };
kn_result kn_exchange_sync(const kn_exchange *, uint32_t side, const char *carrier,
                           const kn_delivery_cancel *, kn_exchange_stats *);
typedef struct {
    kn_exchange store;
    const char *id;
    const char *const *peers;
    size_t peer_count;
    const char *spool;
    uint64_t cache_bytes;
    uint32_t lifetime_seconds, hops;
    const kn_hash *wanted;
    size_t wanted_count;
} kn_relay;
typedef struct {
    uint64_t release;
    uint32_t withdrawn;
    size_t requests, forwarded;
    uint64_t payload;
    size_t damaged, skipped;
    uint64_t cache_bytes, file_bytes;
} kn_relay_stats;
enum { KN_REQUEST_CLEAR=0, KN_REQUEST_BACKGROUND=1, KN_REQUEST_URGENT=2 };
enum { KN_RELAY_SEND=0, KN_RELAY_RECEIVE=1 };
kn_result kn_relay_request(const kn_relay *, const kn_blob *, uint32_t priority);
kn_result kn_relay_transfer(const kn_relay *, uint32_t direction, const char *peer,
                            const char *file, const kn_delivery_cancel *, kn_relay_stats *);
typedef struct kn_meeting kn_meeting;
typedef struct { uint32_t replicas; uint64_t storage_bytes, download_bytes, upload_bytes; } kn_preservation;
typedef struct {
    const uint8_t *copies;
    size_t count;
    uint64_t unavailable, under_replicated, missing_copies, storage_bytes;
    uint64_t pending_bytes, requested_bytes, downloaded_bytes, uploaded_bytes;
} kn_group_health;
typedef struct {
    size_t neighbors, imported, ignored;
    uint64_t received;
    size_t outgoing;
    uint32_t has_health;
    kn_group_health health;
} kn_meeting_stats;
enum { KN_MEET_OBJECTS=0, KN_MEET_RECEIVE=1, KN_MEET_SHARE=2, KN_MEET_SWARM=3, KN_MEET_PRESERVE=4 };
/* No assembly for OBJECTS. SHARE, SWARM, PRESERVE require retained proofs.
   Pass preservation limits only for PRESERVE. All views expire at meeting_free. */
kn_result kn_relay_meet(const kn_relay *, const char *dir, uint32_t mode, kn_assembly *,
                        const kn_preservation *, const kn_delivery_cancel *, kn_meeting **);
#ifdef KN_RECOVERY
#include "kitsunebi_upkeep.h"
/* Valid only on the result of kn_relay_heal. */
kn_result kn_meeting_recovery(const kn_meeting *, kn_recovery_report *);
kn_result kn_relay_place(const kn_relay *, const char *dir, kn_assembly *, const kn_placement *,
                         size_t index, const kn_preservation *, const kn_delivery_cancel *, kn_meeting **);
kn_result kn_relay_heal(const kn_relay *, const char *dir, kn_assembly *, const kn_recovery_input *,
                        size_t count, const kn_delivery_cancel *, kn_meeting **);
#endif
kn_result kn_meeting_summary(const kn_meeting *, kn_meeting_stats *);
kn_result kn_meeting_outgoing(const kn_meeting *, size_t index, kn_text *peer, kn_relay_stats *);
void kn_meeting_free(kn_meeting *);

/* Up to 64 media directories and 64 explicitly classified public routes.
   LOCAL must never use a network source. Peer is a kn_delivery_peer pointer
   only for PEER (requires bittorrent), otherwise NULL. */
enum { KN_ROUTE_LOCAL=0, KN_ROUTE_LAN=1, KN_ROUTE_HTTP=2, KN_ROUTE_PEER=3 };
typedef struct { const kn_session *session; uint32_t kind; const void *peer; } kn_portable_route;
typedef struct {
    const char *const *media;
    size_t media_count;
    const kn_portable_route *routes;
    size_t route_count;
    uint32_t urgent;
    uint64_t remote_bytes, remote_reads;
    const kn_relay *relay;
} kn_portable_plan;
typedef struct {
    uint64_t cache_bytes, media_bytes, local_bytes, relay_bytes, lan_bytes, http_bytes, peer_bytes;
    uint64_t charged_bytes, reads, failed_routes;
    kn_result last_error;
    uint64_t missing_bytes;
    uint32_t queued;
} kn_portable_outcome;
/* KN_OK may still mean partial coverage. Inspect missing_bytes and last_error. */
kn_result kn_assembly_deliver(kn_assembly *, const kn_portable_plan *, kn_assembly_progress,
                              void *, kn_portable_outcome *);
#ifdef KN_RECOVERY
/* Public only. Borrow up to four lanes for this call. Destination must not
   alias a lane. Inspect delivery.missing_bytes even on KN_OK. */
typedef struct {
    kn_portable_outcome delivery;
    kn_recovery_report recovery;
} kn_resilient_outcome;
kn_result kn_assembly_deliver_resilient(kn_assembly *, const kn_portable_plan *,
    const kn_recovery_input *, size_t count, kn_assembly_progress, void *, kn_resilient_outcome *);
#endif

#ifdef KN_VAULT
/* Optional --features vault. IDs and account versions are stable nonzero 32-byte
   values. Only use fresh attachment IDs. All byte spans are borrowed, disjoint.
   Store KNV1 and the envelope directory off-device. Never persist raw secrets. */
typedef struct kn_vault kn_vault;
#define KN_VAULT_PACKAGE 84u
kn_result kn_vault_open(const char *dir, const kn_hash *account, uint32_t method,
                        const uint8_t secret[32], kn_vault **out);
#if defined(__APPLE__) && defined(__MACH__)
#include <TargetConditionals.h>
#if TARGET_OS_OSX
kn_result kn_vault_keychain(const char *dir, const kn_hash *account, uint32_t create, kn_vault **out);
#endif
#endif
void kn_vault_free(kn_vault *);
kn_result kn_vault_import(const char *dir, const kn_hash *account, const uint8_t *password,
                          size_t length, const uint8_t package[KN_VAULT_PACKAGE], kn_vault **out);
kn_result kn_vault_export(const kn_vault *, const uint8_t *password, size_t length,
                          uint8_t package[KN_VAULT_PACKAGE]);
/* Allocate n + 16 * max(1, ceil(n/16368)) bytes. Discard output and retire ID on failure. */
kn_result kn_vault_seal(const kn_vault *, const kn_vault *backup_or_null, const kn_hash *id,
                        const uint8_t *plain, size_t n, uint8_t *dst, size_t capacity, kn_blob *out);
kn_result kn_vault_verify(const kn_vault *, const kn_hash *id, const kn_hash *root);
kn_result kn_vault_transfer(const kn_vault *, const kn_vault *to, const kn_hash *id, const kn_hash *root);
kn_result kn_vault_upload(const kn_vault *, const kn_client *, const kn_hash *id, const kn_hash *root,
                          const char *ns, const char *passport, const uint8_t *ciphertext, size_t n);
/* Up to 64 records per call. Private credentials required. */
kn_result kn_vault_read(const kn_vault *, const kn_client *, const kn_hash *id, const kn_hash *root,
                        const kn_access *, uint64_t disk_bytes, uint64_t start, uint8_t *dst, size_t n);
#endif
#include "kitsunebi_selection.h"
#include "kitsunebi_publisher.h"
#ifdef KN_CONFIDENTIAL
#include "kitsunebi_confidential.h"
#endif
#ifdef KN_SWARM_TCP
#include "kitsunebi_swarm.h"
#endif
#ifdef __cplusplus
}
#endif
#endif
