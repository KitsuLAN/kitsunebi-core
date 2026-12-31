// SPDX-License-Identifier: AGPL-3.0-or-later
/* Included by kitsunebi.h with KN_SWARM_TCP. Unshared mutable handles.
   Serialize calls per state directory. No callback may unwind across C. */
typedef struct kn_swarm_key kn_swarm_key;
typedef struct kn_gossip kn_gossip;
typedef struct kn_tcp_listener kn_tcp_listener;
typedef struct kn_node kn_node;
enum { KN_RIGHT_STORE=1, KN_RIGHT_RELAY=2, KN_RIGHT_REPAIR=4,
       KN_RIGHT_READ=8, KN_RIGHT_PUBLISH=16, KN_RIGHT_MANAGE=32 };
typedef struct { const char *id; kn_hash public_key; } kn_swarm_peer;
typedef struct { kn_hash public_key; uint32_t rights; } kn_authority;
typedef struct {
    const char *state;
    uint32_t ttl_seconds;
    const kn_swarm_peer *peers;
    size_t peer_count;
    uint32_t restricted;
    const kn_authority *acl;
    size_t acl_count;
} kn_gossip_options;
typedef struct { kn_hash head; uint32_t revision, restricted; } kn_policy_tip;
typedef struct { size_t imported, exported, rejected; uint64_t written_bytes; } kn_gossip_traffic;
typedef struct {
    uint64_t target;
    uint32_t allowed, balancing, has_quorum_status;
    int64_t end;
    size_t required, reports, owned;
} kn_handoff_state;
enum { KN_HANDOFF_CANCEL=0, KN_HANDOFF_ALLOW=1, KN_HANDOFF_RETAIN=2, KN_BALANCE_ALLOW=3 };
/* Explicit opt-in via kn_gossip_options.restricted. */
enum { KN_COMMUNITY_ARCHIVE=2 };
kn_result kn_archive_campaign_new(const kn_campaign_schedule *, const kn_volunteer *const *, size_t,
                                  const kn_volunteer *const *, size_t, kn_campaign **);
kn_result kn_swarm_archive_decision(const kn_bytes *votes, size_t count, uint8_t *dst,
                                     size_t cap, size_t *len, kn_hash *head);
/* KAH1 applies only to offline preservation. The new view shares the catalog
   directory. Release it via kn_catalog_free. No endpoint freshness override. */
typedef struct { kn_hash manifest; uint64_t seq; int64_t until; } kn_preserved_release;
kn_result kn_archive_sign_permit(const kn_swarm_key *, const char *name, uint64_t seq,
    const kn_hash *manifest, int64_t until, uint8_t *dst, size_t cap, size_t *len);
kn_result kn_archive_view(const kn_catalog *, const uint8_t *permit, size_t len, kn_catalog **out);
kn_result kn_archive_preserved_release(const kn_catalog *, const kn_catalog_policy *, kn_preserved_release *out);
/* Import an Ed25519 seed. Caller owns and wipes its original bytes. */
kn_result kn_swarm_key_new(const uint8_t seed[32], kn_swarm_key **);
void kn_swarm_key_free(kn_swarm_key *);
kn_result kn_swarm_public(const kn_swarm_key *, kn_hash *);
kn_result kn_swarm_check_acl(const kn_authority *, size_t, const kn_hash *manager_or_null);
/* Keep campaign alive until gossip_free. Setup and relay are borrowed for this call only. */
kn_result kn_gossip_open(const kn_campaign *, const kn_relay *, const kn_gossip_options *, kn_gossip **);
void kn_gossip_free(kn_gossip *);
kn_result kn_gossip_tip(const kn_gossip *, kn_policy_tip *);
kn_result kn_gossip_require_checkpoint(const kn_gossip *, uint32_t revision, const kn_hash *head);
kn_result kn_gossip_refresh(kn_gossip *);
kn_result kn_gossip_authorize(const kn_gossip *, const kn_relay *, const kn_swarm_key *, uint32_t right);
kn_result kn_gossip_rights(const kn_gossip *, const kn_hash *public_key, uint32_t *mask);
/* Sized outputs accept NULL,0 for sizing. No trailing NUL. The signed update
   is binary. ACL replaces all rights. Optional delta is Rust Membership JSON. */
kn_result kn_gossip_inspect(const kn_gossip *, uint8_t *json, size_t cap, size_t *len);
kn_result kn_swarm_sign_change(const kn_hash *parent, const kn_swarm_key *, const kn_authority *,
    size_t count, const uint8_t *delta, size_t size, uint8_t *dst, size_t cap, size_t *len);
/* Renewal is explicit, offline and bound to the trusted final digest.
   Supply missing records in order with the renewal last. Stop the worker first. */
kn_result kn_swarm_sign_renewal(const kn_hash *parent, const kn_swarm_key *, const kn_authority *,
    size_t count, int64_t opens, int64_t expires, uint8_t *dst, size_t cap, size_t *len, kn_hash *head);
kn_result kn_swarm_sign_archive_renewal(const kn_hash *parent, const kn_swarm_key *, const kn_authority *,
    size_t count, int64_t opens, int64_t expires, uint8_t *dst, size_t cap, size_t *len, kn_hash *head);
kn_result kn_gossip_renew(kn_gossip *, const kn_relay *, const kn_bytes *, size_t count, const kn_hash *head);
kn_result kn_gossip_apply(kn_gossip *, const kn_relay *, const uint8_t *, size_t);
kn_result kn_gossip_announce(const kn_gossip *, const kn_relay *, const kn_keepers *, size_t site,
    const kn_swarm_key *, const kn_delivery_cancel *, uint64_t *sequence);
kn_result kn_gossip_exchange(const kn_gossip *, const kn_relay *, const char *medium,
    const kn_delivery_cancel *, kn_gossip_traffic *);
kn_result kn_gossip_lease(const kn_gossip *, const kn_relay *, const kn_delivery_cancel *, kn_work **);
kn_result kn_gossip_consent(const kn_gossip *, uint32_t op, const kn_hash *head, uint64_t retain);
kn_result kn_gossip_state(const kn_gossip *, int64_t now, kn_handoff_state *);
kn_result kn_gossip_can_leave(const kn_gossip *, const kn_relay *, const kn_keepers *, size_t, uint32_t *);

enum { KN_TCP_TLS=0, KN_TCP_PUBLIC_PLAIN=1 };
typedef struct {
    uint64_t staging_bytes, bytes_per_second;
    uint32_t timeout_ms, interval_ms, active_percent, mode, temporary_helper;
    kn_preservation preservation;
    kn_repair_budget repair;
} kn_tcp_options;
typedef struct {
    uint64_t sent, received, contacts, reports, imported, rebuilt, failures;
    uint64_t policy_sent, policy_received, policy_conflicts, policy_pending;
    uint64_t released_bytes, handoff_bytes, handoff_sent, handoff_batches, packed_bytes;
    uint32_t handoff_blocked, copies_only;
} kn_node_counters;
typedef struct { const char *id, *address; } kn_tcp_endpoint;
typedef char kn_tcp_addr[80];
typedef char kn_peer_id[33];
typedef int32_t (*kn_drive_node)(void *, kn_node *);
typedef int64_t (*kn_node_clock)(void *);
typedef int32_t (*kn_node_observer)(void *, const kn_node_counters *, uint32_t healthy);
/* Node lives only during drive. Use serially on this thread. Never reenter
   the parent gossip. Received policy updates are reloaded before return. */
kn_result kn_gossip_tcp(kn_gossip *, const kn_relay *, const kn_swarm_key *,
    const char *staging, const kn_tcp_options *, kn_drive_node, void *);
kn_result kn_tcp_listen(const char *numeric_socket, kn_tcp_listener **);
void kn_tcp_listener_free(kn_tcp_listener *);
kn_result kn_tcp_address(const kn_tcp_listener *, kn_tcp_addr *);
/* Opt in before run. TLS only, 239.255.x.y:port, approved routes only. */
kn_result kn_node_enable_lan_discovery(kn_node *, const char *group);
kn_result kn_node_set_time(kn_node *, int64_t unix_seconds);
kn_result kn_node_stats(const kn_node *, kn_node_counters *);
kn_result kn_node_peers(const kn_node *, uint8_t *json, size_t cap, size_t *len);
/* Exactly one listener (accept) or endpoint (dial pinned ID). */
kn_result kn_node_exchange(kn_node *, const kn_tcp_listener *, const kn_tcp_endpoint *,
    const kn_delivery_cancel *, kn_peer_id *);
kn_result kn_node_advance(kn_node *, kn_keepers *, size_t, kn_open_slot, void *,
    const kn_delivery_cancel *, uint32_t *healthy);
/* Blocking. Stop token required, thread-safe. NULL clock uses Unix time.
   Observer gets borrowed stats. Zero requests cancellation. */
kn_result kn_node_run(kn_node *, const kn_tcp_listener *, const kn_tcp_endpoint *, size_t,
    kn_keepers *, size_t, kn_open_slot, void *, kn_node_clock, kn_node_observer, void *,
    const kn_delivery_cancel *);
#ifdef KN_VAULT
typedef struct { kn_hash public_key; const kn_vault *vault; } kn_swarm_reader;
kn_result kn_gossip_grant_read(const kn_gossip *, const kn_relay *, const kn_swarm_key *,
    const kn_vault *, const kn_hash *id, const kn_swarm_reader *);
/* Use a fresh ID. On failure discard ciphertext and retire ID. */
kn_result kn_gossip_seal_stream(const kn_gossip *, const kn_relay *, const kn_swarm_key *,
    const kn_vault *, const kn_hash *id, uint64_t size, const kn_attachment_io *,
    const kn_swarm_reader *, size_t count, kn_verified_backup **);
kn_result kn_gossip_seal_readers(const kn_gossip *, const kn_relay *, const kn_swarm_key *,
    const kn_vault *, const kn_hash *id, const uint8_t *plain, size_t n,
    const kn_swarm_reader *, size_t count, uint8_t *dst, size_t cap, kn_blob *);
#endif
