// SPDX-License-Identifier: AGPL-3.0-or-later
/* Included by kitsunebi.h under KN_RECOVERY. */
typedef struct kn_keepers kn_keepers;
typedef struct kn_campaign kn_campaign;
typedef struct kn_work kn_work;
typedef struct { char id[33]; uint64_t packed_bytes; uint32_t slot_mask; } kn_keeper_stats;
typedef struct { uint64_t write_bytes, stripes; } kn_repair_budget;
typedef struct {
    uint64_t copied_bytes, rebuilt_bytes, stripes;
    uint32_t budget_limited;
    kn_loss before[2], after[2]; /* participants, domains */
} kn_repair_round;
typedef struct {
    uint64_t copied_bytes, rebuilt_bytes, stripes;
    uint32_t budget_limited;
    kn_loss_wide before[2], after[2]; /* participants, domains */
} kn_repair_round_wide;
typedef struct {
    uint64_t round;
    int64_t opens, closes, expires;
    uint8_t participants, domains;
} kn_campaign_schedule;
typedef struct {
    kn_hash fingerprint;
    int64_t expires;
    uint32_t copies_only;
    char helper[33]; /* empty when no helper is needed */
    size_t absent_count;
    char absent[33][33];
} kn_work_stats;
typedef struct {
    kn_hash fingerprint;
    int64_t expires;
    uint32_t copies_only;
    char helper[33]; /* empty when no helper is needed */
    size_t absent_count;
    char absent[100][33];
} kn_work_stats_wide;
typedef struct { uint64_t pending_inputs, rebuilt_bytes, stripes; uint32_t budget_limited; } kn_rebuild_stats;

/* Transfer a fresh, empty packed assembly with retained proofs, or NULL to
   cancel. The SDK frees the returned handle even on error. The ID is borrowed
   only during the call. Do not reenter any handle involved in the operation. */
typedef kn_assembly *(*kn_open_slot)(void *, kn_text id, size_t slot);
/* Input order defines site indexes. Each keeper owns up to five journals. */
kn_result kn_keepers_new(const kn_volunteer *const *, size_t count, kn_keepers **);
void kn_keepers_free(kn_keepers *);
kn_result kn_keeper_info(const kn_keepers *, size_t site, kn_keeper_stats *);
/* Success consumes the assembly inside the handle. Always free the handle.
   Failure leaves ownership with the caller. */
kn_result kn_keeper_attach(kn_keepers *, size_t site, kn_assembly *, size_t *slot);
kn_result kn_keeper_detach(kn_keepers *, size_t site, size_t slot, kn_assembly **);
kn_result kn_keeper_report(const kn_keepers *, size_t site, size_t slot, kn_assembly_stats *);
kn_result kn_keeper_seed(kn_keepers *, size_t site, size_t slot, const char *path,
                         const kn_delivery_cancel *, uint64_t *imported);
kn_result kn_keepers_maintain(kn_keepers *, uint8_t participants, uint8_t domains,
                              kn_repair_budget, kn_open_slot, void *, const kn_delivery_cancel *,
                              kn_repair_round *);
kn_result kn_keepers_maintain_wide(kn_keepers *, uint8_t participants, uint8_t domains,
                              kn_repair_budget, kn_open_slot, void *, const kn_delivery_cancel *,
                              kn_repair_round_wide *);

/* Campaign copies both lists. Use a fresh shared directory for each round.
   Update policy.now before every call. Times are Unix seconds. */
kn_result kn_campaign_new(const kn_campaign_schedule *, const kn_volunteer *const *, size_t keepers,
                          const kn_volunteer *const *, size_t helpers, kn_campaign **);
void kn_campaign_free(kn_campaign *);
kn_result kn_campaign_announce(const kn_campaign *, const kn_relay *, const char *dir,
                               const kn_keepers *, size_t site, const kn_delivery_cancel *);
kn_result kn_campaign_seal(const kn_campaign *, const kn_relay *, const char *dir,
                           const kn_delivery_cancel *, kn_work **);
void kn_work_free(kn_work *);
/* Use the wide query if more than 33 members are absent. */
kn_result kn_work_info_wide(const kn_work *, kn_work_stats_wide *);
kn_result kn_work_info(const kn_work *, kn_work_stats *);
/* Caller owns the copy. Optional helper is appended last. Risk and storage
   estimates describe the permanent keepers alone. */
kn_result kn_work_placement(const kn_work *, uint32_t include_helper, kn_placement **);
kn_result kn_work_meet(const kn_work *, const kn_relay *, const char *dir, kn_keepers *,
                       size_t site, size_t slot, const kn_preservation *,
                       const kn_delivery_cancel *, kn_meeting **);
kn_result kn_work_rebuild(const kn_work *, const kn_relay *, const char *dir, kn_keepers *,
                          size_t site, kn_repair_budget, kn_open_slot, void *,
                          const kn_delivery_cancel *, kn_rebuild_stats *);
