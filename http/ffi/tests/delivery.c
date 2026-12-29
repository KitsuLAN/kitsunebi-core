// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t write_slice(void *ctx, kn_delivery_piece p, const uint8_t *bytes, size_t n) {
    assert(p.consumer == 19 && p.offset == 1 && n == 4 && p.rank == 3 && p.required == 1);
    assert(memcmp(bytes, "itsu", 4) == 0);
    ++*(int *)ctx;
    return KN_OK;
}

int main(int argc, char **argv) {
    assert(argc == 3 && strlen(argv[2]) == 64);
    kn_delivery_config cfg = {0};
    for (size_t i = 0; i < 32; ++i)
        assert(sscanf(argv[2]+2*i, "%2hhx", &cfg.target.root.bytes[i]) == 1);
    cfg.target.size = 13;
    cfg.target.representation = 7;
    cfg.revision.installation = 84;
    cfg.network_bps = cfg.disk_bps = cfg.decode_bps = cfg.verify_bps = 1000000;
    cfg.network_budget = cfg.buffer_budget = 21;
    kn_delivery_request jobs[] = {{cfg.target, 1, 4, 19, 1, 3}, {cfg.target, 0, 3, 10, 0, 5}};
    kn_delivery_plan *plan = NULL;
    kn_delivery_revision rev = cfg.revision;
    rev.generation = 1;
    assert(kn_delivery_plan_new(cfg.revision,jobs,2,rev,NULL,0,&plan).code == KN_STALE && !plan);
    assert(kn_delivery_plan_new(cfg.revision,NULL,1,cfg.revision,NULL,0,&plan).code == KN_INVALID);
    assert(kn_delivery_plan_new(cfg.revision,jobs,2,cfg.revision,NULL,0,&plan).code == KN_OK);
    memset(jobs, 0, sizeof jobs);
    kn_delivery_estimate estimate;
    assert(kn_delivery_estimate_get(plan,&estimate).code == KN_OK);
    assert(estimate.pending == 13 && estimate.runs == 1 && estimate.transport_body == 21);
    kn_delivery_run row;
    assert(kn_delivery_run_get(plan,1,&row).code == KN_INVALID);
    assert(kn_delivery_run_get(plan,0,&row).code == KN_OK && row.target.representation == 7);
    kn_client *c = NULL;
    kn_session *s = NULL;
    kn_queue *q = NULL;
    kn_blob blob = {cfg.target.root,13};
    assert(kn_client_new(argv[1],NULL,&c).code == KN_OK);
    assert(kn_session_new(c,&blob,NULL,0,&s).code == KN_OK);
    assert(kn_queue_new(1,21,0,&q).code == KN_OK);
    kn_delivery_report *r = NULL;
    assert(kn_delivery_compare(plan,q,s,&cfg,&r).code == KN_OK);
    kn_delivery_summary summary;
    assert(kn_delivery_summary_get(r,&summary).code == KN_OK);
    assert(summary.selected == 0 && summary.quotes == 1 && summary.reason == KN_REASON_ONLY);
    kn_delivery_quote quote;
    assert(kn_delivery_quote_get(r,0,&quote).code == KN_OK && quote.transfer == 21);
    assert(quote.offer == SIZE_MAX && quote.transport == KN_WIRE_VERIFIED);
    kn_delivery_report_free(r);
    kn_delivery_cancel *token = NULL;
    assert(kn_delivery_cancel_new(&token).code == KN_OK);
    assert(kn_delivery_cancel_request(token).code == KN_OK);
    kn_delivery_token tokens[] = {{10,token},{10,token}};
    int writes = 0;
    assert(kn_delivery_execute(plan,q,s,&cfg,tokens,2,write_slice,&writes,&r).code == KN_INVALID && !r);
    assert(kn_delivery_execute(plan,q,s,&cfg,tokens,1,write_slice,&writes,&r).code == KN_OK);
    kn_delivery_cancel_free(token);
    kn_delivery_plan_free(plan);
    kn_session_free(s);
    kn_queue_free(q);
    kn_client_free(c);
    assert(writes == 1 && kn_delivery_summary_get(r,&summary).code == KN_OK);
    assert(summary.consumers == 2 && summary.charged == 21 && summary.completed == 1);
    kn_delivery_consumer outcome;
    assert(kn_delivery_consumer_get(r,0,&outcome).code == KN_OK && outcome.status.code == KN_CANCELLED);
    assert(kn_delivery_consumer_get(r,1,&outcome).code == KN_OK && outcome.delivered == 4);
    kn_delivery_span range;
    assert(kn_delivery_completed_get(r,0,&range).code == KN_OK && range.offset == 0 && range.len == 13);
    kn_delivery_report_free(r);
    kn_delivery_report_free(NULL);
    kn_delivery_plan_free(NULL);
    kn_delivery_cancel_free(NULL);
}
