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

static uint32_t write_set(void *ctx, kn_delivery_target t, kn_delivery_piece p,
                          const uint8_t *bytes, size_t n) {
    assert(t.representation == 7 && t.size == 13);
    return write_slice(ctx, p, bytes, n);
}

static int32_t visit(void *ctx, kn_delivery_span group, kn_delivery_piece piece, uint64_t len) {
    assert(group.offset==0 && group.len==13);
    assert((piece.consumer==19 && len==4 && piece.offset==1) ||
           (piece.consumer==10 && len==3 && !piece.offset));
    ++*(int*)ctx;
    return 1;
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
    int visited=0;
    assert(!kn_delivery_window(plan,0,0,1,visit,&visited).code && visited==2);
    assert(kn_delivery_window(plan,0,0,65,visit,&visited).code==KN_INVALID);
    assert(kn_delivery_window(plan,0,2,1,visit,&visited).code==KN_INVALID);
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
    kn_delivery_binding binding = {s, cfg};
    kn_delivery_set_options opts = {21, 21, 0, 10, 0, 0, 0, KN_GOAL_COMPLETE, KN_SET_SERIAL};
    kn_delivery_set_report *set = NULL;
    kn_delivery_set_summary totals;
    assert(kn_delivery_set_preview(plan,q,NULL,1,&opts,&set).code == KN_INVALID && !set);
    binding.config.revision.generation++;
    assert(kn_delivery_set_preview(plan,q,&binding,1,&opts,&set).code == KN_STALE && !set);
    binding.config.revision.generation--;
    opts.buffer = 0;
    assert(kn_delivery_set_preview(plan,q,&binding,1,&opts,&set).code == KN_OK);
    assert(kn_delivery_set_summary_get(set,&totals).code == KN_OK);
    assert(!totals.feasible && !totals.has_minimum && totals.blocked == 1);
    kn_delivery_target blocked;
    assert(kn_delivery_set_blocked_get(set,0,&blocked).code == KN_OK && blocked.size == 13);
    kn_delivery_set_report_free(set);
    opts.buffer = 21;
    opts.network = 20;
    int count = 0;
    assert(kn_delivery_set_execute(plan,q,&binding,1,&opts,tokens,1,write_set,&count,&set).code == KN_LIMIT);
    assert(kn_delivery_set_summary_get(set,&totals).code == KN_OK && totals.has_minimum);
    assert(totals.minimum_network == 21 && !totals.feasible && !count && !totals.steps);
    kn_delivery_set_report_free(set);
    opts.network = 21;
    opts.mode = KN_SET_ADAPTIVE;
    assert(kn_delivery_set_execute(plan,q,&binding,1,&opts,NULL,0,write_set,&count,&set).code == KN_INVALID && !set);
    opts.mode = KN_SET_SERIAL;
    assert(kn_delivery_set_execute(plan,q,&binding,1,&opts,tokens,2,write_set,&count,&set).code == KN_INVALID && !set);
    assert(kn_delivery_set_execute(plan,q,&binding,1,&opts,tokens,1,write_set,&count,&set).code == KN_OK);
    assert(kn_delivery_set_summary_get(set,&totals).code == KN_OK && totals.feasible);
    assert(count == 1 && totals.steps == 1 && totals.charged == 21 && totals.routes == 1);
    kn_delivery_set_route choice;
    assert(kn_delivery_set_route_get(set,0,&choice).code == KN_OK);
    assert(choice.required_network == 21 && choice.quote.transfer == 21);
    kn_delivery_set_step step;
    assert(kn_delivery_set_step_get(set,1,&step).code == KN_INVALID);
    assert(kn_delivery_set_step_get(set,0,&step).code == KN_OK && step.required);
    kn_delivery_report *detail = NULL;
    assert(kn_delivery_set_detail_get(set,0,&detail).code == KN_OK);
    kn_delivery_set_report_free(set);
    kn_delivery_set_report_free(NULL);
    assert(kn_delivery_summary_get(detail,&summary).code == KN_OK && summary.charged == 21);
    kn_delivery_report_free(detail);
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
