// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <string.h>

int main(int argc, char **argv) {
    assert(argc==3);
    kn_blob blob={0};
    blob.size=13;
    uint64_t bytes=0;
    assert(kn_recovery_encoded_bytes(blob.size,&bytes).code==KN_OK);
    kn_recovery_lanes lanes={0};
    for(size_t i=0;i<4;i++) {
        lanes.lanes[i].size=bytes/4;
        lanes.lanes[i].root.bytes[0]=(uint8_t)(i+1);
    }
    kn_volunteer *v=NULL;
    assert(kn_volunteer_new(&blob,&lanes,"keeper","local",65536,&v).code==KN_OK);
    const kn_volunteer *list[]={v};
    kn_keepers *sites=NULL;
    assert(kn_keepers_new(list,1,&sites).code==KN_OK);
    kn_campaign_schedule times={1,10,10,20,0,0};
    kn_campaign *campaign=NULL;
    assert(kn_campaign_new(&times,list,1,NULL,0,&campaign).code==KN_INVALID && !campaign);
    times.closes=11;
    assert(kn_campaign_new(&times,list,1,NULL,0,&campaign).code==KN_OK);
    kn_volunteer_free(v);
    kn_campaign_free(campaign);
    kn_keeper_stats info={0};
    assert(kn_keeper_info(sites,0,&info).code==KN_OK && !strcmp(info.id,"keeper"));
    kn_delivery_target target={0};
    target.size=blob.size;
    target.scope.bytes[0]=1;
    kn_hash secret={0};
    secret.bytes[0]=1;
    kn_assembly *a=NULL;
    assert(kn_assembly_resume(argv[1],target,argv[2],1,&secret,4,NULL,NULL,&a).code==KN_OK);
    kn_sdk_info sdk={0};
    assert(kn_sdk_query(&sdk).code==KN_OK && (sdk.features & KN_FEATURE_RESILIENT));
    kn_portable_plan plan={0};
    kn_resilient_outcome result={0};
    assert(kn_assembly_deliver_resilient(a,&plan,NULL,1,NULL,NULL,&result).code==KN_INVALID);
    assert(kn_assembly_deliver_resilient(a,&plan,NULL,0,NULL,NULL,&result).code==KN_OK);
    assert(result.delivery.missing_bytes==13 && result.recovery.missing_bytes==13);
    assert(!result.delivery.queued && !result.delivery.reads);
    size_t slot=99;
    assert(kn_keeper_attach(sites,0,a,&slot).code==KN_INVALID);
    assert(kn_assembly_retain_proofs(a,4096).code==KN_OK);
    assert(kn_keeper_attach(sites,0,a,&slot).code==KN_OK && slot==0);
    kn_assembly_stats state={0};
    assert(kn_assembly_report(a,&state).code==KN_INVALID);
    kn_assembly_free(a);
    assert(kn_keeper_report(sites,0,0,&state).code==KN_OK && state.missing_bytes==13);
    kn_repair_round report={0};
    assert(kn_keepers_maintain(sites,0,0,(kn_repair_budget){100,1},NULL,NULL,NULL,&report).code==KN_OK);
    assert(!report.before[0].count && !report.rebuilt_bytes);
    a=NULL;
    assert(kn_keeper_detach(sites,0,0,&a).code==KN_OK);
    kn_keepers_free(sites);
    assert(kn_assembly_report(a,&state).code==KN_OK);
    kn_assembly_free(a);
}
