// SPDX-License-Identifier: AGPL-3.0-or-later
#include "kitsunebi.h"
#include <assert.h>
#include <string.h>

int main(void) {
    uint8_t seed[32]={1};
    kn_swarm_key *key=NULL;
    assert(kn_swarm_key_new(NULL,&key).code==KN_INVALID && !key);
    assert(kn_swarm_key_new(seed,&key).code==KN_OK);
    kn_authority owner={0};
    assert(kn_swarm_public(key,&owner.public_key).code==KN_OK);
    owner.rights=KN_RIGHT_STORE;
    assert(kn_swarm_check_acl(&owner,1,&owner.public_key).code==KN_INVALID);
    owner.rights|=KN_RIGHT_MANAGE;
    assert(kn_swarm_check_acl(&owner,1,&owner.public_key).code==KN_OK);
    kn_hash head={0};
    size_t n=0;
    assert(kn_swarm_sign_change(&head,key,&owner,1,NULL,0,NULL,0,&n).code==KN_OK);
    assert(n>64 && n<=65536);
    uint8_t guard=42;
    assert(kn_swarm_sign_change(&head,key,&owner,1,NULL,0,&guard,1,&n).code==KN_LIMIT);
    assert(guard==42);
    owner.rights=64;
    assert(kn_swarm_check_acl(&owner,1,NULL).code==KN_INVALID);
    kn_swarm_key_free(key);
    kn_tcp_listener *listener=NULL;
    assert(kn_tcp_listen("not-an-address",&listener).code==KN_INVALID && !listener);
    assert(kn_tcp_listen("127.0.0.1:0",&listener).code==KN_OK);
    kn_tcp_addr addr;
    assert(kn_tcp_address(listener,&addr).code==KN_OK && !strncmp(addr,"127.0.0.1:",10));
    kn_tcp_listener_free(listener);
    kn_gossip_free(NULL);
}
