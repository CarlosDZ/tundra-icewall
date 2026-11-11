#ifndef TUNDRA_POLICY_H
#define TUNDRA_POLICY_H

#include "nfmsg.h"
#include "rules.h"

#define POLICY_TABLE "tundra-icewall"
#define POLICY_KERNEL_RULES_MAX 1024
#define POLICY_STATE_POLICY "policy"
#define POLICY_STATE_LOCKDOWN "lockdown"

uint32_t policy_build(struct nfbuf *b, const struct ruleset *rs);

uint32_t policy_lockdown(struct nfbuf *b);

uint32_t policy_query(struct nfbuf *b);

int policy_count(const struct ruleset *rs);

#endif
