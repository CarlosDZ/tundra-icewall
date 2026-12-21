#ifndef TUNDRA_POLICY_H
#define TUNDRA_POLICY_H

#include "nfmsg.h"
#include "rules.h"

#define POLICY_TABLE "tundra-icewall"
#define POLICY_KERNEL_RULES_MAX 1024
#define POLICY_STATE_POLICY "policy"
#define POLICY_STATE_LOCKDOWN "lockdown"
#define POLICY_STATE_TOR "tor"
#define POLICY_DNS_PORT 53
#define POLICY_TOR_UIDS_MAX 2

struct tor_mode {
	uint32_t uids[POLICY_TOR_UIDS_MAX];
	int nuids;
	uint16_t trans_port;
	uint16_t dns_port;
};

uint32_t policy_build(struct nfbuf *b, const struct ruleset *rs);

uint32_t policy_lockdown(struct nfbuf *b);

uint32_t policy_tor(struct nfbuf *b, const struct tor_mode *t);

uint32_t policy_query(struct nfbuf *b);

int policy_count(const struct ruleset *rs);

#endif
