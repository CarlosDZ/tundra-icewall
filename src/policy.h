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

#define POLICY_CLOSURES_MAX 64

enum closure_kind { CLOSE_LOOPBACK, CLOSE_IPV4, CLOSE_IPV6 };

struct closure {
	enum closure_kind kind;
	uint32_t addr;
	uint16_t port;
};

struct closures {
	uint32_t uid;
	struct closure c[POLICY_CLOSURES_MAX];
	int n;
};

struct tor_mode {
	uint32_t uids[POLICY_TOR_UIDS_MAX];
	int nuids;
	uint16_t trans_port;
	uint16_t dns_port;
};

uint32_t policy_build(struct nfbuf *b, const struct ruleset *rs,
                      const struct closures *cl);

uint32_t policy_lockdown(struct nfbuf *b);

uint32_t policy_tor(struct nfbuf *b, const struct tor_mode *t,
                    const struct closures *cl);

uint32_t policy_query(struct nfbuf *b);

int policy_count(const struct ruleset *rs);

#endif
