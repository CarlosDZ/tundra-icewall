#ifndef TUNDRA_RULES_H
#define TUNDRA_RULES_H

#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <tundra/conf.h>

#define RULES_MAX 256
#define RULES_CAP (2 * RULES_MAX)
#define RULES_PORTS_MAX 16
#define RULES_ERR_MAX 160
#define RULES_PROFILE_MAX 64
#define RULES_FILE_MAX 64
#define RULES_LINE_MAX 512

#define PROTO_TCP 1u
#define PROTO_UDP 2u
#define PROTO_ICMP 4u

enum rule_dir { DIR_IN, DIR_OUT };

struct port_range {
	uint16_t lo;
	uint16_t hi;
};

struct net4 {
	int set;
	uint32_t addr;
	uint32_t mask;
};

struct rule {
	int allow;
	enum rule_dir dir;
	char iface[IF_NAMESIZE];
	unsigned int protos;
	struct port_range ports[RULES_PORTS_MAX];
	int nports;
	struct net4 from;
	struct net4 to;
	char profile[RULES_PROFILE_MAX + 1];
	unsigned int id;
	char file[RULES_FILE_MAX];
	int line;
};

struct ruleset {
	int has_default;
	int out_allow;
	struct rule r[RULES_CAP];
	int n;
};

void rules_init(struct ruleset *rs);

int rules_add(struct ruleset *rs, const struct tconf *g,
              char err[RULES_ERR_MAX]);

int rules_parse(struct rule *r, const char *action, int n,
                const char *const *kv, char err[RULES_ERR_MAX]);

int rules_valid_profile(const char *s);

int rules_encode(const char *s, size_t n, int path, char *out, size_t size);

size_t rules_format(const struct rule *r, int full, char *buf, size_t size);

int rules_expanded(const struct rule *r);

#endif
