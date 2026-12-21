#ifndef TUNDRA_ONION_H
#define TUNDRA_ONION_H

#include "store.h"

#include <stddef.h>
#include <stdint.h>

#define ONION_MAX 32
#define ONION_PORTS_MAX 16
#define ONION_TARGET_MAX 160
#define ONION_ERR_MAX 160

enum onion_kind {
	ONION_LOOPBACK,
	ONION_IPV4,
	ONION_IPV6,
	ONION_UNIX,
	ONION_HOST,
	ONION_INVALID
};

struct onion_port {
	uint16_t virt;
	enum onion_kind kind;
	uint32_t addr;
	uint16_t port;
	char target[ONION_TARGET_MAX];
};

struct onion_service {
	char name[STORE_NAME_MAX];
	struct onion_port ports[ONION_PORTS_MAX];
	int nports;
};

struct onion_set {
	struct onion_service s[ONION_MAX];
	int n;
};

void onion_init(struct onion_set *o);

int onion_parse(struct onion_set *o, const char *text, size_t len,
                char err[ONION_ERR_MAX]);

int onion_find(const struct onion_set *o, const char *name);

int onion_closable(const struct onion_port *p);

#endif
