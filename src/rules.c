#include "rules.h"

#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum key {
	K_DIRECTION,
	K_INTERFACE,
	K_PROTOCOL,
	K_PORT,
	K_FROM,
	K_TO,
	K_PROFILE,
	K_COUNT
};

static const char *const key_names[K_COUNT] = {
    "direction", "interface", "protocol", "port", "from", "to", "profile"};

struct kv {
	const char *key;
	const char *value;
	int line;
	int quoted;
	int keyed;
};

static int fail(char err[RULES_ERR_MAX], int line, const char *fmt, ...) {
	char msg[RULES_ERR_MAX - 24];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (line > 0)
		snprintf(err, RULES_ERR_MAX, "line %d: %s", line, msg);
	else
		snprintf(err, RULES_ERR_MAX, "%s", msg);
	return -1;
}

static int key_fail(char err[RULES_ERR_MAX], int keyed, int line,
                    const char *key, const char *fmt, ...) {
	char msg[RULES_ERR_MAX - 24];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (!keyed)
		return fail(err, line, "%s", msg);
	size_t k = strlen(key);
	const char *why =
	    strncmp(msg, key, k) == 0 && msg[k] == ' ' ? msg + k + 1 : msg;
	snprintf(err, RULES_ERR_MAX, "key %.40s %.110s", key, why);
	return -1;
}

#define KFAIL(it, ...)                                                         \
	key_fail(err, (it)->keyed, (it)->line, (it)->key, __VA_ARGS__)

void rules_init(struct ruleset *rs) { memset(rs, 0, sizeof(*rs)); }

static int valid_ifname(const char *s) {
	size_t n = strlen(s);
	if (n == 0 || n >= IF_NAMESIZE || strcmp(s, ".") == 0 ||
	    strcmp(s, "..") == 0)
		return 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		if (c <= ' ' || c == 0x7f || c == '/' || c == ':')
			return 0;
	}
	return 1;
}

int rules_encode(const char *s, size_t n, int path, char *out, size_t size) {
	static const char hex[] = "0123456789ABCDEF";
	size_t k = 0;
	for (size_t i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];
		int plain = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		            (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		            (c == '-' && i > 0) || (path && (c == '/' || c == ':'));
		if (k + (plain ? 1 : 3) >= size)
			return -1;
		if (plain) {
			out[k++] = (char)c;
		} else {
			out[k++] = '%';
			out[k++] = hex[c >> 4];
			out[k++] = hex[c & 15];
		}
	}
	out[k] = '\0';
	return 0;
}

static char *next_elem(char **cursor) {
	char *s = *cursor;
	if (!s)
		return NULL;
	char *comma = strchr(s, ',');
	if (comma) {
		*comma = '\0';
		*cursor = comma + 1;
	} else {
		*cursor = NULL;
	}
	while (*s == ' ' || *s == '\t')
		s++;
	size_t n = strlen(s);
	while (n && (s[n - 1] == ' ' || s[n - 1] == '\t'))
		s[--n] = '\0';
	return s;
}

static int parse_protocol(struct rule *r, const struct kv *it, char *err) {
	char buf[TCONF_VALUE_MAX], *cur = buf;
	snprintf(buf, sizeof(buf), "%s", it->value);
	for (char *e; (e = next_elem(&cur));) {
		unsigned int bit;
		if (strcmp(e, "tcp") == 0)
			bit = PROTO_TCP;
		else if (strcmp(e, "udp") == 0)
			bit = PROTO_UDP;
		else if (strcmp(e, "icmp") == 0)
			bit = PROTO_ICMP;
		else
			return KFAIL(it, "invalid protocol: %s", *e ? e : "(empty)");
		if (r->protos & bit)
			return KFAIL(it, "repeated protocol: %s", e);
		r->protos |= bit;
	}
	return 0;
}

static int parse_number(const char *s, size_t n, long max, long *out) {
	if (n == 0 || n > 5)
		return -1;
	long v = 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (s[i] - '0');
	}
	if (v > max)
		return -1;
	*out = v;
	return 0;
}

static int parse_port(struct rule *r, const struct kv *it, char *err) {
	char buf[TCONF_VALUE_MAX], *cur = buf;
	snprintf(buf, sizeof(buf), "%s", it->value);
	for (char *e; (e = next_elem(&cur));) {
		const char *dash = strchr(e, '-');
		size_t first = dash ? (size_t)(dash - e) : strlen(e);
		long lo, hi;
		if (parse_number(e, first, 65535, &lo) < 0 || lo == 0)
			return KFAIL(it, "invalid port: %s", *e ? e : "(empty)");
		hi = lo;
		if (dash && (parse_number(dash + 1, strlen(dash + 1), 65535, &hi) < 0 ||
		             hi < lo))
			return KFAIL(it, "invalid port range: %s", e);
		if (r->nports == RULES_PORTS_MAX)
			return KFAIL(it, "more than %d ports or ranges", RULES_PORTS_MAX);
		r->ports[r->nports].lo = (uint16_t)lo;
		r->ports[r->nports++].hi = (uint16_t)hi;
	}
	return 0;
}

static int parse_net(struct net4 *n, const struct kv *it, char *err) {
	char buf[TCONF_VALUE_MAX];
	snprintf(buf, sizeof(buf), "%s", it->value);
	char *slash = strchr(buf, '/');
	long prefix = 32;
	if (slash) {
		*slash = '\0';
		if (parse_number(slash + 1, strlen(slash + 1), 32, &prefix) < 0)
			return KFAIL(it, "invalid prefix in %s: %s", it->key, it->value);
	}
	struct in_addr a;
	if (inet_pton(AF_INET, buf, &a) != 1)
		return KFAIL(it, "invalid address in %s: %s", it->key, it->value);
	uint32_t mask = prefix ? htonl(0xffffffffu << (32 - prefix)) : 0;
	if (a.s_addr & ~mask)
		return KFAIL(it, "%s has bits outside its prefix: %s", it->key,
		             it->value);
	n->set = 1;
	n->addr = a.s_addr;
	n->mask = mask;
	return 0;
}

static int add_default(struct ruleset *rs, const struct tconf *g, int block,
                       char *err) {
	const struct tconf_item *out = NULL;
	if (rs->has_default)
		return fail(err, g->blocks[block].line, "a second default block");
	for (int i = 0; i < g->n; i++) {
		const struct tconf_item *it = &g->items[i];
		if (it->block != block)
			continue;
		if (strcmp(it->key, "out") != 0)
			return fail(err, it->line, "unknown key %s in default", it->key);
		if (out)
			return fail(err, it->line, "repeated key out");
		if (it->quoted)
			return fail(err, it->line, "out must not be quoted");
		out = it;
	}
	if (!out)
		return fail(err, g->blocks[block].line, "default without out");
	if (strcmp(out->value, "allow") == 0)
		rs->out_allow = 1;
	else if (strcmp(out->value, "deny") == 0)
		rs->out_allow = 0;
	else
		return fail(err, out->line, "out must be allow or deny");
	rs->has_default = 1;
	return 0;
}

int rules_valid_profile(const char *s) {
	size_t n = strlen(s);
	if (n == 0 || n > RULES_PROFILE_MAX || s[0] == '.')
		return 0;
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
			return 0;
	}
	return 1;
}

static int rule_from(struct rule *r, int allow, const struct kv *kv, int n,
                     int line, int keyed, char *err) {
	const struct kv *seen[K_COUNT] = {0};
	for (int i = 0; i < n; i++) {
		const struct kv *it = &kv[i];
		int k = -1;
		for (int j = 0; j < K_COUNT; j++)
			if (strcmp(it->key, key_names[j]) == 0)
				k = j;
		if (k < 0 || (k == K_PROFILE && !keyed))
			return keyed ? KFAIL(it, "unknown key")
			             : fail(err, it->line, "unknown key %s", it->key);
		if (seen[k])
			return keyed ? KFAIL(it, "repeated")
			             : fail(err, it->line, "repeated key %s", it->key);
		if (it->quoted)
			return KFAIL(it, "%s must not be quoted", it->key);
		seen[k] = it;
	}

	memset(r, 0, sizeof(*r));
	r->allow = allow;
	r->line = line;

	const struct kv *it = seen[K_DIRECTION];
	if (!it)
		return keyed ? key_fail(err, 1, 0, "direction", "missing")
		             : fail(err, line, "missing direction");
	if (strcmp(it->value, "in") == 0)
		r->dir = DIR_IN;
	else if (strcmp(it->value, "out") == 0)
		r->dir = DIR_OUT;
	else
		return KFAIL(it, "direction must be in or out");

	if ((it = seen[K_INTERFACE])) {
		if (!valid_ifname(it->value))
			return KFAIL(it, "invalid interface: %s", it->value);
		snprintf(r->iface, sizeof(r->iface), "%s", it->value);
	}
	if ((it = seen[K_PROTOCOL]) && parse_protocol(r, it, err) < 0)
		return -1;
	if ((it = seen[K_PORT])) {
		if (!r->protos || (r->protos & ~(PROTO_TCP | PROTO_UDP)))
			return KFAIL(it, "port requires protocol tcp or udp");
		if (parse_port(r, it, err) < 0)
			return -1;
	}
	if ((it = seen[K_FROM]) && parse_net(&r->from, it, err) < 0)
		return -1;
	if ((it = seen[K_TO]) && parse_net(&r->to, it, err) < 0)
		return -1;
	if ((it = seen[K_PROFILE])) {
		if (!rules_valid_profile(it->value))
			return KFAIL(it, "invalid profile: %s", it->value);
		snprintf(r->profile, sizeof(r->profile), "%s", it->value);
	}
	return 0;
}

static int add_rule(struct ruleset *rs, const struct tconf *g, int block,
                    int allow, char *err) {
	struct kv kv[TCONF_ITEMS_MAX];
	int n = 0;
	for (int i = 0; i < g->n; i++) {
		const struct tconf_item *it = &g->items[i];
		if (it->block == block)
			kv[n++] = (struct kv){it->key, it->value, it->line, it->quoted, 0};
	}
	int line = g->blocks[block].line;
	if (rs->n == RULES_MAX)
		return fail(err, line, "more than %d rules", RULES_MAX);
	if (rule_from(&rs->r[rs->n], allow, kv, n, line, 0, err) < 0)
		return -1;
	rs->n++;
	return 0;
}

int rules_parse(struct rule *r, const char *action, int n,
                const char *const *kv, char err[RULES_ERR_MAX]) {
	struct kv pairs[K_COUNT + 1];
	int allow = strcmp(action, "allow") == 0;
	if (!allow && strcmp(action, "deny") != 0)
		return fail(err, 0, "a rule is allow or deny, not %s", action);
	if (n % 2)
		return fail(err, 0, "key %.40s without a value", kv[n - 1]);
	if (n / 2 > K_COUNT)
		return fail(err, 0, "more than %d keys", K_COUNT);
	for (int i = 0; i < n / 2; i++) {
		if (strlen(kv[2 * i + 1]) >= TCONF_VALUE_MAX || !kv[2 * i + 1][0])
			return fail(err, 0, "key %.40s invalid value", kv[2 * i]);
		pairs[i] = (struct kv){kv[2 * i], kv[2 * i + 1], 0, 0, 1};
	}
	return rule_from(r, allow, pairs, n / 2, 0, 1, err);
}

int rules_add(struct ruleset *rs, const struct tconf *g,
              char err[RULES_ERR_MAX]) {
	for (int i = 0; i < g->n; i++)
		if (g->items[i].block < 0)
			return fail(err, g->items[i].line, "%s outside a block",
			            g->items[i].key);
	for (int b = 0; b < g->nblocks; b++) {
		const char *name = g->blocks[b].name;
		int r;
		if (strcmp(name, "default") == 0)
			r = add_default(rs, g, b, err);
		else if (strcmp(name, "allow") == 0)
			r = add_rule(rs, g, b, 1, err);
		else if (strcmp(name, "deny") == 0)
			r = add_rule(rs, g, b, 0, err);
		else
			r = fail(err, g->blocks[b].line, "unknown block %s", name);
		if (r < 0)
			return -1;
	}
	return 0;
}

struct out {
	char *buf;
	size_t size;
	size_t len;
	int overflow;
};

static void put(struct out *o, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	size_t room = o->len < o->size ? o->size - o->len : 0;
	int n = vsnprintf(o->buf + o->len, room, fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= room)
		o->overflow = 1;
	else
		o->len += (size_t)n;
}

static void put_net(struct out *o, const char *key, const struct net4 *n,
                    int full) {
	if (!n->set) {
		if (full)
			put(o, " %s -", key);
		return;
	}
	char a[INET_ADDRSTRLEN];
	inet_ntop(AF_INET, &n->addr, a, sizeof(a));
	int prefix = __builtin_popcount(n->mask);
	if (prefix == 32)
		put(o, " %s %s", key, a);
	else
		put(o, " %s %s/%d", key, a, prefix);
}

static void put_value(struct out *o, const char *key, const char *v, int full) {
	if (!v[0]) {
		if (full)
			put(o, " %s -", key);
		return;
	}
	put(o, " %s ", key);
	if (!full) {
		put(o, "%s", v);
		return;
	}
	for (size_t i = 0; v[i]; i++) {
		if ((v[i] == '-' && i == 0) || v[i] == '%')
			put(o, "%%%02X", (unsigned char)v[i]);
		else
			put(o, "%c", v[i]);
	}
}

size_t rules_format(const struct rule *r, int full, char *buf, size_t size) {
	static const char *const protos[] = {"tcp", "udp", "icmp"};
	struct out o = {buf, size, 0, 0};
	put(&o, "%s direction %s", r->allow ? "allow" : "deny",
	    r->dir == DIR_IN ? "in" : "out");
	put_value(&o, "interface", r->iface, full);
	if (r->protos) {
		const char *sep = " protocol ";
		for (int i = 0; i < 3; i++)
			if (r->protos & (1u << i)) {
				put(&o, "%s%s", sep, protos[i]);
				sep = ",";
			}
	} else if (full) {
		put(&o, " protocol -");
	}
	if (r->nports) {
		for (int i = 0; i < r->nports; i++) {
			const struct port_range *p = &r->ports[i];
			put(&o, "%s%u", i ? "," : " port ", p->lo);
			if (p->hi != p->lo)
				put(&o, "-%u", p->hi);
		}
	} else if (full) {
		put(&o, " port -");
	}
	put_net(&o, "from", &r->from, full);
	put_net(&o, "to", &r->to, full);
	put_value(&o, "profile", r->profile, full);
	if (o.overflow) {
		if (size)
			buf[0] = '\0';
		return 0;
	}
	return o.len;
}

int rules_expanded(const struct rule *r) {
	int protos = 0;
	for (unsigned int bit = PROTO_TCP; bit <= PROTO_ICMP; bit <<= 1)
		protos += (r->protos & bit) != 0;
	return (protos ? protos : 1) * (r->nports ? r->nports : 1);
}
