#include "onion.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define LINE_MAX_LEN 4096
#define LOOPBACK_NET 0x7f000000u
#define LOOPBACK_MASK 0xff000000u

void onion_init(struct onion_set *o) { memset(o, 0, sizeof(*o)); }

static const char *skip(const char *s) {
	while (*s == ' ' || *s == '\t')
		s++;
	return s;
}

static size_t trimmed(const char *s, size_t n) {
	while (n && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
		n--;
	return n;
}

static int onion_port_number(const char *s, size_t n, uint16_t *out) {
	if (n == 0 || n > 5)
		return -1;
	unsigned int v = 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (unsigned int)(s[i] - '0');
	}
	if (v == 0 || v > 65535)
		return -1;
	*out = (uint16_t)v;
	return 0;
}

static int all_digits(const char *s, size_t n) {
	for (size_t i = 0; i < n; i++)
		if (s[i] < '0' || s[i] > '9')
			return 0;
	return n > 0;
}

static void literal(struct onion_port *p, const char *addr, size_t alen,
                    const char *port, size_t plen, int v6) {
	char buf[INET6_ADDRSTRLEN];
	p->port = p->virt;
	if (port && onion_port_number(port, plen, &p->port) < 0)
		return;
	if (alen >= sizeof(buf))
		return;
	memcpy(buf, addr, alen);
	buf[alen] = '\0';
	if (v6) {
		struct in6_addr a6;
		if (inet_pton(AF_INET6, buf, &a6) != 1)
			return;
		p->kind = IN6_IS_ADDR_LOOPBACK(&a6) ? ONION_LOOPBACK : ONION_IPV6;
		snprintf(p->target, sizeof(p->target), "[%s]:%u", buf, p->port);
		return;
	}
	struct in_addr a4;
	if (strcasecmp(buf, "localhost") == 0) {
		a4.s_addr = htonl(LOOPBACK_NET | 1);
	} else if (inet_pton(AF_INET, buf, &a4) != 1) {
		p->kind = ONION_HOST;
		return;
	}
	uint32_t h = ntohl(a4.s_addr);
	p->addr = a4.s_addr;
	p->kind = (h & LOOPBACK_MASK) == LOOPBACK_NET || h == 0 ? ONION_LOOPBACK
	                                                        : ONION_IPV4;
	inet_ntop(AF_INET, &a4, buf, sizeof(buf));
	snprintf(p->target, sizeof(p->target), "%s:%u", buf, p->port);
}

static void target(struct onion_port *p, const char *s, size_t n) {
	p->kind = ONION_INVALID;
	if (n == 0) {
		p->port = p->virt;
		p->addr = htonl(LOOPBACK_NET | 1);
		p->kind = ONION_LOOPBACK;
		snprintf(p->target, sizeof(p->target), "127.0.0.1:%u", p->port);
		return;
	}
	if (rules_encode(s, n, 1, p->target, sizeof(p->target)) < 0)
		snprintf(p->target, sizeof(p->target), "-");
	if (n > 5 && strncmp(s, "unix:", 5) == 0) {
		p->kind = ONION_UNIX;
		return;
	}
	if (all_digits(s, n)) {
		if (onion_port_number(s, n, &p->port) < 0)
			return;
		p->addr = htonl(LOOPBACK_NET | 1);
		p->kind = ONION_LOOPBACK;
		snprintf(p->target, sizeof(p->target), "127.0.0.1:%u", p->port);
		return;
	}
	if (!memchr(s, ':', n) && !memchr(s, '.', n))
		return;
	if (s[0] == '[') {
		const char *close = memchr(s, ']', n);
		if (!close)
			return;
		size_t rest = n - (size_t)(close + 1 - s);
		if (rest && close[1] != ':')
			return;
		literal(p, s + 1, (size_t)(close - s - 1), rest ? close + 2 : NULL,
		        rest ? rest - 1 : 0, 1);
		return;
	}
	const char *colon = memchr(s, ':', n);
	if (colon && memchr(colon + 1, ':', n - (size_t)(colon + 1 - s)))
		return;
	literal(p, s, colon ? (size_t)(colon - s) : n, colon ? colon + 1 : NULL,
	        colon ? n - (size_t)(colon + 1 - s) : 0, 0);
}

static int add_service(struct onion_set *o, const char *dir, size_t n,
                       char *err) {
	if (n >= 2 && dir[0] == '"' && dir[n - 1] == '"') {
		dir++;
		n -= 2;
	}
	while (n > 1 && dir[n - 1] == '/')
		n--;
	const char *base = dir;
	for (size_t i = 0; i < n; i++)
		if (dir[i] == '/')
			base = dir + i + 1;
	size_t blen = n - (size_t)(base - dir);
	if (blen == 0) {
		base = "-";
		blen = 1;
	}
	if (o->n == ONION_MAX) {
		snprintf(err, ONION_ERR_MAX, "more than %d onion services", ONION_MAX);
		return -1;
	}
	struct onion_service *sv = &o->s[o->n];
	memset(sv, 0, sizeof(*sv));
	if (rules_encode(base, blen, 0, sv->name, sizeof(sv->name)) < 0) {
		snprintf(err, ONION_ERR_MAX, "onion service name too long");
		return -1;
	}
	o->n++;
	return 0;
}

static int add_port(struct onion_set *o, const char *v, size_t n, char *err) {
	if (o->n == 0)
		return 0;
	struct onion_service *sv = &o->s[o->n - 1];
	if (sv->nports == ONION_PORTS_MAX) {
		snprintf(err, ONION_ERR_MAX, "%s: more than %d ports", sv->name,
		         ONION_PORTS_MAX);
		return -1;
	}
	struct onion_port *p = &sv->ports[sv->nports++];
	memset(p, 0, sizeof(*p));
	size_t first = 0;
	while (first < n && v[first] != ' ' && v[first] != '\t')
		first++;
	const char *rest = skip(v + first);
	size_t rlen = trimmed(rest, n - (size_t)(rest - v));
	if (onion_port_number(v, first, &p->virt) < 0) {
		p->kind = ONION_INVALID;
		if (rules_encode(v, n, 1, p->target, sizeof(p->target)) < 0)
			snprintf(p->target, sizeof(p->target), "-");
		return 0;
	}
	target(p, rest, rlen);
	return 0;
}

static int keyword(const char *line, const char *word, const char **value) {
	const char *s = skip(line);
	if (*s == '+')
		s++;
	size_t k = strlen(word);
	if (strncasecmp(s, word, k) != 0 || (s[k] != ' ' && s[k] != '\t'))
		return 0;
	*value = skip(s + k);
	return 1;
}

static int one_line(struct onion_set *o, const char *line, char *err) {
	const char *v;
	int dir = keyword(line, "HiddenServiceDir", &v);
	if (!dir && !keyword(line, "HiddenServicePort", &v))
		return 0;
	size_t n;
	if (*v == '"') {
		const char *end = strchr(v + 1, '"');
		n = end ? (size_t)(end - v) + 1 : strlen(v);
	} else {
		n = trimmed(v, strcspn(v, "#\r\n"));
	}
	return dir ? add_service(o, v, n, err) : add_port(o, v, n, err);
}

int onion_parse(struct onion_set *o, const char *text, size_t len,
                char err[ONION_ERR_MAX]) {
	static char line[LINE_MAX_LEN];
	size_t k = 0;
	for (size_t at = 0; at <= len; at++) {
		char c = at < len ? text[at] : '\n';
		if (c != '\n') {
			if (c == '\0') {
				snprintf(err, ONION_ERR_MAX, "a NUL byte");
				return -1;
			}
			if (k + 1 >= sizeof(line)) {
				snprintf(err, ONION_ERR_MAX, "a line too long");
				return -1;
			}
			line[k++] = c;
			continue;
		}
		size_t n = trimmed(line, k);
		if (n && line[n - 1] == '\\' && at < len) {
			line[n - 1] = ' ';
			k = n;
			continue;
		}
		line[k] = '\0';
		k = 0;
		if (one_line(o, line, err) < 0)
			return -1;
	}
	return 0;
}

int onion_find(const struct onion_set *o, const char *name) {
	for (int i = 0; i < o->n; i++)
		if (strcmp(o->s[i].name, name) == 0)
			return i;
	return -1;
}

int onion_closable(const struct onion_port *p) {
	return p->kind == ONION_LOOPBACK || p->kind == ONION_IPV4 ||
	       p->kind == ONION_IPV6;
}
