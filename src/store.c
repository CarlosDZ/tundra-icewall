#include "store.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define ID_MAX 999999999u
#define TOKENS_MAX 24

static int store_fail(char err[STORE_ERR_MAX], int line, const char *fmt, ...) {
	char msg[STORE_ERR_MAX - 24];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	if (line > 0)
		snprintf(err, STORE_ERR_MAX, "line %d: %s", line, msg);
	else
		snprintf(err, STORE_ERR_MAX, "%s", msg);
	return -1;
}

void store_init(struct store *s) {
	memset(s, 0, sizeof(*s));
	s->next = 1;
}

void active_init(struct active *a) { memset(a, 0, sizeof(*a)); }

int store_valid_name(const char *s) {
	size_t n = strlen(s);
	if (n == 0 || n >= STORE_NAME_MAX)
		return 0;
	for (size_t i = 0; i < n; i++) {
		char c = s[i];
		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' ||
		      c == '%'))
			return 0;
	}
	return 1;
}

int store_parse_id(const char *s, unsigned int *out) {
	size_t n = strlen(s);
	if (n == 0 || n > 9 || s[0] == '0')
		return -1;
	unsigned int v = 0;
	for (size_t i = 0; i < n; i++) {
		if (s[i] < '0' || s[i] > '9')
			return -1;
		v = v * 10 + (unsigned int)(s[i] - '0');
	}
	*out = v;
	return 0;
}

static int split(char *line, char **tok) {
	int n = 0;
	for (char *s = line; *s;) {
		while (*s == ' ' || *s == '\t')
			*s++ = '\0';
		if (!*s)
			break;
		if (n == TOKENS_MAX)
			return -1;
		tok[n++] = s;
		while (*s && *s != ' ' && *s != '\t')
			s++;
	}
	return n;
}

typedef int (*line_fn)(void *ctx, char **tok, int n, int line, char *err);

static int each_line(const char *text, size_t len, line_fn fn, void *ctx,
                     char *err) {
	int line = 0;
	for (size_t at = 0; at < len;) {
		const char *end = memchr(text + at, '\n', len - at);
		size_t n = end ? (size_t)(end - (text + at)) : len - at;
		char buf[RULES_LINE_MAX];
		char *tok[TOKENS_MAX];
		line++;
		if (n >= sizeof(buf))
			return store_fail(err, line, "line too long");
		memcpy(buf, text + at, n);
		buf[n] = '\0';
		if (memchr(buf, '\0', n))
			return store_fail(err, line, "a NUL byte");
		at += n + 1;
		int k = split(buf, tok);
		if (k < 0)
			return store_fail(err, line, "too many words");
		if (k && fn(ctx, tok, k, line, err) < 0)
			return -1;
	}
	return 0;
}

static int store_line(void *ctx, char **tok, int n, int line, char *err) {
	struct store *s = ctx;
	if (strcmp(tok[0], "next") == 0) {
		unsigned int v;
		if (n != 2 || store_parse_id(tok[1], &v) < 0)
			return store_fail(err, line, "invalid next");
		if (v > s->next)
			s->next = v;
		return 0;
	}
	if (strcmp(tok[0], "default") == 0) {
		if (n != 3 || strcmp(tok[1], "out") != 0 ||
		    (strcmp(tok[2], "allow") != 0 && strcmp(tok[2], "deny") != 0))
			return store_fail(err, line, "invalid default");
		if (s->rs.has_default)
			return store_fail(err, line, "a second default");
		s->rs.has_default = 1;
		s->rs.out_allow = strcmp(tok[2], "allow") == 0;
		return 0;
	}
	if (strcmp(tok[0], "closed") == 0) {
		if (n != 2 || !store_valid_name(tok[1]))
			return store_fail(err, line, "invalid closed");
		if (store_is_closed(s, tok[1]))
			return store_fail(err, line, "%s closed twice", tok[1]);
		if (store_close(s, tok[1], 1) < 0)
			return store_fail(err, line, "more than %d closed",
			                  STORE_ONION_MAX);
		return 0;
	}
	if (strcmp(tok[0], "rule") != 0)
		return store_fail(err, line, "unknown line %s", tok[0]);
	unsigned int id;
	if (n < 3 || store_parse_id(tok[1], &id) < 0)
		return store_fail(err, line, "invalid rule id");
	if (store_find(s, id) >= 0)
		return store_fail(err, line, "rule %u twice", id);
	if (s->rs.n == RULES_MAX)
		return store_fail(err, line, "more than %d rules", RULES_MAX);
	char why[RULES_ERR_MAX];
	struct rule *r = &s->rs.r[s->rs.n];
	if (rules_parse(r, tok[2], n - 3, (const char *const *)tok + 3, why) < 0)
		return store_fail(err, line, "%s", why);
	r->id = id;
	s->rs.n++;
	if (id >= s->next)
		s->next = id + 1;
	return 0;
}

int store_parse(struct store *s, const char *text, size_t len,
                char err[STORE_ERR_MAX]) {
	store_init(s);
	return each_line(text, len, store_line, s, err);
}

struct store_out {
	char *buf;
	size_t size;
	size_t len;
	int overflow;
};

static void store_put(struct store_out *o, const char *fmt, ...) {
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

static size_t store_done(struct store_out *o) {
	if (!o->overflow)
		return o->len;
	if (o->size)
		o->buf[0] = '\0';
	return 0;
}

size_t store_format(const struct store *s, char *buf, size_t size) {
	struct store_out o = {buf, size, 0, 0};
	store_put(&o, "next %u\n", s->next);
	if (s->rs.has_default)
		store_put(&o, "default out %s\n", s->rs.out_allow ? "allow" : "deny");
	for (int i = 0; i < s->nclosed; i++)
		store_put(&o, "closed %s\n", s->closed[i]);
	for (int i = 0; i < s->rs.n; i++) {
		char text[RULES_LINE_MAX];
		if (!rules_format(&s->rs.r[i], 0, text, sizeof(text)))
			o.overflow = 1;
		store_put(&o, "rule %u %s\n", s->rs.r[i].id, text);
	}
	return store_done(&o);
}

int store_find(const struct store *s, unsigned int id) {
	for (int i = 0; i < s->rs.n; i++)
		if (s->rs.r[i].id == id)
			return i;
	return -1;
}

static void put_rule(struct rule *dst, const struct rule *src,
                     unsigned int id) {
	*dst = *src;
	dst->id = id;
	dst->file[0] = '\0';
	dst->line = 0;
}

unsigned int store_add(struct store *s, const struct rule *r) {
	if (s->rs.n == RULES_MAX || s->next > ID_MAX)
		return 0;
	unsigned int id = s->next++;
	put_rule(&s->rs.r[s->rs.n++], r, id);
	return id;
}

int store_replace(struct store *s, unsigned int id, const struct rule *r) {
	int i = store_find(s, id);
	if (i < 0)
		return -1;
	put_rule(&s->rs.r[i], r, id);
	return 0;
}

static void drop(struct ruleset *rs, int i) {
	memmove(&rs->r[i], &rs->r[i + 1],
	        sizeof(rs->r[0]) * (size_t)(rs->n - i - 1));
	rs->n--;
}

int store_remove(struct store *s, unsigned int id) {
	int i = store_find(s, id);
	if (i < 0)
		return -1;
	drop(&s->rs, i);
	return 0;
}

int store_move(struct store *s, unsigned int id, int position) {
	int i = store_find(s, id);
	if (i < 0)
		return -1;
	struct rule r = s->rs.r[i];
	int same = 0;
	for (int k = 0; k < s->rs.n; k++)
		same += s->rs.r[k].dir == r.dir;
	if (position < 1 || position > same)
		return -2;
	drop(&s->rs, i);
	int at = i, seen = 0;
	for (int k = 0; k < s->rs.n; k++) {
		if (s->rs.r[k].dir != r.dir)
			continue;
		if (++seen == position) {
			at = k;
			break;
		}
		at = k + 1;
	}
	memmove(&s->rs.r[at + 1], &s->rs.r[at],
	        sizeof(s->rs.r[0]) * (size_t)(s->rs.n - at));
	s->rs.r[at] = r;
	s->rs.n++;
	return 0;
}

int store_is_closed(const struct store *s, const char *name) {
	for (int i = 0; i < s->nclosed; i++)
		if (strcmp(s->closed[i], name) == 0)
			return 1;
	return 0;
}

int store_close(struct store *s, const char *name, int closed) {
	for (int i = 0; i < s->nclosed; i++) {
		if (strcmp(s->closed[i], name) != 0)
			continue;
		if (!closed) {
			memmove(s->closed[i], s->closed[i + 1],
			        sizeof(s->closed[0]) * (size_t)(s->nclosed - i - 1));
			s->nclosed--;
		}
		return 0;
	}
	if (!closed)
		return 0;
	if (s->nclosed == STORE_ONION_MAX || !store_valid_name(name))
		return -1;
	snprintf(s->closed[s->nclosed++], STORE_NAME_MAX, "%s", name);
	return 0;
}

int active_has(const struct active *a, const char *name) {
	for (int i = 0; i < a->n; i++)
		if (strcmp(a->name[i], name) == 0)
			return 1;
	return 0;
}

static int active_add(struct active *a, const char *name, int line, char *err) {
	if (!rules_valid_profile(name))
		return store_fail(err, line, "invalid profile: %s", name);
	if (active_has(a, name))
		return 0;
	if (a->n == STORE_ACTIVE_MAX)
		return store_fail(err, line, "more than %d active profiles",
		                  STORE_ACTIVE_MAX);
	snprintf(a->name[a->n++], sizeof(a->name[0]), "%s", name);
	return 0;
}

static int active_line(void *ctx, char **tok, int n, int line, char *err) {
	if (n != 1)
		return store_fail(err, line, "one profile per line");
	return active_add(ctx, tok[0], line, err);
}

int active_parse(struct active *a, const char *text, size_t len,
                 char err[STORE_ERR_MAX]) {
	active_init(a);
	return each_line(text, len, active_line, a, err);
}

size_t active_format(const struct active *a, char *buf, size_t size) {
	struct store_out o = {buf, size, 0, 0};
	for (int i = 0; i < a->n; i++)
		store_put(&o, "%s\n", a->name[i]);
	return store_done(&o);
}

int active_set(struct active *a, int n, const char *const *names,
               char err[STORE_ERR_MAX]) {
	struct active next;
	active_init(&next);
	for (int i = 0; i < n; i++)
		if (active_add(&next, names[i], 0, err) < 0)
			return -1;
	*a = next;
	return 0;
}

static int in_use(const struct store *s, const struct active *a,
                  const char *name) {
	if (active_has(a, name))
		return 1;
	for (int i = 0; i < s->rs.n; i++)
		if (strcmp(s->rs.r[i].profile, name) == 0)
			return 1;
	return 0;
}

static const char *mapped(const char *name, int n, const char *const *pairs) {
	for (int i = 0; i < n; i += 2)
		if (strcmp(pairs[i], name) == 0)
			return pairs[i + 1];
	return name;
}

int profiles_rename(struct store *s, struct active *a, int n,
                    const char *const *pairs, char err[STORE_ERR_MAX]) {
	if (n == 0 || n % 2)
		return store_fail(err, 0, "rename takes pairs of old and new names");
	for (int i = 0; i < n; i++) {
		if (!rules_valid_profile(pairs[i]))
			return store_fail(err, 0, "invalid profile: %s", pairs[i]);
		for (int k = i % 2; k < i; k += 2)
			if (strcmp(pairs[k], pairs[i]) == 0)
				return store_fail(err, 0, "%s renamed twice", pairs[i]);
	}
	for (int i = 1; i < n; i += 2)
		if (mapped(pairs[i], n, pairs) == pairs[i] && in_use(s, a, pairs[i]))
			return store_fail(err, 0, "profile %s is in use", pairs[i]);
	for (int i = 0; i < s->rs.n; i++) {
		char *p = s->rs.r[i].profile;
		const char *to = mapped(p, n, pairs);
		if (p[0] && to != p)
			snprintf(p, sizeof(s->rs.r[i].profile), "%s", to);
	}
	for (int i = 0; i < a->n; i++) {
		const char *to = mapped(a->name[i], n, pairs);
		if (to != a->name[i])
			snprintf(a->name[i], sizeof(a->name[0]), "%s", to);
	}
	return 0;
}

int profiles_forget(struct store *s, struct active *a, int n,
                    const char *const *names, char err[STORE_ERR_MAX]) {
	if (n == 0)
		return store_fail(err, 0, "forget takes at least one profile");
	for (int i = 0; i < n; i++)
		if (!rules_valid_profile(names[i]))
			return store_fail(err, 0, "invalid profile: %s", names[i]);
	for (int i = 0; i < n; i++) {
		for (int k = s->rs.n - 1; k >= 0; k--)
			if (strcmp(s->rs.r[k].profile, names[i]) == 0)
				drop(&s->rs, k);
		for (int k = a->n - 1; k >= 0; k--)
			if (strcmp(a->name[k], names[i]) == 0) {
				memmove(a->name[k], a->name[k + 1],
				        sizeof(a->name[0]) * (size_t)(a->n - k - 1));
				a->n--;
			}
	}
	return 0;
}
