#include "plan.h"

#include <stdio.h>
#include <string.h>

void plan_merge(struct ruleset *out, const struct ruleset *root,
                const struct store *st, const struct active *a) {
	out->n = 0;
	for (int i = 0; i < root->n; i++)
		out->r[out->n++] = root->r[i];
	for (int i = 0; i < st->rs.n; i++) {
		const struct rule *r = &st->rs.r[i];
		if (!r->profile[0] || active_has(a, r->profile))
			out->r[out->n++] = *r;
	}
	const struct ruleset *d = st->rs.has_default ? &st->rs : root;
	out->has_default = d->has_default;
	out->out_allow = d->has_default && d->out_allow;
}

static int closure_of(const struct onion_port *p, struct closure *c) {
	if (!onion_closable(p))
		return -1;
	memset(c, 0, sizeof(*c));
	c->kind = p->kind == ONION_IPV4   ? CLOSE_IPV4
	          : p->kind == ONION_IPV6 ? CLOSE_IPV6
	                                  : CLOSE_LOOPBACK;
	c->addr = c->kind == CLOSE_IPV4 ? p->addr : 0;
	c->port = p->port;
	return 0;
}

static int has_closure(const struct closures *cl, const struct closure *c) {
	for (int i = 0; i < cl->n; i++)
		if (cl->c[i].kind == c->kind && cl->c[i].addr == c->addr &&
		    cl->c[i].port == c->port)
			return 1;
	return 0;
}

int plan_closures(struct closures *cl, const struct onion_set *o,
                  const struct store *st) {
	cl->n = 0;
	for (int i = 0; i < o->n; i++) {
		if (!store_is_closed(st, o->s[i].name))
			continue;
		for (int k = 0; k < o->s[i].nports; k++) {
			struct closure c;
			if (closure_of(&o->s[i].ports[k], &c) < 0 || has_closure(cl, &c))
				continue;
			if (cl->n == POLICY_CLOSURES_MAX)
				return -1;
			cl->c[cl->n++] = c;
		}
	}
	return 0;
}

static void fixed(plan_emit emit, void *ctx, const char *dir,
                  const char *verdict, const char *what) {
	char line[64];
	snprintf(line, sizeof(line), "fixed %s %s %s", dir, verdict, what);
	emit(ctx, line);
}

static int rules_of(const struct ruleset *rs, enum rule_dir dir, int added,
                    const struct active *a, plan_emit emit, void *ctx) {
	for (int i = 0; i < rs->n; i++) {
		const struct rule *r = &rs->r[i];
		char text[RULES_LINE_MAX],
		    line[RULES_LINE_MAX + 3 * RULES_FILE_MAX + 64];
		if (r->dir != dir)
			continue;
		if (!rules_format(r, 1, text, sizeof(text)))
			return -1;
		int on = !r->profile[0] || active_has(a, r->profile);
		if (added)
			snprintf(line, sizeof(line), "added %u %s active %s", r->id, text,
			         on ? "yes" : "no");
		else {
			char file[RULES_FILE_MAX * 3];
			if (rules_encode(r->file, strlen(r->file), 0, file, sizeof(file)) <
			    0)
				return -1;
			snprintf(line, sizeof(line), "root %s:%d %s active yes", file,
			         r->line, text);
		}
		emit(ctx, line);
	}
	return 0;
}

int plan_list(const struct ruleset *root, const struct store *st,
              const struct active *a, const struct onion_set *o,
              const struct closures *cl, plan_emit emit, void *ctx) {
	for (int i = 0; i < o->n; i++)
		for (int k = 0; k < o->s[i].nports; k++) {
			const struct onion_port *p = &o->s[i].ports[k];
			struct closure c;
			int can = closure_of(p, &c) == 0;
			char virt[8] = "-", line[ONION_TARGET_MAX + STORE_NAME_MAX + 64];
			if (p->virt)
				snprintf(virt, sizeof(virt), "%u", p->virt);
			snprintf(line, sizeof(line),
			         "onion %s port %s target %s closed %s closable %s",
			         o->s[i].name, virt, p->target,
			         can && has_closure(cl, &c) ? "yes" : "no",
			         can ? "yes" : "no");
			emit(ctx, line);
		}
	fixed(emit, ctx, "in", "accept", "local");
	fixed(emit, ctx, "in", "drop", "ipv6");
	fixed(emit, ctx, "in", "drop", "invalid");
	fixed(emit, ctx, "in", "accept", "replies");
	fixed(emit, ctx, "in", "drop", "strong-host");
	if (rules_of(root, DIR_IN, 0, a, emit, ctx) < 0 ||
	    rules_of(&st->rs, DIR_IN, 1, a, emit, ctx) < 0)
		return -1;
	fixed(emit, ctx, "in", "drop", "rest");
	fixed(emit, ctx, "out", "accept", "local");
	fixed(emit, ctx, "out", "drop", "ipv6");
	fixed(emit, ctx, "out", "accept", "established");
	if (rules_of(root, DIR_OUT, 0, a, emit, ctx) < 0 ||
	    rules_of(&st->rs, DIR_OUT, 1, a, emit, ctx) < 0)
		return -1;
	const struct ruleset *d = st->rs.has_default ? &st->rs : root;
	char line[64];
	snprintf(line, sizeof(line), "default out %s origin %s",
	         d->has_default && d->out_allow ? "allow" : "deny",
	         st->rs.has_default  ? "added"
	         : root->has_default ? "file"
	                             : "none");
	emit(ctx, line);
	return 0;
}
